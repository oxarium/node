//! Log intake of the fake control plane (`fleet-protocol.md` "Logs"):
//! upload grants for chunks, a stand-in for the bucket on the admin
//! listener, confirmation through reports, and the live tail. Kept in
//! memory only, bounded.

use std::sync::Mutex;
use std::time::Instant;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AppState, Peer, authenticate, problem, random_bytes, uuid};

const MAX_CHUNKS: usize = 512;
const MAX_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const MAX_TAIL_LINES: usize = 20_000;

struct Chunk {
    id: String,
    node_id: String,
    meta: Value,
    signature: String,
    /// `requested` → `uploaded` → `confirmed`.
    state: &'static str,
    content: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Logs {
    chunks: Vec<Chunk>,
    /// Grants handed out, per instance (a chunk asked for twice counts twice).
    requests: u64,
    storage_down: bool,
    /// No log storage is configured: every chunk is refused with 501.
    no_storage: bool,
    refused: u64,
    tail: Vec<Value>,
    tail_requests: u64,
    started: Option<Instant>,
}

pub(crate) type LogState = Mutex<Logs>;

fn lock(logs: &LogState) -> std::sync::MutexGuard<'_, Logs> {
    logs.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where chunks are `PUT`: the admin listener stands in for the bucket.
fn upload_base(inner: &super::Inner) -> Option<String> {
    inner.options.upload_base.clone().or_else(|| {
        let addr = *inner.admin_addr.lock().unwrap_or_else(|p| p.into_inner());
        addr.map(|a| format!("http://{a}"))
    })
}

/// `POST /agent/v1/logs/chunks`.
pub(crate) async fn chunk_request(
    State(inner): State<AppState>,
    axum::Extension(peer): axum::Extension<Peer>,
    Json(body): Json<Value>,
) -> Response {
    let node = match authenticate(&inner, &peer) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let Some(instance) = body.get("instance_id").and_then(Value::as_str) else {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    };
    for field in ["first_ts", "last_ts"] {
        if body.get(field).and_then(Value::as_str).is_none_or(|ts| ts.len() != 30 || !ts.ends_with('Z')) {
            return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        }
    }
    for field in ["lines", "bytes", "dropped_lines"] {
        if body.get(field).and_then(Value::as_u64).is_none() {
            return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        }
    }
    if !node.instances.iter().any(|i| i.get("id").and_then(Value::as_str) == Some(instance))
        && !inner.options.logs_of_unknown_instances
    {
        return problem(StatusCode::NOT_FOUND, "instance_not_found");
    }
    let Some(base) = upload_base(&inner) else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "log_storage_unavailable");
    };
    let id = uuid();
    let signature = data_encoding::HEXLOWER.encode(&random_bytes::<16>());
    let mut logs = lock(&inner.logs);
    if logs.no_storage {
        logs.refused += 1;
        return problem(StatusCode::NOT_IMPLEMENTED, "not_supported");
    }
    if logs.chunks.len() >= MAX_CHUNKS {
        logs.chunks.remove(0);
    }
    logs.requests += 1;
    logs.chunks.push(Chunk {
        id: id.clone(),
        node_id: node.id,
        meta: body,
        signature: signature.clone(),
        state: "requested",
        content: Vec::new(),
    });
    Json(json!({
        "chunk_id": id,
        "upload_url": format!("{base}/storage/logs/{id}?X-Fake-Signature={signature}"),
        "headers": { "content-type": "application/zstd" },
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct Signed {
    #[serde(rename = "X-Fake-Signature", default)]
    signature: String,
}

/// `PUT /storage/logs/{id}?X-Fake-Signature=…`: the presigned upload.
pub(crate) async fn storage_put(
    State(inner): State<AppState>,
    Path(id): Path<String>,
    Query(signed): Query<Signed>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let mut logs = lock(&inner.logs);
    if logs.storage_down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Some(chunk) = logs.chunks.iter_mut().find(|c| c.id == id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if signed.signature.is_empty() || signed.signature != chunk.signature {
        return StatusCode::FORBIDDEN.into_response();
    }
    // What a presigned S3 URL enforces: the signed headers and the length.
    let typed = headers.get("content-type").and_then(|v| v.to_str().ok()) == Some("application/zstd");
    let length = headers.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if !typed || length != chunk.meta.get("bytes").and_then(Value::as_u64) || length != Some(body.len() as u64) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    chunk.content = body.to_vec();
    chunk.state = "uploaded";
    StatusCode::OK.into_response()
}

/// A report listed these chunk ids.
pub(crate) fn confirm(logs: &LogState, node_id: &str, report: &Value) {
    let Some(ids) = report.get("log_chunks").and_then(Value::as_array) else { return };
    let mut logs = lock(logs);
    for chunk in logs.chunks.iter_mut().filter(|c| c.node_id == node_id && c.state == "uploaded") {
        if ids.iter().any(|id| id.as_str() == Some(chunk.id.as_str())) {
            chunk.state = "confirmed";
        }
    }
}

/// `POST /agent/v1/logs/tail`: NDJSON, read as it arrives.
pub(crate) async fn tail(
    State(inner): State<AppState>,
    axum::Extension(peer): axum::Extension<Peer>,
    body: Body,
) -> Response {
    let node = match authenticate(&inner, &peer) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let (request, started) = {
        let mut logs = lock(&inner.logs);
        logs.tail_requests += 1;
        (logs.tail_requests, *logs.started.get_or_insert_with(Instant::now))
    };
    let mut body = body;
    let mut pending: Vec<u8> = Vec::new();
    while let Some(Ok(frame)) = body.frame().await {
        let Ok(data) = frame.into_data() else { continue };
        pending.extend_from_slice(&data);
        let received_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            let Ok(mut value) = serde_json::from_slice::<Value>(&line) else {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
            };
            value["node_id"] = json!(node.id);
            value["request"] = json!(request);
            value["received_ms"] = json!(received_ms);
            let mut logs = lock(&inner.logs);
            if logs.tail.len() < MAX_TAIL_LINES {
                logs.tail.push(value);
            }
        }
        if pending.len() > 1024 * 1024 {
            return problem(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

fn decode(content: &[u8]) -> Result<Vec<Value>, String> {
    use std::io::Read;
    let mut text = String::new();
    ruzstd::decoding::StreamingDecoder::new(content)
        .map_err(|e| e.to_string())?
        .take(256 * 1024 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    text.lines().map(|l| serde_json::from_str(l).map_err(|e| format!("{e}: {l}"))).collect()
}

pub(crate) fn chunks(logs: &LogState) -> Vec<Value> {
    lock(logs)
        .chunks
        .iter()
        .map(|c| {
            let mut v = c.meta.clone();
            v["chunk_id"] = json!(c.id);
            v["node_id"] = json!(c.node_id);
            v["state"] = json!(c.state);
            v["stored_bytes"] = json!(c.content.len());
            v
        })
        .collect()
}

/// The decoded lines of every stored chunk of an instance, in upload order.
pub(crate) fn lines(logs: &LogState, instance_id: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for chunk in lock(logs)
        .chunks
        .iter()
        .filter(|c| c.state != "requested" && c.meta.get("instance_id").and_then(Value::as_str) == Some(instance_id))
    {
        out.extend(decode(&chunk.content)?);
    }
    Ok(out)
}

pub(crate) fn tail_lines(logs: &LogState) -> Vec<Value> {
    lock(logs).tail.clone()
}

pub(crate) fn set_storage_available(logs: &LogState, available: bool) {
    lock(logs).storage_down = !available;
}

pub(crate) fn set_storage_configured(logs: &LogState, configured: bool) {
    lock(logs).no_storage = !configured;
}

pub(crate) fn stats(logs: &LogState) -> Value {
    let logs = lock(logs);
    json!({
        "chunk_requests": logs.requests,
        "refused": logs.refused,
        "tail_requests": logs.tail_requests,
        "storage_available": !logs.storage_down,
    })
}

// --- admin -----------------------------------------------------------------

pub(crate) async fn admin_chunks(State(inner): State<AppState>) -> Response {
    Json(json!({ "stats": stats(&inner.logs), "chunks": chunks(&inner.logs) })).into_response()
}

pub(crate) async fn admin_lines(State(inner): State<AppState>, Path(instance): Path<String>) -> Response {
    match lines(&inner.logs, &instance) {
        Ok(lines) => Json(lines).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

pub(crate) async fn admin_tail(State(inner): State<AppState>) -> Response {
    Json(tail_lines(&inner.logs)).into_response()
}

#[derive(Deserialize)]
pub(crate) struct StorageSwitch {
    available: bool,
}

pub(crate) async fn admin_storage(State(inner): State<AppState>, Json(switch): Json<StorageSwitch>) -> Response {
    set_storage_available(&inner.logs, switch.available);
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) const UPLOAD_LIMIT: usize = MAX_CHUNK_BYTES;
