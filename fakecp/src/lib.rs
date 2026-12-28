//! Fake control plane: the server side of `contract/fleet-protocol.md`,
//! small but faithful, for the agent's automated tests and the dev
//! cluster. Not a product: no database, state in one JSON file, an
//! unauthenticated admin API meant for a private network only.
//!
//! Implemented: fleet CA and CA pin, server certificate with the CA in the
//! chain, single-use expiring join tokens (`oxj_<id>_<secret>`, only the
//! secret's SHA-256 is stored), node certificates (`CN=<id>`, SAN
//! `urn:oxarium:node:<id>`, configurable lifetime), mTLS identification,
//! per-node generations with long-poll wake-up, report intake (final
//! operation results drop the operation), WireGuard peer lists, overlay and
//! instance subnet allocation, revocation (`403 node_revoked`), service
//! certificates of instances with an `identity` (iteration 3).
//!
//! Admin extras for tests: `POST /admin/service-certificates` mints a key
//! and service certificate (a stand-in router client). The node record
//! (`GET /admin/nodes/{id}`) keeps what a control plane keeps from
//! reports: final operation results, the finished runs of cron
//! instances (`cron_runs`, iteration 4) and the ends of detached commands
//! in sandboxes (`ended_commands`).
//!
//! Logs (iteration 4, module `logs`): `POST /agent/v1/logs/chunks` hands out an
//! upload URL on the admin listener, which stands in for the bucket
//! (`PUT /storage/logs/{id}?X-Fake-Signature=…`, refused without the
//! signature, the signed content type and the announced length); reports
//! confirm chunks (`log_chunks`); `POST /agent/v1/logs/tail` is read as it
//! arrives. `PUT /admin/nodes/{id}/log-tails` sets `log_tails`,
//! `GET /admin/logs/chunks`, `/admin/logs/lines/{instance}` and
//! `/admin/logs/tail` show what arrived, `POST /admin/logs/storage`
//! switches the bucket off and on.
//!
//! A real database router: `PUT /admin/router/routes` sets the snapshot that
//! `GET /agent/v1/router/routes` serves to it, each time as a new generation;
//! its reports are accepted and dropped.
//!
//! Builds: `PUT /agent/v1/builds/{deployment_id}/artifacts` takes what a build of the node leaves
//! behind ([`Handle::artifacts`]), or answers first what a test wants ([`Handle::refuse_artifacts`]).
//!
//! Streams of commands: `GET /agent/v1/streams/{id}` is joined to the test that
//! waits for it ([`Handle::expect_stream`]), which plays the client.

mod logs;
pub mod pki;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

pub const OVERLAY_CIDR: &str = "10.90.0.0/16";
pub const INSTANCE_CIDR: &str = "10.96.0.0/12";

#[derive(Clone, Debug)]
pub struct Options {
    pub agent_bind: SocketAddr,
    pub admin_bind: Option<SocketAddr>,
    pub state_path: Option<PathBuf>,
    /// Names/IPs in the server certificate.
    pub hosts: Vec<String>,
    pub cert_ttl: Duration,
    /// Lifetime of service certificates (renewal tests use short ones).
    pub service_cert_ttl: Duration,
    pub report_interval_seconds: u64,
    /// Base URL of log chunk uploads as nodes reach it. Default: the admin
    /// listener's own address.
    pub upload_base: Option<String>,
    /// Hand out upload URLs for instances that are not in the node's
    /// desired state (a real control plane answers `404`).
    pub logs_of_unknown_instances: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            agent_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_bind: None,
            state_path: None,
            hosts: vec!["localhost".into(), "127.0.0.1".into()],
            cert_ttl: Duration::from_secs(24 * 3600),
            service_cert_ttl: Duration::from_secs(24 * 3600),
            report_interval_seconds: 10,
            upload_base: None,
            logs_of_unknown_instances: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Token {
    id: String,
    secret_sha256: String,
    pool: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    used: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub pool: String,
    pub status: String,
    pub hostname: String,
    pub advertise_address: String,
    pub wireguard_public_key: String,
    pub listen_port: u16,
    pub labels: Value,
    pub index: u32,
    pub overlay_address: String,
    pub instance_subnet: String,
    pub generation: u64,
    pub instances: Vec<Value>,
    pub operations: Vec<Value>,
    /// `log_tails` of the desired state.
    #[serde(default)]
    pub log_tails: Vec<Value>,
    /// `sandboxes.memory_bytes` of the desired state.
    #[serde(default)]
    pub sandboxes_memory_bytes: Option<u64>,
    pub last_report: Option<Value>,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub last_report_at: Option<OffsetDateTime>,
    pub reports: u64,
    pub certificates_issued: u32,
    /// Service certificates issued, per instance id.
    #[serde(default)]
    pub service_certificates: HashMap<String, u32>,
    /// Final operation results as first reported, per operation id (the
    /// agent stops reporting an operation once it is no longer listed).
    #[serde(default)]
    pub operation_results: HashMap<String, Value>,
    /// Finished cron runs accepted from reports, per instance id, in the
    /// order they arrived (an agent lists a run until a report with it was
    /// accepted; a run it lists again is recorded once).
    #[serde(default)]
    pub cron_runs: HashMap<String, Vec<Value>>,
    /// The ends of detached commands accepted from the reports of sandboxes, in the order they
    /// arrived (one that is listed again is recorded once).
    #[serde(default)]
    pub ended_commands: Vec<Value>,
}

/// Bound on `operation_results` and on `ended_commands` per node (a test tool, but never unbounded).
const MAX_OPERATION_RESULTS: usize = 10_000;
/// Bound on `cron_runs` per instance.
const MAX_CRON_RUNS: usize = 1_000;

/// The finished runs of cron instances in a report: `(instance id, run)`.
fn finished_runs(report: &Value) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for instance in report.get("instances").and_then(Value::as_array).into_iter().flatten() {
        let Some(id) = instance.get("id").and_then(Value::as_str) else { continue };
        let runs = instance.pointer("/app/runs").and_then(Value::as_array);
        for run in runs.into_iter().flatten() {
            if run.get("state").and_then(Value::as_str).is_some_and(|s| s != "running") {
                out.push((id.to_owned(), run.clone()));
            }
        }
    }
    out
}

/// The detached commands that have ended in the sandboxes of a report.
fn ended_commands(report: &Value) -> Vec<Value> {
    let instances = report.get("instances").and_then(Value::as_array).into_iter().flatten();
    let commands = instances.filter_map(|instance| instance.pointer("/sandbox/commands")?.as_array());
    commands.flatten().cloned().collect()
}

#[derive(Debug, Serialize, Deserialize)]
struct Persisted {
    ca_cert_pem: String,
    ca_key_pem: String,
    tokens: Vec<Token>,
    nodes: Vec<Node>,
    next_index: u32,
}

/// The connection of a command's stream after both sides have left HTTP.
pub type Stream = TokioIo<hyper::upgrade::Upgraded>;
const STREAM_PROTOCOL: &str = "oxarium-exec";

/// A client that waits for a command.
struct Waiting {
    /// So often its agent reaches another process of the control plane first.
    elsewhere: usize,
    joined: oneshot::Sender<Stream>,
}

struct Inner {
    data: Mutex<Persisted>,
    wake: Mutex<HashMap<String, watch::Sender<u64>>>,
    options: Options,
    logs: logs::LogState,
    admin_addr: Mutex<Option<SocketAddr>>,
    /// What the database routers are told; in memory only.
    routes: watch::Sender<Value>,
    /// By the ids of the operations.
    streams: Mutex<HashMap<String, Waiting>>,
    builds: Mutex<Builds>,
}

/// What builds have left behind.
#[derive(Default)]
struct Builds {
    /// By the ids of the deployments.
    artifacts: HashMap<String, Vec<u8>>,
    /// How the next ones are answered.
    refusals: VecDeque<StatusCode>,
}

impl Inner {
    fn with<T>(&self, f: impl FnOnce(&mut Persisted) -> T) -> T {
        let result = match self.data.lock() {
            Ok(mut d) => f(&mut d),
            Err(p) => f(&mut p.into_inner()),
        };
        self.save();
        result
    }

    fn read<T>(&self, f: impl FnOnce(&Persisted) -> T) -> T {
        match self.data.lock() {
            Ok(d) => f(&d),
            Err(p) => f(&p.into_inner()),
        }
    }

    fn save(&self) {
        let Some(path) = &self.options.state_path else { return };
        let bytes = self.read(serde_json::to_vec);
        if let Ok(bytes) = bytes {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn subscribe(&self, node_id: &str) -> watch::Receiver<u64> {
        let mut wake = match self.wake.lock() {
            Ok(w) => w,
            Err(p) => p.into_inner(),
        };
        wake.entry(node_id.to_owned()).or_insert_with(|| watch::channel(0).0).subscribe()
    }

    fn notify(&self, node_ids: &[String]) {
        let wake = match self.wake.lock() {
            Ok(w) => w,
            Err(p) => p.into_inner(),
        };
        for id in node_ids {
            if let Some(tx) = wake.get(id) {
                tx.send_modify(|v| *v += 1);
            }
        }
    }

    /// Bumps the generation of the given nodes and wakes their long-polls.
    fn bump(&self, data: &mut Persisted, ids: &[String]) {
        for n in data.nodes.iter_mut().filter(|n| ids.contains(&n.id)) {
            n.generation += 1;
        }
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    if getrandom::fill(&mut b).is_err() {
        // Not reachable on Linux; a fake control plane must not panic.
        for (i, x) in b.iter_mut().enumerate() {
            *x = (OffsetDateTime::now_utc().nanosecond() as usize).wrapping_mul(31).wrapping_add(i) as u8;
        }
    }
    b
}

fn uuid() -> String {
    let mut b = random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = data_encoding::HEXLOWER.encode(&b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

fn base62(n: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::with_capacity(n);
    while out.len() < n {
        for b in random_bytes::<64>() {
            // Rejection sampling keeps the distribution uniform.
            if b < 248 && out.len() < n {
                out.push(ALPHABET[usize::from(b % 62)] as char);
            }
        }
    }
    out
}

fn sha256_hex(s: &str) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(s.as_bytes()))
}

fn problem(status: StatusCode, code: &str) -> Response {
    let body = json!({ "type": "about:blank", "title": code, "status": status.as_u16(), "code": code });
    (status, [(header::CONTENT_TYPE, "application/problem+json")], body.to_string()).into_response()
}

fn desired_doc(data: &Persisted, node: &Node) -> Value {
    let peers: Vec<Value> = data
        .nodes
        .iter()
        .filter(|n| n.id != node.id && n.status != "removed")
        .map(|n| {
            json!({
                "node_id": n.id,
                "public_key": n.wireguard_public_key,
                "endpoint": format!("{}:{}", n.advertise_address, n.listen_port),
                "allowed_ips": [format!("{}/32", n.overlay_address), n.instance_subnet],
            })
        })
        .collect();
    let mut state = json!({
        "generation": node.generation,
        "node": { "id": node.id, "pool": node.pool, "status": if node.status == "joining" { "ready" } else { node.status.as_str() }, "labels": node.labels },
        "instances": node.instances,
        "network": {
            "overlay_cidr": OVERLAY_CIDR,
            "overlay_address": node.overlay_address,
            "instance_cidr": INSTANCE_CIDR,
            "instance_subnet": node.instance_subnet,
            "listen_port": node.listen_port,
            "peers": peers,
        },
        "operations": node.operations,
        "log_tails": node.log_tails,
    });
    if let Some(bytes) = node.sandboxes_memory_bytes {
        state["sandboxes"] = json!({ "memory_bytes": bytes });
    }
    state
}

/// Identity of the TLS peer (node id from its client certificate).
#[derive(Clone)]
struct Peer(Option<String>);

/// Whether the TLS peer is a database router.
#[derive(Clone, Copy)]
struct DbRouter(bool);

type AppState = Arc<Inner>;

/// Resolves the calling node; `Err` is the response to send.
fn authenticate(inner: &Inner, peer: &Peer) -> Result<Node, Response> {
    let Some(id) = &peer.0 else { return Err(problem(StatusCode::UNAUTHORIZED, "client_certificate_required")) };
    match inner.read(|d| d.nodes.iter().find(|n| &n.id == id).cloned()) {
        Some(node) if node.status == "removed" => Err(problem(StatusCode::FORBIDDEN, "node_revoked")),
        Some(node) => Ok(node),
        None => Err(problem(StatusCode::FORBIDDEN, "node_revoked")),
    }
}

#[derive(Deserialize)]
struct JoinBody {
    token: String,
    csr_pem: String,
    hostname: String,
    advertise_address: String,
    #[serde(default)]
    labels: Value,
    wireguard: JoinWireguard,
}

#[derive(Deserialize)]
struct JoinWireguard {
    public_key: String,
    listen_port: u16,
}

async fn join(State(inner): State<AppState>, body: axum::body::Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<JoinBody>(&body) else {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    };
    if req.advertise_address.parse::<std::net::IpAddr>().is_err()
        || data_encoding::BASE64.decode(req.wireguard.public_key.as_bytes()).map(|k| k.len()) != Ok(32)
    {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    // oxj_<id>_<secret>
    let parts: Vec<&str> = req.token.splitn(3, '_').collect();
    let (token_id, secret) = match parts.as_slice() {
        ["oxj", id, secret] => ((*id).to_owned(), (*secret).to_owned()),
        _ => return problem(StatusCode::UNAUTHORIZED, "join_token_invalid"),
    };
    let ca = inner.read(|d| pki::Ca { cert_pem: d.ca_cert_pem.clone(), key_pem: d.ca_key_pem.clone() });
    let ttl = time::Duration::try_from(inner.options.cert_ttl).unwrap_or(time::Duration::hours(24));
    let result = inner.with(|d| {
        let now = OffsetDateTime::now_utc();
        let Some(token) = d.tokens.iter_mut().find(|t| t.id == token_id) else { return Err("join_token_invalid") };
        if token.used || token.expires_at <= now || token.secret_sha256 != sha256_hex(&secret) {
            return Err("join_token_invalid");
        }
        let node_id = uuid();
        let Ok(cert_pem) = ca.node_cert(&req.csr_pem, &node_id, ttl) else { return Err("validation_failed") };
        token.used = true;
        let pool = token.pool.clone();
        d.next_index += 1;
        let index = d.next_index;
        let node = Node {
            id: node_id,
            pool,
            status: "joining".into(),
            hostname: req.hostname.chars().take(253).collect(),
            advertise_address: req.advertise_address.clone(),
            wireguard_public_key: req.wireguard.public_key.clone(),
            listen_port: req.wireguard.listen_port,
            labels: if req.labels.is_object() { req.labels.clone() } else { json!({}) },
            index,
            overlay_address: format!("10.90.{}.{}", index / 250, index % 250 + 1),
            instance_subnet: format!("10.96.{index}.0/24"),
            generation: 1,
            instances: vec![],
            operations: vec![],
            log_tails: vec![],
            sandboxes_memory_bytes: None,
            operation_results: HashMap::new(),
            cron_runs: HashMap::new(),
            ended_commands: Vec::new(),
            last_report: None,
            last_report_at: None,
            reports: 0,
            certificates_issued: 1,
            service_certificates: HashMap::new(),
        };
        // Every other node gets a new peer.
        let others: Vec<String> = d.nodes.iter().map(|n| n.id.clone()).collect();
        inner.bump(d, &others);
        d.nodes.push(node.clone());
        Ok((node, cert_pem, others))
    });
    match result {
        Ok((node, cert_pem, others)) => {
            inner.notify(&others);
            tracing::info!(node = %node.id, pool = %node.pool, hostname = %node.hostname, "node joined");
            let renew_after: OffsetDateTime = OffsetDateTime::now_utc() + ttl * 2 / 3;
            let body = json!({
                "node_id": node.id,
                "pool": node.pool,
                "certificate_pem": cert_pem,
                "ca_pem": ca.cert_pem,
                "renew_after": renew_after.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
                "overlay_address": node.overlay_address,
                "instance_subnet": node.instance_subnet,
            });
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Err(code) if code == "validation_failed" => problem(StatusCode::UNPROCESSABLE_ENTITY, code),
        Err(code) => {
            tracing::info!("join refused: {code}");
            problem(StatusCode::UNAUTHORIZED, code)
        }
    }
}

#[derive(Deserialize)]
struct RenewBody {
    csr_pem: String,
}

async fn renew(
    State(inner): State<AppState>,
    Extension(peer): Extension<Peer>,
    Json(body): Json<RenewBody>,
) -> Response {
    let node = match authenticate(&inner, &peer) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let ca = inner.read(|d| pki::Ca { cert_pem: d.ca_cert_pem.clone(), key_pem: d.ca_key_pem.clone() });
    let ttl = time::Duration::try_from(inner.options.cert_ttl).unwrap_or(time::Duration::hours(24));
    let Ok(cert_pem) = ca.node_cert(&body.csr_pem, &node.id, ttl) else {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    };
    inner.with(|d| {
        if let Some(n) = d.nodes.iter_mut().find(|n| n.id == node.id) {
            n.certificates_issued += 1;
        }
    });
    tracing::info!(node = %node.id, "certificate renewed");
    let renew_after: OffsetDateTime = OffsetDateTime::now_utc() + ttl * 2 / 3;
    Json(json!({
        "certificate_pem": cert_pem,
        "renew_after": renew_after.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
    }))
    .into_response()
}

/// `POST /agent/v1/instances/{id}/certificate`: only for an instance of
/// the calling node whose spec has an `identity`.
async fn instance_certificate(
    State(inner): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(instance_id): Path<String>,
    Json(body): Json<RenewBody>,
) -> Response {
    let node = match authenticate(&inner, &peer) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let identity = node
        .instances
        .iter()
        .find(|i| i["id"].as_str() == Some(instance_id.as_str()))
        .and_then(|i| i["spec"]["identity"].as_str().map(str::to_owned));
    let Some(identity) = identity else { return problem(StatusCode::NOT_FOUND, "instance_not_found") };
    let ca = inner.read(|d| pki::Ca { cert_pem: d.ca_cert_pem.clone(), key_pem: d.ca_key_pem.clone() });
    let ttl = time::Duration::try_from(inner.options.service_cert_ttl).unwrap_or(time::Duration::hours(24));
    let Ok(cert_pem) = ca.service_cert(&body.csr_pem, &identity, &instance_id, ttl) else {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    };
    inner.with(|d| {
        if let Some(n) = d.nodes.iter_mut().find(|n| n.id == node.id) {
            *n.service_certificates.entry(instance_id.clone()).or_default() += 1;
        }
    });
    tracing::info!(node = %node.id, instance = %instance_id, %identity, "service certificate issued");
    let renew_after: OffsetDateTime = OffsetDateTime::now_utc() + ttl * 2 / 3;
    Json(json!({
        "certificate_pem": cert_pem,
        "ca_pem": ca.cert_pem,
        "renew_after": renew_after.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct DesiredQuery {
    #[serde(default)]
    since: u64,
    wait: Option<u64>,
}

async fn desired(
    State(inner): State<AppState>,
    Extension(peer): Extension<Peer>,
    Query(q): Query<DesiredQuery>,
) -> Response {
    let node = match authenticate(&inner, &peer) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let mut wake = inner.subscribe(&node.id);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(q.wait.unwrap_or(55).min(60));
    loop {
        let node = match authenticate(&inner, &peer) {
            Ok(n) => n,
            Err(r) => return r,
        };
        if node.generation > q.since {
            let doc = inner.read(|d| desired_doc(d, &node));
            return Json(doc).into_response();
        }
        match tokio::time::timeout_at(deadline, wake.changed()).await {
            Ok(Ok(())) => continue,
            _ => return StatusCode::NO_CONTENT.into_response(),
        }
    }
}

async fn report(State(inner): State<AppState>, Extension(peer): Extension<Peer>, Json(body): Json<Value>) -> Response {
    let node = match authenticate(&inner, &peer) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let finished: Vec<(String, Value)> = body
        .get("operations")
        .and_then(Value::as_array)
        .map(|ops| {
            ops.iter()
                .filter(|o| matches!(o.get("state").and_then(Value::as_str), Some("succeeded" | "failed")))
                .filter_map(|o| o.get("id").and_then(Value::as_str).map(|id| (id.to_owned(), o.clone())))
                .collect()
        })
        .unwrap_or_default();
    let runs = finished_runs(&body);
    let ended = ended_commands(&body);
    logs::confirm(&inner.logs, &node.id, &body);
    let changed = inner.with(|d| {
        let Some(n) = d.nodes.iter_mut().find(|n| n.id == node.id) else { return false };
        if n.status == "joining" {
            n.status = "ready".into();
        }
        n.reports += 1;
        for (id, run) in &runs {
            let known = n.cron_runs.entry(id.clone()).or_default();
            if known.len() < MAX_CRON_RUNS && !known.contains(run) {
                known.push(run.clone());
            }
        }
        for command in &ended {
            if n.ended_commands.len() < MAX_OPERATION_RESULTS && !n.ended_commands.contains(command) {
                n.ended_commands.push(command.clone());
            }
        }
        n.last_report = Some(body.clone());
        n.last_report_at = Some(OffsetDateTime::now_utc());
        for (id, op) in &finished {
            if n.operation_results.len() < MAX_OPERATION_RESULTS || n.operation_results.contains_key(id) {
                n.operation_results.entry(id.clone()).or_insert_with(|| op.clone());
            }
        }
        let before = n.operations.len();
        n.operations
            .retain(|o| !o.get("id").and_then(Value::as_str).is_some_and(|id| finished.iter().any(|(f, _)| f == id)));
        if n.operations.len() != before {
            n.generation += 1;
            true
        } else {
            false
        }
    });
    if changed {
        inner.notify(std::slice::from_ref(&node.id));
    }
    Json(json!({
        "server_time": OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
        "report_interval_seconds": inner.options.report_interval_seconds,
    }))
    .into_response()
}

async fn router_routes(
    State(inner): State<AppState>,
    Extension(DbRouter(allowed)): Extension<DbRouter>,
    Query(q): Query<DesiredQuery>,
) -> Response {
    if !allowed {
        return problem(StatusCode::FORBIDDEN, "forbidden");
    }
    let mut routes = inner.routes.subscribe();
    let newer = routes.wait_for(|r| r["generation"].as_u64().is_some_and(|g| g > q.since));
    let newer = tokio::time::timeout(Duration::from_secs(q.wait.unwrap_or(55).min(60)), newer).await;
    match newer {
        Ok(Ok(routes)) => Json(&*routes).into_response(),
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn router_report(Extension(DbRouter(allowed)): Extension<DbRouter>) -> Response {
    if allowed { StatusCode::NO_CONTENT.into_response() } else { problem(StatusCode::FORBIDDEN, "forbidden") }
}

async fn stream(
    State(inner): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
    mut request: axum::extract::Request,
) -> Response {
    if let Err(refused) = authenticate(&inner, &peer) {
        return refused;
    }
    if request.headers().get(header::UPGRADE).is_none_or(|protocol| protocol != STREAM_PROTOCOL) {
        return problem(StatusCode::UPGRADE_REQUIRED, "upgrade_required");
    }
    let waiting = {
        let mut streams = inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        match streams.get_mut(&id) {
            Some(waiting) if waiting.elsewhere > 0 => {
                waiting.elsewhere -= 1;
                return problem(StatusCode::CONFLICT, "other_console");
            }
            _ => streams.remove(&id),
        }
    };
    let Some(waiting) = waiting else { return problem(StatusCode::NOT_FOUND, "not_found") };
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        if let Ok(stream) = upgrade.await {
            let _ = waiting.joined.send(TokioIo::new(stream));
        }
    });
    let headers = [(header::CONNECTION, "upgrade"), (header::UPGRADE, STREAM_PROTOCOL)];
    (StatusCode::SWITCHING_PROTOCOLS, headers).into_response()
}

async fn artifacts(
    State(inner): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(deployment_id): Path<String>,
    headers: HeaderMap,
    archive: axum::body::Bytes,
) -> Response {
    let node = match authenticate(&inner, &peer) {
        Ok(node) => node,
        Err(refused) => return refused,
    };
    let mut builds = inner.builds.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(refusal) = builds.refusals.pop_front() {
        return problem(refusal, "refused");
    }
    if headers.get(header::CONTENT_TYPE).is_none_or(|kind| kind != "application/zstd") {
        return problem(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
    }
    let runs = |i: &Value| i["kind"] == "build" && i["spec"]["deployment_id"] == deployment_id.as_str();
    if !node.instances.iter().any(runs) {
        return problem(StatusCode::NOT_FOUND, "not_found");
    }
    builds.artifacts.insert(deployment_id, archive.into());
    StatusCode::NO_CONTENT.into_response()
}

// ---------------------------------------------------------------------------
// Admin API (plain HTTP; for tests and the dev cluster only)

#[derive(Deserialize, Default)]
pub struct TokenRequest {
    #[serde(default)]
    pub pool: Option<String>,
    /// Seconds until expiry; negative creates an already expired token.
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

async fn admin_ca(State(inner): State<AppState>) -> Response {
    let ca = inner.read(|d| pki::Ca { cert_pem: d.ca_cert_pem.clone(), key_pem: d.ca_key_pem.clone() });
    Json(json!({ "pin": ca.pin().unwrap_or_default(), "ca_pem": ca.cert_pem })).into_response()
}

async fn admin_token(State(inner): State<AppState>, body: Option<Json<TokenRequest>>) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    Json(json!({ "token": create_token(&inner, &req) })).into_response()
}

async fn admin_nodes(State(inner): State<AppState>) -> Response {
    let nodes = inner.read(|d| {
        d.nodes
            .iter()
            .map(|n| {
                json!({
                    "id": n.id, "hostname": n.hostname, "pool": n.pool, "status": n.status,
                    "overlay_address": n.overlay_address, "instance_subnet": n.instance_subnet,
                    "advertise_address": n.advertise_address, "generation": n.generation, "reports": n.reports,
                    "certificates_issued": n.certificates_issued,
                    "service_certificates": n.service_certificates,
                    "last_report_at": n.last_report_at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
                })
            })
            .collect::<Vec<_>>()
    });
    Json(nodes).into_response()
}

async fn admin_node(State(inner): State<AppState>, Path(id): Path<String>) -> Response {
    match inner.read(|d| d.nodes.iter().find(|n| n.id == id).map(|n| (serde_json::to_value(n), desired_doc(d, n)))) {
        Some((Ok(mut v), doc)) => {
            v["desired"] = doc;
            Json(v).into_response()
        }
        _ => problem(StatusCode::NOT_FOUND, "not_found"),
    }
}

async fn admin_instances(
    State(inner): State<AppState>,
    Path(id): Path<String>,
    Json(list): Json<Vec<Value>>,
) -> Response {
    match set_list(&inner, &id, |n| n.instances = list) {
        Some(g) => Json(json!({ "generation": g })).into_response(),
        None => problem(StatusCode::NOT_FOUND, "not_found"),
    }
}

async fn admin_log_tails(
    State(inner): State<AppState>,
    Path(id): Path<String>,
    Json(list): Json<Vec<Value>>,
) -> Response {
    match set_list(&inner, &id, |n| n.log_tails = list) {
        Some(g) => Json(json!({ "generation": g })).into_response(),
        None => problem(StatusCode::NOT_FOUND, "not_found"),
    }
}

async fn admin_operations(
    State(inner): State<AppState>,
    Path(id): Path<String>,
    Json(list): Json<Vec<Value>>,
) -> Response {
    match set_list(&inner, &id, |n| n.operations = list) {
        Some(g) => Json(json!({ "generation": g })).into_response(),
        None => problem(StatusCode::NOT_FOUND, "not_found"),
    }
}

#[derive(Deserialize)]
struct ServiceCertRequest {
    identity: String,
    instance_id: String,
    #[serde(default)]
    ttl_seconds: Option<i64>,
}

/// Test helper: a key and a service certificate for any identity.
async fn admin_service_certificate(State(inner): State<AppState>, Json(req): Json<ServiceCertRequest>) -> Response {
    let ca = inner.read(|d| pki::Ca { cert_pem: d.ca_cert_pem.clone(), key_pem: d.ca_key_pem.clone() });
    let ttl = time::Duration::seconds(req.ttl_seconds.unwrap_or(3600).clamp(60, 30 * 86400));
    match ca.service_keypair(&req.identity, &req.instance_id, ttl) {
        Ok((cert_pem, key_pem)) => {
            Json(json!({ "certificate_pem": cert_pem, "key_pem": key_pem, "ca_pem": ca.cert_pem })).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot mint a service certificate");
            problem(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed")
        }
    }
}

async fn admin_router_routes(
    State(inner): State<AppState>,
    Json(mut routes): Json<serde_json::Map<String, Value>>,
) -> Response {
    let mut generation = 0;
    inner.routes.send_modify(|current| {
        generation = current["generation"].as_u64().unwrap_or(0) + 1;
        routes.insert("generation".into(), json!(generation));
        *current = Value::Object(routes);
    });
    Json(json!({ "generation": generation })).into_response()
}

async fn admin_revoke(State(inner): State<AppState>, Path(id): Path<String>) -> Response {
    if revoke(&inner, &id) {
        Json(json!({ "revoked": id })).into_response()
    } else {
        problem(StatusCode::NOT_FOUND, "not_found")
    }
}

fn create_token(inner: &Inner, req: &TokenRequest) -> String {
    let id = data_encoding::BASE32_NOPAD.encode(&random_bytes::<16>()).to_ascii_lowercase();
    let secret = base62(43);
    let ttl = req.ttl_seconds.unwrap_or(900);
    let token = Token {
        id: id.clone(),
        secret_sha256: sha256_hex(&secret),
        pool: req.pool.clone().unwrap_or_else(|| "compute".into()),
        expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(ttl),
        used: false,
    };
    inner.with(|d| d.tokens.push(token));
    format!("oxj_{id}_{secret}")
}

fn set_list(inner: &Inner, id: &str, f: impl FnOnce(&mut Node)) -> Option<u64> {
    let generation = inner.with(|d| {
        let n = d.nodes.iter_mut().find(|n| n.id == id)?;
        f(n);
        n.generation += 1;
        Some(n.generation)
    })?;
    inner.notify(&[id.to_owned()]);
    Some(generation)
}

fn revoke(inner: &Inner, id: &str) -> bool {
    let others = inner.with(|d| {
        let n = d.nodes.iter_mut().find(|n| n.id == id)?;
        n.status = "removed".into();
        n.generation += 1;
        let others: Vec<String> = d.nodes.iter().filter(|n| n.id != id).map(|n| n.id.clone()).collect();
        inner.bump(d, &others);
        Some(others)
    });
    match others {
        Some(mut ids) => {
            tracing::info!(node = id, "node revoked");
            ids.push(id.to_owned());
            inner.notify(&ids);
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Servers

/// A running fake control plane. Dropping it stops both listeners and
/// closes every open connection (like a crashed control plane).
pub struct Handle {
    pub agent_addr: SocketAddr,
    pub admin_addr: Option<SocketAddr>,
    pub ca_pin: String,
    pub ca_pem: String,
    inner: Arc<Inner>,
    tasks: JoinSet<()>,
}

impl Handle {
    pub fn server_url(&self) -> String {
        format!("https://localhost:{}", self.agent_addr.port())
    }

    pub fn create_token(&self, pool: &str, ttl_seconds: i64) -> String {
        create_token(&self.inner, &TokenRequest { pool: Some(pool.to_owned()), ttl_seconds: Some(ttl_seconds) })
    }

    pub fn nodes(&self) -> Vec<Node> {
        self.inner.read(|d| d.nodes.clone())
    }

    pub fn node(&self, id: &str) -> Option<Node> {
        self.inner.read(|d| d.nodes.iter().find(|n| n.id == id).cloned())
    }

    pub fn set_instances(&self, node_id: &str, instances: Vec<Value>) -> Option<u64> {
        set_list(&self.inner, node_id, |n| n.instances = instances)
    }

    pub fn set_operations(&self, node_id: &str, operations: Vec<Value>) -> Option<u64> {
        set_list(&self.inner, node_id, |n| n.operations = operations)
    }

    /// What was told of this operation is lost, as with a report that never arrives.
    pub fn forget_result(&self, node_id: &str, operation_id: &str) {
        self.inner.with(|d| {
            for node in d.nodes.iter_mut().filter(|node| node.id == node_id) {
                node.operation_results.remove(operation_id);
            }
        });
    }

    /// A client waits for the stream of this operation from now on. Its agent reaches another
    /// process of the control plane `elsewhere` times before the one that has the client.
    pub fn expect_stream(&self, operation_id: &str, elsewhere: usize) -> oneshot::Receiver<Stream> {
        let (joined, stream) = oneshot::channel();
        let mut streams = self.inner.streams.lock().unwrap_or_else(|p| p.into_inner());
        streams.insert(operation_id.to_owned(), Waiting { elsewhere, joined });
        stream
    }

    /// What the build of this deployment has left behind, once its agent has brought it.
    pub fn artifacts(&self, deployment_id: &str) -> Option<Vec<u8>> {
        self.inner.builds.lock().unwrap_or_else(|p| p.into_inner()).artifacts.get(deployment_id).cloned()
    }

    /// The next agents that bring something of a build get these answers (HTTP status codes), one after the other.
    pub fn refuse_artifacts(&self, answers: &[u16]) {
        let answers = answers.iter().filter_map(|code| StatusCode::from_u16(*code).ok());
        self.inner.builds.lock().unwrap_or_else(|p| p.into_inner()).refusals.extend(answers);
    }

    pub fn revoke(&self, node_id: &str) -> bool {
        revoke(&self.inner, node_id)
    }

    pub fn set_log_tails(&self, node_id: &str, tails: Vec<Value>) -> Option<u64> {
        set_list(&self.inner, node_id, |n| n.log_tails = tails)
    }

    /// What all sandboxes of the node may hold together. `None`: it is not said, and none starts.
    pub fn set_sandboxes_memory(&self, node_id: &str, bytes: Option<u64>) -> Option<u64> {
        set_list(&self.inner, node_id, |n| n.sandboxes_memory_bytes = bytes)
    }

    /// Chunk records: the agent's request plus `chunk_id`, `node_id`,
    /// `state` (`requested`, `uploaded`, `confirmed`) and `stored_bytes`.
    pub fn log_chunks(&self) -> Vec<Value> {
        logs::chunks(&self.inner.logs)
    }

    /// Decoded lines of the stored chunks of an instance.
    pub fn log_lines(&self, instance_id: &str) -> Result<Vec<Value>, String> {
        logs::lines(&self.inner.logs, instance_id)
    }

    /// Lines received on the live tail, with `request` and `received_ms`.
    pub fn log_tail_lines(&self) -> Vec<Value> {
        logs::tail_lines(&self.inner.logs)
    }

    /// `{ chunk_requests, refused, tail_requests, storage_available }`.
    pub fn log_stats(&self) -> Value {
        logs::stats(&self.inner.logs)
    }

    pub fn set_log_storage_available(&self, available: bool) {
        logs::set_storage_available(&self.inner.logs, available);
    }

    /// `false`: a control plane without log storage, which refuses every chunk (501).
    pub fn set_log_storage_configured(&self, configured: bool) {
        logs::set_storage_configured(&self.inner.logs, configured);
    }

    pub fn desired(&self, node_id: &str) -> Option<Value> {
        self.inner.read(|d| d.nodes.iter().find(|n| n.id == node_id).map(|n| desired_doc(d, n)))
    }

    pub async fn shutdown(mut self) {
        self.tasks.shutdown().await;
    }
}

fn load_or_create(options: &Options) -> Result<Persisted, String> {
    if let Some(path) = &options.state_path
        && let Ok(bytes) = std::fs::read(path)
    {
        return serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()));
    }
    let ca = pki::Ca::generate()?;
    Ok(Persisted { ca_cert_pem: ca.cert_pem, ca_key_pem: ca.key_pem, tokens: vec![], nodes: vec![], next_index: 0 })
}

fn agent_router(inner: Arc<Inner>) -> Router {
    Router::new()
        .route("/agent/v1/join", post(join))
        .route("/agent/v1/certificate", post(renew))
        .route("/agent/v1/desired", get(desired))
        .route("/agent/v1/report", post(report))
        .route("/agent/v1/instances/{id}/certificate", post(instance_certificate))
        .route("/agent/v1/logs/chunks", post(logs::chunk_request))
        .route("/agent/v1/router/routes", get(router_routes))
        .route("/agent/v1/router/report", post(router_report))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        // Streamed: its own handler bounds what it buffers.
        .route("/agent/v1/logs/tail", post(logs::tail))
        .route("/agent/v1/streams/{id}", get(stream))
        .route(
            "/agent/v1/builds/{id}/artifacts",
            put(artifacts).layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .with_state(inner)
}

fn admin_router(inner: Arc<Inner>) -> Router {
    Router::new()
        .route("/admin/ca", get(admin_ca))
        .route("/admin/tokens", post(admin_token))
        .route("/admin/nodes", get(admin_nodes))
        .route("/admin/nodes/{id}", get(admin_node))
        .route("/admin/nodes/{id}/instances", put(admin_instances))
        .route("/admin/nodes/{id}/operations", put(admin_operations))
        .route("/admin/nodes/{id}/revoke", post(admin_revoke))
        .route("/admin/service-certificates", post(admin_service_certificate))
        .route("/admin/nodes/{id}/log-tails", put(admin_log_tails))
        .route("/admin/router/routes", put(admin_router_routes))
        .route("/admin/logs/chunks", get(logs::admin_chunks))
        .route("/admin/logs/lines/{instance}", get(logs::admin_lines))
        .route("/admin/logs/tail", get(logs::admin_tail))
        .route("/admin/logs/storage", post(logs::admin_storage))
        .route(
            "/storage/logs/{id}",
            put(logs::storage_put).layer(axum::extract::DefaultBodyLimit::max(logs::UPLOAD_LIMIT)),
        )
        .with_state(inner)
}

#[allow(deprecated)]
fn tls_config(ca: &pki::Ca, hosts: &[String]) -> Result<rustls::ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (cert_pem, key_pem) = ca.server_cert(hosts)?;
    let mut chain = vec![CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| e.to_string())?];
    // The CA is part of the chain: joining agents verify it against the pin.
    chain.push(CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).map_err(|e| e.to_string())?);
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| e.to_string())?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[1].clone()).map_err(|e| e.to_string())?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| e.to_string())?;
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| e.to_string())
}

pub async fn start(options: Options) -> Result<Handle, String> {
    let data = load_or_create(&options)?;
    let ca = pki::Ca { cert_pem: data.ca_cert_pem.clone(), key_pem: data.ca_key_pem.clone() };
    let ca_pin = ca.pin()?;
    let tls = Arc::new(tls_config(&ca, &options.hosts)?);
    let inner = Arc::new(Inner {
        data: Mutex::new(data),
        wake: Mutex::new(HashMap::new()),
        options: options.clone(),
        logs: logs::LogState::default(),
        admin_addr: Mutex::new(None),
        routes: watch::channel(Value::Null).0,
        builds: Mutex::default(),
        streams: Mutex::default(),
    });
    inner.save();

    let listener = tokio::net::TcpListener::bind(options.agent_bind).await.map_err(|e| format!("agent bind: {e}"))?;
    let agent_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let mut tasks = JoinSet::new();
    let router = agent_router(inner.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    tasks.spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { continue };
                    // As the real one. Else a short answer waits for what the other kernel says late.
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let router = router.clone();
                    connections.spawn(async move {
                        let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await else {
                            return;
                        };
                        let certificate = stream.get_ref().1.peer_certificates().and_then(|c| c.first());
                        let peer = Peer(certificate.and_then(|c| pki::node_id_from_cert(c.as_ref())));
                        let db_router = DbRouter(certificate.is_some_and(|c| pki::db_router_from_cert(c).is_some()));
                        let service = TowerToHyperService::new(router.layer(Extension(peer)).layer(Extension(db_router)));
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .with_upgrades()
                            .await;
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });

    let mut admin_addr = None;
    if let Some(bind) = options.admin_bind {
        let listener = tokio::net::TcpListener::bind(bind).await.map_err(|e| format!("admin bind: {e}"))?;
        admin_addr = Some(listener.local_addr().map_err(|e| e.to_string())?);
        *inner.admin_addr.lock().unwrap_or_else(|p| p.into_inner()) = admin_addr;
        let router = admin_router(inner.clone());
        tasks.spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
    }
    Ok(Handle { agent_addr, admin_addr, ca_pin, ca_pem: ca.cert_pem, inner, tasks })
}
