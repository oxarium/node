//! Wake API: `POST https://<overlay_address>:8491/node/v1/instances/{id}/wake`
//! (`database.md` "Sleep and wake").
//!
//! * TLS 1.3; the node certificate is the server certificate; the client
//!   must present a certificate from the fleet CA whose SAN URI is
//!   `urn:oxarium:service:db-router:<instance id>`. Any other client
//!   certificate gets `403 forbidden` on every request.
//! * Concurrent wakes of one instance coalesce: they all wait on the same
//!   instance view while the instance task starts Postgres once.
//! * `200 {address, port, woke, duration_ms}`, `404 instance_not_found`,
//!   `409 instance_not_wakeable`, `503 wake_timeout` (15 s).
//!
//! The listener is bound on the overlay address only; nftables admits the
//! port only from the overlay range on the WireGuard interface.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use super::{Phase, Registry};
use crate::validate::parse_uuid;

pub const WAKE_PORT: u16 = 8491;
const WAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 512;
const ROUTER_SAN_PREFIX: &str = "urn:oxarium:service:db-router:";

/// Whether the verified client chain's leaf is a `db-router` service
/// certificate.
fn is_router(certs: Option<&[rustls_pki_types::CertificateDer<'static>]>) -> bool {
    let Some(leaf) = certs.and_then(|c| c.first()) else { return false };
    match crate::identity::cert_info(leaf) {
        Ok(info) => info
            .san_uris
            .iter()
            .any(|u| u.strip_prefix(ROUTER_SAN_PREFIX).is_some_and(|id| parse_uuid(id).is_ok_and(|p| p == id))),
        Err(_) => false,
    }
}

fn json(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    let content_type = if status.is_success() { "application/json" } else { "application/problem+json" };
    if let Ok(v) = http::HeaderValue::from_str(content_type) {
        response.headers_mut().insert(http::header::CONTENT_TYPE, v);
    }
    response
}

fn problem(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    json(status, serde_json::json!({ "type": "about:blank", "title": code, "status": status.as_u16(), "code": code }))
}

/// Wakes the instance (if needed) and waits until it accepts connections.
pub async fn wake(registry: &Registry, id: &str) -> Response<Full<Bytes>> {
    let began = Instant::now();
    let Some(handle) = registry.get(id) else { return problem(StatusCode::NOT_FOUND, "instance_not_found") };
    let mut view = handle.view.clone();
    let initial = view.borrow_and_update().phase;
    if !initial.wakeable() {
        return problem(StatusCode::CONFLICT, "instance_not_wakeable");
    }
    // Also a "touch" for a running instance: it is about to get a client.
    handle.wake.notify_one();
    let outcome =
        tokio::time::timeout(WAKE_TIMEOUT, view.wait_for(|v| v.phase == Phase::Running || !v.phase.wakeable())).await;
    match outcome {
        Ok(Ok(v)) if v.phase == Phase::Running => {
            let duration_ms = began.elapsed().as_millis() as u64;
            let woke = initial != Phase::Running;
            if woke {
                tracing::info!(instance = id, duration_ms, "woke postgres");
            }
            json(
                StatusCode::OK,
                serde_json::json!({
                    "address": v.address.map(|a| a.to_string()),
                    "port": 5432,
                    "woke": woke,
                    "duration_ms": duration_ms,
                }),
            )
        }
        Ok(Ok(_)) => problem(StatusCode::CONFLICT, "instance_not_wakeable"),
        Ok(Err(_)) => problem(StatusCode::NOT_FOUND, "instance_not_found"),
        Err(_) => {
            tracing::warn!(instance = id, "wake timed out");
            problem(StatusCode::SERVICE_UNAVAILABLE, "wake_timeout")
        }
    }
}

async fn handle(
    request: Request<Incoming>,
    registry: Registry,
    router: bool,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if !router {
        return Ok(problem(StatusCode::FORBIDDEN, "forbidden"));
    }
    let path = request.uri().path();
    let id = path.strip_prefix("/node/v1/instances/").and_then(|rest| rest.strip_suffix("/wake"));
    let Some(id) = id else { return Ok(problem(StatusCode::NOT_FOUND, "not_found")) };
    if request.method() != Method::POST {
        return Ok(problem(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"));
    }
    match parse_uuid(id) {
        Ok(id) => Ok(wake(&registry, &id).await),
        Err(_) => Ok(problem(StatusCode::NOT_FOUND, "instance_not_found")),
    }
}

/// Serves the wake API on `addr` until the task is aborted. Binding is
/// retried: the overlay address appears once the mesh is configured.
pub async fn serve(addr: SocketAddr, tls: Arc<rustls::ServerConfig>, registry: Registry) {
    let mut warned = false;
    let listener = loop {
        match TcpListener::bind(addr).await {
            Ok(l) => break l,
            Err(e) => {
                if !warned {
                    tracing::info!(%addr, error = %e, "wake API waiting for the overlay address");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };
    tracing::info!(%addr, "wake API listening");
    let acceptor = TlsAcceptor::from(tls);
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "wake API accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let registry = registry.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else { return };
            let router = is_router(tls.get_ref().1.peer_certificates());
            let service = service_fn(move |req| handle(req, registry.clone(), router));
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(16 * 1024)
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::{Notify, watch};

    use super::*;
    use crate::postgres::{PgView, WakeHandle};

    fn registry_with(phase: Phase) -> (Registry, watch::Sender<PgView>, Arc<Notify>) {
        let registry = Registry::default();
        let (tx, rx) = watch::channel(PgView {
            phase,
            address: Some(std::net::Ipv4Addr::new(10, 96, 7, 12)),
            ..Default::default()
        });
        let wake = Arc::new(Notify::new());
        registry.insert("0193aaaa-bbbb-7ccc-8ddd-000000000001".into(), WakeHandle { view: rx, wake: wake.clone() });
        (registry, tx, wake)
    }

    async fn body(r: Response<Full<Bytes>>) -> (StatusCode, serde_json::Value) {
        use http_body_util::BodyExt;
        let status = r.status();
        let bytes = r.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn wake_answers() {
        let id = "0193aaaa-bbbb-7ccc-8ddd-000000000001";
        let (registry, _tx, _) = registry_with(Phase::Running);
        let (status, v) = body(wake(&registry, id).await).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["woke"], false);
        assert_eq!(v["address"], "10.96.7.12");
        assert_eq!(v["port"], 5432);

        let (status, v) = body(wake(&registry, "0193aaaa-bbbb-7ccc-8ddd-000000000009").await).await;
        assert_eq!((status, v["code"].as_str()), (StatusCode::NOT_FOUND, Some("instance_not_found")));

        let (registry, _tx, _) = registry_with(Phase::Restoring);
        let (status, _) = body(wake(&registry, id).await).await;
        assert_eq!(status, StatusCode::CONFLICT);

        // Sleeping: coalesced waiters all see the one start.
        let (registry, tx, notify) = registry_with(Phase::Sleeping);
        let a = tokio::spawn({
            let r = registry.clone();
            async move { body(wake(&r, id).await).await }
        });
        let b = tokio::spawn({
            let r = registry.clone();
            async move { body(wake(&r, id).await).await }
        });
        notify.notified().await;
        tx.send_modify(|v| v.phase = Phase::Starting);
        tx.send_modify(|v| v.phase = Phase::Running);
        for h in [a, b] {
            let (status, v) = h.await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(status, StatusCode::OK);
            assert_eq!(v["woke"], true);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn wake_times_out() {
        let (registry, _tx, _) = registry_with(Phase::Sleeping);
        let (status, v) = body(wake(&registry, "0193aaaa-bbbb-7ccc-8ddd-000000000001").await).await;
        assert_eq!((status, v["code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("wake_timeout")));
    }
}
