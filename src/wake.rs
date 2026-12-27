//! Wake API: `POST https://<overlay_address>:8491/node/v1/instances/{id}/wake`
//! (`database.md` and `compute.md` "Sleep and wake", `fleet-protocol.md`
//! "Wake API").
//!
//! * TLS 1.3; the node certificate is the server certificate; the client
//!   must present a certificate from the fleet CA whose SAN URI is
//!   `urn:oxarium:service:<identity>:<instance id>`. A `db-router`
//!   certificate may wake `postgres` instances only, an `http-router`
//!   certificate `container` (app) instances only; everything else gets
//!   `403 forbidden`.
//! * Concurrent wakes of one instance coalesce: they all wait on the same
//!   instance view while the instance task starts it once.
//! * `200 {address, port, woke, duration_ms}` once the instance is ready (a
//!   database accepts connections; an app passed its health check once, or
//!   its port accepts when it has no HTTP check), `404 instance_not_found`,
//!   `409 instance_not_wakeable`, `503 wake_timeout` (15 s for a database,
//!   10 s for an app).
//!
//! `GET https://<overlay_address>:8491/node/v1/instances/{id}` tells the
//! database router which address an app instance has (`apps.md` "Database
//! router"): it knows an app's connections by it. `200 {address}` from before
//! the instance starts until nothing of it runs any more, `404
//! instance_not_found` after that, `503 not_ready` while the agent does not
//! know its instances yet.
//!
//! The listener is bound on the overlay address only; nftables admits the
//! port only from the overlay range on the WireGuard interface.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioTimer;
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::in_turn::in_turn;
use crate::validate::{ServiceIdentity, parse_uuid};
use crate::{app, postgres};

pub const WAKE_PORT: u16 = 8491;
const POSTGRES_WAKE_TIMEOUT: Duration = Duration::from_secs(15);
const APP_WAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 512;
const SERVICE_SAN_PREFIX: &str = "urn:oxarium:service:";

/// An instance the wake API can wake.
#[derive(Clone)]
pub enum Target {
    Postgres(postgres::WakeHandle),
    App(app::WakeHandle),
}

/// Instances on this node by id (written by the reconciler, read by the
/// wake API).
#[derive(Clone, Default)]
pub struct Registry {
    inner: Arc<RwLock<HashMap<String, Target>>>,
    /// The addresses of the app instances by id; `None` until the first pass.
    app_addresses: Arc<RwLock<Option<HashMap<String, Ipv4Addr>>>>,
    /// Called on every wake of an instance that is not ready: the runtime
    /// starts what it stopped while nothing changed.
    prewarm: Arc<RwLock<Option<Prewarm>>>,
}

type Prewarm = Arc<dyn Fn() + Send + Sync>;

impl Registry {
    pub fn insert(&self, id: String, target: Target) {
        self.inner.write().unwrap_or_else(|p| p.into_inner()).insert(id, target);
    }

    pub fn remove(&self, id: &str) {
        self.inner.write().unwrap_or_else(|p| p.into_inner()).remove(id);
    }

    pub fn get(&self, id: &str) -> Option<Target> {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).get(id).cloned()
    }

    pub fn len(&self) -> usize {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every app instance that has an address, also one that is starting or on its way out.
    pub fn set_app_addresses(&self, addresses: HashMap<String, Ipv4Addr>) {
        *self.app_addresses.write().unwrap_or_else(|p| p.into_inner()) = Some(addresses);
    }

    /// Nothing of the instance runs any more. Told before its address begins to rest: the database
    /// router counts on that rest from the last time it heard the address.
    pub fn remove_app_address(&self, id: &str) {
        if let Some(known) = &mut *self.app_addresses.write().unwrap_or_else(|p| p.into_inner()) {
            known.remove(id);
        }
    }

    pub fn set_prewarm(&self, prewarm: Prewarm) {
        *self.prewarm.write().unwrap_or_else(|p| p.into_inner()) = Some(prewarm);
    }

    pub(crate) fn prewarm(&self) {
        let prewarm = self.prewarm.read().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(prewarm) = prewarm {
            prewarm();
        }
    }
}

/// The service identity of the verified client chain's leaf, if it is a
/// service certificate.
fn caller(certs: Option<&[rustls_pki_types::CertificateDer<'static>]>) -> Option<ServiceIdentity> {
    let info = crate::identity::cert_info(certs?.first()?).ok()?;
    info.san_uris.iter().find_map(|uri| identity_of(uri))
}

/// `urn:oxarium:service:<identity>:<uuid>` → the identity.
fn identity_of(uri: &str) -> Option<ServiceIdentity> {
    let (identity, id) = uri.strip_prefix(SERVICE_SAN_PREFIX)?.split_once(':')?;
    parse_uuid(id).is_ok_and(|parsed| parsed == id).then(|| ServiceIdentity::parse(identity)).flatten()
}

/// Whether a certificate with `identity` may wake `target`.
fn may_wake(identity: ServiceIdentity, target: &Target) -> bool {
    matches!(
        (identity, target),
        (ServiceIdentity::DbRouter, Target::Postgres(_)) | (ServiceIdentity::HttpRouter, Target::App(_))
    )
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

/// What the wake API reads from an instance view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Snapshot {
    ready: bool,
    wakeable: bool,
    address: Option<Ipv4Addr>,
    port: Option<u16>,
}

fn postgres_snapshot(v: &postgres::PgView) -> Snapshot {
    Snapshot {
        ready: v.phase == postgres::Phase::Running,
        wakeable: v.phase.wakeable(),
        address: v.address,
        port: Some(5432),
    }
}

fn app_snapshot(v: &app::AppView) -> Snapshot {
    Snapshot { ready: v.phase == app::Phase::Running, wakeable: v.phase.wakeable(), address: v.address, port: v.port }
}

/// Wakes the instance (if needed) and waits until it is ready.
pub async fn wake(registry: &Registry, id: &str) -> Response<Full<Bytes>> {
    match registry.get(id) {
        Some(Target::Postgres(h)) => {
            wake_on(id, h.view, &h.wake, POSTGRES_WAKE_TIMEOUT, postgres_snapshot, || registry.prewarm()).await
        }
        Some(Target::App(h)) => {
            wake_on(id, h.view, &h.wake, APP_WAKE_TIMEOUT, app_snapshot, || registry.prewarm()).await
        }
        None => problem(StatusCode::NOT_FOUND, "instance_not_found"),
    }
}

async fn wake_on<V>(
    id: &str,
    mut view: watch::Receiver<V>,
    notify: &Notify,
    timeout: Duration,
    read: fn(&V) -> Snapshot,
    prewarm: impl FnOnce(),
) -> Response<Full<Bytes>> {
    let began = Instant::now();
    let initial = read(&view.borrow_and_update());
    if !initial.wakeable {
        return problem(StatusCode::CONFLICT, "instance_not_wakeable");
    }
    if !initial.ready {
        // In parallel with the instance's own start, not after it.
        prewarm();
    }
    // Also a "touch" for a running instance: it is about to get a client.
    notify.notify_one();
    let outcome = tokio::time::timeout(
        timeout,
        view.wait_for(|v| {
            let s = read(v);
            s.ready || !s.wakeable
        }),
    )
    .await
    .map(|result| result.map(|v| read(&v)));
    match outcome {
        Ok(Ok(s)) if s.ready => {
            let duration_ms = began.elapsed().as_millis() as u64;
            let woke = !initial.ready;
            if woke {
                tracing::info!(instance = id, duration_ms, "woke instance");
            }
            json(
                StatusCode::OK,
                serde_json::json!({
                    "address": s.address.map(|a| a.to_string()),
                    "port": s.port,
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

/// The address of an app instance.
fn address(registry: &Registry, id: &str) -> Response<Full<Bytes>> {
    match &*registry.app_addresses.read().unwrap_or_else(|p| p.into_inner()) {
        None => problem(StatusCode::SERVICE_UNAVAILABLE, "not_ready"),
        Some(known) => match known.get(id) {
            Some(address) => json(StatusCode::OK, serde_json::json!({ "address": address.to_string() })),
            None => problem(StatusCode::NOT_FOUND, "instance_not_found"),
        },
    }
}

/// Answers one request of a client with `identity`.
async fn respond(
    method: &Method,
    path: &str,
    registry: &Registry,
    identity: Option<ServiceIdentity>,
) -> Response<Full<Bytes>> {
    // Only routers talk to this API at all.
    let Some(identity) = identity else { return problem(StatusCode::FORBIDDEN, "forbidden") };
    let Some(rest) = path.strip_prefix("/node/v1/instances/") else {
        return problem(StatusCode::NOT_FOUND, "not_found");
    };
    let (id, wakes) = match rest.split_once('/') {
        Some((id, "wake")) => (id, true),
        None => (rest, false),
        Some(_) => return problem(StatusCode::NOT_FOUND, "not_found"),
    };
    if method != if wakes { Method::POST } else { Method::GET } {
        return problem(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    }
    let Ok(id) = parse_uuid(id) else { return problem(StatusCode::NOT_FOUND, "instance_not_found") };
    if !wakes {
        return match identity {
            ServiceIdentity::DbRouter => address(registry, &id),
            _ => problem(StatusCode::FORBIDDEN, "forbidden"),
        };
    }
    match registry.get(&id) {
        // A router of the other kind learns nothing but "not yours".
        Some(target) if !may_wake(identity, &target) => problem(StatusCode::FORBIDDEN, "forbidden"),
        Some(_) => wake(registry, &id).await,
        None => problem(StatusCode::NOT_FOUND, "instance_not_found"),
    }
}

async fn handle(
    request: Request<Incoming>,
    registry: Registry,
    identity: Option<ServiceIdentity>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(respond(request.method(), request.uri().path(), &registry, identity).await)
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
            let identity = caller(tls.get_ref().1.peer_certificates());
            let (io, service) = in_turn(tls, service_fn(move |req| handle(req, registry.clone(), identity)));
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(16 * 1024)
                .serve_connection(io, service)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::{Notify, watch};

    use super::*;
    use crate::app::AppView;
    use crate::postgres::{PgView, Phase};

    const ID: &str = "0193aaaa-bbbb-7ccc-8ddd-000000000001";
    const APP: &str = "0193aaaa-bbbb-7ccc-8ddd-0000000000a1";

    fn registry_with(phase: Phase) -> (Registry, watch::Sender<PgView>, Arc<Notify>) {
        let registry = Registry::default();
        let (tx, rx) = watch::channel(PgView {
            phase,
            address: Some(std::net::Ipv4Addr::new(10, 96, 7, 12)),
            ..Default::default()
        });
        let wake = Arc::new(Notify::new());
        registry.insert(ID.into(), Target::Postgres(postgres::WakeHandle { view: rx, wake: wake.clone() }));
        (registry, tx, wake)
    }

    fn add_app(registry: &Registry, phase: app::Phase) -> (watch::Sender<AppView>, Arc<Notify>) {
        let (tx, rx) = watch::channel(AppView {
            phase,
            address: Some(std::net::Ipv4Addr::new(10, 96, 7, 20)),
            port: Some(8080),
            ..Default::default()
        });
        let wake = Arc::new(Notify::new());
        let handle = app::WakeHandle {
            view: rx,
            wake: wake.clone(),
            uses: Default::default(),
            volume_locks: Default::default(),
        };
        registry.insert(APP.into(), Target::App(handle));
        (tx, wake)
    }

    async fn body(r: Response<Full<Bytes>>) -> (StatusCode, serde_json::Value) {
        use http_body_util::BodyExt;
        let status = r.status();
        let bytes = r.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn wake_answers() {
        let id = ID;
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
    async fn a_wake_of_a_sleeping_instance_prewarms_the_runtime_first() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (registry, tx, notify) = registry_with(Phase::Sleeping);
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let seen_before_start = Arc::new(AtomicUsize::new(usize::MAX));
        registry.set_prewarm(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }));
        let waker = tokio::spawn({
            let r = registry.clone();
            async move { body(wake(&r, ID).await).await }
        });
        // The instance's task is told to start; the runtime was asked already.
        notify.notified().await;
        seen_before_start.store(calls.load(Ordering::SeqCst), Ordering::SeqCst);
        tx.send_modify(|v| v.phase = Phase::Running);
        let (status, _) = waker.await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(seen_before_start.load(Ordering::SeqCst), 1);
        // A running instance does not touch the runtime.
        let (status, _) = body(wake(&registry, ID).await).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn wake_times_out() {
        let (registry, _tx, _) = registry_with(Phase::Sleeping);
        let began = Instant::now();
        let (status, v) = body(wake(&registry, ID).await).await;
        assert_eq!((status, v["code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("wake_timeout")));
        assert_eq!(began.elapsed().as_secs(), 15);
        // An app has 10 seconds.
        let (_tx, _) = add_app(&registry, app::Phase::Sleeping);
        let began = Instant::now();
        let (status, v) = body(wake(&registry, APP).await).await;
        assert_eq!((status, v["code"].as_str()), (StatusCode::SERVICE_UNAVAILABLE, Some("wake_timeout")));
        assert_eq!(began.elapsed().as_secs(), 10);
    }

    #[tokio::test]
    async fn an_app_wakes_when_it_is_ready() {
        let registry = Registry::default();
        let (tx, notify) = add_app(&registry, app::Phase::Sleeping);
        let waiters: Vec<_> = (0..3)
            .map(|_| {
                let r = registry.clone();
                tokio::spawn(async move { body(wake(&r, APP).await).await })
            })
            .collect();
        notify.notified().await;
        // `starting` is not ready: the health check has not passed yet.
        tx.send_modify(|v| v.phase = app::Phase::Starting);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(waiters.iter().all(|w| !w.is_finished()));
        tx.send_modify(|v| v.phase = app::Phase::Running);
        for w in waiters {
            let (status, v) = w.await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                (v["woke"].as_bool(), v["address"].as_str(), v["port"].as_u64()),
                (Some(true), Some("10.96.7.20"), Some(8080))
            );
        }
        // Running: answered at once, and the instance is told a client is coming.
        let (status, v) = body(wake(&registry, APP).await).await;
        assert_eq!((status, v["woke"].as_bool()), (StatusCode::OK, Some(false)));
        notify.notified().await;
        // A crash while it wakes, a cron instance, a stopped one: not wakeable.
        for phase in [app::Phase::Failed, app::Phase::Armed, app::Phase::Stopped, app::Phase::Stopping] {
            tx.send_modify(|v| v.phase = phase);
            let (status, v) = body(wake(&registry, APP).await).await;
            assert_eq!(
                (status, v["code"].as_str()),
                (StatusCode::CONFLICT, Some("instance_not_wakeable")),
                "{phase:?}"
            );
        }
        tx.send_modify(|v| v.phase = app::Phase::Sleeping);
        let waiter = tokio::spawn({
            let r = registry.clone();
            async move { body(wake(&r, APP).await).await }
        });
        notify.notified().await;
        tx.send_modify(|v| v.phase = app::Phase::Failed);
        let (status, _) = waiter.await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(status, StatusCode::CONFLICT);
    }

    #[test]
    fn identities_from_certificate_uris() {
        assert_eq!(identity_of(&format!("urn:oxarium:service:db-router:{ID}")), Some(ServiceIdentity::DbRouter));
        assert_eq!(identity_of(&format!("urn:oxarium:service:http-router:{ID}")), Some(ServiceIdentity::HttpRouter));
        for other in [
            format!("urn:oxarium:service:registry:{ID}"),
            format!("urn:oxarium:node:{ID}"),
            format!("urn:oxarium:service:http-router:{}", ID.to_uppercase()),
            "urn:oxarium:service:http-router:".to_owned(),
            "urn:oxarium:service:http-router".to_owned(),
            format!("urn:oxarium:service:http-router:{ID}:x"),
        ] {
            assert_eq!(identity_of(&other), None, "{other}");
        }
    }

    #[tokio::test]
    async fn each_router_wakes_only_its_kind() {
        let (registry, _pg, _) = registry_with(Phase::Running);
        let (_app, _) = add_app(&registry, app::Phase::Running);
        let post = Method::POST;
        let path = |id: &str| format!("/node/v1/instances/{id}/wake");
        let ask = |identity: Option<ServiceIdentity>, id: &'static str| {
            let registry = registry.clone();
            let path = path(id);
            async move { body(respond(&Method::POST, &path, &registry, identity).await).await.0 }
        };
        let (db, http) = (Some(ServiceIdentity::DbRouter), Some(ServiceIdentity::HttpRouter));
        assert_eq!(ask(db, ID).await, StatusCode::OK);
        assert_eq!(ask(http, APP).await, StatusCode::OK);
        assert_eq!(ask(db, APP).await, StatusCode::FORBIDDEN, "a db-router never wakes a container");
        assert_eq!(ask(http, ID).await, StatusCode::FORBIDDEN, "an http-router never wakes a database");
        // No service certificate: forbidden whatever is asked.
        assert_eq!(ask(None, ID).await, StatusCode::FORBIDDEN);
        assert_eq!(ask(None, APP).await, StatusCode::FORBIDDEN);
        assert_eq!(ask(None, "0193aaaa-bbbb-7ccc-8ddd-000000000009").await, StatusCode::FORBIDDEN);
        assert_eq!(ask(http, "0193aaaa-bbbb-7ccc-8ddd-000000000009").await, StatusCode::NOT_FOUND);
        let (status, v) = body(respond(&post, "/node/v1/instances/nope/wake", &registry, http).await).await;
        assert_eq!((status, v["code"].as_str()), (StatusCode::NOT_FOUND, Some("instance_not_found")));
        let (status, _) = body(respond(&Method::GET, &path(APP), &registry, http).await).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        for other in ["/node/v1/other", &format!("{}/x", path(APP)), &format!("/node/v1/instances/{APP}/start")] {
            let (status, v) = body(respond(&post, other, &registry, http).await).await;
            assert_eq!((status, v["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")), "{other}");
        }
    }

    #[tokio::test]
    async fn only_the_database_router_is_told_an_apps_address() {
        let (registry, _pg, _) = registry_with(Phase::Running);
        let ask = |identity: ServiceIdentity, method: Method, id: &'static str| {
            let registry = registry.clone();
            let path = format!("/node/v1/instances/{id}");
            async move {
                let (status, v) = body(respond(&method, &path, &registry, Some(identity)).await).await;
                (status.as_u16(), v["address"].as_str().or(v["code"].as_str()).unwrap_or_default().to_owned())
            }
        };
        let (db, http) = (ServiceIdentity::DbRouter, ServiceIdentity::HttpRouter);
        let answer = |status: u16, text: &str| (status, text.to_owned());
        // An agent that has just started says that it does not know, not that there is none.
        registry.remove_app_address(APP);
        assert_eq!(ask(db, Method::GET, APP).await, answer(503, "not_ready"));

        // Without a view: the instance need not run, nor be one that can be woken.
        registry.set_app_addresses(HashMap::from([(APP.to_owned(), Ipv4Addr::new(10, 96, 7, 31))]));
        assert_eq!(ask(db, Method::GET, APP).await, answer(200, "10.96.7.31"));
        assert_eq!(ask(db, Method::GET, ID).await, answer(404, "instance_not_found"), "a database is no app");
        assert_eq!(ask(db, Method::GET, "nope").await, answer(404, "instance_not_found"));
        assert_eq!(ask(db, Method::POST, APP).await, answer(405, "method_not_allowed"));
        assert_eq!(ask(http, Method::GET, APP).await, answer(403, "forbidden"));

        registry.remove_app_address(APP);
        assert_eq!(ask(db, Method::GET, APP).await, answer(404, "instance_not_found"));
    }
}
