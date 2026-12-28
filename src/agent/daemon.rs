//! `oxarium-node run`: the long-running agent.
//!
//! Tasks (one current-thread tokio runtime):
//! * **poller**: long-polls `GET /agent/v1/desired` (first with `since=0`
//!   after every start), validates the document, caches it on disk and
//!   hands it to the reconciler;
//! * **reconciler**: converges the node (see [`crate::reconciler`]); it
//!   keeps working from the cached state while the control plane is down;
//! * **reporter**: `POST /agent/v1/report` every `report_interval_seconds`
//!   and, debounced to one per second, whenever the status changes;
//! * **renewer**: renews the node certificate at 2/3 of its lifetime, or
//!   when the control plane answers `401`;
//! * **status writer**: keeps `status.json` current for `oxarium-node status`;
//! * **wake API**: `POST https://<overlay>:8491/node/v1/instances/{id}/wake`
//!   for the DB router ([`crate::wake`]);
//! * **volume usage**: measures volumes every minute.
//!
//! `403 node_revoked` from any call fences the node: every managed
//! instance is stopped and removed, the mesh is torn down, credentials and
//! cached state are wiped and the process exits with code 3. SIGTERM and
//! SIGINT stop only the agent; workloads keep running.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use futures_util::future::BoxFuture;
use time::OffsetDateTime;
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::AgentError;
use super::kept::Kept;
use super::status::{self, LocalStatus};
use crate::app::build::ArtifactSink;
use crate::app::still::let_go_on;
use crate::backoff::Backoff;
use crate::config::Config;
use crate::config::StorageKind;
use crate::exec::Exec;
use crate::exec::table::{Fresh, Table};
use crate::identity::{self, NodeKey, WireguardKey};
use crate::logs::chunk::ChunkStore;
use crate::logs::{LogSettings, LogSink};
use crate::metrics::UsageSampler;
use crate::network::NetworkDriver;
use crate::network::host::HostNetwork;
use crate::protocol::client::LONG_POLL_WAIT_S;
use crate::protocol::types::{
    CannotSandbox, Capacity, InstanceReport, InstanceState, Report, ServiceCertificateResponse, WireguardReport,
};
use crate::protocol::{ApiError, ControlPlane, ServerUrl};
use crate::reconciler::identity::CertificateIssuer;
use crate::reconciler::{self, NodeStatus, Reconciler, ReportAcks, Services, Settings};
use crate::runtime::containerd::{Containerd, ContainerdConfig, Tmp};
use crate::runtime::idle::{Idle, Systemd, Unit as _};
use crate::runtime::{Processes, RuntimeDriver};
use crate::sandbox::door::Doors;
use crate::state::{NodeRecord, StateDir};
use crate::storage::{AnyStorage, UsageMonitor, dir::DirStorage, zfs};
use crate::tls::NodeCertResolver;
use crate::validate::{self, DesiredState, Sandbox};
use crate::wake::Registry;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const REPORT_DEBOUNCE: Duration = Duration::from_secs(1);
/// Somebody waits for the end of a command, or for the memory that a sandbox had. Those that end within this time are told
/// together, and the control plane takes ten reports a second.
const END_DEBOUNCE: Duration = Duration::from_millis(100);
const DEFAULT_REPORT_INTERVAL: Duration = Duration::from_secs(10);
const VOLUME_USAGE_INTERVAL: Duration = Duration::from_secs(60);
/// Chunk ids in one report.
const MAX_CONFIRMED_CHUNKS: usize = 256;

/// How the daemon ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    /// SIGTERM / SIGINT (workloads untouched).
    Shutdown,
    /// `node_revoked`: instances removed, credentials wiped.
    Fenced,
}

#[derive(Default)]
struct Connection {
    connected: bool,
    last_report_at: Option<OffsetDateTime>,
    last_error: Option<String>,
    desired_generation: u64,
    peers_up: u32,
    certificate_not_after: Option<OffsetDateTime>,
}

/// State shared by the daemon's tasks.
struct Shared {
    client: RwLock<Arc<ControlPlane>>,
    renew_now: Notify,
    fence: Notify,
    connection: Mutex<Connection>,
    changed: Notify,
}

impl Shared {
    fn client(&self) -> Arc<ControlPlane> {
        match self.client.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn set_client(&self, client: ControlPlane) {
        match self.client.write() {
            Ok(mut guard) => *guard = Arc::new(client),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(client),
        }
    }

    fn update(&self, f: impl FnOnce(&mut Connection)) {
        match self.connection.lock() {
            Ok(mut c) => f(&mut c),
            Err(poisoned) => f(&mut poisoned.into_inner()),
        }
        self.changed.notify_one();
    }

    /// Common handling of control-plane errors. Returns `true` when the
    /// node must fence itself.
    fn api_error(&self, what: &str, e: &ApiError) -> bool {
        if e.is_revoked() {
            self.fence.notify_one();
            return true;
        }
        if e.needs_renewal() {
            self.renew_now.notify_one();
        }
        tracing::warn!(call = what, error = %e, "control plane call failed; retrying with backoff");
        let message = format!("{what}: {e}");
        self.update(|c| {
            c.connected = false;
            c.last_error = Some(message);
        });
        false
    }
}

/// The log tasks' way to the control plane.
struct LogUpstream(Arc<Shared>);

impl crate::logs::Upstream for LogUpstream {
    fn client(&self) -> Arc<ControlPlane> {
        self.0.client()
    }

    fn error(&self, call: &str, error: &ApiError) {
        self.0.api_error(call, error);
    }
}

/// Issues service certificates through the control plane client.
struct ControlPlaneIssuer(Arc<Shared>);

impl CertificateIssuer for ControlPlaneIssuer {
    fn issue<'a>(
        &'a self,
        instance_id: &'a str,
        csr_pem: String,
    ) -> Pin<Box<dyn Future<Output = Result<ServiceCertificateResponse, String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.0.client();
            client.instance_certificate(instance_id, csr_pem).await.map_err(|e| {
                self.0.api_error("instance certificate", &e);
                e.to_string()
            })
        })
    }
}

/// Brings what builds leave behind to the control plane.
struct ControlPlaneArtifacts(Arc<Shared>);

impl ArtifactSink for ControlPlaneArtifacts {
    fn put<'a>(&'a self, deployment_id: &'a str, archive: Vec<u8>) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let sent = self.0.client().build_artifacts(deployment_id, archive.into()).await;
            // A plain no is about this build, and nothing is wrong with the connection.
            if let Err(e) = &sent
                && (e.may_change() || e.needs_renewal() || e.is_revoked())
            {
                self.0.api_error("a build's artifacts", e);
            }
            sent
        })
    }
}

fn reconciler_settings(config: &Config, node: &NodeRecord) -> Settings {
    Settings {
        run_dir: config.run_dir.clone(),
        log_dir: config.log_dir.clone(),
        stop_timeout: config.stop_timeout,
        pids_limit: config.pids_limit,
        instance_dns: config.instance_dns.clone(),
        max_log_bytes: config.max_log_bytes,
        build_dir: config.build_dir.clone(),
        disk_path: config.disk_path.clone(),
        prefetch_disk_max: f64::from(config.prefetch_disk_percent) / 100.0,
        full_disk: f64::from(config.full_disk_percent) / 100.0,
        max_builds: config.max_builds,
        resync_interval: config.resync_interval,
        unknown_for: config.unknown_for,
        extra_hosts: config.instance_hosts.clone(),
        node_id: node.node_id.clone(),
        overlay_address: overlay_ip(node),
        // Configuration wins; otherwise the address the node joined with.
        advertise_address: config.advertise_address.or(node.advertise_address),
        control_plane_url: node.server_url.clone(),
        wake_port: (config.wake_port != 0).then_some(config.wake_port),
        wake_memory_reserve_bytes: config.wake_memory_reserve_bytes,
        backup_limits: crate::postgres::walg::RateLimits {
            disk: config.backup_disk_rate_limit,
            network: config.backup_network_rate_limit,
        },
        wal_tail: (config.wal_tail_seconds > 0).then(|| std::time::Duration::from_secs(config.wal_tail_seconds)),
        insecure_upload_hosts: config.insecure_upload_hosts.clone(),
    }
}

/// The node's overlay address (`node.json` holds it as `a.b.c.d[/len]`).
fn overlay_ip(node: &NodeRecord) -> Option<Ipv4Addr> {
    node.overlay_address.split('/').next().and_then(|a| a.parse().ok())
}

fn storage(config: &Config) -> Result<AnyStorage, AgentError> {
    match config.storage_driver {
        StorageKind::Dir => Ok(AnyStorage::Dir(DirStorage::new(&config.storage_dir))),
        StorageKind::Zfs => {
            let parent = config.zfs_parent.clone().unwrap_or_default();
            zfs::ZfsStorage::new(zfs::SystemZfs::new("zfs"), parent, &config.storage_dir)
                .map(AnyStorage::Zfs)
                .map_err(|e| AgentError::Usage(format!("storage: {e}")))
        }
    }
}

fn state_err(what: &str) -> impl Fn(std::io::Error) -> AgentError + '_ {
    move |e| AgentError::State(format!("{what}: {e}"))
}

/// Resolves on SIGTERM or SIGINT.
pub async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
        (Ok(mut term), Ok(mut int)) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        _ => std::future::pending::<()>().await,
    }
}

fn prepare_dirs(config: &Config) -> Result<(), AgentError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    for dir in [&config.run_dir, &config.log_dir] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| AgentError::State(format!("cannot create {}: {e}", dir.display())))?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Production entry point: containerd + host networking.
pub async fn run(config: Config) -> Result<Exit, AgentError> {
    let state = StateDir::open(&config.state_dir).map_err(state_err("state dir"))?;
    if !state.is_joined() {
        return Err(AgentError::Usage(format!(
            "this node has not joined a fleet ({} is missing); run `oxarium-node join` first",
            state.node_path().display()
        )));
    }
    // An agent that ended while an app stood still for its backup has left it so.
    let_go_on(&Path::new(CGROUP_ROOT).join(crate::cgroup::CONTAINERS));
    prepare_dirs(&config)?;
    let wg_text = state.read_limited(&state.wireguard_key_path(), 4096).map_err(state_err("WireGuard key"))?;
    let wg = WireguardKey::from_base64(String::from_utf8_lossy(&wg_text).trim())
        .map_err(|e| AgentError::State(e.to_string()))?;
    let wg_public = wg.public_bytes();

    // Before all that may take a while: what runs here goes on without the agent, and without a firewall if another program
    // has deleted that meanwhile.
    let network =
        HostNetwork::new(&config.run_dir, &config.cni_bin_dir, &config.nft_binary, wg, config.local_storage_port)
            .map_err(|e| AgentError::Runtime(format!("network driver: {e}")))?;
    let network = Arc::new(network);
    // It ends with this.
    let mut guard = JoinSet::new();
    guard.spawn(network.clone().guard_firewall());

    let runtime = Containerd::new(ContainerdConfig {
        socket: config.containerd_socket.clone(),
        namespace: config.containerd_namespace.clone(),
        snapshotter: config.snapshotter.clone(),
        log_dir: config.log_dir.clone(),
        run_dir: config.run_dir.clone(),
        shim_search_path: config.shim_search_path.clone(),
        cgroup_root: CGROUP_ROOT.into(),
        insecure_registries: config.insecure_registries.clone(),
        registry_hosts_dir: config.registry_hosts_dir.clone(),
        direct_runc: config.direct_runc.clone(),
        program: std::env::current_exe().map_err(|e| AgentError::Runtime(format!("the agent's own program: {e}")))?,
        tmp: Some(Tmp::below(&config.state_dir)),
    })
    .map_err(|e| AgentError::Runtime(e.to_string()))?;
    let unit = Systemd::new(&config.containerd_unit)
        .ok_or_else(|| AgentError::Runtime(format!("invalid containerd unit {:?}", config.containerd_unit)))?;
    if config.containerd_idle_stop.is_some() {
        // An agent that restarts while containerd is stopped starts it.
        if let Err(e) = unit.start().await {
            tracing::warn!(error = %e, "cannot start containerd");
        }
    }

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
    loop {
        tokio::select! {
            version = runtime.version() => match version {
                Ok(v) => {
                    tracing::info!(containerd = %v, socket = %config.containerd_socket.display(), "container runtime connected");
                    break;
                }
                Err(e) => tracing::warn!(error = %e, "waiting for containerd"),
            },
            () = &mut shutdown => return Ok(Exit::Shutdown),
        }
        tokio::select! {
            () = tokio::time::sleep(backoff.next_delay()) => {}
            () = &mut shutdown => return Ok(Exit::Shutdown),
        }
    }

    let idle_stop = config.containerd_idle_stop;
    if let Some(after) = idle_stop {
        tracing::info!(after_s = after.as_secs(), "containerd is stopped while nothing changes");
    }
    let runtime = Idle::new(Arc::new(runtime), unit, idle_stop);
    run_with(config, state, runtime, network, wg_public, shutdown).await
}

/// The daemon with injected drivers (used by `run` and by tests).
pub async fn run_with<R: RuntimeDriver + Processes, N: NetworkDriver>(
    config: Config,
    state: StateDir,
    runtime: Arc<R>,
    network: Arc<N>,
    wg_public: [u8; 32],
    shutdown: impl Future<Output = ()>,
) -> Result<Exit, AgentError> {
    let node = state.read_node().map_err(state_err("node.json"))?;
    let key_pem = state.read_limited(&state.key_path(), 64 * 1024).map_err(state_err("node key"))?;
    let key = NodeKey::from_pem(String::from_utf8_lossy(&key_pem).into_owned())
        .map_err(|e| AgentError::State(e.to_string()))?;
    let read_pem = |path: std::path::PathBuf, what: &str| -> Result<String, AgentError> {
        state
            .read_limited(&path, 256 * 1024)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|e| AgentError::State(format!("{what}: {e}")))
    };
    let cert_pem = read_pem(state.cert_path(), "node certificate")?;
    let ca_pem = read_pem(state.ca_path(), "fleet CA")?;
    let server = ServerUrl::parse(&node.server_url).map_err(|e| AgentError::State(e.to_string()))?;
    let tls = crate::tls::mtls_config(&ca_pem, &cert_pem, key.pem()).map_err(|e| AgentError::State(e.to_string()))?;
    let (_, cert) = identity::parse_cert_pem(&cert_pem).map_err(|e| AgentError::State(e.to_string()))?;
    if cert.is_expired(OffsetDateTime::now_utc()) {
        tracing::error!(
            not_after = %cert.not_after,
            "the node certificate has expired; the control plane will refuse it — rejoin this node. Cached desired state is still enforced"
        );
    }

    let shared = Arc::new(Shared {
        client: RwLock::new(Arc::new(ControlPlane::new(server.clone(), tls))),
        renew_now: Notify::new(),
        fence: Notify::new(),
        connection: Mutex::new(Connection { certificate_not_after: Some(cert.not_after), ..Default::default() }),
        changed: Notify::new(),
    });

    // Cached desired state: converge immediately, even offline.
    let kept = Kept::new(state.clone(), key.pem()).map_err(state_err("node key"))?;
    let cached = load_cached_desired(&kept, wg_public);
    if let Some(d) = &cached {
        tracing::info!(generation = d.generation, instances = d.instances.len(), "using cached desired state");
    }
    let (desired_tx, desired_rx) = watch::channel(cached);
    let (log_sink, log_events) = LogSink::channel();
    let log_settings = LogSettings {
        log_dir: config.log_dir.clone(),
        data_dir: state.root().join("logs"),
        chunk_age: Duration::from_secs(config.log_chunk_seconds),
        insecure_upload_hosts: config.insecure_upload_hosts.clone(),
    };
    let log_store = crate::logs::open_store(&log_settings).map_err(state_err("log chunks"))?;
    let log_task = tokio::spawn(crate::logs::run(
        log_settings,
        log_store.clone(),
        log_events,
        desired_rx.clone(),
        Arc::new(LogUpstream(shared.clone())),
    ));
    let (status_tx, status_rx) = watch::channel(NodeStatus::default());
    let settings = reconciler_settings(&config, &node);
    let storage = Arc::new(storage(&config)?);
    let zpool = match config.storage_driver {
        StorageKind::Zfs => config.zfs_parent.as_deref().and_then(|p| p.split('/').next()).map(str::to_owned),
        StorageKind::Dir => None,
    };
    tokio::spawn(crate::storage::disk::watch(config.storage_dir.clone(), zpool));
    let registry = Registry::default();
    {
        let runtime = Arc::downgrade(&runtime);
        registry.set_prewarm(Arc::new(move || {
            if let Some(runtime) = runtime.upgrade() {
                runtime.prewarm();
            }
        }));
    }
    let exec = Exec::new(state.clone(), &config.run_dir);
    let commands = exec.table();
    let services = Services {
        storage: storage.clone(),
        usage: UsageMonitor::spawn(storage, VOLUME_USAGE_INTERVAL),
        registry: registry.clone(),
        issuer: Some(Arc::new(ControlPlaneIssuer(shared.clone()))),
        artifacts: Arc::new(ControlPlaneArtifacts(shared.clone())),
        logs: log_sink,
    };
    let reconciler = Reconciler::new(
        runtime.clone(),
        network.clone(),
        settings.clone(),
        state.clone(),
        desired_rx,
        status_tx,
        services,
    )
    .map_err(state_err("operation log"))?;
    let (acks, pressure, alarms) = (reconciler.acks(), reconciler.pressure(), reconciler.alarms());
    let doors = reconciler.doors();
    // Where the shims write a process down for a moment: see `containerd.service`.
    let handed_over = config.containerd_socket.parent().into_iter().chain([Path::new("/tmp")]).map(Path::to_owned);
    let console = {
        let shared = shared.clone();
        Arc::new(move || shared.client())
    };
    let exec = exec.serve(runtime.clone(), registry.clone(), console, handed_over.collect(), doors.clone());

    // Wake API: TLS 1.3 with the node certificate, router client certs only.
    let resolver = Arc::new(NodeCertResolver::new(&cert_pem, key.pem()).map_err(|e| AgentError::State(e.to_string()))?);
    let wake_task = match (settings.wake_port, settings.overlay_address) {
        (Some(port), Some(ip)) => {
            let tls = crate::tls::wake_server_config(&ca_pem, resolver.clone())
                .map_err(|e| AgentError::State(e.to_string()))?;
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            Some(tokio::spawn(crate::wake::serve(addr, Arc::new(tls), registry)))
        }
        _ => None,
    };

    let base = LocalStatus {
        agent_version: crate::AGENT_VERSION.to_owned(),
        pid: std::process::id(),
        phase: "running".to_owned(),
        node_id: node.node_id.clone(),
        pool: node.pool.clone(),
        server_url: node.server_url.clone(),
        overlay_address: node.overlay_address.clone(),
        instance_subnet: node.instance_subnet.clone(),
        started_at: Some(OffsetDateTime::now_utc()),
        wireguard_public_key: data_encoding::BASE64.encode(&wg_public),
        ..Default::default()
    };
    tracing::info!(node = %node.node_id, server = %node.server_url, version = crate::AGENT_VERSION, "agent started");

    // Measured once, and one number for both: what the console may give out here, and what all containers together are held
    // to. The host of a virtual machine may take some of its memory back for a while, and that makes no other server of
    // it. One that was made larger or smaller has been started again, and this agent with it.
    let capacity = crate::metrics::capacity(&config.disk_path, config.server_reserve_bytes);
    let machine = Server {
        sampler: UsageSampler::new(config.disk_path.clone(), pressure.clone()),
        capacity: capacity.clone(),
        gvisor: runtime.sandbox_available(Sandbox::Gvisor),
    };
    let mut tasks: Vec<JoinHandle<()>> = vec![
        tokio::spawn(reconciler.run()),
        tokio::spawn(pressure.watch(capacity.workload_memory_bytes, alarms)),
        tokio::spawn(exec),
        tokio::spawn(poll_loop(shared.clone(), kept, desired_tx, commands.clone(), wg_public)),
        tokio::spawn(report_loop(
            shared.clone(),
            status_rx.clone(),
            network.clone(),
            machine,
            Accepts { runs: acks, commands, sandboxes: doors },
            log_store,
        )),
        log_task,
        tokio::spawn(renew_loop(
            shared.clone(),
            state.clone(),
            Credentials { key, server, ca_pem, cert_pem, node, resolver },
        )),
        tokio::spawn(status_loop(shared.clone(), state.clone(), status_rx, base.clone())),
    ];
    tasks.extend(wake_task);

    tokio::pin!(shutdown);
    let fenced = tokio::select! {
        () = &mut shutdown => false,
        () = shared.fence.notified() => true,
    };
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let _ = task.await;
    }

    if !fenced {
        tracing::info!("agent stopping; workloads keep running");
        let mut stopped = base;
        stopped.phase = "stopped".to_owned();
        stopped.updated_at = Some(OffsetDateTime::now_utc());
        status::write(&state, &stopped);
        return Ok(Exit::Shutdown);
    }

    tracing::error!(
        "the control plane revoked this node (node_revoked): stopping every instance and wiping credentials"
    );
    match reconciler::fence(runtime.as_ref(), network.as_ref(), &settings).await {
        Ok(()) => tracing::info!("all managed instances stopped and removed"),
        Err(e) => tracing::error!(error = %e, "fencing could not remove every instance"),
    }
    crate::exec::output::remove_all(&config.run_dir);
    crate::sandbox::all::remove_all(&state.sandboxes_path(), &config.run_dir);
    if let Err(e) = state.wipe_credentials() {
        tracing::error!(error = %e, "cannot wipe every credential file");
    }
    let mut fenced_status = base;
    fenced_status.phase = "fenced".to_owned();
    fenced_status.last_error = Some("node_revoked".to_owned());
    fenced_status.updated_at = Some(OffsetDateTime::now_utc());
    status::write(&state, &fenced_status);
    Ok(Exit::Fenced)
}

fn load_cached_desired(kept: &Kept, wg_public: [u8; 32]) -> Option<Arc<DesiredState>> {
    let bytes = match kept.read() {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(error = %e, "cannot read the cached desired state");
            return None;
        }
    };
    match validate::parse_desired_state(&bytes, Some(wg_public)) {
        Ok(d) => Some(Arc::new(d)),
        Err(e) => {
            tracing::warn!(error = %e, "ignoring an invalid cached desired state");
            None
        }
    }
}

async fn poll_loop(
    shared: Arc<Shared>,
    on_disk: Kept,
    desired_tx: watch::Sender<Option<Arc<DesiredState>>>,
    commands: Arc<Table>,
    wg_public: [u8; 32],
) {
    // Full snapshot first after every start.
    let mut since = 0u64;
    let mut backoff = Backoff::control_plane();
    // The document last run, as kept on disk: a refused entry goes on with its accepted one.
    let mut kept = on_disk.read().ok();
    loop {
        let client = shared.client();
        match client.desired(since, LONG_POLL_WAIT_S).await {
            Ok(Some(body)) => match validate::carry_accepted(&body, kept.as_deref(), Some(wg_public)) {
                Ok((document, mut desired)) => {
                    if let Err(e) = on_disk.write(&document) {
                        tracing::warn!(error = %e, "cannot cache the desired state");
                    }
                    kept = Some(document);
                    since = desired.generation;
                    tracing::info!(
                        generation = desired.generation,
                        instances = desired.instances.len(),
                        postgres = desired.postgres.len(),
                        rejected = desired.rejected.len(),
                        operations = desired.operations.len(),
                        commands = desired.commands.len(),
                        "desired state received"
                    );
                    for r in &desired.rejected {
                        tracing::warn!(instance = %r.id, reason = %r.message, "instance rejected");
                    }
                    for r in &desired.carried {
                        tracing::warn!(
                            instance = %r.id,
                            reason = %r.message,
                            "instance spec rejected; the last accepted one goes on"
                        );
                    }
                    if let Some(e) = &desired.network_error {
                        tracing::warn!(error = %e, "network section rejected; keeping the previous one");
                    }
                    let generation = desired.generation;
                    shared.update(|c| {
                        c.connected = true;
                        c.last_error = None;
                        c.desired_generation = generation;
                    });
                    let orders = std::mem::take(&mut desired.commands);
                    desired.just_sent = true;
                    let state = Arc::new(desired);
                    desired_tx.send_replace(Some(state.clone()));
                    commands.hand_over(Fresh { state, orders });
                    backoff.reset();
                }
                Err(e) => {
                    tracing::error!(error = %e, "the control plane sent an invalid desired state; keeping the current one");
                    let message = format!("desired state rejected: {e}");
                    shared.update(|c| c.last_error = Some(message));
                    tokio::time::sleep(backoff.next_delay()).await;
                }
            },
            Ok(None) => {
                backoff.reset();
                shared.update(|c| {
                    if !c.connected {
                        c.connected = true;
                        c.last_error = None;
                    }
                });
            }
            Err(e) => {
                if shared.api_error("desired", &e) {
                    return;
                }
                let delay = backoff.next_delay();
                tokio::time::sleep(e.retry_after().map_or(delay, |r| r.max(delay))).await;
            }
        }
    }
}

/// Who is told what the control plane has taken.
struct Accepts {
    runs: ReportAcks,
    commands: Arc<Table>,
    /// Of the ends of commands that nobody waited for.
    sandboxes: Arc<Doors>,
}

/// Now, or `pause` after `last`.
fn after(last: Option<Instant>, pause: Duration) -> Instant {
    let now = Instant::now();
    last.map_or(now, |last| now.max(last + pause))
}

/// Sandboxes that have ended and of which nothing is left here: another one can have their place.
fn over(instances: &[InstanceReport]) -> impl Iterator<Item = &str> {
    let is_over = |state| matches!(state, InstanceState::Stopped | InstanceState::Failed);
    instances.iter().filter(move |one| one.sandbox.is_some() && is_over(one.state)).map(|one| one.id.as_str())
}

/// What every report says of the server.
struct Server {
    sampler: UsageSampler,
    capacity: Capacity,
    gvisor: bool,
}

/// How long a kernel may take to say so. After that the reports say nothing, and the first sandbox finds out.
const SAYS_WITHIN: Duration = Duration::from_secs(5);

/// Why this server can have no sandbox though gVisor is there.
async fn cannot_sandbox<N: NetworkDriver>(network: &N) -> Option<CannotSandbox> {
    match tokio::time::timeout(SAYS_WITHIN, network.counts_connections()).await {
        Ok(Ok(counts)) => (!counts).then_some(CannotSandbox::NoConnectionLimit),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "cannot find out whether this kernel counts connections");
            None
        }
        Err(_) => {
            tracing::warn!("this kernel did not say in time whether it counts connections");
            None
        }
    }
}

async fn report_loop<N: NetworkDriver>(
    shared: Arc<Shared>,
    mut status_rx: watch::Receiver<NodeStatus>,
    network: Arc<N>,
    Server { mut sampler, capacity, gvisor }: Server,
    accepts: Accepts,
    log_chunks: ChunkStore,
) {
    // Once: a kernel stays what it is for as long as the server runs.
    let cannot_sandbox = if gvisor { cannot_sandbox(network.as_ref()).await } else { None };
    let mut interval = DEFAULT_REPORT_INTERVAL;
    let mut backoff = Backoff::control_plane();
    let mut next = Instant::now();
    let mut last_attempt: Option<Instant> = None;
    let mut failing = false;
    // Sandboxes of whose end the control plane knows.
    let mut known: Vec<String> = Vec::new();
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(next) => {}
            changed = status_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                if !failing {
                    let ends = over(&status_rx.borrow().instances).any(|id| !known.iter().any(|known| known == id));
                    next = next.min(after(last_attempt, if ends { END_DEBOUNCE } else { REPORT_DEBOUNCE }));
                }
                continue;
            }
            () = accepts.commands.changed() => {
                if !failing {
                    next = next.min(after(last_attempt, END_DEBOUNCE));
                }
                continue;
            }
        }
        let status = status_rx.borrow_and_update().clone();
        let mesh = network.status().await;
        let report = Report {
            observed_generation: status.observed_generation,
            agent_version: crate::AGENT_VERSION.to_owned(),
            capacity: capacity.clone(),
            cannot_sandbox,
            usage: sampler.sample(),
            instances: status.instances,
            operations: status.operations.into_iter().chain(accepts.commands.reports()).collect(),
            wireguard: WireguardReport { public_key: mesh.public_key, peers_up: mesh.peers_up },
            volumes: status.volumes,
            prefetch: status.prefetch,
            disks: status.disks,
            // Uploaded chunks are confirmed here; they leave the node when
            // this report is accepted.
            log_chunks: log_chunks.uploaded(MAX_CONFIRMED_CHUNKS),
        };
        last_attempt = Some(Instant::now());
        match shared.client().report(&report).await {
            Ok(response) => {
                // Cron runs the control plane has now seen leave the report.
                accepts.runs.accepted(&report.instances);
                accepts.commands.accepted(&report.operations);
                accepts.sandboxes.accepted(&report.instances);
                known = over(&report.instances).map(str::to_owned).collect();
                if !report.log_chunks.is_empty() {
                    let (store, ids) = (log_chunks.clone(), report.log_chunks);
                    let _ = tokio::task::spawn_blocking(move || store.confirmed(&ids)).await;
                }
                if let Some(s) = response.report_interval_seconds {
                    interval = Duration::from_secs(s.clamp(1, 300));
                }
                backoff.reset();
                failing = false;
                shared.update(|c| {
                    c.connected = true;
                    c.last_error = None;
                    c.last_report_at = Some(OffsetDateTime::now_utc());
                    c.peers_up = mesh.peers_up;
                });
                next = Instant::now() + interval;
            }
            Err(e) => {
                if shared.api_error("report", &e) {
                    return;
                }
                failing = true;
                let delay = backoff.next_delay();
                next = Instant::now() + e.retry_after().map_or(delay, |r| r.max(delay));
            }
        }
    }
}

/// What the renewer owns: the node's credentials and their consumers.
struct Credentials {
    key: NodeKey,
    server: ServerUrl,
    ca_pem: String,
    cert_pem: String,
    node: NodeRecord,
    /// Server certificate of the wake API (swapped on renewal).
    resolver: Arc<NodeCertResolver>,
}

async fn renew_loop(shared: Arc<Shared>, state: StateDir, credentials: Credentials) {
    let Credentials { key, server, ca_pem, mut cert_pem, mut node, resolver } = credentials;
    let hostname = super::join::hostname();
    let mut backoff = Backoff::control_plane();
    let mut failed_last = false;
    let mut renewed_once = false;
    loop {
        let info = match identity::parse_cert_pem(&cert_pem) {
            Ok((_, info)) => info,
            Err(e) => {
                tracing::error!(error = %e, "cannot parse the node certificate; renewal disabled");
                return;
            }
        };
        let now = OffsetDateTime::now_utc();
        let renew_at = info.renew_at(node.renew_after);
        let wait = if failed_last {
            backoff.next_delay()
        } else {
            let due = Duration::try_from(renew_at - now).unwrap_or(Duration::ZERO);
            if renewed_once {
                // A server that issues certificates already due for renewal
                // must not make the agent renew in a tight loop.
                let lifetime = Duration::try_from(info.not_after - info.not_before).unwrap_or(Duration::ZERO);
                due.max((lifetime / 10).clamp(Duration::from_secs(1), Duration::from_secs(60)))
            } else {
                due
            }
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = shared.renew_now.notified() => tracing::info!("certificate renewal requested (401 from the control plane)"),
        }
        match renew_once(&shared, &state, &key, &hostname, &server, &ca_pem, &mut node).await {
            Ok(new_pem) => {
                if let Ok((_, new_info)) = identity::parse_cert_pem(&new_pem) {
                    tracing::info!(not_after = %new_info.not_after, "node certificate renewed");
                    shared.update(|c| c.certificate_not_after = Some(new_info.not_after));
                }
                if let Err(e) = resolver.set(&new_pem, key.pem()) {
                    tracing::warn!(error = %e, "the wake API keeps the previous certificate");
                }
                cert_pem = new_pem;
                backoff.reset();
                failed_last = false;
                renewed_once = true;
            }
            Err(RenewError::Revoked) => return,
            Err(RenewError::Failed(message)) => {
                failed_last = true;
                if info.is_expired(OffsetDateTime::now_utc()) {
                    tracing::error!(error = %message, "the node certificate has EXPIRED and cannot be renewed; the cached desired state is still enforced. Rejoin the node if this persists");
                } else {
                    tracing::warn!(error = %message, not_after = %info.not_after, "certificate renewal failed; retrying");
                }
            }
        }
    }
}

enum RenewError {
    Revoked,
    Failed(String),
}

async fn renew_once(
    shared: &Shared,
    state: &StateDir,
    key: &NodeKey,
    hostname: &str,
    server: &ServerUrl,
    ca_pem: &str,
    node: &mut NodeRecord,
) -> Result<String, RenewError> {
    let failed = |m: String| RenewError::Failed(m);
    let csr = key.csr_pem(hostname).map_err(|e| failed(e.to_string()))?;
    let response = match shared.client().renew(csr).await {
        Ok(r) => r,
        Err(e) => {
            if shared.api_error("certificate", &e) {
                return Err(RenewError::Revoked);
            }
            return Err(failed(e.to_string()));
        }
    };
    let (_, cert) = identity::parse_cert_pem(&response.certificate_pem).map_err(|e| failed(e.to_string()))?;
    let uri = format!("urn:oxarium:node:{}", node.node_id);
    if cert.common_name.as_deref() != Some(node.node_id.as_str()) || !cert.san_uris.contains(&uri) {
        return Err(failed("renewed certificate names another node".to_owned()));
    }
    if cert.spki_pin != key.spki_pin().map_err(|e| failed(e.to_string()))? {
        return Err(failed("renewed certificate is not for this node's key".to_owned()));
    }
    let tls =
        crate::tls::mtls_config(ca_pem, &response.certificate_pem, key.pem()).map_err(|e| failed(e.to_string()))?;
    crate::state::write_atomic_mode(&state.cert_path(), response.certificate_pem.as_bytes(), 0o644)
        .map_err(|e| failed(format!("cannot store the certificate: {e}")))?;
    node.renew_after = response.renew_after;
    if let Err(e) = state.write_node(node) {
        tracing::warn!(error = %e, "cannot update node.json");
    }
    shared.set_client(ControlPlane::new(server.clone(), tls));
    Ok(response.certificate_pem)
}

async fn status_loop(
    shared: Arc<Shared>,
    state: StateDir,
    mut status_rx: watch::Receiver<NodeStatus>,
    base: LocalStatus,
) {
    let mut last_written: Option<LocalStatus> = None;
    loop {
        let node_status = status_rx.borrow_and_update().clone();
        let mut snapshot = base.clone();
        match shared.connection.lock() {
            Ok(c) => fill(&mut snapshot, &c, &node_status),
            Err(poisoned) => fill(&mut snapshot, &poisoned.into_inner(), &node_status),
        }
        if last_written.as_ref() != Some(&snapshot) {
            let mut stamped = snapshot.clone();
            stamped.updated_at = Some(OffsetDateTime::now_utc());
            // Off the runtime thread: the fsyncs can take seconds on a busy disk.
            let dir = state.clone();
            let _ = tokio::task::spawn_blocking(move || status::write(&dir, &stamped)).await;
            last_written = Some(snapshot);
        }
        tokio::select! {
            changed = status_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = shared.changed.notified() => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn fill(s: &mut LocalStatus, c: &Connection, n: &NodeStatus) {
    s.connected = c.connected;
    s.last_report_at = c.last_report_at;
    s.last_error = c.last_error.clone();
    s.certificate_not_after = c.certificate_not_after;
    s.desired_generation = c.desired_generation;
    s.peers_up = c.peers_up;
    s.observed_generation = n.observed_generation;
    s.network_error = n.network_error.clone();
    s.runtime_error = n.runtime_error.clone();
    s.instances = n.instances.clone();
    s.operations = n.operations.clone();
}
