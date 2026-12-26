//! Test doubles: an in-memory runtime and network driver with the same
//! observable behaviour as the real drivers (ownership, task lifecycle,
//! exit notifications).

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use oxarium_node::network::{Connections, InstanceRules, MeshStatus, NetError, NetworkDriver, PostgresIngress};
use oxarium_node::runtime::{
    BindMount, CreateRequest, Created, ExecOutput, ExecRequest, Helper, MountedVolume, ObservedApp, ObservedWorkload,
    PullAuth, RuntimeDriver, RuntimeError, TaskState, TaskStatus, VolumeMount, WorkloadKey, WorkloadKind,
};
use oxarium_node::validate::{ImageRef, NetworkConfig, Sandbox};
use tokio::sync::mpsc;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;

#[derive(Clone, Debug)]
pub struct FakeContainer {
    pub key: WorkloadKey,
    pub image: String,
    pub sandbox: Sandbox,
    pub address: Option<Ipv4Addr>,
    pub spec_hash: String,
    pub task: Option<TaskState>,
    pub starts: u32,
    pub kind: WorkloadKind,
    pub env: BTreeMap<String, String>,
    /// What the container was given from `secret_env` (the real driver
    /// puts it into the OCI spec only).
    pub secret_env: BTreeMap<String, String>,
    pub mounts: Vec<BindMount>,
    pub volumes: Vec<VolumeMount>,
    pub app: ObservedApp,
    pub user: Option<(u32, u32)>,
    pub locked_down: bool,
    pub pids_limit: u32,
    pub builder: Option<oxarium_node::runtime::BuilderProfile>,
    /// When its task first started ([`step`]).
    pub first_start: Option<u64>,
}

/// One clock for the fakes, so a test can tell what the network was given before a start.
static STEP: AtomicU64 = AtomicU64::new(1);

pub fn step() -> u64 {
    STEP.fetch_add(1, Ordering::SeqCst)
}

#[derive(Default)]
struct RuntimeState {
    containers: BTreeMap<String, FakeContainer>,
    images: HashSet<String>,
    next_pid: u32,
    pulls: u32,
    /// `(image, registry, token)` of every authenticated pull.
    pull_auth: Vec<(String, String, String)>,
    /// Images that need this bearer token.
    private: HashMap<String, String>,
    stops: Vec<String>,
    /// Containers ended at once ([`RuntimeDriver::end_now`]), in order.
    ends: Vec<String>,
    /// Stops still to refuse: the task goes on running, as a sandbox that
    /// does not end.
    refuse_stops: u32,
    /// How long a container that is removed drains first.
    drain: Duration,
    /// When the container of an instance was removed ([`step`]), and the time it was given to end.
    removed: HashMap<String, (u64, Duration)>,
    /// Starts still to come whose task ends at once.
    crash_at_start: u32,
    /// What a health command answers. `None`: it does not end by itself.
    answer: Option<Result<(), String>>,
    /// Every health command that was run, and when.
    checks: Vec<(tokio::time::Instant, String, Vec<String>)>,
    exit_tx: Option<mpsc::Sender<()>>,
}

#[derive(Default)]
pub struct FakeRuntime {
    state: Mutex<RuntimeState>,
    pub gvisor: bool,
    /// Parent of the fake cgroup directories (`<root>/<container id>`).
    pub cgroup_root: Mutex<Option<PathBuf>>,
    /// The agent's own programs that run beside it.
    helpers: Mutex<BTreeMap<String, Child>>,
}

impl FakeRuntime {
    fn with<T>(&self, f: impl FnOnce(&mut RuntimeState) -> T) -> T {
        match self.state.lock() {
            Ok(mut s) => f(&mut s),
            Err(p) => f(&mut p.into_inner()),
        }
    }

    /// The helpers that were not ended yet.
    pub fn helpers(&self) -> Vec<String> {
        self.helpers.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect()
    }

    /// The helper `id` ends as by the kernel's hand.
    pub fn kill_helper(&self, id: &str) {
        if let Some(child) = self.helpers.lock().unwrap_or_else(PoisonError::into_inner).get_mut(id) {
            let _ = child.kill();
        }
    }

    /// What health commands answer from now on. `None`: they do not end by themselves.
    pub fn answer(&self, answer: Option<Result<(), &str>>) {
        self.with(|s| s.answer = answer.map(|a| a.map_err(str::to_owned)));
    }

    /// The health commands that were run: when, in which container, and what.
    pub fn checks(&self) -> Vec<(tokio::time::Instant, String, Vec<String>)> {
        self.with(|s| s.checks.clone())
    }

    pub fn containers(&self) -> Vec<FakeContainer> {
        self.with(|s| s.containers.values().cloned().collect())
    }

    pub fn running(&self) -> Vec<FakeContainer> {
        self.containers()
            .into_iter()
            .filter(|c| matches!(c.task, Some(TaskState { status: TaskStatus::Running, .. })))
            .collect()
    }

    pub fn pulls(&self) -> u32 {
        self.with(|s| s.pulls)
    }

    pub fn pull_auth(&self) -> Vec<(String, String, String)> {
        self.with(|s| s.pull_auth.clone())
    }

    /// Pulls of `image` fail unless they carry `token`.
    pub fn require_token(&self, image: &str, token: &str) {
        self.with(|s| s.private.insert(image.to_owned(), token.to_owned()));
    }

    pub fn images(&self) -> HashSet<String> {
        self.with(|s| s.images.clone())
    }

    /// Container ids in the order their tasks were stopped by the agent.
    pub fn stops(&self) -> Vec<String> {
        self.with(|s| s.stops.clone())
    }

    pub fn container(&self, instance_id: &str) -> Option<(String, FakeContainer)> {
        self.with(|s| {
            s.containers.iter().find(|(_, c)| c.key.instance_id == instance_id).map(|(id, c)| (id.clone(), c.clone()))
        })
    }

    fn observed(id: &str, c: &FakeContainer) -> ObservedWorkload {
        ObservedWorkload {
            key: c.key.clone(),
            container_id: id.to_owned(),
            image: c.image.clone(),
            sandbox: c.sandbox,
            address: c.address,
            spec_hash: c.spec_hash.clone(),
            task: c.task.clone(),
            kind: c.kind,
            // What `create` answered, as the real driver keeps it in a label.
            user: Some(process_user()),
            volume: None,
            app: c.app.clone(),
        }
    }

    /// Simulates the task's process exiting.
    pub fn ends(&self) -> Vec<String> {
        self.with(|s| s.ends.clone())
    }

    /// A container that is removed goes on for `time` first, as a router with open connections.
    pub fn drain_for(&self, time: Duration) {
        self.with(|s| s.drain = time);
    }

    /// When the container of `instance_id` was removed.
    pub fn removed_at(&self, instance_id: &str) -> Option<u64> {
        self.with(|s| s.removed.get(instance_id).map(|r| r.0))
    }

    /// How long the container of `instance_id` had to end when it was removed.
    pub fn grace(&self, instance_id: &str) -> Option<Duration> {
        self.with(|s| s.removed.get(instance_id).map(|r| r.1))
    }

    /// The container of a database that an earlier agent process started and left running.
    pub fn left_postgres(&self, instance_id: &str, address: Ipv4Addr) {
        let key = WorkloadKey::new(instance_id, 1);
        self.with(|s| {
            s.next_pid += 1;
            let container = FakeContainer {
                key: key.clone(),
                image: "oxarium-registry:5000/oxarium/postgres:18.7-1".into(),
                sandbox: Sandbox::Runc,
                address: Some(address),
                spec_hash: String::new(),
                task: Some(TaskState { pid: 100_000 + s.next_pid, status: TaskStatus::Running, exited_at: None }),
                starts: 1,
                kind: WorkloadKind::Postgres,
                env: BTreeMap::new(),
                secret_env: BTreeMap::new(),
                mounts: Vec::new(),
                volumes: Vec::new(),
                app: ObservedApp::default(),
                user: None,
                locked_down: true,
                pids_limit: 0,
                builder: None,
                first_start: None,
            };
            s.containers.insert(key.container_id(), container);
        });
    }

    /// The tasks of the next `n` starts end at once.
    pub fn crash_at_start(&self, n: u32) {
        self.with(|s| s.crash_at_start = n);
    }

    /// The next `n` stops fail and leave the task running.
    pub fn refuse_stops(&self, n: u32) {
        self.with(|s| s.refuse_stops = n);
    }

    /// The task of `container_id` runs (again), as one that a stop did not end.
    pub fn revive(&self, container_id: &str) {
        self.with(|s| {
            s.next_pid += 1;
            let pid = 100_000 + s.next_pid;
            if let Some(c) = s.containers.get_mut(container_id) {
                c.task = Some(TaskState { pid, status: TaskStatus::Running, exited_at: None });
            }
        });
    }

    pub fn task_running(&self, container_id: &str) -> bool {
        self.with(|s| {
            s.containers
                .get(container_id)
                .is_some_and(|c| matches!(c.task, Some(TaskState { status: TaskStatus::Running, .. })))
        })
    }

    pub fn crash(&self, container_id: &str, exit_code: u32) {
        let tx = self.with(|s| {
            if let Some(c) = s.containers.get_mut(container_id)
                && let Some(task) = c.task.as_mut()
            {
                task.status = TaskStatus::Stopped { exit_code };
            }
            s.exit_tx.clone()
        });
        if let Some(tx) = tx {
            let _ = tx.try_send(());
        }
    }
}

impl RuntimeDriver for FakeRuntime {
    fn sandbox_available(&self, sandbox: Sandbox) -> bool {
        sandbox == Sandbox::Runc || self.gvisor
    }

    async fn list(&self) -> Result<Vec<ObservedWorkload>, RuntimeError> {
        Ok(self.with(|s| s.containers.iter().map(|(id, c)| Self::observed(id, c)).collect()))
    }

    async fn image_ready(&self, image: &ImageRef) -> Result<bool, RuntimeError> {
        Ok(self.with(|s| s.images.contains(image.as_str())))
    }

    async fn pull(&self, image: &ImageRef, auth: Option<&PullAuth>) -> Result<(), RuntimeError> {
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.with(|s| {
            s.pulls += 1;
            let token = auth.map(|a| a.token.expose().to_owned());
            if let Some(a) = auth {
                s.pull_auth.push((image.as_str().to_owned(), a.registry.clone(), a.token.expose().to_owned()));
            }
            if let Some(required) = s.private.get(image.as_str())
                && token.as_ref() != Some(required)
            {
                return Err(RuntimeError::Image(format!("pull {image}: 401 Unauthorized")));
            }
            s.images.insert(image.as_str().to_owned());
            Ok(())
        })
    }

    async fn create(&self, r: &CreateRequest) -> Result<Created, RuntimeError> {
        self.with(|s| {
            s.containers.entry(r.key.container_id()).or_insert_with(|| FakeContainer {
                key: r.key.clone(),
                image: r.spec.image.as_str().to_owned(),
                sandbox: r.spec.sandbox,
                address: r.address(),
                spec_hash: r.spec_hash.clone(),
                task: None,
                starts: 0,
                kind: r.kind,
                env: r.spec.env.clone(),
                secret_env: r
                    .spec
                    .app
                    .iter()
                    .flat_map(|a| a.secret_env.iter().map(|(k, v)| (k.clone(), v.expose().to_owned())))
                    .collect(),
                mounts: r.mounts.clone(),
                volumes: r.volumes.clone(),
                // As the real driver, which writes and reads labels.
                app: ObservedApp {
                    service: r.spec.app.as_ref().and_then(|a| Some(a.service.as_ref()?.id.clone())),
                    volumes: MountedVolume::from_label(&MountedVolume::label(&r.volumes)),
                    stop_grace_s: r.spec.app.as_ref().map(|a| a.stop_grace_s),
                },
                user: r.user,
                locked_down: r.locked_down,
                pids_limit: r.pids_limit,
                builder: r.builder,
                first_start: None,
            });
        });
        // The workload "runs" as the test process (identity files are
        // chowned to it).
        let me = process_user();
        Ok(Created { uid: me.0, gid: me.1 })
    }

    async fn inspect(&self, container_id: &str) -> Result<Option<ObservedWorkload>, RuntimeError> {
        Ok(self.with(|s| s.containers.get(container_id).map(|c| Self::observed(container_id, c))))
    }

    async fn signal(&self, container_id: &str, _signal: u32) -> Result<(), RuntimeError> {
        self.crash(container_id, 0);
        Ok(())
    }

    async fn wait_stopped(&self, container_id: &str, _timeout: Duration) -> Result<bool, RuntimeError> {
        Ok(self.with(|s| {
            s.containers
                .get(container_id)
                .is_none_or(|c| !matches!(c.task, Some(TaskState { status: TaskStatus::Running, .. })))
        }))
    }

    async fn delete_task(&self, container_id: &str) -> Result<(), RuntimeError> {
        self.with(|s| {
            if let Some(c) = s.containers.get_mut(container_id) {
                c.task = None;
            }
        });
        Ok(())
    }

    async fn health_check(
        &self,
        container_id: &str,
        command: &[String],
        timeout: Duration,
    ) -> Result<(), RuntimeError> {
        let answer = self.with(|s| {
            s.checks.push((tokio::time::Instant::now(), container_id.to_owned(), command.to_vec()));
            s.answer.clone()
        });
        match answer {
            Some(answer) => answer.map_err(RuntimeError::Other),
            None => {
                tokio::time::sleep(timeout).await;
                Err(RuntimeError::Other(format!("exec timed out after {}s", timeout.as_secs())))
            }
        }
    }

    async fn exec(&self, _container_id: &str, _request: ExecRequest) -> Result<ExecOutput, RuntimeError> {
        Err(RuntimeError::Other("exec is not supported by the fake runtime".into()))
    }

    async fn start(&self, container_id: &str) -> Result<u32, RuntimeError> {
        let (pid, crashes) = self.with(|s| -> Result<(u32, bool), RuntimeError> {
            s.next_pid += 1;
            let pid = 100_000 + s.next_pid;
            let c = s.containers.get_mut(container_id).ok_or_else(|| RuntimeError::NotFound(container_id.into()))?;
            if let Some(TaskState { status: TaskStatus::Running, pid, .. }) = c.task {
                return Ok((pid, false));
            }
            c.task = Some(TaskState { pid, status: TaskStatus::Running, exited_at: None });
            c.starts += 1;
            c.first_start.get_or_insert_with(step);
            let crashes = s.crash_at_start > 0;
            s.crash_at_start = s.crash_at_start.saturating_sub(1);
            Ok((pid, crashes))
        })?;
        if crashes {
            self.crash(container_id, 1);
        }
        Ok(pid)
    }

    async fn stop(&self, container_id: &str, _timeout: Duration) -> Result<(), RuntimeError> {
        self.with(|s| {
            if s.refuse_stops > 0
                && s.containers
                    .get(container_id)
                    .is_some_and(|c| matches!(c.task, Some(TaskState { status: TaskStatus::Running, .. })))
            {
                s.refuse_stops -= 1;
                return Err(RuntimeError::Other(format!("{container_id} did not exit after SIGKILL")));
            }
            if let Some(c) = s.containers.get_mut(container_id)
                && c.task.take().is_some()
            {
                s.stops.push(container_id.to_owned());
            }
            Ok(())
        })
    }

    async fn end_now(&self, container_id: &str) -> Result<(), RuntimeError> {
        self.with(|s| s.ends.push(container_id.to_owned()));
        // As the kernel's SIGKILL: 128 + 9.
        self.crash(container_id, 137);
        Ok(())
    }

    async fn remove(&self, container_id: &str, timeout: Duration) -> Result<(), RuntimeError> {
        tokio::time::sleep(self.with(|s| s.drain)).await;
        self.with(|s| {
            if let Some(c) = s.containers.remove(container_id) {
                s.removed.insert(c.key.instance_id, (step(), timeout));
            }
        });
        Ok(())
    }

    async fn gc_images(&self, keep: &HashSet<String>) -> Result<usize, RuntimeError> {
        Ok(self.with(|s| {
            let before = s.images.len();
            s.images.retain(|i| keep.contains(i));
            before - s.images.len()
        }))
    }

    async fn prune_images(
        &self,
        keep_digests: &HashSet<String>,
        in_use: &HashSet<String>,
    ) -> Result<u64, RuntimeError> {
        Ok(self.with(|s| {
            let before = s.images.len();
            s.images.retain(|i| {
                in_use.contains(i) || i.split_once('@').is_some_and(|(_, digest)| keep_digests.contains(digest))
            });
            // Every fake image "holds" one mebibyte.
            (before - s.images.len()) as u64 * 1024 * 1024
        }))
    }

    /// The program without its container: it finds the things of its order where they really are.
    async fn start_helper(&self, helper: &Helper) -> Result<(), RuntimeError> {
        let start = || -> std::io::Result<Child> {
            let mut order = std::fs::read_to_string(&helper.input)?;
            for mount in &helper.mounts {
                order = order.replace(&format!("\"{}", mount.destination), &format!("\"{}", mount.source.display()));
            }
            let place = helper.input.with_extension("placed");
            std::fs::write(&place, order)?;
            let input = std::fs::File::open(&place)?;
            std::fs::remove_file(&place)?;
            let append = |path| std::fs::OpenOptions::new().append(true).open(path);
            Command::new(env!("CARGO_BIN_EXE_oxarium-node"))
                .args(&helper.args)
                .env_clear()
                .stdin(input)
                .stdout(append(&helper.output)?)
                .stderr(append(&helper.errors)?)
                .spawn()
        };
        let child = start().map_err(|e| RuntimeError::Other(e.to_string()))?;
        self.helpers.lock().unwrap_or_else(PoisonError::into_inner).insert(helper.id.clone(), child);
        Ok(())
    }

    async fn helper_runs(&self, id: &str) -> Result<bool, RuntimeError> {
        let mut helpers = self.helpers.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(helpers.get_mut(id).is_some_and(|child| child.try_wait().is_ok_and(|ended| ended.is_none())))
    }

    async fn end_helper(&self, id: &str) -> Result<(), RuntimeError> {
        if let Some(mut child) = self.helpers.lock().unwrap_or_else(PoisonError::into_inner).remove(id) {
            let _ = (child.kill(), child.wait());
        }
        Ok(())
    }

    fn cgroup_dir(&self, container_id: &str) -> Option<PathBuf> {
        let root = self.cgroup_root.lock().unwrap_or_else(PoisonError::into_inner).clone()?;
        Some(root.join(container_id))
    }

    fn watch_exits(&self) -> Option<mpsc::Receiver<()>> {
        let (tx, rx) = mpsc::channel(1);
        self.with(|s| s.exit_tx = Some(tx));
        Some(rx)
    }
}

#[derive(Default)]
pub struct FakeNetwork {
    pub applied: Mutex<Option<NetworkConfig>>,
    pub attached: Mutex<HashMap<String, Ipv4Addr>>,
    pub torn_down: Mutex<bool>,
    pub rules: Mutex<Option<InstanceRules>>,
    /// Every set of rules handed over, with its [`step`].
    pub rules_history: Mutex<Vec<(u64, InstanceRules)>>,
    /// Containers whose network was detached, in order.
    pub detached: Mutex<Vec<String>>,
    /// Open connections by (address, port); `None` = cannot be counted.
    pub connections: Mutex<Option<Connections>>,
}

impl FakeNetwork {
    pub fn applied(&self) -> Option<NetworkConfig> {
        self.applied.lock().ok().and_then(|g| g.clone())
    }

    pub fn attached(&self) -> HashMap<String, Ipv4Addr> {
        self.attached.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn torn_down(&self) -> bool {
        self.torn_down.lock().map(|g| *g).unwrap_or(false)
    }

    pub fn rules(&self) -> Option<InstanceRules> {
        self.rules.lock().ok().and_then(|g| g.clone())
    }

    /// The step of the first rules handed over that `holds` says yes to.
    pub fn first_rules(&self, holds: impl Fn(&InstanceRules) -> bool) -> Option<u64> {
        self.rules_history.lock().ok()?.iter().find(|(_, r)| holds(r)).map(|(at, _)| *at)
    }

    /// The rules of the databases as they were handed over, without repeats.
    pub fn postgres_rules(&self) -> Vec<Vec<PostgresIngress>> {
        let mut given: Vec<_> =
            self.rules_history.lock().map(|h| h.iter().map(|(_, r)| r.postgres.clone()).collect()).unwrap_or_default();
        given.dedup();
        given
    }

    /// Sets the number of open connections to `address:port`.
    pub fn set_connections(&self, address: Ipv4Addr, port: u16, count: u32) {
        if let Ok(mut g) = self.connections.lock() {
            g.get_or_insert_with(Connections::new).insert((address, port), count);
        }
    }
}

impl NetworkDriver for FakeNetwork {
    async fn apply(&self, config: &NetworkConfig) -> Result<(), NetError> {
        if let Ok(mut g) = self.applied.lock() {
            *g = Some(config.clone());
        }
        Ok(())
    }

    fn netns_path(&self, container_id: &str) -> PathBuf {
        PathBuf::from("/run/fake/netns").join(container_id)
    }

    async fn attach(&self, container_id: &str, address: Ipv4Addr) -> Result<(), NetError> {
        if let Ok(mut g) = self.attached.lock() {
            g.insert(container_id.to_owned(), address);
        }
        Ok(())
    }

    async fn detach(&self, container_id: &str, _address: Option<Ipv4Addr>) -> Result<(), NetError> {
        if let Ok(mut g) = self.attached.lock() {
            g.remove(container_id);
        }
        if let Ok(mut g) = self.detached.lock() {
            g.push(container_id.to_owned());
        }
        Ok(())
    }

    async fn cut(&self, container_id: &str, _address: Ipv4Addr) -> Result<(), NetError> {
        if let Ok(mut g) = self.attached.lock() {
            g.remove(container_id);
        }
        Ok(())
    }

    async fn set_rules(&self, rules: &InstanceRules) -> Result<(), NetError> {
        if let Ok(mut g) = self.rules.lock() {
            *g = Some(rules.clone());
        }
        if let Ok(mut g) = self.rules_history.lock() {
            g.push((step(), rules.clone()));
        }
        Ok(())
    }

    async fn connections(&self, _max_age: Duration) -> Result<Arc<Connections>, NetError> {
        match self.connections.lock().ok().and_then(|g| g.clone()) {
            Some(counts) => Ok(Arc::new(counts)),
            None => Ok(Arc::new(Connections::new())),
        }
    }

    async fn status(&self) -> MeshStatus {
        MeshStatus { public_key: "fake".into(), peers_up: 0 }
    }

    async fn teardown(&self) -> Result<(), NetError> {
        if let Ok(mut g) = self.torn_down.lock() {
            *g = true;
        }
        Ok(())
    }
}

/// Every log line of the test process (agent and fake control plane, debug
/// level, JSON as in production), kept for leak checks; echoed to stderr
/// when `TEST_LOG=1`.
static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

#[derive(Clone)]
struct Capture {
    buf: Arc<Mutex<Vec<u8>>>,
    echo: bool,
}

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.echo {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), bytes);
        }
        self.buf.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The uid and gid a fake workload runs as: the test process's own.
fn process_user() -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| (m.uid(), m.gid())).unwrap_or((0, 0))
}

pub fn init_logs() {
    LOGS.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let capture = Capture { buf: buf.clone(), echo: std::env::var("TEST_LOG").is_ok_and(|v| v == "1") };
        let targets: Targets = "oxarium_node=debug,oxarium_fakecp=debug,warn".parse().unwrap_or_default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_writer(move || capture.clone())
            .with_max_level(tracing::Level::DEBUG)
            .finish()
            .with(targets);
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    });
}

/// Everything logged so far.
pub fn captured_logs() -> String {
    LOGS.get()
        .map(|b| String::from_utf8_lossy(&b.lock().unwrap_or_else(PoisonError::into_inner)).into_owned())
        .unwrap_or_default()
}

/// Polls `check` every 50 ms until it returns `Some` or `timeout` passes.
pub async fn eventually<T>(what: &str, timeout: Duration, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = check() {
            return v;
        }
        if tokio::time::Instant::now() > deadline {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
