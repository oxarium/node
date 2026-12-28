//! Test doubles: an in-memory runtime and network driver with the same
//! observable behaviour as the real drivers (ownership, task lifecycle,
//! exit notifications).

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use nix::fcntl::OFlag;
use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::{Gid, Pid, getgroups};
use oxarium_fakecp::Stream;
use oxarium_node::network::{Connections, Flows, InstanceRules, MeshStatus, NetError, NetworkDriver, PostgresIngress};
use oxarium_node::runtime::{
    BindMount, CreateRequest, Created, ExecOutput, ExecProcess, ExecRequest, Fetched, Helper, IMAGE_TOO_LARGE,
    MountedVolume, NotStarted, ObservedApp, ObservedWorkload, ProcessId, Processes, PullAuth, RuntimeDriver,
    RuntimeError, SandboxCreated, SandboxRequest, StartError, TaskState, TaskStatus, VolumeMount, Window, WorkloadKey,
    WorkloadKind,
};
use oxarium_node::validate::{ImageRef, NetworkConfig, Sandbox};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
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
    pub repeatable: bool,
    /// When its task first started ([`step`]).
    pub first_start: Option<u64>,
}

impl FakeContainer {
    /// One of which nothing else is known. No task of it runs.
    fn bare(key: WorkloadKey, kind: WorkloadKind, image: &str, sandbox: Sandbox, address: Ipv4Addr) -> Self {
        Self {
            key,
            image: image.to_owned(),
            sandbox,
            address: Some(address),
            spec_hash: String::new(),
            task: None,
            starts: 0,
            kind,
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            mounts: Vec::new(),
            volumes: Vec::new(),
            app: ObservedApp::default(),
            user: None,
            locked_down: false,
            pids_limit: 0,
            builder: None,
            repeatable: false,
            first_start: None,
        }
    }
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
    /// Pulls still to come whose transfer breaks off.
    broken_pulls: u32,
    /// How long a pull takes, when that is more than a moment.
    pull_takes: Duration,
    /// Pulls that nobody waited for any more before they were over.
    given_up: u32,
    /// What there is of an image while it comes for a container that is still to be made.
    parts: HashMap<String, Fetched>,
    /// The containers that have something of an image that is not whole.
    fetches: BTreeMap<String, String>,
    /// `(image, registry, token)` of every authenticated pull.
    pull_auth: Vec<(String, String, String)>,
    /// Images that need this bearer token.
    private: HashMap<String, String>,
    stops: Vec<String>,
    /// Containers ended at once ([`RuntimeDriver::end_now`]), in order.
    ends: Vec<String>,
    /// When that was asked of them for the first time ([`step`]).
    first_end: HashMap<String, u64>,
    /// Containers of sandboxes whose program was started, in order.
    sandbox_starts: Vec<String>,
    /// Stops still to refuse: the task goes on running, as a sandbox that
    /// does not end.
    refuse_stops: u32,
    /// Removals still to refuse: the container stays.
    refuse_removals: u32,
    /// How often failed health checks are still the server's ([`RuntimeDriver::stop_unwell`]).
    stand_still: u32,
    /// How long a container that is removed drains first.
    drain: Duration,
    /// When the container of an instance was removed ([`step`]), and the time it was given to end.
    removed: HashMap<String, (u64, Duration)>,
    /// Starts still to come that fail.
    refuse_starts: u32,
    /// Starts still to come whose task ends at once.
    crash_at_start: u32,
    /// What a health command answers. `None`: it does not end by itself.
    answer: Option<Result<(), String>>,
    /// Nobody says in time whether a task runs ([`FakeRuntime::nobody_knows`]).
    nobody_knows: bool,
    /// Every health command that was run, and when.
    checks: Vec<(tokio::time::Instant, String, Vec<String>)>,
    exit_tx: Option<mpsc::Sender<()>>,
}

#[derive(Default)]
pub struct FakeRuntime {
    state: Arc<Mutex<RuntimeState>>,
    only_runc: bool,
    /// Nobody is told how a container stands ([`FakeRuntime::hold_answers`]).
    held: watch::Sender<bool>,
    /// Parent of the fake cgroup directories (`<root>/<container id>`).
    pub cgroup_root: Mutex<Option<PathBuf>>,
    /// The agent's own programs that run beside it.
    helpers: Mutex<BTreeMap<String, Child>>,
    commands: Mutex<Commands>,
    /// The programs in the sandboxes, by their containers.
    inside: Mutex<BTreeMap<String, Arc<Mutex<Inside>>>>,
    /// The file that has what is written in a sandbox.
    pub written: Mutex<Option<PathBuf>>,
}

/// The program in a sandbox. It is the real one, as a process of this machine with nothing around it.
struct Inside {
    program: Child,
    /// The shim's own ends of its pipes. They stay when the agent goes.
    _held: Vec<File>,
    /// What its container says of its end, when somebody else has ended it.
    code: Option<u32>,
}

impl Inside {
    fn start(pipes: &[PathBuf; 3]) -> io::Result<Self> {
        let end = |path: &Path, read: bool| OpenOptions::new().read(read).write(!read).open(path);
        let [input, output, errors] = pipes;
        for path in [output, errors] {
            // Fails when nobody reads; the shim would wait, and so would the test.
            OpenOptions::new().write(true).custom_flags(OFlag::O_NONBLOCK.bits()).open(path)?;
        }
        let both = |path: &PathBuf| OpenOptions::new().read(true).write(true).open(path);
        let held = pipes.iter().map(both).collect::<io::Result<_>>()?;
        let mut program = Command::new(env!("CARGO_BIN_EXE_oxarium-node"));
        program.arg("inside").env_clear().stdin(end(input, true)?);
        let program = program.stdout(end(output, false)?).stderr(end(errors, false)?).spawn()?;
        Ok(Self { program, _held: held, code: None })
    }

    fn end(&mut self, code: u32) {
        self.code.get_or_insert(code);
        let _ = self.program.kill();
    }

    /// Its exit code, once it has ended.
    fn ended(&mut self) -> Option<u32> {
        let status = self.program.try_wait().ok()??;
        self.code.or(exit_code(status))
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        let _ = (self.program.kill(), self.program.wait());
    }
}

/// As a shell says it, and containerd.
fn exit_code(status: ExitStatus) -> Option<u32> {
    let signal = || 128 + status.signal().unwrap_or_default();
    u32::try_from(status.code().unwrap_or_else(signal)).ok()
}

/// What the kernel says of the processes of a container.
fn has_processes(cgroup: &Path, yes: bool) {
    let _ = std::fs::write(cgroup.join("cgroup.events"), format!("populated {}\nfrozen 0\n", u8::from(yes)));
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Says that a sandbox has ended when its program has, unless the runtime is gone before.
fn watch_inside(state: Arc<Mutex<RuntimeState>>, id: String, inside: Weak<Mutex<Inside>>, cgroup: Option<PathBuf>) {
    let exit_code = loop {
        let Some(inside) = inside.upgrade() else { return };
        if let Some(code) = lock(&inside).ended() {
            break code;
        }
        drop(inside);
        std::thread::sleep(Duration::from_millis(10));
    };
    // The kernel knows it first.
    if let Some(cgroup) = cgroup {
        has_processes(&cgroup, false);
    }
    let tell = {
        let mut state = lock(&state);
        if let Some(task) = state.containers.get_mut(&id).and_then(|c| c.task.as_mut()) {
            task.status = TaskStatus::Stopped { exit_code };
        }
        state.exit_tx.clone()
    };
    if let Some(tell) = tell {
        let _ = tell.try_send(());
    }
}

/// A pull that somebody waits for.
struct Transfer<'a> {
    state: &'a Mutex<RuntimeState>,
    is_over: bool,
}

impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        if !self.is_over {
            lock(self.state).given_up += 1;
        }
    }
}

/// The processes beside the first one of a container ([`Processes`]). They are real, on this
/// machine, and have the pipes that the agent has made.
#[derive(Default)]
struct Commands {
    known: BTreeMap<(String, String), Beside>,
    /// The ids of all that were started, in order.
    started: Vec<String>,
    /// The sizes that their terminals got, in order.
    sizes: Vec<(String, Window)>,
    missing: HashSet<String>,
    silent: Option<Silent>,
}

/// Where the runtime does not answer any more: the agent ends before it hears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Silent {
    BeforeStart,
    AfterStart,
    BeforeForget,
}

struct Beside {
    what: ExecProcess,
    child: Option<Child>,
    /// The shim's own ends of the pipes. It stays when the agent goes.
    held: Vec<File>,
    stdin: Option<File>,
    ended: Option<u32>,
}

impl Beside {
    fn start(&mut self) -> io::Result<()> {
        let end = |path: &Path, read: bool| OpenOptions::new().read(read).write(!read).open(path);
        // There is no real terminal. But one has one stream.
        let stderr = if self.what.terminal.is_some() { &self.what.stdout } else { &self.what.stderr };
        for path in [&self.what.stdout, stderr] {
            // Fails when nobody reads; the shim would wait, and so would the test.
            OpenOptions::new().write(true).custom_flags(OFlag::O_NONBLOCK.bits()).open(path)?;
        }
        let mut command = Command::new(&self.what.args[0]);
        command.args(&self.what.args[1..]).env_clear().env("PATH", "/usr/bin:/bin").process_group(0);
        command.envs(self.what.env.iter().map(|(name, value)| (name, value.expose())));
        command.stdin(Stdio::null());
        if let Some(path) = &self.what.stdin {
            // With both ends in one hand, neither of the others has to wait.
            let _both = OpenOptions::new().read(true).write(true).open(path)?;
            command.stdin(end(path, true)?);
            self.stdin = Some(end(path, false)?);
        }
        command.stdout(end(&self.what.stdout, false)?).stderr(end(stderr, false)?);
        self.held = vec![end(&self.what.stdout, true)?, end(stderr, true)?];
        self.child = Some(command.spawn()?);
        Ok(())
    }

    fn status(&mut self) -> TaskStatus {
        let Some(child) = &mut self.child else { return TaskStatus::Created };
        if self.ended.is_none()
            && let Ok(Some(status)) = child.try_wait()
        {
            self.ended = exit_code(status);
            (self.held, self.stdin) = (Vec::new(), None);
        }
        self.ended.map_or(TaskStatus::Running, |exit_code| TaskStatus::Stopped { exit_code })
    }

    fn pid(&self) -> Option<Pid> {
        Some(Pid::from_raw(i32::try_from(self.child.as_ref()?.id()).ok()?))
    }
}

/// Its children with it.
impl Drop for Beside {
    fn drop(&mut self) {
        if let Some(pid) = self.pid() {
            let _ = killpg(pid, Signal::SIGKILL);
        }
        if let Some(child) = &mut self.child {
            let _ = child.wait();
        }
    }
}

impl FakeRuntime {
    /// That of a server that has runc alone.
    pub fn without_gvisor() -> Self {
        Self { only_runc: true, ..Self::default() }
    }

    fn with<T>(&self, f: impl FnOnce(&mut RuntimeState) -> T) -> T {
        match self.state.lock() {
            Ok(mut s) => f(&mut s),
            Err(p) => f(&mut p.into_inner()),
        }
    }

    fn commands(&self) -> MutexGuard<'_, Commands> {
        self.commands.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn command<T>(&self, id: &ProcessId, f: impl FnOnce(&mut Beside) -> T) -> Option<T> {
        self.commands().known.get_mut(&(id.container_id.clone(), id.exec_id.clone())).map(f)
    }

    /// The ids of the commands that were started, in order.
    pub fn started_commands(&self) -> Vec<String> {
        self.commands().started.clone()
    }

    /// The ids of the commands that were not forgotten yet.
    pub fn known_commands(&self) -> Vec<String> {
        self.commands().known.keys().map(|(_, id)| id.clone()).collect()
    }

    /// Columns and rows that the terminal of a command got, in order.
    pub fn sizes(&self, id: &str) -> Vec<(u16, u16)> {
        let commands = self.commands();
        let own = commands.sizes.iter().filter(|(other, _)| other == id);
        own.map(|(_, window)| (window.cols, window.rows)).collect()
    }

    /// No container has these programs.
    pub fn without(&self, programs: &[&str]) {
        self.commands().missing = programs.iter().map(|&name| name.to_owned()).collect();
    }

    /// `None`: it answers again.
    pub fn silence(&self, at: Option<Silent>) {
        self.commands().silent = at;
    }

    async fn unless(&self, silent: Silent) {
        if self.commands().silent == Some(silent) {
            std::future::pending::<()>().await;
        }
    }

    /// The task of a container ends, and all that ran beside it.
    fn end_commands(&self, container_id: &str) {
        for (_, beside) in self.commands().known.iter().filter(|((container, _), _)| container == container_id) {
            if let Some(pid) = beside.pid() {
                let _ = killpg(pid, Signal::SIGKILL);
            }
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

    /// The transfers of the next `n` pulls break off.
    pub fn break_pulls(&self, n: u32) {
        self.with(|s| s.broken_pulls = n);
    }

    /// Pulls take so long from now on.
    pub fn pulls_take(&self, time: Duration) {
        self.with(|s| s.pull_takes = time);
    }

    /// Pulls that nobody waited for any more before they were over.
    pub fn given_up(&self) -> u32 {
        self.with(|s| s.given_up)
    }

    /// So much there is of this image from now on while it comes.
    pub fn has_come(&self, image: &str, part: Fetched) {
        self.with(|s| s.parts.insert(image.to_owned(), part));
    }

    /// The containers that have something of an image that is not whole.
    pub fn fetches(&self) -> Vec<String> {
        self.with(|s| s.fetches.keys().cloned().collect())
    }

    /// This image is there.
    pub fn put_image(&self, image: &str) {
        self.with(|s| s.images.insert(image.to_owned()));
    }

    /// The containers of the sandboxes whose program was started, in order.
    pub fn sandbox_starts(&self) -> Vec<String> {
        self.with(|s| s.sandbox_starts.clone())
    }

    /// When a container was to be ended at once for the first time.
    pub fn first_end(&self, container_id: &str) -> Option<u64> {
        self.with(|s| s.first_end.get(container_id).copied())
    }

    /// The next `n` removals of a container fail.
    pub fn refuse_removals(&self, n: u32) {
        self.with(|s| s.refuse_removals = n);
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

    /// From now on nobody says in time whether a task runs, as on a server that is short of everything.
    pub fn nobody_knows(&self, unknown: bool) {
        self.with(|s| s.nobody_knows = unknown);
    }

    /// From now on whoever asks how a container stands waits for the answer, as on a server without memory. `false`: all of
    /// them get it.
    pub fn hold_answers(&self, hold: bool) {
        self.held.send_replace(hold);
    }

    fn observed(s: &RuntimeState, id: &str, c: &FakeContainer) -> ObservedWorkload {
        let unknown = TaskState { pid: 0, status: TaskStatus::Unknown, exited_at: None };
        ObservedWorkload {
            key: c.key.clone(),
            container_id: id.to_owned(),
            image: c.image.clone(),
            sandbox: c.sandbox,
            address: c.address,
            spec_hash: c.spec_hash.clone(),
            task: c.task.clone().map(|task| if s.nobody_knows { unknown } else { task }),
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
            let image = "oxarium-registry:5000/oxarium/postgres:18.7-1";
            let container = FakeContainer {
                task: Some(TaskState { pid: 100_000 + s.next_pid, status: TaskStatus::Running, exited_at: None }),
                starts: 1,
                locked_down: true,
                ..FakeContainer::bare(key.clone(), WorkloadKind::Postgres, image, Sandbox::Runc, address)
            };
            s.containers.insert(key.container_id(), container);
        });
    }

    /// The next `n` starts fail.
    pub fn refuse_starts(&self, n: u32) {
        self.with(|s| s.refuse_starts = n);
    }

    /// The tasks of the next `n` starts end at once.
    pub fn crash_at_start(&self, n: u32) {
        self.with(|s| s.crash_at_start = n);
    }

    /// The next `n` stops fail and leave the task running.
    pub fn refuse_stops(&self, n: u32) {
        self.with(|s| s.refuse_stops = n);
    }

    /// The next `n` times that health checks have failed, the server has stood still.
    pub fn stand_still(&self, n: u32) {
        self.with(|s| s.stand_still = n);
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
        if let Some(inside) = lock(&self.inside).get(container_id) {
            // The rest follows when it has.
            lock(inside).end(exit_code);
            return;
        }
        let tx = self.with(|s| {
            if let Some(c) = s.containers.get_mut(container_id)
                && let Some(task) = c.task.as_mut()
            {
                task.status = TaskStatus::Stopped { exit_code };
            }
            s.exit_tx.clone()
        });
        self.end_commands(container_id);
        if let Some(tx) = tx {
            let _ = tx.try_send(());
        }
    }
}

impl RuntimeDriver for FakeRuntime {
    fn sandbox_available(&self, sandbox: Sandbox) -> bool {
        sandbox == Sandbox::Runc || !self.only_runc
    }

    async fn list(&self) -> Result<Vec<ObservedWorkload>, RuntimeError> {
        Ok(self.with(|s| s.containers.iter().map(|(id, c)| Self::observed(s, id, c)).collect()))
    }

    async fn image_ready(&self, image: &ImageRef) -> Result<bool, RuntimeError> {
        Ok(self.with(|s| s.images.contains(image.as_str())))
    }

    async fn pull(&self, image: &ImageRef, auth: Option<&PullAuth>) -> Result<(), RuntimeError> {
        let mut transfer = Transfer { state: &self.state, is_over: false };
        tokio::time::sleep(self.with(|s| s.pull_takes).max(Duration::from_millis(50))).await;
        transfer.is_over = true;
        self.with(|s| {
            s.pulls += 1;
            if s.broken_pulls > 0 {
                s.broken_pulls -= 1;
                return Err(RuntimeError::Transfer(format!("pull {image}: read: connection reset by peer")));
            }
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

    async fn fetch(
        &self,
        image: &ImageRef,
        auth: Option<&PullAuth>,
        container_id: &str,
        most: Fetched,
    ) -> Result<(), RuntimeError> {
        self.with(|s| s.fetches.insert(container_id.to_owned(), image.as_str().to_owned()));
        self.pull(image, auth).await?;
        if self.fetched(container_id).await?.exceeds(&most) {
            self.with(|s| s.images.remove(image.as_str()));
            return Err(RuntimeError::Invalid(IMAGE_TOO_LARGE.to_owned()));
        }
        self.with(|s| s.fetches.remove(container_id));
        Ok(())
    }

    async fn fetched(&self, container_id: &str) -> Result<Fetched, RuntimeError> {
        let part = self.with(|s| s.fetches.get(container_id).and_then(|image| s.parts.get(image)).copied());
        Ok(part.unwrap_or_default())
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
                builder: r.builder.clone(),
                repeatable: r.repeatable,
                first_start: None,
            });
        });
        // The workload "runs" as the test process (identity files are
        // chowned to it).
        let me = process_user();
        Ok(Created { uid: me.0, gid: me.1 })
    }

    async fn inspect(&self, container_id: &str) -> Result<Option<ObservedWorkload>, RuntimeError> {
        let _ = self.held.subscribe().wait_for(|held| !held).await;
        Ok(self.with(|s| s.containers.get(container_id).map(|c| Self::observed(s, container_id, c))))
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
        self.commands().known.retain(|(container, _), _| container != container_id);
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
            // As the real one: a task that does not say that it runs is ended first.
            if let Some(TaskState { status: TaskStatus::Running, pid, .. }) = c.task
                && !s.nobody_knows
            {
                return Ok((pid, false));
            }
            if s.refuse_starts > 0 {
                s.refuse_starts -= 1;
                return Err(RuntimeError::Other(format!("{container_id} did not start")));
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

    async fn stop_unwell(
        &self,
        container_id: &str,
        timeout: Duration,
        _since: tokio::time::Instant,
    ) -> Result<bool, RuntimeError> {
        let still = self.with(|s| {
            let still = s.stand_still > 0;
            s.stand_still = s.stand_still.saturating_sub(1);
            still
        });
        if still { Ok(false) } else { self.stop(container_id, timeout).await.map(|()| true) }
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
        })?;
        self.commands().known.retain(|(container, _), _| container != container_id);
        Ok(())
    }

    async fn end_now(&self, container_id: &str) -> Result<(), RuntimeError> {
        self.with(|s| {
            s.ends.push(container_id.to_owned());
            s.first_end.entry(container_id.to_owned()).or_insert_with(step);
        });
        // As the kernel's SIGKILL: 128 + 9.
        self.crash(container_id, 137);
        while self.task_running(container_id) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(())
    }

    fn kill_first(&self, container_id: &str) -> bool {
        let runs = self.task_running(container_id);
        if runs {
            self.crash(container_id, 137);
        }
        runs
    }

    async fn remove(&self, container_id: &str, timeout: Duration) -> Result<(), RuntimeError> {
        tokio::time::sleep(self.with(|s| s.drain)).await;
        self.with(|s| {
            if s.refuse_removals > 0 && s.containers.contains_key(container_id) {
                s.refuse_removals -= 1;
                return Err(RuntimeError::Other(format!("{container_id} is still in use")));
            }
            if let Some(c) = s.containers.remove(container_id) {
                s.removed.insert(c.key.instance_id, (step(), timeout));
            }
            s.fetches.remove(container_id);
            Ok(())
        })?;
        self.commands().known.retain(|(container, _), _| container != container_id);
        if lock(&self.inside).remove(container_id).is_some()
            && let Some(cgroup) = self.cgroup_dir(container_id)
        {
            let _ = std::fs::remove_dir_all(cgroup);
        }
        Ok(())
    }

    async fn create_sandbox(&self, request: &SandboxRequest) -> Result<SandboxCreated, RuntimeError> {
        let id = oxarium_node::sandbox::container_id(&request.instance_id);
        let (key, image) = (WorkloadKey::new(request.instance_id.clone(), 0), request.image.as_str());
        let new = || FakeContainer {
            pids_limit: request.resources.pids,
            ..FakeContainer::bare(key, WorkloadKind::Sandbox, image, Sandbox::Gvisor, request.address)
        };
        self.with(|s| {
            s.containers.entry(id).or_insert_with(new);
        });
        let (uid, gid) = process_user();
        // Whoever is not root cannot give them up.
        let groups = getgroups().unwrap_or_default().into_iter().map(Gid::as_raw).collect();
        let env = vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        Ok(SandboxCreated { uid, gid, groups, env, written: lock(&self.written).clone() })
    }

    async fn start_sandbox(&self, container_id: &str, pipes: &[PathBuf; 3]) -> Result<u32, RuntimeError> {
        let inside = Inside::start(pipes).map_err(|e| RuntimeError::Other(format!("{container_id}: {e}")))?;
        let pid = inside.program.id();
        let cgroup = self.cgroup_dir(container_id);
        if let Some(cgroup) = &cgroup {
            let _ = std::fs::create_dir_all(cgroup);
            has_processes(cgroup, true);
        }
        let is_there = self.with(|s| {
            let Some(c) = s.containers.get_mut(container_id) else { return false };
            c.task = Some(TaskState { pid, status: TaskStatus::Running, exited_at: None });
            c.starts += 1;
            c.first_start.get_or_insert_with(step);
            s.sandbox_starts.push(container_id.to_owned());
            true
        });
        if !is_there {
            return Err(RuntimeError::NotFound(container_id.to_owned()));
        }
        let inside = Arc::new(Mutex::new(inside));
        let (state, id, watched) = (self.state.clone(), container_id.to_owned(), Arc::downgrade(&inside));
        lock(&self.inside).insert(id.clone(), inside);
        std::thread::spawn(move || watch_inside(state, id, watched, cgroup));
        Ok(pid)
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

impl Processes for FakeRuntime {
    async fn task_mark(&self, container_id: &str) -> Result<Option<String>, RuntimeError> {
        let task = self.with(|s| s.containers.get(container_id)?.task.clone());
        Ok(task.filter(|task| task.status == TaskStatus::Running).map(|task| task.pid.to_string()))
    }

    fn task_ends(&self, container_id: &str, mark: &str) -> bool {
        let runs = |task: &TaskState| task.status == TaskStatus::Running && task.pid.to_string() == mark;
        !self.with(|s| s.containers.get(container_id).and_then(|c| c.task.as_ref()).is_some_and(runs))
    }

    async fn make_process(&self, id: &ProcessId, process: &ExecProcess) -> Result<(), StartError> {
        if !self.task_running(&id.container_id) {
            return Err(StartError::new(NotStarted::NotRunning, "no running task"));
        }
        let key = (id.container_id.clone(), id.exec_id.clone());
        let mounts = self.with(|s| s.containers.get(&id.container_id).map(|c| c.mounts.clone())).unwrap_or_default();
        let mut commands = self.commands();
        if commands.known.contains_key(&key) {
            return Err(StartError::new(NotStarted::Unknown, "already exists"));
        }
        // There is no container: `--option=/a/path/of/its` means the place where that really is.
        let mut what = process.clone();
        for BindMount { source, destination, .. } in &mounts {
            for arg in &mut what.args {
                *arg = arg.replace(&format!("={destination}/"), &format!("={}/", source.display()));
            }
        }
        let beside = Beside { what, child: None, held: Vec::new(), stdin: None, ended: None };
        commands.known.insert(key, beside);
        Ok(())
    }

    async fn start_process(
        &self,
        id: &ProcessId,
        program: &str,
        _until: tokio::time::Instant,
    ) -> Result<(), StartError> {
        self.unless(Silent::BeforeStart).await;
        if self.commands().missing.contains(program) {
            return Err(StartError::new(NotStarted::NoProgram, format!("{program}: not found")));
        }
        let started = self.command(id, Beside::start);
        let started = started.ok_or_else(|| StartError::new(NotStarted::NotRunning, "no such process"))?;
        started.map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => {
                StartError::new(NotStarted::NoProgram, e.to_string())
            }
            _ => StartError::new(NotStarted::Failed, e.to_string()),
        })?;
        self.commands().started.push(id.exec_id.clone());
        self.unless(Silent::AfterStart).await;
        Ok(())
    }

    async fn process_state(&self, id: &ProcessId) -> Result<Option<TaskStatus>, RuntimeError> {
        Ok(self.command(id, Beside::status))
    }

    async fn wait_process(&self, id: &ProcessId) -> Result<u32, RuntimeError> {
        loop {
            match self.command(id, Beside::status) {
                Some(TaskStatus::Stopped { exit_code }) => return Ok(exit_code),
                Some(TaskStatus::Running) => tokio::time::sleep(Duration::from_millis(5)).await,
                Some(_) => return Err(RuntimeError::Other("it did not run".into())),
                None => return Err(RuntimeError::NotFound(id.exec_id.clone())),
            }
        }
    }

    async fn signal_process(&self, id: &ProcessId, signal: u32) -> Result<(), RuntimeError> {
        let signal = i32::try_from(signal).ok().and_then(|n| Signal::try_from(n).ok());
        let sent = self.command(id, |beside| match beside.status() {
            TaskStatus::Running => kill(beside.pid()?, signal).ok(),
            _ => None,
        });
        sent.flatten().ok_or_else(|| RuntimeError::NotFound(id.exec_id.clone()))
    }

    async fn resize_process(&self, id: &ProcessId, window: Window) -> Result<(), RuntimeError> {
        if self.command(id, Beside::status) != Some(TaskStatus::Running) {
            return Err(RuntimeError::NotFound(id.exec_id.clone()));
        }
        self.commands().sizes.push((id.exec_id.clone(), window));
        Ok(())
    }

    async fn close_stdin(&self, id: &ProcessId) -> Result<(), RuntimeError> {
        self.command(id, |beside| beside.stdin = None).ok_or_else(|| RuntimeError::NotFound(id.exec_id.clone()))
    }

    async fn forget_process(&self, id: &ProcessId) -> Result<(), RuntimeError> {
        self.unless(Silent::BeforeForget).await;
        if self.command(id, Beside::status) == Some(TaskStatus::Running) {
            return Err(RuntimeError::Other("it runs".into()));
        }
        self.commands().known.remove(&(id.container_id.clone(), id.exec_id.clone()));
        Ok(())
    }
}

#[derive(Default)]
pub struct FakeNetwork {
    pub applied: Mutex<Option<NetworkConfig>>,
    pub attached: Mutex<HashMap<String, Ipv4Addr>>,
    /// Those that were attached without a way out, in order.
    pub closed: Mutex<Vec<String>>,
    pub torn_down: Mutex<bool>,
    pub rules: Mutex<Option<InstanceRules>>,
    /// Every set of rules handed over, with its [`step`].
    pub rules_history: Mutex<Vec<(u64, InstanceRules)>>,
    /// Containers whose network was detached, in order.
    pub detached: Mutex<Vec<String>>,
    /// Containers whose connections were closed before that, in order, with the [`step`].
    pub cuts: Mutex<Vec<(u64, String)>>,
    /// The firewall takes no rules of sandboxes.
    pub refuses_sandboxes: Mutex<bool>,
    /// Connections by (address, port); `None` = cannot be counted.
    pub connections: Mutex<Option<Connections>>,
    /// The kernel cannot hold an instance to a number of them.
    pub no_connection_limit: Mutex<bool>,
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
        self.set_flows(address, port, Flows { open: count, ended: 0 });
    }

    /// Sets what the connections to `address:port` are.
    pub fn set_flows(&self, address: Ipv4Addr, port: u16, flows: Flows) {
        if let Ok(mut g) = self.connections.lock() {
            g.get_or_insert_with(Connections::new).insert((address, port), flows);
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

    async fn attach_closed(&self, container_id: &str, address: Ipv4Addr) -> Result<(), NetError> {
        self.closed.lock().map(|mut closed| closed.push(container_id.to_owned())).unwrap_or_default();
        self.attach(container_id, address).await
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
        lock(&self.cuts).push((step(), container_id.to_owned()));
        Ok(())
    }

    async fn set_rules(&self, rules: &InstanceRules) -> Result<(), NetError> {
        if !rules.sandboxes.is_empty() && *lock(&self.refuses_sandboxes) {
            return Err(NetError("the firewall does not take them".to_owned()));
        }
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

    async fn counts_connections(&self) -> Result<bool, NetError> {
        Ok(!self.no_connection_limit.lock().is_ok_and(|no| *no))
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

/// How long a client waits for anything that is to come.
const CLIENT_WAITS: Duration = Duration::from_secs(60);

/// The client in front of a command, with the console between it and the agent.
pub struct Client {
    hears: Hears,
    types: Types,
}

/// What a client hears.
pub struct Hears {
    from: ReadHalf<Stream>,
    /// What the command has written so far.
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// What the agent has said beside that.
    pub told: Vec<Value>,
    pub files: Vec<Came>,
}

/// A file that has come out of a sandbox, or what is in a folder.
#[derive(Debug, PartialEq, Eq)]
pub struct Came {
    pub said: Value,
    pub bytes: Vec<u8>,
    /// Its end has come too.
    pub whole: bool,
}

/// What a client sends.
pub struct Types(WriteHalf<Stream>);

impl std::ops::Deref for Client {
    type Target = Hears;
    fn deref(&self) -> &Hears {
        &self.hears
    }
}

impl std::ops::DerefMut for Client {
    fn deref_mut(&mut self) -> &mut Hears {
        &mut self.hears
    }
}

impl Client {
    pub async fn joined(stream: oneshot::Receiver<Stream>) -> Self {
        let stream = tokio::time::timeout(CLIENT_WAITS, stream).await;
        let Ok(Ok(stream)) = stream else { panic!("the agent does not come") };
        let (from, to) = tokio::io::split(stream);
        let hears = Hears { from, stdout: Vec::new(), stderr: Vec::new(), told: Vec::new(), files: Vec::new() };
        Self { hears, types: Types(to) }
    }

    /// For one that sends and hears at the same time.
    pub fn apart(self) -> (Hears, Types) {
        (self.hears, self.types)
    }

    pub async fn send(&mut self, channel: u8, content: &[u8]) {
        self.types.send(channel, content).await;
    }

    pub async fn types(&mut self, text: &str) {
        self.send(0, text.as_bytes()).await;
    }

    pub async fn says(&mut self, what: Value) {
        self.send(3, what.to_string().as_bytes()).await;
    }

    /// Has a file for a sandbox.
    pub async fn brings(&mut self, path: &str, bytes: &[u8]) {
        self.says(serde_json::json!({ "file": { "path": path, "bytes": bytes.len() } })).await;
        for part in bytes.chunks(32 * 1024).chain([&[][..]]) {
            self.send(4, part).await;
        }
    }
}

impl Types {
    pub async fn send(&mut self, channel: u8, content: &[u8]) {
        let mut piece = vec![channel];
        piece.extend(u32::try_from(content.len()).unwrap_or(u32::MAX).to_be_bytes());
        piece.extend(content);
        let sent = async {
            self.0.write_all(&piece).await?;
            self.0.flush().await
        };
        let sent = tokio::time::timeout(CLIENT_WAITS, sent).await;
        assert!(matches!(sent, Ok(Ok(()))), "the agent takes nothing: {sent:?}");
    }
}

impl Hears {
    /// The next piece. `None`: the agent has closed its side, or is gone.
    async fn piece(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut head = [0; 5];
        self.from.read_exact(&mut head).await.ok()?;
        let [channel, length @ ..] = head;
        let length = u32::from_be_bytes(length);
        let least = if channel == 4 { 0 } else { 1 };
        assert!((least..=32 * 1024).contains(&length), "a piece of {length} bytes on channel {channel}");
        let mut content = vec![0; length as usize];
        self.from.read_exact(&mut content).await.ok()?;
        Some((channel, content))
    }

    /// Takes the next piece. `false`: there is none.
    async fn next(&mut self) -> bool {
        let piece = tokio::time::timeout(CLIENT_WAITS, self.piece()).await;
        match piece.unwrap_or_else(|_| panic!("nothing comes any more after {}", self.last())) {
            Some((1, content)) => self.stdout.extend(content),
            Some((2, content)) => self.stderr.extend(content),
            Some((4, content)) => {
                let file = self.files.last_mut().filter(|file| !file.whole);
                let file = file.unwrap_or_else(|| panic!("{} bytes of no file", content.len()));
                file.whole = content.is_empty();
                file.bytes.extend(content);
            }
            Some((channel, content)) => {
                assert_eq!(channel, 3);
                let said: Value = serde_json::from_slice(&content).unwrap_or_else(|e| panic!("{e}"));
                if said.get("file").is_some() || said.get("folder").is_some() {
                    assert!(self.files.last().is_none_or(|file| file.whole), "the one before it has no end: {said}");
                    let whole = !said["file"]["left_out"].is_null();
                    self.files.push(Came { said, bytes: Vec::new(), whole });
                } else {
                    self.told.push(said);
                }
            }
            None => return false,
        }
        true
    }

    fn last(&self) -> String {
        let text = &self.stdout[self.stdout.len().saturating_sub(2000)..];
        format!("{:?} and {:?}", String::from_utf8_lossy(text), self.told)
    }

    /// Whether the command has written this so far, on whichever stream.
    pub fn has(&self, text: &str) -> bool {
        let there = |bytes: &[u8]| bytes.windows(text.len()).any(|part| part == text.as_bytes());
        there(&self.stdout) || there(&self.stderr)
    }

    pub async fn sees(&mut self, text: &str) {
        while !self.has(text) {
            assert!(self.next().await, "no {text:?} after {}", self.last());
        }
    }

    /// Reads all that comes, and says how the command ended. `None`: nobody has said so.
    pub async fn end(&mut self) -> Option<Value> {
        while self.next().await {}
        Some(self.told.last()?.get("ended")?.clone())
    }
}

/// A runtime with one thread, as the agent's program has it, for an agent that ends as a process
/// that is killed: in the middle of whatever it does.
pub struct Mortal {
    pub handle: tokio::runtime::Handle,
    lives: Option<(oneshot::Sender<()>, std::thread::JoinHandle<()>)>,
}

impl Mortal {
    pub fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
        let runtime = runtime.unwrap_or_else(|e| panic!("a runtime: {e}"));
        let handle = runtime.handle().clone();
        let (kill, killed) = oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = runtime.block_on(killed);
            runtime.shutdown_timeout(Duration::from_secs(20));
        });
        Self { handle, lives: Some((kill, thread)) }
    }
}

impl Drop for Mortal {
    fn drop(&mut self) {
        if let Some((kill, thread)) = self.lives.take() {
            drop(kill);
            let _ = tokio::task::block_in_place(|| thread.join());
        }
    }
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
