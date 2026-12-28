//! Runtime driver: runs instance containers.
//!
//! The reconciler talks to a [`RuntimeDriver`]; the production driver is
//! [`containerd::Containerd`] (containerd gRPC API, dedicated namespace,
//! runc or the gVisor `runsc` shim). Firecracker can be added later as
//! another implementation. Everything a driver creates carries the
//! ownership labels below and lives in the agent's own namespace, so the
//! agent never touches workloads it did not create.

pub mod containerd;
pub mod idle;
mod process;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;

pub use self::process::{ExecProcess, NotStarted, ProcessId, Processes, StartError, Window};
use crate::secret::Secret;
use crate::validate::{ContainerSpec, ImageRef, Sandbox};

pub const LABEL_MANAGED: &str = "oxarium.managed";
pub const LABEL_INSTANCE: &str = "oxarium.instance";
pub const LABEL_GENERATION: &str = "oxarium.generation";
pub const LABEL_ADDRESS: &str = "oxarium.address";
pub const LABEL_SPEC_HASH: &str = "oxarium.spec-hash";
pub const LABEL_SANDBOX: &str = "oxarium.sandbox";
pub const LABEL_KIND: &str = "oxarium.kind";
pub const LABEL_USER: &str = "oxarium.user";
pub const LABEL_VOLUME: &str = "oxarium.volume";
/// The volumes of an app's container ([`MountedVolume`]).
pub const LABEL_VOLUMES: &str = "oxarium.volumes";
/// The service that an app's container is of.
pub const LABEL_SERVICE: &str = "oxarium.service";
/// Seconds that an app's container gets to end by itself.
pub const LABEL_STOP_GRACE: &str = "oxarium.stop-grace";
/// The signal that asks a container's first process to end. Without it all of them get SIGTERM.
pub const LABEL_STOP_SIGNAL: &str = "oxarium.stop-signal";

/// What a container runs (recorded as a label so an agent restart knows how
/// to stop it: a Postgres server gets a clean shutdown, not SIGKILL).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WorkloadKind {
    #[default]
    Container,
    Postgres,
    /// A container supervised by [`crate::app`] (sleep, cron, one-off).
    App,
    /// One for code that nobody has read yet ([`crate::sandbox`]).
    Sandbox,
}

impl WorkloadKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Postgres => "postgres",
            Self::App => "app",
            Self::Sandbox => "sandbox",
        }
    }

    pub fn from_label(label: Option<&str>) -> Self {
        match label {
            Some("postgres") => Self::Postgres,
            Some("app") => Self::App,
            Some("sandbox") => Self::Sandbox,
            _ => Self::Container,
        }
    }
}

/// Bearer credential for pulls from one registry (`image_pull` of an app
/// spec). Sent only to that registry; never logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullAuth {
    /// `host[:port]`.
    pub registry: String,
    pub token: Secret,
}

/// One container = one generation of one instance.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkloadKey {
    pub instance_id: String,
    pub generation: u64,
}

impl WorkloadKey {
    pub fn new(instance_id: impl Into<String>, generation: u64) -> Self {
        Self { instance_id: instance_id.into(), generation }
    }

    /// `i-<uuid>-g<generation>`: valid as a containerd id, a cgroup name and
    /// a file name (the instance id is a validated UUID).
    pub fn container_id(&self) -> String {
        format!("i-{}-g{}", self.instance_id, self.generation)
    }
}

impl fmt::Display for WorkloadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.instance_id, self.generation)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskStatus {
    Created,
    Running,
    Paused,
    Stopped { exit_code: u32 },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskState {
    pub pid: u32,
    pub status: TaskStatus,
    pub exited_at: Option<OffsetDateTime>,
}

impl TaskState {
    /// Nobody has said how it is.
    pub const UNKNOWN: Self = Self { pid: 0, status: TaskStatus::Unknown, exited_at: None };
}

/// A container the driver found (and owns).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedWorkload {
    pub key: WorkloadKey,
    pub container_id: String,
    pub image: String,
    pub sandbox: Sandbox,
    pub address: Option<Ipv4Addr>,
    pub spec_hash: String,
    pub task: Option<TaskState>,
    pub kind: WorkloadKind,
    /// uid/gid the process runs as (recorded at creation).
    pub user: Option<(u32, u32)>,
    pub volume: Option<String>,
    /// What an app's container says of itself.
    pub app: ObservedApp,
}

/// Recorded on an app's container: the agent that removes it may not have its spec any more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedApp {
    pub service: Option<String>,
    pub volumes: Vec<MountedVolume>,
    pub stop_grace_s: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountedVolume {
    pub id: String,
    pub read_only: bool,
}

impl MountedVolume {
    /// `<id>:rw,<id>:ro`
    pub fn label(volumes: &[VolumeMount]) -> String {
        let one = |v: &VolumeMount| format!("{}:{}", v.volume.id, if v.volume.read_only { "ro" } else { "rw" });
        volumes.iter().map(one).collect::<Vec<_>>().join(",")
    }

    pub fn from_label(label: &str) -> Vec<Self> {
        let one = |entry: &str| {
            let (id, access) = entry.split_once(':')?;
            Some(Self { id: id.to_owned(), read_only: access == "ro" })
        };
        label.split(',').filter_map(one).collect()
    }
}

impl ObservedWorkload {
    /// Whether it runs. `None`: nobody knows. containerd gives a shim two seconds to say it, and on a server that is short
    /// of everything that is not enough.
    pub fn runs(&self) -> Option<bool> {
        match self.task.as_ref().map(|task| task.status) {
            Some(TaskStatus::Unknown) => None,
            status => Some(matches!(status, Some(TaskStatus::Running | TaskStatus::Paused))),
        }
    }

    pub fn is_running(&self) -> bool {
        self.runs() == Some(true)
    }

    /// Whether a process of it may still be at work: also when its shim did not say.
    pub fn may_run(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !matches!(task.status, TaskStatus::Stopped { .. }))
    }
}

/// An extra bind mount (volume, identity files).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindMount {
    pub source: PathBuf,
    pub destination: String,
    pub read_only: bool,
}

/// A volume of an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeMount {
    /// The volume's own directory on the server; the container gets the one in it that
    /// [`crate::storage::app`] fills.
    pub directory: PathBuf,
    pub volume: crate::app::container::Volume,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkloadNetwork {
    /// Own network namespace (pinned by the network driver) with an
    /// instance address on the bridge.
    Bridge { address: Ipv4Addr, netns_path: PathBuf },
    /// The node's network namespace.
    Host,
}

/// Everything needed to create the container of one instance generation.
#[derive(Clone, Debug)]
pub struct CreateRequest {
    pub key: WorkloadKey,
    pub spec: ContainerSpec,
    pub spec_hash: String,
    pub network: WorkloadNetwork,
    pub hostname: String,
    /// Directory with `resolv.conf`, `hosts`, `hostname` bind-mounted
    /// read-only into the container.
    pub etc_dir: PathBuf,
    pub pids_limit: u32,
    pub kind: WorkloadKind,
    pub mounts: Vec<BindMount>,
    pub volumes: Vec<VolumeMount>,
    /// Overrides the image's USER.
    pub user: Option<(u32, u32)>,
    /// No capabilities at all, read-only root filesystem with a private
    /// `/tmp` (used for Postgres, which needs neither).
    pub locked_down: bool,
    pub volume: Option<String>,
    /// The profile of a `build` instance instead of the usual hardening.
    pub builder: Option<BuilderProfile>,
    /// What it does can be done again later: a build, or a look at a backup in a copy of the database. When memory
    /// runs out, it goes first.
    pub repeatable: bool,
}

/// How the builder image runs: as the root of its gVisor sandbox, with what
/// BuildKit needs there to run each step in a container of its own (mounts,
/// namespaces, no seccomp filter), and with a file system for its layers that
/// is the sandbox's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuilderProfile {
    pub cpu_weight: u32,
    /// The folder on the node that holds that file system, as one file.
    pub workspace: PathBuf,
    /// How much fits into it.
    pub workspace_bytes: u64,
}

impl CreateRequest {
    pub fn address(&self) -> Option<Ipv4Addr> {
        match &self.network {
            WorkloadNetwork::Bridge { address, .. } => Some(*address),
            WorkloadNetwork::Host => None,
        }
    }
}

/// What `create` resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Created {
    pub uid: u32,
    pub gid: u32,
}

/// The container of a sandbox. Nothing of what its commands are given stands here: containerd would keep it.
#[derive(Clone, Debug)]
pub struct SandboxRequest {
    pub instance_id: String,
    pub image: ImageRef,
    pub resources: crate::sandbox::spec::Resources,
    pub address: Ipv4Addr,
    pub netns_path: PathBuf,
    /// As [`CreateRequest::etc_dir`].
    pub etc_dir: PathBuf,
}

/// What there is of an image that still comes ([`RuntimeDriver::fetched`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fetched {
    /// The bytes of its layers.
    pub packed: u64,
    /// The bytes that have come out of them.
    pub unpacked: u64,
    /// And the files, with the folders.
    pub files: u64,
}

impl Fetched {
    pub fn exceeds(&self, most: &Self) -> bool {
        self.packed > most.packed || self.unpacked > most.unpacked || self.files > most.files
    }
}

/// Why an image is refused that has more than it may.
pub const IMAGE_TOO_LARGE: &str = "image_too_large";

/// What its image says about whoever runs in it, and where the server has what is written there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SandboxCreated {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    /// The image's variables, and a `PATH` in any case.
    pub env: Vec<(String, String)>,
    /// The one file that has it all. It is there while the sandbox runs.
    pub written: Option<PathBuf>,
}

/// The agent's own program at work in a container of its own. Of the server it has the network and what
/// is mounted, and of root's rights those that other people's files take.
#[derive(Clone, Debug)]
pub struct Helper {
    pub id: String,
    pub args: Vec<String>,
    /// What it reads from its standard input.
    pub input: PathBuf,
    pub output: PathBuf,
    pub errors: PathBuf,
    pub mounts: Vec<BindMount>,
    /// With what the kernel remembers of the files that it reads.
    pub memory_bytes: u64,
}

impl Helper {
    /// How the id of each of them begins, and that of no container.
    pub const ID_BEGINS: &str = "disks-";
}

/// A short-lived process inside a running container (WAL-G commands of a
/// Postgres instance). Never built from control-plane strings.
#[derive(Clone, Debug)]
pub struct ExecRequest {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    pub cwd: String,
    pub timeout: Duration,
    /// Output beyond this is dropped (the tail is kept).
    pub max_output: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: u32,
    /// stdout followed by stderr.
    pub stdout: String,
    pub stderr: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    /// The runtime is unreachable or busy: retry later.
    Unavailable(String),
    NotFound(String),
    /// Pulling or resolving the image failed: retry with backoff.
    Image(String),
    /// The image's transfer broke off on its way: ask for it again.
    Transfer(String),
    /// The instance can never run as specified (e.g. no command in the
    /// image, unknown user): reported as failed, not retried until the
    /// generation changes.
    Invalid(String),
    Other(String),
}

impl RuntimeError {
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Invalid(_))
    }

    /// Whether the same pull may go well in a moment.
    fn passes(&self) -> bool {
        matches!(self, Self::Transfer(_) | Self::Unavailable(_))
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "runtime unavailable: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Image(m) | Self::Transfer(m) => write!(f, "image: {m}"),
            Self::Invalid(m) => f.write_str(m),
            Self::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for RuntimeError {}

pub trait RuntimeDriver: Send + Sync + 'static {
    /// Whether the sandbox can be used on this node (`gvisor` needs the
    /// `runsc` shim). Never silently downgraded.
    fn sandbox_available(&self, sandbox: Sandbox) -> bool;

    /// Every container this agent owns, with its task state (adoption after
    /// an agent restart starts here). It does not say it of a sandbox ([`TaskState::UNKNOWN`]):
    /// what somebody runs there can keep it from an answer, for which everybody would wait.
    /// [`RuntimeDriver::inspect`] says it.
    fn list(&self) -> impl Future<Output = Result<Vec<ObservedWorkload>, RuntimeError>> + Send;

    /// Whether the image is present and unpacked.
    fn image_ready(&self, image: &ImageRef) -> impl Future<Output = Result<bool, RuntimeError>> + Send;

    /// Pulls and unpacks the image. `auth` is used only when it is for the
    /// image's registry.
    fn pull(&self, image: &ImageRef, auth: Option<&PullAuth>) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// [`RuntimeDriver::pull`] for a container that is still to be made. What there is of the image until it is whole belongs
    /// to that container: [`RuntimeDriver::fetched`] counts it, and it goes with [`RuntimeDriver::remove`]. So does an image
    /// that has more than `most` when it is whole ([`IMAGE_TOO_LARGE`]). The transfer stops when this is dropped, and goes on
    /// where it was when somebody asks again.
    fn fetch(
        &self,
        _image: &ImageRef,
        _auth: Option<&PullAuth>,
        _container_id: &str,
        _most: Fetched,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send {
        async { Err(RuntimeError::Invalid("unsupported_operation: the runtime has no sandboxes".to_owned())) }
    }

    /// What there is by now of the image that comes for this container.
    fn fetched(&self, _container_id: &str) -> impl Future<Output = Result<Fetched, RuntimeError>> + Send {
        async { Err(RuntimeError::Invalid("unsupported_operation: the runtime has no sandboxes".to_owned())) }
    }

    /// Creates the container (no task). Idempotent.
    fn create(&self, request: &CreateRequest) -> impl Future<Output = Result<Created, RuntimeError>> + Send;

    /// The container and its task, if it exists and is ours.
    fn inspect(
        &self,
        container_id: &str,
    ) -> impl Future<Output = Result<Option<ObservedWorkload>, RuntimeError>> + Send;

    /// Sends `signal` to the task's init process only.
    fn signal(&self, container_id: &str, signal: u32) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Waits up to `timeout` for the task to exit; `true` if it is not
    /// running (any more).
    fn wait_stopped(
        &self,
        container_id: &str,
        timeout: Duration,
    ) -> impl Future<Output = Result<bool, RuntimeError>> + Send;

    /// Deletes a stopped task (frees its shim). Idempotent.
    fn delete_task(&self, container_id: &str) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Runs a process in the running task and waits for it (killed after
    /// the request's timeout).
    fn exec(
        &self,
        container_id: &str,
        request: ExecRequest,
    ) -> impl Future<Output = Result<ExecOutput, RuntimeError>> + Send;

    /// Runs `command` in the running task as its first process runs (user, environment,
    /// directory) and throws its output away. `Ok` when it ended with 0. It is ended after
    /// `timeout`, and so is one that an agent before this one left. `Unavailable`: nothing was
    /// learned about the container.
    fn health_check(
        &self,
        container_id: &str,
        command: &[String],
        timeout: Duration,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// What `files` say inside of the running task, one after the other and 64 KiB at most: its image's own `cat` reads
    /// them. An error also where the image has none. The default cannot ask.
    fn read_inside(
        &self,
        container_id: &str,
        _files: &[&str],
        _timeout: Duration,
    ) -> impl Future<Output = Result<String, RuntimeError>> + Send {
        let e = RuntimeError::Other(format!("nothing can be read in {container_id}"));
        async { Err(e) }
    }

    /// Whether the driver needs no runtime beside it for the next [`RuntimeDriver::health_check`] of this
    /// container, which then may sleep on.
    fn checks_alone(&self, _container_id: &str) -> bool {
        false
    }

    /// Starts (or restarts) the container's task; returns its pid.
    fn start(&self, container_id: &str) -> impl Future<Output = Result<u32, RuntimeError>> + Send;

    /// Stops the task: SIGTERM, then SIGKILL after `timeout`; the SIGKILL as
    /// [`RuntimeDriver::end_now`]. Idempotent.
    fn stop(&self, container_id: &str, timeout: Duration) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Ends the task at once, every process of it, without asking anything
    /// inside it (a sandbox that crawls at its memory limit, or does not
    /// answer, cannot delay it), and waits until it is gone. The task is left
    /// to be deleted. Idempotent. The default asks the runtime (SIGKILL to
    /// the task).
    fn end_now(&self, container_id: &str) -> impl Future<Output = Result<(), RuntimeError>> + Send {
        self.signal(container_id, 9)
    }

    /// [`RuntimeDriver::stop`] for an app whose health checks have failed since `since`. `false`: it was left alone,
    /// for the server stood still in that time because another app had taken its memory. No app answers then, and the
    /// checks say nothing about this one. The default knows of no such time.
    fn stop_unwell(
        &self,
        container_id: &str,
        timeout: Duration,
        _since: Instant,
    ) -> impl Future<Output = Result<bool, RuntimeError>> + Send {
        async move { self.stop(container_id, timeout).await.map(|()| true) }
    }

    /// Ends every process of the task without the runtime, and waits for nothing: the first part of
    /// [`RuntimeDriver::end_now`], for a runtime that has to be started for the rest. `false`: nothing has ended, only the
    /// runtime can do it.
    fn kill_first(&self, _container_id: &str) -> bool {
        false
    }

    /// Stops and deletes the container and its writable layer. Idempotent.
    fn remove(&self, container_id: &str, timeout: Duration) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Creates the container of a sandbox (no task). Idempotent.
    fn create_sandbox(
        &self,
        _request: &SandboxRequest,
    ) -> impl Future<Output = Result<SandboxCreated, RuntimeError>> + Send {
        async { Err(RuntimeError::Invalid("unsupported_operation: the runtime has no sandboxes".to_owned())) }
    }

    /// Starts its task and returns the pid. These named pipes are the input, the output and the errors of the agent's
    /// program in it, and the agent has to have its ends of them open before.
    fn start_sandbox(
        &self,
        _container_id: &str,
        _pipes: &[PathBuf; 3],
    ) -> impl Future<Output = Result<u32, RuntimeError>> + Send {
        async { Err(RuntimeError::Invalid("unsupported_operation: the runtime has no sandboxes".to_owned())) }
    }

    /// Deletes owned images not in `keep`; returns how many were removed.
    fn gc_images(&self, keep: &HashSet<String>) -> impl Future<Output = Result<usize, RuntimeError>> + Send;

    /// Deletes owned images whose digest is not in `keep_digests` and whose
    /// name is not in `in_use`, and waits for their content and snapshots
    /// to be collected; returns the bytes freed.
    fn prune_images(
        &self,
        keep_digests: &HashSet<String>,
        in_use: &HashSet<String>,
    ) -> impl Future<Output = Result<u64, RuntimeError>> + Send;

    /// Starts a helper. It goes on when the agent ends.
    fn start_helper(&self, _helper: &Helper) -> impl Future<Output = Result<(), RuntimeError>> + Send {
        async { Err(RuntimeError::Invalid("unsupported_operation: the runtime has no helpers".to_owned())) }
    }

    fn helper_runs(&self, _id: &str) -> impl Future<Output = Result<bool, RuntimeError>> + Send {
        async { Ok(false) }
    }

    /// Ends a helper, if it still runs, and removes what there is of it. Idempotent.
    fn end_helper(&self, _id: &str) -> impl Future<Output = Result<(), RuntimeError>> + Send {
        async { Ok(()) }
    }

    /// cgroup v2 directory of a container, for usage numbers.
    fn cgroup_dir(&self, container_id: &str) -> Option<PathBuf>;

    /// A channel that receives a message whenever an owned task exits, so
    /// crashes are handled without polling. `None` if unsupported.
    fn watch_exits(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }

    /// The first sign of a wake: a driver that stopped its runtime while
    /// nothing changed starts it now, in parallel with the rest of the wake.
    fn prewarm(&self) {}
}

type PullWaiter = watch::Receiver<Option<Result<(), RuntimeError>>>;
/// An image and the digest of the credential it is pulled with.
type PullKey = (ImageRef, Option<[u8; 32]>);

/// How long to wait before an image is asked for again whose transfer broke off.
const PULL_PAUSES: [Duration; 3] = [Duration::from_secs(2), Duration::from_secs(8), Duration::from_secs(20)];
/// After this long it is not asked for again: somebody waits for an answer.
const PULL_PATIENCE: Duration = Duration::from_secs(15 * 60);

/// Coalesces concurrent pulls of the same image with the same credential
/// (many instances created at once share one pull). Pulls with different
/// credentials stay apart: one caller's bad token never fails another's
/// pull.
pub struct Puller<R> {
    runtime: Arc<R>,
    inflight: Mutex<HashMap<PullKey, PullWaiter>>,
}

impl<R: RuntimeDriver> Puller<R> {
    pub fn new(runtime: Arc<R>) -> Self {
        Self { runtime, inflight: Mutex::new(HashMap::new()) }
    }

    /// Where the images come to.
    pub fn runtime(&self) -> &R {
        &self.runtime
    }

    /// Ensures the image is present, pulling it (once per credential) if
    /// needed. An image that is already on the node needs no credential.
    pub async fn ensure(self: &Arc<Self>, image: &ImageRef, auth: Option<&PullAuth>) -> Result<(), RuntimeError> {
        if self.runtime.image_ready(image).await? {
            return Ok(());
        }
        // The map is keyed by a digest of the token, not the token.
        let credential: Option<[u8; 32]> = auth.map(|a| {
            use sha2::Digest as _;
            let mut h = sha2::Sha256::new();
            h.update(a.registry.as_bytes());
            h.update([0u8]);
            h.update(a.token.expose().as_bytes());
            h.finalize().into()
        });
        let key = (image.clone(), credential);
        let mut rx = {
            let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
            match map.get(&key) {
                Some(rx) => rx.clone(),
                None => {
                    let (tx, rx) = watch::channel(None);
                    map.insert(key.clone(), rx.clone());
                    let this = self.clone();
                    let image = image.clone();
                    let auth = auth.cloned();
                    tokio::spawn(async move {
                        tracing::info!(image = %image, authenticated = auth.is_some(), "pulling image");
                        let result = patiently(&image, || this.runtime.pull(&image, auth.as_ref())).await;
                        this.inflight.lock().unwrap_or_else(|p| p.into_inner()).remove(&key);
                        let _ = tx.send(Some(result));
                    });
                    rx
                }
            }
        };
        match rx.wait_for(Option::is_some).await {
            Ok(result) => result.clone().unwrap_or_else(|| Err(RuntimeError::Other("pull ended".into()))),
            Err(_) => Err(RuntimeError::Other("pull task ended".into())),
        }
    }

    /// The same for a container that is still to be made ([`RuntimeDriver::fetch`]), whoever else asks for this image, and
    /// for one who may want it no longer.
    pub async fn fetch(
        &self,
        image: &ImageRef,
        auth: Option<&PullAuth>,
        container_id: &str,
        most: Fetched,
    ) -> Result<(), RuntimeError> {
        tracing::info!(image = %image, authenticated = auth.is_some(), "pulling the image of a sandbox");
        patiently(image, || self.runtime.fetch(image, auth, container_id, most)).await
    }
}

/// One lost connection is no reason to give up a deployment: an image whose transfer broke off
/// is asked for again, as when the runtime is away. One that a registry refuses is not.
async fn patiently<T>(image: &ImageRef, mut transfer: impl FnMut() -> T) -> Result<(), RuntimeError>
where
    T: Future<Output = Result<(), RuntimeError>>,
{
    let begun = tokio::time::Instant::now();
    let mut pauses = PULL_PAUSES.into_iter();
    loop {
        let error = match transfer().await {
            Err(e) if e.passes() && begun.elapsed() < PULL_PATIENCE => e,
            result => return result,
        };
        let Some(pause) = pauses.next() else { return Err(error) };
        tracing::warn!(image = %image, error = %error, retry_s = pause.as_secs(), "the image's transfer broke off");
        tokio::time::sleep(pause).await;
    }
}
