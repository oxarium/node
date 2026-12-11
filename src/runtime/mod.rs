//! Runtime driver: runs instance containers.
//!
//! The reconciler talks to a [`RuntimeDriver`]; the production driver is
//! [`containerd::Containerd`] (containerd gRPC API, dedicated namespace,
//! runc or the gVisor `runsc` shim). Firecracker can be added later as
//! another implementation. Everything a driver creates carries the
//! ownership labels below and lives in the agent's own namespace, so the
//! agent never touches workloads it did not create.

pub mod containerd;

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use time::OffsetDateTime;

use crate::validate::{ContainerSpec, ImageRef, Sandbox};

pub const LABEL_MANAGED: &str = "oxarium.managed";
pub const LABEL_INSTANCE: &str = "oxarium.instance";
pub const LABEL_GENERATION: &str = "oxarium.generation";
pub const LABEL_ADDRESS: &str = "oxarium.address";
pub const LABEL_SPEC_HASH: &str = "oxarium.spec-hash";
pub const LABEL_SANDBOX: &str = "oxarium.sandbox";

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
}

impl ObservedWorkload {
    pub fn is_running(&self) -> bool {
        matches!(self.task, Some(TaskState { status: TaskStatus::Running | TaskStatus::Paused, .. }))
    }
}

/// Everything needed to create the container of one instance generation.
#[derive(Clone, Debug)]
pub struct CreateRequest {
    pub key: WorkloadKey,
    pub spec: ContainerSpec,
    pub spec_hash: String,
    pub address: Ipv4Addr,
    pub netns_path: PathBuf,
    pub hostname: String,
    /// Directory with `resolv.conf`, `hosts`, `hostname` bind-mounted
    /// read-only into the container.
    pub etc_dir: PathBuf,
    pub pids_limit: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    /// The runtime is unreachable or busy: retry later.
    Unavailable(String),
    NotFound(String),
    /// Pulling or resolving the image failed: retry with backoff.
    Image(String),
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
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "runtime unavailable: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Image(m) => write!(f, "image: {m}"),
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
    /// an agent restart starts here).
    fn list(&self) -> impl Future<Output = Result<Vec<ObservedWorkload>, RuntimeError>> + Send;

    /// Whether the image is present and unpacked.
    fn image_ready(&self, image: &ImageRef) -> impl Future<Output = Result<bool, RuntimeError>> + Send;

    fn pull(&self, image: &ImageRef) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Creates the container (no task). Idempotent.
    fn create(&self, request: &CreateRequest) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Starts (or restarts) the container's task; returns its pid.
    fn start(&self, container_id: &str) -> impl Future<Output = Result<u32, RuntimeError>> + Send;

    /// Stops the task: SIGTERM, then SIGKILL after `timeout`. Idempotent.
    fn stop(&self, container_id: &str, timeout: Duration) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Stops and deletes the container and its writable layer. Idempotent.
    fn remove(&self, container_id: &str, timeout: Duration) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Deletes owned images not in `keep`; returns how many were removed.
    fn gc_images(&self, keep: &HashSet<String>) -> impl Future<Output = Result<usize, RuntimeError>> + Send;

    /// cgroup v2 directory of a container, for usage numbers.
    fn cgroup_dir(&self, container_id: &str) -> Option<PathBuf>;

    /// A channel that receives a message whenever an owned task exits, so
    /// crashes are handled without polling. `None` if unsupported.
    fn watch_exits(&self) -> Option<tokio::sync::mpsc::Receiver<()>> {
        None
    }
}
