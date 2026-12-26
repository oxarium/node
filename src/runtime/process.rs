//! Processes that run beside the first one of a container because a person asked for them
//! ([`crate::exec`]). Unlike the agent's own ([`super::RuntimeDriver::exec`]) they go on when the
//! agent ends, and the next one finds them by their id.

use std::future::Future;
use std::path::PathBuf;

use tokio::time::Instant;

use super::{RuntimeError, TaskStatus};
use crate::secret::Secret;

/// Which one: its container, and its own id there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessId {
    pub container_id: String,
    pub exec_id: String,
}

/// The size of a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub cols: u16,
    pub rows: u16,
}

/// What to start, with the user, the directory and the rights of the container's first process.
#[derive(Clone)]
pub struct ExecProcess {
    pub args: Vec<String>,
    /// Beside the variables of the container, or in their place.
    pub env: Vec<(String, Secret)>,
    /// A named pipe, as the other two. `None`: there is nothing to read.
    pub stdin: Option<PathBuf>,
    pub stdout: PathBuf,
    /// Not used with a terminal: all that is written there is one stream.
    pub stderr: PathBuf,
    /// It runs in a terminal of this size.
    pub terminal: Option<Window>,
}

/// Why a process did not start. All but the last say that it did not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotStarted {
    /// The container has no such program, or one that cannot be run.
    NoProgram,
    /// The container has ended, or is about to.
    NotRunning,
    /// The container stands still at this moment.
    StandsStill,
    Failed,
    /// It may have run.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartError {
    pub reason: NotStarted,
    /// For the agent's own log.
    pub text: String,
}

impl StartError {
    pub fn new(reason: NotStarted, text: impl Into<String>) -> Self {
        Self { reason, text: text.into() }
    }
}

pub trait Processes: Send + Sync + 'static {
    /// What tells this run of the container's task from every other one. `None`: none runs that
    /// another process can be started beside.
    fn task_mark(&self, container_id: &str) -> impl Future<Output = Result<Option<String>, RuntimeError>> + Send;

    /// Whether the run with this mark is over, or being ended.
    fn task_ends(&self, container_id: &str, mark: &str) -> bool;

    /// Makes a process, which does not run yet. `Unknown`: there is one with this id.
    fn make_process(
        &self,
        id: &ProcessId,
        process: &ExecProcess,
    ) -> impl Future<Output = Result<(), StartError>> + Send;

    /// Starts one that was made, once: one that did not start is to be forgotten. `program`: the
    /// first of its arguments. `until`: when it is too late to begin with that.
    fn start_process(
        &self,
        id: &ProcessId,
        program: &str,
        until: Instant,
    ) -> impl Future<Output = Result<(), StartError>> + Send;

    /// `None`: there is none with this id. `Unknown`: nothing was learned, it is worth asking again.
    fn process_state(&self, id: &ProcessId) -> impl Future<Output = Result<Option<TaskStatus>, RuntimeError>> + Send;

    /// Waits for the end of one that was started, however long that takes: its exit code, 128 and
    /// the number of the signal that ended it.
    fn wait_process(&self, id: &ProcessId) -> impl Future<Output = Result<u32, RuntimeError>> + Send;

    fn signal_process(&self, id: &ProcessId, signal: u32) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Its terminal has another size from now on, and whoever wants to know is told so.
    fn resize_process(&self, id: &ProcessId, window: Window) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Nothing more comes for it to read. Not for one in a terminal, which would hang up.
    fn close_stdin(&self, id: &ProcessId) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Forgets one that has ended or never started; the latter cannot start any more. Idempotent.
    fn forget_process(&self, id: &ProcessId) -> impl Future<Output = Result<(), RuntimeError>> + Send;
}
