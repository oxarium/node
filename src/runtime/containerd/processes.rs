//! [`Processes`] by containerd: an `exec` of the container's task, with its own id.
//!
//! When a start fails, somebody has to know whether the program may have run, because nothing is
//! run twice on a guess. The shims answer with a text only. What is not known to be said before a
//! program begins counts as "may have run" ([`why_not`]).

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use prost_types::Any;
use tokio::sync::OwnedMutexGuard;
use tokio::time::{Instant, timeout_at};
use tonic::Code;

use super::{
    CALL_TIMEOUT, Containerd, PROCESS_TYPE_URL, TIMED_OUT, containers, spec, start_time, status, task_state, tasks,
    timestamp, with_timeout,
};
use crate::runtime::{ExecProcess, NotStarted, ProcessId, Processes, RuntimeError, StartError, TaskStatus, Window};

/// The shim waits for a while for children that hold the output of an ended process.
const FORGET_TIMEOUT: Duration = Duration::from_secs(60);
/// The shims tell the last error in the runtime's log. One that takes this long may have given up
/// without a word, and the error is an older one.
const SILENT_AFTER: Duration = Duration::from_secs(8);
/// How the runtimes say that a program is not there or cannot be run.
const NO_PROGRAM: [&str; 8] = [
    "executable file not found",
    "no such file or directory",
    "not a directory",
    "permission denied",
    "operation not permitted",
    "is a directory",
    "exec format error",
    "too many levels of symbolic links",
];

/// The containers whose tasks are being ended at this moment.
#[derive(Default)]
pub(super) struct Ending(Mutex<HashSet<String>>);

pub(super) struct Ends<'a>(&'a Ending, &'a str);

impl Ending {
    fn all(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn begin<'a>(&'a self, container_id: &'a str) -> Ends<'a> {
        self.expect(container_id);
        Ends(self, container_id)
    }

    /// Its end has begun, and whoever is to see it through comes later: until the end of the next
    /// [`Ending::begin`], or until the container starts again.
    pub(super) fn expect(&self, container_id: &str) {
        self.all().insert(container_id.to_owned());
    }

    pub(super) fn forget(&self, container_id: &str) {
        self.all().remove(container_id);
    }
}

impl Drop for Ends<'_> {
    fn drop(&mut self) {
        self.0.forget(self.1);
    }
}

/// Why the shim did not start `program`, by its answer and by how long that took.
fn why_not(answer: &tonic::Status, program: &str, took: Duration) -> NotStarted {
    let text = answer.message();
    match answer.code() {
        Code::NotFound => return NotStarted::NotRunning,
        Code::FailedPrecondition if text.contains("init process is not running") => return NotStarted::NotRunning,
        _ => {}
    }
    let Some((_, why)) = text.split_once("OCI runtime exec failed: ") else {
        // Of the shim's own errors these come before it calls the runtime.
        let before = ["create init process I/O", "create runc console socket", "create runc io pipes", "new NULL IO"];
        let before = before.iter().any(|part| text.contains(part));
        return if before { NotStarted::Failed } else { NotStarted::Unknown };
    };
    if took >= SILENT_AFTER {
        return NotStarted::Unknown;
    }
    let no_program = |why: &str| NO_PROGRAM.iter().any(|part| why.contains(part));
    // The runtimes quote a name with others characters in it.
    let plain = program.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\');
    let ours = |why: &str| !plain || why.contains(program);
    let reason = if let Some((_, why)) = why.rsplit_once(" in sandbox: ") {
        // gVisor: what its kernel answered. Before it stands the command.
        if ["error finding executable ", "failed to load "].iter().any(|begin| why.starts_with(begin)) {
            if no_program(why) { NotStarted::NoProgram } else { NotStarted::Failed }
        } else if why.starts_with("container ") && (why.contains(" not started") || why.contains(" has stopped")) {
            NotStarted::NotRunning
        } else {
            NotStarted::Unknown
        }
    } else if let Some((_, why)) = why.split_once("unable to start container process: ") {
        let program = why.starts_with("exec: ") || why.starts_with("exec ");
        if program && no_program(why) { NotStarted::NoProgram } else { NotStarted::Failed }
    } else {
        let known = [
            ("unable to create new parent process: ", NotStarted::Failed),
            ("cannot exec in a paused container", NotStarted::StandsStill),
            ("cannot exec in a stopped container", NotStarted::NotRunning),
            ("container does not exist", NotStarted::NotRunning),
            ("connecting to control server at PID", NotStarted::NotRunning),
            ("no control socket found for sandbox", NotStarted::NotRunning),
            ("loading container", NotStarted::NotRunning),
        ];
        known.iter().find(|(part, _)| why.contains(part)).map_or(NotStarted::Unknown, |(_, reason)| *reason)
    };
    if reason == NotStarted::NoProgram && !ours(why) { NotStarted::Unknown } else { reason }
}

impl Containerd {
    /// In a container one process starts after the other. Whatever keeps one from it is written to a
    /// log that all of them share, and the shims answer with the last line of that.
    pub(super) async fn turn_to_start(&self, container_id: &str) -> OwnedMutexGuard<()> {
        self.starts.get(container_id).lock_owned().await
    }
}

/// The part of a shim's answer that does not repeat the command.
fn told(answer: &tonic::Status) -> String {
    let text = answer.message();
    let text = text.rsplit_once(" in sandbox: ").map_or(text, |(_, why)| why);
    format!("{:?}: {text}", answer.code())
}

impl Processes for Containerd {
    async fn task_mark(&self, container_id: &str) -> Result<Option<String>, RuntimeError> {
        if self.direct_task(container_id).is_some() {
            return Ok(None);
        }
        let Some(task) = self.task(container_id).await? else { return Ok(None) };
        match task.status {
            TaskStatus::Running | TaskStatus::Paused => {
                Ok(start_time(task.pid).map(|start| format!("{}/{start}", task.pid)))
            }
            TaskStatus::Unknown => Err(RuntimeError::Unavailable("the container's shim does not answer".to_owned())),
            TaskStatus::Created | TaskStatus::Stopped { .. } => Ok(None),
        }
    }

    fn task_ends(&self, container_id: &str, mark: &str) -> bool {
        let runs = mark.split_once('/').and_then(|(pid, start)| Some((pid.parse().ok()?, start.parse().ok()?)));
        self.ending.all().contains(container_id) || runs.is_none_or(|(pid, start)| start_time(pid) != Some(start))
    }

    async fn make_process(&self, id: &ProcessId, process: &ExecProcess) -> Result<(), StartError> {
        let failed = |text: String| StartError::new(NotStarted::Failed, text);
        let get = containers::GetContainerRequest { id: id.container_id.clone() };
        let container = match with_timeout(CALL_TIMEOUT, self.containers().get(get)).await {
            Ok(response) => response.into_inner().container,
            Err(RuntimeError::NotFound(m)) => return Err(StartError::new(NotStarted::NotRunning, m)),
            Err(e) => return Err(failed(e.to_string())),
        };
        let own = container.and_then(|c| c.spec).unwrap_or_default().value;
        let value = spec::process_with(&own, process)
            .and_then(|process| serde_json::to_vec(&process))
            .map_err(|_| failed("the container's description cannot be read".to_owned()))?;
        let path = |path: &std::path::Path| path.display().to_string();
        let request = tasks::ExecProcessRequest {
            container_id: id.container_id.clone(),
            stdin: process.stdin.as_deref().map(path).unwrap_or_default(),
            stdout: path(&process.stdout),
            stderr: if process.terminal.is_some() { String::new() } else { path(&process.stderr) },
            terminal: process.terminal.is_some(),
            spec: Some(Any { type_url: PROCESS_TYPE_URL.to_owned(), value }),
            exec_id: id.exec_id.clone(),
        };
        match tokio::time::timeout(CALL_TIMEOUT, self.tasks().exec(request)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(answer)) => {
                let ended = ["cannot exec in a stopped state", "cannot exec in a deleted state"];
                let reason = match answer.code() {
                    Code::AlreadyExists => NotStarted::Unknown,
                    Code::NotFound => NotStarted::NotRunning,
                    _ if ended.iter().any(|part| answer.message().contains(part)) => NotStarted::NotRunning,
                    _ => NotStarted::Failed,
                };
                Err(StartError::new(reason, told(&answer)))
            }
            Err(_) => Err(failed(TIMED_OUT.to_owned())),
        }
    }

    async fn start_process(&self, id: &ProcessId, program: &str, until: Instant) -> Result<(), StartError> {
        let Ok(_turn) = timeout_at(until, self.turn_to_start(&id.container_id)).await else {
            return Err(StartError::new(NotStarted::Failed, "another one of its container takes too long to start"));
        };
        let request = tasks::StartRequest { container_id: id.container_id.clone(), exec_id: id.exec_id.clone() };
        let began = Instant::now();
        match tokio::time::timeout(CALL_TIMEOUT, self.tasks().start(request)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(answer)) => Err(StartError::new(why_not(&answer, program, began.elapsed()), told(&answer))),
            Err(_) => Err(StartError::new(NotStarted::Unknown, TIMED_OUT)),
        }
    }

    async fn process_state(&self, id: &ProcessId) -> Result<Option<TaskStatus>, RuntimeError> {
        let request = tasks::GetRequest { container_id: id.container_id.clone(), exec_id: id.exec_id.clone() };
        match with_timeout(CALL_TIMEOUT, self.tasks().get(request)).await {
            Ok(response) => Ok(response.into_inner().process.map(|p| task_state(&p).status)),
            Err(RuntimeError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn wait_process(&self, id: &ProcessId) -> Result<u32, RuntimeError> {
        let request = tasks::WaitRequest { container_id: id.container_id.clone(), exec_id: id.exec_id.clone() };
        let ended = self.tasks().wait(request).await.map_err(status)?.into_inner();
        // One that never ran ends with 0, and without a time.
        match timestamp(ended.exited_at.as_ref()) {
            Some(_) => Ok(ended.exit_status),
            None => Err(RuntimeError::Other("the process did not run".to_owned())),
        }
    }

    async fn signal_process(&self, id: &ProcessId, signal: u32) -> Result<(), RuntimeError> {
        self.kill_process(&id.container_id, &id.exec_id, signal, false).await
    }

    async fn resize_process(&self, id: &ProcessId, window: Window) -> Result<(), RuntimeError> {
        let request = tasks::ResizePtyRequest {
            container_id: id.container_id.clone(),
            exec_id: id.exec_id.clone(),
            width: window.cols.into(),
            height: window.rows.into(),
        };
        // Whoever is in front in the terminal is told of it. Under gVisor too: what stands for the command
        // on the host has the terminal, and passes on what the kernel tells it.
        with_timeout(CALL_TIMEOUT, self.tasks().resize_pty(request)).await.map(|_| ())
    }

    async fn close_stdin(&self, id: &ProcessId) -> Result<(), RuntimeError> {
        let request =
            tasks::CloseIoRequest { container_id: id.container_id.clone(), exec_id: id.exec_id.clone(), stdin: true };
        with_timeout(CALL_TIMEOUT, self.tasks().close_io(request)).await.map(|_| ())
    }

    async fn forget_process(&self, id: &ProcessId) -> Result<(), RuntimeError> {
        let request =
            tasks::DeleteProcessRequest { container_id: id.container_id.clone(), exec_id: id.exec_id.clone() };
        match with_timeout(FORGET_TIMEOUT, self.tasks().delete_process(request)).await {
            Ok(_) | Err(RuntimeError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(80);

    fn unknown(text: &str) -> tonic::Status {
        tonic::Status::new(Code::Unknown, text)
    }

    /// As runc's shim answers.
    fn runc(why: &str) -> tonic::Status {
        unknown(&format!("OCI runtime exec failed: exec failed: {why}: unknown"))
    }

    /// As gVisor's shim answers, for a command with a word that looks like an answer.
    fn gvisor(why: &str) -> tonic::Status {
        let command = r#"["php" " in sandbox: container \"x\" not started"]"#;
        let text = format!("executing processes for container: executing command {command} in sandbox: {why}");
        unknown(&format!("OCI runtime exec failed: {text}: unknown"))
    }

    #[test]
    fn a_program_that_is_not_there() {
        let no_program = [
            runc(r#"unable to start container process: exec: "php": executable file not found in $PATH"#),
            runc("unable to start container process: exec /usr/bin/php: exec format error"),
            runc(r#"unable to start container process: exec: "php": permission denied"#),
            gvisor(r#"error finding executable "php" in PATH [/usr/bin /bin]: no such file or directory"#),
            gvisor("failed to load /usr/bin/php: exec format error"),
        ];
        for answer in &no_program {
            assert_eq!(why_not(answer, "php", SOON), NotStarted::NoProgram, "{answer}");
            // The same words for another program are the end of an earlier command, told once more.
            assert_eq!(why_not(answer, "bash", SOON), NotStarted::Unknown, "{answer}");
            // And who takes this long has said nothing.
            assert_eq!(why_not(answer, "php", SILENT_AFTER), NotStarted::Unknown, "{answer}");
        }
        // A name that the runtime quotes is taken as it comes.
        let quoted = runc(r#"unable to start container process: exec: "p\u00a0p": executable file not found in $PATH"#);
        assert_eq!(why_not(&quoted, "p\u{a0}p", SOON), NotStarted::NoProgram);
    }

    #[test]
    fn a_container_that_does_not_run_or_stands_still() {
        let gone = [
            tonic::Status::new(Code::NotFound, "task i-1 not found: not found"),
            tonic::Status::new(Code::FailedPrecondition, "container i-1 init process is not running"),
            runc("cannot exec in a stopped container"),
            gvisor(r#"container "i-1" has stopped"#),
            gvisor(r#"container "i-1" not started"#),
            unknown("OCI runtime exec failed: loading container: file does not exist: unknown"),
            unknown("OCI runtime exec failed: connecting to control server at PID 7: connection refused: unknown"),
        ];
        for answer in &gone {
            assert_eq!(why_not(answer, "php", SOON), NotStarted::NotRunning, "{answer}");
        }
        let still = runc("cannot exec in a paused container (use --ignore-paused to override)");
        assert_eq!(why_not(&still, "php", SOON), NotStarted::StandsStill);
    }

    #[test]
    fn what_is_said_before_a_program_begins_and_what_may_be_said_after_it() {
        let before = [
            runc(r#"unable to start container process: chdir to cwd ("/srv") set in config.json failed"#),
            runc("unable to create new parent process: too many open files"),
            gvisor("failed to load /usr/bin/php: cannot allocate memory"),
            unknown("failed to create init process I/O: no space left on device: unknown"),
            unknown("creating new NULL IO: too many open files: unknown"),
        ];
        for answer in &before {
            assert_eq!(why_not(answer, "php", SOON), NotStarted::Failed, "{answer}");
        }
        let perhaps_after = [
            runc("write /run/x.pid: no space left on device"),
            gvisor("EOF"),
            gvisor("urpc method \"containerManager.ExecuteAsync\" failed: read: connection reset by peer"),
            unknown("OCI runtime exec failed: signal: killed: unknown"),
            unknown("failed to start io pipe copy: containerd-shim: opening a fifo failed: unknown"),
            unknown("ttrpc: closed: unknown"),
            tonic::Status::new(Code::Unavailable, "transport error"),
            tonic::Status::new(Code::DeadlineExceeded, "context deadline exceeded"),
        ];
        for answer in &perhaps_after {
            assert_eq!(why_not(answer, "php", SOON), NotStarted::Unknown, "{answer}");
        }
    }

    #[test]
    fn the_log_does_not_repeat_the_command() {
        assert_eq!(told(&gvisor("EOF")), "Unknown: EOF: unknown");
    }

    #[test]
    fn a_task_is_ending_only_while_it_is_ended() {
        let ending = Ending::default();
        let one = ending.begin("a");
        assert!(ending.all().contains("a") && !ending.all().contains("b"));
        drop(one);
        assert!(ending.all().is_empty());
        // The kernel has ended it, and the runtime hears of it later.
        ending.expect("a");
        assert!(ending.all().contains("a"));
        drop(ending.begin("a"));
        assert!(ending.all().is_empty());
    }
}
