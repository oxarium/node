//! Containers run by runc directly, without a containerd shim: the routers, and the agent's own helpers
//! ([`crate::runtime::Helper`]).
//!
//! Each task of the runc shim is a resident Go process: about 10 MiB, 3.5 of
//! them its own. Host-network system workloads (the routers: one per node,
//! no exec, no stdin, logs to files) need nothing the shim adds, so for them
//! the agent runs `runc run --detach` itself with the same OCI spec and the
//! same root filesystem (containerd's snapshot): the same namespaces,
//! seccomp filter, capabilities and cgroup as under the shim, and no
//! process left behind but the workload.
//!
//! * Bundles live in `<run_dir>/direct/<id>`; runc's state in
//!   `<run_dir>/runc` (both on tmpfs, like containerd's own state).
//! * The root filesystem is the container's snapshot, mounted on the
//!   bundle's `rootfs` by the agent and unmounted when the task is deleted.
//!   A helper has an empty one.
//! * stdout and stderr go to the log collector's files, as under the shim.
//! * Exits: the task is no child of the agent (runc detaches it), so its
//!   exit status is not known; a watcher checks the pids of the running
//!   tasks every [`WATCH_EVERY`] and wakes the reconciler when one is gone.
//!   An exit is reported with code [`UNKNOWN_EXIT`].
//! * An agent restart adopts running tasks from runc's state.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::mount::{MntFlags, MsFlags};
use serde::Deserialize;
use tokio::sync::mpsc;

use super::api::containerd::types::Mount;
use crate::runtime::{RuntimeError, TaskState, TaskStatus};

/// How often the watcher looks at the pids of running tasks.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);
/// The exit code reported for a task that ended (runc does not keep it).
pub const UNKNOWN_EXIT: u32 = 255;
/// A runc command that takes longer is killed.
const RUNC_TIMEOUT: Duration = Duration::from_secs(30);
/// Bytes of runc's error output kept in an error.
const MAX_ERROR: usize = 2000;
/// `PATH` of the runc commands (runc looks up nothing else).
const RUNC_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Sets the `oom_score_adj` of all processes of a cgroup, for pairs of a score and the cgroup's directory. In two
/// rounds: a process may have started another one just before its turn.
const SET_OOM_SCORE_ADJ: &str = r#"while [ $# -gt 1 ]; do
  for round in 1 2; do
    while read -r pid; do echo "$1" > "/proc/$pid/oom_score_adj"; done < "$2/cgroup.procs"
  done
  shift 2
done 2>/dev/null"#;

/// A running task: its pid and the start time the kernel recorded for it
/// (so a reused pid is not mistaken for it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Watched {
    pid: u32,
    start: u64,
}

/// Where the runc commands that change a task run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Launcher {
    /// As children of the agent (an agent that is not confined, as in a
    /// container of its own).
    Agent,
    /// In transient services of systemd (`systemd-run` at this path). The
    /// agent's own unit is sandboxed (syscall filter, no namespaces but
    /// network, few capabilities), and runc and the workload would inherit
    /// that. This lends the agent no power it lacks: it drives containerd,
    /// which runs anything as root.
    Systemd(PathBuf),
}

/// The files that a task reads from and writes to.
#[derive(Clone, Copy)]
pub struct Streams<'a> {
    pub stdin: Option<&'a Path>,
    /// Both are appended to.
    pub stdout: &'a Path,
    pub stderr: &'a Path,
}

impl Launcher {
    /// For an agent that was not told: through systemd where it runs the server.
    pub fn found() -> Self {
        // As `sd_booted` finds out.
        if Path::new("/run/systemd/system").is_dir() { Self::Systemd("systemd-run".into()) } else { Self::Agent }
    }
}

pub struct Direct {
    runc: PathBuf,
    launcher: Launcher,
    /// runc's `--root`.
    root: PathBuf,
    bundles: PathBuf,
    watched: Arc<Mutex<HashMap<String, Watched>>>,
}

/// runc's own record of a container, `<root>/<id>/state.json` (root, 0600): the init's pid
/// and start time. The agent reads it instead of asking `runc state` or `runc list`, which can
/// tell a running container from a stopped one only with CAP_SYS_PTRACE when the container's
/// process belongs to another user, and the agent's systemd unit leaves that capability out.
#[derive(Deserialize)]
struct RuncRecord {
    init_process_pid: u32,
    init_process_start: u64,
}

fn other(context: &str, e: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::Other(format!("{context}: {e}"))
}

/// The start time (field 22 of `/proc/<pid>/stat`) of a live process;
/// `None` once it is gone or a zombie (its parent, the init of the
/// server, may reap it late).
pub(crate) fn start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may contain spaces.
    let mut fields = stat[stat.rfind(')')? + 1..].split_whitespace();
    if matches!(fields.next(), Some("Z" | "X" | "x")) {
        return None;
    }
    fields.nth(18)?.parse().ok()
}

/// Running while its init is the same live process runc started (same pid, same start time);
/// stopped otherwise. The agent only uses `runc run`, so no task is created-only or paused.
fn task_state(record: &RuncRecord, start: impl Fn(u32) -> Option<u64>) -> TaskState {
    let pid = record.init_process_pid;
    if pid > 0 && start(pid) == Some(record.init_process_start) {
        TaskState { pid, status: TaskStatus::Running, exited_at: None }
    } else {
        TaskState { pid: 0, status: TaskStatus::Stopped { exit_code: UNKNOWN_EXIT }, exited_at: None }
    }
}

/// Reads runc's record of one container; `None` when runc has none.
fn read_record(path: &Path) -> Result<Option<RuncRecord>, RuntimeError> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| other("runc state file", e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(other("runc state file", e)),
    }
}

/// Mounts the container's snapshot (one overlay or bind mount, as the
/// snapshotter gives it) writable on `target`; runc makes it read-only when
/// the spec says so.
fn mount_rootfs(mounts: &[Mount], target: &Path) -> io::Result<()> {
    let [m] = mounts else {
        return Err(io::Error::other(format!("expected one root filesystem mount, got {}", mounts.len())));
    };
    let mut data: Vec<&str> = Vec::new();
    let mut bind = false;
    let mut flags = MsFlags::empty();
    for opt in &m.options {
        match opt.as_str() {
            "rw" => {}
            "ro" => flags |= MsFlags::MS_RDONLY,
            "nosuid" => flags |= MsFlags::MS_NOSUID,
            "nodev" => flags |= MsFlags::MS_NODEV,
            "noexec" => flags |= MsFlags::MS_NOEXEC,
            "bind" | "rbind" => bind = true,
            other => data.push(other),
        }
    }
    match m.r#type.as_str() {
        "bind" => {
            nix::mount::mount(
                Some(Path::new(&m.source)),
                target,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(io::Error::from)?;
            if flags.is_empty() {
                return Ok(());
            }
            nix::mount::mount(
                None::<&str>,
                target,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REMOUNT | flags,
                None::<&str>,
            )
            .map_err(|e| {
                let _ = nix::mount::umount2(target, MntFlags::MNT_DETACH);
                io::Error::from(e)
            })
        }
        "overlay" if !bind => {
            let options = data.join(",");
            nix::mount::mount(Some("overlay"), target, Some("overlay"), flags, Some(options.as_str()))
                .map_err(io::Error::from)
        }
        other => Err(io::Error::other(format!("unsupported root filesystem mount type {other:?}"))),
    }
}

/// Whether something is mounted exactly on `path` (`/proc/self/mountinfo`).
fn is_mount_point(path: &Path) -> bool {
    mount_points().any(|at| at == path)
}

/// Whether something is mounted on `path` or below it.
fn has_mounts(path: &Path) -> bool {
    mount_points().any(|at| at.starts_with(path))
}

fn mount_points() -> impl Iterator<Item = PathBuf> {
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    // Field 5 is the mount point (octal escapes for spaces; our paths have none).
    info.lines().filter_map(|line| line.split(' ').nth(4)).map(PathBuf::from).collect::<Vec<_>>().into_iter()
}

fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim();
    let start = text.len().saturating_sub(MAX_ERROR);
    let start = (start..=text.len()).find(|&i| text.is_char_boundary(i)).unwrap_or(text.len());
    text[start..].to_owned()
}

impl Direct {
    pub fn new(runc: PathBuf, launcher: Launcher, run_dir: &Path) -> Self {
        Self {
            runc,
            launcher,
            root: run_dir.join("runc"),
            bundles: run_dir.join("direct"),
            watched: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// A runc command. One that changes a task (`changes`) runs through the
    /// launcher; without `streams` its output is piped to the agent.
    fn command(&self, changes: bool, streams: Option<Streams<'_>>) -> Result<tokio::process::Command, RuntimeError> {
        let mut command = match (&self.launcher, changes) {
            (Launcher::Systemd(systemd_run), true) => {
                let mut command = tokio::process::Command::new(systemd_run);
                command.args(["--quiet", "--wait", "--collect", "--description=oxarium runc"]);
                match streams {
                    Some(Streams { stdin, stdout, stderr }) => {
                        if let Some(stdin) = stdin {
                            command.arg(format!("--property=StandardInput=file:{}", stdin.display()));
                        }
                        command.arg(format!("--property=StandardOutput=append:{}", stdout.display()));
                        command.arg(format!("--property=StandardError=append:{}", stderr.display()));
                    }
                    None => {
                        command.arg("--pipe");
                    }
                }
                command.arg("--").arg(&self.runc);
                command
            }
            _ => tokio::process::Command::new(&self.runc),
        };
        // runc (and systemd-run) get no environment of the agent's: the workload's comes from
        // its spec only, as under the shim.
        command.env_clear().env("PATH", RUNC_PATH);
        command.arg("--root").arg(&self.root).stdin(Stdio::null()).kill_on_drop(true);
        match (&self.launcher, streams) {
            (_, None) => {
                command.stdout(Stdio::piped()).stderr(Stdio::piped());
            }
            // systemd opens them.
            (Launcher::Systemd(_), Some(_)) if changes => {
                command.stdout(Stdio::null()).stderr(Stdio::null());
            }
            (_, Some(Streams { stdin, stdout, stderr })) => {
                if let Some(stdin) = stdin {
                    command.stdin(fs::File::open(stdin).map_err(|e| other("input file", e))?);
                }
                let append =
                    |path: &Path| fs::OpenOptions::new().append(true).open(path).map_err(|e| other("log file", e));
                command.stdout(append(stdout)?).stderr(append(stderr)?);
            }
        }
        Ok(command)
    }

    /// The first runc found in `search` (the shims' search path).
    pub fn find_runc(search: &[PathBuf]) -> Option<PathBuf> {
        search.iter().map(|dir| dir.join("runc")).find(|p| p.is_file())
    }

    /// Whether this runner has started the task of `id` (its bundle is
    /// there until the task is deleted).
    pub fn owns(&self, id: &str) -> bool {
        self.bundle(id).is_dir()
    }

    fn bundle(&self, id: &str) -> PathBuf {
        self.bundles.join(id)
    }

    async fn runc(&self, changes: bool, args: &[&str]) -> Result<std::process::Output, RuntimeError> {
        let mut command = self.command(changes, None)?;
        command.args(args);
        let child = command.spawn().map_err(|e| other("cannot run runc", e))?;
        match tokio::time::timeout(RUNC_TIMEOUT, child.wait_with_output()).await {
            Ok(output) => output.map_err(|e| other("runc", e)),
            Err(_) => Err(RuntimeError::Unavailable(format!("runc {} timed out", args.first().unwrap_or(&"")))),
        }
    }

    /// Gives all processes of these cgroups an `oom_score_adj`. Through the launcher, because it takes a right that the
    /// agent's unit leaves out (CAP_SYS_RESOURCE) to lower one.
    pub async fn set_oom_score_adj(&self, cgroups: &[(i32, PathBuf)]) -> Result<(), RuntimeError> {
        let mut command = match &self.launcher {
            Launcher::Systemd(systemd_run) => {
                let mut command = tokio::process::Command::new(systemd_run);
                command.args([
                    "--quiet",
                    "--wait",
                    "--collect",
                    "--description=oxarium oom_score_adj",
                    "--",
                    "/bin/sh",
                ]);
                command
            }
            Launcher::Agent => tokio::process::Command::new("/bin/sh"),
        };
        command.env_clear().env("PATH", RUNC_PATH).args(["-c", SET_OOM_SCORE_ADJ, "sh"]);
        for (score, dir) in cgroups {
            command.arg(score.to_string()).arg(dir);
        }
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
        match tokio::time::timeout(RUNC_TIMEOUT, command.status()).await {
            Ok(done) => done.map(drop).map_err(|e| other("cannot run a shell", e)),
            Err(_) => Err(RuntimeError::Unavailable("a shell timed out".into())),
        }
    }

    fn missing(output: &std::process::Output) -> bool {
        let err = String::from_utf8_lossy(&output.stderr);
        err.contains("does not exist") || err.contains("not exist")
    }

    /// The task of `id`, `None` if runc has none.
    pub async fn state(&self, id: &str) -> Result<Option<TaskState>, RuntimeError> {
        let Some(record) = read_record(&self.root.join(id).join("state.json"))? else {
            self.forget(id);
            return Ok(None);
        };
        let task = task_state(&record, start_time);
        self.track(id, &task);
        Ok(Some(task))
    }

    /// Every task runc knows, by container id; running ones are watched
    /// (adoption after an agent restart).
    pub async fn list(&self) -> Result<HashMap<String, TaskState>, RuntimeError> {
        if !self.root.exists() {
            return Ok(HashMap::new());
        }
        let mut tasks = HashMap::new();
        for entry in fs::read_dir(&self.root).map_err(|e| other("runc state directory", e))? {
            let entry = entry.map_err(|e| other("runc state directory", e))?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else { continue };
            // A container being created or deleted right now may have no record.
            let Some(record) = read_record(&entry.path().join("state.json"))? else { continue };
            let task = task_state(&record, start_time);
            self.track(&id, &task);
            tasks.insert(id, task);
        }
        Ok(tasks)
    }

    fn track(&self, id: &str, task: &TaskState) {
        let mut watched = self.watched.lock().unwrap_or_else(|p| p.into_inner());
        match (task.status, start_time(task.pid)) {
            (TaskStatus::Running | TaskStatus::Paused | TaskStatus::Created, Some(start)) if task.pid > 0 => {
                watched.insert(id.to_owned(), Watched { pid: task.pid, start });
            }
            _ => {
                watched.remove(id);
            }
        }
    }

    fn forget(&self, id: &str) {
        self.watched.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
    }

    /// Starts the task: mounts the root filesystem (`None`: it stays empty),
    /// writes the spec, runs `runc run --detach` with these files.
    pub async fn start(
        &self,
        id: &str,
        spec: &[u8],
        root: Option<&[Mount]>,
        streams: Streams<'_>,
    ) -> Result<u32, RuntimeError> {
        if let Some(task) = self.state(id).await? {
            if matches!(task.status, TaskStatus::Running | TaskStatus::Paused) {
                return Ok(task.pid);
            }
            self.delete(id).await?;
        }
        fn io(what: &'static str) -> impl Fn(io::Error) -> RuntimeError {
            move |e| other(what, e)
        }
        for dir in [&self.root, &self.bundles] {
            use std::os::unix::fs::PermissionsExt as _;
            fs::create_dir_all(dir).map_err(io("direct runtime directory"))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io("direct runtime directory"))?;
        }
        let bundle = self.bundle(id);
        let rootfs = bundle.join("rootfs");
        fs::create_dir_all(&rootfs).map_err(io("bundle"))?;
        if is_mount_point(&rootfs) {
            let _ = nix::mount::umount2(&rootfs, MntFlags::MNT_DETACH);
        }
        if let Some(mounts) = root {
            mount_rootfs(mounts, &rootfs).map_err(io("root filesystem"))?;
        }
        let started = async {
            fs::write(bundle.join("config.json"), spec).map_err(io("bundle spec"))?;
            let pid_file = bundle.join("pid");
            let log = bundle.join("runc.log");
            let _ = fs::remove_file(&pid_file);
            let mut command = self.command(true, Some(streams))?;
            command
                .arg("--log")
                .arg(&log)
                .args(["run", "--detach", "--bundle"])
                .arg(&bundle)
                .arg("--pid-file")
                .arg(&pid_file)
                .arg(id);
            let mut child = command.spawn().map_err(|e| other("cannot run runc", e))?;
            let status = match tokio::time::timeout(RUNC_TIMEOUT, child.wait()).await {
                Ok(status) => status.map_err(|e| other("runc run", e))?,
                Err(_) => return Err(RuntimeError::Unavailable(format!("runc run {id} timed out"))),
            };
            if !status.success() {
                let detail = fs::read(&log).map(|b| tail(&b)).unwrap_or_default();
                return Err(RuntimeError::Other(format!("runc run {id}: {status}: {detail}")));
            }
            let pid: u32 = fs::read_to_string(&pid_file)
                .map_err(io("pid file"))?
                .trim()
                .parse()
                .map_err(|e| other("pid file", e))?;
            self.track(id, &TaskState { pid, status: TaskStatus::Running, exited_at: None });
            Ok(pid)
        }
        .await;
        if started.is_err() {
            let _ = self.delete(id).await;
        }
        started
    }

    /// Sends `signal` to the task's init (`all`: to every process of it).
    pub async fn kill(&self, id: &str, signal: u32, all: bool) -> Result<(), RuntimeError> {
        let signal = signal.to_string();
        let mut args = vec!["kill"];
        if all {
            args.push("--all");
        }
        args.extend([id, signal.as_str()]);
        let output = self.runc(true, &args).await?;
        let err = String::from_utf8_lossy(&output.stderr);
        if output.status.success() || Self::missing(&output) || err.contains("not running") {
            return Ok(());
        }
        Err(RuntimeError::Other(format!("runc kill {id}: {}", tail(&output.stderr))))
    }

    /// Waits up to `timeout` for the task to stop; `true` if it did (or has
    /// no task).
    pub async fn wait_exit(&self, id: &str, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        let pid = match self.state(id).await {
            Ok(None | Some(TaskState { status: TaskStatus::Stopped { .. }, .. })) => return true,
            Ok(Some(task)) => task.pid,
            Err(_) => return false,
        };
        let Some(start) = start_time(pid) else { return true };
        while start_time(pid) == Some(start) {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        true
    }

    /// Deletes the task (killing what is left), unmounts its root
    /// filesystem and removes its bundle. Idempotent.
    pub async fn delete(&self, id: &str) -> Result<(), RuntimeError> {
        let output = self.runc(true, &["delete", "--force", id]).await?;
        if !output.status.success() && !Self::missing(&output) {
            return Err(RuntimeError::Other(format!("runc delete {id}: {}", tail(&output.stderr))));
        }
        self.forget(id);
        let bundle = self.bundle(id);
        let rootfs = bundle.join("rootfs");
        if is_mount_point(&rootfs) {
            nix::mount::umount2(&rootfs, MntFlags::MNT_DETACH).map_err(|e| other("unmount root filesystem", e))?;
        }
        if has_mounts(&bundle) {
            // It would be deleted with the bundle, whosever it is.
            return Err(RuntimeError::Other(format!("something is mounted in the bundle of {id}")));
        }
        match fs::remove_dir_all(&bundle) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(other("remove bundle", e)),
        }
    }

    /// Wakes `tx` whenever a watched task is gone. Runs until `tx` closes.
    pub fn watch(&self, tx: mpsc::Sender<()>) {
        let watched = self.watched.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(WATCH_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if tx.is_closed() {
                    return;
                }
                let gone: Vec<String> = {
                    let mut map = watched.lock().unwrap_or_else(|p| p.into_inner());
                    let gone: Vec<String> = map
                        .iter()
                        .filter(|(_, w)| start_time(w.pid) != Some(w.start))
                        .map(|(id, _)| id.clone())
                        .collect();
                    for id in &gone {
                        map.remove(id);
                    }
                    gone
                };
                if !gone.is_empty() {
                    tracing::debug!(tasks = ?gone, "direct tasks exited");
                    let _ = tx.try_send(());
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_runs_while_its_init_is_the_same_live_process() {
        let record = RuncRecord { init_process_pid: 42, init_process_start: 1000 };
        let running = task_state(&record, |pid| (pid == 42).then_some(1000));
        assert_eq!((running.status, running.pid), (TaskStatus::Running, 42));
        let stopped = (TaskStatus::Stopped { exit_code: UNKNOWN_EXIT }, 0);
        // Gone or a zombie.
        let gone = task_state(&record, |_| None);
        assert_eq!((gone.status, gone.pid), stopped);
        // The pid was reused by another process.
        let reused = task_state(&record, |_| Some(2000));
        assert_eq!((reused.status, reused.pid), stopped);
        let never = task_state(&RuncRecord { init_process_pid: 0, init_process_start: 0 }, |_| Some(0));
        assert_eq!((never.status, never.pid), stopped);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn all_processes_of_a_cgroup_get_their_place() {
        let dir = tempfile::tempdir().unwrap();
        let sleep = || tokio::process::Command::new("sleep").arg("60").kill_on_drop(true).spawn().unwrap();
        let (one, two, other) = (sleep(), sleep(), sleep());
        let id = |child: &tokio::process::Child| child.id().unwrap();
        let score = |child: &tokio::process::Child| {
            fs::read_to_string(format!("/proc/{}/oom_score_adj", id(child))).unwrap().trim().to_owned()
        };
        let before = score(&other);
        // Everybody may put a process of their own further to the front.
        let running = [id(&one), u32::MAX, id(&two)].map(|pid| pid.to_string()).to_vec();
        let cgroups = [(900, "a", running), (950, "gone", vec![]), (950, "b", vec![])];
        let cgroups = cgroups.map(|(score, name, pids)| {
            let at = dir.path().join(name);
            if name != "gone" {
                fs::create_dir(&at).unwrap();
                fs::write(at.join("cgroup.procs"), pids.join("\n") + "\n").unwrap();
            }
            (score, at)
        });
        let direct = Direct::new("/nowhere".into(), Launcher::Agent, dir.path());
        direct.set_oom_score_adj(&cgroups).await.unwrap();
        assert_eq!([score(&one), score(&two), score(&other)], ["900".to_owned(), "900".to_owned(), before]);
    }

    #[test]
    fn runc_records_are_read_and_a_missing_one_is_none() {
        let dir = std::env::temp_dir().join(format!("oxa-direct-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap_or_default();
        let path = dir.join("state.json");
        let me = std::process::id();
        let start = start_time(me).unwrap_or_default();
        fs::write(
            &path,
            format!(r#"{{"id":"i-x-g1","init_process_pid":{me},"init_process_start":{start},"created":"2026-12-17T00:00:00Z","config":{{}}}}"#),
        )
        .unwrap_or_default();
        let record = read_record(&path).ok().flatten();
        assert_eq!(record.as_ref().map(|r| (r.init_process_pid, r.init_process_start)), Some((me, start)));
        assert_eq!(record.map(|r| task_state(&r, start_time).status), Some(TaskStatus::Running));
        assert!(matches!(read_record(&dir.join("missing.json")), Ok(None)));
        fs::write(&path, "{").unwrap_or_default();
        assert!(read_record(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_start_time_of_this_process_is_read_and_stable() {
        let me = std::process::id();
        let first = start_time(me);
        assert!(first.is_some());
        assert_eq!(start_time(me), first);
        assert_eq!(start_time(u32::MAX), None);
    }

    #[test]
    fn error_tails_are_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_ERROR);
        let t = tail(long.as_bytes());
        assert!(t.len() <= MAX_ERROR && t.chars().all(|c| c == 'é'));
    }

    #[test]
    fn only_one_root_filesystem_mount_is_accepted() {
        let dir = std::env::temp_dir();
        assert!(mount_rootfs(&[], &dir).is_err());
        let m = Mount { r#type: "tmpfs".into(), source: "x".into(), target: String::new(), options: vec![] };
        assert!(mount_rootfs(&[m], &dir).is_err());
    }
}
