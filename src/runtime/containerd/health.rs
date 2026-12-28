//! Health commands: a short process in an app's container, every 30 s for as long as the app runs.
//!
//! containerd is awake only while something changes ([`crate::runtime::idle`]), and most compose files have a
//! health check. So in a gVisor sandbox the agent starts the command itself, with `runsc exec`, as the shim
//! does. The command gets the same description of a process, so the same user, directory, environment and
//! capabilities. Only the first check of a container asks containerd, for that description.
//!
//! * runsc reads the description from its input. A command can have a password in it, and every user of the
//!   server can read a command line.
//! * Once the command has started, runsc writes its number in the sandbox to a file. Without that file, what
//!   runsc has printed says why it did not start.
//! * A runsc that is killed leaves its command running. So a command is ended from inside (`runsc kill`), with
//!   what it has started itself, and then its runsc ends too.
//! * They run in a cgroup of their own. However many hang at once, they take neither the agent's memory nor
//!   its threads. They go on when the agent ends, and the next one ends what this one has left.
//!
//! With runc a command still goes through containerd: the agent's own unit may not enter the namespaces of a
//! container.
//!
//! In the same way the agent reads what a file says inside of a sandbox, with the `cat` of the image.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::{CALL_TIMEOUT, Containerd, EXEC_END, RUNSC_SHIM, TIMED_OUT, containers, sentry, spec, with_timeout};
use crate::cgroup::processes;
use crate::named::Named;
use crate::runtime::RuntimeError;

/// By containerd a container has one health check at a time.
const EXEC_ID: &str = "oxarium-health";
/// From one look at a command that is slow to start to the next.
const LOOK_AGAIN: Duration = Duration::from_millis(100);
/// Of what runsc says when it cannot start a command. A command may print without end.
const MAX_SAID: usize = 500;
/// Of what files in a container say.
const MAX_READ: usize = 64 << 10;

/// How a health command went.
#[derive(Debug, PartialEq, Eq)]
enum Checked {
    /// It ended with this exit code.
    Ended(u32),
    /// Its time was over, and it was ended.
    TooLong,
    NotStarted(String),
    /// Within [`CALL_TIMEOUT`] it neither started nor failed to.
    NoAnswer,
}

/// How it went, and the beginning of what it has printed, if somebody wants that.
type Answer = oneshot::Sender<Result<(Checked, String), RuntimeError>>;

/// Runs commands in gVisor sandboxes.
pub(super) struct Runsc {
    program: PathBuf,
    /// Where the shim has it keep its sandboxes.
    root: PathBuf,
    /// The files with the numbers of the commands: `<container id>.<when>`.
    dir: PathBuf,
    cgroup: PathBuf,
    /// What a process of a container is described from, by container id.
    known: Mutex<HashMap<String, Arc<[u8]>>>,
    turns: Named<tokio::sync::Mutex<()>>,
}

impl Runsc {
    pub(super) fn new(program: PathBuf, namespace: &str, run_dir: &Path, cgroup_root: &Path) -> io::Result<Self> {
        let runsc = Self {
            program,
            root: sentry::sandboxes(namespace),
            dir: run_dir.join("health"),
            cgroup: crate::cgroup::dir_of(cgroup_root, "health"),
            known: Mutex::default(),
            turns: Named::default(),
        };
        fs::create_dir_all(&runsc.dir)?;
        // Those of commands that ended while there was no agent.
        let waited_for = runsc.waited_for();
        for file in fs::read_dir(&runsc.dir)?.flatten().map(|entry| entry.path()) {
            if !waited_for.contains(&file) {
                let _ = fs::remove_file(file);
            }
        }
        Ok(runsc)
    }

    fn all_known(&self) -> MutexGuard<'_, HashMap<String, Arc<[u8]>>> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The part of a container's spec that its processes are described from.
    pub(super) fn known(&self, container_id: &str) -> Option<Arc<[u8]>> {
        self.all_known().get(container_id).cloned()
    }

    pub(super) fn forget(&self, container_id: &str) {
        self.all_known().remove(container_id);
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.env_clear().arg("--root").arg(&self.root);
        command
    }

    /// Runs a process in a container, for `limit` at most.
    async fn run(
        self: &Arc<Self>,
        container_id: &str,
        process: Vec<u8>,
        limit: Duration,
    ) -> Result<Checked, RuntimeError> {
        self.hear(container_id, process, limit, 0).await.map(|(checked, _)| checked)
    }

    /// [`Self::run`], with the first `wanted` bytes of what the process has printed.
    async fn hear(
        self: &Arc<Self>,
        container_id: &str,
        process: Vec<u8>,
        limit: Duration,
        wanted: usize,
    ) -> Result<(Checked, String), RuntimeError> {
        let when = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
        let file = self.dir.join(format!("{container_id}.{when}"));
        let (answer, mut answered) = oneshot::channel();
        // A task of its own: this call may be dropped, and the command has to be ended all the same.
        tokio::spawn(Arc::clone(self).attend(container_id.to_owned(), file.clone(), process, limit, wanted, answer));
        loop {
            match timeout(CALL_TIMEOUT, &mut answered).await {
                Ok(answer) => {
                    return answer.unwrap_or_else(|_| Err(RuntimeError::Unavailable("nobody waits for runsc".into())));
                }
                // It has started, and may take its time.
                Err(_) if file.exists() => {}
                Err(_) => return Ok((Checked::NoAnswer, String::new())),
            }
        }
    }

    /// Runs a process as soon as nothing of an earlier one is left in the container.
    async fn attend(
        self: Arc<Self>,
        id: String,
        file: PathBuf,
        process: Vec<u8>,
        limit: Duration,
        wanted: usize,
        mut answer: Answer,
    ) {
        let _turn = self.turns.get(&id).lock_owned().await;
        let checked = if !self.end_left(&id).await {
            Ok((Checked::NoAnswer, String::new()))
        } else if answer.is_closed() {
            return;
        } else {
            let ended = self.execute(&id, &file, &process, limit, wanted, &mut answer).await;
            // That says nothing about the app.
            ended.map_err(|e| RuntimeError::Unavailable(format!("cannot run runsc: {e}")))
        };
        let _ = answer.send(checked);
    }

    async fn execute(
        &self,
        id: &str,
        file: &Path,
        process: &[u8],
        limit: Duration,
        wanted: usize,
        answer: &mut Answer,
    ) -> io::Result<(Checked, String)> {
        let (output, printed) = io::pipe()?;
        let output = pipe::Receiver::from_owned_fd(output.into())?;
        let mut command = self.command();
        command.args(["exec", "--process", "/proc/self/fd/0", "--internal-pid-file"]).arg(file).arg(id);
        // Not /dev/null: runsc makes the sandbox the owner of what it gets here.
        command.stdin(Stdio::piped()).stdout(printed.try_clone()?).stderr(printed);
        let mut runsc = command.spawn()?;
        // It holds the other end of the pipe.
        drop(command);
        self.set_apart(&runsc);
        let mut said = tokio::spawn(beginning(output, wanted.max(MAX_SAID)));
        if let Some(mut input) = runsc.stdin.take() {
            // The command finds its input at the end. A runsc that does not read it says why.
            let _ = input.write_all(process).await;
        }

        let mut until = Instant::now() + limit;
        let mut has_started = false;
        let status = loop {
            tokio::select! {
                status = runsc.wait() => break Some(status?),
                () = answer.closed() => break None,
                () = sleep_until(until) => {
                    if has_started {
                        break None;
                    }
                    // Its time counts from its start, which may be a while ago or still to come.
                    let started = fs::metadata(file).and_then(|m| m.modified());
                    has_started = started.is_ok();
                    until += started.map_or(LOOK_AGAIN, |at| limit.saturating_sub(at.elapsed().unwrap_or_default()));
                }
            }
        };
        let ended_itself = status.is_some_and(|status| status.code().is_some());
        let is_over = ended_itself || self.end(id, file, &mut runsc).await;
        let has_run = file.exists();
        // What the command has started may still have the pipe, so nobody waits for its end in vain.
        let mut printed = String::new();
        if status.is_some() && (wanted > 0 || !has_run) {
            printed = timeout(EXEC_END, &mut said).await.ok().and_then(Result::ok).unwrap_or_default();
        }
        said.abort();
        let checked = match status {
            None => Checked::TooLong,
            Some(status) if has_run => Checked::Ended(sentry::exit_code(status).unwrap_or(sentry::NOT_KNOWN)),
            Some(status) if printed.is_empty() => Checked::NotStarted(status.to_string()),
            Some(_) => Checked::NotStarted(std::mem::take(&mut printed)),
        };
        // Otherwise the next check ends it.
        if is_over {
            let _ = fs::remove_file(file);
        }
        Ok((checked, printed))
    }

    /// Ends a command, also one that is only about to start. Whether its runsc has ended with it.
    async fn end(&self, id: &str, file: &Path, runsc: &mut Child) -> bool {
        while !file.exists() {
            if timeout(LOOK_AGAIN, runsc.wait()).await.is_ok() {
                return true;
            }
        }
        self.kill(id, file).await;
        timeout(EXEC_END, runsc.wait()).await.is_ok()
    }

    /// A command leads a process group of its own. What it has started is in there, unless it left.
    async fn kill(&self, id: &str, file: &Path) {
        let Ok(number) = fs::read_to_string(file) else { return };
        let mut command = self.command();
        command.args(["kill", "--pgid", number.trim(), id, "KILL"]).kill_on_drop(true);
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let _ = timeout(EXEC_END, command.status()).await;
    }

    /// Ends the commands that are left in a container, by an agent before this one or because they did not
    /// end in time. Whether they are gone.
    async fn end_left(&self, id: &str) -> bool {
        let began = Instant::now();
        let its_own = format!("{id}.");
        loop {
            let mut left = self.waited_for();
            left.retain(|file| file.file_name().is_some_and(|name| name.as_bytes().starts_with(its_own.as_bytes())));
            if left.is_empty() {
                return true;
            }
            if began.elapsed() >= EXEC_END {
                return false;
            }
            for file in left {
                self.kill(id, &file).await;
            }
            sleep(LOOK_AGAIN).await;
        }
    }

    /// The files of all commands that some runsc still waits for.
    fn waited_for(&self) -> Vec<PathBuf> {
        let file = |pid: u32| {
            let line = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            let mut words = line.split(|&byte| byte == 0).map(|word| Path::new(OsStr::from_bytes(word)));
            words.find(|word| word.parent() == Some(self.dir.as_path())).map(Path::to_path_buf)
        };
        processes(&self.cgroup).into_iter().filter_map(file).collect()
    }

    fn set_apart(&self, runsc: &Child) {
        let Some(pid) = runsc.id() else { return };
        let made = fs::create_dir_all(&self.cgroup);
        // Small and short, and an app that waits for it is started again: it comes before all apps.
        let _ = fs::write(self.cgroup.join("cpu.weight"), "10000");
        let moved = made.and_then(|()| fs::write(self.cgroup.join("cgroup.procs"), pid.to_string()));
        if let Err(e) = moved {
            tracing::debug!(error = %e, "a health command runs in the agent's own cgroup");
        }
    }
}

/// Reads whatever comes, because a command stops at a pipe that is full, and returns the first `wanted` bytes of it.
async fn beginning(mut output: pipe::Receiver, wanted: usize) -> String {
    let mut kept = Vec::new();
    let mut buffer = vec![0; 16 << 10];
    while let Ok(n @ 1..) = output.read(&mut buffer).await {
        kept.extend_from_slice(&buffer[..n.min(wanted - kept.len())]);
        // One that prints without end does not get all of the agent's time.
        sleep(Duration::from_millis(1)).await;
    }
    String::from_utf8_lossy(&kept).trim().to_owned()
}

/// Why one more process could not be started in a container, if that is what an error says.
fn not_started(e: &RuntimeError) -> Option<&str> {
    match e {
        // `status` takes a program with "connect" in its name for a lost connection.
        RuntimeError::Other(m) | RuntimeError::Unavailable(m) => {
            m.split_once("runtime exec failed: ").map(|(_, why)| why)
        }
        _ => None,
    }
}

impl Containerd {
    /// [`crate::runtime::RuntimeDriver::health_check`].
    pub(super) async fn check_health(
        &self,
        container_id: &str,
        command: &[String],
        limit: Duration,
    ) -> Result<(), RuntimeError> {
        let (process, runsc) = self.own_process(container_id, command).await?;
        let checked = match runsc {
            Some(runsc) => runsc.run(container_id, process.to_string().into_bytes(), limit).await?,
            None => self.check_by_containerd(container_id, &process, limit).await?,
        };
        let unwell = match checked {
            Checked::Ended(0) => return Ok(()),
            Checked::Ended(code) => format!("its command ended with code {code}"),
            Checked::TooLong => format!("its command did not end within {} s", limit.as_secs()),
            Checked::NotStarted(why) => format!("its command cannot start: {why}"),
            Checked::NoAnswer => "the container does not answer".to_owned(),
        };
        Err(RuntimeError::Other(unwell))
    }

    /// [`crate::runtime::RuntimeDriver::read_inside`].
    pub(super) async fn read_in_sandbox(
        &self,
        container_id: &str,
        files: &[&str],
        limit: Duration,
    ) -> Result<String, RuntimeError> {
        let command: Vec<String> = ["cat"].iter().chain(files).map(|&word| word.to_owned()).collect();
        let (process, Some(runsc)) = self.own_process(container_id, &command).await? else {
            return Err(RuntimeError::Other(format!("{container_id} is in no sandbox")));
        };
        match runsc.hear(container_id, process.to_string().into_bytes(), limit, MAX_READ).await? {
            // It says so when one of them is not there, and has read the others.
            (Checked::Ended(_), said) => Ok(said),
            _ => Err(RuntimeError::Other(format!("nothing can be read in {container_id}"))),
        }
    }

    /// How a command runs in a container as its first process does, and runsc if that can do it.
    async fn own_process(
        &self,
        container_id: &str,
        command: &[String],
    ) -> Result<(Value, Option<&Arc<Runsc>>), RuntimeError> {
        let known = self.runsc.as_ref().and_then(|runsc| Some((runsc.known(container_id)?, Some(runsc))));
        let (spec, runsc) = match known {
            Some(known) => known,
            None => self.learn(container_id).await?,
        };
        let process = spec::own_process(&spec, command).map_err(|e| RuntimeError::Other(e.to_string()))?;
        Ok((process, runsc))
    }

    /// The spec of a container, and runsc if that can run a process in it.
    async fn learn(&self, container_id: &str) -> Result<(Arc<[u8]>, Option<&Arc<Runsc>>), RuntimeError> {
        let get = containers::GetContainerRequest { id: container_id.to_owned() };
        let container = with_timeout(CALL_TIMEOUT, self.containers().get(get)).await?.into_inner().container;
        let container = container.unwrap_or_default();
        let spec = container.spec.unwrap_or_default().value;
        let in_sandbox = container.runtime.is_some_and(|runtime| runtime.name == RUNSC_SHIM);
        let Some(runsc) = self.runsc.as_ref().filter(|_| in_sandbox) else { return Ok((spec.into(), None)) };
        let process = spec::own_process(&spec, &[]).map_err(|e| RuntimeError::Other(e.to_string()))?;
        let known: Arc<[u8]> = json!({ "process": process }).to_string().into_bytes().into();
        runsc.all_known().insert(container_id.to_owned(), Arc::clone(&known));
        Ok((known, Some(runsc)))
    }

    async fn check_by_containerd(
        &self,
        container_id: &str,
        process: &Value,
        limit: Duration,
    ) -> Result<Checked, RuntimeError> {
        // The /dev/null of a shim that is told nothing can only be read: `curl` ends with 23 there.
        let nowhere = || ["/dev/null"; 2].map(str::to_owned);
        let run = || self.run_in(container_id, EXEC_ID, process, nowhere(), limit);
        let mut ended = run().await;
        if matches!(&ended, Err(RuntimeError::Other(m)) if m.contains("AlreadyExists")) {
            self.end_exec(container_id, EXEC_ID).await;
            ended = run().await;
        }
        match ended {
            Ok(Some(code)) => Ok(Checked::Ended(code)),
            Ok(None) => Ok(Checked::TooLong),
            // containerd answered a moment ago.
            Err(RuntimeError::Unavailable(m)) if m == TIMED_OUT => Ok(Checked::NoAnswer),
            Err(e) => match not_started(&e) {
                Some(why) => Ok(Checked::NotStarted(why.to_owned())),
                None => Err(e),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::runtime::containerd::{start_time, status};

    /// In the place of runsc. The container is a directory with a `command`, and with what comes `before` that.
    const STAND_IN: &str = r#"#!/bin/sh
cd "$2" || exit
if [ "$3" = kill ]; then
  kill -KILL "-$5"
  exit
fi
echo "$8" >> asked
cat "$5" > process
[ ! -e before ] || . ./before
setsid sh ./command &
echo $! > number
mv number "$7"
wait $!
"#;
    const LONG: Duration = Duration::from_secs(20);
    const SHORT: Duration = Duration::from_secs(1);

    struct Sandbox {
        runsc: Arc<Runsc>,
        dir: tempfile::TempDir,
    }

    impl Sandbox {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
            let program = dir.path().join("runsc");
            fs::write(&program, STAND_IN).unwrap_or_else(|e| panic!("{e}"));
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
            // A program that another test starts at this moment may have it open for writing.
            let tried = || std::process::Command::new(&program).args(["--root", "/nowhere"]).output();
            while tried().is_err_and(|e| e.kind() == io::ErrorKind::ExecutableFileBusy) {
                std::thread::yield_now();
            }
            let runsc = Self::runsc(dir.path());
            Self { runsc, dir }
        }

        fn runsc(dir: &Path) -> Arc<Runsc> {
            let runsc = Runsc::new(dir.join("runsc"), "test", dir, dir).unwrap_or_else(|e| panic!("{e}"));
            Arc::new(Runsc { root: dir.to_owned(), ..runsc })
        }

        fn write(&self, name: &str, text: &str) {
            fs::write(self.dir.path().join(name), text).unwrap_or_else(|e| panic!("{e}"));
        }

        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
        }

        async fn run(&self, command: &str, limit: Duration) -> Checked {
            self.write("command", command);
            self.runsc.run("c", b"{}".to_vec(), limit).await.unwrap_or_else(|e| panic!("{e}"))
        }

        /// The files of commands that are not over.
        fn files(&self) -> usize {
            fs::read_dir(self.dir.path().join("health")).into_iter().flatten().count()
        }

        /// What `name` has in the end.
        async fn written(&self, name: &str) -> String {
            until(name, || self.read(name).ends_with('\n')).await;
            self.read(name).trim().to_owned()
        }

        async fn is_gone(&self, name: &str) {
            let pid: u32 = self.written(name).await.parse().unwrap_or_else(|e| panic!("{e}"));
            until("it is gone", || start_time(pid).is_none()).await;
        }
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + LONG;
        while !f() {
            assert!(std::time::Instant::now() < deadline, "timed out waiting for: {what}");
            sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn a_command_says_how_it_has_ended() {
        let sandbox = Sandbox::new();
        for (command, code) in [("true", 0), ("exit 3", 3), ("kill -9 $$", 137), ("echo up; echo up >&2", 0)] {
            assert_eq!(sandbox.run(command, LONG).await, Checked::Ended(code), "{command}");
            assert_eq!(sandbox.files(), 0);
        }
        // More than a pipe takes at once.
        let process = "p".repeat(300_000);
        let ended = sandbox.runsc.run("c", process.clone().into_bytes(), LONG).await;
        assert_eq!(ended.ok(), Some(Checked::Ended(0)));
        assert!(sandbox.read("process") == process);
    }

    #[tokio::test]
    async fn one_that_cannot_start_says_why() {
        let sandbox = Sandbox::new();
        sandbox.write("before", "echo 'there is no such program' >&2; exit 128");
        let why = Checked::NotStarted("there is no such program".to_owned());
        assert_eq!(sandbox.run("true", LONG).await, why);
        sandbox.write("before", "yes | head -c 100000; exit 128");
        let Checked::NotStarted(why) = sandbox.run("true", LONG).await else { panic!("it has started") };
        assert!(why.starts_with("y\ny") && why.len() <= MAX_SAID, "{} bytes", why.len());
        sandbox.write("before", "exit 128");
        assert_eq!(sandbox.run("true", LONG).await, Checked::NotStarted("exit status: 128".to_owned()));
        assert_eq!(sandbox.files(), 0);
    }

    #[tokio::test]
    async fn what_one_has_printed_is_there_for_whoever_wants_it() {
        let sandbox = Sandbox::new();
        sandbox.write("command", "echo up; yes | head -c 100000; exit 1");
        for (wanted, expected) in [(0, 0), (4000, 4000)] {
            let heard = sandbox.runsc.hear("c", Vec::new(), LONG, wanted).await;
            let Ok((Checked::Ended(1), said)) = heard else { panic!("{heard:?}") };
            assert_eq!((said.len(), said.starts_with("up\ny\ny\n")), (expected, wanted > 0));
        }
    }

    #[tokio::test]
    async fn one_that_does_not_end_is_ended_with_what_it_has_started() {
        let sandbox = Sandbox::new();
        assert_eq!(sandbox.run("sleep 100 & echo $! > child; wait", SHORT).await, Checked::TooLong);
        sandbox.is_gone("child").await;
        assert_eq!(sandbox.run("echo $$ > own; exec yes", SHORT).await, Checked::TooLong);
        sandbox.is_gone("own").await;
        assert_eq!(sandbox.files(), 0);
    }

    #[tokio::test]
    async fn its_time_counts_from_its_start() {
        let sandbox = Sandbox::new();
        sandbox.write("before", "sleep 1.5");
        assert_eq!(sandbox.run("sleep 0.2", SHORT).await, Checked::Ended(0));
    }

    #[tokio::test]
    async fn one_whose_answer_nobody_waits_for_is_ended() {
        let sandbox = Sandbox::new();
        {
            let run = std::pin::pin!(sandbox.run("echo $$ > own; exec sleep 100", 1000 * LONG));
            tokio::select! {
                ended = run => panic!("{ended:?}"),
                _ = sandbox.written("own") => {}
            }
        }
        sandbox.is_gone("own").await;
        // The next one waits until it is over.
        assert_eq!(sandbox.run("true", LONG).await, Checked::Ended(0));
        assert_eq!((sandbox.files(), sandbox.read("asked").as_str()), (0, "c\nc\n"));
    }

    #[tokio::test]
    async fn what_an_agent_has_left_is_ended_by_the_next_one() {
        let sandbox = Sandbox::new();
        let dir = sandbox.dir.path();
        sandbox.write("command", "echo $$ > own; exec sleep 100");
        let left = dir.join("health/c.1");
        let mut before = std::process::Command::new(dir.join("runsc"));
        before.arg("--root").arg(dir).args(["exec", "--process", "/dev/null", "--internal-pid-file"]).arg(&left);
        let mut before = before.arg("c").spawn().unwrap_or_else(|e| panic!("{e}"));
        sandbox.written("own").await;
        until("its number is there", || left.exists()).await;
        fs::create_dir_all(dir.join("oxarium/health")).unwrap_or_else(|e| panic!("{e}"));
        sandbox.write("oxarium/health/cgroup.procs", &before.id().to_string());
        // And one that ended meanwhile: nobody waits for that.
        sandbox.write("health/c.2", "2");
        let next = Sandbox { runsc: Sandbox::runsc(dir), dir: sandbox.dir };
        assert!(left.exists() && !next.dir.path().join("health/c.2").exists());
        // Not that of another container.
        next.write("command", "true");
        assert_eq!(next.runsc.run("c1", Vec::new(), LONG).await.ok(), Some(Checked::Ended(0)));
        assert!(before.try_wait().is_ok_and(|ended| ended.is_none()));
        next.write("oxarium/health/cgroup.procs", &before.id().to_string());
        assert_eq!(next.run("true", LONG).await, Checked::Ended(0));
        next.is_gone("own").await;
        assert!(before.wait().is_ok_and(|status| status.code() == Some(137)));
    }

    #[tokio::test]
    async fn a_sandbox_that_does_not_answer_is_asked_once_at_a_time() {
        let sandbox = Sandbox::new();
        sandbox.write("before", "echo $$ > own; exec sleep 100");
        let first = tokio::spawn({
            let runsc = Arc::clone(&sandbox.runsc);
            async move { runsc.run("c", Vec::new(), SHORT).await.ok() }
        });
        let own = sandbox.written("own").await;
        // From here on the clock goes ahead whenever everybody waits.
        tokio::time::pause();
        assert_eq!(first.await.ok().flatten(), Some(Checked::NoAnswer));
        assert_eq!(sandbox.run("true", SHORT).await, Checked::NoAnswer);
        assert_eq!(sandbox.read("asked"), "c\n");
        let _ = std::process::Command::new("kill").arg(own).status();
    }

    #[test]
    fn a_program_that_cannot_start_is_not_a_containerd_that_is_away() {
        let error = |m: &str| status(tonic::Status::unknown(m));
        let missing = "failed to start exec \"x\": OCI runtime exec failed: exec: \"pg-connect\": not found";
        assert_eq!(not_started(&error(missing)), Some("exec: \"pg-connect\": not found"));
        assert_eq!(not_started(&error("transport error")), None);
    }
}
