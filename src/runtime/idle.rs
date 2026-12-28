//! containerd stopped while nothing changes (`compute.md`, "containerd while
//! nothing changes").
//!
//! [`Idle`] wraps the runtime driver. Running containers live on their shims
//! (or, for direct tasks, on nothing at all), so containerd is needed only to
//! change something. After `after` without a change, and with no call in
//! flight, the wrapper takes a snapshot of what `list` answered and stops
//! the systemd unit. While it is stopped:
//!
//! * reads (`list`, `inspect`, an image seen ready) are answered from the
//!   snapshot as long as every task's init is the same live process (pid and
//!   the start time the kernel recorded);
//! * an inotify watch on each task's `cgroup.events` notices at once when a
//!   container's cgroup empties, which is how a task ends. That starts
//!   containerd, which reads the exit status from the shim;
//! * a health command in a gVisor sandbox needs no containerd
//!   ([`RuntimeDriver::checks_alone`]);
//! * every call that changes something starts containerd first, and so does
//!   [`RuntimeDriver::prewarm`] (the first sign of a wake);
//! * an app that has taken the server's memory keeps containerd from starting,
//!   and one that runs from answering: when the agent ends that app, it does so
//!   through its cgroup;
//! * image GC waits for the next start.
//!
//! After every start, the exit channel fires, so the reconciler runs a full
//! pass from a fresh `list`, never from the snapshot. Logs, metrics and OOM
//! counters come from files and the cgroup, never from containerd.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use nix::sys::inotify::{AddWatchFlags, WatchDescriptor};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::time::Instant;

use super::containerd::start_time;
use super::{
    CreateRequest, Created, ExecOutput, ExecProcess, ExecRequest, Fetched, Helper, NotStarted, ObservedWorkload,
    ProcessId, Processes, PullAuth, RuntimeDriver, RuntimeError, SandboxCreated, SandboxRequest, StartError,
    TaskStatus, Window, WorkloadKind,
};
use crate::inotify::Changes;
use crate::validate::{ImageRef, Sandbox};

/// How long containerd may take to answer after its start, and while an app has taken the server's memory.
pub const START_TIMEOUT: Duration = Duration::from_secs(10);
/// A `systemctl` command that takes longer is killed.
const UNIT_TIMEOUT: Duration = Duration::from_secs(30);
/// The idle timer looks again at most this often while calls are in flight.
const RECHECK: Duration = Duration::from_secs(1);
/// `PATH` of the `systemctl` commands.
const SYSTEMCTL_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Starts and stops containerd.
pub trait Unit: Send + Sync + 'static {
    fn start(&self) -> impl Future<Output = Result<(), String>> + Send;
    fn stop(&self) -> impl Future<Output = Result<(), String>> + Send;
}

/// The systemd unit of containerd. Its `KillMode=process` keeps the shims
/// when it stops.
pub struct Systemd {
    unit: String,
}

impl Systemd {
    /// `None` unless `unit` is a plain service name (`containerd.service`).
    pub fn new(unit: &str) -> Option<Self> {
        valid_unit(unit).then(|| Self { unit: unit.to_owned() })
    }

    async fn systemctl(&self, verb: &str) -> Result<(), String> {
        let mut command = tokio::process::Command::new("systemctl");
        command
            .arg(verb)
            .arg("--")
            .arg(&self.unit)
            .env_clear()
            .env("PATH", SYSTEMCTL_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(UNIT_TIMEOUT, command.output())
            .await
            .map_err(|_| format!("systemctl {verb} {} timed out", self.unit))?
            .map_err(|e| format!("systemctl {verb} {}: {e}", self.unit))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!("systemctl {verb} {}: {}", self.unit, stderr.trim().chars().take(500).collect::<String>()))
        }
    }
}

impl Unit for Systemd {
    async fn start(&self) -> Result<(), String> {
        self.systemctl("start").await
    }

    async fn stop(&self) -> Result<(), String> {
        self.systemctl("stop").await
    }
}

/// A systemd service name: letters, digits, `@._-`, ending in `.service`.
pub fn valid_unit(unit: &str) -> bool {
    unit.len() <= 128
        && unit.strip_suffix(".service").is_some_and(|stem| {
            !stem.is_empty()
                && !stem.starts_with(['-', '.'])
                && stem.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'))
        })
}

/// What `list` answered when containerd was stopped.
struct Snapshot {
    workloads: Vec<ObservedWorkload>,
    /// Pid and kernel start time of the init of every running task.
    inits: Vec<(u32, u64)>,
    /// Dropping it ends the cgroup watch.
    _watch: oneshot::Sender<()>,
}

impl Snapshot {
    fn alive(&self) -> bool {
        self.inits.iter().all(|&(pid, start)| start_time(pid) == Some(start))
    }
}

enum Phase {
    Up,
    Down(Snapshot),
}

/// The app that has taken the server's memory.
struct Hungry {
    container_id: String,
    /// What it holds, and what the server has left.
    held: u64,
    left: u64,
}

enum Read<'a, T> {
    Cached(T),
    Live(Busy<'a>),
}

/// A call in flight. A change also restarts the idle timer, at its start and
/// at its end.
struct Busy<'a> {
    count: &'a AtomicUsize,
    last_change: Option<&'a StdMutex<Instant>>,
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        if let Some(last) = self.last_change {
            *lock(last) = Instant::now();
        }
        self.count.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A container that is to end, for as long as the call for it waits and works.
struct ToEnd<'a> {
    all: &'a StdMutex<Vec<String>>,
    container_id: &'a str,
}

impl Drop for ToEnd<'_> {
    fn drop(&mut self) {
        let mut all = lock(self.all);
        if let Some(i) = all.iter().position(|id| id == self.container_id) {
            all.swap_remove(i);
        }
    }
}

fn lock<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Idle<R, U> {
    inner: Arc<R>,
    unit: U,
    /// `None`: never stopped (the wrapper only passes calls on).
    after: Option<Duration>,
    me: Weak<Self>,
    /// Held across a start or a stop, so calls wait for them.
    phase: Mutex<Phase>,
    busy: AtomicUsize,
    last_change: StdMutex<Instant>,
    /// Images `image_ready` found (nothing removes one while containerd is
    /// stopped: GC waits for it).
    ready_images: StdMutex<HashSet<ImageRef>>,
    /// Containers that somebody waits to end.
    to_end: StdMutex<Vec<String>>,
    /// When an app kept containerd from starting or from answering, the last time, and which one.
    kept_down: StdMutex<Option<(Instant, String)>>,
    /// The containers that are apps, for a time when containerd does not say it.
    apps: StdMutex<HashSet<String>>,
    exits: StdMutex<Option<mpsc::Sender<()>>>,
    starts: AtomicU64,
    stops: AtomicU64,
}

impl<R: RuntimeDriver, U: Unit> Idle<R, U> {
    /// Wraps `inner`; with `after`, stops `unit` after that long without a
    /// change. Must be called inside a Tokio runtime.
    pub fn new(inner: Arc<R>, unit: U, after: Option<Duration>) -> Arc<Self> {
        let idle = Arc::new_cyclic(|me| Self {
            inner,
            unit,
            after,
            me: me.clone(),
            phase: Mutex::new(Phase::Up),
            busy: AtomicUsize::new(0),
            last_change: StdMutex::new(Instant::now()),
            ready_images: StdMutex::new(HashSet::new()),
            to_end: StdMutex::new(Vec::new()),
            kept_down: StdMutex::new(None),
            apps: StdMutex::new(HashSet::new()),
            exits: StdMutex::new(None),
            starts: AtomicU64::new(0),
            stops: AtomicU64::new(0),
        });
        if let Some(after) = after {
            idle.spawn_timer(after);
        }
        idle
    }

    /// How often containerd was started and stopped by this wrapper.
    pub fn counts(&self) -> (u64, u64) {
        (self.starts.load(Ordering::SeqCst), self.stops.load(Ordering::SeqCst))
    }

    fn touch(&self) {
        *lock(&self.last_change) = Instant::now();
    }

    /// Asks the reconciler for a full pass.
    fn resync(&self) {
        if let Some(tx) = lock(&self.exits).as_ref() {
            let _ = tx.try_send(());
        }
    }

    fn spawn_timer(&self, after: Duration) {
        let me = self.me.clone();
        tokio::spawn(async move {
            loop {
                let due = match me.upgrade() {
                    Some(this) => *lock(&this.last_change) + after,
                    None => return,
                };
                tokio::time::sleep_until(due.max(Instant::now() + RECHECK.min(after))).await;
                let Some(this) = me.upgrade() else { return };
                this.try_stop(after).await;
            }
        });
    }

    async fn try_stop(&self, after: Duration) {
        let mut phase = self.phase.lock().await;
        if !matches!(*phase, Phase::Up)
            || self.busy.load(Ordering::SeqCst) > 0
            || lock(&self.last_change).elapsed() < after
        {
            return;
        }
        let snapshot = match self.snapshot().await {
            Ok(snapshot) => snapshot,
            Err(why) => {
                tracing::debug!(why = %why, "containerd stays running");
                self.touch();
                return;
            }
        };
        let tasks = snapshot.inits.len();
        // Down even when the stop failed: the snapshot is right either way,
        // and the next change starts the unit again (a no-op if it runs).
        if let Err(e) = self.unit.stop().await {
            tracing::warn!(error = %e, "cannot stop containerd");
        }
        self.stops.fetch_add(1, Ordering::SeqCst);
        tracing::info!(tasks, "containerd stopped while nothing changes");
        *phase = Phase::Down(snapshot);
    }

    /// The snapshot to stop with, or why containerd must keep running.
    async fn snapshot(&self) -> Result<Snapshot, String> {
        let mut workloads = self.listed().await.map_err(|e| e.to_string())?;
        // The list does not say how a sandbox is.
        let sandboxes = workloads.iter_mut().filter(|w| w.kind == WorkloadKind::Sandbox).map(|w| async move {
            let seen = self.inner.inspect(&w.container_id).await?;
            w.task = seen.and_then(|seen| seen.task);
            Ok::<_, RuntimeError>(())
        });
        futures_util::future::try_join_all(sandboxes).await.map_err(|e| e.to_string())?;
        let mut inits = Vec::new();
        let mut files = Vec::new();
        for w in &workloads {
            let Some(task) = &w.task else { continue };
            match task.status {
                TaskStatus::Running | TaskStatus::Paused => {}
                TaskStatus::Stopped { .. } => continue,
                TaskStatus::Created | TaskStatus::Unknown => return Err(format!("{} is changing", w.container_id)),
            }
            let start = start_time(task.pid).ok_or_else(|| format!("{} has just ended", w.container_id))?;
            inits.push((task.pid, start));
            let dir =
                self.inner.cgroup_dir(&w.container_id).ok_or_else(|| format!("{} has no cgroup", w.container_id))?;
            files.push(dir.join("cgroup.events"));
        }
        let watch = CgroupWatch::new(&files).map_err(|e| format!("cannot watch the cgroups: {e}"))?;
        let (cancel, cancelled) = oneshot::channel();
        let me = self.me.clone();
        tokio::spawn(async move {
            tokio::select! {
                ended = watch.emptied() => {
                    if let Err(e) = ended {
                        tracing::warn!(error = %e, "cgroup watch failed");
                    }
                    if let Some(this) = me.upgrade() {
                        this.task_ended().await;
                    }
                }
                _ = cancelled => {}
            }
        });
        Ok(Snapshot { workloads, inits, _watch: cancel })
    }

    async fn task_ended(&self) {
        let mut phase = self.phase.lock().await;
        if matches!(*phase, Phase::Down(_)) {
            tracing::info!("a task ended while containerd was stopped");
            if let Err(e) = self.start_locked(&mut phase).await {
                tracing::warn!(error = %e, "cannot start containerd");
            }
        }
    }

    async fn listed(&self) -> Result<Vec<ObservedWorkload>, RuntimeError> {
        let all = self.inner.list().await?;
        let may_end = |w: &&ObservedWorkload| matches!(w.kind, WorkloadKind::App | WorkloadKind::Sandbox);
        *lock(&self.apps) = all.iter().filter(may_end).map(|w| w.container_id.clone()).collect();
        Ok(all)
    }

    async fn start_locked(&self, phase: &mut Phase) -> Result<(), RuntimeError> {
        if matches!(phase, Phase::Up) {
            return Ok(());
        }
        let mut began = Instant::now();
        if let Err(e) = self.start_unit(began).await {
            // Under the same lock: without memory every further step takes minutes.
            if !self.end_hungry(&e) {
                return Err(e);
            }
            began = Instant::now();
            self.start_unit(began).await?;
        }
        *phase = Phase::Up;
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.touch();
        tracing::info!(duration_ms = began.elapsed().as_millis() as u64, "containerd started");
        self.resync();
        Ok(())
    }

    async fn start_unit(&self, began: Instant) -> Result<(), RuntimeError> {
        self.unit.start().await.map_err(|e| RuntimeError::Unavailable(format!("cannot start containerd: {e}")))?;
        // containerd answers once it has loaded its shims.
        loop {
            match self.listed().await {
                Ok(_) => return Ok(()),
                Err(e) if began.elapsed() >= START_TIMEOUT => {
                    return Err(RuntimeError::Unavailable(format!("containerd does not answer after its start: {e}")));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
    }

    fn enter_locked(&self, change: bool) -> Busy<'_> {
        self.busy.fetch_add(1, Ordering::SeqCst);
        if change {
            self.touch();
        }
        Busy { count: &self.busy, last_change: change.then_some(&self.last_change) }
    }

    /// Before a call that changes something: containerd runs.
    async fn change(&self) -> Result<Busy<'_>, RuntimeError> {
        let mut phase = self.phase.lock().await;
        self.start_locked(&mut phase).await?;
        Ok(self.enter_locked(true))
    }

    /// [`Self::change`] before the stop of an app whose health checks have failed. While an app has taken the server's
    /// memory, containerd is asked first whether that one runs. A containerd that does not say it counts like one that
    /// does not start: it would carry out the stop when it wakes, although the checks said nothing about the app.
    async fn change_answered(&self, container_id: &str) -> Result<Busy<'_>, RuntimeError> {
        let busy = self.change().await?;
        if self.hungry().is_some() {
            let why = match tokio::time::timeout(START_TIMEOUT, self.inner.inspect(container_id)).await {
                Ok(Ok(found)) if found.as_ref().is_none_or(|w| w.runs().is_some()) => return Ok(busy),
                Ok(Err(e)) => e,
                _ => RuntimeError::Unavailable("containerd runs and does not answer".into()),
            };
            if !self.end_hungry(&why) {
                return Err(why);
            }
        }
        Ok(busy)
    }

    /// The stop itself, and once more when what kept containerd from it has ended.
    async fn stop_running(&self, container_id: &str, timeout: Duration) -> Result<(), RuntimeError> {
        match self.inner.stop(container_id, timeout).await {
            Err(e) if self.end_hungry(&e) => self.inner.stop(container_id, timeout).await,
            ended => ended,
        }
    }

    /// The app that holds more memory than any other app and more than the server has left.
    fn hungry(&self) -> Option<Hungry> {
        let apps = lock(&self.apps);
        let (held, container_id) = apps
            .iter()
            .filter_map(|id| Some((crate::cgroup::memory_held(&self.inner.cgroup_dir(id)?)?, id)))
            .max_by_key(|(held, _)| *held)?;
        let left = crate::metrics::mem_available()?;
        (held > left).then(|| Hungry { container_id: container_id.clone(), held, left })
    }

    /// containerd did not start, or did not answer (`why`). An app that has taken the server's memory keeps it from
    /// that, and only the app's own end gives the memory back. If somebody waits to end it, its processes are ended
    /// here, through its cgroup, whoever has asked for containerd. `false`: nothing was ended.
    fn end_hungry(&self, why: &RuntimeError) -> bool {
        let Some(app) = self.hungry() else { return false };
        let ended = lock(&self.to_end).contains(&app.container_id) && self.inner.kill_first(&app.container_id);
        let (container, held, left) = (&app.container_id, app.held, app.left);
        if ended {
            tracing::warn!(%container, held, left, error = %why, "ended an app that had taken the server's memory, without containerd");
        } else {
            tracing::warn!(%container, held, left, error = %why, "an app has taken the server's memory: containerd does nothing");
        }
        *lock(&self.kept_down) = Some((Instant::now(), app.container_id));
        ended
    }

    fn to_end<'a>(&'a self, container_id: &'a str) -> ToEnd<'a> {
        lock(&self.to_end).push(container_id.to_owned());
        ToEnd { all: &self.to_end, container_id }
    }

    /// Before a read: the snapshot's answer while containerd is stopped and
    /// every task alive, otherwise a live call.
    async fn read<T>(&self, cached: impl FnOnce(&Snapshot) -> Option<T>) -> Result<Read<'_, T>, RuntimeError> {
        let mut phase = self.phase.lock().await;
        if let Phase::Down(snapshot) = &*phase {
            if snapshot.alive()
                && let Some(answer) = cached(snapshot)
            {
                return Ok(Read::Cached(answer));
            }
            self.start_locked(&mut phase).await?;
        }
        Ok(Read::Live(self.enter_locked(false)))
    }
}

/// containerd has a part in each of them, and stays awake for as long as one is waited for.
impl<R: RuntimeDriver + Processes, U: Unit> Processes for Idle<R, U> {
    async fn task_mark(&self, container_id: &str) -> Result<Option<String>, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.task_mark(container_id).await
    }

    fn task_ends(&self, container_id: &str, mark: &str) -> bool {
        self.inner.task_ends(container_id, mark)
    }

    async fn make_process(&self, id: &ProcessId, process: &ExecProcess) -> Result<(), StartError> {
        let _busy = self.change().await.map_err(away)?;
        self.inner.make_process(id, process).await
    }

    async fn start_process(&self, id: &ProcessId, program: &str, until: Instant) -> Result<(), StartError> {
        let _busy = self.change().await.map_err(away)?;
        self.inner.start_process(id, program, until).await
    }

    async fn process_state(&self, id: &ProcessId) -> Result<Option<TaskStatus>, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.process_state(id).await
    }

    async fn wait_process(&self, id: &ProcessId) -> Result<u32, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.wait_process(id).await
    }

    async fn signal_process(&self, id: &ProcessId, signal: u32) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.signal_process(id, signal).await
    }

    async fn resize_process(&self, id: &ProcessId, window: Window) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.resize_process(id, window).await
    }

    async fn close_stdin(&self, id: &ProcessId) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.close_stdin(id).await
    }

    async fn forget_process(&self, id: &ProcessId) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.forget_process(id).await
    }
}

/// containerd did not wake for a process, which did not start then.
fn away(e: RuntimeError) -> StartError {
    StartError::new(NotStarted::Failed, e.to_string())
}

impl<R: RuntimeDriver, U: Unit> RuntimeDriver for Idle<R, U> {
    fn sandbox_available(&self, sandbox: Sandbox) -> bool {
        self.inner.sandbox_available(sandbox)
    }

    async fn list(&self) -> Result<Vec<ObservedWorkload>, RuntimeError> {
        let _busy = match self.read(|s| Some(s.workloads.clone())).await? {
            Read::Cached(list) => return Ok(list),
            Read::Live(busy) => busy,
        };
        self.listed().await
    }

    async fn image_ready(&self, image: &ImageRef) -> Result<bool, RuntimeError> {
        let known = lock(&self.ready_images).contains(image);
        let _busy = match self.read(|_| known.then_some(true)).await? {
            Read::Cached(ready) => return Ok(ready),
            Read::Live(busy) => busy,
        };
        let ready = self.inner.image_ready(image).await?;
        if ready {
            lock(&self.ready_images).insert(image.clone());
        }
        Ok(ready)
    }

    async fn pull(&self, image: &ImageRef, auth: Option<&PullAuth>) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.pull(image, auth).await
    }

    async fn fetch(
        &self,
        image: &ImageRef,
        auth: Option<&PullAuth>,
        container_id: &str,
        most: Fetched,
    ) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.fetch(image, auth, container_id, most).await
    }

    async fn fetched(&self, container_id: &str) -> Result<Fetched, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.fetched(container_id).await
    }

    async fn create(&self, request: &CreateRequest) -> Result<Created, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.create(request).await
    }

    async fn inspect(&self, container_id: &str) -> Result<Option<ObservedWorkload>, RuntimeError> {
        let found = |s: &Snapshot| Some(s.workloads.iter().find(|w| w.container_id == container_id).cloned());
        let _busy = match self.read(found).await? {
            Read::Cached(answer) => return Ok(answer),
            Read::Live(busy) => busy,
        };
        self.inner.inspect(container_id).await
    }

    async fn signal(&self, container_id: &str, signal: u32) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.signal(container_id, signal).await
    }

    async fn wait_stopped(&self, container_id: &str, timeout: Duration) -> Result<bool, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.wait_stopped(container_id, timeout).await
    }

    async fn delete_task(&self, container_id: &str) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.delete_task(container_id).await
    }

    async fn exec(&self, container_id: &str, request: ExecRequest) -> Result<ExecOutput, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.exec(container_id, request).await
    }

    async fn health_check(
        &self,
        container_id: &str,
        command: &[String],
        timeout: Duration,
    ) -> Result<(), RuntimeError> {
        let _busy = if self.inner.checks_alone(container_id) { None } else { Some(self.change().await?) };
        self.inner.health_check(container_id, command, timeout).await
    }

    async fn read_inside(&self, container_id: &str, files: &[&str], timeout: Duration) -> Result<String, RuntimeError> {
        let _busy = if self.inner.checks_alone(container_id) { None } else { Some(self.change().await?) };
        self.inner.read_inside(container_id, files, timeout).await
    }

    fn checks_alone(&self, container_id: &str) -> bool {
        self.inner.checks_alone(container_id)
    }

    async fn start(&self, container_id: &str) -> Result<u32, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.start(container_id).await
    }

    async fn stop(&self, container_id: &str, timeout: Duration) -> Result<(), RuntimeError> {
        let _to_end = self.to_end(container_id);
        let _busy = self.change().await?;
        self.stop_running(container_id, timeout).await
    }

    async fn stop_unwell(&self, container_id: &str, timeout: Duration, since: Instant) -> Result<bool, RuntimeError> {
        let _to_end = self.to_end(container_id);
        let busy = self.change_answered(container_id).await;
        if lock(&self.kept_down).as_ref().is_some_and(|(at, app)| *at > since && app != container_id) {
            return Ok(false);
        }
        let _busy = busy?;
        self.stop_running(container_id, timeout).await.map(|()| true)
    }

    async fn end_now(&self, container_id: &str) -> Result<(), RuntimeError> {
        // The end comes first. To start containerd takes memory and the disk, and what is to end may have used up the one
        // and keep the other busy: then that takes seconds, or fails, and nobody on the server gets on until it is over.
        let ended = self.inner.kill_first(container_id);
        match self.change().await {
            Ok(_busy) => self.inner.end_now(container_id).await,
            Err(e) if ended => {
                tracing::warn!(container = container_id, error = %e, "a task was ended, and containerd does not know it yet");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn kill_first(&self, container_id: &str) -> bool {
        self.inner.kill_first(container_id)
    }

    async fn remove(&self, container_id: &str, timeout: Duration) -> Result<(), RuntimeError> {
        let _busy = self.change().await?;
        self.inner.remove(container_id, timeout).await
    }

    async fn gc_images(&self, keep: &HashSet<String>) -> Result<usize, RuntimeError> {
        // GC waits for the next start; it never starts containerd itself.
        let _busy = match self.read(|_| Some(())).await? {
            Read::Cached(()) => return Ok(0),
            Read::Live(busy) => busy,
        };
        self.touch();
        lock(&self.ready_images).clear();
        self.inner.gc_images(keep).await
    }

    async fn prune_images(
        &self,
        keep_digests: &HashSet<String>,
        in_use: &HashSet<String>,
    ) -> Result<u64, RuntimeError> {
        let _busy = self.change().await?;
        lock(&self.ready_images).clear();
        self.inner.prune_images(keep_digests, in_use).await
    }

    async fn create_sandbox(&self, request: &SandboxRequest) -> Result<SandboxCreated, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.create_sandbox(request).await
    }

    async fn start_sandbox(&self, container_id: &str, pipes: &[PathBuf; 3]) -> Result<u32, RuntimeError> {
        let _busy = self.change().await?;
        self.inner.start_sandbox(container_id, pipes).await
    }

    // containerd has no part in helpers.
    async fn start_helper(&self, helper: &Helper) -> Result<(), RuntimeError> {
        self.inner.start_helper(helper).await
    }

    async fn helper_runs(&self, id: &str) -> Result<bool, RuntimeError> {
        self.inner.helper_runs(id).await
    }

    async fn end_helper(&self, id: &str) -> Result<(), RuntimeError> {
        self.inner.end_helper(id).await
    }

    fn cgroup_dir(&self, container_id: &str) -> Option<PathBuf> {
        self.inner.cgroup_dir(container_id)
    }

    fn watch_exits(&self) -> Option<mpsc::Receiver<()>> {
        let (tx, rx) = mpsc::channel(1);
        if let Some(mut inner) = self.inner.watch_exits() {
            let forward = tx.clone();
            tokio::spawn(async move {
                while inner.recv().await.is_some() {
                    if forward.is_closed() {
                        return;
                    }
                    let _ = forward.try_send(());
                }
            });
        }
        *lock(&self.exits) = Some(tx);
        Some(rx)
    }

    fn prewarm(&self) {
        if self.after.is_none() {
            return;
        }
        self.touch();
        let Some(this) = self.me.upgrade() else { return };
        tokio::spawn(async move {
            let mut phase = this.phase.lock().await;
            if let Err(e) = this.start_locked(&mut phase).await {
                tracing::warn!(error = %e, "cannot start containerd for a wake");
            }
        });
    }
}

/// Watches `cgroup.events` files. The kernel sends a modify event when a
/// value in it changes, `populated` among them: 0 once every process of
/// the cgroup is gone, which is how a container's task ends (its init dies
/// and the kernel kills the rest of its pid namespace). No polling, and a
/// reused pid cannot fool it.
struct CgroupWatch {
    changes: Changes,
    files: HashMap<WatchDescriptor, PathBuf>,
}

impl CgroupWatch {
    fn new(files: &[PathBuf]) -> std::io::Result<Self> {
        let changes = Changes::new()?;
        let mut watched = HashMap::new();
        for file in files {
            watched.insert(changes.add(file, AddWatchFlags::IN_MODIFY)?, file.clone());
        }
        Ok(Self { changes, files: watched })
    }

    /// Returns once one of the cgroups is empty (or gone).
    async fn emptied(&self) -> std::io::Result<()> {
        // A cgroup may have emptied between the list and the watch.
        if self.files.values().any(|f| !populated(f)) {
            return Ok(());
        }
        loop {
            let events = self.changes.next().await?;
            if events.iter().any(|e| self.files.get(&e.wd).is_none_or(|f| !populated(f))) {
                return Ok(());
            }
        }
    }
}

/// `populated 1` in a `cgroup.events` file (false once the cgroup is gone).
fn populated(events: &Path) -> bool {
    std::fs::read_to_string(events).is_ok_and(|text| text.lines().any(|l| l.trim() == "populated 1"))
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Command};
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::runtime::{TaskState, WorkloadKey};

    const ID: &str = "i-0193aaaa-bbbb-7ccc-8ddd-000000000001-g1";
    /// One whose health is checked without containerd.
    const ALONE: &str = "i-0193aaaa-bbbb-7ccc-8ddd-000000000002-g1";
    /// What runs beside it in the tests of a server without memory: another app, and a database.
    const OTHER: &str = "i-0193aaaa-bbbb-7ccc-8ddd-000000000003-g1";
    const DATABASE: &str = "i-0193aaaa-bbbb-7ccc-8ddd-000000000004-g1";
    /// The page cache of each of them there.
    const CACHE: u64 = 1 << 61;

    /// containerd as the wrapper sees it: answers only while `up`.
    struct Fake {
        up: Arc<AtomicBool>,
        lists: AtomicUsize,
        pid: u32,
        status: StdMutex<TaskStatus>,
        cgroups: PathBuf,
        exec_for: Duration,
        beside: StdMutex<Vec<(&'static str, WorkloadKind)>>,
        /// It runs and does not answer before the processes of this cgroup are killed.
        silent: StdMutex<Option<PathBuf>>,
        /// What it was told to stop, answered or not.
        told: StdMutex<Vec<String>>,
        /// Whether containerd was there, each time that the kernel was to end something.
        kills: StdMutex<Vec<bool>>,
    }

    impl Fake {
        fn check(&self) -> Result<(), RuntimeError> {
            if self.up.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(RuntimeError::Unavailable("containerd is stopped".into()))
            }
        }

        async fn answer(&self) -> Result<(), RuntimeError> {
            let silent = lock(&self.silent).as_ref().is_some_and(|cgroup| !cgroup.join("cgroup.kill").exists());
            if silent {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Err(RuntimeError::Unavailable("timed out".into()));
            }
            self.check()
        }

        fn workload(&self) -> ObservedWorkload {
            ObservedWorkload {
                key: WorkloadKey::new("0193aaaa-bbbb-7ccc-8ddd-000000000001", 1),
                container_id: ID.into(),
                image: "docker.io/library/alpine:3.20".into(),
                sandbox: Sandbox::Runc,
                address: None,
                spec_hash: String::new(),
                task: Some(TaskState { pid: self.pid, status: *lock(&self.status), exited_at: None }),
                kind: WorkloadKind::App,
                user: None,
                volume: None,
                app: Default::default(),
            }
        }
    }

    impl Processes for Fake {
        async fn task_mark(&self, _id: &str) -> Result<Option<String>, RuntimeError> {
            self.check().map(|()| None)
        }
        fn task_ends(&self, _id: &str, _mark: &str) -> bool {
            false
        }
        async fn make_process(&self, _id: &ProcessId, _process: &ExecProcess) -> Result<(), StartError> {
            self.check().map_err(away)
        }
        async fn start_process(&self, _id: &ProcessId, _program: &str, _until: Instant) -> Result<(), StartError> {
            self.check().map_err(away)
        }
        async fn process_state(&self, _id: &ProcessId) -> Result<Option<TaskStatus>, RuntimeError> {
            self.check().map(|()| None)
        }
        async fn wait_process(&self, _id: &ProcessId) -> Result<u32, RuntimeError> {
            self.check()?;
            tokio::time::sleep(self.exec_for).await;
            self.check().map(|()| 0)
        }
        async fn signal_process(&self, _id: &ProcessId, _signal: u32) -> Result<(), RuntimeError> {
            self.check()
        }
        async fn resize_process(&self, _id: &ProcessId, _window: Window) -> Result<(), RuntimeError> {
            self.check()
        }
        async fn close_stdin(&self, _id: &ProcessId) -> Result<(), RuntimeError> {
            self.check()
        }
        async fn forget_process(&self, _id: &ProcessId) -> Result<(), RuntimeError> {
            self.check()
        }
    }

    impl RuntimeDriver for Fake {
        fn sandbox_available(&self, _sandbox: Sandbox) -> bool {
            true
        }
        async fn list(&self) -> Result<Vec<ObservedWorkload>, RuntimeError> {
            self.answer().await?;
            self.lists.fetch_add(1, Ordering::SeqCst);
            let mut all = vec![self.workload()];
            for &(id, kind) in lock(&self.beside).iter() {
                let task = (kind == WorkloadKind::Sandbox).then_some(TaskState::UNKNOWN);
                all.push(ObservedWorkload { container_id: id.into(), kind, task, ..self.workload() });
            }
            Ok(all)
        }
        async fn image_ready(&self, _image: &ImageRef) -> Result<bool, RuntimeError> {
            self.check().map(|()| true)
        }
        async fn pull(&self, _image: &ImageRef, _auth: Option<&PullAuth>) -> Result<(), RuntimeError> {
            self.check()
        }
        async fn create(&self, _request: &CreateRequest) -> Result<Created, RuntimeError> {
            self.check().map(|()| Created { uid: 0, gid: 0 })
        }
        async fn inspect(&self, _id: &str) -> Result<Option<ObservedWorkload>, RuntimeError> {
            self.answer().await.map(|()| Some(self.workload()))
        }
        async fn signal(&self, _id: &str, _signal: u32) -> Result<(), RuntimeError> {
            self.check()
        }
        async fn wait_stopped(&self, _id: &str, _timeout: Duration) -> Result<bool, RuntimeError> {
            self.check().map(|()| true)
        }
        async fn delete_task(&self, _id: &str) -> Result<(), RuntimeError> {
            self.check()
        }
        async fn exec(&self, _id: &str, _request: ExecRequest) -> Result<ExecOutput, RuntimeError> {
            self.check()?;
            tokio::time::sleep(self.exec_for).await;
            self.check()?;
            Ok(ExecOutput { exit_code: 0, stdout: String::new(), stderr: String::new() })
        }
        async fn health_check(&self, id: &str, _command: &[String], _timeout: Duration) -> Result<(), RuntimeError> {
            if self.checks_alone(id) { Ok(()) } else { self.check() }
        }
        fn checks_alone(&self, id: &str) -> bool {
            id == ALONE
        }
        async fn start(&self, _id: &str) -> Result<u32, RuntimeError> {
            self.check().map(|()| self.pid)
        }
        async fn stop(&self, id: &str, _timeout: Duration) -> Result<(), RuntimeError> {
            lock(&self.told).push(id.to_owned());
            self.answer().await
        }
        fn kill_first(&self, id: &str) -> bool {
            lock(&self.kills).push(self.up.load(Ordering::SeqCst));
            std::fs::write(self.cgroups.join(id).join("cgroup.kill"), "1").is_ok()
        }
        async fn remove(&self, _id: &str, _timeout: Duration) -> Result<(), RuntimeError> {
            self.check()
        }
        async fn gc_images(&self, _keep: &HashSet<String>) -> Result<usize, RuntimeError> {
            self.check().map(|()| 0)
        }
        async fn prune_images(&self, _keep: &HashSet<String>, _in_use: &HashSet<String>) -> Result<u64, RuntimeError> {
            self.check().map(|()| 0)
        }
        fn cgroup_dir(&self, container_id: &str) -> Option<PathBuf> {
            Some(self.cgroups.join(container_id))
        }
    }

    struct FakeUnit {
        up: Arc<AtomicBool>,
        /// It does not start before the processes of this cgroup are killed, and needs that long to say so.
        waits_for: Arc<StdMutex<Option<(PathBuf, Duration)>>>,
        /// How often it was to start.
        tries: Arc<AtomicUsize>,
        refuses: AtomicBool,
    }

    impl Unit for FakeUnit {
        async fn start(&self) -> Result<(), String> {
            self.tries.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let waits_for = lock(&self.waits_for).clone();
            if let Some((_, takes)) = waits_for.filter(|(cgroup, _)| !cgroup.join("cgroup.kill").exists()) {
                tokio::time::sleep(takes).await;
                return Err("timed out".into());
            }
            if self.refuses.load(Ordering::SeqCst) {
                return Err("timed out".to_owned());
            }
            self.up.store(true, Ordering::SeqCst);
            Ok(())
        }
        async fn stop(&self) -> Result<(), String> {
            self.up.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    struct Setup {
        idle: Arc<Idle<Fake, FakeUnit>>,
        fake: Arc<Fake>,
        up: Arc<AtomicBool>,
        child: Child,
        events: PathBuf,
        waits_for: Arc<StdMutex<Option<(PathBuf, Duration)>>>,
        tries: Arc<AtomicUsize>,
        _dir: tempfile::TempDir,
    }

    impl Setup {
        /// containerd does not start before the task is killed.
        fn keep_down(&self, takes: Duration) {
            *lock(&self.waits_for) = Some((self.fake.cgroups.join(ID), takes));
        }

        /// The container holds this much, beside its page cache.
        fn holds(&self, id: &str, bytes: u64) {
            let dir = self.fake.cgroups.join(id);
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
            let stat = format!("anon {bytes}\nfile {CACHE}\nshmem 0\n");
            for (file, text) in [("memory.current", (CACHE + bytes).to_string()), ("memory.stat", stat)] {
                std::fs::write(dir.join(file), text).unwrap_or_else(|e| panic!("{e}"));
            }
        }

        fn tries(&self) -> usize {
            self.tries.load(Ordering::SeqCst)
        }

        fn killed(&self, id: &str) -> bool {
            self.fake.cgroups.join(id).join("cgroup.kill").exists()
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    const AFTER: Duration = Duration::from_millis(150);

    fn setup(exec_for: Duration) -> Setup {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let cgroup = dir.path().join(ID);
        std::fs::create_dir_all(&cgroup).unwrap_or_else(|e| panic!("{e}"));
        let events = cgroup.join("cgroup.events");
        std::fs::write(&events, "populated 1\nfrozen 0\n").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(cgroup.join("memory.events"), "oom 1\noom_kill 1\n").unwrap_or_else(|e| panic!("{e}"));
        // The task's init: a real process, so its pid and start time are real.
        let child = Command::new("sleep").arg("60").spawn().unwrap_or_else(|e| panic!("{e}"));
        let up = Arc::new(AtomicBool::new(true));
        let fake = Arc::new(Fake {
            up: up.clone(),
            lists: AtomicUsize::new(0),
            pid: child.id(),
            status: StdMutex::new(TaskStatus::Running),
            cgroups: dir.path().to_path_buf(),
            exec_for,
            beside: StdMutex::default(),
            silent: StdMutex::default(),
            told: StdMutex::default(),
            kills: StdMutex::default(),
        });
        let (waits_for, tries) = (Arc::default(), Arc::default());
        let refuses = AtomicBool::new(false);
        let unit = FakeUnit { up: up.clone(), waits_for: Arc::clone(&waits_for), tries: Arc::clone(&tries), refuses };
        let idle = Idle::new(fake.clone(), unit, Some(AFTER));
        Setup { idle, fake, up, child, events, waits_for, tries, _dir: dir }
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !f() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn image() -> ImageRef {
        "alpine:3.20".parse().unwrap_or_else(|e| panic!("{e}"))
    }

    #[tokio::test]
    async fn it_stops_when_idle_and_reads_come_from_the_snapshot() {
        let s = setup(Duration::ZERO);
        assert_eq!(s.idle.image_ready(&image()).await, Ok(true));
        until("stopped", || s.idle.counts().1 == 1).await;
        assert!(!s.up.load(Ordering::SeqCst));
        let lists = s.fake.lists.load(Ordering::SeqCst);
        // Reads: answered without containerd.
        let list = s.idle.list().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(list.len(), 1);
        assert!(list[0].is_running());
        assert!(s.idle.inspect(ID).await.unwrap_or_else(|e| panic!("{e}")).is_some());
        assert_eq!(s.idle.inspect("other").await, Ok(None));
        assert_eq!(s.idle.image_ready(&image()).await, Ok(true));
        // GC waits for the next start.
        assert_eq!(s.idle.gc_images(&HashSet::new()).await, Ok(0));
        // The OOM counter is the cgroup's, readable while containerd is stopped.
        let cgroup = s.idle.cgroup_dir(ID).unwrap_or_else(|| panic!("no cgroup"));
        assert_eq!(crate::cgroup::oom_kills(&cgroup), Some(1));
        assert_eq!(s.fake.lists.load(Ordering::SeqCst), lists);
        assert_eq!(s.idle.counts(), (0, 1));
    }

    #[tokio::test]
    async fn it_stops_beside_a_sandbox_and_knows_how_that_is() {
        let s = setup(Duration::ZERO);
        *lock(&s.fake.beside) = vec![(OTHER, WorkloadKind::Sandbox)];
        s.holds(OTHER, 1 << 20);
        let events = s.fake.cgroups.join(OTHER).join("cgroup.events");
        std::fs::write(&events, "populated 1\nfrozen 0\n").unwrap_or_else(|e| panic!("{e}"));
        let list = s.idle.list().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(list.iter().map(ObservedWorkload::runs).collect::<Vec<_>>(), [Some(true), None]);
        until("stopped", || s.idle.counts().1 == 1).await;
        let known = s.idle.inspect(OTHER).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((known.map(|w| w.is_running()), s.idle.counts().0), (Some(true), 0));
        // And its end starts containerd as that of an app does.
        std::fs::write(&events, "populated 0\nfrozen 0\n").unwrap_or_else(|e| panic!("{e}"));
        until("started", || s.idle.counts().0 == 1).await;
    }

    #[tokio::test]
    async fn a_change_starts_it_and_asks_for_a_full_pass() {
        let s = setup(Duration::ZERO);
        let mut exits = s.idle.watch_exits().unwrap_or_else(|| panic!("no exit channel"));
        until("stopped", || s.idle.counts().1 == 1).await;
        assert_eq!(s.idle.signal(ID, 15).await, Ok(()));
        assert!(s.up.load(Ordering::SeqCst));
        assert_eq!(s.idle.counts().0, 1);
        assert_eq!(exits.recv().await, Some(()));
        // The pass after the start lists from containerd, not the snapshot.
        let lists = s.fake.lists.load(Ordering::SeqCst);
        s.idle.list().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.fake.lists.load(Ordering::SeqCst), lists + 1);
    }

    #[tokio::test]
    async fn what_is_to_end_at_once_ends_before_it_is_started() {
        let s = setup(Duration::ZERO);
        until("stopped", || s.idle.counts().1 == 1).await;
        assert_eq!(s.idle.end_now(ID).await, Ok(()));
        assert_eq!((lock(&s.fake.kills).as_slice(), s.idle.counts().0), ([false].as_slice(), 1));
        // It has ended also when containerd does not come up: only that does not know it yet.
        until("stopped", || s.idle.counts().1 == 2).await;
        s.idle.unit.refuses.store(true, Ordering::SeqCst);
        assert_eq!(s.idle.end_now(ID).await, Ok(()));
        assert!(s.idle.signal(ID, 9).await.is_err());
        assert_eq!((lock(&s.fake.kills).as_slice(), s.idle.counts().0), ([false, false].as_slice(), 1));
    }

    #[tokio::test]
    async fn an_emptied_cgroup_starts_it_at_once() {
        let s = setup(Duration::ZERO);
        let mut exits = s.idle.watch_exits().unwrap_or_else(|| panic!("no exit channel"));
        until("stopped", || s.idle.counts().1 == 1).await;
        std::fs::write(&s.events, "populated 0\nfrozen 0\n").unwrap_or_else(|e| panic!("{e}"));
        let began = Instant::now();
        until("started", || s.idle.counts().0 == 1).await;
        assert!(began.elapsed() < Duration::from_secs(1), "noticed after {:?}", began.elapsed());
        assert_eq!(exits.recv().await, Some(()));
    }

    #[tokio::test]
    async fn a_read_after_the_init_died_goes_to_containerd() {
        let mut s = setup(Duration::ZERO);
        until("stopped", || s.idle.counts().1 == 1).await;
        s.child.kill().unwrap_or_else(|e| panic!("{e}"));
        s.child.wait().unwrap_or_else(|e| panic!("{e}"));
        *lock(&s.fake.status) = TaskStatus::Stopped { exit_code: 137 };
        let list = s.idle.list().await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(list[0].task.as_ref().map(|t| t.status), Some(TaskStatus::Stopped { exit_code: 137 }));
        assert_eq!(s.idle.counts().0, 1);
    }

    #[tokio::test]
    async fn an_app_that_has_taken_the_memory_is_ended_without_it() {
        let s = setup(Duration::ZERO);
        *lock(&s.fake.beside) = vec![(OTHER, WorkloadKind::App), (DATABASE, WorkloadKind::Postgres)];
        until("stopped", || s.idle.counts().1 == 1).await;
        // All of them hold more than a machine has.
        s.holds(ID, 2 << 58);
        s.holds(OTHER, 1 << 58);
        s.holds(DATABASE, 3 << 58);
        s.keep_down(Duration::ZERO);
        // The others are left alone.
        for other in [OTHER, DATABASE] {
            assert!(s.idle.stop(other, Duration::ZERO).await.is_err());
        }
        assert_eq!(s.idle.counts(), (0, 1));
        assert_eq!(s.idle.stop(ID, Duration::ZERO).await, Ok(()));
        assert_eq!([ID, OTHER, DATABASE].map(|id| s.killed(id)), [true, false, false]);
        // containerd runs again, and the call has gone through it.
        assert!(s.up.load(Ordering::SeqCst));
        assert_eq!(s.idle.counts(), (1, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_start_that_fails_ends_the_hungry_app_and_the_one_beside_it_goes_on() {
        for queue in [[ID, OTHER], [OTHER, ID]] {
            let s = setup(Duration::ZERO);
            *lock(&s.fake.beside) = vec![(OTHER, WorkloadKind::App)];
            until("stopped", || s.idle.counts().1 == 1).await;
            s.holds(ID, 2 << 58);
            s.holds(OTHER, 1 << 58);
            // As long as on a server that stands still.
            s.keep_down(Duration::from_secs(500));
            let failing_since = Instant::now();
            let stop = |id, since| s.idle.stop_unwell(id, Duration::ZERO, since);
            let ended = tokio::join!(stop(queue[0], failing_since), stop(queue[1], failing_since));
            assert_eq!(ended, (Ok(queue[0] == ID), Ok(queue[1] == ID)));
            assert_eq!([ID, OTHER].map(|id| s.killed(id)), [true, false]);
            assert_eq!(s.tries(), 2, "one start that failed, and the one after that end");
            assert!(failing_since.elapsed() < Duration::from_secs(501));
            // What had failed before that end does not count, what fails after it does.
            assert_eq!(stop(OTHER, failing_since).await, Ok(false));
            assert_eq!(stop(OTHER, Instant::now()).await, Ok(true));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_runs_and_does_not_answer_counts_like_one_that_does_not_start() {
        for unwell in [true, false] {
            let s = setup(Duration::ZERO);
            *lock(&s.fake.beside) = vec![(OTHER, WorkloadKind::App)];
            assert_eq!(s.idle.list().await.map(|all| all.len()), Ok(2));
            s.holds(ID, 2 << 58);
            s.holds(OTHER, 1 << 58);
            *lock(&s.fake.silent) = Some(s.fake.cgroups.join(ID));
            let failing_since = Instant::now();
            // The app beside it goes on: containerd is not even told to stop it, for it would do that when it wakes.
            assert_eq!(s.idle.stop_unwell(OTHER, Duration::ZERO, failing_since).await, Ok(false));
            assert_eq!((lock(&s.fake.told).len(), s.killed(ID)), (0, false));
            let ended = if unwell {
                s.idle.stop_unwell(ID, Duration::ZERO, failing_since).await
            } else {
                s.idle.stop(ID, Duration::ZERO).await.map(|()| true)
            };
            assert_eq!(ended, Ok(true));
            assert_eq!([ID, OTHER].map(|id| s.killed(id)), [true, false]);
            assert!(lock(&s.fake.told).iter().all(|id| id == ID));
            assert!(failing_since.elapsed() < Duration::from_secs(45));
            assert_eq!(s.idle.counts(), (0, 0), "it ran all the time");
        }
    }

    #[tokio::test]
    async fn an_app_beside_the_hungry_one_goes_on_while_nobody_knows_whether_it_runs() {
        let s = setup(Duration::ZERO);
        assert_eq!(s.idle.list().await.map(|all| all.len()), Ok(1));
        *lock(&s.fake.status) = TaskStatus::Unknown;
        s.holds(ID, 2 << 58);
        let stop = |since| s.idle.stop_unwell(OTHER, Duration::ZERO, since);
        assert_eq!(stop(Instant::now()).await, Ok(false));
        assert!(lock(&s.fake.told).is_empty());
        // With memory left that says nothing against its checks.
        s.holds(ID, 1 << 20);
        assert_eq!(stop(Instant::now()).await, Ok(true));
        assert_eq!((lock(&s.fake.told).as_slice(), s.killed(ID)), ([OTHER.to_owned()].as_slice(), false));
    }

    #[tokio::test(start_paused = true)]
    async fn an_app_whose_end_nobody_wants_is_not_ended_for_its_memory() {
        let s = setup(Duration::ZERO);
        *lock(&s.fake.beside) = vec![(OTHER, WorkloadKind::App)];
        until("stopped", || s.idle.counts().1 == 1).await;
        s.holds(ID, 2 << 58);
        s.holds(OTHER, 1 << 58);
        s.keep_down(Duration::from_secs(30));
        assert_eq!(s.idle.stop_unwell(OTHER, Duration::ZERO, Instant::now()).await, Ok(false));
        assert!(s.idle.signal(ID, 15).await.is_err());
        // Nor one whose end was wanted, once that call is over.
        assert!(tokio::time::timeout(Duration::from_secs(1), s.idle.stop(ID, Duration::ZERO)).await.is_err());
        assert!(s.idle.signal(ID, 15).await.is_err());
        assert_eq!([ID, OTHER].map(|id| s.killed(id)), [false, false]);
    }

    #[tokio::test]
    async fn an_app_is_not_killed_while_there_is_memory_or_containerd_runs() {
        let s = setup(Duration::ZERO);
        until("stopped", || s.idle.counts().1 == 1).await;
        // It does not start, and this app is not the reason.
        s.holds(ID, 1 << 20);
        s.keep_down(Duration::ZERO);
        assert!(s.idle.stop_unwell(ID, Duration::ZERO, Instant::now()).await.is_err());
        assert!(s.idle.stop(ID, Duration::ZERO).await.is_err());
        assert!(!s.killed(ID));
        // It starts: a large app gets its time to stop as well.
        s.holds(ID, 2 << 58);
        *lock(&s.waits_for) = None;
        assert_eq!(s.idle.stop(ID, Duration::ZERO).await, Ok(()));
        assert_eq!(s.idle.stop_unwell(ID, Duration::ZERO, Instant::now()).await, Ok(true));
        assert!(!s.killed(ID));
    }

    #[tokio::test]
    async fn the_first_sign_of_a_wake_starts_it() {
        let s = setup(Duration::ZERO);
        until("stopped", || s.idle.counts().1 == 1).await;
        s.idle.prewarm();
        until("started", || s.idle.counts().0 == 1).await;
        assert!(s.up.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn it_never_stops_under_a_call_in_flight() {
        let s = setup(AFTER * 4);
        let request = ExecRequest {
            args: vec!["true".into()],
            env: Vec::new(),
            uid: 0,
            gid: 0,
            cwd: "/".into(),
            timeout: Duration::from_secs(5),
            max_output: 1024,
        };
        // Fails if containerd were stopped under it.
        assert!(s.idle.exec(ID, request).await.is_ok());
        assert_eq!(s.idle.counts().1, 0);
        until("stopped", || s.idle.counts().1 == 1).await;
        // The same for a command that somebody waits for.
        let id = ProcessId { container_id: ID.into(), exec_id: "1".into() };
        assert_eq!(s.idle.wait_process(&id).await, Ok(0));
        assert_eq!(s.idle.counts(), (1, 1));
    }

    #[tokio::test]
    async fn a_health_check_without_it_neither_keeps_it_awake_nor_starts_it() {
        let s = setup(Duration::ZERO);
        let began = Instant::now();
        while s.idle.counts().1 == 0 {
            assert!(began.elapsed() < Duration::from_secs(5), "it does not stop");
            assert_eq!(s.idle.health_check(ALONE, &[], AFTER).await, Ok(()));
            tokio::time::sleep(AFTER / 10).await;
        }
        assert_eq!(s.idle.health_check(ALONE, &[], AFTER).await, Ok(()));
        assert_eq!(s.idle.counts(), (0, 1));
        // The others do need it.
        assert_eq!(s.idle.health_check(ID, &[], AFTER).await, Ok(()));
        assert_eq!(s.idle.counts(), (1, 1));
    }

    #[tokio::test]
    async fn a_task_in_between_keeps_it_running() {
        let s = setup(Duration::ZERO);
        *lock(&s.fake.status) = TaskStatus::Created;
        tokio::time::sleep(AFTER * 4).await;
        assert_eq!(s.idle.counts().1, 0);
        *lock(&s.fake.status) = TaskStatus::Running;
        until("stopped", || s.idle.counts().1 == 1).await;
    }

    #[tokio::test]
    async fn off_means_it_only_passes_calls_on() {
        let up = Arc::new(AtomicBool::new(true));
        let fake = Arc::new(Fake {
            up: up.clone(),
            lists: AtomicUsize::new(0),
            pid: std::process::id(),
            status: StdMutex::new(TaskStatus::Running),
            cgroups: PathBuf::from("/nonexistent"),
            exec_for: Duration::ZERO,
            beside: StdMutex::default(),
            silent: StdMutex::default(),
            told: StdMutex::default(),
            kills: StdMutex::default(),
        });
        let idle = Idle::new(
            fake.clone(),
            FakeUnit {
                up: up.clone(),
                waits_for: Arc::default(),
                tries: Arc::default(),
                refuses: AtomicBool::new(false),
            },
            None,
        );
        idle.prewarm();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(idle.list().await.map(|l| l.len()), Ok(1));
        assert_eq!(idle.counts(), (0, 0));
    }

    #[test]
    fn unit_names_are_plain_service_names() {
        assert!(valid_unit("containerd.service"));
        assert!(valid_unit("containerd@node-1.service"));
        assert!(!valid_unit("containerd"));
        assert!(!valid_unit(".service"));
        assert!(!valid_unit("-x.service"));
        assert!(!valid_unit("a b.service"));
        assert!(!valid_unit("../x.service"));
        assert!(Systemd::new("x;rm.service").is_none());
    }
}
