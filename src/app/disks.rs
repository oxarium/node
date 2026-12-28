//! Backups, restores and checks of the apps' disks, as the agent has them done (app-backups.md "Server
//! agent"). A program of its own does the work, in a container that has the disks and little else
//! ([`crate::disks::program`]). The agent starts it, tells the control plane how far it is, and lets
//! the app stand still for the moment in which the program asks for that.
//!
//! The work goes on while the agent restarts. What the next agent needs to know lies in a folder of the
//! operation, and the program waits for it at the same socket.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use super::OpResult;
use super::dumps::{self, Dumps, Finishes, Kept};
use super::instance::AppContext;
use super::still::Still;
use crate::cgroup;
use crate::disks::order::{Database, Failed, Order, Outcome, Places, Reply, Say, Volume, Work};
use crate::disks::pace::Point;
use crate::network::NetworkDriver;
use crate::protocol::types::DisksReport;
use crate::runtime::{BindMount, Helper, ObservedWorkload, Processes, RuntimeDriver, RuntimeError};
use crate::storage::{self, StorageDriver};
use crate::wake::Registry;

/// How long an app is frozen at most, and how long it may take to come to a stop.
const STANDS_STILL: Duration = Duration::from_secs(10);
const STOPS_WITHIN: Duration = Duration::from_secs(2);
/// How long an app that ends for its backup stays ended at most, and how long it may take to end.
const RESTS: Duration = Duration::from_secs(600);
const ENDS_WITHIN: Duration = Duration::from_secs(600);
/// How long a container of it may take that is just starting or ending.
const QUIET_WITHIN: Duration = Duration::from_secs(30);
/// How often the agent looks whether a container has ended.
const LOOK: Duration = Duration::from_millis(500);
/// How often the control plane hears how far it is.
const TELL: Duration = Duration::from_secs(5);
/// How often a server hears that it is needed, while a database is brought back to it.
const TOUCH: Duration = Duration::from_secs(15);
/// A line that the program says, what came of its work, and what is read of its log, at most.
const LINE: u64 = 256 << 10;
const RESULT: u64 = 8 << 20;
const LOG: u64 = 64 << 10;
/// The program's share of the CPUs while they are busy, beside all containers together, which have 100, and the
/// system's services, which have as much: it waits for them, and gets the same while the app stands still.
const WAITS: u64 = 1;
const HURRIES: u64 = 100;
/// The program needs 64 MiB. The rest is what the kernel remembers of the files.
const LEAST_MEMORY: u64 = 128 << 20;
/// A set that had no backup for so long needs nothing beside the volumes any more.
const FORGOTTEN: Duration = Duration::from_secs(35 * 86_400);
/// The folder for the work of a restore or a check begins with this. That of a backup has the name of
/// its set, and stays for the next one.
const ONCE: &str = "op-";

/// What an agent has to know of an operation that another one began. It holds no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    id: String,
    restore: bool,
    stop_app: bool,
    disks: Vec<Volume>,
    #[serde(default)]
    databases: Vec<Database>,
    /// The name of the folder for its work.
    work: String,
}

impl Job {
    fn of(id: &str, order: &Order) -> Self {
        let (restore, stop_app, work) = match &order.work {
            Work::Backup(backup) => (false, backup.stop_app, order.set_id.to_string()),
            Work::Restore(_) => (true, false, format!("{ONCE}{id}")),
            Work::Check(_) => (false, false, format!("{ONCE}{id}")),
        };
        let (disks, databases) = (order.disks.clone(), order.databases.clone());
        Self { id: id.to_owned(), restore, stop_app, disks, databases, work }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The container in which the program runs.
    pub fn helper(&self) -> String {
        format!("{}{}", Helper::ID_BEGINS, self.id)
    }

    /// It reads what is stored, and nothing of this server.
    fn is_check(&self) -> bool {
        self.disks.is_empty() && self.databases.is_empty()
    }

    fn volumes(&self) -> Vec<String> {
        self.disks.iter().map(|disk| disk.volume_id.clone()).collect()
    }

    /// Whether a container may write to one of its disks now.
    fn is_written_by(&self, w: &ObservedWorkload) -> bool {
        let writes = |id: &str| w.app.volumes.iter().any(|v| v.id == id && !v.read_only);
        w.may_run() && self.disks.iter().any(|disk| writes(&disk.volume_id))
    }
}

/// The volumes of a job are not deleted meanwhile. Those that are filled do not get a container either.
pub struct Held {
    _with_others: Vec<OwnedRwLockReadGuard<()>>,
    _alone: Vec<OwnedRwLockWriteGuard<()>>,
}

pub struct Jobs<R, N> {
    ctx: Arc<AppContext<R, N>>,
    registry: Registry,
    points: Mutex<BTreeMap<String, Point>>,
}

/// Has a folder for each operation.
fn folders(run_dir: &Path) -> PathBuf {
    run_dir.join("disks")
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn failed(what: &str) -> impl Fn(io::Error) -> String {
    move |e| {
        let code = if e.kind() == io::ErrorKind::StorageFull { "no_room" } else { "disk" };
        format!("{code}: {what}: {e}")
    }
}

fn private_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

pub(super) fn private_file(path: &Path, content: &[u8]) -> io::Result<()> {
    fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?.write_all(content)
}

/// Nothing where there is no such file.
pub(super) fn read(path: &Path, at_most: u64) -> Vec<u8> {
    let mut content = Vec::new();
    let _ = fs::File::open(path).and_then(|file| file.take(at_most).read_to_end(&mut content));
    content
}

async fn blocking<T: Send + 'static>(what: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<T> {
    tokio::task::spawn_blocking(what).await.unwrap_or_else(|e| Err(io::Error::other(e)))
}

/// The operations of an agent before this one of which not everything is gone.
pub fn left(run_dir: &Path) -> Vec<Job> {
    let Ok(entries) = fs::read_dir(folders(run_dir)) else { return Vec::new() };
    let mut jobs = Vec::new();
    for folder in entries.filter_map(Result::ok).map(|entry| entry.path()) {
        // The program has read it by now, or never will, and there are secrets in it.
        let _ = fs::remove_file(folder.join("order"));
        match serde_json::from_slice::<Job>(&read(&folder.join("job"), RESULT)) {
            Ok(job) if folder.file_name().is_some_and(|name| *name == *job.id) => jobs.push(job),
            _ => {
                tracing::warn!(folder = %folder.display(), "an operation that had not begun: removing its folder");
                let _ = fs::remove_dir_all(&folder);
            }
        }
    }
    jobs
}

impl<R: RuntimeDriver + Processes, N: NetworkDriver> Jobs<R, N> {
    pub fn new(ctx: Arc<AppContext<R, N>>, registry: Registry) -> Self {
        Self { ctx, registry, points: Mutex::default() }
    }

    fn folder(&self, id: &str) -> PathBuf {
        folders(&self.ctx.run_dir).join(id)
    }

    /// The operations that are being done, and how far they are.
    pub fn points(&self) -> Vec<DisksReport> {
        let report = |(id, point): (&String, &Point)| DisksReport { operation_id: id.clone(), point: *point };
        lock(&self.points).iter().map(report).collect()
    }

    /// Does what the control plane asked for.
    pub async fn run(&self, id: &str, order: &Order) -> OpResult {
        let job = Job::of(id, order);
        // One at a time on a server, and those of the databases are among them. A restore does not
        // wait: somebody waits for it. Nobody waits for a check, which may take hours, so it takes
        // nobody's turn.
        let (_busy, _turn) = if job.is_check() {
            (None, None)
        } else if job.restore {
            (Some(self.ctx.budget.busy()), None)
        } else {
            (None, self.ctx.budget.background(false, false).await.ok())
        };
        let _held =
            self.hold(&job).ok_or("volume_attached: a volume is being deleted, or a container is made for it")?;
        self.start(&job, order).await?;
        self.attend(&job).await
    }

    /// Goes on with what an agent before this one began.
    pub async fn go_on(&self, job: &Job, _held: Option<Held>) -> OpResult {
        let _busy = (!job.is_check()).then(|| self.ctx.budget.busy());
        self.attend(job).await
    }

    /// For as long as the operation goes on. `None`: a volume is being deleted or, for a restore, a
    /// container is made that gets it.
    pub fn hold(&self, job: &Job) -> Option<Held> {
        let (locks, volumes) = (&self.ctx.volume_locks, job.volumes());
        let (alone, with_others) = if job.restore { (&volumes[..], &[][..]) } else { (&[][..], &volumes[..]) };
        Some(Held {
            _with_others: with_others.iter().map(|id| locks.hold(id)).collect::<Option<_>>()?,
            _alone: alone.iter().map(|id| locks.take(id)).collect::<Option<_>>()?,
        })
    }

    /// Its result is written down: nothing of it is needed any more.
    pub fn forget(&self, id: &str) {
        match fs::remove_dir_all(self.folder(id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                tracing::warn!(operation = id, error = %e, "cannot remove the folder of an operation");
            }
            _ => {}
        }
    }

    async fn start(&self, job: &Job, order: &Order) -> Result<(), String> {
        let (folder, no_folder) = (self.folder(&job.id), failed("the folder of the operation"));
        let (agent, empty) = (folder.join("agent"), folder.join("empty"));
        private_dir(&agent).and_then(|()| private_dir(&empty)).map_err(&no_folder)?;
        dumps::make_pipes(&agent, job.databases.len()).map_err(&no_folder)?;
        // As a volume that was made just now.
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o755)).map_err(&no_folder)?;
        let mut mounts = Vec::new();
        for (n, disk) in job.disks.iter().enumerate() {
            let source = if job.restore { self.disk_to_fill(disk).await? } else { self.disk(disk, &empty)? };
            mounts.push(BindMount { source, destination: format!("/disks/{n}"), read_only: !job.restore });
        }
        let space = self.ctx.storage.space().await.unwrap_or_default();
        let places = Places {
            disks: mounts.iter().map(|mount| PathBuf::from(&mount.destination)).collect(),
            databases: (0..job.databases.len()).map(|n| Path::new("/agent").join(dumps::pipe(n))).collect(),
            work: "/work".into(),
            agent: "/agent/socket".into(),
            reserve_bytes: storage::disk_reserve(space.total_bytes),
        };
        let mount = |source, at: &str, read_only| BindMount { source, destination: at.to_owned(), read_only };
        mounts.push(mount(self.work(job)?, "/work", false));
        // The folder, not the socket: the next agent makes a new one.
        mounts.push(mount(agent, "/agent", true));
        for file in ["/etc/resolv.conf", "/etc/hosts"] {
            mounts.extend(fs::canonicalize(file).ok().map(|source| mount(source, file, true)));
        }
        let memory = crate::metrics::mem_total().unwrap_or_default() / 4;
        let helper = Helper {
            id: job.helper(),
            args: vec!["disks".to_owned()],
            input: folder.join("order"),
            output: folder.join("result"),
            errors: folder.join("log"),
            mounts,
            memory_bytes: memory.max(LEAST_MEMORY),
        };
        let known = serde_json::to_vec(job).map_err(|e| no_folder(e.into()))?;
        for (path, content) in
            [(&helper.output, Vec::new()), (&helper.errors, Vec::new()), (&folder.join("job"), known)]
        {
            private_file(path, &content).map_err(&no_folder)?;
        }
        private_file(&helper.input, &order.write(&places)).map_err(&no_folder)?;
        let started = self.ctx.runtime.start_helper(&helper).await;
        let _ = fs::remove_file(&helper.input);
        started.map_err(|e| match e {
            RuntimeError::Invalid(why) => why,
            e => format!("interrupted: its program did not start: {e}"),
        })
    }

    /// What there is of a disk. One that no container had yet holds nothing.
    fn disk(&self, disk: &Volume, empty: &Path) -> Result<PathBuf, String> {
        let volume = self.ctx.storage.path(&disk.volume_id);
        let (data, meta) = (storage::app::data_dir(&volume), storage::read_meta(&volume));
        if meta.restoring {
            return Err(format!("volume_restoring: not all of {} is back from its backup", disk.name));
        }
        if !data.is_dir() {
            return Ok(empty.to_owned());
        }
        if !meta.app {
            return Err(format!("invalid_operation: the volume of {} is not an app's", disk.name));
        }
        Ok(data)
    }

    async fn disk_to_fill(&self, disk: &Volume) -> Result<PathBuf, String> {
        let list = self.ctx.runtime.list().await.map_err(|e| format!("interrupted: {e}"))?;
        if list.iter().any(|w| w.app.volumes.iter().any(|v| v.id == disk.volume_id)) {
            return Err(format!("volume_attached: a container has the volume of {}", disk.name));
        }
        let made = self.ctx.storage.prepare_app(&disk.volume_id).await;
        let volume = self.ctx.storage.path(&disk.volume_id);
        // One that an earlier try did not fill is kept from containers, and not from this one.
        if let Err(e) = made
            && !storage::read_meta(&volume).restoring
        {
            return Err(format!("disk: the volume of {}: {e}", disk.name));
        }
        let data = storage::app::data_dir(&volume);
        blocking(move || storage::app::begin_restore(&volume)).await.map_err(|e| match e.kind() {
            io::ErrorKind::DirectoryNotEmpty => format!("not_empty: the volume of {} holds something", disk.name),
            _ => failed("a volume")(e),
        })?;
        Ok(data)
    }

    /// The folder for its work. Those that nobody needs any more go.
    fn work(&self, job: &Job) -> Result<PathBuf, String> {
        let all = self.ctx.storage.backups_dir();
        let work = all.join(&job.work);
        private_dir(&work).map_err(failed("the folder for its work"))?;
        let is_old = |entry: &fs::DirEntry| {
            let changed = entry.metadata().and_then(|meta| meta.modified()).unwrap_or_else(|_| SystemTime::now());
            entry.file_name() != *job.work && changed.elapsed().is_ok_and(|age| age > FORGOTTEN)
        };
        for old in fs::read_dir(&all).into_iter().flatten().filter_map(Result::ok).filter(is_old) {
            tracing::info!(folder = %old.path().display(), "a set without a backup for a long time: its folder goes");
            let _ = fs::remove_dir_all(old.path());
        }
        Ok(work)
    }

    /// Removes what restores and checks have left beside the volumes, except these.
    pub fn clear_work(&self, jobs: &[Job]) {
        let is_left = |entry: &fs::DirEntry| {
            entry.file_name().to_str().is_some_and(|name| name.starts_with(ONCE) && jobs.iter().all(|j| j.work != name))
        };
        let all = fs::read_dir(self.ctx.storage.backups_dir());
        for left in all.into_iter().flatten().filter_map(Result::ok).filter(is_left) {
            let _ = fs::remove_dir_all(left.path());
        }
    }

    /// Answers the program until it has ended. What came of it.
    async fn attend(&self, job: &Job) -> OpResult {
        lock(&self.points).insert(job.id.clone(), Point::default());
        let ended = self.answer(job).await;
        lock(&self.points).remove(&job.id);
        let result = ended.map_err(|e| format!("interrupted: {e}")).and_then(|()| self.outcome(job));
        let _ = self.forget_names(job).await;
        if let Err(e) = self.ctx.runtime.end_helper(&job.helper()).await {
            tracing::warn!(operation = %job.id, error = %e, "cannot remove what is left of its program");
        }
        self.dumps(job, &self.folder(&job.id)).end().await;
        if job.restore
            && let Ok(result) = &result
        {
            self.is_back(job, result).await.map_err(failed("a volume"))?;
        }
        if job.work.starts_with(ONCE) {
            let _ = fs::remove_dir_all(self.ctx.storage.backups_dir().join(&job.work));
        }
        result
    }

    fn dumps<'a>(&'a self, job: &'a Job, folder: &'a Path) -> Dumps<'a, R> {
        Dumps {
            runtime: &*self.ctx.runtime,
            registry: &self.registry,
            storage: &self.ctx.storage,
            operation: &job.id,
            folder,
            databases: &job.databases,
        }
    }

    async fn answer(&self, job: &Job) -> io::Result<()> {
        let folder = self.folder(&job.id);
        let (socket, dumps) = (folder.join("agent/socket"), self.dumps(job, &folder));
        match fs::remove_file(&socket) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let listener = UnixListener::bind(&socket)?;
        let (mut lines, mut look) = (FuturesUnordered::new(), tokio::time::interval(LOOK));
        let mut touch = tokio::time::interval(TOUCH);
        loop {
            tokio::select! {
                line = listener.accept() => lines.push(self.hear(line?.0, job, &dumps)),
                Some(()) = lines.next() => {}
                _ = touch.tick(), if job.restore => dumps.touch(),
                _ = look.tick() => match self.ctx.runtime.helper_runs(&job.helper()).await {
                    Ok(true) => {}
                    Ok(false) => return Ok(()),
                    Err(e) => tracing::debug!(operation = %job.id, error = %e, "cannot see whether its program runs"),
                }
            }
        }
    }

    /// What the program said when it ended.
    fn outcome(&self, job: &Job) -> OpResult {
        let folder = self.folder(&job.id);
        for line in String::from_utf8_lossy(&read(&folder.join("log"), LOG)).lines() {
            tracing::info!(operation = %job.id, "{line}");
        }
        match serde_json::from_slice(&read(&folder.join("result"), RESULT)) {
            Ok(Outcome::Done(result)) => Ok(result),
            Ok(Outcome::Failed(why)) => Err(why),
            Err(_) => {
                let cgroup = self.ctx.runtime.cgroup_dir(&job.helper());
                let killed = cgroup.as_deref().and_then(cgroup::oom_kills).is_some_and(|n| n > 0);
                let why = if killed { "the server was short of memory" } else { "its program ended too early" };
                Err(format!("interrupted: {why}"))
            }
        }
    }

    /// Containers may have the disks that were filled.
    async fn is_back(&self, job: &Job, result: &serde_json::Value) -> io::Result<()> {
        for disk in &job.disks {
            let filled = result["disks"].as_array().is_some_and(|names| names.iter().any(|name| *name == *disk.name));
            let volume = self.ctx.storage.path(&disk.volume_id);
            blocking(move || storage::app::end_restore(&volume, filled)).await?;
        }
        Ok(())
    }

    /// Answers one line of the program. When it breaks off the app goes on, and nobody keeps the databases
    /// in mind any more.
    async fn hear(&self, mut line: UnixStream, job: &Job, dumps: &Dumps<'_, R>) {
        let (read, mut write) = line.split();
        let mut read = BufReader::new(read);
        let (mut still, mut told) = (None::<Still>, None::<Instant>);
        let (mut kept, mut finishes) = (Kept::default(), Finishes::default());
        loop {
            let mut text = Vec::new();
            let _ = (&mut read).take(LINE).read_until(b'\n', &mut text).await;
            if text.last() != Some(&b'\n') {
                return;
            }
            let reply = match serde_json::from_slice(&text) {
                Ok(Say::Progress(point)) => {
                    lock(&self.points).insert(job.id.clone(), point);
                    if told.is_none_or(|at| at.elapsed() >= TELL) {
                        told = Some(Instant::now());
                        self.ctx.changed.notify_one();
                    }
                    continue;
                }
                Ok(Say::StandStill) => {
                    drop(still.take());
                    self.one_moment(job, dumps, &mut still, &mut kept).await.into()
                }
                Ok(Say::GoOn) => {
                    let stood_still = match still.take() {
                        Some(still) => still.go_on().await,
                        None => false,
                    };
                    self.share_cpu(job, WAITS);
                    // It looks at the disks again only if this moment did not do, and then before the next one.
                    drop(self.forget_names(job));
                    Reply { stood_still, ..Reply::default() }
                }
                Ok(Say::Dump { name }) => dumps.dump(&mut kept, &name).await.into(),
                Ok(Say::Dumped { name }) => dumps.dumped(&mut kept, &name).await.into(),
                Ok(Say::Fill { name, was, about }) => dumps.fill(&name, &was, about).await.into(),
                Ok(Say::Filled { name }) => dumps.filled(&mut finishes, &name).await.into(),
                Err(e) => {
                    tracing::warn!(operation = %job.id, error = %e, "its program said something else");
                    return;
                }
            };
            let mut reply = serde_json::to_vec(&reply).unwrap_or_default();
            reply.push(b'\n');
            if write.write_all(&reply).await.is_err() {
                return;
            }
        }
    }

    /// Lets the app stand still, and keeps its databases in mind as they are then. When only the first could
    /// not be had, what the program reads meanwhile does not count.
    async fn one_moment(
        &self,
        job: &Job,
        dumps: &Dumps<'_, R>,
        still: &mut Option<Still>,
        kept: &mut Kept,
    ) -> Result<Reply, Failed> {
        // Their servers may have to wake up. The app goes on meanwhile.
        *kept = dumps.open().await?;
        self.share_cpu(job, HURRIES);
        let now = self.stand_still(job).await;
        if let Err(failed) = dumps.keep(kept).await {
            self.share_cpu(job, WAITS);
            return Err(failed);
        }
        *still = now.map_err(|e| tracing::info!(operation = %job.id, "the app did not stand still: {e}")).ok();
        let left = still.as_ref().map(Still::left).unwrap_or_default();
        Ok(Reply { for_ms: u64::try_from(left.as_millis()).unwrap_or(u64::MAX), ..Reply::default() })
    }

    /// Nobody writes to the disks from now on, for as long as this says. An error: that could not be
    /// had now.
    async fn stand_still(&self, job: &Job) -> Result<Still, String> {
        let (locks, volumes) = (&self.ctx.volume_locks, job.volumes());
        // Its services end as for any other reason, and start again when this is dropped. A run of
        // something else comes to its own end.
        let rest = job.stop_app.then(|| locks.rest(volumes.clone()));
        let limit = if rest.is_some() { RESTS } else { STANDS_STILL };
        let since = Instant::now();
        loop {
            while rest.is_some() && !self.writers(job).await?.is_empty() {
                if since.elapsed() > ENDS_WITHIN {
                    return Err("a container of it did not end".to_owned());
                }
                tokio::time::sleep(LOOK / 5).await;
            }
            let quiet = timeout(QUIET_WITHIN, locks.still(&volumes)).await;
            let quiet = quiet.map_err(|_| "a container of it was starting or ending all the time")?;
            let writers = self.writers(job).await?;
            if rest.is_some() && !writers.is_empty() {
                // It has begun since the last look.
                continue;
            }
            let cgroups = writers.iter().filter_map(|w| self.ctx.runtime.cgroup_dir(&w.container_id)).collect();
            return Still::begin(cgroups, (rest, quiet), STOPS_WITHIN, limit).await.map_err(|e| e.to_string());
        }
    }

    async fn writers(&self, job: &Job) -> Result<Vec<ObservedWorkload>, String> {
        let mut list = self.ctx.runtime.list().await.map_err(|e| e.to_string())?;
        list.retain(|w| job.is_written_by(w));
        Ok(list)
    }

    /// The names of all files on the disks are in the memory of its program, so that the app stands still only for a
    /// moment. Nobody needs them any more ([`cgroup::forget_names`]).
    fn forget_names(&self, job: &Job) -> JoinHandle<()> {
        let dir = self.ctx.runtime.cgroup_dir(&job.helper());
        tokio::task::spawn_blocking(move || {
            if let Some(dir) = dir {
                cgroup::forget_names(&dir);
            }
        })
    }

    fn share_cpu(&self, job: &Job, weight: u64) {
        if let Some(dir) = self.ctx.runtime.cgroup_dir(&job.helper()) {
            cgroup::write_cpu_weight(&dir, weight);
        }
    }
}

/// Ends the programs of all operations: this server does nothing for its control plane any more.
pub async fn end_all<R: RuntimeDriver>(runtime: &R, run_dir: &Path) {
    for job in left(run_dir) {
        if let Err(e) = runtime.end_helper(&job.helper()).await {
            tracing::warn!(operation = %job.id, error = %e, "cannot end the program of an operation");
        }
        let _ = fs::remove_dir_all(folders(run_dir).join(&job.id));
    }
}
