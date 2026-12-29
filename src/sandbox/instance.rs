//! One sandbox, from the first line that is written of it to the last trace that is removed.
//!
//! Each has a task of its own. It makes the container, greets the program in it, and looks after its time, its memory and
//! its disk. When it ends, whyever, all of it goes: its network first, then its processes, then what they have written.
//! What it does is written down before it is done ([`super::record`]). The agent after this one goes on with a sandbox that
//! lives, and never starts one again.

use std::collections::BTreeMap;
use std::fs;
use std::future::pending;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::container_id;
use super::door::{Door, Doors, Ended, News};
use super::folder::Folder;
use super::images::Images;
use super::record::{End, Record, Records};
use super::spec::SandboxSpec;
use super::talk::wire::{Broken, Gone};
use super::talk::words::Begin;
use super::talk::{NoTalk, Pace, Talk};
use crate::app::crawl;
use crate::app::instance::AppContext;
use crate::app::looks::Looks;
use crate::app::pressure::{Running, is_told};
use crate::cgroup::{is_empty, oom_kills, own_ooms, pids_refused};
use crate::exec::journal::Moment;
use crate::network::NetworkDriver;
use crate::protocol::types::{InstanceReport, InstanceState, SandboxEnd, SandboxReport};
use crate::runtime::{PullAuth, RuntimeDriver, RuntimeError, SandboxRequest, TaskStatus};
use crate::secret::Secret;
use crate::validate::{DesiredSandbox, RunState, Sandbox};

const STARTS_WITHIN: Duration = Duration::from_secs(600);
/// The program in it answers within milliseconds, unless the server or the sandbox has other things to do.
const ANSWERS_WITHIN: Duration = Duration::from_secs(60);
/// Something that has failed is tried again after so long: the removal of a sandbox, and a call while containerd is away.
const AGAIN: Duration = Duration::from_secs(10);
const CONTAINERD_AGAIN: Duration = Duration::from_secs(2);
const FIRST_SAMPLE: Duration = Duration::from_secs(1);
/// The kernel knows sooner than containerd that nothing runs any more. After so long containerd is not waited for.
const ENDED_AGAIN: Duration = Duration::from_secs(1);
const NOTICED_WITHIN: Duration = Duration::from_secs(10);
/// What is expected of a start, whatever the limit.
const TO_BEGIN: u64 = 64 << 20;
/// With less than this left a disk is full: hardly any file finds room, and the last bytes are never written.
const HARDLY_ANY: u64 = 1 << 20;

const CUT_OFF: &str = "start_cut_off";
const TOO_LONG: &str = "it was not there after 10 minutes";
const NO_MEMORY: &str = "the server had no memory left for it";

/// What the sandboxes of a server share.
pub struct Shared<R, N> {
    pub ctx: Arc<AppContext<R, N>>,
    pub records: Records,
    pub pace: Arc<Pace>,
    pub images: Images,
    pub doors: Arc<Doors>,
}

/// What the control plane wants of a sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Order {
    pub generation: u64,
    pub run: RunState,
    pub lifetime_s: u32,
}

impl From<&DesiredSandbox> for Order {
    fn from(of: &DesiredSandbox) -> Self {
        Self { generation: of.generation, run: of.desired, lifetime_s: of.spec.lifetime_s }
    }
}

/// How it stands.
#[derive(Clone, Debug, PartialEq)]
pub struct View {
    pub report: InstanceReport,
    /// Nothing is left of it on the server.
    pub gone: bool,
    /// Its record too: nobody asks for it any more.
    pub over: bool,
}

/// The reconciler's side of a sandbox.
pub struct Spawned {
    pub view: watch::Receiver<View>,
    /// `None`: it is not listed any more.
    pub order: watch::Sender<Option<Order>>,
    pub task: JoinHandle<()>,
}

/// Looks after a sandbox from now on. With `spec` it starts, and otherwise an agent before this one has left `record`.
pub fn spawn<R: RuntimeDriver, N: NetworkDriver>(
    shared: &Arc<Shared<R, N>>,
    id: &str,
    mut record: Record,
    order: Option<Order>,
    spec: Option<Arc<SandboxSpec>>,
) -> Spawned {
    if spec.is_none() && record.since.is_none() && record.end.is_none() {
        record.end = Some(End::failed(CUT_OFF));
    }
    let state = match &record.end {
        Some(end) => ended(&record, end),
        None if spec.is_some() => InstanceState::Pending,
        None => InstanceState::Running,
    };
    let ctx = &shared.ctx;
    let door = shared.doors.make(id);
    if let Some(ended) = Ended::of(&record) {
        door.close(ended);
    }
    let news = door.news();
    let folder = Folder::of(&ctx.run_dir, id);
    let container = Container { id: container_id(id), folder, ctx: ctx.clone(), of: id.to_owned(), door };
    let mut usage = Usage::default();
    if spec.is_none() && !record.gone {
        // Of one that was found the first report says that already.
        usage.measure(container.cgroup().as_deref(), &record, Instant::now());
    }
    let (order, wanted) = watch::channel(order);
    let first = report(id, &record, state, &usage, &container.door);
    let first = View { report: first, gone: record.gone, over: false };
    let (says, view) = watch::channel(first);
    let actor = Actor {
        id: id.to_owned(),
        container: Arc::new(container),
        shared: shared.clone(),
        order: wanted,
        view: says,
        usage,
        record,
        noted: None,
        looks: Looks::new(id, ctx.alarms.clone(), ctx.pressure.clone()),
        end_now: Arc::default(),
        news,
    };
    Spawned { view, order, task: tokio::spawn(actor.run(spec)) }
}

/// The state of one that has ended.
fn ended(record: &Record, end: &End) -> InstanceState {
    if !record.gone {
        InstanceState::Stopping
    } else if end.how == SandboxEnd::Failed && record.started_at.is_none() {
        InstanceState::Failed
    } else {
        InstanceState::Stopped
    }
}

/// What it uses of the server.
#[derive(Clone, Debug, Default)]
struct Usage {
    memory_bytes: u64,
    cpu_millis: u32,
    /// Microseconds of the processors when it was last looked at.
    cpu: Option<(Instant, u64)>,
    disk_bytes: u64,
    disk_full: bool,
}

impl Usage {
    fn measure(&mut self, cgroup: Option<&Path>, record: &Record, now: Instant) {
        if let Some(used) = cgroup.and_then(crate::metrics::cgroup_usage) {
            self.memory_bytes = used.memory_bytes.min(record.resources.memory_bytes);
            if let Some((at, before)) = self.cpu.replace((now, used.cpu_usage_usec)) {
                let wall = u64::try_from(now.duration_since(at).as_micros()).unwrap_or(u64::MAX).max(1);
                let used = used.cpu_usage_usec.saturating_sub(before);
                self.cpu_millis = u32::try_from(used.saturating_mul(1000) / wall).unwrap_or(u32::MAX);
            }
        }
        self.look_at_the_disk(record);
    }

    fn look_at_the_disk(&mut self, record: &Record) {
        let Some(file) = record.written.as_deref().and_then(|file| fs::symlink_metadata(file).ok()) else { return };
        self.disk_bytes = file.blocks().saturating_mul(512);
        self.disk_full = self.disk_bytes.saturating_add(HARDLY_ANY) >= record.resources.disk_bytes;
    }
}

fn report(id: &str, record: &Record, state: InstanceState, usage: &Usage, door: &Door) -> InstanceReport {
    let has_address = !record.gone && !record.address.is_unspecified();
    let end = record.end.as_ref();
    InstanceReport {
        id: id.to_owned(),
        generation: record.generation,
        state,
        message: end.and_then(|end| end.why.clone()),
        started_at: record.started_at,
        address: has_address.then(|| record.address.to_string()),
        sandbox: Some(SandboxReport {
            end: end.map(|end| end.how),
            memory_bytes: usage.memory_bytes,
            cpu_millis: usage.cpu_millis,
            disk_bytes: usage.disk_bytes,
            disk_full: usage.disk_full || end.is_some_and(|end| end.disk_full),
            commands: door.commands(),
        }),
        ..InstanceReport::default()
    }
}

/// The container of a sandbox, for whoever asks how that stands.
struct Container<R, N> {
    id: String,
    /// The sandbox.
    of: String,
    folder: Folder,
    ctx: Arc<AppContext<R, N>>,
    /// Where its commands find it.
    door: Arc<Door>,
}

impl<R: RuntimeDriver, N: NetworkDriver> Container<R, N> {
    fn cgroup(&self) -> Option<PathBuf> {
        self.ctx.runtime.cgroup_dir(&self.id)
    }

    /// Whether a process of it is there. The kernel says so, and containerd need not be started for the question. `None`:
    /// it has no cgroup of its own here.
    fn has_processes(&self) -> Option<bool> {
        self.cgroup().map(|dir| dir.exists() && !is_empty(&dir))
    }

    /// Returns when it has ended, whoever has done that.
    async fn ends(self: Arc<Self>) -> End {
        let mut exits = self.ctx.exits.clone();
        let mut empty_since = None;
        loop {
            // The end of anything on the server, or now and then without one.
            let pause = if empty_since.is_some() { ENDED_AGAIN } else { self.ctx.sample_interval };
            if let Ok(Err(_)) = timeout(pause, exits.changed()).await {
                return pending().await;
            }
            if let Some(end) = self.has_ended().await {
                return end;
            }
            if self.has_processes() != Some(false) {
                empty_since = None;
            } else if empty_since.get_or_insert_with(Instant::now).elapsed() > NOTICED_WITHIN {
                return self.why(None);
            }
        }
    }

    /// How it has ended, if it has.
    async fn has_ended(&self) -> Option<End> {
        if self.has_processes() == Some(true) {
            return None;
        }
        match self.ctx.runtime.inspect(&self.id).await {
            Ok(found) => match found.and_then(|found| found.task).map(|task| task.status) {
                Some(TaskStatus::Stopped { exit_code }) => Some(self.why(Some(exit_code))),
                None => Some(self.why(None)),
                Some(_) => None,
            },
            Err(e) => {
                tracing::warn!(instance = %self.of, error = %e, "cannot ask whether a sandbox still runs");
                None
            }
        }
    }

    /// Why it has ended by itself, by what the kernel has counted.
    fn why(&self, exit_code: Option<u32>) -> End {
        let cgroup = self.cgroup();
        let count = |of: fn(&Path) -> Option<u64>| cgroup.as_deref().and_then(of).unwrap_or(0);
        let (killed, own, refused) = (count(oom_kills), count(own_ooms), count(pids_refused));
        let said = self.folder.last_words();
        tracing::info!(instance = %self.of, ?exit_code, killed, own, refused, ?said, "a sandbox has ended by itself");
        match exit_code {
            _ if killed > 0 && own > 0 => End::of(SandboxEnd::OutOfMemory),
            _ if killed > 0 => End::failed(NO_MEMORY),
            // The program in it knows its time as well.
            Some(0) => End::of(SandboxEnd::TimeOver),
            _ if refused > 0 => End::of(SandboxEnd::TooManyProcesses),
            Some(code) => End::failed(format!("its container has ended with exit code {code}")),
            None => End::failed("its container has ended"),
        }
    }

    /// Talks to the program in it until that is over. `begin` is what the program is told before anything runs, `over` when
    /// it is to end, and `there` gets the talk for all others.
    async fn talks(
        self: Arc<Self>,
        pace: Arc<Pace>,
        begin: Option<Begin>,
        over: watch::Receiver<Instant>,
        there: watch::Sender<Option<Talk>>,
    ) -> End {
        let since = Instant::now();
        let (talk, talks) = loop {
            let (to, from) = match self.folder.open() {
                Ok(ends) => ends,
                Err(e) => return self.has_ended().await.unwrap_or_else(|| End::because(format!("its pipes: {e}"))),
            };
            match Talk::open(to, from, pace.clone()).await {
                Ok(both) => break both,
                Err(NoTalk::Silent) if since.elapsed() < ANSWERS_WITHIN => {}
                Err(NoTalk::Silent) => return End::failed("it did not answer its server for a minute"),
                Err(NoTalk::Version(version)) => {
                    tracing::warn!(instance = %self.of, version, "a sandbox speaks another version");
                    return End::failed("it was started by a release of the server agent that this one cannot talk to");
                }
            }
        };
        let tells = async {
            if let Some(begin) = begin {
                match talk.begin(begin).await {
                    Ok(true) => {}
                    Ok(false) => return End::failed("its folder cannot be made"),
                    Err(Gone) => return pending().await,
                }
            }
            there.send_replace(Some(talk.clone()));
            // Each of them goes on until there is no talk any more.
            let _ = tokio::join!(
                says_its_time(&talk, over),
                hears(&talk, &self.door),
                says_what_is_known(&talk, &self.door)
            );
            pending().await
        };
        let end = tokio::select! {
            Broken(why) = talks => End::failed(format!("its server does not understand the program in it any more: {why}")),
            end = tells => end,
        };
        there.send_replace(None);
        self.has_ended().await.unwrap_or(end)
    }
}

/// Says until when the sandbox may live, and again when that changes.
async fn says_its_time(talk: &Talk, mut over: watch::Receiver<Instant>) -> Result<(), Gone> {
    loop {
        let at = *over.borrow_and_update();
        talk.life(at.saturating_duration_since(Instant::now())).await?;
        over.changed().await.map_err(|_| Gone)?;
    }
}

/// Hears the ends of the commands that nobody waits for.
async fn hears(talk: &Talk, door: &Door) -> Result<(), Gone> {
    let mut news = talk.news().await?;
    loop {
        let (id, end) = news.next().await?;
        door.hears(id, end).await;
    }
}

/// Says of which of them the control plane knows.
async fn says_what_is_known(talk: &Talk, door: &Door) -> Result<(), Gone> {
    loop {
        let id = door.known().await;
        talk.told(&id).await?;
    }
}

/// A sandbox that runs.
struct Lives {
    /// Its time counts from here.
    began: Instant,
    /// And ends here, for both sides.
    over: watch::Sender<Instant>,
    /// There while the program in it can be talked to.
    talk: watch::Receiver<Option<Talk>>,
    /// Whoever sees first that it has ended says how. They stop when this is dropped.
    ends: JoinSet<End>,
}

async fn first(ends: &mut JoinSet<End>) -> End {
    match ends.join_next().await {
        Some(end) => end.unwrap_or_else(|e| End::failed(e.to_string())),
        None => pending().await,
    }
}

/// The talk with the program in it, as soon as there is one.
async fn opens(talk: &mut watch::Receiver<Option<Talk>>) -> Talk {
    let there = talk.wait_for(Option::is_some).await.ok().and_then(|there| there.clone());
    match there {
        Some(there) => there,
        None => pending().await,
    }
}

/// Returns when nobody wants it any more, or when the command that it was made for has ended.
async fn unwanted(mut order: watch::Receiver<Option<Order>>, door: &Door) -> End {
    let told = async {
        let is_told = order.wait_for(|order| !wants(*order)).await.is_ok();
        if !is_told {
            // The agent ends.
            pending::<()>().await;
        }
    };
    tokio::select! {
        () = told => {}
        () = door.told_to_end() => {}
    }
    End::of(SandboxEnd::Ended)
}

fn wants(order: Option<Order>) -> bool {
    order.is_some_and(|order| order.run == RunState::Running)
}

struct Actor<R, N> {
    id: String,
    container: Arc<Container<R, N>>,
    shared: Arc<Shared<R, N>>,
    order: watch::Receiver<Option<Order>>,
    view: watch::Sender<View>,
    usage: Usage,
    record: Record,
    /// The record is on its way to the disk.
    noted: Option<JoinHandle<()>>,
    looks: Looks,
    /// The server is out of memory, and this one is to go.
    end_now: Arc<Notify>,
    /// Commands that nobody waited for have ended, or the control plane knows of them now.
    news: watch::Receiver<News>,
}

impl<R: RuntimeDriver, N: NetworkDriver> Actor<R, N> {
    async fn run(mut self, spec: Option<Arc<SandboxSpec>>) {
        if !self.record.gone {
            let lives = match (self.record.end.clone(), spec) {
                (Some(end), _) => Err(end),
                (None, Some(spec)) => self.start(&spec).await,
                (None, None) => self.find().await,
            };
            let end = match lives {
                Ok(lives) => self.watch(lives).await,
                Err(end) => end,
            };
            self.clear(end).await;
        }
        // What has become of it is said until nobody asks for it any more.
        while self.order.borrow_and_update().is_some() {
            tokio::select! {
                changed = self.order.changed() => if changed.is_err() { return },
                Ok(()) = self.news.changed() => {
                    let state = self.view.borrow().report.state;
                    self.say(state);
                }
            }
        }
        if let Err(e) = self.shared.records.remove(&self.id).await {
            tracing::warn!(instance = %self.id, error = %e, "cannot remove what is written of a sandbox");
        }
        self.shared.doors.remove(&self.id);
        self.view.send_modify(|view| view.over = true);
        self.shared.ctx.changed.notify_one();
    }

    /// Says how it stands. What it uses of the server goes with the next report, everything else is worth one.
    fn say(&self, state: InstanceState) {
        let report = report(&self.id, &self.record, state, &self.usage, &self.container.door);
        let gone = self.record.gone;
        let is_new = self.view.send_if_modified(|view| {
            let is_new = view.gone != gone || view.report.notable_change(&report);
            (view.report, view.gone) = (report, gone);
            is_new
        });
        if is_new {
            self.shared.ctx.changed.notify_one();
        }
    }

    /// Writes down how it stands, one time after the other, while everything else goes on: what a sandbox writes can keep
    /// the disk busy for seconds.
    fn note(&mut self) {
        let (records, id, record) = (self.shared.records.clone(), self.id.clone(), self.record.clone());
        let before = self.noted.take();
        self.noted = Some(tokio::spawn(async move {
            if let Some(before) = before {
                let _ = before.await;
            }
            if let Err(e) = records.save(&id, &record).await {
                tracing::warn!(instance = %id, error = %e, "cannot write down how a sandbox stands");
            }
        }));
    }

    /// Between the steps of a start, which are not left half done.
    fn goes_on(&self, until: Instant) -> Result<(), End> {
        if !wants(*self.order.borrow()) || self.container.door.is_to_end() {
            Err(End::of(SandboxEnd::Ended))
        } else if Instant::now() >= until {
            Err(End::failed(TOO_LONG))
        } else {
            Ok(())
        }
    }

    async fn start(&mut self, spec: &SandboxSpec) -> Result<Lives, End> {
        let shared = self.shared.clone();
        let (ctx, container) = (&shared.ctx, self.container.clone());
        let until = Instant::now() + STARTS_WITHIN;
        shared.records.save(&self.id, &self.record).await.map_err(End::because)?;
        if !ctx.runtime.sandbox_available(Sandbox::Gvisor) {
            return Err(End::failed("sandbox_unavailable"));
        }
        self.load_image(spec, until).await?;
        self.say(InstanceState::Starting);
        ctx.pressure.make_room(&self.id, spec.resources.memory_bytes.min(TO_BEGIN)).await;
        self.goes_on(until)?;

        let (folder, address) = (container.folder.clone(), self.record.address);
        let dns = if spec.network.internet { ctx.instance_dns.clone() } else { Vec::new() };
        let made = tokio::task::spawn_blocking(move || folder.make(address, &dns)).await;
        made.map_err(End::because)?.map_err(|e| End::because(format!("cannot make its folder on the server: {e}")))?;
        let attached = if spec.network.internet {
            ctx.network.attach(&container.id, address).await
        } else {
            ctx.network.attach_closed(&container.id, address).await
        };
        attached.map_err(|e| End::because(format!("cannot give it a network: {e}")))?;
        let request = SandboxRequest {
            instance_id: self.id.clone(),
            image: spec.image.clone(),
            resources: spec.resources,
            address,
            netns_path: ctx.network.netns_path(&container.id),
            etc_dir: container.folder.etc(),
        };
        let created = ctx.runtime.create_sandbox(&request).await.map_err(End::because)?;
        self.goes_on(until)?;
        let ends = container.folder.hold().map_err(|e| End::because(format!("its pipes: {e}")))?;
        ctx.runtime.start_sandbox(&container.id, &container.folder.pipes()).await.map_err(End::because)?;
        drop(ends);

        let begin = Begin {
            env: variables(created.env, spec),
            uid: created.uid,
            gid: created.gid,
            groups: created.groups,
            folder: spec.folder.clone(),
            left_ms: u64::from(self.record.lifetime_s) * 1000,
        };
        let mut lives = self.lives(Some(begin), Instant::now());
        let Lives { talk, ends, .. } = &mut lives;
        let there = async { talk.wait_for(Option::is_some).await.is_ok() };
        tokio::select! {
            true = there => {}
            end = first(ends) => return Err(end),
            end = unwanted(self.order.clone(), &container.door) => return Err(end),
            () = sleep_until(until) => return Err(End::failed(TOO_LONG)),
        }
        // Nothing of whoever has made it runs before this is on the disk.
        let mut record = self.record.clone();
        record.since = Some(Moment::now().map_err(End::because)?);
        record.started_at = Some(ctx.clock.now());
        record.written = created.written;
        shared.records.save(&self.id, &record).await.map_err(End::because)?;
        self.record = record;
        lives.began = Instant::now();
        lives.over.send_replace(lives.began + self.lifetime());
        self.say(InstanceState::Running);
        Ok(lives)
    }

    /// Its image is on the server when this returns. When it is wanted no longer the transfer stops.
    async fn load_image(&mut self, spec: &SandboxSpec, until: Instant) -> Result<(), End> {
        let (ctx, images, container) = (&self.shared.ctx, &self.shared.images, &self.container.id);
        let auth = spec.image_pull.as_ref();
        let auth = auth.map(|pull| PullAuth { registry: pull.registry.clone(), token: pull.token.clone() });
        if !matches!(ctx.runtime.image_ready(&spec.image).await, Ok(true)) {
            self.say(InstanceState::Pulling);
        }
        let comes = async {
            loop {
                let loads = images.load(&ctx.puller, &spec.image, auth.as_ref(), spec.image_max_bytes, container);
                match loads.await {
                    Err(RuntimeError::Unavailable(why)) => {
                        tracing::warn!(instance = %self.id, error = %why, "the image of a sandbox has to wait");
                        sleep(CONTAINERD_AGAIN).await;
                    }
                    come => return come,
                }
            }
        };
        tokio::select! {
            come = comes => come.map_err(End::because)?,
            end = unwanted(self.order.clone(), &self.container.door) => return Err(end),
            () = sleep_until(until) => return Err(End::failed(TOO_LONG)),
        }
        images.used(&spec.image, ctx.clock.now()).await;
        Ok(())
    }

    /// Goes on with one that an agent before this one has started.
    async fn find(&mut self) -> Result<Lives, End> {
        let Some(since) = self.record.since.clone() else { return Err(End::failed(CUT_OFF)) };
        let age = loop {
            match Moment::now() {
                Ok(now) => break now.after(&since),
                Err(e) => {
                    tracing::warn!(instance = %self.id, error = %e, "cannot say how long a sandbox has lived");
                    sleep(ENDED_AGAIN).await;
                }
            }
        };
        let Some(age) = age else { return Err(End::of(SandboxEnd::ServerRestarted)) };
        if let Some(end) = self.container.has_ended().await {
            return Err(end);
        }
        let now = Instant::now();
        Ok(self.lives(None, now.checked_sub(age).unwrap_or(now)))
    }

    fn lifetime(&self) -> Duration {
        Duration::from_secs(self.record.lifetime_s.into())
    }

    /// Looks after it from now on: its processes, its memory, and the talk with it.
    fn lives(&mut self, begin: Option<Begin>, began: Instant) -> Lives {
        if let Some(cgroup) = self.container.cgroup() {
            let (runtime, container) = (self.shared.ctx.runtime.clone(), self.container.id.clone());
            let kill = Box::new(move || {
                runtime.kill_first(&container);
            });
            let one = Running { cgroup, counted: None, has_disk: false, end_now: self.end_now.clone(), kill };
            self.shared.ctx.pressure.set_running(&self.id, one);
        }
        self.looks.next = Some(Instant::now());
        let (over, until) = watch::channel(began + self.lifetime());
        let (there, talk) = watch::channel(None);
        let mut ends = JoinSet::new();
        ends.spawn(self.container.clone().talks(self.shared.pace.clone(), begin, until, there));
        ends.spawn(self.container.clone().ends());
        Lives { began, over, talk, ends }
    }

    /// Returns how it has ended.
    async fn watch(&mut self, mut lives: Lives) -> End {
        let door = self.container.door.clone();
        let mut is_open = false;
        let mut sample_at = Instant::now() + FIRST_SAMPLE;
        loop {
            let order = *self.order.borrow_and_update();
            let Some(order) = order.filter(|order| order.run == RunState::Running) else {
                return End::of(SandboxEnd::Ended);
            };
            if order != self.record.order() {
                (self.record.generation, self.record.lifetime_s) = (order.generation, order.lifetime_s);
                lives.over.send_replace(lives.began + self.lifetime());
                self.note();
                self.say(InstanceState::Running);
            }
            let over = *lives.over.borrow();
            let next = self.looks.next.map_or(sample_at, |look| look.min(sample_at)).min(over);
            tokio::select! {
                changed = self.order.changed() => {
                    if changed.is_err() {
                        // The agent ends, and the sandbox goes on.
                        return pending().await;
                    }
                    continue;
                }
                talk = opens(&mut lives.talk), if !is_open => {
                    door.open(talk);
                    is_open = true;
                }
                () = door.told_to_end() => return End::of(SandboxEnd::Ended),
                Ok(()) = self.news.changed() => self.say(InstanceState::Running),
                end = first(&mut lives.ends) => {
                    return if is_told(&self.end_now).await { End::failed(NO_MEMORY) } else { end };
                }
                () = self.looks.held_back() => {}
                () = self.end_now.notified() => return End::failed(NO_MEMORY),
                () = sleep_until(next) => {}
            }
            let now = Instant::now();
            if now >= over {
                return End::of(SandboxEnd::TimeOver);
            }
            if now >= sample_at {
                sample_at = now + self.shared.ctx.sample_interval;
                self.sample(now);
            }
            if self.is_out_of_memory(now) {
                return End::of(SandboxEnd::OutOfMemory);
            }
        }
    }

    fn is_out_of_memory(&mut self, now: Instant) -> bool {
        if !self.looks.due(now) {
            return false;
        }
        let Some(dir) = self.container.cgroup() else { return false };
        let usual = Some(self.shared.ctx.sample_interval);
        let finds = self.looks.look(now, &dir, self.record.resources.memory_bytes, usual);
        if finds.is_some() {
            tracing::info!(instance = %self.id, ?finds, "a sandbox is out of memory");
        }
        finds.is_some()
    }

    fn sample(&mut self, now: Instant) {
        self.usage.measure(self.container.cgroup().as_deref(), &self.record, now);
        if crawl::near(self.usage.memory_bytes, self.record.resources.memory_bytes) {
            self.looks.next.get_or_insert(now);
        }
        self.say(InstanceState::Running);
    }

    /// It has ended, whether something of it still runs or not. Returns when nothing is left of it.
    async fn clear(&mut self, end: End) {
        tracing::info!(instance = %self.id, how = ?end.how, why = end.why.as_deref().unwrap_or(""), "a sandbox ends");
        self.shared.ctx.pressure.remove(&self.id);
        self.looks.stop();
        if let Some(order) = *self.order.borrow() {
            self.record.generation = order.generation;
        }
        self.usage.look_at_the_disk(&self.record);
        self.record.end = Some(End { disk_full: end.disk_full || self.usage.disk_full, ..end });
        self.note();
        self.say(InstanceState::Stopping);
        if let Some(ended) = Ended::of(&self.record) {
            self.container.door.close(ended);
        }
        while let Err(why) = self.remove().await {
            tracing::warn!(instance = %self.id, error = %why, "a sandbox cannot be removed yet");
            sleep(AGAIN).await;
        }
        // Before anybody hears of it: from then on its address may be somebody else's.
        self.record.gone = true;
        self.note();
        if let Some(noted) = self.noted.take() {
            let _ = noted.await;
        }
        self.usage = Usage::default();
        let state = self.record.end.as_ref().map_or(InstanceState::Stopped, |end| ended(&self.record, end));
        self.say(state);
    }

    async fn remove(&mut self) -> Result<(), String> {
        let (ctx, container) = (self.shared.ctx.clone(), self.container.clone());
        let address = (!self.record.address.is_unspecified()).then_some(self.record.address);
        // From here on it says nothing to anybody, however long its end takes.
        if let Some(address) = address
            && let Err(e) = ctx.network.cut(&container.id, address).await
        {
            tracing::debug!(instance = %self.id, error = %e, "a sandbox has no network that could be closed");
        }
        ctx.runtime.end_now(&container.id).await.map_err(|e| format!("its processes: {e}"))?;
        self.usage.look_at_the_disk(&self.record);
        if let Some(end) = &mut self.record.end {
            end.disk_full |= self.usage.disk_full;
        }
        ctx.runtime.remove(&container.id, Duration::ZERO).await.map_err(|e| format!("its container: {e}"))?;
        ctx.network.detach(&container.id, address).await.map_err(|e| format!("its network: {e}"))?;
        let folder = container.folder.clone();
        let removed = tokio::task::spawn_blocking(move || folder.remove()).await;
        removed.map_err(|e| e.to_string())?.map_err(|e| format!("its folder: {e}"))
    }
}

/// What every command finds: the image's variables, those of the spec in their place, and the secret ones before all.
fn variables(image: Vec<(String, String)>, spec: &SandboxSpec) -> Vec<(String, Secret)> {
    let open = spec.env.iter().map(|(name, value)| (name.clone(), Secret::new(value.clone())));
    let secret = spec.secret_env.iter().map(|(name, value)| (name.clone(), value.clone()));
    let image = image.into_iter().map(|(name, value)| (name, Secret::new(value)));
    image.chain(open).chain(secret).collect::<BTreeMap<_, _>>().into_iter().collect()
}
