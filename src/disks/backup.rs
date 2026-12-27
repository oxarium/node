//! A backup (app-backups.md, "One moment, not a smear"): passes over the disks while the app runs, a
//! last look while it stands still, the app's databases as they were then, and everything into its
//! place in the storage.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::errno::Errno;
use nix::fcntl::readlinkat;
use nix::sys::resource::{UsageWho, getrusage};
use nix::sys::stat::{FileStat, SFlag, fstat};
use nix::unistd::syncfs;
use time::OffsetDateTime;

use super::cut::Cutter;
use super::dump::{self, Dump, Known, Stream};
use super::file::{self, Now, sha256};
use super::list::{self, BLOCKS, Block, Blocks, DISK, End, Entries, Is, Node, Out, POSTGRES, Takes, Tree, Up};
use super::look::{self, DIRECTORY, FILE, MAX_DEPTH, Names};
use super::object::{self, Key};
use super::old::{Old, Was};
use super::pace::{Pace, Phase, Progress};
use super::packs::{self, Packs};
use super::room::Room;
use super::set::{Inventory, LISTS, Set};
use super::store::{Body, Store};
use super::summary::{self, Object, Summary, TreeSummary};
use super::{Database, Disk, Error, Id, attributes};

/// Passes while the app runs, at most, before it is stopped for the last look.
const PASSES: usize = 4;
/// When the reading in a pass took no longer than this, the app is stopped for the rest.
const SOON: Duration = Duration::from_secs(1);
/// How often the app is stopped, at most.
const TRIES: usize = 3;
/// Files with several names whose names are kept together, in a disk.
const LINKS: usize = 64 << 10;
/// What a file has takes so much on a disk, or a multiple of it. A directory takes this too.
const ON_DISK: u64 = 4096;
/// How much content of packs that are hardly used is sent once more, at most, in a backup.
const AGAIN: u64 = 1 << 30;
/// How much of a list is sealed at a time.
const PART: usize = 256 << 10;
/// A file that was written to in the second before a pass, or since, is read again by the next one.
const YOUNG: Duration = Duration::from_secs(1);

pub struct Order<'a> {
    pub id: Id,
    pub why: &'a str,
    pub deployment_id: Option<&'a str>,
    pub agent: &'a str,
    pub disks: &'a [Disk],
    pub databases: &'a [Database],
    /// The backup that the disks came from, when it was not the last one.
    pub based_on: Option<Id>,
    pub key: &'a Key,
    /// A folder for the work of this set only, on the file system of the disks.
    pub work: &'a Path,
    /// This much stays free there.
    pub reserve: u64,
    /// How fast the disks are read while the app runs.
    pub pace: Option<&'a Pace>,
    pub progress: &'a Progress,
}

/// Who writes to the disks and to the databases.
pub trait App {
    /// It does not wait but ends, and has things that it writes only then. So it ends for every backup,
    /// also when nobody was seen to write.
    fn ends(&self) -> bool {
        false
    }

    /// Nobody writes from now on. Until when, at most. The databases are kept in mind as they are now.
    fn stand_still(&mut self) -> io::Result<Instant>;

    /// It may write again. `false`: it did so before it was told.
    fn go_on(&mut self) -> io::Result<bool>;

    /// A database as it was when the app stood still for the last time. Asked for one after the other.
    fn dump(&mut self, name: &str) -> Result<Stream, Error> {
        Err(Error::database(name, "there is nobody who could read it"))
    }

    /// The stream had an end. An error: that was not everything.
    fn dumped(&mut self, name: &str) -> Result<(), Error> {
        Err(Error::database(name, "nobody knows whether that was everything"))
    }
}

/// Makes a backup. What it could send before an error is there for the next one to go on with.
pub fn run(order: &Order<'_>, store: &dyn Store, app: &mut dyn App) -> Result<Summary, Error> {
    fs::create_dir_all(order.work).map_err(|e| Error::disk("the folder for the work", e))?;
    let mut disks: Vec<&Disk> = order.disks.iter().collect();
    disks.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let mut databases: Vec<&Database> = order.databases.iter().collect();
    databases.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let twice = disks.windows(2).any(|two| two[0].name == two[1].name)
        || databases.windows(2).any(|two| two[0].name == two[1].name);
    let set = Set { store, key: order.key };
    let there = set.inventory()?;
    let begun = there.packs.iter().any(|(name, _)| name.backup == order.id) || there.lists.contains(&order.id);
    if begun || there.summaries.contains(&order.id) || twice {
        // Every object is written once, and a list has every disk and every database once.
        return Err(Error::disk("a backup or a disk that was named twice", io::ErrorKind::AlreadyExists.into()));
    }
    let mut packs = Packs::default();
    there.packs.iter().for_each(|(name, bytes)| packs.found(*name, *bytes));
    let (mut last, mut known) = (last(&set, &there, order)?, Known::default());
    if let Some((summary, _)) = &mut last {
        spare(&mut packs, summary);
        if !databases.is_empty() && summary.trees.iter().any(|tree| tree.kind == POSTGRES) {
            let list = File::open(order.work.join("list")).map_err(|e| Error::disk("the last list", e))?;
            known = Known::of(list, order.key, &summary.list.name, &mut packs)?;
        }
        // There may be many of them.
        summary.packs = Vec::new();
    }
    std::thread::scope(|scope| {
        let writer = packs::Writer::new(order.key, order.id, store, scope);
        let (started, buffer) = (OffsetDateTime::now_utc(), Vec::new());
        let mut run =
            Run { order, disks, databases, known, set, packs, writer, started, stood: started, drafts: 0, buffer };
        run.all(app, last)
    })
}

/// The backup that this one is compared with, and its list: the one that the disks came from, or the
/// newest one that can be read.
fn last(set: &Set<'_>, there: &Inventory, order: &Order<'_>) -> Result<Option<(Summary, File)>, Error> {
    let path = order.work.join("list");
    let based_on = order.based_on.filter(|id| there.summaries.contains(id));
    for id in based_on.into_iter().chain(there.summaries.iter().rev().copied()) {
        let read = set.summary(id).and_then(|summary| Ok((set.list(&summary.list, &path)?, summary)));
        match read {
            Ok((list, summary)) => return Ok(Some((summary, list))),
            Err(e) if e.code() == "damaged" => {
                tracing::warn!(backup = %id, error = %e, "a backup cannot be read, an older one is compared with");
            }
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// What is left of packs that are hardly used is sent once more, so that they can go one day. So is
/// what lies in a pack that is not what it was.
fn spare(packs: &mut Packs, last: &Summary) {
    let mut again = 0;
    for pack in &last.packs {
        if let Some(name) = packs::Name::of(&pack.name).filter(|name| !packs.has(*name, pack.bytes)) {
            packs.give_up(name);
            continue;
        }
        let blocks = pack.bytes.saturating_sub(object::HEADER as u64);
        if pack.used < blocks / 2 && again + pack.used <= AGAIN {
            again += pack.used;
            packs::Name::of(&pack.name).into_iter().for_each(|name| packs.give_up(name));
        }
    }
}

struct Run<'a> {
    order: &'a Order<'a>,
    /// Both by name.
    disks: Vec<&'a Disk>,
    databases: Vec<&'a Database>,
    known: Known,
    set: Set<'a>,
    packs: Packs,
    writer: packs::Writer<'a>,
    started: OffsetDateTime,
    /// When the app stood still for the last time.
    stood: OffsetDateTime,
    drafts: usize,
    buffer: Vec<u8>,
}

/// A list of this run, not sealed yet.
struct Draft {
    file: File,
    path: PathBuf,
    /// When the look began.
    moment: OffsetDateTime,
    /// The disks were not as the list says that the look went along with.
    changed: bool,
    /// This list differs from that one all the same: in where content lies, or in how young a file is.
    differs: bool,
    /// How much was read, and how long that took.
    read: u64,
    reading: Duration,
    /// How long the names and their times took.
    names: Duration,
    trees: Vec<TreeSummary>,
    /// Content that is not in a pack yet, in the order of the list.
    aside: Option<File>,
}

/// The databases, all read, but not in a list yet.
struct Dumps {
    /// Entries with the blocks of all of them, one after the other.
    file: File,
    all: Vec<(TreeSummary, Dump)>,
}

/// What the thread that looks has used of the server so far, for the log: when an app stands still for long,
/// it says whether the processor or the disks were slow.
#[derive(Default)]
struct Usage {
    cpu: Duration,
    /// Bytes that were not in memory.
    from_disk: u64,
}

impl Usage {
    fn now() -> Self {
        let Ok(usage) = getrusage(UsageWho::RUSAGE_THREAD) else { return Self::default() };
        let cpu = [usage.user_time(), usage.system_time()].map(|time| {
            let micros = time.tv_sec().saturating_mul(1_000_000).saturating_add(time.tv_usec());
            Duration::from_micros(u64::try_from(micros).unwrap_or(0))
        });
        // The kernel counts in units of 512 bytes, whatever the disk has.
        let from_disk = u64::try_from(usage.block_reads()).unwrap_or(0) * 512;
        Self { cpu: cpu.iter().sum(), from_disk }
    }

    fn since(&self, before: &Self) -> Self {
        let from_disk = self.from_disk.saturating_sub(before.from_disk);
        Self { cpu: self.cpu.saturating_sub(before.cpu), from_disk }
    }
}

/// While the app stands still.
struct Still {
    until: Instant,
    aside: Aside,
}

impl Run<'_> {
    fn all(&mut self, app: &mut dyn App, last: Option<(Summary, File)>) -> Result<Summary, Error> {
        let (last, list) = last.map_or((None, None), |(summary, list)| (Some(summary), Some(list)));
        self.order.progress.begin(Phase::Reading, last.as_ref().map_or(0, |last| last.bytes));
        let leftovers = self.leftovers()?;
        let mut olds = Vec::new();
        for path in &leftovers {
            let file = File::open(path).map_err(|e| Error::disk("a draft", e))?;
            olds.push(Old::leftover(file, &mut self.packs)?);
        }
        if let (Some(list), Some(last)) = (list, &last) {
            olds.push(Old::stored(list, self.order.key, &last.list.name, &mut self.packs)?);
        }
        let Some(mut draft) = self.look(olds, last.is_some(), None)? else { return Err(Error::Late) };
        for path in leftovers {
            fs::remove_file(path).map_err(|e| Error::disk("a draft", e))?;
        }
        // Nobody can see from outside whether a database has changed.
        let always = app.ends() || !self.databases.is_empty();
        let mut quiet = !draft.changed;
        if quiet && !always {
            // Nobody wrote anything since the last backup.
            let moment = draft.moment;
            return match last {
                // A database in its list would be of that time.
                Some(last) if !draft.differs && last.trees.iter().all(|tree| tree.kind == DISK) => {
                    self.same_again(&last, moment)
                }
                _ => self.store(app, draft, moment, true, Duration::ZERO),
            };
        }
        for _ in 0..TRIES {
            let mut before = u64::MAX;
            for _ in 1..PASSES {
                if quiet {
                    break;
                }
                draft = self.along(draft, None)?.ok_or(Error::Late)?;
                quiet = !draft.changed;
                if quiet && !always {
                    // Nobody wrote anything since this look began.
                    let moment = draft.moment;
                    return self.store(app, draft, moment, true, Duration::ZERO);
                }
                if draft.reading < SOON || draft.read >= before {
                    break;
                }
                before = draft.read;
            }
            let aside = Aside { file: BufWriter::new(self.work("aside")?) };
            // Without a name it goes with this run, however that ends.
            fs::remove_file(self.order.work.join("aside")).map_err(|e| Error::disk("the content put aside", e))?;
            self.order.progress.phase(Phase::StandingStill);
            let stopped = Stopped::new(app)?;
            let (moment, since, begins) = (OffsetDateTime::now_utc(), Instant::now(), Usage::now());
            self.stood = moment;
            let still = Still { until: stopped.until, aside };
            let (list, looked) = self.keeping(draft, still)?;
            let used = Usage::now().since(&begins);
            let stood_still = stopped.go_on()?;
            // Without a disk nobody had to wait.
            let still = if self.disks.is_empty() { Duration::ZERO } else { since.elapsed() };
            self.order.progress.phase(Phase::Reading);
            if !still.is_zero() {
                let (names, content) = looked.as_ref().map_or_else(Default::default, |of| (of.names, of.reading));
                tracing::info!(
                    in_time = stood_still && looked.is_some(),
                    ms = still.as_millis(),
                    names_ms = names.as_millis(),
                    content_ms = content.as_millis(),
                    content_bytes = looked.as_ref().map_or(0, |of| of.read),
                    cpu_ms = used.cpu.as_millis(),
                    from_disk_bytes = used.from_disk,
                    "the app stood still"
                );
            }
            draft = match looked {
                Some(looked) if stood_still => {
                    return self.store(app, looked, moment, true, still);
                }
                _ => list,
            };
            quiet = false;
        }
        // It writes more than can be read while it waits. What the last pass has seen is the backup, and
        // the databases are of the last time that it waited.
        let moment = draft.moment;
        self.store(app, draft, moment, false, Duration::ZERO)
    }

    /// Reads the databases, one after the other.
    fn dumps(&mut self, app: &mut dyn App) -> Result<Dumps, Error> {
        let broken = |e| Error::disk("a draft", e);
        let mut out = Out::new(BufWriter::new(self.work("dumps")?));
        // Without a name it goes with this run, however that ends.
        fs::remove_file(self.order.work.join("dumps")).map_err(broken)?;
        let mut all = Vec::with_capacity(self.databases.len());
        for database in self.databases.clone() {
            let name = &database.name;
            let Stream { about, mut content } = app.dump(name)?;
            let mut to = dump::To { known: &self.known, packs: &mut self.packs, writer: &mut self.writer };
            let text = serde_json::to_vec(&about).map_err(|e| broken(e.into()))?;
            let size = text.len() as u64;
            let blocks = vec![to.put(&text)?];
            let about_it = Node { size, blocks, ..dump::node(dump::ABOUT, list::Kind::File, self.stood) };
            let cutter = Cutter::new(self.order.key, about.bytes).map_err(broken)?;
            let (pace, progress) = (self.order.pace, self.order.progress);
            let mut each = |bytes| {
                keep_to(pace, bytes);
                progress.add(bytes as u64);
            };
            let (length, entries) = dump::read(&mut content, cutter, &mut to, &mut out, &mut each)?;
            drop(content);
            app.dumped(name)?;
            let (kind, volume_id) = (POSTGRES.to_owned(), database.database.clone());
            let tree = TreeSummary {
                kind,
                name: name.clone(),
                volume_id,
                files: 2,
                bytes: size + length,
                disk_bytes: about.bytes,
                ..TreeSummary::default()
            };
            all.push((tree, Dump { about: about_it, length, entries }));
        }
        let mut file = out.to.into_inner().map_err(|e| broken(e.into_error()))?.file;
        file.rewind().map_err(broken)?;
        Ok(Dumps { file, all })
    }

    /// What runs before this one have left, the newest first.
    fn leftovers(&self) -> Result<Vec<PathBuf>, Error> {
        let broken = |e| Error::disk("the folder for the work", e);
        let mut drafts = Vec::new();
        for entry in fs::read_dir(self.order.work).map_err(broken)? {
            let path = entry.map_err(broken)?.path();
            let name = path.file_name().and_then(|name| name.to_str()).and_then(|name| name.split_once('.'));
            if let Some((id, number)) =
                name.and_then(|(id, n)| Some((id.parse::<Id>().ok()?, n.parse::<usize>().ok()?)))
            {
                drafts.push((id, number, path));
            }
        }
        drafts.sort_unstable();
        // Three interruptions one after the other are enough to go on from.
        let mut paths: Vec<PathBuf> = drafts.into_iter().rev().map(|(_, _, path)| path).collect();
        for path in paths.split_off(paths.len().min(3)) {
            fs::remove_file(path).map_err(broken)?;
        }
        Ok(paths)
    }

    /// A new file for the work.
    fn work(&self, name: &str) -> Result<Work, Error> {
        let mut options = File::options();
        let file = options.read(true).write(true).create(true).truncate(true).open(self.order.work.join(name));
        let file = file.map_err(|e| Error::disk("a file for the work", e))?;
        Ok(Work { file, room: Room::new(self.order.reserve) })
    }

    /// Writes to the disks what the kernel still holds back. From then on the first write to any part
    /// of a file that is mapped into memory gives it new times. Later ones do not, until this is done
    /// again.
    fn settle(&self) -> Result<(), Error> {
        let mut done = Vec::new();
        for disk in &self.disks {
            let broken = |e| Error::disk(format!("the disk {}", disk.name), e);
            let root = File::open(&disk.path).map_err(broken)?;
            let device = fstat(&root).map_err(|e| broken(e.into()))?.st_dev;
            if !done.contains(&device) {
                done.push(device);
                if let Err(e) = syncfs(&root) {
                    // What can still be read is worth a backup all the more.
                    tracing::warn!(disk = %disk.name, error = %e, "the file system could not write everything");
                }
            }
        }
        Ok(())
    }

    /// A look that goes along with the last one.
    fn along(&mut self, draft: Draft, still: Option<Still>) -> Result<Option<Draft>, Error> {
        let old = Old::draft(draft.file, &mut self.packs)?;
        let looked = self.look(vec![old], true, still)?;
        if looked.is_some() {
            fs::remove_file(draft.path).map_err(|e| Error::disk("a draft", e))?;
        }
        Ok(looked)
    }

    /// The same, but the last one is kept, for when there was not enough time.
    fn keeping(&mut self, draft: Draft, still: Still) -> Result<(Draft, Option<Draft>), Error> {
        let again = |draft: &Draft| File::open(&draft.path).map_err(|e| Error::disk("a draft", e));
        let old = Old::draft(again(&draft)?, &mut self.packs)?;
        let looked = self.look(vec![old], true, Some(still))?;
        let file = again(&draft)?;
        Ok((Draft { file, ..draft }, looked))
    }

    /// Looks at all disks and writes a draft. The last one of `olds` is what they are compared with,
    /// when `compared` says that there is one; the others only know where content lies. `None`: the
    /// time was up.
    fn look(&mut self, olds: Vec<Old>, compared: bool, still: Option<Still>) -> Result<Option<Draft>, Error> {
        self.drafts += 1;
        let name = format!("{}.{}", self.order.id, self.drafts);
        let (file, path) = (self.work(&name)?, self.order.work.join(&name));
        let broken = |e| Error::disk("a draft", e);
        let until = still.as_ref().map(|still| still.until);
        let (moment, began) = (OffsetDateTime::now_utc(), SystemTime::now());
        if until.is_none() {
            // While the app stands still there is no time for that.
            self.settle()?;
        }
        let mut look = Look {
            olds,
            compared,
            packs: &mut self.packs,
            to: still.map_or(To::Packs(&mut self.writer), |still| To::Aside(still.aside)),
            waiting: Duration::ZERO,
            // While the app stands still nothing waits.
            pace: self.order.pace.filter(|_| until.is_none()),
            progress: self.order.progress,
            until,
            began: began.duration_since(UNIX_EPOCH).unwrap_or_default(),
            out: Out::new(BufWriter::with_capacity(256 << 10, file)),
            buffer: &mut self.buffer,
            changed: !compared,
            differs: false,
            read: 0,
            reading: Duration::ZERO,
            names: Duration::ZERO,
            count: End::default(),
            disk_bytes: 0,
            left_out: 0,
            links: HashMap::new(),
        };
        let trees = self.disks.iter().map(|disk| look.disk(disk)).collect::<Result<Vec<_>, _>>();
        let looked = trees.and_then(|trees| look.end().map(|()| trees));
        let trees = match looked {
            Ok(trees) => trees,
            Err(Error::Late) => {
                fs::remove_file(&path).map_err(broken)?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let Look { out, to, changed, differs, read, reading, waiting, names, .. } = look;
        let reading = reading.saturating_sub(waiting);
        let aside = match to {
            To::Packs(_) => None,
            To::Aside(aside) => Some(aside.file.into_inner().map_err(|e| broken(e.into_error()))?.file),
        };
        let mut file = out.to.into_inner().map_err(|e| broken(e.into_error()))?.file;
        file.rewind().map_err(broken)?;
        Ok(Some(Draft { file, path, moment, changed, differs, read, reading, names, trees, aside }))
    }

    /// This backup has the list and the packs of the last one.
    fn same_again(&mut self, last: &Summary, moment: OffsetDateTime) -> Result<Summary, Error> {
        let last = self.set.summary(last.id.parse().map_err(|()| Error::NoBackup)?)?;
        let summary = Summary { new_bytes: 0, whole: true, ..self.summary(last, moment, Duration::ZERO) };
        self.end(summary)
    }

    /// `of`: what is not about this run.
    fn summary(&self, of: Summary, moment: OffsetDateTime, stood_still: Duration) -> Summary {
        Summary {
            id: self.order.id.to_string(),
            why: self.order.why.to_owned(),
            deployment_id: self.order.deployment_id.map(str::to_owned),
            agent: self.order.agent.to_owned(),
            started_at: self.started,
            finished_at: OffsetDateTime::now_utc(),
            moment,
            stood_still_ms: u64::try_from(stood_still.as_millis()).unwrap_or(u64::MAX),
            ..of
        }
    }

    /// With the summary the backup is there.
    fn end(&mut self, summary: Summary) -> Result<Summary, Error> {
        let name = summary::name(self.order.id);
        let object = summary.seal(self.order.key, self.order.id).map_err(|e| Error::disk("the summary", e))?;
        self.set.store.put(&name, Body::Bytes(&object)).map_err(|e| Error::store(&name, e))?;
        // Also those of tries that were given up.
        for draft in self.leftovers()? {
            fs::remove_file(draft).map_err(|e| Error::disk("a draft", e))?;
        }
        Ok(summary)
    }

    /// Writes the databases into a list, after the disks. What is in them is added to `end`.
    fn place<T: Takes>(&mut self, out: &mut Out<T>, dumps: Dumps, end: &mut End) -> Result<(), Error> {
        let broken = |e| Error::disk("the list", e);
        let mut entries = Entries::new(BufReader::new(dumps.file));
        let mut numbers = Vec::new();
        for (tree, Dump { mut about, length, entries: mut left }) in dumps.all {
            let root = Some(dump::node("", list::Kind::Directory, self.stood));
            out.write(Is::Tree(Tree { kind: tree.kind, name: tree.name, volume_id: tree.volume_id, root }))
                .map_err(broken)?;
            about.blocks.iter().for_each(|block| self.packs.use_block(block));
            out.number(&self.packs, &mut about.blocks).map_err(broken)?;
            out.write(Is::Node(about)).map_err(broken)?;
            let dump = Node { size: length, ..dump::node(dump::DUMP, list::Kind::File, self.stood) };
            out.write(Is::Node(dump)).map_err(broken)?;
            while left > 0 {
                match entries.entry().map_err(broken)? {
                    Some(Is::Pack(pack)) => numbers.push(self.packs.number(&pack)?),
                    Some(Is::Blocks(mut more)) => {
                        for block in &mut more.blocks {
                            let own = (block.pack as usize).checked_sub(1).and_then(|own| numbers.get(own)).copied();
                            block.pack = own.filter(|pack| *pack > 0).ok_or_else(|| broken(nowhere()))?;
                            self.packs.use_block(block);
                        }
                        out.number(&self.packs, &mut more.blocks).map_err(broken)?;
                        out.write(Is::Blocks(more)).map_err(broken)?;
                        left -= 1;
                    }
                    _ => return Err(broken(list::wrong("the blocks of a database"))),
                }
            }
            out.write(Is::Up(Up {})).map_err(broken)?;
            end.files += tree.files;
            end.bytes += tree.bytes;
        }
        Ok(())
    }

    /// Reads the databases, puts what lies aside into packs, stores the list, and then says that the
    /// backup is there.
    fn store(
        &mut self,
        app: &mut dyn App,
        mut draft: Draft,
        moment: OffsetDateTime,
        whole: bool,
        still: Duration,
    ) -> Result<Summary, Error> {
        // First of all: their server keeps them as they were for as long as that takes.
        let dumps = if self.databases.is_empty() { None } else { Some(self.dumps(app)?) };
        let broken = |e| Error::disk("the list", e);
        let name = format!("{LISTS}{}", self.order.id);
        // Not over the last one: whoever goes on after an interruption needs that.
        let file = BufWriter::new(self.work("list.new")?);
        let sealed = object::Writer::new(file, self.order.key, object::Kind::List, &name, PART);
        let mut out = Out::new(sealed.map_err(broken)?);
        let mut aside = draft.aside.map(BufReader::new);
        if let Some(aside) = &mut aside {
            let length = aside.stream_position().map_err(broken)?;
            self.order.progress.begin(Phase::Sending, length);
            aside.rewind().map_err(broken)?;
        }
        let mut entries = Entries::new(BufReader::with_capacity(256 << 10, draft.file));
        let (mut numbers, mut end, mut none) = (Vec::new(), End::default(), Vec::new());
        while let Some(mut is) = entries.entry().map_err(broken)? {
            let blocks = match &mut is {
                Is::Pack(pack) => {
                    numbers.push(self.packs.number(pack)?);
                    continue;
                }
                Is::Node(node) => &mut node.blocks,
                Is::Blocks(more) => &mut more.blocks,
                Is::End(all) => {
                    end = *all;
                    break;
                }
                _ => &mut none,
            };
            for block in blocks.iter_mut() {
                match (block.pack.checked_sub(1), &mut aside) {
                    (Some(own), _) => block.pack = numbers.get(own as usize).copied().unwrap_or(0),
                    (None, Some(aside)) => {
                        self.buffer.resize(block.length as usize, 0);
                        aside.read_exact(&mut self.buffer).map_err(broken)?;
                        self.order.progress.add(u64::from(block.length));
                        let hash = std::mem::take(&mut block.sha256);
                        *block =
                            Block { skipped: block.skipped, ..self.writer.put(&mut self.packs, &self.buffer, hash)? };
                    }
                    (None, None) => {}
                }
                if block.pack == 0 {
                    return Err(broken(nowhere()));
                }
                self.packs.use_block(block);
            }
            out.number(&self.packs, blocks).map_err(broken)?;
            out.write(is).map_err(broken)?;
        }
        if let Some(dumps) = dumps {
            draft.trees.extend(dumps.all.iter().map(|(tree, _)| tree.clone()));
            self.place(&mut out, dumps, &mut end)?;
        }
        out.write(Is::End(end)).map_err(broken)?;
        self.writer.finish(&mut self.packs)?;
        let (to, bytes) = out.to.finish().map_err(broken)?;
        let list = to.into_inner().map_err(|e| broken(e.into_error()))?.file;
        self.set.store.put(&name, Body::File(&list, bytes)).map_err(|e| Error::store(&name, e))?;
        self.set.is_stored(&name, &list)?;
        fs::rename(self.order.work.join("list.new"), self.order.work.join("list")).map_err(broken)?;
        let packs = self.packs.used().into_iter();
        let packs =
            packs.map(|(name, bytes, used)| summary::Pack { name: name.to_string(), bytes: bytes.into(), used });
        let of = Summary {
            id: String::new(),
            why: String::new(),
            deployment_id: None,
            agent: String::new(),
            started_at: moment,
            finished_at: moment,
            moment,
            whole,
            stood_still_ms: 0,
            list: Object { name, bytes },
            trees: draft.trees,
            bytes: end.bytes,
            new_bytes: self.writer.bytes + bytes,
            packs: packs.collect(),
        };
        let summary = self.summary(of, moment, still);
        self.end(summary)
    }
}

fn nowhere() -> io::Error {
    list::wrong("a block that lies nowhere")
}

/// The app, standing still. Whatever happens, it goes on.
struct Stopped<'a> {
    app: &'a mut dyn App,
    until: Instant,
    gone_on: bool,
}

impl<'a> Stopped<'a> {
    fn new(app: &'a mut dyn App) -> Result<Self, Error> {
        match app.stand_still() {
            Ok(until) => Ok(Self { app, until, gone_on: false }),
            Err(e) => {
                let _ = app.go_on();
                Err(Error::disk("stopping the app for a moment", e))
            }
        }
    }

    fn go_on(mut self) -> Result<bool, Error> {
        self.gone_on = true;
        self.app.go_on().map_err(|e| Error::disk("letting the app go on", e))
    }
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        if !self.gone_on {
            let _ = self.app.go_on();
        }
    }
}

/// A file for the work. It leaves the reserve of its file system alone.
struct Work {
    file: File,
    room: Room,
}

impl Write for Work {
    fn write(&mut self, content: &[u8]) -> io::Result<usize> {
        self.room.take(&self.file, content.len() as u64)?;
        self.file.write(content)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// New content while the app stands still: it is compressed, sealed and sent afterwards.
struct Aside {
    file: BufWriter<Work>,
}

impl Aside {
    fn put(&mut self, content: &[u8], sha256: Vec<u8>) -> Result<Block, Error> {
        self.file.write_all(content).map_err(|e| Error::disk("the content put aside", e))?;
        Ok(Block { length: u32::try_from(content.len()).unwrap_or(u32::MAX), sha256, ..Block::default() })
    }
}

/// Where new content goes.
enum To<'r, 'a> {
    Packs(&'r mut packs::Writer<'a>),
    Aside(Aside),
}

impl To<'_, '_> {
    /// Adds to `took` how long it was busy with that, or waited for the storage.
    fn put(&mut self, packs: &mut Packs, content: &[u8], hash: Vec<u8>, took: &mut Duration) -> Result<Block, Error> {
        let since = Instant::now();
        let block = match self {
            Self::Packs(writer) => writer.put(packs, content, hash),
            Self::Aside(aside) => aside.put(content, hash),
        };
        *took += since.elapsed();
        block
    }
}

/// One look at the disks.
struct Look<'r, 'a> {
    olds: Vec<Old>,
    compared: bool,
    packs: &'r mut Packs,
    to: To<'r, 'a>,
    /// The app stands still until then.
    until: Option<Instant>,
    /// Since 1970, as files have their times. The disks were synced after that, unless the app stands
    /// still.
    began: Duration,
    out: Out<BufWriter<Work>>,
    buffer: &'r mut Vec<u8>,
    changed: bool,
    differs: bool,
    read: u64,
    /// How long that took, with the time for putting new content where it belongs and for keeping to
    /// the pace: that is `waiting`.
    reading: Duration,
    waiting: Duration,
    names: Duration,
    pace: Option<&'r Pace>,
    progress: &'r Progress,
    count: End,
    /// What the disk at hand takes ([`TreeSummary::disk_bytes`]).
    disk_bytes: u64,
    left_out: u64,
    /// The numbers of files with several names, by their inodes.
    links: HashMap<u64, u64>,
}

fn kind(stat: &FileStat) -> list::Kind {
    match look::kind(stat) {
        SFlag::S_IFREG => list::Kind::File,
        SFlag::S_IFDIR => list::Kind::Directory,
        SFlag::S_IFLNK => list::Kind::Symlink,
        SFlag::S_IFIFO => list::Kind::Fifo,
        _ => list::Kind::Unknown,
    }
}

fn size(stat: &FileStat) -> u64 {
    if kind(stat) == list::Kind::File { u64::try_from(stat.st_size).unwrap_or(0) } else { 0 }
}

fn node(name: &CStr, stat: &FileStat) -> Node {
    // There are less than a billion of them.
    let short = |nanoseconds: i64| u32::try_from(nanoseconds).unwrap_or(0);
    Node {
        name: name.to_bytes().to_vec(),
        kind: kind(stat) as i32,
        mode: stat.st_mode & 0o7777,
        uid: stat.st_uid,
        gid: stat.st_gid,
        mtime: stat.st_mtime,
        mtime_ns: short(stat.st_mtime_nsec),
        size: size(stat),
        inode: stat.st_ino,
        ctime: stat.st_ctime,
        ctime_ns: short(stat.st_ctime_nsec),
        ..Node::default()
    }
}

/// Since 1970. A file from before that never changes any more.
fn changed_at(stat: &FileStat) -> Duration {
    Duration::new(u64::try_from(stat.st_ctime).unwrap_or(0), u32::try_from(stat.st_ctime_nsec).unwrap_or(0))
}

/// Its last change was before that. The kernel takes the times of files from a clock that goes in steps
/// of 10 ms at most, and some file systems keep whole seconds only.
fn is_older(stat: &FileStat, than: Duration) -> bool {
    let step = if stat.st_ctime_nsec == 0 { Duration::from_secs(1) } else { Duration::from_millis(20) };
    changed_at(stat) + step < than
}

/// Nobody has touched it since. Whoever changes anything about a file gives it a new `ctime`.
fn same(was: &Node, stat: &FileStat) -> bool {
    let now = node(c"", stat);
    let of = |n: &Node| {
        let (is, times) = ((n.kind, n.inode, n.size), (n.mtime, n.mtime_ns, n.ctime, n.ctime_ns));
        (is, times, n.mode, n.uid, n.gid)
    };
    of(was) == of(&now)
}

/// It is not there any more, or it is something else by now.
fn gone(e: Errno) -> bool {
    matches!(e, Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP | Errno::ENXIO)
}

impl Look<'_, '_> {
    fn in_time(&self) -> Result<(), Error> {
        if self.until.is_some_and(|until| Instant::now() >= until) { Err(Error::Late) } else { Ok(()) }
    }

    fn write(&mut self, is: Is) -> Result<(), Error> {
        self.out.write(is).map_err(|e| Error::disk("a draft", e))
    }

    fn disk(&mut self, disk: &Disk) -> Result<TreeSummary, Error> {
        let broken = |e| Error::disk(format!("the disk {}", disk.name), e);
        let parent: OwnedFd = File::open(&disk.path).map_err(broken)?.into();
        let root = look::open(&parent, c".", DIRECTORY).map_err(|e| broken(e.into()))?;
        let stat = fstat(&root).map_err(|e| broken(e.into()))?;
        let before = self.count;
        (self.disk_bytes, self.left_out, self.links) = (0, 0, HashMap::new());
        let mut was = None;
        for old in &mut self.olds {
            was = old.tree(self.packs, DISK, &disk.name)?;
        }
        let top = self.directory(&root, c"", &stat, was.filter(|_| self.compared).as_ref())?;
        let (kind, name, volume_id) = (DISK.to_owned(), disk.name.clone(), disk.volume_id.clone());
        self.write(Is::Tree(Tree { kind, name, volume_id, root: Some(top) }))?;
        let mut open = vec![Names::of(root).map_err(broken)?];
        while let Some(names) = open.last_mut() {
            self.in_time()?;
            self.progress.reached(self.count.bytes);
            let Some((name, found)) = names.next().map_err(broken)? else {
                self.names += names.took;
                open.pop();
                for old in &mut self.olds {
                    old.leave(self.packs)?;
                }
                self.write(Is::Up(Up {}))?;
                continue;
            };
            let mut was = Vec::with_capacity(self.olds.len());
            for old in &mut self.olds {
                was.push(old.node(self.packs, name.to_bytes())?);
            }
            // Something of another file system does not belong to the disk.
            match belongs(&found, &stat).then(|| look::open(&names.dir, &name, DIRECTORY)) {
                None => self.other(&names.dir, &name, &found, &mut was)?,
                Some(Ok(dir)) => {
                    if open.len() == MAX_DEPTH {
                        return Err(Error::TooDeep);
                    }
                    let now = fstat(&dir).map_err(|e| broken(e.into()))?;
                    let before = was.last().filter(|_| self.compared).and_then(Option::as_ref);
                    let node = self.directory(&dir, &name, &now, before.map(|was| &was.node))?;
                    for (old, was) in self.olds.iter_mut().zip(&was) {
                        old.enter(was.as_ref().is_some_and(|was| was.node.is(list::Kind::Directory)));
                    }
                    self.count.directories += 1;
                    self.disk_bytes += ON_DISK;
                    self.write(Is::Node(node))?;
                    look::make_room(&mut open);
                    open.push(Names::of(dir).map_err(broken)?);
                    continue;
                }
                // It went, or became something else: the next look will see that.
                Some(Err(e)) if gone(e) => self.changed = true,
                Some(Err(e)) => return Err(broken(e.into())),
            }
            for (old, was) in self.olds.iter_mut().zip(&was) {
                if was.as_ref().is_some_and(|was| was.node.is(list::Kind::Directory)) {
                    old.pass(self.packs)?;
                }
            }
        }
        let count = End {
            files: self.count.files - before.files,
            directories: self.count.directories - before.directories,
            others: self.count.others - before.others,
            bytes: self.count.bytes - before.bytes,
        };
        let (kind, name, volume_id) = (DISK.to_owned(), disk.name.clone(), disk.volume_id.clone());
        let (disk_bytes, left_out) = (self.disk_bytes, self.left_out);
        let mut tree = TreeSummary { kind, name, volume_id, disk_bytes, left_out, ..TreeSummary::default() };
        tree.count(count);
        Ok(tree)
    }

    fn end(&mut self) -> Result<(), Error> {
        self.olds.iter_mut().for_each(Old::end);
        self.changed |= self.olds.last().is_some_and(|old| self.compared && old.gone > 0);
        self.write(Is::End(self.count))?;
        self.in_time()
    }

    /// A directory, without what is in it.
    fn directory(&mut self, dir: &OwnedFd, name: &CStr, now: &FileStat, was: Option<&Node>) -> Result<Node, Error> {
        let (attributes, left_out) = attributes::of(dir)?;
        self.left_out += left_out;
        let unchanged = was.is_some_and(|was| same(was, now) && was.attributes == attributes);
        self.changed |= !unchanged || !is_older(now, self.began);
        Ok(Node { attributes, ..node(name, now) })
    }

    /// Anything but a directory.
    fn other(&mut self, dir: &OwnedFd, name: &CStr, now: &FileStat, was: &mut [Option<Was>]) -> Result<(), Error> {
        let before = was.last().filter(|_| self.compared).and_then(Option::as_ref);
        // Its times are the ones that were noted, and nothing after this look began can have the same.
        let unchanged = before.is_some_and(|was| same(&was.node, now)) && is_older(now, self.began);
        match kind(now) {
            list::Kind::File => return self.file(dir, name, now, was, unchanged),
            list::Kind::Symlink => match readlinkat(dir, name) {
                Ok(target) => {
                    let target = target.as_bytes().to_vec();
                    self.changed |= !unchanged || before.is_none_or(|was| was.node.target != target);
                    self.write(Is::Node(Node { target, ..node(name, now) }))?;
                    self.count.others += 1;
                }
                Err(e) if gone(e) || e == Errno::EINVAL => self.changed = true,
                Err(e) => return Err(Error::disk("a symlink", e.into())),
            },
            list::Kind::Fifo => {
                self.write(Is::Node(node(name, now)))?;
                self.count.others += 1;
                self.changed |= !unchanged;
            }
            list::Kind::Directory | list::Kind::Unknown => self.left_out += 1,
        }
        Ok(())
    }

    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &CStr,
        now: &FileStat,
        was: &mut [Option<Was>],
        unchanged: bool,
    ) -> Result<(), Error> {
        let mut link = 0;
        if now.st_nlink > 1 {
            if let Some(number) = self.links.get(&now.st_ino) {
                let node = Node { link: *number, ..node(name, now) };
                self.count.files += 1;
                self.changed |= !unchanged;
                return self.write(Is::Node(node));
            }
            if self.links.len() < LINKS {
                link = self.links.len() as u64 + 1;
            }
        }
        // The list that this look is compared with comes first, then those of interrupted runs.
        let last = was.len().checked_sub(1).filter(|_| self.compared);
        let order: Vec<usize> = last.into_iter().chain(0..last.unwrap_or(was.len())).collect();
        let sure = |was: &Was| was.complete && was.has_content && !was.node.young && same(&was.node, now);
        let found = |at: &&usize| was[**at].as_ref().is_some_and(sure);
        let there = if let Some(at) = order.iter().find(found).copied() {
            let Some(was) = was[at].take() else { return Ok(()) };
            self.changed |= !unchanged;
            self.keep(dir, name, at, Node { link, ..was.node })?
        } else {
            let has_blocks = |was: &Was| was.node.is(list::Kind::File) && was.has_content;
            let at = order.into_iter().find(|at| was[*at].as_ref().is_some_and(has_blocks));
            let was = at.and_then(|at| Some((at, was[at].take()?.node)));
            self.read(dir, name, was, link, unchanged)?
        };
        if there {
            self.count.files += 1;
            if link > 0 {
                self.links.insert(now.st_ino, link);
            }
        } else {
            self.changed = true;
        }
        Ok(())
    }

    /// A file is written down: its size, and what it takes on a disk.
    fn has(&mut self, (size, on_disk): (u64, u64)) {
        self.count.bytes += size;
        self.disk_bytes += on_disk;
    }

    /// Nobody has written to this file since. What of it is not in the storage any more is read.
    fn keep(&mut self, dir: &OwnedFd, name: &CStr, at: usize, mut node: Node) -> Result<bool, Error> {
        let mut blocks = Some(std::mem::take(&mut node.blocks));
        let mut entry = Written::new(node);
        let (mut place, mut file) = (0, None);
        while let Some(some) = blocks {
            for mut block in some {
                place += block.skipped;
                let length = u64::from(block.length);
                if block.pack == 0 {
                    if file.is_none() {
                        match look::open(dir, name, FILE) {
                            Ok(opened) => file = Some(File::from(opened)),
                            Err(e) if gone(e) => self.changed = true,
                            Err(e) => return Err(Error::disk("a file", e.into())),
                        }
                    }
                    let Some(file) = &file else {
                        // When its name stands in the draft already, it stays there with what is known.
                        if entry.node.is_some() {
                            return Ok(false);
                        }
                        place += length;
                        continue;
                    };
                    let since = Instant::now();
                    file::fill(file, place, block.length as usize, self.buffer)?;
                    self.read += self.buffer.len() as u64;
                    self.differs = true;
                    if self.buffer.is_empty() {
                        place += length;
                        continue;
                    }
                    let hash = sha256(self.buffer);
                    block = self.to.put(self.packs, self.buffer, hash, &mut self.waiting)?;
                    self.waiting += keep_to(self.pace, self.buffer.len());
                    self.progress.reached(self.count.bytes + place + length);
                    self.reading += since.elapsed();
                }
                entry.push(&mut self.out, self.packs, place, block)?;
                place += length;
            }
            blocks = self.olds[at].more(self.packs)?;
        }
        let written = entry.end(&mut self.out, self.packs, None)?;
        self.has(written);
        Ok(true)
    }

    /// Reads a file. `was`: what it was, and by which list. `false`: it is not there any more.
    fn read(
        &mut self,
        dir: &OwnedFd,
        name: &CStr,
        was: Option<(usize, Node)>,
        link: u64,
        unchanged: bool,
    ) -> Result<bool, Error> {
        let broken = |e: Errno| Error::disk("a file", e.into());
        let file = match look::open(dir, name, FILE) {
            Ok(file) => File::from(file),
            Err(e) if gone(e) => return Ok(false),
            Err(e) => return Err(broken(e)),
        };
        let now = fstat(&file).map_err(broken)?;
        if kind(&now) != list::Kind::File {
            return Ok(false);
        }
        let mut node = node(name, &now);
        let young = self.until.is_some() || changed_at(&now) + YOUNG >= self.began;
        (node.link, node.young) = (link, young);
        let (attributes, left_out) = attributes::of(&file)?;
        node.attributes = attributes;
        self.left_out += left_out;

        let since = Instant::now();
        let size = node.size;
        let in_place = was.as_ref().is_some_and(|(_, was)| was.inode == node.inode);
        // How many blocks it had, how many of them it still has, and how many it has now.
        let (mut had, mut kept, mut has) = (0_u64, 0_u64, 0_u64);
        let mut entry = Written::new(node);
        let packs = RefCell::new(&mut *self.packs);
        let mut old = match was {
            Some((at, node)) => Some((&mut self.olds[at], node.blocks.into_iter(), 0)),
            None => None,
        };
        let mut next = || {
            let Some((old, some, place)) = &mut old else { return Ok(None) };
            loop {
                if let Some(block) = some.next() {
                    let at = *place + block.skipped;
                    *place = at + u64::from(block.length);
                    had += 1;
                    return Ok(Some((at, block)));
                }
                match old.more(&mut packs.borrow_mut())? {
                    Some(more) => *some = more.into_iter(),
                    None => return Ok(None),
                }
            }
        };
        let (to, out, read, waiting) = (&mut self.to, &mut self.out, &mut self.read, &mut self.waiting);
        let (until, pace) = (self.until, self.pace);
        let (progress, before) = (self.progress, self.count.bytes);
        let mut each = |at, now: Now<'_>| {
            if until.is_some_and(|until| Instant::now() >= until) {
                return Err(Error::Late);
            }
            let packs = &mut packs.borrow_mut();
            has += 1;
            let (block, length) = match now {
                Now::Same(block, content) if block.pack > 0 => {
                    kept += 1;
                    (block, content.len())
                }
                Now::Same(block, content) => {
                    kept += 1;
                    (to.put(packs, content, block.sha256, waiting)?, content.len())
                }
                Now::New(content, sha256) => (to.put(packs, content, sha256, waiting)?, content.len()),
            };
            *read += length as u64;
            *waiting += keep_to(pace, length);
            progress.reached(before + at + length as u64);
            entry.push(out, packs, at, block)
        };
        let size = file::read(&file, size, in_place, &mut next, self.buffer, &mut each)?;
        let written = entry.end(&mut self.out, self.packs, Some(size))?;
        self.has(written);
        self.reading += since.elapsed();
        self.changed |= !unchanged || had != kept || kept != has;
        // Also when only its age has changed: next time it need not be read.
        self.differs = true;
        Ok(true)
    }
}

/// Waits until so many bytes may have been read. Returns how long that was.
fn keep_to(pace: Option<&Pace>, bytes: usize) -> Duration {
    let wait = pace.map_or(Duration::ZERO, |pace| pace.wait(bytes));
    if !wait.is_zero() {
        std::thread::sleep(wait);
    }
    wait
}

/// A directory on the same file system as the top of its disk.
fn belongs(found: &FileStat, top: &FileStat) -> bool {
    kind(found) == list::Kind::Directory && found.st_dev == top.st_dev
}

/// A file on its way into a draft: its first blocks stand with its name, the others follow.
struct Written {
    node: Option<Node>,
    size: u64,
    blocks: Vec<Block>,
    /// Where the last block ends.
    end: u64,
    /// How much all of its blocks have.
    content: u64,
}

impl Written {
    fn new(node: Node) -> Self {
        Self { size: node.size, node: Some(node), blocks: Vec::new(), end: 0, content: 0 }
    }

    fn push<T: Takes>(&mut self, out: &mut Out<T>, packs: &Packs, at: u64, block: Block) -> Result<(), Error> {
        let skipped = at.saturating_sub(self.end);
        self.end = at + u64::from(block.length);
        self.content += u64::from(block.length);
        self.blocks.push(Block { skipped, ..block });
        if self.blocks.len() == BLOCKS { self.write(out, packs) } else { Ok(()) }
    }

    fn write<T: Takes>(&mut self, out: &mut Out<T>, packs: &Packs) -> Result<(), Error> {
        let broken = |e| Error::disk("a draft", e);
        let mut blocks = std::mem::take(&mut self.blocks);
        out.number(packs, &mut blocks).map_err(broken)?;
        match self.node.take() {
            Some(node) => out.write(Is::Node(Node { blocks, size: self.size, ..node })),
            None if blocks.is_empty() => Ok(()),
            None => out.write(Is::Blocks(Blocks { blocks })),
        }
        .map_err(broken)
    }

    /// `size`: what it turned out to have. Returns the size that stands in the draft, and what the file takes
    /// on a disk.
    fn end<T: Takes>(mut self, out: &mut Out<T>, packs: &Packs, size: Option<u64>) -> Result<(u64, u64), Error> {
        if self.node.is_some() {
            self.size = size.unwrap_or(self.size);
        }
        self.write(out, packs)?;
        Ok((self.size, self.content.next_multiple_of(ON_DISK)))
    }
}
