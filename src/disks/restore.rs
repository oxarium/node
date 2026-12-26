//! Brings a backup back into empty directories and empty databases, or into nothing, to see whether it
//! could be done.

use std::fs::File;
use std::io::{self, Read, Write};
use std::ops::Range;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, UtimensatFlags, fchmod, futimens, mkdirat, utimensat};
use nix::sys::time::TimeSpec;
use nix::unistd::{Gid, Uid, fchown, fchownat, linkat, mkfifoat, symlinkat, syncfs};

use super::dump::{ABOUT, DUMP};
use super::file::sha256;
use super::list::{self, Block, Checked, DISK, Is, Node, POSTGRES, Tree};
use super::look::{self, DIRECTORY};
use super::object::{self, Opener, SALT};
use super::pace::{Phase, Progress};
use super::room::Room;
use super::set::Set;
use super::summary::{Summary, TreeSummary};
use super::{Database, Disk, Error, Id, attributes};

/// How much is fetched together, sealed, and into how many files at most.
const TOGETHER: u64 = 32 << 20;
const FILES: usize = 512;
/// How much of a database is fetched together: it waits in memory until all before it is there.
const IN_ORDER: u64 = 16 << 20;
/// What one request asks for, at most, and how much that nobody needs it brings along.
const REQUEST: u64 = 4 << 20;
const GAP: u64 = 64 << 10;
const THREADS: usize = 4;
/// So many damaged places are named.
const DAMAGED: usize = 20;

/// Content on its way out of the packs.
struct Piece {
    block: Block,
    /// Which of the open files it goes to, and where.
    file: usize,
    at: u64,
}

/// Gets a piece with its content.
type Put<'a> = dyn Fn(&Piece, &[u8]) -> Result<(), Error> + Sync + 'a;
/// Gets what is not as the list says. What it returns ends the whole.
type Wrong<'a> = dyn Fn(Error) -> Result<(), Error> + Sync + 'a;

struct Fetch<'a> {
    set: &'a Set<'a>,
    /// By their numbers in the list, the first one is `1`.
    packs: Vec<list::Pack>,
    pieces: Vec<Piece>,
    /// How much the pieces are, sealed.
    sealed: u64,
    read: AtomicU64,
    blocks: u64,
}

impl<'a> Fetch<'a> {
    fn new(set: &'a Set<'a>) -> Self {
        Self { set, packs: Vec::new(), pieces: Vec::new(), sealed: 0, read: AtomicU64::new(0), blocks: 0 }
    }

    /// `true`: it is time to fetch what was asked for.
    fn add(&mut self, piece: Piece) -> bool {
        self.sealed += u64::from(piece.block.sealed);
        self.blocks += 1;
        self.pieces.push(piece);
        self.sealed >= TOGETHER
    }

    /// Fetches everything that was asked for.
    fn all(&mut self, put: &Put<'_>, wrong: &Wrong<'_>) -> Result<(), Error> {
        let mut pieces = std::mem::take(&mut self.pieces);
        self.sealed = 0;
        pieces.sort_unstable_by_key(|piece| (piece.block.pack, piece.block.place));
        let requests = requests(&pieces);
        let next = AtomicUsize::new(0);
        let work = || {
            while let Some(request) = requests.get(next.fetch_add(1, Ordering::Relaxed)) {
                if let Err(e) = self.request(&pieces[request.clone()], put, wrong) {
                    // The others need not go on.
                    next.store(requests.len(), Ordering::Relaxed);
                    return Err(e);
                }
            }
            Ok(())
        };
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..THREADS.min(requests.len())).map(|_| scope.spawn(work)).collect();
            let ends = threads.into_iter().map(|thread| {
                thread.join().unwrap_or_else(|_| Err(Error::disk("a thread", std::io::Error::other("it broke down"))))
            });
            // All of them end before the first error is returned.
            ends.collect::<Vec<_>>().into_iter().collect()
        })
    }

    fn pack(&self, piece: &Piece) -> &list::Pack {
        &self.packs[piece.block.pack as usize - 1]
    }

    /// One request for neighbours in a pack. What is not as the list says is asked for once more: something
    /// may have changed it on its way.
    fn request(&self, pieces: &[Piece], put: &Put<'_>, wrong: &Wrong<'_>) -> Result<(), Error> {
        let mut left: Vec<&Piece> = pieces.iter().collect();
        for _ in 0..2 {
            left = self.once(&left, put)?;
        }
        let Some(first) = left.first() else { return Ok(()) };
        wrong(Error::Damaged { object: self.pack(first).name.clone(), place: first.block.place.into() })
    }

    /// Answers with the pieces that are not as the list says.
    fn once<'p>(&self, pieces: &[&'p Piece], put: &Put<'_>) -> Result<Vec<&'p Piece>, Error> {
        let Some(first) = pieces.first() else { return Ok(Vec::new()) };
        let pack = self.pack(first);
        let salt = <[u8; SALT]>::try_from(pack.salt.as_slice()).unwrap_or_default();
        let opener = Opener::with_salt(self.set.key, object::Kind::Pack, &pack.name, &salt)?;
        let from = u64::from(first.block.place);
        let length = pieces.iter().copied().map(end).max().unwrap_or(from) - from;
        let mut there = Vec::with_capacity(length as usize);
        match self.set.get(&pack.name, from, length as usize, &mut there) {
            Err(e) if e.is_damage() => return Ok(pieces.to_vec()),
            other => other?,
        }
        self.read.fetch_add(there.len() as u64, Ordering::Relaxed);
        let (mut sealed, mut content, mut left) = (Vec::new(), Vec::new(), Vec::new());
        for &piece in pieces {
            let place = u64::from(piece.block.place);
            let part = (place - from) as usize..(end(piece) - from) as usize;
            sealed.clear();
            // Opened in a place of its own: two pieces may be the same block.
            sealed.extend_from_slice(there.get(part).unwrap_or_default());
            let opened = opener.open(place, false, &mut sealed, &mut content, piece.block.length as usize);
            if opened.is_ok() && sha256(&content) == piece.block.sha256 {
                put(piece, &content)?;
            } else {
                left.push(piece);
            }
        }
        Ok(left)
    }
}

/// Where the sealed part of a piece ends in its pack.
fn end(piece: &Piece) -> u64 {
    u64::from(piece.block.place) + u64::from(piece.block.sealed)
}

/// Pieces, in the order of their packs and places, that are fetched together.
fn requests(pieces: &[Piece]) -> Vec<Range<usize>> {
    let mut requests: Vec<Range<usize>> = Vec::new();
    // Of the last one: its pack, where it begins and where it ends.
    let (mut pack, mut begin, mut until) = (0, 0, 0);
    for (n, piece) in pieces.iter().enumerate() {
        let (place, end) = (u64::from(piece.block.place), end(piece));
        match requests.last_mut() {
            Some(last) if piece.block.pack == pack && place <= until + GAP && end.max(until) - begin <= REQUEST => {
                last.end = n + 1;
                until = until.max(end);
            }
            _ => {
                requests.push(n..n + 1);
                (pack, begin, until) = (piece.block.pack, place, end);
            }
        }
    }
    requests
}

/// The backup with this id, or the newest whole one. When none is whole: the newest.
fn find(set: &Set<'_>, id: Option<Id>) -> Result<Summary, Error> {
    let there = set.inventory()?.summaries;
    if let Some(id) = id {
        return if there.contains(&id) { set.summary(id) } else { Err(Error::NoBackup) };
    }
    let mut newest = None;
    for id in there.into_iter().rev() {
        let summary = set.summary(id)?;
        if summary.whole {
            return Ok(summary);
        }
        newest = newest.or(Some(summary));
    }
    newest.ok_or(Error::NoBackup)
}

/// The list of a backup, for whoever goes through it.
fn open(set: &Set<'_>, summary: &Summary, work: &Path) -> Result<Checked<impl Read + use<>>, Error> {
    std::fs::create_dir_all(work).map_err(|e| Error::disk("the folder for the work", e))?;
    let list = set.list(&summary.list, &work.join("list"))?;
    let list = std::io::BufReader::with_capacity(256 << 10, list);
    let list = object::Reader::new(list, set.key, object::Kind::List, &summary.list.name)?;
    Ok(Checked::new(std::io::BufReader::with_capacity(64 << 10, list)))
}

/// What a check has found.
#[derive(Debug)]
pub struct Found {
    pub id: String,
    pub blocks: u64,
    pub bytes_read: u64,
    /// Objects, and how far into them.
    pub damaged: Vec<(String, u64)>,
}

/// Reads and opens every block of a backup, and writes nothing.
pub fn check(set: &Set<'_>, id: Option<Id>, work: &Path, progress: &Progress) -> Result<Found, Error> {
    progress.begin(Phase::Checking, 0);
    let summary = find(set, id)?;
    progress.begin(Phase::Checking, summary.packs.iter().map(|pack| pack.used).sum());
    let mut entries = open(set, &summary, work)?;
    let mut fetch = Fetch::new(set);
    let damaged = Mutex::new(Vec::new());
    let good = |piece: &Piece, _: &[u8]| {
        progress.add(piece.block.sealed.into());
        Ok(())
    };
    let wrong = |e| match e {
        Error::Damaged { object, place } => {
            if let Ok(mut damaged) = damaged.lock()
                && damaged.len() < DAMAGED
            {
                damaged.push((object, place));
            }
            Ok(())
        }
        e => Err(e),
    };
    while let Some(is) = entries.entry().map_err(|e| list::error(&summary.list.name, e))? {
        let blocks = match is {
            Is::Pack(pack) => {
                fetch.packs.push(pack);
                continue;
            }
            Is::Node(node) => node.blocks,
            Is::Blocks(more) => more.blocks,
            _ => continue,
        };
        for block in blocks {
            if fetch.add(Piece { block, file: 0, at: 0 }) {
                fetch.all(&good, &wrong)?;
            }
        }
    }
    fetch.all(&good, &wrong)?;
    let mut damaged = damaged.into_inner().unwrap_or_default();
    damaged.sort_unstable();
    Ok(Found { id: summary.id, blocks: fetch.blocks, bytes_read: fetch.read.into_inner(), damaged })
}

/// Takes databases that come back.
pub trait Server {
    /// Makes ready for a database. Its dump goes into what this returns. `was`: what it was called in the
    /// backup, and `about` is its [`super::dump::About`].
    fn fill(&mut self, name: &str, was: &str, about: &[u8]) -> Result<Box<dyn Write>, Error>;

    /// That was all of it. An error: it did not arrive.
    fn filled(&mut self, name: &str) -> Result<(), Error>;
}

/// What a backup is brought back to. What it does not have stays empty.
pub struct To<'a> {
    pub disks: &'a [Disk],
    pub databases: &'a [Database],
    pub server: &'a mut dyn Server,
}

/// What a restore has done.
#[derive(Debug)]
pub struct Restored {
    pub summary: Summary,
    /// Extended attributes that the new disks do not take.
    pub left_out: u64,
}

/// Fills disks and databases, which are empty, from a backup. `reserve`: this much stays free on their file
/// system, which is that of `work` too.
pub fn run(
    set: &Set<'_>,
    id: Option<Id>,
    to: To<'_>,
    work: &Path,
    reserve: u64,
    progress: &Progress,
) -> Result<Restored, Error> {
    let To { disks, databases, server } = to;
    progress.begin(Phase::Restoring, 0);
    let summary = find(set, id)?;
    progress.begin(Phase::Restoring, summary.bytes);
    let mut entries = open(set, &summary, work)?;
    let mut roots = Vec::new();
    for disk in disks {
        let broken = |e| Error::disk(format!("the disk {}", disk.name), e);
        if std::fs::read_dir(&disk.path).map_err(broken)?.next().is_some() {
            return Err(Error::NotEmpty { disk: disk.name.clone() });
        }
        roots.push((disk, OwnedFd::from(File::open(&disk.path).map_err(broken)?)));
    }
    let room = Room::new(reserve);
    // Said before anything is written, and not hours later.
    let is_asked = |name: &str| databases.iter().any(|of| of.name == name);
    let needs = |tree: &TreeSummary| match tree.kind.as_str() {
        DISK if disks.iter().any(|disk| disk.name == tree.name) => tree.disk_bytes,
        // Its server writes down what it does before it does it.
        POSTGRES if is_asked(&tree.name) => tree.disk_bytes.saturating_mul(2),
        _ => 0,
    };
    let needs = summary.trees.iter().map(needs).fold(0, u64::saturating_add);
    let here = File::open(work).and_then(|work| room.free(&work));
    let free = here.map_err(|e| Error::disk("the server's disk", e))?;
    if needs > free {
        return Err(Error::TooLarge { needs, free });
    }
    let (open, files, links) = (Vec::new(), Vec::new(), Vec::new());
    let fetch = Fetch::new(set);
    let mut restore = Restore { fetch, room, progress, open, skipped: 0, files, at: 0, links, left_out: 0 };
    while let Some(is) = entries.entry().map_err(|e| list::error(&summary.list.name, e))? {
        match is {
            Is::Pack(pack) => restore.fetch.packs.push(pack),
            Is::Tree(tree) if tree.kind == POSTGRES && is_asked(&tree.name) => {
                // The disks first: a database that was filled for nothing takes the longest.
                restore.write(false)?;
                restore.database(&tree, &mut entries, &summary.list.name, server)?;
            }
            Is::Tree(tree) => restore.tree(&roots, tree)?,
            Is::Node(node) => restore.node(node)?,
            Is::Blocks(more) => restore.blocks(more.blocks)?,
            Is::Up(_) => restore.up()?,
            Is::End(_) => {}
        }
    }
    restore.write(false)?;
    for (disk, root) in &roots {
        syncfs(root).map_err(|e| Error::disk(format!("the disk {}", disk.name), e.into()))?;
    }
    Ok(Restored { summary, left_out: restore.left_out })
}

struct Restore<'a> {
    fetch: Fetch<'a>,
    room: Room,
    progress: &'a Progress,
    /// The open directories of a tree, and what they are to become.
    open: Vec<(OwnedFd, Node)>,
    /// How many directories are open in a tree that nobody asked for.
    skipped: usize,
    /// Files that do not have all of their content yet.
    files: Vec<(File, Node)>,
    /// How far the blocks of the last one go.
    at: u64,
    /// The first names of files with several, from the top of their tree.
    links: Vec<Vec<u8>>,
    left_out: u64,
}

const NEW_FILE: OFlag =
    OFlag::O_WRONLY.union(OFlag::O_CREAT).union(OFlag::O_EXCL).union(OFlag::O_NOFOLLOW).union(OFlag::O_CLOEXEC);

fn broken(node: &Node) -> impl Fn(Errno) -> Error + use<> {
    let name = String::from_utf8_lossy(&node.name).into_owned();
    move |e| Error::disk(format!("restoring {name:?}"), e.into())
}

fn mtime(node: &Node) -> TimeSpec {
    TimeSpec::new(node.mtime, node.mtime_ns.into())
}

/// Gives a file or a directory everything but its content. Returns how many attributes it does not take.
fn finish(file: impl AsFd, node: &Node) -> Result<u64, Error> {
    let broken = broken(node);
    // A new owner takes away the bits for running as the owner, so the mode comes after it.
    fchown(&file, Some(Uid::from_raw(node.uid)), Some(Gid::from_raw(node.gid))).map_err(&broken)?;
    fchmod(&file, Mode::from_bits_truncate(node.mode)).map_err(&broken)?;
    let left_out = attributes::set(&file, &node.attributes)?;
    futimens(&file, &TimeSpec::UTIME_OMIT, &mtime(node)).map_err(&broken)?;
    Ok(left_out)
}

impl Restore<'_> {
    fn tree(&mut self, roots: &[(&Disk, OwnedFd)], tree: Tree) -> Result<(), Error> {
        self.links.clear();
        let root = roots.iter().find(|(disk, _)| tree.kind == DISK && disk.name == tree.name);
        let (Some((disk, root)), Some(node)) = (root, tree.root) else {
            self.skipped = 1;
            return Ok(());
        };
        let root = root.try_clone().map_err(|e| Error::disk(format!("the disk {}", disk.name), e))?;
        self.open.push((root, node));
        Ok(())
    }

    fn node(&mut self, mut node: Node) -> Result<(), Error> {
        let Some((dir, _)) = self.open.last() else {
            self.skipped += usize::from(node.is(list::Kind::Directory));
            return Ok(());
        };
        let (name, broken) = (node.name.as_slice(), broken(&node));
        if node.is(list::Kind::Directory) {
            mkdirat(dir, name, Mode::S_IRWXU).map_err(&broken)?;
            let new = look::open(dir, &c_name(name)?, DIRECTORY).map_err(&broken)?;
            self.open.push((new, node));
        } else if node.is(list::Kind::File) {
            if node.link > 0 && node.link <= self.links.len() as u64 {
                return self.link(&node);
            }
            if node.link > 0 {
                self.links.push(self.path(name));
            }
            if self.files.len() >= FILES {
                self.write(false)?;
            }
            let Some((dir, _)) = self.open.last() else { return Ok(()) };
            let file = openat(dir, node.name.as_slice(), NEW_FILE, Mode::S_IRUSR | Mode::S_IWUSR).map_err(&broken)?;
            let file = File::from(file);
            file.set_len(node.size).map_err(|e| Error::disk("restoring a file", e))?;
            let blocks = std::mem::take(&mut node.blocks);
            self.files.push((file, node));
            self.at = 0;
            self.blocks(blocks)?;
        } else {
            if node.is(list::Kind::Symlink) {
                symlinkat(node.target.as_slice(), dir, name).map_err(&broken)?;
            } else {
                mkfifoat(dir, name, Mode::from_bits_truncate(node.mode)).map_err(&broken)?;
            }
            let (uid, gid) = (Uid::from_raw(node.uid), Gid::from_raw(node.gid));
            fchownat(dir, name, Some(uid), Some(gid), AtFlags::AT_SYMLINK_NOFOLLOW).map_err(&broken)?;
            let how = UtimensatFlags::NoFollowSymlink;
            utimensat(dir, name, &TimeSpec::UTIME_OMIT, &mtime(&node), how).map_err(&broken)?;
        }
        Ok(())
    }

    /// The way to a name in the open directory, from the top of the tree.
    fn path(&self, name: &[u8]) -> Vec<u8> {
        let mut path = Vec::new();
        for (_, node) in self.open.iter().skip(1) {
            path.extend_from_slice(&node.name);
            path.push(b'/');
        }
        path.extend_from_slice(name);
        path
    }

    /// One more name for a file. Its first one is reached directory by directory: a path may be longer
    /// than the kernel takes at once.
    fn link(&self, node: &Node) -> Result<(), Error> {
        let broken = broken(node);
        let first = &self.links[node.link as usize - 1];
        let (Some((top, _)), Some((dir, _))) = (self.open.first(), self.open.last()) else { return Ok(()) };
        let mut names: Vec<&[u8]> = first.split(|b| *b == b'/').collect();
        let last = names.pop().unwrap_or_default();
        let mut there = top.try_clone().map_err(|e| Error::disk("restoring a file with several names", e))?;
        for name in names {
            there = look::open(&there, &c_name(name)?, DIRECTORY).map_err(&broken)?;
        }
        linkat(&there, last, dir, node.name.as_slice(), AtFlags::empty()).map_err(&broken)
    }

    /// Content of the last file.
    fn blocks(&mut self, blocks: Vec<Block>) -> Result<(), Error> {
        for block in blocks {
            // Of a tree that nobody asked for.
            let Some(file) = self.files.len().checked_sub(1).filter(|_| self.skipped == 0) else { return Ok(()) };
            let at = self.at + block.skipped;
            self.at = at + u64::from(block.length);
            if self.fetch.add(Piece { block, file, at }) {
                self.write(true)?;
            }
        }
        Ok(())
    }

    /// Fetches and writes what the files wait for. `more`: there may be more for the last one.
    fn write(&mut self, more: bool) -> Result<(), Error> {
        let (files, room, progress) = (&self.files, &self.room, self.progress);
        let put = |piece: &Piece, content: &[u8]| {
            let (file, _) = &files[piece.file];
            let there = room.take(file, content.len() as u64).and_then(|()| file.write_all_at(content, piece.at));
            progress.add(content.len() as u64);
            there.map_err(|e| Error::disk("writing a file", e))
        };
        self.fetch.all(&put, &Err)?;
        let last = if more { self.files.pop() } else { None };
        for (file, node) in self.files.drain(..) {
            self.left_out += finish(file, &node)?;
        }
        self.files.extend(last);
        Ok(())
    }

    /// Hands a database to its server: what follows in the list up to the end of its tree.
    fn database(
        &mut self,
        tree: &Tree,
        entries: &mut Checked<impl Read>,
        list: &str,
        server: &mut dyn Server,
    ) -> Result<(), Error> {
        let (mut about, mut pipe) = (Vec::new(), None);
        let poured = self.files_of(tree, entries, list, server, (&mut about, &mut pipe));
        if pipe.take().is_none() {
            // Nobody waits for more.
            poured?;
            return Err(Error::Damaged { object: list.to_owned(), place: 0 });
        }
        match poured {
            // Its server knows why it took no more.
            Err(Error::Disk { source, .. }) if source.kind() == io::ErrorKind::BrokenPipe => {
                server.filled(&tree.name)?;
                Err(Error::database(&tree.name, "its server took only a part of it"))
            }
            Err(e) => Err(e),
            Ok(()) => server.filled(&tree.name),
        }
    }

    /// The two files of a database, one into `about` and one into `pipe`, which is there only after the
    /// first. Whatever else a later release may have written is passed over.
    fn files_of(
        &mut self,
        tree: &Tree,
        entries: &mut Checked<impl Read>,
        list: &str,
        server: &mut dyn Server,
        (about, pipe): (&mut Vec<u8>, &mut Option<Box<dyn Write>>),
    ) -> Result<(), Error> {
        let (mut depth, mut open) = (0, None);
        while let Some(is) = entries.entry().map_err(|e| list::error(list, e))? {
            let blocks = match is {
                Is::Pack(pack) => {
                    self.fetch.packs.push(pack);
                    continue;
                }
                Is::Node(node) => {
                    self.pour(about, pipe)?;
                    open = [ABOUT, DUMP].into_iter().find(|name| depth == 0 && node.name == name.as_bytes());
                    depth += usize::from(node.is(list::Kind::Directory));
                    if open == Some(DUMP) {
                        *pipe = Some(server.fill(&tree.name, &tree.volume_id, about)?);
                    }
                    node.blocks
                }
                Is::Blocks(more) => more.blocks,
                Is::Up(_) if depth == 0 => return self.pour(about, pipe),
                Is::Up(_) => {
                    depth -= 1;
                    continue;
                }
                Is::Tree(_) | Is::End(_) => break,
            };
            if open.is_none() {
                continue;
            }
            for block in blocks {
                if block.skipped > 0 {
                    self.pour(about, pipe)?;
                    let mut hole = io::repeat(0).take(block.skipped);
                    io::copy(&mut hole, into(about, pipe)).map_err(|e| Error::disk("a database", e))?;
                }
                self.at += u64::from(block.length);
                let file = self.fetch.pieces.len();
                if self.fetch.add(Piece { block, file, at: 0 }) || self.at >= IN_ORDER {
                    self.pour(about, pipe)?;
                }
            }
        }
        Ok(())
    }

    /// Fetches what a database waits for, and writes it in its order.
    fn pour(&mut self, about: &mut Vec<u8>, pipe: &mut Option<Box<dyn Write>>) -> Result<(), Error> {
        self.at = 0;
        let there: Vec<OnceLock<Vec<u8>>> = self.fetch.pieces.iter().map(|_| OnceLock::new()).collect();
        let put = |piece: &Piece, content: &[u8]| {
            let _ = there[piece.file].set(content.to_vec());
            Ok(())
        };
        self.fetch.all(&put, &Err)?;
        for content in there.into_iter().filter_map(OnceLock::into_inner) {
            into(about, pipe).write_all(&content).map_err(|e| Error::disk("a database", e))?;
            self.progress.add(content.len() as u64);
        }
        Ok(())
    }

    /// The open directory has everything that belongs into it, so nothing gives it a new time any more.
    fn up(&mut self) -> Result<(), Error> {
        match self.open.pop() {
            Some((dir, node)) => self.left_out += finish(dir, &node)?,
            None => self.skipped -= 1,
        }
        Ok(())
    }
}

/// As long as there is no pipe, the file before the dump is being read.
fn into<'a>(about: &'a mut Vec<u8>, pipe: &'a mut Option<Box<dyn Write>>) -> &'a mut dyn Write {
    match pipe {
        Some(pipe) => pipe,
        None => about,
    }
}

fn c_name(name: &[u8]) -> Result<std::ffi::CString, Error> {
    std::ffi::CString::new(name).map_err(|e| Error::disk("a name", e.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(pack: u32, place: u32, sealed: u32) -> Piece {
        Piece { block: Block { pack, place, sealed, ..Block::default() }, file: 0, at: 0 }
    }

    #[test]
    fn neighbours_are_fetched_with_one_request() {
        let kib = 1 << 10;
        let pieces = [
            piece(1, 48, 100 * kib),
            // The same block for another file.
            piece(1, 48, 100 * kib),
            piece(1, 48 + 100 * kib, 100 * kib),
            // After a gap that is worth it, and after one that is not.
            piece(1, 48 + 250 * kib, 100 * kib),
            piece(1, 48 + 450 * kib, 100 * kib),
            // Another pack, and as much as one request takes.
            piece(2, 48, 3000 * kib),
            piece(2, 48 + 3000 * kib, 1000 * kib),
            piece(2, 48 + 4000 * kib, 1000 * kib),
        ];
        assert_eq!(requests(&pieces), [0..4, 4..5, 5..7, 7..8]);
        assert!(requests(&[]).is_empty());
    }
}
