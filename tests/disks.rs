//! Backups of the apps' disks (app-backups.md): directories go into a set and come back from it.
//! The set lies in a directory here; what is asked of it is counted, and may go wrong.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::{Pid, geteuid};
use oxarium_node::disks::backup::{self, App};
use oxarium_node::disks::clean::{self, Keep};
use oxarium_node::disks::dump::{About, Of, Setting, Stream};
use oxarium_node::disks::object::Key;
use oxarium_node::disks::pace::Progress;
use oxarium_node::disks::restore::{self, Server, To};
use oxarium_node::disks::set::Set;
use oxarium_node::disks::store::{Body, Store};
use oxarium_node::disks::summary::Summary;
use oxarium_node::disks::{Database, Disk, Error, Id};
use ring::digest::{SHA256, digest};

#[path = "common/look.rs"]
mod look;

use look::{differences, tree};

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
const DAY: u64 = 86_400;
/// 2026-12-27, 02:00 in the night.
const BEGIN: u64 = 1_798_336_800;

/// Set in a process that a test has made for itself: what it is to do there.
const PART: &str = "OXARIUM_TEST_PART";

fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// Numbers that look like chance and are the same each time.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Half of it gets smaller in a pack.
    fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(length + 16);
        while bytes.len() < length {
            bytes.extend_from_slice(&self.next().to_le_bytes());
            bytes.extend_from_slice(b"the same");
        }
        bytes.truncate(length);
        bytes
    }
}

/// The storage: a directory.
struct Shelf {
    root: PathBuf,
    /// From this call on, all of them fail.
    until: AtomicUsize,
    /// What fails has been done all the same, and only its answer was lost.
    lost: bool,
    /// The answer to this call has a changed byte.
    wrong: AtomicUsize,
    calls: AtomicUsize,
    stored: AtomicU64,
    /// How long it takes to store an object.
    pause: Duration,
}

impl Shelf {
    fn new(root: &Path) -> Self {
        for dir in ["set", "parts"] {
            ok(fs::create_dir_all(root.join(dir)), "the storage");
        }
        let (until, calls, stored) = (AtomicUsize::new(usize::MAX), AtomicUsize::new(0), AtomicU64::new(0));
        let wrong = AtomicUsize::new(usize::MAX);
        Self { root: root.to_owned(), until, lost: false, wrong, calls, stored, pause: Duration::ZERO }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join("set").join(name)
    }

    /// So many calls more go well.
    fn good_for(&self, calls: usize) {
        self.until.store(self.calls.load(SeqCst).saturating_add(calls), SeqCst);
    }

    /// How many there were before.
    fn call(&self) -> io::Result<usize> {
        let before = self.calls.fetch_add(1, SeqCst);
        if before < self.until.load(SeqCst) { Ok(before) } else { Err(io::ErrorKind::ConnectionReset.into()) }
    }

    /// The names of all objects.
    fn names(&self) -> Vec<String> {
        let mut names = Vec::new();
        ok(self.list(&mut |name, _| names.push(name.to_owned())), "a listing");
        names.sort();
        names
    }

    fn bytes(&self) -> u64 {
        let mut all = 0;
        ok(self.list(&mut |_, bytes| all += bytes), "a listing");
        all
    }
}

impl Store for Shelf {
    fn put(&self, name: &str, body: Body<'_>) -> io::Result<()> {
        std::thread::sleep(self.pause);
        let answer = self.call().map(|_| ());
        if answer.is_err() && !self.lost {
            return answer;
        }
        let path = self.path(name);
        assert!(!path.exists(), "{name} is there already");
        let mut part = tempfile::NamedTempFile::new_in(self.root.join("parts"))?;
        let length = match body {
            Body::Bytes(bytes) => {
                part.write_all(bytes)?;
                bytes.len() as u64
            }
            Body::File(file, length) => {
                let mut file = file.try_clone()?;
                file.rewind()?;
                io::copy(&mut file.take(length), &mut part)?
            }
        };
        fs::create_dir_all(path.parent().unwrap_or(&self.root))?;
        part.persist(&path).map_err(|e| e.error)?;
        self.stored.fetch_add(length, SeqCst);
        answer
    }

    fn get(&self, name: &str, from: u64, length: usize, out: &mut Vec<u8>) -> io::Result<()> {
        let (is_wrong, before) = (self.call()? == self.wrong.load(SeqCst), out.len());
        let mut file = File::open(self.path(name))?;
        file.seek(SeekFrom::Start(from))?;
        file.take(length as u64).read_to_end(out)?;
        let middle = before.midpoint(out.len());
        out.iter_mut().skip(middle).take(usize::from(is_wrong)).for_each(|byte| *byte ^= 0x10);
        Ok(())
    }

    fn list(&self, each: &mut dyn FnMut(&str, u64)) -> io::Result<()> {
        self.call()?;
        let root = self.root.join("set");
        let mut dirs = vec![root.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    dirs.push(entry.path());
                } else if let Some(name) = entry.path().strip_prefix(&root).ok().and_then(Path::to_str) {
                    each(name, entry.metadata()?.len());
                }
            }
        }
        Ok(())
    }

    fn delete(&self, names: &[String]) -> io::Result<()> {
        self.call()?;
        for name in names {
            match fs::remove_file(self.path(name)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }
}

/// An app that writes nothing, or that a test writes for.
#[derive(Default)]
struct Nobody {
    stops: usize,
}

impl App for Nobody {
    fn stand_still(&mut self) -> io::Result<Instant> {
        self.stops += 1;
        Ok(Instant::now() + Duration::from_secs(60))
    }

    fn go_on(&mut self) -> io::Result<bool> {
        Ok(true)
    }
}

fn id(seconds: u64, n: u64) -> Id {
    let ms = seconds * 1000;
    let text = format!("{:08x}-{:04x}-7000-8000-{n:012x}", ms >> 16, ms & 0xffff);
    text.parse().unwrap_or_else(|()| panic!("{text} is no id"))
}

/// Nobody looks at how far they are.
fn bring_back(set: &Set<'_>, id: Option<Id>, disks: &[Disk], work: &Path) -> Result<restore::Restored, Error> {
    let to = To { disks, databases: &[], server: &mut Takes::default() };
    restore::run(set, id, to, work, 0, &Progress::default())
}

fn check(set: &Set<'_>, id: Option<Id>, work: &Path) -> Result<restore::Found, Error> {
    restore::check(set, id, work, &Progress::default())
}

/// An app with its disks, and the storage for its backups.
struct World {
    dir: PathBuf,
    /// Goes with the test.
    _temp: Option<tempfile::TempDir>,
    disks: Vec<Disk>,
    databases: Vec<Database>,
    shelf: Shelf,
    key: Key,
    /// The time by which ids are made.
    now: u64,
    ids: u64,
}

impl World {
    fn new(names: &[&str]) -> Self {
        let temp = ok(tempfile::tempdir(), "a directory");
        let mut world = Self::at(temp.path(), names);
        world._temp = Some(temp);
        world
    }

    /// One that is there already, for another process.
    fn at(dir: &Path, names: &[&str]) -> Self {
        let (disks, shelf) = (disks(&dir.join("disks"), names), Shelf::new(&dir.join("shelf")));
        let (key, databases) = (Key::new([7; 32]), Vec::new());
        Self { dir: dir.to_owned(), _temp: None, disks, databases, shelf, key, now: BEGIN, ids: 0 }
    }

    fn set(&self) -> Set<'_> {
        Set { store: &self.shelf, key: &self.key }
    }

    fn work(&self) -> PathBuf {
        self.dir.join("work")
    }

    fn backup_with(&mut self, based_on: Option<Id>, app: &mut dyn App) -> Result<Summary, Error> {
        self.ids += 1;
        let order = backup::Order {
            id: id(self.now, self.ids),
            why: "night",
            deployment_id: None,
            agent: "0.0.0",
            disks: &self.disks,
            databases: &self.databases,
            based_on,
            key: &self.key,
            work: &self.work(),
            reserve: 0,
            pace: None,
            progress: &Progress::default(),
        };
        backup::run(&order, &self.shelf, app)
    }

    fn backup(&mut self) -> Summary {
        ok(self.backup_with(None, &mut Nobody::default()), "a backup")
    }

    /// What the disks have now.
    fn trees(&self) -> Vec<BTreeMap<String, String>> {
        self.disks.iter().map(|disk| tree(&disk.path)).collect()
    }

    /// Brings a backup back and compares it with what the disks had then.
    fn compare(&self, id: &str, expected: &[BTreeMap<String, String>]) {
        let there = ok(tempfile::tempdir_in(&self.dir), "a directory");
        let names: Vec<_> = self.disks.iter().map(|disk| disk.name.as_str()).collect();
        let new = disks(there.path(), &names);
        let id = id.parse().unwrap_or_else(|()| panic!("{id} is no id"));
        ok(bring_back(&self.set(), Some(id), &new, &there.path().join("work")), "a restore");
        for (disk, expected) in new.iter().zip(expected) {
            let differ = differences(expected, &tree(&disk.path));
            assert!(differ.is_empty(), "{id}, {}: {}", disk.name, differ.join("\n"));
        }
        make_removable(there.path());
    }
}

fn disks(dir: &Path, names: &[&str]) -> Vec<Disk> {
    let disk = |(n, name): (usize, &&str)| {
        let path = dir.join(format!("disk-{n}"));
        ok(fs::create_dir_all(&path), "a disk");
        Disk { name: (*name).to_owned(), volume_id: format!("volume-{n}"), path }
    };
    names.iter().enumerate().map(disk).collect()
}

/// Directories without the right to write in them cannot be cleared away by a user.
fn make_removable(path: &Path) {
    let Ok(stat) = path.symlink_metadata() else { return };
    if stat.is_dir() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            make_removable(&entry.path());
        }
    }
}

fn set_time(path: &Path, seconds: i64, nanoseconds: i64) {
    use nix::sys::stat::{UtimensatFlags, utimensat};
    use nix::sys::time::TimeSpec;
    let time = TimeSpec::new(seconds, nanoseconds);
    let here = ok(File::open("/"), "the root");
    ok(utimensat(&here, path, &time, &time, UtimensatFlags::NoFollowSymlink), "the time of a file");
}

#[test]
fn whatever_is_on_a_disk_comes_back() {
    let mut w = World::new(&["data", "./uploads", "empty"]);
    let (root, uploads) = (w.disks[0].path.clone(), w.disks[1].path.clone());
    let mut dice = Dice(1);
    for size in [0, 1, 64 * KIB - 1, 64 * KIB, MIB - 1, MIB, MIB + 1, 9 * MIB + 77] {
        ok(fs::write(root.join(format!("of {size}")), dice.bytes(size)), "a file");
    }
    // Names: what is no text, what looks like an option, the longest one.
    let odd: [&[u8]; 4] = [b"\xff\xfe\n", b"-rf", b"  ", &[b'n'; 255]];
    for name in odd {
        ok(fs::write(root.join(std::ffi::OsStr::from_bytes(name)), "x"), "a file");
    }
    // As deep as a disk may be, one directory in the other.
    let mut deep = root.join("deep");
    for n in 0..200 {
        deep = deep.join(format!("{n}"));
    }
    ok(fs::create_dir_all(&deep), "directories");
    ok(fs::write(deep.join("bottom"), "here"), "a file");
    // Holes: at the beginning, in the middle, at the end, and nothing else.
    let sparse = ok(File::create(root.join("sparse")), "a file");
    ok(sparse.set_len(50 * MIB as u64), "a hole");
    ok(sparse.write_all_at(&dice.bytes(5000), 3 * MIB as u64 + 11), "a file");
    ok(sparse.write_all_at(&dice.bytes(200 * KIB), 20 * MIB as u64), "a file");
    ok(ok(File::create(root.join("only a hole")), "a file").set_len(3 * MIB as u64), "a hole");
    ok(symlink("/nowhere/at all", root.join("link")), "a link");
    ok(symlink("deep", root.join("deep link")), "a link");
    ok(symlink("x".repeat(4000), root.join("long link")), "a link");
    ok(nix::unistd::mkfifo(&root.join("pipe"), nix::sys::stat::Mode::S_IRUSR), "a pipe");
    ok(fs::hard_link(root.join("of 1048577"), root.join("deep/one more name")), "a name");
    ok(fs::hard_link(root.join("of 1048577"), root.join("and one")), "a name");
    ok(fs::hard_link(deep.join("bottom"), root.join("z")), "a name");
    let _socket = ok(std::os::unix::net::UnixListener::bind(root.join("socket")), "a socket");
    for n in 0..5000 {
        ok(fs::write(uploads.join(format!("{:x}", n * 7919)), n.to_string()), "a file");
    }
    let given = |path: &Path, name: &str, value: &[u8]| {
        rustix::fs::setxattr(path, name, value, rustix::fs::XattrFlags::empty())
    };
    ok(given(&root.join("of 1"), "user.note", b"a\0b"), "an attribute");
    ok(given(&root.join("of 1"), "user.empty", b""), "an attribute");
    ok(given(&root.join("deep"), "user.long", &dice.bytes(3000)), "an attribute");
    if geteuid().is_root() {
        ok(std::os::unix::fs::chown(root.join("of 1"), Some(1234), Some(5678)), "an owner");
        ok(std::os::unix::fs::lchown(root.join("link"), Some(1234), Some(5678)), "an owner");
        ok(std::os::unix::fs::chown(root.join("deep/0/1"), Some(65534), Some(65534)), "an owner");
        ok(std::os::unix::fs::chown(&root, Some(999), Some(999)), "an owner");
        ok(fs::set_permissions(root.join("of 0"), fs::Permissions::from_mode(0o0)), "a mode");
        ok(given(&root.join("of 1"), "trusted.other", b"not taken along"), "an attribute");
    }
    for (name, mode) in [("of 1", 0o6755), ("of 65536", 0o400), ("deep/0/1/2", 0o555), ("deep/0", 0o3711), ("", 0o750)]
    {
        ok(fs::set_permissions(root.join(name), fs::Permissions::from_mode(mode)), "a mode");
    }
    set_time(&root.join("of 1"), -5, 999_999_999);
    set_time(&root.join("link"), 1, 1);
    set_time(&root.join("deep/0/1"), 4_102_444_800, 0);
    set_time(&root, 1_000_000_000, 5);

    let expected = w.trees();
    let done = w.backup();
    assert!(done.whole);
    let counts: Vec<_> = done.trees.iter().map(|t| (t.name.as_str(), t.files, t.others, t.left_out)).collect();
    assert_eq!(counts, [("./uploads", 5000, 0, 0), ("data", 18, 4, 1), ("empty", 0, 0, 0)]);
    assert_eq!(w.trees(), expected, "reading has changed something");
    w.compare(&done.id, &expected);
    let found = ok(check(&w.set(), None, &w.work()), "a check");
    assert_eq!((found.id, found.damaged), (done.id, vec![]));
    make_removable(&w.dir);
}

#[test]
fn what_has_not_changed_is_not_sent_again() {
    let mut w = World::new(&["data"]);
    let root = w.disks[0].path.clone();
    let mut dice = Dice(2);
    for n in 0..300 {
        ok(fs::create_dir_all(root.join(format!("{}", n % 10))), "a directory");
        ok(fs::write(root.join(format!("{}/{n}", n % 10)), dice.bytes(20 * KIB)), "a file");
    }
    ok(fs::write(root.join("table"), dice.bytes(5 * MIB)), "a file");
    let before = w.trees();
    let first = w.backup();
    // Files that were written just now are looked at once more.
    std::thread::sleep(Duration::from_millis(1100));
    let settled = w.backup();
    assert_eq!(settled.packs, first.packs);
    let (objects, stored) = (w.shelf.names().len(), w.shelf.stored.load(SeqCst));
    let mut app = Nobody::default();
    let same = ok(w.backup_with(None, &mut app), "a backup");
    assert_eq!((app.stops, w.shelf.names().len()), (0, objects + 1), "only a summary is new");
    assert!(w.shelf.stored.load(SeqCst) - stored < 2000);
    assert_eq!((same.list, same.packs, same.new_bytes, same.whole), (settled.list, settled.packs, 0, true));

    // A few bytes in the middle of a table, a line at the end of a file, a new file, one that goes.
    let table = ok(File::options().write(true).open(root.join("table")), "a file");
    ok(table.write_all_at(b"changed", 2 * MIB as u64 + 5), "a file");
    ok(ok(File::options().append(true).open(root.join("1/1")), "a file").write_all(b"more"), "a file");
    ok(fs::write(root.join("new"), dice.bytes(1000)), "a file");
    ok(fs::remove_file(root.join("2/2")), "a file");
    let stored = w.shelf.stored.load(SeqCst);
    let changed = w.backup();
    // The first time that a part of the table changes, its whole block goes with it, about half its length.
    let sent = w.shelf.stored.load(SeqCst) - stored;
    assert!((500 * KIB as u64..800 * KIB as u64).contains(&sent), "{sent}");
    w.compare(&changed.id, &w.trees());
    ok(table.write_all_at(b"changed", 2 * MIB as u64 + 9), "a file");
    let stored = w.shelf.stored.load(SeqCst);
    let again = w.backup();
    let sent = w.shelf.stored.load(SeqCst) - stored;
    assert!(sent < 80 * KIB as u64, "{sent}");
    w.compare(&again.id, &w.trees());
    // What the first one had is there as it was.
    w.compare(&first.id, &before);
}

/// Ends whoever works until there is enough, also when the test fails.
struct Enough<'a>(&'a AtomicBool);

impl Drop for Enough<'_> {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
    }
}

/// Files and directories of all kinds that somebody changes at will.
struct Mess {
    root: PathBuf,
    dice: Dice,
    /// From the top, directories with a `/` at the end.
    names: Vec<String>,
}

impl Mess {
    fn new(root: &Path, dice: u64) -> Self {
        Self { root: root.to_owned(), dice: Dice(dice), names: vec![String::new()] }
    }

    fn any(&mut self, directory: bool) -> Option<String> {
        // The top directory has no name.
        let fits = |name: &&String| if name.is_empty() { directory } else { name.ends_with('/') == directory };
        let names: Vec<_> = self.names.iter().filter(fits).cloned().collect();
        if names.is_empty() { None } else { Some(names[self.dice.below(names.len())].clone()) }
    }

    fn new_name(&mut self) -> String {
        let below = self.any(true).unwrap_or_default();
        format!("{below}{:x}", self.dice.next() >> 40)
    }

    /// One change. Whatever does not work is no change.
    fn change(&mut self) {
        // When there are many names, more of them go than come.
        let what = if self.names.len() > 200 { 10 } else { self.dice.below(12) };
        let size = [0, 100, 5000, 70 * KIB, 1300 * KIB][self.dice.below(5)];
        let bytes = self.dice.bytes(size);
        let at = self.dice.below(2 * MIB) as u64;
        let new = self.new_name();
        let file = self.any(false);
        let path = file.as_ref().map(|name| self.root.join(name));
        match (what, path) {
            (0, _) if new.matches('/').count() < 6 => {
                if fs::create_dir(self.root.join(&new)).is_ok() {
                    self.names.push(new + "/");
                }
            }
            (1..4, _) => {
                if fs::write(self.root.join(&new), &bytes).is_ok() {
                    self.names.push(new);
                }
            }
            (4, Some(path)) => {
                let _ = File::options().write(true).open(path).and_then(|file| file.write_all_at(&bytes, at));
            }
            (5, Some(path)) => {
                let _ = File::options().append(true).open(path).and_then(|mut file| file.write_all(&bytes));
            }
            (6, Some(path)) => {
                let _ = File::options().write(true).open(path).and_then(|file| file.set_len(at));
            }
            // As programs replace a file: another one takes its name.
            (7, Some(path)) => {
                let aside = path.with_extension("new");
                let _ = fs::write(&aside, &bytes).and_then(|()| fs::rename(&aside, path));
            }
            (8, Some(path)) => {
                if fs::hard_link(path, self.root.join(&new)).is_ok() {
                    self.names.push(new);
                }
            }
            (9, Some(path)) => {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600 | self.dice.below(0o200) as u32));
            }
            (10, Some(path)) => {
                let _ = fs::remove_file(path);
                self.names.retain(|name| Some(name) != file.as_ref());
            }
            (11, _) => {
                let Some(from) = self.any(true).filter(|from| !from.is_empty() && !new.starts_with(from.as_str()))
                else {
                    return;
                };
                if fs::rename(self.root.join(&from), self.root.join(&new)).is_ok() {
                    for name in &mut self.names {
                        if let Some(rest) = name.strip_prefix(&from) {
                            *name = format!("{new}/{rest}");
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Every backup of many days with changes is what the disks had then, also after older ones went.
#[test]
fn many_days_of_changes_come_back_each() {
    let mut w = World::new(&["data", "more"]);
    let mut messes: Vec<_> = (0..2).map(|n| Mess::new(&w.disks[n].path, 11 + n as u64)).collect();
    let mut had: BTreeMap<String, Vec<BTreeMap<String, String>>> = BTreeMap::new();
    let keep = Keep { days: 5, weeks: 2 };
    let mut most = 0;
    for day in 0..40 {
        // Some nights nothing has changed.
        for _ in 0..[0, 5, 40][day % 3] {
            messes.iter_mut().for_each(Mess::change);
        }
        let done = w.backup();
        assert!(done.whole);
        had.insert(done.id.clone(), w.trees());
        w.compare(&done.id, &had[&done.id]);
        let left = ok(clean::run(&w.set(), keep, w.now as i64), "deleting");
        assert_eq!(left.bytes, w.shelf.bytes());
        let ids: Vec<_> = left.backups.iter().map(|backup| backup.id.as_str()).collect();
        assert!(ids.len() <= 10 && ids.last() == Some(&done.id.as_str()), "{ids:?}");
        had.retain(|id, _| ids.contains(&id.as_str()));
        assert_eq!(had.len(), ids.len());
        // Two backups of the same day are nothing special.
        w.now += if day % 7 == 0 { DAY / 2 } else { DAY };
        most = most.max(left.bytes);
    }
    for (id, trees) in &had {
        w.compare(id, trees);
    }
    let found = ok(check(&w.set(), None, &w.work()), "a check");
    assert!(found.damaged.is_empty(), "{:?}", found.damaged);
    println!("{} backups in {} bytes, {most} at the most", had.len(), w.shelf.bytes());
    // Nothing is left that no backup needs.
    let first = had.keys().next().cloned().unwrap_or_default();
    let too_old = |name: &String| name.starts_with("lists/") && !had.keys().any(|id| name.ends_with(id.as_str()));
    let lists: Vec<_> = w.shelf.names().into_iter().filter(too_old).collect();
    assert!(lists.len() <= 1, "the list of a night before a night without a change: {lists:?}, {first}");
}

/// While somebody writes all the time, a backup is exactly what the disks had when the app stood still.
struct Busy<'a> {
    disks: &'a [Disk],
    /// Who has it may write.
    pen: &'a Mutex<()>,
    held: Option<MutexGuard<'a, ()>>,
    seen: Vec<BTreeMap<String, String>>,
    stops: usize,
}

impl App for Busy<'_> {
    fn stand_still(&mut self) -> io::Result<Instant> {
        self.held = Some(self.pen.lock().unwrap_or_else(PoisonError::into_inner));
        self.stops += 1;
        self.seen = self.disks.iter().map(|disk| tree(&disk.path)).collect();
        Ok(Instant::now() + Duration::from_secs(60))
    }

    fn go_on(&mut self) -> io::Result<bool> {
        self.held = None;
        Ok(true)
    }
}

/// It keeps what it knows to itself until it ends.
struct Keeps {
    known: usize,
    root: PathBuf,
}

impl App for Keeps {
    fn ends(&self) -> bool {
        true
    }

    fn stand_still(&mut self) -> io::Result<Instant> {
        self.known += 1;
        fs::write(self.root.join("known"), self.known.to_string())?;
        Ok(Instant::now() + Duration::from_secs(60))
    }

    fn go_on(&mut self) -> io::Result<bool> {
        Ok(true)
    }
}

#[test]
fn an_app_that_ends_for_its_backup_does_so_every_time() {
    let mut w = World::new(&["data"]);
    ok(fs::write(w.disks[0].path.join("world"), Dice(9).bytes(3 * MIB)), "a file");
    let mut app = Keeps { known: 0, root: w.disks[0].path.clone() };
    for night in 1..=3 {
        let done = ok(w.backup_with(None, &mut app), "a backup");
        assert_eq!((done.whole, app.known), (true, night), "nobody else writes to it");
        w.compare(&done.id, &w.trees());
        w.now += DAY;
    }
}

#[test]
fn what_is_stored_is_the_moment_when_the_app_stood_still() {
    let mut w = World::new(&["data"]);
    let mut mess = Mess::new(&w.disks[0].path, 5);
    (0..300).for_each(|_| mess.change());
    let (pen, enough) = (Mutex::new(()), AtomicBool::new(false));
    let disks = w.disks.clone();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !enough.load(SeqCst) {
                let writes = pen.lock().unwrap_or_else(PoisonError::into_inner);
                mess.change();
                drop(writes);
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let _enough = Enough(&enough);
        let mut stops = 0;
        for _ in 0..15 {
            let mut app = Busy { disks: &disks, pen: &pen, held: None, seen: Vec::new(), stops: 0 };
            let done = w.backup_with(None, &mut app);
            let (seen, stopped) = (std::mem::take(&mut app.seen), app.stops);
            drop(app);
            let done = ok(done, "a backup");
            assert!(done.whole);
            stops += stopped;
            // Nothing is written meanwhile.
            let _pen = pen.lock().unwrap_or_else(PoisonError::into_inner);
            if stopped == 1 {
                w.compare(&done.id, &seen);
            }
            w.now += DAY;
        }
        assert!(stops >= 10, "it stood still {stops} times only");
    });
}

/// An app that goes on before everything was seen, or that cannot wait at all.
struct Impatient {
    stops: usize,
    /// It says itself that it could not wait.
    honest: bool,
    root: PathBuf,
}

impl App for Impatient {
    fn stand_still(&mut self) -> io::Result<Instant> {
        self.stops += 1;
        Ok(Instant::now() + if self.honest { Duration::from_secs(60) } else { Duration::ZERO })
    }

    fn go_on(&mut self) -> io::Result<bool> {
        ok(fs::write(self.root.join("written meanwhile"), self.stops.to_string()), "a file");
        Ok(!self.honest)
    }
}

#[test]
fn an_app_that_cannot_wait_has_a_backup_that_says_so() {
    for honest in [true, false] {
        let mut w = World::new(&["data"]);
        let root = w.disks[0].path.clone();
        for n in 0..50 {
            ok(fs::write(root.join(format!("{n}")), Dice(n + 1).bytes(9000)), "a file");
        }
        let whole = w.backup();
        w.now += DAY;
        // Written to in every pass: whoever reads this file writes to it.
        let (enough, path) = (AtomicBool::new(false), root.join("busy"));
        let mut app = Impatient { stops: 0, honest, root: root.clone() };
        let done = std::thread::scope(|scope| {
            scope.spawn(|| {
                for n in 0.. {
                    if enough.load(SeqCst) {
                        return;
                    }
                    ok(fs::write(&path, format!("{n}")), "a file");
                }
            });
            let _enough = Enough(&enough);
            // From here on it is written to.
            while !path.exists() {
                std::thread::yield_now();
            }
            w.backup_with(None, &mut app)
        });
        let done = ok(done, "a backup");
        assert_eq!((done.whole, app.stops), (false, 3));
        let there =
            ok(check(&w.set(), Some(done.id.parse().unwrap_or_else(|()| panic!("no id"))), &w.work()), "a check");
        assert!(there.damaged.is_empty(), "{:?}", there.damaged);
        // Whoever asks for the newest one gets the newest whole one.
        let there = ok(check(&w.set(), None, &w.work()), "a check");
        assert_eq!(there.id, whole.id);
        // It does not push out a whole one, however old that is.
        w.now += 400 * DAY;
        let left = ok(clean::run(&w.set(), Keep { days: 7, weeks: 4 }, w.now as i64), "deleting");
        assert_eq!(left.backups.iter().map(|b| b.id.clone()).collect::<Vec<_>>(), [whole.id]);
        // And the next night, when nobody writes, everything is in order again.
        let next = w.backup();
        assert!(next.whole);
        w.compare(&next.id, &w.trees());
    }
}

/// The writer of these files says whether they fit each other: it writes a number to 256 places of
/// `a`, one after the other, then the same number to `b`, and goes on with the next number.
fn in_step(root: &Path) -> bool {
    let (a, b) = (ok(fs::read(root.join("a")), "a"), ok(fs::read(root.join("b")), "b"));
    let number = |bytes: &[u8]| bytes.first_chunk().map(|bytes| u64::from_le_bytes(*bytes)).unwrap_or_default();
    let places: Vec<u64> = a.chunks(4096).map(number).collect();
    let (first, last, b) = (places[0], places[255], number(&b));
    let in_order = places.is_sorted_by(|a, b| a >= b) && first - last <= 1;
    in_order && (b == last || (first == last && b + 1 == last))
}

/// A process that is stopped, or one that is only said to be.
struct Process {
    child: Child,
    stopped: bool,
}

impl Process {
    fn pid(&self) -> Pid {
        Pid::from_raw(self.child.id() as i32)
    }
}

impl App for Process {
    fn stand_still(&mut self) -> io::Result<Instant> {
        if self.stopped {
            kill(self.pid(), Signal::SIGSTOP)?;
            // Any of its threads may be in the middle of a write.
            for thread in fs::read_dir(format!("/proc/{}/task", self.child.id()))? {
                let stat = thread?.path().join("stat");
                while !fs::read_to_string(&stat)?.contains(") T ") {
                    std::thread::sleep(Duration::from_micros(100));
                }
            }
        }
        Ok(Instant::now() + Duration::from_secs(10))
    }

    fn go_on(&mut self) -> io::Result<bool> {
        kill(self.pid(), Signal::SIGCONT)?;
        Ok(true)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// This test once more in a process of its own, where it does something else.
fn part(test: &str, what: &std::ffi::OsStr) -> Command {
    let mut again = Command::new(ok(std::env::current_exe(), "this test"));
    again.args(["--exact", test, "--nocapture", "--include-ignored"]).env(PART, what).stdin(Stdio::null());
    again
}

#[test]
fn files_that_belong_together_fit_each_other() {
    if let Some(root) = std::env::var_os(PART).map(PathBuf::from) {
        let open = |name| ok(File::options().write(true).open(root.join(name)), name);
        let (a, b) = (open("a"), open("b"));
        for n in 1..=u64::MAX {
            for place in 0..256 {
                ok(a.write_all_at(&n.to_le_bytes(), place * 4096), "a");
            }
            ok(b.write_all_at(&n.to_le_bytes(), 0), "b");
        }
        return;
    }
    for stopped in [true, false] {
        let mut w = World::new(&["data"]);
        let root = w.disks[0].path.clone();
        ok(fs::write(root.join("a"), [0; 1 << 20]), "a");
        ok(fs::write(root.join("b"), [0; 8]), "b");
        let child = part("files_that_belong_together_fit_each_other", root.as_os_str()).stdout(Stdio::null()).spawn();
        let mut app = Process { child: ok(child, "the writer"), stopped };
        let mut fit = 0;
        for _ in 0..25 {
            let done = ok(w.backup_with(None, &mut app), "a backup");
            assert!(done.whole);
            let there = ok(tempfile::tempdir(), "a directory");
            let new = disks(there.path(), &["data"]);
            ok(bring_back(&w.set(), None, &new, &there.path().join("work")), "a restore");
            fit += usize::from(in_step(&new[0].path));
            w.now += DAY;
        }
        println!("{fit} of 25 fit, stopped: {stopped}");
        // Without the stop they do not: this test would notice.
        assert!(if stopped { fit == 25 } else { fit < 25 }, "{fit} of 25, stopped: {stopped}");
    }
}

/// A program that writes to a file through its memory, when it is told to.
struct Mapped {
    child: Child,
    /// It writes once more just before it stands still.
    once_more: bool,
    stops: usize,
}

impl Mapped {
    fn new(path: &Path) -> Self {
        let program = "import mmap, sys\n\
                       file = open(sys.argv[1], 'r+b')\n\
                       memory = mmap.mmap(file.fileno(), 0)\n\
                       for line in sys.stdin:\n    \
                           memory[5000] = (memory[5000] + 1) % 256\n    \
                           print('done', flush=True)\n";
        let mut python = Command::new("python3");
        python.args(["-I", "-c", program]).arg(path).stdin(Stdio::piped()).stdout(Stdio::piped());
        Self { child: ok(python.spawn(), "python3"), once_more: false, stops: 0 }
    }

    fn write(&mut self) {
        let (Some(input), Some(output)) = (&mut self.child.stdin, &mut self.child.stdout) else { panic!("no pipes") };
        ok(input.write_all(b"\n"), "an order");
        let mut answer = [0; 5];
        ok(output.read_exact(&mut answer), "an answer");
        assert_eq!(&answer, b"done\n");
    }
}

impl App for Mapped {
    fn stand_still(&mut self) -> io::Result<Instant> {
        self.stops += 1;
        if self.once_more {
            self.write();
        }
        Ok(Instant::now() + Duration::from_secs(60))
    }

    fn go_on(&mut self) -> io::Result<bool> {
        Ok(true)
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The second write to a page that is in memory gives a file no new times.
#[test]
fn a_write_through_memory_is_seen() {
    let mut w = World::new(&["data"]);
    let root = w.disks[0].path.clone();
    ok(fs::write(root.join("mapped"), [0; 20_000]), "a file");
    let mut app = Mapped::new(&root.join("mapped"));
    for round in 0..12 {
        app.once_more = round % 3 == 0;
        // Something else that changes, so that the app has to stand still.
        ok(fs::write(root.join("other"), round.to_string()), "a file");
        app.write();
        let done = ok(w.backup_with(None, &mut app), "a backup");
        assert!(done.whole);
        w.compare(&done.id, &w.trees());
        // At once, or after the kernel has written it to the disk.
        if round % 2 == 0 {
            nix::unistd::sync();
        }
        app.write();
        w.now += DAY;
        let done = ok(w.backup_with(None, &mut app), "a backup");
        w.compare(&done.id, &w.trees());
        w.now += DAY;
    }
}

/// A file that was written to a moment ago is read again. It has not changed when its times say so
/// too: whoever writes the same content again and again is still writing.
#[test]
fn the_same_content_alone_is_no_sign_that_nobody_writes() {
    let mut w = World::new(&["data"]);
    let path = w.disks[0].path.join("file");
    let content = Dice(3).bytes(30_000);
    ok(fs::write(&path, &content), "a file");
    // More than one step of the clock that files get their times from.
    std::thread::sleep(Duration::from_millis(50));
    let mut app = Nobody::default();
    assert!(ok(w.backup_with(None, &mut app), "a backup").whole);
    assert_eq!(app.stops, 0, "nobody wrote during the backup");

    let (begun, enough) = (AtomicBool::new(false), AtomicBool::new(false));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let file = ok(File::options().write(true).open(&path), "a file");
            while !enough.load(SeqCst) {
                ok(file.write_all_at(&content, 0), "a file");
                begun.store(true, SeqCst);
            }
        });
        let _enough = Enough(&enough);
        // From here on it is written to.
        while !begun.load(SeqCst) {
            std::thread::yield_now();
        }
        for stops in 1..=5 {
            w.now += DAY;
            assert!(ok(w.backup_with(None, &mut app), "a backup").whole);
            assert_eq!(app.stops, stops);
        }
    });
}

/// Every object is written once, and a list has every disk once.
#[test]
fn nothing_is_named_twice() {
    let mut w = World::new(&["data"]);
    fill(&w, 81, 1);
    let (first, before) = (w.backup(), w.trees());
    let stored = w.shelf.stored.load(SeqCst);
    fill(&w, 82, 1);
    // The same time and the same number give the same id.
    w.ids -= 1;
    assert!(w.backup_with(None, &mut Nobody::default()).is_err());
    w.now += DAY;
    let twice = w.disks[0].clone();
    w.disks.push(twice);
    assert!(w.backup_with(None, &mut Nobody::default()).is_err());
    assert_eq!(w.shelf.stored.load(SeqCst), stored, "nothing was stored");
    w.disks.pop();
    w.compare(&first.id, &before);
    let second = w.backup();
    w.compare(&second.id, &w.trees());
}

/// New files with so many MiB, of which about half is sent.
fn fill(w: &World, dice: u64, mib: usize) {
    let mut dice = Dice(dice);
    let root = &w.disks[0].path;
    for n in 0..mib {
        ok(fs::write(root.join(format!("large {n}")), dice.bytes(MIB)), "a file");
        ok(fs::write(root.join(format!("small {n}")), dice.bytes(3000)), "a file");
    }
}

/// Every call to the storage may be the last one that goes well. The next backup goes on from there.
#[test]
fn an_interrupted_backup_goes_on() {
    // One backup before, then enough for some packs.
    let world = || {
        let mut w = World::new(&["data"]);
        ok(fs::write(w.disks[0].path.join("small 1"), "as it was"), "a file");
        let (first, before) = (w.backup(), w.trees());
        fill(&w, 9, 18);
        w.now += DAY;
        w.shelf.stored.store(0, SeqCst);
        (w, first, before)
    };
    let (mut w, ..) = world();
    let calls = w.shelf.calls.load(SeqCst);
    w.backup();
    let (calls, alone) = (w.shelf.calls.load(SeqCst) - calls, w.shelf.stored.load(SeqCst));
    println!("{calls} calls, {alone} bytes");
    assert!(calls > 5 && alone > 8 * MIB as u64);
    for (good, lost) in (0..calls).flat_map(|good| [(good, false), (good, true)]) {
        let (mut w, first, before) = world();
        w.shelf.good_for(good);
        w.shelf.lost = lost;
        let error = w.backup_with(None, &mut Nobody::default()).map(|_| ()).map_err(|e| e.code());
        assert_eq!(error, Err("storage_unreachable"), "{good} calls went well");
        w.shelf.good_for(usize::MAX);
        w.shelf.lost = false;
        w.compare(&first.id, &before);
        w.now += DAY;
        let next = w.backup();
        w.compare(&next.id, &w.trees());
        // Nothing twice but lists, summaries and what was in no pack yet.
        let sent = w.shelf.stored.load(SeqCst);
        assert!(sent < alone + 200 * KIB as u64, "{good} calls, lost: {lost}: {sent} bytes");
        // What the interrupted one has left goes with the next one.
        ok(clean::run(&w.set(), Keep { days: 30, weeks: 0 }, w.now as i64), "deleting");
        let names = w.shelf.names();
        let count = |kind: &str| names.iter().filter(|name| name.starts_with(kind)).count();
        assert!(count("lists/") <= count("backups/") && count("backups/") <= 3, "{names:?}");
        let left = ok(fs::read_dir(w.work()), "the folder for the work").flatten().map(|entry| entry.file_name());
        assert_eq!(left.collect::<Vec<_>>(), ["list"]);
    }
}

/// The same for deleting: what stays is whole, however far it came.
#[test]
fn interrupted_deleting_leaves_whole_backups() {
    for good in 0.. {
        let mut w = World::new(&["data"]);
        let mut had = BTreeMap::new();
        for n in 0..5 {
            fill(&w, 20 + n, 2);
            ok(fs::write(w.disks[0].path.join("day"), n.to_string()), "a file");
            had.insert(w.backup().id, w.trees());
            w.now += 40 * DAY;
        }
        w.shelf.good_for(good);
        let done = clean::run(&w.set(), Keep { days: 100, weeks: 0 }, w.now as i64);
        w.shelf.good_for(usize::MAX);
        for name in w.shelf.names().iter().filter_map(|name| name.strip_prefix("backups/")) {
            w.compare(name, &had[name]);
        }
        let left = ok(clean::run(&w.set(), Keep { days: 100, weeks: 0 }, w.now as i64), "deleting");
        assert_eq!((left.backups.len(), left.bytes), (2, w.shelf.bytes()));
        // Two backups with their lists, and the packs that each of them has for itself.
        let names = w.shelf.names();
        assert_eq!(names.iter().filter(|name| !name.starts_with("packs/")).count(), 4, "{names:?}");
        if done.is_ok() {
            assert!(good > 5, "only {good} calls");
            break;
        }
    }
}

#[test]
fn killed_at_any_moment_it_goes_on() {
    const NOW: &str = "OXARIUM_TEST_NOW";
    if let Some(dir) = std::env::var_os(PART).map(PathBuf::from) {
        let mut w = World::at(&dir, &["data"]);
        w.now = std::env::var(NOW).ok().and_then(|now| now.parse().ok()).unwrap_or(BEGIN);
        w.shelf.pause = Duration::from_millis(30);
        w.backup();
        return;
    }
    let mut w = World::new(&["data"]);
    let mut mess = Mess::new(&w.disks[0].path, 77);
    let (mut dice, mut killed, mut done) = (Dice(78), 0, 0);
    for round in 0..14 {
        fill(&w, 100 + round, 18);
        (0..50).for_each(|_| mess.change());
        let mut part = part("killed_at_any_moment_it_goes_on", w.dir.as_os_str());
        let mut child = ok(part.env(NOW, w.now.to_string()).stdout(Stdio::null()).spawn(), "a backup");
        std::thread::sleep(Duration::from_millis(20 + dice.below(1500) as u64));
        // Nobody is there to clear up.
        let _ = child.kill();
        if ok(child.wait(), "a backup").success() {
            done += 1
        } else {
            killed += 1
        }
        w.now += DAY / 2;
        let done = w.backup();
        w.compare(&done.id, &w.trees());
        w.now += DAY / 2;
        ok(clean::run(&w.set(), Keep { days: 3, weeks: 1 }, w.now as i64), "deleting");
        let found = ok(check(&w.set(), None, &w.work()), "a check");
        assert!(found.damaged.is_empty(), "{:?}", found.damaged);
    }
    println!("{killed} were killed, {done} were done before that");
    assert!(killed > 3, "{killed}");
}

/// One bit of any object: it is found, and by the object's name.
#[test]
fn one_changed_byte_anywhere_is_found() {
    let mut w = World::new(&["data"]);
    let mut mess = Mess::new(&w.disks[0].path, 31);
    (0..60).for_each(|_| mess.change());
    ok(fs::write(w.disks[0].path.join("one"), "a file at least"), "a file");
    w.backup();
    let names = w.shelf.names();
    assert_eq!(names.iter().filter(|name| !name.starts_with("packs/")).count(), 2);
    for name in names {
        let path = w.shelf.path(&name);
        let good = ok(fs::read(&path), "an object");
        // Whoever reads a block of a pack has its salt from the list, and does not look at the header.
        let header: &[usize] = if name.starts_with("packs/") { &[] } else { &[0, 4, 5, 6, 8, 15, 16, 47] };
        let places = [48, 49, 52, 60, good.len() / 3, good.len() / 2, good.len() - 17, good.len() - 1];
        for place in header.iter().copied().chain(places) {
            let mut bad = good.clone();
            bad[place] ^= 0x10;
            ok(fs::write(&path, &bad), "an object");
            found_in(&w, &name, &format!("byte {place}"));
        }
        ok(fs::write(&path, &good[..good.len() - 1]), "an object");
        found_in(&w, &name, "cut off");
        ok(fs::remove_file(&path), "an object");
        if !name.starts_with("backups/") {
            found_in(&w, &name, "gone");
        }
        ok(fs::write(&path, &good), "an object");
        let found = ok(check(&w.set(), None, &w.dir.join("check")), "a check");
        assert!(found.damaged.is_empty(), "{:?}", found.damaged);
    }
}

fn found_in(w: &World, name: &str, what: &str) {
    // Without a list from before.
    let _ = fs::remove_file(w.dir.join("check/list"));
    match check(&w.set(), None, &w.dir.join("check")) {
        Ok(found) => {
            assert!(!found.damaged.is_empty(), "{name}, {what}: nothing was found");
            assert!(found.damaged.iter().all(|(object, _)| object == name), "{name}, {what}: {:?}", found.damaged);
        }
        Err(e) => {
            assert!(["damaged", "wrong_key", "later_format"].contains(&e.code()), "{name}, {what}: {e}");
            assert!(e.to_string().contains(name), "{name}, {what}: {e}");
        }
    }
}

/// The storage has everything, and one of its answers has a changed byte, whichever it is.
#[test]
fn what_came_wrongly_is_asked_for_once_more() {
    let mut w = World::new(&["data"]);
    // Two packs, and more than one request for the first of them.
    fill(&w, 51, 20);
    let done = w.backup();
    let (work, trees) = (w.dir.join("check"), w.trees());
    let mut answers = 0;
    loop {
        // Without a list from before.
        let _ = fs::remove_file(work.join("list"));
        let first = w.shelf.calls.load(SeqCst);
        w.shelf.wrong.store(first + answers, SeqCst);
        let found = ok(check(&w.set(), None, &work), "a check");
        assert_eq!((found.id, found.damaged), (done.id.clone(), vec![]), "answer {answers}");
        if w.shelf.calls.load(SeqCst) <= first + answers {
            break;
        }
        w.shelf.wrong.store(w.shelf.calls.load(SeqCst) + answers, SeqCst);
        w.compare(&done.id, &trees);
        answers += 1;
    }
    assert!(answers > 4, "{answers}");
}

/// Somebody deleted a pack, or a part of it: what lay in it is sent again from the disks.
#[test]
fn a_set_that_has_lost_something_is_whole_again_the_next_night() {
    let mut w = World::new(&["data"]);
    fill(&w, 41, 40);
    let first = w.backup();
    assert!(first.packs.len() >= 2);
    ok(fs::remove_file(w.shelf.path(&first.packs[0].name)), "a pack");
    let cut = ok(File::options().write(true).open(w.shelf.path(&first.packs[1].name)), "a pack");
    ok(cut.set_len(5000), "a pack");
    w.now += DAY;
    let done = w.backup();
    assert!(done.whole && done.new_bytes > first.packs[0].bytes);
    w.compare(&done.id, &w.trees());
    // The list of the newest backup is damaged: an older one tells as much, and what it does not know is read.
    ok(fs::write(w.shelf.path(&done.list.name), b"nothing"), "a list");
    let _ = fs::remove_file(w.work().join("list"));
    w.now += DAY;
    let done = w.backup();
    w.compare(&done.id, &w.trees());
}

/// Old packs of which little is needed go in the end, though nobody goes through them for that.
#[test]
fn storage_does_not_fill_with_what_nobody_needs() {
    let mut w = World::new(&["data"]);
    let root = w.disks[0].path.clone();
    let mut dice = Dice(51);
    for n in 0..200 {
        ok(fs::write(root.join(format!("{n}")), dice.bytes(100 * KIB)), "a file");
    }
    let alone = w.backup().packs.iter().map(|pack| pack.used).sum::<u64>();
    let mut most = 0;
    for _ in 0..40 {
        for _ in 0..12 {
            ok(fs::write(root.join(format!("{}", dice.below(200))), dice.bytes(100 * KIB)), "a file");
        }
        w.now += DAY;
        w.backup();
        most = most.max(ok(clean::run(&w.set(), Keep { days: 2, weeks: 0 }, w.now as i64), "deleting").bytes);
    }
    println!("{alone} bytes are needed for one backup, {most} were stored at the most");
    assert!(most < 3 * alone, "{most} of {alone}");
}

#[test]
fn a_restore_fills_empty_disks_only_and_those_that_were_asked_for() {
    let mut w = World::new(&["data", "uploads"]);
    ok(fs::write(w.disks[0].path.join("a"), "1"), "a file");
    ok(fs::write(w.disks[1].path.join("b"), "2"), "a file");
    let first = w.backup();
    let there = ok(tempfile::tempdir(), "a directory");
    let work = there.path().join("work");
    let new = disks(there.path(), &["uploads", "not in the backup"]);
    let done = ok(bring_back(&w.set(), None, &new, &work), "a restore");
    assert_eq!(done.summary.id, first.id);
    assert_eq!(tree(&new[0].path), tree(&w.disks[1].path));
    assert!(ok(fs::read_dir(&new[1].path), "a disk").next().is_none());

    let code = |set: &Set<'_>, id: Option<Id>, disks: &[Disk]| {
        bring_back(set, id, disks, &work).map(|_| ()).map_err(|e| e.code())
    };
    assert_eq!(code(&w.set(), None, &new), Err("not_empty"));
    assert_eq!(code(&w.set(), Some(id(BEGIN, 999)), &new[1..]), Err("no_backup"));
    let key = Key::new([8; 32]);
    assert_eq!(code(&Set { store: &w.shelf, key: &key }, None, &new[1..]), Err("wrong_key"));
    let nothing = World::new(&[]);
    assert_eq!(code(&nothing.set(), None, &new[1..]), Err("no_backup"));
}

/// After a restore the disks are compared with the backup that they came from: nothing is sent.
#[test]
fn a_backup_after_a_restore_sends_nothing() {
    let mut w = World::new(&["data"]);
    fill(&w, 61, 10);
    let first = w.backup();
    fill(&w, 62, 10);
    w.now += DAY;
    w.backup();
    let new = disks(&w.dir.join("restored"), &["data"]);
    ok(bring_back(&w.set(), first.id.parse().ok(), &new, &w.work()), "a restore");
    w.disks = new;
    w.now += DAY;
    let stored = w.shelf.stored.load(SeqCst);
    let done = ok(w.backup_with(first.id.parse().ok(), &mut Nobody::default()), "a backup");
    let sent = w.shelf.stored.load(SeqCst) - stored;
    assert!(sent < 20 * KIB as u64, "{sent}");
    assert_eq!(done.packs, first.packs);
    w.compare(&done.id, &w.trees());
}

/// How much room a restore needs is known before it begins.
#[test]
fn a_backup_says_what_it_takes_on_a_disk() {
    let mut w = World::new(&["data", "empty"]);
    let (root, mut dice) = (w.disks[0].path.clone(), Dice(72));
    // Most of it is a hole.
    let mut table = ok(File::create(root.join("table")), "a file");
    ok(table.write_all(&dice.bytes(3 * MIB)), "a file");
    ok(table.set_len(1 << 32), "a file");
    ok(fs::create_dir(root.join("notes")), "a directory");
    for n in 0..10 {
        ok(fs::write(root.join(format!("notes/{n}")), dice.bytes(100)), "a file");
    }
    ok(fs::write(root.join("nothing"), b""), "a file");
    let sizes = |done: &Summary| done.trees.iter().map(|tree| (tree.bytes, tree.disk_bytes)).collect::<Vec<_>>();
    let expected = [((1 << 32) + 1000, 3 * MIB as u64 + 11 * 4096), (0, 0)];
    assert_eq!(sizes(&w.backup()), expected);
    // Later ones do not read them again.
    std::thread::sleep(Duration::from_millis(1100));
    for _ in 0..2 {
        assert_eq!(sizes(&w.backup()), expected);
    }
}

#[test]
fn the_reserve_of_the_server_is_left_alone() {
    let mut w = World::new(&["data"]);
    fill(&w, 71, 1);
    let order = backup::Order {
        id: id(BEGIN, 1),
        why: "asked",
        deployment_id: None,
        agent: "0.0.0",
        disks: &w.disks,
        databases: &[],
        based_on: None,
        key: &w.key,
        work: &w.work(),
        reserve: u64::MAX,
        pace: None,
        progress: &Progress::default(),
    };
    let error = backup::run(&order, &w.shelf, &mut Nobody::default()).map(|_| ()).map_err(|e| e.code());
    assert_eq!(error, Err("no_room"));
    w.now += DAY;
    let done = w.backup();
    w.compare(&done.id, &w.trees());

    let new = disks(&w.dir.join("restored"), &["data"]);
    let to = To { disks: &new, databases: &[], server: &mut Takes::default() };
    let back = restore::run(&w.set(), None, to, &w.work(), u64::MAX, &Progress::default());
    assert_eq!(back.map(|_| ()).map_err(|e| e.code()), Err("no_room"));
}

/// An app with databases: what its server gives of each of them, by their names.
#[derive(Default)]
struct Served {
    databases: BTreeMap<String, Vec<u8>>,
    /// As they were when the app stood still for the last time.
    kept: BTreeMap<String, Vec<u8>>,
    /// Gets the number of the stop, and so does each database.
    note: Option<PathBuf>,
    /// What its server says at the end of a dump.
    fails: Option<&'static str>,
    impatient: bool,
    stops: usize,
}

impl Served {
    fn new(databases: &[(&str, Vec<u8>)]) -> Self {
        let databases = databases.iter().map(|(name, content)| ((*name).to_owned(), content.clone())).collect();
        Self { databases, ..Self::default() }
    }

    fn database(&mut self, name: &str) -> &mut Vec<u8> {
        self.databases.entry(name.to_owned()).or_default()
    }
}

impl App for Served {
    fn stand_still(&mut self) -> io::Result<Instant> {
        self.stops += 1;
        if let Some(note) = &self.note {
            fs::write(note, self.stops.to_string())?;
            self.databases.values_mut().for_each(|content| content.extend(format!(" {}", self.stops).bytes()));
        }
        self.kept = self.databases.clone();
        Ok(Instant::now() + if self.impatient { Duration::ZERO } else { Duration::from_secs(60) })
    }

    fn go_on(&mut self) -> io::Result<bool> {
        self.databases.values_mut().for_each(|content| content.extend(b", and on"));
        self.note.as_ref().map_or(Ok(()), |note| fs::write(note, "and on"))?;
        Ok(true)
    }

    fn dump(&mut self, name: &str) -> Result<Stream, Error> {
        let content = self.kept.get(name).cloned().ok_or_else(|| Error::database(name, "it is not there"))?;
        Ok(Stream { about: about(&content), content: Box::new(Drips(io::Cursor::new(content), Dice(3))) })
    }

    fn dumped(&mut self, name: &str) -> Result<(), Error> {
        self.fails.map_or(Ok(()), |why| Err(Error::database(name, why)))
    }
}

fn about(content: &[u8]) -> About {
    let setting = Setting { of: Of::RoleInDatabase, name: "search_path".to_owned(), value: "app, public".to_owned() };
    About {
        server_version: 180_004,
        bytes: 2 * content.len() as u64,
        extensions: vec!["vector".to_owned()],
        settings: vec![setting],
    }
}

/// Gives as much as it has just now, as a pipe does.
struct Drips(io::Cursor<Vec<u8>>, Dice);

impl Read for Drips {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let most = 1 + self.1.below(buffer.len());
        self.0.read(&mut buffer[..most])
    }
}

/// What has arrived of a database: how it was called in the backup, what its dump does not say, and the dump.
type Arrived = Rc<RefCell<BTreeMap<String, (String, Vec<u8>, Vec<u8>)>>>;

/// A server that databases are brought back to.
#[derive(Default)]
struct Takes {
    arrived: Arrived,
    /// It takes no more than so many bytes of a dump, and says this then.
    fails: Option<(usize, &'static str)>,
}

struct Taking {
    arrived: Arrived,
    name: String,
    until: usize,
}

impl io::Write for Taking {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut arrived = self.arrived.borrow_mut();
        let Some((_, _, dump)) = arrived.get_mut(&self.name) else { return Ok(0) };
        let fits = bytes.len().min(self.until - dump.len());
        if fits == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        dump.extend_from_slice(&bytes[..fits]);
        Ok(fits)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Server for Takes {
    fn fill(&mut self, name: &str, was: &str, about: &[u8]) -> Result<Box<dyn io::Write>, Error> {
        let before = self.arrived.borrow_mut().insert(name.to_owned(), (was.to_owned(), about.to_vec(), Vec::new()));
        assert!(before.is_none(), "{name} comes twice");
        let until = self.fails.map_or(usize::MAX, |(until, _)| until);
        Ok(Box::new(Taking { arrived: self.arrived.clone(), name: name.to_owned(), until }))
    }

    fn filled(&mut self, name: &str) -> Result<(), Error> {
        self.fails.map_or(Ok(()), |(_, why)| Err(Error::database(name, why)))
    }
}

fn databases(names: &[&str]) -> Vec<Database> {
    let database = |(n, name): (usize, &&str)| Database { name: (*name).to_owned(), database: format!("a_0000000{n}") };
    names.iter().enumerate().map(database).collect()
}

/// Brings the databases with these names back from a backup.
fn refill(w: &World, id: &str, names: &[&str], server: &mut Takes) -> Result<restore::Restored, Error> {
    let to = To { disks: &[], databases: &databases(names), server };
    restore::run(&w.set(), id.parse().ok(), to, &w.dir.join("refill"), 0, &Progress::default())
}

/// The databases of a backup are what they were.
fn compare_databases(w: &World, id: &str, expected: &BTreeMap<String, Vec<u8>>) {
    let (mut server, names) = (Takes::default(), expected.keys().map(String::as_str).collect::<Vec<_>>());
    ok(refill(w, id, &names, &mut server), "a restore");
    let arrived = server.arrived.borrow();
    assert_eq!(arrived.keys().collect::<Vec<_>>(), expected.keys().collect::<Vec<_>>());
    for (name, (was, text, dump)) in arrived.iter() {
        assert!(dump == &expected[name], "{name} of {id}: {} bytes, not {}", dump.len(), expected[name].len());
        assert_eq!(ok(serde_json::from_slice::<About>(text), "about it"), about(dump));
        assert!(w.databases.iter().any(|of| of.name == *name && of.database == *was), "{name} was {was}");
    }
}

/// Rows come, change and go anywhere in a database, and all that follows them moves.
#[test]
fn of_a_database_only_what_changed_is_sent() {
    let (mut w, mut dice) = (World::new(&[]), Dice(91));
    w.databases = databases(&["log", "db"]);
    let mut app = Served::new(&[("db", dice.bytes(24 * MIB)), ("log", dice.bytes(100))]);
    let mut nights = Vec::new();
    for night in 0..4 {
        let done = ok(w.backup_with(None, &mut app), "a backup");
        assert!(done.whole && done.stood_still_ms == 0 && app.stops == night + 1);
        let trees: Vec<_> = done.trees.iter().map(|t| (t.kind.as_str(), t.name.as_str(), t.files)).collect();
        assert_eq!(trees, [("postgres", "db", 2), ("postgres", "log", 2)]);
        let (length, tree) = (app.kept["db"].len() as u64, &done.trees[0]);
        assert_eq!((&*tree.volume_id, tree.disk_bytes), ("a_00000001", 2 * length));
        assert!((length..length + 500).contains(&tree.bytes), "{} of {length}", tree.bytes);
        println!("night {night}: {} bytes are new", done.new_bytes);
        if night > 0 {
            assert!(done.new_bytes < 600 * KIB as u64, "{} bytes in night {night}", done.new_bytes);
        }
        nights.push((done.id, app.kept.clone()));
        let db = app.database("db");
        db.splice(MIB..MIB, *b"some rows more");
        db[10 * MIB..10 * MIB + 2000].fill(b'x');
        db.drain(20 * MIB..20 * MIB + 1000);
        w.now += DAY;
    }
    for (id, expected) in &nights {
        compare_databases(&w, id, expected);
    }
    let left: Vec<_> = ok(fs::read_dir(w.work()), "the work").flatten().map(|entry| entry.file_name()).collect();
    assert_eq!(left, ["list"]);
}

#[test]
fn disks_and_databases_are_of_one_moment() {
    let mut w = World::new(&["data"]);
    w.databases = databases(&["db", "queue"]);
    let mut app = Served::new(&[("db", Dice(92).bytes(MIB)), ("queue", Vec::new())]);
    fill(&w, 93, 2);
    app.note = Some(w.disks[0].path.join("note"));
    let mut nights = Vec::new();
    for _ in 0..3 {
        let done = ok(w.backup_with(None, &mut app), "a backup");
        assert!(done.whole);
        nights.push((done.id, app.stops, app.kept.clone()));
        w.now += DAY;
    }
    for (night, (id, stops, expected)) in nights.iter().enumerate() {
        let new = disks(&w.dir.join(format!("new-{night}")), &["data"]);
        // Neither is of any use without the other, but each can be asked for alone.
        ok(bring_back(&w.set(), id.parse().ok(), &new, &w.dir.join("check")), "a restore");
        assert_eq!(ok(fs::read_to_string(new[0].path.join("note")), "the note"), stops.to_string());
        assert!(expected["queue"].ends_with(format!(" {stops}").as_bytes()));
        compare_databases(&w, id, expected);
        let (both, mut server) = (disks(&w.dir.join(format!("both-{night}")), &["data"]), Takes::default());
        let to = To { disks: &both, databases: &databases(&["queue", "unknown"]), server: &mut server };
        ok(restore::run(&w.set(), id.parse().ok(), to, &w.dir.join("check"), 0, &Progress::default()), "a restore");
        assert_eq!(tree(&both[0].path), tree(&new[0].path));
        assert_eq!(server.arrived.borrow().keys().collect::<Vec<_>>(), ["queue"]);
    }
}

/// Its disks stay as they were, and it has no database any more: nothing says that it still had one.
#[test]
fn a_backup_does_not_have_the_database_of_the_one_before() {
    let mut w = World::new(&["data"]);
    w.databases = databases(&["db"]);
    fill(&w, 94, 2);
    std::thread::sleep(Duration::from_millis(1100));
    let mut app = Served::new(&[("db", Dice(95).bytes(3 * MIB))]);
    ok(w.backup_with(None, &mut app), "a backup");
    w.databases.clear();
    w.now += DAY;
    let without = w.backup();
    assert_eq!(without.trees.iter().map(|tree| tree.kind.as_str()).collect::<Vec<_>>(), ["disk"]);
    assert!(without.new_bytes < 5000, "{}", without.new_bytes);
    let mut server = Takes::default();
    ok(refill(&w, &without.id, &["db"], &mut server), "a restore");
    assert!(server.arrived.borrow().is_empty());
    // What the pack of both holds of the disk moves once, and then nothing changes any more.
    w.now += DAY;
    let moved = w.backup();
    w.now += DAY;
    assert_eq!(w.backup().list, moved.list, "nothing has changed since then");
}

#[test]
fn a_database_that_does_not_come_ends_the_backup() {
    let mut w = World::new(&["data"]);
    fill(&w, 96, 1);
    w.databases = databases(&["db"]);
    let mut app = Served::new(&[("other", vec![1])]);
    let code = |done: Result<Summary, Error>| done.map(|_| ()).map_err(|e| format!("{}: {e}", e.code()));
    let missing = code(w.backup_with(None, &mut app));
    assert_eq!(missing, Err("database: the database db: it is not there".to_owned()));
    app.database("db").extend(Dice(97).bytes(20 * MIB));
    app.fails = Some("no space left");
    assert_eq!(code(w.backup_with(None, &mut app)), Err("database: the database db: no space left".to_owned()));
    assert!(ok(w.set().inventory(), "a listing").summaries.is_empty());
    app.fails = None;
    let done = ok(w.backup_with(None, &mut app), "a backup");
    app.kept.remove("other");
    compare_databases(&w, &done.id, &app.kept);
    w.compare(&done.id, &w.trees());
}

/// The server knows why it takes no more, and what is written only sees that nobody reads.
#[test]
fn a_server_that_takes_no_more_is_asked_why() {
    let mut w = World::new(&[]);
    w.databases = databases(&["db"]);
    let mut app = Served::new(&[("db", Dice(98).bytes(40 * MIB))]);
    let done = ok(w.backup_with(None, &mut app), "a backup");
    for (until, all) in [(5 * MIB, false), (usize::MAX, true)] {
        let mut server = Takes { fails: Some((until, "it says so")), ..Takes::default() };
        let refused = refill(&w, &done.id, &["db"], &mut server).map(|_| ()).map_err(|e| (e.code(), e.to_string()));
        assert_eq!(refused, Err(("database", "the database db: it says so".to_owned())));
        assert_eq!(server.arrived.borrow()["db"].2.len() == app.kept["db"].len(), all);
    }
}

#[test]
fn one_changed_byte_in_a_database_is_found() {
    let mut w = World::new(&[]);
    w.databases = databases(&["db"]);
    let mut app = Served::new(&[("db", Dice(99).bytes(20 * MIB))]);
    let done = ok(w.backup_with(None, &mut app), "a backup");
    assert!(done.packs.len() > 1);
    for pack in &done.packs {
        let path = w.shelf.path(&pack.name);
        let good = ok(fs::read(&path), "a pack");
        let mut bad = good.clone();
        bad[good.len() / 2] ^= 0x10;
        ok(fs::write(&path, &bad), "a pack");
        found_in(&w, &pack.name, "a byte in the middle");
        let mut server = Takes::default();
        let refused = refill(&w, &done.id, &["db"], &mut server).map(|_| ()).map_err(|e| e.code());
        assert_eq!(refused, Err("damaged"));
        ok(fs::write(&path, &good), "a pack");
    }
    compare_databases(&w, &done.id, &app.kept);
}

/// What only databases of long ago had goes, and a pack with a little that is still needed does not stay
/// for that.
#[test]
fn storage_does_not_fill_with_old_databases() {
    let mut w = World::new(&[]);
    w.databases = databases(&["db"]);
    let mut dice = Dice(100);
    let mut app = Served::new(&[("db", dice.bytes(20 * MIB))]);
    let alone = ok(w.backup_with(None, &mut app), "a backup").packs.iter().map(|pack| pack.used).sum::<u64>();
    let mut most = 0;
    for _ in 0..30 {
        let at = dice.below(18 * MIB);
        let new = dice.bytes(2 * MIB);
        app.database("db")[at..at + 2 * MIB].copy_from_slice(&new);
        w.now += DAY;
        let done = ok(w.backup_with(None, &mut app), "a backup");
        most = most.max(ok(clean::run(&w.set(), Keep { days: 2, weeks: 0 }, w.now as i64), "deleting").bytes);
        compare_databases(&w, &done.id, &app.kept);
    }
    println!("{alone} bytes are needed for one backup, {most} were stored at the most");
    assert!(most < 3 * alone, "{most} of {alone}");
}

#[test]
fn an_app_that_cannot_wait_has_its_databases_of_the_last_time_that_it_stood_still() {
    let mut w = World::new(&["data"]);
    w.databases = databases(&["db"]);
    let mut app = Served::new(&[("db", b"at first".to_vec())]);
    app.note = Some(w.disks[0].path.join("note"));
    app.impatient = true;
    let done = ok(w.backup_with(None, &mut app), "a backup");
    assert_eq!((done.whole, app.stops), (false, 3));
    assert_eq!(app.kept["db"], b"at first 1, and on 2, and on 3");
    compare_databases(&w, &done.id, &app.kept);
}

/// A number of this process's status, in KiB.
fn kib(name: &str) -> u64 {
    let status = ok(fs::read_to_string("/proc/self/status"), "status");
    let line = status.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_default();
    ok(line.trim_start_matches(':').trim().trim_end_matches(" kB").parse(), name)
}

/// One backup in a process of its own, which prints what it was and what the process took.
fn alone(test: &str, dir: &Path) -> String {
    let said = ok(part(test, dir.as_os_str()).stderr(Stdio::inherit()).output(), "a backup in a process of its own");
    let said = String::from_utf8_lossy(&said.stdout).into_owned();
    let line = said.lines().find_map(|line| line.split_once("alone: ")).map(|(_, line)| line.to_owned());
    line.unwrap_or_else(|| panic!("it said nothing: {said}"))
}

/// The other side of [`alone`].
fn alone_there(dir: &Path, app: &mut dyn App) {
    let mut w = World::at(dir, &["data"]);
    w.ids = w.shelf.names().iter().filter(|name| name.starts_with("backups/")).count() as u64;
    w.now += w.ids * DAY;
    let since = Instant::now();
    let done = ok(w.backup_with(None, app), "a backup");
    let took = since.elapsed().as_secs_f64();
    // The memory of the program: the harness and this test are in it too.
    println!("alone: {} {} {} {took:.1}", kib("VmHWM"), done.new_bytes, done.stood_still_ms);
}

fn numbers(line: &str) -> Vec<f64> {
    line.split(' ').map(|number| ok(number.parse(), line)).collect()
}

/// Exit criterion 4 and 5. Some minutes, and a GB of disk.
#[test]
#[ignore = "large"]
fn two_hundred_thousand_files() {
    if let Some(dir) = std::env::var_os(PART).map(PathBuf::from) {
        let busy = dir.join("disks/disk-0/0/0");
        let enough = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !enough.load(SeqCst) {
                    ok(fs::write(&busy, "written to all the time"), "a file");
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
            let _enough = Enough(&enough);
            alone_there(&dir, &mut Nobody::default());
        });
        return;
    }
    let mut w = World::new(&["data"]);
    let root = &w.disks[0].path;
    let mut dice = Dice(200);
    for dir in 0..2000 {
        ok(fs::create_dir(root.join(dir.to_string())), "a directory");
        for file in 0..100 {
            let size = dice.below(3000);
            ok(fs::write(root.join(format!("{dir}/{file}")), dice.bytes(size)), "a file");
        }
    }
    for what in ["the first", "the second", "the third"] {
        let line = alone("two_hundred_thousand_files", &w.dir);
        println!("{what}: KiB of memory, bytes sent, ms of standing still, seconds: {line}");
        let numbers = numbers(&line);
        assert!(numbers[0] < 64.0 * 1024.0, "{what} took {} KiB", numbers[0]);
        if what != "the first" {
            // A list of 200,000 names, and one file.
            assert!(numbers[1] < 20e6, "{what} sent {} bytes", numbers[1]);
        }
    }
    let since = Instant::now();
    let done = ok(check(&w.set(), None, &w.work()), "a check");
    assert!(done.damaged.is_empty() && done.blocks >= 190_000, "{done:?}");
    println!("the check took {:.1} s", since.elapsed().as_secs_f64());
    w.now += 9 * DAY;
    let last = w.backup();
    let new = disks(&w.dir.join("new"), &["data"]);
    let since = Instant::now();
    ok(bring_back(&w.set(), last.id.parse().ok(), &new, &w.work()), "a restore");
    println!("the restore took {:.1} s", since.elapsed().as_secs_f64());
    let differ = differences(&w.trees()[0], &tree(&new[0].path));
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// 200 GB in 25,600 packs, of which only the list, the summary and the names are there: nothing of
/// that is read, since none of it has changed.
#[test]
fn two_hundred_gigabytes_take_no_more_memory() {
    use oxarium_node::disks::list::{self, Is, Out};
    use oxarium_node::disks::object::{self, Kind, SALT, Writer};
    use oxarium_node::disks::summary::{self, Object, Pack};
    if let Some(dir) = std::env::var_os(PART).map(PathBuf::from) {
        return alone_there(&dir, &mut Nobody::default());
    }
    const PACKS: u32 = 25_600;
    const FILES: u32 = 200;
    let w = World::new(&["data"]);
    let root = &w.disks[0].path;
    let old = id(BEGIN - DAY, 1);
    let bytes = object::HEADER as u32 + 8 * (MIB as u32 + 17);
    let name = |n: u32| format!("packs/{old}/{n:06}");
    ok(fs::create_dir_all(w.shelf.path(&name(1)).parent().unwrap_or(root)), "the packs");
    for n in 1..=PACKS {
        ok(ok(File::create(w.shelf.path(&name(n))), "a pack").set_len(bytes.into()), "a pack");
    }
    let size = u64::from(PACKS / FILES) * 8 * MIB as u64;
    for n in 0..FILES {
        ok(ok(File::create(root.join(format!("{n:03}"))), "a file").set_len(size), "a file");
    }
    std::thread::sleep(Duration::from_millis(1100));

    // The list, as a backup from yesterday would have written it.
    let node = |path: &Path, name: &str, kind: list::Kind| {
        let stat = ok(path.symlink_metadata(), name);
        list::Node {
            name: name.into(),
            kind: kind as i32,
            mode: stat.mode() & 0o7777,
            uid: stat.uid(),
            gid: stat.gid(),
            mtime: stat.mtime(),
            mtime_ns: stat.mtime_nsec() as u32,
            size: if kind == list::Kind::File { stat.len() } else { 0 },
            inode: stat.ino(),
            ctime: stat.ctime(),
            ctime_ns: stat.ctime_nsec() as u32,
            ..list::Node::default()
        }
    };
    let listed = format!("lists/{old}");
    let mut out = Out::new(ok(Writer::new(Vec::new(), &w.key, Kind::List, &listed, 256 * KIB), "a list"));
    let mut write = |is| ok(out.write(is), "an entry");
    let top = Some(node(root, "", list::Kind::Directory));
    write(Is::Tree(list::Tree { kind: "disk".into(), name: "data".into(), volume_id: "volume-0".into(), root: top }));
    for file in 0..FILES {
        let first = file * (PACKS / FILES) + 1;
        for number in first..first + PACKS / FILES {
            write(Is::Pack(list::Pack { number, name: name(number), salt: vec![3; SALT] }));
        }
        let block = |n: u32| list::Block {
            skipped: 0,
            pack: first + n / 8,
            place: object::HEADER as u32 + n % 8 * (MIB as u32 + 17),
            sealed: MIB as u32 + 17,
            length: MIB as u32,
            sha256: digest(&SHA256, &n.to_le_bytes()).as_ref().to_vec(),
        };
        let blocks: Vec<_> = (0..8 * PACKS / FILES).map(block).collect();
        let name = format!("{file:03}");
        write(Is::Node(list::Node { blocks, ..node(&root.join(&name), &name, list::Kind::File) }));
    }
    write(Is::Up(list::Up {}));
    write(Is::End(list::End { files: FILES.into(), bytes: size * u64::from(FILES), ..list::End::default() }));
    let (object, length) = ok(out.to.finish(), "a list");
    ok(w.shelf.put(&listed, Body::Bytes(&object)), "a list");
    let pack = |n| Pack { name: name(n), bytes: bytes.into(), used: u64::from(bytes) - object::HEADER as u64 };
    let at = time::OffsetDateTime::now_utc();
    let summary = Summary {
        id: old.to_string(),
        why: "night".into(),
        deployment_id: None,
        agent: "0.0.0".into(),
        started_at: at,
        finished_at: at,
        moment: at,
        whole: true,
        stood_still_ms: 0,
        list: Object { name: listed, bytes: length },
        trees: Vec::new(),
        bytes: 0,
        new_bytes: 0,
        packs: (1..=PACKS).map(pack).collect(),
    };
    let summary = ok(summary.seal(&w.key, old), "a summary");
    ok(w.shelf.put(&summary::name(old), Body::Bytes(&summary)), "a summary");

    // A new file, so that there is a new list.
    ok(fs::write(root.join("new"), "new"), "a file");
    let line = alone("two_hundred_gigabytes_take_no_more_memory", &w.dir);
    println!("KiB of memory, bytes sent, ms of standing still, seconds: {line}");
    let numbers = numbers(&line);
    assert!(numbers[0] < 64.0 * 1024.0 && numbers[1] < 30e6, "{line}");
    let newest = ok(w.set().inventory(), "a listing").summaries.pop_last();
    let newest = ok(w.set().summary(newest.unwrap_or(old)), "a summary");
    assert_eq!((newest.packs.len(), newest.trees[0].files), (PACKS as usize + 1, u64::from(FILES) + 1));
}

/// What the first release has stored comes back in every later one. See `fixtures/app-backup/make.py`.
#[test]
#[ignore = "as root: the files belong to somebody"]
fn stored_backups_come_back() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/app-backup");
    let there = ok(tempfile::tempdir(), "a directory");
    let shelf = Shelf::new(there.path());
    ok(fs::remove_dir(there.path().join("set")), "the storage");
    ok(symlink(fixtures.join("set"), there.path().join("set")), "the storage");
    let key: [u8; 32] = std::array::from_fn(|n| n as u8);
    let set = Set { store: &shelf, key: &Key::new(key) };
    let expected = ok(fs::read_to_string(fixtures.join("expected.tsv")), "what is expected");
    let ids = ok(set.inventory(), "a listing").summaries;
    assert_eq!(ids.len(), 2);
    for id in ids {
        let new = disks(&there.path().join(id.to_string()), &["data", "uploads"]);
        let done = ok(bring_back(&set, Some(id), &new, &there.path().join("work")), "a restore");
        assert_eq!((done.summary.id, done.left_out), (id.to_string(), 0));
        let mut found = BTreeMap::new();
        for disk in &new {
            for (name, what) in tree(&disk.path) {
                found.insert(format!("{}/{name}", disk.name).trim_end_matches('/').to_owned(), what);
            }
        }
        let lines = expected.lines().filter_map(|line| line.strip_prefix(&format!("{id}\t")));
        let mut wanted = BTreeMap::new();
        for line in lines {
            let fields: Vec<_> = line.split('\t').collect();
            let [kind, name, mode, mtime, size, what, attributes] = fields[..] else { panic!("{line}") };
            let (seconds, nanoseconds) = mtime.split_once('.').unwrap_or_default();
            let more = match kind {
                "file" | "same" => format!("\t{size}\t{what}"),
                "symlink" => format!("\t{what}"),
                _ => String::new(),
            };
            let line = format!("{kind}\t{mode}\t1234:5678\t{seconds}.{nanoseconds}\t{attributes}{more}");
            wanted.insert(name.to_owned(), line);
        }
        // An empty disk that the backup does not have stays as it is.
        found.retain(|name, _| name != "uploads" || wanted.contains_key(name));
        let first = |what: &str| what.replace("data/", "");
        for what in wanted.values_mut().chain(found.values_mut()) {
            *what = first(what);
        }
        let differ = differences(&wanted, &found);
        assert!(differ.is_empty(), "{id}: {}", differ.join("\n"));
        let found = ok(check(&set, Some(id), &there.path().join("work")), "a check");
        assert!(found.damaged.is_empty(), "{:?}", found.damaged);
    }
}
