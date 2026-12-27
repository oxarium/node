//! The directories of a disk, name by name in the order of a list. The disks belong to strangers, and
//! the app goes on writing: as in [`crate::storage::tree`], nothing is reached but by open directories.
//!
//! What is asked for before its turn is asked for in the same way ([`super::ahead`]).

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{FileStat, Mode, SFlag, fstat, fstatat};

use super::ahead::{Ahead, Place, Task};
use super::attributes;
use super::list::Attribute;

/// How many directories deep a disk is read. Each level is an open directory.
pub const MAX_DEPTH: usize = 256;
/// How many names of a directory are held. One with more is read again for the next ones.
const NAMES: usize = 64 << 10;
/// How many are held when a directory in it is entered and there are many in all.
const FEW: usize = 256;
/// How many are looked at together: in the order of their inodes, so that a disk that has not read
/// them yet reads its tables of inodes from the beginning to the end, not back and forth.
const TOGETHER: usize = 4096;
/// An open directory without any names counts as so many: there may be only so many of them.
const EMPTY: usize = 64;

/// Reading leaves no trace: not even the time of the last access.
pub const DIRECTORY: OFlag =
    OFlag::O_RDONLY.union(OFlag::O_DIRECTORY).union(OFlag::O_NOFOLLOW).union(OFlag::O_NOATIME).union(OFlag::O_CLOEXEC);
pub const FILE: OFlag =
    OFlag::O_RDONLY.union(OFlag::O_NONBLOCK).union(OFlag::O_NOFOLLOW).union(OFlag::O_NOATIME).union(OFlag::O_CLOEXEC);

/// Opens a name of a directory, to read it. The time of the last access may only be left alone by
/// the owner and by root.
pub fn open(dir: &OwnedFd, name: &CStr, how: OFlag) -> nix::Result<OwnedFd> {
    match openat(dir, name, how, Mode::empty()) {
        Err(Errno::EPERM) => openat(dir, name, how.difference(OFlag::O_NOATIME), Mode::empty()),
        opened => opened,
    }
}

pub fn kind(stat: &FileStat) -> SFlag {
    SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits())
}

/// It is not there any more, or it is something else by now.
pub fn gone(e: Errno) -> bool {
    matches!(e, Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP | Errno::ENXIO)
}

/// A name in a directory, with what was there a moment ago.
pub struct Name {
    pub name: CString,
    pub stat: FileStat,
    /// For a directory. Something of another file system does not belong to the disk.
    pub inside: Option<Arc<Task<Inside>>>,
}

/// `None`: the directory went, or became something else.
type Inside = Option<Directory>;

/// A directory that was opened.
pub struct Directory {
    pub stat: FileStat,
    pub attributes: Vec<Attribute>,
    /// Attributes that are not among them.
    pub left_out: u64,
    pub names: Names,
}

/// The top of a disk, the `number`th one of the look.
pub fn top(ahead: &Ahead, disk: OwnedFd, number: usize) -> io::Result<Directory> {
    let device = fstat(&disk)?.st_dev;
    let (inside, _) = enter(ahead, &disk, c".", device, vec![number as u64])?;
    inside.ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// Opens a directory of this file system, and looks at its first names.
fn enter(ahead: &Ahead, dir: &OwnedFd, name: &CStr, device: u64, place: Place) -> io::Result<(Inside, usize)> {
    let dir = match open(dir, name, DIRECTORY) {
        Ok(dir) => Arc::new(dir),
        Err(e) if gone(e) => return Ok((None, 0)),
        Err(e) => return Err(e.into()),
    };
    let stat = fstat(&dir)?;
    if stat.st_dev != device {
        return Ok((None, 0));
    }
    let (attributes, left_out) = attributes::of(&dir)?;
    let (looked, parts, after, last) = (Vec::new(), Vec::new(), None, None);
    let mut names = Names { dir, device, place, count: 0, looked, last, parts, after };
    names.read(ahead, None)?;
    names.look(ahead)?;
    let held = EMPTY + names.held();
    Ok((Some(Directory { stat, attributes, left_out, names }), held))
}

/// An open directory and how far it was gone through.
pub struct Names {
    pub dir: Arc<OwnedFd>,
    device: u64,
    place: Place,
    /// How many names there were until now, for the places of what is in them.
    count: u64,
    /// Those that were looked at and not given out yet, the last one first.
    looked: Vec<Name>,
    /// The last one that was given out, when that was the last one of a part.
    last: Option<CString>,
    /// The next names, the last ones first.
    parts: Vec<Arc<Task<Vec<Name>>>>,
    /// There may be more names, all of them after this one.
    after: Option<CString>,
}

impl Names {
    /// Reads the next [`NAMES`] after this one.
    fn read(&mut self, ahead: &Ahead, after: Option<CString>) -> io::Result<()> {
        let mut names = Vec::new();
        // The last one of those that are kept, once there were too many.
        let mut last: Option<CString> = None;
        let dir = match open(&self.dir, c".", DIRECTORY) {
            Ok(dir) => Dir::from_fd(dir)?,
            // Gone since it was opened, with everything in it.
            Err(e) if gone(e) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        for entry in dir {
            let entry = match entry {
                Err(e) if gone(e) => break,
                entry => entry?,
            };
            let name = entry.file_name();
            let passed = after.as_deref().is_some_and(|after| name <= after);
            if matches!(name.to_bytes(), b"." | b"..") || passed || last.as_deref().is_some_and(|last| name > last) {
                continue;
            }
            names.push((name.to_owned(), entry.ino()));
            if names.len() == 2 * NAMES {
                last = Some(names.select_nth_unstable(NAMES - 1).1.0.clone());
                names.truncate(NAMES);
            }
        }
        names.sort_unstable();
        if names.len() > NAMES {
            names.truncate(NAMES);
            last = names.last().map(|(name, _)| name.clone());
        }
        let (mut names, mut parts) = (names.into_iter(), Vec::new());
        loop {
            let part: Vec<_> = names.by_ref().take(TOGETHER).collect();
            if part.is_empty() {
                break;
            }
            let of = Part { dir: self.dir.clone(), device: self.device, place: self.place.clone(), first: self.count };
            self.count += part.len() as u64;
            parts.push((of.first, Task::new(move |ahead| of.look(ahead, part))));
        }
        // The first one is looked at right now.
        ahead.offer(parts.iter().skip(1).map(|(first, task)| (inside(&self.place, *first), task)));
        self.parts = parts.into_iter().rev().map(|(_, task)| task).collect();
        self.after = last;
        Ok(())
    }

    /// Asks for what is at the next names. `false`: there are none.
    fn look(&mut self, ahead: &Ahead) -> io::Result<bool> {
        if self.parts.is_empty()
            && let Some(after) = self.after.take()
        {
            self.read(ahead, Some(after))?;
        }
        let Some(part) = self.parts.pop() else { return Ok(false) };
        self.looked = ahead.take(&part)?;
        Ok(true)
    }

    pub fn next(&mut self, ahead: &Ahead) -> io::Result<Option<Name>> {
        loop {
            if let Some(next) = self.looked.pop() {
                if self.looked.is_empty() && !self.parts.is_empty() {
                    self.last = Some(next.name.clone());
                }
                return Ok(Some(next));
            }
            if !self.look(ahead)? {
                return Ok(None);
            }
        }
    }

    fn held(&self) -> usize {
        self.looked.len() + self.parts.len() * TOGETHER
    }

    /// Forgets all but the next few names. The others are read again when it is their turn.
    fn forget(&mut self) {
        let many = self.looked.len().saturating_sub(FEW);
        if many > 0 || !self.parts.is_empty() {
            self.looked.drain(..many);
            self.parts.clear();
            self.after = self.looked.first().map(|next| next.name.clone()).or_else(|| self.last.clone());
        }
    }
}

/// Where something in a directory stands.
fn inside(place: &Place, number: u64) -> Place {
    let mut inside = Place::with_capacity(place.len() + 1);
    inside.extend(place);
    inside.push(number);
    inside
}

/// Some names of a directory.
struct Part {
    dir: Arc<OwnedFd>,
    device: u64,
    place: Place,
    /// The number of the first one.
    first: u64,
}

impl Part {
    /// Asks for what is at these names, which come with their inodes. The last one comes first.
    fn look(&self, ahead: &Ahead, names: Vec<(CString, u64)>) -> io::Result<(Vec<Name>, usize)> {
        let mut order: Vec<usize> = (0..names.len()).collect();
        order.sort_unstable_by_key(|at| names[*at].1);
        let mut stats: Vec<Option<FileStat>> = vec![None; names.len()];
        for (n, at) in order.into_iter().enumerate() {
            if n % FEW == 0 {
                ahead.in_time()?;
            }
            stats[at] = match fstatat(&self.dir, names[at].0.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(stat) => Some(stat),
                // Gone since its name was read.
                Err(Errno::ENOENT) => None,
                Err(e) => return Err(e.into()),
            };
        }
        let there = names.into_iter().zip(stats).filter_map(|((name, _), stat)| Some((name, stat?)));
        let name = |(number, (name, stat)): (u64, (CString, FileStat))| {
            let inside = (kind(&stat) == SFlag::S_IFDIR && stat.st_dev == self.device).then(|| {
                let (dir, name, place) = (self.dir.clone(), name.clone(), inside(&self.place, number));
                let device = self.device;
                Task::new(move |ahead| enter(ahead, &dir, &name, device, place))
            });
            Name { name, stat, inside }
        };
        let mut found: Vec<Name> = (self.first..).zip(there).map(name).collect();
        let directories = (self.first..).zip(&found);
        ahead.offer(directories.filter_map(|(number, of)| Some((inside(&self.place, number), of.inside.as_ref()?))));
        found.reverse();
        let count = found.len();
        Ok((found, count))
    }
}

/// Before one more directory is opened inside of these: together they do not hold more names than two
/// large directories have.
pub fn make_room(open: &mut [Names]) {
    if open.iter().map(Names::held).sum::<usize>() > 2 * NAMES {
        open.iter_mut().for_each(Names::forget);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::super::ahead;
    use super::*;

    fn directory(names: usize) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..names {
            fs::write(dir.path().join(format!("{:x}", n * 7919 % names)), "").unwrap();
        }
        dir
    }

    fn opened(ahead: &Ahead, dir: &Path) -> Names {
        top(ahead, fs::File::open(dir).unwrap().into(), 0).unwrap().names
    }

    fn all(ahead: &Ahead, names: &mut Names) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| names.next(ahead).unwrap()).map(|next| next.name.into_bytes()).collect()
    }

    /// Alone, and with three who help.
    fn each_way(what: impl Fn(&Ahead)) {
        [0, 3].into_iter().for_each(|helpers| ahead::with(helpers, None, &what));
    }

    #[test]
    fn names_come_in_the_order_of_their_bytes_also_when_some_are_forgotten() {
        let dir = directory(10_007);
        let mut expected: Vec<_> = (0..10_007).map(|n| format!("{n:x}").into_bytes()).collect();
        expected.sort();
        each_way(|ahead| {
            assert_eq!(all(ahead, &mut opened(ahead, dir.path())), expected);
            // Also at the last name of a part.
            for forgets in [500, TOGETHER, 2 * TOGETHER] {
                let (mut names, mut found) = (opened(ahead, dir.path()), Vec::new());
                while let Some(next) = names.next(ahead).unwrap() {
                    found.push(next.name.into_bytes());
                    if found.len() % 1000 == 500 || found.len() == forgets {
                        names.forget();
                        assert!(names.held() <= FEW);
                    }
                }
                assert_eq!(found, expected);
            }
        });
    }

    /// More names than are held at a time.
    #[test]
    fn a_very_large_directory_is_read_in_several_goes() {
        let count = 2 * NAMES + 5000;
        let dir = directory(count);
        each_way(|ahead| {
            let mut names = opened(ahead, dir.path());
            assert!(names.held() <= NAMES);
            let found = all(ahead, &mut names);
            assert_eq!(found.len(), count);
            assert!(found.is_sorted_by(|a, b| a < b));
        });
    }

    #[test]
    fn what_goes_meanwhile_is_not_there() {
        let count = TOGETHER + 3;
        let dir = directory(count);
        fs::create_dir(dir.path().join("zz")).unwrap();
        ahead::with(0, None, |ahead| {
            let mut names = opened(ahead, dir.path());
            // One of the names that nobody has looked at yet.
            fs::remove_file(dir.path().join("fff")).unwrap();
            let mut found = Vec::new();
            while let Some(next) = names.next(ahead).unwrap() {
                if let Some(inside) = &next.inside {
                    assert_eq!(next.name.as_c_str(), c"zz");
                    fs::remove_dir(dir.path().join("zz")).unwrap();
                    assert!(ahead.take(inside).unwrap().is_none());
                }
                found.push(next.name.into_bytes());
            }
            assert_eq!(found.len(), count);
            assert!(!found.contains(&b"fff".to_vec()));
        });
    }

    /// Everything in a tree, in the order of a list.
    fn walk(ahead: &Ahead, dir: &Path) -> Vec<Vec<u8>> {
        let (mut open, mut path, mut found) = (vec![opened(ahead, dir)], Vec::new(), Vec::new());
        while let Some(names) = open.last_mut() {
            let Some(next) = names.next(ahead).unwrap() else {
                open.pop();
                path.pop();
                continue;
            };
            path.push(next.name.into_bytes());
            found.push(path.join(&b'/'));
            match next.inside {
                Some(inside) => {
                    make_room(&mut open);
                    open.push(ahead.take(&inside).unwrap().unwrap().names);
                }
                None => drop(path.pop()),
            }
        }
        found
    }

    #[test]
    fn a_tree_is_the_same_with_help() {
        let dir = tempfile::tempdir().unwrap();
        // Many small ones, some in each other, empty ones, and one with many names.
        for n in 0..3000 {
            let path = dir.path().join(format!("{}/{}", n % 40, n % 7)).join(["", "in/it", "in/it/too"][n % 3]);
            fs::create_dir_all(&path).unwrap();
            if n % 5 > 0 {
                fs::write(path.join(format!("file-{n}")), "").unwrap();
            }
        }
        (0..2 * TOGETHER).for_each(|n| fs::write(dir.path().join(format!("7/{n}-of-many")), "").unwrap());
        let alone = ahead::with(0, None, |ahead| walk(ahead, dir.path()));
        assert!(alone.len() > 2 * TOGETHER + 2400);
        let depth = |path: &Vec<u8>| path.iter().filter(|b| **b == b'/').count();
        assert_eq!(alone.iter().map(depth).max(), Some(5));
        let names = |path: &Vec<u8>| -> Vec<Vec<u8>> { path.split(|b| *b == b'/').map(<[u8]>::to_vec).collect() };
        assert!(alone.iter().map(names).is_sorted_by(|a, b| a < b));
        for _ in 0..20 {
            assert!(ahead::with(3, None, |ahead| walk(ahead, dir.path())) == alone);
        }
    }
}
