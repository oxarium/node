//! A directory of a disk, name by name in the order of a list. The disks belong to strangers, and the
//! app goes on writing: as in [`crate::storage::tree`], nothing is reached but by open directories.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{FileStat, Mode, SFlag, fstatat};

/// How many directories deep a disk is read. Each level is an open directory.
pub const MAX_DEPTH: usize = 256;
/// How many names of a directory are held. One with more is read again for the next ones.
const NAMES: usize = 64 << 10;
/// How many are held when a directory in it is entered and there are many in all.
const FEW: usize = 256;
/// How many are looked at together: in the order of their inodes, so that a disk that has not read
/// them yet reads its tables of inodes from the beginning to the end, not back and forth.
const TOGETHER: usize = 4096;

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

/// An open directory and how far it was gone through.
pub struct Names {
    pub dir: OwnedFd,
    /// The next names and their inodes, the last one first.
    names: Vec<(CString, u64)>,
    /// There may be more names, all of them after this one.
    after: Option<CString>,
    /// Those that were looked at and not given out yet, the last one first.
    looked: Vec<(CString, FileStat)>,
    /// How long the kernel took for them so far.
    pub took: Duration,
}

impl Names {
    pub fn of(dir: OwnedFd) -> io::Result<Self> {
        let mut names = Self { dir, names: Vec::new(), after: None, looked: Vec::new(), took: Duration::ZERO };
        names.read(None)?;
        Ok(names)
    }

    /// Reads the next [`NAMES`] after this one.
    fn read(&mut self, after: Option<CString>) -> io::Result<()> {
        let since = Instant::now();
        let mut names = Vec::new();
        // The last one of those that are kept, once there were too many.
        let mut last: Option<CString> = None;
        for entry in Dir::from_fd(open(&self.dir, c".", DIRECTORY)?)? {
            let entry = entry?;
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
        names.reverse();
        (self.names, self.after) = (names, last);
        self.took += since.elapsed();
        Ok(())
    }

    /// Asks for the times of the next names.
    fn look(&mut self) -> io::Result<()> {
        let since = Instant::now();
        let some = self.names.split_off(self.names.len().saturating_sub(TOGETHER));
        let mut order: Vec<usize> = (0..some.len()).collect();
        order.sort_unstable_by_key(|at| some[*at].1);
        let mut stats: Vec<Option<FileStat>> = vec![None; some.len()];
        for at in order {
            stats[at] = match fstatat(&self.dir, some[at].0.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(stat) => Some(stat),
                // Gone since its name was read.
                Err(Errno::ENOENT) => None,
                Err(e) => return Err(e.into()),
            };
        }
        self.looked = some.into_iter().zip(stats).filter_map(|((name, _), stat)| Some((name, stat?))).collect();
        self.took += since.elapsed();
        Ok(())
    }

    /// The next name, with what was there a moment ago.
    pub fn next(&mut self) -> io::Result<Option<(CString, FileStat)>> {
        loop {
            if let Some(found) = self.looked.pop() {
                return Ok(Some(found));
            }
            if self.names.is_empty() {
                match self.after.take() {
                    None => return Ok(None),
                    after => self.read(after)?,
                }
            }
            self.look()?;
        }
    }

    fn held(&self) -> usize {
        self.names.len() + self.looked.len()
    }

    /// Forgets all but the next few names. The others are read again when it is their turn.
    fn forget(&mut self) {
        let many = self.looked.len().saturating_sub(FEW);
        self.names.extend(self.looked.drain(..many).map(|(name, stat)| (name, stat.st_ino)));
        let many = self.names.len().saturating_sub(FEW);
        if many > 0 {
            self.names.drain(..many);
            self.after = self.names.first().map(|(name, _)| name.clone());
        }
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
    use std::os::fd::OwnedFd;

    use super::*;

    fn directory(names: usize) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..names {
            fs::write(dir.path().join(format!("{:x}", n * 7919 % names)), "").unwrap();
        }
        dir
    }

    fn all(names: &mut Names) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| names.next().unwrap()).map(|(name, _)| name.into_bytes()).collect()
    }

    #[test]
    fn names_come_in_the_order_of_their_bytes_also_when_some_are_forgotten() {
        let dir = directory(10_007);
        let mut expected: Vec<_> = (0..10_007).map(|n| format!("{n:x}").into_bytes()).collect();
        expected.sort();
        let open = || Names::of(OwnedFd::from(fs::File::open(dir.path()).unwrap())).unwrap();
        assert_eq!(all(&mut open()), expected);
        let mut names = open();
        let mut found = Vec::new();
        while let Some((name, _)) = names.next().unwrap() {
            found.push(name.into_bytes());
            if found.len() % 1000 == 500 {
                names.forget();
                assert!(names.held() <= 2 * FEW);
            }
        }
        assert_eq!(found, expected);
    }

    /// More names than are held at a time.
    #[test]
    fn a_very_large_directory_is_read_in_several_goes() {
        let count = 2 * NAMES + 5000;
        let dir = directory(count);
        let mut names = Names::of(OwnedFd::from(fs::File::open(dir.path()).unwrap())).unwrap();
        assert!(names.held() <= NAMES);
        let found = all(&mut names);
        assert_eq!(found.len(), count);
        assert!(found.is_sorted_by(|a, b| a < b));
    }

    #[test]
    fn a_name_that_goes_meanwhile_is_not_there() {
        let dir = directory(3);
        let mut names = Names::of(OwnedFd::from(fs::File::open(dir.path()).unwrap())).unwrap();
        fs::remove_file(dir.path().join("1")).unwrap();
        assert_eq!(all(&mut names), [b"0", b"2"]);
    }
}
