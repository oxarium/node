//! Trees of files that strangers wrote: volumes and build workspaces, which containers fill, and
//! the images. The agent is root, so it goes through them by open directories only: no name is
//! followed when it is a symlink, and nothing outside the tree is reached, also when a container
//! moves things about meanwhile. And what is held of a tree does not grow with it: a few open
//! directories, never a list of its names.
//!
//! `openat2` would do a part of this in the kernel, but `RestrictSUIDSGID=` in the agent's unit
//! turns it off as a whole.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use nix::dir::{Dir, OwningIter};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, open, openat, readlinkat, renameat};
use nix::sys::stat::{FileStat, Mode, SFlag, fchmod, fstat, fstatat, futimens, mkdirat};
use nix::sys::time::TimeSpec;
use nix::unistd::{Gid, Uid, UnlinkatFlags, fchown, fchownat, symlinkat, unlinkat};

use crate::cgroup;

/// How many directories deep a tree is measured and copied. Each level is two open directories.
const MAX_DEPTH: usize = 256;
/// So many names a walk has in memory at a time: some 20 MiB.
const NAMES_AT_A_TIME: u64 = 16 << 10;
/// As many symlinks as the kernel follows for one path.
const MAX_LINKS: usize = 40;
const DIRECTORY: OFlag = OFlag::O_RDONLY.union(OFlag::O_DIRECTORY).union(OFlag::O_NOFOLLOW).union(OFlag::O_CLOEXEC);
/// `O_NONBLOCK`: opening a pipe would wait for somebody to write into it.
const FILE: OFlag = OFlag::O_RDONLY.union(OFlag::O_NONBLOCK).union(OFlag::O_NOFOLLOW).union(OFlag::O_CLOEXEC);

fn too_deep() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("directories are nested deeper than {MAX_DEPTH}"))
}

/// Opens a directory whose last component is no symlink.
pub fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    Ok(open(path, DIRECTORY, Mode::empty())?)
}

/// Opens a directory in another one.
pub fn open_child(parent: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
    Ok(openat(parent, name, DIRECTORY, Mode::empty())?)
}

fn kind(stat: &FileStat) -> SFlag {
    SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits())
}

/// The names in a directory, one after the other.
pub struct Names(OwningIter);

impl Names {
    pub fn of(dir: &OwnedFd) -> io::Result<Self> {
        // Opened again, not duplicated: a duplicate would go on where another reading stopped.
        Ok(Self(Dir::from_fd(open_child(dir, c".")?)?.into_iter()))
    }
}

impl Iterator for Names {
    type Item = io::Result<CString>;

    fn next(&mut self) -> Option<Self::Item> {
        let itself = |name: &CStr| matches!(name.to_bytes(), b"." | b"..");
        let entry = self.0.find(|entry| !entry.as_ref().is_ok_and(|entry| itself(entry.file_name())))?;
        Some(entry.map(|entry| entry.file_name().to_owned()).map_err(Into::into))
    }
}

pub fn is_empty(dir: &OwnedFd) -> io::Result<bool> {
    Ok(Names::of(dir)?.next().transpose()?.is_none())
}

/// A directory on the way down, and how far its names were read.
struct Level {
    dir: OwnedFd,
    names: Names,
}

impl Level {
    fn new(dir: OwnedFd) -> io::Result<Self> {
        Ok(Self { names: Names::of(&dir)?, dir })
    }
}

/// Shows `visit` everything below `root`, without crossing into another file system. `false` when
/// it is nested too deep to be seen as a whole.
fn walk(root: &OwnedFd, mut visit: impl FnMut(&FileStat)) -> io::Result<bool> {
    let device = fstat(root)?.st_dev;
    let mut whole = true;
    let mut levels = vec![Level::new(open_child(root, c".")?)?];
    for seen in 1.. {
        // Nobody asks for these files again before the next walk, and some apps have a million.
        if seen % NAMES_AT_A_TIME == 0 {
            cgroup::forget_own_names();
        }
        let depth = levels.len();
        let Some(level) = levels.last_mut() else { break };
        // Containers write while it is read: what is gone in between is not there.
        let Some(Ok(name)) = level.names.next() else {
            levels.pop();
            continue;
        };
        let Ok(stat) = fstatat(&level.dir, name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) else { continue };
        visit(&stat);
        if kind(&stat) != SFlag::S_IFDIR || stat.st_dev != device {
            continue;
        }
        if depth == MAX_DEPTH {
            whole = false;
        } else if let Ok(next) = open_child(&level.dir, &name).and_then(Level::new) {
            levels.push(next);
        }
    }
    cgroup::forget_own_names();
    Ok(whole)
}

/// What a tree takes on the disk, and how many names had to be looked at for that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub bytes: u64,
    pub names: u64,
}

/// What a tree takes on the disk, down to [`MAX_DEPTH`]. A file with several names counts once.
pub fn usage(path: &Path) -> io::Result<Usage> {
    let on_disk = |stat: &FileStat| {
        let names = if kind(stat) == SFlag::S_IFREG { stat.st_nlink.max(1) } else { 1 };
        u64::try_from(stat.st_blocks).unwrap_or(0).saturating_mul(512) / names
    };
    let root = open_dir(path)?;
    let mut all = Usage { bytes: on_disk(&fstat(&root)?), names: 0 };
    walk(&root, |stat| {
        all.bytes = all.bytes.saturating_add(on_disk(stat));
        all.names += 1;
    })?;
    Ok(all)
}

/// What a copy of the tree will take: the files' lengths, and a block for every name.
pub fn size(root: &OwnedFd) -> io::Result<u64> {
    const BLOCK: u64 = 4096;
    let mut bytes = 0u64;
    let whole = walk(root, |stat| {
        let length = if kind(stat) == SFlag::S_IFREG { u64::try_from(stat.st_size).unwrap_or(0) } else { 0 };
        bytes = bytes.saturating_add(length).saturating_add(BLOCK);
    })?;
    if whole { Ok(bytes) } else { Err(too_deep()) }
}

/// Gives `to` the owner and the mode that `stat` tells. Without the set-user-ID and set-group-ID
/// bits: the agent's unit does not let it set them (`RestrictSUIDSGID=`), and in a volume they mean
/// nothing (`nosuid`).
pub fn own(to: impl AsFd, stat: &FileStat) -> io::Result<()> {
    fchown(&to, Some(Uid::from_raw(stat.st_uid)), Some(Gid::from_raw(stat.st_gid)))?;
    fchmod(&to, Mode::from_bits_truncate(stat.st_mode & 0o1777))?;
    Ok(())
}

fn keep_time(to: impl AsFd, stat: &FileStat) -> io::Result<()> {
    let modified = TimeSpec::new(stat.st_mtime, stat.st_mtime_nsec);
    Ok(futimens(to, &modified, &modified)?)
}

/// Copies everything in `from` into the empty directory `to`, which gets the owner, mode and time
/// of `from`. A symlink is copied as one, a hard link as a file of its own; devices, sockets and
/// pipes stay behind.
pub fn copy(from: &OwnedFd, to: &OwnedFd) -> io::Result<()> {
    let mut levels = vec![(Level::new(open_child(from, c".")?)?, open_child(to, c".")?)];
    loop {
        let depth = levels.len();
        let Some((from, to)) = levels.last_mut() else { return Ok(()) };
        let Some(name) = from.names.next().transpose()? else {
            // Last, because every file put into it changes its time.
            let stat = fstat(&from.dir)?;
            own(&*to, &stat)?;
            keep_time(&*to, &stat)?;
            levels.pop();
            continue;
        };
        let name = name.as_c_str();
        let stat = fstatat(&from.dir, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
        match kind(&stat) {
            SFlag::S_IFDIR if depth == MAX_DEPTH => return Err(too_deep()),
            SFlag::S_IFDIR => {
                mkdirat(&*to, name, Mode::S_IRWXU)?;
                let next = (Level::new(open_child(&from.dir, name)?)?, open_child(to, name)?);
                levels.push(next);
            }
            SFlag::S_IFREG => copy_file(&from.dir, to, name)?,
            SFlag::S_IFLNK => {
                symlinkat(readlinkat(&from.dir, name)?.as_os_str(), &*to, name)?;
                let (uid, gid) = (Uid::from_raw(stat.st_uid), Gid::from_raw(stat.st_gid));
                fchownat(&*to, name, Some(uid), Some(gid), AtFlags::AT_SYMLINK_NOFOLLOW)?;
            }
            _ => {}
        }
    }
}

fn copy_file(from: &OwnedFd, to: &OwnedFd, name: &CStr) -> io::Result<()> {
    let mut source = File::from(openat(from, name, FILE, Mode::empty())?);
    let stat = fstat(&source)?;
    if kind(&stat) != SFlag::S_IFREG {
        return Ok(());
    }
    let write = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut target = File::from(openat(to, name, write, Mode::S_IRUSR | Mode::S_IWUSR)?);
    // In the kernel where it can (`copy_file_range`), otherwise by a small buffer.
    io::copy(&mut source, &mut target)?;
    own(&target, &stat)?;
    keep_time(&target, &stat)
}

/// The components of a path, the last one first.
fn components(path: &OsStr) -> Vec<OsString> {
    path.as_bytes()
        .rsplit(|b| *b == b'/')
        .filter(|c| !matches!(*c, b"" | b"."))
        .map(|c| OsString::from_vec(c.to_vec()))
        .collect()
}

/// Where a path leads to.
enum Place {
    Directory(OwnedFd),
    /// Something else, by its name in the directory it lies in.
    Other(OwnedFd, OsString),
}

/// Opens the directory that `path` leads to for a process whose root directory is `root`: symlinks
/// are followed, and none leads out of the tree. For a tree that nobody changes meanwhile, as an
/// image's. `None`: there is nothing.
pub fn open_in(root: OwnedFd, path: &Path) -> io::Result<Option<OwnedFd>> {
    match find(root, path)? {
        None => Ok(None),
        Some(Place::Directory(dir)) => Ok(Some(dir)),
        Some(Place::Other(..)) => Err(Errno::ENOTDIR.into()),
    }
}

/// [`open_in`] for a file, to read it. `None`: there is none, or something else.
pub fn open_file_in(root: OwnedFd, path: &Path) -> io::Result<Option<File>> {
    let Some(Place::Other(dir, name)) = find(root, path)? else { return Ok(None) };
    let file = File::from(openat(&dir, name.as_os_str(), FILE, Mode::empty())?);
    Ok(file.metadata()?.is_file().then_some(file))
}

fn find(root: OwnedFd, path: &Path) -> io::Result<Option<Place>> {
    let mut left = components(path.as_os_str());
    let mut here = vec![root];
    let mut links = 0;
    while let (Some(name), Some(dir)) = (left.pop(), here.last()) {
        if name == ".." {
            if here.len() > 1 {
                here.pop();
            }
            continue;
        }
        let stat = match fstatat(dir, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::ENOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        match kind(&stat) {
            SFlag::S_IFLNK if links == MAX_LINKS => return Err(Errno::ELOOP.into()),
            SFlag::S_IFLNK => {
                links += 1;
                let target = readlinkat(dir, name.as_os_str())?;
                if target.as_bytes().starts_with(b"/") {
                    here.truncate(1);
                }
                left.extend(components(&target));
            }
            SFlag::S_IFDIR if here.len() == MAX_DEPTH => return Err(too_deep()),
            SFlag::S_IFDIR => {
                let next = openat(dir, name.as_os_str(), DIRECTORY, Mode::empty())?;
                here.push(next);
            }
            _ if left.is_empty() => return Ok(here.pop().map(|dir| Place::Other(dir, name))),
            _ => return Err(Errno::ENOTDIR.into()),
        }
    }
    Ok(here.pop().map(Place::Directory))
}

/// Deletes a file or an empty directory. `false`: a directory that holds something.
fn unlink(dir: &OwnedFd, name: &CStr) -> io::Result<bool> {
    match unlinkat(dir, name, UnlinkatFlags::NoRemoveDir) {
        Err(Errno::EISDIR) => {}
        Ok(()) | Err(Errno::ENOENT) => return Ok(true),
        Err(e) => return Err(e.into()),
    }
    match unlinkat(dir, name, UnlinkatFlags::RemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => Ok(true),
        Err(Errno::ENOTEMPTY | Errno::EEXIST) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Deletes a tree, however deep it is: a directory in it is not gone down into, what it holds is
/// moved up to the top of the tree and deleted there. For a tree that nobody uses any more.
/// Idempotent.
pub fn remove(parent: &OwnedFd, name: &CStr) -> io::Result<()> {
    if unlink(parent, name)? {
        return Ok(());
    }
    let top = open_child(parent, name)?;
    let mut moved = 0;
    loop {
        let mut found = false;
        for name in Names::of(&top)? {
            let name = name?;
            found = true;
            if unlink(&top, &name)? {
                continue;
            }
            let inside = open_child(&top, &name)?;
            for deeper in Names::of(&inside)? {
                let deeper = deeper?;
                if !unlink(&inside, &deeper)? {
                    move_up(&inside, &deeper, &top, &mut moved)?;
                }
            }
            // One that is still not empty (names may be missed while others are deleted) is the
            // next round's.
            unlink(&top, &name)?;
        }
        if !found {
            break;
        }
    }
    unlink(parent, name).map(drop)
}

/// Moves a directory to the top of the tree, under a number that nothing has there.
fn move_up(from: &OwnedFd, name: &CStr, top: &OwnedFd, moved: &mut u64) -> io::Result<()> {
    loop {
        *moved += 1;
        match renameat(from, name, top, format!("{moved}").as_str()) {
            Err(Errno::ENOTEMPTY | Errno::EEXIST | Errno::ENOTDIR) => {}
            result => return Ok(result?),
        }
    }
}

/// [`remove`] by path. Only the last component must not be a symlink: the operator may have put
/// the directory above elsewhere.
pub fn remove_path(path: &Path) -> io::Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    match open(parent, OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC, Mode::empty()) {
        Ok(parent) => remove(&parent, &CString::new(name.as_bytes())?),
        Err(Errno::ENOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn temp() -> tempfile::TempDir {
        ok(tempfile::tempdir())
    }

    fn mode(path: &Path) -> u32 {
        ok(fs::symlink_metadata(path)).permissions().mode() & 0o7777
    }

    /// `levels` directories in each other, made from the inside out: no path to the innermost one
    /// could be named.
    fn nest(top: &Path, levels: usize) {
        ok(fs::create_dir(top));
        ok(fs::write(top.join("file"), "innermost"));
        for i in 0..levels {
            let outer = top.with_file_name(format!("outer-{i}"));
            ok(fs::create_dir(&outer));
            ok(fs::rename(top, outer.join("d")));
            ok(fs::write(outer.join("file"), "beside"));
            ok(fs::rename(&outer, top));
        }
    }

    #[test]
    fn a_tree_is_deleted_however_deep_it_is() {
        let tmp = temp();
        let top = tmp.path().join("deep");
        // More levels than a thread's stack has room for, and than a path can name.
        nest(&top, 20_000);
        // Names that the moving up uses itself.
        for i in 1..5 {
            ok(fs::create_dir_all(top.join(format!("{i}/in"))));
            ok(fs::write(top.join(format!("{}", 10 + i)), "x"));
        }
        let outside = tmp.path().join("outside");
        ok(fs::create_dir(&outside));
        ok(fs::write(outside.join("kept"), "x"));
        ok(symlink(&outside, top.join("link")));
        assert!(ok(usage(&top)).bytes > 0);
        ok(remove_path(&top));
        assert!(!top.exists());
        assert!(outside.join("kept").exists(), "a link is deleted, not what it leads to");
        ok(remove_path(&top));
        ok(remove_path(&tmp.path().join("no/such/parent")));
        // Below a link to the directory: the operator's volumes are on another disk.
        ok(symlink(&outside, tmp.path().join("elsewhere")));
        ok(remove_path(&tmp.path().join("elsewhere/kept")));
        assert!(!outside.join("kept").exists(), "a file goes as well");
    }

    #[test]
    fn the_use_of_the_disk_counts_everything_once_and_follows_nothing() {
        let tmp = temp();
        let top = tmp.path().join("v");
        ok(fs::create_dir_all(top.join("a/b")));
        ok(fs::write(top.join("a/b/big"), vec![1u8; 300_000]));
        ok(fs::write(tmp.path().join("elsewhere"), vec![1u8; 3_000_000]));
        for i in 0..5 {
            ok(fs::hard_link(top.join("a/b/big"), top.join(format!("same-{i}"))));
        }
        ok(symlink(tmp.path(), top.join("up")));
        ok(symlink(tmp.path().join("elsewhere"), top.join("file")));
        let measured = ok(usage(&top));
        assert!((300_000..1_000_000).contains(&measured.bytes), "{measured:?}");
        assert_eq!(measured.names, 10, "two directories, one file with six names, and two links");
        assert_eq!(usage(&tmp.path().join("gone")).map_err(|e| e.kind()), Err(io::ErrorKind::NotFound));
        assert!(usage(&top.join("up")).is_err(), "the top itself is no link either");
    }

    #[test]
    fn a_copy_keeps_modes_times_and_links_and_nothing_that_is_no_file() {
        let tmp = temp();
        let (from, to) = (tmp.path().join("from"), tmp.path().join("to"));
        ok(fs::create_dir_all(from.join("sub/empty")));
        ok(fs::create_dir(&to));
        ok(fs::write(from.join("sub/program"), "#!/bin/sh\n"));
        ok(fs::set_permissions(from.join("sub/program"), fs::Permissions::from_mode(0o4751)));
        ok(fs::hard_link(from.join("sub/program"), from.join("second")));
        ok(fs::set_permissions(from.join("sub/empty"), fs::Permissions::from_mode(0o1777)));
        ok(fs::set_permissions(from.join("sub"), fs::Permissions::from_mode(0o2750)));
        ok(symlink("/etc/passwd", from.join("absolute")));
        ok(symlink("sub/program", from.join("relative")));
        ok(nix::unistd::mkfifo(&from.join("pipe"), Mode::S_IRWXU));
        let _socket = ok(std::os::unix::net::UnixListener::bind(from.join("socket")));
        let then = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        ok(ok(fs::File::open(from.join("sub/program"))).set_modified(then));
        ok(ok(fs::File::open(from.join("sub"))).set_modified(then));
        ok(fs::set_permissions(&from, fs::Permissions::from_mode(0o711)));

        assert!(ok(size(&ok(open_dir(&from)))) >= 10);
        ok(copy(&ok(open_dir(&from)), &ok(open_dir(&to))));

        assert_eq!(mode(&to), 0o711, "the top as well");
        assert_eq!(ok(fs::read_to_string(to.join("sub/program"))), "#!/bin/sh\n");
        assert_eq!(mode(&to.join("sub/program")), 0o751, "without set-user-ID");
        assert_eq!(mode(&to.join("sub")), 0o750, "without set-group-ID");
        assert_eq!(mode(&to.join("sub/empty")), 0o1777);
        assert_eq!(ok(fs::read_link(to.join("absolute"))), PathBuf::from("/etc/passwd"));
        assert_eq!(ok(fs::read_link(to.join("relative"))), PathBuf::from("sub/program"));
        assert!(fs::symlink_metadata(to.join("pipe")).is_err() && fs::symlink_metadata(to.join("socket")).is_err());
        let (first, second) = (ok(fs::metadata(to.join("sub/program"))), ok(fs::metadata(to.join("second"))));
        assert!(first.ino() != second.ino() && first.len() == second.len());
        assert_eq!((first.mtime(), ok(fs::metadata(to.join("sub"))).mtime()), (1_000_000_000, 1_000_000_000));
        assert_eq!((first.uid(), first.gid()), {
            let source = ok(fs::metadata(from.join("sub/program")));
            (source.uid(), source.gid())
        });
    }

    #[test]
    fn a_tree_that_is_nested_too_deep_is_not_copied() {
        let tmp = temp();
        let (from, to) = (tmp.path().join("from"), tmp.path().join("to"));
        ok(fs::create_dir(&to));
        nest(&from, MAX_DEPTH + 1);
        let (from, to) = (ok(open_dir(&from)), ok(open_dir(&to)));
        assert_eq!(size(&from).map_err(|e| e.kind()), Err(io::ErrorKind::InvalidData));
        assert_eq!(copy(&from, &to).map_err(|e| e.kind()), Err(io::ErrorKind::InvalidData));
    }

    #[test]
    fn a_path_in_a_tree_never_leads_out_of_it() {
        let tmp = temp();
        let root = tmp.path().join("root");
        ok(fs::create_dir_all(root.join("run/app")));
        ok(fs::create_dir_all(root.join("var")));
        ok(fs::write(root.join("run/app/inside"), "x"));
        ok(fs::create_dir_all(tmp.path().join("run/app/outside")));
        ok(symlink("/run", root.join("var/run")));
        ok(symlink("../../../../../../run", root.join("var/up")));
        ok(symlink(tmp.path(), root.join("var/absolute")));
        ok(symlink("loop", root.join("loop")));
        ok(fs::write(root.join("file"), "x"));
        let open = |path: &str| open_in(ok(open_dir(&root)), Path::new(path));
        let names = |dir: Option<OwnedFd>| {
            let names = ok(Names::of(&dir.unwrap_or_else(|| panic!("nothing there"))));
            names.map(|name| ok(name).to_string_lossy().into_owned()).collect::<Vec<_>>()
        };
        for path in ["/run/app", "/var/run/app", "/var/up/app", "/../../run/app", "/run/./app/", "/var/../run/app"] {
            assert_eq!(names(ok(open(path))), ["inside"], "{path}");
        }
        for path in ["/no/such", "/var/absolute", "/var/absolute/run/app"] {
            assert!(ok(open(path)).is_none(), "{path}");
        }
        assert!(open("/loop").is_err() && open("/file").is_err() && open("/file/below").is_err());
    }
}
