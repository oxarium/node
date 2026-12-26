//! What an app's container gets of a volume, and what an empty volume gets first.
//!
//! A container gets `data/` in the volume's directory, never the directory itself: that one is
//! closed to everybody but root, so a set-user-ID program that an app leaves in its volume is
//! nobody's to start.
//!
//! An empty volume takes over what the image has where it is mounted, with the owner and the mode
//! of everything and of the place itself, as Docker does it: a database finds the directory that
//! is its own, WordPress its files. This is so for every container that is made while the volume
//! is empty, not only for the first: a web server may mount the volume before the app does whose
//! files it serves.
//!
//! The agent can be stopped at any point, and the names in the volume's directory tell how far it
//! came: `copying/` is not whole and is thrown away, `copied/` is whole and moves into `data/`.

use std::ffi::CStr;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{AtFlags, renameat};
use nix::sys::stat::{Mode, fchmod, fstat, mkdirat};
use nix::sys::statvfs::fstatvfs;
use nix::unistd::{Gid, Uid, UnlinkatFlags, fchown, linkat, syncfs, unlinkat};

use super::{META_FILE, VolumeMeta, disk_reserve, read_meta, tree};

const DATA: &CStr = c"data";
const COPYING: &CStr = c"copying";
const COPIED: &CStr = c"copied";

/// What a container mounts of a volume.
pub fn data_dir(volume: &Path) -> PathBuf {
    volume.join("data")
}

/// Makes a volume ready to be filled from a backup: `data/` is there and holds nothing. What an
/// earlier try left goes; what an app wrote does not, and is a refusal. No container gets the volume
/// before [`end_restore`]. For a volume that has its `volume.json` already.
pub fn begin_restore(volume: &Path) -> io::Result<()> {
    let meta = read_meta(volume);
    let directory = tree::open_dir(volume)?;
    let data = match tree::open_child(&directory, DATA) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        data => Some(data?),
    };
    if !meta.app || !meta.restoring && data.is_some_and(|data| !tree::is_empty(&data).unwrap_or(false)) {
        return Err(io::ErrorKind::DirectoryNotEmpty.into());
    }
    set_restoring(volume, meta, true)?;
    for name in [DATA, COPYING, COPIED] {
        tree::remove(&directory, name)?;
    }
    // Its owner and mode are in the backup.
    mkdirat(&directory, DATA, Mode::S_IRWXU)?;
    Ok(())
}

/// Everything is back: containers may have the volume. `filled`: the backup has it. If not, it is as
/// one that was made just now.
pub fn end_restore(volume: &Path, filled: bool) -> io::Result<()> {
    let meta = read_meta(volume);
    if meta.restoring && !filled {
        tree::remove(&tree::open_dir(volume)?, DATA)?;
    }
    set_restoring(volume, meta, false)
}

fn set_restoring(volume: &Path, meta: VolumeMeta, restoring: bool) -> io::Result<()> {
    if meta.restoring == restoring {
        return Ok(());
    }
    let meta = serde_json::to_vec(&VolumeMeta { restoring, ..meta })?;
    crate::state::write_atomic(&volume.join(META_FILE), &meta)
}

/// Makes a volume ready for a container. `image` is the directory that the container's image has
/// where the volume is mounted, if it has one; `owner` is the container's user, whose the volume
/// is when no image says anything else. One at a time for a volume.
pub fn fill(volume: &Path, image: Option<&OwnedFd>, owner: (u32, u32)) -> io::Result<()> {
    let volume = tree::open_dir(volume)?;
    tree::remove(&volume, COPYING)?;
    let data = match tree::open_child(&volume, DATA) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            mkdirat(&volume, COPYING, Mode::S_IRWXU)?;
            let data = tree::open_child(&volume, COPYING)?;
            fchown(&data, Some(Uid::from_raw(owner.0)), Some(Gid::from_raw(owner.1)))?;
            fchmod(&data, Mode::from_bits_truncate(0o755))?;
            renameat(&volume, COPYING, &volume, DATA)?;
            data
        }
        data => data?,
    };
    match tree::open_child(&volume, COPIED) {
        Ok(copied) => move_in(&volume, &copied, &data)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let Some(image) = image else { return Ok(()) };
    if !tree::is_empty(&data)? {
        return Ok(());
    }
    if tree::is_empty(image)? {
        return tree::own(&data, &fstat(image)?);
    }
    has_room(&volume, tree::size(image)?)?;
    mkdirat(&volume, COPYING, Mode::S_IRWXU)?;
    let copied = tree::open_child(&volume, COPYING)?;
    // On the disk before its name says that it is whole.
    if let Err(e) = tree::copy(image, &copied).and_then(|()| Ok(syncfs(&volume)?)) {
        let _ = tree::remove(&volume, COPYING);
        return Err(e);
    }
    renameat(&volume, COPYING, &volume, COPIED)?;
    move_in(&volume, &copied, &data)
}

/// The databases on the same disk keep the room they need to go on.
fn has_room(volume: &OwnedFd, needed: u64) -> io::Result<()> {
    let space = fstatvfs(volume)?;
    let bytes = |blocks: u64| blocks.saturating_mul(space.fragment_size());
    let left = bytes(space.blocks_available()).saturating_sub(disk_reserve(bytes(space.blocks())));
    if needed <= left {
        return Ok(());
    }
    let mib = |bytes: u64| bytes.div_ceil(1 << 20);
    Err(io::Error::new(
        io::ErrorKind::StorageFull,
        format!(
            "the image's files need {} MiB, and the server's disk has {} MiB left for them",
            mib(needed),
            left >> 20
        ),
    ))
}

/// Moves what `copied` holds into `data`, whose owner and mode become those of `copied`.
fn move_in(volume: &OwnedFd, copied: &OwnedFd, data: &OwnedFd) -> io::Result<()> {
    tree::own(data, &fstat(copied)?)?;
    // Until nothing moves any more: what is still there then is there twice.
    loop {
        let mut moved = false;
        for name in tree::Names::of(copied)? {
            moved |= move_name(copied, &name?, data)?;
        }
        if !moved {
            return tree::remove(volume, COPIED);
        }
    }
}

/// `false`: `to` has something of this name, which stays. Another container that has the volume
/// may have written it meanwhile.
fn move_name(from: &OwnedFd, name: &CStr, to: &OwnedFd) -> io::Result<bool> {
    // A rename would replace a file. A link does not, and there are none to directories.
    let moved = match linkat(from, name, to, name, AtFlags::empty()) {
        Ok(()) => unlinkat(from, name, UnlinkatFlags::NoRemoveDir),
        Err(Errno::EPERM) => renameat(from, name, to, name),
        Err(e) => Err(e),
    };
    match moved {
        Ok(()) => Ok(true),
        Err(Errno::EEXIST | Errno::ENOTEMPTY | Errno::ENOTDIR) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    /// A volume, and an image's directory with a file, a directory and a link.
    struct World {
        _tmp: tempfile::TempDir,
        volume: PathBuf,
        data: PathBuf,
        image: PathBuf,
        owner: (u32, u32),
    }

    fn world() -> World {
        let tmp = ok(tempfile::tempdir());
        let (volume, image) = (tmp.path().join("volume"), tmp.path().join("image"));
        ok(fs::create_dir(&volume));
        ok(fs::create_dir_all(image.join("wp-content/themes")));
        ok(fs::write(image.join("index.php"), "<?php"));
        ok(fs::write(image.join("wp-content/themes/a.css"), "a {}"));
        ok(symlink("wp-content/themes", image.join("themes")));
        ok(fs::set_permissions(&image, fs::Permissions::from_mode(0o1777)));
        let me = ok(fs::metadata(&image));
        World { _tmp: tmp, data: data_dir(&volume), volume, image, owner: (me.uid(), me.gid()) }
    }

    impl World {
        fn fill(&self, with_image: bool) {
            let image = with_image.then(|| ok(tree::open_dir(&self.image)));
            ok(fill(&self.volume, image.as_ref(), self.owner));
            let left: Vec<_> = names(&self.volume).into_iter().filter(|name| name != "volume.json").collect();
            assert_eq!(left, ["data"], "nothing is left beside the data");
        }

        fn mode(&self) -> u32 {
            ok(fs::metadata(&self.data)).permissions().mode() & 0o7777
        }

        /// The image's files are all there, and nothing else.
        fn is_filled(&self) {
            assert_eq!(names(&self.data), ["index.php", "themes", "wp-content"]);
            assert_eq!(ok(fs::read_to_string(self.data.join("themes/a.css"))), "a {}");
            assert_eq!(self.mode(), 0o1777);
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            ok(fs::read_dir(dir)).map(|e| ok(e).file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn an_empty_volume_gets_what_the_image_has_once() {
        let w = world();
        w.fill(true);
        w.is_filled();
        // The app's from now on: also when the next image has more, and when a file went.
        ok(fs::write(w.data.join("index.php"), "changed"));
        ok(fs::remove_file(w.data.join("themes")));
        ok(fs::write(w.image.join("new.php"), "new"));
        ok(fs::set_permissions(&w.data, fs::Permissions::from_mode(0o700)));
        w.fill(true);
        assert_eq!(names(&w.data), ["index.php", "wp-content"]);
        assert_eq!(ok(fs::read_to_string(w.data.join("index.php"))), "changed");
        assert_eq!(w.mode(), 0o700);
    }

    #[test]
    fn a_volume_that_another_container_has_already_is_filled_in_place() {
        let w = world();
        w.fill(false);
        assert_eq!((names(&w.data).len(), w.mode()), (0, 0o755));
        let mounted = ok(fs::metadata(&w.data)).ino();
        // An image with an empty directory there: only the owner and the mode are taken over.
        let empty = w.image.join("empty");
        ok(fs::create_dir(&empty));
        ok(fs::set_permissions(&empty, fs::Permissions::from_mode(0o750)));
        ok(fill(&w.volume, Some(&ok(tree::open_dir(&empty))), w.owner));
        assert_eq!((names(&w.data).len(), w.mode()), (0, 0o750));
        ok(fs::remove_dir(&empty));
        w.fill(true);
        w.is_filled();
        assert_eq!(ok(fs::metadata(&w.data)).ino(), mounted);
    }

    #[test]
    fn a_fill_that_was_interrupted_is_done_again_or_finished() {
        // While it was copied.
        let w = world();
        ok(fs::create_dir_all(w.volume.join("copying/half")));
        w.fill(true);
        w.is_filled();

        // While it was moved: the volume was in use since, and what was written there stays.
        let w = world();
        ok(fs::create_dir(w.volume.join("copied")));
        ok(tree::copy(&ok(tree::open_dir(&w.image)), &ok(tree::open_dir(&w.volume.join("copied")))));
        ok(fs::create_dir_all(w.data.join("wp-content")));
        ok(fs::write(w.data.join("wp-content/mine"), "mine"));
        ok(fs::write(w.data.join("index.php"), "mine"));
        w.fill(false);
        assert_eq!(names(&w.data), ["index.php", "themes", "wp-content"]);
        assert_eq!(names(&w.data.join("wp-content")), ["mine"]);
        assert_eq!(ok(fs::read_to_string(w.data.join("index.php"))), "mine");
        assert_eq!(w.mode(), 0o1777);
    }

    #[test]
    fn a_volume_is_filled_from_a_backup_before_a_container_gets_it() {
        let w = world();
        let app = VolumeMeta { app: true, ..Default::default() };
        let claim = || crate::storage::write_meta(&w.volume, &app).map_err(|e| e.0);
        ok(claim());
        ok(begin_restore(&w.volume));
        assert_eq!((names(&w.data).len(), w.mode()), (0, 0o700));
        assert!(claim().is_err_and(|e| e.contains("backup")));
        // The agent ended meanwhile. What came back of the files is not all, and goes.
        ok(fs::write(w.data.join("half"), "half"));
        ok(begin_restore(&w.volume));
        assert_eq!(names(&w.data).len(), 0);
        ok(fs::write(w.data.join("whole"), "whole"));
        ok(end_restore(&w.volume, true));
        ok(end_restore(&w.volume, false));
        ok(claim());
        // The app's now, and nobody's to replace.
        let refused = begin_restore(&w.volume).map_err(|e| e.kind());
        assert_eq!(refused, Err(io::ErrorKind::DirectoryNotEmpty));
        assert_eq!(names(&w.data), ["whole"]);
        ok(claim());
        // One that the backup does not have begins as any other.
        let w = world();
        ok(crate::storage::write_meta(&w.volume, &app));
        ok(begin_restore(&w.volume));
        ok(end_restore(&w.volume, false));
        w.fill(true);
        w.is_filled();
    }

    #[test]
    fn a_copy_that_does_not_fit_is_not_begun() {
        let w = world();
        w.fill(false);
        let volume = ok(tree::open_dir(&w.volume));
        assert!(has_room(&volume, 0).is_ok());
        let refused = has_room(&volume, 1 << 60).map_err(|e| e.kind());
        assert_eq!(refused, Err(io::ErrorKind::StorageFull));
    }
}
