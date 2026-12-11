//! Pinned network namespaces (`<run_dir>/netns/<container id>`), like
//! `ip netns add` but without spawning a process: a short-lived thread
//! unshares its network namespace and bind-mounts it on the pin file.
//! Pins outlive the agent process (they are mounts), so an agent restart
//! keeps every instance's network intact.

use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use nix::mount::{MntFlags, MsFlags};
use nix::sched::CloneFlags;

pub fn pin_path(dir: &Path, container_id: &str) -> PathBuf {
    dir.join(container_id)
}

/// Whether `path` is a pinned namespace (an nsfs bind mount, not just the
/// placeholder file).
pub fn is_pinned(path: &Path) -> bool {
    match nix::sys::statfs::statfs(path) {
        Ok(s) => s.filesystem_type() == nix::sys::statfs::NSFS_MAGIC,
        Err(_) => false,
    }
}

/// Creates a new network namespace pinned at `path`. Returns `false` if it
/// already existed.
pub fn create(path: &Path) -> io::Result<bool> {
    if is_pinned(path) {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    match fs::OpenOptions::new().write(true).create_new(true).mode(0o444).open(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let target = path.to_path_buf();
    let result = std::thread::Builder::new()
        .name("oxarium-netns".to_owned())
        .spawn(move || -> nix::Result<()> {
            // Only this thread changes namespace; it exits right after.
            nix::sched::unshare(CloneFlags::CLONE_NEWNET)?;
            nix::mount::mount(Some("/proc/thread-self/ns/net"), &target, None::<&str>, MsFlags::MS_BIND, None::<&str>)
        })?
        .join()
        .map_err(|_| io::Error::other("netns thread panicked"))?;
    if let Err(e) = result {
        let _ = fs::remove_file(path);
        return Err(io::Error::from(e));
    }
    Ok(true)
}

/// Unpins and removes a namespace (the kernel frees it once no process
/// uses it). Missing pins are fine.
pub fn delete(path: &Path) -> io::Result<()> {
    if is_pinned(path) {
        nix::mount::umount2(path, MntFlags::MNT_DETACH).map_err(io::Error::from)?;
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
