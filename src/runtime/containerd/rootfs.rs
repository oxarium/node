//! Mounts a read-only view of an image's files on a private directory: to
//! resolve a named `USER` with its `/etc/passwd` and `/etc/group`, and to
//! fill an app's empty volume ([`crate::storage::app`]).
//!
//! The image is untrusted: files are read with a size cap (a huge passwd
//! file must not exhaust the agent, cf. CVE-2026-135844 in runc's user
//! lookup) and symlinks are never followed out of the view.

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nix::libc::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK};
use nix::mount::{MntFlags, MsFlags};

use super::api::containerd::types::Mount;

const MAX_FILE: u64 = 1024 * 1024;

fn mount_view(mounts: &[Mount], target: &Path) -> io::Result<()> {
    let [m] = mounts else {
        return Err(io::Error::other(format!("expected one mount for the view, got {}", mounts.len())));
    };
    let mut data: Vec<&str> = Vec::new();
    let mut bind = false;
    for opt in &m.options {
        match opt.as_str() {
            "ro" | "rw" | "nosuid" | "nodev" | "noexec" => {}
            "bind" | "rbind" => bind = true,
            other => data.push(other),
        }
    }
    let ro = MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    match m.r#type.as_str() {
        "bind" => {
            nix::mount::mount(
                Some(Path::new(&m.source)),
                target,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(io::Error::from)?;
            nix::mount::mount(
                None::<&str>,
                target,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REMOUNT | ro,
                None::<&str>,
            )
            .map_err(|e| {
                let _ = nix::mount::umount2(target, MntFlags::MNT_DETACH);
                io::Error::from(e)
            })
        }
        "overlay" if !bind => {
            let options = data.join(",");
            nix::mount::mount(Some("overlay"), target, Some("overlay"), ro, Some(options.as_str()))
                .map_err(io::Error::from)
        }
        other => Err(io::Error::other(format!("unsupported view mount type {other:?}"))),
    }
}

/// Reads a regular file below `root` without following symlinks in any
/// component. Anything else there is not waited for: the open of a pipe
/// would last until somebody writes to it.
fn read_confined(root: &Path, relative: &[&str]) -> io::Result<Option<String>> {
    let mut path = root.to_path_buf();
    for component in relative {
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::other(format!("{} is a symlink", relative.join("/"))));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    let file = fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK).open(&path)?;
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut text = String::new();
    file.take(MAX_FILE).read_to_string(&mut text)?;
    Ok(Some(text))
}

/// The image's `/etc/passwd` and `/etc/group`.
pub fn read_user_db(root: &Path) -> io::Result<(Option<String>, Option<String>)> {
    Ok((read_confined(root, &["etc", "passwd"])?, read_confined(root, &["etc", "group"])?))
}

/// Mounts the view on `target` for as long as `read` takes.
pub fn with_view<T>(mounts: &[Mount], target: &Path, read: impl FnOnce(&Path) -> T) -> io::Result<T> {
    fs::create_dir_all(target)?;
    unmount(target);
    mount_view(mounts, target)?;
    let result = read(target);
    unmount(target);
    let _ = fs::remove_dir(target);
    Ok(result)
}

/// Everything that is mounted there: an agent that was killed meanwhile left its view.
fn unmount(target: &Path) {
    while nix::mount::umount2(target, MntFlags::MNT_DETACH).is_ok() {}
}

/// Unmounts the views that an earlier agent process left in `dir`.
pub fn clear_views(dir: &Path) {
    for view in fs::read_dir(dir).into_iter().flatten().flatten() {
        unmount(&view.path());
        let _ = fs::remove_dir(view.path());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confined_reads_refuse_symlinks() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = tmp.path();
        fs::create_dir(root.join("etc")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(root.join("etc/group"), "staff:x:50:\n").unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink("/etc/passwd", root.join("etc/passwd")).unwrap_or_else(|e| panic!("{e}"));
        assert!(read_confined(root, &["etc", "passwd"]).is_err());
        assert_eq!(read_confined(root, &["etc", "group"]).ok().flatten().as_deref(), Some("staff:x:50:\n"));
        assert_eq!(read_confined(root, &["etc", "shadow"]).ok().flatten(), None);
    }

    #[test]
    fn a_pipe_is_not_waited_for() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = tmp.path().to_owned();
        fs::create_dir(root.join("etc")).unwrap_or_else(|e| panic!("{e}"));
        let mode = nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR;
        nix::unistd::mkfifo(&root.join("etc/passwd"), mode).unwrap_or_else(|e| panic!("{e}"));
        let (answer, answered) = std::sync::mpsc::channel();
        std::thread::spawn(move || answer.send(read_confined(&root, &["etc", "passwd"]).ok()));
        assert_eq!(answered.recv_timeout(std::time::Duration::from_secs(10)), Ok(Some(None)));
    }
}
