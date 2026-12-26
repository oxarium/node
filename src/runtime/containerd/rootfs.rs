//! Mounts a read-only view of an image's files on a private directory: to
//! resolve a named `USER` with its `/etc/passwd` and `/etc/group`, and to
//! fill an app's empty volume ([`crate::storage::app`]).
//!
//! The image is untrusted: files are read with a size cap (a huge passwd
//! file must not exhaust the agent, cf. CVE-2026-135844 in runc's user
//! lookup) and symlinks are never followed out of the view.

use std::fs;
use std::io::{self, Read};
use std::path::Path;

use nix::mount::{MntFlags, MsFlags};

use super::api::containerd::types::Mount;
use crate::storage::tree;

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

/// The start of a file of the image, empty when it has none there.
fn read_confined(root: &Path, path: &str) -> io::Result<String> {
    let mut bytes = Vec::new();
    if let Some(file) = tree::open_file_in(tree::open_dir(root)?, Path::new(path))? {
        file.take(MAX_FILE).read_to_end(&mut bytes)?;
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The image's `/etc/passwd` and `/etc/group`.
pub fn read_user_db(root: &Path) -> io::Result<(String, String)> {
    Ok((read_confined(root, "etc/passwd")?, read_confined(root, "etc/group")?))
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
    fn a_file_is_read_in_the_image_and_nowhere_else() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = tmp.path().join("root");
        fs::create_dir_all(root.join("etc")).unwrap_or_else(|e| panic!("{e}"));
        fs::create_dir_all(root.join("store")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(root.join("store/group"), "staff:x:50:\n").unwrap_or_else(|e| panic!("{e}"));
        let outside = tmp.path().join("secret").to_string_lossy().into_owned();
        fs::write(&outside, "of the server").unwrap_or_else(|e| panic!("{e}"));
        for (link, to) in [
            ("etc/group", "/store/group"),
            ("etc/passwd", "/etc/passwd"),
            ("etc/up", "../../secret"),
            ("etc/away", outside.as_str()),
        ] {
            std::os::unix::fs::symlink(to, root.join(link)).unwrap_or_else(|e| panic!("{e}"));
        }
        let read = |path: &str| read_confined(&root, path).map_err(|e| e.kind());
        assert_eq!(read("etc/group").as_deref(), Ok("staff:x:50:\n"));
        assert!(read("etc/passwd").is_err(), "it leads to itself");
        for path in ["etc/shadow", "etc/up", "etc/away", "etc"] {
            assert_eq!(read(path).as_deref(), Ok(""), "{path}");
        }
    }

    #[test]
    fn a_pipe_is_not_waited_for() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = tmp.path().to_owned();
        fs::create_dir(root.join("etc")).unwrap_or_else(|e| panic!("{e}"));
        let mode = nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR;
        nix::unistd::mkfifo(&root.join("etc/passwd"), mode).unwrap_or_else(|e| panic!("{e}"));
        let (answer, answered) = std::sync::mpsc::channel();
        std::thread::spawn(move || answer.send(read_confined(&root, "etc/passwd").ok()));
        assert_eq!(answered.recv_timeout(std::time::Duration::from_secs(10)), Ok(Some(String::new())));
    }
}
