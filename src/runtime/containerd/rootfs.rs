//! Mounts a read-only view of an image's files on a private directory: to
//! resolve a named `USER` with its `/etc/passwd` and `/etc/group`, and to
//! fill an app's empty volume ([`crate::storage::app`]).
//!
//! The image is untrusted: files are read with a size cap (a huge passwd
//! file must not exhaust the agent, cf. CVE-2026-135844 in runc's user
//! lookup) and symlinks are never followed out of the view.

use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use nix::fcntl::{OFlag, open};
use nix::mount::{MntFlags, MsFlags};
use nix::sys::stat::Mode;

use super::api::containerd::types::Mount;
use crate::storage::tree;

const MAX_FILE: u64 = 1024 * 1024;
/// The kernel reads one page of a mount's options.
const MAX_OPTIONS: usize = 4096;

/// The options of an overlay, with what has to stay open until it is mounted. The names of 50
/// layers are longer than what the kernel reads, and where it stops is the name of another
/// directory: so each layer is opened and stands there by its number.
fn overlay_options(options: &[&str]) -> io::Result<(String, Vec<OwnedFd>)> {
    let by_name = options.join(",");
    if by_name.len() < MAX_OPTIONS {
        return Ok((by_name, Vec::new()));
    }
    let mut layers = Vec::new();
    let mut by_number = Vec::new();
    for option in options {
        let Some(names) = option.strip_prefix("lowerdir=") else {
            by_number.push((*option).to_owned());
            continue;
        };
        let mut numbers = Vec::new();
        for name in names.split(':') {
            let layer = open(name, OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC, Mode::empty())?;
            numbers.push(format!("/proc/self/fd/{}", layer.as_raw_fd()));
            layers.push(layer);
        }
        by_number.push(format!("lowerdir={}", numbers.join(":")));
    }
    let by_number = by_number.join(",");
    if by_number.len() < MAX_OPTIONS {
        Ok((by_number, layers))
    } else {
        Err(io::Error::other(format!("the image has too many layers: {}", layers.len())))
    }
}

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
            let (options, _layers) = overlay_options(&data)?;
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

/// The image's files alone, of what a container's root is mounted from: without the layer that the
/// container writes to.
pub fn image_of(mut root: Vec<Mount>) -> Vec<Mount> {
    for mount in &mut root {
        mount.options.retain(|option| !option.starts_with("upperdir=") && !option.starts_with("workdir="));
        let layers = mount.options.iter().find_map(|option| option.strip_prefix("lowerdir="));
        // One directory makes no overlay.
        if let Some(layer) = layers.filter(|layers| !layers.contains(':')).map(str::to_owned) {
            *mount = Mount { r#type: "bind".to_owned(), source: layer, ..Mount::default() };
        }
    }
    root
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
    #[ignore = "needs root: CI runs it as root"]
    fn what_a_container_has_written_is_not_of_its_image() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let at = |name: &str| tmp.path().join(name).to_string_lossy().into_owned();
        for dir in ["first/a", "second/b", "upper/written", "work", "root"] {
            fs::create_dir_all(at(dir)).unwrap_or_else(|e| panic!("{e}"));
        }
        for (layers, expected) in [(at("first"), "a"), (format!("{}:{}", at("first"), at("second")), "a b")] {
            let options = ["index=off", &format!("workdir={}", at("work")), &format!("upperdir={}", at("upper"))]
                .into_iter()
                .chain([format!("lowerdir={layers}").as_str()])
                .map(str::to_owned)
                .collect();
            let root =
                Mount { r#type: "overlay".to_owned(), source: "overlay".to_owned(), options, ..Mount::default() };
            let seen = with_view(&image_of(vec![root]), Path::new(&at("root")), |root| {
                let names = fs::read_dir(root).into_iter().flatten().flatten().map(|entry| entry.file_name());
                let mut names: Vec<_> = names.map(|name| name.to_string_lossy().into_owned()).collect();
                names.sort_unstable();
                names.join(" ")
            });
            assert_eq!(seen.map_err(|e| e.to_string()).as_deref(), Ok(expected));
        }
    }

    #[test]
    #[ignore = "needs root: CI runs it as root"]
    fn an_image_of_many_layers_is_seen_as_a_whole() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let layers: Vec<String> = (0..127)
            .map(|n| {
                let layer = tmp.path().join("the-directory-of-all-snapshots-has-a-long-name").join(format!("{n}/fs"));
                fs::create_dir_all(layer.join("etc")).unwrap_or_else(|e| panic!("{e}"));
                fs::write(layer.join("etc/passwd"), format!("user{n}:x:{n}:{n}::/:/bin/sh\n"))
                    .unwrap_or_else(|e| panic!("{e}"));
                fs::write(layer.join(format!("etc/{n}")), "").unwrap_or_else(|e| panic!("{e}"));
                layer.to_string_lossy().into_owned()
            })
            .collect();
        let options = vec!["index=off".to_owned(), format!("lowerdir={}", layers.join(":"))];
        assert!(options[1].len() > 2 * MAX_OPTIONS);
        let mount = Mount { r#type: "overlay".to_owned(), source: "overlay".to_owned(), options, ..Mount::default() };
        let target = tmp.path().join("view");
        let seen = with_view(&[mount], &target, |root| {
            let passwd = read_confined(root, "etc/passwd").unwrap_or_else(|e| panic!("{e}"));
            (passwd, fs::read_dir(root.join("etc")).map_or(0, Iterator::count))
        });
        // The first layer is the uppermost one.
        assert_eq!(seen.map_err(|e| e.to_string()), Ok(("user0:x:0:0::/:/bin/sh\n".to_owned(), 128)));
        assert!(!target.exists(), "nothing stays mounted");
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
