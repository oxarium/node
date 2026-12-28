//! The files that an app's container gets from the server. `resolv.conf`
//! and `hostname` are written like every instance's; the hosts file also
//! carries the `hosts` of the spec and is rewritten **in place** when they
//! change: the file is bind-mounted into the running container as a single
//! file, so a replacement by rename would never be seen there. And the
//! `files` and `folders` of the spec, whose content is a secret: they are in
//! the agent's run directory (`/run`, a tmpfs) and nowhere else on the server
//! in clear.

use std::collections::BTreeMap;
use std::fs::Permissions;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, chown, fchown};
use std::path::{Path, PathBuf};

use super::container::Container;

/// Readable by every user of the container: many images run as another user than root, and
/// without these files such an app finds neither its database nor any name.
const MODE: u32 = 0o644;

/// The hosts file: loopback, the instance's own name (one with a dot also by its first part,
/// as Docker writes it), static entries of the agent configuration (dev only), then the names
/// of the spec and the stack. One name a line: some images read no more than 511 bytes of one.
pub fn render_hosts(
    hostname: &str,
    address: Ipv4Addr,
    extra_hosts: &[(String, Ipv4Addr)],
    hosts: &BTreeMap<String, Ipv4Addr>,
) -> String {
    let short = hostname.split_once('.').map(|(first, _)| format!(" {first}")).unwrap_or_default();
    let mut out =
        format!("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{address}\t{hostname}{short}\n");
    for (name, ip) in extra_hosts {
        // A name of the spec wins over a static entry.
        if !hosts.contains_key(name) {
            out.push_str(&format!("{ip}\t{name}\n"));
        }
    }
    for (name, ip) in hosts {
        // Its own name leads to itself, as above.
        if name != hostname {
            out.push_str(&format!("{ip}\t{name}\n"));
        }
    }
    out
}

/// Writes `bytes` to `path`, keeping the inode of an existing file.
fn write_in_place(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
    file.write_all(bytes)?;
    file.set_len(bytes.len() as u64)?;
    Ok(())
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    let changed = !std::fs::read(path).is_ok_and(|current| current == bytes);
    if changed {
        write_in_place(path, bytes)?;
    }
    // Set apart from the creation, whose mode the umask cuts (`UMask=0077` in
    // oxarium-node.service), and also on an unchanged file that an earlier agent left unreadable.
    if std::fs::metadata(path)?.permissions().mode() & 0o777 != MODE {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(MODE))?;
    }
    Ok(changed)
}

/// Writes `resolv.conf`, `hosts` and `hostname` (checked before every
/// start: `/run` is a tmpfs). Returns whether the hosts file changed.
pub fn write_etc_files(
    dir: &Path,
    hostname: &str,
    address: Ipv4Addr,
    dns: &[Ipv4Addr],
    extra_hosts: &[(String, Ipv4Addr)],
    hosts: &BTreeMap<String, Ipv4Addr>,
) -> io::Result<bool> {
    std::fs::create_dir_all(dir)?;
    let mut resolv = String::new();
    for server in dns {
        resolv.push_str(&format!("nameserver {server}\n"));
    }
    resolv.push_str("options ndots:1\n");
    write_if_changed(&dir.join("resolv.conf"), resolv.as_bytes())?;
    write_if_changed(&dir.join("hostname"), format!("{hostname}\n").as_bytes())?;
    write_if_changed(&dir.join("hosts"), render_hosts(hostname, address, extra_hosts, hosts).as_bytes())
}

/// Where the `n`th file of the spec is, in the instance's directory `dir`.
pub fn content_path(dir: &Path, n: usize) -> PathBuf {
    dir.join("files").join(n.to_string())
}

/// And its `n`th folder.
pub fn folder_path(dir: &Path, n: usize) -> PathBuf {
    dir.join("folders").join(n.to_string())
}

/// Writes the files and folders of the spec for the container's user, its `owner`. Before every start, when
/// nothing of the container runs: after a restart of the server they are gone.
pub fn write_contents(dir: &Path, container: &Container, owner: (u32, u32)) -> io::Result<()> {
    for (name, has_some) in [("files", !container.files.is_empty()), ("folders", !container.folders.is_empty())] {
        let all = dir.join(name);
        match std::fs::remove_dir_all(&all) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        if has_some {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(all)?;
        }
    }
    for (n, file) in container.files.iter().enumerate() {
        write_new(&content_path(dir, n), &file.bytes()?, file.mode, owner)?;
    }
    for (n, folder) in container.folders.iter().enumerate() {
        let folder_dir = folder_path(dir, n);
        make_dir(&folder_dir, owner)?;
        for path in &folder.directories {
            make_dir(&folder_dir.join(path), owner)?;
        }
        for file in &folder.files {
            write_new(&folder_dir.join(&file.path), &file.bytes()?, file.mode, owner)?;
        }
        for path in &folder.places {
            write_new(&folder_dir.join(path), b"", 0o444, owner)?;
        }
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8], mode: u32, (uid, gid): (u32, u32)) -> io::Result<()> {
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    out.write_all(bytes)?;
    fchown(&out, Some(uid), Some(gid))?;
    out.set_permissions(Permissions::from_mode(mode))
}

/// A directory that every user of the container can look into, whatever the umask says.
fn make_dir(path: &Path, (uid, gid): (u32, u32)) -> io::Result<()> {
    std::fs::create_dir(path)?;
    chown(path, Some(uid), Some(gid))?;
    std::fs::set_permissions(path, Permissions::from_mode(0o755))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    fn hosts(entries: &[(&str, [u8; 4])]) -> BTreeMap<String, Ipv4Addr> {
        entries.iter().map(|(n, a)| ((*n).to_owned(), Ipv4Addr::from(*a))).collect()
    }

    #[test]
    fn hosts_file_lists_the_spec_names_after_the_instance() {
        let text = render_hosts(
            "i-abc-g1",
            Ipv4Addr::new(10, 96, 7, 5),
            &[
                ("oxarium-s3".to_owned(), Ipv4Addr::new(172, 18, 0, 9)),
                ("api.internal".to_owned(), Ipv4Addr::LOCALHOST),
            ],
            &hosts(&[("db.oxarium.internal", [10, 90, 0, 3]), ("api.internal", [10, 90, 0, 4])]),
        );
        assert_eq!(
            text,
            "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n10.96.7.5\ti-abc-g1\n\
             172.18.0.9\toxarium-s3\n10.90.0.4\tapi.internal\n10.90.0.3\tdb.oxarium.internal\n"
        );
    }

    #[test]
    fn a_host_name_with_a_dot_is_found_by_its_first_part_too() {
        let names = hosts(&[("mail.example.com", [10, 96, 7, 5])]);
        let text = render_hosts("mail.example.com", Ipv4Addr::new(10, 96, 7, 5), &[], &names);
        assert!(text.ends_with("\n10.96.7.5\tmail.example.com mail\n"), "{text}");
    }

    #[test]
    fn every_user_of_the_container_can_read_the_files() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let dir = tmp.path().join("x");
        let write = |last: u8| {
            let entries = hosts(&[("db.oxarium.internal", [10, 90, 0, last])]);
            write_etc_files(&dir, "i-abc-g1", Ipv4Addr::new(10, 96, 7, 5), &[Ipv4Addr::new(1, 1, 1, 1)], &[], &entries)
                .unwrap_or_else(|e| panic!("{e}"))
        };
        let modes = || {
            ["hosts", "resolv.conf", "hostname"].map(|f| {
                std::fs::metadata(dir.join(f)).map(|m| m.permissions().mode() & 0o777).unwrap_or_else(|e| panic!("{e}"))
            })
        };
        assert!(write(3));
        assert_eq!(modes(), [MODE; 3]);
        // As the service's umask left them: the same content and changed content.
        for (last, changed) in [(3, false), (4, true)] {
            for f in ["hosts", "resolv.conf", "hostname"] {
                std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(0o600))
                    .unwrap_or_else(|e| panic!("{e}"));
            }
            assert_eq!(write(last), changed);
            assert_eq!(modes(), [MODE; 3]);
        }
    }

    #[test]
    fn a_changed_hosts_file_keeps_its_inode() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let dir = tmp.path().join("x");
        let address = Ipv4Addr::new(10, 96, 7, 5);
        let dns = [Ipv4Addr::new(1, 1, 1, 1)];
        let first = hosts(&[("api.internal", [10, 90, 0, 3]), ("a-much-longer-name.internal", [10, 90, 0, 3])]);
        let write = |h: &BTreeMap<String, Ipv4Addr>| {
            write_etc_files(&dir, "i-abc-g1", address, &dns, &[], h).unwrap_or_else(|e| panic!("{e}"))
        };
        assert!(write(&first));
        let path = dir.join("hosts");
        let inode = std::fs::metadata(&path).map(|m| m.ino()).unwrap_or_default();
        assert!(!write(&first), "unchanged: not written");
        // Shorter content: nothing of the old file is left behind.
        let second = hosts(&[("api.internal", [10, 90, 0, 9])]);
        assert!(write(&second));
        assert_eq!(std::fs::metadata(&path).map(|m| m.ino()).unwrap_or_default(), inode, "rewritten in place");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(text, render_hosts("i-abc-g1", address, &[], &second));
        assert!(!text.contains("a-much-longer-name"));
        assert_eq!(
            std::fs::read_to_string(dir.join("resolv.conf")).unwrap_or_default(),
            "nameserver 1.1.1.1\noptions ndots:1\n"
        );
    }
}
