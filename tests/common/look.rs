//! A look at everything of a tree that a backup has to bring back.

use std::collections::{BTreeMap, HashMap};
use std::fmt::{Display, Write as _};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use ring::digest::{SHA256, digest};

fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// Everything about a tree that has to come back: what stands at each of its names.
pub fn tree(root: &Path) -> BTreeMap<String, String> {
    let (mut all, mut first) = (BTreeMap::new(), HashMap::new());
    look(root, "", &mut all, &mut first);
    all
}

/// A name as it can be printed.
fn shown(name: &[u8]) -> String {
    let mut shown = String::new();
    for b in name {
        if (32..127).contains(b) {
            shown.push(char::from(*b));
        } else {
            let _ = write!(shown, "\\x{b:02x}");
        }
    }
    shown
}

fn look(path: &Path, name: &str, all: &mut BTreeMap<String, String>, first: &mut HashMap<u64, String>) {
    let stat = ok(path.symlink_metadata(), name);
    let kind = stat.file_type();
    let attributes = attributes(path);
    let common = |kind: &str| {
        let (mode, uid, gid) = (stat.mode() & 0o7777, stat.uid(), stat.gid());
        format!("{kind}\t{mode:o}\t{uid}:{gid}\t{}.{:09}\t{attributes}", stat.mtime(), stat.mtime_nsec())
    };
    let what = if kind.is_file() {
        if let Some(first) = first.get(&stat.ino()).filter(|_| stat.nlink() > 1) {
            format!("{}\t{}\t{first}", common("same"), stat.len())
        } else {
            first.insert(stat.ino(), name.to_owned());
            format!("{}\t{}\t{}", common("file"), stat.len(), hex(digest(&SHA256, &ok(fs::read(path), name)).as_ref()))
        }
    } else if kind.is_symlink() {
        format!("{}\t{}", common("symlink"), shown(ok(fs::read_link(path), name).as_os_str().as_bytes()))
    } else if kind.is_fifo() {
        common("fifo")
    } else if kind.is_dir() {
        let entries = ok(fs::read_dir(path), name).map(|entry| ok(entry, name).file_name());
        let mut names: Vec<_> = entries.collect();
        names.sort();
        for below in names {
            let shown = shown(below.as_bytes());
            let shown = if name.is_empty() { shown } else { format!("{name}/{shown}") };
            look(&path.join(below), &shown, all, first);
        }
        common("directory")
    } else {
        return;
    };
    all.insert(name.to_owned(), what);
}

fn attributes(path: &Path) -> String {
    let mut names = vec![0; 4096];
    let Ok(length) = rustix::fs::llistxattr(path, names.as_mut_slice()) else { return "-".to_owned() };
    let mut all = Vec::new();
    for name in names[..length].split(|b| *b == 0).filter(|name| !name.is_empty()) {
        if !name.starts_with(b"user.") && !name.starts_with(b"system.posix_acl_") {
            continue;
        }
        let mut value = vec![0; 4096];
        let length = ok(rustix::fs::lgetxattr(path, name, value.as_mut_slice()), "an attribute");
        all.push(format!("{}={}", shown(name), hex(&value[..length])));
    }
    all.sort();
    if all.is_empty() { "-".to_owned() } else { all.join(",") }
}

/// The first few names at which two trees differ.
pub fn differences(expected: &BTreeMap<String, String>, found: &BTreeMap<String, String>) -> Vec<String> {
    let names = expected.keys().chain(found.keys().filter(|name| !expected.contains_key(*name)));
    let differ = names.filter(|name| expected.get(*name) != found.get(*name));
    differ.take(5).map(|name| format!("{name:?}\n  {:?}\n  {:?}", expected.get(name), found.get(name))).collect()
}
