//! The source as a `tar.zst` archive: it is unpacked entry by entry, and
//! nothing of it gets outside of its directory.

use std::io::{BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

/// What an archive may hold.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: u64,
    pub entries: u64,
}

/// The normal components of an entry name; `None` when it has any other.
fn entry_path(path: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(clean)
}

/// Whether a link at `link` (relative to the root) with `target` stays
/// inside the root, judged by the names alone.
fn link_stays_inside(link: &Path, target: &Path) -> bool {
    let mut depth = link.components().count().saturating_sub(1);
    for component in target.components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            _ => return false,
        }
    }
    true
}

/// Creates the directories of `relative` under `root`. Nothing on the way
/// may be a link (or anything but a directory): a later entry cannot be
/// written through an earlier one.
fn directories(root: &Path, relative: &Path) -> Result<PathBuf, String> {
    let mut path = root.to_path_buf();
    for component in relative.components() {
        path.push(component);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(format!("{} is in the way of a directory", relative.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&path).map_err(|e| format!("cannot create {}: {e}", relative.display()))?;
            }
            Err(e) => return Err(format!("cannot create {}: {e}", relative.display())),
        }
    }
    Ok(path)
}

/// Unpacks a tar stream into `root` (an existing, empty directory). Only
/// regular files, directories and links that stay inside are accepted.
pub fn unpack(reader: impl Read, root: &Path, limits: Limits) -> Result<u64, String> {
    let mut archive = tar::Archive::new(reader);
    let mut bytes = 0u64;
    let mut entries = 0u64;
    for entry in archive.entries().map_err(|e| format!("not a tar archive: {e}"))? {
        let mut entry = entry.map_err(|e| format!("the archive is damaged: {e}"))?;
        entries += 1;
        if entries > limits.entries {
            return Err(format!("the archive has more than {} entries", limits.entries));
        }
        let raw = entry.path().map_err(|e| format!("an entry has no usable name: {e}"))?.into_owned();
        let Some(relative) = entry_path(&raw) else {
            return Err(format!("the archive has an entry outside its root: {}", raw.display()));
        };
        let kind = entry.header().entry_type();
        if relative.as_os_str().is_empty() {
            if kind.is_dir() {
                continue;
            }
            return Err("the archive has an entry without a name".into());
        }
        let parent = relative.parent().unwrap_or(Path::new(""));
        match kind {
            tar::EntryType::Directory => {
                directories(root, &relative)?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let size = entry.header().size().map_err(|e| format!("{}: {e}", relative.display()))?;
                bytes = bytes.saturating_add(size);
                if bytes > limits.bytes {
                    return Err(format!("the source is larger than {} bytes unpacked", limits.bytes));
                }
                let executable = entry.header().mode().is_ok_and(|m| m & 0o111 != 0);
                let dir = directories(root, parent)?;
                let name = relative.file_name().ok_or("an entry has no file name")?;
                // `create_new` never follows a link and never replaces an entry.
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(if executable { 0o755 } else { 0o644 })
                    .open(dir.join(name))
                    .map_err(|e| format!("cannot write {}: {e}", relative.display()))?;
                let copied = std::io::copy(&mut (&mut entry).take(size), &mut file)
                    .map_err(|e| format!("cannot write {}: {e}", relative.display()))?;
                if copied != size {
                    return Err(format!("the archive ends inside {}", relative.display()));
                }
            }
            tar::EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .map_err(|e| format!("{}: {e}", relative.display()))?
                    .ok_or_else(|| format!("{}: a link without target", relative.display()))?
                    .into_owned();
                if !link_stays_inside(&relative, &target) {
                    return Err(format!("the link {} points outside the source", relative.display()));
                }
                let dir = directories(root, parent)?;
                let name = relative.file_name().ok_or("an entry has no file name")?;
                std::os::unix::fs::symlink(&target, dir.join(name))
                    .map_err(|e| format!("cannot create the link {}: {e}", relative.display()))?;
            }
            // PAX and GNU extension records are consumed by the reader.
            tar::EntryType::XGlobalHeader
            | tar::EntryType::XHeader
            | tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink => {}
            _ => {
                return Err(format!(
                    "the archive has an entry that is no file, directory or link: {}",
                    relative.display()
                ));
            }
        }
    }
    Ok(bytes)
}

/// Unpacks the downloaded `tar.zst` file.
pub fn unpack_zst(archive: &Path, root: &Path, limits: Limits) -> Result<u64, String> {
    let file = std::fs::File::open(archive).map_err(|e| format!("cannot open the source archive: {e}"))?;
    let decoder = ruzstd::decoding::StreamingDecoder::new(BufReader::new(file))
        .map_err(|e| format!("not a zstd archive: {e}"))?;
    unpack(decoder, root, limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { bytes: 1024 * 1024, entries: 1000 };

    enum Item<'a> {
        File(&'a str, &'a [u8], u32),
        Dir(&'a str),
        Link(&'a str, &'a str),
        Hard(&'a str, &'a str),
        Fifo(&'a str),
    }

    /// A tar with raw entry names (the `tar` crate's safe setters refuse `..`).
    fn tar_of(items: &[Item]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for item in items {
            let mut header = tar::Header::new_ustar();
            let (name, kind, data, link): (&str, tar::EntryType, &[u8], Option<&str>) = match item {
                Item::File(name, data, mode) => {
                    header.set_mode(*mode);
                    (name, tar::EntryType::Regular, data, None)
                }
                Item::Dir(name) => (name, tar::EntryType::Directory, b"", None),
                Item::Link(name, target) => (name, tar::EntryType::Symlink, b"", Some(target)),
                Item::Hard(name, target) => (name, tar::EntryType::Link, b"", Some(target)),
                Item::Fifo(name) => (name, tar::EntryType::Fifo, b"", None),
            };
            header.set_entry_type(kind);
            header.set_size(data.len() as u64);
            let bytes = name.as_bytes();
            header.as_old_mut().name[..bytes.len()].copy_from_slice(bytes);
            if let Some(target) = link {
                let bytes = target.as_bytes();
                header.as_old_mut().linkname[..bytes.len()].copy_from_slice(bytes);
            }
            header.set_cksum();
            builder.append(&header, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn attempt(items: &[Item]) -> (tempfile::TempDir, PathBuf, Result<u64, String>) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("src");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(tmp.path().join("outside.txt"), "untouched").unwrap();
        let result = unpack(&tar_of(items)[..], &root, LIMITS);
        (tmp, root, result)
    }

    #[test]
    fn files_directories_and_inner_links() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, root, result) = attempt(&[
            Item::Dir("./"),
            Item::Dir("apps/"),
            Item::File("apps/web/index.html", b"<html>", 0o644),
            Item::File("./run.sh", b"#!/bin/sh\n", 0o4755),
            Item::Link("apps/web/alias.html", "index.html"),
            Item::Link("apps/up", "../run.sh"),
            Item::File("oxarium.toml", b"", 0o600),
        ]);
        assert_eq!(result, Ok(16));
        assert_eq!(std::fs::read(root.join("apps/web/index.html")).unwrap(), b"<html>");
        assert_eq!(std::fs::read(root.join("apps/web/alias.html")).unwrap(), b"<html>");
        assert_eq!(std::fs::read(root.join("apps/up")).unwrap(), b"#!/bin/sh\n");
        // Executable or not; no setuid bit, no private modes.
        let mode = |name: &str| std::fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o7777;
        assert_eq!((mode("run.sh") & !0o022, mode("oxarium.toml") & !0o022), (0o755, 0o644));
    }

    #[test]
    fn nothing_is_written_outside_the_root() {
        let cases: Vec<(&str, Vec<Item>)> = vec![
            ("parent", vec![Item::File("../outside.txt", b"x", 0o644)]),
            ("parent inside", vec![Item::File("a/../../outside.txt", b"x", 0o644)]),
            ("absolute", vec![Item::File("/tmp/oxarium-builder-test-abs", b"x", 0o644)]),
            ("absolute link", vec![Item::Link("etc", "/etc")]),
            ("link up", vec![Item::Link("up", "..")]),
            ("link up from a directory", vec![Item::Link("a/b/up", "../../../outside.txt")]),
            (
                "through a link",
                vec![Item::Link("a", "."), Item::Link("a/b", ".."), Item::File("a/b/outside.txt", b"x", 0o644)],
            ),
            ("over a link", vec![Item::Link("f", "g"), Item::File("f", b"x", 0o644)]),
            (
                "into a linked directory",
                vec![Item::Dir("real"), Item::Link("alias", "real"), Item::File("alias/f", b"x", 0o644)],
            ),
            ("directory over a link", vec![Item::Dir("real"), Item::Link("alias", "real"), Item::Dir("alias/sub")]),
            ("twice", vec![Item::File("f", b"x", 0o644), Item::File("f", b"y", 0o644)]),
            ("hard link", vec![Item::File("f", b"x", 0o644), Item::Hard("g", "f")]),
            ("hard link out", vec![Item::Hard("g", "../outside.txt")]),
            ("fifo", vec![Item::Fifo("pipe")]),
            ("file under a file", vec![Item::File("f", b"x", 0o644), Item::File("f/g", b"y", 0o644)]),
        ];
        for (what, items) in cases {
            let (tmp, _root, result) = attempt(&items);
            assert!(result.is_err(), "{what}: {result:?}");
            assert_eq!(std::fs::read(tmp.path().join("outside.txt")).unwrap(), b"untouched", "{what}");
            let names: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(names.len(), 2, "{what}: {names:?}");
        }
        assert!(!Path::new("/tmp/oxarium-builder-test-abs").exists());
    }

    #[test]
    fn limits_and_damage() {
        let big = vec![0u8; 600 * 1024];
        let (_t, _r, result) = attempt(&[Item::File("a", &big, 0o644), Item::File("b", &big, 0o644)]);
        assert!(result.unwrap_err().contains("larger than"));
        let tmp = tempfile::tempdir().unwrap();
        let many = tar_of(&[Item::Dir("a"), Item::Dir("b"), Item::Dir("c")]);
        assert!(
            unpack(&many[..], tmp.path(), Limits { bytes: 10, entries: 2 })
                .unwrap_err()
                .contains("more than 2 entries")
        );
        let cut = tar_of(&[Item::File("a", b"0123456789", 0o644)]);
        let tmp = tempfile::tempdir().unwrap();
        assert!(unpack(&cut[..515], tmp.path(), LIMITS).is_err());
        assert!(
            unpack(
                &b"not a tar archive at all, just text that is long enough to be read as a header block"[..],
                tmp.path(),
                LIMITS
            )
            .is_err()
        );
    }

    #[test]
    fn zstd_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let tar = tar_of(&[Item::File("index.html", b"<html>", 0o644)]);
        let packed = ruzstd::encoding::compress_to_vec(&tar[..], ruzstd::encoding::CompressionLevel::Fastest);
        std::fs::write(tmp.path().join("a.tar.zst"), packed).unwrap();
        let root = tmp.path().join("src");
        std::fs::create_dir(&root).unwrap();
        assert_eq!(unpack_zst(&tmp.path().join("a.tar.zst"), &root, LIMITS), Ok(6));
        assert_eq!(std::fs::read(root.join("index.html")).unwrap(), b"<html>");
        std::fs::write(tmp.path().join("b.tar.zst"), b"plain").unwrap();
        assert!(unpack_zst(&tmp.path().join("b.tar.zst"), &root, LIMITS).is_err());
    }

    #[test]
    fn links() {
        for (link, target, inside) in [
            ("a", "b", true),
            ("a/b", "../c", true),
            ("a/b", "../../c", false),
            ("a", "..", false),
            ("a", "/etc", false),
            ("a/b/c", "../../d/../e", true),
            ("a/b/c", "../../../e", false),
            ("a", "./b/../c", true),
        ] {
            assert_eq!(link_stays_inside(Path::new(link), Path::new(target)), inside, "{link} -> {target}");
        }
    }
}
