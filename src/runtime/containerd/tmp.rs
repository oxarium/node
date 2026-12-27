//! The `/tmp` of an app in gVisor, on the server's disk.
//!
//! Where an image has nothing in `/tmp`, gVisor gives the sandbox one of its own. It lies in memory:
//! what an app puts there counts as its memory, and a file that is larger than what the app may use
//! ends the app. So the agent brings one. For the app it is the same, a file system of its sandbox
//! that is empty at every start; but the content lies in one file on the disk, and what the kernel
//! holds of that file it can write out and drop when the app needs the room.
//!
//! In the spec it is a mount with gVisor's hints (`dev.gvisor.spec.mount.<name>.<field>`): its source
//! is a folder of the container's own, where runsc makes the file at the start and removes it at the
//! end. What a killed sandbox leaves there goes before the next start.
//!
//! An app that mounts something at `/tmp`, or in it, keeps that, and an image that has files there
//! keeps them: gVisor puts nothing over them, and `/tmp` is then a part of the container's root,
//! which lies on the disk.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::storage::tree;

const PATH: &str = "/tmp";

/// Where the apps' `/tmp` lies.
#[derive(Clone, Debug)]
pub struct Tmp {
    /// Each container has a folder of its own in it.
    pub dir: PathBuf,
    /// An app gets no more than this into its `/tmp`: "no space left on device".
    pub bytes: u64,
}

impl Tmp {
    /// On the disk that has the agent's state.
    pub fn below(state_dir: &Path) -> Self {
        let (used, free) = crate::metrics::disk_usage(state_dir);
        Self { dir: state_dir.join("tmp"), bytes: crate::storage::tmp_limit(used.saturating_add(free)) }
    }

    fn folder(&self, container_id: &str) -> PathBuf {
        self.dir.join(container_id)
    }

    fn make(&self, container_id: &str) -> io::Result<()> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(self.folder(container_id))
    }

    /// Puts it into the spec of a container that has none.
    pub fn add(&self, container_id: &str, spec: &mut Value) -> io::Result<()> {
        // Now, not only at the start: an older agent, which knows nothing of it, may start this container.
        self.make(container_id)?;
        let source = self.folder(container_id).to_string_lossy().into_owned();
        if let Some(mounts) = spec["mounts"].as_array_mut() {
            mounts.push(json!({
                "destination": PATH,
                "type": "bind",
                "source": source,
                "options": ["rbind", "nosuid", "nodev", "rw"]
            }));
        }
        let hints = [
            ("source", source),
            ("type", "tmpfs".to_owned()),
            ("share", "container".to_owned()),
            ("options", format!("mode=1777,uid=0,gid=0,size={}", self.bytes)),
        ];
        for (field, value) in hints {
            spec["annotations"][format!("dev.gvisor.spec.mount.tmp.{field}")] = value.into();
        }
        Ok(())
    }

    /// For the next start: the folder is there, and nothing is in it.
    pub fn renew(&self, container_id: &str) -> io::Result<()> {
        self.make(container_id)?;
        self.clear(container_id)
    }

    /// Removes what a sandbox has left.
    pub fn clear(&self, container_id: &str) -> io::Result<()> {
        match fs::read_dir(self.folder(container_id)) {
            Ok(files) => files.into_iter().try_for_each(|file| fs::remove_file(file?.path())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Removes the folder with the container.
    pub fn remove(&self, container_id: &str) -> io::Result<()> {
        match fs::remove_dir_all(self.folder(container_id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// Whether something is mounted at `/tmp` or in it.
pub fn is_taken(spec: &Value) -> bool {
    let mounts = spec["mounts"].as_array().map(Vec::as_slice).unwrap_or_default();
    mounts.iter().filter_map(|mount| mount["destination"].as_str()).any(|at| Path::new(at).starts_with(PATH))
}

/// Whether an image has nothing in `/tmp`; `root` has its files. One where that cannot be told keeps what it has.
pub fn is_free(root: &Path) -> bool {
    let place = tree::open_dir(root).and_then(|root| tree::open_in(root, Path::new(PATH)));
    place.and_then(|dir| dir.map_or(Ok(true), |dir| tree::is_empty(&dir))).unwrap_or(false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn tmp(dir: &Path) -> Tmp {
        Tmp { dir: dir.join("state/tmp"), bytes: 5 << 30 }
    }

    #[test]
    fn the_spec_gets_a_file_system_of_the_sandboxs_own_on_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = tmp(dir.path());
        let mut spec = json!({
            "annotations": { "io.kubernetes.cri.container-type": "sandbox" },
            "mounts": [{ "destination": "/proc" }]
        });
        tmp.add("i-1", &mut spec).unwrap();
        let folder = dir.path().join("state/tmp/i-1");
        assert_eq!(folder.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        let folder = folder.to_str().unwrap();
        let expected = json!({
            "annotations": {
                "io.kubernetes.cri.container-type": "sandbox",
                "dev.gvisor.spec.mount.tmp.source": folder,
                "dev.gvisor.spec.mount.tmp.type": "tmpfs",
                "dev.gvisor.spec.mount.tmp.share": "container",
                "dev.gvisor.spec.mount.tmp.options": "mode=1777,uid=0,gid=0,size=5368709120"
            },
            "mounts": [
                { "destination": "/proc" },
                { "destination": "/tmp", "type": "bind", "source": folder,
                  "options": ["rbind", "nosuid", "nodev", "rw"] }
            ]
        });
        assert_eq!(spec, expected);
        assert!(is_taken(&spec), "it gets none twice");
    }

    #[test]
    fn what_an_app_mounts_there_is_its_own() {
        for (at, taken) in [("/tmp", true), ("/tmp/cache", true), ("/tmpfiles", false), ("/var/tmp", false)] {
            assert_eq!(
                is_taken(&json!({ "mounts": [{ "destination": "/proc" }, { "destination": at }] })),
                taken,
                "{at}"
            );
        }
        assert!(!is_taken(&json!({})));
    }

    #[test]
    fn an_image_with_files_there_keeps_them() {
        let dir = tempfile::tempdir().unwrap();
        let image = |name: &str| {
            let root = dir.path().join(name);
            fs::create_dir_all(root.join("var/tmp")).unwrap();
            root
        };
        assert!(is_free(&image("without")));
        let empty = image("empty");
        fs::create_dir(empty.join("tmp")).unwrap();
        assert!(is_free(&empty));
        fs::write(empty.join("tmp/.cache"), "").unwrap();
        assert!(!is_free(&empty));
        let link = image("link");
        symlink("/var/tmp", link.join("tmp")).unwrap();
        assert!(is_free(&link));
        fs::write(link.join("var/tmp/file"), "").unwrap();
        assert!(!is_free(&link));
        let file = image("file");
        fs::write(file.join("tmp"), "").unwrap();
        assert!(!is_free(&file));
        assert!(!is_free(&dir.path().join("nowhere")));
    }

    #[test]
    fn nothing_of_a_sandbox_is_there_for_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = tmp(dir.path());
        let names = |id: &str| fs::read_dir(tmp.folder(id)).map(Iterator::count).map_err(|e| e.kind());
        tmp.renew("i-1").unwrap();
        fs::write(tmp.folder("i-1").join(".gvisor.filestore.i-1"), "of the one before").unwrap();
        tmp.renew("i-1").unwrap();
        assert_eq!(names("i-1"), Ok(0));
        fs::write(tmp.folder("i-1").join(".gvisor.filestore.i-1"), "of a killed one").unwrap();
        tmp.clear("i-1").unwrap();
        assert_eq!(names("i-1"), Ok(0));
        tmp.remove("i-1").unwrap();
        assert_eq!(names("i-1"), Err(io::ErrorKind::NotFound));
        // Neither is an error: other containers have no such folder.
        tmp.clear("i-2").unwrap();
        tmp.remove("i-2").unwrap();
    }
}
