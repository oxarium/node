//! The container of a sandbox ([`crate::sandbox`]). It is made once and started once, and its first process is the agent's
//! own program, mounted into the files of the image.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use prost_types::Any;

use super::api::containerd::types::Mount;
use super::image::Whom;
use super::spec::ProcessIdentity;
use super::{
    Containerd, FILESTORE, OomRules, RUNSC_SHIM, SPEC_TYPE_URL, containers, make_volatile, remove_stale_filestore,
    rootfs, settle, spec, tmp, volatile_supported,
};
use crate::runtime::{
    LABEL_ADDRESS, LABEL_GENERATION, LABEL_INSTANCE, LABEL_KIND, LABEL_MANAGED, LABEL_SANDBOX, LABEL_USER,
    RuntimeError, SandboxCreated, SandboxRequest, WorkloadKind,
};
use crate::sandbox::KEEPS_TMP;
use crate::validate::Sandbox;

impl Containerd {
    pub(super) async fn make_sandbox(&self, request: &SandboxRequest) -> Result<SandboxCreated, RuntimeError> {
        let id = crate::sandbox::container_id(&request.instance_id);
        let config = self.resolve(request.image.as_str()).await?;
        let chain_id = config.chain_id().map_err(RuntimeError::Image)?;
        let process = config.process();
        process.check_size().map_err(RuntimeError::Invalid)?;
        let lease = format!("oxarium-create-{id}");
        self.create_lease(&lease).await?;
        let made = async {
            self.prepare_rootfs(&id, &chain_id, &lease).await?;
            let mounts = self.rootfs_mounts(&id).await?;
            let folder = written_to(&mounts);
            let whom = Whom::AsDocker {
                user: process.user.as_deref().unwrap_or_default().trim().to_owned(),
                groups: Vec::new(),
            };
            let target = self.config.run_dir.join("views").join(&id);
            let image = rootfs::image_of(mounts);
            let tmp = folder.clone();
            let ready = tokio::task::spawn_blocking(move || make_ready(&image, &target, &whom, tmp.as_deref())).await;
            let ProcessIdentity { uid, gid, groups } = ready.map_err(|e| RuntimeError::Other(e.to_string()))??;
            let spec = spec::sandbox(request, &self.config.program, &crate::cgroup::path_of(&id));
            let container = container(request, &id, (uid, gid), &spec, &self.config.snapshotter);
            self.record(container, &lease).await?;
            let env = spec::environment(&process, &BTreeMap::new());
            let env = env.iter().filter_map(|entry| entry.split_once('='));
            Ok(SandboxCreated {
                uid,
                gid,
                groups,
                env: env.map(|(name, value)| (name.to_owned(), value.to_owned())).collect(),
                written: folder.map(|folder| folder.join(format!("{FILESTORE}{id}"))),
            })
        }
        .await;
        self.delete_lease(&lease).await;
        made
    }

    pub(super) async fn start_made_sandbox(&self, id: &str, pipes: &[PathBuf; 3]) -> Result<u32, RuntimeError> {
        self.clear_cut_off(id).await?;
        self.ending.forget(id);
        let mut mounts = self.rootfs_mounts(id).await?;
        // It never starts again on what it has written.
        if volatile_supported() {
            make_volatile(&mut mounts);
        }
        remove_stale_filestore(&mounts, id);
        // runsc would take it for its own if it made it, and could not remove it while others are in it.
        let all = self.config.cgroup_root.join(crate::cgroup::CONTAINERS);
        let _ = fs::create_dir_all(crate::sandbox::group::dir(&all));
        let rules = OomRules { score_adj: Some(spec::OOM_SCORE_ADJ_REPEATABLE), group: true };
        self.run_task(id, mounts, pipes.each_ref().map(|pipe| pipe.display().to_string()), true, rules).await
    }
}

/// The folder on the server that gets what a container writes.
fn written_to(mounts: &[Mount]) -> Option<PathBuf> {
    mounts.iter().find_map(|mount| {
        let upper = mount.options.iter().find_map(|option| option.strip_prefix("upperdir="));
        let alone = (mount.r#type == "bind").then_some(mount.source.as_str());
        upper.or(alone).map(PathBuf::from)
    })
}

/// Finds the user that the image says, and keeps gVisor from giving the sandbox another `/tmp`. `written` is where the
/// container's own files go: nobody has run in it yet.
fn make_ready(
    image: &[Mount],
    target: &Path,
    whom: &Whom,
    written: Option<&Path>,
) -> Result<ProcessIdentity, RuntimeError> {
    let look = |root: &Path| (settle(Some(root), whom, &[]), tmp::is_free(root));
    let (user, is_free) = rootfs::with_view(image, target, look)
        .map_err(|e| RuntimeError::Other(format!("cannot read the image's files: {e}")))?;
    if let Some(written) = written.filter(|_| is_free) {
        keep_tmp(written).map_err(|e| RuntimeError::Other(format!("cannot make its /tmp: {e}")))?;
    }
    user
}

/// Puts the one file into a `/tmp` that has none ([`KEEPS_TMP`]).
fn keep_tmp(written: &Path) -> io::Result<()> {
    let file = written.join(KEEPS_TMP.trim_start_matches('/'));
    let folder = file.parent().unwrap_or(written);
    match fs::create_dir(folder) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => fs::set_permissions(folder, fs::Permissions::from_mode(0o1777))?,
    }
    let no_link = nix::fcntl::OFlag::O_NOFOLLOW.bits();
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600).custom_flags(no_link).open(&file).map(drop)
}

/// What containerd is to know of it.
fn container(
    request: &SandboxRequest,
    id: &str,
    (uid, gid): (u32, u32),
    spec: &serde_json::Value,
    snapshotter: &str,
) -> containers::Container {
    let labels = [
        (LABEL_MANAGED, "true".to_owned()),
        (LABEL_INSTANCE, request.instance_id.clone()),
        (LABEL_GENERATION, "0".to_owned()),
        (LABEL_SANDBOX, Sandbox::Gvisor.as_str().to_owned()),
        (LABEL_KIND, WorkloadKind::Sandbox.as_str().to_owned()),
        (LABEL_USER, format!("{uid}:{gid}")),
        (LABEL_ADDRESS, request.address.to_string()),
    ];
    containers::Container {
        id: id.to_owned(),
        labels: labels.map(|(name, value)| (name.to_owned(), value)).into(),
        image: request.image.as_str().to_owned(),
        runtime: Some(containers::container::Runtime { name: RUNSC_SHIM.to_owned(), options: None }),
        spec: Some(Any { type_url: SPEC_TYPE_URL.to_owned(), value: spec.to_string().into_bytes() }),
        snapshotter: snapshotter.to_owned(),
        snapshot_key: id.to_owned(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use serde_json::{Value, json};

    use super::super::observed;
    use super::*;
    use crate::runtime::WorkloadKey;
    use crate::sandbox::spec::Resources;
    use crate::validate::ImageRef;

    fn request() -> SandboxRequest {
        let image = format!("registry.example.com/python@sha256:{}", "a".repeat(64));
        SandboxRequest {
            instance_id: "0190a1b2-0000-7000-8000-000000000001".to_owned(),
            image: image.parse::<ImageRef>().unwrap_or_else(|e| panic!("{e}")),
            resources: Resources { cpu_millis: 1500, memory_bytes: 512 << 20, disk_bytes: 1 << 30, pids: 512 },
            address: Ipv4Addr::new(10, 96, 7, 9),
            netns_path: "/run/oxarium-node/netns/s".into(),
            etc_dir: "/run/oxarium-node/sandboxes/1/etc".into(),
        }
    }

    #[test]
    fn a_sandbox_gets_its_limits_and_nothing_that_is_secret() {
        let spec = spec::sandbox(&request(), Path::new("/opt/oxarium/oxarium-node"), "/oxarium/sandboxes/s-1");
        let at = |pointer: &str| spec.pointer(pointer).cloned().unwrap_or(Value::Null);
        assert_eq!(at("/process/args"), json!(["/.oxarium/inside", "inside"]));
        assert_eq!((at("/process/env"), at("/process/noNewPrivileges")), (json!([]), json!(true)));
        let program = json!({
            "destination": "/.oxarium/inside", "type": "bind", "source": "/opt/oxarium/oxarium-node",
            "options": ["bind", "nosuid", "nodev", "ro"]
        });
        assert!(at("/mounts").as_array().is_some_and(|mounts| mounts.contains(&program)));
        // What it may hold and write, and how many processes it may have: each user in it, and all of them.
        assert_eq!(
            (at("/linux/resources/memory/limit"), at("/linux/resources/memory/swap")),
            (json!(512 << 20), json!(512 << 20))
        );
        assert_eq!(
            (at("/linux/resources/cpu/quota"), at("/linux/resources/cpu/period")),
            (json!(150_000), json!(100_000))
        );
        assert_eq!(at("/annotations/dev.gvisor.spec.rootfs.options"), json!("size=1073741824"));
        assert_eq!(at("/process/rlimits/1"), json!({ "type": "RLIMIT_NPROC", "hard": 512, "soft": 512 }));
        assert_eq!(at("/linux/resources/pids/limit"), json!(2048));
        // It goes before an app when the server has no memory left, and as a whole.
        assert_eq!(
            (at("/process/oomScoreAdj"), at("/linux/resources/unified/memory.oom.group")),
            (json!(700), json!("1"))
        );
        assert_eq!(at("/linux/namespaces/5"), json!({ "type": "network", "path": "/run/oxarium-node/netns/s" }));
        let rights = at("/process/capabilities/bounding").as_array().cloned().unwrap_or_default();
        assert!(!rights.contains(&json!("CAP_NET_RAW")) && !rights.contains(&json!("CAP_SYS_ADMIN")));
    }

    #[test]
    fn the_container_of_a_sandbox_is_found_again() {
        let request = request();
        let id = crate::sandbox::container_id(&request.instance_id);
        let made = container(&request, &id, (1000, 100), &json!({}), "overlayfs");
        let found = observed(&made).unwrap_or_else(|| panic!("it is not ours"));
        assert_eq!((found.kind, found.sandbox, found.key.generation), (WorkloadKind::Sandbox, Sandbox::Gvisor, 0));
        assert_eq!((found.container_id.as_str(), found.key.instance_id), (id.as_str(), request.instance_id.clone()));
        assert_eq!((found.address, found.user), (Some(request.address), Some((1000, 100))));
        // Another agent's, or somebody's who uses our labels.
        for id in ["s-1".to_owned(), WorkloadKey::new(request.instance_id.clone(), 0).container_id()] {
            assert_eq!(observed(&containers::Container { id, ..made.clone() }), None);
        }
    }

    #[test]
    fn one_file_keeps_the_tmp_of_a_sandbox_on_the_disk() {
        let written = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        for _ in 0..2 {
            keep_tmp(written.path()).unwrap_or_else(|e| panic!("{e}"));
        }
        let tmp = fs::metadata(written.path().join("tmp")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tmp.permissions().mode() & 0o7777, 0o1777);
        assert!(!tmp::is_free(written.path()));
    }

    #[test]
    fn what_a_container_writes_goes_into_one_folder() {
        let mount = |kind: &str, source: &str, options: &[&str]| Mount {
            r#type: kind.to_owned(),
            source: source.to_owned(),
            options: options.iter().map(|&option| option.to_owned()).collect(),
            ..Mount::default()
        };
        let overlay = mount("overlay", "overlay", &["workdir=/s/9/work", "upperdir=/s/9/fs", "lowerdir=/s/8/fs"]);
        assert_eq!(written_to(&[overlay]), Some("/s/9/fs".into()));
        assert_eq!(written_to(&[mount("bind", "/s/9/fs", &["rbind", "rw"])]), Some("/s/9/fs".into()));
        assert_eq!(written_to(&[mount("overlay", "overlay", &["lowerdir=/s/8/fs:/s/7/fs"])]), None);
    }
}
