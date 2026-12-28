//! containerd runtime driver (containerd 2.x gRPC API).
//!
//! * Pulls through the Transfer service (fetch + unpack into the snapshotter
//!   in one call).
//! * Resolves the image's platform manifest and config from the content
//!   store, prepares a writable snapshot on the layer chain id and creates
//!   the container with an OCI spec built by [`spec`].
//! * Tasks use the runc shim (`io.containerd.runc.v2`) or, for `gvisor`,
//!   the runsc shim (`io.containerd.runsc.v1`) when it is installed.
//! * Stdout/stderr go to two log files written by the shim itself (plain
//!   paths of files the agent creates first), so the agent holds no pipes
//!   and can restart without touching workloads.
//! * Everything lives in a dedicated namespace (default `oxarium`) and carries
//!   `oxarium.managed=true`; nothing else is ever listed or modified.

mod api;
mod channel;
mod direct;
mod health;
pub mod image;
mod processes;
mod rootfs;
mod sandbox;
mod sentry;
mod shim;
pub mod spec;
mod tmp;

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use prost::Message;
use prost_types::Any;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tonic::Code;

use self::api::containerd::services::containers::v1 as containers;
use self::api::containerd::services::content::v1 as content;
use self::api::containerd::services::events::v1 as events;
use self::api::containerd::services::images::v1 as images;
use self::api::containerd::services::leases::v1 as leases;
use self::api::containerd::services::snapshots::v1 as snapshots;
use self::api::containerd::services::tasks::v1 as tasks;
use self::api::containerd::services::transfer::v1 as transfer;
use self::api::containerd::services::version::v1 as version;
use self::api::containerd::types::Platform;
use self::api::containerd::types::transfer::{ImageStore, OciRegistry, RegistryResolver, UnpackConfiguration};
use self::api::containerd::v1::types::Status as ProcStatus;
use self::channel::UdsChannel;
use self::health::Runsc;
use self::image::{ImageConfig, ImageUser, Resolved, Whom};
use self::sentry::ExitCodes;

/// The kernel's start time of a live process (`None` once it is gone).
pub(crate) use self::direct::start_time;
use super::{
    CreateRequest, Created, ExecOutput, ExecRequest, Helper, LABEL_ADDRESS, LABEL_GENERATION, LABEL_INSTANCE,
    LABEL_KIND, LABEL_MANAGED, LABEL_SANDBOX, LABEL_SERVICE, LABEL_SPEC_HASH, LABEL_STOP_GRACE, LABEL_STOP_SIGNAL,
    LABEL_USER, LABEL_VOLUME, LABEL_VOLUMES, MountedVolume, ObservedApp, ObservedWorkload, PullAuth, RuntimeDriver,
    RuntimeError, SandboxCreated, SandboxRequest, TaskState, TaskStatus, VolumeMount, WorkloadKey, WorkloadKind,
};
use crate::app::container::{self, Container};
use crate::named::Named;
use crate::storage::tree;
use crate::validate::{ImageRef, Sandbox};

pub use self::direct::Launcher;
use self::direct::{Direct, Streams};
pub use self::tmp::Tmp;

const SIGTERM: u32 = 15;
const SIGKILL: u32 = 9;
const TIMED_OUT: &str = "containerd call timed out";
/// How long a process that was started beside a container's first one has to be gone after SIGKILL.
const EXEC_END: Duration = Duration::from_secs(10);
const SPEC_TYPE_URL: &str = "types.containerd.io/opencontainers/runtime-spec/1/Spec";
const PROCESS_TYPE_URL: &str = "types.containerd.io/opencontainers/runtime-spec/1/Process";
const RUNC_SHIM: &str = "io.containerd.runc.v2";
/// On a container whose task the agent runs with runc itself
/// ([`direct`]), value `runc`.
const LABEL_RUNNER: &str = "oxarium.runner";
const RUNSC_SHIM: &str = "io.containerd.runsc.v1";
const RUNSC_SHIM_BINARY: &str = "containerd-shim-runsc-v1";
const MAX_BLOB: usize = 4 * 1024 * 1024;
const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const PULL_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Task deletion is not cancelled early: containerd cancels a delete with
/// its caller and can leave the shim and bundle behind (the task is gone
/// from `Get` but `Create` reports it as existing).
const DELETE_TIMEOUT: Duration = Duration::from_secs(180);
/// How long the runtime may take to note that a container has ended, usually some milliseconds.
const KILL_NOTE_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a task has to be gone after SIGKILL.
const KILLED_EXIT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long every process of a task may be gone before its shim says that the task has ended. Usually that is some
/// milliseconds.
const SHIM_TELLS_WITHIN: Duration = Duration::from_secs(5);
/// And how long it may take after that to delete the task.
const SHIM_DELETES_WITHIN: Duration = Duration::from_secs(10);
/// containerd cleans up after a shim that is gone, and gives itself five seconds for it.
const SHIM_CLEANED_WITHIN: Duration = Duration::from_secs(6);
/// The pauses between the rounds over a started task's processes
/// ([`hold_oom_rules`]): a gVisor sandbox starts its helpers right after it.
const OOM_RULE_ROUNDS_MS: [u64; 5] = [0, 20, 100, 400, 1500];

#[derive(Clone, Debug)]
pub struct ContainerdConfig {
    pub socket: PathBuf,
    pub namespace: String,
    pub snapshotter: String,
    pub log_dir: PathBuf,
    pub run_dir: PathBuf,
    pub shim_search_path: Vec<PathBuf>,
    pub cgroup_root: PathBuf,
    /// Registries (`host[:port]`) pulled from over plain HTTP. Dev only.
    pub insecure_registries: Vec<String>,
    /// containerd's hosts directory (`<dir>/<host[:port]>/hosts.toml`) for
    /// the registries that have one: the registry on a self-hosted server
    /// is pulled over loopback under its public name.
    pub registry_hosts_dir: Option<PathBuf>,
    /// Run the tasks of host-network system containers (the routers) with
    /// runc directly, without a shim ([`direct`]); `None`: every task has
    /// a shim.
    pub direct_runc: Option<Launcher>,
    /// The agent's own program, for its helpers. It has to run without any library.
    pub program: PathBuf,
    /// `None`: what an app in gVisor puts into `/tmp` counts as its memory ([`tmp`]).
    pub tmp: Option<Tmp>,
}

pub struct Containerd {
    channel: UdsChannel,
    config: ContainerdConfig,
    direct: Option<Direct>,
    /// Runs helpers, whether or not the agent runs any other task itself. `None`: there is no runc.
    helpers: Option<Direct>,
    /// Held while volumes are filled: a node copies for one container at a time.
    fills: tokio::sync::Mutex<()>,
    ending: processes::Ending,
    starts: Named<tokio::sync::Mutex<()>>,
    exit_codes: ExitCodes,
    /// Runs health commands in gVisor sandboxes. `None`: it is not there, and containerd runs them all.
    runsc: Option<Arc<Runsc>>,
    /// Whether what was there before the agent has its place ([`Containerd::place`]).
    placed: AtomicBool,
}

fn status(e: tonic::Status) -> RuntimeError {
    let message = e.message().chars().take(500).collect::<String>();
    match e.code() {
        Code::NotFound => RuntimeError::NotFound(message),
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled => RuntimeError::Unavailable(message),
        Code::Unknown if message.contains("transport") || message.contains("connect") => {
            RuntimeError::Unavailable(message)
        }
        code => RuntimeError::Other(format!("containerd: {code:?}: {message}")),
    }
}

/// Whether a transfer failed on its way, and not by what the registry said. containerd has one code
/// for both, so its words have to do: all of them, since a signed address before them can be long.
fn broke_off(e: &tonic::Status) -> bool {
    const WORDS: &[&str] = &[
        "connection reset",
        "connection refused",
        "connection timed out",
        "network is unreachable",
        "no route to host",
        "broken pipe",
        "i/o timeout",
        "handshake timeout",
        "server misbehaving",
        "unexpected EOF",
        ": EOF",
        "http2: ",
        "stream error: ",
        "500 Internal Server Error",
        "502 Bad Gateway",
        "503 Service Unavailable",
        "504 Gateway Timeout",
    ];
    e.code() == Code::Unknown && WORDS.iter().any(|words| e.message().contains(words))
}

fn timestamp(ts: Option<&prost_types::Timestamp>) -> Option<OffsetDateTime> {
    let ts = ts?;
    if ts.seconds <= 0 {
        return None;
    }
    OffsetDateTime::from_unix_timestamp(ts.seconds).ok()
}

async fn with_timeout<T>(
    duration: Duration,
    fut: impl std::future::Future<Output = Result<T, tonic::Status>>,
) -> Result<T, RuntimeError> {
    match tokio::time::timeout(duration, fut).await {
        Ok(result) => result.map_err(status),
        Err(_) => Err(RuntimeError::Unavailable(TIMED_OUT.to_owned())),
    }
}

/// Whom a container runs as: `set` by the agent, else what `own` or the image says.
fn whom(set: Option<(u32, u32)>, own: Option<&Container>, image: Option<&str>) -> Whom {
    match (set, own) {
        (Some((uid, gid)), _) => Whom::Plain(ImageUser::Ids { uid, gid: Some(gid) }),
        (None, Some(own)) if own.user.is_some() || !own.groups.is_empty() || own.of_compose() => Whom::AsDocker {
            user: own.user.as_deref().or(image).unwrap_or_default().trim().to_owned(),
            groups: own.groups.clone(),
        },
        _ => Whom::Plain(image::parse_user(image)),
    }
}

/// The signal that asks the first process of an app's container to end.
fn stop_signal(own: &Container, image: &image::ProcessConfig) -> Option<u32> {
    let of_image = || image.stop_signal.as_deref().and_then(container::signal).unwrap_or(SIGTERM);
    own.stop_signal.or_else(|| own.of_compose().then(of_image))
}

/// Finds the user that a container runs as, and fills its volumes. `root` has the image's files,
/// when one of both needs them.
fn settle(root: Option<&Path>, user: &Whom, volumes: &[VolumeMount]) -> Result<spec::ProcessIdentity, RuntimeError> {
    let (passwd, groups) = match root {
        Some(root) if user.is_in_image() => rootfs::read_user_db(root)
            .map_err(|e| RuntimeError::Other(format!("cannot read the image's user database: {e}")))?,
        _ => Default::default(),
    };
    let user = user.find(&passwd, &groups).map_err(RuntimeError::Invalid)?;
    for VolumeMount { directory, volume } in volumes {
        let has = match root {
            Some(root) if volume.copy => {
                tree::open_dir(root).and_then(|root| tree::open_in(root, Path::new(&volume.path)))
            }
            _ => Ok(None),
        };
        has.and_then(|image| crate::storage::app::fill(directory, image.as_ref(), (user.uid, user.gid))).map_err(
            |e| {
                let message = format!("volume at {}: {e}", volume.path);
                match e.kind() {
                    // What the image has there is no other the next time.
                    std::io::ErrorKind::NotADirectory => {
                        RuntimeError::Invalid(format!("volume at {}: the image has a file there", volume.path))
                    }
                    std::io::ErrorKind::InvalidData => RuntimeError::Invalid(message),
                    _ => RuntimeError::Other(message),
                }
            },
        )?;
    }
    Ok(user)
}

fn request<T>(message: T, lease: Option<&str>) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    if let Some(lease) = lease
        && let Ok(value) = lease.parse()
    {
        request.metadata_mut().insert("containerd-lease", value);
    }
    request
}

impl Containerd {
    pub fn new(config: ContainerdConfig) -> Result<Self, RuntimeError> {
        let channel = UdsChannel::new(config.socket.clone(), &config.namespace)
            .map_err(|e| RuntimeError::Other(format!("containerd channel: {e}")))?;
        let direct = match &config.direct_runc {
            None => None,
            Some(launcher) => match Direct::find_runc(&config.shim_search_path) {
                Some(runc) => Some(Direct::new(runc, launcher.clone(), &config.run_dir)),
                None => {
                    tracing::warn!("runc not found in the shim search path; every task gets a shim");
                    None
                }
            },
        };
        let launcher = config.direct_runc.clone().unwrap_or_else(Launcher::found);
        let helpers = Direct::find_runc(&config.shim_search_path)
            .map(|runc| Direct::new(runc, launcher, &config.run_dir.join("helpers")));
        let runsc = config.shim_search_path.iter().map(|dir| dir.join("runsc")).find(|program| program.is_file());
        let runsc = runsc
            .map(|program| Runsc::new(program, &config.namespace, &config.run_dir, &config.cgroup_root))
            .transpose()
            .map_err(|e| RuntimeError::Other(format!("the directory of the health commands: {e}")))?;
        rootfs::clear_views(&config.run_dir.join("views"));
        Ok(Self {
            channel,
            config,
            direct,
            helpers,
            fills: Default::default(),
            ending: Default::default(),
            starts: Default::default(),
            exit_codes: Default::default(),
            runsc: runsc.map(Arc::new),
            placed: Default::default(),
        })
    }

    fn containers(&self) -> containers::containers_client::ContainersClient<UdsChannel> {
        containers::containers_client::ContainersClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_MESSAGE)
    }
    fn tasks(&self) -> tasks::tasks_client::TasksClient<UdsChannel> {
        tasks::tasks_client::TasksClient::new(self.channel.clone()).max_decoding_message_size(MAX_MESSAGE)
    }
    fn images(&self) -> images::images_client::ImagesClient<UdsChannel> {
        images::images_client::ImagesClient::new(self.channel.clone()).max_decoding_message_size(MAX_MESSAGE)
    }
    fn snapshots(&self) -> snapshots::snapshots_client::SnapshotsClient<UdsChannel> {
        snapshots::snapshots_client::SnapshotsClient::new(self.channel.clone())
    }
    fn content(&self) -> content::content_client::ContentClient<UdsChannel> {
        content::content_client::ContentClient::new(self.channel.clone())
    }
    fn leases(&self) -> leases::leases_client::LeasesClient<UdsChannel> {
        leases::leases_client::LeasesClient::new(self.channel.clone())
    }

    /// containerd's version (also a connectivity check at startup).
    pub async fn version(&self) -> Result<String, RuntimeError> {
        let mut client = version::version_client::VersionClient::new(self.channel.clone());
        let response = with_timeout(Duration::from_secs(5), client.version(())).await?;
        Ok(response.into_inner().version)
    }

    fn platform() -> Platform {
        Platform {
            os: "linux".to_owned(),
            architecture: image::host_architecture().to_owned(),
            variant: if image::host_architecture() == "arm64" { "v8".to_owned() } else { String::new() },
            os_version: String::new(),
        }
    }

    async fn read_blob(&self, digest: &str, size_hint: i64) -> Result<Vec<u8>, RuntimeError> {
        if !image::valid_digest(digest) {
            return Err(RuntimeError::Image(format!("invalid digest {digest:?}")));
        }
        if size_hint > MAX_BLOB as i64 {
            return Err(RuntimeError::Image(format!("blob {digest} is larger than {MAX_BLOB} bytes")));
        }
        let mut stream = with_timeout(
            CALL_TIMEOUT,
            self.content().read(content::ReadContentRequest { digest: digest.to_owned(), offset: 0, size: 0 }),
        )
        .await?
        .into_inner();
        let mut bytes = Vec::new();
        let read = async {
            while let Some(chunk) = stream.message().await? {
                bytes.extend_from_slice(&chunk.data);
                if bytes.len() > MAX_BLOB {
                    return Err(tonic::Status::resource_exhausted("blob too large"));
                }
            }
            Ok(())
        };
        with_timeout(CALL_TIMEOUT, read).await?;
        let actual = format!("sha256:{}", data_encoding::HEXLOWER.encode(&Sha256::digest(&bytes)));
        if actual != digest {
            return Err(RuntimeError::Image(format!("content digest mismatch for {digest}")));
        }
        Ok(bytes)
    }

    /// Image record → platform manifest → config.
    async fn resolve(&self, name: &str) -> Result<ImageConfig, RuntimeError> {
        let record = with_timeout(CALL_TIMEOUT, self.images().get(images::GetImageRequest { name: name.to_owned() }))
            .await?
            .into_inner()
            .image
            .ok_or_else(|| RuntimeError::NotFound(name.to_owned()))?;
        let target = record.target.ok_or_else(|| RuntimeError::Image(format!("{name} has no target")))?;
        let mut descriptor = image::Descriptor {
            media_type: target.media_type,
            digest: target.digest,
            size: target.size,
            platform: None,
        };
        // index → manifest → config: at most a few hops.
        for _ in 0..4 {
            let blob = self.read_blob(&descriptor.digest, descriptor.size).await?;
            match image::resolve_blob(&descriptor.media_type, &blob, image::host_architecture())
                .map_err(RuntimeError::Image)?
            {
                Resolved::Manifest(next) => descriptor = next,
                Resolved::Config(config) => {
                    let bytes = self.read_blob(&config.digest, config.size).await?;
                    return ImageConfig::parse(&bytes).map_err(RuntimeError::Image);
                }
            }
        }
        Err(RuntimeError::Image(format!("{name}: image index nesting is too deep")))
    }

    async fn snapshot_exists(&self, key: &str) -> Result<bool, RuntimeError> {
        let result = with_timeout(
            CALL_TIMEOUT,
            self.snapshots().stat(snapshots::StatSnapshotRequest {
                snapshotter: self.config.snapshotter.clone(),
                key: key.to_owned(),
            }),
        )
        .await;
        match result {
            Ok(_) => Ok(true),
            Err(RuntimeError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn create_lease(&self, id: &str) -> Result<(), RuntimeError> {
        let expire = OffsetDateTime::now_utc() + time::Duration::hours(1);
        let expire = expire.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
        let labels = HashMap::from([("containerd.io/gc.expire".to_owned(), expire)]);
        match with_timeout(CALL_TIMEOUT, self.leases().create(leases::CreateRequest { id: id.to_owned(), labels }))
            .await
        {
            Ok(_) => Ok(()),
            Err(RuntimeError::Other(m)) if m.contains("AlreadyExists") => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn delete_lease(&self, id: &str) {
        let _ =
            with_timeout(CALL_TIMEOUT, self.leases().delete(leases::DeleteRequest { id: id.to_owned(), sync: false }))
                .await;
    }

    /// Whom the container runs as, with its volumes made ready: both may need the image's files,
    /// which are mounted for that ([`rootfs::with_view`]).
    async fn user_and_volumes(
        &self,
        req: &CreateRequest,
        config: &image::ProcessConfig,
        chain_id: &str,
        lease: &str,
        id: &str,
    ) -> Result<spec::ProcessIdentity, RuntimeError> {
        let user = whom(req.user, req.spec.app.as_ref().map(|app| &app.container), config.user.as_deref());
        let volumes = req.volumes.clone();
        if !user.is_in_image() && volumes.is_empty() {
            return settle(None, &user, &volumes);
        }
        let view = format!("oxarium-view-{id}");
        let mounts = if user.is_in_image() || volumes.iter().any(|v| v.volume.copy) {
            Some(self.view(&view, chain_id, lease).await?)
        } else {
            None
        };
        let viewed = mounts.is_some();
        let turn = if volumes.is_empty() { None } else { Some(self.fills.lock().await) };
        let target = self.config.run_dir.join("views").join(id);
        let settled = tokio::task::spawn_blocking(move || match mounts {
            Some(mounts) => rootfs::with_view(&mounts, &target, |root| settle(Some(root), &user, &volumes))
                .unwrap_or_else(|e| Err(RuntimeError::Other(format!("cannot read the image's files: {e}")))),
            None => settle(None, &user, &volumes),
        })
        .await
        .map_err(|e| RuntimeError::Other(e.to_string()));
        drop(turn);
        if viewed {
            let _ = self.remove_snapshot(&view).await;
        }
        settled?
    }

    /// A read-only snapshot of an image's files. One that is there already was left by an agent
    /// that was ended while it had it.
    async fn view(
        &self,
        key: &str,
        chain_id: &str,
        lease: &str,
    ) -> Result<Vec<api::containerd::types::Mount>, RuntimeError> {
        let mut again = true;
        loop {
            let view = snapshots::ViewSnapshotRequest {
                snapshotter: self.config.snapshotter.clone(),
                key: key.to_owned(),
                parent: chain_id.to_owned(),
                labels: HashMap::new(),
            };
            match with_timeout(CALL_TIMEOUT, self.snapshots().view(request(view, Some(lease)))).await {
                Ok(response) => return Ok(response.into_inner().mounts),
                Err(RuntimeError::Other(m)) if again && m.contains("AlreadyExists") => {
                    again = false;
                    self.remove_snapshot(key).await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn remove_snapshot(&self, key: &str) -> Result<(), RuntimeError> {
        let remove =
            snapshots::RemoveSnapshotRequest { snapshotter: self.config.snapshotter.clone(), key: key.to_owned() };
        match with_timeout(CALL_TIMEOUT, self.snapshots().remove(remove)).await {
            Ok(_) | Err(RuntimeError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The files the shim appends the task's stdout and stderr to. The log
    /// collector ([`crate::logs`]) follows them.
    fn log_paths(&self, container_id: &str) -> [PathBuf; 2] {
        [crate::logs::collect::STDOUT_SUFFIX, crate::logs::collect::STDERR_SUFFIX]
            .map(|suffix| self.config.log_dir.join(format!("{container_id}{suffix}")))
    }

    /// The runtime (shim) name and the kind of a container, its OCI spec if
    /// the agent runs its task itself ([`direct`]), and what its spec says
    /// the kernel is to do at an OOM.
    async fn runtime_and_kind(
        &self,
        container_id: &str,
    ) -> Result<(Option<String>, WorkloadKind, Option<Vec<u8>>, OomRules), RuntimeError> {
        let container = with_timeout(
            CALL_TIMEOUT,
            self.containers().get(containers::GetContainerRequest { id: container_id.to_owned() }),
        )
        .await?
        .into_inner()
        .container;
        let kind =
            WorkloadKind::from_label(container.as_ref().and_then(|c| c.labels.get(LABEL_KIND)).map(String::as_str));
        let direct_spec = container
            .as_ref()
            .filter(|c| self.direct.is_some() && c.labels.get(LABEL_RUNNER).map(String::as_str) == Some("runc"))
            .and_then(|c| c.spec.as_ref())
            .map(|spec| spec.value.clone());
        let rules =
            container.as_ref().and_then(|c| c.spec.as_ref()).map(|s| OomRules::of(kind, &s.value)).unwrap_or_default();
        Ok((container.and_then(|c| c.runtime).map(|r| r.name), kind, direct_spec, rules))
    }

    /// The cgroup of a container's task, if it has one of its own where
    /// `create` puts it ([`crate::cgroup::dir_of`]). Never a path elsewhere:
    /// the id is one path component, and the directory is no link.
    fn own_cgroup(&self, container_id: &str) -> Option<PathBuf> {
        if container_id.is_empty() || container_id.contains('/') || container_id.starts_with('.') {
            return None;
        }
        let dir = crate::cgroup::dir_of(&self.config.cgroup_root, container_id);
        std::fs::symlink_metadata(&dir).ok().filter(std::fs::Metadata::is_dir).map(|_| dir)
    }

    /// Ends the task at once: `cgroup.kill` of its own cgroup, then the
    /// runtime's SIGKILL, then the wait. The kernel asks nothing inside the
    /// cgroup; the runtime does (runsc asks the sandbox through its control
    /// socket, and a sandbox that crawls at its memory limit or does not
    /// answer would hold the kill), so its answer is waited for only briefly:
    /// it just keeps the runtime's books right. A task without a cgroup of
    /// its own is killed by the runtime alone, as before.
    ///
    /// `false`: no process of it is left, and its shim does not say that it has ended. The shim of a sandbox that was
    /// created and never started, because the agent ended in between, does not know it.
    async fn kill_now(&self, container_id: &str, status: TaskStatus) -> Result<bool, RuntimeError> {
        if self.kill_by_kernel(container_id) {
            match tokio::time::timeout(KILL_NOTE_TIMEOUT, self.kill(container_id, 9)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::debug!(container = container_id, error = %e, "the runtime's kill after the cgroup's")
                }
                Err(_) => tracing::debug!(container = container_id, "the runtime did not answer its kill in time"),
            }
        } else {
            self.kill(container_id, 9).await?;
        }
        let patience = if status == TaskStatus::Created { Duration::ZERO } else { SHIM_TELLS_WITHIN };
        tokio::select! {
            biased;
            told = self.wait_exit(container_id, KILLED_EXIT_TIMEOUT) => {
                if told { Ok(true) } else { Err(RuntimeError::Other(format!("{container_id} did not exit after SIGKILL"))) }
            }
            () = self.empty_for(container_id, patience) => Ok(false),
        }
    }

    /// Until every process of the task has been gone for `patience`, as the kernel says. For ever, when one of them stays,
    /// or the task has no cgroup of its own.
    async fn empty_for(&self, container_id: &str, patience: Duration) {
        let is_empty = || self.own_cgroup(container_id).is_some_and(|dir| crate::cgroup::is_empty(&dir));
        holds_for(is_empty, patience).await;
    }

    /// Takes away what a start has left that was cut off, because an agent ended in the middle of it or an answer did not
    /// come in time. For a container of which containerd knows no task.
    ///
    /// Its shim: containerd ends the program that starts one when nobody waits for it any more, and the shim may be there by
    /// then. containerd would give it the next task, and it may never answer.
    ///
    /// Its cgroup, with the processes that may be in it: runsc puts no limits on one that it has not made, and does not
    /// remove it at the end. And once it has seen a `cgroup.kill`, the kernel ends at once whatever runsc starts in it.
    async fn clear_cut_off(&self, container_id: &str) -> Result<(), RuntimeError> {
        if self.kill_shim(container_id).await? {
            tracing::warn!(container = container_id, "ended the shim of a start that was cut off");
        }
        let Some(dir) = self.own_cgroup(container_id) else { return Ok(()) };
        if !crate::cgroup::is_empty(&dir) {
            self.kill_by_kernel(container_id);
            let is_over = || self.own_cgroup(container_id).is_none_or(|dir| crate::cgroup::is_empty(&dir));
            if tokio::time::timeout(KILLED_EXIT_TIMEOUT, holds_for(is_over, Duration::ZERO)).await.is_err() {
                return Err(RuntimeError::Other(format!("what is left of {container_id} did not exit after SIGKILL")));
            }
        }
        match crate::cgroup::remove(&dir) {
            Ok(()) => {
                tracing::warn!(container = container_id, "removed the cgroup of a start that was cut off");
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(RuntimeError::Other(format!("cannot remove the cgroup that is left of {container_id}: {e}"))),
        }
    }

    /// `cgroup.kill` of the task's own cgroup. `false`: it has none, or the kernel cannot do that.
    fn kill_by_kernel(&self, container_id: &str) -> bool {
        self.exit_codes.forget(container_id);
        let Some(dir) = self.own_cgroup(container_id) else { return false };
        crate::cgroup::kill_all(&dir).unwrap_or_else(|e| {
            tracing::warn!(container = container_id, error = %e, "cannot kill the task's cgroup; asking the runtime");
            false
        })
    }

    /// After a start: the OOM rules of the spec, read back ([`hold_oom_rules`]).
    fn hold_to_spec(&self, container_id: &str, rules: OomRules) {
        if let Some(dir) = self.own_cgroup(container_id) {
            hold_oom_rules(container_id.to_owned(), dir, rules);
        }
    }

    /// Gives what was there before the agent its place in the order in which the kernel ends things: the processes that
    /// run, and the spec for the next start. The agent that started them may have had other rules, or ended too early.
    async fn place(&self, found: Vec<Found>) {
        let running = found.iter().filter_map(|one| Some((one.score_adj, self.own_cgroup(&one.id)?)));
        let mut wrong: Vec<(i32, PathBuf)> = running.filter(|(score, dir)| is_misplaced(dir, *score)).collect();
        let count = wrong.len();
        if count > 0 {
            let set = match &self.helpers {
                Some(runner) => runner.set_oom_score_adj(&wrong).await,
                None => Err(RuntimeError::Unavailable("there is no runc".into())),
            };
            wrong.retain(|(score, dir)| is_misplaced(dir, *score));
            match set {
                Ok(()) if wrong.is_empty() => {
                    tracing::info!(containers = count, "containers from before the agent have today's oom_score_adj");
                }
                set => {
                    let error = set.err();
                    tracing::warn!(
                        containers = wrong.len(),
                        ?error,
                        "these get today's oom_score_adj at their next start"
                    );
                }
            }
        }
        for Found { id, spec, .. } in found {
            let Some(spec) = spec else { continue };
            if let Err(e) = self.update_spec(&id, spec).await {
                tracing::warn!(container = %id, error = %e, "cannot change the oom_score_adj of its next start");
            }
        }
    }

    /// The direct runner, if it runs the task of this container.
    fn direct_task(&self, container_id: &str) -> Option<&Direct> {
        self.direct.as_ref().filter(|d| d.owns(container_id))
    }

    /// Whether the agent runs the task of a container it is creating itself:
    /// host-network system containers on plain runc (no exec, no stdin).
    fn runs_direct(&self, req: &CreateRequest) -> bool {
        self.direct.is_some()
            && req.kind == WorkloadKind::Container
            && req.spec.sandbox == Sandbox::Runc
            && req.builder.is_none()
            && matches!(req.network, super::WorkloadNetwork::Host)
    }

    async fn rootfs_mounts(&self, container_id: &str) -> Result<Vec<api::containerd::types::Mount>, RuntimeError> {
        Ok(with_timeout(
            CALL_TIMEOUT,
            self.snapshots().mounts(snapshots::MountsRequest {
                snapshotter: self.config.snapshotter.clone(),
                key: container_id.to_owned(),
            }),
        )
        .await?
        .into_inner()
        .mounts)
    }

    /// The writable layer of a container, on those of its image. One that is there stays as it is.
    async fn prepare_rootfs(&self, container_id: &str, chain_id: &str, lease: &str) -> Result<(), RuntimeError> {
        let layer = snapshots::PrepareSnapshotRequest {
            snapshotter: self.config.snapshotter.clone(),
            key: container_id.to_owned(),
            parent: chain_id.to_owned(),
            labels: HashMap::new(),
        };
        match with_timeout(CALL_TIMEOUT, self.snapshots().prepare(request(layer, Some(lease)))).await {
            Ok(_) => Ok(()),
            Err(RuntimeError::Other(m)) if m.contains("AlreadyExists") => Ok(()),
            Err(RuntimeError::NotFound(m)) => Err(RuntimeError::Image(format!("layers not unpacked: {m}"))),
            Err(e) => Err(e),
        }
    }

    /// Writes a container down. One that is there stays as it is.
    async fn record(&self, container: containers::Container, lease: &str) -> Result<(), RuntimeError> {
        let record = containers::CreateContainerRequest { container: Some(container) };
        match with_timeout(CALL_TIMEOUT, self.containers().create(request(record, Some(lease)))).await {
            Ok(_) => Ok(()),
            Err(RuntimeError::Other(m)) if m.contains("AlreadyExists") => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Makes the task of a container and starts it: the pid of its first process.
    async fn run_task(
        &self,
        container_id: &str,
        rootfs: Vec<api::containerd::types::Mount>,
        [stdin, stdout, stderr]: [String; 3],
        gvisor: bool,
        rules: OomRules,
    ) -> Result<u32, RuntimeError> {
        let request = tasks::CreateTaskRequest {
            container_id: container_id.to_owned(),
            rootfs,
            stdin,
            stdout,
            stderr,
            terminal: false,
            ..Default::default()
        };
        let created = match with_timeout(CALL_TIMEOUT, self.tasks().create(request.clone())).await {
            // A task left half-deleted (its shim still registered) is not
            // visible to `Get`: delete it and create again, once.
            Err(RuntimeError::Other(m)) if m.contains("AlreadyExists") => {
                tracing::warn!(container = container_id, "removing a half-deleted task");
                self.remove_task(container_id, true).await?;
                self.clear_cut_off(container_id).await?;
                with_timeout(CALL_TIMEOUT, self.tasks().create(request)).await?
            }
            result => result?,
        };
        let pid = created.into_inner().pid;
        // Before the start: a sandbox that ends at once takes no connection any more.
        let sentry = if gvisor {
            self.exit_codes.connect(&sentry::socket(&self.config.namespace, container_id), container_id).await
        } else {
            None
        };
        if let Err(e) = with_timeout(
            CALL_TIMEOUT,
            self.tasks().start(tasks::StartRequest { container_id: container_id.to_owned(), exec_id: String::new() }),
        )
        .await
        {
            drop(sentry);
            // Without a wait for its end: a shim tells nobody of the end of what has not started.
            let by_kernel =
                self.own_cgroup(container_id).is_some_and(|dir| crate::cgroup::kill_all(&dir).unwrap_or(false));
            if !by_kernel {
                let _ = self.kill(container_id, 9).await;
            }
            let _ = self.remove_task(container_id, !by_kernel).await;
            return Err(e);
        }
        if let Some(sentry) = sentry {
            self.exit_codes.learn(sentry);
        }
        self.hold_to_spec(container_id, rules);
        Ok(pid)
    }

    /// Replaces the writable layer of a container by an empty one on the
    /// same image layers.
    async fn reset_rootfs(&self, container_id: &str) -> Result<(), RuntimeError> {
        let info = with_timeout(
            CALL_TIMEOUT,
            self.snapshots().stat(snapshots::StatSnapshotRequest {
                snapshotter: self.config.snapshotter.clone(),
                key: container_id.to_owned(),
            }),
        )
        .await?
        .into_inner()
        .info
        .ok_or_else(|| RuntimeError::Other(format!("{container_id}: snapshot without info")))?;
        let lease = format!("oxarium-reset-{container_id}");
        self.create_lease(&lease).await?;
        let result = async {
            with_timeout(
                CALL_TIMEOUT,
                self.snapshots().remove(snapshots::RemoveSnapshotRequest {
                    snapshotter: self.config.snapshotter.clone(),
                    key: container_id.to_owned(),
                }),
            )
            .await?;
            self.prepare_rootfs(container_id, &info.parent, &lease).await
        }
        .await;
        self.delete_lease(&lease).await;
        result
    }

    fn shim_available(&self, binary: &str) -> bool {
        self.config.shim_search_path.iter().any(|dir| dir.join(binary).is_file())
    }

    async fn task(&self, container_id: &str) -> Result<Option<TaskState>, RuntimeError> {
        if let Some(direct) = self.direct_task(container_id) {
            return direct.state(container_id).await;
        }
        match with_timeout(
            CALL_TIMEOUT,
            self.tasks().get(tasks::GetRequest { container_id: container_id.to_owned(), exec_id: String::new() }),
        )
        .await
        {
            Ok(response) => match response.into_inner().process {
                Some(process) => Ok(Some(self.state_of(container_id, &process).await)),
                None => Ok(None),
            },
            Err(RuntimeError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// As the shim tells it, with the exit code of a sandbox that it has come too late for.
    async fn state_of(&self, container_id: &str, process: &api::containerd::v1::types::Process) -> TaskState {
        let mut state = task_state(process);
        // For runsc a sandbox is "stopped" as soon as it is gone. Its shim notes the end some milliseconds
        // later, and until then it says 0, also with a time when the note comes while it answers: what has
        // failed would have succeeded. Who waits gets his answer after the note.
        if state.status == (TaskStatus::Stopped { exit_code: 0 }) {
            state.status = match self.wait_exec(container_id, "", KILL_NOTE_TIMEOUT).await {
                Some(Ok(exit_code)) => TaskStatus::Stopped { exit_code },
                // Asked again at the next look.
                _ => TaskStatus::Unknown,
            };
        }
        if state.status == (TaskStatus::Stopped { exit_code: sentry::NOT_KNOWN })
            && let Some(exit_code) = self.exit_codes.of(container_id)
            // What the kernel has ended did not end by itself, whatever its sandbox says.
            && self.own_cgroup(container_id).and_then(|dir| crate::cgroup::oom_kills(&dir)) == Some(0)
        {
            state.status = TaskStatus::Stopped { exit_code };
        }
        state
    }

    /// The container's own signal goes to its first process, as Docker sends it: the others may
    /// know nothing of it. Without one all of them get SIGTERM.
    async fn ask_to_end(&self, container_id: &str) -> Result<(), RuntimeError> {
        let get = containers::GetContainerRequest { id: container_id.to_owned() };
        let own = match with_timeout(CALL_TIMEOUT, self.containers().get(get)).await {
            Ok(response) => {
                let container = response.into_inner().container;
                container.and_then(|c| c.labels.get(LABEL_STOP_SIGNAL)?.parse::<u32>().ok())
            }
            Err(_) => None,
        };
        match own {
            Some(signal) => self.kill_process(container_id, "", signal, false).await,
            None => self.kill(container_id, SIGTERM).await,
        }
    }

    /// Runs one more process in a container's task: its exit code. `None`: it did not end within
    /// `timeout`, and was ended.
    async fn run_in(
        &self,
        container_id: &str,
        exec_id: &str,
        process: &serde_json::Value,
        [stdout, stderr]: [String; 2],
        timeout: Duration,
    ) -> Result<Option<u32>, RuntimeError> {
        let process = serde_json::to_vec(process).map_err(|e| RuntimeError::Other(e.to_string()))?;
        with_timeout(
            CALL_TIMEOUT,
            self.tasks().exec(tasks::ExecProcessRequest {
                container_id: container_id.to_owned(),
                stdin: String::new(),
                stdout,
                stderr,
                terminal: false,
                spec: Some(Any { type_url: PROCESS_TYPE_URL.to_owned(), value: process }),
                exec_id: exec_id.to_owned(),
            }),
        )
        .await?;
        let start = tasks::StartRequest { container_id: container_id.to_owned(), exec_id: exec_id.to_owned() };
        let started = {
            let _turn = self.turn_to_start(container_id).await;
            with_timeout(CALL_TIMEOUT, self.tasks().start(start)).await
        };
        if let Err(e) = started {
            self.delete_exec(container_id, exec_id).await;
            return Err(e);
        }
        match self.wait_exec(container_id, exec_id, timeout).await {
            Some(exit_code) => {
                self.delete_exec(container_id, exec_id).await;
                exit_code.map(Some)
            }
            None => {
                self.end_exec(container_id, exec_id).await;
                Ok(None)
            }
        }
    }

    /// `None`: it still runs.
    async fn wait_exec(
        &self,
        container_id: &str,
        exec_id: &str,
        timeout: Duration,
    ) -> Option<Result<u32, RuntimeError>> {
        let mut client = self.tasks();
        let wait =
            client.wait(tasks::WaitRequest { container_id: container_id.to_owned(), exec_id: exec_id.to_owned() });
        let ended = tokio::time::timeout(timeout, wait).await.ok()?;
        Some(ended.map(|response| response.into_inner().exit_status).map_err(status))
    }

    async fn end_exec(&self, container_id: &str, exec_id: &str) {
        let _ = self.kill_process(container_id, exec_id, SIGKILL, false).await;
        let _ = self.wait_exec(container_id, exec_id, EXEC_END).await;
        self.delete_exec(container_id, exec_id).await;
    }

    async fn delete_exec(&self, container_id: &str, exec_id: &str) {
        let request =
            tasks::DeleteProcessRequest { container_id: container_id.to_owned(), exec_id: exec_id.to_owned() };
        let _ = with_timeout(CALL_TIMEOUT, self.tasks().delete_process(request)).await;
    }

    async fn kill(&self, container_id: &str, signal: u32) -> Result<(), RuntimeError> {
        self.kill_process(container_id, "", signal, true).await
    }

    async fn kill_process(
        &self,
        container_id: &str,
        exec_id: &str,
        signal: u32,
        all: bool,
    ) -> Result<(), RuntimeError> {
        if exec_id.is_empty() {
            self.exit_codes.forget(container_id);
            if let Some(direct) = self.direct_task(container_id) {
                return direct.kill(container_id, signal, all).await;
            }
        }
        match with_timeout(
            CALL_TIMEOUT,
            self.tasks().kill(tasks::KillRequest {
                container_id: container_id.to_owned(),
                exec_id: exec_id.to_owned(),
                signal,
                all,
            }),
        )
        .await
        {
            Ok(_) | Err(RuntimeError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn wait_exit(&self, container_id: &str, timeout: Duration) -> bool {
        if let Some(direct) = self.direct_task(container_id) {
            return direct.wait_exit(container_id, timeout).await;
        }
        let mut client = self.tasks();
        let wait = client.wait(tasks::WaitRequest { container_id: container_id.to_owned(), exec_id: String::new() });
        tokio::time::timeout(timeout, wait).await.is_ok()
    }

    /// `told`: its shim has said that it has ended, or may still do so ([`Self::kill_now`]).
    async fn remove_task(&self, container_id: &str, told: bool) -> Result<(), RuntimeError> {
        let removed = self.drop_task(container_id, told).await;
        // Its cgroup went with it: the workloads' guarantee is the sum of those left.
        crate::cgroup::protect_children(&self.config.cgroup_root.join(crate::cgroup::CONTAINERS));
        removed
    }

    async fn drop_task(&self, container_id: &str, told: bool) -> Result<(), RuntimeError> {
        if let Some(direct) = self.direct_task(container_id) {
            return direct.delete(container_id).await;
        }
        let limit = if told { DELETE_TIMEOUT } else { SHIM_DELETES_WITHIN };
        let mut again = true;
        let by_its_shim = loop {
            let request = tasks::DeleteTaskRequest { container_id: container_id.to_owned() };
            match with_timeout(limit, self.tasks().delete(request)).await {
                Ok(_) => break true,
                Err(RuntimeError::NotFound(_)) => return Ok(()),
                // A sandbox is "stopped" for runsc as soon as it is gone; its shim
                // notes the end some milliseconds later and deletes nothing before.
                Err(RuntimeError::Other(m)) if again && m.contains("cannot delete a running") => {
                    again = false;
                    self.wait_exit(container_id, KILL_NOTE_TIMEOUT).await;
                }
                Err(e) if self.is_shim_lost(container_id, &e, told) => {
                    self.end_shim(container_id).await?;
                    break false;
                }
                Err(e) => return Err(e),
            }
        };
        // The shim unmounted the root filesystem. The kernel leaves its mark of
        // a volatile mount behind also then; only a mount that nobody ended may
        // keep it (see `start`).
        if by_its_shim && let Ok(mounts) = self.rootfs_mounts(container_id).await {
            clear_volatile_marker(&mounts, container_id);
        }
        if let Some(Err(e)) = self.config.tmp.as_ref().map(|tmp| tmp.clear(container_id)) {
            tracing::warn!(container = container_id, error = %e, "cannot remove what was in its /tmp");
        }
        Ok(())
    }

    /// Whether nothing more is to be expected of the shim, which has not deleted the task and has said `e`: it does not
    /// answer, or takes the task for a running one, and no process of the task is left.
    fn is_shim_lost(&self, container_id: &str, e: &RuntimeError, told: bool) -> bool {
        let is_silent = matches!(e, RuntimeError::Unavailable(m) if m == TIMED_OUT);
        let is_wrong = matches!(e, RuntimeError::Other(m) if m.contains("cannot delete a running"));
        // The kernel removes no cgroup that still has a process.
        let is_over = self.own_cgroup(container_id).is_none_or(|dir| crate::cgroup::is_empty(&dir));
        is_over && (is_silent || is_wrong && !told)
    }

    /// Ends the shim of a container. `false`: it has none.
    async fn kill_shim(&self, container_id: &str) -> Result<bool, RuntimeError> {
        let (namespace, id) = (self.config.namespace.clone(), container_id.to_owned());
        tokio::task::spawn_blocking(move || shim::end(&namespace, &id))
            .await
            .map_err(|e| RuntimeError::Other(e.to_string()))?
            .map_err(|e| RuntimeError::Other(format!("cannot end the shim of {container_id}: {e}")))
    }

    /// Ends the shim of a task that has no process any more. containerd notices that, has the runtime delete what is left
    /// of the container, and forgets the task. The next start gets an empty layer, as after a crash of the server.
    async fn end_shim(&self, container_id: &str) -> Result<(), RuntimeError> {
        if !self.kill_shim(container_id).await? {
            return Err(RuntimeError::Other(format!(
                "{container_id} has ended, and containerd waits for a shim that is gone"
            )));
        }
        tracing::warn!(container = container_id, "it has ended and its shim does not know it: ended the shim");
        // Who asks before containerd is through disturbs it.
        tokio::time::sleep(SHIM_CLEANED_WITHIN).await;
        match self.task(container_id).await? {
            None => Ok(()),
            Some(task) => Err(RuntimeError::Other(format!(
                "{container_id} has ended, and containerd says {:?} without its shim",
                task.status
            ))),
        }
    }

    /// Gives an app in gVisor its `/tmp` ([`tmp`]). `false`: it or its image has something there already.
    async fn add_tmp(&self, container_id: &str, spec: &mut serde_json::Value) -> Result<bool, RuntimeError> {
        let Some(tmp) = self.config.tmp.as_ref().filter(|_| !tmp::is_taken(spec)) else { return Ok(false) };
        let image = rootfs::image_of(self.rootfs_mounts(container_id).await?);
        let target = self.config.run_dir.join("views").join(container_id);
        let looked = tokio::task::spawn_blocking(move || rootfs::with_view(&image, &target, tmp::is_free)).await;
        let is_free = looked
            .map_err(|e| RuntimeError::Other(e.to_string()))?
            .map_err(|e| RuntimeError::Other(format!("cannot read the image's files: {e}")))?;
        if is_free {
            tmp.add(container_id, spec).map_err(|e| RuntimeError::Other(format!("the folder of its /tmp: {e}")))?;
        }
        Ok(is_free)
    }

    /// The same for an app that an agent before this one made: from its next start on.
    async fn add_tmp_later(&self, container_id: &str) -> Result<bool, RuntimeError> {
        let get = containers::GetContainerRequest { id: container_id.to_owned() };
        let container = with_timeout(CALL_TIMEOUT, self.containers().get(get)).await?.into_inner().container;
        let Some(Any { type_url, value }) = container.and_then(|container| container.spec) else { return Ok(false) };
        let mut spec = serde_json::from_slice(&value).map_err(|e| RuntimeError::Other(e.to_string()))?;
        let added = self.add_tmp(container_id, &mut spec).await?;
        if added {
            let value = serde_json::to_vec(&spec).map_err(|e| RuntimeError::Other(e.to_string()))?;
            self.update_spec(container_id, Any { type_url, value }).await?;
        }
        Ok(added)
    }

    /// Changes the spec of a container for its next start.
    async fn update_spec(&self, container_id: &str, spec: Any) -> Result<(), RuntimeError> {
        let container = containers::Container { id: container_id.to_owned(), spec: Some(spec), ..Default::default() };
        let update = containers::UpdateContainerRequest {
            container: Some(container),
            update_mask: Some(prost_types::FieldMask { paths: vec!["spec".to_owned()] }),
        };
        with_timeout(CALL_TIMEOUT, self.containers().update(update)).await.map(drop)
    }

    fn resolver_for(&self, image: &ImageRef, auth: Option<&PullAuth>) -> Option<RegistryResolver> {
        registry_resolver(
            &self.config.insecure_registries,
            self.config.registry_hosts_dir.as_deref(),
            image.registry(),
            auth,
        )
    }

    /// Bytes held by the content store and by the snapshots of the
    /// agent's namespace, by name.
    async fn storage_usage(&self) -> Result<(u64, HashMap<String, u64>), RuntimeError> {
        let mut content_bytes = 0u64;
        let mut stream =
            with_timeout(CALL_TIMEOUT, self.content().list(content::ListContentRequest { filters: vec![] }))
                .await?
                .into_inner();
        while let Some(page) = with_timeout(CALL_TIMEOUT, stream.message()).await? {
            content_bytes += page.info.iter().map(|i| u64::try_from(i.size).unwrap_or(0)).sum::<u64>();
        }
        let snapshotter = self.config.snapshotter.clone();
        let mut names = Vec::new();
        let mut stream = with_timeout(
            CALL_TIMEOUT,
            self.snapshots()
                .list(snapshots::ListSnapshotsRequest { snapshotter: snapshotter.clone(), filters: vec![] }),
        )
        .await?
        .into_inner();
        while let Some(page) = with_timeout(CALL_TIMEOUT, stream.message()).await? {
            names.extend(page.info.into_iter().map(|i| i.name));
        }
        let mut usage = HashMap::with_capacity(names.len());
        for name in names {
            let request = snapshots::UsageRequest { snapshotter: snapshotter.clone(), key: name.clone() };
            match with_timeout(CALL_TIMEOUT, self.snapshots().usage(request)).await {
                Ok(response) => {
                    usage.insert(name, u64::try_from(response.into_inner().size).unwrap_or(0));
                }
                Err(RuntimeError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok((content_bytes, usage))
    }
}

/// Until `holds` has been true for `patience` without a break.
async fn holds_for(holds: impl Fn() -> bool, patience: Duration) {
    let mut since = None;
    loop {
        since = holds().then(|| since.unwrap_or_else(tokio::time::Instant::now));
        if since.is_some_and(|since| since.elapsed() >= patience) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Reads at most `max` bytes from the end of a file the shim wrote.
fn read_tail(path: &Path, max: usize) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else { return String::new() };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max as u64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut bytes = Vec::with_capacity((len - start) as usize);
    let _ = file.take(max as u64).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}

fn task_state(p: &self::api::containerd::v1::types::Process) -> TaskState {
    let status = match ProcStatus::try_from(p.status).unwrap_or(ProcStatus::Unknown) {
        ProcStatus::Created => TaskStatus::Created,
        ProcStatus::Running => TaskStatus::Running,
        ProcStatus::Paused | ProcStatus::Pausing => TaskStatus::Paused,
        ProcStatus::Stopped => TaskStatus::Stopped { exit_code: p.exit_status },
        ProcStatus::Unknown => TaskStatus::Unknown,
    };
    TaskState { pid: p.pid, status, exited_at: timestamp(p.exited_at.as_ref()) }
}

/// Decodes the ownership labels; `None` for anything not created by us.
fn observed(c: &containers::Container) -> Option<ObservedWorkload> {
    if c.labels.get(LABEL_MANAGED).map(String::as_str) != Some("true") {
        return None;
    }
    let instance_id = crate::validate::parse_uuid(c.labels.get(LABEL_INSTANCE)?).ok()?;
    let generation: u64 = c.labels.get(LABEL_GENERATION)?.parse().ok()?;
    let key = WorkloadKey::new(instance_id, generation);
    let kind = WorkloadKind::from_label(c.labels.get(LABEL_KIND).map(String::as_str));
    let id = match kind {
        WorkloadKind::Sandbox => crate::sandbox::container_id(&key.instance_id),
        _ => key.container_id(),
    };
    if id != c.id {
        return None;
    }
    let sandbox = match c.labels.get(LABEL_SANDBOX).map(String::as_str) {
        Some("gvisor") => Sandbox::Gvisor,
        _ => Sandbox::Runc,
    };
    let user = c.labels.get(LABEL_USER).and_then(|u| {
        let (uid, gid) = u.split_once(':')?;
        Some((uid.parse().ok()?, gid.parse().ok()?))
    });
    Some(ObservedWorkload {
        key,
        container_id: c.id.clone(),
        image: c.image.clone(),
        sandbox,
        address: c.labels.get(LABEL_ADDRESS).and_then(|a| a.parse::<Ipv4Addr>().ok()),
        spec_hash: c.labels.get(LABEL_SPEC_HASH).cloned().unwrap_or_default(),
        task: None,
        kind,
        user,
        volume: c.labels.get(LABEL_VOLUME).filter(|v| crate::storage::valid_volume_id(v)).cloned(),
        app: ObservedApp {
            service: c.labels.get(LABEL_SERVICE).cloned(),
            volumes: c.labels.get(LABEL_VOLUMES).map(|l| MountedVolume::from_label(l)).unwrap_or_default(),
            stop_grace_s: c.labels.get(LABEL_STOP_GRACE).and_then(|s| s.parse().ok()),
        },
    })
}

impl RuntimeDriver for Containerd {
    fn sandbox_available(&self, sandbox: Sandbox) -> bool {
        match sandbox {
            Sandbox::Runc => true,
            Sandbox::Gvisor => self.shim_available(RUNSC_SHIM_BINARY),
        }
    }

    async fn list(&self) -> Result<Vec<ObservedWorkload>, RuntimeError> {
        let first = !self.placed.load(Ordering::Relaxed);
        // One container in a message, and only what is used of it is held: each brings its whole spec, and
        // containerd sends no answer of more than 16 MiB.
        let listed = async {
            let request = containers::ListContainersRequest { filters: vec![] };
            let mut stream = self.containers().list_stream(request).await?.into_inner();
            let (mut ours, mut found) = (Vec::new(), Vec::new());
            while let Some(message) = stream.message().await? {
                let Some(container) = message.container else { continue };
                let Some(workload) = observed(&container) else { continue };
                if first {
                    found.extend(Found::of(workload.kind, container));
                }
                ours.push(workload);
            }
            Ok((ours, found))
        };
        let (mut listed, found) = with_timeout(CALL_TIMEOUT, listed).await?;
        let processes =
            with_timeout(CALL_TIMEOUT, self.tasks().list(tasks::ListTasksRequest { filter: String::new() }))
                .await?
                .into_inner()
                .tasks;
        let states = processes.iter().map(|p| async move { (p.id.clone(), self.state_of(&p.id, p).await) });
        let mut by_id: HashMap<String, TaskState> = futures_util::future::join_all(states).await.into_iter().collect();
        if let Some(direct) = &self.direct {
            by_id.extend(direct.list().await?);
        }
        for w in &mut listed {
            w.task = by_id.get(w.container_id.as_str()).cloned();
        }
        if first {
            self.place(found).await;
            let in_gvisor = |w: &&ObservedWorkload| w.kind == WorkloadKind::App && w.sandbox == Sandbox::Gvisor;
            for ObservedWorkload { container_id, .. } in listed.iter().filter(in_gvisor) {
                match self.add_tmp_later(container_id).await {
                    Ok(true) => {
                        tracing::info!(container = %container_id, "its /tmp is on the disk from its next start on")
                    }
                    Ok(false) => {}
                    Err(e) => tracing::warn!(container = %container_id, error = %e, "its /tmp stays in memory"),
                }
            }
            self.placed.store(true, Ordering::Relaxed);
        }
        Ok(listed)
    }

    async fn image_ready(&self, image: &ImageRef) -> Result<bool, RuntimeError> {
        match self.resolve(image.as_str()).await {
            Ok(config) => match config.chain_id() {
                Ok(chain) => self.snapshot_exists(&chain).await,
                Err(_) => Ok(false),
            },
            Err(RuntimeError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn pull(&self, image: &ImageRef, auth: Option<&PullAuth>) -> Result<(), RuntimeError> {
        let source = OciRegistry { reference: image.as_str().to_owned(), resolver: self.resolver_for(image, auth) };
        let destination = ImageStore {
            name: image.as_str().to_owned(),
            labels: HashMap::from([(LABEL_MANAGED.to_owned(), "true".to_owned())]),
            platforms: vec![Self::platform()],
            unpacks: vec![UnpackConfiguration {
                platform: Some(Self::platform()),
                snapshotter: self.config.snapshotter.clone(),
            }],
            ..Default::default()
        };
        let any = |type_url: &str, bytes: Vec<u8>| Any { type_url: type_url.to_owned(), value: bytes };
        let request = transfer::TransferRequest {
            source: Some(any("containerd.types.transfer.OCIRegistry", source.encode_to_vec())),
            destination: Some(any("containerd.types.transfer.ImageStore", destination.encode_to_vec())),
            options: Some(transfer::TransferOptions::default()),
        };
        let mut client = transfer::transfer_client::TransferClient::new(self.channel.clone());
        let error = match tokio::time::timeout(PULL_TIMEOUT, client.transfer(request)).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => e,
            Err(_) => return Err(RuntimeError::Unavailable(TIMED_OUT.to_owned())),
        };
        let secrets: Vec<&str> = auth.iter().map(|a| a.token.expose()).collect();
        let said = |why: &str| crate::secret::redact(&format!("pull {image}: {why}"), &secrets);
        if broke_off(&error) {
            return Err(RuntimeError::Transfer(said(&error.message().chars().take(500).collect::<String>())));
        }
        Err(match status(error) {
            RuntimeError::Unavailable(m) => RuntimeError::Unavailable(m),
            e => RuntimeError::Image(said(&e.to_string())),
        })
    }

    async fn create(&self, req: &CreateRequest) -> Result<Created, RuntimeError> {
        let id = req.key.container_id();
        let config = self.resolve(req.spec.image.as_str()).await?;
        let chain_id = config.chain_id().map_err(RuntimeError::Image)?;
        let process = config.process();
        process.check_size().map_err(RuntimeError::Invalid)?;
        let lease = format!("oxarium-create-{id}");
        self.create_lease(&lease).await?;
        let result = async {
            let user = self.user_and_volumes(req, &process, &chain_id, &lease, &id).await?;
            let mut spec = spec::build(req, &process, &user, &crate::cgroup::path_of(&id))?;
            self.prepare_rootfs(&id, &chain_id, &lease).await?;
            // What a build writes is in its workspace.
            if req.kind == WorkloadKind::App
                && req.builder.is_none()
                && req.spec.sandbox == Sandbox::Gvisor
                && let Err(e) = self.add_tmp(&id, &mut spec).await
            {
                tracing::warn!(container = %id, error = %e, "its /tmp lies in memory");
            }
            let spec_bytes = serde_json::to_vec(&spec).map_err(|e| RuntimeError::Other(e.to_string()))?;

            let mut labels = HashMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_INSTANCE.to_owned(), req.key.instance_id.clone()),
                (LABEL_GENERATION.to_owned(), req.key.generation.to_string()),
                (LABEL_SPEC_HASH.to_owned(), req.spec_hash.clone()),
                (LABEL_SANDBOX.to_owned(), req.spec.sandbox.as_str().to_owned()),
                (LABEL_KIND.to_owned(), req.kind.as_str().to_owned()),
                (LABEL_USER.to_owned(), format!("{}:{}", user.uid, user.gid)),
            ]);
            if let Some(address) = req.address() {
                labels.insert(LABEL_ADDRESS.to_owned(), address.to_string());
            }
            if let Some(volume) = &req.volume {
                labels.insert(LABEL_VOLUME.to_owned(), volume.clone());
            }
            if !req.volumes.is_empty() {
                labels.insert(LABEL_VOLUMES.to_owned(), MountedVolume::label(&req.volumes));
            }
            if let Some(app) = &req.spec.app {
                labels.insert(LABEL_STOP_GRACE.to_owned(), app.stop_grace_s.to_string());
                labels.extend(app.service.as_ref().map(|s| (LABEL_SERVICE.to_owned(), s.id.clone())));
                let signal = stop_signal(&app.container, &process);
                labels.extend(signal.map(|s| (LABEL_STOP_SIGNAL.to_owned(), s.to_string())));
            }
            if self.runs_direct(req) {
                labels.insert(LABEL_RUNNER.to_owned(), "runc".to_owned());
            }
            let runtime_name = match req.spec.sandbox {
                Sandbox::Runc => RUNC_SHIM,
                Sandbox::Gvisor => RUNSC_SHIM,
            };
            let container = containers::Container {
                id: id.clone(),
                labels,
                image: req.spec.image.as_str().to_owned(),
                runtime: Some(containers::container::Runtime { name: runtime_name.to_owned(), options: None }),
                spec: Some(Any { type_url: SPEC_TYPE_URL.to_owned(), value: spec_bytes }),
                snapshotter: self.config.snapshotter.clone(),
                snapshot_key: id.clone(),
                ..Default::default()
            };
            self.record(container, &lease).await?;
            Ok(Created { uid: user.uid, gid: user.gid })
        }
        .await;
        self.delete_lease(&lease).await;
        result
    }

    async fn start(&self, container_id: &str) -> Result<u32, RuntimeError> {
        if let Some(task) = self.task(container_id).await? {
            if matches!(task.status, TaskStatus::Running | TaskStatus::Paused) {
                return Ok(task.pid);
            }
            // Nobody has said whether it has ended. The kernel knows whether anything of it is left.
            let is_left = self.empty_for(container_id, SHIM_TELLS_WITHIN);
            let is_over = task.status == TaskStatus::Unknown
                && tokio::time::timeout(SHIM_TELLS_WITHIN + KILL_NOTE_TIMEOUT, is_left).await.is_ok();
            self.remove_task(container_id, !is_over).await?;
        }
        self.clear_cut_off(container_id).await?;
        self.ending.forget(container_id);
        let mut mounts = self.rootfs_mounts(container_id).await?;
        let (runtime, kind, direct_spec, rules) = self.runtime_and_kind(container_id).await?;
        if let (Some(spec), Some(direct)) = (direct_spec, &self.direct) {
            let [stdout, stderr] = self.log_paths(container_id);
            create_log(&stdout)?;
            create_log(&stderr)?;
            let streams = Streams { stdin: None, stdout: &stdout, stderr: &stderr };
            let pid = direct.start(container_id, &spec, Some(&mounts), streams).await?;
            self.hold_to_spec(container_id, rules);
            return Ok(pid);
        }
        let gvisor = runtime.as_deref() == Some(RUNSC_SHIM);
        // The writable layer of an app is not durable (see `make_volatile`).
        if kind == WorkloadKind::App && volatile_supported() {
            if stale_volatile_marker(&mounts) {
                // The node went down with the layer mounted: the kernel
                // refuses to mount it again, and its content is not to be
                // trusted. The instance starts on an empty layer.
                tracing::warn!(
                    container = container_id,
                    "writable layer was not unmounted cleanly; starting on an empty one"
                );
                self.reset_rootfs(container_id).await?;
                mounts = self.rootfs_mounts(container_id).await?;
            }
            make_volatile(&mut mounts);
        }
        // The files outlive the task: a restart appends, so the last lines
        // before a crash are still there for the collector.
        let [stdout, stderr] = self.log_paths(container_id);
        create_log(&stdout)?;
        create_log(&stderr)?;
        if gvisor {
            remove_stale_filestore(&mounts, container_id);
            if let Some(tmp) = self.config.tmp.as_ref().filter(|_| kind == WorkloadKind::App) {
                tmp.renew(container_id).map_err(|e| RuntimeError::Other(format!("the folder of its /tmp: {e}")))?;
            }
            // runsc would take it for its own if it made it, and could not remove it while others are in it.
            let _ = std::fs::create_dir_all(self.config.cgroup_root.join(crate::cgroup::CONTAINERS));
        }
        // Plain paths of existing regular files: both shims append to each
        // one separately. The runc shim's `file://` scheme would send both
        // streams to the stdout file (it reads only that URI), and the runsc
        // shim has no such scheme.
        let uri = |path: &Path| path.display().to_string();
        self.run_task(container_id, mounts, [String::new(), uri(&stdout), uri(&stderr)], gvisor, rules).await
    }

    async fn stop(&self, container_id: &str, timeout: Duration) -> Result<(), RuntimeError> {
        // The grace time counts from here: a shim that does not answer its
        // state call has already taken a part of it.
        let began = tokio::time::Instant::now();
        let Some(TaskState { status, .. }) = self.task(container_id).await? else {
            return self.clear_cut_off(container_id).await;
        };
        let mut told = true;
        // Unknown is a task whose shim did not answer in time (a sandbox that
        // does not answer holds `runsc state`): it may well live, so it is ended.
        if !matches!(status, TaskStatus::Stopped { .. }) {
            let _ends = self.ending.begin(container_id);
            // A signal through the runtime, within the grace time as a whole: a
            // sandbox that is asked and does not answer gets no longer than that.
            // In one that was only created there is nobody to ask.
            let grace = if status == TaskStatus::Created { Duration::ZERO } else { timeout };
            let left = grace.saturating_sub(began.elapsed());
            let exited = !left.is_zero() && {
                match tokio::time::timeout(left, self.ask_to_end(container_id)).await {
                    Ok(Ok(())) => self.wait_exit(container_id, timeout.saturating_sub(began.elapsed())).await,
                    Ok(Err(e)) => {
                        tracing::info!(container = container_id, error = %e, "the signal to end failed");
                        false
                    }
                    Err(_) => false,
                }
            };
            if !exited {
                tracing::info!(container = container_id, ?status, "graceful stop timed out; sending SIGKILL");
                told = self.kill_now(container_id, status).await?;
            }
        }
        self.remove_task(container_id, told).await
    }

    async fn end_now(&self, container_id: &str) -> Result<(), RuntimeError> {
        let _ends = self.ending.begin(container_id);
        // Before the first question. Who asks for the state asks the sandbox, and containerd gives that two seconds.
        self.kill_by_kernel(container_id);
        match self.task(container_id).await?.map(|task| task.status) {
            None | Some(TaskStatus::Stopped { .. }) => Ok(()),
            Some(status) => match self.kill_now(container_id, status).await? {
                true => Ok(()),
                // Whoever looks for its end would never see it.
                false => self.remove_task(container_id, false).await,
            },
        }
    }

    fn kill_first(&self, container_id: &str) -> bool {
        let killed = self.kill_by_kernel(container_id);
        if killed {
            self.ending.expect(container_id);
        }
        killed
    }

    async fn inspect(&self, container_id: &str) -> Result<Option<ObservedWorkload>, RuntimeError> {
        let container = match with_timeout(
            CALL_TIMEOUT,
            self.containers().get(containers::GetContainerRequest { id: container_id.to_owned() }),
        )
        .await
        {
            Ok(response) => response.into_inner().container,
            Err(RuntimeError::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let Some(mut observed) = container.as_ref().and_then(observed) else { return Ok(None) };
        observed.task = self.task(container_id).await?;
        Ok(Some(observed))
    }

    async fn signal(&self, container_id: &str, signal: u32) -> Result<(), RuntimeError> {
        self.kill_process(container_id, "", signal, false).await
    }

    async fn wait_stopped(&self, container_id: &str, timeout: Duration) -> Result<bool, RuntimeError> {
        match self.task(container_id).await? {
            None => Ok(true),
            Some(task) if matches!(task.status, TaskStatus::Stopped { .. }) => Ok(true),
            Some(_) => Ok(self.wait_exit(container_id, timeout).await),
        }
    }

    async fn delete_task(&self, container_id: &str) -> Result<(), RuntimeError> {
        self.remove_task(container_id, true).await
    }

    async fn exec(&self, container_id: &str, req: ExecRequest) -> Result<ExecOutput, RuntimeError> {
        if self.direct_task(container_id).is_some() {
            return Err(RuntimeError::Other(format!("{container_id} runs without a shim: no exec")));
        }
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let exec_id = format!("oxarium-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = self.config.run_dir.join("exec");
        std::fs::create_dir_all(&dir)
            .map_err(|e| RuntimeError::Other(format!("cannot create {}: {e}", dir.display())))?;
        let stdout_path = dir.join(format!("{exec_id}.out"));
        let stderr_path = dir.join(format!("{exec_id}.err"));
        let stdio = [&stdout_path, &stderr_path].map(|path| format!("file://{}", path.display()));
        let exit_code = self.run_in(container_id, &exec_id, &spec::exec_process(&req), stdio, req.timeout).await;
        let [stdout, stderr] = [&stdout_path, &stderr_path].map(|path| {
            let text = read_tail(path, req.max_output);
            let _ = std::fs::remove_file(path);
            text
        });
        let late = || RuntimeError::Other(format!("exec timed out after {}s", req.timeout.as_secs()));
        Ok(ExecOutput { exit_code: exit_code?.ok_or_else(late)?, stdout, stderr })
    }

    async fn read_inside(&self, container_id: &str, files: &[&str], timeout: Duration) -> Result<String, RuntimeError> {
        self.read_in_sandbox(container_id, files, timeout).await
    }

    async fn health_check(
        &self,
        container_id: &str,
        command: &[String],
        timeout: Duration,
    ) -> Result<(), RuntimeError> {
        self.check_health(container_id, command, timeout).await
    }

    fn checks_alone(&self, container_id: &str) -> bool {
        self.runsc.as_ref().is_some_and(|runsc| runsc.known(container_id).is_some())
    }

    async fn remove(&self, container_id: &str, timeout: Duration) -> Result<(), RuntimeError> {
        self.stop(container_id, timeout).await?;
        self.exit_codes.remove(container_id);
        if let Some(runsc) = &self.runsc {
            runsc.forget(container_id);
        }
        if let Some(Err(e)) = self.config.tmp.as_ref().map(|tmp| tmp.remove(container_id)) {
            tracing::warn!(container = container_id, error = %e, "cannot remove the folder of its /tmp");
        }
        match with_timeout(
            CALL_TIMEOUT,
            self.containers().delete(containers::DeleteContainerRequest { id: container_id.to_owned() }),
        )
        .await
        {
            Ok(_) | Err(RuntimeError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        self.remove_snapshot(container_id).await?;
        // The collector reads what is left and deletes the files.
        for log in self.log_paths(container_id) {
            let mut gone = log.clone().into_os_string();
            gone.push(crate::logs::collect::GONE_SUFFIX);
            let _ = std::fs::rename(&log, gone);
        }
        // Files of agents before the log collector.
        let old = self.config.log_dir.join(format!("{container_id}.log"));
        let _ = std::fs::remove_file(self.config.log_dir.join(format!("{container_id}.log.1")));
        let _ = std::fs::remove_file(old);
        Ok(())
    }

    async fn gc_images(&self, keep: &HashSet<String>) -> Result<usize, RuntimeError> {
        let listed = with_timeout(CALL_TIMEOUT, self.images().list(images::ListImagesRequest { filters: vec![] }))
            .await?
            .into_inner()
            .images;
        let mut removed = 0;
        for image in listed {
            if image.labels.get(LABEL_MANAGED).map(String::as_str) != Some("true") || keep.contains(&image.name) {
                continue;
            }
            match with_timeout(
                CALL_TIMEOUT,
                self.images().delete(images::DeleteImageRequest {
                    name: image.name.clone(),
                    sync: false,
                    target: None,
                }),
            )
            .await
            {
                Ok(_) => {
                    removed += 1;
                    tracing::info!(image = %image.name, "removed unused image");
                }
                Err(e) => tracing::warn!(image = %image.name, error = %e, "cannot remove unused image"),
            }
        }
        Ok(removed)
    }

    async fn prune_images(
        &self,
        keep_digests: &HashSet<String>,
        in_use: &HashSet<String>,
    ) -> Result<u64, RuntimeError> {
        let listed = with_timeout(CALL_TIMEOUT, self.images().list(images::ListImagesRequest { filters: vec![] }))
            .await?
            .into_inner()
            .images;
        let doomed: Vec<String> = listed
            .into_iter()
            .filter(|image| {
                let digest = image.target.as_ref().map_or("", |t| t.digest.as_str());
                let name_digest = image.name.split_once('@').map_or("", |(_, d)| d);
                image.labels.get(LABEL_MANAGED).map(String::as_str) == Some("true")
                    && !in_use.contains(&image.name)
                    && !keep_digests.contains(digest)
                    && !keep_digests.contains(name_digest)
            })
            .map(|image| image.name)
            .collect();
        if doomed.is_empty() {
            return Ok(0);
        }
        let (content_before, snapshots_before) = self.storage_usage().await?;
        let last = doomed.len() - 1;
        for (i, name) in doomed.iter().enumerate() {
            // The last delete is synchronous: it returns after the garbage
            // collection that frees everything the deleted images held.
            let request = images::DeleteImageRequest { name: name.clone(), sync: i == last, target: None };
            match with_timeout(DELETE_TIMEOUT, self.images().delete(request)).await {
                Ok(_) => tracing::info!(image = %name, "image pruned"),
                Err(RuntimeError::NotFound(_)) => {}
                Err(e) => tracing::warn!(image = %name, error = %e, "cannot prune image"),
            }
        }
        let (content_after, snapshots_after) = self.storage_usage().await?;
        let snapshots_freed: u64 = snapshots_before
            .iter()
            .filter(|(name, _)| !snapshots_after.contains_key(*name))
            .map(|(_, size)| size)
            .sum();
        Ok(content_before.saturating_sub(content_after) + snapshots_freed)
    }

    async fn create_sandbox(&self, request: &SandboxRequest) -> Result<SandboxCreated, RuntimeError> {
        self.make_sandbox(request).await
    }

    async fn start_sandbox(&self, container_id: &str, pipes: &[PathBuf; 3]) -> Result<u32, RuntimeError> {
        self.start_made_sandbox(container_id, pipes).await
    }

    async fn start_helper(&self, helper: &Helper) -> Result<(), RuntimeError> {
        let Some(runner) = &self.helpers else {
            return Err(RuntimeError::Invalid("unsupported_operation: there is no runc".to_owned()));
        };
        let spec = spec::helper(helper, &self.config.program, &crate::cgroup::path_of(&helper.id));
        let streams = Streams { stdin: Some(&helper.input), stdout: &helper.output, stderr: &helper.errors };
        runner.start(&helper.id, spec.to_string().as_bytes(), None, streams).await.map(|_| ())
    }

    async fn helper_runs(&self, id: &str) -> Result<bool, RuntimeError> {
        let Some(runner) = &self.helpers else { return Ok(false) };
        Ok(runner.state(id).await?.is_some_and(|task| task.status == TaskStatus::Running))
    }

    async fn end_helper(&self, id: &str) -> Result<(), RuntimeError> {
        match &self.helpers {
            Some(runner) if runner.owns(id) => runner.delete(id).await,
            _ => Ok(()),
        }
    }

    fn cgroup_dir(&self, container_id: &str) -> Option<PathBuf> {
        Some(crate::cgroup::dir_of(&self.config.cgroup_root, container_id))
    }

    fn watch_exits(&self) -> Option<mpsc::Receiver<()>> {
        let (tx, rx) = mpsc::channel(1);
        if let Some(direct) = &self.direct {
            direct.watch(tx.clone());
        }
        let channel = self.channel.clone();
        let namespace = self.config.namespace.clone();
        tokio::spawn(async move {
            let mut backoff = crate::backoff::Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
            loop {
                let mut client = events::events_client::EventsClient::new(channel.clone());
                let filters = vec![
                    format!("topic==\"/tasks/exit\",namespace==\"{namespace}\""),
                    format!("topic==\"/tasks/oom\",namespace==\"{namespace}\""),
                ];
                match client.subscribe(events::SubscribeRequest { filters }).await {
                    Ok(response) => {
                        backoff.reset();
                        let mut stream = response.into_inner();
                        loop {
                            match stream.message().await {
                                Ok(Some(_envelope)) => {
                                    // Coalesce: one pending wake-up is enough.
                                    let _ = tx.try_send(());
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    tracing::debug!(error = %e, "containerd event stream ended");
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => tracing::debug!(error = %e, "cannot subscribe to containerd events"),
                }
                if tx.is_closed() {
                    return;
                }
                tokio::time::sleep(backoff.next_delay()).await;
            }
        });
        Some(rx)
    }
}

/// What the kernel is to do with a container's task at an OOM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct OomRules {
    /// Its place in the order of [`spec::oom_score_adj`].
    score_adj: Option<i32>,
    /// `linux.resources.unified["memory.oom.group"]` = "1".
    group: bool,
}

/// The members of a spec that [`OomRules`] are in: the rest, an app's environment above all, is skipped.
#[derive(Default, Deserialize)]
#[serde(default)]
struct OomSpec {
    process: OomProcess,
    mounts: Vec<OomMount>,
    linux: OomLinux,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct OomProcess {
    #[serde(rename = "oomScoreAdj")]
    score_adj: Option<i32>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct OomMount {
    destination: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct OomLinux {
    namespaces: Vec<OomNamespace>,
    resources: OomResources,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct OomNamespace {
    r#type: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct OomResources {
    unified: OomUnified,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct OomUnified {
    #[serde(rename = "memory.oom.group")]
    group: Option<String>,
}

impl OomRules {
    /// Those of a container with this spec. A container can be older than the agent, and its spec then says what
    /// another agent thought of its place: it is asked only for an app, which may be a build, and for a Postgres, which
    /// may be a copy to look at a backup.
    fn of(kind: WorkloadKind, spec: &[u8]) -> Self {
        let OomSpec { process, mounts, linux } = serde_json::from_slice(spec).unwrap_or_default();
        // It has a service identity, and the server's network instead of one of its own.
        let is_router = mounts.iter().any(|m| m.destination == crate::reconciler::identity::MOUNT_PATH)
            && !linux.namespaces.iter().any(|n| n.r#type == "network");
        let score_adj = match kind {
            WorkloadKind::App | WorkloadKind::Sandbox => process.score_adj,
            WorkloadKind::Postgres if process.score_adj == Some(spec::OOM_SCORE_ADJ_REPEATABLE) => process.score_adj,
            WorkloadKind::Postgres => Some(spec::OOM_SCORE_ADJ_DATABASE),
            WorkloadKind::Container if is_router => Some(spec::OOM_SCORE_ADJ_ROUTER),
            WorkloadKind::Container => Some(spec::OOM_SCORE_ADJ),
        };
        Self { score_adj, group: linux.resources.unified.group.as_deref() == Some("1") }
    }
}

/// A container that was there before the agent.
struct Found {
    id: String,
    score_adj: i32,
    /// Its spec with that place, when it says another one.
    spec: Option<Any>,
}

impl Found {
    fn of(kind: WorkloadKind, container: containers::Container) -> Option<Self> {
        let Any { type_url, value } = container.spec?;
        let score_adj = OomRules::of(kind, &value).score_adj?;
        let changed = || {
            let mut spec: serde_json::Value = serde_json::from_slice(&value).ok()?;
            let place = spec.pointer_mut("/process/oomScoreAdj").filter(|now| **now != score_adj)?;
            *place = score_adj.into();
            serde_json::to_vec(&spec).ok()
        };
        let spec = changed().map(|value| Any { type_url, value });
        Some(Self { id: container.id, score_adj, spec })
    }
}

/// Makes the kernel's OOM rules of a started task what they should be, and
/// says where the runtime had not:
/// - `memory.oom.group`: runc and runsc both apply the spec's `unified` map
///   (runsc: `runsc/cgroup/cgroup_v2.go`); read back all the same.
/// - `oom_score_adj` in every process of the cgroup. runc sets it on the
///   init process, whose children inherit it. runsc sets the spec's value on
///   the gofer only: `adjustSandboxOOMScoreAdj` (`runsc/container/container.go`,
///   gVisor 20261207) leaves out every container annotated
///   `io.kubernetes.cri.container-type: sandbox`, taking it for Kubernetes'
///   pause container, and the spec of a gVisor instance carries exactly that
///   annotation (the shim needs it for stdout and stderr, see `spec::build`).
///   With no score found the sandbox keeps what it inherited from the shim,
///   containerd's own -999: on a full server the kernel would take the
///   databases and the platform before it.
///
/// The sandbox starts its helpers right after its start: the processes are
/// gone over in rounds until one finds nothing new. The rounds may end then:
/// a process that starts later inherits its parent's score, so it is right
/// by itself once every parent is. Nothing of this delays the start: the
/// rounds run in a task of their own.
fn hold_oom_rules(container_id: String, dir: PathBuf, rules: OomRules) {
    if rules.group && crate::cgroup::oom_group(&dir) == Some(false) {
        match crate::cgroup::set_oom_group(&dir) {
            Ok(()) => tracing::warn!(container = %container_id, "the runtime did not set memory.oom.group: set"),
            Err(e) => tracing::warn!(container = %container_id, error = %e, "cannot set memory.oom.group"),
        }
    }
    let Some(score) = rules.score_adj else { return };
    let own = crate::cgroup::path_of(&container_id);
    tokio::spawn(async move {
        let mut seen = HashSet::new();
        let mut set = 0usize;
        for (round, pause_ms) in OOM_RULE_ROUNDS_MS.into_iter().enumerate() {
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
            let mut new = 0usize;
            for pid in crate::cgroup::processes(&dir) {
                if seen.insert(pid) {
                    new += 1;
                    set += usize::from(set_oom_score_adj(pid, score, &own));
                }
            }
            if round > 0 && new == 0 {
                break;
            }
        }
        if set > 0 {
            tracing::info!(container = %container_id, processes = set, score, "oom_score_adj set as the spec says");
        }
    });
}

/// Whether a process of the cgroup has another `oom_score_adj` than `score`.
fn is_misplaced(cgroup_dir: &Path, score: i32) -> bool {
    let now = |pid| std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")).ok()?.trim().parse::<i32>().ok();
    crate::cgroup::processes(cgroup_dir).into_iter().filter_map(now).any(|now| now != score)
}

/// Whether the cgroup path `path` is `own` or below it, by whole components:
/// `/oxarium/i-x-g10` is not in `/oxarium/i-x-g1`. A prefix before `own` is the
/// agent's own view of the hierarchy (a cgroup namespace).
fn in_cgroup(path: &str, own: &str) -> bool {
    path.match_indices(own).any(|(at, _)| {
        let rest = &path[at + own.len()..];
        rest.is_empty() || rest.starts_with('/')
    })
}

/// Sets `/proc/<pid>/oom_score_adj` to `score` if it differs, for a process
/// still in the cgroup `own` (its id may have been taken again since the
/// cgroup was read). `true` when it was set.
fn set_oom_score_adj(pid: u32, score: i32, own: &str) -> bool {
    let in_own = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .is_ok_and(|c| c.lines().any(|l| l.strip_prefix("0::").is_some_and(|p| in_cgroup(p, own))));
    if !in_own {
        return false;
    }
    let file = format!("/proc/{pid}/oom_score_adj");
    match std::fs::read_to_string(&file) {
        Ok(v) if v.trim().parse::<i32>().ok() == Some(score) => false,
        Ok(_) => match std::fs::write(&file, score.to_string()) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(pid, score, error = %e, "cannot set oom_score_adj");
                false
            }
        },
        // Gone in between.
        Err(_) => false,
    }
}

fn create_log(path: &Path) -> Result<(), RuntimeError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
        .map(drop)
        .map_err(|e| RuntimeError::Other(format!("cannot create {}: {e}", path.display())))
}

/// How the file begins that has all that was written into the root of a sandbox.
const FILESTORE: &str = ".gvisor.filestore.";

/// With its default `overlay2=root:self`, runsc keeps the sandbox's root
/// overlay in a filestore file inside the rootfs mount source (the snapshot's
/// writable layer) and refuses to start if one already exists. A runsc that
/// died during create (or a killed sandbox) leaves it behind, which would make
/// every later start of the same container fail. The name is fixed and
/// derived from the container id; only a regular file of that name in the
/// overlay upper dir is removed (a symlink planted by the workload is
/// removed as a link, never followed).
fn remove_stale_filestore(mounts: &[api::containerd::types::Mount], container_id: &str) {
    let name = format!("{FILESTORE}{container_id}");
    for mount in mounts {
        for option in &mount.options {
            let Some(upper) = option.strip_prefix("upperdir=") else { continue };
            let path = Path::new(upper).join(&name);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() || meta.file_type().is_symlink() => {
                    match std::fs::remove_file(&path) {
                        Ok(()) => tracing::info!(container = container_id, "removed a stale gVisor filestore file"),
                        Err(e) => {
                            tracing::warn!(container = container_id, error = %e, "cannot remove a stale gVisor filestore file")
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Mounts the writable layer of a container `volatile`: unmounting an
/// overlay otherwise syncs the whole filesystem under its upper directory,
/// which on a node that is writing a lot (an image pull, a build) holds
/// the stop of an instance - and with it a sleep, or the wake that waits
/// for it - for seconds to minutes. The price is that the layer does not
/// survive a crash of the node; the layer of an app instance is not a
/// place for data that must.
fn make_volatile(mounts: &mut [api::containerd::types::Mount]) {
    for mount in mounts {
        if mount.r#type == "overlay"
            && mount.options.iter().any(|o| o.starts_with("upperdir="))
            && !mount.options.iter().any(|o| o == "volatile")
        {
            mount.options.push("volatile".to_owned());
        }
    }
}

/// The kernel's mark of a volatile mount in the work directories of
/// `mounts`.
fn volatile_markers(mounts: &[api::containerd::types::Mount]) -> impl Iterator<Item = PathBuf> + '_ {
    mounts
        .iter()
        .filter(|m| m.r#type == "overlay")
        .flat_map(|m| m.options.iter())
        .filter_map(|o| o.strip_prefix("workdir="))
        .map(|work| Path::new(work).join("work/incompat/volatile"))
}

/// Removes the mark after the layer was unmounted in an orderly way (the
/// task was deleted). The kernel creates `work/incompat/volatile` when it
/// mounts a volatile overlay (with a file `dirty` in it) and never removes
/// it: it leaves to whoever mounts the layer to know that nothing went down
/// in between.
fn clear_volatile_marker(mounts: &[api::containerd::types::Mount], container_id: &str) {
    for marker in volatile_markers(mounts) {
        match std::fs::remove_dir_all(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(container = container_id, error = %e, "cannot remove the mark of a volatile mount");
            }
        }
    }
}

/// Whether a volatile overlay was left mounted when the node went down:
/// the kernel refuses to mount a layer again while `work/incompat/volatile`
/// exists in its work directory, and the agent removes that mark only
/// after an orderly unmount ([`clear_volatile_marker`]).
fn stale_volatile_marker(mounts: &[api::containerd::types::Mount]) -> bool {
    volatile_markers(mounts).any(|marker| marker.exists())
}

/// The `volatile` overlay option exists since Linux 5.10.
fn volatile_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|release| kernel_at_least(&release, 5, 10))
    })
}

fn kernel_at_least(release: &str, major: u32, minor: u32) -> bool {
    let mut parts = release.trim().split(|c: char| !c.is_ascii_digit());
    let mut next = || parts.next().and_then(|p| p.parse::<u32>().ok());
    match (next(), next()) {
        (Some(a), Some(b)) => (a, b) >= (major, minor),
        _ => false,
    }
}

/// How containerd reaches an image's registry: plain HTTP for a dev
/// registry, the hosts directory for a registry that has one there (only
/// its own directory is read), and the pull token for its own registry only.
fn registry_resolver(
    insecure: &[String],
    hosts_dir: Option<&Path>,
    domain: &str,
    auth: Option<&PullAuth>,
) -> Option<RegistryResolver> {
    let insecure = insecure.iter().any(|r| r == domain);
    let plain_name = !domain.is_empty() && !domain.contains('/') && !domain.starts_with('.');
    let hosts_dir = hosts_dir.filter(|dir| plain_name && dir.join(domain).join("hosts.toml").is_file());
    // The credential goes to its own registry only.
    let auth = auth.filter(|a| a.registry == domain);
    if !insecure && auth.is_none() && hosts_dir.is_none() {
        return None;
    }
    let mut resolver = RegistryResolver::default();
    if insecure {
        resolver.default_scheme = "http".to_owned();
    }
    if let Some(dir) = hosts_dir {
        resolver.host_dir = dir.to_string_lossy().into_owned();
    }
    if let Some(auth) = auth {
        resolver.headers.insert("Authorization".to_owned(), format!("Bearer {}", auth.token.expose()));
    }
    Some(resolver)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::convert::Infallible;
    use std::sync::Mutex;

    use bytes::Bytes;
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::Frame;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    use super::api::containerd::types::{Descriptor, Mount};
    use super::*;
    use crate::runtime::WorkloadNetwork;
    use crate::secret::Secret;
    use crate::validate::{ContainerSpec, NetworkMode, Resources};

    /// A containerd that has these images and containers, and takes whatever else it is asked for.
    #[derive(Default)]
    struct Fake {
        /// The manifest's digest by the image's name.
        images: HashMap<String, String>,
        content: HashMap<String, Vec<u8>>,
        containers: Vec<containers::Container>,
        /// The containers that were made, by id.
        made: Mutex<Vec<String>>,
        /// What was changed of which container.
        changed: Mutex<Vec<(Vec<String>, containers::Container)>>,
        /// The containers have ended a moment ago, and this is what their shim notes, if it does. `None`: they have no task.
        ended: Option<Option<u32>>,
        /// They have a task that was never started, and whose end nobody notes.
        created: bool,
        /// The tasks that were deleted.
        deleted: Mutex<Vec<String>>,
    }

    #[test]
    fn a_transfer_that_broke_off_is_told_from_one_that_was_refused() {
        let unknown = |message: &str| broke_off(&tonic::Status::unknown(message));
        let signed = format!("https://cdn.example.com/blob?sig={}", "a".repeat(900));
        for message in [
            // As GitHub's registry did on 27 December 2026, in the middle of a layer.
            "failed to copy: read tcp 10.0.2.15:40888->185.199.110.154:443: read: connection reset by peer",
            "failed to resolve image: failed to do request: Head \"https://ghcr.io/v2/a/b/manifests/1\": dial tcp 140.82.121.34:443: connect: connection refused",
            "failed to resolve image: failed to do request: Head \"https://ghcr.io/v2/a/b/manifests/1\": net/http: TLS handshake timeout",
            "failed to copy: httpReadSeeker: failed open: unexpected status code https://ghcr.io/v2/a/b/blobs/sha256:00: 503 Service Unavailable",
            &format!("failed to copy: httpReadSeeker: failed open: failed to do request: Get \"{signed}\": EOF"),
        ] {
            assert!(unknown(message), "{message}");
        }
        for message in [
            "failed to resolve image: pull access denied, repository does not exist or may require authorization: server message: insufficient_scope: authorization failed",
            "failed to resolve image: unexpected status from HEAD request to https://registry-1.docker.io/v2/a/b/manifests/1: 429 Too Many Requests",
            "failed to extract layer sha256:00: write /var/lib/containerd/x: no space left on device",
        ] {
            assert!(!unknown(message), "{message}");
        }
        // One that is not there was not lost on the way, whatever its address says.
        assert!(!broke_off(&tonic::Status::not_found("docker.io/a/b: 503 Service Unavailable: not found")));
    }

    fn in_a_stack(joins: bool) -> Container {
        let stack = container::Stack { id: "one".to_owned(), names: vec![], joins };
        Container { stack: Some(stack), ..Default::default() }
    }

    #[test]
    fn a_container_of_a_compose_file_runs_as_in_docker() {
        let found = |own: &Container, image: Option<&str>| {
            let id = whom(None, Some(own), image).find("web:x:1000:50::/:\n", "disks:x:7:web\n");
            let id = id.unwrap_or_else(|e| panic!("{e}"));
            (id.uid, id.gid, id.groups)
        };
        let of_stack = in_a_stack(false);
        assert_eq!(found(&of_stack, Some("2000")), (2000, 0, vec![]));
        assert_eq!(found(&of_stack, Some("web")), (1000, 50, vec![7]));
        // What only joins stays what it was.
        for own in [Container::default(), in_a_stack(true)] {
            assert_eq!(found(&own, Some("2000")), (2000, 2000, vec![]));
            assert_eq!(found(&own, Some("web")), (1000, 50, vec![]));
            assert_eq!(found(&own, None), (0, 0, vec![]));
        }
        assert_eq!(whom(Some((70, 71)), Some(&of_stack), Some("web")), whom(Some((70, 71)), None, None));
    }

    #[test]
    fn a_container_of_a_compose_file_is_asked_to_end_as_in_docker() {
        let image = |signal: Option<&str>| image::ProcessConfig {
            stop_signal: signal.map(str::to_owned),
            ..Default::default()
        };
        let of_stack = in_a_stack(false);
        for (signal, expected) in [(Some("SIGINT"), 2), (Some("no signal"), 15), (None, 15)] {
            assert_eq!(stop_signal(&of_stack, &image(signal)), Some(expected), "{signal:?}");
        }
        assert_eq!(stop_signal(&Container { stop_signal: Some(3), ..of_stack }, &image(Some("SIGINT"))), Some(3));
        for own in [Container::default(), in_a_stack(true)] {
            assert_eq!(stop_signal(&own, &image(Some("SIGINT"))), None);
        }
    }

    /// What gVisor's shim says of a sandbox that is gone: 0, before it has noted the end and while it does.
    fn just_ended(id: String, seconds: i64) -> api::containerd::v1::types::Process {
        let exited_at = Some(prost_types::Timestamp { seconds, nanos: 0 });
        let status = ProcStatus::Stopped.into();
        api::containerd::v1::types::Process { id, pid: 42, status, exited_at, ..Default::default() }
    }

    fn digest_of(bytes: &[u8]) -> String {
        format!("sha256:{}", data_encoding::HEXLOWER.encode(&Sha256::digest(bytes)))
    }

    #[allow(clippy::unwrap_used)]
    impl Fake {
        /// An image with one layer whose process has `env`.
        fn with_image(&mut self, name: &ImageRef, env: &[String]) {
            let config = serde_json::json!({
                "config": { "User": "1000:1000", "Env": env, "Cmd": ["/app"] },
                "rootfs": { "diff_ids": [digest_of(b"a layer")] },
            });
            let config = serde_json::to_vec(&config).unwrap();
            let manifest = serde_json::json!({ "config": { "digest": digest_of(&config), "size": config.len() } });
            let manifest = serde_json::to_vec(&manifest).unwrap();
            self.images.insert(name.as_str().to_owned(), digest_of(&manifest));
            self.content.extend([(digest_of(&config), config), (digest_of(&manifest), manifest)]);
        }

        /// The messages that answer `asked`.
        fn answer(&self, call: &str, asked: &[u8]) -> Vec<Vec<u8>> {
            match call {
                "/containerd.services.images.v1.Images/Get" => {
                    let name = images::GetImageRequest::decode(asked).unwrap().name;
                    let digest = self.images[&name].clone();
                    let target = Some(Descriptor { digest, ..Default::default() });
                    let image = Some(images::Image { name, target, ..Default::default() });
                    vec![images::GetImageResponse { image }.encode_to_vec()]
                }
                "/containerd.services.content.v1.Content/Read" => {
                    let data = self.content[&content::ReadContentRequest::decode(asked).unwrap().digest].clone();
                    vec![content::ReadContentResponse { offset: 0, data }.encode_to_vec()]
                }
                "/containerd.services.containers.v1.Containers/ListStream" => {
                    let one =
                        |c: &containers::Container| containers::ListContainerMessage { container: Some(c.clone()) };
                    self.containers.iter().map(|c| one(c).encode_to_vec()).collect()
                }
                "/containerd.services.containers.v1.Containers/Create" => {
                    let made = containers::CreateContainerRequest::decode(asked).unwrap().container.unwrap();
                    self.made.lock().unwrap().push(made.id);
                    vec![vec![]]
                }
                "/containerd.services.containers.v1.Containers/Update" => {
                    let asked = containers::UpdateContainerRequest::decode(asked).unwrap();
                    self.changed.lock().unwrap().push((asked.update_mask.unwrap().paths, asked.container.unwrap()));
                    vec![vec![]]
                }
                "/containerd.services.tasks.v1.Tasks/Get" => {
                    let id = tasks::GetRequest::decode(asked).unwrap().container_id;
                    // Go's zero time.
                    let mut process = self.ended.map(|_| just_ended(id.clone(), -62_135_596_800));
                    if self.created {
                        let status = ProcStatus::Created.into();
                        process =
                            Some(api::containerd::v1::types::Process { id, pid: 42, status, ..Default::default() });
                    }
                    vec![tasks::GetResponse { process }.encode_to_vec()]
                }
                "/containerd.services.tasks.v1.Tasks/Delete" => {
                    let id = tasks::DeleteTaskRequest::decode(asked).unwrap().container_id;
                    self.deleted.lock().unwrap().push(id);
                    vec![vec![]]
                }
                "/containerd.services.tasks.v1.Tasks/List" => {
                    let ended = self.containers.iter().filter(|_| self.ended.is_some());
                    let tasks = ended.map(|c| just_ended(c.id.clone(), 1_798_000_000)).collect();
                    vec![tasks::ListTasksResponse { tasks }.encode_to_vec()]
                }
                "/containerd.services.tasks.v1.Tasks/Wait" => {
                    let exited_at = Some(prost_types::Timestamp { seconds: 1_798_000_000, nanos: 0 });
                    vec![tasks::WaitResponse { exit_status: self.ended.flatten().unwrap(), exited_at }.encode_to_vec()]
                }
                _ => vec![vec![]],
            }
        }

        /// The driver, with this at the other end of its socket.
        fn serve(self: &Arc<Self>, dir: &Path) -> Containerd {
            let socket = dir.join("containerd.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let fake = self.clone();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let fake = fake.clone();
                    let service = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                        let fake = fake.clone();
                        async move {
                            let call = request.uri().path().to_owned();
                            let asked = request.into_body().collect().await?.to_bytes();
                            if call.ends_with("Tasks/Wait") && (fake.created || fake.ended == Some(None)) {
                                std::future::pending::<()>().await;
                            }
                            let messages = fake.answer(&call, &asked[5..]).into_iter().map(|message| {
                                let mut frame = vec![0];
                                frame.extend(u32::try_from(message.len()).unwrap().to_be_bytes());
                                frame.extend(message);
                                Frame::data(Bytes::from(frame))
                            });
                            let ok =
                                (http::HeaderName::from_static("grpc-status"), http::HeaderValue::from_static("0"));
                            let frames = messages.chain([Frame::trailers(http::HeaderMap::from_iter([ok]))]);
                            let body = StreamBody::new(futures_util::stream::iter(frames.map(Ok::<_, Infallible>)));
                            let answer = http::Response::builder().header("content-type", "application/grpc");
                            Ok::<_, hyper::Error>(answer.body(body).unwrap())
                        }
                    });
                    let server = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                    tokio::spawn(server.serve_connection(TokioIo::new(stream), service));
                }
            });
            Containerd::new(ContainerdConfig {
                socket,
                namespace: "test".to_owned(),
                snapshotter: "overlayfs".to_owned(),
                log_dir: dir.to_owned(),
                run_dir: dir.to_owned(),
                shim_search_path: vec![],
                cgroup_root: dir.to_owned(),
                insecure_registries: vec![],
                registry_hosts_dir: None,
                direct_runc: None,
                program: "/nowhere".into(),
                tmp: None,
            })
            .unwrap()
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn the_containers_are_listed_however_long_their_specs_are() {
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<WorkloadKey> =
            (10..30).map(|i| WorkloadKey::new(format!("0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeee{i}"), 3)).collect();
        let mut all: Vec<containers::Container> = keys
            .iter()
            .map(|key| containers::Container {
                id: key.container_id(),
                labels: HashMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_INSTANCE.to_owned(), key.instance_id.clone()),
                    (LABEL_GENERATION.to_owned(), key.generation.to_string()),
                ]),
                spec: Some(Any { type_url: SPEC_TYPE_URL.to_owned(), value: vec![b' '; 1 << 20] }),
                ..Default::default()
            })
            .collect();
        all.insert(7, containers::Container { id: "somebody-elses".to_owned(), ..Default::default() });
        // Too much for one answer of containerd.
        assert!(all.iter().map(Message::encoded_len).sum::<usize>() > 16 << 20);
        let containerd = Arc::new(Fake { containers: all, ..Default::default() }).serve(dir.path());
        let listed: Vec<WorkloadKey> = containerd.list().await.unwrap().into_iter().map(|w| w.key).collect();
        assert_eq!(listed, keys);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn an_exit_code_that_the_shim_has_not_noted_yet_is_not_0() {
        let key = WorkloadKey::new("0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee", 3);
        let job = containers::Container {
            id: key.container_id(),
            labels: HashMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_INSTANCE.to_owned(), key.instance_id.clone()),
                (LABEL_GENERATION.to_owned(), key.generation.to_string()),
            ]),
            ..Default::default()
        };
        for (ended, expected) in [(Some(3), TaskStatus::Stopped { exit_code: 3 }), (None, TaskStatus::Unknown)] {
            let dir = tempfile::tempdir().unwrap();
            let fake = Fake { containers: vec![job.clone()], ended: Some(ended), ..Default::default() };
            let containerd = Arc::new(fake).serve(dir.path());
            let looked = containerd.task(&job.id).await.unwrap().map(|task| task.status);
            assert_eq!(looked, Some(expected));
            let listed = containerd.list().await.unwrap().remove(0).task.map(|task| task.status);
            assert_eq!(listed, Some(expected));
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn what_was_created_and_never_started_ends_without_a_word_of_its_shim() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Arc::new(Fake { created: true, ..Default::default() });
        let containerd = fake.serve(dir.path());
        for id in ["i-1-g1", "i-2-g1"] {
            let cgroup = dir.path().join("oxarium").join(id);
            std::fs::create_dir_all(&cgroup).unwrap();
            std::fs::write(cgroup.join("cgroup.kill"), "").unwrap();
            std::fs::write(cgroup.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        }
        let began = std::time::Instant::now();
        // Nobody in there needs its grace time.
        containerd.stop("i-1-g1", Duration::from_secs(60)).await.unwrap();
        containerd.end_now("i-2-g1").await.unwrap();
        assert!(began.elapsed() < Duration::from_secs(4), "{:?}", began.elapsed());
        assert_eq!(*fake.deleted.lock().unwrap(), ["i-1-g1", "i-2-g1"]);
        for id in ["i-1-g1", "i-2-g1"] {
            assert_eq!(std::fs::read(dir.path().join("oxarium").join(id).join("cgroup.kill")).unwrap(), b"1");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_shim_has_some_seconds_from_the_moment_in_which_its_task_is_empty() {
        let began = tokio::time::Instant::now();
        // For two seconds, then there is a process again, and none from the fifth second on.
        let is_empty = || matches!(began.elapsed().as_secs(), 1 | 2 | 5..);
        holds_for(is_empty, Duration::from_secs(5)).await;
        let took = began.elapsed().as_secs_f64();
        assert!((10.0..10.2).contains(&took), "{took}");
        // One that does not end is not given up, however short the patience is.
        let ends = holds_for(|| false, Duration::ZERO);
        assert!(tokio::time::timeout(Duration::from_secs(60), ends).await.is_err());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_shim_is_given_up_only_when_nothing_of_its_task_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let containerd = Arc::new(Fake::default()).serve(dir.path());
        let cgroup = dir.path().join("oxarium/i-1-g1");
        std::fs::create_dir_all(&cgroup).unwrap();
        let no_answer = RuntimeError::Unavailable(TIMED_OUT.to_owned());
        let runs = RuntimeError::Other("containerd: Unknown: cannot delete a running container".to_owned());
        let others = [
            RuntimeError::Unavailable("transport error".to_owned()),
            RuntimeError::Other("containerd: Unknown: failed rootfs umount: device or resource busy".to_owned()),
        ];
        let lost = |e: &RuntimeError| [true, false].map(|told| containerd.is_shim_lost("i-1-g1", e, told));
        for (populated, answers) in [(1, [[false, false], [false, false]]), (0, [[true, true], [false, true]])] {
            std::fs::write(cgroup.join("cgroup.events"), format!("populated {populated}\nfrozen 0\n")).unwrap();
            assert_eq!([lost(&no_answer), lost(&runs)], answers, "populated {populated}");
            assert!(others.iter().all(|e| lost(e) == [false, false]));
        }
        // The runtime has already removed the cgroup.
        std::fs::remove_dir_all(&cgroup).unwrap();
        assert_eq!([lost(&no_answer), lost(&runs)], [[true, true], [false, true]]);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn what_an_older_agent_has_made_gets_todays_place_once() {
        let dir = tempfile::tempdir().unwrap();
        let stored = |n: u32, kind: WorkloadKind, score_adj: i32| {
            let key = WorkloadKey::new(format!("0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeee{n}"), 1);
            let spec = serde_json::json!({
                "process": { "args": ["/app"], "oomScoreAdj": score_adj },
                "linux": { "namespaces": [{ "type": "network", "path": "/run/netns/x" }] },
            });
            containers::Container {
                id: key.container_id(),
                labels: HashMap::from([
                    (LABEL_MANAGED.to_owned(), "true".to_owned()),
                    (LABEL_INSTANCE.to_owned(), key.instance_id.clone()),
                    (LABEL_GENERATION.to_owned(), key.generation.to_string()),
                    (LABEL_KIND.to_owned(), kind.as_str().to_owned()),
                ]),
                spec: Some(Any { type_url: SPEC_TYPE_URL.to_owned(), value: serde_json::to_vec(&spec).unwrap() }),
                ..Default::default()
            }
        };
        let old = stored(1, WorkloadKind::Postgres, 300);
        let containers = vec![stored(0, WorkloadKind::App, 500), old.clone(), stored(2, WorkloadKind::Postgres, 200)];
        let fake = Arc::new(Fake { containers, ..Default::default() });
        let containerd = fake.serve(dir.path());
        for _ in 0..2 {
            assert_eq!(containerd.list().await.unwrap().len(), 3);
        }
        let changed = fake.changed.lock().unwrap();
        let [(what, container)] = changed.as_slice() else { panic!("{changed:?}") };
        assert_eq!((what.as_slice(), &container.id), (["spec".to_owned()].as_slice(), &old.id));
        let spec = |c: &containers::Container| {
            let spec = c.spec.clone().unwrap();
            assert_eq!(spec.type_url, SPEC_TYPE_URL);
            serde_json::from_slice::<serde_json::Value>(&spec.value).unwrap()
        };
        let mut expected = spec(&old);
        expected["process"]["oomScoreAdj"] = 200.into();
        assert_eq!(spec(container), expected);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn an_image_that_brings_too_much_is_refused_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (large, usual): (ImageRef, ImageRef) = ("large".parse().unwrap(), "usual".parse().unwrap());
        let mut fake = Fake::default();
        fake.with_image(&large, &vec![format!("A={}", "x".repeat(1000)); 300]);
        fake.with_image(&usual, &["PATH=/bin".to_owned(), format!("A={}", "x".repeat(1000))]);
        let fake = Arc::new(fake);
        let containerd = fake.serve(dir.path());
        let request = |image: &ImageRef, instance: &str| CreateRequest {
            key: WorkloadKey::new(instance, 1),
            spec: ContainerSpec {
                image: image.clone(),
                command: None,
                args: None,
                env: BTreeMap::new(),
                resources: Resources {
                    cpu_millis: 250,
                    memory_bytes: 64 << 20,
                    cpu_max_millis: None,
                    memory_max_bytes: None,
                },
                ports: vec![],
                sandbox: Sandbox::Runc,
                health: None,
                identity: None,
                network: NetworkMode::Bridge,
                host_ports: vec![],
                egress_to: None,
                app: None,
            },
            spec_hash: String::new(),
            network: WorkloadNetwork::Bridge {
                address: Ipv4Addr::new(10, 96, 7, 2),
                netns_path: dir.path().join("netns"),
            },
            hostname: "h".to_owned(),
            etc_dir: dir.path().to_owned(),
            pids_limit: 4096,
            kind: WorkloadKind::Container,
            mounts: vec![],
            volumes: vec![],
            user: None,
            locked_down: false,
            volume: None,
            builder: None,
            repeatable: false,
        };
        let (large, usual) = (
            request(&large, "0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeee1"),
            request(&usual, "0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeee2"),
        );
        let refused = containerd.create(&large).await.err().unwrap();
        assert!(refused.is_permanent() && refused.to_string().starts_with("image_env_too_large: "), "{refused}");
        let created = containerd.create(&usual).await.unwrap();
        assert_eq!((created.uid, created.gid), (1000, 1000));
        assert_eq!(*fake.made.lock().unwrap(), [usual.key.container_id()]);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn the_hosts_directory_is_used_only_for_a_registry_that_has_one() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("console.example.com")).unwrap();
        std::fs::write(dir.path().join("console.example.com/hosts.toml"), "").unwrap();
        let auth = PullAuth { registry: "console.example.com".to_owned(), token: Secret::new("t0ken".to_owned()) };
        let ours = registry_resolver(&[], Some(dir.path()), "console.example.com", Some(&auth)).unwrap();
        assert_eq!(ours.host_dir, dir.path().to_string_lossy());
        assert_eq!(ours.headers.get("Authorization").map(String::as_str), Some("Bearer t0ken"));
        assert_eq!(ours.default_scheme, "");
        // Another registry: no directory of its own, no token of ours, nothing changed.
        assert!(registry_resolver(&[], Some(dir.path()), "ghcr.io", Some(&auth)).is_none());
        // Names that would leave the directory are never looked up.
        assert!(registry_resolver(&[], Some(dir.path()), "../etc", None).is_none());
        // Without the setting the token alone, as before.
        let before = registry_resolver(&[], None, "console.example.com", Some(&auth)).unwrap();
        assert_eq!(before.host_dir, "");
    }

    fn overlay(work: &Path) -> Mount {
        Mount {
            r#type: "overlay".to_owned(),
            source: "overlay".to_owned(),
            options: vec![
                "index=off".to_owned(),
                format!("workdir={}", work.display()),
                "upperdir=/snapshots/7/fs".to_owned(),
                "lowerdir=/snapshots/3/fs".to_owned(),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn only_a_writable_overlay_is_made_volatile_and_only_once() {
        let read_only = Mount {
            r#type: "overlay".to_owned(),
            options: vec!["lowerdir=/snapshots/3/fs:/snapshots/2/fs".to_owned()],
            ..Default::default()
        };
        let bind = Mount {
            r#type: "bind".to_owned(),
            options: vec!["rbind".to_owned(), "rw".to_owned()],
            ..Default::default()
        };
        let mut mounts = vec![overlay(Path::new("/snapshots/7/work")), read_only.clone(), bind.clone()];
        make_volatile(&mut mounts);
        make_volatile(&mut mounts);
        assert_eq!(mounts[0].options.iter().filter(|o| *o == "volatile").count(), 1);
        assert_eq!(mounts[0].options.len(), 5);
        assert_eq!(mounts[1], read_only);
        assert_eq!(mounts[2], bind);
    }

    #[test]
    fn a_layer_left_mounted_at_a_crash_is_recognised() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let mounts = vec![overlay(dir.path())];
        assert!(!stale_volatile_marker(&mounts));
        std::fs::create_dir_all(dir.path().join("work")).unwrap_or_else(|e| panic!("{e}"));
        assert!(!stale_volatile_marker(&mounts));
        // What the kernel leaves in the work directory of a volatile mount.
        std::fs::create_dir_all(dir.path().join("work/incompat/volatile")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.path().join("work/incompat/volatile/dirty"), b"").unwrap_or_else(|e| panic!("{e}"));
        assert!(stale_volatile_marker(&mounts));
        // After an orderly unmount the agent takes the mark away.
        clear_volatile_marker(&mounts, "c");
        clear_volatile_marker(&mounts, "c");
        assert!(!stale_volatile_marker(&mounts));
        assert!(dir.path().join("work/incompat").is_dir());
    }

    #[test]
    fn the_oom_rules_come_from_the_kind_and_the_spec() {
        let spec = |v: serde_json::Value| serde_json::to_vec(&v).unwrap_or_default();
        let app = spec(serde_json::json!({
            "process": { "oomScoreAdj": 500 },
            "linux": { "resources": { "unified": { "memory.oom.group": "1" } } }
        }));
        assert_eq!(OomRules::of(WorkloadKind::App, &app), OomRules { score_adj: Some(500), group: true });
        let database = spec(serde_json::json!({ "process": { "oomScoreAdj": 300 }, "linux": { "resources": {} } }));
        let rules = OomRules { score_adj: Some(200), group: false };
        assert_eq!(OomRules::of(WorkloadKind::Postgres, &database), rules);
        assert_eq!(OomRules::of(WorkloadKind::App, b"not json"), OomRules::default());
    }

    #[test]
    fn a_process_outside_the_cgroup_keeps_its_score() {
        // This test process is in no container's cgroup: nothing is written.
        assert!(!set_oom_score_adj(std::process::id(), 1000, "/oxarium/i-none-g1"));
    }

    #[test]
    fn a_cgroup_is_matched_by_whole_components() {
        assert!(in_cgroup("/oxarium/i-x-g1", "/oxarium/i-x-g1"));
        assert!(in_cgroup("/oxarium/i-x-g1/sub", "/oxarium/i-x-g1"));
        assert!(in_cgroup("/node.slice/oxarium/i-x-g1", "/oxarium/i-x-g1"));
        assert!(!in_cgroup("/oxarium/i-x-g10", "/oxarium/i-x-g1"));
        assert!(!in_cgroup("/oxarium/i-x-g10/sub", "/oxarium/i-x-g1"));
        assert!(!in_cgroup("/", "/oxarium/i-x-g1"));
    }

    #[test]
    fn kernel_releases_are_compared_by_major_and_minor() {
        assert!(kernel_at_least("6.8.0-151-generic\n", 5, 10));
        assert!(kernel_at_least("5.10.0", 5, 10));
        assert!(kernel_at_least("5.15.167.4-microsoft-standard-WSL2", 5, 10));
        assert!(!kernel_at_least("5.9.16", 5, 10));
        assert!(!kernel_at_least("4.19.0-27-amd64", 5, 10));
        assert!(!kernel_at_least("unknown", 5, 10));
        assert!(!kernel_at_least("", 5, 10));
    }
}
