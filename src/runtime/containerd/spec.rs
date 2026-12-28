//! OCI runtime spec for an instance container.
//!
//! Hardened defaults: containerd's default capability set minus `NET_RAW`,
//! `noNewPrivileges`, the usual masked/read-only `/proc` and `/sys` paths,
//! a seccomp profile that denies kernel-surface syscalls (module loading,
//! mounts, namespaces, bpf, perf, keyrings, io_uring, user namespaces), no
//! swap, cgroup limits from `resources`, a pids limit, and the network
//! namespace prepared by the network driver. A build has a profile of its own
//! ([`BuilderProfile`](crate::runtime::BuilderProfile)): it is the root of a
//! gVisor sandbox, and what it may do there is no right on the node.

use std::path::Path;

use serde_json::{Value, json};

use super::image::ProcessConfig;
use crate::app::files::{content_path, folder_path};
use crate::runtime::{
    BindMount, CreateRequest, ExecProcess, ExecRequest, Helper, RuntimeError, SandboxRequest, VolumeMount, Window,
    WorkloadNetwork,
};
use crate::sandbox::spec::Resources;
use crate::validate::ServiceIdentity;

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const CPU_PERIOD_US: u64 = 100_000;

const CAPABILITIES: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FSETID",
    "CAP_FOWNER",
    "CAP_MKNOD",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETFCAP",
    "CAP_SETPCAP",
    "CAP_NET_BIND_SERVICE",
    "CAP_SYS_CHROOT",
    "CAP_KILL",
    "CAP_AUDIT_WRITE",
];

/// What a builder has besides: BuildKit mounts the layers, and runc makes the containers of the steps. Those get what a
/// container has by default, the raw sockets of a `ping` among it.
const BUILDER_CAPABILITIES: &[&str] =
    &["CAP_DAC_READ_SEARCH", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_RESOURCE"];

const MASKED_PATHS: &[&str] = &[
    "/proc/acpi",
    "/proc/asound",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];

const READONLY_PATHS: &[&str] = &["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"];

/// Syscalls denied with EPERM. Unknown names on an architecture are
/// ignored by runc/libseccomp.
const DENIED_SYSCALLS: &[&str] = &[
    "acct",
    "add_key",
    "bpf",
    "clock_adjtime",
    "clock_settime",
    "create_module",
    "delete_module",
    "finit_module",
    "fsconfig",
    "fsmount",
    "fsopen",
    "fspick",
    "get_kernel_syms",
    "init_module",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "ioperm",
    "iopl",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "lookup_dcookie",
    "mount",
    "mount_setattr",
    "move_mount",
    "name_to_handle_at",
    "nfsservctl",
    "open_by_handle_at",
    "open_tree",
    "perf_event_open",
    "pivot_root",
    "query_module",
    "quotactl",
    "quotactl_fd",
    "reboot",
    "request_key",
    "setns",
    "settimeofday",
    "stime",
    "swapoff",
    "swapon",
    "_sysctl",
    "sysfs",
    "umount",
    "umount2",
    "unshare",
    "uselib",
    "userfaultfd",
    "ustat",
    "vm86",
    "vm86old",
];

const CLONE_NEWUSER: u64 = 0x1000_0000;
const ENOSYS: u32 = 38;
const EPERM: u32 = 1;

fn seccomp_architectures() -> Vec<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => vec!["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
        "aarch64" => vec!["SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM"],
        _ => vec![],
    }
}

pub fn seccomp_profile() -> Value {
    json!({
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": seccomp_architectures(),
        "syscalls": [
            { "names": DENIED_SYSCALLS, "action": "SCMP_ACT_ERRNO", "errnoRet": EPERM },
            // clone3 cannot be filtered on its flags: make libc fall back to clone.
            { "names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": ENOSYS },
            // No new user namespaces (a large kernel attack surface).
            { "names": ["clone"], "action": "SCMP_ACT_ERRNO", "errnoRet": EPERM,
              "args": [ { "index": 0, "value": CLONE_NEWUSER, "valueTwo": CLONE_NEWUSER, "op": "SCMP_CMP_MASKED_EQ" } ] }
        ]
    })
}

/// argv following Kubernetes semantics: `command` replaces the image
/// ENTRYPOINT (and drops CMD unless `args` is given), `args` replaces CMD.
pub fn argv(image: &ProcessConfig, command: Option<&[String]>, args: Option<&[String]>) -> Vec<String> {
    let entrypoint: Vec<String> = match command {
        Some(c) => c.to_vec(),
        None => image.entrypoint.clone().unwrap_or_default(),
    };
    let rest: Vec<String> = match (command, args) {
        (_, Some(a)) => a.to_vec(),
        (Some(_), None) => vec![],
        (None, None) => image.cmd.clone().unwrap_or_default(),
    };
    entrypoint.into_iter().chain(rest).collect()
}

/// Image env, then spec env (spec wins), with a default PATH.
pub fn environment(image: &ProcessConfig, overrides: &std::collections::BTreeMap<String, String>) -> Vec<String> {
    let mut env: Vec<String> = image.env.clone().unwrap_or_default();
    env.retain(|e| e.split_once('=').is_some_and(|(k, _)| !overrides.contains_key(k)) && !e.contains('\0'));
    if !env.iter().any(|e| e.starts_with("PATH=")) && !overrides.contains_key("PATH") {
        env.insert(0, DEFAULT_PATH.to_owned());
    }
    env.extend(overrides.iter().map(|(k, v)| format!("{k}={v}")));
    env
}

/// `env` plus the `secret_env` of an app instance: the one place secret
/// values go (the OCI spec, held by containerd).
fn full_env(spec: &crate::validate::ContainerSpec) -> std::collections::BTreeMap<String, String> {
    let mut env = spec.env.clone();
    if let Some(app) = &spec.app {
        env.extend(app.secret_env.iter().map(|(k, v)| (k.clone(), v.expose().to_owned())));
    }
    env
}

/// Capabilities that survive the exec of a process that is not root. Only
/// the HTTP router has one: it runs as uid 65532 on the host network and
/// binds 80 and 443. Never a tenant's container.
fn ambient_capabilities(request: &CreateRequest) -> &'static [&'static str] {
    let router = request.kind == crate::runtime::WorkloadKind::Container
        && !request.locked_down
        && request.spec.identity == Some(ServiceIdentity::HttpRouter);
    if router { &["CAP_NET_BIND_SERVICE"] } else { &[] }
}

/// What the kernel may keep in socket buffers on this machine: the top of `net.ipv4.tcp_mem`
/// (pages, for all sockets together). The socket buffers of a service that strangers connect to are
/// charged to its container, where no budget of its own sees them. It bounds what it holds itself by
/// `resources.memory_bytes` (its memory variable); its container's limit is that plus this, so
/// that what the kernel holds for it cannot kill it. The scheduler counts `memory_bytes` only.
fn socket_memory_bytes() -> u64 {
    static BYTES: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        let pages = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_mem")
            .ok()
            .and_then(|s| s.split_whitespace().nth(2)?.parse::<u64>().ok())
            .unwrap_or(0);
        pages.saturating_mul(page_size())
    })
}

/// The page size, from the auxiliary vector (`AT_PAGESZ`); 4 KiB if it cannot be read.
fn page_size() -> u64 {
    const AT_PAGESZ: u64 = 6;
    let auxv = std::fs::read("/proc/self/auxv").unwrap_or_default();
    let (pairs, _) = auxv.as_chunks::<16>();
    pairs
        .iter()
        .map(|pair| {
            let (key, value) = pair.split_at(8);
            let word = |b: &[u8]| u64::from_ne_bytes(b.try_into().unwrap_or([0; 8]));
            (word(key), word(value))
        })
        .find(|&(key, _)| key == AT_PAGESZ)
        .map_or(4096, |(_, value)| value)
}

/// Whether strangers connect to it: a system workload with a service identity (crate::validate::ServiceIdentity), that
/// is one of the two routers or the Data API's service.
fn faces_strangers(request: &CreateRequest) -> bool {
    request.kind == crate::runtime::WorkloadKind::Container && request.spec.identity.is_some()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub uid: u32,
    pub gid: u32,
    /// Besides `gid`.
    pub groups: Vec<u32>,
}

impl ProcessIdentity {
    pub fn new(uid: u32, gid: u32) -> Self {
        Self { uid, gid, groups: Vec::new() }
    }
}

/// Whom the kernel ends first when memory runs out (fleet-protocol.md "Fit on a `system` node"): what can be done
/// again later, then an app, then a database, and a router last, because everybody's connections go through it. All of
/// them go before the platform (the control plane runs at -300 outside containerd). It is no strict order: 100 points
/// weigh as much as a tenth of the memory that ran out.
pub const OOM_SCORE_ADJ_REPEATABLE: i32 = 700;
pub const OOM_SCORE_ADJ: i32 = 500;
pub const OOM_SCORE_ADJ_DATABASE: i32 = 200;
pub const OOM_SCORE_ADJ_ROUTER: i32 = 0;

pub fn oom_score_adj(request: &CreateRequest) -> i32 {
    use crate::runtime::WorkloadKind;
    match request.kind {
        _ if request.repeatable => OOM_SCORE_ADJ_REPEATABLE,
        WorkloadKind::Container if request.spec.identity.is_some_and(ServiceIdentity::is_router) => {
            OOM_SCORE_ADJ_ROUTER
        }
        WorkloadKind::Postgres => OOM_SCORE_ADJ_DATABASE,
        WorkloadKind::Sandbox => OOM_SCORE_ADJ_REPEATABLE,
        WorkloadKind::App | WorkloadKind::Container => OOM_SCORE_ADJ,
    }
}

/// What every container has mounted. `etc_dir` has its own `resolv.conf`, `hosts` and `hostname`.
fn usual_mounts(etc_dir: &Path, shm_size: &str) -> Vec<Value> {
    let etc = |name: &str| etc_dir.join(name).to_string_lossy().into_owned();
    let ro_bind = json!(["rbind", "ro", "nosuid", "nodev", "noexec"]);
    vec![
        json!({ "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] }),
        json!({ "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"] }),
        json!({ "destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"] }),
        json!({ "destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["nosuid", "noexec", "nodev", "mode=1777", shm_size] }),
        json!({ "destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue", "options": ["nosuid", "noexec", "nodev"] }),
        json!({ "destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"] }),
        json!({ "destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup", "options": ["nosuid", "noexec", "nodev", "relatime", "ro"] }),
        json!({ "destination": "/etc/resolv.conf", "type": "bind", "source": etc("resolv.conf"), "options": ro_bind }),
        json!({ "destination": "/etc/hosts", "type": "bind", "source": etc("hosts"), "options": ro_bind }),
        json!({ "destination": "/etc/hostname", "type": "bind", "source": etc("hostname"), "options": ro_bind }),
    ]
}

pub fn build(
    request: &CreateRequest,
    image: &ProcessConfig,
    user: &ProcessIdentity,
    cgroups_path: &str,
) -> Result<Value, RuntimeError> {
    let spec = &request.spec;
    let args = argv(image, spec.command.as_deref(), spec.args.as_deref());
    if args.is_empty() || args[0].is_empty() {
        return Err(RuntimeError::Invalid("no_command: the image has no entrypoint or cmd and none was given".into()));
    }
    let own = spec.app.as_ref().map(|app| &app.container);
    let cwd = own
        .and_then(|c| c.working_dir.clone())
        .or_else(|| image.working_dir.clone().filter(|w| w.starts_with('/') && !w.contains('\0')))
        .unwrap_or_else(|| "/".into());
    let shm_size = own.and_then(|c| c.shm_bytes).map_or("size=65536k".to_owned(), |bytes| format!("size={bytes}"));
    let groups: Vec<u32> = std::iter::once(user.gid).chain(user.groups.iter().copied()).collect();
    // A database's limit may be above its guarantee (`memory_max_bytes`); the guarantee
    // (`memory.low`) is written by the agent after the start (crate::cgroup::set_memory).
    let memory = spec.resources.memory_limit() + if faces_strangers(request) { socket_memory_bytes() } else { 0 };
    // No cap: -1, which runc (cgroupfs and systemd drivers) and runsc write as `max`.
    let quota: i64 = match spec.resources.cap_millis() {
        Some(millis) => i64::try_from(u64::from(millis) * CPU_PERIOD_US / 1000).unwrap_or(i64::MAX),
        None => -1,
    };
    let capabilities = match &request.builder {
        _ if request.locked_down => Vec::new(),
        Some(_) => [CAPABILITIES, BUILDER_CAPABILITIES].concat(),
        None => CAPABILITIES.to_vec(),
    };
    let ambient = ambient_capabilities(request);

    let mut mounts = usual_mounts(&request.etc_dir, &shm_size);
    if request.locked_down {
        mounts.push(json!({ "destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "noexec", "mode=1777", "size=65536k"] }));
        mounts.push(json!({ "destination": "/run", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "noexec", "mode=755", "size=1024k"] }));
    }
    for m in &request.mounts {
        mounts.push(json!({
            "destination": m.destination,
            "type": "bind",
            "source": m.source.to_string_lossy(),
            "options": ["rbind", "nosuid", "nodev", "noexec", if m.read_only { "ro" } else { "rw" }]
        }));
    }
    if let Some(profile) = &request.builder {
        // The steps run from it, and what they install may be setuid or a device: all of it stays in the sandbox.
        mounts.push(json!({
            "destination": crate::app::build::WORKSPACE_MOUNT,
            "type": "bind",
            "source": profile.workspace.to_string_lossy(),
            "options": ["rbind", "rw"]
        }));
    }
    for VolumeMount { directory, volume } in &request.volumes {
        // Unlike those above it is the app's own: programs may lie in it.
        mounts.push(json!({
            "destination": volume.path,
            "type": "bind",
            "source": crate::storage::app::data_dir(directory).to_string_lossy(),
            "options": ["rbind", "nosuid", "nodev", if volume.read_only { "ro" } else { "rw" }]
        }));
    }
    let tmpfs = own.map(|c| c.tmpfs.as_slice()).unwrap_or_default();
    for t in tmpfs {
        let mut options = vec!["nosuid".to_owned(), "nodev".to_owned(), "mode=1777".to_owned()];
        options.extend(t.bytes.map(|bytes| format!("size={bytes}")));
        mounts.push(json!({ "destination": t.path, "type": "tmpfs", "source": "tmpfs", "options": options }));
    }
    let (files, folders) = own.map(|c| (&*c.files, &*c.folders)).unwrap_or_default();
    let files_from = files.iter().enumerate().map(|(n, file)| (&file.path, content_path(&request.etc_dir, n)));
    let folders_from = folders.iter().enumerate().map(|(n, folder)| (&folder.path, folder_path(&request.etc_dir, n)));
    for (destination, source) in files_from.chain(folders_from) {
        mounts.push(json!({
            "destination": destination,
            "type": "bind",
            "source": source.to_string_lossy(),
            // One of them may be the program itself.
            "options": ["rbind", "nosuid", "nodev", "ro"]
        }));
    }
    if !(request.volumes.is_empty() && tmpfs.is_empty() && files.is_empty() && folders.is_empty()) {
        // One that lies in another one comes after it.
        mounts.sort_by(|a, b| a["destination"].as_str().cmp(&b["destination"].as_str()));
    }

    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
        json!({ "type": "cgroup" }),
    ];
    // Network sysctls are per network namespace; in the host's namespace
    // they would change the node itself (runc refuses them there anyway).
    let sysctl = match &request.network {
        WorkloadNetwork::Bridge { netns_path, .. } => {
            namespaces.push(json!({ "type": "network", "path": netns_path.to_string_lossy() }));
            json!({ "net.ipv4.ping_group_range": "0 2147483647", "net.ipv4.ip_unprivileged_port_start": "0" })
        }
        WorkloadNetwork::Host => json!({}),
    };

    // The runsc shim of gVisor 20261130 and later hands the sandbox the
    // task's stdout and stderr only when the spec says what kind of
    // container this is; without the annotation the workload gets a pipe
    // nobody reads and dies at its first write (EPIPE). Each instance is a
    // sandbox of its own, which is what `sandbox` means to the shim.
    let mut annotations = match spec.sandbox {
        crate::validate::Sandbox::Gvisor => json!({ "io.kubernetes.cri.container-type": "sandbox" }),
        crate::validate::Sandbox::Runc => json!({}),
    };
    if let Some(profile) = &request.builder {
        // The sandbox keeps a file system of its own in the workspace's folder, in one file, and `size` is its limit.
        // The folder itself would be asked of the node for every file: several times slower for the many small ones of
        // a build, and it refuses the extended attributes (`trusted.overlay.*`, capabilities) that layers need.
        let hints = [
            ("source", profile.workspace.to_string_lossy().into_owned()),
            ("type", "tmpfs".to_owned()),
            ("share", "container".to_owned()),
            ("options", format!("mode=0700,uid=0,gid=0,size={}", profile.workspace_bytes)),
        ];
        for (name, value) in hints {
            annotations[format!("dev.gvisor.spec.mount.workspace.{name}")] = json!(value);
        }
    }

    let mut resources = json!({
        "devices": [ { "allow": false, "access": "rwm" } ],
        // `swap` is memory plus swap: no swap at all.
        "memory": { "limit": memory, "swap": memory },
        "cpu": { "quota": quota, "period": CPU_PERIOD_US },
        "pids": { "limit": request.pids_limit }
    });
    if let Some(profile) = &request.builder {
        resources["unified"] = json!({
            // An OOM ends the whole build, never one process of it.
            "memory.oom.group": "1",
            "cpu.weight": profile.cpu_weight.clamp(1, 10_000).to_string()
        });
    } else if request.kind == crate::runtime::WorkloadKind::App {
        // An app (a service, a cron or one-off run) ends as a whole at an OOM:
        // a sandbox that lost one process (its gofer) is only half alive. A
        // database or a router keeps the kernel's choice of one process:
        // Postgres starts over by itself after a backend is gone, sooner than
        // a container would.
        resources["unified"] = json!({ "memory.oom.group": "1" });
    }

    let mut spec = json!({
        "ociVersion": "1.1.0",
        "annotations": annotations,
        "process": {
            "terminal": false,
            "user": { "uid": user.uid, "gid": user.gid, "additionalGids": groups },
            "args": args,
            "env": environment(image, &full_env(spec)),
            "cwd": cwd,
            "capabilities": {
                "bounding": capabilities,
                "effective": capabilities,
                "permitted": capabilities,
                "inheritable": ambient,
                "ambient": ambient
            },
            "rlimits": [ { "type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536 } ],
            // A step of a build may use `sudo`.
            "noNewPrivileges": request.builder.is_none(),
            "oomScoreAdj": oom_score_adj(request)
        },
        "root": { "path": "rootfs", "readonly": request.locked_down },
        "hostname": request.hostname,
        "mounts": mounts,
        "linux": {
            "resources": resources,
            "cgroupsPath": cgroups_path,
            "namespaces": namespaces,
            "sysctl": sysctl,
            "maskedPaths": MASKED_PATHS,
            "readonlyPaths": READONLY_PATHS,
            "seccomp": seccomp_profile()
        }
    });
    if request.builder.is_some()
        && let Some(linux) = spec["linux"].as_object_mut()
    {
        // It mounts and makes namespaces, which the filter forbids. gVisor answers those calls itself.
        linux.remove("seccomp");
    }
    Ok(spec)
}

/// What a sandbox has of processes and threads from outside, for each that a user in it may have: gVisor needs some itself.
/// Whoever reaches it ends the whole sandbox, while one that is at its own limit only starts nothing more.
const TASKS_FOR_EACH: u32 = 4;

/// The spec of a sandbox, always for gVisor: the files of its image, and in them the agent's program, which starts what it
/// is told to as the image's user. Nothing that is secret, for containerd keeps it.
pub fn sandbox(request: &SandboxRequest, program: &Path, cgroups_path: &str) -> Value {
    let Resources { cpu_millis, memory_bytes, disk_bytes, pids } = request.resources;
    let mut mounts = usual_mounts(&request.etc_dir, "size=65536k");
    mounts.push(json!({
        "destination": crate::sandbox::PROGRAM,
        "type": "bind",
        "source": program.to_string_lossy(),
        "options": ["bind", "nosuid", "nodev", "ro"]
    }));
    let mut annotations = json!({ "io.kubernetes.cri.container-type": "sandbox" });
    // What is written goes into one file of the sandbox's own file system, as with any other container in gVisor. This way
    // that has a size, and whoever has written so much hears that the disk is full. The source is asked for and not used.
    let root = [
        ("source", "/".to_owned()),
        ("type", "bind".to_owned()),
        ("overlay", "self".to_owned()),
        ("options", format!("size={disk_bytes}")),
    ];
    for (name, value) in root {
        annotations[format!("dev.gvisor.spec.rootfs.{name}")] = json!(value);
    }
    let mut namespaces = ["pid", "ipc", "uts", "mount", "cgroup"].map(|kind| json!({ "type": kind })).to_vec();
    namespaces.push(json!({ "type": "network", "path": request.netns_path.to_string_lossy() }));
    json!({
        "ociVersion": "1.1.0",
        "annotations": annotations,
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": [crate::sandbox::PROGRAM, "inside"],
            "env": [],
            "cwd": "/",
            "capabilities": {
                "bounding": CAPABILITIES,
                "effective": CAPABILITIES,
                "permitted": CAPABILITIES
            },
            "rlimits": [
                { "type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536 },
                { "type": "RLIMIT_NPROC", "hard": pids, "soft": pids }
            ],
            "noNewPrivileges": true,
            "oomScoreAdj": OOM_SCORE_ADJ_REPEATABLE
        },
        "root": { "path": "rootfs", "readonly": false },
        "hostname": crate::sandbox::HOSTNAME,
        "mounts": mounts,
        "linux": {
            "resources": {
                "devices": [ { "allow": false, "access": "rwm" } ],
                "memory": { "limit": memory_bytes, "swap": memory_bytes },
                "cpu": { "quota": u64::from(cpu_millis) * CPU_PERIOD_US / 1000, "period": CPU_PERIOD_US },
                "pids": { "limit": pids.saturating_mul(TASKS_FOR_EACH) },
                // Half a sandbox is none.
                "unified": { "memory.oom.group": "1" }
            },
            "cgroupsPath": cgroups_path,
            "namespaces": namespaces,
            "sysctl": { "net.ipv4.ping_group_range": "0 2147483647", "net.ipv4.ip_unprivileged_port_start": "0" },
            "maskedPaths": MASKED_PATHS,
            "readonlyPaths": READONLY_PATHS,
            "seccomp": seccomp_profile()
        }
    })
}

/// What a helper may do with files that are not its own. It gets no other right.
const HELPER_CAPABILITIES: &[&str] =
    &["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID"];
/// It can be done again: when the server runs out of memory, it goes before any app.
const OOM_SCORE_ADJ_HELPER: i32 = 1000;
/// Where a helper finds the program that it runs.
const HELPER_PROGRAM: &str = "/oxarium-node";

/// The spec of a helper: an empty root with the program and what is mounted, and the node's network.
pub fn helper(helper: &Helper, program: &Path, cgroups_path: &str) -> Value {
    let args: Vec<&str> = std::iter::once(HELPER_PROGRAM).chain(helper.args.iter().map(String::as_str)).collect();
    let mut mounts = vec![
        json!({ "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] }),
        json!({ "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "noexec", "mode=755", "size=64k"] }),
        json!({
            "destination": HELPER_PROGRAM,
            "type": "bind",
            "source": program.to_string_lossy(),
            "options": ["bind", "nosuid", "nodev", "ro"]
        }),
    ];
    for BindMount { source, destination, read_only } in &helper.mounts {
        let access = if *read_only { "ro" } else { "rw" };
        mounts.push(json!({
            "destination": destination,
            "type": "bind",
            "source": source.to_string_lossy(),
            "options": ["bind", "nosuid", "nodev", "noexec", access]
        }));
    }
    let namespaces = ["pid", "ipc", "uts", "mount", "cgroup"].map(|kind| json!({ "type": kind }));
    json!({
        "ociVersion": "1.1.0",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": args,
            "env": [],
            "cwd": "/",
            "capabilities": {
                "bounding": HELPER_CAPABILITIES,
                "effective": HELPER_CAPABILITIES,
                "permitted": HELPER_CAPABILITIES
            },
            "rlimits": [ { "type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536 } ],
            "noNewPrivileges": true,
            "oomScoreAdj": OOM_SCORE_ADJ_HELPER
        },
        "root": { "path": "rootfs", "readonly": true },
        "hostname": helper.id,
        "mounts": mounts,
        "linux": {
            "resources": {
                "devices": [ { "allow": false, "access": "rwm" } ],
                "memory": { "limit": helper.memory_bytes, "swap": helper.memory_bytes },
                "pids": { "limit": 64 },
                "unified": { "cpu.weight": "1", "memory.oom.group": "1" }
            },
            "cgroupsPath": cgroups_path,
            "namespaces": namespaces,
            "maskedPaths": MASKED_PATHS,
            "readonlyPaths": READONLY_PATHS,
            "seccomp": seccomp_profile()
        }
    })
}

/// The OCI `Process` of a container's first process, from the spec that it was made with, but
/// with other arguments: the same user, environment, directory and rights.
pub fn own_process(spec: &[u8], args: &[String]) -> Result<Value, serde_json::Error> {
    #[derive(serde::Deserialize)]
    struct Spec {
        process: Value,
    }
    let Spec { mut process } = serde_json::from_slice(spec)?;
    process["args"] = json!(args);
    Ok(process)
}

/// As [`own_process`], with variables beside those of the container, or in their place, and in a
/// terminal if it is to have one.
pub fn process_with(spec: &[u8], what: &ExecProcess) -> Result<Value, serde_json::Error> {
    let mut process = own_process(spec, &what.args)?;
    let mut all = process["env"].as_array().cloned().unwrap_or_default();
    let name = |entry: &Value| entry.as_str().and_then(|entry| Some(entry.split_once('=')?.0.to_owned()));
    all.retain(|entry| name(entry).is_none_or(|name| !what.env.iter().any(|(other, _)| *other == name)));
    all.extend(what.env.iter().map(|(name, value)| json!(format!("{name}={}", value.expose()))));
    if let Some(Window { cols, rows }) = what.terminal {
        process["terminal"] = json!(true);
        process["consoleSize"] = json!({ "width": cols, "height": rows });
        if !all.iter().any(|entry| name(entry).as_deref() == Some("TERM")) {
            all.push(json!("TERM=xterm-256color"));
        }
    }
    process["env"] = Value::Array(all);
    Ok(process)
}

/// OCI `Process` of an exec inside a running container: same hardening as
/// the init process (no capabilities, `noNewPrivileges`).
pub fn exec_process(request: &ExecRequest) -> Value {
    json!({
        "terminal": false,
        "user": { "uid": request.uid, "gid": request.gid, "additionalGids": [request.gid] },
        "args": request.args,
        "env": request.env,
        "cwd": request.cwd,
        "capabilities": { "bounding": [], "effective": [], "permitted": [] },
        "rlimits": [ { "type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536 } ],
        "noNewPrivileges": true
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    use super::*;
    use crate::runtime::WorkloadKey;
    use crate::secret::Secret;
    use crate::validate::{ContainerSpec, NetworkMode, Resources, Sandbox};

    #[test]
    fn a_command_has_what_the_container_has_and_its_own_variables() {
        let own = json!({ "process": {
            "terminal": false, "user": { "uid": 33, "gid": 33, "additionalGids": [4242] }, "cwd": "/srv",
            "args": ["/entry.sh"], "env": ["PATH=/usr/bin", "WORD=its own", "WORDS=stay", "FLAG"],
            "capabilities": { "bounding": ["CAP_CHOWN"] }, "noNewPrivileges": true, "oomScoreAdj": 100
        }, "root": { "path": "rootfs" } });
        let env = [("WORD", "of the command"), ("NEW", "a=b")];
        let env = env.map(|(name, value)| (name.to_owned(), Secret::new(value.to_owned())));
        let args = vec!["sh".to_owned(), "-c".to_owned()];
        let (stdout, stderr) = ("/run/out".into(), "/run/err".into());
        let mut what = ExecProcess { args, env: env.to_vec(), stdin: None, stdout, stderr, terminal: None };
        let made =
            |what: &ExecProcess| process_with(own.to_string().as_bytes(), what).unwrap_or_else(|e| panic!("{e}"));
        let all = |more: &[&str]| {
            let all = ["PATH=/usr/bin", "WORDS=stay", "FLAG", "WORD=of the command", "NEW=a=b"];
            json!([&all[..], more].concat())
        };
        let mut expected = own["process"].clone();
        expected["args"] = json!(["sh", "-c"]);
        expected["env"] = all(&[]);
        assert_eq!(made(&what), expected);
        assert!(process_with(b"{}", &what).is_err());

        // In a terminal it knows of which kind that is, unless somebody has said so.
        what.terminal = Some(Window { cols: 120, rows: 40 });
        expected["terminal"] = json!(true);
        expected["consoleSize"] = json!({ "width": 120, "height": 40 });
        expected["env"] = all(&["TERM=xterm-256color"]);
        assert_eq!(made(&what), expected);
        what.env.push(("TERM".to_owned(), Secret::new("dumb".to_owned())));
        expected["env"] = all(&["TERM=dumb"]);
        assert_eq!(made(&what), expected);
    }

    fn image() -> ProcessConfig {
        ProcessConfig {
            entrypoint: Some(vec!["/whoami".into()]),
            cmd: Some(vec!["--default".into()]),
            env: Some(vec!["A=image".into(), "B=image".into()]),
            ..Default::default()
        }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn argv_semantics() {
        let img = image();
        assert_eq!(argv(&img, None, None), s(&["/whoami", "--default"]));
        assert_eq!(argv(&img, None, Some(&s(&["--port", "8080"]))), s(&["/whoami", "--port", "8080"]));
        assert_eq!(argv(&img, Some(&s(&["/bin/sh"])), None), s(&["/bin/sh"]));
        assert_eq!(argv(&img, Some(&s(&["/bin/sh"])), Some(&s(&["-c", "x"]))), s(&["/bin/sh", "-c", "x"]));
    }

    #[test]
    fn env_overrides_and_default_path() {
        let mut o = BTreeMap::new();
        o.insert("B".to_owned(), "spec".to_owned());
        let env = environment(&image(), &o);
        assert_eq!(env, s(&[DEFAULT_PATH, "A=image", "B=spec"]));
    }

    #[test]
    fn spec_has_limits_netns_and_hardening() {
        let request = CreateRequest {
            key: WorkloadKey::new("0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee", 3),
            spec: ContainerSpec {
                image: "alpine".parse().unwrap_or_else(|e| panic!("{e}")),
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
                netns_path: PathBuf::from("/run/oxarium-node/netns/x"),
            },
            hostname: "h".into(),
            etc_dir: PathBuf::from("/run/oxarium-node/instances/x"),
            pids_limit: 4096,
            kind: crate::runtime::WorkloadKind::Container,
            mounts: vec![],
            volumes: vec![],
            user: None,
            locked_down: false,
            volume: None,
            builder: None,
            repeatable: false,
        };
        let spec =
            build(&request, &image(), &ProcessIdentity::new(0, 0), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.pointer("/linux/resources/memory/limit"), Some(&json!(64u64 << 20)));
        assert_eq!(spec.pointer("/linux/resources/cpu/quota"), Some(&json!(25_000)));
        assert_eq!(spec.pointer("/linux/resources/pids/limit"), Some(&json!(4096)));
        assert_eq!(spec.pointer("/linux/namespaces/5/path"), Some(&json!("/run/oxarium-node/netns/x")));
        // No cap: -1, written as `max` by runc and runsc; the period stays.
        let mut uncapped = request.spec.clone();
        uncapped.resources.cpu_max_millis = Some(0);
        let uncapped = CreateRequest { spec: uncapped, ..request.clone() };
        let open =
            build(&uncapped, &image(), &ProcessIdentity::new(0, 0), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(open.pointer("/linux/resources/cpu/quota"), Some(&json!(-1)));
        assert_eq!(open.pointer("/linux/resources/cpu/period"), Some(&json!(CPU_PERIOD_US)));
        // A database's limit above its guarantee is the container's limit (no swap either).
        let mut roomy = request.spec.clone();
        roomy.resources.memory_max_bytes = Some(1 << 30);
        let roomy = CreateRequest { spec: roomy, ..request.clone() };
        let big = build(&roomy, &image(), &ProcessIdentity::new(0, 0), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(big.pointer("/linux/resources/memory/limit"), Some(&json!(1u64 << 30)));
        assert_eq!(big.pointer("/linux/resources/memory/swap"), Some(&json!(1u64 << 30)));
        assert_eq!(spec.pointer("/process/noNewPrivileges"), Some(&json!(true)));
        let caps =
            spec.pointer("/process/capabilities/bounding").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        assert!(!caps.contains(&json!("CAP_NET_RAW")) && !caps.contains(&json!("CAP_SYS_ADMIN")));
        let denied =
            spec.pointer("/linux/seccomp/syscalls/0/names").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        for name in ["mount", "unshare", "bpf", "init_module", "io_uring_setup", "keyctl"] {
            assert!(denied.contains(&json!(name)), "{name}");
        }
        let empty = ProcessConfig::default();
        assert!(matches!(
            build(&request, &empty, &ProcessIdentity::new(0, 0), "/oxarium/x"),
            Err(RuntimeError::Invalid(_))
        ));

        // Nothing survives the exec of a non-root process, except for the
        // HTTP router, which keeps the right to bind 80 and 443 and no other.
        assert_eq!(spec.pointer("/process/capabilities/ambient"), Some(&json!([])));
        assert_eq!(spec.pointer("/process/capabilities/inheritable"), Some(&json!([])));
        let mut router = request.clone();
        router.network = WorkloadNetwork::Host;
        router.spec.identity = Some(ServiceIdentity::HttpRouter);
        let built = build(&router, &image(), &ProcessIdentity::new(65532, 65532), "/oxarium/x")
            .unwrap_or_else(|e| panic!("{e}"));
        // A router's container has room for the kernel's socket buffers beside its own limit.
        assert!(socket_memory_bytes() > 0);
        assert_eq!(built.pointer("/linux/resources/memory/limit"), Some(&json!((64u64 << 20) + socket_memory_bytes())));
        assert_eq!(built.pointer("/process/capabilities/ambient"), Some(&json!(["CAP_NET_BIND_SERVICE"])));
        assert_eq!(built.pointer("/process/capabilities/inheritable"), Some(&json!(["CAP_NET_BIND_SERVICE"])));
        assert_eq!(
            built.pointer("/process/rlimits"),
            Some(&json!([{ "type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536 }]))
        );
        // So has the Data API's service, locked down as it is, and nothing else of a router's.
        let mut data = request.clone();
        data.locked_down = true;
        data.spec.identity = Some(ServiceIdentity::Data);
        let built =
            build(&data, &image(), &ProcessIdentity::new(65532, 65532), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        let room = (64u64 << 20) + socket_memory_bytes();
        assert_eq!(built.pointer("/linux/resources/memory"), Some(&json!({ "limit": room, "swap": room })));
        assert_eq!(built.pointer("/process/capabilities/bounding"), Some(&json!([])));
        assert_eq!(built.pointer("/process/capabilities/ambient"), Some(&json!([])));
        assert_eq!(built.pointer("/root/readonly"), Some(&json!(true)));
        for (identity, kind) in [
            (Some(ServiceIdentity::DbRouter), crate::runtime::WorkloadKind::Container),
            (Some(ServiceIdentity::HttpRouter), crate::runtime::WorkloadKind::App),
            (None, crate::runtime::WorkloadKind::App),
        ] {
            let mut other = router.clone();
            other.spec.identity = identity;
            other.kind = kind;
            let built = build(&other, &image(), &ProcessIdentity::new(65532, 65532), "/oxarium/x")
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(built.pointer("/process/capabilities/ambient"), Some(&json!([])), "{identity:?} {kind:?}");
            assert_eq!(built.pointer("/process/capabilities/inheritable"), Some(&json!([])));
        }

        // Host network: no network namespace and no (host-wide) net sysctls.
        let mut host = request.clone();
        host.network = WorkloadNetwork::Host;
        let spec =
            build(&host, &image(), &ProcessIdentity::new(65532, 65532), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        let namespaces = spec.pointer("/linux/namespaces").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        assert!(!namespaces.iter().any(|n| n["type"] == "network"));
        assert_eq!(spec.pointer("/linux/sysctl"), Some(&json!({})));

        // A build: the root of its sandbox mounts layers and makes the
        // containers of the steps (no seccomp filter, setuid helpers work);
        // the workspace is the sandbox's own and has a limit; the OOM killer
        // takes the whole cgroup, and the CPU weight is the one of the spec.
        let mut builder = request.clone();
        builder.spec.sandbox = Sandbox::Gvisor;
        builder.builder = Some(crate::runtime::BuilderProfile {
            cpu_weight: 10,
            workspace: PathBuf::from("/var/lib/oxarium-node/builds/x"),
            workspace_bytes: 2 << 30,
        });
        builder.pids_limit = 512;
        builder.mounts.push(crate::runtime::BindMount {
            source: PathBuf::from("/run/oxarium-node/build/x"),
            destination: "/run/oxarium/build".into(),
            read_only: false,
        });
        let spec =
            build(&builder, &image(), &ProcessIdentity::new(0, 0), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.pointer("/linux/seccomp"), None);
        assert_eq!(spec.pointer("/process/noNewPrivileges"), Some(&json!(false)));
        assert_eq!(spec.pointer("/process/user/uid"), Some(&json!(0)));
        for set in ["bounding", "effective", "permitted"] {
            let held = spec.pointer(&format!("/process/capabilities/{set}")).cloned().unwrap_or_default();
            assert_eq!(held, json!([CAPABILITIES, BUILDER_CAPABILITIES].concat()), "{set}");
        }
        for set in ["inheritable", "ambient"] {
            assert_eq!(spec.pointer(&format!("/process/capabilities/{set}")), Some(&json!([])), "{set}");
        }
        assert_eq!(
            spec.pointer("/annotations"),
            Some(&json!({
                "io.kubernetes.cri.container-type": "sandbox",
                "dev.gvisor.spec.mount.workspace.source": "/var/lib/oxarium-node/builds/x",
                "dev.gvisor.spec.mount.workspace.type": "tmpfs",
                "dev.gvisor.spec.mount.workspace.share": "container",
                "dev.gvisor.spec.mount.workspace.options": "mode=0700,uid=0,gid=0,size=2147483648"
            }))
        );
        assert_eq!(
            spec.pointer("/linux/resources/unified"),
            Some(&json!({ "memory.oom.group": "1", "cpu.weight": "10" }))
        );
        assert_eq!(
            spec.pointer("/linux/resources/memory"),
            Some(&json!({ "limit": 64u64 << 20, "swap": 64u64 << 20 }))
        );
        assert_eq!(spec.pointer("/linux/resources/pids/limit"), Some(&json!(512)));
        assert_eq!(spec.pointer("/linux/resources/cpu/quota"), Some(&json!(25_000)));
        assert!(spec.pointer("/linux/maskedPaths").is_some_and(|m| m.as_array().is_some_and(|m| !m.is_empty())));
        let mounts = spec.pointer("/mounts").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let at = |path: &str| mounts.iter().find(|m| m["destination"] == path).cloned().unwrap_or_default();
        assert_eq!(at("/workspace")["source"], "/var/lib/oxarium-node/builds/x", "as in the annotation");
        assert_eq!(at("/workspace")["options"], json!(["rbind", "rw"]));
        assert_eq!(at("/run/oxarium/build")["options"], json!(["rbind", "nosuid", "nodev", "noexec", "rw"]));
        // Every other container keeps the filter and has neither annotations nor `unified` keys.
        let plain =
            build(&request, &image(), &ProcessIdentity::new(0, 0), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert!(plain.pointer("/linux/seccomp").is_some() && plain.pointer("/linux/resources/unified").is_none());
        assert_eq!(plain.pointer("/annotations"), Some(&json!({})));
        // An app ends as a whole at an OOM.
        let mut app = request.clone();
        app.kind = crate::runtime::WorkloadKind::App;
        let app = build(&app, &image(), &ProcessIdentity::new(0, 0), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(app.pointer("/linux/resources/unified"), Some(&json!({ "memory.oom.group": "1" })));
        assert_eq!(app.pointer("/process/oomScoreAdj"), Some(&json!(500)));
        assert_eq!(plain.pointer("/process/oomScoreAdj"), Some(&json!(500)));

        // An app's volumes, each after the one it lies in, and the agent's files after them all.
        let mut own = request.clone();
        for (path, read_only) in [("/srv/data/cache", false), ("/etc", true), ("/srv/data", false)] {
            own.volumes.push(VolumeMount {
                directory: PathBuf::from("/var/lib/oxarium-node/volumes/v"),
                volume: crate::app::container::Volume { id: "v".into(), path: path.into(), read_only, copy: true },
            });
        }
        let spec = build(&own, &image(), &ProcessIdentity::new(0, 0), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        let mounts = spec.pointer("/mounts").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let at = |path: &str| mounts.iter().position(|m| m["destination"] == path).unwrap_or_else(|| panic!("{path}"));
        assert!(
            at("/etc") < at("/etc/hosts") && at("/srv/data") < at("/srv/data/cache") && at("/dev") < at("/dev/shm")
        );
        assert_eq!(mounts[at("/srv/data")]["source"], "/var/lib/oxarium-node/volumes/v/data");
        assert_eq!(mounts[at("/srv/data")]["options"], json!(["rbind", "nosuid", "nodev", "rw"]));
        assert_eq!(mounts[at("/etc")]["options"], json!(["rbind", "nosuid", "nodev", "ro"]));

        // What else an app's container brings.
        let mut own = request.clone();
        let tmpfs = |path: &str, bytes| crate::app::container::Tmpfs { path: path.into(), bytes };
        let folder = |path: &str| crate::app::container::Folder {
            path: path.into(),
            files: vec![],
            directories: vec![],
            places: vec![],
        };
        own.spec.app = Some(crate::app::spec::AppSpec {
            container: crate::app::container::Container {
                working_dir: Some("/srv".into()),
                shm_bytes: Some(1 << 30),
                tmpfs: vec![tmpfs("/run", Some(4096)), tmpfs("/tmp", None)],
                folders: [folder("/etc"), folder("/srv/conf.d")].into(),
                ..Default::default()
            },
            ..Default::default()
        });
        let user = ProcessIdentity { uid: 1000, gid: 50, groups: vec![4, 44] };
        let spec = build(&own, &image(), &user, "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec["process"]["cwd"], "/srv");
        assert_eq!(spec["process"]["user"], json!({ "uid": 1000, "gid": 50, "additionalGids": [50, 4, 44] }));
        let mounts = spec.pointer("/mounts").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let options = |path: &str| {
            mounts.iter().find(|m| m["destination"] == path).map(|m| m["options"].clone()).unwrap_or_default()
        };
        assert_eq!(options("/dev/shm"), json!(["nosuid", "noexec", "nodev", "mode=1777", "size=1073741824"]));
        assert_eq!(options("/run"), json!(["nosuid", "nodev", "mode=1777", "size=4096"]));
        assert_eq!(options("/tmp"), json!(["nosuid", "nodev", "mode=1777"]));
        assert_eq!(options("/srv/conf.d"), json!(["rbind", "nosuid", "nodev", "ro"]));
        let at = |path: &str| mounts.iter().position(|m| m["destination"] == path).unwrap_or_else(|| panic!("{path}"));
        let source = |path: &str| mounts[at(path)]["source"].as_str().unwrap_or_default().to_owned();
        assert!(source("/etc").ends_with("/folders/0") && source("/srv/conf.d").ends_with("/folders/1"));
        assert!(at("/etc") < at("/etc/hosts"), "the agent's own files lie in it");

        // Locked down (Postgres): no capabilities, read-only root, volume mount.
        let mut pg = request;
        pg.locked_down = true;
        pg.mounts.push(crate::runtime::BindMount {
            source: PathBuf::from("/var/lib/oxarium-node/volumes/v"),
            destination: "/var/lib/postgresql".into(),
            read_only: false,
        });
        pg.kind = crate::runtime::WorkloadKind::Postgres;
        let spec =
            build(&pg, &image(), &ProcessIdentity::new(999, 999), "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.pointer("/process/capabilities/effective"), Some(&json!([])));
        // Its limit is its own: only what has an identity gets room beside it.
        assert_eq!(spec.pointer("/linux/resources/memory/limit"), Some(&json!(64u64 << 20)));
        // A database goes after an app when the kernel has to end something.
        assert_eq!(spec.pointer("/process/oomScoreAdj"), Some(&json!(200)));
        assert!(spec.pointer("/linux/resources/unified").is_none());
        assert_eq!(spec.pointer("/root/readonly"), Some(&json!(true)));
        let mounts = spec.pointer("/mounts").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        assert!(mounts.iter().any(|m| m["destination"] == "/var/lib/postgresql"
            && m["options"].as_array().is_some_and(|o| o.contains(&json!("rw")))));
        assert!(mounts.iter().any(|m| m["destination"] == "/tmp"));
    }

    #[test]
    fn a_container_that_is_there_already_has_the_place_that_a_new_one_gets() {
        use crate::runtime::{BuilderProfile, WorkloadKind};

        let mut request = CreateRequest {
            key: WorkloadKey::new("0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee", 3),
            spec: ContainerSpec {
                image: "alpine".parse().unwrap_or_else(|e| panic!("{e}")),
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
                netns_path: PathBuf::from("/run/oxarium-node/netns/x"),
            },
            hostname: "h".into(),
            etc_dir: PathBuf::from("/run/oxarium-node/instances/x"),
            pids_limit: 4096,
            kind: WorkloadKind::App,
            mounts: vec![],
            volumes: vec![],
            user: None,
            locked_down: false,
            volume: None,
            builder: None,
            repeatable: false,
        };
        let place = |request: &CreateRequest, expected: i32| {
            let user = ProcessIdentity::new(1000, 1000);
            let mut spec = build(request, &image(), &user, "/oxarium/x").unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(spec["process"]["oomScoreAdj"], expected, "{:?} {:?}", request.kind, request.spec.identity);
            // An agent before this one may have made it, by rules of its own. Of what can be done again only the
            // spec tells.
            if request.kind != WorkloadKind::App && !request.repeatable {
                spec["process"]["oomScoreAdj"] = json!(300);
            }
            let stored = serde_json::to_vec(&spec).unwrap_or_default();
            assert_eq!(super::super::OomRules::of(request.kind, &stored).score_adj, Some(expected));
        };
        place(&request, 500);
        let profile = BuilderProfile { cpu_weight: 10, workspace: "/var/lib/x".into(), workspace_bytes: 1 << 30 };
        (request.builder, request.repeatable) = (Some(profile), true);
        place(&request, 700);
        (request.builder, request.kind) = (None, WorkloadKind::Postgres);
        place(&request, 700);
        request.repeatable = false;
        place(&request, 200);
        request.kind = WorkloadKind::Container;
        place(&request, 500);
        // What has a service identity: the Data API's service has an address of its own, the routers have the server's.
        request.mounts.push(BindMount {
            source: "/var/lib/oxarium-node/identity/x".into(),
            destination: crate::reconciler::identity::MOUNT_PATH.into(),
            read_only: true,
        });
        request.spec.identity = Some(ServiceIdentity::Data);
        place(&request, 500);
        request.network = WorkloadNetwork::Host;
        for router in [ServiceIdentity::DbRouter, ServiceIdentity::HttpRouter] {
            request.spec.identity = Some(router);
            place(&request, 0);
        }
    }

    #[test]
    fn a_helper_gets_what_is_mounted_and_little_else() {
        let mount = |source: &str, destination: &str, read_only| BindMount {
            source: source.into(),
            destination: destination.into(),
            read_only,
        };
        let spec = helper(
            &Helper {
                id: "disks-1".into(),
                args: vec!["disks".into()],
                input: "/in".into(),
                output: "/out".into(),
                errors: "/err".into(),
                mounts: vec![mount("/volumes/a/data", "/disks/0", true), mount("/volumes/w", "/work", false)],
                memory_bytes: 512 << 20,
            },
            Path::new("/usr/local/bin/oxarium-node"),
            "/oxarium-disks-1",
        );
        assert_eq!(spec["process"]["args"], json!(["/oxarium-node", "disks"]));
        assert_eq!((&spec["process"]["noNewPrivileges"], &spec["root"]["readonly"]), (&json!(true), &json!(true)));
        let rights = &spec["process"]["capabilities"];
        assert_eq!(rights["bounding"], rights["effective"]);
        assert!(!rights.to_string().contains("SYS_ADMIN") && !rights.to_string().contains("SETUID"));
        let mounts = spec["mounts"].as_array().unwrap_or_else(|| panic!("mounts"));
        let options = |destination: &str| {
            let of = mounts.iter().find(|m| m["destination"] == destination);
            of.unwrap_or_else(|| panic!("{destination}"))["options"].to_string()
        };
        assert!(options("/disks/0").contains("\"ro\"") && options("/work").contains("\"rw\""));
        for destination in ["/disks/0", "/work"] {
            assert!(["nosuid", "nodev", "noexec"].iter().all(|o| options(destination).contains(o)), "{destination}");
        }
        assert!(options("/oxarium-node").contains("\"ro\"") && !options("/oxarium-node").contains("noexec"));
        let linux = &spec["linux"];
        assert_eq!(linux["resources"]["memory"], json!({ "limit": 512 << 20, "swap": 512 << 20 }));
        assert!(!linux["namespaces"].to_string().contains("network"), "it has the node's");
        // Without this it could open any file of the file system that a disk lies on.
        assert!(linux["seccomp"].to_string().contains("open_by_handle_at"));
    }
}
