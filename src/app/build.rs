//! `build` instances (contract: `fleet-protocol.md` "Build instances",
//! `compute.md` "Limits of a `build` instance").
//!
//! A build is a one-off app instance of the builder image with a profile of
//! its own: it runs once under runc as uid 1000, in a cgroup with the
//! memory, process and weight limits of its spec, with a workspace
//! directory and a wall-clock limit. The agent hands it the spec as
//! `/run/oxarium/build/spec.json` and reports what the builder writes to
//! `/run/oxarium/build/status.json`.
//!
//! Five fields of the spec are secret (`source.url`, `source.token`,
//! `push.token`, `build_env` values, `artifacts_url`). The spec is checked
//! by hand so that no error message can quote a value, and it is held as a
//! [`Secret`]. What the builder writes is untrusted (build steps run user
//! code): it is bounded, reduced to the known fields and has the secret
//! values removed before it is reported.

use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::spec::{AppSpec, Isolation, Restart};
use crate::secret::{Secret, redact};
use crate::validate::{
    ContainerSpec, ImageRef, MAX_CPU_MILLIS, MAX_MEMORY_BYTES, MIN_CPU_MILLIS, NetworkMode, Resources, Sandbox,
    ValidationError, parse_uuid, valid_env_key,
};

/// The builder runs as this user (BuildKit rootless).
pub const BUILD_UID: u32 = 1000;
pub const BUILD_GID: u32 = 1000;
/// Where the spec and the status file are inside the instance.
pub const SPEC_MOUNT: &str = "/run/oxarium/build";
pub const WORKSPACE_MOUNT: &str = "/workspace";
pub const SPEC_FILE: &str = "spec.json";
pub const STATUS_FILE: &str = "status.json";

const MAX_SPEC_BYTES: usize = 256 * 1024;
const MAX_STATUS_BYTES: u64 = 64 * 1024;
const MAX_SERVICES: usize = 64;
const MAX_BUILD_ENV: usize = 256;
const MAX_VALUE_BYTES: usize = 32 * 1024;
const MAX_URL_BYTES: usize = 8 * 1024;
const MIN_BUILD_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const MIN_DISK_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DISK_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
const MIN_PIDS: u64 = 16;
const MAX_PIDS: u64 = 32_768;
const MAX_WEIGHT: u64 = 10_000;
pub const MAX_TIMEOUT_S: u64 = 7200;
const MAX_DETAIL_CHARS: usize = 500;
const STOP_GRACE_S: u32 = 5;

const FIELDS: &[&str] = &[
    "image",
    "deployment_id",
    "source",
    "services",
    "build_env",
    "push",
    "cache",
    "static_base",
    "artifacts_url",
    "max_image_bytes",
    "resources",
    "weights",
    "timeout_s",
];

fn invalid(msg: impl Into<String>) -> ValidationError {
    ValidationError(msg.into())
}

/// What the agent acts on; the rest of the spec is for the builder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildSpec {
    /// The spec as JSON: the content of `spec.json`.
    pub document: Secret,
    /// The values of the secret fields (removed from anything reported).
    pub secrets: Vec<Secret>,
    pub disk_bytes: u64,
    pub pids: u32,
    pub cpu_weight: u32,
    pub io_weight: u32,
    pub timeout_s: u32,
}

/// Why a build failed (`failure` of the `build` block).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuildFailure {
    ConfigInvalid,
    DetectionFailed,
    StartCommandRequired,
    SourceFetchFailed,
    BuildFailed,
    BuildOutOfMemory,
    BuildTimeout,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuildPhase {
    Fetching,
    Detecting,
    Building,
    Pushing,
    Done,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildServiceReport {
    pub name: String,
    pub state: Option<String>,
    pub builder: Option<String>,
    pub runtime: Option<String>,
    pub digest: Option<String>,
    pub image_bytes: Option<u64>,
    pub start: Option<String>,
    pub duration_ms: Option<u64>,
}

/// The `build` block of an instance report.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildReport {
    pub phase: Option<BuildPhase>,
    pub current_service: Option<String>,
    #[serde(default)]
    pub services: Vec<BuildServiceReport>,
    pub failure: Option<BuildFailure>,
    pub failure_detail: Option<String>,
}

fn object<'a>(
    value: &'a serde_json::Value,
    what: &str,
    allowed: &[&str],
) -> Result<&'a serde_json::Map<String, serde_json::Value>, ValidationError> {
    let object = value.as_object().ok_or_else(|| invalid(format!("{what} must be an object")))?;
    if let Some(unknown) = object.keys().find(|k| !allowed.contains(&k.as_str())) {
        let name: String = unknown.chars().take(64).collect();
        return Err(invalid(format!("unsupported_field: {what} has an unknown field {name:?}")));
    }
    Ok(object)
}

/// A string member; the error never quotes it.
fn text<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    what: &str,
    name: &str,
    max: usize,
) -> Result<&'a str, ValidationError> {
    object
        .get(name)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            invalid(format!("{what}.{name} must be a string of 1 to {max} bytes without control characters"))
        })
}

fn number(
    object: &serde_json::Map<String, serde_json::Value>,
    what: &str,
    name: &str,
    min: u64,
    max: u64,
) -> Result<u64, ValidationError> {
    object
        .get(name)
        .and_then(|v| v.as_u64())
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| invalid(format!("{what}.{name} must be a number between {min} and {max}")))
}

fn http_url(
    object: &serde_json::Map<String, serde_json::Value>,
    what: &str,
    name: &str,
) -> Result<Secret, ValidationError> {
    let url = text(object, what, name, MAX_URL_BYTES)?;
    if !(url.starts_with("https://") || url.starts_with("http://")) || url.contains(char::is_whitespace) {
        return Err(invalid(format!("{what}.{name} must be an http(s) URL")));
    }
    Ok(Secret::new(url.to_owned()))
}

fn hex(s: &str, lengths: &[usize]) -> bool {
    lengths.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn service_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn parse_source(value: &serde_json::Value, secrets: &mut Vec<Secret>) -> Result<(), ValidationError> {
    match value.get("type").and_then(|v| v.as_str()) {
        Some("archive") => {
            let source = object(value, "source", &["type", "url", "sha256"])?;
            secrets.push(http_url(source, "source", "url")?);
            if !hex(text(source, "source", "sha256", 64)?, &[64]) {
                return Err(invalid("source.sha256 must be 64 lowercase hex digits"));
            }
        }
        Some("git") => {
            let source = object(value, "source", &["type", "clone_url", "sha", "token"])?;
            // A clone URL may carry credentials; it is treated like one.
            secrets.push(http_url(source, "source", "clone_url")?);
            if !hex(text(source, "source", "sha", 64)?, &[40, 64]) {
                return Err(invalid("source.sha must be a full commit id"));
            }
            match source.get("token") {
                None | Some(serde_json::Value::Null) => {}
                Some(_) => secrets.push(Secret::new(text(source, "source", "token", MAX_VALUE_BYTES)?.to_owned())),
            }
        }
        _ => return Err(invalid("source.type must be archive or git")),
    }
    Ok(())
}

/// Checks a `build` spec and turns it into the container the supervisor
/// runs. No error quotes a value of a secret field.
pub fn parse_build_spec(value: &serde_json::Value) -> Result<ContainerSpec, ValidationError> {
    let spec = object(value, "spec", FIELDS)?;
    let document = serde_json::to_string(value).map_err(|_| invalid("spec cannot be encoded"))?;
    if document.len() > MAX_SPEC_BYTES {
        return Err(invalid("spec is larger than 256 KiB"));
    }
    let image: ImageRef =
        spec.get("image").and_then(|v| v.as_str()).ok_or_else(|| invalid("image must be a string"))?.parse()?;
    parse_uuid(text(spec, "spec", "deployment_id", 36)?).map_err(|e| invalid(format!("deployment_id: {}", e.0)))?;

    let mut secrets = Vec::new();
    parse_source(spec.get("source").ok_or_else(|| invalid("source is missing"))?, &mut secrets)?;

    let services = spec.get("services").and_then(|v| v.as_array()).ok_or_else(|| invalid("services must be a list"))?;
    if services.len() > MAX_SERVICES {
        return Err(invalid(format!("more than {MAX_SERVICES} services")));
    }
    for service in services {
        let name = service.as_object().and_then(|s| s.get("name")).and_then(|v| v.as_str());
        if !name.is_some_and(service_name) {
            return Err(invalid("services[].name must match ^[a-z][a-z0-9-]{0,62}$"));
        }
    }

    match spec.get("build_env") {
        None | Some(serde_json::Value::Null) => {}
        Some(env) => {
            let env = env.as_object().ok_or_else(|| invalid("build_env must be an object"))?;
            if env.len() > MAX_BUILD_ENV {
                return Err(invalid(format!("build_env has more than {MAX_BUILD_ENV} entries")));
            }
            for (key, value) in env {
                if !valid_env_key(key) {
                    return Err(invalid("build_env: a key does not match ^[A-Za-z_][A-Za-z0-9_]{0,255}$"));
                }
                let value = value
                    .as_str()
                    .filter(|v| v.len() <= MAX_VALUE_BYTES && !v.contains('\0'))
                    .ok_or_else(|| invalid(format!("build_env {key}: the value must be a string of at most 32 KiB")))?;
                secrets.push(Secret::new(value.to_owned()));
            }
        }
    }

    let push = object(
        spec.get("push").ok_or_else(|| invalid("push is missing"))?,
        "push",
        &["registry", "repository_prefix", "username", "token"],
    )?;
    for name in ["registry", "repository_prefix", "username"] {
        text(push, "push", name, 512)?;
    }
    secrets.push(Secret::new(text(push, "push", "token", MAX_VALUE_BYTES)?.to_owned()));

    if spec.get("cache").is_some_and(|v| !v.is_boolean()) {
        return Err(invalid("cache must be true or false"));
    }
    match spec.get("static_base") {
        None | Some(serde_json::Value::Null) => {}
        Some(_) => {
            text(spec, "spec", "static_base", 1024)?;
        }
    }
    secrets.push(http_url(spec, "spec", "artifacts_url")?);
    number(spec, "spec", "max_image_bytes", 1, u64::MAX)?;

    let resources = object(
        spec.get("resources").ok_or_else(|| invalid("resources is missing"))?,
        "resources",
        &["cpu_millis", "memory_bytes", "disk_bytes", "pids"],
    )?;
    let cpu_millis =
        number(resources, "resources", "cpu_millis", u64::from(MIN_CPU_MILLIS), u64::from(MAX_CPU_MILLIS))?;
    let memory_bytes = number(resources, "resources", "memory_bytes", MIN_BUILD_MEMORY_BYTES, MAX_MEMORY_BYTES)?;
    let disk_bytes = number(resources, "resources", "disk_bytes", MIN_DISK_BYTES, MAX_DISK_BYTES)?;
    let pids = number(resources, "resources", "pids", MIN_PIDS, MAX_PIDS)?;
    let weights = object(spec.get("weights").ok_or_else(|| invalid("weights is missing"))?, "weights", &["cpu", "io"])?;
    let cpu_weight = number(weights, "weights", "cpu", 1, MAX_WEIGHT)?;
    let io_weight = number(weights, "weights", "io", 1, MAX_WEIGHT)?;
    let timeout_s = number(spec, "spec", "timeout_s", 1, MAX_TIMEOUT_S)?;

    // The numbers were range-checked above.
    let narrow = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
    let build = BuildSpec {
        document: Secret::new(document),
        secrets,
        disk_bytes,
        pids: narrow(pids),
        cpu_weight: narrow(cpu_weight),
        io_weight: narrow(io_weight),
        timeout_s: narrow(timeout_s),
    };
    Ok(ContainerSpec {
        image,
        command: None,
        args: None,
        env: Default::default(),
        // A build keeps its cap (and its low weight).
        resources: Resources {
            cpu_millis: narrow(cpu_millis),
            memory_bytes,
            cpu_max_millis: None,
            memory_max_bytes: None,
        },
        ports: Vec::new(),
        // BuildKit rootless does not run under gVisor (compute.md "Risks").
        sandbox: Sandbox::Runc,
        health: None,
        identity: None,
        network: NetworkMode::Bridge,
        host_ports: Vec::new(),
        egress_to: None,
        app: Some(AppSpec {
            restart: Restart::Never,
            stop_grace_s: STOP_GRACE_S,
            // Internet only: no overlay, no instance ranges, no node, no
            // link-local (metadata) addresses, nothing inbound.
            isolation: Some(Isolation {
                group: "build".to_owned(),
                ingress_from: Vec::new(),
                egress_routers: Vec::new(),
            }),
            build: Some(std::sync::Arc::new(build)),
            ..Default::default()
        }),
    })
}

/// `<run_dir>/build/<container>`: mounted at [`SPEC_MOUNT`].
pub fn spec_dir(run_dir: &Path, container_id: &str) -> PathBuf {
    run_dir.join("build").join(container_id)
}

/// `<build_dir>/<instance>`: mounted at [`WORKSPACE_MOUNT`].
pub fn workspace_dir(build_dir: &Path, instance_id: &str) -> PathBuf {
    build_dir.join(instance_id)
}

/// Gives a path to the build user. An agent that is not root (tests)
/// cannot, and then runs the builder as itself.
fn give(path: &Path) -> std::io::Result<()> {
    match std::os::unix::fs::chown(path, Some(BUILD_UID), Some(BUILD_GID)) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && !is_root() => Ok(()),
        other => other,
    }
}

/// `/proc/self` belongs to the effective user.
fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(true)
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    // An existing directory keeps nothing but its name.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    give(path)
}

/// Creates the two directories of a build and writes `spec.json` (0400,
/// owned by the build user). Blocking; the files are small.
pub fn prepare_dirs(spec_dir: &Path, workspace: &Path, build: &BuildSpec) -> std::io::Result<()> {
    if let Some(parent) = spec_dir.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
        // The builder must be able to reach its own directory below.
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o711))?;
    }
    if let Some(parent) = workspace.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
        // Set apart: the agent's umask (`UMask=0077`) cuts the mode given at creation.
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o711))?;
    }
    private_dir(spec_dir)?;
    private_dir(workspace)?;
    let path = spec_dir.join(SPEC_FILE);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(spec_dir.join(STATUS_FILE));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(&path)?;
    std::io::Write::write_all(&mut file, build.document.expose().as_bytes())?;
    drop(file);
    give(&path)
}

fn clean(text: &str, max_chars: usize, secrets: &[&str]) -> String {
    let text: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    redact(&text, secrets).chars().take(max_chars).collect()
}

fn word(value: Option<&serde_json::Value>, max: usize) -> Option<String> {
    let s = value?.as_str()?;
    (!s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        .then(|| s.to_owned())
}

/// Reads what the builder wrote to `status.json`. `None` when there is no
/// usable file (not written yet, too large, not JSON). Unknown values are
/// left out, texts are bounded and never contain a secret of the spec.
pub fn read_status(spec_dir: &Path, build: &BuildSpec) -> Option<BuildReport> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(spec_dir.join(STATUS_FILE))
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut raw = Vec::new();
    file.take(MAX_STATUS_BYTES + 1).read_to_end(&mut raw).ok()?;
    if raw.len() as u64 > MAX_STATUS_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let status = value.as_object()?;
    let secrets: Vec<&str> = build.secrets.iter().map(Secret::expose).collect();
    let enumerated = |name: &str| status.get(name).filter(|v| v.is_string()).cloned();
    let services = status
        .get("services")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|s| {
                    let s = s.as_object()?;
                    Some(BuildServiceReport {
                        name: s.get("name").and_then(|v| v.as_str()).filter(|n| service_name(n))?.to_owned(),
                        state: word(s.get("state"), 32),
                        builder: word(s.get("builder"), 32),
                        runtime: word(s.get("runtime"), 32),
                        digest: s
                            .get("digest")
                            .and_then(|v| v.as_str())
                            .filter(|d| d.strip_prefix("sha256:").is_some_and(|h| hex(h, &[64])))
                            .map(str::to_owned),
                        image_bytes: s.get("image_bytes").and_then(|v| v.as_u64()),
                        start: s.get("start").and_then(|v| v.as_str()).map(|t| clean(t, 1000, &secrets)),
                        duration_ms: s.get("duration_ms").and_then(|v| v.as_u64()),
                    })
                })
                .take(MAX_SERVICES)
                .collect()
        })
        .unwrap_or_default();
    Some(BuildReport {
        phase: enumerated("phase").and_then(|v| serde_json::from_value(v).ok()),
        current_service: status
            .get("current_service")
            .and_then(|v| v.as_str())
            .filter(|n| service_name(n))
            .map(str::to_owned),
        services,
        // The two limits the agent enforces are the agent's to report.
        failure: enumerated("failure")
            .and_then(|v| serde_json::from_value(v).ok())
            .filter(|f| !matches!(f, BuildFailure::BuildOutOfMemory | BuildFailure::BuildTimeout)),
        failure_detail: status
            .get("failure_detail")
            .and_then(|v| v.as_str())
            .map(|t| clean(t, MAX_DETAIL_CHARS, &secrets))
            .filter(|t| !t.is_empty()),
    })
}

/// The final report of a build that ended.
pub fn conclude(
    status: Option<BuildReport>,
    verdict: Option<(BuildFailure, String)>,
    exit_code: Option<u32>,
    exit_text: &str,
) -> BuildReport {
    let mut report = status.unwrap_or_default();
    if let Some((failure, detail)) = verdict {
        report.failure = Some(failure);
        report.failure_detail = Some(detail);
    } else if exit_code != Some(0) && report.failure.is_none() {
        // The builder ended without saying why.
        report.failure = Some(BuildFailure::BuildFailed);
        report.failure_detail = Some(format!("the builder {exit_text}"));
    } else if exit_code == Some(0) && report.failure.is_none() {
        report.phase = Some(BuildPhase::Done);
        report.current_service = None;
    }
    report
}

#[cfg(test)]
pub mod tests {
    use serde_json::json;

    use super::*;

    pub const PUSH_TOKEN: &str = "push-token-3f9a7c1e5b";
    pub const SOURCE_URL: &str = "https://bucket.example.com/src.tar.zst?X-Amz-Signature=5ce1a9d04b77";
    pub const ARTIFACTS_URL: &str = "https://bucket.example.com/artifacts?X-Amz-Signature=77aa01f3c2";
    pub const ENV_VALUE: &str = "build-env-value-8821";

    /// The example of the contract ("Build instances").
    pub fn sample() -> serde_json::Value {
        json!({
            "image": format!("registry.example.com/oxarium/builder@sha256:{}", "b".repeat(64)),
            "deployment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000003",
            "source": { "type": "archive", "url": SOURCE_URL, "sha256": "c".repeat(64) },
            "services": [
                { "name": "web", "root": "apps/web", "builder": "auto", "dockerfile": null, "build": null,
                  "start": null, "output": null, "port": 8080, "repository": "registry.example.com/p4k9x2m7qa/web" }
            ],
            "build_env": { "NEXT_PUBLIC_API_URL": ENV_VALUE },
            "push": { "registry": "registry.example.com", "repository_prefix": "registry.example.com/p4k9x2m7qa",
                      "username": "oxa-build", "token": PUSH_TOKEN },
            "cache": true,
            "static_base": format!("registry.example.com/oxarium/static:1@sha256:{}", "d".repeat(64)),
            "artifacts_url": ARTIFACTS_URL,
            "max_image_bytes": 1_073_741_824u64,
            "resources": { "cpu_millis": 1000, "memory_bytes": 402_653_184u64, "disk_bytes": 2_147_483_648u64, "pids": 512 },
            "weights": { "cpu": 10, "io": 10 },
            "timeout_s": 900
        })
    }

    fn build_of(spec: &ContainerSpec) -> std::sync::Arc<BuildSpec> {
        spec.app.as_ref().and_then(|a| a.build.clone()).unwrap_or_else(|| panic!("not a build"))
    }

    #[test]
    fn the_contract_example_becomes_a_one_off_with_the_build_profile() {
        let spec = parse_build_spec(&sample()).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!((spec.resources.cpu_millis, spec.resources.memory_bytes), (1000, 402_653_184));
        assert_eq!(spec.sandbox, Sandbox::Runc);
        let app = spec.app.clone().unwrap_or_default();
        assert_eq!(app.restart, Restart::Never);
        assert!(app.runs_to_completion());
        let isolation = app.isolation.unwrap_or_else(|| panic!("no isolation"));
        assert!(isolation.ingress_from.is_empty() && isolation.egress_routers.is_empty());
        let build = build_of(&spec);
        assert_eq!(
            (build.disk_bytes, build.pids, build.cpu_weight, build.io_weight, build.timeout_s),
            (2_147_483_648, 512, 10, 10, 900)
        );
        assert_eq!(build.secrets.len(), 4);
        // The builder gets the spec as it came.
        let document: serde_json::Value =
            serde_json::from_str(build.document.expose()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(document, sample());
        // Nothing of it prints.
        let printed = format!("{spec:?}");
        for secret in [PUSH_TOKEN, SOURCE_URL, ARTIFACTS_URL, ENV_VALUE] {
            assert!(!printed.contains(secret));
        }
    }

    #[test]
    fn a_git_source_and_its_token() {
        let mut spec = sample();
        spec["source"] = json!({ "type": "git", "clone_url": "https://github.com/acme/shop.git",
                                 "sha": "a".repeat(40), "token": "ghs_cloneToken123" });
        let build = build_of(&parse_build_spec(&spec).unwrap_or_else(|e| panic!("{e:?}")));
        assert!(build.secrets.iter().any(|s| s.expose() == "ghs_cloneToken123"));
    }

    #[test]
    fn invalid_specs_are_refused_without_quoting_a_secret() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("/source/url", json!(format!("ftp://{SOURCE_URL}"))),
            ("/source/url", json!(7)),
            ("/source/type", json!("svn")),
            ("/source/sha256", json!("xyz")),
            ("/push/token", json!({ "nested": PUSH_TOKEN })),
            ("/push/token", json!("")),
            ("/push/extra", json!(PUSH_TOKEN)),
            ("/build_env/NEXT_PUBLIC_API_URL", json!([ENV_VALUE])),
            ("/build_env/bad-key", json!(ENV_VALUE)),
            ("/artifacts_url", json!(format!("{ARTIFACTS_URL}\n"))),
            ("/artifacts_url", json!(null)),
            ("/resources/memory_bytes", json!(1024)),
            ("/resources/disk_bytes", json!(0)),
            ("/resources/pids", json!(1)),
            ("/resources/cpu_millis", json!(0)),
            ("/weights/cpu", json!(0)),
            ("/weights/io", json!(10_001)),
            ("/timeout_s", json!(0)),
            ("/timeout_s", json!(86_400)),
            ("/services", json!("web")),
            ("/services/0/name", json!("../etc")),
            ("/deployment_id", json!("not-a-uuid")),
            ("/image", json!("")),
            ("/privileged", json!(true)),
        ];
        for (pointer, bad) in cases {
            let mut spec = sample();
            let (parent, name) = pointer.rsplit_once('/').unwrap_or(("", pointer));
            let target = if parent.is_empty() { Some(&mut spec) } else { spec.pointer_mut(parent) };
            match target {
                Some(serde_json::Value::Object(o)) => {
                    o.insert(name.to_owned(), bad.clone());
                }
                Some(serde_json::Value::Array(a)) => a[0] = bad.clone(),
                _ => panic!("{pointer}"),
            }
            let error = match parse_build_spec(&spec) {
                Err(e) => e.0,
                Ok(_) => panic!("{pointer} = {bad} was accepted"),
            };
            for secret in [PUSH_TOKEN, SOURCE_URL, ARTIFACTS_URL, ENV_VALUE] {
                assert!(!error.contains(secret), "{pointer}: {error}");
            }
        }
        for missing in ["source", "push", "resources", "weights", "timeout_s", "artifacts_url", "services", "image"] {
            let mut spec = sample();
            spec.as_object_mut().unwrap_or_else(|| panic!("object")).remove(missing);
            assert!(parse_build_spec(&spec).is_err(), "{missing}");
        }
        let mut large = sample();
        large["build_env"]["BIG"] = json!("x".repeat(MAX_VALUE_BYTES));
        for i in 0..10 {
            large["build_env"][format!("BIG{i}")] = json!("x".repeat(MAX_VALUE_BYTES));
        }
        assert!(parse_build_spec(&large).is_err());
    }

    #[test]
    fn dirs_and_spec_file_modes_and_an_untrusted_status_file() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let build = build_of(&parse_build_spec(&sample()).unwrap_or_else(|e| panic!("{e:?}")));
        let dir = spec_dir(tmp.path(), "i-x-g1");
        let workspace = workspace_dir(&tmp.path().join("builds"), "x");
        prepare_dirs(&dir, &workspace, &build).unwrap_or_else(|e| panic!("{e}"));
        let mode = |p: &Path| std::fs::metadata(p).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0);
        assert_eq!((mode(&dir), mode(&workspace), mode(&dir.join(SPEC_FILE))), (0o700, 0o700, 0o400));
        assert_eq!(std::fs::read_to_string(dir.join(SPEC_FILE)).unwrap_or_default(), build.document.expose());
        // Again (an agent restart before the start): the file is replaced.
        prepare_dirs(&dir, &workspace, &build).unwrap_or_else(|e| panic!("{e}"));

        assert_eq!(read_status(&dir, &build), None);
        let status = dir.join(STATUS_FILE);
        std::fs::write(
            &status,
            json!({
                "phase": "building", "current_service": "web",
                "services": [
                    { "name": "web", "state": "succeeded", "builder": "nextjs", "runtime": "container",
                      "digest": format!("sha256:{}", "e".repeat(64)), "image_bytes": 81_234_567u64,
                      "start": format!("next start -p $PORT # {PUSH_TOKEN}"), "duration_ms": 84_211 },
                    { "name": "api", "state": "<script>", "digest": "latest", "image_bytes": -4 },
                    { "name": "../../x" }
                ],
                "failure": "build_failed",
                "failure_detail": format!("step 4 failed\u{1b}[31m with {ENV_VALUE} {}", "z".repeat(900)),
                "anything": { "else": true }
            })
            .to_string(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let report = read_status(&dir, &build).unwrap_or_else(|| panic!("no status"));
        assert_eq!(report.phase, Some(BuildPhase::Building));
        assert_eq!(report.failure, Some(BuildFailure::BuildFailed));
        assert_eq!(report.services.len(), 2);
        assert_eq!(report.services[0].builder.as_deref(), Some("nextjs"));
        assert_eq!(report.services[0].start.as_deref(), Some("next start -p $PORT # <redacted>"));
        assert_eq!(report.services[1], BuildServiceReport { name: "api".into(), ..Default::default() });
        let detail = report.failure_detail.unwrap_or_default();
        assert_eq!(detail.chars().count(), MAX_DETAIL_CHARS);
        assert!(detail.starts_with("step 4 failed [31m with <redacted> zzz"), "{detail}");

        // Values outside the contract and a verdict that is the agent's.
        std::fs::write(&status, r#"{"phase":"hacking","failure":"build_timeout","services":7}"#)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build), Some(BuildReport::default()));
        // Too large, not JSON, a symlink: no status.
        std::fs::write(&status, vec![b' '; 70_000]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build), None);
        std::fs::write(&status, "{").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build), None);
        std::fs::remove_file(&status).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(tmp.path().join("elsewhere"), r#"{"phase":"done"}"#).unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &status).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build), None);
    }

    #[test]
    fn the_final_report() {
        let building = BuildReport {
            phase: Some(BuildPhase::Building),
            current_service: Some("web".into()),
            ..Default::default()
        };
        let done = conclude(Some(building.clone()), None, Some(0), "exited with code 0");
        assert_eq!((done.phase, done.failure, done.current_service), (Some(BuildPhase::Done), None, None));
        let silent = conclude(Some(building.clone()), None, Some(3), "exited with code 3");
        assert_eq!(silent.failure, Some(BuildFailure::BuildFailed));
        assert_eq!(silent.failure_detail.as_deref(), Some("the builder exited with code 3"));
        assert_eq!(silent.phase, Some(BuildPhase::Building), "where it stopped");
        let said = BuildReport {
            failure: Some(BuildFailure::DetectionFailed),
            failure_detail: Some("no framework".into()),
            ..building.clone()
        };
        assert_eq!(conclude(Some(said.clone()), None, Some(1), "exited with code 1"), said);
        let oom = conclude(Some(said), Some((BuildFailure::BuildOutOfMemory, "limit".into())), Some(137), "x");
        assert_eq!((oom.failure, oom.failure_detail.as_deref()), (Some(BuildFailure::BuildOutOfMemory), Some("limit")));
        let nothing = conclude(None, None, None, "task disappeared");
        assert_eq!(nothing.failure, Some(BuildFailure::BuildFailed));
    }
}
