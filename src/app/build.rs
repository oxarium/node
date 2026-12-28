//! `build` instances (contract: `fleet-protocol.md` "Build instances",
//! `compute.md` "Limits of a `build` instance").
//!
//! A build is a one-off app instance of the builder image with a profile of
//! its own: it runs once in a gVisor sandbox, whose root it is, in a cgroup
//! with the memory, process and weight limits of its spec, with a workspace
//! and a wall-clock limit. The agent hands it the spec as
//! `/run/oxarium/build/spec.json` and reports what the builder writes to
//! `/run/oxarium/build/status.json`. Without an `artifacts_url` the agent
//! also brings what the build leaves behind to the control plane
//! ([`read_artifacts`]).
//!
//! Secret in the spec are `source.url`, `source.token`,
//! `source.ssh.private_key`, `push.token`, `artifacts_url` and the values of
//! `build_env`, except of the names that a framework writes into its pages.
//! The spec is checked by hand so that no error message can quote a value,
//! and it is held as a [`Secret`]. What the builder writes is untrusted
//! (build steps run user code): it is bounded, reduced to the known fields
//! and has the secret values removed before it is reported ([`Hidden`]).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use data_encoding::BASE64;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use super::spec::{AppSpec, Isolation, Restart, parse_hosts};
use crate::identity::parse_cert_chain_pem;
use crate::protocol::client::ApiError;
use crate::secret::{Secret, redact};
use crate::validate::{
    ContainerSpec, ImageRef, MAX_CPU_MILLIS, MAX_MEMORY_BYTES, MIN_CPU_MILLIS, NetworkMode, Resources, Sandbox,
    ValidationError, parse_uuid, valid_env_key,
};

/// Where the spec and the status file are inside the instance.
pub const SPEC_MOUNT: &str = "/run/oxarium/build";
pub const WORKSPACE_MOUNT: &str = "/workspace";
pub const SPEC_FILE: &str = "spec.json";
pub const STATUS_FILE: &str = "status.json";
/// What the build leaves behind for the control plane, when the agent brings it.
pub const ARTIFACTS_FILE: &str = "artifacts.tar.zst";

const MAX_SPEC_BYTES: usize = 1024 * 1024;
const MAX_STATUS_BYTES: u64 = 256 * 1024;
const MAX_ARTIFACTS_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SERVICES: usize = 64;
/// As many variables as an environment has, seen by its builds or not.
const MAX_BUILD_ENV: usize = 512;
/// Of the names that a service says it misses.
const MAX_MISSED: usize = 256;
const MAX_NEEDS_BYTES: usize = 16 * 1024;
/// It may have the services of a compose file beside the apps that were found.
const MAX_CHOICE_BYTES: usize = 64 * 1024;
const MAX_ROOT_BYTES: usize = 255;
const MAX_FRAMEWORK_CHARS: usize = 60;
const MAX_VALUE_BYTES: usize = 32 * 1024;
const MAX_URL_BYTES: usize = 8 * 1024;
/// Of a private key, and of a server's.
const MAX_KEY_BYTES: usize = 16 * 1024;
const MAX_HOST_KEYS: usize = 16;
const MAX_CA_BYTES: usize = 64 * 1024;
/// Of the way to a compose file in its repository.
const MAX_COMPOSE_FILE_BYTES: usize = 200;
const MAX_COMPOSE_SETTINGS_BYTES: usize = 64 * 1024;
/// Of the address that a service is found at.
const MAX_ADDRESS_BYTES: usize = 300;
/// Who shows a token when the spec names nobody: GitHub's name for the token of an app.
const APP_USER: &str = "x-access-token";
const MIN_BUILD_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const MIN_DISK_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DISK_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
const MIN_PIDS: u64 = 16;
const MAX_PIDS: u64 = 32_768;
const MAX_WEIGHT: u64 = 10_000;
pub const MAX_TIMEOUT_S: u64 = 7200;
const MAX_DETAIL_CHARS: usize = 500;
const MAX_AUTHOR_CHARS: usize = 100;
const STOP_GRACE_S: u32 = 5;

/// How the names begin whose values a framework writes into the pages of a site, where every visitor reads them (the
/// builder has the same list).
const PUBLIC_PREFIXES: [&str; 9] = [
    "NEXT_PUBLIC_",
    "VITE_",
    "PUBLIC_",
    "NUXT_PUBLIC_",
    "REACT_APP_",
    "GATSBY_",
    "EXPO_PUBLIC_",
    "NG_APP_",
    "VUE_APP_",
];

const FIELDS: &[&str] = &[
    "image",
    "deployment_id",
    "source",
    "services",
    "compose",
    "build_env",
    "build_env_mark",
    "build_env_unseen",
    "push",
    "cache",
    "static_base",
    "artifacts_url",
    "ca",
    "hosts",
    "addresses",
    "max_image_bytes",
    "resources",
    "weights",
    "timeout_s",
];

fn invalid(msg: impl Into<String>) -> ValidationError {
    ValidationError(msg.into())
}

/// The values of a spec that are removed from what a build says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hidden {
    /// What opens the source, the registry and the storage: removed from everything.
    pub credentials: Vec<Secret>,
    /// The project's variables, without the public ones: removed from what the steps of the build have printed. What
    /// comes from the repository itself may well have the same words, `production` for example.
    pub variables: Vec<Secret>,
}

/// What the agent acts on; the rest of the spec is for the builder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildSpec {
    /// The spec as JSON: the content of `spec.json`.
    pub document: Secret,
    pub hidden: Hidden,
    pub deployment_id: String,
    /// The spec has no `artifacts_url`: what the build leaves behind goes to the control plane through the agent.
    pub brings_artifacts: bool,
    /// A compose file of the repository says what is built. What the build leaves behind has that file, and with it
    /// what a person is asked for and what is wrong there: also when the build has failed.
    pub has_compose: bool,
    pub disk_bytes: u64,
    pub pids: u32,
    pub cpu_weight: u32,
    pub io_weight: u32,
    pub timeout_s: u32,
}

/// The way of what a build leaves behind to the control plane (its client in the daemon).
pub trait ArtifactSink: Send + Sync + 'static {
    fn put<'a>(&'a self, deployment_id: &'a str, archive: Vec<u8>) -> BoxFuture<'a, Result<(), ApiError>>;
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
    /// The project's file lists variables that this build does not see. Nothing was built.
    BuildEnvMissed,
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
    /// What it is made with, as people call it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    /// The folder of the repository that it was found in, when nobody has said one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    pub runtime: Option<String>,
    pub digest: Option<String>,
    pub image_bytes: Option<u64>,
    /// The one port that its image says it listens on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub start: Option<String>,
    /// What it needs beside its code. The control plane knows the parts, and looks at each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs: Option<serde_json::Value>,
    /// Variables of the project that this build does not see and that it misses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_env: Vec<String>,
    pub duration_ms: Option<u64>,
}

/// What the builder took from a repository: somebody else's words.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildSource {
    pub sha: Option<String>,
    /// The one that was asked for, or the repository's own.
    pub branch: Option<String>,
    pub message: Option<String>,
    pub author: Option<String>,
    /// The server's key as one line, when this build has learned it.
    pub host_key: Option<String>,
}

/// The `build` block of an instance report.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildReport {
    pub phase: Option<BuildPhase>,
    /// Of a repository, once the builder has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<BuildSource>,
    pub current_service: Option<String>,
    #[serde(default)]
    pub services: Vec<BuildServiceReport>,
    pub failure: Option<BuildFailure>,
    pub failure_detail: Option<String>,
    /// Several apps, and what a person can choose from. The control plane knows the parts, and looks at each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<serde_json::Value>,
}

impl BuildReport {
    /// Every image is pushed. What may follow is the export of the layer cache.
    pub fn is_done(&self) -> bool {
        self.phase == Some(BuildPhase::Done) && self.failure.is_none()
    }

    /// A person can choose a compose file of the repository, which is in the archive.
    pub fn offers_compose(&self) -> bool {
        self.choice.as_ref().is_some_and(|choice| !choice["compose"].is_null())
    }

    /// For a control plane that does not have the archive.
    pub fn leave_out_compose(&mut self) {
        if let Some(choice) = self.choice.as_mut().and_then(|choice| choice.as_object_mut()) {
            choice.remove("compose");
        }
    }
}

type Object = serde_json::Map<String, serde_json::Value>;

fn object<'a>(value: &'a serde_json::Value, what: &str, allowed: &[&str]) -> Result<&'a Object, ValidationError> {
    let object = value.as_object().ok_or_else(|| invalid(format!("{what} must be an object")))?;
    if let Some(unknown) = object.keys().find(|k| !allowed.contains(&k.as_str())) {
        let name: String = unknown.chars().take(64).collect();
        return Err(invalid(format!("unsupported_field: {what} has an unknown field {name:?}")));
    }
    Ok(object)
}

/// Whether the member is there, and not `null`.
fn has(object: &Object, name: &str) -> bool {
    object.get(name).is_some_and(|value| !value.is_null())
}

/// A string member; the error never quotes it.
fn text<'a>(object: &'a Object, what: &str, name: &str, max: usize) -> Result<&'a str, ValidationError> {
    object
        .get(name)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            invalid(format!("{what}.{name} must be a string of 1 to {max} bytes without control characters"))
        })
}

fn number(object: &Object, what: &str, name: &str, min: u64, max: u64) -> Result<u64, ValidationError> {
    object
        .get(name)
        .and_then(|v| v.as_u64())
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| invalid(format!("{what}.{name} must be a number between {min} and {max}")))
}

fn http_url(object: &Object, what: &str, name: &str) -> Result<Secret, ValidationError> {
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
            let fields = ["type", "clone_url", "sha", "branch", "expected", "username", "token", "ssh"];
            parse_repository(object(value, "source", &fields)?, secrets)?;
        }
        _ => return Err(invalid("source.type must be archive or git")),
    }
    Ok(())
}

/// A repository by its address. The builder looks at each value again before it hands it to `git` or `ssh`. What opens
/// the repository may be missing: it is sent until the builder has the source.
fn parse_repository(source: &Object, secrets: &mut Vec<Secret>) -> Result<(), ValidationError> {
    let url = text(source, "source", "clone_url", MAX_URL_BYTES)?;
    let (scheme, rest) = url.split_once("://").unwrap_or_default();
    if !matches!(scheme, "https" | "http" | "ssh") || rest.is_empty() || url.contains(char::is_whitespace) {
        return Err(invalid("source.clone_url must be an https or ssh URL"));
    }
    // Only one with a password in it is a secret: people should read which server has refused them.
    if scheme != "ssh" && rest.split('/').next().is_some_and(|place| place.contains('@')) {
        secrets.push(Secret::new(url.to_owned()));
    }
    for name in ["sha", "expected"] {
        if has(source, name) && !hex(text(source, "source", name, 64)?, &[40, 64]) {
            return Err(invalid(format!("source.{name} must be a full commit id")));
        }
    }
    if has(source, "branch") {
        text(source, "source", "branch", 255)?;
    }
    let user = if has(source, "username") { text(source, "source", "username", MAX_VALUE_BYTES)? } else { APP_USER };
    if has(source, "token") {
        let token = text(source, "source", "token", MAX_VALUE_BYTES)?;
        // Also as it is sent (HTTP Basic).
        let sent = BASE64.encode(format!("{user}:{token}").as_bytes());
        secrets.extend([token.to_owned(), sent].map(Secret::new));
    }
    if has(source, "ssh") {
        let ssh = object(&source["ssh"], "source.ssh", &["private_key", "host_keys"])?;
        let key = ssh.get("private_key").and_then(|key| key.as_str());
        let key = key
            .filter(|key| !key.is_empty() && key.len() <= MAX_KEY_BYTES && !key.contains('\0'))
            .ok_or_else(|| invalid("source.ssh.private_key must be a private key"))?;
        // Whatever is reported is one line, so the key would be there line by line.
        let lines = key.lines().filter(|line| line.len() >= 16 && !line.starts_with('-'));
        secrets.extend(lines.map(|line| Secret::new(line.to_owned())));
        let is_key = |key: &serde_json::Value| {
            key.as_str()
                .is_some_and(|key| !key.is_empty() && key.len() <= MAX_KEY_BYTES && !key.contains(char::is_control))
        };
        if has(ssh, "host_keys")
            && !ssh["host_keys"].as_array().is_some_and(|keys| keys.len() <= MAX_HOST_KEYS && keys.iter().all(is_key))
        {
            return Err(invalid("source.ssh.host_keys must be a list of keys"));
        }
    }
    Ok(())
}

fn is_public_key(key: &str) -> bool {
    PUBLIC_PREFIXES.iter().any(|start| key.starts_with(start))
}

/// The variables that the build sees, their mark, and the names of the others. Returns the values that are not public.
fn parse_variables(spec: &Object) -> Result<Vec<Secret>, ValidationError> {
    let mut private = Vec::new();
    if has(spec, "build_env") {
        let env = spec["build_env"].as_object().ok_or_else(|| invalid("build_env must be an object"))?;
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
            if !is_public_key(key) {
                private.push(Secret::new(value.to_owned()));
            }
        }
    }
    if has(spec, "build_env_mark") && !hex(text(spec, "spec", "build_env_mark", 16)?, &[16]) {
        return Err(invalid("build_env_mark must be 16 lowercase hex digits"));
    }
    if has(spec, "build_env_unseen") {
        let is_key = |name: &serde_json::Value| name.as_str().is_some_and(valid_env_key);
        let names = spec["build_env_unseen"].as_array();
        if !names.is_some_and(|names| names.len() <= MAX_BUILD_ENV && names.iter().all(is_key)) {
            return Err(invalid(format!("build_env_unseen must be a list of at most {MAX_BUILD_ENV} variable names")));
        }
    }
    Ok(private)
}

/// The compose file of the repository that says what is built, in place of `services`. The builder reads it.
fn check_compose(spec: &Object) -> Result<(), ValidationError> {
    if !has(spec, "compose") {
        return Ok(());
    }
    let compose = object(&spec["compose"], "compose", &["file", "settings"])?;
    text(compose, "compose", "file", MAX_COMPOSE_FILE_BYTES)?;
    let is_text = |value: &serde_json::Value| value.as_str().is_some_and(|s| s.len() <= MAX_COMPOSE_SETTINGS_BYTES);
    if has(compose, "settings") && !is_text(&compose["settings"]) {
        return Err(invalid("compose.settings must be a text of at most 64 KiB"));
    }
    Ok(())
}

/// How a build finds a server that not everybody finds: the certificates that it trusts beside the usual ones are for
/// the builder, and the names, which lead elsewhere than the DNS says, for its hosts file.
fn parse_hosts_and_ca(spec: &Object) -> Result<BTreeMap<String, Ipv4Addr>, ValidationError> {
    if has(spec, "ca") {
        let ca = spec["ca"].as_str().filter(|ca| ca.len() <= MAX_CA_BYTES);
        if !ca.is_some_and(|ca| parse_cert_chain_pem(ca).is_ok()) {
            return Err(invalid("ca must be certificates in PEM, 64 KiB at most"));
        }
    }
    let hosts = spec.get("hosts").cloned().unwrap_or_default();
    let hosts: Option<BTreeMap<String, String>> =
        serde_json::from_value(hosts).map_err(|_| invalid("hosts must be names with an address each"))?;
    parse_hosts(hosts.unwrap_or_default())
}

/// Where each service is found, and as `*` where one will be that the project does not have yet. The builder tells it to
/// a project that asks for its own address.
fn check_addresses(spec: &Object) -> Result<(), ValidationError> {
    let is_address = |address: &str| {
        let rest = address.strip_prefix("https://").or_else(|| address.strip_prefix("http://"));
        address.len() <= MAX_ADDRESS_BYTES
            && rest.is_some_and(|rest| !rest.is_empty())
            && address.bytes().all(|b| b.is_ascii_graphic())
    };
    let is_one = |(service, address): (&String, &serde_json::Value)| {
        (service == "*" || service_name(service)) && address.as_str().is_some_and(is_address)
    };
    let all = spec.get("addresses").and_then(|all| all.as_object());
    if has(spec, "addresses") && !all.is_some_and(|all| all.len() <= MAX_SERVICES + 1 && all.iter().all(is_one)) {
        return Err(invalid("addresses must be names of services with an http(s) URL each"));
    }
    Ok(())
}

/// Checks a `build` spec and turns it into the container the supervisor
/// runs. No error quotes a value of a secret field.
pub fn parse_build_spec(value: &serde_json::Value) -> Result<ContainerSpec, ValidationError> {
    let spec = object(value, "spec", FIELDS)?;
    let document = serde_json::to_string(value).map_err(|_| invalid("spec cannot be encoded"))?;
    if document.len() > MAX_SPEC_BYTES {
        return Err(invalid("spec is larger than 1 MiB"));
    }
    let image: ImageRef =
        spec.get("image").and_then(|v| v.as_str()).ok_or_else(|| invalid("image must be a string"))?.parse()?;
    let deployment_id = text(spec, "spec", "deployment_id", 36)?;
    parse_uuid(deployment_id).map_err(|e| invalid(format!("deployment_id: {}", e.0)))?;

    let mut credentials = Vec::new();
    parse_source(spec.get("source").ok_or_else(|| invalid("source is missing"))?, &mut credentials)?;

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
    check_compose(spec)?;

    let variables = parse_variables(spec)?;

    let push = object(
        spec.get("push").ok_or_else(|| invalid("push is missing"))?,
        "push",
        &["registry", "repository_prefix", "username", "token"],
    )?;
    for name in ["registry", "repository_prefix", "username"] {
        text(push, "push", name, 512)?;
    }
    credentials.push(Secret::new(text(push, "push", "token", MAX_VALUE_BYTES)?.to_owned()));

    if spec.get("cache").is_some_and(|v| !v.is_boolean()) {
        return Err(invalid("cache must be true or false"));
    }
    if has(spec, "static_base") {
        text(spec, "spec", "static_base", 1024)?;
    }
    let brings_artifacts = !has(spec, "artifacts_url");
    if !brings_artifacts {
        credentials.push(http_url(spec, "spec", "artifacts_url")?);
    }
    let hosts = parse_hosts_and_ca(spec)?;
    check_addresses(spec)?;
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
        hidden: Hidden { credentials, variables },
        deployment_id: deployment_id.to_owned(),
        brings_artifacts,
        has_compose: has(spec, "compose"),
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
        // It runs somebody else's code, as the root that it needs: only in a sandbox.
        sandbox: Sandbox::Gvisor,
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
            hosts,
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

/// Makes the two directories of a build anew and writes `spec.json` (0400).
/// Blocking; there is little in them before the build has begun.
pub fn prepare_dirs(spec_dir: &Path, workspace: &Path, build: &BuildSpec) -> io::Result<()> {
    for dir in [spec_dir, workspace] {
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?,
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o400).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC);
    options.open(spec_dir.join(SPEC_FILE))?.write_all(build.document.expose().as_bytes())
}

/// A file that a build has written, which may be anything: read when it is a
/// regular one, reached without a link, and has at most `max` bytes.
fn read_untrusted(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("it is no regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other(format!("it has more than {max} bytes")));
    }
    Ok(bytes)
}

/// What the build has left for the control plane. It is there before the builder says `done`, or that it has failed.
pub fn read_artifacts(spec_dir: &Path) -> io::Result<Vec<u8>> {
    read_untrusted(&spec_dir.join(ARTIFACTS_FILE), MAX_ARTIFACTS_BYTES)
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

/// What was taken from a repository, of the builder's words only what they should be.
fn read_source(source: &Object, secrets: &[&str]) -> BuildSource {
    let said = |name: &str, max: usize| {
        let text = clean(source.get(name)?.as_str()?, max, secrets);
        (!text.trim().is_empty()).then_some(text)
    };
    // A commit has a first line, and others.
    let message = source.get("message").and_then(|v| v.as_str()).map(|message| {
        let lines = message.lines().take(MAX_DETAIL_CHARS).map(|line| clean(line, MAX_DETAIL_CHARS, secrets));
        lines.collect::<Vec<_>>().join("\n").chars().take(MAX_DETAIL_CHARS).collect::<String>()
    });
    BuildSource {
        sha: said("sha", 64).filter(|sha| hex(sha, &[40, 64])),
        branch: said("branch", 255),
        message: message.filter(|message| !message.trim().is_empty()),
        author: said("author", MAX_AUTHOR_CHARS),
        host_key: said("host_key", MAX_KEY_BYTES),
    }
}

/// Whether one of these values stands in a text of it.
fn has_one_of(secrets: &[&str], value: &serde_json::Value) -> bool {
    let is_there = |text: &str| redact(text, secrets) != text;
    match value {
        serde_json::Value::String(text) => is_there(text),
        serde_json::Value::Array(list) => list.iter().any(|value| has_one_of(secrets, value)),
        serde_json::Value::Object(object) => {
            object.iter().any(|(name, value)| is_there(name) || has_one_of(secrets, value))
        }
        _ => false,
    }
}

/// Reads what the builder wrote to `status.json`. `None` when there is no
/// usable file (not written yet, too large, not JSON). Unknown values are
/// left out, texts are bounded and never contain what is to be `hidden`.
pub fn read_status(spec_dir: &Path, hidden: &Hidden) -> Option<BuildReport> {
    let raw = read_untrusted(&spec_dir.join(STATUS_FILE), MAX_STATUS_BYTES).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let status = value.as_object()?;
    let credentials: Vec<&str> = hidden.credentials.iter().map(Secret::expose).collect();
    let all: Vec<&str> = hidden.credentials.iter().chain(&hidden.variables).map(Secret::expose).collect();
    let enumerated = |name: &str| status.get(name).filter(|v| v.is_string()).cloned();
    let passed_on = |value: Option<&serde_json::Value>, max: usize| {
        value
            .filter(|value| value.as_object().is_some_and(|value| !value.is_empty()))
            .filter(|value| value.to_string().len() <= max)
            .filter(|value| !has_one_of(&credentials, value))
            .cloned()
    };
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
                        framework: s
                            .get("framework")
                            .and_then(|v| v.as_str())
                            .map(|name| clean(name, MAX_FRAMEWORK_CHARS, &credentials))
                            .filter(|name| !name.trim().is_empty()),
                        root: s
                            .get("root")
                            .filter(|root| !has_one_of(&credentials, root))
                            .and_then(|root| root.as_str().filter(|root| root.len() <= MAX_ROOT_BYTES))
                            .map(str::to_owned),
                        runtime: word(s.get("runtime"), 32),
                        digest: s
                            .get("digest")
                            .and_then(|v| v.as_str())
                            .filter(|d| d.strip_prefix("sha256:").is_some_and(|h| hex(h, &[64])))
                            .map(str::to_owned),
                        image_bytes: s.get("image_bytes").and_then(|v| v.as_u64()),
                        port: s
                            .get("port")
                            .and_then(|v| v.as_u64())
                            .and_then(|port| u16::try_from(port).ok())
                            .filter(|port| *port > 0),
                        start: s.get("start").and_then(|v| v.as_str()).map(|t| clean(t, 1000, &credentials)),
                        needs: passed_on(s.get("needs"), MAX_NEEDS_BYTES),
                        build_env: s
                            .get("build_env")
                            .and_then(|v| v.as_array())
                            .into_iter()
                            .flatten()
                            .filter_map(|name| name.as_str().filter(|name| valid_env_key(name)))
                            .map(str::to_owned)
                            .take(MAX_MISSED)
                            .collect(),
                        duration_ms: s.get("duration_ms").and_then(|v| v.as_u64()),
                    })
                })
                .take(MAX_SERVICES)
                .collect()
        })
        .unwrap_or_default();
    Some(BuildReport {
        phase: enumerated("phase").and_then(|v| serde_json::from_value(v).ok()),
        source: status.get("source").and_then(|v| v.as_object()).map(|source| read_source(source, &credentials)),
        current_service: status
            .get("current_service")
            .and_then(|v| v.as_str())
            .filter(|n| service_name(n))
            .map(str::to_owned),
        services,
        // The agent sees by itself that memory has run out. The time is the builder's to watch as well: it ends a
        // few seconds before the agent would end it, so that its last words are written.
        failure: enumerated("failure")
            .and_then(|v| serde_json::from_value(v).ok())
            .filter(|failure| !matches!(failure, BuildFailure::BuildOutOfMemory)),
        failure_detail: status
            .get("failure_detail")
            .and_then(|v| v.as_str())
            .map(|t| clean(t, MAX_DETAIL_CHARS, &all))
            .filter(|t| !t.is_empty()),
        choice: passed_on(status.get("choice"), MAX_CHOICE_BYTES),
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
    use std::os::unix::fs::PermissionsExt;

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
            "build_env": { "NEXT_PUBLIC_API_URL": "https://api.example.com", "SENTRY_AUTH_TOKEN": ENV_VALUE },
            "build_env_mark": "5f0c2a9b1e7d4c38", "build_env_unseen": ["STRIPE_SECRET_KEY"],
            "addresses": { "web": "https://www.example.com", "*": "https://*-p4k9x2m7qa.apps.example.com" },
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
        assert_eq!(spec.sandbox, Sandbox::Gvisor);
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
        assert_eq!(build.deployment_id, "0193aaaa-bbbb-7ccc-8ddd-000000000003");
        assert!(!build.brings_artifacts, "it has an address of its own");
        let Hidden { credentials, variables } = &build.hidden;
        assert_eq!((credentials.len(), variables.as_slice()), (3, &[Secret::new(ENV_VALUE.to_owned())][..]));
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

    fn from(source: serde_json::Value) -> Result<std::sync::Arc<BuildSpec>, String> {
        let mut spec = sample();
        spec["source"] = source;
        parse_build_spec(&spec).map(|spec| build_of(&spec)).map_err(|e| e.0)
    }

    /// The secrets that come from the source: the others are the sample's.
    fn opens(source: serde_json::Value) -> Vec<String> {
        let build = from(source).unwrap_or_else(|e| panic!("{e}"));
        let all = build.hidden.credentials.iter().map(|s| s.expose().to_owned());
        all.filter(|s| ![PUSH_TOKEN, ARTIFACTS_URL].contains(&s.as_str())).collect()
    }

    #[test]
    fn a_repository_of_any_server_and_what_opens_it() {
        // Nothing but the address: a repository that anybody may read, its own branch, its newest commit.
        assert!(opens(json!({ "type": "git", "clone_url": "https://git.example.com/a/b.git" })).is_empty());
        assert!(
            opens(json!({ "type": "git", "clone_url": "http://git.internal:3000/a/b", "sha": null, "branch": null,
                              "expected": null, "username": null, "token": null, "ssh": null }))
            .is_empty()
        );
        // A token, for GitHub and with a name of its own. It is also removed as it is sent.
        let github = json!({ "type": "git", "clone_url": "https://github.com/acme/shop.git", "sha": "a".repeat(40),
                             "token": "ghs_cloneToken123" });
        let sent = BASE64.encode(b"x-access-token:ghs_cloneToken123");
        assert_eq!(opens(github), ["ghs_cloneToken123".to_owned(), sent]);
        let named = json!({ "type": "git", "clone_url": "https://git.example.com/a/b.git", "branch": "release/1.0",
                            "expected": "b".repeat(64), "username": "ayu", "token": "glpat-secret-word" });
        assert_eq!(opens(named), ["glpat-secret-word".to_owned(), BASE64.encode(b"ayu:glpat-secret-word")]);
        // A password in the address makes a secret of the address. The name before a server's key is none.
        let address = "https://ayu:pass-in-address@git.example.com/a/b.git";
        assert_eq!(opens(json!({ "type": "git", "clone_url": address })), [address]);
        // A key, line by line: what is reported has no more than one of them.
        let (first, second) =
            ("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ", "QyNTUxOQAAACDnotarealkeynotarealkeynotare");
        let key =
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{first}\n{second}\n-----END OPENSSH PRIVATE KEY-----\n");
        let ssh = |host_keys: serde_json::Value| {
            json!({ "type": "git", "clone_url": "ssh://git@git.example.com:2222/a/b.git",
                    "ssh": { "private_key": key, "host_keys": host_keys } })
        };
        assert_eq!(opens(ssh(json!(["git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"]))), [first, second]);
        assert_eq!(opens(ssh(json!(null))), [first, second]);

        // What opens it may be gone while the build runs: the control plane leaves it out then.
        assert!(opens(json!({ "type": "git", "clone_url": "ssh://git@git.example.com:2222/a/b.git" })).is_empty());

        let secret = "never-to-be-quoted-4711";
        for bad in [
            json!({ "clone_url": null }),
            json!({ "clone_url": format!("git://{secret}@example.com/a.git") }),
            json!({ "clone_url": format!("ext::sh -c {secret}") }),
            json!({ "clone_url": "https://" }),
            json!({ "clone_url": format!("https://example.com/a b{secret}") }),
            json!({ "sha": secret }),
            json!({ "sha": "A".repeat(40) }),
            json!({ "expected": "a".repeat(12) }),
            json!({ "branch": format!("main\n{secret}") }),
            json!({ "username": format!("a\n{secret}") }),
            json!({ "token": [secret] }),
            json!({ "token": "" }),
            json!({ "ssh": secret }),
            json!({ "ssh": { "private_key": "" } }),
            json!({ "ssh": { "private_key": secret.repeat(1000) } }),
            json!({ "ssh": { "private_key": secret, "password": secret } }),
            json!({ "ssh": { "private_key": secret, "host_keys": secret } }),
            json!({ "ssh": { "private_key": secret, "host_keys": [format!("a\n{secret}")] } }),
            json!({ "ssh": { "private_key": secret, "host_keys": vec!["a"; 17] } }),
            json!({ "submodules": secret }),
        ] {
            let mut source = json!({ "type": "git", "clone_url": "https://git.example.com/a/b.git" });
            for (name, value) in bad.as_object().into_iter().flatten() {
                source[name] = value.clone();
            }
            match from(source) {
                Err(error) => assert!(!error.contains(secret), "{bad}: {error}"),
                Ok(_) => panic!("{bad} was accepted"),
            }
        }
    }

    #[test]
    fn a_server_with_certificates_of_its_own_and_the_names_that_it_answers() {
        let own = rcgen::generate_simple_self_signed(["console.example.com".to_owned()]);
        let ca = own.unwrap_or_else(|e| panic!("{e}")).cert.pem();
        let parse = |ca: serde_json::Value, hosts: serde_json::Value| {
            let mut spec = sample();
            (spec["ca"], spec["hosts"]) = (ca, hosts);
            parse_build_spec(&spec)
        };
        let spec =
            parse(json!(ca), json!({ "console.example.com": "203.0.113.7" })).unwrap_or_else(|e| panic!("{e:?}"));
        let hosts = spec.app.clone().unwrap_or_default().hosts;
        assert_eq!(hosts, BTreeMap::from([("console.example.com".to_owned(), Ipv4Addr::new(203, 0, 113, 7))]));
        assert!(build_of(&spec).document.expose().contains("BEGIN CERTIFICATE"), "the builder gets it");
        let neither = parse(json!(null), json!(null)).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(neither.app.unwrap_or_default().hosts.is_empty());
        for bad in [json!(""), json!("console"), json!([ca]), json!(ca.repeat(MAX_CA_BYTES / ca.len() + 1))] {
            assert!(parse(bad.clone(), json!(null)).is_err(), "{bad}");
        }
        for bad in [json!(["console.example.com"]), json!({ "a b": "203.0.113.7" }), json!({ "a.example.com": "a" })] {
            assert!(parse(json!(null), bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_compose_file_can_say_what_is_built() {
        let with = |compose: serde_json::Value| {
            let mut spec = sample();
            (spec["services"], spec["compose"], spec["timeout_s"]) = (json!([]), compose, json!(3600));
            parse_build_spec(&spec)
        };
        for good in [
            json!({ "file": "docker-compose.yml", "settings": null }),
            json!({ "file": "deploy/compose.yaml" }),
            json!({ "file": "compose.yaml", "settings": "{\n  \"web\": \"vote\"\n}" }),
        ] {
            let build = build_of(&with(good.clone()).unwrap_or_else(|e| panic!("{good}: {e:?}")));
            assert!(build.document.expose().contains("compose"), "the builder gets it");
            assert!(build.has_compose);
        }
        for without in [parse_build_spec(&sample()), with(json!(null))] {
            assert!(!build_of(&without.unwrap_or_else(|e| panic!("{e:?}"))).has_compose);
        }
        for bad in [
            json!("docker-compose.yml"),
            json!({}),
            json!({ "file": "" }),
            json!({ "file": "a".repeat(201) }),
            json!({ "file": "a\nb" }),
            json!({ "file": "a", "settings": { "web": "vote" } }),
            json!({ "file": "a", "settings": " ".repeat(65_537) }),
            json!({ "file": "a", "managed": {} }),
        ] {
            let error = with(bad.clone()).err().map(|e| e.0).unwrap_or_default();
            assert!(error.contains("compose"), "{bad}: {error}");
        }
    }

    #[test]
    fn a_build_without_an_address_for_what_it_leaves_behind_gives_it_to_the_agent() {
        let mut without = sample();
        without["artifacts_url"] = json!(null);
        let mut missing = sample();
        missing.as_object_mut().unwrap_or_else(|| panic!("object")).remove("artifacts_url");
        for spec in [without, missing] {
            let build = build_of(&parse_build_spec(&spec).unwrap_or_else(|e| panic!("{e:?}")));
            assert!(build.brings_artifacts);
            assert_eq!(build.hidden.credentials.len(), 2);
        }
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
            ("/build_env_mark", json!("5F0C2A9B1E7D4C38")),
            ("/build_env_mark", json!(ENV_VALUE)),
            ("/build_env_unseen", json!({ "STRIPE_SECRET_KEY": ENV_VALUE })),
            ("/build_env_unseen", json!([format!("STRIPE_SECRET_KEY={ENV_VALUE}")])),
            ("/build_env_unseen", json!(vec!["A"; MAX_BUILD_ENV + 1])),
            ("/addresses", json!(["https://www.example.com"])),
            ("/addresses/web", json!("www.example.com")),
            ("/addresses/web", json!("https://www.example.com/a b")),
            ("/addresses/web", json!(format!("https://{}.example.com", "a".repeat(300)))),
            ("/addresses/~1web", json!("https://www.example.com")),
            ("/artifacts_url", json!(format!("{ARTIFACTS_URL}\n"))),
            ("/artifacts_url", json!("")),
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
        for missing in ["source", "push", "resources", "weights", "timeout_s", "services", "image"] {
            let mut spec = sample();
            spec.as_object_mut().unwrap_or_else(|| panic!("object")).remove(missing);
            assert!(parse_build_spec(&spec).is_err(), "{missing}");
        }
        let mut large = sample();
        large["build_env"]["BIG"] = json!("x".repeat(MAX_VALUE_BYTES));
        for i in 0..10 {
            large["build_env"][format!("BIG{i}")] = json!("x".repeat(MAX_VALUE_BYTES));
        }
        assert!(parse_build_spec(&large).is_ok(), "more than an environment has");
        for i in 10..40 {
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
        // Again (an agent restart before the start): nothing of the first time is left.
        std::fs::write(dir.join(STATUS_FILE), r#"{"phase":"done"}"#).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(workspace.join(".gvisor.filestore.x"), "x").unwrap_or_else(|e| panic!("{e}"));
        prepare_dirs(&dir, &workspace, &build).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(std::fs::read_dir(&workspace).map(Iterator::count).unwrap_or(9), 0);

        assert_eq!(read_status(&dir, &build.hidden), None);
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
        let report = read_status(&dir, &build.hidden).unwrap_or_else(|| panic!("no status"));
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
        std::fs::write(&status, r#"{"phase":"hacking","failure":"build_out_of_memory","services":7}"#)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build.hidden), Some(BuildReport::default()));
        std::fs::write(&status, r#"{"failure":"build_timeout"}"#).unwrap_or_else(|e| panic!("{e}"));
        let late = read_status(&dir, &build.hidden).and_then(|report| report.failure);
        assert_eq!(late, Some(BuildFailure::BuildTimeout));
        // Too large, not JSON, a symlink: no status.
        std::fs::write(&status, vec![b' '; MAX_STATUS_BYTES as usize + 1]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build.hidden), None);
        std::fs::write(&status, "{").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build.hidden), None);
        std::fs::remove_file(&status).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(tmp.path().join("elsewhere"), r#"{"phase":"done"}"#).unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &status).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_status(&dir, &build.hidden), None);
    }

    #[test]
    fn what_was_taken_from_a_repository_is_told_and_cleaned() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let own = |text: &str| vec![Secret::new(text.to_owned())];
        let hidden = Hidden { credentials: own("the-token-that-opens-it"), variables: own("door") };
        let told = |source: serde_json::Value| {
            let status = json!({ "phase": "building", "source": source }).to_string();
            std::fs::write(tmp.path().join(STATUS_FILE), status).unwrap_or_else(|e| panic!("{e}"));
            read_status(tmp.path(), &hidden).unwrap_or_else(|| panic!("no status")).source
        };
        let whole = told(json!({
            "sha": "a".repeat(40), "branch": "main", "author": "Ayu",
            "message": "Fix the door\n\nIt opened with the-token-that-opens-it.\u{7}",
            "host_key": "git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"
        }));
        let expected = BuildSource {
            sha: Some("a".repeat(40)),
            branch: Some("main".to_owned()),
            message: Some("Fix the door\n\nIt opened with <redacted>. ".to_owned()),
            author: Some("Ayu".to_owned()),
            host_key: Some("git.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA".to_owned()),
        };
        assert_eq!(whole, Some(expected));

        // It can be anything that somebody wrote into a commit.
        let long = told(json!({
            "sha": "HEAD", "branch": 7, "message": "wörd ".repeat(9000), "author": format!("{}\u{1b}[31m", "é".repeat(300)),
            "host_key": "", "more": true
        }))
        .unwrap_or_default();
        assert_eq!((long.sha, long.branch, long.host_key), (None, None, None));
        assert_eq!(long.message.unwrap_or_default().chars().count(), MAX_DETAIL_CHARS);
        assert_eq!(long.author, Some("é".repeat(MAX_AUTHOR_CHARS)));
        assert_eq!(told(json!("main")), None);
        assert_eq!(told(json!(null)), None);
        assert_eq!(told(json!({})), Some(BuildSource::default()));
        // An archive has none, and nothing is said of it.
        assert!(!serde_json::to_string(&BuildReport::default()).unwrap_or_default().contains("source"));
    }

    #[test]
    fn what_a_service_is_and_needs_is_told_as_the_builder_says_it() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let own = |text: &str| vec![Secret::new(text.to_owned())];
        let hidden = Hidden { credentials: own(PUSH_TOKEN), variables: own("production") };
        let told = |fields: serde_json::Value| {
            let mut service = json!({ "name": "web" });
            for (name, value) in fields.as_object().into_iter().flatten() {
                service[name] = value.clone();
            }
            let status = json!({ "failure": "build_env_missed", "services": [service] }).to_string();
            std::fs::write(tmp.path().join(STATUS_FILE), status).unwrap_or_else(|e| panic!("{e}"));
            let report = read_status(tmp.path(), &hidden).unwrap_or_else(|| panic!("no status"));
            assert_eq!(report.failure, Some(BuildFailure::BuildEnvMissed));
            report.services.into_iter().next().unwrap_or_else(|| panic!("no service"))
        };
        // The repository may say what a variable has as its value.
        let needs = json!({
            "secrets": { "APP_KEY": "base64:32" }, "database": { "DB_HOST": "host" },
            "release": "npm run migrate:production", "variables": [{ "name": "MODE", "example": "production" }]
        });
        let whole = told(json!({
            "framework": "Laravel", "root": "apps/web", "port": 8080, "needs": needs, "start": "npm run production",
            "build_env": ["STRIPE_SECRET_KEY", "not a name", 7]
        }));
        let expected = BuildServiceReport {
            name: "web".to_owned(),
            framework: Some("Laravel".to_owned()),
            root: Some("apps/web".to_owned()),
            port: Some(8080),
            start: Some("npm run production".to_owned()),
            needs: Some(needs),
            build_env: vec!["STRIPE_SECRET_KEY".to_owned()],
            ..Default::default()
        };
        assert_eq!(whole, expected);

        let nothing = BuildServiceReport { name: "web".to_owned(), ..Default::default() };
        for fields in [
            json!({ "framework": "", "port": 0, "needs": {}, "build_env": [] }),
            json!({ "framework": 7, "port": 65_536, "needs": "a database", "build_env": "ALL", "root": ["web"] }),
            json!({ "root": "a".repeat(MAX_ROOT_BYTES + 1) }),
            json!({ "root": format!("apps/{PUSH_TOKEN}") }),
            json!({ "port": "8080", "needs": { "release": "x".repeat(MAX_NEEDS_BYTES) } }),
            json!({ "needs": { "variables": [{ "name": "A", "example": format!("it is {PUSH_TOKEN}") }] } }),
            json!({ "needs": { "secrets": { PUSH_TOKEN: "hex:32" } } }),
        ] {
            assert_eq!(told(fields.clone()), nothing, "{fields}");
        }
        let long =
            told(json!({ "framework": format!("{}{PUSH_TOKEN}", "é".repeat(300)), "build_env": vec!["A"; 300] }));
        assert_eq!(long.framework, Some("é".repeat(MAX_FRAMEWORK_CHARS)));
        assert_eq!(long.build_env.len(), MAX_MISSED);
        // Who does not say it has a report as before.
        let text = serde_json::to_string(&nothing).unwrap_or_default();
        let names = ["framework", "root", "port", "needs", "build_env"];
        assert!(names.iter().all(|name| !text.contains(name)), "{text}");
    }

    #[test]
    fn several_apps_are_told_as_the_builder_says_it() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let hidden = Hidden { credentials: vec![Secret::new(PUSH_TOKEN.to_owned())], variables: Vec::new() };
        let told = |choice: serde_json::Value| {
            let status = json!({ "failure": "detection_failed", "choice": choice }).to_string();
            std::fs::write(tmp.path().join(STATUS_FILE), status).unwrap_or_else(|e| panic!("{e}"));
            read_status(tmp.path(), &hidden).unwrap_or_else(|| panic!("no status")).choice
        };
        let app =
            |name: &str| json!({ "name": name, "kind": "web", "root": format!("apps/{name}"), "builder": "node" });
        let service = json!({ "name": "a".repeat(63), "image": "b".repeat(255), "built": false, "started": true });
        let compose = json!({ "file": "deploy/compose.yaml", "services": vec![service; 60] });
        for choice in [
            json!({ "service": "web", "apps": [app("web"), app("docs")] }),
            json!({ "service": "web", "apps": vec![app("web"); 20], "compose": compose }),
        ] {
            assert_eq!(told(choice.clone()), Some(choice));
        }
        for nothing in [
            serde_json::Value::Null,
            json!({}),
            json!("web"),
            json!({ "service": "web", "apps": [app(PUSH_TOKEN)] }),
            json!({ "service": "web", "apps": vec![app("web"); 2000] }),
        ] {
            assert_eq!(told(nothing.clone()), None, "{nothing}");
        }
        assert!(!serde_json::to_string(&BuildReport::default()).unwrap_or_default().contains("choice"));
    }

    #[test]
    fn what_a_build_leaves_behind_is_one_plain_file_of_two_mebibytes_at_most() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let file = tmp.path().join(ARTIFACTS_FILE);
        let most = MAX_ARTIFACTS_BYTES as usize;
        assert!(read_artifacts(tmp.path()).is_err(), "nothing there");
        std::fs::write(&file, vec![7; most]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read_artifacts(tmp.path()).map(|bytes| bytes.len()).ok(), Some(most));
        std::fs::write(&file, vec![7; most + 1]).unwrap_or_else(|e| panic!("{e}"));
        assert!(read_artifacts(tmp.path()).is_err(), "too large");

        // The steps of the build are somebody else's: neither the way to another file nor one that never ends.
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::write(&elsewhere, "of the server").unwrap_or_else(|e| panic!("{e}"));
        std::fs::remove_file(&file).unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap_or_else(|e| panic!("{e}"));
        assert!(read_artifacts(tmp.path()).is_err(), "a link");
        std::fs::remove_file(&file).unwrap_or_else(|e| panic!("{e}"));
        nix::unistd::mkfifo(&file, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap_or_else(|e| panic!("{e}"));
        assert!(read_artifacts(tmp.path()).is_err(), "a pipe");
        std::fs::remove_file(&file).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir(&file).unwrap_or_else(|e| panic!("{e}"));
        assert!(read_artifacts(tmp.path()).is_err(), "a directory");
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
