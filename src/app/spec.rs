//! The iteration-4 fields of a container spec (contract: `fleet-protocol.md`
//! "App instances").
//!
//! A `container` instance whose spec carries any of them is an *app
//! instance*: it is supervised by its own task ([`super::instance`]) instead
//! of the reconciler's plain container path. The two secret fields
//! (`secret_env` values and `image_pull.token`) are read from raw JSON by
//! hand, so that no parser error can echo a value, and are held in
//! [`Secret`].

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::container::{Container, RawContainer};
use super::cron::Schedule;
use crate::secret::Secret;
use crate::validate::{ContainerSpec, Ipv4Net, Protocol, ValidationError, check_env_key, parse_uuid, valid_domain};

pub const DEFAULT_STOP_GRACE_S: u32 = 10;
pub const DEFAULT_CRON_TIMEOUT_S: u32 = 900;
pub const MAX_CRON_TIMEOUT_S: u32 = 3600;
pub const MIN_SLEEP_AFTER_S: u32 = 10;
const MAX_SLEEP_AFTER_S: u32 = 7 * 24 * 3600;
const MAX_STOP_GRACE_S: u32 = 600;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_SECRET_VALUE_BYTES: usize = 32 * 1024;
const MAX_SECRET_ENV: usize = 512;
const MAX_SECRET_ENV_TOTAL_BYTES: usize = 256 * 1024;
const MAX_HOSTS: usize = 64;
const MAX_INGRESS: usize = 64;
const MAX_ROUTERS: usize = 16;

fn invalid(msg: impl Into<String>) -> ValidationError {
    ValidationError(msg.into())
}

/// Bearer credential for pulls from one registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImagePull {
    /// `host[:port]`, equal to the registry of the instance's image.
    pub registry: String,
    pub token: Secret,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Restart {
    /// A service: restarted whenever it exits.
    #[default]
    Always,
    /// A service that may come to an end: exit code 0 is one, and after any other it is restarted.
    OnFailure,
    /// A one-off: runs once per generation, then reports its exit code.
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceKind {
    Web,
    Api,
    Worker,
    Cron,
}

/// What the instance belongs to (informational; the agent does not act on it).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServiceRef {
    pub id: String,
    pub environment_id: String,
    pub deployment_id: Option<String>,
    pub kind: ServiceKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Isolation {
    /// Opaque; instances with different groups never reach each other.
    pub group: String,
    pub ingress_from: Vec<Ipv4Net>,
    pub egress_routers: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CronSpec {
    pub schedule: Schedule,
    pub timeout_s: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppSpec {
    pub image_pull: Option<ImagePull>,
    pub secret_env: BTreeMap<String, Secret>,
    pub restart: Restart,
    pub stop_grace_s: u32,
    pub sleep_after_s: Option<u32>,
    pub service: Option<ServiceRef>,
    pub isolation: Option<Isolation>,
    pub hosts: BTreeMap<String, Ipv4Addr>,
    pub cron: Option<CronSpec>,
    /// Set for a `build` instance (see [`super::build`]).
    pub build: Option<std::sync::Arc<super::build::BuildSpec>>,
    pub container: Container,
}

impl AppSpec {
    /// A one-off or a cron run: started once, never restarted, no health
    /// checks, no sleep.
    pub fn runs_to_completion(&self) -> bool {
        self.restart == Restart::Never || self.cron.is_some()
    }
}

/// The iteration-4 fields as they arrive (the secret-bearing ones untyped).
#[derive(Default)]
pub struct RawAppFields {
    pub image_pull: Option<serde_json::Value>,
    pub secret_env: Option<serde_json::Value>,
    pub restart: Option<String>,
    pub stop_grace_s: Option<u64>,
    pub sleep_after_s: Option<u64>,
    pub service: Option<RawService>,
    pub isolation: Option<RawIsolation>,
    pub hosts: Option<BTreeMap<String, String>>,
    pub schedule: Option<RawSchedule>,
    pub container: RawContainer,
}

impl RawAppFields {
    pub fn any(&self) -> bool {
        self.image_pull.is_some()
            || self.secret_env.is_some()
            || self.restart.is_some()
            || self.stop_grace_s.is_some()
            || self.sleep_after_s.is_some()
            || self.service.is_some()
            || self.isolation.is_some()
            || self.hosts.is_some()
            || self.schedule.is_some()
            || self.container.any()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawService {
    id: String,
    environment_id: String,
    #[serde(default)]
    deployment_id: Option<String>,
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawIsolation {
    group: String,
    #[serde(default)]
    ingress_from: Option<Vec<String>>,
    #[serde(default)]
    egress_routers: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSchedule {
    cron: String,
    #[serde(default)]
    timeout_s: Option<u64>,
}

/// `{ "registry": "host[:port]", "token": "…" }`. Errors never quote values.
pub(crate) fn parse_image_pull(value: &serde_json::Value) -> Result<ImagePull, ValidationError> {
    let shape = || invalid("image_pull must be { \"registry\": <host[:port]>, \"token\": <string> }");
    let object = value.as_object().ok_or_else(shape)?;
    if object.keys().any(|k| k != "registry" && k != "token") {
        return Err(shape());
    }
    let registry = object.get("registry").and_then(|v| v.as_str()).ok_or_else(shape)?;
    let token = object.get("token").and_then(|v| v.as_str()).ok_or_else(shape)?;
    if registry.len() > 255 || !valid_domain(registry) || registry != registry.to_ascii_lowercase() {
        return Err(invalid("image_pull.registry must be a lower-case host[:port]"));
    }
    // RFC 6750 `b64token`: it is sent in an `Authorization` header.
    let token_ok = !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'='));
    if !token_ok {
        return Err(invalid("image_pull.token must be 1-16384 characters of [A-Za-z0-9-._~+/=]"));
    }
    Ok(ImagePull { registry: registry.to_owned(), token: Secret::new(token.to_owned()) })
}

/// `{ "NAME": "value" }`. Errors name the key, never the value.
pub(crate) fn parse_secret_env(
    value: &serde_json::Value,
    env: &BTreeMap<String, String>,
    of_compose: bool,
) -> Result<BTreeMap<String, Secret>, ValidationError> {
    let object = value.as_object().ok_or_else(|| invalid("secret_env must be an object of strings"))?;
    if object.len() > MAX_SECRET_ENV {
        return Err(invalid(format!("secret_env has more than {MAX_SECRET_ENV} entries")));
    }
    let mut out = BTreeMap::new();
    let mut total = 0usize;
    for (key, value) in object {
        check_env_key("secret_env", key, of_compose)?;
        let Some(value) = value.as_str() else {
            return Err(invalid(format!("secret_env {key}: the value must be a string")));
        };
        if value.len() > MAX_SECRET_VALUE_BYTES || value.contains('\0') {
            return Err(invalid(format!("secret_env {key}: value too long or contains NUL")));
        }
        if env.contains_key(key) {
            return Err(invalid(format!("{key} is in both env and secret_env")));
        }
        total += key.len() + value.len() + 2;
        out.insert(key.clone(), Secret::new(value.to_owned()));
    }
    if total > MAX_SECRET_ENV_TOTAL_BYTES {
        return Err(invalid("secret_env is larger than 256 KiB in total"));
    }
    Ok(out)
}

/// A name for the instance's hosts file, as services in compose files have them: also of one
/// label, with `_` and with capitals.
pub(super) fn valid_host_name(name: &str) -> bool {
    name.len() <= 253
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !name.eq_ignore_ascii_case("localhost")
}

/// The names for the instance's hosts file, each with where it leads.
pub(super) fn parse_hosts(raw: BTreeMap<String, String>) -> Result<BTreeMap<String, Ipv4Addr>, ValidationError> {
    if raw.len() > MAX_HOSTS {
        return Err(invalid(format!("hosts has more than {MAX_HOSTS} entries")));
    }
    let mut hosts = BTreeMap::new();
    for (name, address) in raw {
        if !valid_host_name(&name) {
            let shown: String = name.chars().take(64).collect();
            return Err(invalid(format!("hosts: {shown:?} is not a host name")));
        }
        let ip: Ipv4Addr = address.parse().map_err(|_| invalid(format!("hosts {name}: not an IPv4 address")))?;
        hosts.insert(name, ip);
    }
    Ok(hosts)
}

/// An id that is only compared.
pub(super) fn valid_group(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn range(field: &str, value: u64, min: u32, max: u32) -> Result<u32, ValidationError> {
    u32::try_from(value)
        .ok()
        .filter(|v| (min..=max).contains(v))
        .ok_or_else(|| invalid(format!("{field} must be between {min} and {max}")))
}

/// Validates the iteration-4 fields. `env` is the plain environment (a name
/// may not be in both), `image_registry` the registry of the image.
pub fn parse_app_fields(
    raw: RawAppFields,
    env: &BTreeMap<String, String>,
    image_registry: &str,
) -> Result<AppSpec, ValidationError> {
    let image_pull = raw.image_pull.as_ref().map(parse_image_pull).transpose()?;
    if let Some(pull) = &image_pull
        && pull.registry != image_registry
    {
        return Err(invalid(format!("image_pull.registry is not the image's registry ({image_registry})")));
    }
    let secret_env = match &raw.secret_env {
        Some(value) => parse_secret_env(value, env, raw.container.of_compose())?,
        None => BTreeMap::new(),
    };
    let restart = match raw.restart.as_deref() {
        None | Some("always") => Restart::Always,
        Some("on_failure") => Restart::OnFailure,
        Some("never") => Restart::Never,
        Some(_) => return Err(invalid("restart must be always, on_failure or never")),
    };
    let stop_grace_s = match raw.stop_grace_s {
        Some(v) => range("stop_grace_s", v, 1, MAX_STOP_GRACE_S)?,
        None => DEFAULT_STOP_GRACE_S,
    };
    let sleep_after_s =
        raw.sleep_after_s.map(|v| range("sleep_after_s", v, MIN_SLEEP_AFTER_S, MAX_SLEEP_AFTER_S)).transpose()?;

    let service = match raw.service {
        None => None,
        Some(s) => {
            let uuid = |field: &str, text: &str| parse_uuid(text).map_err(|e| invalid(format!("service.{field}: {e}")));
            let kind = match s.kind.as_str() {
                "web" => ServiceKind::Web,
                "api" => ServiceKind::Api,
                "worker" => ServiceKind::Worker,
                "cron" => ServiceKind::Cron,
                _ => return Err(invalid("service.kind must be web, api, worker or cron")),
            };
            Some(ServiceRef {
                id: uuid("id", &s.id)?,
                environment_id: uuid("environment_id", &s.environment_id)?,
                deployment_id: s.deployment_id.as_deref().map(|d| uuid("deployment_id", d)).transpose()?,
                kind,
            })
        }
    };

    let isolation = match raw.isolation {
        None => None,
        Some(i) => {
            if !valid_group(&i.group) {
                return Err(invalid("isolation.group must be 1-64 characters of [A-Za-z0-9._:-]"));
            }
            let raw_ingress = i.ingress_from.unwrap_or_default();
            if raw_ingress.len() > MAX_INGRESS {
                return Err(invalid(format!("isolation.ingress_from has more than {MAX_INGRESS} entries")));
            }
            let mut ingress_from = Vec::with_capacity(raw_ingress.len());
            for c in &raw_ingress {
                let net: Ipv4Net = c.parse().map_err(|e| invalid(format!("isolation.ingress_from: {e}")))?;
                if !ingress_from.contains(&net) {
                    ingress_from.push(net);
                }
            }
            ingress_from.sort();
            let raw_routers = i.egress_routers.unwrap_or_default();
            if raw_routers.len() > MAX_ROUTERS {
                return Err(invalid(format!("isolation.egress_routers has more than {MAX_ROUTERS} entries")));
            }
            let mut egress_routers = Vec::with_capacity(raw_routers.len());
            for r in &raw_routers {
                let ip: Ipv4Addr = r
                    .parse()
                    .ok()
                    .filter(|ip: &Ipv4Addr| !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast())
                    .ok_or_else(|| invalid("isolation.egress_routers must be IPv4 addresses"))?;
                if !egress_routers.contains(&ip) {
                    egress_routers.push(ip);
                }
            }
            egress_routers.sort();
            Some(Isolation { group: i.group, ingress_from, egress_routers })
        }
    };

    let hosts = parse_hosts(raw.hosts.unwrap_or_default())?;

    let cron = match raw.schedule {
        None => None,
        Some(s) => {
            let schedule = Schedule::parse(&s.cron).map_err(|e| invalid(format!("schedule: {e}")))?;
            let timeout_s = match s.timeout_s {
                Some(v) => range("schedule.timeout_s", v, 1, MAX_CRON_TIMEOUT_S)?,
                None => DEFAULT_CRON_TIMEOUT_S,
            };
            Some(CronSpec { schedule, timeout_s })
        }
    };

    let container = Container::parse(raw.container)?;
    if container.stack.is_some() && isolation.is_none() {
        return Err(invalid("stack needs isolation"));
    }

    Ok(AppSpec {
        image_pull,
        secret_env,
        restart,
        stop_grace_s,
        sleep_after_s,
        service,
        isolation,
        hosts,
        cron,
        build: None,
        container,
    })
}

/// TCP ports of the spec (the instance's inbound ports).
pub fn tcp_ports(spec: &ContainerSpec) -> Vec<u16> {
    let mut ports: Vec<u16> =
        spec.ports.iter().filter(|p| p.protocol == Protocol::Tcp).map(|p| p.container_port).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

pub fn udp_ports(spec: &ContainerSpec) -> Vec<u16> {
    let mut ports: Vec<u16> =
        spec.ports.iter().filter(|p| p.protocol == Protocol::Udp).map(|p| p.container_port).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Version tag of [`run_hash`]; a label with another tag is never compared.
const RUN_HASH_PREFIX: &str = "a1:";

/// A field of [`run_hash`], after its length.
pub(super) fn put(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

/// Digest of what needs a new container: image, argv, environment (secret
/// values included), resources, ports, sandbox and [`Container`]. Recorded as the
/// container's spec-hash label, next to the same values in its OCI spec.
/// `hosts`, `isolation`, `sleep_after_s`, `health`, `schedule`,
/// `stop_grace_s`, `image_pull` and `resources.memory_max_bytes` are not
/// part of it: they converge in place.
pub fn run_hash(spec: &ContainerSpec) -> String {
    fn put_list(h: &mut Sha256, list: Option<&[String]>) {
        match list {
            None => h.update([0u8]),
            Some(items) => {
                h.update([1u8]);
                h.update((items.len() as u64).to_be_bytes());
                for item in items {
                    put(h, item.as_bytes());
                }
            }
        }
    }
    let mut h = Sha256::new();
    put(&mut h, spec.image.as_str().as_bytes());
    put_list(&mut h, spec.command.as_deref());
    put_list(&mut h, spec.args.as_deref());
    h.update((spec.env.len() as u64).to_be_bytes());
    for (k, v) in &spec.env {
        put(&mut h, k.as_bytes());
        put(&mut h, v.as_bytes());
    }
    let secret_env = spec.app.as_ref().map(|a| &a.secret_env);
    h.update((secret_env.map_or(0, BTreeMap::len) as u64).to_be_bytes());
    for (k, v) in secret_env.into_iter().flatten() {
        put(&mut h, k.as_bytes());
        put(&mut h, v.expose().as_bytes());
    }
    h.update(u64::from(spec.resources.cpu_millis).to_be_bytes());
    h.update(spec.resources.memory_bytes.to_be_bytes());
    h.update((spec.ports.len() as u64).to_be_bytes());
    for p in &spec.ports {
        h.update(p.container_port.to_be_bytes());
        h.update([u8::from(p.protocol == Protocol::Udp)]);
    }
    put(&mut h, spec.sandbox.as_str().as_bytes());
    // What happens after an exit is no reason for a new container.
    let restart = spec.app.as_ref().map_or(Restart::Always, |a| a.restart);
    h.update([u8::from(restart == Restart::Never)]);
    if let Some(build) = spec.app.as_ref().and_then(|a| a.build.as_ref()) {
        put(&mut h, build.document.expose().as_bytes());
    }
    if let Some(app) = &spec.app {
        app.container.hash_into(&mut h);
    }
    format!("{RUN_HASH_PREFIX}{}", data_encoding::HEXLOWER.encode(&h.finalize()[..16]))
}

/// Whether a container labelled `label` runs what `spec` asks for. A label
/// written by another agent version (unknown tag) counts as a match: an
/// agent upgrade never restarts workloads.
pub fn run_hash_matches(label: &str, spec: &ContainerSpec) -> bool {
    !label.starts_with(RUN_HASH_PREFIX) || label == run_hash(spec)
}

#[cfg(test)]
pub mod tests {
    use serde_json::json;

    use super::*;
    use crate::validate::{NetworkMode, parse_container_spec, parse_operation_kind};

    pub const SECRET_VALUE: &str = "postgres://app:s3cr3t-Pa55w0rd@db.oxarium.internal/app";
    pub const TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJub2RlIn0.c2lnbmF0dXJlLXZhbHVl";

    /// The example of the contract ("App instances").
    pub fn sample() -> serde_json::Value {
        json!({
            "image": format!("registry.example.com/p4k9x2m7qa/api@sha256:{}", "a".repeat(64)),
            "image_pull": { "registry": "registry.example.com", "token": TOKEN },
            "sandbox": "gvisor",
            "env": { "PORT": "8080", "OXARIUM_SERVICE": "api" },
            "secret_env": { "DATABASE_URL": SECRET_VALUE, "STRIPE_KEY": "sk_live_51Hxxxxxxxxxxxxxxxx" },
            "resources": { "cpu_millis": 250, "memory_bytes": 268435456 },
            "ports": [ { "name": "http", "container_port": 8080, "protocol": "tcp" } ],
            "health": { "http_path": "/healthz", "port": 8080, "interval_s": 10, "timeout_s": 2,
                        "failure_threshold": 3, "start_timeout_s": 60 },
            "restart": "always",
            "stop_grace_s": 10,
            "sleep_after_s": 300,
            "service": { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000001",
                         "environment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000002",
                         "deployment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000003", "kind": "api" },
            "isolation": { "group": "0193aaaa-bbbb-7ccc-8ddd-000000000002", "ingress_from": ["10.90.0.3/32"],
                           "egress_routers": ["10.90.0.3"] },
            "hosts": { "api.internal": "10.90.0.3", "db.oxarium.internal": "10.90.0.3" },
            "schedule": null
        })
    }

    fn parse(v: &serde_json::Value) -> ContainerSpec {
        parse_container_spec(v).unwrap_or_else(|e| panic!("{e}"))
    }

    fn with(pointer: &str, value: serde_json::Value) -> serde_json::Value {
        let mut v = sample();
        match v.pointer_mut(pointer) {
            Some(slot) => *slot = value,
            None => {
                let (parent, key) = pointer.rsplit_once('/').unwrap_or(("", pointer));
                let object = if parent.is_empty() { Some(&mut v) } else { v.pointer_mut(parent) };
                if let Some(object) = object.and_then(|o| o.as_object_mut()) {
                    object.insert(key.to_owned(), value);
                }
            }
        }
        v
    }

    #[test]
    fn the_contract_example_is_an_app_instance() {
        let spec = parse(&sample());
        let app = spec.app.as_ref().unwrap_or_else(|| panic!("not an app"));
        assert_eq!(app.image_pull.as_ref().map(|p| p.registry.as_str()), Some("registry.example.com"));
        assert_eq!(app.image_pull.as_ref().map(|p| p.token.expose()), Some(TOKEN));
        assert_eq!(app.secret_env.get("DATABASE_URL").map(Secret::expose), Some(SECRET_VALUE));
        assert_eq!((app.restart, app.stop_grace_s, app.sleep_after_s), (Restart::Always, 10, Some(300)));
        assert_eq!(app.service.as_ref().map(|s| s.kind), Some(ServiceKind::Api));
        let isolation = app.isolation.as_ref().unwrap_or_else(|| panic!("no isolation"));
        assert_eq!(isolation.egress_routers, [Ipv4Addr::new(10, 90, 0, 3)]);
        assert_eq!(isolation.ingress_from.len(), 1);
        assert_eq!(app.hosts.get("db.oxarium.internal"), Some(&Ipv4Addr::new(10, 90, 0, 3)));
        assert!(app.cron.is_none());
        assert!(!app.runs_to_completion());
        let health = spec.health.as_ref().unwrap_or_else(|| panic!("no health"));
        assert_eq!((health.http_path.as_deref(), health.start_timeout_s), (Some("/healthz"), 60));
        assert_eq!(spec.network, NetworkMode::Bridge);
        assert_eq!(tcp_ports(&spec), [8080]);
        assert!(udp_ports(&spec).is_empty());
    }

    #[test]
    fn defaults_and_what_makes_an_app() {
        // An iteration-2 spec stays a plain container.
        let plain = json!({ "image": "alpine", "resources": { "cpu_millis": 100, "memory_bytes": 33554432 } });
        assert!(parse(&plain).app.is_none());
        // Explicit nulls are "not given".
        let mut nulls = plain.clone();
        for key in [
            "image_pull",
            "secret_env",
            "restart",
            "stop_grace_s",
            "sleep_after_s",
            "service",
            "isolation",
            "hosts",
            "schedule",
            "hostname",
            "user",
            "group_add",
            "working_dir",
            "stop_signal",
            "shm_bytes",
            "tmpfs",
            "volumes",
            "files",
            "folders",
            "stack",
        ] {
            nulls[key] = json!(null);
        }
        assert!(parse(&nulls).app.is_none());
        // Any one of the fields makes it an app, with the defaults.
        let mut one = plain.clone();
        one["restart"] = json!("always");
        let app = parse(&one).app.unwrap_or_else(|| panic!("not an app"));
        assert_eq!(app, AppSpec { stop_grace_s: DEFAULT_STOP_GRACE_S, ..Default::default() });
        assert_eq!((app.restart, app.sleep_after_s, app.stop_grace_s), (Restart::Always, None, 10));
        let mut tcp = plain.clone();
        tcp["health"] = json!({ "port": 8080, "start_timeout_s": 5 });
        let spec = parse(&tcp);
        assert!(spec.app.is_some(), "health.start_timeout_s is an app field");
        assert_eq!(spec.health.as_ref().and_then(|h| h.http_path.as_deref()), None);
        // A cron instance.
        let mut cron = plain.clone();
        cron["schedule"] = json!({ "cron": "0 18 * * *" });
        let app = parse(&cron).app.unwrap_or_else(|| panic!("not an app"));
        assert_eq!(app.cron.as_ref().map(|c| c.timeout_s), Some(DEFAULT_CRON_TIMEOUT_S));
        assert!(app.runs_to_completion());
        let mut once = plain.clone();
        once["restart"] = json!("never");
        let once = parse(&once);
        assert!(once.app.as_ref().is_some_and(|a| a.runs_to_completion()));
        let mut seeder = plain;
        seeder["restart"] = json!("on_failure");
        let seeder = parse(&seeder);
        assert!(seeder.app.as_ref().is_some_and(|a| a.restart == Restart::OnFailure && !a.runs_to_completion()));
        // Only a one-off needs a container of its own.
        assert_eq!(run_hash(&seeder), run_hash(&parse(&one)));
        assert_ne!(run_hash(&seeder), run_hash(&once));
    }

    #[test]
    fn invalid_and_unknown_fields_are_rejected() {
        let long = "x".repeat(70);
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("/image_pull", json!("token")),
            ("/image_pull", json!({ "registry": "registry.example.com" })),
            ("/image_pull", json!({ "registry": "registry.example.com", "token": TOKEN, "username": "x" })),
            ("/image_pull/registry", json!("other.example.com")),
            ("/image_pull/registry", json!("Registry.example.com")),
            ("/image_pull/registry", json!("registry.example.com/path")),
            ("/image_pull/token", json!("")),
            ("/image_pull/token", json!("abc def")),
            ("/image_pull/token", json!("abc\r\nX-Injected: 1")),
            ("/image_pull/token", json!(12)),
            ("/secret_env", json!(["A=b"])),
            ("/secret_env", json!({ "BAD-KEY": "x" })),
            ("/secret_env", json!({ "A": 1 })),
            ("/secret_env", json!({ "A": "x\u{0000}" })),
            ("/secret_env", json!({ "PORT": "9090" })),
            ("/restart", json!("on-failure")),
            ("/restart", json!(true)),
            ("/stop_grace_s", json!(0)),
            ("/stop_grace_s", json!(601)),
            ("/stop_grace_s", json!(-1)),
            ("/sleep_after_s", json!(9)),
            ("/sleep_after_s", json!("300")),
            ("/service", json!({ "id": "x", "environment_id": "0193aaaa-bbbb-7ccc-8ddd-000000000002", "kind": "api" })),
            ("/service/kind", json!("database")),
            ("/service/extra", json!(1)),
            ("/isolation", json!({ "ingress_from": [] })),
            ("/isolation/group", json!("")),
            ("/isolation/group", json!(long)),
            ("/isolation/group", json!("a b")),
            ("/isolation/group", json!("x\" accept #")),
            ("/isolation/ingress_from", json!(["10.90.0.3"])),
            ("/isolation/ingress_from", json!(["10.90.0.3/33"])),
            ("/isolation/ingress_from", json!(["10.90.0.3/24"])),
            ("/isolation/egress_routers", json!(["10.90.0.3/32"])),
            ("/isolation/egress_routers", json!(["0.0.0.0"])),
            ("/isolation/egress_routers", json!(["router.internal"])),
            ("/isolation/allow_all", json!(true)),
            ("/hosts", json!({ "": "10.90.0.3" })),
            ("/hosts", json!({ "api.internal": "10.90.0.300" })),
            ("/hosts", json!({ "api.internal": "fe80::1" })),
            ("/hosts", json!({ "api internal": "10.90.0.3" })),
            ("/hosts", json!({ "api.internal\n10.0.0.1 evil": "10.90.0.3" })),
            ("/hosts", json!({ "Localhost": "10.90.0.3" })),
            ("/hosts", json!({ "-a.internal": "10.90.0.3" })),
            ("/stack", json!({ "names": ["db"] })),
            ("/stack", json!({ "id": "a b" })),
            ("/stack", json!({ "id": "one", "names": ["db", "_db"] })),
            ("/stack", json!({ "id": "one", "names": ["db\n10.0.0.1 evil"] })),
            ("/stack", json!({ "id": "one", "names": ["localhost"] })),
            ("/stack", json!({ "id": "one", "names": ["x".repeat(254)] })),
            ("/stack", json!({ "id": "one", "names": vec!["db"; 33] })),
            ("/stack", json!({ "id": "one", "aliases": [] })),
            ("/stack", json!({ "id": "one", "joins": "yes" })),
            ("/schedule", json!("0 18 * * *")),
            ("/schedule", json!({ "cron": "61 * * * *" })),
            ("/schedule", json!({ "cron": "0 18 * * *", "timeout_s": 3601 })),
            ("/schedule", json!({ "cron": "0 18 * * *", "timeout_s": 0 })),
            ("/schedule", json!({ "cron": "0 18 * * *", "timezone": "Asia/Jakarta" })),
            ("/health/port", json!(null)),
            ("/health/command", json!(["true"])),
            ("/health", json!({ "command": [] })),
            ("/health", json!({ "command": "true" })),
            ("/health", json!({ "command": ["true"], "port": 8080 })),
            ("/health", json!({ "command": ["true"], "http_path": "/" })),
            ("/health", json!({ "command": ["tr\u{0000}ue"] })),
            ("/health", json!({ "command": ["true"], "timeout_s": 3601 })),
            ("/health", json!({ "http_path": "/" })),
            ("/health/start_timeout_s", json!(0)),
            ("/health/start_timeout_s", json!(3601)),
            ("/health/grace", json!(1)),
            // App fields need their own network namespace and no identity.
            ("/network", json!("host")),
            ("/identity", json!("http-router")),
            ("/log_driver", json!("syslog")),
        ];
        for (pointer, value) in cases {
            let v = with(pointer, value.clone());
            assert!(parse_container_spec(&v).is_err(), "{pointer} = {value} should be rejected");
        }
        let many: serde_json::Map<String, serde_json::Value> =
            (0..65).map(|i| (format!("h{i}.internal"), json!("10.90.0.3"))).collect();
        assert!(parse_container_spec(&with("/hosts", json!(many))).is_err());
    }

    #[test]
    fn secrets_never_reach_debug_output_or_error_messages() {
        let spec = parse(&sample());
        let text = format!("{spec:?} {:?}", spec.app);
        for secret in [SECRET_VALUE, TOKEN, "sk_live_51Hxxxxxxxxxxxxxxxx", "s3cr3t"] {
            assert!(!text.contains(secret), "secret in Debug output");
        }
        assert!(text.contains("DATABASE_URL"), "names are not secret");
        assert!(text.contains("<redacted>"));

        // A rejected spec is reported with a message: it must not quote values.
        let hostile = "hunter2-\u{0000}-very-secret";
        let cases = [
            with("/secret_env", json!({ "DATABASE_URL": hostile })),
            with("/secret_env", json!({ "A": { "nested": hostile } })),
            with("/secret_env", json!({ "BAD-KEY": hostile })),
            with("/secret_env", json!([hostile])),
            with("/secret_env", json!(hostile)),
            with("/image_pull", json!({ "registry": "registry.example.com", "token": "hunter2 very secret" })),
            with("/image_pull", json!({ "registry": "registry.example.com", "token": ["hunter2-very-secret"] })),
            with("/image_pull", json!("hunter2-very-secret")),
            with(
                "/image_pull",
                json!({ "registry": "registry.example.com", "token": TOKEN, "hunter2-very-secret": 1 }),
            ),
            // Valid secrets next to another invalid field.
            with("/restart", json!("sometimes")),
            with("/unknown_field", json!(1)),
        ];
        for v in cases {
            let message = match parse_container_spec(&v) {
                Err(e) => e.to_string(),
                Ok(_) => panic!("should be rejected: {v}"),
            };
            for secret in ["hunter2", "very-secret", "very secret", SECRET_VALUE, TOKEN, "s3cr3t", "sk_live"] {
                assert!(!message.contains(secret), "secret in error message: {message}");
            }
        }
    }

    #[test]
    fn run_hash_tracks_what_needs_a_new_container() {
        let base = parse(&sample());
        let hash = run_hash(&base);
        assert!(hash.starts_with("a1:"));
        assert!(!hash.contains("s3cr3t"));
        // Converge in place: no new container.
        for (pointer, value) in [
            ("/hosts", json!({ "api.internal": "10.90.0.9" })),
            ("/isolation/ingress_from", json!(["10.90.0.4/32"])),
            ("/isolation/egress_routers", json!(["10.90.0.4"])),
            ("/sleep_after_s", json!(null)),
            ("/resources/memory_max_bytes", json!(1_073_741_824u64)),
            ("/health", json!({ "port": 8080 })),
            ("/stop_grace_s", json!(30)),
            ("/image_pull/token", json!("another-token")),
            ("/service/deployment_id", json!("0193aaaa-bbbb-7ccc-8ddd-000000000009")),
        ] {
            let changed = parse(&with(pointer, value));
            assert_eq!(run_hash(&changed), hash, "{pointer} converges in place");
            assert!(run_hash_matches(&hash, &changed));
        }
        // Come with a new generation: a new container.
        for (pointer, value) in [
            ("/image", json!(format!("registry.example.com/p4k9x2m7qa/api@sha256:{}", "b".repeat(64)))),
            ("/env/PORT", json!("9090")),
            ("/secret_env/STRIPE_KEY", json!("sk_live_another")),
            ("/secret_env", json!({ "DATABASE_URL": SECRET_VALUE })),
            ("/resources/memory_bytes", json!(536_870_912u64)),
            ("/resources/cpu_millis", json!(500)),
            ("/ports", json!([{ "name": "http", "container_port": 8081, "protocol": "tcp" }])),
            ("/sandbox", json!("runc")),
            ("/args", json!(["serve"])),
            ("/command", json!(["/bin/app"])),
        ] {
            let changed = parse(&with(pointer, value));
            assert_ne!(run_hash(&changed), hash, "{pointer} needs a new container");
            assert!(!run_hash_matches(&hash, &changed));
        }
        // A label of another agent version is never a reason to restart.
        assert!(run_hash_matches("0123456789abcdef0123456789abcdef", &base));
        assert!(run_hash_matches("", &base));
    }

    #[test]
    fn new_operations() {
        use crate::validate::OperationKind;
        let id = "0193aaaa-bbbb-7ccc-8ddd-000000000001";
        assert_eq!(
            parse_operation_kind("instance.run", &json!({ "instance_id": id })),
            OperationKind::InstanceRun { instance_id: id.to_owned() }
        );
        assert!(matches!(
            parse_operation_kind("instance.run", &json!({ "instance_id": "nope" })),
            OperationKind::Invalid(_)
        ));
        let (a, b) = (format!("sha256:{}", "a".repeat(64)), format!("sha256:{}", "b".repeat(64)));
        assert_eq!(
            parse_operation_kind("image.prune", &json!({ "keep": [b, a, b] })),
            OperationKind::ImagePrune { keep: vec![a.clone(), b.clone()] }
        );
        assert_eq!(
            parse_operation_kind("image.prune", &json!({ "keep": [] })),
            OperationKind::ImagePrune { keep: vec![] }
        );
        for bad in [
            json!({}),
            json!({ "keep": "all" }),
            json!({ "keep": ["latest"] }),
            json!({ "keep": ["sha256:abc"] }),
            json!({ "keep": [format!("sha512:{}", "a".repeat(64))] }),
            json!({ "keep": [a], "force": true }),
        ] {
            assert!(matches!(parse_operation_kind("image.prune", &bad), OperationKind::Invalid(_)), "{bad}");
        }
    }
}
