//! Validation of everything the control plane sends.
//!
//! The control plane is treated as untrusted input: a compromised or buggy
//! control plane must not be able to make the agent run something other than
//! a container from a well-formed image reference, with bounded resources,
//! inside the overlay ranges. Every string that reaches a file, a netlink
//! message, an OCI spec or a child process is checked here first. Nothing
//! is ever passed to a shell.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use serde::Deserialize;
use time::OffsetDateTime;

use crate::app::container::{RawContainer, RawStack, RawTmpfs, RawVolume};
use crate::app::spec::{AppSpec, RawAppFields, RawIsolation, RawSchedule, RawService, parse_app_fields};
use crate::exec::order::{self, Order};
use crate::identity;
use crate::postgres::spec::{Extension, PostgresSpec, parse_postgres_spec, valid_app_name};
use crate::protocol::types::RawDesiredState;
use crate::sandbox::spec::{SandboxSpec, parse_sandbox_spec};

pub const MAX_INSTANCES: usize = 1000;
pub const MAX_OPERATIONS: usize = 1000;
pub const MAX_PEERS: usize = 4096;
const MAX_ARGS: usize = 256;
/// Compose files have whole scripts in one.
const MAX_ARG_BYTES: usize = 64 * 1024;
const MAX_ENV: usize = 512;
const MAX_ENV_VALUE_BYTES: usize = 32 * 1024;
const MAX_ENV_TOTAL_BYTES: usize = 256 * 1024;
const MAX_PORTS: usize = 64;
pub const MIN_MEMORY_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_MEMORY_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
pub const MIN_CPU_MILLIS: u32 = 10;
pub const MAX_CPU_MILLIS: u32 = 256_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError(pub String);

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ValidationError {}

fn invalid(msg: impl Into<String>) -> ValidationError {
    ValidationError(msg.into())
}

// ---------------------------------------------------------------------------
// Identifiers

/// Canonical (lower-case) UUID text: `8-4-4-4-12` hex digits.
pub fn parse_uuid(text: &str) -> Result<String, ValidationError> {
    let bytes = text.as_bytes();
    let ok = bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    if ok { Ok(text.to_ascii_lowercase()) } else { Err(invalid(format!("{:?} is not a UUID", truncate(text, 64)))) }
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

// ---------------------------------------------------------------------------
// IPv4 networks

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    /// A network; host bits must be zero.
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, ValidationError> {
        if prefix > 32 {
            return Err(invalid(format!("prefix /{prefix} is out of range")));
        }
        let net = Self { addr, prefix };
        if net.network() != addr {
            return Err(invalid(format!("{addr}/{prefix} has host bits set")));
        }
        Ok(net)
    }

    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    fn mask(prefix: u8) -> u32 {
        if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) }
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & Self::mask(self.prefix))
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !Self::mask(self.prefix))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask(self.prefix) == u32::from(self.network())
    }

    pub fn contains_net(&self, other: &Ipv4Net) -> bool {
        other.prefix >= self.prefix && self.contains(other.addr)
    }

    pub fn overlaps(&self, other: &Ipv4Net) -> bool {
        self.contains_net(other) || other.contains_net(self)
    }

    /// The n-th address of the network (0 = network address).
    pub fn nth(&self, n: u32) -> Option<Ipv4Addr> {
        let size = if self.prefix == 0 { u64::from(u32::MAX) + 1 } else { 1u64 << (32 - u32::from(self.prefix)) };
        if u64::from(n) >= size {
            return None;
        }
        Some(Ipv4Addr::from(u32::from(self.network()).wrapping_add(n)))
    }

    pub fn size(&self) -> u64 {
        1u64 << (32 - u32::from(self.prefix))
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Ipv4Net {
    type Err = ValidationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) =
            s.split_once('/').ok_or_else(|| invalid(format!("{:?} is not a CIDR", truncate(s, 64))))?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| invalid(format!("{:?} is not an IPv4 CIDR", truncate(s, 64))))?;
        if prefix.is_empty() || prefix.len() > 2 || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid(format!("{:?} has an invalid prefix", truncate(s, 64))));
        }
        let prefix: u8 = prefix.parse().map_err(|_| invalid(format!("{:?} has an invalid prefix", truncate(s, 64))))?;
        Self::new(addr, prefix)
    }
}

/// Private ranges the overlay may live in (RFC 1918 + RFC 6598 CGNAT).
pub fn is_private_range(net: &Ipv4Net) -> bool {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
        .iter()
        .filter_map(|r| r.parse::<Ipv4Net>().ok())
        .any(|range| range.contains_net(net))
}

// ---------------------------------------------------------------------------
// Image references (distribution/reference grammar)

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ImageRef {
    /// Fully qualified, normalised: `docker.io/library/alpine:3.20`,
    /// `registry:5000/team/app@sha256:…`.
    canonical: String,
}

impl ImageRef {
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// The registry part: `host[:port]`.
    pub fn registry(&self) -> &str {
        self.canonical.split('/').next().unwrap_or_default()
    }

    /// The `sha256:…` digest the reference is pinned to, if any.
    pub fn digest(&self) -> Option<&str> {
        self.canonical.split_once('@').map(|(_, d)| d)
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

fn is_alnum_lower(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// `path-component := [a-z0-9]+ (separator [a-z0-9]+)*`,
/// `separator := [_.] | __ | [-]+`.
fn valid_path_component(c: &str) -> bool {
    let b = c.as_bytes();
    if b.is_empty() || !is_alnum_lower(b[0]) || !is_alnum_lower(b[b.len() - 1]) {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if is_alnum_lower(b[i]) {
            i += 1;
            continue;
        }
        // separator
        let start = i;
        if b[i] == b'-' {
            while i < b.len() && b[i] == b'-' {
                i += 1;
            }
        } else if b[i] == b'_' && i + 1 < b.len() && b[i + 1] == b'_' {
            i += 2;
        } else if b[i] == b'.' || b[i] == b'_' {
            i += 1;
        } else {
            return false;
        }
        if i == start || i >= b.len() || !is_alnum_lower(b[i]) {
            return false;
        }
    }
    true
}

pub fn valid_domain(d: &str) -> bool {
    let (host, port) = match d.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || !p.is_empty() => (h, Some(p)),
        _ => (d, None),
    };
    if let Some(port) = port
        && (port.is_empty()
            || port.len() > 5
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return false;
    }
    if host.starts_with('[') {
        return host.ends_with(']') && host[1..host.len() - 1].parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b[0].is_ascii_alphanumeric()
                && b[b.len() - 1].is_ascii_alphanumeric()
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        })
}

fn valid_tag(t: &str) -> bool {
    let b = t.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphanumeric() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

fn valid_digest(d: &str) -> bool {
    match d.split_once(':') {
        Some(("sha256", hex)) => {
            hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        Some(("sha512", hex)) => {
            hex.len() == 128 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        _ => false,
    }
}

impl FromStr for ImageRef {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || invalid(format!("invalid image reference {:?}", truncate(s, 300)));
        if s.is_empty()
            || s.len() > 512
            || !s.is_ascii()
            || s.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(bad());
        }
        let (rest, digest) = match s.split_once('@') {
            Some((r, d)) => {
                if !valid_digest(d) {
                    return Err(bad());
                }
                (r, Some(d))
            }
            None => (s, None),
        };
        // A tag is the part after the last ':' if it contains no '/'.
        let (name, tag) = match rest.rfind(':') {
            Some(i) if !rest[i + 1..].contains('/') => (&rest[..i], Some(&rest[i + 1..])),
            _ => (rest, None),
        };
        if let Some(tag) = tag
            && !valid_tag(tag)
        {
            return Err(bad());
        }
        let mut parts: Vec<&str> = name.split('/').collect();
        let first = parts.first().copied().ok_or_else(bad)?;
        let has_domain = parts.len() > 1
            && (first.contains('.') || first.contains(':') || first == "localhost" || first.starts_with('['));
        let domain = if has_domain {
            if !valid_domain(first) {
                return Err(bad());
            }
            parts.remove(0);
            first.to_owned()
        } else {
            "docker.io".to_owned()
        };
        if parts.is_empty() || !parts.iter().all(|c| valid_path_component(c)) {
            return Err(bad());
        }
        if domain == "docker.io" && parts.len() == 1 {
            parts.insert(0, "library");
        }
        let path = parts.join("/");
        if domain.len() + 1 + path.len() > 255 {
            return Err(bad());
        }
        let mut canonical = format!("{domain}/{path}");
        match (tag, digest) {
            (Some(tag), Some(d)) => canonical.push_str(&format!(":{tag}@{d}")),
            (Some(tag), None) => canonical.push_str(&format!(":{tag}")),
            (None, Some(d)) => canonical.push_str(&format!("@{d}")),
            (None, None) => canonical.push_str(":latest"),
        }
        Ok(Self { canonical })
    }
}

// ---------------------------------------------------------------------------
// Container spec

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sandbox {
    Runc,
    Gvisor,
}

impl Sandbox {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Runc => "runc",
            Self::Gvisor => "gvisor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Port {
    pub name: Option<String>,
    pub container_port: u16,
    pub protocol: Protocol,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HealthCheck {
    /// Run in the container, in place of a request to `port`: it is well when this ends with 0
    /// (app instances).
    pub command: Option<Vec<String>>,
    /// `None`: the check is a TCP accept on `port`.
    pub http_path: Option<String>,
    /// `http_path` is asked only until the instance is ready, and says so with every answer but 502 and 504.
    pub until_ready: bool,
    /// There is one unless there is a `command`.
    pub port: Option<u16>,
    pub interval_s: u32,
    pub timeout_s: u32,
    pub failure_threshold: u32,
    /// How long a new task may take to pass its first check (app instances).
    pub start_timeout_s: u32,
}

pub const DEFAULT_START_TIMEOUT_S: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Resources {
    /// What the scheduler counts, and the share when the CPUs are busy (`cpu.weight`).
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    /// `resources.cpu_max_millis` as sent: absent = capped at `cpu_millis`, `0` = no cap
    /// (fleet-protocol.md "CPU is a share; it is a cap only where a size was sold").
    pub cpu_max_millis: Option<u32>,
    /// `resources.memory_max_bytes`: the container's limit. `memory_bytes` is then what a
    /// database is guaranteed (`memory.low`; fleet-protocol.md "A self-hosted database's memory
    /// is a guarantee"), and for an app only what the scheduler counts. Absent: the limit is
    /// `memory_bytes`.
    pub memory_max_bytes: Option<u64>,
}

impl Resources {
    /// The container's memory limit.
    pub fn memory_limit(&self) -> u64 {
        self.memory_max_bytes.unwrap_or(self.memory_bytes)
    }

    /// The CFS cap in millicores, `None` when there is none.
    pub fn cap_millis(&self) -> Option<u32> {
        match self.cpu_max_millis {
            None => Some(self.cpu_millis),
            Some(0) => None,
            Some(max) => Some(max),
        }
    }
}

/// `resources.cpu_max_millis`: absent, `0` (no cap) or within the CPU range.
pub fn cpu_max_millis(raw: Option<u64>) -> Result<Option<u32>, String> {
    match raw {
        None => Ok(None),
        Some(0) => Ok(Some(0)),
        Some(max) => {
            u32::try_from(max).ok().filter(|c| (MIN_CPU_MILLIS..=MAX_CPU_MILLIS).contains(c)).map(Some).ok_or_else(
                || format!("resources.cpu_max_millis must be 0 or between {MIN_CPU_MILLIS} and {MAX_CPU_MILLIS}"),
            )
        }
    }
}

/// Service identity of a system workload (contract: "Service identity and
/// host network").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceIdentity {
    DbRouter,
    HttpRouter,
    /// The Data API service (`oxa-data`, contract "Data API service"): it takes traffic from
    /// strangers, so it runs locked down, behind `egress_to`, and gets nothing of a router's but the
    /// room for the kernel's socket buffers beside its limit.
    Data,
}

impl ServiceIdentity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DbRouter => "db-router",
            Self::HttpRouter => "http-router",
            Self::Data => "data",
        }
    }

    /// The two routers: their CPU weight and their guaranteed memory.
    pub fn is_router(self) -> bool {
        matches!(self, Self::DbRouter | Self::HttpRouter)
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "db-router" => Some(Self::DbRouter),
            "http-router" => Some(Self::HttpRouter),
            "data" => Some(Self::Data),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NetworkMode {
    /// An address on the node's instance bridge.
    #[default]
    Bridge,
    /// The node's network namespace; no instance address.
    Host,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HostInterface {
    /// The WireGuard interface (`oxarium0`).
    Overlay,
    /// The interface that carries the advertise address.
    Advertise,
    /// `lo`.
    Loopback,
}

/// A port a host-network workload may receive connections on.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostPort {
    pub port: u16,
    pub interface: HostInterface,
    /// Empty: any source on that interface.
    pub allow_from: Vec<Ipv4Net>,
}

const MAX_HOST_PORTS: usize = 8;
const MAX_ALLOW_FROM: usize = 16;
const MAX_EGRESS_TO: usize = 16;

/// A destination an instance with `egress_to` may open TCP connections to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EgressTarget {
    pub address: Ipv4Addr,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerSpec {
    pub image: ImageRef,
    pub command: Option<Vec<String>>,
    pub args: Option<Vec<String>>,
    pub env: BTreeMap<String, String>,
    pub resources: Resources,
    pub ports: Vec<Port>,
    pub sandbox: Sandbox,
    pub health: Option<HealthCheck>,
    pub identity: Option<ServiceIdentity>,
    pub network: NetworkMode,
    pub host_ports: Vec<HostPort>,
    /// `Some`: the instance opens no connection but to these (no internet, no DNS, no other
    /// instance, nothing of the node's); `None`: the default policy.
    pub egress_to: Option<Vec<EgressTarget>>,
    /// The iteration-4 fields; `Some` makes this an app instance
    /// (supervised by [`crate::app`]).
    pub app: Option<AppSpec>,
}

impl ContainerSpec {
    pub fn is_app(&self) -> bool {
        self.app.is_some()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawContainerSpec {
    image: String,
    #[serde(default)]
    command: Option<Vec<String>>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    resources: RawResources,
    #[serde(default)]
    ports: Option<Vec<RawPort>>,
    #[serde(default)]
    sandbox: Option<Sandbox>,
    #[serde(default)]
    health: Option<RawHealth>,
    #[serde(default)]
    identity: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    host_ports: Option<Vec<RawHostPort>>,
    #[serde(default)]
    egress_to: Option<Vec<RawEgressTarget>>,
    // Iteration 4 (app instances). The two secret-bearing fields stay
    // untyped here: a typed parse error could quote their values.
    #[serde(default)]
    image_pull: Option<serde_json::Value>,
    #[serde(default)]
    secret_env: Option<serde_json::Value>,
    #[serde(default)]
    restart: Option<String>,
    #[serde(default)]
    stop_grace_s: Option<u64>,
    #[serde(default)]
    sleep_after_s: Option<u64>,
    #[serde(default)]
    service: Option<RawService>,
    #[serde(default)]
    isolation: Option<RawIsolation>,
    #[serde(default)]
    hosts: Option<BTreeMap<String, String>>,
    #[serde(default)]
    schedule: Option<RawSchedule>,
    // Containers of apps (crate::app::container).
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    group_add: Option<Vec<String>>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    stop_signal: Option<String>,
    #[serde(default)]
    shm_bytes: Option<u64>,
    #[serde(default)]
    tmpfs: Option<Vec<RawTmpfs>>,
    #[serde(default)]
    volumes: Option<Vec<RawVolume>>,
    #[serde(default)]
    stack: Option<RawStack>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEgressTarget {
    address: String,
    port: u64,
}

/// `egress_to`: unicast addresses another machine can have (no loopback, no link-local such as
/// a metadata service, no multicast, broadcast or unspecified address), no duplicates.
fn parse_egress_to(raw: Vec<RawEgressTarget>) -> Result<Vec<EgressTarget>, ValidationError> {
    if raw.len() > MAX_EGRESS_TO {
        return Err(invalid(format!("egress_to has more than {MAX_EGRESS_TO} entries")));
    }
    let mut out: Vec<EgressTarget> = Vec::with_capacity(raw.len());
    for (i, e) in raw.into_iter().enumerate() {
        let address: Ipv4Addr =
            e.address.parse().map_err(|_| invalid(format!("egress_to[{i}].address must be an IPv4 address")))?;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_link_local()
            || address.is_multicast()
            || address.is_broadcast()
        {
            return Err(invalid(format!("egress_to[{i}].address must be a unicast address of another machine")));
        }
        let port = port_number(&format!("egress_to[{i}].port"), e.port)?;
        let target = EgressTarget { address, port };
        if out.contains(&target) {
            return Err(invalid(format!("egress_to[{i}] duplicates another entry")));
        }
        out.push(target);
    }
    out.sort();
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHostPort {
    port: u64,
    interface: String,
    #[serde(default)]
    allow_from: Option<Vec<String>>,
}

fn parse_host_ports(raw: Vec<RawHostPort>) -> Result<Vec<HostPort>, ValidationError> {
    if raw.len() > MAX_HOST_PORTS {
        return Err(invalid(format!("host_ports has more than {MAX_HOST_PORTS} entries")));
    }
    let mut out: Vec<HostPort> = Vec::with_capacity(raw.len());
    for (i, p) in raw.into_iter().enumerate() {
        let port = port_number(&format!("host_ports[{i}].port"), p.port)?;
        let interface = match p.interface.as_str() {
            "overlay" => HostInterface::Overlay,
            "advertise" => HostInterface::Advertise,
            "loopback" => HostInterface::Loopback,
            _ => return Err(invalid(format!("host_ports[{i}].interface must be overlay, advertise or loopback"))),
        };
        let raw_allow = p.allow_from.unwrap_or_default();
        if raw_allow.len() > MAX_ALLOW_FROM {
            return Err(invalid(format!("host_ports[{i}].allow_from has more than {MAX_ALLOW_FROM} entries")));
        }
        let mut allow_from = Vec::with_capacity(raw_allow.len());
        for c in &raw_allow {
            let net: Ipv4Net = c.parse().map_err(|e| invalid(format!("host_ports[{i}].allow_from: {e}")))?;
            if !allow_from.contains(&net) {
                allow_from.push(net);
            }
        }
        allow_from.sort();
        if out.iter().any(|o| o.port == port && o.interface == interface) {
            return Err(invalid(format!("host_ports[{i}] duplicates another entry")));
        }
        out.push(HostPort { port, interface, allow_from });
    }
    out.sort();
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResources {
    cpu_millis: u64,
    memory_bytes: u64,
    #[serde(default)]
    cpu_max_millis: Option<u64>,
    #[serde(default)]
    memory_max_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPort {
    #[serde(default)]
    name: Option<String>,
    container_port: u64,
    #[serde(default)]
    protocol: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHealth {
    #[serde(default)]
    command: Option<Vec<String>>,
    #[serde(default)]
    http_path: Option<String>,
    #[serde(default)]
    until_ready: bool,
    #[serde(default)]
    port: Option<u64>,
    #[serde(default)]
    interval_s: Option<u64>,
    #[serde(default)]
    timeout_s: Option<u64>,
    #[serde(default)]
    failure_threshold: Option<u64>,
    #[serde(default)]
    start_timeout_s: Option<u64>,
}

fn validate_argv(field: &str, list: Option<Vec<String>>) -> Result<Option<Vec<String>>, ValidationError> {
    let Some(list) = list else { return Ok(None) };
    if list.len() > MAX_ARGS {
        return Err(invalid(format!("{field} has more than {MAX_ARGS} entries")));
    }
    for (i, arg) in list.iter().enumerate() {
        if arg.len() > MAX_ARG_BYTES {
            return Err(invalid(format!("{field}[{i}] is longer than {MAX_ARG_BYTES} bytes")));
        }
        if arg.contains('\0') {
            return Err(invalid(format!("{field}[{i}] contains a NUL byte")));
        }
    }
    Ok(Some(list))
}

/// Checks the name of a variable. In a container of a compose file it may be any that Docker takes
/// from one: programs are set by names such as `discovery.type`.
pub fn check_env_key(field: &str, key: &str, of_compose: bool) -> Result<(), ValidationError> {
    let other = |c: char| c == '=' || c.is_whitespace() || c.is_control();
    let (valid, rule) = if of_compose {
        ((1..=256).contains(&key.len()) && !key.contains(other), "be 1 to 256 bytes without =, blanks and controls")
    } else {
        (valid_env_key(key), "match ^[A-Za-z_][A-Za-z0-9_]{0,255}$")
    };
    if valid { Ok(()) } else { Err(invalid(format!("{field} key {:?} must {rule}", truncate(key, 64)))) }
}

/// Checks the plain variables of a container.
pub fn check_env(env: &BTreeMap<String, String>, of_compose: bool) -> Result<(), ValidationError> {
    if env.len() > MAX_ENV {
        return Err(invalid(format!("env has more than {MAX_ENV} entries")));
    }
    let mut total = 0usize;
    for (key, value) in env {
        check_env_key("env", key, of_compose)?;
        if value.len() > MAX_ENV_VALUE_BYTES || value.contains('\0') {
            return Err(invalid(format!("env {key}: value too long or contains NUL")));
        }
        total += key.len() + value.len() + 2;
    }
    if total > MAX_ENV_TOTAL_BYTES {
        return Err(invalid("env is larger than 256 KiB in total"));
    }
    Ok(())
}

/// `^[A-Za-z_][A-Za-z0-9_]{0,255}$`
pub fn valid_env_key(key: &str) -> bool {
    let b = key.as_bytes();
    !b.is_empty()
        && b.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// IANA service name style: `^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$`.
fn valid_port_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 15
        && is_alnum_lower(b[0])
        && is_alnum_lower(b[b.len() - 1])
        && b.iter().all(|c| is_alnum_lower(*c) || *c == b'-')
}

fn port_number(field: &str, value: u64) -> Result<u16, ValidationError> {
    match u16::try_from(value) {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(invalid(format!("{field} must be between 1 and 65535"))),
    }
}

/// HTTP path for health checks: absolute, visible ASCII only (no spaces,
/// no CR/LF, so it cannot inject headers).
fn valid_http_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 1024 && path.bytes().all(|b| b.is_ascii_graphic())
}

/// Secret-bearing members of a container spec: a parser error must never
/// quote them, so they are taken out before the typed parse.
const SECRET_MEMBERS: [&str; 4] = ["image_pull", "secret_env", "files", "folders"];

pub fn parse_container_spec(value: &serde_json::Value) -> Result<ContainerSpec, ValidationError> {
    let mut plain = value.clone();
    let mut secret_members = [None, None, None, None];
    if let Some(object) = plain.as_object_mut() {
        for (slot, name) in secret_members.iter_mut().zip(SECRET_MEMBERS) {
            *slot = object.remove(name).filter(|v| !v.is_null());
        }
    }
    let [image_pull, secret_env, files, folders] = secret_members;
    let mut raw: RawContainerSpec = serde_json::from_value(plain).map_err(|e| invalid(format!("spec: {e}")))?;
    raw.image_pull = image_pull;
    raw.secret_env = secret_env;
    let image: ImageRef = raw.image.parse()?;
    let command = validate_argv("command", raw.command)?;
    let args = validate_argv("args", raw.args)?;

    let env = raw.env.unwrap_or_default();
    check_env(&env, raw.stack.as_ref().is_some_and(RawStack::of_compose))?;

    let cpu_millis = u32::try_from(raw.resources.cpu_millis)
        .ok()
        .filter(|c| (MIN_CPU_MILLIS..=MAX_CPU_MILLIS).contains(c))
        .ok_or_else(|| {
            invalid(format!("resources.cpu_millis must be between {MIN_CPU_MILLIS} and {MAX_CPU_MILLIS}"))
        })?;
    let cpu_max_millis = cpu_max_millis(raw.resources.cpu_max_millis).map_err(invalid)?;
    let memory_bytes = raw.resources.memory_bytes;
    if !(MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(&memory_bytes) {
        return Err(invalid("resources.memory_bytes must be between 8 MiB and 1 TiB"));
    }
    let memory_max_bytes = raw.resources.memory_max_bytes;
    if memory_max_bytes.is_some_and(|max| !(memory_bytes..=MAX_MEMORY_BYTES).contains(&max)) {
        return Err(invalid("resources.memory_max_bytes must be between resources.memory_bytes and 1 TiB"));
    }

    let raw_ports = raw.ports.unwrap_or_default();
    if raw_ports.len() > MAX_PORTS {
        return Err(invalid(format!("more than {MAX_PORTS} ports")));
    }
    let mut ports = Vec::with_capacity(raw_ports.len());
    let mut seen = HashSet::new();
    for (i, p) in raw_ports.into_iter().enumerate() {
        if let Some(name) = &p.name
            && !valid_port_name(name)
        {
            return Err(invalid(format!("ports[{i}].name must match ^[a-z0-9]([a-z0-9-]{{0,13}}[a-z0-9])?$")));
        }
        let container_port = port_number(&format!("ports[{i}].container_port"), p.container_port)?;
        let protocol = match p.protocol.as_deref() {
            None | Some("tcp") => Protocol::Tcp,
            Some("udp") => Protocol::Udp,
            Some(_) => return Err(invalid(format!("ports[{i}].protocol must be tcp or udp"))),
        };
        if !seen.insert((container_port, protocol)) {
            return Err(invalid(format!("ports[{i}] duplicates another port")));
        }
        ports.push(Port { name: p.name, container_port, protocol });
    }

    let health_is_app = raw.health.as_ref().is_some_and(|h| h.start_timeout_s.is_some() || h.command.is_some());
    let health = match raw.health {
        None => None,
        Some(h) => {
            if h.http_path.as_deref().is_some_and(|p| !valid_http_path(p)) {
                return Err(invalid("health.http_path must start with '/' and contain only visible ASCII"));
            }
            if h.until_ready && h.http_path.is_none() {
                return Err(invalid("health.until_ready needs a health.http_path"));
            }
            let start_timeout_s = h.start_timeout_s.unwrap_or(u64::from(DEFAULT_START_TIMEOUT_S));
            if !(1..=3600).contains(&start_timeout_s) {
                return Err(invalid("health.start_timeout_s must be between 1 and 3600"));
            }
            let command = validate_argv("health.command", h.command)?;
            let alone = h.port.is_none() && h.http_path.is_none();
            if command.as_ref().is_some_and(|command| command.is_empty() || !alone) {
                return Err(invalid("health.command must not be empty, and has no port and no http_path beside it"));
            }
            let port = match h.port {
                Some(port) => Some(port_number("health.port", port)?),
                None if command.is_some() => None,
                None => return Err(invalid("health needs a port or a command")),
            };
            let interval_s = h.interval_s.unwrap_or(10);
            let timeout_s = h.timeout_s.unwrap_or(2);
            let failure_threshold = h.failure_threshold.unwrap_or(3);
            if !(1..=3600).contains(&interval_s) {
                return Err(invalid("health.interval_s must be between 1 and 3600"));
            }
            if command.is_some() {
                if !(1..=3600).contains(&timeout_s) {
                    return Err(invalid("health.timeout_s of a command must be between 1 and 3600"));
                }
            } else if !(1..=60).contains(&timeout_s) || timeout_s > interval_s {
                return Err(invalid("health.timeout_s must be between 1 and 60 and not exceed interval_s"));
            }
            if !(1..=100).contains(&failure_threshold) {
                return Err(invalid("health.failure_threshold must be between 1 and 100"));
            }
            Some(HealthCheck {
                command,
                http_path: h.http_path,
                until_ready: h.until_ready,
                port,
                interval_s: interval_s as u32,
                timeout_s: timeout_s as u32,
                failure_threshold: failure_threshold as u32,
                start_timeout_s: start_timeout_s as u32,
            })
        }
    };

    let identity = match raw.identity.as_deref() {
        None => None,
        Some(name) => Some(
            ServiceIdentity::parse(name)
                .ok_or_else(|| invalid("identity must be null, \"db-router\", \"http-router\" or \"data\""))?,
        ),
    };
    let network = match raw.network.as_deref() {
        None | Some("bridge") => NetworkMode::Bridge,
        Some("host") => NetworkMode::Host,
        Some(_) => return Err(invalid("network must be bridge or host")),
    };
    let host_ports = parse_host_ports(raw.host_ports.unwrap_or_default())?;
    if network == NetworkMode::Bridge && !host_ports.is_empty() {
        return Err(invalid("host_ports needs network: host"));
    }
    let egress_to = raw.egress_to.map(parse_egress_to).transpose()?;
    // The agent filters an instance by its address: on the host network it has none.
    if network == NetworkMode::Host && egress_to.is_some() {
        return Err(invalid("egress_to needs network: bridge"));
    }
    // A Data API instance never runs without its egress list (contract "Data API service").
    if identity == Some(ServiceIdentity::Data) && egress_to.is_none() {
        return Err(invalid("identity \"data\" needs network: bridge and egress_to"));
    }
    let sandbox = raw.sandbox.unwrap_or(Sandbox::Runc);
    if network == NetworkMode::Host && sandbox == Sandbox::Gvisor {
        return Err(invalid("network: host is not supported with the gvisor sandbox"));
    }

    let app_fields = RawAppFields {
        image_pull: raw.image_pull,
        secret_env: raw.secret_env,
        restart: raw.restart,
        stop_grace_s: raw.stop_grace_s,
        sleep_after_s: raw.sleep_after_s,
        service: raw.service,
        isolation: raw.isolation,
        hosts: raw.hosts,
        schedule: raw.schedule,
        container: RawContainer {
            hostname: raw.hostname,
            user: raw.user,
            group_add: raw.group_add,
            working_dir: raw.working_dir,
            stop_signal: raw.stop_signal,
            shm_bytes: raw.shm_bytes,
            tmpfs: raw.tmpfs,
            volumes: raw.volumes,
            files,
            folders,
            stack: raw.stack,
        },
    };
    let app = if app_fields.any() || health_is_app {
        if network == NetworkMode::Host || identity.is_some() || egress_to.is_some() {
            return Err(invalid(
                "the fields of an app instance (image_pull, secret_env, restart, stop_grace_s, sleep_after_s, \
                 service, isolation, hosts, schedule, health.start_timeout_s and those of an app's container) need \
                 network: bridge, no identity and no egress_to",
            ));
        }
        let app = parse_app_fields(app_fields, &env, image.registry())?;
        if env.len() + app.secret_env.len() > MAX_ENV {
            return Err(invalid(format!("env and secret_env have more than {MAX_ENV} entries together")));
        }
        Some(app)
    } else {
        None
    };

    Ok(ContainerSpec {
        image,
        command,
        args,
        env,
        resources: Resources { cpu_millis, memory_bytes, cpu_max_millis, memory_max_bytes },
        ports,
        sandbox,
        health,
        identity,
        network,
        host_ports,
        egress_to,
        app,
    })
}

// ---------------------------------------------------------------------------
// Desired state

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunState {
    Running,
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredInstance {
    pub id: String,
    pub workload_id: Option<String>,
    pub generation: u64,
    pub desired: RunState,
    pub spec: ContainerSpec,
}

/// A `postgres` instance (managed by its own supervisor, see
/// [`crate::postgres`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredPostgres {
    pub id: String,
    pub generation: u64,
    pub desired: RunState,
    pub spec: Arc<PostgresSpec>,
}

/// A `sandbox` instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredSandbox {
    pub id: String,
    pub generation: u64,
    pub desired: RunState,
    pub spec: Arc<SandboxSpec>,
}

/// An instance the agent will not run; reported as `failed` with `message`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedInstance {
    pub id: String,
    pub generation: u64,
    pub message: String,
    /// Its entry asks for `desired_state: stopped`: followed whatever the rest says.
    pub stopped: bool,
    /// It is one of kind `sandbox`, and reported as such.
    pub sandbox: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub node_id: String,
    pub public_key: [u8; 32],
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<Ipv4Net>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkConfig {
    pub overlay_cidr: Ipv4Net,
    pub overlay_address: Ipv4Addr,
    pub instance_cidr: Ipv4Net,
    pub instance_subnet: Ipv4Net,
    pub listen_port: u16,
    pub peers: Vec<Peer>,
}

impl NetworkConfig {
    /// Gateway of the instance bridge: first host address of the subnet.
    pub fn bridge_gateway(&self) -> Option<Ipv4Addr> {
        self.instance_subnet.nth(1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationKind {
    InstanceRestart {
        instance_id: String,
    },
    PostgresBackup {
        instance_id: String,
    },
    PostgresSystemMigration {
        instance_id: String,
        name: String,
        sql: String,
    },
    PostgresExtensionDrop {
        instance_id: String,
        extension: Extension,
    },
    /// Drops the database and the role of one app, by name.
    PostgresAppDatabaseDelete {
        instance_id: String,
        name: String,
    },
    VolumeDelete {
        volume_id: String,
    },
    /// Starts a run of a cron instance now.
    InstanceRun {
        instance_id: String,
    },
    /// Removes images whose digest is not in `keep` (and not in use here).
    ImagePrune {
        keep: Vec<String>,
    },
    /// Saves, restores or checks an app's disks ([`crate::disks`]).
    Disks(Box<crate::disks::order::Order>),
    /// Reported `failed` (`unsupported_operation`), never run.
    Unsupported(String),
    /// Known kind with bad parameters: reported `failed`, never run.
    Invalid(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    pub id: String,
    pub kind: OperationKind,
    pub deadline: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NodeInfo {
    pub id: Option<String>,
    pub pool: Option<String>,
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredState {
    pub generation: u64,
    /// It has just come from the control plane. One that was kept on disk starts no sandbox.
    pub just_sent: bool,
    pub node: NodeInfo,
    pub instances: Vec<DesiredInstance>,
    pub postgres: Vec<DesiredPostgres>,
    pub sandboxes: Vec<DesiredSandbox>,
    /// What all sandboxes may hold together. Without it none starts.
    pub sandboxes_memory_bytes: Option<u64>,
    pub rejected: Vec<RejectedInstance>,
    /// Refused entries that go on with the last spec the agent accepted, which is listed in
    /// `instances` or `postgres` in their place (fleet-protocol.md "A refused spec stops
    /// nothing"): reported `failed` with the refusal, under its new generation.
    pub carried: Vec<RejectedInstance>,
    pub network: Option<NetworkConfig>,
    /// Why the network section was ignored (the previous one stays applied).
    pub network_error: Option<String>,
    pub operations: Vec<Operation>,
    /// The commands to run in containers ([`crate::exec`]), which are no `operations` here: they
    /// hold secrets, start only from a document that has just come, and are not kept with it.
    pub commands: Vec<Order>,
    /// Instances whose new log lines are posted live, each until its time.
    pub log_tails: Vec<LogTail>,
    /// Images to hold before they are needed, most important first.
    pub prefetch: Vec<Prefetch>,
}

/// `prefetch[]` (iteration 8): an image the node should already hold when a
/// restore, move or reschedule needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefetch {
    pub image: ImageRef,
    /// `postgres` (kept through GC even when the disk is high) or an app.
    pub postgres: bool,
    /// A release waits for it: fetched however busy or full the server is, and kept.
    pub awaited: bool,
    pub pull: Option<crate::app::spec::ImagePull>,
}

pub const MAX_PREFETCH: usize = 12;

/// A malformed entry is skipped; a credential for another registry than the
/// image's is dropped (never sent elsewhere).
fn parse_prefetch(value: &serde_json::Value) -> Option<Prefetch> {
    let image: ImageRef = value.get("image")?.as_str().filter(|s| s.len() <= 512)?.parse().ok()?;
    let postgres = match value.get("kind")?.as_str()? {
        "postgres" => true,
        "app" => false,
        _ => return None,
    };
    let pull = value
        .get("image_pull")
        .and_then(|p| crate::app::spec::parse_image_pull(p).ok())
        .filter(|p| p.registry == image.registry());
    let awaited = value.get("awaited").and_then(serde_json::Value::as_bool).unwrap_or(false);
    Some(Prefetch { image, postgres, awaited, pull })
}

/// `log_tails[]`: a subscriber is following this instance's output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogTail {
    pub instance_id: String,
    pub until: OffsetDateTime,
}

pub const MAX_LOG_TAILS: usize = 256;

fn parse_log_tail(value: &serde_json::Value) -> Option<LogTail> {
    let instance_id = parse_uuid(value.get("instance_id")?.as_str()?).ok()?;
    let until = value.get("until")?.as_str().filter(|s| s.len() <= 40)?;
    let until = OffsetDateTime::parse(until, &time::format_description::well_known::Rfc3339).ok()?;
    Some(LogTail { instance_id, until })
}

impl DesiredState {
    pub fn empty() -> Self {
        Self {
            generation: 0,
            just_sent: false,
            node: NodeInfo::default(),
            instances: vec![],
            postgres: vec![],
            sandboxes: vec![],
            sandboxes_memory_bytes: None,
            rejected: vec![],
            carried: vec![],
            network: None,
            network_error: None,
            operations: vec![],
            commands: vec![],
            log_tails: vec![],
            prefetch: vec![],
        }
    }

    /// The ids of the entries whose spec was accepted, of every kind.
    fn accepted(&self) -> HashSet<&str> {
        let instances = self.instances.iter().map(|i| i.id.as_str());
        let postgres = self.postgres.iter().map(|p| p.id.as_str());
        instances.chain(postgres).chain(self.sandboxes.iter().map(|s| s.id.as_str())).collect()
    }
}

/// Parses and validates a desired-state document. Only a malformed top
/// level (not JSON, no `generation`, too many entries) rejects the whole
/// document; a bad instance, peer or operation is isolated.
pub fn parse_desired_state(body: &[u8], own_wg_public_key: Option<[u8; 32]>) -> Result<DesiredState, ValidationError> {
    let raw: RawDesiredState = serde_json::from_slice(body).map_err(|e| invalid(format!("desired state: {e}")))?;
    if raw.instances.len() > MAX_INSTANCES {
        return Err(invalid(format!("desired state lists more than {MAX_INSTANCES} instances")));
    }
    if raw.operations.len() > MAX_OPERATIONS {
        return Err(invalid(format!("desired state lists more than {MAX_OPERATIONS} operations")));
    }

    let node = raw.node.as_ref().map(parse_node_info).unwrap_or_default();

    let mut instances = Vec::new();
    let mut postgres: Vec<DesiredPostgres> = Vec::new();
    let mut sandboxes = Vec::new();
    let mut rejected = Vec::new();
    let mut seen = HashSet::new();
    for value in &raw.instances {
        match parse_instance(value) {
            Ok(Parsed::Valid(instance)) => {
                if seen.insert(instance.id.clone()) {
                    instances.push(*instance);
                } else {
                    tracing::warn!(instance = %instance.id, "duplicate instance id in desired state; ignoring the duplicate");
                }
            }
            Ok(Parsed::Postgres(instance)) => {
                if !seen.insert(instance.id.clone()) {
                    tracing::warn!(instance = %instance.id, "duplicate instance id in desired state; ignoring the duplicate");
                } else if let Some(other) = postgres.iter().find(|p| p.spec.volume.id == instance.spec.volume.id) {
                    // One volume, one server: a second instance on the same
                    // volume would corrupt it.
                    rejected.push(RejectedInstance {
                        id: instance.id.clone(),
                        generation: instance.generation,
                        message: format!("invalid_spec: volume is already used by instance {}", other.id),
                        stopped: instance.desired == RunState::Stopped,
                        sandbox: false,
                    });
                } else {
                    postgres.push(instance);
                }
            }
            Ok(Parsed::Sandbox(sandbox)) => {
                if seen.insert(sandbox.id.clone()) {
                    sandboxes.push(sandbox);
                } else {
                    tracing::warn!(instance = %sandbox.id, "duplicate instance id in desired state; ignoring the duplicate");
                }
            }
            Ok(Parsed::Rejected(r)) => {
                if seen.insert(r.id.clone()) {
                    rejected.push(r);
                }
            }
            Err(e) => tracing::warn!(error = %e, "ignoring an instance without a usable id"),
        }
    }

    let (network, network_error) = match &raw.network {
        None => (None, None),
        Some(value) => match parse_network(value, own_wg_public_key) {
            Ok(net) => (Some(net), None),
            Err(e) => (None, Some(e.0)),
        },
    };

    let mut operations = Vec::new();
    let mut op_ids = HashSet::new();
    let mut commands = Vec::new();
    for value in &raw.operations {
        if order::is_order(value) {
            match order::parse(value) {
                Ok(order) => {
                    if op_ids.insert(order.id.clone()) {
                        commands.push(order);
                    }
                }
                Err(e) => tracing::warn!(error = %e, "ignoring a command without a usable id"),
            }
            continue;
        }
        match parse_operation(value) {
            Ok(op) => {
                if op_ids.insert(op.id.clone()) {
                    operations.push(op);
                }
            }
            Err(e) => tracing::warn!(error = %e, "ignoring an operation without a usable id"),
        }
    }

    // A malformed entry only costs that one live view.
    let log_tails = raw.log_tails.iter().take(MAX_LOG_TAILS).filter_map(parse_log_tail).collect();
    let prefetch = raw.prefetch.iter().take(MAX_PREFETCH).filter_map(parse_prefetch).collect();

    Ok(DesiredState {
        generation: raw.generation,
        just_sent: false,
        node,
        instances,
        postgres,
        sandboxes,
        sandboxes_memory_bytes: raw.sandboxes.as_ref().and_then(parse_sandboxes_memory),
        rejected,
        carried: vec![],
        network,
        network_error,
        operations,
        commands,
        log_tails,
        prefetch,
    })
}

/// A refused spec stops nothing (fleet-protocol.md "Semantics the agent must follow"): each entry
/// of `body` the agent refuses whose `id` had an accepted entry in `previous` (the document kept
/// on disk) is replaced by that one, as it was: its old `generation` and spec. Only its
/// `desired_state` comes from the new entry when that reads, so a stop is always followed. The
/// refusal is kept in `carried` for the report. Returns the document to keep on disk, so an agent
/// restarted goes on supervising, and the state to run.
pub fn carry_accepted(
    body: &[u8],
    previous: Option<&[u8]>,
    own_wg_public_key: Option<[u8; 32]>,
) -> Result<(Vec<u8>, DesiredState), ValidationError> {
    let state = parse_desired_state(body, own_wg_public_key)?;
    let Some(previous) = previous.filter(|_| !state.rejected.is_empty()) else { return Ok((body.to_vec(), state)) };
    // A previous document that no longer reads carries nothing.
    let Ok(before) = parse_desired_state(previous, own_wg_public_key) else { return Ok((body.to_vec(), state)) };
    let accepted = before.accepted();
    let carry: HashSet<&str> =
        state.rejected.iter().map(|r| r.id.as_str()).filter(|id| accepted.contains(id)).collect();
    if carry.is_empty() {
        return Ok((body.to_vec(), state));
    }
    let id_of = |entry: &serde_json::Value| entry.get("id").and_then(|v| v.as_str()).and_then(|id| parse_uuid(id).ok());
    let old: serde_json::Value =
        serde_json::from_slice(previous).map_err(|e| invalid(format!("desired state: {e}")))?;
    let old_entries = old.get("instances").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or_default();
    let mut new: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| invalid(format!("desired state: {e}")))?;
    let Some(entries) = new.get_mut("instances").and_then(|v| v.as_array_mut()) else {
        return Ok((body.to_vec(), state));
    };
    for entry in entries.iter_mut() {
        let Some(id) = id_of(entry).filter(|id| carry.contains(id.as_str())) else { continue };
        // The first entry of that id is the one the parser accepted.
        let Some(mut kept) = old_entries.iter().find(|e| id_of(e).as_deref() == Some(id.as_str())).cloned() else {
            continue;
        };
        if let Some(run @ ("running" | "stopped")) = entry.get("desired_state").and_then(|v| v.as_str()) {
            kept["desired_state"] = serde_json::Value::from(run);
        }
        *entry = kept;
    }
    let merged = serde_json::to_vec(&new).map_err(|e| invalid(format!("desired state: {e}")))?;
    let mut run = parse_desired_state(&merged, own_wg_public_key)?;
    let listed = run.accepted();
    let carried = state.rejected.into_iter().filter(|r| listed.contains(r.id.as_str())).collect();
    run.carried = carried;
    Ok((merged, run))
}

fn parse_node_info(value: &serde_json::Value) -> NodeInfo {
    let field =
        |name: &str| value.get(name).and_then(|v| v.as_str()).filter(|s| s.len() <= 64).map(|s| truncate(s, 64));
    NodeInfo { id: field("id"), pool: field("pool"), status: field("status") }
}

/// `sandboxes` of the whole node: `{ "memory_bytes": <number> }`.
fn parse_sandboxes_memory(value: &serde_json::Value) -> Option<u64> {
    let bytes = value.get("memory_bytes").and_then(serde_json::Value::as_u64);
    let bytes = bytes.filter(|b| (MIN_MEMORY_BYTES..=MAX_MEMORY_BYTES).contains(b));
    if bytes.is_none() {
        tracing::warn!("ignoring sandboxes of the desired state: memory_bytes is not between 8 MiB and 1 TiB");
    }
    bytes
}

enum Parsed {
    Valid(Box<DesiredInstance>),
    Postgres(DesiredPostgres),
    Sandbox(DesiredSandbox),
    Rejected(RejectedInstance),
}

/// The kinds of instances (`kind`).
#[derive(Clone, Copy)]
enum Kind {
    Container,
    Postgres,
    Build,
    Sandbox,
}

fn parse_instance(value: &serde_json::Value) -> Result<Parsed, ValidationError> {
    let id = value.get("id").and_then(|v| v.as_str()).ok_or_else(|| invalid("instance without id"))?;
    let id = parse_uuid(id)?;
    let generation = value
        .get("generation")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| invalid(format!("instance {id}: no generation")))?;
    let stopped = value.get("desired_state").and_then(|v| v.as_str()) == Some("stopped");
    let sandbox = value.get("kind").and_then(|v| v.as_str()) == Some("sandbox");
    let reject = |message: String| {
        Ok(Parsed::Rejected(RejectedInstance { id: id.clone(), generation, message, stopped, sandbox }))
    };

    let workload_id = match value.get("workload_id").and_then(|v| v.as_str()) {
        Some(w) => match parse_uuid(w) {
            Ok(w) => Some(w),
            Err(e) => return reject(format!("invalid_spec: workload_id: {e}")),
        },
        None => None,
    };
    let kind = match value.get("kind").and_then(|v| v.as_str()) {
        Some("container") => Kind::Container,
        Some("postgres") => Kind::Postgres,
        Some("build") => Kind::Build,
        Some("sandbox") => Kind::Sandbox,
        _ => return reject("unsupported_kind".to_owned()),
    };
    let desired = match value.get("desired_state").and_then(|v| v.as_str()) {
        Some("running") => RunState::Running,
        Some("stopped") => RunState::Stopped,
        _ => return reject("invalid_spec: desired_state must be running or stopped".to_owned()),
    };
    let Some(spec) = value.get("spec") else { return reject("invalid_spec: missing spec".to_owned()) };
    let parsed = match kind {
        Kind::Postgres => {
            return match parse_postgres_spec(spec) {
                Ok(spec) => Ok(Parsed::Postgres(DesiredPostgres { id, generation, desired, spec: Arc::new(spec) })),
                Err(e) => reject(format!("invalid_spec: {e}")),
            };
        }
        Kind::Sandbox => {
            return match parse_sandbox_spec(spec) {
                Ok(spec) => Ok(Parsed::Sandbox(DesiredSandbox { id, generation, desired, spec: Arc::new(spec) })),
                Err(e) => reject(format!("invalid_spec: {e}")),
            };
        }
        Kind::Build => crate::app::build::parse_build_spec(spec),
        Kind::Container => parse_container_spec(spec),
    };
    match parsed {
        Ok(spec) => Ok(Parsed::Valid(Box::new(DesiredInstance { id, workload_id, generation, desired, spec }))),
        Err(e) => reject(format!("invalid_spec: {e}")),
    }
}

fn str_field<'a>(value: &'a serde_json::Value, name: &str) -> Result<&'a str, ValidationError> {
    value.get(name).and_then(|v| v.as_str()).ok_or_else(|| invalid(format!("network.{name} is missing")))
}

fn parse_network(value: &serde_json::Value, own_key: Option<[u8; 32]>) -> Result<NetworkConfig, ValidationError> {
    let overlay_cidr: Ipv4Net = str_field(value, "overlay_cidr")?.parse()?;
    let instance_cidr: Ipv4Net = str_field(value, "instance_cidr")?.parse()?;
    let instance_subnet: Ipv4Net = str_field(value, "instance_subnet")?.parse()?;
    let overlay_address: Ipv4Addr = str_field(value, "overlay_address")?
        .parse()
        .map_err(|_| invalid("network.overlay_address is not an IPv4 address"))?;
    for (name, net) in [("overlay_cidr", &overlay_cidr), ("instance_cidr", &instance_cidr)] {
        if !is_private_range(net) || net.prefix() < 8 || net.prefix() > 28 {
            return Err(invalid(format!("network.{name} {net} must be a private range between /8 and /28")));
        }
    }
    if overlay_cidr.overlaps(&instance_cidr) {
        return Err(invalid("network.overlay_cidr and instance_cidr overlap"));
    }
    if !overlay_cidr.contains(overlay_address)
        || overlay_address == overlay_cidr.network()
        || overlay_address == overlay_cidr.broadcast()
    {
        return Err(invalid("network.overlay_address is not a host address of overlay_cidr"));
    }
    if !instance_cidr.contains_net(&instance_subnet) || instance_subnet.prefix() < 16 || instance_subnet.prefix() > 28 {
        return Err(invalid("network.instance_subnet must be a /16–/28 inside instance_cidr"));
    }
    let listen_port = value
        .get("listen_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0)
        .ok_or_else(|| invalid("network.listen_port must be between 1 and 65535"))?;

    let raw_peers = match value.get("peers") {
        None | Some(serde_json::Value::Null) => vec![],
        Some(serde_json::Value::Array(peers)) => peers.clone(),
        Some(_) => return Err(invalid("network.peers must be a list")),
    };
    if raw_peers.len() > MAX_PEERS {
        return Err(invalid(format!("more than {MAX_PEERS} peers")));
    }
    let mut peers = Vec::new();
    let mut keys = HashSet::new();
    for (i, p) in raw_peers.iter().enumerate() {
        match parse_peer(p, &overlay_cidr, &instance_cidr, overlay_address, &instance_subnet) {
            Ok(peer) => {
                if Some(peer.public_key) == own_key {
                    tracing::warn!(peer = i, "ignoring a peer with this node's own public key");
                } else if !keys.insert(peer.public_key) {
                    tracing::warn!(peer = i, "ignoring a peer with a duplicate public key");
                } else {
                    peers.push(peer);
                }
            }
            Err(e) => tracing::warn!(peer = i, error = %e, "ignoring an invalid peer"),
        }
    }
    // Allowed IPs must not overlap between peers (WireGuard would silently
    // move the range to the last peer).
    let mut claimed: Vec<Ipv4Net> = Vec::new();
    peers.retain(|peer| {
        if peer.allowed_ips.iter().any(|a| claimed.iter().any(|c| c.overlaps(a))) {
            tracing::warn!(node = %peer.node_id, "ignoring a peer whose allowed_ips overlap another peer");
            return false;
        }
        claimed.extend(peer.allowed_ips.iter().copied());
        true
    });

    Ok(NetworkConfig { overlay_cidr, overlay_address, instance_cidr, instance_subnet, listen_port, peers })
}

fn parse_peer(
    value: &serde_json::Value,
    overlay_cidr: &Ipv4Net,
    instance_cidr: &Ipv4Net,
    own_address: Ipv4Addr,
    own_subnet: &Ipv4Net,
) -> Result<Peer, ValidationError> {
    let node_id = value.get("node_id").and_then(|v| v.as_str()).unwrap_or_default();
    if node_id.is_empty() || node_id.len() > 64 || !node_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(invalid("peer node_id is missing or malformed"));
    }
    let key = value.get("public_key").and_then(|v| v.as_str()).unwrap_or_default();
    let public_key = identity::decode_wg_public_key(key).map_err(|e| invalid(format!("peer {node_id}: {e}")))?;
    let endpoint = match value.get("endpoint").and_then(|v| v.as_str()) {
        None | Some("") => None,
        Some(e) => Some(
            e.parse::<SocketAddr>()
                .ok()
                .filter(|a| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast())
                .ok_or_else(|| invalid(format!("peer {node_id}: endpoint must be IP:port")))?,
        ),
    };
    let allowed = value.get("allowed_ips").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if allowed.is_empty() || allowed.len() > 16 {
        return Err(invalid(format!("peer {node_id}: allowed_ips must list 1–16 ranges")));
    }
    let mut allowed_ips = Vec::new();
    for a in &allowed {
        let net: Ipv4Net = a.as_str().unwrap_or_default().parse()?;
        // Only overlay ranges may be routed to a peer: a peer can never
        // capture the default route, the node's own networks or anything
        // outside the fleet ranges.
        if !(overlay_cidr.contains_net(&net) || instance_cidr.contains_net(&net)) {
            return Err(invalid(format!("peer {node_id}: allowed_ip {net} is outside the overlay ranges")));
        }
        if net.contains(own_address) || net.overlaps(own_subnet) {
            return Err(invalid(format!("peer {node_id}: allowed_ip {net} covers this node's own addresses")));
        }
        allowed_ips.push(net);
    }
    Ok(Peer { node_id: node_id.to_owned(), public_key, endpoint, allowed_ips })
}

fn parse_operation(value: &serde_json::Value) -> Result<Operation, ValidationError> {
    let id = parse_uuid(value.get("id").and_then(|v| v.as_str()).ok_or_else(|| invalid("operation without id"))?)?;
    let deadline = match value.get("deadline").and_then(|v| v.as_str()) {
        Some(d) => match OffsetDateTime::parse(d, &time::format_description::well_known::Rfc3339) {
            Ok(t) => Some(t),
            Err(_) => {
                return Ok(Operation {
                    id,
                    kind: OperationKind::Invalid("invalid deadline".to_owned()),
                    deadline: None,
                });
            }
        },
        None => None,
    };
    let params = value.get("params").cloned().unwrap_or(serde_json::Value::Null);
    let kind = match value.get("kind").and_then(|v| v.as_str()) {
        Some(kind) => parse_operation_kind(kind, &params),
        None => OperationKind::Unsupported(String::new()),
    };
    Ok(Operation { id, kind, deadline })
}

/// The typed operation of `kind` with `params`; unknown kinds and invalid
/// parameters are reported as failed, never run.
pub fn parse_operation_kind(kind: &str, params: &serde_json::Value) -> OperationKind {
    match kind {
        "instance.restart" | "postgres.backup" | "instance.run" => match uuid_param(params, "instance_id", &[]) {
            Ok(instance_id) if kind == "instance.restart" => OperationKind::InstanceRestart { instance_id },
            Ok(instance_id) if kind == "instance.run" => OperationKind::InstanceRun { instance_id },
            Ok(instance_id) => OperationKind::PostgresBackup { instance_id },
            Err(e) => OperationKind::Invalid(e),
        },
        "image.prune" => match parse_image_prune(params) {
            Ok(keep) => OperationKind::ImagePrune { keep },
            Err(e) => OperationKind::Invalid(e),
        },
        "postgres.system_migration" => match parse_system_migration(params) {
            Ok(kind) => kind,
            Err(e) => OperationKind::Invalid(e),
        },
        "postgres.extension_drop" => {
            let name = params.get("name").and_then(|v| v.as_str()).and_then(Extension::parse);
            match (uuid_param(params, "instance_id", &["name"]), name) {
                (Ok(instance_id), Some(extension)) => OperationKind::PostgresExtensionDrop { instance_id, extension },
                (Err(e), _) => OperationKind::Invalid(e),
                (_, None) => OperationKind::Invalid("params.name must be an allowed extension".to_owned()),
            }
        }
        "postgres.app_database.delete" => {
            let name = params.get("name").and_then(|v| v.as_str()).filter(|n| valid_app_name(n));
            match (uuid_param(params, "instance_id", &["name"]), name) {
                (Ok(instance_id), Some(name)) => {
                    OperationKind::PostgresAppDatabaseDelete { instance_id, name: name.to_owned() }
                }
                (Err(e), _) => OperationKind::Invalid(e),
                (_, None) => OperationKind::Invalid("params.name must match ^a_[a-z0-9]{8}$".to_owned()),
            }
        }
        "volume.delete" => match uuid_param(params, "volume_id", &[]) {
            Ok(volume_id) => OperationKind::VolumeDelete { volume_id },
            Err(e) => OperationKind::Invalid(e),
        },
        "disks.backup" | "disks.restore" | "disks.check" => match crate::disks::order::Order::parse(kind, params) {
            Ok(order) => OperationKind::Disks(Box::new(order)),
            Err(e) => OperationKind::Invalid(e),
        },
        other => OperationKind::Unsupported(truncate(other, 64)),
    }
}

const MAX_MIGRATION_SQL_BYTES: usize = 512 * 1024;
const MAX_PRUNE_KEEP: usize = 10_000;

/// `{ "keep": ["sha256:<64 hex>", …] }`.
fn parse_image_prune(params: &serde_json::Value) -> Result<Vec<String>, String> {
    let shape = || "params must be {\"keep\": [\"sha256:<64 hex>\", …]}".to_owned();
    let object = params.as_object().filter(|o| o.keys().all(|k| k == "keep")).ok_or_else(shape)?;
    let list = object.get("keep").and_then(|v| v.as_array()).ok_or_else(shape)?;
    if list.len() > MAX_PRUNE_KEEP {
        return Err(format!("params.keep has more than {MAX_PRUNE_KEEP} entries"));
    }
    let mut keep = Vec::with_capacity(list.len());
    for item in list {
        let digest = item.as_str().filter(|d| d.starts_with("sha256:") && valid_digest(d)).ok_or_else(shape)?;
        keep.push(digest.to_owned());
    }
    keep.sort();
    keep.dedup();
    Ok(keep)
}

/// `params.<name>` as a UUID; `params` may only hold `name` and `other`.
fn uuid_param(params: &serde_json::Value, name: &str, other: &[&str]) -> Result<String, String> {
    let keys_ok = params.as_object().is_some_and(|o| o.keys().all(|k| k == name || other.contains(&k.as_str())));
    match params.get(name).and_then(|v| v.as_str()).map(parse_uuid) {
        Some(Ok(id)) if keys_ok => Ok(id),
        _ => Err(format!("params must be {{\"{name}\": <uuid>{}}}", if other.is_empty() { "" } else { ", …" })),
    }
}

/// `name`: `^[a-z0-9][a-z0-9_.-]{0,127}$`; `sql`: non-empty, at most
/// 512 KiB, no NUL.
fn parse_system_migration(params: &serde_json::Value) -> Result<OperationKind, String> {
    let instance_id = uuid_param(params, "instance_id", &["name", "sql"])?;
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or_default();
    let b = name.as_bytes();
    let name_ok = !b.is_empty()
        && b.len() <= 128
        && is_alnum_lower(b[0])
        && b.iter().all(|c| is_alnum_lower(*c) || matches!(c, b'_' | b'.' | b'-'));
    if !name_ok {
        return Err("params.name must match ^[a-z0-9][a-z0-9_.-]{0,127}$".to_owned());
    }
    let sql = params.get("sql").and_then(|v| v.as_str()).unwrap_or_default();
    if sql.trim().is_empty() || sql.len() > MAX_MIGRATION_SQL_BYTES || sql.contains('\0') {
        return Err("params.sql must be non-empty SQL of at most 512 KiB".to_owned());
    }
    Ok(OperationKind::PostgresSystemMigration { instance_id, name: name.to_owned(), sql: sql.to_owned() })
}

/// Join labels (contract): keys `^[a-z0-9][a-z0-9.\-/]{0,62}$`, values ≤ 63
/// characters, at most 16; `pool`, `node_id` and `oxarium.*` are reserved.
pub fn validate_labels(labels: &BTreeMap<String, String>) -> Result<(), ValidationError> {
    if labels.len() > 16 {
        return Err(invalid("at most 16 labels"));
    }
    for (key, value) in labels {
        let b = key.as_bytes();
        let key_ok = !b.is_empty()
            && b.len() <= 63
            && is_alnum_lower(b[0])
            && b.iter().all(|c| is_alnum_lower(*c) || matches!(c, b'.' | b'-' | b'/'));
        if !key_ok {
            return Err(invalid(format!(
                "label key {:?} must match ^[a-z0-9][a-z0-9.\\-/]{{0,62}}$",
                truncate(key, 64)
            )));
        }
        if key == "pool" || key == "node_id" || key.starts_with("oxarium.") {
            return Err(invalid(format!("label key {key:?} is reserved")));
        }
        if value.chars().count() > 63 || value.chars().any(|c| c.is_control()) {
            return Err(invalid(format!(
                "label {key}: value must be at most 63 characters without control characters"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn image(s: &str) -> Result<String, ValidationError> {
        s.parse::<ImageRef>().map(|r| r.as_str().to_owned())
    }

    #[test]
    fn image_references_are_normalised() {
        assert_eq!(image("alpine").ok().as_deref(), Some("docker.io/library/alpine:latest"));
        assert_eq!(image("traefik/whoami:v1.10").ok().as_deref(), Some("docker.io/traefik/whoami:v1.10"));
        assert_eq!(image("docker.io/traefik/whoami:v1.10").ok().as_deref(), Some("docker.io/traefik/whoami:v1.10"));
        assert_eq!(image("ghcr.io/a/b/c:1.0").ok().as_deref(), Some("ghcr.io/a/b/c:1.0"));
        assert_eq!(image("localhost:5000/app").ok().as_deref(), Some("localhost:5000/app:latest"));
        assert!(image("registry.example.com:5000/team/app_x__y-z.v2:tag_1.0-rc").is_ok());
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(image(&format!("alpine@{digest}")).ok(), Some(format!("docker.io/library/alpine@{digest}")));
        assert_eq!(image(&format!("alpine:3@{digest}")).ok(), Some(format!("docker.io/library/alpine:3@{digest}")));
    }

    #[test]
    fn hostile_image_references_are_rejected() {
        for bad in [
            "",
            "Alpine",
            "alpine:",
            "alpine:-bad",
            "alpine;rm -rf /",
            "alpine $(id)",
            "../etc/passwd",
            "a//b",
            "a/-b",
            "a/b_",
            "alpine@sha256:abc",
            "alpine@md5:aaaa",
            "exa mple.com/a",
            "example.com:99999/a",
            "-example.com/a",
            "alpine\n",
            &"a".repeat(600),
        ] {
            assert!(image(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    fn spec() -> serde_json::Value {
        json!({
            "image": "docker.io/traefik/whoami:v1.10",
            "command": null,
            "args": ["--port", "8080"],
            "env": { "WHOAMI_NAME": "probe" },
            "resources": { "cpu_millis": 100, "memory_bytes": 33554432 },
            "ports": [ { "name": "http", "container_port": 8080, "protocol": "tcp" } ],
            "sandbox": "runc",
            "health": { "http_path": "/health", "port": 8080, "interval_s": 10, "timeout_s": 2, "failure_threshold": 3 }
        })
    }

    #[test]
    fn contract_example_spec_is_valid() {
        let s = parse_container_spec(&spec()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.resources.memory_bytes, 33_554_432);
        assert_eq!(s.args.as_deref().map(<[String]>::len), Some(2));
        assert_eq!(s.health.as_ref().and_then(|h| h.port), Some(8080));
        assert_eq!(s.sandbox, Sandbox::Runc);
    }

    #[test]
    fn cpu_max_millis_is_the_cap() {
        let cap = |max: Option<serde_json::Value>| {
            let mut s = spec();
            if let Some(max) = max {
                s["resources"]["cpu_max_millis"] = max;
            }
            parse_container_spec(&s).map(|s| s.resources.cap_millis())
        };
        assert_eq!(cap(None).ok(), Some(Some(100)), "absent: capped at cpu_millis");
        assert_eq!(cap(Some(json!(0))).ok(), Some(None), "0: no cap");
        assert_eq!(cap(Some(json!(2000))).ok(), Some(Some(2000)));
        assert!(cap(Some(json!(5))).is_err(), "below the range");
        assert!(cap(Some(json!(u64::MAX))).is_err(), "above the range");
    }

    #[test]
    fn memory_max_bytes_is_the_limit() {
        const COUNTED: u64 = 32 << 20;
        let limit = |max: Option<serde_json::Value>| {
            let mut s = spec();
            if let Some(max) = max {
                s["resources"]["memory_max_bytes"] = max;
            }
            parse_container_spec(&s).map(|s| (s.resources.memory_bytes, s.resources.memory_limit()))
        };
        assert_eq!(limit(None).ok(), Some((COUNTED, COUNTED)), "absent: what it counts");
        assert_eq!(limit(Some(json!(2_147_483_648u64))).ok(), Some((COUNTED, 2_147_483_648)));
        assert_eq!(limit(Some(json!(COUNTED))).ok(), Some((COUNTED, COUNTED)));
        assert!(limit(Some(json!(COUNTED - 1))).is_err(), "less than it counts");
        assert!(limit(Some(json!(u64::MAX))).is_err(), "above the range");
    }

    #[test]
    fn spec_limits() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("/env", json!({ "BAD-KEY": "x" })),
            ("/env", json!({ "1ABC": "x" })),
            ("/env", json!({ "A": "x\u{0000}" })),
            ("/resources/cpu_millis", json!(0)),
            ("/resources/memory_bytes", json!(1024)),
            ("/resources/memory_bytes", json!(u64::MAX)),
            ("/ports", json!([{ "container_port": 0 }])),
            ("/ports", json!([{ "container_port": 70000 }])),
            ("/ports", json!([{ "container_port": 80, "protocol": "sctp" }])),
            ("/ports", json!([{ "container_port": 80 }, { "container_port": 80 }])),
            ("/ports", json!([{ "name": "HTTP", "container_port": 80 }])),
            ("/sandbox", json!("kata")),
            ("/health/http_path", json!("health")),
            ("/health/http_path", json!("/a\r\nX-Injected: 1")),
            ("/health/http_path", json!("/a b")),
            ("/health/timeout_s", json!(30)),
            ("/args", json!(["a\u{0000}b"])),
            ("/image", json!("not a valid ref")),
        ];
        for (pointer, value) in cases {
            let mut s = spec();
            if let Some(slot) = s.pointer_mut(pointer) {
                *slot = value.clone();
            }
            assert!(parse_container_spec(&s).is_err(), "{pointer} = {value} should be rejected");
        }
        let mut s = spec();
        if let Some(obj) = s.as_object_mut() {
            obj.insert("privileged".into(), json!(true));
        }
        assert!(parse_container_spec(&s).is_err(), "unknown fields are rejected, never ignored");
        let mut s = spec();
        if let Some(args) = s.pointer_mut("/args") {
            *args = json!(vec!["x"; 300]);
        }
        assert!(parse_container_spec(&s).is_err());
    }

    fn network() -> serde_json::Value {
        let key = data_encoding::BASE64.encode(&[7u8; 32]);
        json!({
            "overlay_cidr": "10.90.0.0/16",
            "overlay_address": "10.90.0.7",
            "instance_cidr": "10.96.0.0/12",
            "instance_subnet": "10.96.7.0/24",
            "listen_port": 51820,
            "peers": [
                { "node_id": "0193-a", "public_key": key, "endpoint": "10.0.1.24:51820", "allowed_ips": ["10.90.0.8/32", "10.96.8.0/24"] }
            ]
        })
    }

    fn doc(instances: serde_json::Value, network: serde_json::Value, operations: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "generation": 42,
            "node": { "id": "n1", "pool": "compute", "status": "ready", "labels": {} },
            "instances": instances,
            "network": network,
            "operations": operations,
        }))
        .unwrap_or_default()
    }

    const ID: &str = "0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeeee";

    /// Iteration-4 documents: members this agent does not act on
    /// (`log_tails`) are ignored, an unknown kind fails alone, an app and
    /// a `build` instance next to it are accepted.
    #[test]
    fn iteration_4_documents_are_read() {
        let app = "0193aaaa-bbbb-7ccc-8ddd-000000000021";
        let build = "0193aaaa-bbbb-7ccc-8ddd-000000000022";
        let function = "0193aaaa-bbbb-7ccc-8ddd-000000000023";
        let bad_build = "0193aaaa-bbbb-7ccc-8ddd-000000000024";
        let mut document: serde_json::Value = serde_json::from_slice(&doc(
            json!([
                { "id": app, "generation": 3, "kind": "container", "desired_state": "running",
                  "spec": crate::app::spec::tests::sample() },
                { "id": build, "generation": 1, "kind": "build", "desired_state": "running",
                  "spec": crate::app::build::tests::sample() },
                { "id": function, "generation": 1, "kind": "function", "desired_state": "running",
                  "spec": { "source_url": "https://example.com/source.tar.zst" } },
                { "id": bad_build, "generation": 1, "kind": "build", "desired_state": "running",
                  "spec": { "image": "x", "privileged": true } },
            ]),
            network(),
            json!([
                { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000030", "kind": "instance.run", "params": { "instance_id": app } },
                { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000031", "kind": "image.prune",
                  "params": { "keep": [format!("sha256:{}", "a".repeat(64))] } },
            ]),
        ))
        .unwrap_or_default();
        document["log_tails"] = json!([{ "instance_id": app, "until": "2026-12-12T18:00:00Z" }]);
        let body = serde_json::to_vec(&document).unwrap_or_default();
        let state = parse_desired_state(&body, None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.instances.len(), 2);
        assert!(state.instances[0].spec.is_app());
        // A build is run by the app supervisor, once.
        let built = &state.instances[1];
        assert_eq!(built.id, build);
        assert!(built.spec.app.as_ref().is_some_and(|a| a.build.is_some() && a.runs_to_completion()));
        assert_eq!(state.rejected.len(), 2);
        assert_eq!((state.rejected[0].id.as_str(), state.rejected[0].message.as_str()), (function, "unsupported_kind"));
        assert_eq!(state.rejected[1].id, bad_build);
        assert!(
            state.rejected[1].message.starts_with("invalid_spec: unsupported_field: "),
            "{}",
            state.rejected[1].message
        );
        assert_eq!(state.operations[0].kind, OperationKind::InstanceRun { instance_id: app.to_owned() });
        assert!(matches!(&state.operations[1].kind, OperationKind::ImagePrune { keep } if keep.len() == 1));
    }

    #[test]
    fn commands_are_no_operations() {
        let id = |n: u8| format!("0193aaaa-bbbb-7ccc-8ddd-0000000000{n:02}");
        let command = |n: u8, params: serde_json::Value| json!({ "id": id(n), "kind": "instance.exec", "params": params, "deadline": "2026-12-26T20:00:30Z" });
        let run = json!({ "id": id(41), "kind": "instance.run", "params": { "instance_id": ID } });
        let fine = json!({ "instance_id": ID, "command": ["id"] });
        let read = |operations: serde_json::Value| {
            parse_desired_state(&doc(json!([]), network(), operations), None).unwrap_or_else(|e| panic!("{e}"))
        };
        let state = read(json!([
            command(40, fine.clone()),
            run,
            command(41, fine.clone()),
            command(40, fine.clone()),
            command(42, json!({ "command": [] })),
            { "kind": "instance.exec", "params": fine },
        ]));
        assert_eq!(state.operations.iter().map(|o| o.id.clone()).collect::<Vec<_>>(), [id(41)]);
        // An id counts once, whatever it is of, and nobody could be told of one without.
        let of = |order: &Order| (order.id.clone(), order.command.is_ok());
        assert_eq!(state.commands.iter().map(of).collect::<Vec<_>>(), [(id(40), true), (id(42), false)]);
    }

    /// fleet-protocol.md "A refused spec stops nothing": a refused entry goes on with the one
    /// accepted before (raw, its generation and spec), the refusal kept for the report; a stop
    /// is followed; an entry never accepted, or one that is no longer listed, carries nothing.
    #[test]
    fn a_refused_entry_goes_on_with_the_one_accepted_before() {
        let pg = "0193aaaa-bbbb-7ccc-8ddd-000000000003";
        let good = |generation: u64| {
            json!([
                { "id": ID, "generation": generation, "kind": "container", "desired_state": "running", "spec": spec() },
                { "id": pg, "generation": generation, "kind": "postgres", "desired_state": "running",
                  "spec": crate::postgres::spec::tests::sample() },
            ])
        };
        let before = doc(good(1), network(), json!([]));
        let mut refused = good(2);
        refused[0]["spec"]["no_such_field"] = json!(1);
        refused[1]["spec"]["no_such_field"] = json!(1);
        let after = doc(refused.clone(), network(), json!([]));

        let (kept, run) = carry_accepted(&after, Some(&before), None).unwrap_or_else(|e| panic!("{e}"));
        assert!(run.rejected.is_empty(), "{:?}", run.rejected);
        assert_eq!((run.instances.len(), run.instances[0].generation), (1, 1));
        assert_eq!((run.postgres.len(), run.postgres[0].generation), (1, 1));
        assert_eq!(run.carried.len(), 2);
        assert!(
            run.carried.iter().all(|r| r.generation == 2 && r.message.starts_with("invalid_spec: ")),
            "{:?}",
            run.carried
        );
        // Kept on disk as run: an agent started on it runs the accepted entries, and a second
        // refusal against it carries them again.
        let on_disk = parse_desired_state(&kept, None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((on_disk.generation, on_disk.instances[0].generation), (42, 1));
        let (_, again) = carry_accepted(&after, Some(&kept), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(again.carried.len(), 2);

        // A stop is followed whatever the rest says.
        refused[0]["desired_state"] = json!("stopped");
        let stop = doc(refused.clone(), network(), json!([]));
        let (_, run) = carry_accepted(&stop, Some(&before), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((run.instances[0].desired, run.instances[0].generation), (RunState::Stopped, 1));
        assert_eq!(run.postgres[0].desired, RunState::Running);

        // Nothing accepted before: refused, and the document is the one received.
        let (received, run) = carry_accepted(&after, None, None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((run.rejected.len(), run.carried.len()), (2, 0));
        assert_eq!(received, after);
        let other = doc(json!([]), network(), json!([]));
        let (_, run) = carry_accepted(&after, Some(&other), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((run.rejected.len(), run.carried.len()), (2, 0));
        assert!(run.rejected.iter().all(|r| !r.stopped));
        // Not listed any more: gone, as before.
        let (_, run) = carry_accepted(&other, Some(&before), None).unwrap_or_else(|e| panic!("{e}"));
        assert!(run.instances.is_empty() && run.postgres.is_empty() && run.carried.is_empty());
        // A good new spec replaces the old as usual.
        let (_, run) =
            carry_accepted(&doc(good(3), network(), json!([])), Some(&kept), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((run.instances[0].generation, run.carried.len()), (3, 0));
    }

    #[test]
    fn a_sandbox_is_an_entry_of_its_own() {
        let bad = "0193aaaa-bbbb-7ccc-8ddd-000000000001";
        let documents = |generation: u64, folder: &str, together: serde_json::Value| {
            let mut spec = crate::sandbox::spec::tests::sample();
            spec["folder"] = json!(folder);
            let entry = |id: &str, spec: serde_json::Value| json!({ "id": id, "generation": generation, "kind": "sandbox", "desired_state": "running", "spec": spec });
            let entries = json!([entry(ID, spec.clone()), entry(ID, spec), entry(bad, json!({ "image": "x" }))]);
            let mut document: serde_json::Value =
                serde_json::from_slice(&doc(entries, network(), json!([]))).unwrap_or_default();
            document["sandboxes"] = together;
            serde_json::to_vec(&document).unwrap_or_default()
        };
        let first = documents(1, "/work", json!({ "memory_bytes": 399_507_456 }));
        let state = parse_desired_state(&first, None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.sandboxes_memory_bytes, Some(399_507_456));
        let [sandbox] = state.sandboxes.as_slice() else { panic!("{:?}", state.sandboxes) };
        assert_eq!((sandbox.id.as_str(), sandbox.generation, sandbox.desired), (ID, 1, RunState::Running));
        assert_eq!((sandbox.spec.folder.as_str(), sandbox.spec.lifetime_s), ("/work", 900));
        assert!(state.instances.is_empty(), "it is no app");
        let [refused] = state.rejected.as_slice() else { panic!("{:?}", state.rejected) };
        assert!(refused.id == bad && refused.sandbox && refused.message.starts_with("invalid_spec: "), "{refused:?}");

        // One that runs goes on with what was accepted, as any other.
        let next = documents(2, "work", json!({ "memory_bytes": 1 }));
        let (_, state) = carry_accepted(&next, Some(&first), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.sandboxes_memory_bytes, None, "too little for one");
        assert_eq!(
            state.sandboxes.iter().map(|s| (s.generation, s.spec.folder.as_str())).collect::<Vec<_>>(),
            [(1, "/work")]
        );
        assert_eq!(state.carried.iter().map(|c| (c.id.as_str(), c.generation)).collect::<Vec<_>>(), [(ID, 2)]);
    }

    #[test]
    fn desired_state_isolates_bad_entries() {
        let instances = json!([
            { "id": ID, "workload_id": ID, "generation": 3, "kind": "container", "desired_state": "running", "spec": spec() },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000001", "generation": 1, "kind": "vm", "desired_state": "running", "spec": {} },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000002", "generation": 1, "kind": "container", "desired_state": "running", "spec": { "image": "x" } },
            { "id": "../../etc", "generation": 1, "kind": "container" },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000003", "generation": 2, "kind": "postgres", "desired_state": "running",
              "spec": crate::postgres::spec::tests::sample() },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000004", "generation": 2, "kind": "postgres", "desired_state": "running",
              "spec": crate::postgres::spec::tests::sample() },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000005", "generation": 1, "kind": "postgres", "desired_state": "running", "spec": {} },
        ]);
        let pg = "0193aaaa-bbbb-7ccc-8ddd-000000000003";
        let ops = json!([
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000010", "kind": "instance.restart", "params": { "instance_id": ID } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000011", "kind": "host.exec", "params": { "cmd": "id" } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000012", "kind": "instance.restart", "params": { "instance_id": "x" } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000013", "kind": "postgres.backup", "params": { "instance_id": pg } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000014", "kind": "postgres.system_migration",
              "params": { "instance_id": pg, "name": "0001_auth", "sql": "CREATE TABLE auth.x (id int)" } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000015", "kind": "postgres.extension_drop", "params": { "instance_id": pg, "name": "vector" } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000016", "kind": "postgres.extension_drop", "params": { "instance_id": pg, "name": "plpgsql" } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000017", "kind": "volume.delete", "params": { "volume_id": pg } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000018", "kind": "postgres.system_migration",
              "params": { "instance_id": pg, "name": "../x", "sql": "SELECT 1" } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-000000000019", "kind": "postgres.backup", "params": { "instance_id": pg, "extra": 1 } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-00000000001a", "kind": "postgres.app_database.delete",
              "params": { "instance_id": pg, "name": "a_7hq2m4xk" } },
            { "id": "0193aaaa-bbbb-7ccc-8ddd-00000000001b", "kind": "postgres.app_database.delete",
              "params": { "instance_id": pg, "name": "main" } },
        ]);
        let state = parse_desired_state(&doc(instances, network(), ops), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.generation, 42);
        assert_eq!(state.instances.len(), 1);
        assert_eq!(state.postgres.len(), 1);
        assert_eq!(state.postgres[0].id, pg);
        let messages: Vec<&str> = state.rejected.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(messages.len(), 4, "{messages:?}");
        assert_eq!(messages[0], "unsupported_kind");
        assert!(messages[1].starts_with("invalid_spec"));
        assert!(messages[2].contains("volume is already used"), "{}", messages[2]);
        assert!(messages[3].starts_with("invalid_spec"));
        assert!(state.network.is_some());
        let kinds: Vec<&OperationKind> = state.operations.iter().map(|o| &o.kind).collect();
        assert_eq!(kinds[0], &OperationKind::InstanceRestart { instance_id: ID.to_owned() });
        assert_eq!(kinds[1], &OperationKind::Unsupported("host.exec".to_owned()));
        assert!(matches!(kinds[2], OperationKind::Invalid(_)));
        assert_eq!(kinds[3], &OperationKind::PostgresBackup { instance_id: pg.to_owned() });
        assert!(matches!(kinds[4], OperationKind::PostgresSystemMigration { name, .. } if name == "0001_auth"));
        assert_eq!(
            kinds[5],
            &OperationKind::PostgresExtensionDrop { instance_id: pg.to_owned(), extension: Extension::Vector }
        );
        assert!(matches!(kinds[6], OperationKind::Invalid(_)));
        assert_eq!(kinds[7], &OperationKind::VolumeDelete { volume_id: pg.to_owned() });
        assert!(matches!(kinds[8], OperationKind::Invalid(_)));
        assert!(matches!(kinds[9], OperationKind::Invalid(_)));
        let name = "a_7hq2m4xk".to_owned();
        assert_eq!(kinds[10], &OperationKind::PostgresAppDatabaseDelete { instance_id: pg.to_owned(), name });
        assert!(matches!(kinds[11], OperationKind::Invalid(_)), "only an app's");
    }

    #[test]
    fn system_workload_fields() {
        let mut s = spec();
        s["identity"] = json!("db-router");
        s["network"] = json!("host");
        s["host_ports"] = json!([
            { "port": 5432, "interface": "overlay", "allow_from": ["10.96.0.0/12", "10.90.0.0/16"] },
            { "port": 9432, "interface": "loopback" }
        ]);
        let parsed = parse_container_spec(&s).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.identity, Some(ServiceIdentity::DbRouter));
        assert_eq!(parsed.network, NetworkMode::Host);
        assert_eq!(parsed.host_ports.len(), 2);
        assert_eq!(parsed.host_ports[0].allow_from.len(), 2);

        let mut bridge_with_ports = spec();
        bridge_with_ports["host_ports"] = json!([{ "port": 1, "interface": "overlay" }]);
        assert!(parse_container_spec(&bridge_with_ports).is_err());
        let mut too_many = s.clone();
        too_many["host_ports"] =
            json!((1..=9).map(|p| json!({ "port": p, "interface": "loopback" })).collect::<Vec<_>>());
        assert!(parse_container_spec(&too_many).is_err());
        let mut bad_iface = s.clone();
        bad_iface["host_ports"] = json!([{ "port": 80, "interface": "eth0" }]);
        assert!(parse_container_spec(&bad_iface).is_err());
        let mut bad_identity = s;
        bad_identity["identity"] = json!("root");
        assert!(parse_container_spec(&bad_identity).is_err());
    }

    #[test]
    fn the_data_identity_and_egress_to() {
        let mut s = spec();
        s["identity"] = json!("data");
        // Without its egress list it does not run at all.
        assert!(parse_container_spec(&s).is_err());
        s["egress_to"] = json!([
            { "address": "10.90.0.3", "port": 7433 },
            { "address": "10.90.0.1", "port": 8443 },
            { "address": "203.0.113.9", "port": 443 }
        ]);
        let parsed = parse_container_spec(&s).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed.identity, Some(ServiceIdentity::Data));
        assert!(!ServiceIdentity::Data.is_router());
        assert!(ServiceIdentity::DbRouter.is_router() && ServiceIdentity::HttpRouter.is_router());
        let egress = parsed.egress_to.unwrap_or_default();
        assert_eq!(egress.len(), 3);
        assert_eq!(egress[0], EgressTarget { address: Ipv4Addr::new(10, 90, 0, 1), port: 8443 }, "sorted");

        // An empty list: nothing at all.
        let mut none = spec();
        none["egress_to"] = json!([]);
        assert_eq!(parse_container_spec(&none).map(|p| p.egress_to).ok(), Some(Some(vec![])));

        let refused = |egress: serde_json::Value, extra: &[(&str, serde_json::Value)]| {
            let mut v = spec();
            v["egress_to"] = egress;
            for (k, x) in extra {
                v[*k] = x.clone();
            }
            parse_container_spec(&v).is_err()
        };
        for address in ["169.254.169.254", "127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "db", "::1", ""] {
            assert!(refused(json!([{ "address": address, "port": 443 }]), &[]), "{address}");
        }
        assert!(refused(json!([{ "address": "10.0.0.1", "port": 0 }]), &[]));
        assert!(refused(json!([{ "address": "10.0.0.1", "port": 70000 }]), &[]));
        assert!(refused(json!([{ "address": "10.0.0.1", "port": 1, "proto": "udp" }]), &[]), "unknown field");
        assert!(refused(json!([{ "address": "10.0.0.1", "port": 1 }, { "address": "10.0.0.1", "port": 1 }]), &[]));
        let many: Vec<serde_json::Value> = (1..=17).map(|p| json!({ "address": "10.0.0.1", "port": p })).collect();
        assert!(refused(json!(many), &[]));
        // No address of its own to filter on the host network, and an app has its own rules.
        assert!(refused(json!([]), &[("network", json!("host"))]));
        assert!(refused(json!([]), &[("restart", json!("always"))]));
        let mut data_host = spec();
        data_host["identity"] = json!("data");
        data_host["network"] = json!("host");
        assert!(parse_container_spec(&data_host).is_err());
    }

    #[test]
    fn hostile_network_settings_are_refused() {
        let own = [9u8; 32];
        let mut peer_default_route = network();
        if let Some(p) = peer_default_route.pointer_mut("/peers/0/allowed_ips") {
            *p = json!(["0.0.0.0/0"]);
        }
        let state = parse_desired_state(&doc(json!([]), peer_default_route, json!([])), Some(own))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.network.map(|n| n.peers.len()), Some(0), "a peer may not capture the default route");

        let mut own_subnet = network();
        if let Some(p) = own_subnet.pointer_mut("/peers/0/allowed_ips") {
            *p = json!(["10.96.7.0/24"]);
        }
        let state =
            parse_desired_state(&doc(json!([]), own_subnet, json!([])), Some(own)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.network.map(|n| n.peers.len()), Some(0));

        let mut public_overlay = network();
        if let Some(p) = public_overlay.pointer_mut("/overlay_cidr") {
            *p = json!("8.8.0.0/16");
        }
        let state = parse_desired_state(&doc(json!([]), public_overlay, json!([])), Some(own))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(state.network.is_none() && state.network_error.is_some());

        let mut hostname_endpoint = network();
        if let Some(p) = hostname_endpoint.pointer_mut("/peers/0/endpoint") {
            *p = json!("evil.example.com:51820");
        }
        let state = parse_desired_state(&doc(json!([]), hostname_endpoint, json!([])), Some(own))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.network.map(|n| n.peers.len()), Some(0));

        let state = parse_desired_state(&doc(json!([]), network(), json!([])), Some([7u8; 32]))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state.network.map(|n| n.peers.len()), Some(0), "own key is never a peer");
    }

    #[test]
    fn malformed_documents_are_rejected() {
        assert!(parse_desired_state(b"{}", None).is_err());
        assert!(parse_desired_state(b"not json", None).is_err());
        let many: Vec<_> = (0..1001).map(|_| json!({})).collect();
        assert!(parse_desired_state(&doc(json!(many), json!(null), json!([])), None).is_err());
    }

    #[test]
    fn cidr_math() {
        let net: Ipv4Net = "10.96.7.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(net.nth(1), Some(Ipv4Addr::new(10, 96, 7, 1)));
        assert_eq!(net.broadcast(), Ipv4Addr::new(10, 96, 7, 255));
        assert!(net.contains(Ipv4Addr::new(10, 96, 7, 200)));
        assert!(!net.contains(Ipv4Addr::new(10, 96, 8, 1)));
        assert!("10.96.7.1/24".parse::<Ipv4Net>().is_err(), "host bits must be zero");
        assert!("10.96.7.0/33".parse::<Ipv4Net>().is_err());
        let big: Ipv4Net = "10.96.0.0/12".parse().unwrap_or_else(|e| panic!("{e}"));
        assert!(big.contains_net(&net) && big.overlaps(&net) && net.overlaps(&big));
    }

    #[test]
    fn labels() {
        let mut ok = BTreeMap::new();
        ok.insert("region".to_owned(), "ap-southeast-3".to_owned());
        ok.insert("topology.example/zone".to_owned(), "a".to_owned());
        assert!(validate_labels(&ok).is_ok());
        for key in ["pool", "node_id", "oxarium.x", "Upper", "-x", ""] {
            let mut bad = BTreeMap::new();
            bad.insert(key.to_owned(), "v".to_owned());
            assert!(validate_labels(&bad).is_err(), "{key:?}");
        }
        let mut long = BTreeMap::new();
        long.insert("k".to_owned(), "v".repeat(64));
        assert!(validate_labels(&long).is_err());
    }

    #[test]
    fn uuids() {
        assert_eq!(parse_uuid("0193AAAA-bbbb-7ccc-8ddd-eeeeeeeeeeee").ok().as_deref(), Some(ID));
        assert!(parse_uuid("0193aaaa-bbbb-7ccc-8ddd-eeeeeeeeeee").is_err());
        assert!(parse_uuid("0193aaaa_bbbb-7ccc-8ddd-eeeeeeeeeeee").is_err());
        assert!(parse_uuid("../../../../etc/passwd/xxxxxxxxxxxxxxx").is_err());
    }

    #[test]
    fn prefetch_entries() {
        let pg = parse_prefetch(
            &serde_json::json!({ "image": "registry:5000/oxarium/postgres:18.7-1", "kind": "postgres" }),
        );
        assert!(pg.is_some_and(|p| p.postgres && !p.awaited && p.pull.is_none()));
        let app = parse_prefetch(&serde_json::json!({
            "image": "registry.example/acme/web@sha256:".to_owned() + &"ab".repeat(32), "kind": "app", "awaited": true,
            "image_pull": { "registry": "registry.example", "token": "t0k" } }));
        assert!(app.is_some_and(|p| !p.postgres && p.awaited && p.pull.is_some()));
        let elsewhere = parse_prefetch(&serde_json::json!({
            "image": "registry.example/acme/web:1", "kind": "app",
            "image_pull": { "registry": "evil.example", "token": "t0k" } }));
        assert!(elsewhere.is_some_and(|p| p.pull.is_none()), "a credential is only sent to the image's registry");
        assert!(
            parse_prefetch(&serde_json::json!({ "image": "registry.example/acme/web:1", "kind": "other" })).is_none()
        );
        assert!(parse_prefetch(&serde_json::json!({ "image": "NOT AN IMAGE", "kind": "app" })).is_none());
    }
}
