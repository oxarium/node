//! The spec of a `sandbox` instance, checked. No error quotes a value of a secret field.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::app::spec::{ImagePull, parse_image_pull, parse_secret_env};
use crate::secret::Secret;
use crate::validate::{
    ImageRef, Ipv4Net, MAX_CPU_MILLIS, MAX_MEMORY_BYTES, MIN_CPU_MILLIS, MIN_MEMORY_BYTES, ValidationError, check_env,
};

/// A path has no more, whichever side it comes from.
pub const MAX_PATH_BYTES: usize = 1024;
const MIN_DISK_BYTES: u64 = 16 << 20;
const MAX_BYTES: u64 = 1 << 40;
/// The first process, and what it starts.
const MIN_PIDS: u32 = 8;
const MAX_PIDS: u32 = 32_768;
const MAX_WEIGHT: u32 = 10_000;
pub const MAX_LIFETIME_S: u32 = 7 * 24 * 3600;
/// The public addresses of a fleet.
const MAX_CLOSED: usize = 8192;
const MAX_INGRESS: usize = 64;
const MAX_CONNECTIONS: u32 = 65_536;

/// What a sandbox is made of, and how long it may live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxSpec {
    pub image: ImageRef,
    pub image_pull: Option<ImagePull>,
    /// What the layers of the image may have together.
    pub image_max_bytes: u64,
    pub env: BTreeMap<String, String>,
    pub secret_env: BTreeMap<String, Secret>,
    /// Where its commands begin.
    pub folder: String,
    pub resources: Resources,
    pub weights: Weights,
    /// From the moment that it runs.
    pub lifetime_s: u32,
    pub network: Arc<Network>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    /// The most that it takes of the processors.
    pub cpu_millis: u32,
    pub memory_bytes: u64,
    /// What it can write, `/tmp` included.
    pub disk_bytes: u64,
    /// Processes and threads of each user in it.
    pub pids: u32,
}

/// The share that all sandboxes of the server have together while others want the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Weights {
    pub cpu: u32,
    pub io: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// `false`: nothing goes out, no question to the DNS either.
    pub internet: bool,
    /// What it never reaches, beside what no sandbox does.
    pub closed: Vec<Ipv4Net>,
    /// Who opens connections to it. Nobody else does.
    pub ingress_from: Vec<Ipv4Net>,
    /// At once, and new ones in a second.
    pub connections: u32,
    pub connections_per_s: u32,
}

/// Without the two secret members: a parser's error could quote them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    image: String,
    image_max_bytes: u64,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    folder: String,
    resources: RawResources,
    weights: Weights,
    lifetime_s: u64,
    network: RawNetwork,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawResources {
    cpu_millis: u64,
    memory_bytes: u64,
    disk_bytes: u64,
    pids: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    internet: bool,
    #[serde(default)]
    closed: Vec<String>,
    #[serde(default)]
    ingress_from: Vec<String>,
    connections: u64,
    connections_per_s: u64,
}

fn invalid(msg: impl Into<String>) -> ValidationError {
    ValidationError(msg.into())
}

fn small(field: &str, value: u64, min: u32, max: u32) -> Result<u32, ValidationError> {
    let value = u32::try_from(value).ok().filter(|v| (min..=max).contains(v));
    value.ok_or_else(|| invalid(format!("{field} must be between {min} and {max}")))
}

fn bytes(field: &str, value: u64, min: u64, max: u64) -> Result<u64, ValidationError> {
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(invalid(format!("{field} must be between {min} and {max} bytes")))
    }
}

/// Whether it may be a path: of the file system in a sandbox, whoever has said it.
pub fn is_path(path: &str) -> bool {
    (1..=MAX_PATH_BYTES).contains(&path.len()) && !path.chars().any(char::is_control)
}

fn nets(field: &str, list: Vec<String>, max: usize) -> Result<Vec<Ipv4Net>, ValidationError> {
    if list.len() > max {
        return Err(invalid(format!("network.{field} has more than {max} entries")));
    }
    let mut nets = Vec::with_capacity(list.len());
    for net in &list {
        nets.push(net.parse().map_err(|e| invalid(format!("network.{field}: {e}")))?);
    }
    nets.sort_unstable();
    nets.dedup();
    Ok(nets)
}

pub fn parse_sandbox_spec(value: &serde_json::Value) -> Result<SandboxSpec, ValidationError> {
    let mut plain = value.clone();
    let mut take = |name: &str| plain.as_object_mut().and_then(|o| o.remove(name)).filter(|v| !v.is_null());
    let (image_pull, secret_env) = (take("image_pull"), take("secret_env"));
    let raw: Raw = serde_json::from_value(plain).map_err(|e| invalid(format!("spec: {e}")))?;

    let image: ImageRef = raw.image.parse()?;
    let image_pull = image_pull.as_ref().map(parse_image_pull).transpose()?;
    if image_pull.as_ref().is_some_and(|pull| pull.registry != image.registry()) {
        return Err(invalid(format!("image_pull.registry is not the image's registry ({})", image.registry())));
    }
    let env = raw.env.unwrap_or_default();
    check_env(&env, false)?;
    let secret_env = secret_env.map(|v| parse_secret_env(&v, &env, false)).transpose()?.unwrap_or_default();
    if !raw.folder.starts_with('/') || !is_path(&raw.folder) {
        return Err(invalid("folder must be an absolute path without control characters, 1 KiB at most"));
    }
    let resources = Resources {
        cpu_millis: small("resources.cpu_millis", raw.resources.cpu_millis, MIN_CPU_MILLIS, MAX_CPU_MILLIS)?,
        memory_bytes: bytes("resources.memory_bytes", raw.resources.memory_bytes, MIN_MEMORY_BYTES, MAX_MEMORY_BYTES)?,
        disk_bytes: bytes("resources.disk_bytes", raw.resources.disk_bytes, MIN_DISK_BYTES, MAX_BYTES)?,
        pids: small("resources.pids", raw.resources.pids, MIN_PIDS, MAX_PIDS)?,
    };
    if [raw.weights.cpu, raw.weights.io].iter().any(|w| !(1..=MAX_WEIGHT).contains(w)) {
        return Err(invalid(format!("weights must be between 1 and {MAX_WEIGHT}")));
    }
    let network = Network {
        internet: raw.network.internet,
        closed: nets("closed", raw.network.closed, MAX_CLOSED)?,
        ingress_from: nets("ingress_from", raw.network.ingress_from, MAX_INGRESS)?,
        connections: small("network.connections", raw.network.connections, 1, MAX_CONNECTIONS)?,
        connections_per_s: small("network.connections_per_s", raw.network.connections_per_s, 1, MAX_CONNECTIONS)?,
    };
    Ok(SandboxSpec {
        image,
        image_pull,
        image_max_bytes: bytes("image_max_bytes", raw.image_max_bytes, 1, MAX_BYTES)?,
        env,
        secret_env,
        folder: raw.folder,
        resources,
        weights: raw.weights,
        lifetime_s: small("lifetime_s", raw.lifetime_s, 1, MAX_LIFETIME_S)?,
        network: Arc::new(network),
    })
}

#[cfg(test)]
pub mod tests {
    use serde_json::{Value, json};

    use super::*;

    const KEY: &str = "sk_live_51Hxxxxxxxxxxxxxxxx";
    const TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJub2RlIn0.c2lnbmF0dXJl";

    /// The example of the contract ("Sandboxes").
    pub fn sample() -> Value {
        json!({
            "image": format!("registry.example.com/python@sha256:{}", "a".repeat(64)),
            "image_pull": { "registry": "registry.example.com", "token": TOKEN },
            "image_max_bytes": 2_147_483_648_u64,
            "env": {}, "secret_env": { "API_KEY": KEY },
            "folder": "/work",
            "resources": { "cpu_millis": 1000, "memory_bytes": 536_870_912, "disk_bytes": 1_073_741_824, "pids": 512 },
            "weights": { "cpu": 10, "io": 10 },
            "lifetime_s": 900,
            "network": { "internet": true, "closed": ["203.0.113.5/32"], "ingress_from": ["10.90.0.3/32"],
                         "connections": 512, "connections_per_s": 100 }
        })
    }

    fn with(pointer: &str, value: Value) -> Value {
        let mut spec = sample();
        let (parent, name) = pointer.rsplit_once('/').unwrap_or(("", pointer));
        let object = spec.pointer_mut(parent).and_then(Value::as_object_mut);
        object.unwrap_or_else(|| panic!("no {parent}")).insert(name.to_owned(), value);
        spec
    }

    #[test]
    fn the_contracts_example_is_read() {
        let spec = parse_sandbox_spec(&sample()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.image_pull.as_ref().map(|p| p.token.expose()), Some(TOKEN));
        assert_eq!((spec.image_max_bytes, spec.folder.as_str(), spec.lifetime_s), (2 << 30, "/work", 900));
        assert_eq!(spec.secret_env.get("API_KEY").map(Secret::expose), Some(KEY));
        let Resources { cpu_millis, memory_bytes, disk_bytes, pids } = spec.resources;
        assert_eq!((cpu_millis, memory_bytes, disk_bytes, pids), (1000, 512 << 20, 1 << 30, 512));
        assert_eq!((spec.weights.cpu, spec.weights.io), (10, 10));
        let network = &spec.network;
        assert!(network.internet);
        assert_eq!((network.connections, network.connections_per_s), (512, 100));
        assert_eq!(network.closed.iter().map(ToString::to_string).collect::<Vec<_>>(), ["203.0.113.5/32"]);
        assert_eq!(network.ingress_from.iter().map(ToString::to_string).collect::<Vec<_>>(), ["10.90.0.3/32"]);
        let shown = format!("{spec:?}");
        assert!(!shown.contains(KEY) && !shown.contains(TOKEN), "{shown}");
    }

    #[test]
    fn what_may_be_missing() {
        let mut spec = sample();
        if let Some(object) = spec.as_object_mut() {
            // Sent until the sandbox runs, and not afterwards.
            object.remove("secret_env");
            object.remove("image_pull");
            object.remove("env");
            object["network"] = json!({ "internet": false, "connections": 1, "connections_per_s": 1 });
        }
        let spec = parse_sandbox_spec(&spec).unwrap_or_else(|e| panic!("{e}"));
        assert!(spec.secret_env.is_empty() && spec.env.is_empty() && spec.image_pull.is_none());
        assert!(spec.network.closed.is_empty() && spec.network.ingress_from.is_empty());
    }

    #[test]
    fn what_is_refused_says_which_field_it_is_and_no_secret() {
        let cases = [
            ("/image", json!("a b"), "image"),
            ("/image", json!(5), "spec"),
            ("/image_pull", json!({ "registry": "elsewhere.example.com", "token": TOKEN }), "image's registry"),
            ("/image_pull", json!(TOKEN), "image_pull"),
            ("/image_max_bytes", json!(0), "image_max_bytes"),
            ("/env", json!({ "A B": "x" }), "env"),
            ("/env", json!({ "API_KEY": "x" }), "API_KEY"),
            ("/secret_env", json!({ "KEY": 5 }), "KEY"),
            ("/secret_env", json!(KEY), "secret_env"),
            ("/folder", json!("work"), "folder"),
            ("/folder", json!("/a\nb"), "folder"),
            ("/folder", json!(format!("/{}", "a".repeat(1024))), "folder"),
            ("/resources/cpu_millis", json!(0), "cpu_millis"),
            ("/resources/memory_bytes", json!(1 << 20), "memory_bytes"),
            ("/resources/disk_bytes", json!(1), "disk_bytes"),
            ("/resources/pids", json!(0), "pids"),
            ("/resources/swap_bytes", json!(1), "swap_bytes"),
            ("/weights/cpu", json!(0), "weights"),
            ("/weights/io", json!(10_001), "weights"),
            ("/lifetime_s", json!(0), "lifetime_s"),
            ("/lifetime_s", json!(604_801), "lifetime_s"),
            ("/network/closed", json!(["203.0.113.5"]), "closed"),
            ("/network/ingress_from", json!(vec!["10.90.0.3/32"; 65]), "ingress_from"),
            ("/network/connections", json!(0), "connections"),
            ("/network/connections_per_s", json!(100_000), "connections_per_s"),
            ("/sandbox", json!("runc"), "sandbox"),
        ];
        for (pointer, value, says) in cases {
            let Err(e) = parse_sandbox_spec(&with(pointer, value.clone())) else { panic!("{pointer} {value}: taken") };
            assert!(e.0.contains(says), "{pointer} {value}: {e}");
            assert!(!e.0.contains(KEY) && !e.0.contains(TOKEN), "{pointer}: {e}");
        }
    }
}
