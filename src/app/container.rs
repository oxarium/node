//! What a container of an app from a compose file has beyond that of a service from a repository
//! (contract: `fleet-protocol.md` "Containers of apps").

use std::collections::BTreeSet;

use serde::Deserialize;
use sha2::Sha256;

use super::spec::put;
use crate::validate::{ValidationError, parse_uuid};

const MAX_VOLUMES: usize = 32;
const MAX_PATH_BYTES: usize = 1024;
const MAX_NAME_BYTES: usize = 255;

fn invalid(msg: impl Into<String>) -> ValidationError {
    ValidationError(msg.into())
}

/// A directory that outlives the container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub id: String,
    pub path: String,
    pub read_only: bool,
    /// While it is empty it takes over what the image has at `path`.
    pub copy: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Container {
    /// By `path`, which no two share.
    pub volumes: Vec<Volume>,
}

/// The fields as they arrive.
#[derive(Default)]
pub struct RawContainer {
    pub volumes: Option<Vec<RawVolume>>,
}

impl RawContainer {
    pub fn any(&self) -> bool {
        self.volumes.is_some()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawVolume {
    id: String,
    path: String,
    #[serde(default)]
    read_only: Option<bool>,
    #[serde(default)]
    copy: Option<bool>,
}

/// The places in the container where something is mounted.
#[derive(Default)]
struct Places(BTreeSet<String>);

impl Places {
    /// Takes the place `path`: absolute, not `/` itself, free, and none that the agent or the
    /// runtime mounts itself. Returns it without empty components and `.`.
    fn take(&mut self, field: &str, path: &str) -> Result<String, ValidationError> {
        let shown: String = path.chars().take(64).collect();
        let names: Vec<&str> = path.split('/').filter(|name| !matches!(*name, "" | ".")).collect();
        let valid = path.starts_with('/')
            && path.len() <= MAX_PATH_BYTES
            && !path.chars().any(char::is_control)
            && names.iter().all(|name| *name != ".." && name.len() <= MAX_NAME_BYTES);
        let (true, Some(top)) = (valid, names.first()) else {
            return Err(invalid(format!("{field}: {shown:?} must be an absolute path below /, without \"..\"")));
        };
        let path = format!("/{}", names.join("/"));
        if matches!(*top, "proc" | "sys" | "dev")
            || matches!(path.as_str(), "/etc/hosts" | "/etc/hostname" | "/etc/resolv.conf")
        {
            return Err(invalid(format!("{field}: {shown:?} is the container's own")));
        }
        if !self.0.insert(path.clone()) {
            return Err(invalid(format!("{field}: something else is mounted at {shown:?}")));
        }
        Ok(path)
    }
}

impl Container {
    pub fn parse(raw: RawContainer) -> Result<Self, ValidationError> {
        let mut places = Places::default();
        let raw_volumes = raw.volumes.unwrap_or_default();
        if raw_volumes.len() > MAX_VOLUMES {
            return Err(invalid(format!("volumes has more than {MAX_VOLUMES} entries")));
        }
        let mut volumes = Vec::with_capacity(raw_volumes.len());
        for (i, v) in raw_volumes.into_iter().enumerate() {
            volumes.push(Volume {
                id: parse_uuid(&v.id).map_err(|e| invalid(format!("volumes[{i}].id: {e}")))?,
                path: places.take(&format!("volumes[{i}].path"), &v.path)?,
                read_only: v.read_only.unwrap_or(false),
                copy: v.copy.unwrap_or(true),
            });
        }
        volumes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self { volumes })
    }

    pub fn writes(&self) -> bool {
        self.volumes.iter().any(|v| !v.read_only)
    }

    /// Its part of [`super::spec::run_hash`]. Nothing of it: nothing is added, and a container
    /// that was made before these fields keeps its hash.
    pub fn hash_into(&self, h: &mut Sha256) {
        for v in &self.volumes {
            let access = if v.read_only { "ro" } else { "rw" };
            for part in ["volume", &v.id, &v.path, access, if v.copy { "copy" } else { "" }] {
                put(h, part.as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::app::spec::{run_hash, tests::sample};
    use crate::validate::{ContainerSpec, parse_container_spec};

    const ID: &str = "0193aaaa-bbbb-7ccc-8ddd-0000000000a1";

    fn with(key: &str, value: serde_json::Value) -> serde_json::Value {
        let mut v = sample();
        v[key] = value;
        v
    }

    fn parse(v: &serde_json::Value) -> ContainerSpec {
        parse_container_spec(v).unwrap_or_else(|e| panic!("{e}"))
    }

    fn container(spec: &ContainerSpec) -> &Container {
        spec.app.as_ref().map(|a| &a.container).unwrap_or_else(|| panic!("not an app"))
    }

    #[test]
    fn volumes_are_kept_by_their_places() {
        let spec = parse(&with(
            "volumes",
            json!([
                { "id": ID, "path": "/var//lib/./mysql/", "read_only": false },
                { "id": ID.to_uppercase(), "path": "/etc/app", "read_only": true, "copy": false },
            ]),
        ));
        let volume = |path: &str, read_only, copy| Volume { id: ID.to_owned(), path: path.to_owned(), read_only, copy };
        assert_eq!(container(&spec).volumes, [volume("/etc/app", true, false), volume("/var/lib/mysql", false, true)]);
        assert_eq!(container(&parse(&sample())), &Container::default());
        assert_eq!(container(&parse(&with("volumes", json!(null)))), &Container::default());
    }

    #[test]
    fn places_that_cannot_be_mounted_are_refused() {
        let at = |path: &str| json!({ "id": ID, "path": path });
        let cases = [
            json!([at("/")]),
            json!([at("//.")]),
            json!([at("data")]),
            json!([at("")]),
            json!([at("/data/../../etc")]),
            json!([at("/data\n")]),
            json!([at(&format!("/{}", "x".repeat(256)))]),
            json!([at(&"/x".repeat(600))]),
            json!([at("/proc")]),
            json!([at("/sys/fs/cgroup")]),
            json!([at("/dev/shm")]),
            json!([at("/etc/hosts")]),
            json!([at("/etc//resolv.conf")]),
            json!([at("/data"), at("/data/")]),
            json!([{ "id": "data", "path": "/data" }]),
            json!([{ "id": ID }]),
            json!([{ "id": ID, "path": "/data", "mode": "rw" }]),
            json!([{ "id": ID, "path": "/data", "read_only": "yes" }]),
            json!((0..33).map(|i| at(&format!("/v{i}"))).collect::<Vec<_>>()),
        ];
        for volumes in cases {
            assert!(parse_container_spec(&with("volumes", volumes.clone())).is_err(), "{volumes}");
        }
    }

    #[test]
    fn what_a_container_is_made_with_needs_a_new_one() {
        let mut seen = vec![run_hash(&parse(&sample()))];
        assert_eq!(run_hash(&parse(&with("volumes", json!([])))), seen[0], "nothing new: the hash of before");
        for (key, value) in [
            ("volumes", json!([{ "id": ID, "path": "/data" }])),
            ("volumes", json!([{ "id": ID, "path": "/data", "read_only": true }])),
            ("volumes", json!([{ "id": ID, "path": "/data", "copy": false }])),
            ("volumes", json!([{ "id": ID, "path": "/data2" }])),
        ] {
            let hash = run_hash(&parse(&with(key, value.clone())));
            assert!(!seen.contains(&hash), "{key}: {value}");
            seen.push(hash);
        }
    }
}
