//! OCI / Docker image metadata: index → platform manifest → config, and the
//! layer chain id that names the unpacked snapshot. Pure functions over
//! bytes read from containerd's content store (bounded by the caller).

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const MEDIA_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MEDIA_DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
pub const MEDIA_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MEDIA_DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Descriptor {
    #[serde(rename = "mediaType", default)]
    pub media_type: String,
    pub digest: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub platform: Option<Platform>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Platform {
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub variant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Index {
    manifests: Vec<Descriptor>,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    config: Descriptor,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct ProcessConfig {
    #[serde(rename = "User", default)]
    pub user: Option<String>,
    #[serde(rename = "Env", default)]
    pub env: Option<Vec<String>>,
    #[serde(rename = "Entrypoint", default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    pub cmd: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    pub working_dir: Option<String>,
    #[serde(rename = "StopSignal", default)]
    pub stop_signal: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
struct RootFs {
    #[serde(default)]
    diff_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct ImageConfig {
    #[serde(default)]
    pub config: Option<ProcessConfig>,
    #[serde(default)]
    rootfs: RootFs,
}

impl ImageConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(bytes).map_err(|e| format!("image config: {e}"))
    }

    pub fn process(&self) -> ProcessConfig {
        self.config.clone().unwrap_or_default()
    }

    /// Chain id of the top layer (`identity.ChainID` in containerd).
    pub fn chain_id(&self) -> Result<String, String> {
        if self.rootfs.diff_ids.is_empty() {
            return Err("image has no layers".to_owned());
        }
        let mut chain = String::new();
        for diff in &self.rootfs.diff_ids {
            if !valid_digest(diff) {
                return Err(format!("invalid layer digest {diff:?}"));
            }
            chain = if chain.is_empty() {
                diff.clone()
            } else {
                format!("sha256:{}", data_encoding::HEXLOWER.encode(&Sha256::digest(format!("{chain} {diff}"))))
            };
        }
        Ok(chain)
    }
}

pub fn valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// GOARCH-style name of this machine.
pub fn host_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "s390x" => "s390x",
        "powerpc64" => "ppc64le",
        "riscv64" => "riscv64",
        other => other,
    }
}

pub fn is_index(media_type: &str) -> bool {
    media_type == MEDIA_OCI_INDEX || media_type == MEDIA_DOCKER_LIST
}

/// What a blob turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolved {
    /// Follow this manifest descriptor.
    Manifest(Descriptor),
    /// Read this config descriptor.
    Config(Descriptor),
}

/// Interprets an index or a manifest. Media types in the blob win over the
/// descriptor's (some registries omit one of them).
pub fn resolve_blob(media_type: &str, bytes: &[u8], arch: &str) -> Result<Resolved, String> {
    let declared: Option<String> = serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.get("mediaType").and_then(|m| m.as_str()).map(str::to_owned));
    let media_type = declared.as_deref().unwrap_or(media_type);
    let looks_like_index = is_index(media_type)
        || serde_json::from_slice::<serde_json::Value>(bytes).ok().is_some_and(|v| v.get("manifests").is_some());
    if looks_like_index {
        let index: Index = serde_json::from_slice(bytes).map_err(|e| format!("image index: {e}"))?;
        let wanted_variant = if arch == "arm64" { Some("v8") } else { None };
        let choice = index
            .manifests
            .iter()
            .filter(|m| valid_digest(&m.digest))
            .filter(|m| m.platform.as_ref().is_some_and(|p| p.os == "linux" && p.architecture == arch))
            .max_by_key(|m| {
                let variant = m.platform.as_ref().and_then(|p| p.variant.as_deref());
                // Prefer an exact variant, then no variant.
                match (variant, wanted_variant) {
                    (Some(v), Some(w)) if v == w => 2,
                    (None, _) => 1,
                    _ => 0,
                }
            })
            .ok_or_else(|| format!("image has no linux/{arch} manifest"))?;
        return Ok(Resolved::Manifest(choice.clone()));
    }
    let manifest: Manifest = serde_json::from_slice(bytes).map_err(|e| format!("image manifest: {e}"))?;
    if !valid_digest(&manifest.config.digest) {
        return Err("image manifest has an invalid config digest".to_owned());
    }
    Ok(Resolved::Config(manifest.config))
}

/// Parsed `User` of an image config.
#[derive(Debug, PartialEq, Eq)]
pub enum ImageUser {
    Ids { uid: u32, gid: Option<u32> },
    Named { user: String, group: Option<String> },
}

pub fn parse_user(user: Option<&str>) -> ImageUser {
    let user = user.map(str::trim).unwrap_or("");
    if user.is_empty() {
        return ImageUser::Ids { uid: 0, gid: Some(0) };
    }
    let (u, g) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    match (u.parse::<u32>(), g.map(str::parse::<u32>)) {
        (Ok(uid), None) => ImageUser::Ids { uid, gid: None },
        (Ok(uid), Some(Ok(gid))) => ImageUser::Ids { uid, gid: Some(gid) },
        _ => ImageUser::Named { user: u.to_owned(), group: g.map(str::to_owned) },
    }
}

/// Looks a user (name or uid) up in `/etc/passwd` content: `(uid, gid)`.
pub fn lookup_passwd(passwd: &str, user: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 || fields[0].starts_with('#') {
            return None;
        }
        let uid: u32 = fields[2].parse().ok()?;
        let gid: u32 = fields[3].parse().ok()?;
        (fields[0] == user || fields[2] == user).then_some((uid, gid))
    })
}

/// Looks a group (name or gid) up in `/etc/group` content.
pub fn lookup_group(group: &str, name: &str) -> Option<u32> {
    group.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 3 {
            return None;
        }
        let gid: u32 = fields[2].parse().ok()?;
        (fields[0] == name || fields[2] == name).then_some(gid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn chain_id_matches_containerd() {
        let cfg = ImageConfig { config: None, rootfs: RootFs { diff_ids: vec![D1.into()] } };
        assert_eq!(cfg.chain_id().ok().as_deref(), Some(D1));
        let cfg = ImageConfig { config: None, rootfs: RootFs { diff_ids: vec![D1.into(), D2.into()] } };
        let expected =
            format!("sha256:{}", data_encoding::HEXLOWER.encode(&Sha256::digest(format!("{D1} {D2}").as_bytes())));
        assert_eq!(cfg.chain_id().ok(), Some(expected));
        assert!(ImageConfig::default().chain_id().is_err());
    }

    #[test]
    fn index_selects_the_host_platform() {
        let index = serde_json::json!({
            "mediaType": MEDIA_OCI_INDEX,
            "manifests": [
                { "mediaType": MEDIA_OCI_MANIFEST, "digest": D1, "size": 1, "platform": { "architecture": "arm64", "os": "linux", "variant": "v8" } },
                { "mediaType": MEDIA_OCI_MANIFEST, "digest": D2, "size": 1, "platform": { "architecture": "amd64", "os": "linux" } },
                { "mediaType": MEDIA_OCI_MANIFEST, "digest": D1, "size": 1, "platform": { "architecture": "unknown", "os": "unknown" } }
            ]
        });
        let bytes = serde_json::to_vec(&index).unwrap_or_default();
        match resolve_blob(MEDIA_OCI_INDEX, &bytes, "amd64") {
            Ok(Resolved::Manifest(d)) => assert_eq!(d.digest, D2),
            other => panic!("{other:?}"),
        }
        match resolve_blob(MEDIA_OCI_INDEX, &bytes, "arm64") {
            Ok(Resolved::Manifest(d)) => assert_eq!(d.digest, D1),
            other => panic!("{other:?}"),
        }
        assert!(resolve_blob(MEDIA_OCI_INDEX, &bytes, "s390x").is_err());
    }

    #[test]
    fn manifest_leads_to_config() {
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_DOCKER_MANIFEST,
            "config": { "mediaType": "application/vnd.docker.container.image.v1+json", "digest": D1, "size": 10 },
            "layers": []
        });
        let bytes = serde_json::to_vec(&manifest).unwrap_or_default();
        assert!(matches!(resolve_blob("", &bytes, "amd64"), Ok(Resolved::Config(d)) if d.digest == D1));
    }

    #[test]
    fn users() {
        assert_eq!(parse_user(None), ImageUser::Ids { uid: 0, gid: Some(0) });
        assert_eq!(parse_user(Some("1000")), ImageUser::Ids { uid: 1000, gid: None });
        assert_eq!(parse_user(Some("1000:50")), ImageUser::Ids { uid: 1000, gid: Some(50) });
        assert_eq!(parse_user(Some("node")), ImageUser::Named { user: "node".into(), group: None });
        let passwd = "root:x:0:0:root:/root:/bin/sh\nnode:x:1000:1000::/home/node:/bin/sh\n";
        assert_eq!(lookup_passwd(passwd, "node"), Some((1000, 1000)));
        assert_eq!(lookup_passwd(passwd, "nobody"), None);
        assert_eq!(lookup_group("staff:x:50:node\n", "staff"), Some(50));
    }
}
