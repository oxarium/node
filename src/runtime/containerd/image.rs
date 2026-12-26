//! OCI / Docker image metadata: index → platform manifest → config, and the
//! layer chain id that names the unpacked snapshot. Pure functions over
//! bytes read from containerd's content store (bounded by the caller).
//!
//! Whoever made the image wrote them. Only the fields that are used are
//! read, everything else is skipped where it stands, and of a list no more
//! is held than its use needs: so they take about their own length in
//! memory, whatever is in them.

use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use super::spec::ProcessIdentity;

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

impl Descriptor {
    /// How well a manifest of an index fits this machine: an exact variant,
    /// then none, then another one; `None` for one of another platform.
    fn fit(&self, arch: &str) -> Option<u8> {
        let platform = self.platform.as_ref().filter(|p| p.os == "linux" && p.architecture == arch)?;
        if !valid_digest(&self.digest) {
            return None;
        }
        Some(match platform.variant.as_deref() {
            Some("v8") if arch == "arm64" => 2,
            None => 1,
            Some(_) => 0,
        })
    }
}

/// An index or a manifest: its three fields that are used, as they stand in it.
#[derive(Deserialize)]
struct Blob<'a> {
    #[serde(rename = "mediaType", default, borrow)]
    media_type: Option<&'a RawValue>,
    #[serde(default, borrow)]
    manifests: Option<&'a RawValue>,
    #[serde(default, borrow)]
    config: Option<&'a RawValue>,
}

/// The manifest of an index for `arch`. Of all its entries only the best so far is held.
struct Choice<'a> {
    arch: &'a str,
}

impl<'de> DeserializeSeed<'de> for Choice<'_> {
    type Value = Option<Descriptor>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Choice<'_> {
    type Value = Option<Descriptor>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of manifests")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
        let mut best: Option<(u8, Descriptor)> = None;
        while let Some(entry) = entries.next_element::<Descriptor>()? {
            if let Some(fit) = entry.fit(self.arch)
                && best.as_ref().is_none_or(|(so_far, _)| fit >= *so_far)
            {
                best = Some((fit, entry));
            }
        }
        Ok(best.map(|(_, entry)| entry))
    }
}

/// The layers' digests, up to the first that is none: `chain_id` refuses the image there.
fn digests<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    struct Digests;

    impl<'de> Visitor<'de> for Digests {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of digests")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
            let mut digests = Vec::new();
            while let Some(digest) = entries.next_element::<String>()? {
                let valid = valid_digest(&digest);
                digests.push(digest);
                if !valid {
                    while entries.next_element::<IgnoredAny>()?.is_some() {}
                    break;
                }
            }
            Ok(digests)
        }
    }

    deserializer.deserialize_seq(Digests)
}

/// What an image may bring itself for its process: as much as the environment from the console may be.
const MAX_PROCESS_BYTES: usize = 256 * 1024;

/// A text of an environment or a command as the kernel counts it: with its end, and its place in the list.
fn cost(text: &str) -> usize {
    text.len() + 9
}

/// A list of texts. One that is too large by itself ([`ProcessConfig::check_size`]) is not held to its end.
fn texts<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<String>>, D::Error> {
    struct Texts;

    impl<'de> Visitor<'de> for Texts {
        type Value = Option<Vec<String>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of texts")
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
            let (mut texts, mut bytes) = (Vec::new(), 0);
            while let Some(text) = entries.next_element::<String>()? {
                bytes += cost(&text);
                texts.push(text);
                if bytes > MAX_PROCESS_BYTES {
                    while entries.next_element::<IgnoredAny>()?.is_some() {}
                    break;
                }
            }
            Ok(Some(texts))
        }
    }

    deserializer.deserialize_any(Texts)
}

/// The start of `text`, for an error message.
pub(super) fn start(text: &str) -> String {
    text.chars().take(200).collect()
}

fn unreadable(what: &str, e: &serde_json::Error) -> String {
    // The parser quotes what it did not expect.
    format!("{what}: {}", start(&e.to_string()))
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct ProcessConfig {
    #[serde(rename = "User", default)]
    pub user: Option<String>,
    #[serde(rename = "Env", default, deserialize_with = "texts")]
    pub env: Option<Vec<String>>,
    #[serde(rename = "Entrypoint", default, deserialize_with = "texts")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default, deserialize_with = "texts")]
    pub cmd: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    pub working_dir: Option<String>,
    #[serde(rename = "StopSignal", default)]
    pub stop_signal: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
struct RootFs {
    #[serde(default, deserialize_with = "digests")]
    diff_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct ImageConfig {
    #[serde(default)]
    pub config: Option<ProcessConfig>,
    #[serde(default)]
    rootfs: RootFs,
}

impl ProcessConfig {
    /// Refuses an image that brings more for its process than a container may get. All of it goes into the
    /// container's spec, which containerd holds and hands out with every answer about the container.
    pub fn check_size(&self) -> Result<(), String> {
        let lists = [&self.env, &self.entrypoint, &self.cmd].into_iter().flatten().flatten();
        let texts = [&self.user, &self.working_dir, &self.stop_signal].into_iter().flatten();
        if lists.chain(texts).map(|text| cost(text)).sum::<usize>() > MAX_PROCESS_BYTES {
            return Err("image_env_too_large: what the image brings itself (its environment, entrypoint and command) \
                        is larger than 256 KiB in total"
                .to_owned());
        }
        Ok(())
    }
}

impl ImageConfig {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(bytes).map_err(|e| unreadable("image config", &e))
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
                return Err(format!("invalid layer digest {:?}", start(diff)));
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
    let blob: Blob<'_> = serde_json::from_slice(bytes).map_err(|e| unreadable("image manifest", &e))?;
    let declared: Option<String> = blob.media_type.and_then(|m| serde_json::from_str(m.get()).ok());
    if is_index(declared.as_deref().unwrap_or(media_type)) || blob.manifests.is_some() {
        let manifests = blob.manifests.ok_or("image index: it lists no manifests")?;
        let choice = Choice { arch }
            .deserialize(&mut serde_json::Deserializer::from_str(manifests.get()))
            .map_err(|e| unreadable("image index", &e))?;
        return choice.map(Resolved::Manifest).ok_or_else(|| format!("image has no linux/{arch} manifest"));
    }
    let config = blob.config.ok_or("image manifest: it names no config")?;
    let config: Descriptor = serde_json::from_str(config.get()).map_err(|e| unreadable("image manifest", &e))?;
    if !valid_digest(&config.digest) {
        return Err("image manifest has an invalid config digest".to_owned());
    }
    Ok(Resolved::Config(config))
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

/// Whom a container runs as, before its image is asked.
#[derive(Debug, PartialEq, Eq)]
pub enum Whom {
    /// As a service from a repository has it: a number without a group has the group of the
    /// same number.
    Plain(ImageUser),
    /// `<user>[:<group>]` as Docker reads it, names or numbers, and groups besides. A user
    /// without a group has the one of `/etc/passwd`, else 0, and those that `/etc/group` has it in.
    AsDocker { user: String, groups: Vec<String> },
}

impl Whom {
    /// Whether the image's `/etc/passwd` and `/etc/group` are needed to find it.
    pub fn is_in_image(&self) -> bool {
        !matches!(self, Self::Plain(ImageUser::Ids { .. }))
    }

    pub fn find(&self, passwd: &str, groups: &str) -> Result<ProcessIdentity, String> {
        let unknown = |user: &str| format!("unknown_user: {:?} is not in the image's /etc/passwd", start(user));
        let group_id = |group: &str| match group.parse::<u32>() {
            Ok(gid) => Ok(gid),
            Err(_) => lookup_group(groups, group).ok_or_else(|| format!("unknown_group: {:?}", start(group))),
        };
        match self {
            Self::Plain(ImageUser::Ids { uid, gid }) => Ok(ProcessIdentity::new(*uid, gid.unwrap_or(*uid))),
            Self::Plain(ImageUser::Named { user, group }) => {
                let (_, uid, gid) = lookup_passwd(passwd, user).ok_or_else(|| unknown(user))?;
                Ok(ProcessIdentity::new(uid, group.as_deref().map_or(Ok(gid), group_id)?))
            }
            Self::AsDocker { user, groups: further } => {
                let (user, group) = match user.split_once(':') {
                    Some((user, group)) => (user, Some(group)),
                    None => (user.as_str(), None),
                };
                let user = if user.is_empty() { "0" } else { user };
                let entry = lookup_passwd(passwd, user);
                let (uid, gid) = match entry {
                    Some((_, uid, gid)) => (uid, gid),
                    None => (user.parse::<u32>().map_err(|_| unknown(user))?, 0),
                };
                let mut besides = match (entry, group) {
                    (Some((name, ..)), None) => groups_of(groups, name),
                    _ => Vec::new(),
                };
                for group in further {
                    besides.push(group_id(group)?);
                }
                let gid = group.map_or(Ok(gid), group_id)?;
                besides.sort_unstable();
                besides.dedup();
                besides.retain(|other| *other != gid);
                Ok(ProcessIdentity { uid, gid, groups: besides })
            }
        }
    }
}

/// The groups that list a user.
fn groups_of(group: &str, user: &str) -> Vec<u32> {
    // More than any image has; the kernel takes 65,536.
    const MAX: usize = 1024;
    let listed = |line: &str| {
        let mut fields = line.split(':').skip(2);
        let gid = fields.next()?.parse::<u32>().ok()?;
        fields.next()?.split(',').any(|name| name.trim() == user).then_some(gid)
    };
    group.lines().filter_map(listed).take(MAX).collect()
}

/// Looks a user (name or uid) up in `/etc/passwd` content: `(name, uid, gid)`.
pub fn lookup_passwd<'a>(passwd: &'a str, user: &str) -> Option<(&'a str, u32, u32)> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 || fields[0].starts_with('#') {
            return None;
        }
        let uid: u32 = fields[2].parse().ok()?;
        let gid: u32 = fields[3].parse().ok()?;
        (fields[0] == user || fields[2] == user).then_some((fields[0], uid, gid))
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

    /// Fields that nobody uses, in every place, with everything JSON knows.
    #[test]
    fn unknown_fields_are_skipped() {
        let more = serde_json::json!([{ "a": [1, null, true, "x"], "b": { "c": {} } }, 1.5e300, "\u{1F600}", []]);
        let descriptor = |digest: &str, platform: serde_json::Value| {
            serde_json::json!({ "mediaType": MEDIA_OCI_MANIFEST, "digest": digest, "size": 1, "platform": platform,
                                "annotations": more, "data": more, "urls": more, "artifactType": more })
        };
        let amd64 = serde_json::json!({ "architecture": "amd64", "os": "linux", "os.version": more, "features": more });
        let other = serde_json::json!({ "architecture": "amd64", "os": "windows", "os.version": "10" });
        let index = serde_json::json!({
            "schemaVersion": more, "mediaType": MEDIA_OCI_INDEX, "annotations": more, "subject": more, "config": more,
            "manifests": [descriptor(D1, other), descriptor(D2, amd64.clone()), descriptor("no digest", amd64.clone())],
        });
        match resolve_blob("", &serde_json::to_vec(&index).unwrap_or_default(), "amd64") {
            Ok(Resolved::Manifest(d)) => assert_eq!((d.digest.as_str(), d.size), (D2, 1)),
            found => panic!("{found:?}"),
        }
        let manifest = serde_json::json!({
            "schemaVersion": 2, "mediaType": more, "config": descriptor(D1, amd64), "layers": more,
            "annotations": more, "subject": more,
        });
        match resolve_blob(MEDIA_OCI_MANIFEST, &serde_json::to_vec(&manifest).unwrap_or_default(), "amd64") {
            Ok(Resolved::Config(d)) => assert_eq!(d.digest, D1),
            found => panic!("{found:?}"),
        }
        let config = serde_json::json!({
            "architecture": more, "os": more, "history": more, "container_config": more, "created": more,
            "config": { "User": "1000", "Env": ["A=b"], "Cmd": ["/x"], "Entrypoint": null, "WorkingDir": "/w",
                        "Labels": more, "Volumes": more, "ExposedPorts": more, "Healthcheck": more },
            "rootfs": { "type": more, "diff_ids": [D1], "base": more },
        });
        let config = ImageConfig::parse(&serde_json::to_vec(&config).unwrap_or_default());
        let config = config.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.chain_id().ok().as_deref(), Some(D1));
        let expected = ProcessConfig {
            user: Some("1000".into()),
            env: Some(vec!["A=b".into()]),
            entrypoint: None,
            cmd: Some(vec!["/x".into()]),
            working_dir: Some("/w".into()),
            stop_signal: None,
        };
        assert_eq!(config.process(), expected);
    }

    #[test]
    fn what_an_image_brings_for_its_process_has_a_limit() {
        let parsed = |config: serde_json::Value| {
            let bytes = serde_json::to_vec(&serde_json::json!({ "config": config })).unwrap_or_default();
            ImageConfig::parse(&bytes).unwrap_or_else(|e| panic!("{e}")).process()
        };
        let env = |bytes: usize| vec![format!("A={}", "x".repeat(bytes - 2 - 9))];
        assert_eq!(parsed(serde_json::json!({ "Env": env(MAX_PROCESS_BYTES) })).check_size(), Ok(()));
        assert!(parsed(serde_json::json!({ "Env": env(MAX_PROCESS_BYTES + 1) })).check_size().is_err());
        // All of it together.
        let third = MAX_PROCESS_BYTES / 3;
        let all = |more: usize| {
            let config = serde_json::json!({ "Env": env(third), "Entrypoint": env(third), "Cmd": env(third + more) });
            parsed(config).check_size()
        };
        assert_eq!(all(0), Ok(()));
        assert!(all(2).is_err_and(|e| e.starts_with("image_env_too_large: ")));
        assert!(parsed(serde_json::json!({ "WorkingDir": "/".repeat(MAX_PROCESS_BYTES) })).check_size().is_err());
        // What is refused is not held.
        let many = parsed(serde_json::json!({ "Cmd": vec![""; 1 << 20] }));
        assert!(many.check_size().is_err());
        assert_eq!(many.cmd.map(|cmd| cmd.len()), Some(MAX_PROCESS_BYTES / 9 + 1));
        assert_eq!(ProcessConfig::default().check_size(), Ok(()));
    }

    #[test]
    fn what_is_missing_or_wrong_is_said_in_a_few_words() {
        let said = |blob: serde_json::Value| {
            let e = resolve_blob("", &serde_json::to_vec(&blob).unwrap_or_default(), "amd64").err().unwrap_or_default();
            assert!(!e.is_empty() && e.len() < 400, "{} bytes", e.len());
            e
        };
        assert_eq!(said(serde_json::json!({ "mediaType": MEDIA_OCI_INDEX })), "image index: it lists no manifests");
        assert_eq!(said(serde_json::json!({ "layers": [] })), "image manifest: it names no config");
        said(serde_json::json!([]));
        let long = "x".repeat(1 << 20);
        said(serde_json::json!({ "config": long }));
        said(serde_json::json!({ "config": { "digest": D1, "size": long } }));
        said(serde_json::json!({ "manifests": [{ "digest": 7 }] }));
        let layers = serde_json::json!({ "rootfs": { "diff_ids": [D1, long, 7, {}] } });
        let config = ImageConfig::parse(&serde_json::to_vec(&layers).unwrap_or_default());
        let e = config.unwrap_or_else(|e| panic!("{e}")).chain_id().err().unwrap_or_default();
        assert!(e.starts_with("invalid layer digest") && e.len() < 400, "{} bytes", e.len());
    }

    #[test]
    fn users() {
        assert_eq!(parse_user(None), ImageUser::Ids { uid: 0, gid: Some(0) });
        assert_eq!(parse_user(Some("1000")), ImageUser::Ids { uid: 1000, gid: None });
        assert_eq!(parse_user(Some("1000:50")), ImageUser::Ids { uid: 1000, gid: Some(50) });
        assert_eq!(parse_user(Some("node")), ImageUser::Named { user: "node".into(), group: None });
        let passwd = "root:x:0:0:root:/root:/bin/sh\nnode:x:1000:1000::/home/node:/bin/sh\n";
        assert_eq!(lookup_passwd(passwd, "node"), Some(("node", 1000, 1000)));
        assert_eq!(lookup_passwd(passwd, "nobody"), None);
        assert_eq!(lookup_group("staff:x:50:node\n", "staff"), Some(50));
        for (user, uid, gid) in [("1000", 1000, 1000), ("0", 0, 0), ("1000:50", 1000, 50), ("node", 1000, 1000)] {
            let found = Whom::Plain(parse_user(Some(user))).find(passwd, "staff:x:50:node\n");
            assert_eq!(found, Ok(ProcessIdentity::new(uid, gid)), "{user}");
        }
    }

    #[test]
    fn an_app_has_the_user_that_docker_finds() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nnode:x:1000:50::/home/node:/bin/sh\n";
        let groups = "root:x:0:root\nadm:x:4:root, node\nvideo:x:44:other,node\nstaff:x:50:\n";
        let find = |user: &str, besides: &[&str]| {
            let besides = besides.iter().map(|group| (*group).to_owned()).collect();
            let found = Whom::AsDocker { user: user.to_owned(), groups: besides }.find(passwd, groups)?;
            Ok::<_, String>((found.uid, found.gid, found.groups))
        };
        for (user, uid, gid, listed) in [
            ("node", 1000, 50, vec![4, 44]),
            ("1000", 1000, 50, vec![4, 44]),
            ("node:adm", 1000, 4, vec![]),
            ("node:7", 1000, 7, vec![]),
            ("1234", 1234, 0, vec![]),
            ("1234:staff", 1234, 50, vec![]),
            ("", 0, 0, vec![4]),
            (":50", 0, 50, vec![]),
        ] {
            assert_eq!(find(user, &[]), Ok((uid, gid, listed)), "{user}");
        }
        assert_eq!(find("1234", &["staff", "7", "0", "50"]), Ok((1234, 0, vec![7, 50])));
        for (user, besides, error) in [
            ("nobody", None, "unknown_user"),
            ("node:none", None, "unknown_group"),
            ("node", Some("none"), "unknown_group"),
        ] {
            let e = find(user, besides.as_slice()).err().unwrap_or_default();
            assert!(e.starts_with(error), "{user}: {e}");
        }
    }
}
