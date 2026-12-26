//! What a container of an app from a compose file has beyond that of a service from a repository
//! (contract: `fleet-protocol.md` "Containers of apps").

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;

use data_encoding::BASE64;
use nix::sys::signal::Signal;
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::spec::{put, valid_group, valid_host_name};
use crate::secret::Secret;
use crate::validate::{ValidationError, parse_uuid};

const MAX_VOLUMES: usize = 32;
const MAX_TMPFS: usize = 16;
const MAX_TMPFS_BYTES: u64 = 1 << 40;
const MAX_GROUPS: usize = 32;
const MAX_NAMES: usize = 32;
const MAX_FILES: usize = 64;
/// All of a container's together.
const MAX_FILES_BYTES: usize = 512 * 1024;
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

/// A directory in memory. What is in it counts as memory of the container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tmpfs {
    pub path: String,
    /// `None`: as much as the container has.
    pub bytes: Option<u64>,
}

/// A file that comes with the spec. What it holds is a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub path: String,
    pub mode: u32,
    /// In base64, as it came.
    content: Secret,
}

impl File {
    pub fn bytes(&self) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let bytes = BASE64.decode(self.content.expose().as_bytes());
        bytes.map(Zeroizing::new).map_err(|e| std::io::Error::other(e.to_string()))
    }
}

/// The app that a container belongs to: its containers on this node reach each other on every
/// port and by their names. What has one comes from a compose file ([`Container::of_compose`]),
/// unless it only joins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stack {
    pub id: String,
    /// What the others call this container.
    pub names: Vec<String>,
    /// A service of the project's own code that gets into the network. Everything else about it is
    /// as without a stack.
    pub joins: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Container {
    /// `None`: its id.
    pub hostname: Option<String>,
    /// In place of the image's, as Docker reads it: `<user>[:<group>]`, names or numbers.
    pub user: Option<String>,
    /// Groups that the user is in besides, names or numbers.
    pub groups: Vec<String>,
    pub working_dir: Option<String>,
    /// Asks its first process to end. `None`: the image's in one of a compose file, else SIGTERM to all
    /// of them.
    pub stop_signal: Option<u32>,
    /// What `/dev/shm` holds at most.
    pub shm_bytes: Option<u64>,
    /// These, the volumes and the files each by `path`, which no two of all of them share.
    pub tmpfs: Vec<Tmpfs>,
    pub volumes: Vec<Volume>,
    /// Shared: they may be long, and the spec is copied often.
    pub files: Arc<[File]>,
    pub stack: Option<Stack>,
}

/// The fields as they arrive.
#[derive(Default)]
pub struct RawContainer {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub group_add: Option<Vec<String>>,
    pub working_dir: Option<String>,
    pub stop_signal: Option<String>,
    pub shm_bytes: Option<u64>,
    pub tmpfs: Option<Vec<RawTmpfs>>,
    pub volumes: Option<Vec<RawVolume>>,
    /// Read by hand, so that no parser error can quote a content.
    pub files: Option<Value>,
    pub stack: Option<RawStack>,
}

impl RawContainer {
    pub fn any(&self) -> bool {
        self.hostname.is_some()
            || self.user.is_some()
            || self.group_add.is_some()
            || self.working_dir.is_some()
            || self.stop_signal.is_some()
            || self.shm_bytes.is_some()
            || self.tmpfs.is_some()
            || self.volumes.is_some()
            || self.files.is_some()
            || self.stack.is_some()
    }

    /// See [`Container::of_compose`].
    pub fn of_compose(&self) -> bool {
        self.stack.as_ref().is_some_and(RawStack::of_compose)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStack {
    id: String,
    #[serde(default)]
    names: Option<Vec<String>>,
    #[serde(default)]
    joins: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTmpfs {
    path: String,
    #[serde(default)]
    bytes: Option<u64>,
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

/// As much of a text as an error shows.
fn shown(text: &str) -> String {
    text.chars().take(64).collect()
}

/// The path without empty components and `.`: absolute, and as it reads (no `..`).
fn absolute(field: &str, path: &str) -> Result<String, ValidationError> {
    let names: Vec<&str> = path.split('/').filter(|name| !matches!(*name, "" | ".")).collect();
    let valid = path.starts_with('/')
        && path.len() <= MAX_PATH_BYTES
        && !path.chars().any(char::is_control)
        && names.iter().all(|name| *name != ".." && name.len() <= MAX_NAME_BYTES);
    if !valid {
        return Err(invalid(format!("{field}: {:?} must be an absolute path without \"..\"", shown(path))));
    }
    Ok(format!("/{}", names.join("/")))
}

/// The places in the container where something is mounted.
#[derive(Default)]
struct Places(BTreeSet<String>);

impl Places {
    /// Takes the place `path`: [`absolute`], free, and none that the agent or the runtime mounts
    /// itself.
    fn take(&mut self, field: &str, path: &str) -> Result<String, ValidationError> {
        let place = absolute(field, path)?;
        let own = matches!(place.split('/').nth(1), None | Some("" | "proc" | "sys" | "dev"))
            || matches!(place.as_str(), "/etc/hosts" | "/etc/hostname" | "/etc/resolv.conf");
        if own {
            return Err(invalid(format!("{field}: {:?} is the container's own", shown(path))));
        }
        if !self.0.insert(place.clone()) {
            return Err(invalid(format!("{field}: something else is mounted at {:?}", shown(path))));
        }
        Ok(place)
    }
}

/// The name or the number of a user or a group.
fn valid_account(name: &str) -> bool {
    let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    (1..=64).contains(&name.len()) && name.bytes().all(valid)
}

fn valid_user(user: &str) -> bool {
    let (user, group) = user.split_once(':').map_or((user, None), |(user, group)| (user, Some(group)));
    valid_account(user) && group.is_none_or(valid_account)
}

fn valid_hostname(name: &str) -> bool {
    valid_account(name) && name.len() <= 63
}

/// The number of a signal: `SIGINT`, `INT`, `2` or `SIGRTMIN+3`.
pub fn signal(text: &str) -> Option<u32> {
    let text = text.to_ascii_uppercase();
    let name = text.strip_prefix("SIG").unwrap_or(&text);
    let number = if let Some(after) = name.strip_prefix("RTMIN") {
        let above = if after.is_empty() { 0 } else { after.strip_prefix('+')?.parse().ok()? };
        34u8.checked_add(above)?
    } else {
        match name.parse::<u8>() {
            Ok(number) => number,
            Err(_) => u8::try_from(Signal::from_str(&format!("SIG{name}")).ok()? as i32).ok()?,
        }
    };
    (1..=64).contains(&number).then_some(u32::from(number))
}

fn checked<T>(value: Option<T>, valid: impl Fn(&T) -> bool, must: &str) -> Result<Option<T>, ValidationError> {
    if value.as_ref().is_none_or(valid) { Ok(value) } else { Err(invalid(must)) }
}

fn no_more<T>(field: &str, list: Option<Vec<T>>, max: usize) -> Result<Vec<T>, ValidationError> {
    let list = list.unwrap_or_default();
    if list.len() > max { Err(invalid(format!("{field} has more than {max} entries"))) } else { Ok(list) }
}

/// `[{ "path", "content", "mode"? }]`. Errors tell a path, never a content.
fn parse_files(value: &Value, places: &mut Places) -> Result<Vec<File>, ValidationError> {
    let entries = value.as_array().ok_or_else(|| invalid("files must be a list"))?;
    if entries.len() > MAX_FILES {
        return Err(invalid(format!("files has more than {MAX_FILES} entries")));
    }
    let mut total = 0;
    let mut files = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let shape = || invalid(format!("files[{i}] must be {{ \"path\", \"content\", \"mode\"? }}, all of them text"));
        let object = entry.as_object().ok_or_else(shape)?;
        if object.keys().any(|key| !matches!(key.as_str(), "path" | "content" | "mode")) {
            return Err(shape());
        }
        let text = |key: &str| match object.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value.as_str().map(Some).ok_or_else(shape),
        };
        let (Some(path), Some(content)) = (text("path")?, text("content")?) else { return Err(shape()) };
        let path = places.take(&format!("files[{i}].path"), path)?;
        let mode = match text("mode")? {
            None => 0o444,
            Some(mode) => u32::from_str_radix(mode, 8)
                .ok()
                .filter(|mode| *mode <= 0o777)
                .ok_or_else(|| invalid(format!("files[{i}].mode must be octal, 0 to 0777")))?,
        };
        let content = Secret::new(content.to_owned());
        let file = File { path, mode, content };
        let bytes = file.bytes().map_err(|_| invalid(format!("files[{i}].content must be base64")))?;
        total += bytes.len();
        if total > MAX_FILES_BYTES {
            return Err(invalid(format!("files hold more than {} KiB together", MAX_FILES_BYTES / 1024)));
        }
        files.push(file);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

impl RawStack {
    pub fn of_compose(&self) -> bool {
        self.joins != Some(true)
    }
}

fn parse_stack(raw: RawStack) -> Result<Stack, ValidationError> {
    if !valid_group(&raw.id) {
        return Err(invalid("stack.id must be 1-64 characters of [A-Za-z0-9._:-]"));
    }
    let mut names = no_more("stack.names", raw.names, MAX_NAMES)?;
    if let Some(name) = names.iter().find(|name| !valid_host_name(name)) {
        return Err(invalid(format!("stack.names: {:?} is not a host name", shown(name))));
    }
    let joins = raw.joins.unwrap_or_default();
    if joins && !names.is_empty() {
        return Err(invalid("stack.names: one that joins has none"));
    }
    names.sort_unstable();
    names.dedup();
    Ok(Stack { id: raw.id, names, joins })
}

impl Container {
    pub fn parse(raw: RawContainer) -> Result<Self, ValidationError> {
        const ACCOUNT: &str = "1-64 characters of [A-Za-z0-9._-]";
        let groups = no_more("group_add", raw.group_add, MAX_GROUPS)?;
        if !groups.iter().all(|group| valid_account(group)) {
            return Err(invalid(format!("group_add: a name or a number is {ACCOUNT}")));
        }
        let stop_signal = match raw.stop_signal {
            None => None,
            Some(text) => {
                let wrong = || invalid(format!("stop_signal: {:?} is no signal", shown(&text)));
                Some(signal(&text).ok_or_else(wrong)?)
            }
        };
        let size = |bytes: &u64| (1..=MAX_TMPFS_BYTES).contains(bytes);

        let mut places = Places::default();
        let raw_tmpfs = no_more("tmpfs", raw.tmpfs, MAX_TMPFS)?;
        let mut tmpfs = Vec::with_capacity(raw_tmpfs.len());
        for (i, t) in raw_tmpfs.into_iter().enumerate() {
            tmpfs.push(Tmpfs {
                path: places.take(&format!("tmpfs[{i}].path"), &t.path)?,
                bytes: checked(t.bytes, size, "tmpfs: bytes must be between 1 and 1 TiB")?,
            });
        }
        let raw_volumes = no_more("volumes", raw.volumes, MAX_VOLUMES)?;
        let mut volumes = Vec::with_capacity(raw_volumes.len());
        for (i, v) in raw_volumes.into_iter().enumerate() {
            volumes.push(Volume {
                id: parse_uuid(&v.id).map_err(|e| invalid(format!("volumes[{i}].id: {e}")))?,
                path: places.take(&format!("volumes[{i}].path"), &v.path)?,
                read_only: v.read_only.unwrap_or(false),
                copy: v.copy.unwrap_or(true),
            });
        }
        let files = raw.files.as_ref().map(|files| parse_files(files, &mut places)).transpose()?.unwrap_or_default();
        tmpfs.sort_by(|a, b| a.path.cmp(&b.path));
        volumes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            hostname: checked(
                raw.hostname,
                |name| valid_hostname(name),
                "hostname must be 1-63 characters of [A-Za-z0-9._-]",
            )?,
            user: checked(
                raw.user,
                |user| valid_user(user),
                &format!("user must be <user>[:<group>], each {ACCOUNT}"),
            )?,
            groups,
            working_dir: raw.working_dir.map(|dir| absolute("working_dir", &dir)).transpose()?,
            stop_signal,
            shm_bytes: checked(raw.shm_bytes, size, "shm_bytes must be between 1 and 1 TiB")?,
            tmpfs,
            volumes,
            files: files.into(),
            stack: raw.stack.map(parse_stack).transpose()?,
        })
    }

    pub fn writes(&self) -> bool {
        self.volumes.iter().any(|v| !v.read_only)
    }

    /// Whether it comes from a compose file: what its image says of the user and the stop signal
    /// means what it means in Docker.
    pub fn of_compose(&self) -> bool {
        self.stack.as_ref().is_some_and(|stack| !stack.joins)
    }

    /// Its part of [`super::spec::run_hash`]. Nothing of it: nothing is added, and a container
    /// that was made before these fields keeps its hash. Of the stack only that it comes from one:
    /// the id and the names change in place, and so does it for one that joins.
    pub fn hash_into(&self, h: &mut Sha256) {
        if self.of_compose() {
            put(h, b"stack");
        }
        for (field, value) in [("hostname", &self.hostname), ("user", &self.user), ("working_dir", &self.working_dir)] {
            for part in value.iter().flat_map(|value| [field, value]) {
                put(h, part.as_bytes());
            }
        }
        for group in &self.groups {
            put(h, b"group");
            put(h, group.as_bytes());
        }
        for (field, value) in [("stop_signal", self.stop_signal.map(u64::from)), ("shm", self.shm_bytes)] {
            if let Some(value) = value {
                put(h, field.as_bytes());
                put(h, &value.to_be_bytes());
            }
        }
        for t in &self.tmpfs {
            for part in [b"tmpfs".as_slice(), t.path.as_bytes(), &t.bytes.unwrap_or(0).to_be_bytes()] {
                put(h, part);
            }
        }
        for v in &self.volumes {
            let access = if v.read_only { "ro" } else { "rw" };
            for part in ["volume", &v.id, &v.path, access, if v.copy { "copy" } else { "" }] {
                put(h, part.as_bytes());
            }
        }
        for f in self.files.iter() {
            for part in ["file", &f.path, &format!("{:o}", f.mode), f.content.expose()] {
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
    fn the_fields_of_a_compose_file_are_taken() {
        let mut v = sample();
        for (key, value) in [
            ("hostname", json!("db_1.local")),
            ("user", json!("1000:www-data")),
            ("group_add", json!(["44", "video"])),
            ("working_dir", json!("/srv//app/")),
            ("stop_signal", json!("SIGQUIT")),
            ("shm_bytes", json!(268_435_456)),
            ("tmpfs", json!([{ "path": "/tmp" }, { "path": "/run/x/", "bytes": 4096 }])),
            ("files", json!([{ "path": "/b", "content": "aGk=" }, { "path": "/a", "content": "", "mode": "0500" }])),
            ("stack", json!({ "id": "env:1", "names": ["db", "WP_db", "db"] })),
        ] {
            v[key] = value;
        }
        let text = |text: &str| Some(text.to_owned());
        let file = |path: &str, mode, content: &str| File {
            path: path.to_owned(),
            mode,
            content: Secret::new(content.to_owned()),
        };
        assert_eq!(
            container(&parse(&v)),
            &Container {
                hostname: text("db_1.local"),
                user: text("1000:www-data"),
                groups: vec!["44".to_owned(), "video".to_owned()],
                working_dir: text("/srv/app"),
                stop_signal: Some(3),
                shm_bytes: Some(256 << 20),
                tmpfs: vec![
                    Tmpfs { path: "/run/x".to_owned(), bytes: Some(4096) },
                    Tmpfs { path: "/tmp".to_owned(), bytes: None },
                ],
                volumes: vec![],
                files: [file("/a", 0o500, ""), file("/b", 0o444, "aGk=")].into(),
                stack: Some(Stack {
                    id: "env:1".to_owned(),
                    names: vec!["WP_db".to_owned(), "db".to_owned()],
                    joins: false,
                }),
            }
        );
        let hi = container(&parse(&v)).files[1].bytes().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(hi.as_slice(), b"hi");
        assert_eq!(container(&parse(&with("working_dir", json!("/")))).working_dir.as_deref(), Some("/"));
    }

    #[test]
    fn fields_that_mean_nothing_are_refused() {
        let cases = [
            ("hostname", json!("")),
            ("hostname", json!("a b")),
            ("hostname", json!("a\n10.0.0.1 b")),
            ("hostname", json!("x".repeat(64))),
            ("user", json!("")),
            ("user", json!(":1000")),
            ("user", json!("1000:")),
            ("user", json!("a:b:c")),
            ("user", json!(1000)),
            ("group_add", json!(["a:b"])),
            ("group_add", json!(vec!["1"; 33])),
            ("working_dir", json!("srv")),
            ("working_dir", json!("/srv/../etc")),
            ("stop_signal", json!("SIGNOTHING")),
            ("stop_signal", json!("0")),
            ("stop_signal", json!("65")),
            ("stop_signal", json!("SIGRTMIN+31")),
            ("shm_bytes", json!(0)),
            ("shm_bytes", json!(-1)),
            ("tmpfs", json!([{ "path": "/tmp", "bytes": 0 }])),
            ("tmpfs", json!([{ "path": "/dev/shm" }])),
            ("tmpfs", json!([{ "path": "/tmp" }, { "path": "/tmp/." }])),
            ("tmpfs", json!((0..17).map(|i| json!({ "path": format!("/t{i}") })).collect::<Vec<_>>())),
        ];
        for (key, value) in cases {
            assert!(parse_container_spec(&with(key, value.clone())).is_err(), "{key}: {value}");
        }
        for (files, why) in [
            (json!({ "path": "/a", "content": "bGVhaw==" }), "must be a list"),
            (json!(["bGVhaw=="]), "all of them text"),
            (json!([{ "path": "/a" }]), "all of them text"),
            (json!([{ "path": "/a", "content": 5 }]), "all of them text"),
            (json!([{ "path": "/a", "content": "bGVhaw==", "uid": "0" }]), "all of them text"),
            (json!([{ "path": "/a", "content": "bGVhaw" }]), "must be base64"),
            (json!([{ "path": "/a", "content": "bGVhaw==", "mode": "0888" }]), "must be octal"),
            (json!([{ "path": "/a", "content": "bGVhaw==", "mode": "4755" }]), "must be octal"),
            (json!([{ "path": "/etc/hosts", "content": "bGVhaw==" }]), "container's own"),
            (json!([{ "path": "/a", "content": "" }, { "path": "/a/", "content": "" }]), "something else"),
            (json!([{ "path": "/a", "content": "QUFB".repeat(180_000) }]), "512 KiB"),
            (
                json!((0..65).map(|i| json!({ "path": format!("/f{i}"), "content": "" })).collect::<Vec<_>>()),
                "64 entries",
            ),
        ] {
            let e = parse_container_spec(&with("files", files)).err().map(|e| e.0).unwrap_or_default();
            assert!(e.contains(why) && !e.contains("bGVhaw"), "{e}");
        }
        let mut both = with("tmpfs", json!([{ "path": "/data" }]));
        both["volumes"] = json!([{ "id": ID, "path": "/data" }]);
        assert!(parse_container_spec(&both).is_err(), "one place for two");
    }

    #[test]
    fn signals_go_by_name_and_by_number() {
        for (text, number) in [
            ("SIGINT", 2),
            ("int", 2),
            ("2", 2),
            ("SIGWINCH", 28),
            ("KILL", 9),
            ("SIGRTMIN", 34),
            ("RTMIN+3", 37),
            ("SIGRTMIN+30", 64),
        ] {
            assert_eq!(signal(text), Some(number), "{text}");
        }
        for text in ["", "SIG", "0", "-1", "65", "256", "RTMIN-1", "RTMIN+31", "RTMIN+", "RTMIN+255", "TERM "] {
            assert_eq!(signal(text), None, "{text}");
        }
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
            ("hostname", json!("app")),
            ("user", json!("app")),
            ("group_add", json!(["app"])),
            ("working_dir", json!("/app")),
            ("stop_signal", json!("INT")),
            ("shm_bytes", json!(2)),
            ("tmpfs", json!([{ "path": "/data" }])),
            ("tmpfs", json!([{ "path": "/data", "bytes": 1 }])),
            ("files", json!([{ "path": "/data", "content": "" }])),
            ("files", json!([{ "path": "/data", "content": "aGk=" }])),
            ("files", json!([{ "path": "/data", "content": "aGk=", "mode": "0400" }])),
            ("stack", json!({ "id": "one" })),
        ] {
            let hash = run_hash(&parse(&with(key, value.clone())));
            assert!(!seen.contains(&hash), "{key}: {value}");
            seen.push(hash);
        }
        let renamed = run_hash(&parse(&with("stack", json!({ "id": "two", "names": ["db"] }))));
        assert_eq!(Some(&renamed), seen.last(), "names change in place");
        let joins = run_hash(&parse(&with("stack", json!({ "id": "one", "joins": true }))));
        assert_eq!(joins, seen[0], "it gets into the network as it is");
    }

    #[test]
    fn a_stack_takes_names_of_variables_as_docker_does() {
        let mut v = with("stack", json!({ "id": "one" }));
        v["env"] = json!({ "discovery.type": "single-node", "CR_CONF_Database.Type": "mysql" });
        v["secret_env"] = json!({ "xpack.security-key": "x" });
        assert!(parse_container_spec(&v).is_ok());
        let long = "x".repeat(257);
        for name in ["", "a b", "a=b", "a\nb", "a\0b", "a\u{a0}b", long.as_str()] {
            for member in ["env", "secret_env"] {
                let mut wrong = v.clone();
                wrong[member][name] = json!("x");
                assert!(parse_container_spec(&wrong).is_err(), "{member}: {name:?}");
            }
        }
        for not_of_compose in [json!(null), json!({ "id": "one", "joins": true })] {
            for (env, secret_env) in [(json!({ "a.b": "1" }), json!({})), (json!({}), json!({ "a.b": "1" }))] {
                let mut v = with("stack", not_of_compose.clone());
                (v["env"], v["secret_env"]) = (env, secret_env);
                let error = parse_container_spec(&v).err().map(|e| e.0).unwrap_or_default();
                assert!(error.contains("must match ^[A-Za-z_][A-Za-z0-9_]{0,255}$"), "{error}");
            }
        }
    }

    #[test]
    fn one_that_joins_a_stack_is_as_without_one() {
        let of = |stack: serde_json::Value| container(&parse(&with("stack", stack))).clone();
        let joins = of(json!({ "id": "one", "joins": true }));
        assert_eq!(joins.stack, Some(Stack { id: "one".to_owned(), names: vec![], joins: true }));
        assert!(!joins.of_compose() && !Container::default().of_compose());
        for stack in [json!({ "id": "one" }), json!({ "id": "one", "names": ["db"], "joins": false })] {
            assert!(of(stack).of_compose());
        }
        let named = with("stack", json!({ "id": "one", "names": ["db"], "joins": true }));
        let error = parse_container_spec(&named).err().map(|e| e.0);
        assert_eq!(error.as_deref(), Some("stack.names: one that joins has none"));
    }

    #[test]
    fn a_stack_is_for_isolated_instances() {
        let mut open = with("stack", json!({ "id": "one", "names": ["db"] }));
        assert!(parse_container_spec(&open).is_ok());
        open["isolation"] = json!(null);
        let error = parse_container_spec(&open).err().map(|e| e.0);
        assert_eq!(error.as_deref(), Some("stack needs isolation"));
    }
}
