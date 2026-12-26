//! What the agent asks of the program that does the work, and what they say to each other meanwhile
//! (app-backups.md, "Server agent").
//!
//! The order is one JSON document on the program's standard input: the parameters of the operation, as
//! the control plane sent them, and where the program finds things. What came of it is one on its
//! standard output. In between each line at the agent's socket is a [`Say`], and a [`Reply`] comes for
//! those that ask something.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::Id;
use super::clean::Keep;
use super::object::Key;
use super::pace::Point;
use crate::postgres::spec::{BackupStorage, RawStorage, parse_storage, valid_encryption_key};
use crate::secret::Secret;

pub const BACKUP: &str = "disks.backup";
pub const RESTORE: &str = "disks.restore";
pub const CHECK: &str = "disks.check";

/// Disks of an app, at most.
const DISKS: usize = 1024;
/// How long the name of one is, at most. That of a folder of the container is its service and its path.
const NAME: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub id: Id,
    pub why: String,
    pub deployment_id: Option<String>,
    /// The backup that the disks came from, when it was not the last one.
    pub based_on: Option<Id>,
    /// The app ends for the last look and starts again, instead of standing still.
    pub stop_app: bool,
    pub keep: Keep,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Work {
    Backup(Backup),
    /// `None`: the newest whole one, or the newest when none is whole.
    Restore(Option<Id>),
    Check(Option<Id>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    /// The disk's key in the compose file.
    pub name: String,
    pub volume_id: String,
}

/// The parameters of an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub set_id: Id,
    pub work: Work,
    pub disks: Vec<Volume>,
    pub storage: BackupStorage,
    /// Base64 of 32 bytes.
    pub encryption_key: Secret,
}

/// Where the program finds things.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Places {
    /// The directories of the disks, in the order of the parameters.
    pub disks: Vec<PathBuf>,
    /// A folder for the work of this set, on the file system of the disks.
    pub work: PathBuf,
    /// The socket at which the agent listens.
    pub agent: PathBuf,
    /// This much stays free where the work lies.
    pub reserve_bytes: u64,
}

/// What the program says to the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Say {
    /// Nobody may write to the disks any more.
    StandStill,
    /// The app may go on.
    GoOn,
    Progress(Point),
}

/// What the agent answers to the first two.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reply {
    /// The app stands still for so long from now on.
    pub for_ms: u64,
    /// It stood still until it was told to go on.
    pub stood_still: bool,
}

/// What came of it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The operation's result.
    Done(Value),
    /// `<code>: <text>`
    Failed(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBackup {
    set_id: String,
    backup_id: String,
    why: String,
    #[serde(default)]
    deployment_id: Option<String>,
    disks: Vec<Volume>,
    #[serde(default)]
    based_on: Option<String>,
    #[serde(default)]
    stop_app: bool,
    keep: Keep,
    storage: RawStorage,
    encryption_key: String,
}

/// Of a restore or a check. A check has no disks.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOther {
    set_id: String,
    #[serde(default)]
    backup_id: Option<String>,
    #[serde(default)]
    newest: bool,
    #[serde(default)]
    disks: Vec<Volume>,
    storage: RawStorage,
    encryption_key: String,
}

fn raw<'a, T: Deserialize<'a>>(kind: &str, params: &'a Value) -> Result<T, String> {
    T::deserialize(params).map_err(|e| {
        let text = e.to_string();
        // Any other message may repeat a value, and some of them are secrets.
        let named = ["missing field", "unknown field"].iter().any(|start| text.starts_with(start));
        if named { format!("params: {text}") } else { format!("params are not those of {kind}") }
    })
}

fn id(name: &str, text: &str) -> Result<Id, String> {
    text.parse().map_err(|()| format!("params.{name} must be a UUID"))
}

fn checked(disks: Vec<Volume>) -> Result<Vec<Volume>, String> {
    let named = |name: &str| (1..=NAME).contains(&name.len()) && !name.chars().any(char::is_control);
    let good = |disk: &Volume| named(&disk.name) && crate::storage::valid_volume_id(&disk.volume_id);
    if disks.is_empty() || disks.len() > DISKS || !disks.iter().all(good) {
        return Err(format!("params.disks must be 1 to {DISKS} disks, each with name and volume_id"));
    }
    let names: BTreeSet<&str> = disks.iter().map(|disk| disk.name.as_str()).collect();
    let volumes: BTreeSet<&str> = disks.iter().map(|disk| disk.volume_id.as_str()).collect();
    if names.len() < disks.len() || volumes.len() < disks.len() {
        return Err("params.disks names a disk twice".to_owned());
    }
    Ok(disks)
}

impl Order {
    /// Of one of the three kinds.
    pub fn parse(kind: &str, params: &Value) -> Result<Self, String> {
        let (set_id, work, disks, storage, encryption_key) = if kind == BACKUP {
            let raw: RawBackup = raw(kind, params)?;
            if raw.why.is_empty() || raw.why.len() > 32 || !raw.why.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            {
                return Err("params.why must be a word".to_owned());
            }
            if let Some(deployment) = &raw.deployment_id {
                id("deployment_id", deployment)?;
            }
            let backup = Backup {
                id: id("backup_id", &raw.backup_id)?,
                why: raw.why,
                deployment_id: raw.deployment_id,
                based_on: raw.based_on.map(|text| id("based_on", &text)).transpose()?,
                stop_app: raw.stop_app,
                keep: raw.keep,
            };
            (raw.set_id, Work::Backup(backup), checked(raw.disks)?, raw.storage, raw.encryption_key)
        } else {
            let raw: RawOther = raw(kind, params)?;
            let which = raw.backup_id.map(|text| id("backup_id", &text)).transpose()?;
            if which.is_some() == raw.newest {
                return Err("params needs either backup_id or newest".to_owned());
            }
            let restore = kind == RESTORE;
            if !restore && !raw.disks.is_empty() {
                return Err("params.disks does not belong to a check".to_owned());
            }
            let disks = if restore { checked(raw.disks)? } else { Vec::new() };
            let work = if restore { Work::Restore(which) } else { Work::Check(which) };
            (raw.set_id, work, disks, raw.storage, raw.encryption_key)
        };
        if !valid_encryption_key(&encryption_key) {
            return Err("params.encryption_key must be base64 of 32 bytes".to_owned());
        }
        let set_id = id("set_id", &set_id)?;
        let storage = parse_storage("params.storage", storage).map_err(|e| e.0)?;
        Ok(Self { set_id, work, disks, storage, encryption_key: Secret::new(encryption_key) })
    }

    pub fn kind(&self) -> &'static str {
        match self.work {
            Work::Backup(_) => BACKUP,
            Work::Restore(_) => RESTORE,
            Work::Check(_) => CHECK,
        }
    }

    pub fn key(&self) -> io::Result<Key> {
        let bytes = data_encoding::BASE64.decode(self.encryption_key.expose().as_bytes()).map_err(io::Error::other)?;
        let bytes = Zeroizing::new(bytes);
        Ok(Key::new(bytes.as_slice().try_into().map_err(io::Error::other)?))
    }

    /// The parameters as they came, secrets and all.
    fn params(&self) -> Value {
        let s = &self.storage;
        let mut params = json!({
            "set_id": self.set_id.to_string(),
            "storage": {
                "endpoint": s.endpoint, "region": s.region, "bucket": s.bucket, "prefix": s.prefix,
                "access_key_id": s.access_key_id, "secret_access_key": s.secret_access_key.expose(),
                "force_path_style": s.force_path_style
            },
            "encryption_key": self.encryption_key.expose(),
        });
        if !self.disks.is_empty() {
            let disk = |disk: &Volume| json!({ "name": disk.name, "volume_id": disk.volume_id });
            params["disks"] = self.disks.iter().map(disk).collect();
        }
        match &self.work {
            Work::Backup(backup) => {
                params["backup_id"] = backup.id.to_string().into();
                params["why"] = backup.why.as_str().into();
                params["deployment_id"] = json!(backup.deployment_id);
                params["based_on"] = json!(backup.based_on.map(|id| id.to_string()));
                params["stop_app"] = backup.stop_app.into();
                params["keep"] = json!(backup.keep);
            }
            Work::Restore(Some(id)) | Work::Check(Some(id)) => params["backup_id"] = id.to_string().into(),
            Work::Restore(None) | Work::Check(None) => params["newest"] = true.into(),
        }
        params
    }

    /// What the program reads from its standard input.
    pub fn write(&self, places: &Places) -> Zeroizing<Vec<u8>> {
        let order = json!({ "kind": self.kind(), "params": self.params(), "places": places });
        Zeroizing::new(order.to_string().into_bytes())
    }

    pub fn read(mut from: impl Read) -> Result<(Self, Places), String> {
        #[derive(Deserialize)]
        struct Written {
            kind: String,
            params: Value,
            places: Places,
        }
        let mut text = Zeroizing::new(Vec::new());
        from.read_to_end(&mut text).map_err(|e| e.to_string())?;
        let Written { kind, params, places } =
            serde_json::from_slice(&text).map_err(|e| format!("not an order, line {}", e.line()))?;
        if ![BACKUP, RESTORE, CHECK].contains(&kind.as_str()) {
            return Err(format!("unknown kind {kind:?}"));
        }
        let order = Self::parse(&kind, &params)?;
        if places.disks.len() != order.disks.len() {
            return Err("every disk needs a place".to_owned());
        }
        Ok((order, places))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ID: &str = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";
    const SECRET: &str = "a-secret-of-the-bucket";

    fn params(more: Value) -> Value {
        let mut params = json!({
            "set_id": ID,
            "backup_id": ID,
            "storage": {
                "endpoint": "https://s3.example.com", "region": "auto", "bucket": "backups",
                "prefix": format!("apps/{ID}/"), "access_key_id": "key", "secret_access_key": SECRET
            },
            "encryption_key": data_encoding::BASE64.encode(&[7; 32]),
        });
        for (name, value) in more.as_object().unwrap() {
            params[name] = value.clone();
        }
        params
    }

    /// One of its disks is a folder of a container.
    fn disk(path: usize) -> Value {
        json!({ "name": format!("web:/{}", "a".repeat(path)), "volume_id": "0193aaaa-bbbb-7ccc-8ddd-0000000000f3" })
    }

    fn disks() -> Value {
        json!([{ "name": "db_data", "volume_id": "0193aaaa-bbbb-7ccc-8ddd-0000000000f1" },
               { "name": "wp", "volume_id": "0193aaaa-bbbb-7ccc-8ddd-0000000000f2" }])
    }

    #[test]
    fn an_order_reaches_the_program_as_it_came() {
        let backup = json!({ "why": "night", "disks": disks(), "keep": { "days": 7, "weeks": 4 }, "based_on": ID });
        let restore = json!({ "disks": [disks()[0], disk(1023)] });
        for (kind, more) in [(BACKUP, backup), (RESTORE, restore), (CHECK, json!({}))] {
            let order = Order::parse(kind, &params(more)).unwrap();
            assert_eq!(order.kind(), kind);
            let places = Places {
                disks: order.disks.iter().map(|disk| PathBuf::from(format!("/disks/{}", disk.name))).collect(),
                work: "/work".into(),
                agent: "/agent/socket".into(),
                reserve_bytes: 5,
            };
            let (read, there) = Order::read(order.write(&places).as_slice()).unwrap();
            assert_eq!((read, there), (order.clone(), places));
            assert!(!format!("{order:?}").contains(SECRET));
        }
        let newest = Order::parse(CHECK, &params(json!({ "backup_id": null, "newest": true }))).unwrap();
        assert_eq!(newest.work, Work::Check(None));
    }

    #[test]
    fn what_is_wrong_is_said_without_a_secret() {
        let backup = |more: Value| {
            let mut all = json!({ "why": "night", "disks": disks(), "keep": { "days": 7, "weeks": 4 } });
            for (name, value) in more.as_object().unwrap() {
                all[name] = value.clone();
            }
            Order::parse(BACKUP, &params(all)).unwrap_err()
        };
        let twice = json!([disks()[0], disks()[0]]);
        for (more, expected) in [
            (json!({ "set_id": "../x" }), "params.set_id must be a UUID"),
            (json!({ "why": "No Reason" }), "params.why must be a word"),
            (json!({ "disks": [] }), "params.disks must be"),
            (json!({ "disks": twice }), "params.disks names a disk twice"),
            (json!({ "disks": [disk(4096)] }), "params.disks must be"),
            (json!({ "encryption_key": SECRET }), "params.encryption_key must be"),
            (json!({ "encryption_key": [SECRET] }), "params are not those of disks.backup"),
            (json!({ "colour": "red" }), "params: unknown field `colour`"),
        ] {
            let error = backup(more);
            assert!(error.starts_with(expected) && !error.contains(SECRET), "{error}");
        }
        assert!(Order::parse(RESTORE, &params(json!({}))).is_err(), "no disks");
        assert!(Order::parse(RESTORE, &params(json!({ "disks": disks(), "newest": true }))).is_err(), "which one");
        assert!(Order::parse(CHECK, &params(json!({ "disks": disks() }))).is_err());
        let error = Order::read(&b"{ \"kind\": \"disks.backup\", \"params\": \"secret"[..]).unwrap_err();
        assert!(!error.contains("secret"), "{error}");
    }

    #[test]
    fn what_is_said_is_one_line_each() {
        let point = Point { done_bytes: 1, ..Point::default() };
        for (say, line) in [
            (Say::StandStill, r#""stand_still""#),
            (Say::GoOn, r#""go_on""#),
            (Say::Progress(point), r#"{"progress":{"phase":"reading","done_bytes":1,"bytes":0}}"#),
        ] {
            assert_eq!(serde_json::to_string(&say).unwrap(), line);
            assert_eq!(serde_json::from_str::<Say>(line).unwrap(), say);
        }
        // An agent of another release may say more or less.
        let reply: Reply = serde_json::from_str(r#"{"stood_still":true,"more":1}"#).unwrap();
        assert_eq!(reply, Reply { for_ms: 0, stood_still: true });
        assert_eq!(
            serde_json::to_string(&Outcome::Failed("no_room: x".to_owned())).unwrap(),
            r#"{"failed":"no_room: x"}"#
        );
    }
}
