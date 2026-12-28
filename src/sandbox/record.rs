//! What is written of each sandbox (`sandboxes/<id>.json`) before anything is done for it. By that it starts once, whatever
//! becomes of the agent or of the server, and the agent after this one ends what this one has begun.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::instance::Order;
use super::spec::Resources;
use crate::exec::journal::Moment;
use crate::protocol::types::SandboxEnd;
use crate::state::StateDir;
use crate::validate::{RunState, parse_uuid};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub generation: u64,
    pub address: Ipv4Addr,
    pub resources: Resources,
    pub lifetime_s: u32,
    /// Since when it lives. Before that nothing of whoever made it has run.
    pub since: Option<Moment>,
    /// The same by the clock of the server, for people.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// The file that has all that was written in it ([`crate::runtime::SandboxCreated::written`]).
    pub written: Option<PathBuf>,
    pub end: Option<End>,
    /// Nothing is left of it here, and its address may be somebody else's.
    pub gone: bool,
}

/// How a sandbox has ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub how: SandboxEnd,
    /// Of one that has failed: a word that the console knows, or a sentence.
    pub why: Option<String>,
    /// Nothing more could be written in it.
    pub disk_full: bool,
}

impl End {
    pub fn of(how: SandboxEnd) -> Self {
        Self { how, why: None, disk_full: false }
    }

    pub fn failed(why: impl Into<String>) -> Self {
        Self { why: Some(why.into()), ..Self::of(SandboxEnd::Failed) }
    }

    /// The server could not do something for it.
    pub fn because(why: impl std::fmt::Display) -> Self {
        let why = why.to_string();
        if why.to_ascii_lowercase().contains("no space left on device") {
            return Self::failed("disk_full");
        }
        Self::failed(why)
    }
}

impl Record {
    pub fn new(order: Order, address: Ipv4Addr, resources: Resources) -> Self {
        Self {
            generation: order.generation,
            address,
            resources,
            lifetime_s: order.lifetime_s,
            since: None,
            started_at: None,
            written: None,
            end: None,
            gone: false,
        }
    }

    /// Of one that may have run, and of which nothing else is known.
    pub fn lost(address: Ipv4Addr, why: &str) -> Self {
        let order = Order { generation: 0, run: RunState::Running, lifetime_s: 0 };
        let resources = Resources { cpu_millis: 0, memory_bytes: 0, disk_bytes: 0, pids: 0 };
        // Since when nobody can say. But nobody may say either that nothing has run in it.
        let since = Moment::now().ok();
        Self { since, end: Some(End::failed(why)), ..Self::new(order, address, resources) }
    }

    /// It is asked for as it was when this was written.
    pub fn order(&self) -> Order {
        Order { generation: self.generation, run: RunState::Running, lifetime_s: self.lifetime_s }
    }
}

/// The records on the disk.
#[derive(Clone)]
pub struct Records(StateDir);

impl Records {
    pub fn new(state: StateDir) -> Self {
        Self(state)
    }

    fn path(&self, id: &str) -> PathBuf {
        self.0.sandboxes_path().join(format!("{id}.json"))
    }

    /// Those of the agents before this one, by the ids of the sandboxes. What cannot be read counts as well: that one may
    /// have run.
    pub fn load(&self) -> io::Result<BTreeMap<String, Record>> {
        let files = match fs::read_dir(self.0.sandboxes_path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            files => files?,
        };
        let mut found = BTreeMap::new();
        for file in files {
            let name = file?.file_name();
            let id = name.to_str().and_then(|name| name.strip_suffix(".json")).and_then(|id| parse_uuid(id).ok());
            // A file that was not finished has another name.
            let Some(id) = id else { continue };
            let record = self.0.read_json(&self.path(&id)).unwrap_or_else(|e| {
                tracing::error!(instance = %id, error = %e, "cannot read what is written of a sandbox");
                Record::lost(Ipv4Addr::UNSPECIFIED, "what was noted of it cannot be read any more")
            });
            found.insert(id, record);
        }
        Ok(found)
    }

    /// It is on the disk when this returns.
    pub async fn save(&self, id: &str, record: &Record) -> io::Result<()> {
        let (state, path, record) = (self.0.clone(), self.path(id), record.clone());
        let saved = tokio::task::spawn_blocking(move || {
            state.make_folder(&state.sandboxes_path())?;
            state.write_json(&path, &record)
        });
        saved.await.unwrap_or_else(|e| Err(io::Error::other(e)))
    }

    pub async fn remove(&self, id: &str) -> io::Result<()> {
        match tokio::fs::remove_file(self.path(id)).await {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0193aaaa-bbbb-7ccc-8ddd-000000000001";
    const OTHER: &str = "0193aaaa-bbbb-7ccc-8ddd-000000000002";

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn record() -> Record {
        let order = Order { generation: 3, run: RunState::Running, lifetime_s: 900 };
        let resources = Resources { cpu_millis: 1000, memory_bytes: 512 << 20, disk_bytes: 1 << 30, pids: 512 };
        Record::new(order, Ipv4Addr::new(10, 96, 7, 9), resources)
    }

    #[tokio::test]
    async fn what_is_written_of_a_sandbox_is_there_for_the_next_agent() {
        let dir = ok(tempfile::tempdir());
        let records = Records::new(ok(StateDir::open(dir.path())));
        assert!(ok(records.load()).is_empty(), "no sandbox has been here");

        let mut one = record();
        ok(records.save(ID, &one).await);
        one.since = Some(ok(Moment::now()));
        one.started_at = OffsetDateTime::from_unix_timestamp(1_800_000_000).ok();
        one.written = Some("/s/9/fs/.gvisor.filestore.s-1".into());
        one.end = Some(End { disk_full: true, ..End::failed("because") });
        ok(records.save(ID, &one).await);
        let folder = dir.path().join("sandboxes");
        ok(fs::write(folder.join(format!(".{ID}.json.0011.tmp")), "{"));
        ok(fs::write(folder.join("notes.json"), "{}"));
        assert_eq!(ok(records.load()), BTreeMap::from([(ID.to_owned(), one.clone())]));
        assert_eq!(one.order(), Order { generation: 3, run: RunState::Running, lifetime_s: 900 });

        // Nobody can say of this one that it has not run.
        ok(fs::write(folder.join(format!("{OTHER}.json")), "{\"generation\": 1"));
        let found = ok(records.load());
        let lost = found.get(OTHER).and_then(|record| record.end.clone()).map(|end| end.how);
        assert_eq!((found.len(), lost), (2, Some(SandboxEnd::Failed)));

        ok(records.remove(OTHER).await);
        ok(records.remove(OTHER).await);
        assert_eq!(ok(records.load()).len(), 1);
    }

    /// The agent of the next release reads what this one has written.
    #[test]
    fn a_record_looks_like_this() {
        let written = serde_json::json!({
            "generation": 3, "address": "10.96.7.9", "lifetime_s": 900,
            "resources": { "cpu_millis": 1000, "memory_bytes": 536_870_912, "disk_bytes": 1_073_741_824, "pids": 512 },
            "since": null, "started_at": null, "written": null, "end": null, "gone": false
        });
        assert_eq!(ok(serde_json::to_value(record())), written);
        let end = End::of(SandboxEnd::OutOfMemory);
        let text = serde_json::json!({ "how": "out_of_memory", "why": null, "disk_full": false });
        assert_eq!(ok(serde_json::to_value(&end)), text);
    }

    #[test]
    fn a_full_server_is_a_word_and_everything_else_a_sentence() {
        let full = io::Error::from_raw_os_error(nix::errno::Errno::ENOSPC as i32);
        assert_eq!(End::because(full), End::failed("disk_full"));
        let image = "image: pull x: write /var/lib/containerd/x: no space left on device";
        assert_eq!(End::because(image), End::failed("disk_full"));
        let other = End::because("image: pull x: not found");
        assert_eq!((other.how, other.disk_full), (SandboxEnd::Failed, false));
        assert_eq!(other.why.as_deref(), Some("image: pull x: not found"));
    }
}
