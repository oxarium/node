//! At-most-once operation log (`operations.json`).
//!
//! An operation id is recorded as `running` on disk *before* it executes
//! and as `succeeded`/`failed` after. An id that is already in the log is
//! never executed again, whatever the control plane lists. If the agent
//! dies mid-operation, the `running` entry becomes `failed` (`interrupted`)
//! at the next start instead of being retried: at most once, never twice.
//! One whose work goes on without the agent stays `running`
//! ([`crate::app::disks`]).

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::protocol::types::{OperationReport, OperationState};
use crate::state::StateDir;

const RETENTION: time::Duration = time::Duration::hours(24);
const MAX_ENTRIES: usize = 10_000;
/// Final results are still reported this long after the control plane
/// stopped listing the operation (covers a report that got lost).
const REPORT_GRACE: time::Duration = time::Duration::minutes(2);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub state: OperationState,
    pub message: Option<String>,
    pub result: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug)]
pub struct OperationLog {
    state: StateDir,
    entries: BTreeMap<String, Entry>,
}

impl OperationLog {
    /// Loads the log; interrupted operations are finalised as failed, but not those that go on.
    pub fn load(state: StateDir, goes_on: impl Fn(&str) -> bool) -> io::Result<Self> {
        let entries: BTreeMap<String, Entry> = state.read_json_opt(&state.operations_path())?.unwrap_or_default();
        let mut log = Self { state, entries };
        let mut changed = false;
        for (id, entry) in &mut log.entries {
            if entry.state == OperationState::Running && !goes_on(id) {
                entry.state = OperationState::Failed;
                entry.message = Some("interrupted: the agent restarted while the operation was running".to_owned());
                entry.updated_at = OffsetDateTime::now_utc();
                changed = true;
            }
        }
        if changed {
            log.save()?;
        }
        Ok(log)
    }

    fn save(&self) -> io::Result<()> {
        self.state.write_json(&self.state.operations_path(), &self.entries)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    pub fn is_running(&self, id: &str) -> bool {
        self.entries.get(id).is_some_and(|entry| entry.state == OperationState::Running)
    }

    /// Records `running`; must succeed before the operation executes.
    pub fn begin(&mut self, id: &str) -> io::Result<()> {
        self.entries.insert(
            id.to_owned(),
            Entry {
                state: OperationState::Running,
                message: None,
                result: serde_json::json!({}),
                updated_at: OffsetDateTime::now_utc(),
            },
        );
        self.save()
    }

    pub fn finish(&mut self, id: &str, ok: bool, message: Option<String>, result: serde_json::Value) -> io::Result<()> {
        self.entries.insert(
            id.to_owned(),
            Entry {
                state: if ok { OperationState::Succeeded } else { OperationState::Failed },
                message,
                result,
                updated_at: OffsetDateTime::now_utc(),
            },
        );
        self.save()
    }

    /// Entries to report: everything still listed, plus recent results.
    pub fn reports(&self, listed: &[String]) -> Vec<OperationReport> {
        let now = OffsetDateTime::now_utc();
        self.entries
            .iter()
            .filter(|(id, e)| listed.iter().any(|l| l == *id) || now - e.updated_at < REPORT_GRACE)
            .map(|(id, e)| OperationReport {
                id: id.clone(),
                state: e.state,
                message: e.message.clone(),
                result: e.result.clone(),
            })
            .collect()
    }

    /// Drops old entries the control plane no longer lists.
    pub fn prune(&mut self, listed: &[String]) -> io::Result<()> {
        let now = OffsetDateTime::now_utc();
        let before = self.entries.len();
        self.entries.retain(|id, e| listed.iter().any(|l| l == id) || now - e.updated_at < RETENTION);
        while self.entries.len() > MAX_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .filter(|(id, _)| !listed.iter().any(|l| l == *id))
                .min_by_key(|(_, e)| e.updated_at)
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    self.entries.remove(&id);
                }
                None => break,
            }
        }
        if self.entries.len() != before { self.save() } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_operations_are_never_rerun() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let state = StateDir::open(tmp.path().join("s")).unwrap_or_else(|e| panic!("{e}"));
        let mut log = OperationLog::load(state.clone(), |_| false).unwrap_or_else(|e| panic!("{e}"));
        log.begin("op-1").unwrap_or_else(|e| panic!("{e}"));
        log.begin("op-2").unwrap_or_else(|e| panic!("{e}"));
        log.begin("op-3").unwrap_or_else(|e| panic!("{e}"));
        log.finish("op-2", true, None, serde_json::json!({})).unwrap_or_else(|e| panic!("{e}"));
        drop(log);

        // "Crash" and reload: op-1 was running, and op-3 still is.
        let log = OperationLog::load(state, |id| id == "op-3").unwrap_or_else(|e| panic!("{e}"));
        assert!(log.contains("op-1") && log.contains("op-2"));
        assert_eq!(["op-1", "op-2", "op-3"].map(|id| log.is_running(id)), [false, false, true]);
        let reports = log.reports(&["op-1".to_owned(), "op-2".to_owned()]);
        assert_eq!(reports.len(), 3);
        assert_eq!(reports[0].state, OperationState::Failed);
        assert!(reports[0].message.as_deref().is_some_and(|m| m.starts_with("interrupted")));
        assert_eq!(reports[1].state, OperationState::Succeeded);
        assert_eq!(reports[2].state, OperationState::Running);
    }
}
