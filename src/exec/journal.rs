//! What is known of each command on the disk (`commands.json`): that its start was asked for, that
//! it runs, how it ended. By it the agent after this one neither runs a command a second time nor
//! takes one that has run for one that has not. Nothing that a command says, reads or writes is in it.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::state::StateDir;

/// Why a command has no exit code: the whole `message` of its report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Word {
    /// These have not run.
    NotAnApp,
    NotRunning,
    TooMany,
    NotFound,
    NoShell,
    NotStarted,
    /// These have.
    TimedOut,
    ContainerEnded,
    /// Its sandbox ended with it, and that because of these.
    OutOfMemory,
    TooManyProcesses,
    /// What was wanted with a file, and cannot be done.
    NotAFile,
    NotAllowed,
    TooLarge,
    DiskFull,
    /// It may have run, and nobody knows how it ended.
    UnknownEnd,
}

impl Word {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAnApp => "not_an_app",
            Self::NotRunning => "not_running",
            Self::TooMany => "too_many",
            Self::NotFound => "not_found",
            Self::NoShell => "no_shell",
            Self::NotStarted => "not_started",
            Self::TimedOut => "timed_out",
            Self::ContainerEnded => "container_ended",
            Self::OutOfMemory => "out_of_memory",
            Self::TooManyProcesses => "too_many_processes",
            Self::NotAFile => "not_a_file",
            Self::NotAllowed => "not_allowed",
            Self::TooLarge => "too_large",
            Self::DiskFull => "disk_full",
            Self::UnknownEnd => "unknown_end",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    ExitCode(u32),
    Failed(Word),
}

impl How {
    pub fn exit_code(self) -> Option<u32> {
        match self {
            Self::ExitCode(code) => Some(code),
            Self::Failed(_) => None,
        }
    }

    /// Why it has none.
    pub fn problem(self) -> Option<Word> {
        match self {
            Self::ExitCode(_) => None,
            Self::Failed(word) => Some(word),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub how: How,
    /// A part of what it wrote was read by nobody.
    #[serde(default)]
    pub cut: bool,
}

/// A command from the moment at which its start is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub instance_id: String,
    pub container_id: String,
    /// Which run of the container's task ([`crate::runtime::Processes::task_mark`]).
    pub mark: String,
    pub asked: Moment,
    pub timeout_s: u32,
    /// It ends with its client, and so with the agent.
    #[serde(default)]
    pub stream: bool,
    /// It was given something to read.
    #[serde(default)]
    pub stdin: bool,
    /// It has started, and what it is to read has arrived as a whole.
    #[serde(default)]
    pub runs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<End>,
}

/// A time that no clock changes: which start of the server, and how long after it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Moment {
    boot: String,
    ms: u64,
}

impl Moment {
    pub fn now() -> io::Result<Self> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim().to_owned();
        let uptime = std::fs::read_to_string("/proc/uptime")?;
        let seconds: Option<f64> = uptime.split_whitespace().next().and_then(|s| s.parse().ok());
        let seconds = seconds.ok_or_else(|| io::Error::other("cannot read /proc/uptime"))?;
        Ok(Self { boot, ms: (seconds * 1000.0) as u64 })
    }

    /// How long ago it was. `None`: the server was started since.
    pub fn age(&self) -> Option<Duration> {
        Self::now().ok()?.after(self)
    }

    /// How long after `earlier` it is. `None`: the server was started between them.
    pub fn after(&self, earlier: &Self) -> Option<Duration> {
        (self.boot == earlier.boot).then(|| Duration::from_millis(self.ms.saturating_sub(earlier.ms)))
    }
}

pub type Notes = BTreeMap<String, Note>;

#[derive(Clone)]
pub struct Journal {
    state: StateDir,
    notes: Arc<Mutex<Notes>>,
}

impl Journal {
    /// The journal, and what the agent before this one left in it.
    pub fn load(state: StateDir) -> (Self, Notes) {
        let notes: Notes = match state.read_json_opt(&state.commands_path()) {
            Ok(notes) => notes.unwrap_or_default(),
            Err(e) => {
                tracing::warn!(error = %e, "cannot read what is noted of commands");
                Notes::new()
            }
        };
        (Self { state, notes: Arc::new(Mutex::new(notes.clone())) }, notes)
    }

    /// Changes the notes. They are on the disk when it returns; when that fails nothing has changed.
    pub async fn change(&self, change: impl FnOnce(&mut Notes) + Send + 'static) -> io::Result<()> {
        let mut notes = self.notes.clone().lock_owned().await;
        let state = self.state.clone();
        let written = tokio::task::spawn_blocking(move || {
            let mut changed = notes.clone();
            change(&mut changed);
            if *notes != changed {
                state.write_json(&state.commands_path(), &changed)?;
                *notes = changed;
            }
            Ok(())
        });
        written.await.map_err(io::Error::other)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn note() -> Note {
        Note {
            instance_id: "a".to_owned(),
            container_id: "i-a-g1".to_owned(),
            mark: "7/9".to_owned(),
            asked: ok(Moment::now()),
            timeout_s: 60,
            stream: false,
            stdin: false,
            runs: false,
            end: None,
        }
    }

    #[tokio::test]
    async fn the_next_agent_reads_what_was_noted() {
        let dir = ok(tempfile::tempdir());
        let state = ok(StateDir::open(dir.path()));
        let (journal, before) = Journal::load(state.clone());
        assert!(before.is_empty());
        let end = End { how: How::Failed(Word::TimedOut), cut: true };
        let (one, two) = (note(), Note { runs: true, end: Some(end), ..note() });
        let (first, second) = (one.clone(), two.clone());
        ok(journal.change(move |notes| drop(notes.insert("1".to_owned(), first))).await);
        ok(journal.change(move |notes| drop(notes.insert("2".to_owned(), second))).await);
        let (journal, left) = Journal::load(state.clone());
        assert_eq!(left.into_iter().collect::<Vec<_>>(), [("1".to_owned(), one), ("2".to_owned(), two.clone())]);
        ok(journal.change(|notes| drop(notes.remove("1"))).await);
        assert_eq!(Journal::load(state).1.into_values().collect::<Vec<_>>(), [two]);
    }

    #[tokio::test]
    async fn what_could_not_be_written_is_not_noted() {
        let dir = ok(tempfile::tempdir());
        let (journal, _) = Journal::load(ok(StateDir::open(dir.path().join("state"))));
        ok(std::fs::remove_dir_all(dir.path().join("state")));
        assert!(journal.change(|notes| drop(notes.insert("1".to_owned(), note()))).await.is_err());
        assert!(journal.notes.lock().await.is_empty());
    }

    #[test]
    fn a_moment_of_another_start_of_the_server_has_no_age() {
        let now = ok(Moment::now());
        assert!(now.age().is_some_and(|age| age < Duration::from_secs(5)));
        let earlier = Moment { ms: now.ms.saturating_sub(3000), ..now.clone() };
        assert!(earlier.age().is_some_and(|age| age >= Duration::from_secs(3).min(Duration::from_millis(now.ms))));
        assert_eq!(Moment { boot: "another".to_owned(), ..now }.age(), None);
    }

    #[test]
    fn the_words_are_those_of_the_report() {
        let words = [
            (Word::NotAnApp, "not_an_app"),
            (Word::NotRunning, "not_running"),
            (Word::TooMany, "too_many"),
            (Word::NotFound, "not_found"),
            (Word::NoShell, "no_shell"),
            (Word::NotStarted, "not_started"),
            (Word::TimedOut, "timed_out"),
            (Word::ContainerEnded, "container_ended"),
            (Word::UnknownEnd, "unknown_end"),
        ];
        for (word, text) in words {
            assert_eq!((word.as_str(), serde_json::json!(word)), (text, serde_json::json!(text)));
        }
        assert_eq!(serde_json::json!(How::ExitCode(3)), serde_json::json!({ "exit_code": 3 }));
    }
}
