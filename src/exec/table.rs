//! The commands that this agent knows, for the three who ask: the loop that takes orders, the
//! reports, and the commands themselves.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use data_encoding::BASE64;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout};

use super::journal::{End, How, Word};
use super::order::Order;
use super::output::{Folder, KEPT};
use crate::protocol::types::{OperationReport, OperationState};
use crate::validate::DesiredState;

/// As many commands run in one instance, and
const MAX_PER_INSTANCE: usize = 8;
/// as many on the server.
const MAX_OPEN: usize = 32;
/// So much of what they wrote is in one report: as much as a single one may have written.
const ROOM: usize = 2 * KEPT;
/// An older desired state may still list one that this agent has told the end of.
const REMEMBERED: Duration = Duration::from_secs(600);
/// By then the control plane is told that a command runs. Nobody waits for that word as for the end.
const TOLD: Duration = Duration::from_secs(1);

/// A desired state that has just come, and the commands in it.
pub struct Fresh {
    pub state: Arc<DesiredState>,
    pub orders: Vec<Order>,
}

struct Entry {
    instance_id: String,
    /// In the newest desired state.
    listed: bool,
    /// It counts until its process is gone.
    open: bool,
    ended: Option<(End, Instant)>,
    /// What it wrote lies in its folder until the control plane has it.
    output: bool,
    /// The control plane has its end.
    told: bool,
}

#[derive(Default)]
struct State {
    entries: BTreeMap<String, Entry>,
    fresh: Option<Fresh>,
}

pub struct Table {
    run_dir: PathBuf,
    state: Mutex<State>,
    came: Notify,
    changed: Notify,
}

impl Table {
    pub fn new(run_dir: &Path) -> Self {
        Self { run_dir: run_dir.to_owned(), state: Mutex::default(), came: Notify::new(), changed: Notify::new() }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn folder(&self, id: &str) -> Folder {
        Folder::of(&self.run_dir, id)
    }

    /// For a desired state that has just come from the control plane, and never for one of the disk.
    pub fn hand_over(&self, fresh: Fresh) {
        self.state().fresh = Some(fresh);
        self.came.notify_one();
    }

    /// The newest one, once: what is secret in its orders stays nowhere else.
    pub async fn fresh(&self) -> Fresh {
        loop {
            if let Some(fresh) = self.state().fresh.take() {
                return fresh;
            }
            self.came.notified().await;
        }
    }

    /// Something is to be told at once.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    pub fn tell(&self) {
        self.changed.notify_one();
    }

    /// Of `orders`, which are all that the control plane lists now, those that were never seen.
    pub fn unseen(&self, orders: Vec<Order>) -> Vec<Order> {
        let mut state = self.state();
        for (id, entry) in &mut state.entries {
            entry.listed = orders.iter().any(|order| order.id == *id);
        }
        orders.into_iter().filter(|order| !state.entries.contains_key(&order.id)).collect()
    }

    /// Gives a new command a place. `false`: there is none.
    pub fn admit(&self, id: &str, instance_id: &str) -> bool {
        let mut state = self.state();
        let open = state.entries.values().filter(|entry| entry.open);
        let (all, own) =
            open.fold((0, 0), |(all, own), entry| (all + 1, own + usize::from(entry.instance_id == instance_id)));
        let free = all < MAX_OPEN && own < MAX_PER_INSTANCE;
        if free {
            state.entries.insert(id.to_owned(), Entry { listed: true, open: true, ..Entry::new(instance_id) });
        }
        free
    }

    /// A new command that does not run.
    pub fn refuse(&self, id: &str, word: Word) {
        let ended = Some((End { how: How::Failed(word), cut: false }, Instant::now()));
        self.state().entries.insert(id.to_owned(), Entry { listed: true, ended, ..Entry::new("") });
        self.tell();
    }

    /// One that the agent before this one knew.
    pub fn adopt(&self, id: &str, instance_id: &str, end: Option<End>) {
        let ended = end.map(|end| (end, Instant::now()));
        let output = end.is_some() && self.folder(id).exists();
        let entry = Entry { open: end.is_none(), ended, output, ..Entry::new(instance_id) };
        self.state().entries.insert(id.to_owned(), entry);
    }

    /// Whether the control plane still wants it.
    pub fn listed(&self, id: &str) -> bool {
        self.state().entries.get(id).is_some_and(|entry| entry.listed)
    }

    /// Whether its end is known here.
    pub fn has_ended(&self, id: &str) -> bool {
        self.state().entries.get(id).is_some_and(|entry| entry.ended.is_some())
    }

    /// How it ended. Only the first time counts.
    pub fn end(&self, id: &str, end: End) {
        let output = self.folder(id).exists();
        if let Some(entry) = self.state().entries.get_mut(id).filter(|entry| entry.ended.is_none()) {
            entry.ended = Some((end, Instant::now()));
            entry.output = output;
        }
        self.tell();
    }

    /// Its process is gone.
    pub fn close(&self, id: &str) {
        if let Some(entry) = self.state().entries.get_mut(id) {
            entry.open = false;
        }
    }

    /// Closes it when what this returns is dropped, whatever has happened until then.
    pub fn holds_open<'a>(&'a self, id: &'a str) -> Open<'a> {
        Open(self, id)
    }

    /// Does the `work` for a command. When that takes a while the control plane hears meanwhile that it runs.
    pub async fn told_soon(&self, id: &str, work: impl Future<Output = ()>) {
        tokio::pin!(work);
        if timeout(TOLD, work.as_mut()).await.is_err() {
            if !self.has_ended(id) {
                self.tell();
            }
            work.await;
        }
    }

    /// Those whose end was told a while ago. They are not known any more.
    pub fn forget_old(&self) -> Vec<String> {
        let mut state = self.state();
        let old = |entry: &Entry| entry.ended.is_some_and(|(_, at)| at.elapsed() >= REMEMBERED);
        let done = |entry: &Entry| entry.told && !entry.listed && !entry.open && old(entry);
        let ids: Vec<String> = state.entries.iter().filter(|(_, e)| done(e)).map(|(id, _)| id.clone()).collect();
        state.entries.retain(|_, entry| !done(entry));
        ids
    }

    /// What the next report says of them. Who has ended comes with what it wrote; for whom there is no
    /// room is still `running`.
    pub fn reports(&self) -> Vec<OperationReport> {
        let running = |id: &str| OperationReport {
            id: id.to_owned(),
            state: OperationState::Running,
            message: None,
            result: json!({}),
        };
        let mut with_output = Vec::new();
        let mut reports = Vec::new();
        for (id, entry) in &self.state().entries {
            if entry.told && !entry.listed {
                continue;
            }
            reports.push(match entry.ended {
                Some((end, _)) if entry.output => {
                    with_output.push((reports.len(), end));
                    running(id)
                }
                Some((end, _)) => ended(id, end, None),
                None => running(id),
            });
        }
        let mut room = ROOM;
        for (at, end) in with_output {
            let id = reports[at].id.clone();
            let folder = self.folder(&id);
            if let Some(left) = room.checked_sub(folder.size()) {
                room = left;
                reports[at] = ended(&id, end, Some(&folder));
            }
        }
        reports
    }

    /// The control plane has taken these.
    pub fn accepted(&self, reports: &[OperationReport]) {
        let mut taken = Vec::new();
        let mut state = self.state();
        for report in reports.iter().filter(|report| report.state != OperationState::Running) {
            let Some(entry) = state.entries.get_mut(&report.id).filter(|entry| entry.ended.is_some()) else { continue };
            entry.told = true;
            if std::mem::take(&mut entry.output) {
                taken.push(self.folder(&report.id));
            }
        }
        let more = state.entries.values().any(|entry| entry.output);
        drop(state);
        for folder in taken {
            if let Err(e) = folder.remove() {
                tracing::warn!(error = %e, "cannot remove what a command wrote");
            }
        }
        if more {
            self.tell();
        }
    }
}

/// The entry of a command that somebody looks after. When the agent itself ends, the next one goes on with the command:
/// nothing is told then.
pub struct Open<'a>(&'a Table, &'a str);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.end(self.1, End { how: How::Failed(Word::UnknownEnd), cut: false });
        }
        self.0.close(self.1);
    }
}

impl Entry {
    fn new(instance_id: &str) -> Self {
        let instance_id = instance_id.to_owned();
        Self { instance_id, listed: false, open: false, ended: None, output: false, told: false }
    }
}

fn ended(id: &str, end: End, folder: Option<&Folder>) -> OperationReport {
    let (state, message) = match end.how {
        How::ExitCode(_) => (OperationState::Succeeded, None),
        How::Failed(word) => (OperationState::Failed, Some(word.as_str().to_owned())),
    };
    let exit_code = match end.how {
        How::ExitCode(code) => json!(code),
        How::Failed(_) => Value::Null,
    };
    let result = match (folder.map(Folder::kept), end.how) {
        (Some(Ok(kept)), _) => json!({
            "exit_code": exit_code,
            "stdout": BASE64.encode(&kept.stdout),
            "stderr": BASE64.encode(&kept.stderr),
            "truncated": kept.cut || end.cut,
        }),
        // Without the streams the control plane says itself that they are not whole.
        (_, How::ExitCode(_)) => json!({ "exit_code": exit_code }),
        (_, How::Failed(_)) => json!({}),
    };
    OperationReport { id: id.to_owned(), state, message, result }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn order(id: &str) -> Order {
        Order { id: id.to_owned(), deadline: None, command: Err(String::new()) }
    }

    fn exit(code: u32) -> End {
        End { how: How::ExitCode(code), cut: false }
    }

    /// State, word and what is in the result, by id.
    fn told(table: &Table) -> Vec<(String, &'static str, Option<String>, Value)> {
        let state = |state| match state {
            OperationState::Running => "running",
            OperationState::Succeeded => "succeeded",
            OperationState::Failed => "failed",
        };
        table.reports().into_iter().map(|r| (r.id, state(r.state), r.message, r.result)).collect()
    }

    /// A command that has written `text`.
    fn with_output(table: &Table, id: &str, text: &str) {
        assert!(table.admit(id, "app"));
        let folder = table.folder(id);
        ok(folder.make(false, true));
        ok(std::fs::write(folder.stdout().with_extension("newer"), text));
    }

    #[test]
    fn the_commands_of_a_report_share_the_room_of_one() {
        let dir = ok(tempfile::tempdir());
        let table = Table::new(dir.path());
        let long = "x".repeat(KEPT);
        for (id, text) in [("a", long.as_str()), ("b", "b"), ("c", long.as_str()), ("d", "d"), ("e", "e")] {
            with_output(&table, id, text);
        }
        table.end("a", exit(3));
        table.end("b", End { how: How::Failed(Word::TimedOut), cut: true });
        table.end("c", exit(0));
        table.end("d", exit(0));
        let whole = |code: Value, text: &str, cut: bool| json!({ "exit_code": code, "stdout": BASE64.encode(text.as_bytes()), "stderr": "", "truncated": cut });
        let running = |id: &str| (id.to_owned(), "running", None, json!({}));
        let ended = |id: &str, result: Value| (id.to_owned(), "succeeded", None, result);
        let word = Some("timed_out".to_owned());
        let failed = |result: Value| ("b".to_owned(), "failed", word.clone(), result);
        let expected = [
            ended("a", whole(json!(3), &long, false)),
            failed(whole(Value::Null, "b", true)),
            running("c"),
            ended("d", whole(json!(0), "d", false)),
            running("e"),
        ];
        assert_eq!(told(&table), expected);
        // They are told until the control plane has them, and then by their codes alone.
        let reports = table.reports();
        assert!(table.folder("a").exists());
        table.accepted(&reports);
        assert_eq!(["a", "b", "c", "d"].map(|id| table.folder(id).exists()), [false, false, true, false]);
        let code = |id: &str, code: u32| ended(id, json!({ "exit_code": code }));
        let third = ended("c", whole(json!(0), &long, false));
        assert_eq!(told(&table), [code("a", 3), failed(json!({})), third, code("d", 0), running("e")]);
        table.accepted(&table.reports());
        assert_eq!(told(&table), [code("a", 3), failed(json!({})), code("c", 0), code("d", 0), running("e")]);
    }

    #[test]
    fn what_is_told_and_not_listed_any_more_is_not_reported() {
        let dir = ok(tempfile::tempdir());
        let table = Table::new(dir.path());
        assert!(table.unseen(vec![order("a"), order("b")]).len() == 2);
        assert!(table.admit("a", "app") && table.admit("b", "app"));
        assert!(table.unseen(vec![order("a")]).is_empty());
        assert!(table.listed("a") && !table.listed("b"));
        // What is not listed any more is told all the same, until the control plane has its end.
        table.end("b", End { how: How::Failed(Word::NotStarted), cut: false });
        let ids = || told(&table).into_iter().map(|(id, ..)| id).collect::<Vec<_>>();
        assert_eq!(ids(), ["a", "b"]);
        table.accepted(&table.reports());
        assert_eq!(ids(), ["a"]);
        // The first end counts, and nothing is said twice.
        table.end("b", exit(0));
        assert_eq!(ids(), ["a"]);
        table.refuse("c", Word::NotAnApp);
        assert_eq!(told(&table)[1], ("c".to_owned(), "failed", Some("not_an_app".to_owned()), json!({})));
    }

    #[test]
    fn there_are_so_many_places() {
        let dir = ok(tempfile::tempdir());
        let table = Table::new(dir.path());
        for i in 0..MAX_OPEN {
            assert!(table.admit(&format!("{i}"), &format!("app {}", i / MAX_PER_INSTANCE)));
        }
        assert!(!table.admit("more", "another app"));
        // The place is free when the process is gone, not when its end is told.
        table.end("0", End { how: How::Failed(Word::TimedOut), cut: false });
        assert!(!table.admit("more", "another app"));
        table.close("0");
        table.close("8");
        assert!(table.admit("a", "app 0"));
        assert!(!table.admit("b", "app 0"), "8 of one instance");
        assert!(table.admit("c", "app 1"));
    }

    #[test]
    fn the_agent_after_this_one_tells_what_was_not_told() {
        let dir = ok(tempfile::tempdir());
        with_output(&Table::new(dir.path()), "a", "text");
        let table = Table::new(dir.path());
        table.adopt("a", "app", Some(exit(0)));
        table.adopt("b", "app", Some(exit(1)));
        table.adopt("c", "app", None);
        let result = json!({ "exit_code": 0, "stdout": BASE64.encode(b"text"), "stderr": "", "truncated": false });
        let states: Vec<_> = told(&table).into_iter().map(|(id, state, _, result)| (id, state, result)).collect();
        let expected =
            [("a", "succeeded", result), ("b", "succeeded", json!({ "exit_code": 1 })), ("c", "running", json!({}))];
        assert_eq!(states, expected.map(|(id, state, result)| (id.to_owned(), state, result)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_command_is_known_for_a_while_after_its_end_was_told() {
        let dir = ok(tempfile::tempdir());
        let table = Table::new(dir.path());
        assert!(table.admit("a", "app"));
        table.end("a", exit(0));
        table.close("a");
        tokio::time::advance(REMEMBERED).await;
        assert!(table.forget_old().is_empty(), "nobody has it yet");
        table.accepted(&table.reports());
        assert!(table.forget_old().is_empty(), "it is still listed");
        assert!(table.unseen(vec![]).is_empty());
        assert_eq!(table.forget_old(), ["a"]);
        assert_eq!(table.unseen(vec![order("a")]).len(), 1);
    }

    #[tokio::test]
    async fn only_the_newest_orders_are_taken_and_once() {
        let dir = ok(tempfile::tempdir());
        let table = Table::new(dir.path());
        let state = Arc::new(DesiredState::empty());
        for id in ["a", "b"] {
            table.hand_over(Fresh { state: state.clone(), orders: vec![order(id)] });
        }
        let ids: Vec<String> = table.fresh().await.orders.into_iter().map(|order| order.id).collect();
        assert_eq!(ids, ["b"]);
        assert!(tokio::time::timeout(Duration::from_millis(20), table.fresh()).await.is_err());
    }
}
