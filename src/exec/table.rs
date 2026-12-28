//! The commands that this agent knows, for the three who ask: the loop that takes orders, the
//! reports, and the commands themselves.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use data_encoding::BASE64;
use serde_json::json;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, timeout};

use super::journal::{End, How, Word};
use super::order::Order;
use super::output::{Folder, KEPT};
use crate::protocol::types::{OperationReport, OperationState};
use crate::validate::DesiredState;

/// As many commands run in one instance,
const MAX_PER_INSTANCE: usize = 8;
/// as many in all services of the server,
const MAX_OPEN: usize = 32;
/// and as many in its sandboxes. The program in each does the work there, and here is what connects them with their clients.
const MAX_IN_SANDBOXES: usize = 256;
/// As much is wanted at once with files of one sandbox,
const MAX_FILES_IN_ONE: usize = 32;
/// and in all of them. Only a few of these are done at once, and the others wait for that.
const MAX_FILES: usize = 128;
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

/// What has become of an order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// `disk_full`: its sandbox had no room left then.
    Ended { end: End, disk_full: bool },
    /// The command runs, and goes on without anybody.
    Started,
    /// That was done which is no command.
    Done,
    /// How the command stands that was asked for. Without `how` it runs.
    Seen { how: Option<How>, cut: bool, disk_full: bool },
}

impl From<End> for Over {
    fn from(end: End) -> Self {
        Self::Ended { end, disk_full: false }
    }
}

impl From<Word> for Over {
    fn from(word: Word) -> Self {
        End { how: How::Failed(word), cut: false }.into()
    }
}

/// What an order has a place among.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Among {
    /// The commands of services.
    Services,
    /// Those of sandboxes.
    Sandboxes,
    /// What is wanted with files.
    Files,
}

impl Among {
    /// So many of one instance, and so many of all.
    fn most(self) -> (usize, usize) {
        match self {
            Self::Services => (MAX_PER_INSTANCE, MAX_OPEN),
            Self::Sandboxes => (MAX_PER_INSTANCE, MAX_IN_SANDBOXES),
            Self::Files => (MAX_FILES_IN_ONE, MAX_FILES),
        }
    }
}

struct Entry {
    instance_id: String,
    among: Among,
    /// In the newest desired state.
    listed: bool,
    /// It counts until its process is gone.
    open: bool,
    over: Option<(Over, Instant)>,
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
    /// Each time that the control plane lists something else, or has taken a report.
    moves: watch::Sender<()>,
}

impl Table {
    pub fn new(run_dir: &Path) -> Self {
        Self {
            run_dir: run_dir.to_owned(),
            state: Mutex::default(),
            came: Notify::new(),
            changed: Notify::new(),
            moves: watch::Sender::default(),
        }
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
        let unseen = orders.into_iter().filter(|order| !state.entries.contains_key(&order.id)).collect();
        drop(state);
        self.moves.send_replace(());
        unseen
    }

    /// Gives a new order a place. `false`: there is none.
    pub fn admit(&self, id: &str, instance_id: &str, among: Among) -> bool {
        let mut state = self.state();
        let open = state.entries.values().filter(|entry| entry.open && entry.among == among);
        let (own, all) =
            open.fold((0, 0), |(own, all), entry| (own + usize::from(entry.instance_id == instance_id), all + 1));
        let (most_own, most) = among.most();
        let free = own < most_own && all < most;
        if free {
            let entry = Entry { among, listed: true, open: true, ..Entry::new(instance_id) };
            state.entries.insert(id.to_owned(), entry);
        }
        free
    }

    /// An order that needs no place: a question, or a command that may run in its sandbox already.
    pub fn enter(&self, id: &str) {
        self.state().entries.insert(id.to_owned(), Entry { listed: true, ..Entry::new("") });
    }

    /// A new command that does not run.
    pub fn refuse(&self, id: &str, word: Word) {
        let over = Some((word.into(), Instant::now()));
        self.state().entries.insert(id.to_owned(), Entry { listed: true, over, ..Entry::new("") });
        self.tell();
    }

    /// One that the agent before this one knew.
    pub fn adopt(&self, id: &str, instance_id: &str, end: Option<End>) {
        let over = end.map(|end| (end.into(), Instant::now()));
        let output = end.is_some() && self.folder(id).exists();
        let entry = Entry { open: end.is_none(), over, output, ..Entry::new(instance_id) };
        self.state().entries.insert(id.to_owned(), entry);
    }

    /// Whether the control plane still wants it.
    pub fn listed(&self, id: &str) -> bool {
        self.state().entries.get(id).is_some_and(|entry| entry.listed)
    }

    /// Whether its end is known here.
    pub fn has_ended(&self, id: &str) -> bool {
        self.state().entries.get(id).is_some_and(|entry| entry.over.is_some())
    }

    /// Returns when the control plane does not want it any more.
    pub async fn unlisted(&self, id: &str) {
        self.once(id, |entry| !entry.listed).await;
    }

    /// Returns when the control plane has its end.
    pub async fn taken(&self, id: &str) {
        self.once(id, |entry| entry.told).await;
    }

    async fn once(&self, id: &str, is: impl Fn(&Entry) -> bool) {
        let mut moves = self.moves.subscribe();
        while self.state().entries.get(id).is_some_and(|entry| !is(entry)) {
            let _ = moves.changed().await;
        }
    }

    /// How it ended. Only the first time counts.
    pub fn end(&self, id: &str, over: impl Into<Over>) {
        let output = self.folder(id).exists();
        if let Some(entry) = self.state().entries.get_mut(id).filter(|entry| entry.over.is_none()) {
            entry.over = Some((over.into(), Instant::now()));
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
        let old = |entry: &Entry| entry.over.is_some_and(|(_, at)| at.elapsed() >= REMEMBERED);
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
            reports.push(match entry.over {
                Some((over, _)) if entry.output => {
                    with_output.push((reports.len(), over));
                    running(id)
                }
                Some((over, _)) => report(id, over, None),
                None => running(id),
            });
        }
        let mut room = ROOM;
        for (at, over) in with_output {
            let id = reports[at].id.clone();
            let folder = self.folder(&id);
            if let Some(left) = room.checked_sub(folder.size()) {
                room = left;
                reports[at] = report(&id, over, Some(&folder));
            }
        }
        reports
    }

    /// The control plane has taken these.
    pub fn accepted(&self, reports: &[OperationReport]) {
        let mut taken = Vec::new();
        let mut state = self.state();
        for report in reports.iter().filter(|report| report.state != OperationState::Running) {
            let Some(entry) = state.entries.get_mut(&report.id).filter(|entry| entry.over.is_some()) else { continue };
            entry.told = true;
            if std::mem::take(&mut entry.output) {
                taken.push(self.folder(&report.id));
            }
        }
        let more = state.entries.values().any(|entry| entry.output);
        drop(state);
        self.moves.send_replace(());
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
        let among = Among::Services;
        Self { instance_id, among, listed: false, open: false, over: None, output: false, told: false }
    }
}

/// What the control plane hears of an order that is over. `folder`: what its command has written.
fn report(id: &str, over: Over, folder: Option<&Folder>) -> OperationReport {
    let (how, cut, disk_full) = match over {
        Over::Ended { end, disk_full } => (Some(end.how), end.cut, disk_full),
        Over::Started | Over::Done => (None, false, false),
        Over::Seen { how, cut, disk_full } => (how, cut, disk_full),
    };
    let (exit_code, problem) = (how.and_then(How::exit_code), how.and_then(How::problem));
    let kept = folder.and_then(|folder| folder.kept().ok());
    let mut result = match over {
        Over::Started => json!({ "started": true }),
        Over::Done => json!({}),
        Over::Seen { .. } => json!({ "running": how.is_none(), "exit_code": exit_code, "problem": problem }),
        Over::Ended { .. } if kept.is_none() && problem.is_some() => json!({}),
        Over::Ended { .. } => json!({ "exit_code": exit_code }),
    };
    // Without the streams the control plane says itself that they are not whole.
    if let Some(kept) = kept {
        result["stdout"] = json!(BASE64.encode(&kept.stdout));
        result["stderr"] = json!(BASE64.encode(&kept.stderr));
        result["truncated"] = json!(kept.cut || cut);
    }
    if disk_full {
        result["disk_full"] = json!(true);
    }
    // A question that was answered has succeeded, whatever the answer is.
    let failed = problem.filter(|_| matches!(over, Over::Ended { .. }));
    OperationReport {
        id: id.to_owned(),
        state: if failed.is_some() { OperationState::Failed } else { OperationState::Succeeded },
        message: failed.map(|word| word.as_str().to_owned()),
        result,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn order(id: &str) -> Order {
        Order { id: id.to_owned(), deadline: None, what: Err(String::new()) }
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
        assert!(table.admit(id, "app", Among::Services));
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
        assert!(table.admit("a", "app", Among::Services) && table.admit("b", "app", Among::Services));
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
        // Those in sandboxes take none from the others.
        for i in 0..MAX_IN_SANDBOXES - 1 {
            assert!(table.admit(&format!("s{i}"), &format!("sandbox {}", i / MAX_PER_INSTANCE), Among::Sandboxes));
        }
        assert!(!table.admit("more", "sandbox 0", Among::Sandboxes), "8 of one sandbox");
        table.enter("a question");
        assert!(table.admit("the last", "another sandbox", Among::Sandboxes));
        assert!(!table.admit("more", "a third one", Among::Sandboxes));
        for i in 0..MAX_OPEN {
            assert!(table.admit(&format!("{i}"), &format!("app {}", i / MAX_PER_INSTANCE), Among::Services));
        }
        assert!(!table.admit("more", "another app", Among::Services));
        // The place is free when the process is gone, not when its end is told.
        table.end("0", End { how: How::Failed(Word::TimedOut), cut: false });
        assert!(!table.admit("more", "another app", Among::Services));
        table.close("0");
        table.close("8");
        assert!(table.admit("a", "app 0", Among::Services));
        assert!(!table.admit("b", "app 0", Among::Services), "8 of one instance");
        assert!(table.admit("c", "app 1", Among::Services));
        // What is wanted with files takes none from the commands either.
        for i in 0..MAX_FILES - 1 {
            assert!(table.admit(&format!("f{i}"), &format!("sandbox {}", i / MAX_FILES_IN_ONE), Among::Files));
        }
        assert!(!table.admit("more", "sandbox 0", Among::Files), "32 of one sandbox");
        assert!(table.admit("the last file", "another sandbox", Among::Files));
        assert!(!table.admit("more", "a third one", Among::Files));
    }

    #[test]
    fn what_is_told_of_the_commands_in_a_sandbox() {
        let dir = ok(tempfile::tempdir());
        let table = Table::new(dir.path());
        let cases = [
            ("a", Over::Started, None),
            ("b", Over::Ended { end: exit(1), disk_full: true }, Some(["out", "err"])),
            ("c", Word::OutOfMemory.into(), None),
            ("d", Over::Seen { how: None, cut: true, disk_full: false }, Some(["so far", ""])),
            ("e", Over::Seen { how: Some(How::Failed(Word::TimedOut)), cut: false, disk_full: true }, None),
            ("f", Over::Done, None),
        ];
        for (id, over, output) in cases {
            table.enter(id);
            if let Some(streams) = output {
                ok(table.folder(id).put(streams.map(str::as_bytes)));
            }
            table.end(id, over);
        }
        let text = |text: &str| BASE64.encode(text.as_bytes());
        let ended = json!({ "exit_code": 1, "stdout": text("out"), "stderr": text("err"), "truncated": false, "disk_full": true });
        let runs = json!({ "running": true, "exit_code": null, "problem": null, "stdout": text("so far"), "stderr": "",
                           "truncated": true });
        let seen = json!({ "running": false, "exit_code": null, "problem": "timed_out", "disk_full": true });
        let expected = [
            ("a", "succeeded", None, json!({ "started": true })),
            ("b", "succeeded", None, ended),
            ("c", "failed", Some("out_of_memory".to_owned()), json!({})),
            ("d", "succeeded", None, runs),
            ("e", "succeeded", None, seen),
            ("f", "succeeded", None, json!({})),
        ];
        assert_eq!(told(&table), expected.map(|(id, state, word, result)| (id.to_owned(), state, word, result)));
    }

    #[tokio::test]
    async fn whoever_looks_after_a_command_hears_what_the_control_plane_does() {
        let dir = ok(tempfile::tempdir());
        let table = Table::new(dir.path());
        assert!(table.admit("a", "sandbox", Among::Sandboxes));
        let soon = Duration::from_secs(20);
        let (mut taken, mut unlisted) = (Box::pin(table.taken("a")), Box::pin(table.unlisted("a")));
        assert!(is_quiet(&mut taken).await && is_quiet(&mut unlisted).await);
        table.accepted(&table.reports());
        assert!(is_quiet(&mut taken).await, "it has only heard that it runs");
        table.end("a", exit(0));
        table.accepted(&table.reports());
        assert!(timeout(soon, taken).await.is_ok() && is_quiet(&mut unlisted).await);
        assert_eq!(table.unseen(vec![order("b")]).len(), 1);
        assert!(timeout(soon, unlisted).await.is_ok());
        assert!(timeout(soon, table.taken("never there")).await.is_ok());
    }

    async fn is_quiet(of: &mut (impl Future<Output = ()> + Unpin)) -> bool {
        timeout(Duration::from_millis(20), of).await.is_err()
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
        assert!(table.admit("a", "app", Among::Services));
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
