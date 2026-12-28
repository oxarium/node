//! Commands that a person runs in the container of an app (`instance.exec`, `exec.md`). Those in a sandbox go their own way
//! from here ([`crate::sandbox::commands`]).
//!
//! An order comes with a desired state and starts only from one that has just come: it carries
//! secrets, so it is not kept with the state on the disk. The command then runs beside the first
//! process of the container, at most once, and does not need the agent: what it writes waits in
//! pipes, and the agent after this one finds it by the operation's id. Only one that a client sits in
//! front of ends with the agent, as it ends with its client.
//!
//! Modules: [`order`] (what comes in), [`table`] (what is known, and what a report says of it),
//! [`run`] (one command from its start to its end), [`output`] (its pipes), [`stream`] (its client),
//! [`journal`] (what is noted of it on the disk).

pub mod journal;
pub mod order;
pub mod output;
pub mod run;
pub mod stream;
pub mod table;

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use tokio::task::JoinSet;
use tokio::time::Instant;

use self::journal::{Journal, Notes, Word};
use self::order::{InSandbox, Order, What};
use self::output::Folder;
use self::run::Context;
use self::table::{Among, Fresh, Table};
use crate::protocol::ControlPlane;
use crate::runtime::Processes;
use crate::sandbox::commands::Commands;
use crate::sandbox::door::Doors;
use crate::state::StateDir;
use crate::validate::{DesiredState, RunState};
use crate::wake::Registry;

/// The longest that an order may wait for its start, whatever the clock of this server says.
const STARTS_WITHIN: Duration = Duration::from_secs(30);
/// The shims write a process, its variables included, into a file with such a name for the moment
/// of its start. One that is this old was left there by a crash.
const HANDED_OVER: [&str; 2] = ["runc-process", "runsc-process"];
const LEFT: Duration = Duration::from_secs(60);

/// The control plane, as it is to be spoken to at this moment: that changes with the certificate.
pub type Console = Arc<dyn Fn() -> Arc<ControlPlane> + Send + Sync>;

/// The part of the agent that runs commands.
pub struct Exec {
    table: Arc<Table>,
    journal: Journal,
    /// What the agent before this one has noted.
    left: Notes,
}

impl Exec {
    pub fn new(state: StateDir, run_dir: &Path) -> Self {
        let (journal, left) = Journal::load(state);
        let table = Arc::new(Table::new(run_dir));
        for (id, note) in &left {
            table.adopt(id, &note.instance_id, note.end);
        }
        for (id, folder) in Folder::all(run_dir) {
            if !left.contains_key(&id)
                && let Err(e) = folder.remove()
            {
                tracing::warn!(error = %e, "cannot remove what a command left");
            }
        }
        Self { table, journal, left }
    }

    /// For the loops that talk to the control plane.
    pub fn table(&self) -> Arc<Table> {
        self.table.clone()
    }

    /// `handed_over`: the folders in which the shims write a process down. `doors`: where the sandboxes are.
    pub async fn serve<R: Processes>(
        self,
        runtime: Arc<R>,
        registry: Registry,
        console: Console,
        handed_over: Vec<PathBuf>,
        doors: Arc<Doors>,
    ) {
        let _ = tokio::task::spawn_blocking(move || handed_over.iter().for_each(|folder| remove_left(folder))).await;
        let Self { table, journal, left } = self;
        let sandboxes = Arc::new(Commands::new(doors, table.clone(), console.clone()));
        let ctx = Arc::new(Context { runtime, registry, journal, table, console });
        let mut commands = JoinSet::new();
        for (id, note) in left {
            commands.spawn(run::go_on(ctx.clone(), id, note));
        }
        loop {
            tokio::select! {
                fresh = ctx.table.fresh() => take(&ctx, &sandboxes, fresh, &mut commands),
                Some(_) = commands.join_next() => {}
            }
        }
    }
}

/// Begins with the orders of a desired state that were never seen, or tells why not.
fn take<R: Processes>(
    ctx: &Arc<Context<R>>,
    sandboxes: &Arc<Commands>,
    Fresh { state, orders }: Fresh,
    commands: &mut JoinSet<()>,
) {
    for Order { id, deadline, what } in ctx.table.unseen(orders) {
        let left = deadline.and_then(|deadline| Duration::try_from(deadline - OffsetDateTime::now_utc()).ok());
        // One that an agent has told of before is listed on, with the first of all times.
        if left.is_none()
            && let Some(deadline) = deadline.filter(|deadline| *deadline > OffsetDateTime::UNIX_EPOCH)
        {
            let ago_s = (OffsetDateTime::now_utc() - deadline).whole_seconds();
            tracing::warn!(operation = %id, ago_s, "a command came after its time: is this server's clock right?");
        }
        let begun = match what {
            Ok(what) if sandboxes.has(&state, what.instance_id()) => sandboxes.begin(&state, &id, what, left, commands),
            Ok(what) => begin(ctx, &state, &id, what, left, commands),
            Err(why) => {
                tracing::warn!(operation = %id, why = %why, "a command that cannot be run");
                Err(Word::NotStarted)
            }
        };
        if let Err(word) = begun {
            tracing::info!(operation = %id, refused = word.as_str(), "a command does not run");
            ctx.table.refuse(&id, word);
        }
    }
    let old = ctx.table.forget_old();
    if !old.is_empty() {
        let journal = ctx.journal.clone();
        commands.spawn(async move {
            // What stays is removed another time.
            let _ = journal.change(move |notes| notes.retain(|id, _| !old.contains(id))).await;
        });
    }
}

/// Begins with a command in the container of an app, or says why not.
fn begin<R: Processes>(
    ctx: &Arc<Context<R>>,
    state: &DesiredState,
    id: &str,
    what: What,
    left: Option<Duration>,
    commands: &mut JoinSet<()>,
) -> Result<(), Word> {
    let command = match what {
        What::Run(command) => command,
        // An agent before this one may have done it, in a sandbox that is not listed any more.
        What::Handle(_) if left.is_none() => return Err(Word::UnknownEnd),
        What::Look(_) | What::Handle(_) => return Err(Word::NotRunning),
    };
    let Some(left) = left else {
        // One that has run is known here by its note. Only a sandbox that is not listed any more has left none.
        let is_listed = state.instances.iter().any(|instance| instance.id == command.instance_id)
            || state.postgres.iter().any(|instance| instance.id == command.instance_id);
        return Err(if is_listed { Word::NotStarted } else { Word::UnknownEnd });
    };
    if command.in_sandbox != InSandbox::default() {
        tracing::warn!(operation = %id, instance = %command.instance_id, "only a sandbox could run this command");
        return Err(Word::NotStarted);
    }
    runs_commands(state, &command.instance_id)?;
    if !ctx.table.admit(id, &command.instance_id, Among::Services) {
        return Err(Word::TooMany);
    }
    commands.spawn(run::run(ctx.clone(), id.to_owned(), command, Instant::now() + left.min(STARTS_WITHIN)));
    Ok(())
}

/// Only services of a project have commands, and only those that are to run all the time.
fn runs_commands(state: &DesiredState, instance_id: &str) -> Result<(), Word> {
    if state.postgres.iter().any(|instance| instance.id == instance_id) {
        return Err(Word::NotAnApp);
    }
    let instance = state.instances.iter().find(|instance| instance.id == instance_id).ok_or(Word::NotRunning)?;
    let service = instance.spec.app.as_ref().filter(|app| app.service.is_some() && app.build.is_none());
    match service {
        None => Err(Word::NotAnApp),
        Some(app) if app.cron.is_some() || instance.desired != RunState::Running => Err(Word::NotRunning),
        Some(_) => Ok(()),
    }
}

/// Only plain files of the agent's own user, by their name: others may write to one of the folders.
fn remove_left(folder: &Path) {
    let own = nix::unistd::geteuid().as_raw();
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| HANDED_OVER.iter().any(|begin| name.starts_with(begin))) else {
            continue;
        };
        // Of a link itself, not of what it leads to.
        let left = entry.metadata().is_ok_and(|file| {
            let old = file.modified().is_ok_and(|at| at.elapsed().is_ok_and(|age| age >= LEFT));
            file.is_file() && file.uid() == own && old
        });
        if left && let Err(e) = std::fs::remove_file(entry.path()) {
            tracing::warn!(file = name, error = %e, "cannot remove what a crash has left");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use serde_json::{Value, json};

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn only_a_service_that_is_to_run_has_commands() {
        let service = crate::app::spec::tests::sample();
        let with = |name: &str, value: Value| {
            let mut spec = service.clone();
            spec[name] = value;
            spec
        };
        let router = json!({ "image": "registry.example.com/router:1", "sandbox": "runc", "env": {}, "ports": [],
                             "resources": { "cpu_millis": 100, "memory_bytes": 33554432 }, "health": null,
                             "identity": "db-router", "network": "host" });
        let cases = [
            ("container", "running", service.clone(), Ok(())),
            ("container", "stopped", service.clone(), Err(Word::NotRunning)),
            ("container", "running", with("schedule", json!({ "cron": "0 18 * * *" })), Err(Word::NotRunning)),
            ("container", "running", with("service", Value::Null), Err(Word::NotAnApp)),
            ("container", "running", router, Err(Word::NotAnApp)),
            ("build", "running", crate::app::build::tests::sample(), Err(Word::NotAnApp)),
            ("postgres", "running", crate::postgres::spec::tests::sample(), Err(Word::NotAnApp)),
        ];
        let id = |n: usize| format!("0193aaaa-bbbb-7ccc-8ddd-0000000000{n:02}");
        let instances: Vec<Value> = cases
            .iter()
            .enumerate()
            .map(|(n, (kind, desired, spec, _))| {
                json!({ "id": id(n), "generation": 1, "kind": kind, "desired_state": desired, "spec": spec })
            })
            .collect();
        let document = json!({ "generation": 1, "node": { "id": "n", "pool": "compute", "status": "ready", "labels": {} },
                               "instances": instances, "network": null, "operations": [] });
        let state = ok(crate::validate::parse_desired_state(document.to_string().as_bytes(), None));
        assert!(state.rejected.is_empty(), "{:?}", state.rejected);
        for (n, (kind, desired, _, expected)) in cases.iter().enumerate() {
            assert_eq!(runs_commands(&state, &id(n)), *expected, "{n}: {kind}, {desired}");
        }
        assert_eq!(runs_commands(&state, &id(40)), Err(Word::NotRunning));
    }

    #[test]
    fn what_a_crash_has_left_is_removed_and_nothing_else() {
        let dir = ok(tempfile::tempdir());
        let file = |name: &str, age: u64| {
            let file = ok(std::fs::File::create(dir.path().join(name)));
            ok(file.set_modified(SystemTime::now() - Duration::from_secs(age)));
        };
        file("runc-process123", 90);
        file("runsc-process456", 90);
        file("runc-process789", 5);
        file("another", 90);
        ok(std::fs::create_dir(dir.path().join("runc-process-folder")));
        ok(std::os::unix::fs::symlink(dir.path().join("another"), dir.path().join("runc-process-link")));
        remove_left(dir.path());
        remove_left(&dir.path().join("not there"));
        let mut left: Vec<_> = ok(std::fs::read_dir(dir.path())).flatten().map(|entry| entry.file_name()).collect();
        left.sort();
        assert_eq!(left, ["another", "runc-process-folder", "runc-process-link", "runc-process789"]);
    }

    #[test]
    fn what_a_command_left_without_a_note_is_removed() {
        let dir = ok(tempfile::tempdir());
        let state = ok(StateDir::open(dir.path().join("state")));
        let folder = Folder::of(dir.path(), "a");
        ok(folder.make(false, true));
        let exec = Exec::new(state, dir.path());
        assert!(!folder.exists() && exec.table().reports().is_empty());
    }
}
