//! One command, from its order until nothing is left of it.
//!
//! It runs at most once. So its start is noted before it is asked for, what may have run is never
//! started again, and its end is noted before the runtime forgets it.

use std::future::pending;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::journal::{End, How, Journal, Moment, Note, Notes, Word};
use super::order::{Command, Input};
use super::output::Output;
use super::table::Table;
use crate::app::{AppView, Phase, Using, WakeHandle};
use crate::protocol::types::InstanceState;
use crate::runtime::{ExecProcess, NotStarted, ProcessId, Processes, RuntimeError, StartError, TaskStatus};
use crate::secret::redact;
use crate::wake::{Registry, Target};

const SIGTERM: u32 = 15;
const SIGKILL: u32 = 9;
/// What a command has after SIGTERM to end by itself, and what the kernel has after SIGKILL before
/// the end of its time is told without it.
const GRACE: Duration = Duration::from_secs(5);
const GONE: Duration = Duration::from_secs(10);
/// The runtime starts a process first and then gives up on one of whose output nobody reads, after
/// 30 s. One that it still calls "made" so long after the start was asked for may have run.
const MADE: Duration = Duration::from_secs(25);
/// Who has not ended by then is told to run.
const SOON: Duration = Duration::from_millis(300);
/// Between two tries to start in a container that comes, goes or stands still.
const AGAIN: Duration = Duration::from_millis(100);
/// Between two questions to a runtime that does not answer.
const ASK_AGAIN: Duration = Duration::from_millis(500);
/// How long containerd may take to answer again when an answer was lost.
const LOST: Duration = Duration::from_secs(5);
/// Between two tries to note an end on a disk that takes nothing.
const NOTE_AGAIN: Duration = Duration::from_secs(10);
/// How long an instance may take to be known, right after the agent's start.
const KNOWN: Duration = Duration::from_secs(3);

pub struct Context<R> {
    pub runtime: Arc<R>,
    pub registry: Registry,
    pub journal: Journal,
    pub table: Arc<Table>,
}

/// A process that has started.
struct Started {
    process: ProcessId,
    mark: String,
    /// When its time is over.
    until: Instant,
    /// `None`: what it writes is lost.
    output: Option<Output>,
    input: Option<Input>,
    /// Its instance does not sleep meanwhile.
    using: Option<Using>,
}

/// Why there is no process, and one to end if there may be one.
struct Refused(Word, Option<ProcessId>);

impl From<Word> for Refused {
    fn from(word: Word) -> Self {
        Self(word, None)
    }
}

/// Closes the command's entry, whatever happens. When the agent itself ends, the next one goes on
/// with the command: nothing is told then.
struct Open<'a>(&'a Table, &'a str);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.end(self.1, End { how: How::Failed(Word::UnknownEnd), cut: false });
        }
        self.0.close(self.1);
    }
}

/// Runs a command that has a place in the table. `until`: when it has to have started.
pub async fn run<R: Processes>(ctx: Arc<Context<R>>, id: String, command: Command, until: Instant) {
    let _open = Open(&ctx.table, &id);
    let instance_id = command.instance_id.clone();
    let work = async {
        let Some(handle) = known(&ctx.registry, &instance_id, until).await else {
            return refuse(&ctx, &id, Refused(Word::NotRunning, None)).await;
        };
        match start(&ctx, &id, &handle, command, until).await {
            Ok(started) => {
                tracing::info!(operation = %id, instance = %instance_id, "a command has started");
                follow(&ctx, &id, started).await;
            }
            Err(refused) => refuse(&ctx, &id, refused).await,
        }
    };
    tokio::pin!(work);
    if timeout(SOON, work.as_mut()).await.is_err() {
        if !ctx.table.has_ended(&id) {
            ctx.table.tell();
        }
        work.await;
    }
}

/// Goes on with a command that an agent before this one has noted.
pub async fn go_on<R: Processes>(ctx: Arc<Context<R>>, id: String, note: Note) {
    let _open = Open(&ctx.table, &id);
    let process = ProcessId { container_id: note.container_id.clone(), exec_id: id.clone() };
    if note.end.is_some() {
        // Perhaps it was only noted.
        return forget(&ctx, &process).await;
    }
    // Before anything is asked: the runtime may wait for somebody who reads, and until then it
    // answers nothing about this process.
    let mut output = Output::open(&ctx.table.folder(&id)).ok();
    let instance = known(&ctx.registry, &note.instance_id, Instant::now() + KNOWN).await;
    let using = instance.map(|instance| instance.uses.enter());
    let found = find(&ctx, &note, &process).await;
    tracing::info!(operation = %id, instance = %note.instance_id, found = ?found, "going on with a command");
    match found {
        Found::Runs(left) => {
            let until = Instant::now() + left;
            let started = Started { process, mark: note.mark, until, output, input: None, using };
            follow(&ctx, &id, started).await;
        }
        Found::Ended(how) => {
            if let Some(output) = &mut output {
                output.rest().await;
            }
            drop((output, using));
            finish(&ctx, &id, process, End { how, cut: true }).await;
        }
        Found::Refused(word) => refuse(&ctx, &id, Refused(word, Some(process))).await,
    }
}

#[derive(Debug)]
enum Found {
    /// And has so much of its time left.
    Runs(Duration),
    /// While nobody read what it wrote.
    Ended(How),
    /// It has not run, or nobody can say.
    Refused(Word),
}

async fn find<R: Processes>(ctx: &Context<R>, note: &Note, process: &ProcessId) -> Found {
    let whole = !note.stdin || note.runs;
    // Without an age the server was started since.
    while let Some(age) = note.asked.age() {
        match ctx.runtime.task_mark(&process.container_id).await {
            Ok(Some(mark)) if mark == note.mark => {}
            Ok(_) => break,
            Err(_) => {
                sleep(ASK_AGAIN).await;
                continue;
            }
        }
        match ctx.runtime.process_state(process).await {
            Ok(None) => return Found::Refused(Word::NotStarted),
            Ok(Some(TaskStatus::Created)) => {
                // Forgotten, it can never start.
                if ctx.runtime.forget_process(process).await.is_ok() {
                    return Found::Refused(if age <= MADE { Word::NotStarted } else { Word::UnknownEnd });
                }
            }
            // Half a password is not a password.
            Ok(Some(TaskStatus::Running | TaskStatus::Paused | TaskStatus::Stopped { .. })) if !whole => {
                return Found::Refused(Word::UnknownEnd);
            }
            Ok(Some(TaskStatus::Running | TaskStatus::Paused)) => {
                return Found::Runs(Duration::from_secs(note.timeout_s.into()).saturating_sub(age));
            }
            Ok(Some(TaskStatus::Stopped { .. })) => {
                return Found::Ended(ends(ctx.runtime.as_ref(), process, &note.mark).await);
            }
            Ok(Some(TaskStatus::Unknown)) | Err(_) => {}
        }
        sleep(ASK_AGAIN).await;
    }
    // Its container is another one by now.
    if note.runs { Found::Ended(How::Failed(Word::ContainerEnded)) } else { Found::Refused(Word::UnknownEnd) }
}

/// The instance, which the agent may only just get to know.
async fn known(registry: &Registry, instance_id: &str, until: Instant) -> Option<WakeHandle> {
    let until = until.min(Instant::now() + KNOWN);
    loop {
        match registry.get(instance_id) {
            Some(Target::App(handle)) => return Some(handle),
            Some(Target::Postgres(_)) => return None,
            None if Instant::now() >= until => return None,
            None => sleep(Duration::from_millis(50)).await,
        }
    }
}

/// The container of an instance that is awake: its id, and the volumes that it writes to.
type Place = (String, Arc<[String]>);

/// Waits until the instance has a container to run something in, and wakes one that sleeps.
async fn place(registry: &Registry, handle: &WakeHandle, view: &mut watch::Receiver<AppView>) -> Option<Place> {
    let mut woken = false;
    // One that is only being looked at, or that has to wait for something.
    let comes = Instant::now() + KNOWN;
    loop {
        let (phase, sleeps, container) = {
            let view = view.borrow_and_update();
            let container = view.container_id.clone().map(|id| (id, view.volumes.clone()));
            (view.phase, view.state == InstanceState::Sleeping, container)
        };
        let until = match phase {
            Phase::Running => return container,
            Phase::Starting if !sleeps && container.is_some() => return container,
            Phase::Starting | Phase::Sleeping | Phase::Dozing => {
                if !std::mem::replace(&mut woken, true) {
                    registry.prewarm();
                    handle.wake.notify_one();
                }
                None
            }
            Phase::Pending | Phase::Pulling => Some(comes),
            _ => return None,
        };
        let changed = async { view.changed().await.is_ok() };
        let changed = match until {
            Some(until) => timeout_at(until, changed).await.unwrap_or(false),
            None => changed.await,
        };
        if !changed {
            return None;
        }
    }
}

async fn start<R: Processes>(
    ctx: &Context<R>,
    id: &str,
    handle: &WakeHandle,
    mut command: Command,
    until: Instant,
) -> Result<Started, Refused> {
    // Before the instance is looked at: it does not doze off any more then.
    let using = handle.uses.enter();
    let mut view = handle.view.clone();
    let shell = command.words.is_none();
    let programs = match command.words.take() {
        Some(words) => vec![words],
        None => vec![vec!["bash".to_owned()], vec!["sh".to_owned()]],
    };
    let process = |container_id: &str| ProcessId { container_id: container_id.to_owned(), exec_id: id.to_owned() };
    // Why it has not started when its time is over.
    let mut word = Word::NotStarted;
    'again: loop {
        let ready = timeout_at(until, place(&ctx.registry, handle, &mut view)).await;
        let Ok(Some((container_id, volumes))) = ready else { return Err(Word::NotRunning.into()) };
        // Nothing starts in a container that stands still because its volumes are being read.
        let Ok(_moving) = timeout_at(until, handle.volume_locks.moving(&volumes)).await else {
            return Err(Word::NotStarted.into());
        };
        let mark = match ctx.runtime.task_mark(&container_id).await {
            Ok(mark) => mark,
            Err(e) => {
                tracing::warn!(operation = %id, error = %e, "cannot ask for the container of a command");
                None
            }
        };
        if let Some(mark) = mark {
            for args in &programs {
                if Instant::now() >= until || !ctx.table.listed(id) {
                    return Err(word.into());
                }
                let process = process(&container_id);
                let begun = begin(ctx, id, &process, &mark, args, &command, until).await;
                let e = match begun {
                    Ok(output) => {
                        let until = Instant::now() + Duration::from_secs(command.timeout_s.into());
                        let input = command.stdin.take();
                        return Ok(Started { process, mark, until, output: Some(output), input, using: Some(using) });
                    }
                    Err(e) => e,
                };
                if e.reason != NotStarted::NoProgram {
                    let text = without_secrets(&e.text, &command);
                    tracing::warn!(operation = %id, reason = ?e.reason, error = %text, "a command did not start");
                }
                match e.reason {
                    NotStarted::NoProgram => {}
                    NotStarted::Failed => return Err(Word::NotStarted.into()),
                    NotStarted::Unknown => return Err(Refused(Word::UnknownEnd, Some(process))),
                    NotStarted::StandsStill | NotStarted::NotRunning => {
                        let ends = e.reason == NotStarted::NotRunning;
                        word = if ends { Word::NotRunning } else { Word::NotStarted };
                        sleep(AGAIN).await;
                        continue 'again;
                    }
                }
            }
            let word = if shell { Word::NoShell } else { Word::NotFound };
            return Err(word.into());
        }
        // The container has ended, and its instance does not know yet.
        word = Word::NotRunning;
        if Instant::now() >= until {
            return Err(word.into());
        }
        sleep(AGAIN).await;
    }
}

/// Notes that the start is asked for, and asks for it. After an error there is no process, unless it
/// may have run.
async fn begin<R: Processes>(
    ctx: &Context<R>,
    id: &str,
    process: &ProcessId,
    mark: &str,
    args: &[String],
    command: &Command,
    until: Instant,
) -> Result<Output, StartError> {
    let failed = |e: io::Error| StartError::new(NotStarted::Failed, e.to_string());
    let folder = ctx.table.folder(id);
    folder.make(command.stdin.is_some()).map_err(failed)?;
    let output = Output::open(&folder).map_err(failed)?;
    let (key, note) = (
        id.to_owned(),
        Note {
            instance_id: command.instance_id.clone(),
            container_id: process.container_id.clone(),
            mark: mark.to_owned(),
            asked: Moment::now().map_err(failed)?,
            timeout_s: command.timeout_s,
            stdin: command.stdin.is_some(),
            runs: false,
            end: None,
        },
    );
    ctx.journal.change(move |notes| drop(notes.insert(key, note))).await.map_err(failed)?;
    let what = ExecProcess {
        args: args.to_vec(),
        env: command.env.clone(),
        stdin: command.stdin.is_some().then(|| folder.stdin()),
        stdout: folder.stdout(),
        stderr: folder.stderr(),
        terminal: None,
    };
    if let Err(e) = ctx.runtime.make_process(process, &what).await {
        return Err(undo(ctx, process, e).await);
    }
    let Err(e) = ctx.runtime.start_process(process, &args[0], until).await else { return Ok(output) };
    if e.reason == NotStarted::Unknown {
        // Perhaps only the answer was lost.
        let state = timeout(LOST, ctx.runtime.process_state(process)).await;
        if matches!(state, Ok(Ok(Some(TaskStatus::Running | TaskStatus::Paused)))) {
            return Ok(output);
        }
    }
    Err(undo(ctx, process, e).await)
}

/// Frees the id of a process that did not start. One that may have run is left for [`refuse`].
async fn undo<R: Processes>(ctx: &Context<R>, process: &ProcessId, e: StartError) -> StartError {
    if e.reason == NotStarted::Unknown {
        return e;
    }
    match ctx.runtime.forget_process(process).await {
        Ok(()) => e,
        Err(forget) => StartError::new(NotStarted::Failed, format!("{}; {forget}", e.text)),
    }
}

/// Follows a process to its end, and tells it.
async fn follow<R: Processes>(ctx: &Context<R>, id: &str, started: Started) {
    let Started { process, mark, until, mut output, input, using } = started;
    let end = {
        let ended = ends(ctx.runtime.as_ref(), &process, &mark);
        tokio::pin!(ended);
        let (how, gone) = {
            let reads = async {
                if let Some(output) = &mut output {
                    output.read().await;
                }
                pending().await
            };
            let gets = async {
                if hand(ctx, id, &process, input).await {
                    pending::<()>().await;
                }
                (How::Failed(Word::UnknownEnd), true)
            };
            tokio::select! {
                end = in_time(ctx.runtime.as_ref(), &process, until, ended.as_mut()) => end,
                end = reads => end,
                end = gets => end,
            }
        };
        let mut cut = output.is_none();
        if let Some(output) = &mut output {
            output.rest().await;
            cut |= output.lost;
        }
        let end = End { how, cut };
        if !gone {
            // Not even SIGKILL has ended it so far. Its time is over all the same.
            ctx.table.end(id, end);
            ended.await;
        }
        end
    };
    drop((output, using));
    finish(ctx, id, process, end).await;
}

/// Gives a process what it is to read, and notes that it runs and has it. `false`: it did not get it.
async fn hand<R: Processes>(ctx: &Context<R>, id: &str, process: &ProcessId, input: Option<Input>) -> bool {
    match input {
        // The end of a short command is noted instead.
        None => sleep(SOON).await,
        Some(input) => {
            if let Err(e) = ctx.table.folder(id).feed(&input).await {
                tracing::warn!(operation = %id, error = %e, "a command did not get its input");
                return false;
            }
            drop(input);
            while let Err(RuntimeError::Unavailable(e)) = ctx.runtime.close_stdin(process).await {
                tracing::debug!(operation = %id, error = %e, "cannot end the input of a command");
                sleep(ASK_AGAIN).await;
            }
        }
    }
    let key = id.to_owned();
    let runs = move |notes: &mut Notes| {
        if let Some(note) = notes.get_mut(&key) {
            note.runs = true;
        }
    };
    if let Err(e) = ctx.journal.change(runs).await {
        tracing::warn!(operation = %id, error = %e, "cannot note that a command runs");
    }
    true
}

/// Waits for the end of a process, for as long as it has. When its time is over it is asked to end,
/// and then ended. The second one says whether it is gone.
async fn in_time<R: Processes>(
    runtime: &R,
    process: &ProcessId,
    until: Instant,
    mut ends: Pin<&mut impl Future<Output = How>>,
) -> (How, bool) {
    if let Ok(how) = timeout_at(until, ends.as_mut()).await {
        return (how, true);
    }
    for (signal, time) in [(SIGTERM, GRACE), (SIGKILL, GONE)] {
        let signalled = async {
            if let Err(e) = runtime.signal_process(process, signal).await {
                tracing::warn!(operation = %process.exec_id, signal, error = %e, "cannot signal a command");
            }
            pending::<()>().await;
        };
        tokio::select! {
            _ = ends.as_mut() => return (How::Failed(Word::TimedOut), true),
            () = signalled => {}
            () = sleep(time) => {}
        }
    }
    (How::Failed(Word::TimedOut), false)
}

/// How a process ends that has started.
async fn ends<R: Processes>(runtime: &R, process: &ProcessId, mark: &str) -> How {
    loop {
        let ended = runtime.wait_process(process).await;
        if let Ok(code) = ended
            && code < 128
        {
            return How::ExitCode(code);
        }
        // A signal ended it, or the runtime has lost it. A container that is being ended takes it
        // along, and one that has ended by itself is gone in a moment.
        for _ in 0..20 {
            if runtime.task_ends(&process.container_id, mark) {
                return How::Failed(Word::ContainerEnded);
            }
            sleep(Duration::from_millis(50)).await;
        }
        match ended {
            Ok(code) => return How::ExitCode(code),
            Err(e) => tracing::debug!(operation = %process.exec_id, error = %e, "cannot wait for a command"),
        }
        if matches!(runtime.process_state(process).await, Ok(None | Some(TaskStatus::Created))) {
            return How::Failed(Word::UnknownEnd);
        }
    }
}

/// Notes the end of a command that has run, tells it, and lets the runtime forget it.
async fn finish<R: Processes>(ctx: &Context<R>, id: &str, process: ProcessId, end: End) {
    if end.how == How::Failed(Word::UnknownEnd) {
        return refuse(ctx, id, Refused(Word::UnknownEnd, Some(process))).await;
    }
    let mut noted = note_end(ctx, id, end).await;
    ctx.table.end(id, end);
    ctx.table.close(id);
    match end.how {
        How::ExitCode(exit_code) => tracing::info!(operation = %id, exit_code, "a command has ended"),
        How::Failed(word) => tracing::info!(operation = %id, end = word.as_str(), "a command has ended"),
    }
    while !noted {
        sleep(NOTE_AGAIN).await;
        noted = note_end(ctx, id, end).await;
    }
    forget(ctx, &process).await;
}

/// Tells that a command has not run, or that nobody knows, and ends what there may be of it.
async fn refuse<R: Processes>(ctx: &Context<R>, id: &str, Refused(word, process): Refused) {
    if let Err(e) = ctx.table.folder(id).remove() {
        tracing::warn!(operation = %id, error = %e, "cannot remove the folder of a command");
    }
    let end = End { how: How::Failed(word), cut: false };
    note_end(ctx, id, end).await;
    ctx.table.end(id, end);
    tracing::info!(operation = %id, end = word.as_str(), "a command has not run to its end");
    if let Some(process) = process {
        let _ = ctx.runtime.signal_process(&process, SIGKILL).await;
        let _ = timeout(GONE, ctx.runtime.wait_process(&process)).await;
        ctx.table.close(id);
        forget(ctx, &process).await;
    }
}

/// On the disk, if anything is noted of the command there.
async fn note_end<R>(ctx: &Context<R>, id: &str, end: End) -> bool {
    let key = id.to_owned();
    let written = ctx.journal.change(move |notes| {
        if let Some(note) = notes.get_mut(&key) {
            note.end = Some(end);
        }
    });
    written.await.inspect_err(|e| tracing::warn!(operation = %id, error = %e, "cannot note a command's end")).is_ok()
}

async fn forget<R: Processes>(ctx: &Context<R>, process: &ProcessId) {
    while let Err(e) = ctx.runtime.forget_process(process).await {
        tracing::debug!(operation = %process.exec_id, error = %e, "cannot forget a command");
        if !matches!(e, RuntimeError::Unavailable(_)) {
            return;
        }
        sleep(NOTE_AGAIN).await;
    }
}

/// An error of the runtime for the log, whatever it repeats.
fn without_secrets(text: &str, command: &Command) -> String {
    let stdin = command.stdin.as_ref().and_then(|input| std::str::from_utf8(input.expose()).ok());
    let mut secrets: Vec<&str> = command.env.iter().map(|(_, value)| value.expose()).collect();
    secrets.extend(stdin.into_iter().flat_map(str::lines));
    redact(text, &secrets).chars().take(500).collect()
}
