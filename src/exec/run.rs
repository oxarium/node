//! One command, from its order until nothing is left of it.
//!
//! It runs at most once. So its start is noted before it is asked for, what may have run is never
//! started again, and its end is noted before the runtime forgets it.
//!
//! One without a stream goes on when the agent ends, for as long as it has time. One with a stream
//! ends with its client: it is told so by SIGHUP, as whoever sat at a terminal that is gone.

use std::future::pending;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::Console;
use super::journal::{End, How, Journal, Moment, Note, Notes, Word};
use super::order::{Command, Input};
use super::output::{Output, Pipes};
use super::stream::{self, Side};
use super::table::Table;
use crate::app::{AppView, Phase, Using, WakeHandle};
use crate::protocol::client::Line;
use crate::protocol::types::InstanceState;
use crate::runtime::{ExecProcess, NotStarted, ProcessId, Processes, RuntimeError, StartError, TaskStatus, Window};
use crate::secret::redact;
use crate::wake::{Registry, Target};

const SIGHUP: u32 = 1;
const SIGTERM: u32 = 15;
const SIGKILL: u32 = 9;
/// What a command has after the first signal to end by itself, and what the kernel has after SIGKILL
/// before the end of its time is told without it.
const GRACE: Duration = Duration::from_secs(5);
const GONE: Duration = Duration::from_secs(10);
/// The runtime starts a process first and then gives up on one of whose output nobody reads, after
/// 30 s. One that it still calls "made" so long after the start was asked for may have run.
const MADE: Duration = Duration::from_secs(25);
/// Who has not ended by then is noted to run,
const SOON: Duration = Duration::from_millis(300);
/// and by then the control plane is told so. Nobody waits for that word as for the end.
const TOLD: Duration = Duration::from_secs(1);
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
    pub console: Console,
}

/// A process that has started.
struct Started {
    process: ProcessId,
    mark: String,
    pipes: Pipes,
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
pub async fn run<R: Processes>(ctx: Arc<Context<R>>, id: String, mut command: Command, until: Instant) {
    let _open = Open(&ctx.table, &id);
    let work = async {
        let mut line = None;
        match begin(&ctx, &id, &command, &mut line, until).await {
            Ok(started) => {
                tracing::info!(operation = %id, instance = %command.instance_id, "a command has started");
                let time = Duration::from_secs(command.timeout_s.into());
                let (input, terminal) = (command.stdin.take(), command.terminal);
                // With its variables.
                drop(command);
                match line {
                    Some(line) => converse(&ctx, &id, started, line, terminal).await,
                    None => follow(&ctx, &id, started, input, Instant::now() + time).await,
                }
            }
            Err(refused) => {
                let word = refused.0;
                let told = async {
                    if let Some(line) = line {
                        stream::refuse(line, word).await;
                    }
                };
                tokio::join!(refuse(&ctx, &id, refused), told);
            }
        }
    };
    tokio::pin!(work);
    if timeout(TOLD, work.as_mut()).await.is_err() {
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
    let folder = ctx.table.folder(&id);
    let pipes = Pipes::open(&folder).unwrap_or_else(|_| Pipes::none());
    let instance = known(&ctx.registry, &note.instance_id, Instant::now() + KNOWN).await;
    let using = instance.map(|instance| instance.uses.enter());
    let found = find(&ctx, &note, &process).await;
    tracing::info!(operation = %id, instance = %note.instance_id, found = ?found, "going on with a command");
    match found {
        Found::Runs(left) => {
            let started = Started { process, mark: note.mark, pipes, using };
            if note.stream {
                // Its client was gone with the agent.
                hang_up(&ctx, &id, started).await;
            } else {
                follow(&ctx, &id, started, None, Instant::now() + left).await;
            }
        }
        Found::Ended(how) => {
            if !note.stream {
                Output::new(folder, pipes).rest().await;
            }
            drop(using);
            finish(&ctx, &id, &process, End { how, cut: true }, note.stream).await;
            forget(&ctx, &process).await;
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

/// Starts a command, for one with a stream after its client is there: that one is in `line` then,
/// also when the command has not started.
async fn begin<R: Processes>(
    ctx: &Context<R>,
    id: &str,
    command: &Command,
    line: &mut Option<Line>,
    until: Instant,
) -> Result<Started, Refused> {
    let handle = known(&ctx.registry, &command.instance_id, until).await.ok_or(Word::NotRunning)?;
    // Before the instance is looked at: it does not doze off any more then.
    let using = handle.uses.enter();
    if command.stream {
        meet(ctx, id, &handle, line, until).await?;
    }
    start(ctx, id, &handle, command, using, until).await
}

/// Reaches the client of a command, and wakes the instance meanwhile.
async fn meet<R: Processes>(
    ctx: &Context<R>,
    id: &str,
    handle: &WakeHandle,
    line: &mut Option<Line>,
    until: Instant,
) -> Result<(), Word> {
    let mut view = handle.view.clone();
    let opens = stream::open(&ctx.console, &ctx.table, id, until);
    let wakes = timeout_at(until, place(&ctx.registry, handle, &mut view));
    tokio::pin!(opens, wakes);
    let mut awake = false;
    while !awake || line.is_none() {
        let other_side = line.as_ref().map(|line| &line.other_side);
        let leaves = async {
            match other_side {
                Some(client) => client.leaves().await,
                None => pending().await,
            }
        };
        tokio::select! {
            opened = opens.as_mut(), if line.is_none() => *line = Some(opened.ok_or(Word::NotStarted)?),
            ready = wakes.as_mut(), if !awake => {
                ready.ok().flatten().ok_or(Word::NotRunning)?;
                awake = true;
            }
            // It did not want to wait for so long.
            () = leaves => return Err(Word::NotStarted),
        }
    }
    Ok(())
}

async fn start<R: Processes>(
    ctx: &Context<R>,
    id: &str,
    handle: &WakeHandle,
    command: &Command,
    using: Using,
    until: Instant,
) -> Result<Started, Refused> {
    let mut view = handle.view.clone();
    let programs = match &command.words {
        Some(words) => vec![words.clone()],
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
                let e = match start_one(ctx, id, &process, &mark, args, command, until).await {
                    Ok(pipes) => return Ok(Started { process, mark, pipes, using: Some(using) }),
                    Err(e) => e,
                };
                if e.reason != NotStarted::NoProgram {
                    let text = without_secrets(&e.text, command);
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
            let word = if command.words.is_none() { Word::NoShell } else { Word::NotFound };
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
async fn start_one<R: Processes>(
    ctx: &Context<R>,
    id: &str,
    process: &ProcessId,
    mark: &str,
    args: &[String],
    command: &Command,
    until: Instant,
) -> Result<Pipes, StartError> {
    let failed = |e: io::Error| StartError::new(NotStarted::Failed, e.to_string());
    let folder = ctx.table.folder(id);
    let reads = command.stream || command.stdin.is_some();
    folder.make(reads, command.terminal.is_none()).map_err(failed)?;
    let pipes = Pipes::open(&folder).map_err(failed)?;
    let (key, note) = (
        id.to_owned(),
        Note {
            instance_id: command.instance_id.clone(),
            container_id: process.container_id.clone(),
            mark: mark.to_owned(),
            asked: Moment::now().map_err(failed)?,
            timeout_s: command.timeout_s,
            stream: command.stream,
            stdin: command.stdin.is_some(),
            runs: false,
            end: None,
        },
    );
    ctx.journal.change(move |notes| drop(notes.insert(key, note))).await.map_err(failed)?;
    let what = ExecProcess {
        args: args.to_vec(),
        env: command.env.clone(),
        stdin: reads.then(|| folder.stdin()),
        stdout: folder.stdout(),
        stderr: folder.stderr(),
        terminal: command.terminal,
    };
    if let Err(e) = ctx.runtime.make_process(process, &what).await {
        return Err(undo(ctx, process, e).await);
    }
    let Err(e) = ctx.runtime.start_process(process, &args[0], until).await else { return Ok(pipes) };
    if e.reason == NotStarted::Unknown {
        // Perhaps only the answer was lost.
        let state = timeout(LOST, ctx.runtime.process_state(process)).await;
        if matches!(state, Ok(Ok(Some(TaskStatus::Running | TaskStatus::Paused)))) {
            return Ok(pipes);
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

/// Follows a process to its end, or to that of its time, and tells it with the last of its output.
async fn follow<R: Processes>(ctx: &Context<R>, id: &str, started: Started, input: Option<Input>, until: Instant) {
    let Started { process, mark, pipes, using } = started;
    let mut output = Output::new(ctx.table.folder(id), pipes);
    let end = {
        let ended = ends(ctx.runtime.as_ref(), &process, &mark);
        tokio::pin!(ended);
        let (how, gone) = {
            let reads = async {
                output.read().await;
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
        output.rest().await;
        let end = End { how, cut: output.lost() };
        if !gone {
            // Not even SIGKILL has ended it so far. Its time is over all the same.
            ctx.table.end(id, end);
            ended.await;
        }
        end
    };
    drop((output, using));
    finish(ctx, id, &process, end, false).await;
    forget(ctx, &process).await;
}

/// Lets a process and the client who sits in front of it talk, until one of the two is gone.
async fn converse<R: Processes>(
    ctx: &Context<R>,
    id: &str,
    mut started: Started,
    line: Line,
    terminal: Option<Window>,
) {
    let (runtime, folder) = (&*ctx.runtime, ctx.table.folder(id));
    {
        let Started { process, mark, pipes, using } = &mut started;
        let process = &*process;
        let (tell, told) = oneshot::channel();
        let talks = stream::talk(line, Side { runtime, process, folder: &folder, terminal }, pipes, told);
        let runs = async {
            sleep(SOON).await;
            note_running(ctx, id).await;
            pending::<()>().await;
        };
        tokio::pin!(talks);
        tokio::select! {
            how = ends(runtime, process, mark) => {
                *using = None;
                // The client gets the last of its output in its own time, and then hears the same.
                let _ = tell.send(how);
                tokio::join!(finish(ctx, id, process, End { how, cut: false }, true), talks);
                return forget(ctx, process).await;
            }
            () = talks.as_mut() => {}
            () = runs => {}
        }
    }
    hang_up(ctx, id, started).await;
}

/// Ends a process whose client is gone.
async fn hang_up<R: Processes>(ctx: &Context<R>, id: &str, started: Started) {
    let Started { process, mark, mut pipes, using } = started;
    let how = {
        let ended = ends(ctx.runtime.as_ref(), &process, &mark);
        tokio::pin!(ended);
        let stops = async {
            match stop(ctx.runtime.as_ref(), &process, SIGHUP, ended.as_mut()).await {
                Some(how) => how,
                None => ended.await,
            }
        };
        // It may have something to say about it, and nobody hears it.
        let reads = async {
            pipes.drain().await;
            pending().await
        };
        tokio::select! {
            how = stops => how,
            how = reads => how,
        }
    };
    drop((pipes, using));
    finish(ctx, id, &process, End { how, cut: false }, true).await;
    forget(ctx, &process).await;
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
            close_input(ctx.runtime.as_ref(), process).await;
        }
    }
    note_running(ctx, id).await;
    true
}

/// Lets a process see the end of what it reads.
pub(super) async fn close_input<R: Processes>(runtime: &R, process: &ProcessId) {
    while let Err(RuntimeError::Unavailable(e)) = runtime.close_stdin(process).await {
        tracing::debug!(operation = %process.exec_id, error = %e, "cannot end the input of a command");
        sleep(ASK_AGAIN).await;
    }
}

async fn note_running<R>(ctx: &Context<R>, id: &str) {
    let key = id.to_owned();
    let runs = move |notes: &mut Notes| {
        if let Some(note) = notes.get_mut(&key) {
            note.runs = true;
        }
    };
    if let Err(e) = ctx.journal.change(runs).await {
        tracing::warn!(operation = %id, error = %e, "cannot note that a command runs");
    }
}

/// Waits for the end of a process, for as long as it has. When its time is over it is ended. The
/// second one says whether it is gone.
async fn in_time<R: Processes>(
    runtime: &R,
    process: &ProcessId,
    until: Instant,
    mut ends: Pin<&mut impl Future<Output = How>>,
) -> (How, bool) {
    match timeout_at(until, ends.as_mut()).await {
        Ok(how) => (how, true),
        Err(_) => (How::Failed(Word::TimedOut), stop(runtime, process, SIGTERM, ends).await.is_some()),
    }
}

/// Asks a process with `signal` to end, and ends it when it does not. `None`: it is still there.
async fn stop<R: Processes>(
    runtime: &R,
    process: &ProcessId,
    signal: u32,
    mut ends: Pin<&mut impl Future<Output = How>>,
) -> Option<How> {
    for (signal, time) in [(signal, GRACE), (SIGKILL, GONE)] {
        let signalled = async {
            if let Err(e) = runtime.signal_process(process, signal).await {
                tracing::warn!(operation = %process.exec_id, signal, error = %e, "cannot signal a command");
            }
            pending::<()>().await;
        };
        tokio::select! {
            how = ends.as_mut() => return Some(how),
            () = signalled => {}
            () = sleep(time) => {}
        }
    }
    None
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
        // along, and one that has ended by itself is gone in a moment: that is what SIGKILL may mean,
        // and a code without a signal.
        let looks = if matches!(ended, Ok(code) if code != 128 && code != 128 + SIGKILL) { 1 } else { 20 };
        for look in 0..looks {
            if look > 0 {
                sleep(Duration::from_millis(50)).await;
            }
            if runtime.task_ends(&process.container_id, mark) {
                return How::Failed(Word::ContainerEnded);
            }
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

/// Notes the end of a command that has run, and tells it. After that the runtime may forget it.
async fn finish<R: Processes>(ctx: &Context<R>, id: &str, process: &ProcessId, end: End, stream: bool) {
    if end.how == How::Failed(Word::UnknownEnd) {
        return refuse(ctx, id, Refused(Word::UnknownEnd, Some(process.clone()))).await;
    }
    if stream {
        // Its client has the output, or nobody.
        remove_folder(ctx, id);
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
}

/// Tells that a command has not run, or that nobody knows, and ends what there may be of it.
async fn refuse<R: Processes>(ctx: &Context<R>, id: &str, Refused(word, process): Refused) {
    remove_folder(ctx, id);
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

fn remove_folder<R>(ctx: &Context<R>, id: &str) {
    if let Err(e) = ctx.table.folder(id).remove() {
        tracing::warn!(operation = %id, error = %e, "cannot remove the folder of a command");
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
