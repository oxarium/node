//! The commands of sandboxes: `instance.exec` of an instance of the kind `sandbox`, and `sandbox.command`, which asks after
//! one that goes on without anybody. And `sandbox.file`, for whoever wants something with a file ([`super::files`]).
//!
//! The program in a sandbox starts each command once, by the id of its order, and keeps what becomes of it until the
//! control plane knows that. So nothing is written down here, and the agent after this one asks there. Somebody in there may
//! be stronger than that program and say anything in its place: that is a lie about the commands of that sandbox, and costs
//! nobody else more than the places that these have.

use std::future::pending;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, split};
use tokio::sync::{Semaphore, SemaphorePermit, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use super::door::{Door, Doors, Ended};
use super::files::{self, Not};
use super::talk::wire::Gone;
use super::talk::words::{self, Mode, Run, Size, Why};
use super::talk::{Said, State, Stream, Talk, ToCommand};
use crate::exec::Console;
use crate::exec::journal::{End, How, Word};
use crate::exec::order::{Command, Handle, InSandbox, Input, Look, What};
use crate::exec::stream::{self, hear, say, send_written};
use crate::exec::table::{Among, Over, Table};
use crate::protocol::client::Line;
use crate::protocol::types::SandboxEnd;
use crate::runtime::Window;
use crate::validate::{DesiredState, RunState};

/// A command waits so long at most until its sandbox is there, whatever the clock of this server says.
const COMES_WITHIN: Duration = Duration::from_secs(600);
/// And whoever asks after a command so long for the answer, which takes milliseconds.
const ANSWERS_WITHIN: Duration = Duration::from_secs(30);
/// What so many commands have written lies in the server's memory at once, until the control plane has it.
const OUTPUTS: usize = 8;
/// So many pieces wait here for a command that does not read them, beside those that are on their way to it.
const WAITING: usize = 1;
/// So many files go into all sandboxes or come out of them at once, beside those of commands. The others wait.
const FILES: usize = 32;
/// Each has its place for so long at most: 100 MiB with 1 Mbit/s.
const FILE_WITHIN: Duration = Duration::from_secs(900);

pub struct Commands {
    doors: Arc<Doors>,
    table: Arc<Table>,
    console: Console,
    outputs: Semaphore,
    files: Semaphore,
}

/// A sandbox that lives.
struct There {
    door: Arc<Door>,
    talk: Talk,
}

/// Why a sandbox cannot be asked.
enum NotThere {
    Ended(Ended),
    /// It has not come in time, or nobody waits for that any more.
    Late,
}

/// What has become of an order, and the room that its output has until the control plane has that too.
struct Outcome<'a> {
    over: Over,
    room: Option<SemaphorePermit<'a>>,
    /// Some of the files that its client wanted have not come.
    files_truncated: bool,
    /// For want of this file it has not started.
    file: Option<(String, Word)>,
}

impl Outcome<'_> {
    fn of(over: impl Into<Over>) -> Self {
        Self { over: over.into(), room: None, files_truncated: false, file: None }
    }

    /// Of a command that does not start because a file for it is not there.
    fn without(not: Not, path: Option<String>) -> Self {
        let why = if let Not::Possible(why) = not { Some(why) } else { None };
        let (word, disk_full) = (How::Failed(Word::NotStarted), why == Some(Why::DiskFull));
        let over = Over::Ended { end: End { how: word, cut: false }, disk_full };
        Self { file: path.zip(why.map(Word::from)), ..Self::of(over) }
    }
}

/// As the program in its sandbox says.
impl From<words::End> for Over {
    fn from(end: words::End) -> Self {
        Self::Ended { end: End { how: end.how.into(), cut: end.cut }, disk_full: end.disk_full }
    }
}

/// Of a command that has run until its sandbox ended: what it had written last is gone with that.
impl From<Ended> for Over {
    fn from(ended: Ended) -> Self {
        let word = match ended.how {
            SandboxEnd::OutOfMemory => Word::OutOfMemory,
            SandboxEnd::TooManyProcesses => Word::TooManyProcesses,
            _ => Word::ContainerEnded,
        };
        Self::Ended { end: End { how: How::Failed(word), cut: true }, disk_full: ended.disk_full }
    }
}

impl Commands {
    pub fn new(doors: Arc<Doors>, table: Arc<Table>, console: Console) -> Self {
        Self { doors, table, console, outputs: Semaphore::new(OUTPUTS), files: Semaphore::new(FILES) }
    }

    /// Whether this instance is a sandbox.
    pub fn has(&self, state: &DesiredState, instance_id: &str) -> bool {
        state.sandboxes.iter().any(|entry| entry.id == instance_id) || self.doors.get(instance_id).is_some()
    }

    /// Begins with a new order for a sandbox, or says why not. `left`: a command has to have started by then. `None`: it was
    /// handed out before, perhaps to the agent before this one.
    pub fn begin(
        self: &Arc<Self>,
        state: &DesiredState,
        id: &str,
        what: What,
        left: Option<Duration>,
        tasks: &mut JoinSet<()>,
    ) -> Result<(), Word> {
        let (all, id, instance_id) = (self.clone(), id.to_owned(), what.instance_id());
        let comes = state.sandboxes.iter().any(|entry| entry.id == instance_id && entry.desired == RunState::Running)
            && !state.carried.iter().any(|refused| refused.id == instance_id);
        // Every sandbox that was ever here has a door for as long as it is listed.
        let never_here = !comes && self.doors.get(instance_id).is_none();
        match (what, left) {
            // Whoever had its bytes, or took them, has gone with the agent that it was handed to.
            (What::Handle(_), None) => return Err(Word::UnknownEnd),
            (What::Look(_) | What::Handle(_), _) if never_here => return Err(Word::NotRunning),
            (What::Run(_), _) if never_here => return Err(Word::NotStarted),
            (What::Look(look), _) => {
                self.table.enter(&id);
                tasks.spawn(async move { all.answer(&id, &look).await });
            }
            (What::Handle(handle), Some(left)) => {
                if !self.table.admit(&id, &handle.instance_id, Among::Files) {
                    return Err(Word::TooMany);
                }
                let until = Instant::now() + left.min(COMES_WITHIN);
                tasks.spawn(async move { all.handle(&id, &handle, until).await });
            }
            (What::Run(command), Some(left)) => {
                if !self.table.admit(&id, &command.instance_id, Among::Sandboxes) {
                    return Err(Word::TooMany);
                }
                let until = Instant::now() + left.min(COMES_WITHIN);
                tasks.spawn(async move { all.run(&id, command, until).await });
            }
            (What::Run(command), None) => {
                self.table.enter(&id);
                tasks.spawn(async move { all.go_on(&id, &command).await });
            }
        }
        Ok(())
    }

    /// Runs a command that has a place in the table. `until`: when it has to have started.
    async fn run(&self, id: &str, command: Command, until: Instant) {
        let _open = self.table.holds_open(id);
        let work = async {
            let (instance_id, asked) = (command.instance_id.clone(), command.in_sandbox.clone());
            let mut line = None;
            let there = self.meet(id, &command, &mut line, until).await;
            let outcome = match &there {
                Ok(there) => self.start(id, command, there, line.as_mut(), until).await,
                Err(_) => Outcome::of(Word::NotStarted),
            };
            let last = last(&outcome);
            let told = async {
                if let Some(line) = line {
                    stream::close(line, &last).await;
                }
            };
            let reported = async {
                if asked.then_end {
                    self.end_sandbox(&instance_id).await;
                }
                self.tell(id, outcome, there.ok().filter(|_| !asked.detach)).await;
            };
            tokio::join!(told, reported);
        };
        self.table.told_soon(id, work).await;
    }

    /// Goes on with a command that an agent before this one may have asked for. Its client was gone with that agent.
    async fn go_on(&self, id: &str, command: &Command) {
        let work = async {
            let asked = &command.in_sandbox;
            let there = self.reach(id, &command.instance_id, Instant::now() + COMES_WITHIN).await;
            let outcome = match &there {
                Ok(there) if asked.detach => self.has_begun(id, there).await,
                Ok(there) => {
                    if asked.takes_files {
                        end(id, there).await;
                    }
                    self.follow(id, there, !command.stream, Word::NotStarted).await
                }
                Err(NotThere::Ended(ended)) if !ended.has_lived => Outcome::of(Word::NotStarted),
                Err(NotThere::Late) if self.doors.get(&command.instance_id).is_none() => Outcome::of(Word::NotStarted),
                Err(_) => Outcome::of(Word::UnknownEnd),
            };
            if asked.then_end {
                self.end_sandbox(&command.instance_id).await;
            }
            self.tell(id, outcome, there.ok().filter(|_| !asked.detach)).await;
        };
        self.table.told_soon(id, work).await;
    }

    /// Answers a question about a command.
    async fn answer(&self, id: &str, look: &Look) {
        let work = async {
            let outcome = match self.reach(id, &look.instance_id, Instant::now() + ANSWERS_WITHIN).await {
                Ok(there) => self.look(id, look, &there).await,
                Err(_) => Outcome::of(Word::NotRunning),
            };
            self.tell(id, outcome, None).await;
        };
        self.table.told_soon(id, work).await;
    }

    /// Does something with a file, for the client that has its bytes or takes them.
    async fn handle(&self, id: &str, handle: &Handle, until: Instant) {
        let _open = self.table.holds_open(id);
        let work = async {
            let Some(mut line) = stream::open(&self.console, &self.table, id, until).await else {
                return self.tell(id, Outcome::of(Word::NotStarted), None).await;
            };
            let over = tokio::select! {
                over = self.handled(id, handle, &mut line.io, until) => over,
                () = line.other_side.leaves() => Word::UnknownEnd.into(),
            };
            let outcome = Outcome::of(over);
            let last = last(&outcome);
            tokio::join!(stream::close(line, &last), self.tell(id, outcome, None));
        };
        self.table.told_soon(id, work).await;
    }

    async fn handled(
        &self,
        id: &str,
        handle: &Handle,
        line: &mut (impl AsyncRead + AsyncWrite + Unpin),
        until: Instant,
    ) -> Over {
        let Ok(there) = self.reach(id, &handle.instance_id, until).await else { return Word::NotRunning.into() };
        // Whoever waits for a place in one sandbox takes none from the others.
        let places = async { Some((there.door.files.wait().await?, self.files.acquire().await.ok()?)) };
        let Ok(Some(_places)) = timeout_at(until, places).await else { return Word::TooMany.into() };
        let done = tokio::select! {
            done = files::handle(&there.talk, handle, line) => done,
            // Nobody would hear of it before the client sends more.
            _ = there.door.ended() => return Word::NotRunning.into(),
            () = sleep(FILE_WITHIN) => Err(Not::Wanted),
        };
        match done {
            Ok(()) => Over::Done,
            Err(Not::Possible(why)) => {
                let end = End { how: How::Failed(why.into()), cut: false };
                Over::Ended { end, disk_full: why == Why::DiskFull }
            }
            Err(Not::Known) if there.talk.is_over() => Word::NotRunning.into(),
            Err(Not::Known | Not::Wanted) => Word::UnknownEnd.into(),
        }
    }

    /// Waits for the client of a command with a stream, and then for the sandbox, as long as the client does.
    async fn meet(
        &self,
        id: &str,
        command: &Command,
        line: &mut Option<Line>,
        until: Instant,
    ) -> Result<There, NotThere> {
        if command.stream {
            *line = Some(stream::open(&self.console, &self.table, id, until).await.ok_or(NotThere::Late)?);
        }
        let leaves = async {
            match line {
                Some(line) => line.other_side.leaves().await,
                None => pending().await,
            }
        };
        tokio::select! {
            there = self.reach(id, &command.instance_id, until) => there,
            () = leaves => Err(NotThere::Late),
        }
    }

    /// Waits for the sandbox of an order, for as long as that is listed.
    async fn reach(&self, id: &str, instance_id: &str, until: Instant) -> Result<There, NotThere> {
        let comes = async {
            let door = self.doors.wait(instance_id).await;
            match door.opens().await {
                Ok(talk) => Ok(There { door, talk }),
                Err(ended) => Err(NotThere::Ended(ended)),
            }
        };
        tokio::select! {
            there = comes => there,
            () = self.table.unlisted(id) => Err(NotThere::Late),
            () = sleep_until(until) => Err(NotThere::Late),
        }
    }

    /// Asks for a command and stays with it, until its end or until it goes on without anybody. `until`: when it has to have
    /// all of its files.
    async fn start(
        &self,
        id: &str,
        command: Command,
        there: &There,
        mut line: Option<&mut Line>,
        until: Instant,
    ) -> Outcome<'_> {
        let Command { instance_id, words, env, stdin, timeout_s, terminal, in_sandbox, .. } = command;
        let InSandbox { folder, detach, takes_files, collect, .. } = in_sandbox;
        let mode = match line {
            Some(_) if !takes_files => Mode::Stream { terminal: terminal.map(size) },
            None if detach => Mode::Detach,
            _ => Mode::Wait,
        };
        if let Some(line) = line.as_mut().filter(|_| takes_files) {
            let brought = tokio::select! {
                brought = files::bring(&there.talk, folder.clone(), &mut line.io) => brought,
                () = sleep_until(until) => Err((Not::Wanted, None)),
                // Nobody would hear of it before its client sends more.
                _ = there.door.ended() => Err((Not::Known, None)),
            };
            if let Err((not, path)) = brought {
                return Outcome::without(not, path);
            }
        }
        let timeout_ms = timeout_s.map(|seconds| u64::from(seconds) * 1000);
        let run = Run { id: id.to_owned(), words, env, folder: folder.clone(), stdin, timeout_ms, mode };
        let command = match there.talk.run(run).await {
            Ok(Ok(command)) => command,
            Ok(Err(end)) => return Outcome::of(end),
            // It was asked for, and nobody has said that it began.
            Err(Gone) => return Outcome::of(Word::UnknownEnd),
        };
        tracing::info!(operation = %id, instance = %instance_id, "a command has started in a sandbox");
        let Some(line) = line else {
            drop(command);
            if mode == Mode::Detach {
                return Outcome::of(Over::Started);
            }
            return self.follow(id, there, true, Word::UnknownEnd).await;
        };
        let said = if takes_files {
            drop(command);
            self.attend(id, there, line).await
        } else {
            converse(line, command, terminal).await
        };
        match said {
            Ok(Some(end)) if collect.is_empty() => Outcome::of(end),
            Ok(Some(end)) => {
                let files_truncated = tokio::select! {
                    more = files::collect(&there.talk, folder, collect, &mut line.io) => more,
                    () = line.other_side.leaves() => true,
                };
                Outcome { files_truncated, ..Outcome::of(end) }
            }
            // Its client has left. Only one that has somebody in front of it hears that by itself.
            Ok(None) => {
                if takes_files {
                    end(id, there).await;
                }
                self.follow(id, there, false, Word::UnknownEnd).await
            }
            Err(Gone) => Outcome { files_truncated: !collect.is_empty(), ..Outcome::of(there.door.ended().await) },
        }
    }

    /// Stays with a command whose client wants to hear of it when it is over, and gives that what it has written last. Until
    /// then all of it stays in the sandbox: one that prints without end costs nobody else anything. `None`: the client has
    /// left.
    async fn attend(&self, id: &str, there: &There, line: &mut Line) -> Result<Option<words::End>, Gone> {
        let Line { io, other_side, .. } = line;
        let tells = async {
            if say(io, &json!({ "started": {} })).await.is_err() {
                return Ok(None);
            }
            let Some(end) = there.talk.ended(id, false).await? else { return Ok(None) };
            let looks = async {
                let turn = there.door.output.lock().await;
                let room = self.outputs.acquire().await.ok()?;
                Some((turn, room, there.talk.look(id).await.ok()?))
            };
            // Without an answer it is lost, and whoever reads the end sees that.
            let Ok(Some((_turn, _room, seen))) = timeout(ANSWERS_WITHIN, looks).await else {
                return Ok(Some(words::End { cut: true, ..end }));
            };
            let gives = async {
                send_written(io, 0, &seen.stdout).await?;
                send_written(io, 1, &seen.stderr).await
            };
            let given = timeout(ANSWERS_WITHIN, gives).await.is_ok_and(|given| given.is_ok());
            Ok(given.then_some(if let State::Ended(end) = seen.state { end } else { end }))
        };
        tokio::select! {
            told = tells => told,
            () = other_side.leaves() => Ok(None),
        }
    }

    /// Waits for the end of a command. `writes`: what it has written is kept in the sandbox. `unknown`: what is said when
    /// nobody there knows of it.
    async fn follow(&self, id: &str, there: &There, writes: bool, unknown: Word) -> Outcome<'_> {
        let end = match there.talk.ended(id, false).await {
            Ok(Some(end)) => end,
            Ok(None) => return Outcome::of(unknown),
            Err(Gone) => return Outcome::of(there.door.ended().await),
        };
        if !writes || !end.how.has_run() {
            return Outcome::of(end);
        }
        match self.fetch(id, id, there).await {
            Some((State::Ended(end), room)) => Outcome { room, ..Outcome::of(end) },
            // Its output is lost then, and the control plane says so.
            _ => Outcome::of(end),
        }
    }

    /// Whether one that goes on without anybody has begun.
    async fn has_begun(&self, id: &str, there: &There) -> Outcome<'_> {
        let _turn = there.door.output.lock().await;
        match timeout(ANSWERS_WITHIN, there.talk.look(id)).await.map(|seen| seen.map(|seen| seen.state)) {
            Ok(Ok(State::Unknown)) => Outcome::of(Word::NotStarted),
            Ok(Ok(State::Ended(end))) if !end.how.has_run() => Outcome::of(end),
            Ok(Ok(State::Running { .. } | State::Ended(_))) => Outcome::of(Over::Started),
            Ok(Err(Gone)) | Err(_) => Outcome::of(Word::UnknownEnd),
        }
    }

    async fn look(&self, id: &str, look: &Look, there: &There) -> Outcome<'_> {
        let of = &look.command_id;
        if look.end {
            match timeout(ANSWERS_WITHIN, there.talk.ended(of, true)).await {
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) => return Outcome::of(Word::NotFound),
                Ok(Err(Gone)) | Err(_) => return Outcome::of(Word::NotRunning),
            }
        }
        let Some((state, room)) = self.fetch(id, of, there).await else { return Outcome::of(Word::NotRunning) };
        let over = match state {
            State::Running { cut } => Over::Seen { how: None, cut, disk_full: false },
            State::Ended(end) => Over::Seen { how: Some(end.how.into()), cut: end.cut, disk_full: end.disk_full },
            State::Unknown => return Outcome::of(Word::NotFound),
        };
        Outcome { room, ..Outcome::of(over) }
    }

    /// Brings what the command `of` has written out of its sandbox, into the folder of the order `id`, and how it stands.
    /// `None`: nobody answers.
    async fn fetch(&self, id: &str, of: &str, there: &There) -> Option<(State, Option<SemaphorePermit<'_>>)> {
        // Of each sandbox one after the other, also while it waits for its room here.
        let _turn = there.door.output.lock().await;
        let seen = timeout(ANSWERS_WITHIN, there.talk.look(of)).await.ok()?.ok()?;
        if seen.state == State::Unknown {
            return Some((State::Unknown, None));
        }
        let room = self.outputs.acquire().await.ok()?;
        let folder = self.table.folder(id);
        if let Err(e) = folder.put([&seen.stdout, &seen.stderr]) {
            tracing::warn!(operation = %id, error = %e, "cannot keep what a command in a sandbox has written");
            let _ = folder.remove();
            return Some((seen.state, None));
        }
        Some((seen.state, Some(room)))
    }

    /// The command that a sandbox was made for has ended. This returns when the sandbox does: until then the command is
    /// listed, and the agent after this one would end it.
    async fn end_sandbox(&self, instance_id: &str) {
        // One that is not here yet the control plane does not begin with any more.
        if let Some(door) = self.doors.get(instance_id) {
            door.end_sandbox();
            door.ended().await;
        }
    }

    /// Tells the control plane what has become of an order, and then the program in the sandbox that this is known.
    async fn tell(&self, id: &str, outcome: Outcome<'_>, there: Option<There>) {
        let Outcome { over, room, .. } = outcome;
        match over {
            Over::Ended { end: End { how: How::ExitCode(exit_code), .. }, .. } => {
                tracing::info!(operation = %id, exit_code, "a command has ended in a sandbox");
            }
            Over::Ended { end: End { how: How::Failed(word), .. }, .. } => {
                tracing::info!(operation = %id, end = word.as_str(), "an order for a sandbox has ended");
            }
            Over::Started | Over::Done | Over::Seen { .. } => {}
        }
        self.table.end(id, over);
        self.table.close(id);
        self.table.taken(id).await;
        drop(room);
        if let Some(there) = there {
            let _ = there.talk.told(id).await;
        }
    }
}

/// Ends a command that nobody is in front of and nobody waits for any more: politely, and with force 5 s later.
async fn end(id: &str, there: &There) {
    let _ = there.talk.ended(id, true).await;
}

/// Lets a command and the client in front of it talk, until all is said. `None`: the client has left.
async fn converse(line: &mut Line, mut command: Stream, terminal: Option<Window>) -> Result<Option<words::End>, Gone> {
    let Line { io, other_side, .. } = line;
    let (from, mut to) = split(io);
    let (typed, input) = mpsc::channel(WAITING);
    let (size, sizes) = watch::channel(terminal);
    let there = command.input();
    let gives = async {
        tokio::join!(feed(&there, input, terminal.is_some()), resize(&there, sizes));
        pending::<()>().await;
    };
    let tells = async {
        if say(&mut to, &json!({ "started": {} })).await.is_err() {
            return Ok(None);
        }
        loop {
            let (which, bytes) = match command.next().await {
                Ok(Said::Stdout(bytes)) => (0, bytes),
                Ok(Said::Stderr(bytes)) => (1, bytes),
                Ok(Said::Ended(end)) => return Ok(Some(end)),
                Err(Gone) => return Err(Gone),
            };
            if send_written(&mut to, which, &bytes).await.is_err() {
                return Ok(None);
            }
        }
    };
    tokio::select! {
        told = tells => told,
        () = hear(from, other_side, typed, size) => Ok(None),
        () = gives => Ok(None),
    }
}

/// Gives a command what its client types, until it wants no more or has all.
async fn feed(to: &ToCommand, mut typed: mpsc::Receiver<Option<Input>>, terminal: bool) {
    while let Some(input) = typed.recv().await {
        let is_last = input.is_none() && !terminal;
        let given = match input {
            Some(input) => to.write(input.expose()).await,
            None => to.eof().await,
        };
        if given.is_err() || is_last {
            return;
        }
    }
}

/// It has the first size of its terminal from its start.
async fn resize(to: &ToCommand, mut sizes: watch::Receiver<Option<Window>>) {
    while sizes.changed().await.is_ok() {
        let now = *sizes.borrow_and_update();
        if let Some(now) = now
            && to.size(size(now)).await.is_err()
        {
            return;
        }
    }
}

fn size(window: Window) -> Size {
    Size { cols: window.cols, rows: window.rows }
}

/// The last word to a client.
fn last(Outcome { over, files_truncated, file, .. }: &Outcome<'_>) -> Value {
    let (how, cut, disk_full) = match over {
        Over::Ended { end, disk_full } => (Some(end.how), end.cut, *disk_full),
        Over::Done => (None, false, false),
        // Of these there is no client.
        Over::Started | Over::Seen { .. } => (Some(How::Failed(Word::UnknownEnd)), false, false),
    };
    let mut ended = json!({
        "exit_code": how.and_then(How::exit_code),
        "problem": how.and_then(How::problem),
        "truncated": cut,
        "disk_full": disk_full,
        "files_truncated": files_truncated,
    });
    if let Some((path, problem)) = file {
        ended["file"] = json!({ "path": path, "problem": problem });
    }
    json!({ "ended": ended })
}
