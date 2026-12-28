//! One command as a process: what it gets, how it starts, and how it ends.

use std::future::{Future, pending};
use std::io;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::time::Duration;

use rustix::io::{FdFlags, fcntl_setfd};
use rustix::process::Signal;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::Begun;
use super::children::Children;
use super::session;
use super::start::{self, Start};
use super::stdio::{self, Ours, Theirs};
use crate::exec::order::Input;
use crate::exec::output::{LEFT, Pipes, QUIET, REST};
use crate::sandbox::talk::piece::Kind;
use crate::sandbox::talk::wire::{Gone, Pieces};
use crate::sandbox::talk::words::{How, Mode, More, Run};

/// What all of a command have after the first signal to end by themselves.
const GRACE: Duration = Duration::from_secs(5);
/// How often one looks whether they have: soon at first, and then more and more seldom.
const LOOKS: [Duration; 2] = [Duration::from_millis(10), Duration::from_millis(500)];
/// What is read at once.
const PIECE: usize = 16 * 1024;
/// What a terminal makes of Ctrl-D, which is how the input ends there.
const CTRL_D: u8 = 4;

/// A command that has started.
pub struct Process {
    /// Its first process, and the session of all others.
    session: i32,
    ended: oneshot::Receiver<u8>,
}

/// Starts a command. An error: it has not run.
pub async fn start(begun: &Begun, children: &Children, run: &Run) -> Result<(Process, Ours), How> {
    let (uid, gid) = (begun.of.uid, begun.of.gid);
    let made = match run.mode {
        Mode::Stream { terminal: Some(size) } => stdio::terminal(size, uid, gid),
        Mode::Stream { terminal: None } => stdio::pipes(true, uid, gid),
        Mode::Wait | Mode::Detach => stdio::pipes(run.stdin.is_some(), uid, gid),
    };
    let started = made.and_then(|(ours, theirs)| Ok((ours, spawn(begun, children, run, theirs)?)));
    let (ours, (process, mut says)) = started.map_err(|_| How::NotStarted)?;
    let mut said = Vec::new();
    // There is no more when it has become the command, or has ended.
    says.read_to_end(&mut said).await.map_err(|_| How::NotStarted)?;
    start::said(&said)?;
    Ok((process, ours))
}

fn spawn(begun: &Begun, children: &Children, run: &Run, theirs: Theirs) -> io::Result<(Process, pipe::Receiver)> {
    let (hears, says) = io::pipe()?;
    let hears = pipe::Receiver::from_owned_fd(hears.into())?;
    let terminal = matches!(run.mode, Mode::Stream { terminal: Some(_) });
    let folder = match &run.folder {
        Some(folder) if !folder.starts_with('/') => format!("{}/{folder}", begun.of.folder),
        Some(folder) => folder.clone(),
        None => begun.of.folder.clone(),
    };
    let start = Start {
        uid: begun.of.uid,
        gid: begun.of.gid,
        groups: begun.of.groups.clone(),
        terminal,
        folder,
        words: run.words.clone().unwrap_or_default(),
    };
    let mut command = Command::new("/proc/self/exe");
    command.args(start.args(says.as_raw_fd())).current_dir("/").env_clear().env("HOME", &begun.home);
    if terminal {
        command.env("TERM", "xterm-256color");
    }
    // The last one of a name counts.
    command.envs(begun.of.env.iter().chain(&run.env).map(|(name, value)| (name, value.expose())));
    let [stdin, stdout, stderr] = theirs;
    command.stdin(stdin).stdout(stdout).stderr(stderr);
    // Nobody else is started before it is closed here, at the end of this function.
    fcntl_setfd(&says, FdFlags::empty())?;
    let session = i32::try_from(command.spawn()?.id()).map_err(io::Error::other)?;
    Ok((Process { session, ended: children.expect(session) }, hears))
}

impl Process {
    /// Waits until it has ended, and sees to that when its time is over, or when `told` says so and with which signal.
    async fn ends(mut self, until: Option<Instant>, told: impl Future<Output = Signal>) -> How {
        let over = async {
            match until {
                Some(until) => sleep_until(until).await,
                None => pending().await,
            }
        };
        let (signal, how) = tokio::select! {
            biased;
            code = &mut self.ended => return How::ExitCode(code.unwrap_or(u8::MAX)),
            () = over => (Signal::TERM, Some(How::TimedOut)),
            signal = told => (signal, None),
        };
        session::signal(self.session, signal);
        let (since, [mut pause, seldom]) = (Instant::now(), LOOKS);
        while !session::is_empty(self.session) {
            sleep(pause).await;
            pause = (pause * 2).min(seldom);
            if since.elapsed() >= GRACE {
                session::signal(self.session, Signal::KILL);
            }
        }
        let code = self.ended.await.unwrap_or(u8::MAX);
        how.unwrap_or(How::ExitCode(code))
    }
}

/// Who gets what a command writes.
pub trait Takes {
    /// It has started.
    fn starts(&self) -> impl Future<Output = Result<(), Gone>> + Send;
    /// From its first or its second output.
    fn take(&self, which: usize, bytes: &[u8]) -> impl Future<Output = Result<(), Gone>> + Send;
}

/// Lets a command work until it has ended and all that it has written is passed on. `gives`: what gives it something to
/// read, for as long as it wants any. The second value: whether somebody took what it has written to the last.
pub async fn work(
    process: Process,
    until: Option<Instant>,
    told: impl Future<Output = Signal>,
    (output, takes): (Pipes, &impl Takes),
    gives: impl Future<Output = ()>,
) -> (How, Result<(), Gone>) {
    let (tell, ended) = oneshot::channel();
    // Side by side: who takes slowly holds up neither its end nor the end of its time.
    let ends = async {
        let how = process.ends(until, told).await;
        let _ = tell.send(());
        how
    };
    let passes = async {
        takes.starts().await?;
        pass_on(output, ended, takes).await
    };
    let works = async { tokio::join!(ends, passes) };
    let gives = async {
        gives.await;
        pending().await
    };
    tokio::select! {
        worked = works => worked,
        worked = gives => worked,
    }
}

async fn pass_on(mut output: Pipes, mut ended: oneshot::Receiver<()>, takes: &impl Takes) -> Result<(), Gone> {
    loop {
        tokio::select! {
            _ = &mut ended => break,
            Some((which, bytes)) = output.next(0, PIECE) => takes.take(which, &bytes).await?,
        }
    }
    // What it has left behind, also in the hands of its children. The time that is needed to take it does not count.
    let (mut left, mut waited) = (LEFT, Duration::ZERO);
    while left > 0 && waited < REST {
        let since = Instant::now();
        let Ok(Some((which, bytes))) = timeout(QUIET, output.next(0, PIECE)).await else { break };
        waited += since.elapsed();
        left = left.saturating_sub(bytes.len() as u64);
        takes.take(which, &bytes).await?;
    }
    Ok(())
}

/// Gives a command all that it is to read.
pub async fn feed(mut input: Option<pipe::Sender>, all: Option<Input>) {
    if let Some(all) = all {
        write(&mut input, all.expose()).await;
    }
}

/// Gives a command what it is to read at first, and then what comes from whoever is in front of it.
pub async fn listen(mut input: Option<pipe::Sender>, first: Option<Input>, mut from: Pieces, terminal: bool) {
    if let Some(first) = first {
        write(&mut input, first.expose()).await;
    }
    while let Some(piece) = from.next().await {
        match piece.kind {
            Kind::Stdin => write(&mut input, &piece.content).await,
            Kind::Word => match serde_json::from_slice(&piece.content) {
                Ok(More::Eof) if terminal => write(&mut input, &[CTRL_D]).await,
                Ok(More::Eof) => input = None,
                Ok(More::Size(size)) => {
                    if let Some(input) = input.as_ref().filter(|_| terminal) {
                        let _ = stdio::resize(input, size);
                    }
                }
                // Of an agent that knows more words.
                Err(_) => {}
            },
            _ => {}
        }
    }
}

/// When the command wants no more, what else comes for it is dropped.
async fn write(input: &mut Option<pipe::Sender>, bytes: &[u8]) {
    if let Some(pipe) = input
        && pipe.write_all(bytes).await.is_err()
    {
        *input = None;
    }
}
