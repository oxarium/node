//! The commands of a sandbox: those that run, and what is kept of the others.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use rustix::fs::statvfs;
use rustix::process::Signal;
use tokio::sync::{Semaphore, SemaphorePermit, watch};

use super::children::Children;
use super::process::{self, Process, Takes, feed, listen, work};
use super::stdio::Ours;
use super::{Begun, after, files};
use crate::sandbox::talk::KEPT;
use crate::sandbox::talk::piece::Kind;
use crate::sandbox::talk::wire::{Call, Gone, To};
use crate::sandbox::talk::words::{Answer, Begin, End, How, Mode, Run};

/// So many run at once, terminals among them.
const MOST_AT_ONCE: usize = 8;
/// The end of so many is kept, and so much of what they have written. The oldest go first, and what they have written before
/// their end.
const MOST_ENDED: usize = 256;
const MOST_KEPT: usize = 2 * 1024 * 1024;
/// With less than that a disk is full.
const HARDLY_ANY: u64 = 64 * 1024;

pub struct Commands {
    begun: OnceLock<Begun>,
    pub children: Children,
    places: Semaphore,
    table: Mutex<Table>,
    /// One more has ended.
    news: watch::Sender<()>,
}

#[derive(Default)]
struct Table {
    running: Vec<Arc<Command>>,
    /// The oldest first.
    ended: VecDeque<Ended>,
    /// So many have ended so far.
    turn: u64,
}

struct Ended {
    turn: u64,
    /// Whoever wanted to know its end does.
    told: bool,
    command: Arc<Command>,
}

struct Command {
    id: String,
    /// Its end is news.
    detached: bool,
    kept: Mutex<Kept>,
    /// Somebody wants it to end.
    wanted: watch::Sender<bool>,
    end: watch::Sender<Option<End>>,
}

/// The last bytes of its two outputs. Whoever is in front of a command has them already.
#[derive(Default)]
struct Kept {
    streams: [VecDeque<u8>; 2],
    /// There were more.
    cut: bool,
}

impl Default for Commands {
    fn default() -> Self {
        Self {
            begun: OnceLock::new(),
            children: Children::default(),
            places: Semaphore::new(MOST_AT_ONCE),
            table: Mutex::default(),
            news: watch::Sender::new(()),
        }
    }
}

impl Commands {
    /// What all of them have in common. Only the first word counts. `false`: there is no folder for them.
    pub fn begin(&self, begin: Begin) -> bool {
        self.begun.get_or_init(|| Begun::new(begin)).has_folder
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub async fn run(&self, run: Run, call: Call) -> Result<(), Gone> {
        // Nothing is waited for between this and its place in the table.
        if call.to.is_gone() {
            return Err(Gone);
        }
        match run.mode {
            Mode::Stream { terminal } => self.converse(run, terminal.is_some(), call).await,
            Mode::Wait | Mode::Detach => self.follow(run, call).await,
        }
    }

    async fn start(&self, run: &Run) -> Result<(SemaphorePermit<'_>, Process, Ours), How> {
        let place = self.places.try_acquire().map_err(|_| How::TooMany)?;
        let begun = self.begun.get().ok_or(How::NotStarted)?;
        let (process, ours) = process::start(begun, &self.children, run).await?;
        Ok((place, process, ours))
    }

    /// One with somebody in front of it, who may leave: then it ends.
    async fn converse(&self, mut run: Run, terminal: bool, call: Call) -> Result<(), Gone> {
        let Some(command) = self.enter(&run) else {
            return last(call, Answer::Ended(end(How::NotStarted, false))).await;
        };
        let (_place, process, ours) = match self.start(&run).await {
            Ok(started) => started,
            Err(how) => return last(call, Answer::Ended(self.finish(&command, how))).await,
        };
        let Call { to, from, left, .. } = call;
        let told = async {
            tokio::select! {
                () = left => Signal::HUP,
                () = command.is_wanted() => Signal::TERM,
            }
        };
        let gives = listen(ours.input, run.stdin.take(), from, terminal);
        let (how, passed) = work(process, run.timeout_ms.map(after), told, (ours.output, &to), gives).await;
        // Whoever has left can still ask how it ended.
        let end = self.finish(&command, how);
        passed?;
        to.say(&Answer::Ended(end)).await
    }

    /// One that goes on without anybody.
    async fn follow(&self, mut run: Run, call: Call) -> Result<(), Gone> {
        let Some(command) = self.enter(&run) else {
            // Once is enough.
            return last(call, Answer::Started).await;
        };
        let (_place, process, ours) = match self.start(&run).await {
            Ok(started) => started,
            Err(how) => return last(call, Answer::Ended(self.finish(&command, how))).await,
        };
        let told = async {
            command.is_wanted().await;
            Signal::TERM
        };
        let works = async {
            let gives = feed(ours.input, run.stdin.take());
            let (how, _) = work(process, run.timeout_ms.map(after), told, (ours.output, &*command), gives).await;
            self.finish(&command, how);
        };
        // It does not wait until somebody has heard that.
        tokio::join!(last(call, Answer::Started), works).0
    }

    /// `None`: it is there already.
    fn enter(&self, run: &Run) -> Option<Arc<Command>> {
        let mut table = self.table();
        if table.find(&run.id).is_some() {
            return None;
        }
        let command = Arc::new(Command {
            id: run.id.clone(),
            detached: run.mode == Mode::Detach,
            kept: Mutex::default(),
            wanted: watch::Sender::new(false),
            end: watch::Sender::new(None),
        });
        table.running.push(command.clone());
        Some(command)
    }

    fn finish(&self, command: &Arc<Command>, how: How) -> End {
        let end = end(how, command.kept().cut);
        command.end.send_replace(Some(end));
        let mut table = self.table();
        table.running.retain(|one| !Arc::ptr_eq(one, command));
        table.turn += 1;
        let turn = table.turn;
        table.ended.push_back(Ended { turn, told: false, command: command.clone() });
        table.make_room();
        drop(table);
        self.news.send_replace(());
        end
    }

    pub async fn look(&self, id: &str, call: Call) -> Result<(), Gone> {
        let command = self.table().find(id).cloned();
        let Some(command) = command else { return last(call, Answer::Unknown).await };
        let ([stdout, stderr], state) = command.look();
        call.to.send(Kind::Stdout, &stdout).await?;
        call.to.send(Kind::Stderr, &stderr).await?;
        last(call, state).await
    }

    /// Says how a command has ended, when it has. With `end` it is told to.
    pub async fn wait(&self, id: &str, end: bool, call: Call) -> Result<(), Gone> {
        let command = self.table().find(id).cloned();
        let Some(command) = command else { return last(call, Answer::Unknown).await };
        if end {
            command.wanted.send_replace(true);
        }
        let Call { to, left, .. } = call;
        let end = tokio::select! {
            end = command.ends() => end,
            () = left => None,
        };
        to.say(&Answer::Ended(end.ok_or(Gone)?)).await
    }

    /// Says the end of each detached one that nobody was told of, for as long as somebody listens.
    pub async fn news(&self, mut call: Call) -> Result<(), Gone> {
        let mut news = self.news.subscribe();
        let mut last = 0;
        loop {
            for (turn, id, end) in self.untold(last) {
                call.to.say(&Answer::Over { id, end }).await?;
                last = turn;
            }
            tokio::select! {
                changed = news.changed() => changed.map_err(|_| Gone)?,
                () = &mut call.left => return Err(Gone),
            }
        }
    }

    fn untold(&self, last: u64) -> Vec<(u64, String, End)> {
        let table = self.table();
        let news = table.ended.iter().filter(|one| one.turn > last && !one.told && one.command.detached);
        let news = news.filter_map(|one| Some((one.turn, one.command.id.clone(), (*one.command.end.borrow())?)));
        // Whoever has asked for one that did not start has the answer.
        news.filter(|(.., end)| end.how.has_run()).collect()
    }

    /// Files are what the commands work with, and whoever does something with them is one of these processes.
    pub async fn files(&self, folder: Option<&str>, call: Call) -> Result<(), Gone> {
        files::serve(self.begun.get().ok_or(Gone)?, &self.children, folder, call).await
    }

    /// Nothing is kept of one that somebody has waited for. What a detached one has written can still be read.
    pub fn told(&self, id: &str) {
        let mut table = self.table();
        for one in table.ended.iter_mut().filter(|one| one.command.id == id) {
            one.told = true;
        }
        table.ended.retain(|one| !one.told || one.command.detached);
    }
}

impl Table {
    fn find(&self, id: &str) -> Option<&Arc<Command>> {
        let ended = self.ended.iter().map(|one| &one.command);
        self.running.iter().chain(ended).find(|command| command.id == id)
    }

    /// Those that somebody was told of go before the others.
    fn make_room(&mut self) {
        while self.ended.len() > MOST_ENDED {
            let first = self.ended.iter().position(|one| one.told).unwrap_or(0);
            self.ended.remove(first);
        }
        let mut bytes: usize = self.ended.iter().map(|one| one.command.kept().bytes()).sum();
        for one in &self.ended {
            if bytes <= MOST_KEPT {
                break;
            }
            bytes -= one.command.kept().forget();
        }
    }
}

impl Command {
    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns when somebody wants it to end.
    async fn is_wanted(&self) {
        let _ = self.wanted.subscribe().wait_for(|wanted| *wanted).await;
    }

    /// Returns when it has ended.
    async fn ends(&self) -> Option<End> {
        let mut end = self.end.subscribe();
        end.wait_for(Option::is_some).await.ok().and_then(|end| *end)
    }

    /// What it has written of late, and how it stands.
    fn look(&self) -> ([Vec<u8>; 2], Answer) {
        let kept = self.kept();
        let state = match *self.end.borrow() {
            Some(end) => Answer::Ended(End { cut: kept.cut, ..end }),
            None => Answer::Running { cut: kept.cut },
        };
        (kept.streams.each_ref().map(|stream| stream.iter().copied().collect()), state)
    }
}

impl Kept {
    fn add(&mut self, which: usize, bytes: &[u8]) {
        let stream = &mut self.streams[which];
        stream.extend(bytes);
        let over = stream.len().saturating_sub(KEPT);
        stream.drain(..over);
        self.cut |= over > 0;
    }

    fn bytes(&self) -> usize {
        self.streams.iter().map(VecDeque::len).sum()
    }

    /// Says how many bytes it had.
    fn forget(&mut self) -> usize {
        let bytes = self.bytes();
        if bytes > 0 {
            *self = Self { cut: true, ..Self::default() };
        }
        bytes
    }
}

impl Takes for Command {
    async fn starts(&self) -> Result<(), Gone> {
        Ok(())
    }

    async fn take(&self, which: usize, bytes: &[u8]) -> Result<(), Gone> {
        self.kept().add(which, bytes);
        Ok(())
    }
}

impl Takes for To {
    async fn starts(&self) -> Result<(), Gone> {
        self.say(&Answer::Started).await
    }

    async fn take(&self, which: usize, bytes: &[u8]) -> Result<(), Gone> {
        self.send(if which == 0 { Kind::Stdout } else { Kind::Stderr }, bytes).await
    }
}

/// Says the last word of a number, and leaves it.
async fn last(call: Call, word: Answer) -> Result<(), Gone> {
    call.to.say(&word).await
}

fn end(how: How, cut: bool) -> End {
    // Of blocks, or of files.
    let is_full = statvfs("/").is_ok_and(|disk| {
        let left = disk.f_bavail.saturating_mul(disk.f_frsize);
        (disk.f_blocks > 0 && left < HARDLY_ANY) || (disk.f_files > 0 && disk.f_ffree == 0)
    });
    End { how, disk_full: is_full, cut }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_bytes_of_each_output_are_kept() {
        let mut kept = Kept::default();
        kept.add(0, &[1; KEPT]);
        kept.add(1, b"err");
        assert!(!kept.cut, "all of it is there");
        kept.add(0, &[2; 3]);
        assert_eq!((kept.streams[0].len(), kept.streams[1].len(), kept.cut), (KEPT, 3, true));
        let last: Vec<u8> = kept.streams[0].iter().rev().take(4).copied().collect();
        assert_eq!(last, [2, 2, 2, 1]);
    }

    fn command(id: &str, mode: Mode) -> Run {
        Run { id: id.to_owned(), words: None, env: Vec::new(), folder: None, stdin: None, timeout_ms: None, mode }
    }

    #[test]
    fn of_those_that_have_ended_the_newest_are_known() {
        let commands = Commands::default();
        let ends = |id: &str, mode, bytes| {
            let one = commands.enter(&command(id, mode)).unwrap_or_else(|| panic!("{id} is there already"));
            one.kept().add(0, &vec![0; bytes]);
            commands.finish(&one, How::ExitCode(0));
        };
        let known = |id: &str| commands.table().find(id).is_some();
        for id in 0..300 {
            ends(&id.to_string(), Mode::Detach, 1);
        }
        assert!(!known("43") && known("44") && known("299"));
        // One that somebody was told of goes before those that nobody knows of.
        commands.told("200");
        ends("300", Mode::Detach, 1);
        assert!(known("44") && !known("200"));
        assert!(commands.enter(&command("300", Mode::Detach)).is_none(), "none runs twice");
    }

    #[test]
    fn what_the_oldest_have_written_goes_before_their_end() {
        let commands = Commands::default();
        for id in 0..40 {
            let one = commands.enter(&command(&id.to_string(), Mode::Detach));
            let one = one.unwrap_or_else(|| panic!("{id} is there already"));
            one.kept().add(1, &vec![0; KEPT]);
            commands.finish(&one, How::ExitCode(id));
        }
        for id in 0..40 {
            let one = commands.table().find(&id.to_string()).cloned().unwrap_or_else(|| panic!("{id} is gone"));
            let ([stdout, stderr], state) = one.look();
            let is_there = id >= 8;
            assert_eq!((stdout.len(), stderr.len()), (0, if is_there { KEPT } else { 0 }), "{id}");
            let Answer::Ended(End { how, cut, .. }) = state else { panic!("{id} runs") };
            assert_eq!((how, cut), (How::ExitCode(id), !is_there), "{id}");
        }
        assert_eq!(commands.untold(0).len(), 40);
    }

    #[test]
    fn an_end_is_news_until_somebody_was_told() {
        let commands = Commands::default();
        for (id, mode) in [("a", Mode::Detach), ("b", Mode::Wait), ("c", Mode::Detach)] {
            let one = commands.enter(&command(id, mode)).unwrap_or_else(|| panic!("{id} is there already"));
            assert!(commands.untold(0).iter().all(|(_, of, _)| of != id), "it runs");
            commands.finish(&one, How::ExitCode(3));
        }
        let news = |last| commands.untold(last).into_iter().map(|(turn, id, _)| (turn, id)).collect::<Vec<_>>();
        assert_eq!(news(0), [(1, "a".to_owned()), (3, "c".to_owned())], "somebody waits for the other one");
        assert_eq!(news(1), [(3, "c".to_owned())]);
        for id in ["a", "b", "never there"] {
            commands.told(id);
        }
        assert_eq!(news(0), [(3, "c".to_owned())]);
        let known = |id: &str| commands.table().find(id).is_some();
        assert!(known("a") && !known("b") && known("c"), "what a detached one has written stays");
    }
}
