//! What a command writes and reads. It goes through named pipes in a folder of its own below the
//! agent's run folder, which is in memory. Without a client in front of it the last 64 KiB of each
//! stream stay there until the control plane has them: an agent that takes over finds what the one
//! before it had read.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::stat::Mode;
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::unix::pipe;
use tokio::task::coop::consume_budget;
use tokio::time::{Instant, sleep, timeout};

use super::order::Input;

/// As much of each stream is kept.
pub const KEPT: usize = 64 * 1024;
const FOLDER: &str = "commands";
/// What is read at once.
const PIECE: usize = 16 * 1024;
/// After so many bytes a pause: a command that writes without end does not take the agent's time.
const BURST: u64 = 256 * 1024;
const PAUSE: Duration = Duration::from_millis(8);
/// When a command has ended its children may still hold the pipes. Read on until nothing comes for
/// this long, which is also what a shim may need on a busy server. Who writes without end is read for
/// this long too, and
pub const QUIET: Duration = Duration::from_secs(2);
/// until none of it can be the command's own: more than the pipes and the shim hold.
pub const LEFT: u64 = 1024 * 1024;
/// But no longer than this.
pub const REST: Duration = Duration::from_secs(5);
/// How long the shim may take to open its end of the pipe that a command reads from.
const OPENS: Duration = Duration::from_secs(5);

/// The folder of one command.
#[derive(Clone, Debug)]
pub struct Folder(PathBuf);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// There was more.
    pub cut: bool,
}

/// What all commands have written, for a server that is taken out of the fleet.
pub fn remove_all(run_dir: &Path) {
    let _ = fs::remove_dir_all(run_dir.join(FOLDER));
}

impl Folder {
    pub fn of(run_dir: &Path, id: &str) -> Self {
        Self(run_dir.join(FOLDER).join(id))
    }

    /// Those that are there, by the ids of their commands.
    pub fn all(run_dir: &Path) -> Vec<(String, Self)> {
        let entries = fs::read_dir(run_dir.join(FOLDER)).into_iter().flatten().flatten();
        entries.filter_map(|entry| Some((entry.file_name().into_string().ok()?, Self(entry.path())))).collect()
    }

    /// Anew, with its pipes: `stdin` if there is something to read, `stderr` unless it is written into
    /// the other one, as in a terminal.
    pub fn make(&self, stdin: bool, stderr: bool) -> io::Result<()> {
        self.remove()?;
        DirBuilder::new().recursive(true).mode(0o700).create(&self.0)?;
        let pipes = [(stdin, self.stdin()), (true, self.stdout()), (stderr, self.stderr())];
        for (_, path) in pipes.iter().filter(|(wanted, _)| *wanted) {
            nix::unistd::mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)?;
        }
        Ok(())
    }

    /// Anew, with what a command has written elsewhere, at most [`KEPT`] of each stream.
    pub fn put(&self, streams: [&[u8]; 2]) -> io::Result<()> {
        self.remove()?;
        DirBuilder::new().recursive(true).mode(0o700).create(&self.0)?;
        for (pipe, bytes) in [self.stdout(), self.stderr()].into_iter().zip(streams) {
            Tail::open(pipe)?.add(bytes)?;
        }
        Ok(())
    }

    pub fn exists(&self) -> bool {
        self.0.is_dir()
    }

    pub fn remove(&self) -> io::Result<()> {
        match fs::remove_dir_all(&self.0) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    pub fn stdin(&self) -> PathBuf {
        self.0.join("stdin")
    }
    pub fn stdout(&self) -> PathBuf {
        self.0.join("stdout")
    }
    pub fn stderr(&self) -> PathBuf {
        self.0.join("stderr")
    }

    /// How long [`Self::kept`] is.
    pub fn size(&self) -> usize {
        let length = |path: PathBuf| fs::metadata(path).map_or(0, |file| file.len());
        let of = |pipe: PathBuf| Tail::paths(&pipe).map(length).iter().sum::<u64>().min(KEPT as u64);
        usize::try_from(of(self.stdout()) + of(self.stderr())).unwrap_or(usize::MAX)
    }

    pub fn kept(&self) -> io::Result<Kept> {
        let (stdout, more_out) = Tail::read(&self.stdout())?;
        let (stderr, more_err) = Tail::read(&self.stderr())?;
        Ok(Kept { stdout, stderr, cut: more_out || more_err })
    }

    /// Where a command reads from. Its end comes with [`crate::runtime::Processes::close_stdin`]: the
    /// shim holds the pipe open too.
    pub async fn input(&self) -> io::Result<pipe::Sender> {
        let since = Instant::now();
        loop {
            match pipe::OpenOptions::new().open_sender(self.stdin()) {
                Err(e) if e.raw_os_error() == Some(Errno::ENXIO as i32) && since.elapsed() < OPENS => {
                    sleep(Duration::from_millis(2)).await;
                }
                opened => return opened,
            }
        }
    }

    /// Gives a command all that it is to read.
    pub async fn feed(&self, input: &Input) -> io::Result<()> {
        match self.input().await?.write_all(input.expose()).await {
            // It has ended, or wants no more.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            written => written,
        }
    }
}

/// The end of a stream in two files, of which the older one is full. It goes when the newer one is
/// full too.
struct Tail {
    pipe: PathBuf,
    newer: File,
    len: usize,
}

impl Tail {
    fn paths(pipe: &Path) -> [PathBuf; 2] {
        [pipe.with_extension("older"), pipe.with_extension("newer")]
    }

    /// Goes on with what is there.
    fn open(pipe: PathBuf) -> io::Result<Self> {
        let [_, newer] = Self::paths(&pipe);
        let newer = OpenOptions::new().append(true).create(true).mode(0o600).open(newer)?;
        let len = usize::try_from(newer.metadata()?.len()).map_err(io::Error::other)?;
        Ok(Self { pipe, newer, len })
    }

    fn add(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if self.len >= KEPT {
                let [older, newer] = Self::paths(&self.pipe);
                fs::rename(newer, older)?;
                *self = Self::open(std::mem::take(&mut self.pipe))?;
            }
            let (now, then) = bytes.split_at(bytes.len().min(KEPT - self.len));
            self.newer.write_all(now)?;
            self.len += now.len();
            bytes = then;
        }
        Ok(())
    }

    /// The last bytes, and whether there were more.
    fn read(pipe: &Path) -> io::Result<(Vec<u8>, bool)> {
        let mut all = Vec::new();
        let mut files = 0;
        for path in Self::paths(pipe) {
            match File::open(path) {
                Ok(mut file) => {
                    file.read_to_end(&mut all)?;
                    files += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        all.drain(..all.len().saturating_sub(KEPT));
        Ok((all, files == 2))
    }
}

/// The reading ends of what a command writes. They have to be there before it starts: its shim gives
/// up on one that nobody reads from.
pub struct Pipes {
    /// `None`: it is at its end, or there is no second one.
    ends: [Option<pipe::Receiver>; 2],
    /// Not all of it can be read.
    pub lost: bool,
}

impl Pipes {
    pub fn open(folder: &Folder) -> io::Result<Self> {
        let open = |path: PathBuf| pipe::OpenOptions::new().open_receiver(path);
        let stdout = open(folder.stdout())?;
        let stderr = match open(folder.stderr()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            opened => Some(opened?),
        };
        Ok(Self { ends: [Some(stdout), stderr], lost: false })
    }

    /// Two that have no names. A command that is reached through them has started.
    pub fn of(ends: [Option<pipe::Receiver>; 2]) -> Self {
        Self { ends, lost: false }
    }

    /// For a command whose pipes cannot be opened any more.
    pub fn none() -> Self {
        Self { ends: [None, None], lost: true }
    }

    /// What comes next, behind `free` bytes of room, and from which of the two. `None`: both are at
    /// their end. Only for a command that has started: before that a pipe looks as if it were at its
    /// end. Nothing is lost when it is dropped.
    pub async fn next(&mut self, free: usize, most: usize) -> Option<(usize, Vec<u8>)> {
        loop {
            // A pipe that is never empty is never waited for, and then nobody else would have a turn.
            consume_budget().await;
            let [out, err] = &self.ends;
            if out.is_none() && err.is_none() {
                return None;
            }
            let (which, closed) = tokio::select! {
                closed = readable(out) => (0, closed),
                closed = readable(err) => (1, closed),
            };
            let mut bytes = vec![0; free + most];
            match self.ends[which].as_ref().map(|end| end.try_read(&mut bytes[free..])) {
                Some(Ok(n)) if n > 0 => {
                    bytes.truncate(free + n);
                    return Some((which, bytes));
                }
                Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    if closed {
                        self.anew(which);
                    }
                }
                _ => self.ends[which] = None,
            }
        }
    }

    /// Whoever wrote had closed the pipe, and then somebody opened it. For tokio the first is final:
    /// it would never wait for this pipe again. So it gets to know it anew.
    fn anew(&mut self, which: usize) {
        let end = self.ends[which].take().and_then(|end| end.into_nonblocking_fd().ok());
        self.ends[which] = end.and_then(|end| pipe::Receiver::from_owned_fd(end).ok());
        self.lost |= self.ends[which].is_none();
    }

    /// Reads on, slowly, and keeps nothing of it: so a command that writes can end.
    pub async fn drain(&mut self) {
        while self.next(0, PIECE).await.is_some() {
            sleep(PAUSE).await;
        }
    }
}

/// Whether nobody could write to it any more, at some moment before this one.
async fn readable(end: &Option<pipe::Receiver>) -> bool {
    match end {
        // An error is found when it is read.
        Some(end) => end.ready(Interest::READABLE).await.is_ok_and(|ready| ready.is_read_closed()),
        None => std::future::pending().await,
    }
}

/// What a command writes, of which the last bytes are kept.
pub struct Output {
    folder: Folder,
    pipes: Pipes,
    tails: [Option<Tail>; 2],
    /// So many bytes so far, and at how many it pauses.
    read: u64,
    pause: u64,
    /// Something could not be kept.
    lost: bool,
}

impl Output {
    pub fn new(folder: Folder, pipes: Pipes) -> Self {
        Self { folder, pipes, tails: [None, None], read: 0, pause: BURST, lost: false }
    }

    /// Whether some of it is missing.
    pub fn lost(&self) -> bool {
        self.lost || self.pipes.lost
    }

    /// Reads until both streams are at their end.
    pub async fn read(&mut self) {
        while self.piece().await {}
    }

    /// Reads what an ended command has left in the pipes.
    pub async fn rest(&mut self) {
        let (since, last) = (Instant::now(), self.read + LEFT);
        loop {
            let enough = if self.read < last { REST } else { QUIET };
            if since.elapsed() >= enough || !timeout(QUIET, self.piece()).await.unwrap_or(false) {
                return;
            }
        }
    }

    /// `false`: both streams are at their end.
    async fn piece(&mut self) -> bool {
        if self.read >= self.pause {
            sleep(PAUSE).await;
            self.pause = self.read + BURST;
        }
        let Some((which, bytes)) = self.pipes.next(0, PIECE).await else { return false };
        self.read += bytes.len() as u64;
        // What cannot be kept is read all the same: the command waits when nobody does.
        self.lost = self.lost || self.keep(which, &bytes).is_err();
        true
    }

    fn keep(&mut self, which: usize, bytes: &[u8]) -> io::Result<()> {
        let tail = match &mut self.tails[which] {
            Some(tail) => tail,
            none => {
                let pipe = if which == 0 { self.folder.stdout() } else { self.folder.stderr() };
                none.insert(Tail::open(pipe)?)
            }
        };
        tail.add(bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::task::yield_now;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    /// Runs `script` as the shim would: with the pipes of `folder`, which it opens itself.
    fn shell(folder: &Folder, script: &str) -> std::process::Child {
        let write = |path: PathBuf| ok(OpenOptions::new().write(true).open(path));
        let (stdout, stderr) = (write(folder.stdout()), write(folder.stderr()));
        ok(Command::new("sh").args(["-c", script]).stdin(Stdio::null()).stdout(stdout).stderr(stderr).spawn())
    }

    fn folder(dir: &tempfile::TempDir) -> Folder {
        Folder::of(dir.path(), "0193aaaa-0000-7000-8000-000000000001")
    }

    fn output(folder: &Folder) -> Output {
        Output::new(folder.clone(), ok(Pipes::open(folder)))
    }

    #[tokio::test]
    async fn both_streams_are_read_to_their_end() {
        let dir = ok(tempfile::tempdir());
        let folder = folder(&dir);
        ok(folder.make(false, true));
        let mut output = output(&folder);
        let mut child = shell(&folder, "echo out; echo err >&2; printf more");
        output.read().await;
        ok(child.wait());
        assert_eq!(ok(folder.kept()), Kept { stdout: b"out\nmore".to_vec(), stderr: b"err\n".to_vec(), cut: false });
        let names: Vec<String> = Folder::all(dir.path()).into_iter().map(|(id, _)| id).collect();
        assert_eq!(names, ["0193aaaa-0000-7000-8000-000000000001"]);
        ok(folder.remove());
        ok(folder.remove());
        assert!(!folder.exists() && Folder::all(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn the_last_bytes_of_a_long_stream_are_kept() {
        let dir = ok(tempfile::tempdir());
        let folder = folder(&dir);
        ok(folder.make(false, true));
        let mut output = output(&folder);
        let mut child = shell(&folder, "seq 1 100000; printf end >&2");
        output.read().await;
        ok(child.wait());
        let kept = ok(folder.kept());
        let whole: String = (1..=100_000).map(|n| format!("{n}\n")).collect();
        assert_eq!((kept.stdout.len(), kept.stderr.as_slice(), kept.cut), (KEPT, &b"end"[..], true));
        assert_eq!(kept.stdout, whole.as_bytes()[whole.len() - KEPT..]);
    }

    #[test]
    fn exactly_as_much_as_is_kept_is_whole() {
        let dir = ok(tempfile::tempdir());
        let pipe = dir.path().join("stdout");
        let mut tail = ok(Tail::open(pipe.clone()));
        assert_eq!(ok(Tail::read(&pipe)), (Vec::new(), false));
        ok(tail.add(&vec![1; KEPT]));
        assert_eq!(ok(Tail::read(&pipe)), (vec![1; KEPT], false));
        // Another agent goes on with it.
        let mut tail = ok(Tail::open(pipe.clone()));
        ok(tail.add(&[2]));
        let (kept, cut) = ok(Tail::read(&pipe));
        assert_eq!((kept.len(), kept[0], kept[KEPT - 1], cut), (KEPT, 1, 2, true));
        ok(tail.add(&vec![3; 3 * KEPT]));
        assert_eq!(ok(Tail::read(&pipe)), (vec![3; KEPT], true));
    }

    #[tokio::test]
    async fn children_that_hold_the_pipes_do_not_hold_the_answer() {
        let dir = ok(tempfile::tempdir());
        let folder = folder(&dir);
        ok(folder.make(false, true));
        let mut output = output(&folder);
        let mut child = shell(&folder, "echo out; sleep 30 & echo $!");
        ok(child.wait());
        let began = Instant::now();
        output.rest().await;
        assert!(began.elapsed() < REST);
        let kept = String::from_utf8(ok(folder.kept()).stdout).unwrap_or_default();
        let sleeper = kept.strip_prefix("out\n").unwrap_or_default().trim().to_owned();
        assert!(sleeper.parse::<u32>().is_ok(), "{kept}");
        ok(Command::new("kill").arg(sleeper).status());
    }

    #[tokio::test]
    async fn children_that_write_without_end_do_not_hold_it_either() {
        let dir = ok(tempfile::tempdir());
        let folder = folder(&dir);
        ok(folder.make(false, true));
        let mut output = output(&folder);
        let mut child = shell(&folder, "yes & echo done >&2");
        ok(child.wait());
        let began = Instant::now();
        // The one thread there is has time for others meanwhile.
        let others = async {
            sleep(Duration::from_millis(100)).await;
            began.elapsed()
        };
        let ((), others) = tokio::join!(output.rest(), others);
        assert!(others < Duration::from_millis(400) && began.elapsed() < REST, "{others:?}");
        let kept = ok(folder.kept());
        assert_eq!((kept.stdout.len(), kept.stderr.as_slice(), kept.cut), (KEPT, &b"done\n"[..], true));
        // Without a reader `yes` ends by itself.
    }

    #[tokio::test]
    async fn a_pipe_that_is_never_empty_leaves_others_their_turn() {
        let (reads, mut writes) = ok(io::pipe());
        let mut pipes = Pipes::of([Some(ok(pipe::Receiver::from_owned_fd(reads.into()))), None]);
        let turns = Arc::new(AtomicU32::new(0));
        let counts = turns.clone();
        let others = tokio::spawn(async move {
            loop {
                counts.fetch_add(1, Ordering::Relaxed);
                yield_now().await;
            }
        });
        for _ in 0..10_000 {
            ok(writes.write_all(b"x"));
            assert_eq!(pipes.next(0, 1).await, Some((0, b"x".to_vec())));
        }
        others.abort();
        let turns = turns.load(Ordering::Relaxed);
        assert!(turns >= 50, "{turns}");
    }

    #[tokio::test]
    async fn a_pipe_that_was_closed_once_is_read_on() {
        let dir = ok(tempfile::tempdir());
        let folder = folder(&dir);
        ok(folder.make(false, true));
        let mut output = output(&folder);
        // Somebody only looks whether it is read.
        for pipe in [folder.stdout(), folder.stderr()] {
            drop(ok(OpenOptions::new().write(true).open(pipe)));
        }
        let mut child = shell(&folder, "sleep 1; echo late");
        let began = Instant::now();
        let others = async {
            sleep(Duration::from_millis(100)).await;
            began.elapsed()
        };
        let ((), others) = tokio::join!(output.read(), others);
        assert!(others < Duration::from_millis(800), "it waits for the command, and holds nobody up: {others:?}");
        ok(child.wait());
        assert_eq!(ok(folder.kept()), Kept { stdout: b"late\n".to_vec(), stderr: Vec::new(), cut: false });
    }

    #[tokio::test]
    async fn a_command_gets_what_it_is_to_read() {
        let dir = ok(tempfile::tempdir());
        let folder = folder(&dir);
        ok(folder.make(true, true));
        let mut output = output(&folder);
        let read = |path: PathBuf| ok(OpenOptions::new().read(true).write(true).open(path));
        let write = |path: PathBuf| ok(OpenOptions::new().write(true).open(path));
        // It stops reading before the end: that is no failure.
        let mut child = ok(Command::new("sh")
            .args(["-c", "head -c 5; exit 0"])
            .stdin(read(folder.stdin()))
            .stdout(write(folder.stdout()))
            .stderr(write(folder.stderr()))
            .spawn());
        ok(folder.feed(&Input::new(b"hello, all of you".to_vec())).await);
        output.read().await;
        ok(child.wait());
        assert_eq!(ok(folder.kept()).stdout, b"hello");
        // Nobody reads.
        let input = Input::new(b"x".to_vec());
        let fed = timeout(Duration::from_millis(50), folder.feed(&input)).await;
        assert!(fed.is_err(), "it waits for a reader");
    }
}
