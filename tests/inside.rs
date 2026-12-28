//! The program in a sandbox as it is: a process that reads from one pipe and writes into another, and at their other ends
//! what the agent has for it. The pipes stay open here when an agent goes, as the shim holds them there.
//!
//! `OXARIUM_INSIDE_BEFORE`: another program in its place, that of the release before. A sandbox keeps the one that it was
//! started with when the agent of its server is updated.

use std::fs;
use std::future::Future;
use std::io::{PipeReader, PipeWriter, Write, pipe as anonymous};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

use nix::sys::signal::{Signal, kill};
use nix::unistd::{Gid, Pid, getgid, getgroups, getuid};
use oxarium_node::exec::order::Input;
use oxarium_node::sandbox::talk::wire::{Broken, Gone};
use oxarium_node::sandbox::talk::words::{Begin, Collect, End, Found, How, Mode, Run, Size, Want, Why};
use oxarium_node::sandbox::talk::{Comes, Files, KEPT, Said, Seen, State, Stream, Talk};
use oxarium_node::secret::Secret;
use tokio::net::unix::pipe;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const STREAM: Mode = Mode::Stream { terminal: None };

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|e| panic!("{e:?}"))
}

fn text(bytes: Vec<u8>) -> String {
    ok(String::from_utf8(bytes))
}

async fn within<T>(what: impl Future<Output = T>) -> T {
    timeout(Duration::from_secs(60), what).await.unwrap_or_else(|_| panic!("nothing comes any more"))
}

async fn until(what: &str, is_so: impl Fn() -> bool) {
    let since = Instant::now();
    while !is_so() {
        assert!(since.elapsed() < Duration::from_secs(20), "timed out waiting for: {what}");
        sleep(Duration::from_millis(20)).await;
    }
}

struct Inside {
    program: Child,
    to: PipeWriter,
    from: PipeReader,
    /// The sandbox's folder is one in here that is not there yet.
    dir: tempfile::TempDir,
}

impl Inside {
    fn new() -> Self {
        let (reads, to) = ok(anonymous());
        let (from, writes) = ok(anonymous());
        let before = std::env::var_os("OXARIUM_INSIDE_BEFORE");
        let program = before.unwrap_or_else(|| env!("CARGO_BIN_EXE_oxarium-node").into());
        let program = ok(Command::new(program).arg("inside").stdin(reads).stdout(writes).spawn());
        Self { program, to, from, dir: ok(tempfile::tempdir()) }
    }

    fn folder(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    fn begin(&self) -> Begin {
        let path = std::env::var("PATH").unwrap_or_default();
        Begin {
            env: vec![variable("PATH", &path), variable("SHARED", "sandbox"), variable("OWN", "sandbox")],
            uid: getuid().as_raw(),
            gid: getgid().as_raw(),
            groups: ok(getgroups()).into_iter().map(Gid::as_raw).collect(),
            folder: self.folder().display().to_string(),
            left_ms: 120_000,
        }
    }

    /// An agent comes.
    async fn agent(&self) -> Agent {
        self.agent_with(self.begin()).await
    }

    async fn agent_with(&self, begin: Begin) -> Agent {
        let to = ok(pipe::Sender::from_owned_fd(ok(self.to.try_clone()).into()));
        let from = ok(pipe::Receiver::from_owned_fd(ok(self.from.try_clone()).into()));
        let (talk, talks) = ok(within(Talk::open(to, from, Arc::default())).await);
        let agent = Agent { talk, talks: tokio::spawn(talks) };
        assert!(ok(within(agent.talk.begin(begin)).await), "it has no folder");
        agent
    }

    /// Whoever does something with files in it now.
    fn helper(&self) -> Option<Pid> {
        let folder = self.folder().display().to_string();
        fs::read_dir("/proc").into_iter().flatten().flatten().find_map(|entry| {
            let pid = entry.file_name().to_str()?.parse().ok()?;
            let line = fs::read(entry.path().join("cmdline")).ok()?;
            let mut words = line.split(|byte| *byte == 0);
            let is_one = words.any(|word| word == b"files") && words.any(|word| word == folder.as_bytes());
            is_one.then(|| Pid::from_raw(pid))
        })
    }

    async fn ends(&mut self) -> ExitStatus {
        let since = Instant::now();
        loop {
            if let Some(status) = ok(self.program.try_wait()) {
                return status;
            }
            assert!(since.elapsed() < Duration::from_secs(20), "it goes on");
            sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
    }
}

struct Agent {
    talk: Talk,
    talks: JoinHandle<Broken>,
}

impl Agent {
    /// It is gone from one moment to the next, and says nothing.
    async fn dies(self) {
        self.talks.abort();
        assert!(self.talks.await.is_err_and(|e| e.is_cancelled()), "the talk was over before");
    }

    async fn starts(&self, run: Run) -> Stream {
        ok(ok(within(self.talk.run(run)).await))
    }

    async fn refuses(&self, run: Run) -> How {
        match ok(within(self.talk.run(run)).await) {
            Ok(_) => panic!("it has started"),
            Err(end) => end.how,
        }
    }

    async fn look(&self, id: &str) -> Seen {
        ok(within(self.talk.look(id)).await)
    }

    async fn files(&self, folder: Option<&str>) -> Files {
        ok(within(self.talk.files(folder.map(str::to_owned))).await)
    }

    /// Waits for the end of one that nobody is in front of.
    async fn end_of(&self, id: &str) -> Seen {
        let end = ok(within(self.talk.ended(id, false)).await);
        let seen = self.look(id).await;
        assert_eq!(seen.state, end.map_or(State::Unknown, State::Ended), "{id}");
        seen
    }

    /// Ends one.
    async fn ends(&self, id: &str) -> Option<End> {
        ok(within(self.talk.ended(id, true)).await)
    }
}

fn variable(name: &str, value: &str) -> (String, Secret) {
    (name.to_owned(), Secret::new(value.to_owned()))
}

fn command(id: &str, words: &[&str], mode: Mode) -> Run {
    let words = words.iter().map(|word| (*word).to_owned()).collect();
    Run { id: id.to_owned(), words: Some(words), env: Vec::new(), folder: None, stdin: None, timeout_ms: None, mode }
}

fn shell(id: &str, script: &str, mode: Mode) -> Run {
    command(id, &["sh", "-c", script], mode)
}

/// What one with a stream writes until its end.
async fn all_of(stream: &mut Stream) -> (String, String, End) {
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    loop {
        match ok(within(stream.next()).await) {
            Said::Stdout(bytes) => stdout.extend(bytes),
            Said::Stderr(bytes) => stderr.extend(bytes),
            Said::Ended(end) => return (text(stdout), text(stderr), end),
        }
    }
}

/// What a terminal shows until `last` is there.
async fn shown_until(stream: &mut Stream, last: &str) -> String {
    let mut shown = Vec::new();
    loop {
        match ok(within(stream.next()).await) {
            Said::Stdout(bytes) => shown.extend(bytes),
            other => panic!("{other:?} after {:?}", String::from_utf8_lossy(&shown)),
        }
        let shown = String::from_utf8_lossy(&shown);
        if shown.contains(last) {
            return shown.into_owned();
        }
    }
}

async fn put(files: &mut Files, path: &str, bytes: &[u8]) -> Result<(), Why> {
    ok(within(files.want(&Want::Put { path: path.to_owned() })).await);
    let mut given = Ok(());
    for part in bytes.chunks(32 * 1024) {
        given = ok(within(files.give(part)).await);
        if given.is_err() {
            break;
        }
    }
    ok(within(files.want(&Want::Whole)).await);
    // What cannot be done is said once.
    if given.is_err() { given } else { ok(within(files.done()).await) }
}

/// All that is said to it, with the bytes behind the word that they belong to.
async fn wants(files: &mut Files, want: Want) -> Vec<(Found, Vec<u8>)> {
    ok(within(files.want(&want)).await);
    let mut all: Vec<(Found, Vec<u8>)> = Vec::new();
    loop {
        match ok(within(files.next()).await) {
            Comes::Bytes(bytes) => all.last_mut().unwrap_or_else(|| panic!("bytes of nothing")).1.extend(bytes),
            Comes::Found(found) => {
                let is_last = matches!(found, Found::Done { .. } | Found::Not(_));
                all.push((found, Vec::new()));
                if is_last {
                    return all;
                }
            }
        }
    }
}

fn get(path: &str) -> Want {
    Want::Get { path: path.to_owned(), bytes: 1 << 20, entries: 10 }
}

fn delete(path: &str) -> Want {
    Want::Delete { path: path.to_owned() }
}

fn said(found: Found) -> (Found, Vec<u8>) {
    (found, Vec::new())
}

const DONE: Found = Found::Done { more: false };

fn is_there(pid: &str) -> bool {
    Path::new("/proc").join(pid.trim()).exists()
}

#[tokio::test]
async fn a_command_talks_to_whoever_is_in_front_of_it() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let script = "read line; echo \"$line, $SHARED, $OWN\"; echo err >&2; pwd; cat; exit 3";
    let run = Run { env: vec![variable("OWN", "command")], ..shell("a", script, STREAM) };
    let mut stream = agent.starts(run).await;
    let input = stream.input();
    ok(within(input.write(b"hello\nand more")).await);
    ok(within(input.eof()).await);
    let (stdout, stderr, end) = all_of(&mut stream).await;
    assert_eq!(stdout, format!("hello, sandbox, command\n{}\nand more", inside.folder().display()));
    assert_eq!((stderr.as_str(), end), ("err\n", How::ExitCode(3).into()));

    // More than any pipe holds, in both directions, and in a folder below the sandbox's own.
    let mut stream = agent.starts(Run { folder: Some("below/it".to_owned()), ..shell("b", "pwd; cat", STREAM) }).await;
    let input = stream.input();
    let all = "0123456789abcde\n".repeat(64 * 1024);
    let writes = async {
        ok(within(input.write(all.as_bytes())).await);
        ok(within(input.eof()).await);
    };
    let ((), (stdout, _, end)) = tokio::join!(writes, all_of(&mut stream));
    assert!(stdout == format!("{}/below/it\n{all}", inside.folder().display()), "{} bytes", stdout.len());
    assert_eq!(end, How::ExitCode(0).into());

    // A signal that nobody else has sent.
    let (_, _, end) = all_of(&mut agent.starts(shell("c", "kill -9 $$", STREAM)).await).await;
    assert_eq!(end, How::ExitCode(137).into());
}

#[tokio::test]
async fn what_cannot_start_has_not_run() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let file = inside.folder().join("file");
    ok(std::fs::write(&file, "no program"));
    let file = file.display().to_string();
    let nowhere = vec![variable("PATH", "/nowhere")];
    let cases = [
        ("no such program", command("a", &["no-such-program"], STREAM), How::NotFound),
        ("nowhere", Run { env: nowhere.clone(), ..command("b", &["sh"], STREAM) }, How::NotFound),
        ("a file that is no program", command("c", &[&file], STREAM), How::NotFound),
        (
            "no folder",
            Run { folder: Some("file/below".to_owned()), ..command("d", &["true"], STREAM) },
            How::NotStarted,
        ),
        ("no shell", Run { env: nowhere, words: None, ..command("e", &[], STREAM) }, How::NoShell),
    ];
    for (what, run, how) in cases {
        assert_eq!(agent.refuses(run).await, how, "{what}");
    }
    // The next agent hears it too, whoever has asked for it. It is no news.
    assert_eq!(agent.refuses(command("f", &["no-such-program"], Mode::Detach)).await, How::NotFound);
    agent.dies().await;
    let agent = inside.agent().await;
    for id in ["a", "f"] {
        assert_eq!(agent.look(id).await.state, State::Ended(How::NotFound.into()), "{id}");
    }
    let mut news = ok(agent.talk.news().await);
    agent.starts(command("g", &["true"], Mode::Detach)).await;
    assert_eq!(ok(within(news.next()).await), ("g".to_owned(), How::ExitCode(0).into()));
}

#[tokio::test]
async fn without_a_program_it_is_a_shell() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let stdin = Some(Input::new(b"echo \"$SHARED\"; exit 4\n".to_vec()));
    agent.starts(Run { words: None, stdin, ..command("a", &[], Mode::Wait) }).await;
    let seen = agent.end_of("a").await;
    assert_eq!((text(seen.stdout), seen.state), ("sandbox\n".to_owned(), State::Ended(How::ExitCode(4).into())));
}

#[tokio::test]
async fn one_that_nobody_is_in_front_of_goes_on_without_an_agent() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let script = "echo one; until [ -e go ]; do sleep 0.05; done; echo two; echo three >&2; exit 5";
    agent.starts(shell("a", script, Mode::Wait)).await;
    // Once, whoever asks for it again.
    agent.starts(shell("a", "echo twice", Mode::Wait)).await;
    agent.dies().await;
    ok(std::fs::write(inside.folder().join("go"), ""));
    sleep(Duration::from_millis(300)).await;
    let agent = inside.agent().await;
    let seen = agent.end_of("a").await;
    let state = State::Ended(How::ExitCode(5).into());
    assert_eq!(seen, Seen { stdout: b"one\ntwo\n".to_vec(), stderr: b"three\n".to_vec(), state });
    // It is there until somebody was told of it.
    assert_eq!(agent.look("a").await.state, state);
    ok(within(agent.talk.told("a")).await);
    for id in ["a", "never there"] {
        assert_eq!((agent.look(id).await.state, agent.ends(id).await), (State::Unknown, None), "{id}");
    }
}

#[tokio::test]
async fn one_with_somebody_in_front_of_it_ends_when_they_leave() {
    let inside = Inside::new();
    let mut agent = inside.agent().await;
    let script = "trap 'echo > $OWN; exit 9' HUP; echo $$; while :; do sleep 0.05; done";
    for its_agent_dies in [false, true] {
        let mark = format!("left-{its_agent_dies}");
        let run = Run { env: vec![variable("OWN", &mark)], ..shell(&mark, script, STREAM) };
        let mut stream = agent.starts(run).await;
        let pid = match ok(within(stream.next()).await) {
            Said::Stdout(pid) => text(pid),
            other => panic!("{other:?}"),
        };
        assert!(is_there(&pid));
        if its_agent_dies {
            agent.dies().await;
            sleep(Duration::from_millis(100)).await;
            assert!(is_there(&pid), "nobody has noticed yet");
            agent = inside.agent().await;
        } else {
            drop(stream);
        }
        let last_words = inside.folder().join(&mark);
        until("its last words, and its end", || last_words.exists() && !is_there(&pid)).await;
        // Nobody has heard them, and how it ended is known all the same.
        let seen = agent.end_of(&mark).await;
        let state = State::Ended(How::ExitCode(9).into());
        assert_eq!(seen, Seen { stdout: Vec::new(), stderr: Vec::new(), state });
        assert_eq!(agent.refuses(shell(&mark, "echo twice", STREAM)).await, How::NotStarted);
    }
}

#[tokio::test]
async fn the_end_of_a_detached_one_is_news_until_somebody_was_told() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let mut news = ok(agent.talk.news().await);
    agent.starts(shell("a", "echo out; exit 7", Mode::Detach)).await;
    let a = ("a".to_owned(), End::from(How::ExitCode(7)));
    assert_eq!(ok(within(news.next()).await), a);
    agent.dies().await;
    let agent = inside.agent().await;
    let mut news = ok(agent.talk.news().await);
    assert_eq!(ok(within(news.next()).await), a, "that one had not said that it knows");
    ok(within(agent.talk.told("a")).await);
    agent.starts(shell("b", "exit 8", Mode::Detach)).await;
    let b = ("b".to_owned(), End::from(How::ExitCode(8)));
    assert_eq!(ok(within(news.next()).await), b);
    agent.dies().await;
    let agent = inside.agent().await;
    let mut news = ok(agent.talk.news().await);
    assert_eq!(ok(within(news.next()).await), b);
    // What it has written stays.
    assert_eq!(text(agent.end_of("a").await.stdout), "out\n");
}

#[tokio::test]
async fn who_does_not_end_by_itself_is_ended_with_all_that_came_out_of_it() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let since = Instant::now();
    let script = "trap '' TERM; sleep 60 & echo $!; wait; sleep 60";
    agent.starts(Run { timeout_ms: Some(300), ..shell("a", script, Mode::Wait) }).await;
    let seen = agent.end_of("a").await;
    assert_eq!(seen.state, State::Ended(How::TimedOut.into()));
    let took = since.elapsed();
    assert!(took > Duration::from_secs(5) && took < Duration::from_secs(8), "{took:?}");
    let child = text(seen.stdout);
    until("the end of its child", || !is_there(&child)).await;

    // Somebody wants the end of one, and of one with a stream the time is over.
    agent.starts(command("b", &["sleep", "60"], Mode::Detach)).await;
    assert_eq!(agent.ends("b").await, Some(How::ExitCode(143).into()));
    let run = Run { timeout_ms: Some(200), ..shell("c", "echo so far; sleep 60", STREAM) };
    let (stdout, _, end) = all_of(&mut agent.starts(run).await).await;
    assert_eq!((stdout.as_str(), end), ("so far\n", How::TimedOut.into()));
}

#[tokio::test]
async fn a_child_that_stays_holds_nobody_up() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let since = Instant::now();
    let (stdout, _, end) = all_of(&mut agent.starts(shell("a", "sleep 30 & echo $!", STREAM)).await).await;
    assert_eq!(end, How::ExitCode(0).into());
    assert!(since.elapsed() < Duration::from_secs(5), "{:?}", since.elapsed());
    assert!(is_there(&stdout), "it was meant to stay");
    let (_, _, end) = all_of(&mut agent.starts(command("b", &["kill", stdout.trim()], STREAM)).await).await;
    assert_eq!(end, How::ExitCode(0).into());
    // Its parent is gone, and somebody asks for its end all the same.
    until("the end of the child", || !is_there(&stdout)).await;
}

#[tokio::test]
async fn a_terminal_has_a_size_and_an_end() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let script = "stty size; [ -t 0 ] && [ -t 1 ] && [ -t 2 ] && echo \"$TERM\"; echo its own > /dev/tty; echo ready
        while [ \"$(stty size)\" = '30 100' ]; do sleep 0.05; done; stty size
        read line; echo \"[$line]\"; cat; echo the end; exit 6";
    let terminal = Some(Size { cols: 100, rows: 30 });
    let mut stream = agent.starts(shell("a", script, Mode::Stream { terminal })).await;
    let shown = shown_until(&mut stream, "ready").await;
    assert_eq!(shown.trim_end(), "30 100\r\nxterm-256color\r\nits own\r\nready");
    let input = stream.input();
    ok(within(input.size(Size { cols: 90, rows: 20 })).await);
    shown_until(&mut stream, "20 90").await;
    ok(within(input.write(b"typed\n")).await);
    shown_until(&mut stream, "[typed]").await;
    ok(within(input.eof()).await);
    let (shown, stderr, end) = all_of(&mut stream).await;
    assert!(shown.contains("the end"), "{shown:?}");
    assert_eq!((stderr.as_str(), end), ("", How::ExitCode(6).into()));
}

#[tokio::test]
async fn eight_run_at_once() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let mut streams = Vec::new();
    for (n, mode) in [Mode::Detach, Mode::Wait, STREAM, Mode::Detach].into_iter().cycle().take(8).enumerate() {
        streams.push(agent.starts(command(&n.to_string(), &["sleep", "60"], mode)).await);
    }
    assert_eq!(agent.refuses(command("late", &["true"], STREAM)).await, How::TooMany);
    assert_eq!(agent.refuses(command("later", &["true"], Mode::Wait)).await, How::TooMany);
    agent.ends("0").await;
    let (_, _, end) = all_of(&mut agent.starts(command("last", &["true"], STREAM)).await).await;
    assert_eq!(end, How::ExitCode(0).into());
}

#[tokio::test]
async fn who_writes_without_end_leaves_the_others_their_turn() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    agent.starts(command("a", &["yes"], Mode::Detach)).await;
    // Nobody takes what this one writes.
    let _slow = agent.starts(command("b", &["yes"], STREAM)).await;
    sleep(Duration::from_millis(200)).await;
    let since = Instant::now();
    let (stdout, _, _) = all_of(&mut agent.starts(command("c", &["echo", "quick"], STREAM)).await).await;
    assert_eq!(stdout, "quick\n");
    assert!(since.elapsed() < Duration::from_secs(2), "{:?}", since.elapsed());
    let seen = agent.look("a").await;
    assert_eq!((seen.stdout.len(), seen.state), (KEPT, State::Running { cut: true }));
}

#[tokio::test]
async fn files_go_in_and_come_out_as_the_commands_see_them() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let all = "0123456789abcde\n".repeat(64 * 1024).into_bytes();
    let mut below = agent.files(Some("below")).await;
    assert_eq!(put(&mut below, "in/a file", &all).await, Ok(()));
    assert_eq!(put(&mut below, "in", &all).await, Err(Why::NotAFile));
    assert_eq!(put(&mut below, "in/empty", b"").await, Ok(()));
    let script = "ls below/in; wc -c < 'below/in/a file'; mkdir out; echo made > out/made; echo kept > .hidden";
    let (stdout, _, _) = all_of(&mut agent.starts(shell("a", script, STREAM)).await).await;
    assert_eq!(stdout, "a file\nempty\n1048576\n");

    let file = |path: &str, bytes: u64, left_out| Found::File { path: path.to_owned(), bytes, left_out };
    let came = wants(&mut below, get("in/a file")).await;
    assert!(came == [(file("in/a file", 1 << 20, false), all), said(DONE)], "{:?}", came[0].0);
    // Somebody else, who begins where the commands do.
    let mut files = agent.files(None).await;
    let collect = Collect { patterns: vec!["**".to_owned()], files: 10, each: 100, together: 100 };
    let made = (file("out/made", 5, false), b"made\n".to_vec());
    assert_eq!(
        wants(&mut files, Want::Collect(collect)).await,
        [said(file("below/in/a file", 1 << 20, true)), said(file("below/in/empty", 0, false)), made, said(DONE)]
    );
    assert_eq!(wants(&mut files, delete("below")).await, [said(DONE)]);
    assert_eq!(wants(&mut files, get("below/in/empty")).await, [said(Found::Not(Why::NotFound))]);
    let list = wants(&mut files, get(".")).await;
    let entry = |found: &Found| if let Found::Entry(entry) = found { Some(entry.name.clone()) } else { None };
    assert_eq!(list.iter().filter_map(|(found, _)| entry(found)).collect::<Vec<_>>(), [".hidden", "out"]);
}

#[tokio::test]
async fn a_command_that_ends_or_stops_who_handles_files_harms_nobody_else() {
    let inside = Inside::new();
    let agent = inside.agent().await;
    let helper = || inside.helper().unwrap_or_else(|| panic!("nobody is there"));
    let mut files = agent.files(None).await;
    assert_eq!(put(&mut files, "file", b"as it was").await, Ok(()));
    ok(kill(helper(), Signal::SIGKILL));
    assert_eq!(within(files.next()).await, Err(Gone));
    // One that is stopped does not go by itself when nobody wants anything of it any more.
    let mut files = agent.files(None).await;
    assert_eq!(put(&mut files, "file", b"new").await, Ok(()));
    ok(kill(helper(), Signal::SIGSTOP));
    drop(files);
    until("it has ended", || inside.helper().is_none()).await;
    let (stdout, _, _) = all_of(&mut agent.starts(shell("a", "cat file", STREAM)).await).await;
    assert_eq!(stdout, "new");
}

#[tokio::test]
async fn it_ends_when_its_time_is_over_with_and_without_an_agent() {
    let mut inside = Inside::new();
    let agent = inside.agent().await;
    ok(within(agent.talk.life(Duration::from_millis(500))).await);
    // It gets more.
    ok(within(agent.talk.life(Duration::from_secs(60))).await);
    sleep(Duration::from_secs(1)).await;
    assert_eq!(agent.look("a").await.state, State::Unknown);
    ok(within(agent.talk.life(Duration::from_millis(500))).await);
    agent.dies().await;
    assert!(inside.ends().await.success());
}

#[tokio::test]
async fn what_is_no_piece_ends_it() {
    let mut inside = Inside::new();
    ok((&inside.to).write_all(&[1; 100]));
    assert_eq!(inside.ends().await.code(), Some(1));
}

#[tokio::test]
#[ignore = "needs root: the commands run as somebody else"]
async fn the_commands_run_as_the_user_of_the_image() {
    let inside = Inside::new();
    ok(fs::set_permissions(inside.dir.path(), PermissionsExt::from_mode(0o755)));
    let agent = inside.agent_with(Begin { uid: 1234, gid: 1235, groups: vec![1236, 1237], ..inside.begin() }).await;
    let script =
        "id -u; id -g; id -G; echo $HOME; touch here && echo writes; echo again > /dev/stdout; echo err > /dev/stderr
        ls /proc/$PPID/fd > /dev/null 2>&1 || echo no pipes";
    for terminal in [None, Some(Size { cols: 80, rows: 24 })] {
        let id = terminal.is_some().to_string();
        let (stdout, stderr, end) =
            all_of(&mut agent.starts(shell(&id, script, Mode::Stream { terminal })).await).await;
        let all = "1234\n1235\n1235 1236 1237\n/\nwrites\nagain\n";
        let shown = format!("{all}err\nno pipes\n").replace('\n', "\r\n");
        let wanted = if terminal.is_some() { (shown, "") } else { (format!("{all}no pipes\n"), "err\n") };
        assert_eq!((stdout, stderr.as_str()), wanted);
        assert_eq!(end, How::ExitCode(0).into());
    }
    // And whoever does something with files is that user too.
    let mut files = agent.files(None).await;
    assert_eq!(put(&mut files, "of it", b"x").await, Ok(()));
    let of = ok(fs::metadata(inside.folder().join("of it")));
    assert_eq!((of.uid(), of.gid(), of.mode() & 0o777), (1234, 1235, 0o644));
    let other = inside.dir.path().join("of root");
    ok(fs::write(&other, "not for everybody"));
    ok(fs::set_permissions(&other, PermissionsExt::from_mode(0o600)));
    let other = other.display().to_string();
    assert_eq!(put(&mut files, &other, b"x").await, Err(Why::NotAllowed));
    for want in [get(&other), delete(&other)] {
        assert_eq!(wants(&mut files, want).await, [said(Found::Not(Why::NotAllowed))]);
    }
    // A signal reaches it from here all the same.
    agent.starts(command("a", &["sleep", "60"], Mode::Detach)).await;
    assert_eq!(agent.ends("a").await, Some(How::ExitCode(143).into()));
}
