//! What a client who sits in front of a command and the command itself say to each other (`exec.md`,
//! `stream: true`), over a connection of their own. Both sides send pieces: a channel, a length, the
//! content. Nothing of it is kept and nothing piles up: a client that reads slowly slows the command
//! down, and a command that reads slowly its client.

use std::future::pending;
use std::io;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, sink, split};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};

use super::Console;
use super::journal::{How, Word};
use super::order::{Input, is_path, window};
use super::output::{Folder, LEFT, Pipes, QUIET, REST};
use super::run::close_input;
use super::table::Table;
use crate::protocol::client::{Line, OtherSide};
use crate::runtime::{ProcessId, Processes, Window};

/// The channel, and the length of what follows, big-endian.
pub const HEAD: usize = 5;
/// As much follows at most.
const PIECE: usize = 32 * 1024;
const STDIN: u8 = 0;
/// 1 and 2 are the two streams that a command writes. On this one both sides say other things, in JSON,
const CONTROL: u8 = 3;
/// and on this one go the bytes of files into a sandbox and out of it. A piece without any is the end of a file.
const FILE: u8 = 4;
/// So many pieces wait for a command that does not read them.
const WAITING: usize = 4;
/// Between two tries to reach the console process that has the client.
const ASK_AGAIN: Duration = Duration::from_millis(250);
/// And less often the longer that has taken: after a twentieth of it.
const LESS_OFTEN: u32 = 20;
/// What the console has after the last word to close the connection.
const CLOSES: Duration = Duration::from_secs(5);
/// What a terminal makes of Ctrl-D, which is how the input ends there.
const CTRL_D: u8 = 4;

/// The command's side.
pub struct Side<'a, R> {
    pub runtime: &'a R,
    pub process: &'a ProcessId,
    pub folder: &'a Folder,
    /// The size of its terminal, if it has one.
    pub terminal: Option<Window>,
}

/// Opens the connection to the client of a command. `None`: nobody waits for it.
pub async fn open(console: &Console, table: &Table, id: &str, until: Instant) -> Option<Line> {
    let since = Instant::now();
    let mut why = None;
    let opens = async {
        while table.listed(id) {
            match console().stream(id).await {
                Ok(line) => return Some(line),
                // Another process of the console has the client, or none answers at this moment.
                Err(e) if e.may_change() => why = Some(e),
                Err(e) => {
                    tracing::info!(operation = %id, error = %e, "nobody waits for a command");
                    return None;
                }
            }
            sleep(ASK_AGAIN.max(since.elapsed() / LESS_OFTEN)).await;
        }
        None
    };
    if let Ok(line) = timeout_at(until, opens).await {
        return line;
    }
    let why = why.map_or_else(|| "no answer".to_owned(), |e| e.to_string());
    tracing::warn!(operation = %id, error = %why, "cannot open the stream of a command");
    None
}

/// Tells the client why nothing runs.
pub async fn refuse(line: Line, word: Word) {
    close(line, &last(How::Failed(word))).await;
}

/// Says the last word to the client, who closes the connection then.
pub async fn close(line: Line, last: &Value) {
    let (mut from, mut to) = split(line.io);
    let told = async {
        say(&mut to, last).await?;
        to.shutdown().await?;
        copy(&mut from, &mut sink()).await
    };
    let _ = timeout(CLOSES, told).await;
}

/// Lets the two talk until the client has left, or has heard all: `ended` says how the command ended.
pub async fn talk<R: Processes>(line: Line, side: Side<'_, R>, pipes: &mut Pipes, ended: oneshot::Receiver<How>) {
    let Line { io, other_side, .. } = line;
    let (from, to) = split(io);
    let (typed, input) = mpsc::channel(WAITING);
    let (size, sizes) = watch::channel(side.terminal);
    let hears = async {
        let gives = async {
            tokio::join!(feed(&side, input), resize(&side, sizes));
            pending::<()>().await;
        };
        tokio::select! {
            () = hear(from, &other_side, typed, size) => {}
            () = gives => {}
        }
    };
    tokio::pin!(hears);
    tokio::select! {
        () = hears.as_mut() => return,
        told = tell(to, pipes, ended) => {
            if told.is_err() {
                return;
            }
        }
    }
    let _ = timeout(CLOSES, hears).await;
}

/// Takes what the client sends, for as long as it is there: `None` is the end of what it types.
pub async fn hear(
    mut from: impl AsyncRead + Unpin,
    other_side: &OtherSide,
    typed: mpsc::Sender<Option<Input>>,
    size: watch::Sender<Option<Window>>,
) {
    while let Ok(piece) = piece(&mut from).await {
        let input = match piece {
            Piece::Typed(input) => Some(input),
            Piece::End => None,
            Piece::Size(window) => {
                size.send_replace(Some(window));
                continue;
            }
            // Files are for a command that has not started yet.
            Piece::File { .. } | Piece::Bytes(_) | Piece::Go | Piece::Other => continue,
        };
        // A command that does not read holds up what is typed, but not the news that its client has left.
        // What comes for one that wants no more is dropped.
        tokio::select! {
            biased;
            _ = typed.send(input) => {}
            () = other_side.leaves() => return,
        }
    }
}

/// Gives the command what its client types, until it wants no more or has all.
async fn feed<R: Processes>(side: &Side<'_, R>, mut typed: mpsc::Receiver<Option<Input>>) {
    let Ok(mut pipe) = side.folder.input().await else { return };
    while let Some(input) = typed.recv().await {
        let written = match input {
            Some(input) => pipe.write_all(input.expose()).await,
            None if side.terminal.is_some() => pipe.write_all(&[CTRL_D]).await,
            None => break,
        };
        if written.is_err() {
            return;
        }
    }
    drop(pipe);
    close_input(side.runtime, side.process).await;
}

async fn resize<R: Processes>(side: &Side<'_, R>, mut sizes: watch::Receiver<Option<Window>>) {
    // The first one too: not every runtime makes a terminal with its size.
    while side.terminal.is_some() {
        let size = *sizes.borrow_and_update();
        if let Some(size) = size
            && let Err(e) = side.runtime.resize_process(side.process, size).await
        {
            tracing::debug!(operation = %side.process.exec_id, error = %e, "cannot resize a terminal");
        }
        if sizes.changed().await.is_err() {
            return;
        }
    }
}

/// Sends what the command writes, and at last how it ended.
async fn tell(mut to: impl AsyncWrite + Unpin, pipes: &mut Pipes, mut ended: oneshot::Receiver<How>) -> io::Result<()> {
    say(&mut to, &json!({ "started": {} })).await?;
    let how = loop {
        tokio::select! {
            how = &mut ended => break how.map_err(io::Error::other)?,
            Some((stream, piece)) = pipes.next(HEAD, PIECE) => send_output(&mut to, stream, piece).await?,
        }
    };
    // What it has left behind. The time that the client takes for that does not count.
    let (mut left, mut waited) = (LEFT, Duration::ZERO);
    while left > 0 && waited < REST {
        let since = Instant::now();
        let Ok(Some((stream, piece))) = timeout(QUIET, pipes.next(HEAD, PIECE)).await else { break };
        waited += since.elapsed();
        left = left.saturating_sub(piece.len() as u64);
        send_output(&mut to, stream, piece).await?;
    }
    say(&mut to, &last(how)).await?;
    to.shutdown().await
}

/// Sends what a command has written on the first or the second of its streams.
pub async fn send_written(to: &mut (impl AsyncWrite + Unpin), stream: usize, bytes: &[u8]) -> io::Result<()> {
    for part in bytes.chunks(PIECE) {
        let mut piece = vec![0; HEAD];
        piece.extend_from_slice(part);
        send_output(to, stream, piece).await?;
    }
    Ok(())
}

/// `piece` has room for the head in front of what the command wrote.
async fn send_output(to: &mut (impl AsyncWrite + Unpin), stream: usize, piece: Vec<u8>) -> io::Result<()> {
    send(to, if stream == 0 { 1 } else { 2 }, piece).await?;
    // The agent has one thread, and more to do than this.
    tokio::task::yield_now().await;
    Ok(())
}

/// Sends the next bytes of a file, at most as many as a piece has. At its end none.
pub async fn send_file(to: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    let mut piece = vec![0; HEAD];
    piece.extend_from_slice(bytes);
    send(to, FILE, piece).await?;
    tokio::task::yield_now().await;
    Ok(())
}

pub async fn say(to: &mut (impl AsyncWrite + Unpin), what: &Value) -> io::Result<()> {
    let mut piece = vec![0; HEAD];
    serde_json::to_writer(&mut piece, what)?;
    send(to, CONTROL, piece).await
}

/// The content of `piece` stands behind the room for its head.
async fn send(to: &mut (impl AsyncWrite + Unpin), channel: u8, mut piece: Vec<u8>) -> io::Result<()> {
    let length = u32::try_from(piece.len() - HEAD).map_err(io::Error::other)?;
    piece[0] = channel;
    piece[1..HEAD].copy_from_slice(&length.to_be_bytes());
    to.write_all(&piece).await?;
    to.flush().await
}

/// The last word to a client.
pub fn last(how: How) -> Value {
    json!({ "ended": { "exit_code": how.exit_code(), "problem": how.problem() } })
}

/// What a client sends.
#[derive(Debug, PartialEq)]
pub enum Piece {
    Typed(Input),
    /// It types no more.
    End,
    Size(Window),
    /// So many bytes of a file follow, and none more than that.
    File {
        path: String,
        bytes: u64,
    },
    /// The next ones of it. None: that was all.
    Bytes(Input),
    /// All files are there.
    Go,
    /// Something that this agent does not know yet.
    Other,
}

/// The next piece. An error: the client has left, or this is none of ours.
pub async fn piece(from: &mut (impl AsyncRead + Unpin)) -> io::Result<Piece> {
    let not_ours = || io::Error::other("this is no piece of a stream");
    let mut head = [0; HEAD];
    from.read_exact(&mut head).await?;
    let [channel, length @ ..] = head;
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(io::Error::other)?;
    if length > PIECE || !matches!(channel, STDIN | CONTROL | FILE) {
        return Err(not_ours());
    }
    let mut content = Input::new(vec![0; length]);
    from.read_exact(content.expose_mut()).await?;
    match channel {
        STDIN => return Ok(Piece::Typed(content)),
        FILE => return Ok(Piece::Bytes(content)),
        _ => {}
    }
    let said: Value = serde_json::from_slice(content.expose())?;
    if let Some(file) = said.get("file") {
        let path = file["path"].as_str().filter(|path| is_path(path)).ok_or_else(not_ours)?;
        return Ok(Piece::File { path: path.to_owned(), bytes: file["bytes"].as_u64().ok_or_else(not_ours)? });
    }
    Ok(match window(&said["resize"]) {
        Some(window) => Piece::Size(window),
        None if said["eof"] == true => Piece::End,
        None if said["go"] == true => Piece::Go,
        None => Piece::Other,
    })
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    use tokio::io::duplex;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    /// A piece as a client sends it.
    fn sent(channel: u8, content: &[u8]) -> Vec<u8> {
        let mut piece = vec![channel];
        piece.extend((content.len() as u32).to_be_bytes());
        piece.extend(content);
        piece
    }

    async fn heard(bytes: &[u8]) -> io::Result<Piece> {
        piece(&mut &*bytes).await
    }

    #[tokio::test]
    async fn the_pieces_of_a_client() {
        assert_eq!(ok(heard(&sent(0, b"ls\n")).await), Piece::Typed(Input::new(b"ls\n".to_vec())));
        assert_eq!(ok(heard(&sent(0, &[7; PIECE])).await), Piece::Typed(Input::new(vec![7; PIECE])));
        assert_eq!(ok(heard(&sent(3, br#"{"eof":true}"#)).await), Piece::End);
        let size = Window { cols: 120, rows: 40 };
        assert_eq!(ok(heard(&sent(3, br#"{"resize":{"cols":120,"rows":40}}"#)).await), Piece::Size(size));
        for later in [&br#"{"pause":true}"#[..], br#"{"eof":false}"#, br#"{"resize":{"cols":0,"rows":1}}"#, b"[]"] {
            assert_eq!(ok(heard(&sent(3, later)).await), Piece::Other);
        }
        // Too long, half of one, a channel of the other direction, no JSON, nothing.
        for wrong in [sent(0, &[7; PIECE + 1]), sent(0, b"half")[..6].to_vec(), sent(1, b"x"), sent(3, b"{"), vec![]] {
            assert!(heard(&wrong).await.is_err());
        }
    }

    #[tokio::test]
    async fn the_files_of_a_client() {
        let file = |file: Value| sent(3, json!({ "file": file }).to_string().as_bytes());
        let piece = Piece::File { path: "in/a b.csv".to_owned(), bytes: 31 };
        assert_eq!(ok(heard(&file(json!({ "path": "in/a b.csv", "bytes": 31 }))).await), piece);
        assert_eq!(ok(heard(&sent(4, b"a,b")).await), Piece::Bytes(Input::new(b"a,b".to_vec())));
        assert_eq!(ok(heard(&sent(4, b"")).await), Piece::Bytes(Input::new(Vec::new())));
        assert_eq!(ok(heard(&sent(3, br#"{"go":true}"#)).await), Piece::Go);
        // Whose bytes would nobody know where to put.
        for wrong in [json!({ "path": "a\nb", "bytes": 1 }), json!({ "path": "a", "bytes": -1 }), json!({ "bytes": 1 })]
        {
            assert!(heard(&file(wrong)).await.is_err());
        }
        let mut told = Vec::new();
        ok(send_file(&mut told, b"abc").await);
        ok(send_file(&mut told, b"").await);
        assert_eq!(told, [sent(4, b"abc"), sent(4, b"")].concat());
    }

    /// Runs `script` as the shim would, with the pipes of `folder`.
    fn shell(folder: &Folder, script: &str) -> Child {
        let write = |path: PathBuf| ok(OpenOptions::new().write(true).open(path));
        let (stdout, stderr) = (write(folder.stdout()), write(folder.stderr()));
        ok(Command::new("sh").args(["-c", script]).stdin(Stdio::null()).stdout(stdout).stderr(stderr).spawn())
    }

    /// What a client gets, by its channels, until the end.
    async fn all_of(mut from: impl AsyncRead + Unpin, pause: Duration) -> (Vec<u8>, Vec<u8>, Vec<String>) {
        let (mut stdout, mut stderr, mut said) = (Vec::new(), Vec::new(), Vec::new());
        let mut head = [0; HEAD];
        while from.read_exact(&mut head).await.is_ok() {
            let mut content = vec![0; u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize];
            ok(from.read_exact(&mut content).await);
            match head[0] {
                1 => stdout.extend(content),
                2 => stderr.extend(content),
                _ => said.push(ok(String::from_utf8(content))),
            }
            sleep(pause).await;
        }
        (stdout, stderr, said)
    }

    #[tokio::test]
    async fn a_slow_client_gets_all_and_then_the_end() {
        let dir = ok(tempfile::tempdir());
        let folder = Folder::of(dir.path(), "a");
        ok(folder.make(false, true));
        let mut pipes = ok(Pipes::open(&folder));
        // As much as the pipe holds, so that the command has ended before anything is taken.
        let mut child = shell(&folder, "head -c 60000 /dev/zero; echo last >&2; exit 3");
        ok(child.wait());
        let (here, there) = duplex(1000);
        let (tell_end, ended) = oneshot::channel();
        assert!(tell_end.send(How::ExitCode(3)).is_ok());
        let pause = Duration::from_millis(400);
        let (told, (stdout, stderr, said)) = tokio::join!(tell(here, &mut pipes, ended), all_of(there, pause));
        ok(told);
        assert_eq!((stdout.len(), stderr.as_slice()), (60_000, &b"last\n"[..]));
        assert_eq!(said, [r#"{"started":{}}"#, r#"{"ended":{"exit_code":3,"problem":null}}"#]);
    }

    #[tokio::test]
    async fn children_without_end_do_not_hold_the_end() {
        let dir = ok(tempfile::tempdir());
        let folder = Folder::of(dir.path(), "a");
        ok(folder.make(false, true));
        let mut pipes = ok(Pipes::open(&folder));
        let mut child = shell(&folder, "yes &");
        ok(child.wait());
        let (here, there) = duplex(PIECE);
        let (tell_end, ended) = oneshot::channel();
        assert!(tell_end.send(How::Failed(Word::ContainerEnded)).is_ok());
        let (told, (stdout, _, said)) = tokio::join!(tell(here, &mut pipes, ended), all_of(there, Duration::ZERO));
        ok(told);
        assert!(stdout.len() as u64 >= LEFT / 2 && stdout.len() as u64 <= LEFT + PIECE as u64, "{}", stdout.len());
        assert_eq!(
            said.last().map(String::as_str),
            Some(r#"{"ended":{"exit_code":null,"problem":"container_ended"}}"#)
        );
        // Without a reader `yes` ends by itself.
    }
}
