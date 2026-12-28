//! What is done with the files of a sandbox. Each time that an agent wants something with them a process of this program
//! does it as the user of the commands: so it can do what these can, and nothing else. The first process only passes on what
//! the two say to each other.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command, ExitCode, Stdio};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::prctl::set_dumpable;
use nix::unistd::setsid;
use rustix::fs::{Mode, OFlags, open};
use rustix::process::{Pid, Signal, kill_process, umask};
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::net::unix::pipe;
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::children::Children;
use super::start::{User, enter};
use super::walk::{self, sayable};
use super::{Begun, MOST_ASKED};
use crate::sandbox::talk::piece::{Kind, MOST, Piece, Reader, put, read};
use crate::sandbox::talk::wire::{Call, Gone};
use crate::sandbox::talk::words::{Collect, Entry, Found, Is, Want, Why};

/// The first word of its arguments.
pub const WORD: &str = "files";
/// What it has to end by itself when nobody wants anything any more.
const GRACE: Duration = Duration::from_secs(5);
/// What goes through a pipe at once.
const AT_ONCE: usize = 64 * 1024;

/// Lets a process do what the agent wants with files, for as long as that one is there.
pub async fn serve(begun: &Begun, children: &Children, folder: Option<&str>, call: Call) -> Result<(), Gone> {
    let (pid, ended, mut input, output) = spawn(begun, children, folder).map_err(|_| Gone)?;
    let Call { to, mut from, .. } = call;
    let gives = async {
        let mut buffer = Vec::new();
        while let Some(piece) = from.next().await {
            put(&mut buffer, 0, piece.kind, &piece.content);
            if input.write_all(&buffer).await.is_err() {
                return;
            }
        }
    };
    let takes = async move {
        let mut output = Reader::new(output);
        while let Ok(Some(piece)) = output.next().await {
            let is_said = matches!(piece.kind, Kind::Word | Kind::File);
            if !is_said || to.send(piece.kind, &piece.content).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = gives => {}
        () = takes => {}
    }
    // It reads now that there is no more, and can write nothing more.
    drop(input);
    if timeout(GRACE, ended).await.is_err() {
        let _ = kill_process(pid, Signal::KILL);
    }
    Ok(())
}

type Helper = (Pid, oneshot::Receiver<u8>, pipe::Sender, pipe::Receiver);

fn spawn(begun: &Begun, children: &Children, folder: Option<&str>) -> io::Result<Helper> {
    let ((reads, input), (output, writes)) = (io::pipe()?, io::pipe()?);
    let (input, output) = (pipe::Sender::from_owned_fd(input.into())?, pipe::Receiver::from_owned_fd(output.into())?);
    let mut command = Command::new("/proc/self/exe");
    command.args(["inside", WORD]).args(begun.user().args()).arg(begun.folder(folder));
    command.env_clear().current_dir("/").stdin(reads).stdout(writes).stderr(Stdio::null());
    let id = i32::try_from(command.spawn()?.id()).map_err(io::Error::other)?;
    let pid = Pid::from_raw(id).ok_or(io::ErrorKind::InvalidData)?;
    Ok((pid, children.expect(id), input, output))
}

/// What that process does.
pub fn main(args: &[String]) -> ExitCode {
    let [uid, gid, groups, folder] = args else { return ExitCode::FAILURE };
    let Some(user) = User::read(uid, gid, groups) else { return ExitCode::FAILURE };
    match work(&user, folder) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn work(user: &User, folder: &str) -> io::Result<()> {
    let from = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let to = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    // It is in no command's session, and nobody with the same user reads what it knows.
    setsid()?;
    user.give_up_root()?;
    set_dumpable(false)?;
    umask(Mode::from_raw_mode(0o022));
    let nowhere = enter(folder).err().map(|e| why(&e));
    let from = BufReader::with_capacity(AT_ONCE, from);
    let to = BufWriter::with_capacity(AT_ONCE, to);
    Files { from, to, here: PathBuf::from("."), nowhere, piece: Vec::new() }.serve()
}

struct Files<R, W> {
    from: R,
    to: W,
    here: PathBuf,
    /// Why its folder is not there.
    nowhere: Option<Why>,
    /// The one that is written.
    piece: Vec<u8>,
}

/// An error is about a file, and is told. One of the pipes ends everything.
type Did<T> = Result<T, Why>;

impl<R: BufRead, W: Write> Files<R, W> {
    /// Does one thing after the other, until nobody wants anything any more.
    fn serve(&mut self) -> io::Result<()> {
        while let Some(piece) = read(&mut self.from)? {
            let did = match (self.want(piece)?, self.nowhere) {
                (Want::Put { path }, _) => match self.put(&path)? {
                    Some(did) => did,
                    None => continue,
                },
                (Want::Whole, _) => return Err(io::ErrorKind::InvalidData.into()),
                (_, Some(why)) => Err(why),
                (Want::Get { path, bytes, entries }, None) => self.get(&path, bytes, entries)?,
                (Want::Delete { path }, None) => self.delete(&path),
                (Want::Collect(wanted), None) => self.collect(&wanted)?,
            };
            self.last(did)?;
        }
        Ok(())
    }

    /// Puts a word together that begins with this piece.
    fn want(&mut self, first: Piece) -> io::Result<Want> {
        let (mut piece, mut word) = (first, Vec::new());
        loop {
            if !matches!(piece.kind, Kind::Word | Kind::Part) || word.len() + piece.content.len() > MOST_ASKED {
                return Err(io::ErrorKind::InvalidData.into());
            }
            word.extend_from_slice(&piece.content);
            if piece.kind == Kind::Word {
                return serde_json::from_slice(&word).map_err(io::Error::other);
            }
            piece = read(&mut self.from)?.ok_or(io::ErrorKind::UnexpectedEof)?;
        }
    }

    fn write(&mut self, kind: Kind, content: &[u8]) -> io::Result<()> {
        put(&mut self.piece, 0, kind, content);
        self.to.write_all(&self.piece)
    }

    /// Each fits into one piece: no path is longer than [`walk::LONGEST`].
    fn say(&mut self, word: &impl Serialize) -> io::Result<()> {
        let word = serde_json::to_vec(word)?;
        if word.len() > MOST { Err(io::ErrorKind::InvalidData.into()) } else { self.write(Kind::Word, &word) }
    }

    fn last(&mut self, did: Did<bool>) -> io::Result<()> {
        self.say(&match did {
            Ok(more) => Found::Done { more },
            Err(why) => Found::Not(why),
        })?;
        self.to.flush()
    }

    /// Whoever hears early that it cannot be done need not send the rest. `None`: that was said.
    fn put(&mut self, path: &str) -> io::Result<Option<Did<bool>>> {
        let mut draft = match self.nowhere {
            Some(why) => Err(why),
            None => Draft::new(&self.here.join(path)),
        };
        if let Err(why) = draft {
            self.last(Err(why))?;
        }
        loop {
            // Whoever has left before it was whole wanted it as it was.
            let piece = read(&mut self.from)?.ok_or(io::ErrorKind::UnexpectedEof)?;
            if piece.kind == Kind::File {
                if let Ok(open) = &mut draft
                    && let Err(e) = open.file.write_all(&piece.content)
                {
                    draft = Err(why(&e));
                    self.last(Err(why(&e)))?;
                }
            } else if matches!(self.want(piece)?, Want::Whole) {
                return Ok(draft.ok().map(|draft| draft.keep().map(|()| false)));
            } else {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }

    fn get(&mut self, path: &str, most: u64, entries: usize) -> io::Result<Did<bool>> {
        let there = self.here.join(path);
        let opened = open_file(&there, OFlags::empty());
        let (file, bytes) = match opened {
            Ok(There::Folder) => return self.list(&there, entries),
            Ok(There::Else) => return Ok(Err(Why::NotAFile)),
            Ok(There::File(_, bytes)) if bytes > most => return Ok(Err(Why::TooLarge)),
            Ok(There::File(file, bytes)) => (file, bytes),
            Err(e) => return Ok(Err(why(&e))),
        };
        self.say(&Found::File { path: path.to_owned(), bytes, left_out: false })?;
        Ok(self.send(file, bytes)?.map(|()| false).map_err(|e| why(&e)))
    }

    /// Sends so much of a file, or less when there is less by now. The inner error: it cannot be read.
    fn send(&mut self, file: File, most: u64) -> io::Result<io::Result<()>> {
        let (mut from, mut buffer) = (file.take(most), vec![0; AT_ONCE / MOST * MOST]);
        loop {
            match from.read(&mut buffer) {
                Ok(0) => return Ok(Ok(())),
                Ok(read) => buffer[..read].chunks(MOST).try_for_each(|piece| self.write(Kind::File, piece))?,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Ok(Err(e)),
            }
        }
    }

    fn list(&mut self, folder: &Path, most: usize) -> io::Result<Did<bool>> {
        let all = match fs::read_dir(folder) {
            Ok(all) => all,
            Err(e) => return Ok(Err(why(&e))),
        };
        self.say(&Found::Folder)?;
        // Never more than are told: there may be a million.
        let (mut names, mut more) = (BTreeSet::new(), false);
        for name in all.flatten().filter_map(|entry| sayable(entry.file_name())) {
            names.insert(name);
            if names.len() > most {
                names.pop_last();
                more = true;
            }
        }
        for name in names {
            // It may have gone.
            let Ok(there) = fs::symlink_metadata(folder.join(&name)) else { continue };
            let kind = match there.file_type() {
                kind if kind.is_file() => Is::File,
                kind if kind.is_dir() => Is::Folder,
                kind if kind.is_symlink() => Is::Link,
                _ => Is::Other,
            };
            // How long the text of a link is says nothing to anybody.
            let bytes = if kind == Is::File { there.len() } else { 0 };
            self.say(&Found::Entry(Entry { name, kind, bytes, modified_s: there.mtime() }))?;
        }
        Ok(Ok(more))
    }

    fn delete(&self, path: &str) -> Did<bool> {
        let there = self.here.join(path);
        let deleted = match fs::symlink_metadata(&there) {
            Ok(is) if is.is_dir() => fs::remove_dir_all(&there),
            Ok(_) => fs::remove_file(&there),
            Err(e) => Err(e),
        };
        match deleted.map_err(|e| why(&e)) {
            Ok(()) | Err(Why::NotFound) => Ok(false),
            Err(why) => Err(why),
        }
    }

    fn collect(&mut self, wanted: &Collect) -> io::Result<Did<bool>> {
        let (paths, mut more) = walk::find(&self.here, &wanted.patterns, wanted.files);
        let mut room = wanted.together;
        for path in paths {
            let (file, bytes) = match open_file(&self.here.join(&path), OFlags::NOFOLLOW) {
                Ok(There::File(file, bytes)) => (file, bytes),
                // It is something else by now.
                Ok(There::Folder | There::Else) => continue,
                Err(e) => {
                    // Or it has gone. One that this user may not read is still there.
                    more |= why(&e) != Why::NotFound;
                    continue;
                }
            };
            let left_out = bytes > wanted.each.min(room);
            self.say(&Found::File { path, bytes, left_out })?;
            if !left_out {
                room -= bytes;
                more |= self.send(file, bytes)?.is_err();
            }
        }
        Ok(Ok(more))
    }
}

enum There {
    /// And its size.
    File(File, u64),
    Folder,
    Else,
}

/// Opens what is there without waiting for anybody: a pipe has nobody at its other end, perhaps for ever.
fn open_file(path: &Path, flags: OFlags) -> io::Result<There> {
    let flags = flags | OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = File::from(open(path, flags, Mode::empty())?);
    let is = file.metadata()?;
    Ok(match is.file_type() {
        kind if kind.is_file() => There::File(file, is.len()),
        kind if kind.is_dir() => There::Folder,
        _ => There::Else,
    })
}

/// A file that is written beside the one whose place it takes when it is whole.
#[derive(Debug)]
struct Draft {
    file: File,
    at: PathBuf,
    to: PathBuf,
}

impl Draft {
    /// Makes the folders on the way.
    fn new(path: &Path) -> Did<Self> {
        Self::open(path).map_err(|e| why(&e))
    }

    fn open(path: &Path) -> io::Result<Self> {
        let is_folder = || io::Error::from(io::ErrorKind::IsADirectory);
        if path.as_os_str().as_encoded_bytes().ends_with(b"/") {
            return Err(is_folder());
        }
        // Where a link leads.
        let to = match fs::canonicalize(path) {
            Ok(to) if fs::metadata(&to)?.is_file() => to,
            Ok(_) => return Err(is_folder()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => path.to_owned(),
            Err(e) => return Err(e),
        };
        let folder = to.parent().ok_or_else(is_folder)?;
        fs::create_dir_all(folder)?;
        for n in 0.. {
            let at = folder.join(format!(".oxarium-{}-{n}", process::id()));
            match File::options().write(true).create_new(true).mode(0o644).open(&at) {
                Ok(file) => return Ok(Self { file, at, to }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < 100 => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    fn keep(self) -> Did<()> {
        fs::rename(&self.at, &self.to).map_err(|e| why(&e))
    }
}

impl Drop for Draft {
    fn drop(&mut self) {
        // When it is whole it has another name.
        let _ = fs::remove_file(&self.at);
    }
}

fn why(e: &io::Error) -> Why {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Why::NotFound,
        io::ErrorKind::IsADirectory => Why::NotAFile,
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => Why::NotAllowed,
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Why::DiskFull,
        io::ErrorKind::FileTooLarge => Why::TooLarge,
        _ => match e.raw_os_error().map(Errno::from_raw) {
            // Nothing can have such a name, or be there.
            Some(Errno::ENAMETOOLONG | Errno::ELOOP) => Why::NotFound,
            // A socket.
            Some(Errno::ENXIO) => Why::NotAFile,
            _ => Why::Failed,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use nix::sys::stat;
    use nix::unistd::mkfifo;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    /// What an agent sends.
    enum Sends {
        Want(Want),
        Bytes(Vec<u8>),
    }

    use Sends::{Bytes, Want as Wants};

    fn put_there(path: &str, bytes: &[u8]) -> Vec<Sends> {
        let bytes = bytes.chunks(MOST).map(|piece| Bytes(piece.to_vec()));
        let whole = [Wants(Want::Whole)];
        [Wants(Want::Put { path: path.to_owned() })].into_iter().chain(bytes).chain(whole).collect()
    }

    fn get(path: &str) -> Vec<Sends> {
        vec![Wants(Want::Get { path: path.to_owned(), bytes: 100_000, entries: 3 })]
    }

    fn delete(path: &str) -> Vec<Sends> {
        vec![Wants(Want::Delete { path: path.to_owned() })]
    }

    /// What it says, with the bytes behind the word that they belong to, and whether it went well to the end.
    fn answers(here: &Path, sends: Vec<Sends>) -> (Vec<(Found, Vec<u8>)>, bool) {
        let (mut from, mut one) = (Vec::new(), Vec::new());
        for send in sends {
            match send {
                Wants(want) => put(&mut one, 0, Kind::Word, &ok(serde_json::to_vec(&want))),
                Bytes(bytes) => put(&mut one, 0, Kind::File, &bytes),
            }
            from.extend_from_slice(&one);
        }
        let mut to = Vec::new();
        let here = here.to_owned();
        let went = Files { from: from.as_slice(), to: &mut to, here, nowhere: None, piece: Vec::new() }.serve();
        let (mut all, mut left) = (Vec::<(Found, Vec<u8>)>::new(), to.as_slice());
        while let Some(piece) = ok(read(&mut left)) {
            match (piece.kind, all.last_mut()) {
                (Kind::File, Some((_, bytes))) => bytes.extend(piece.content),
                _ => all.push((ok(serde_json::from_slice(&piece.content)), Vec::new())),
            }
        }
        (all, went.is_ok())
    }

    /// The only word that it says.
    fn answer(here: &Path, sends: Vec<Sends>) -> Found {
        let (mut all, went) = answers(here, sends);
        assert!(went && all.len() == 1, "{all:?}");
        all.remove(0).0
    }

    const DONE: Found = Found::Done { more: false };

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = ok(fs::read_dir(folder)).flatten().filter_map(|one| sayable(one.file_name())).collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn a_file_is_there_whole_or_as_it_was() {
        let dir = ok(tempfile::tempdir());
        let here = dir.path();
        let long = vec![7; 3 * MOST + 1];
        assert_eq!(answer(here, put_there("a/b/c", &long)), DONE);
        assert_eq!(ok(fs::read(here.join("a/b/c"))), long);
        assert_eq!(ok(fs::metadata(here.join("a/b/c"))).permissions().mode() & 0o777, 0o644);
        assert_eq!(answer(here, put_there("a/b/c", b"")), DONE);
        assert!(ok(fs::read(here.join("a/b/c"))).is_empty(), "it has the place of the one before it");
        // The agent goes in the middle of one.
        ok(fs::write(here.join("kept"), "as it was"));
        let mut half = put_there("kept", b"something else");
        half.pop();
        assert_eq!(answers(here, half), (vec![], false));
        assert_eq!(ok(fs::read(here.join("kept"))), b"as it was");
        // Where a link leads the bytes go too, and the link stays.
        ok(symlink("kept", here.join("link")));
        assert_eq!(answer(here, put_there("link", b"new")), DONE);
        assert_eq!(
            (ok(fs::read(here.join("kept"))), ok(fs::read_link(here.join("link")))),
            (b"new".to_vec(), "kept".into())
        );
        assert_eq!(names(here), ["a", "kept", "link"], "nothing else is left");
    }

    #[test]
    fn what_cannot_be_done_is_said_once_and_the_next_can_be() {
        let dir = ok(tempfile::tempdir());
        let here = dir.path();
        ok(fs::create_dir(here.join("folder")));
        ok(fs::write(here.join("file"), "file"));
        ok(mkfifo(&here.join("pipe"), stat::Mode::S_IRWXU));
        let long = "x".repeat(300);
        let cases = [
            (put_there("folder", b"x"), Why::NotAFile),
            (put_there("new/", b"x"), Why::NotAFile),
            (put_there("pipe", b"x"), Why::NotAFile),
            (put_there("file/below", b"x"), Why::NotFound),
            (put_there(&long, b"x"), Why::NotFound),
            (get("nothing"), Why::NotFound),
            (get("file/below"), Why::NotFound),
            (get("pipe"), Why::NotAFile),
        ];
        for (sends, why) in cases {
            let sends = sends.into_iter().chain(delete("nothing")).collect();
            let (all, went) = answers(here, sends);
            assert_eq!(
                (all.iter().map(|(found, _)| found).collect::<Vec<_>>(), went),
                (vec![&Found::Not(why), &DONE], true)
            );
        }
        // Whoever may do everything is not kept from anything.
        if !nix::unistd::geteuid().is_root() {
            ok(fs::set_permissions(here.join("folder"), fs::Permissions::from_mode(0o500)));
            assert_eq!(answer(here, put_there("folder/new", b"x")), Found::Not(Why::NotAllowed));
            ok(fs::set_permissions(here.join("file"), fs::Permissions::from_mode(0o0)));
            assert_eq!(answer(here, get("file")), Found::Not(Why::NotAllowed));
        }
        assert_eq!(names(here), ["file", "folder", "pipe"]);
        assert!(!answers(here, vec![Wants(Want::Whole)]).1, "of nothing");
        assert!(!answers(here, vec![Bytes(vec![1])]).1, "of nothing");
    }

    #[test]
    fn a_file_comes_with_its_bytes_and_a_folder_with_its_names() {
        let dir = ok(tempfile::tempdir());
        let here = dir.path();
        let long: Vec<u8> = (0..100_000).map(|n| (n % 251) as u8).collect();
        ok(fs::write(here.join("b"), &long));
        let file = Found::File { path: "b".to_owned(), bytes: 100_000, left_out: false };
        assert_eq!(answers(here, get("b")), (vec![(file, long), (DONE, vec![])], true));
        ok(fs::write(here.join("larger"), vec![0; 100_001]));
        assert_eq!(answer(here, get("larger")), Found::Not(Why::TooLarge));

        ok(fs::create_dir(here.join("a")));
        ok(symlink("nowhere", here.join("c")));
        ok(fs::write(here.join("name\nof two lines"), ""));
        let (all, went) = answers(here, get("."));
        let told: Vec<_> = all.iter().map(|(found, _)| found).collect();
        let [Found::Folder, Found::Entry(a), Found::Entry(b), Found::Entry(c), Found::Done { more: true }] = told[..]
        else {
            panic!("{told:?}")
        };
        assert_eq!(
            [a, b, c].map(|one| (one.name.as_str(), one.kind)),
            [("a", Is::Folder), ("b", Is::File), ("c", Is::Link)]
        );
        assert!(went && b.bytes == 100_000 && b.modified_s > 1_700_000_000);
    }

    #[test]
    fn what_is_deleted_is_gone_with_all_that_is_in_it() {
        let dir = ok(tempfile::tempdir());
        let here = dir.path();
        ok(fs::create_dir_all(here.join("a/b/c")));
        ok(fs::write(here.join("a/b/file"), ""));
        ok(fs::write(here.join("stays"), ""));
        ok(symlink("../stays", here.join("a/link")));
        ok(symlink("stays", here.join("link")));
        for path in ["a", "link", "nothing", "stays/below"] {
            assert_eq!(answer(here, delete(path)), DONE, "{path}");
        }
        assert_eq!(names(here), ["stays"]);
    }

    #[test]
    fn so_much_is_collected() {
        let dir = ok(tempfile::tempdir());
        let here = dir.path();
        for (name, bytes) in [("a", 5), ("b", 11), ("c", 5), ("d", 1), ("e", 0), ("f", 0)] {
            ok(fs::write(here.join(name), vec![1; bytes]));
        }
        let collect = |patterns: &[&str], files| {
            let patterns = patterns.iter().map(|pattern| (*pattern).to_owned()).collect();
            answers(here, vec![Wants(Want::Collect(Collect { patterns, files, each: 10, together: 9 }))]).0
        };
        let of = |path: &str, bytes: u64, left_out| {
            let sent = if left_out { 0 } else { bytes as usize };
            (Found::File { path: path.to_owned(), bytes, left_out }, vec![1; sent])
        };
        let [a, b, c, d, e] =
            [of("a", 5, false), of("b", 11, true), of("c", 5, true), of("d", 1, false), of("e", 0, false)];
        assert_eq!(collect(&["*"], 5), [a, b, c, d, e, (Found::Done { more: true }, vec![])]);
        assert_eq!(collect(&["d", "nothing"], 5), [of("d", 1, false), (DONE, vec![])]);
        assert_eq!(collect(&["nothing"], 5), [(DONE, vec![])]);
        if !nix::unistd::geteuid().is_root() {
            ok(fs::set_permissions(here.join("a"), fs::Permissions::from_mode(0o0)));
            assert_eq!(collect(&["a", "d"], 5), [of("d", 1, false), (Found::Done { more: true }, vec![])]);
        }
    }
}
