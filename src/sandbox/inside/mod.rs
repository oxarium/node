//! The first process of a sandbox: this program once more, in a container that has nothing else of ours. It runs the
//! commands, keeps what they write until somebody asks for it, and goes on while no agent is there. The sandbox ends with it.
//!
//! It is root in there, and does nothing but what comes out of its pipe ([`super::talk`]). The commands are whoever the image
//! says.

mod children;
mod commands;
mod files;
mod process;
mod session;
mod start;
mod stdio;
mod walk;

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::chown;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use nix::sys::prctl::{set_child_subreaper, set_dumpable};
use rustix::fs::{Mode, OFlags, open};
use rustix::stdio::{dup2_stdin, dup2_stdout};
use tokio::net::unix::pipe;
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};

use self::commands::Commands;
use self::start::User;
use super::talk::Greeting;
use super::talk::piece::{Kind, Reader};
use super::talk::wire::{Broken, Call, Gone, Side, Wire};
use super::talk::words::{Answer, Ask, Begin, VERSION};

/// The agent that has made a sandbox says at once what it is for. One that nobody comes to ends by itself.
const NOBODY_COMES: Duration = Duration::from_secs(600);
/// A word is not longer. The variables and the input of a command are the longest that anybody asks with.
const MOST_ASKED: usize = 1024 * 1024;
const PASSWD: u64 = 1024 * 1024;

/// `args`: what follows the word that this program was called with.
pub fn main(args: &[String]) -> ExitCode {
    match args.split_first() {
        Some((word, args)) if word == start::WORD => return start::main(args),
        Some((word, args)) if word == files::WORD => return files::main(args),
        _ => {}
    }
    match live() {
        // Its time is over.
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            // For the agent's log.
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

fn live() -> io::Result<()> {
    let from = io::stdin().as_fd().try_clone_to_owned()?;
    let to = io::stdout().as_fd().try_clone_to_owned()?;
    let nothing = File::options().read(true).write(true).open("/dev/null")?;
    dup2_stdin(&nothing)?;
    dup2_stdout(&nothing)?;
    // Whoever has lost its parent comes to this process.
    set_child_subreaper(true)?;
    // Its memory and its pipes are not for others with the same user.
    set_dumpable(false)?;
    let _ = fs::remove_file(super::KEEPS_TMP);
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let (wire, tells) = Wire::new(Side::Inside, pipe::Sender::from_owned_fd(to)?);
        let from = Reader::new(pipe::Receiver::from_owned_fd(from)?);
        let until = watch::Sender::new(Instant::now() + NOBODY_COMES);
        let sandbox = Arc::new(Sandbox { until, commands: Commands::default() });
        let why = tokio::select! {
            () = sandbox.time_is_over() => return Ok(()),
            why = hear(&wire, from, &sandbox) => why,
            Broken(why) = tells => why,
            e = sandbox.commands.children.bury() => return Err(e),
        };
        Err(io::Error::other(why))
    })
}

/// Takes what the agents say until there can be no other one, and says why.
async fn hear(wire: &Arc<Wire>, mut from: Reader<pipe::Receiver>, sandbox: &Arc<Sandbox>) -> &'static str {
    loop {
        let piece = match from.next().await {
            Ok(Some(piece)) => piece,
            Ok(None) => return "no agent can come any more",
            Err(_) => return "what comes is no piece",
        };
        if piece.kind == Kind::Hello {
            let Some(greeting) = Greeting::read(&piece.content) else { return "what comes is no greeting" };
            // It waits for somebody who reads. This agent does, or the next one.
            if wire.anew(&greeting.answer(VERSION).bytes()).await.is_err() {
                return "no agent can hear anything any more";
            }
            continue;
        }
        match wire.take(piece) {
            Ok(None) => {}
            Ok(Some(call)) => {
                let sandbox = sandbox.clone();
                tokio::spawn(async move { sandbox.answer(call).await });
            }
            Err(Broken(why)) => return why,
        }
    }
}

struct Sandbox {
    /// It ends then.
    until: watch::Sender<Instant>,
    commands: Commands,
}

impl Sandbox {
    async fn time_is_over(&self) {
        let mut until = self.until.subscribe();
        loop {
            let now = *until.borrow_and_update();
            tokio::select! {
                () = sleep_until(now) => return,
                _ = until.changed() => {}
            }
        }
    }

    /// Does what an agent asks for. What cannot be read is left without an answer.
    async fn answer(&self, mut call: Call) -> Result<(), Gone> {
        let word = call.from.word(MOST_ASKED).await.ok_or(Gone)?;
        let ask: Ask = serde_json::from_slice(&word).map_err(|_| Gone)?;
        // It may be somebody's secret.
        drop(word);
        match ask {
            Ask::Begin(begin) => {
                self.until.send_replace(after(begin.left_ms));
                let folder = self.commands.begin(begin);
                call.to.say(&Answer::Begun { folder }).await
            }
            Ask::Life { left_ms } => {
                self.until.send_replace(after(left_ms));
                Ok(())
            }
            Ask::Run(run) => self.commands.run(run, call).await,
            Ask::Look { id } => self.commands.look(&id, call).await,
            Ask::Wait { id, end } => self.commands.wait(&id, end, call).await,
            Ask::News => self.commands.news(call).await,
            Ask::Told { id } => {
                self.commands.told(&id);
                Ok(())
            }
            Ask::Files { folder } => self.commands.files(folder.as_deref(), call).await,
        }
    }
}

/// So long from now: the clock that is used here goes on without anybody who could set it.
fn after(ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(ms.min(u32::MAX.into()))
}

/// What all commands of a sandbox have in common.
struct Begun {
    of: Begin,
    /// Where their user is at home, unless the variables say so.
    home: String,
    has_folder: bool,
}

impl Begun {
    fn new(of: Begin) -> Self {
        let home = passwd().and_then(|passwd| home(&passwd, of.uid)).unwrap_or_else(|| "/".to_owned());
        let has_folder = make_folder(Path::new(&of.folder), of.uid, of.gid).is_ok();
        Self { of, home, has_folder }
    }

    fn user(&self) -> User {
        User { uid: self.of.uid, gid: self.of.gid, groups: self.of.groups.clone() }
    }

    /// Where something begins: in the folder of all, unless it says another one, which may be below that.
    fn folder(&self, own: Option<&str>) -> String {
        match own {
            Some(folder) if folder.starts_with('/') => folder.to_owned(),
            Some(folder) => format!("{}/{folder}", self.of.folder),
            None => self.of.folder.clone(),
        }
    }
}

/// What the image says about its users. It may have anything in that place: nothing of it is waited for.
fn passwd() -> Option<String> {
    let file = open("/etc/passwd", OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let mut text = Vec::new();
    File::from(file).take(PASSWD).read_to_end(&mut text).ok()?;
    Some(String::from_utf8_lossy(&text).into_owned())
}

fn home(passwd: &str, uid: u32) -> Option<String> {
    let homes = passwd.lines().filter_map(|line| {
        let mut fields = line.split(':').skip(2);
        let is = fields.next()?.parse::<u32>().ok()?;
        fields.nth(2).filter(|_| is == uid)
    });
    homes.map(str::to_owned).find(|home| home.starts_with('/'))
}

/// Makes what is missing of a folder, and gives that to the user of the commands. Nothing of theirs runs yet that could lay a
/// link there.
fn make_folder(folder: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let missing: Vec<&Path> = folder.ancestors().take_while(|part| !part.is_dir()).collect();
    for part in missing.into_iter().rev() {
        fs::create_dir(part)?;
        chown(part, Some(uid), Some(gid))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn where_a_user_is_at_home() {
        let passwd =
            "root:x:0:0:root:/root:/bin/sh\n# no line\nnode:x:1000:1000::/home/node:/bin/sh\nbad:x:7:7::home\n";
        for (uid, is) in [(0, Some("/root")), (1000, Some("/home/node")), (7, None), (1, None)] {
            assert_eq!(home(passwd, uid).as_deref(), is, "{uid}");
        }
        assert_eq!(home("", 0), None);
    }

    #[test]
    fn a_folder_is_made_and_one_that_is_there_stays_as_it_is() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let of = |path: &Path| fs::metadata(path).map(|is| (is.uid(), is.gid(), is.mode())).ok();
        let (uid, gid, _) = of(dir.path()).unwrap_or_else(|| panic!("it is not there"));
        let folder = dir.path().join("a/b");
        assert!(make_folder(&folder, uid, gid).is_ok());
        assert_eq!(of(&folder).map(|(uid, gid, _)| (uid, gid)), Some((uid, gid)));
        let before = of(dir.path());
        assert!(make_folder(&folder, uid, gid).is_ok());
        assert_eq!(of(dir.path()), before);
        // A file has its place.
        assert!(fs::write(dir.path().join("file"), "").is_ok());
        assert!(make_folder(&dir.path().join("file/below"), uid, gid).is_err());
    }
}
