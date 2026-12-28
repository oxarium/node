//! What a command is at first: a process of this program, with the variables, the input and the output of the command. It
//! gives up root, goes to its folder and becomes the command. What it opens in between is closed when it does.

use std::fs::{DirBuilder, File};
use std::io::{self, Write};
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use nix::errno::Errno;
use nix::unistd::{Gid, Uid, close, getgroups, setgroups, setresgid, setresuid, setsid};
use rustix::process::ioctl_tiocsctty;

use crate::sandbox::talk::words::How;

/// The first word of its arguments.
pub const WORD: &str = "start";

/// What it says to the first process: that it becomes the command now, and then why it did not.
const STARTS: u8 = b'1';
const NOT_FOUND: u8 = b'f';
const NO_SHELL: u8 = b's';
const NOT_STARTED: u8 = b'n';

/// How the command started, by all that it has said until its end of that pipe was closed.
pub fn said(all: &[u8]) -> Result<(), How> {
    match all.last() {
        Some(&STARTS) => Ok(()),
        Some(&NOT_FOUND) => Err(How::NotFound),
        Some(&NO_SHELL) => Err(How::NoShell),
        _ => Err(How::NotStarted),
    }
}

/// Whom a process of this program becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

impl User {
    /// As three arguments of that process.
    pub fn args(&self) -> [String; 3] {
        let groups: Vec<String> = self.groups.iter().map(u32::to_string).collect();
        [self.uid.to_string(), self.gid.to_string(), groups.join(",")]
    }

    pub fn read(uid: &str, gid: &str, groups: &str) -> Option<Self> {
        let groups = groups.split(',').filter(|group| !group.is_empty()).map(|group| group.parse().ok());
        Some(Self { uid: uid.parse().ok()?, gid: gid.parse().ok()?, groups: groups.collect::<Option<_>>()? })
    }

    pub fn give_up_root(&self) -> nix::Result<()> {
        let mut now: Vec<u32> = getgroups()?.into_iter().map(Gid::as_raw).collect();
        let mut then = self.groups.clone();
        now.sort_unstable();
        then.sort_unstable();
        // Only root may change them, and in the agent's tests this may be somebody else.
        if now != then {
            setgroups(&then.into_iter().map(Gid::from_raw).collect::<Vec<_>>())?;
        }
        let (uid, gid) = (Uid::from_raw(self.uid), Gid::from_raw(self.gid));
        setresgid(gid, gid, gid)?;
        setresuid(uid, uid, uid)
    }
}

/// Goes to a folder, and makes what is missing of it. That is for a process that is the user already: a program that ran
/// before may have laid a link there that leads elsewhere.
pub fn enter(folder: &str) -> io::Result<()> {
    DirBuilder::new().recursive(true).create(folder)?;
    std::env::set_current_dir(folder)
}

/// What a command runs as, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub user: User,
    /// Its input is a terminal, which is to be its own.
    pub terminal: bool,
    pub folder: String,
    /// Empty: a shell.
    pub words: Vec<String>,
}

impl Start {
    /// The arguments of this program. `says`: where it says how it went.
    pub fn args(self, says: RawFd) -> Vec<String> {
        let mut args = vec!["inside".to_owned(), WORD.to_owned(), says.to_string()];
        args.extend(self.user.args());
        args.extend([u8::from(self.terminal).to_string(), self.folder]);
        args.extend(self.words);
        args
    }

    /// From what follows [`WORD`].
    fn read(args: &[String]) -> Option<(RawFd, Self)> {
        let [says, uid, gid, groups, terminal, folder, words @ ..] = args else { return None };
        let start = Self {
            user: User::read(uid, gid, groups)?,
            terminal: terminal == "1",
            folder: folder.clone(),
            words: words.to_vec(),
        };
        Some((says.parse().ok()?, start))
    }

    /// Returns when it could not become the command.
    fn become_command(&self, says: &mut File) -> u8 {
        if self.prepare().and_then(|()| says.write_all(&[STARTS])).is_err() {
            return NOT_STARTED;
        }
        let shells = [["bash".to_owned()], ["sh".to_owned()]];
        let (programs, none) = match self.words.as_slice() {
            [] => (shells.each_ref().map(<[String; 1]>::as_slice).to_vec(), NO_SHELL),
            words => (vec![words], NOT_FOUND),
        };
        for words in programs {
            let Some((program, args)) = words.split_first() else { return NOT_STARTED };
            // It is looked for with the command's own `PATH`.
            if !is_no_program(&Command::new(program).args(args).exec()) {
                return NOT_STARTED;
            }
        }
        none
    }

    fn prepare(&self) -> io::Result<()> {
        setsid()?;
        if self.terminal {
            ioctl_tiocsctty(io::stdin())?;
        }
        self.user.give_up_root()?;
        enter(&self.folder)
    }
}

/// Whether there is nothing of that name that this user can start.
fn is_no_program(e: &io::Error) -> bool {
    let kinds = [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied, io::ErrorKind::NotADirectory];
    kinds.contains(&e.kind()) || e.raw_os_error() == Some(Errno::ENOEXEC as i32)
}

pub fn main(args: &[String]) -> ExitCode {
    if let Some((says, start)) = Start::read(args) {
        // The one that was handed over stays open in the command, and this one does not.
        let anew = File::options().write(true).open(format!("/proc/self/fd/{says}"));
        let closed = close(says);
        if let (Ok(mut says), Ok(())) = (anew, closed) {
            let why = start.become_command(&mut says);
            let _ = says.write_all(&[why]);
        }
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arguments_say_what_was_meant() {
        let start = Start {
            user: User { uid: 1000, gid: 50, groups: vec![27, 100] },
            terminal: true,
            folder: "/work/a b".to_owned(),
            words: vec!["sh".to_owned(), "-c".to_owned(), String::new()],
        };
        let alone = User { groups: Vec::new(), ..start.user.clone() };
        for start in [start.clone(), Start { user: alone, terminal: false, words: Vec::new(), ..start }] {
            let args = start.clone().args(7);
            assert_eq!(args[..2], ["inside", WORD]);
            assert_eq!(Start::read(&args[2..]), Some((7, start)));
        }
        let strings = |args: &[&str]| args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        for args in [&["7", "0", "0", "", "0"][..], &["7", "0", "0", "a", "0", "/"], &["", "0", "0", "", "0", "/"]] {
            assert_eq!(Start::read(&strings(args)), None);
        }
    }

    #[test]
    fn the_last_word_counts() {
        assert_eq!(said(&[STARTS]), Ok(()));
        assert_eq!(said(&[STARTS, NOT_FOUND]), Err(How::NotFound));
        assert_eq!(said(&[STARTS, NO_SHELL]), Err(How::NoShell));
        assert_eq!(said(&[NOT_STARTED]), Err(How::NotStarted));
        assert_eq!(said(&[]), Err(How::NotStarted), "it did not come so far");
    }
}
