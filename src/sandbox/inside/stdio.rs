//! What a command reads from and writes to: pipes, or a terminal. Its user owns the ends that it gets, so that a program can
//! open them once more by their names (`/dev/stdout`).

use std::io;
use std::os::fd::AsFd;
use std::process::Stdio;

use rustix::fs::{Gid, Uid, fchown};
use rustix::io::ioctl_fionbio;
use rustix::pty::{OpenptFlags, ioctl_tiocgptpeer, openpt, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};
use tokio::net::unix::pipe;

use crate::exec::output::Pipes;
use crate::sandbox::talk::words::Size;

/// The ends that this program keeps.
pub struct Ours {
    /// `None`: there is nothing to read.
    pub input: Option<pipe::Sender>,
    pub output: Pipes,
}

/// Those of the command: its input, its output and its second output.
pub type Theirs = [Stdio; 3];

pub fn pipes(reads: bool, uid: u32, gid: u32) -> io::Result<(Ours, Theirs)> {
    let (mut input, mut stdin) = (None, Stdio::null());
    if reads {
        let (theirs, ours) = io::pipe()?;
        give(&theirs, uid, gid)?;
        input = Some(pipe::Sender::from_owned_fd(ours.into())?);
        stdin = theirs.into();
    }
    let written = || {
        let (ours, theirs) = io::pipe()?;
        give(&theirs, uid, gid)?;
        io::Result::Ok((pipe::Receiver::from_owned_fd(ours.into())?, Stdio::from(theirs)))
    };
    let ((stdout, to_stdout), (stderr, to_stderr)) = (written()?, written()?);
    Ok((Ours { input, output: Pipes::of([Some(stdout), Some(stderr)]) }, [stdin, to_stdout, to_stderr]))
}

pub fn terminal(size: Size, uid: u32, gid: u32) -> io::Result<(Ours, Theirs)> {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let ours = openpt(flags)?;
    unlockpt(&ours)?;
    let theirs = ioctl_tiocgptpeer(&ours, flags)?;
    give(&theirs, uid, gid)?;
    resize(&ours, size)?;
    ioctl_fionbio(&ours, true)?;
    // Neither of them is a pipe, and both are read and written like one.
    let input = pipe::Sender::from_owned_fd_unchecked(ours.try_clone()?)?;
    let output = pipe::Receiver::from_owned_fd_unchecked(ours)?;
    let (stdin, stdout) = (theirs.try_clone()?, theirs.try_clone()?);
    let ours = Ours { input: Some(input), output: Pipes::of([Some(output), None]) };
    Ok((ours, [stdin.into(), stdout.into(), theirs.into()]))
}

/// Whoever is in front of the terminal hears of it (SIGWINCH).
pub fn resize(terminal: impl AsFd, size: Size) -> io::Result<()> {
    Ok(tcsetwinsize(terminal, Winsize { ws_row: size.rows, ws_col: size.cols, ws_xpixel: 0, ws_ypixel: 0 })?)
}

fn give(end: impl AsFd, uid: u32, gid: u32) -> io::Result<()> {
    Ok(fchown(end, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?)
}
