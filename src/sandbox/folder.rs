//! What the server has of a sandbox beside its container: the files that say who it is and whom it asks for names, and the
//! three pipes of the program in it. They are there for as long as the sandbox is, whatever becomes of the agent.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use tokio::net::unix::pipe;

use super::HOSTNAME;
use crate::reconciler::support::write_etc_files;

const FOLDER: &str = "sandboxes";
/// Of what the program in it writes at its end.
const LAST_WORDS: usize = 512;

#[derive(Clone, Debug)]
pub struct Folder(PathBuf);

impl Folder {
    pub fn of(run_dir: &Path, id: &str) -> Self {
        Self(run_dir.join(FOLDER).join(id))
    }

    /// Everything anew. Without `dns` a question for a name fails at once.
    pub fn make(&self, address: Ipv4Addr, dns: &[Ipv4Addr]) -> io::Result<()> {
        self.remove()?;
        DirBuilder::new().recursive(true).mode(0o700).create(&self.0)?;
        write_etc_files(&self.etc(), HOSTNAME, address, dns, &[])?;
        for pipe in self.pipes() {
            nix::unistd::mkfifo(&pipe, Mode::S_IRUSR | Mode::S_IWUSR)?;
        }
        Ok(())
    }

    pub fn etc(&self) -> PathBuf {
        self.0.join("etc")
    }

    /// The program's input, its output and its errors.
    pub fn pipes(&self) -> [PathBuf; 3] {
        ["in", "out", "err"].map(|name| self.0.join(name))
    }

    /// Both ends of all three. The shim opens its ends one after the other, and each time it waits for the other side.
    pub fn hold(&self) -> io::Result<Vec<File>> {
        self.pipes().iter().map(|pipe| OpenOptions::new().read(true).write(true).open(pipe)).collect()
    }

    /// The agent's ends, to talk to the program. What is in them stays there when they are closed, and the other side does
    /// not hear of that.
    pub fn open(&self) -> io::Result<(pipe::Sender, pipe::Receiver)> {
        let [to, from, _] = self.pipes();
        let mut both = pipe::OpenOptions::new();
        both.read_write(true);
        Ok((both.open_sender(to)?, both.open_receiver(from)?))
    }

    /// Why the program has ended, if it has said so. Who is root in there can write that too.
    pub fn last_words(&self) -> Option<String> {
        let [_, _, errors] = self.pipes();
        let mut from = OpenOptions::new().read(true).custom_flags(OFlag::O_NONBLOCK.bits()).open(errors).ok()?;
        let mut words = [0; LAST_WORDS];
        let read = from.read(&mut words).ok()?;
        let text = String::from_utf8_lossy(&words[..read]);
        let text = text.trim();
        (!text.is_empty()).then(|| text.to_owned())
    }

    pub fn remove(&self) -> io::Result<()> {
        gone(&self.0)
    }
}

fn gone(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The folders of all of them.
pub fn remove_all(run_dir: &Path) -> io::Result<()> {
    gone(&run_dir.join(FOLDER))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    #[tokio::test]
    async fn what_was_said_waits_for_whoever_opens_the_pipes_next() {
        let run_dir = ok(tempfile::tempdir());
        let folder = Folder::of(run_dir.path(), "one");
        assert!(folder.open().is_err() && folder.last_words().is_none(), "there is none yet");
        for _ in 0..2 {
            ok(folder.make(Ipv4Addr::new(10, 96, 7, 9), &[Ipv4Addr::new(1, 1, 1, 1)]));
        }
        let etc = |name: &str| ok(fs::read_to_string(folder.etc().join(name)));
        assert_eq!(etc("hostname"), "sandbox\n");
        assert!(etc("hosts").ends_with("10.96.7.9\tsandbox\n") && etc("resolv.conf").contains("nameserver 1.1.1.1"));

        // The shim holds its ends for as long as the program runs.
        let mut shim = ok(folder.hold());
        let mut say = |to: usize, words: &str| {
            let file = shim.get_mut(to).unwrap_or_else(|| panic!("there are three"));
            ok(file.write_all(words.as_bytes()));
        };
        let (_, before) = ok(folder.open());
        say(1, "first");
        drop(before);
        say(1, " and more");
        let (_, from) = ok(folder.open());
        ok(from.readable().await);
        let mut read = [0; 64];
        let bytes = ok(from.try_read(&mut read));
        assert_eq!(&read[..bytes], b"first and more");

        assert_eq!(folder.last_words(), None);
        say(2, "no agent can come any more\n");
        assert_eq!(folder.last_words().as_deref(), Some("no agent can come any more"));

        ok(remove_all(run_dir.path()));
        ok(folder.remove());
        assert!(!folder.etc().exists());
    }
}
