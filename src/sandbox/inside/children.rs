//! Whoever ends in a sandbox, and has nobody who waits for it, comes to the first process and takes up a number until that
//! one has asked how it ended.

use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustix::process::{WaitOptions, WaitStatus, wait};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

/// The commands among them, by the number of their first process.
#[derive(Default)]
pub struct Children(Mutex<HashMap<i32, oneshot::Sender<u8>>>);

impl Children {
    fn expected(&self) -> MutexGuard<'_, HashMap<i32, oneshot::Sender<u8>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The exit code of a process that was started just now: before anything else is waited for, or it is not told.
    pub fn expect(&self, pid: i32) -> oneshot::Receiver<u8> {
        let (ends, ended) = oneshot::channel();
        self.expected().insert(pid, ends);
        ended
    }

    /// Asks how each one has ended, for as long as it is polled. It returns when it cannot do that any more.
    pub async fn bury(&self) -> io::Error {
        let mut somebody = match signal(SignalKind::child()) {
            Ok(somebody) => somebody,
            Err(e) => return e,
        };
        loop {
            // One signal may stand for several. An error: there are none.
            while let Ok(Some((pid, status))) = wait(WaitOptions::NOHANG) {
                if let Some(ends) = self.expected().remove(&pid.as_raw_nonzero().get()) {
                    let _ = ends.send(code(status));
                }
            }
            if somebody.recv().await.is_none() {
                return io::Error::other("nobody says any more who has ended");
            }
        }
    }
}

/// As a shell says it: 128 + n when signal n has ended it.
fn code(status: WaitStatus) -> u8 {
    let code = status.exit_status().or_else(|| Some(128 + status.terminating_signal()?));
    code.and_then(|code| u8::try_from(code).ok()).unwrap_or(u8::MAX)
}
