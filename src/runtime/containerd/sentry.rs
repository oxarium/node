//! What the agent asks a gVisor sandbox itself, on the control socket that runsc's own commands use: how its
//! container has ended.
//!
//! The shim asks for that with a program (`runsc wait`) that it runs after the start. What ends within some
//! 50 ms is gone by then, and the shim says [`NOT_KNOWN`]. A sandbox that ends takes no new connection, but
//! it stays until those that it has are closed: so the agent connects before the start, and asks after it.
//!
//! The protocol is gVisor's own (`pkg/urpc`): JSON over a unix socket, an answer for each call. It may
//! change with a version, and `tests/gvisor.rs` asks the one that is shipped. Without an answer, what the
//! shim says has to do.
//!
//! After the start it may be the app that answers, if it has broken out into its sandbox. So an answer is
//! short, comes in time and looks exactly like [`Answer`], or it is none; a plain read takes no file
//! descriptor that comes along; and it says how this one start has ended, nothing else.

use std::collections::HashMap;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// Where the shim has runsc keep its sandboxes: a directory for each namespace of containerd.
const SANDBOXES: &str = "/run/containerd/runsc";
/// The shim's exit code for one that it does not know.
pub(super) const NOT_KNOWN: u32 = 128;
/// For the connection and its first answer, usually less than a millisecond. The start that comes next has
/// to get through the same socket.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
/// By then the shim has asked too, and what it says is right.
const SHIM_ASKS_WITHIN: Duration = Duration::from_secs(60);
/// An answer has some 100 bytes.
const MAX_ANSWER: usize = 4 << 10;

/// `result` is a wait status, which has 16 bits.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    success: bool,
    err: String,
    // By its function: it has to be there, also when it is null.
    #[serde(deserialize_with = "Option::deserialize")]
    result: Option<u16>,
}

pub(super) fn sandboxes(namespace: &str) -> PathBuf {
    Path::new(SANDBOXES).join(namespace)
}

pub(super) fn socket(namespace: &str, container_id: &str) -> PathBuf {
    sandboxes(namespace).join(format!("runsc-{container_id}.sock"))
}

/// A connection to the sandbox of one container.
pub(super) struct Sentry {
    stream: UnixStream,
    container: String,
}

impl Sentry {
    async fn connect(socket: &Path, container_id: &str) -> io::Result<Self> {
        let mut sentry = Self { stream: UnixStream::connect(socket).await?, container: container_id.to_owned() };
        // The answer is that it has not started. With that the sandbox knows this connection.
        match sentry.wait().await? {
            None => Ok(sentry),
            Some(_) => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// The exit code of the container, once it has ended. `None`: it has not started.
    async fn wait(&mut self) -> io::Result<Option<u32>> {
        let call = json!({ "method": "containerManager.Wait", "arg": self.container });
        self.stream.write_all(call.to_string().as_bytes()).await?;
        let mut answer = Vec::new();
        while self.stream.read_buf(&mut answer).await? > 0 && answer.len() <= MAX_ANSWER && answer[0] == b'{' {
            match serde_json::from_slice::<Answer>(&answer) {
                // The rest of it is on its way.
                Err(e) if e.is_eof() => {}
                Ok(Answer { success: false, err, result: None }) if !err.is_empty() => return Ok(None),
                Ok(Answer { success: true, err, result: Some(status) }) if err.is_empty() => {
                    return exit_code(ExitStatus::from_raw(status.into()))
                        .map(Some)
                        .ok_or(io::ErrorKind::InvalidData.into());
                }
                _ => break,
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// As runsc tells a wait status: 128 and the signal, if one has ended the process.
pub(super) fn exit_code(status: ExitStatus) -> Option<u32> {
    let code = status.code().or_else(|| status.signal().map(|signal| 128 + signal))?;
    u32::try_from(code).ok()
}

/// What the sandboxes of the agent's containers have said.
#[derive(Default)]
pub(super) struct ExitCodes(Mutex<HashMap<String, Known>>);

#[derive(Default)]
struct Known {
    /// Of the newest start: who asked at an earlier one has a cell of its own.
    code: Arc<OnceLock<u32>>,
    /// The log says that there was no answer.
    logged: bool,
}

impl ExitCodes {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Known>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Before the start of a container that is created.
    pub(super) async fn connect(&self, socket: &Path, container_id: &str) -> Option<Sentry> {
        self.forget(container_id);
        let connected = timeout(CONNECT_TIMEOUT, Sentry::connect(socket, container_id)).await;
        match connected.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
            Ok(sentry) => Some(sentry),
            Err(e) => {
                let known = std::mem::replace(&mut self.all().entry(container_id.to_owned()).or_default().logged, true);
                if !known {
                    tracing::warn!(
                        container = container_id,
                        error = %e,
                        "the sandbox does not answer: if it ends at once, nobody knows its exit code"
                    );
                }
                None
            }
        }
    }

    /// After the start: notes how the container ends, if it does so soon.
    pub(super) fn learn(&self, mut sentry: Sentry) {
        let code = Arc::new(OnceLock::new());
        self.all().entry(sentry.container.clone()).or_default().code = Arc::clone(&code);
        tokio::spawn(async move {
            if let Ok(Ok(Some(said))) = timeout(SHIM_ASKS_WITHIN, sentry.wait()).await {
                let _ = code.set(said);
            }
            // Only now: the sandbox stays until then, and before it is gone the shim says nothing.
            drop(sentry);
        });
    }

    pub(super) fn of(&self, container_id: &str) -> Option<u32> {
        self.all().get(container_id)?.code.get().copied()
    }

    /// When the container starts again, and when the agent ends it: what its sandbox says no longer counts.
    pub(super) fn forget(&self, container_id: &str) {
        if let Some(known) = self.all().get_mut(container_id) {
            known.code = Arc::default();
        }
    }

    pub(super) fn remove(&self, container_id: &str) {
        self.all().remove(container_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;
    use tokio::task::JoinHandle;

    const NOT_STARTED: &str = r#"{"success":false,"err":"container \"c\" not started","result":null}"#;

    /// A sandbox that gives these answers, a few bytes at a time. In the end it waits until the connection is closed.
    fn sandbox(dir: &Path, answers: &[&str]) -> (PathBuf, JoinHandle<()>) {
        let socket = dir.join("runsc-c.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap_or_else(|e| panic!("{e}"));
        let answers: Vec<String> = answers.iter().map(|&a| a.to_owned()).collect();
        let served = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap_or_else(|e| panic!("{e}"));
            for answer in answers {
                let mut asked = [0; 512];
                let n = stream.read(&mut asked).await.unwrap_or(0);
                let asked: serde_json::Value = serde_json::from_slice(&asked[..n]).unwrap_or_default();
                assert_eq!(asked, json!({ "method": "containerManager.Wait", "arg": "c" }));
                for part in answer.as_bytes().chunks(50) {
                    // One who has read enough goes away.
                    let _ = stream.write_all(part).await;
                    tokio::task::yield_now().await;
                }
            }
            while stream.read(&mut [0; 512]).await.is_ok_and(|n| n > 0) {}
        });
        (socket, served)
    }

    async fn started(codes: &ExitCodes, socket: &Path) {
        codes.learn(codes.connect(socket, "c").await.unwrap_or_else(|| panic!("no connection")));
    }

    async fn over(served: JoinHandle<()>) {
        served.await.unwrap_or_else(|e| panic!("{e}"));
    }

    #[tokio::test]
    async fn a_sandbox_says_how_its_container_has_ended() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let codes = ExitCodes::default();
        for (status, code) in [(0, 0), (3 << 8, 3), (128 << 8, 128), (255 << 8, 255), (9, 137), (128 | 11, 139)] {
            let ended = format!(r#"{{"success":true,"err":"","result":{status}}}"#);
            let (socket, served) = sandbox(tmp.path(), &[NOT_STARTED, &ended]);
            started(&codes, &socket).await;
            // The code is there as soon as the connection is closed.
            over(served).await;
            assert_eq!(codes.of("c"), Some(code));
            assert_eq!(codes.of("other"), None);
        }
        codes.remove("c");
        assert_eq!(codes.of("c"), None);
    }

    #[tokio::test]
    async fn a_code_counts_for_its_own_start_only() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let codes = ExitCodes::default();
        let ended = r#"{"success":true,"err":"","result":0}"#;
        // The agent ends it before the sandbox has answered.
        let (socket, served) = sandbox(tmp.path(), &[NOT_STARTED, ended]);
        started(&codes, &socket).await;
        codes.forget("c");
        over(served).await;
        assert_eq!(codes.of("c"), None);
        // It starts again, and this time nobody answers.
        let (socket, served) = sandbox(tmp.path(), &[NOT_STARTED, ended]);
        started(&codes, &socket).await;
        over(served).await;
        assert_eq!(codes.of("c"), Some(0));
        assert!(codes.connect(Path::new("/nowhere/runsc-c.sock"), "c").await.is_none());
        assert_eq!(codes.of("c"), None);
    }

    #[tokio::test]
    async fn an_answer_that_is_not_as_expected_is_none() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let codes = ExitCodes::default();
        let large = format!(r#"{{"success":true,"err":"","result":0{}}}"#, " ".repeat(MAX_ANSWER));
        for strange in [
            &large,
            r#"{"success":true,"err":"","result":0}{"success":true,"err":"","result":0}"#,
            r#"{"success":true,"err":"","result":0,"more":0}"#,
            r#"{"success":true,"err":"","result":"0"}"#,
            r#"{"success":true,"err":"","result":65536}"#,
            r#"{"success":true,"err":"","result":-1}"#,
            r#"{"success":true,"err":"","result":127}"#,
            r#"{"success":true,"err":"","result":null}"#,
            r#"{"success":true,"err":""}"#,
            r#"{"success":true,"err":"but","result":0}"#,
            r#"{"success":false,"err":"","result":0}"#,
            r#"[true,"",0]"#,
            "0",
        ] {
            let (socket, served) = sandbox(tmp.path(), &[NOT_STARTED, strange]);
            started(&codes, &socket).await;
            over(served).await;
            assert_eq!(codes.of("c"), None, "{strange}");
        }
        // Before the start it can only be that it has not started.
        for strange in ["{}", "", r#"{"success":true,"err":"","result":0}"#] {
            let (socket, served) = sandbox(tmp.path(), &[strange]);
            let asked = tokio::spawn(async move { ExitCodes::default().connect(&socket, "c").await.is_none() });
            assert!(asked.await.is_ok_and(|none| none), "{strange}");
            over(served).await;
        }
    }

    #[tokio::test]
    async fn nobody_waits_long_for_an_answer_that_does_not_come() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let codes = ExitCodes::default();
        let (socket, served) = sandbox(tmp.path(), &[NOT_STARTED]);
        started(&codes, &socket).await;
        // From here on the clock goes ahead whenever everybody waits.
        tokio::time::pause();
        over(served).await;
        assert_eq!(codes.of("c"), None);
        let (socket, served) = sandbox(tmp.path(), &[]);
        let began = tokio::time::Instant::now();
        assert!(codes.connect(&socket, "c").await.is_none(), "the start goes on without it");
        assert!(began.elapsed() < 2 * CONNECT_TIMEOUT);
        over(served).await;
        assert!(codes.all()["c"].logged, "once for each container");
    }
}
