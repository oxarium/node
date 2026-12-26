//! The databases of a backup or of a restore, where the agent has to do with them (app-backups.md "A
//! database in a list"). The program that does the work ([`crate::disks::program`]) has no way to a
//! server. So `pg_dump` and `pg_restore` run beside Postgres in its container, and the program reads what
//! the one writes, or writes what the other reads, through a named pipe for each database.
//!
//! They go on while the agent restarts, as the program does. The next agent finds each of them by the
//! container that is written down in the folder of the operation.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::{BoxFuture, try_join_all};
use nix::sys::stat::Mode;
use serde_json::Value;
use tokio::time::{Instant, sleep, timeout};

use super::disks::{private_file, read};
use crate::disks::order::{Database, Failed, Reply};
use crate::postgres::dump::{self, Session};
use crate::postgres::spec::valid_app_name;
use crate::postgres::{Phase, files};
use crate::runtime::{ExecProcess, ProcessId, Processes, TaskStatus};
use crate::storage::{AnyStorage, StorageDriver};
use crate::wake::{Registry, Target};

const SIGTERM: u32 = 15;
const SIGKILL: u32 = 9;
/// How long a server may take until it runs.
const WAKES: Duration = Duration::from_secs(60);
const LOOK: Duration = Duration::from_millis(200);
/// How long a program may take to start.
const STARTS: Duration = Duration::from_secs(30);
/// How long the one who asks waits, before it hears that nobody knows yet.
const ANSWERS: Duration = Duration::from_secs(30);
/// What a program has after each signal to end, and how long the runtime may be away meanwhile.
const ENDS_WITHIN: Duration = Duration::from_secs(5);
const AWAY: Duration = Duration::from_secs(10);
/// How much is read of what a program says, how many lines of that are logged, and how long they are.
const WORDS: u64 = 64 << 10;
const LINES: usize = 20;
const LINE: usize = 300;

/// The pipe of a database, in the folder that the program has as well.
pub fn pipe(n: usize) -> String {
    format!("database-{n}")
}

/// Makes the pipes of so many databases.
pub fn make_pipes(agent: &Path, count: usize) -> std::io::Result<()> {
    for n in 0..count {
        nix::unistd::mkfifo(&agent.join(pipe(n)), Mode::S_IRUSR | Mode::S_IWUSR)?;
    }
    Ok(())
}

/// The sessions that keep the databases of a backup in mind, by their places in the order.
#[derive(Default)]
pub struct Kept(BTreeMap<usize, Session>);

/// The end of a restore, for as long as it goes on. The one who asks for it does so again and again.
pub type Finishes = Option<BoxFuture<'static, Result<(), String>>>;

/// Those of one operation.
pub struct Dumps<'a, R> {
    pub runtime: &'a R,
    pub registry: &'a Registry,
    pub storage: &'a AnyStorage,
    pub operation: &'a str,
    /// The folder of the operation.
    pub folder: &'a Path,
    pub databases: &'a [Database],
}

/// A Postgres that runs.
struct Server {
    container_id: String,
    socket: PathBuf,
}

fn failed(name: &str) -> impl Fn(String) -> Failed + Copy {
    move |why| Failed { name: name.to_owned(), why }
}

impl<R: Processes> Dumps<'_, R> {
    fn find(&self, name: &str) -> Result<(usize, &Database), Failed> {
        let found = self.databases.iter().enumerate().find(|(_, of)| of.name == name);
        found.ok_or_else(|| failed(name)("the order does not have it".to_owned()))
    }

    /// The server of a database. One that sleeps is woken.
    async fn server(&self, of: &Database) -> Result<Server, String> {
        let since = Instant::now();
        loop {
            if let Some(Target::Postgres(handle)) = self.registry.get(&of.instance_id) {
                let view = handle.view.borrow().clone();
                if let (Phase::Running, Some(container_id)) = (view.phase, view.container_id) {
                    let volume = self.storage.path(&view.volume_id);
                    return Ok(Server { container_id, socket: files::Layout::new(&volume).socket() });
                }
                if !view.phase.wakeable() {
                    return Err("its server does not run".to_owned());
                }
                self.registry.prewarm();
                handle.wake.notify_one();
            }
            // Right after its start the agent does not know its instances yet.
            if since.elapsed() > WAKES {
                return Err("its server did not start in time".to_owned());
            }
            sleep(LOOK).await;
        }
    }

    /// Their servers do not go to sleep now.
    pub fn touch(&self) {
        for of in self.databases {
            if let Some(Target::Postgres(handle)) = self.registry.get(&of.instance_id) {
                handle.wake.notify_one();
            }
        }
    }

    /// Opens a session in each of them. This may take a while.
    pub async fn open(&self) -> Result<Kept, Failed> {
        let mut kept = Kept::default();
        for (n, of) in self.databases.iter().enumerate() {
            let failed = failed(&of.name);
            let server = self.server(of).await.map_err(failed)?;
            kept.0.insert(n, Session::open(&server.socket, &of.database).await.map_err(failed)?);
        }
        Ok(kept)
    }

    /// Keeps all of them in mind as they are now.
    pub async fn keep(&self, kept: &mut Kept) -> Result<(), Failed> {
        let mut all = Vec::with_capacity(kept.0.len());
        for (n, session) in &mut kept.0 {
            let failed = failed(self.databases.get(*n).map_or("", |of| &of.name));
            all.push(async move { session.keep().await.map_err(failed) });
        }
        try_join_all(all).await.map(|_| ())
    }

    /// Lets a database come through its pipe.
    pub async fn dump(&self, kept: &mut Kept, name: &str) -> Result<Reply, Failed> {
        let ((n, of), failed) = (self.find(name)?, failed(name));
        let session = kept.0.get_mut(&n);
        let session = session.ok_or_else(|| failed("the agent has started again meanwhile".to_owned()))?;
        let about = session.about().await.map_err(failed)?;
        let args = dump::pg_dump(&of.database, session.snapshot(), &about.extensions);
        self.start(n, of, args, false).await.map_err(failed)?;
        let about = serde_json::to_value(&about).map_err(|e| failed(e.to_string()))?;
        Ok(Reply { about: Some(about), ..Reply::default() })
    }

    /// Whether all of it has come.
    pub async fn dumped(&self, kept: &mut Kept, name: &str) -> Result<Reply, Failed> {
        let ((n, _), failed) = (self.find(name)?, failed(name));
        let done = self.has_ended(n, "pg_dump").await.map_err(failed)?;
        if done && let Some(session) = kept.0.remove(&n) {
            session.close().await;
        }
        Ok(Reply { not_yet: !done, ..Reply::default() })
    }

    /// Fills a new database with what goes into its pipe.
    pub async fn fill(&self, name: &str, was: &str, about: Value) -> Result<Reply, Failed> {
        let ((n, of), failed) = (self.find(name)?, failed(name));
        if !valid_app_name(was) {
            return Err(failed("it was not an app's database".to_owned()));
        }
        let about = serde_json::from_value(about);
        let about = about.map_err(|e| failed(format!("what the backup says about it cannot be read: {e}")))?;
        let server = self.server(of).await.map_err(failed)?;
        dump::prepare(&server.socket, &of.database, was, &about).await.map_err(failed)?;
        self.start(n, of, dump::pg_restore(&of.database), true).await.map_err(failed)?;
        Ok(Reply::default())
    }

    /// Nothing more goes into its pipe. Whether all of it has arrived, and the database is as it was.
    pub async fn filled(&self, finishes: &mut Finishes, name: &str) -> Result<Reply, Failed> {
        let ((n, of), failed) = (self.find(name)?, failed(name));
        let not_yet = Reply { not_yet: true, ..Reply::default() };
        let finish = match finishes {
            Some(finish) => finish,
            None => {
                if let Some(process) = self.process(n) {
                    // The container's shim has the pipe open as well. Once is enough, and twice does no harm.
                    let _ = self.runtime.close_stdin(&process).await;
                }
                if !self.has_ended(n, "pg_restore").await.map_err(failed)? {
                    return Ok(not_yet);
                }
                let (server, database) = (self.server(of).await.map_err(failed)?, of.database.clone());
                finishes.insert(Box::pin(async move { dump::finish(&server.socket, &database).await }))
            }
        };
        let Ok(done) = timeout(ANSWERS, finish).await else { return Ok(not_yet) };
        *finishes = None;
        done.map(|()| Reply::default()).map_err(failed)
    }

    /// The program of a database, when one was started.
    fn process(&self, n: usize) -> Option<ProcessId> {
        let container_id = String::from_utf8(read(&self.note(n), WORDS)).ok().filter(|id| !id.is_empty())?;
        Some(ProcessId { container_id, exec_id: format!("dump-{}-{n}", self.operation) })
    }

    /// Holds the name of the container in which it runs.
    fn note(&self, n: usize) -> PathBuf {
        self.folder.join(format!("container-{n}"))
    }

    /// Holds what it says.
    fn words(&self, n: usize) -> PathBuf {
        self.folder.join(format!("words-{n}"))
    }

    /// Starts the program of a database, which writes to its pipe or `reads` from it.
    async fn start(&self, n: usize, of: &Database, args: Vec<String>, reads: bool) -> Result<(), String> {
        let not_started = "its program did not start";
        let server = self.server(of).await?;
        let (words, pipe) = (self.words(n), self.folder.join("agent").join(pipe(n)));
        let noted =
            private_file(&words, b"").and_then(|()| private_file(&self.note(n), server.container_id.as_bytes()));
        noted.map_err(|e| format!("{not_started}: {e}"))?;
        let Some(process) = self.process(n) else { return Err(not_started.to_owned()) };
        let program = args.first().cloned().unwrap_or_default();
        let (stdin, stdout) = if reads { (Some(pipe), words.clone()) } else { (None, pipe) };
        let what = ExecProcess { args, env: dump::variables(), stdin, stdout, stderr: words, terminal: None };
        let started = match self.runtime.make_process(&process, &what).await {
            Ok(()) => self.runtime.start_process(&process, &program, Instant::now() + STARTS).await,
            made => made,
        };
        started.map_err(|e| {
            tracing::warn!(operation = self.operation, database = %of.name, reason = ?e.reason, "{not_started}: {}", e.text);
            not_started.to_owned()
        })
    }

    /// Whether the program of a database has come to a good end. `false`: it goes on.
    async fn has_ended(&self, n: usize, program: &str) -> Result<bool, String> {
        let lost = || "its server has started again meanwhile".to_owned();
        let process = self.process(n).ok_or_else(lost)?;
        let ends = async {
            loop {
                if let Ok(code) = self.runtime.wait_process(&process).await {
                    return Some(code);
                }
                // The runtime may be away for a moment.
                if matches!(self.runtime.process_state(&process).await, Ok(None | Some(TaskStatus::Created))) {
                    return None;
                }
                sleep(LOOK).await;
            }
        };
        match timeout(ANSWERS, ends).await {
            Err(_) => Ok(false),
            Ok(Some(0)) => Ok(true),
            Ok(Some(code)) => Err(self.why(n, program, code)),
            Ok(None) => Err(lost()),
        }
    }

    /// Why a program has failed, as the control plane hears it. The words of Postgres may quote what is in
    /// the database, so they stay in this server's own log.
    fn why(&self, n: usize, program: &str, code: u32) -> String {
        let words = read(&self.words(n), WORDS);
        let words = String::from_utf8_lossy(&words);
        for line in words.lines().filter(|line| line.starts_with(&format!("{program}: "))).take(LINES) {
            let line: String = line.chars().take(LINE).collect();
            tracing::warn!(operation = self.operation, "{line}");
        }
        let says = |parts: &[&str]| parts.iter().any(|part| words.contains(part));
        if code == 128 + SIGKILL {
            "the server was short of memory".to_owned()
        } else if says(&["No space left on device"]) {
            "the server's disk is full".to_owned()
        } else if says(&["due to statement timeout", "due to lock timeout"]) {
            "one of its tables was locked for more than a minute".to_owned()
        } else if says(&["terminating connection", "server closed the connection"]) {
            "its server ended the connection: it has started again, or the database has become too large".to_owned()
        } else {
            format!("{program} ended with {code}, and the log of the server's agent says why")
        }
    }

    /// Whether a program runs, or may do so as far as anybody knows.
    async fn runs(&self, process: &ProcessId) -> bool {
        let since = Instant::now();
        loop {
            match self.runtime.process_state(process).await {
                Ok(state) => return state == Some(TaskStatus::Running),
                Err(_) if since.elapsed() < AWAY => sleep(LOOK).await,
                Err(_) => return true,
            }
        }
    }

    /// Nothing of the programs is left after this. One that nobody reads from would wait for ever, and
    /// Postgres would keep for it whatever was deleted since.
    pub async fn end(&self) {
        for process in (0..self.databases.len()).filter_map(|n| self.process(n)) {
            for signal in [SIGTERM, SIGKILL] {
                if !self.runs(&process).await {
                    break;
                }
                let _ = self.runtime.signal_process(&process, signal).await;
                let _ = timeout(ENDS_WITHIN, self.runtime.wait_process(&process)).await;
            }
            if let Err(e) = self.runtime.forget_process(&process).await {
                tracing::warn!(operation = self.operation, error = %e, "cannot remove a program that has ended");
            }
        }
        for n in 0..self.databases.len() {
            let _ = fs::remove_file(self.note(n));
        }
    }
}
