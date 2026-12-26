//! Instance logs (`fleet-protocol.md` "Logs", `compute.md` "Logs").
//!
//! * The shims write each instance's stdout and stderr to files in the
//!   log directory. The instance never waits for the agent: what the agent
//!   does not read in time stays in the file, within the size cap.
//! * [`collect`] follows the files ([`reader`]), stamps every line, applies
//!   the limits (16 KiB per line, 1 MiB per minute per instance, of which a
//!   line takes 16 bytes at least), spools the lines per instance on disk and
//!   closes chunks ([`chunk`]) at 60 s or 4 MiB.
//! * The uploader asks the control plane for an upload URL per chunk
//!   (`POST /agent/v1/logs/chunks`), `PUT`s the chunk to storage
//!   ([`upload`]) and the reporter confirms it in the next report
//!   (`log_chunks`). At most 64 MiB of chunks wait on the node, and none
//!   when the control plane has no log storage.
//! * While the desired state lists an instance in `log_tails`, its new
//!   lines also go to `POST /agent/v1/logs/tail`, flushed every 500 ms, one
//!   request for at most 55 s. The tail is best effort: when the request
//!   cannot keep up, lines are left out of it (they are in the chunks).
//! * The agent's own events for an instance (started, slept, woke,
//!   OOM-killed) arrive through a [`LogSink`] as `system` lines.
//!
//! Nothing of the lines is written to the agent's own log.

pub mod chunk;
pub mod collect;
pub mod reader;
pub mod upload;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use time::OffsetDateTime;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use self::chunk::{Chunk, ChunkStore};
use self::collect::Collector;
use self::upload::{PutError, Uploader};
use crate::backoff::Backoff;
use crate::protocol::client::TAIL_REQUEST_S;
use crate::protocol::types::LogChunkRequest;
use crate::protocol::{ApiError, ControlPlane};
use crate::validate::DesiredState;

const TICK: Duration = Duration::from_secs(1);
/// Contract: tail lines are flushed at least every second.
const TAIL_TICK: Duration = Duration::from_millis(500);
/// Pause before a new tail request when the last one ended early.
const TAIL_RETRY: Duration = Duration::from_secs(5);
const EVENT_QUEUE: usize = 256;
const UPLOAD_IDLE: Duration = Duration::from_secs(30);

/// An event of the agent about an instance, logged as a `system` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEvent {
    pub instance_id: String,
    pub at: OffsetDateTime,
    pub line: String,
}

/// Where instance supervisors leave `system` lines. Never blocks: when the
/// queue is full the line is dropped.
#[derive(Clone, Default)]
pub struct LogSink(Option<mpsc::Sender<LogEvent>>);

impl LogSink {
    /// A sink and the receiving end for the collector.
    pub fn channel() -> (Self, mpsc::Receiver<LogEvent>) {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        (Self(Some(tx)), rx)
    }

    /// A sink that discards (tests, tools).
    pub fn disabled() -> Self {
        Self(None)
    }

    pub fn system(&self, instance_id: &str, line: impl Into<String>) {
        if let Some(tx) = &self.0 {
            let event =
                LogEvent { instance_id: instance_id.to_owned(), at: OffsetDateTime::now_utc(), line: line.into() };
            let _ = tx.try_send(event);
        }
    }
}

pub struct LogSettings {
    /// Where the shims write (`<container id>.stdout.log`, `.stderr.log`).
    pub log_dir: PathBuf,
    /// `<state>/logs`: the spool and the closed chunks.
    pub data_dir: PathBuf,
    /// Contract: 60 s.
    pub chunk_age: Duration,
    pub insecure_upload_hosts: Vec<String>,
}

/// How the log tasks reach the control plane (the client changes when the
/// node certificate is renewed) and hand its errors to the daemon.
pub trait Upstream: Send + Sync + 'static {
    fn client(&self) -> Arc<ControlPlane>;
    /// An error that concerns the whole agent (revoked, certificate).
    fn error(&self, call: &str, error: &ApiError);
}

/// Aborts a task when dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Opens the chunk store (shared with the reporter, which confirms
/// uploads).
pub fn open_store(settings: &LogSettings) -> std::io::Result<ChunkStore> {
    ChunkStore::open(&settings.data_dir.join("chunks"), chunk::MAX_PENDING_BYTES)
}

struct TailSession {
    tx: mpsc::Sender<Bytes>,
    started: Instant,
    task: JoinHandle<()>,
}

/// Instances with a live subscriber right now.
fn active_tails(desired: &watch::Receiver<Option<Arc<DesiredState>>>, now: OffsetDateTime) -> HashSet<String> {
    match desired.borrow().as_ref() {
        Some(d) => d.log_tails.iter().filter(|t| t.until > now).map(|t| t.instance_id.clone()).collect(),
        None => HashSet::new(),
    }
}

/// The collector task: ticks, feeds the live tail and wakes the uploader.
/// Runs until it is aborted; open spools are picked up by the next start.
pub async fn run<U: Upstream>(
    settings: LogSettings,
    store: ChunkStore,
    mut events: mpsc::Receiver<LogEvent>,
    desired: watch::Receiver<Option<Arc<DesiredState>>>,
    upstream: Arc<U>,
) {
    let spool_dir = settings.data_dir.join("spool");
    let collector = {
        let (log_dir, store, age) = (settings.log_dir.clone(), store.clone(), settings.chunk_age);
        tokio::task::spawn_blocking(move || Collector::open(&log_dir, &spool_dir, store, age)).await
    };
    let mut collector = match collector {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "cannot prepare the log spool; instance logs are not collected");
            return;
        }
        Err(_) => return,
    };
    let wake_uploader = Arc::new(Notify::new());
    let _uploader = AbortOnDrop(tokio::spawn(upload_loop(
        store.clone(),
        Uploader::new(settings.insecure_upload_hosts.clone()),
        upstream.clone(),
        wake_uploader.clone(),
    )));
    // A previous run may have left chunks.
    wake_uploader.notify_one();

    let mut session: Option<TailSession> = None;
    let mut tail_retry_at: Option<Instant> = None;
    let mut batch: Vec<LogEvent> = Vec::new();
    let mut known_chunks = store.stats().0;
    loop {
        let tails = active_tails(&desired, OffsetDateTime::now_utc());
        tokio::time::sleep(if tails.is_empty() { TICK } else { TAIL_TICK }).await;
        batch.clear();
        while batch.len() < EVENT_QUEUE
            && let Ok(event) = events.try_recv()
        {
            batch.push(event);
        }
        let events_now = std::mem::take(&mut batch);
        let ticked = tokio::task::spawn_blocking(move || {
            let mut tail_out = Vec::new();
            collector.tick(Instant::now(), OffsetDateTime::now_utc(), &events_now, &tails, &mut tail_out);
            (collector, events_now, tail_out, tails)
        })
        .await;
        let (returned, events_back, tail_out, tails) = match ticked {
            Ok(parts) => parts,
            Err(e) => {
                tracing::error!(error = %e, "the log collector stopped");
                return;
            }
        };
        collector = returned;
        batch = events_back;

        let chunks = store.stats().0;
        if chunks > known_chunks {
            wake_uploader.notify_one();
        }
        known_chunks = chunks;

        if tails.is_empty() {
            // Dropping the sender ends the request.
            session = None;
            continue;
        }
        if tail_out.is_empty() {
            continue;
        }
        let now = Instant::now();
        let expired = session.as_ref().is_some_and(|s| {
            s.task.is_finished() || now.duration_since(s.started) >= Duration::from_secs(TAIL_REQUEST_S)
        });
        // The old sender is dropped in every case: that ends its request.
        if expired
            && let Some(old) = session.take()
            && old.task.is_finished()
            && now.duration_since(old.started) < Duration::from_secs(TAIL_REQUEST_S)
        {
            tail_retry_at = Some(now + TAIL_RETRY);
        }
        if session.is_none() && tail_retry_at.is_none_or(|at| now >= at) {
            tail_retry_at = None;
            let (tx, rx) = mpsc::channel(8);
            let upstream = upstream.clone();
            let task = tokio::spawn(async move {
                if let Err(e) = upstream.client().log_tail(rx).await {
                    if e.is_revoked() || e.needs_renewal() {
                        upstream.error("logs/tail", &e);
                    } else {
                        tracing::debug!(error = %e, "live tail request failed");
                    }
                }
            });
            session = Some(TailSession { tx, started: now, task });
        }
        if let Some(s) = &session {
            // A full queue means the control plane is not keeping up:
            // these lines are left out of the live view.
            let _ = s.tx.try_send(Bytes::from(tail_out));
        }
    }
}

enum UploadError {
    /// The control plane keeps no logs for this instance (`404`: a system
    /// workload or a database, contract "Logs"); its output stays local.
    NotTaken,
    /// The control plane has no log storage (yet, `501`).
    NoStorage,
    /// The control plane will never take this chunk.
    Rejected(String),
    Retry(String),
}

fn valid_chunk_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

async fn upload_one<U: Upstream>(
    store: &ChunkStore,
    uploader: &Uploader,
    upstream: &U,
    chunk: &Chunk,
) -> Result<(), UploadError> {
    let request = LogChunkRequest {
        instance_id: chunk.meta.instance_id.clone(),
        first_ts: chunk.meta.first_ts.clone(),
        last_ts: chunk.meta.last_ts.clone(),
        lines: chunk.meta.lines,
        bytes: chunk.meta.bytes,
        dropped_lines: chunk.meta.dropped_lines,
    };
    let grant = match upstream.client().log_chunk(&request).await {
        Ok(grant) => grant,
        Err(e) => {
            if e.is_revoked() || e.needs_renewal() {
                upstream.error("logs/chunks", &e);
            }
            return Err(match e {
                ApiError::Http { status: 404, .. } => UploadError::NotTaken,
                ApiError::Http { status: 501, .. } => UploadError::NoStorage,
                // The chunk is refused for good.
                ApiError::Http { status: 400 | 410 | 413 | 422, .. } => UploadError::Rejected(e.to_string()),
                _ => UploadError::Retry(e.to_string()),
            });
        }
    };
    if !valid_chunk_id(&grant.chunk_id) {
        return Err(UploadError::Retry("the control plane answered an unusable chunk id".to_owned()));
    }
    match uploader.put(&grant.upload_url, &grant.headers, &store.path_of(chunk), chunk.meta.bytes).await {
        Ok(()) => {
            let (store, name, id) = (store.clone(), chunk.name.clone(), grant.chunk_id);
            let _ = tokio::task::spawn_blocking(move || store.mark_uploaded(&name, &id)).await;
            Ok(())
        }
        // An expired or refused URL: the chunk is requested again.
        Err(e @ (PutError::Status(_) | PutError::Transport(_) | PutError::Grant(_))) => {
            Err(UploadError::Retry(e.to_string()))
        }
    }
}

/// How long an instance whose chunks got `404` is not asked about again
/// (an app instance the control plane did not know yet gets its logs back).
const NOT_TAKEN_FOR: Duration = Duration::from_secs(3600);

/// Instances the control plane keeps no logs for, with when it said so.
#[derive(Default)]
struct NotTaken(std::collections::HashMap<String, Instant>);

impl NotTaken {
    fn insert(&mut self, instance_id: String, now: Instant) {
        self.0.retain(|_, at| now.duration_since(*at) < NOT_TAKEN_FOR);
        self.0.insert(instance_id, now);
    }

    fn contains(&self, instance_id: &str, now: Instant) -> bool {
        self.0.get(instance_id).is_some_and(|at| now.duration_since(*at) < NOT_TAKEN_FOR)
    }
}

/// Uploads closed chunks, newest first, one at a time.
async fn upload_loop<U: Upstream>(store: ChunkStore, uploader: Uploader, upstream: Arc<U>, wake: Arc<Notify>) {
    let mut backoff = Backoff::new(Duration::from_secs(2), Duration::from_secs(60));
    let mut failing = false;
    let mut no_storage = false;
    let mut rejected = 0u64;
    let mut not_taken = NotTaken::default();
    loop {
        tokio::select! {
            () = wake.notified() => {}
            () = tokio::time::sleep(UPLOAD_IDLE) => {}
        }
        while let Some(chunk) = store.next_to_upload() {
            // Asked once: later chunks of such an instance are not offered.
            if not_taken.contains(&chunk.meta.instance_id, Instant::now()) {
                let (store, name) = (store.clone(), chunk.name.clone());
                let _ = tokio::task::spawn_blocking(move || store.discard(&name)).await;
                continue;
            }
            match upload_one(&store, &uploader, upstream.as_ref(), &chunk).await {
                Ok(()) => {
                    if failing {
                        tracing::info!("log chunks are being uploaded again");
                    }
                    failing = false;
                    no_storage = false;
                    backoff.reset();
                }
                Err(UploadError::NoStorage) => {
                    if !no_storage {
                        tracing::info!("the control plane has no log storage; output stays in the local log");
                    }
                    no_storage = true;
                    let store = store.clone();
                    let _ = tokio::task::spawn_blocking(move || store.discard_waiting()).await;
                }
                Err(UploadError::NotTaken) => {
                    tracing::debug!(
                        instance = %chunk.meta.instance_id,
                        "the control plane keeps no logs for this instance; its output stays in the local log"
                    );
                    not_taken.insert(chunk.meta.instance_id.clone(), Instant::now());
                    let (store, name) = (store.clone(), chunk.name.clone());
                    let _ = tokio::task::spawn_blocking(move || store.discard(&name)).await;
                }
                Err(UploadError::Rejected(why)) => {
                    if rejected == 0 {
                        tracing::warn!(
                            instance = %chunk.meta.instance_id,
                            reason = %why,
                            "the control plane does not take this log chunk; dropping it (later ones are dropped silently)"
                        );
                    }
                    rejected += 1;
                    let (store, name) = (store.clone(), chunk.name.clone());
                    let _ = tokio::task::spawn_blocking(move || store.discard(&name)).await;
                }
                Err(UploadError::Retry(why)) => {
                    if !failing {
                        let (chunks, bytes, _) = store.stats();
                        tracing::warn!(reason = %why, chunks, bytes, "cannot upload log chunks; they wait on the node");
                    }
                    failing = true;
                    tokio::time::sleep(backoff.next_delay()).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instances_without_log_storage_are_skipped_for_an_hour() {
        let mut skip = NotTaken::default();
        let t = Instant::now();
        assert!(!skip.contains("pg-1", t));
        skip.insert("pg-1".into(), t);
        assert!(skip.contains("pg-1", t + Duration::from_secs(60)));
        assert!(!skip.contains("app-1", t));
        assert!(!skip.contains("pg-1", t + NOT_TAKEN_FOR), "asked again after an hour");
        skip.insert("router-1".into(), t + NOT_TAKEN_FOR);
        assert_eq!(skip.0.len(), 1, "old entries are dropped");
    }

    #[test]
    fn chunk_ids() {
        assert!(valid_chunk_id("0193e2e0-0000-7000-8000-00000000000a"));
        assert!(valid_chunk_id("c_1.2:3"));
        assert!(!valid_chunk_id(""));
        assert!(!valid_chunk_id("a b"));
        assert!(!valid_chunk_id(&"x".repeat(129)));
    }

    #[test]
    fn a_full_sink_drops_instead_of_blocking() {
        let (sink, mut rx) = LogSink::channel();
        for n in 0..EVENT_QUEUE + 50 {
            sink.system("0193e2e0-0000-7000-8000-00000000000a", format!("event {n}"));
        }
        let mut got = 0;
        while rx.try_recv().is_ok() {
            got += 1;
        }
        assert_eq!(got, EVENT_QUEUE);
        LogSink::disabled().system("x", "ignored");
    }
}
