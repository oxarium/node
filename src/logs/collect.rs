//! Turns the shims' log files into NDJSON lines, spooled per instance on
//! disk and closed into chunks.
//!
//! Everything here is synchronous file work; the daemon runs one
//! [`Collector::tick`] at a time on the blocking pool, so a slow disk never
//! holds the agent's only runtime thread. Memory does not grow with the
//! output: a line is at most 16 KiB, and the lines of one file wait in memory
//! until they are a piece ([`PIECE`]) or the file has no more. Then they are
//! written to the spool, and only then their place in the file is given back:
//! an agent that ends between two pieces goes on with the second.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use super::LogEvent;
use super::chunk::{ChunkMeta, ChunkStore};
use super::reader::{FileTail, ReadOutcome};
use crate::validate::parse_uuid;

/// Contract: more than 1 MiB per minute per instance is dropped.
pub const RATE_BYTES: u64 = 1024 * 1024;
pub const RATE_WINDOW: Duration = Duration::from_secs(60);
/// A line counts as this much of it at least: an empty one takes 68 bytes in the chunk all the same.
const LINE_COST: u64 = 16;
/// The lines of an instance are written to its spool when they are this long.
const PIECE: usize = 256 * 1024;
/// Contract: a chunk is closed at 4 MiB. That is with its last piece, which
/// is up to 2.5 MiB long where the lines are empty, and before compression.
pub const MAX_SPOOL_BYTES: u64 = 4 * 1024 * 1024;
/// What one tick reads of one file. A writer faster than this is far
/// beyond the allowance: the rest is skipped unread.
const READ_BUDGET: u64 = 4 * 1024 * 1024;
/// Lines assumed in output that was skipped unread, per byte.
const SKIPPED_LINE_BYTES: u64 = 128;
/// Ticks without new bytes after which a line without newline is emitted.
const QUIET_TICKS: u8 = 3;
/// Live-tail bytes handed over per tick; lines beyond are not tailed (they
/// are in the chunks all the same).
pub const MAX_TAIL_BYTES: usize = 512 * 1024;

pub const STDOUT_SUFFIX: &str = ".stdout.log";
pub const STDERR_SUFFIX: &str = ".stderr.log";
/// Appended by the runtime driver when the container is removed: the
/// collector reads the rest and deletes the file.
pub const GONE_SUFFIX: &str = ".gone";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    Stdout,
    Stderr,
}

impl StreamKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// `i-<instance uuid>-g<generation>.<stream>.log[.gone]` → instance id,
/// stream, whether the container is gone. Anything else in the directory
/// is not ours to read.
pub fn parse_file_name(name: &str) -> Option<(String, StreamKind, bool)> {
    let (name, gone) = match name.strip_suffix(GONE_SUFFIX) {
        Some(rest) => (rest, true),
        None => (name, false),
    };
    let (container, kind) = if let Some(c) = name.strip_suffix(STDOUT_SUFFIX) {
        (c, StreamKind::Stdout)
    } else {
        (name.strip_suffix(STDERR_SUFFIX)?, StreamKind::Stderr)
    };
    let rest = container.strip_prefix("i-")?;
    let (id, generation) = rest.rsplit_once("-g")?;
    if generation.is_empty() || generation.len() > 20 || !generation.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((parse_uuid(id).ok()?, kind, gone))
}

/// RFC 3339 in UTC with nine fractional digits.
pub fn format_ts(nanos: i128) -> String {
    let t = OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.nanosecond()
    )
}

struct Stream {
    instance: String,
    kind: StreamKind,
    path: PathBuf,
    tail: FileTail,
    quiet: u8,
    gone: bool,
    seen: bool,
}

/// The open chunk and the rate window of one instance.
struct Instance {
    /// Lines of this tick, not yet in the spool file.
    pending: Vec<u8>,
    pending_lines: u64,
    spool_bytes: u64,
    lines: u64,
    dropped: u64,
    first_ns: Option<i128>,
    last_ns: i128,
    opened: Option<Instant>,
    window_start: Instant,
    window_bytes: u64,
    window_dropped: u64,
}

impl Instance {
    fn new(now: Instant) -> Self {
        Self {
            pending: Vec::new(),
            pending_lines: 0,
            spool_bytes: 0,
            lines: 0,
            dropped: 0,
            first_ns: None,
            last_ns: 0,
            opened: None,
            window_start: now,
            window_bytes: 0,
            window_dropped: 0,
        }
    }

    /// Appends one line object. Timestamps of an instance never repeat, so
    /// sorting by them keeps the order the lines were read in.
    fn push(&mut self, id: &str, stream: &str, text: &[u8], wall_ns: i128, tail: Option<&mut Vec<u8>>) {
        let ns = wall_ns.max(self.last_ns + 1);
        self.last_ns = ns;
        self.first_ns.get_or_insert(ns);
        let start = self.pending.len();
        self.pending.extend_from_slice(b"{\"ts\":\"");
        self.pending.extend_from_slice(format_ts(ns).as_bytes());
        self.pending.extend_from_slice(b"\",\"stream\":\"");
        self.pending.extend_from_slice(stream.as_bytes());
        self.pending.extend_from_slice(b"\",\"line\":");
        // Output is bytes; what is not UTF-8 becomes U+FFFD.
        if serde_json::to_writer(&mut self.pending, &*String::from_utf8_lossy(text)).is_err() {
            self.pending.truncate(start);
            return;
        }
        self.pending.extend_from_slice(b"}\n");
        self.pending_lines += 1;
        if let Some(tail) = tail
            && tail.len() + (self.pending.len() - start) + 64 <= MAX_TAIL_BYTES
        {
            tail.extend_from_slice(b"{\"instance_id\":\"");
            tail.extend_from_slice(id.as_bytes());
            tail.extend_from_slice(b"\",");
            tail.extend_from_slice(&self.pending[start + 1..]);
        }
    }

    /// One line of the instance's own output, subject to the allowance.
    fn output(&mut self, id: &str, kind: StreamKind, text: &[u8], wall_ns: i128, tail: Option<&mut Vec<u8>>) {
        let cost = (text.len() as u64 + 1).max(LINE_COST);
        if self.window_bytes + cost > RATE_BYTES {
            self.window_dropped += 1;
            self.dropped += 1;
            return;
        }
        self.window_bytes += cost;
        self.push(id, kind.as_str(), text, wall_ns, tail);
    }

    /// No line waits any more.
    fn written(&mut self) {
        self.pending_lines = 0;
        if self.pending.capacity() > 64 * 1024 {
            self.pending = Vec::new();
        }
        self.pending.clear();
    }

    fn idle(&self) -> bool {
        self.pending.is_empty() && self.opened.is_none() && self.window_dropped == 0
    }
}

pub struct Collector {
    log_dir: PathBuf,
    spool_dir: PathBuf,
    store: ChunkStore,
    chunk_age: Duration,
    streams: HashMap<String, Stream>,
    instances: HashMap<String, Instance>,
    buf: Vec<u8>,
    warned_spool: bool,
}

fn spool_name(instance: &str) -> String {
    format!("{instance}.ndjson")
}

/// Line count and first and last timestamp of a spool file a previous run
/// left behind. A last line that it could not write to its end is cut off: it
/// would break the chunk.
fn scan_spool(path: &Path) -> io::Result<(u64, Option<String>, Option<String>)> {
    let file = std::fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut reader = io::BufReader::with_capacity(64 * 1024, &file);
    let mut line = Vec::new();
    let (mut lines, mut first, mut last, mut whole) = (0u64, None, None, 0);
    loop {
        line.clear();
        // A line object is at most 16 KiB of text, escaped.
        let read = (&mut reader).take(256 * 1024).read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            if read > 0 {
                file.set_len(whole)?;
            }
            break;
        }
        whole += read as u64;
        let ts = line
            .strip_prefix(b"{\"ts\":\"")
            .and_then(|rest| rest.get(..30))
            .and_then(|ts| std::str::from_utf8(ts).ok())
            .filter(|ts| ts.ends_with('Z'));
        if let Some(ts) = ts {
            lines += 1;
            if first.is_none() {
                first = Some(ts.to_owned());
            }
            last = Some(ts.to_owned());
        }
    }
    Ok((lines, first, last))
}

/// Where the lines of a pass go.
struct Spools<'a> {
    dir: &'a Path,
    store: &'a ChunkStore,
    now: Instant,
    warned: &'a mut bool,
}

impl Spools<'_> {
    /// Reads the next piece of an instance's file, at most `budget` bytes, and keeps it. An agent that ends between two
    /// pieces goes on with the second.
    fn piece(
        &mut self,
        inst: &mut Instance,
        stream: &mut Stream,
        budget: u64,
        buf: &mut [u8],
        wall_ns: i128,
        mut tail: Option<&mut Vec<u8>>,
    ) -> io::Result<ReadOutcome> {
        let (id, kind) = (stream.instance.as_str(), stream.kind);
        let mut bytes = 0;
        loop {
            let step = (budget - bytes).min(buf.len() as u64);
            let read =
                stream.tail.read(step, buf, |line, _cut| inst.output(id, kind, line, wall_ns, tail.as_deref_mut()));
            let more = match &read {
                Ok(outcome) => {
                    bytes += outcome.bytes;
                    outcome.bytes > 0 && outcome.backlog > 0 && bytes < budget
                }
                Err(_) => false,
            };
            if more && inst.pending.len() < PIECE {
                continue;
            }
            self.keep(id, inst, &mut stream.tail);
            return read.map(|outcome| ReadOutcome { bytes, backlog: outcome.backlog });
        }
    }

    /// Writes an instance's lines to its spool, then gives their place in the file back: killed between these two, the
    /// agent reads them once more, rather than never. On a full disk the place may be the room that they need, so they
    /// are tried again.
    fn keep(&mut self, id: &str, inst: &mut Instance, tail: &mut FileTail) {
        let full = self.append(id, inst).is_err();
        tail.release();
        if full {
            self.write(id, inst);
        }
    }

    /// Writes an instance's lines to its spool. What a full or broken disk does not take is gone, and counted.
    fn write(&mut self, id: &str, inst: &mut Instance) {
        if let Err(e) = self.append(id, inst) {
            inst.dropped += inst.pending_lines;
            inst.written();
            if !*self.warned {
                *self.warned = true;
                tracing::warn!(error = %e, "cannot write the log spool; instance output is being dropped");
            }
        }
    }

    /// Appends an instance's lines to its spool, and closes it when it is as long as a chunk may be. After an error
    /// they still wait, and the spool is as it was; one that cannot be cut back starts over, and its lines are counted.
    fn append(&self, id: &str, inst: &mut Instance) -> io::Result<()> {
        if inst.pending.is_empty() {
            return Ok(());
        }
        let path = self.dir.join(spool_name(id));
        let mut as_before = true;
        let written =
            std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&path).and_then(|mut spool| {
                let length = spool.metadata()?.len();
                // Half a line would break the chunk: what is there of these goes again.
                spool.write_all(&inst.pending).inspect_err(|_| as_before = spool.set_len(length).is_ok())
            });
        inst.opened.get_or_insert(self.now);
        if !as_before {
            inst.dropped += inst.lines;
            inst.lines = 0;
            inst.spool_bytes = 0;
            let _ = std::fs::remove_file(&path);
        }
        written?;
        inst.spool_bytes += inst.pending.len() as u64;
        inst.lines += inst.pending_lines;
        inst.written();
        if inst.spool_bytes >= MAX_SPOOL_BYTES {
            self.close(id, inst);
        }
        Ok(())
    }

    /// Closes an instance's spool into a chunk.
    fn close(&self, id: &str, inst: &mut Instance) {
        if inst.lines > 0
            && let Some(first) = inst.first_ns
        {
            let meta = ChunkMeta {
                instance_id: id.to_owned(),
                first_ts: format_ts(first),
                last_ts: format_ts(inst.last_ns),
                lines: inst.lines,
                bytes: 0,
                dropped_lines: inst.dropped,
                chunk_id: None,
            };
            if let Err(e) = self.store.close(&self.dir.join(spool_name(id)), meta) {
                tracing::warn!(instance = %id, error = %e, "cannot close a log chunk; its lines are lost");
            }
            inst.dropped = 0;
        }
        // Drops with no line to carry them wait for the next chunk.
        inst.spool_bytes = 0;
        inst.lines = 0;
        inst.first_ns = None;
        inst.opened = None;
    }
}

impl Collector {
    /// `log_dir` is where the shims write, `spool_dir` is the agent's own.
    /// Spool files of a previous run become chunks right away.
    pub fn open(log_dir: &Path, spool_dir: &Path, store: ChunkStore, chunk_age: Duration) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(spool_dir)?;
        for entry in std::fs::read_dir(spool_dir)?.flatten() {
            let path = entry.path();
            let instance =
                entry.file_name().to_str().and_then(|n| n.strip_suffix(".ndjson")).and_then(|id| parse_uuid(id).ok());
            let scanned = instance.as_ref().and_then(|_| scan_spool(&path).ok());
            match (instance, scanned) {
                (Some(instance_id), Some((lines, Some(first_ts), Some(last_ts)))) => {
                    let meta =
                        ChunkMeta { instance_id, first_ts, last_ts, lines, bytes: 0, dropped_lines: 0, chunk_id: None };
                    if let Err(e) = store.close(&path, meta) {
                        tracing::warn!(error = %e, "cannot close a log spool left by a previous run");
                    }
                }
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        Ok(Self {
            log_dir: log_dir.to_owned(),
            spool_dir: spool_dir.to_owned(),
            store,
            chunk_age,
            streams: HashMap::new(),
            instances: HashMap::new(),
            buf: vec![0; 32 * 1024],
            warned_spool: false,
        })
    }

    /// Opens files that appeared, notes the ones that went.
    fn scan(&mut self) {
        for stream in self.streams.values_mut() {
            stream.seen = false;
        }
        let Ok(dir) = std::fs::read_dir(&self.log_dir) else { return };
        for entry in dir.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else { continue };
            let Some((instance, kind, gone)) = parse_file_name(name) else { continue };
            if let Some(stream) = self.streams.get_mut(name) {
                // Same name, another file: the old one is read out below.
                if entry.metadata().is_ok_and(|m| m.ino() == stream.tail.ino()) {
                    stream.seen = true;
                    continue;
                }
                if let Some(old) = self.streams.remove(name) {
                    self.streams.insert(format!("{name}#{}", old.tail.ino()), old);
                }
            }
            // The file renamed for removal is the one that was being read
            // (unless the name was taken by a new file in between).
            if gone && let Ok(ino) = entry.metadata().map(|m| m.ino()) {
                let live = name.trim_end_matches(GONE_SUFFIX);
                let key = [live.to_owned(), format!("{live}#{ino}")]
                    .into_iter()
                    .find(|key| self.streams.get(key).is_some_and(|s| s.tail.ino() == ino));
                if let Some(mut stream) = key.and_then(|key| self.streams.remove(&key)) {
                    stream.gone = true;
                    stream.seen = true;
                    stream.path = entry.path();
                    self.streams.insert(name.to_owned(), stream);
                    continue;
                }
            }
            match FileTail::open(&entry.path()) {
                Ok(tail) => {
                    let stream = Stream { instance, kind, path: entry.path(), tail, quiet: 0, gone, seen: true };
                    self.streams.insert(name.to_owned(), stream);
                }
                Err(e) => tracing::debug!(file = name, error = %e, "cannot open an instance log"),
            }
        }
    }

    /// One pass: read what is new piece by piece, append it to the spools
    /// with the agent's own events, close the chunks that are due. Lines of
    /// the instances in `tails` are also appended to `tail_out` (with their
    /// instance id).
    pub fn tick(
        &mut self,
        now: Instant,
        wall: OffsetDateTime,
        events: &[LogEvent],
        tails: &HashSet<String>,
        tail_out: &mut Vec<u8>,
    ) {
        let wall_ns = wall.unix_timestamp_nanos();
        self.scan();

        // The allowance is per minute; the minute's drops become one line.
        for (id, inst) in &mut self.instances {
            if now.duration_since(inst.window_start) >= RATE_WINDOW {
                if inst.window_dropped > 0 {
                    let text = format!(
                        "logs_dropped: {} lines dropped (more than 1 MiB of output per minute)",
                        inst.window_dropped
                    );
                    inst.push(id, "system", text.as_bytes(), wall_ns, tails.contains(id).then_some(&mut *tail_out));
                }
                inst.window_start = now;
                inst.window_bytes = 0;
                inst.window_dropped = 0;
            }
        }

        for event in events {
            let inst = self.instances.entry(event.instance_id.clone()).or_insert_with(|| Instance::new(now));
            let tail = tails.contains(&event.instance_id).then_some(&mut *tail_out);
            inst.push(&event.instance_id, "system", event.line.as_bytes(), event.at.unix_timestamp_nanos(), tail);
        }

        let Self { streams, instances, buf, spool_dir, store, warned_spool, .. } = self;
        let mut spools = Spools { dir: spool_dir, store, now, warned: warned_spool };
        let mut finished = Vec::new();
        for (name, stream) in streams.iter_mut() {
            let inst = instances.entry(stream.instance.clone()).or_insert_with(|| Instance::new(now));
            let mut tail = tails.contains(&stream.instance).then_some(&mut *tail_out);
            let last = stream.gone || !stream.seen;
            let mut bytes = 0;
            let read = loop {
                match spools.piece(inst, stream, READ_BUDGET - bytes, buf, wall_ns, tail.as_deref_mut()) {
                    Ok(piece) => {
                        bytes += piece.bytes;
                        if piece.bytes == 0 || piece.backlog == 0 || bytes >= READ_BUDGET {
                            break Ok(ReadOutcome { bytes, backlog: piece.backlog });
                        }
                    }
                    Err(e) => break Err(e),
                }
            };
            match read {
                Ok(outcome) => {
                    if outcome.backlog > 0 {
                        let skipped = stream.tail.skip_to_end();
                        let lines = (skipped / SKIPPED_LINE_BYTES).max(1);
                        inst.window_dropped += lines;
                        inst.dropped += lines;
                    }
                    if outcome.bytes > 0 {
                        stream.quiet = 0;
                    } else if stream.tail.has_partial() {
                        stream.quiet = stream.quiet.saturating_add(1);
                    }
                }
                Err(e) => {
                    tracing::debug!(file = %name, error = %e, "cannot read an instance log");
                    finished.push(name.clone());
                    continue;
                }
            }
            if last || stream.quiet >= QUIET_TICKS {
                stream.quiet = 0;
                let (id, kind) = (stream.instance.as_str(), stream.kind);
                stream.tail.flush_partial(|line, _| inst.output(id, kind, line, wall_ns, tail.as_deref_mut()));
                spools.keep(id, inst, &mut stream.tail);
            }
            if last {
                finished.push(name.clone());
            }
        }
        let mut ended = HashSet::new();
        for name in finished {
            let Some(stream) = self.streams.remove(&name) else { continue };
            if stream.gone {
                let _ = std::fs::remove_file(&stream.path);
            }
            if stream.gone || !stream.seen {
                ended.insert(stream.instance);
            }
        }
        // Nothing more comes of these, and their last lines say how they ended.
        ended.retain(|id| self.streams.values().all(|s| s.instance != *id));
        self.flush(now, &ended);
        let open: HashSet<&str> = self.streams.values().map(|s| s.instance.as_str()).collect();
        self.instances.retain(|id, inst| open.contains(id.as_str()) || !inst.idle());
    }

    /// Appends the lines that no file brought to the spools, and closes what is due: the old ones, and those of the
    /// instances that `ended`.
    fn flush(&mut self, now: Instant, ended: &HashSet<String>) {
        let Self { instances, spool_dir, store, warned_spool, chunk_age, .. } = self;
        let mut spools = Spools { dir: spool_dir, store, now, warned: warned_spool };
        for (id, inst) in instances {
            spools.write(id, inst);
            if inst.opened.is_some_and(|at| now.duration_since(at) >= *chunk_age || ended.contains(id)) {
                spools.close(id, inst);
            }
        }
    }

    /// Closes every open spool now (the agent is stopping).
    pub fn close_all(&mut self, now: Instant) {
        let age = std::mem::replace(&mut self.chunk_age, Duration::ZERO);
        self.flush(now, &HashSet::new());
        self.chunk_age = age;
    }
}

#[cfg(test)]
mod tests {
    use super::super::chunk::MAX_PENDING_BYTES;
    use super::*;

    const A: &str = "0193e2e0-0000-7000-8000-00000000000a";
    const B: &str = "0193e2e0-0000-7000-8000-00000000000b";

    struct Fixture {
        _dir: tempfile::TempDir,
        logs: PathBuf,
        spool: PathBuf,
        store: ChunkStore,
        collector: Collector,
        start: Instant,
        wall: OffsetDateTime,
    }

    fn fixture(chunk_age: Duration) -> Fixture {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let logs = dir.path().join("log");
        std::fs::create_dir_all(&logs).unwrap_or_else(|e| panic!("{e}"));
        let spool = dir.path().join("spool");
        let store = ChunkStore::open(&dir.path().join("chunks"), MAX_PENDING_BYTES).unwrap_or_else(|e| panic!("{e}"));
        let collector = Collector::open(&logs, &spool, store.clone(), chunk_age).unwrap_or_else(|e| panic!("{e}"));
        let wall = OffsetDateTime::from_unix_timestamp(1_797_000_000).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        Fixture { _dir: dir, logs, spool, store, collector, start: Instant::now(), wall }
    }

    impl Fixture {
        fn append(&self, file: &str, data: &[u8]) {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(self.logs.join(file))
                .unwrap_or_else(|e| panic!("{e}"));
            f.write_all(data).unwrap_or_else(|e| panic!("{e}"));
        }

        fn tick_at(&mut self, secs: u64, events: &[LogEvent], tails: &[&str]) -> String {
            let tails: HashSet<String> = tails.iter().map(|t| (*t).to_owned()).collect();
            let mut out = Vec::new();
            let offset = Duration::from_secs(secs);
            self.collector.tick(self.start + offset, self.wall + offset, events, &tails, &mut out);
            String::from_utf8(out).unwrap_or_else(|e| panic!("{e}"))
        }

        fn chunk_lines(&self) -> Vec<(ChunkMeta, Vec<serde_json::Value>)> {
            let mut all = Vec::new();
            for chunk in self.store.waiting() {
                let file = std::fs::File::open(self.store.path_of(&chunk)).unwrap_or_else(|e| panic!("{e}"));
                let mut text = String::new();
                ruzstd::decoding::StreamingDecoder::new(file)
                    .unwrap_or_else(|e| panic!("{e}"))
                    .read_to_string(&mut text)
                    .unwrap_or_else(|e| panic!("{e}"));
                let lines =
                    text.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}"))).collect();
                all.push((chunk.meta, lines));
            }
            all
        }
    }

    fn name(instance: &str, generation: u64, suffix: &str) -> String {
        format!("i-{instance}-g{generation}{suffix}")
    }

    #[test]
    fn file_names() {
        assert_eq!(parse_file_name(&name(A, 3, STDOUT_SUFFIX)), Some((A.to_owned(), StreamKind::Stdout, false)));
        assert_eq!(
            parse_file_name(&format!("{}{GONE_SUFFIX}", name(A, 12, STDERR_SUFFIX))),
            Some((A.to_owned(), StreamKind::Stderr, true))
        );
        for bad in [
            "i-not-a-uuid-g1.stdout.log",
            &format!("i-{A}-g.stdout.log"),
            &format!("i-{A}-gx.stdout.log"),
            &format!("i-{A}-g1.log"),
            &format!("{A}.stdout.log"),
            "../../etc/passwd",
        ] {
            assert_eq!(parse_file_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn timestamps_have_nine_digits() {
        assert_eq!(format_ts(1_797_000_000_000_000_042), "2026-12-11T14:40:00.000000042Z");
        assert_eq!(format_ts(0), "1970-01-01T00:00:00.000000000Z");
    }

    #[test]
    fn lines_become_a_chunk_with_streams_events_and_tail() {
        let mut f = fixture(Duration::from_secs(60));
        f.append(&name(A, 1, STDOUT_SUFFIX), b"out one\nout two\n");
        f.append(&name(A, 1, STDERR_SUFFIX), b"err \xff one\n");
        f.append(&name(B, 1, STDOUT_SUFFIX), b"other instance\n");
        f.append("unrelated.log", b"not ours\n");
        let event = LogEvent { instance_id: A.to_owned(), at: f.wall, line: "started".to_owned() };
        let tail = f.tick_at(0, &[event], &[A]);

        // The tail carries A's lines only, each with the instance id.
        let tail_lines: Vec<serde_json::Value> =
            tail.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}"))).collect();
        assert_eq!(tail_lines.len(), 4);
        assert!(tail_lines.iter().all(|l| l["instance_id"] == A));
        assert_eq!(tail_lines[0]["stream"], "system");
        assert_eq!(tail_lines[0]["line"], "started");

        // Nothing is closed before the chunk is 60 s old.
        assert!(f.tick_at(30, &[], &[]).is_empty());
        assert_eq!(f.store.stats().0, 0);
        f.append(&name(A, 1, STDOUT_SUFFIX), b"out three\n");
        f.tick_at(59, &[], &[]);
        f.tick_at(61, &[], &[]);

        let chunks = f.chunk_lines();
        assert_eq!(chunks.len(), 2);
        let (meta, lines) = chunks.iter().find(|(m, _)| m.instance_id == A).unwrap_or_else(|| panic!("no chunk of A"));
        assert_eq!((meta.lines, meta.dropped_lines), (5, 0));
        assert!(meta.bytes > 0);
        let texts: Vec<(&str, &str)> =
            lines.iter().map(|l| (l["stream"].as_str().unwrap_or(""), l["line"].as_str().unwrap_or(""))).collect();
        assert!(texts.contains(&("stdout", "out one")) && texts.contains(&("stdout", "out three")));
        assert!(texts.contains(&("stderr", "err \u{fffd} one")) && texts.contains(&("system", "started")));
        // Timestamps: nine digits, strictly increasing, first and last in the meta.
        let stamps: Vec<&str> = lines.iter().map(|l| l["ts"].as_str().unwrap_or("")).collect();
        assert!(stamps.iter().all(|ts| ts.len() == 30 && ts.ends_with('Z')), "{stamps:?}");
        assert!(stamps.windows(2).all(|w| w[0] < w[1]), "{stamps:?}");
        assert_eq!((meta.first_ts.as_str(), meta.last_ts.as_str()), (stamps[0], stamps[stamps.len() - 1]));
        // Each object has exactly the three contract members.
        assert!(lines.iter().all(|l| l.as_object().is_some_and(|o| o.len() == 3)));
        // The spool files are gone once closed.
        assert_eq!(std::fs::read_dir(&f.spool).map(|d| d.count()).unwrap_or(9), 0);
    }

    #[test]
    fn output_beyond_the_allowance_is_dropped_and_counted() {
        let mut f = fixture(Duration::from_secs(60));
        let line = [b"x".repeat(1023), b"\n".to_vec()].concat();
        // 1.5 MiB in the first minute: 1 MiB is kept.
        f.append(&name(A, 1, STDOUT_SUFFIX), &line.repeat(1536));
        f.tick_at(0, &[], &[]);
        f.tick_at(61, &[], &[]);
        // The minute ends with one line that carries the count.
        f.append(&name(A, 1, STDOUT_SUFFIX), b"after\n");
        f.tick_at(62, &[], &[]);
        f.tick_at(125, &[], &[]);
        let chunks = f.chunk_lines();
        assert_eq!(chunks.len(), 2);
        // 1 024 lines kept, and the one line that stands for the 512 dropped.
        assert_eq!((chunks[0].0.lines, chunks[0].0.dropped_lines), (1025, 512));
        let note = &chunks[0].1[1024];
        assert_eq!(note["stream"], "system");
        assert!(note["line"].as_str().is_some_and(|l| l.starts_with("logs_dropped: 512 lines")), "{note}");
        let second: Vec<&str> = chunks[1].1.iter().map(|l| l["line"].as_str().unwrap_or("")).collect();
        assert_eq!(second, ["after"]);
        assert_eq!(chunks[1].0.dropped_lines, 0);
    }

    #[test]
    fn a_flood_is_skipped_unread() {
        let mut f = fixture(Duration::from_secs(60));
        f.append(&name(A, 1, STDOUT_SUFFIX), &b"0123456789abcde\n".repeat(512 * 1024));
        f.tick_at(0, &[], &[]);
        // 8 MiB were written; 4 MiB were read (1 MiB of it kept), the rest skipped.
        let meta = std::fs::metadata(f.logs.join(name(A, 1, STDOUT_SUFFIX))).unwrap_or_else(|e| panic!("{e}"));
        assert!(meta.blocks() * 512 <= 64 * 1024, "{} bytes still allocated", meta.blocks() * 512);
        f.tick_at(61, &[], &[]);
        let chunks = f.chunk_lines();
        let sum = |count: fn(&ChunkMeta) -> u64| chunks.iter().map(|(meta, _)| count(meta)).sum::<u64>();
        // With the line that says how many were dropped.
        assert_eq!((chunks.len(), sum(|meta| meta.lines)), (2, 65_536 + 1));
        assert!(sum(|meta| meta.dropped_lines) >= 196_608 + 32_768, "{}", sum(|meta| meta.dropped_lines));
        // A chunk is closed at 4 MiB, a piece more or less; such a line takes 83 bytes.
        assert!(chunks.iter().all(|(meta, _)| meta.lines * 83 <= MAX_SPOOL_BYTES + 2 * PIECE as u64));
    }

    #[test]
    fn a_short_line_counts_as_sixteen_bytes() {
        let mut f = fixture(Duration::from_secs(60));
        f.append(&name(A, 1, STDOUT_SUFFIX), &b"\n".repeat(100_000));
        // Lines of sixteen bytes and more count as they are: a whole minute's worth.
        f.append(&name(B, 1, STDOUT_SUFFIX), &[b"x".repeat(63), b"\n".to_vec()].concat().repeat(16 * 1024));
        f.tick_at(0, &[], &[]);
        f.tick_at(61, &[], &[]);
        f.collector.close_all(f.start + Duration::from_secs(62));
        let lines_of = |id: &str| -> (u64, u64) {
            let of = f.store.waiting().into_iter().filter(|c| c.meta.instance_id == id);
            of.fold((0, 0), |(lines, dropped), c| (lines + c.meta.lines, dropped + c.meta.dropped_lines))
        };
        // With the line that says how many were dropped.
        assert_eq!(lines_of(A), (65_536 + 1, 100_000 - 65_536));
        assert_eq!(lines_of(B), (16 * 1024, 0));
    }

    #[test]
    fn an_agent_that_ends_between_two_pieces_has_every_line_once() {
        let mut f = fixture(Duration::from_secs(60));
        let file = name(A, 1, STDOUT_SUFFIX);
        let texts: Vec<String> = (0..20_000).map(|i| format!("line {i}")).collect();
        f.append(&file, format!("{}\n", texts.join("\n")).as_bytes());
        f.collector.scan();
        let Collector { streams, spool_dir, store, buf, warned_spool, .. } = &mut f.collector;
        let mut spools = Spools { dir: spool_dir, store, now: f.start, warned: warned_spool };
        let mut inst = Instance::new(f.start);
        let stream = streams.get_mut(&file).unwrap_or_else(|| panic!("the file is not followed"));
        let piece = spools
            .piece(&mut inst, stream, READ_BUDGET, buf, f.wall.unix_timestamp_nanos(), None)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(piece.backlog > 0 && inst.lines > 0 && inst.pending.is_empty(), "{piece:?}");
        // It ends here, in the middle of a line of the next piece.
        let mut spool = std::fs::OpenOptions::new()
            .append(true)
            .open(f.spool.join(spool_name(A)))
            .unwrap_or_else(|e| panic!("{e}"));
        spool.write_all(b"{\"ts\":\"2026-12-11T14:40:00.0").unwrap_or_else(|e| panic!("{e}"));
        f.collector = Collector::open(&f.logs, &f.spool, f.store.clone(), Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{e}"));
        f.tick_at(1, &[], &[]);
        f.collector.close_all(f.start + Duration::from_secs(2));
        let chunks = f.chunk_lines();
        assert_eq!((chunks.len(), chunks[0].0.lines), (2, inst.lines));
        let read = chunks.iter().flat_map(|(_, lines)| lines.iter().map(|l| l["line"].as_str().unwrap_or("")));
        assert!(read.eq(texts.iter().map(String::as_str)), "every line once, in its order");
    }

    #[test]
    fn a_line_longer_than_a_piece_is_cut_once() {
        let mut f = fixture(Duration::from_secs(60));
        let file = name(A, 1, STDOUT_SUFFIX);
        // Three quarters of a MiB without an end, and the signs that take the most room in the spool.
        f.append(&file, &[b"x".repeat(3 * PIECE + 5), b"\nnext\n".to_vec()].concat());
        f.append(&file, &[b"\x01".repeat(16 * 1024), b"\n".to_vec()].concat().repeat(20));
        f.append(&file, b"last\n");
        f.tick_at(0, &[], &[]);
        f.collector.close_all(f.start + Duration::from_secs(1));
        let chunks = f.chunk_lines();
        let lines: Vec<&str> =
            chunks.iter().flat_map(|(_, lines)| lines.iter().map(|l| l["line"].as_str().unwrap_or(""))).collect();
        assert_eq!(lines.len(), 23);
        assert!(lines[0].len() == 16 * 1024 && lines[0].bytes().all(|b| b == b'x'));
        assert_eq!((lines[1], lines[22]), ("next", "last"));
        assert!(lines[2..22].iter().all(|l| l.len() == 16 * 1024 && l.bytes().all(|b| b == 1)));
        assert_eq!(chunks.iter().map(|(meta, _)| meta.dropped_lines).sum::<u64>(), 0);
    }

    /// Whether this is the process of `test` in which no file grows past eight blocks: a write ends in its middle
    /// there, as on a full disk. Runs that process otherwise.
    fn on_a_full_disk(test: &str) -> bool {
        if std::env::var_os("OXA_TEST_FULL_DISK").is_some() {
            return true;
        }
        let this = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
        let run = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 8; exec \"$@\"", "sh"])
            .arg(this)
            .args(["--exact", &format!("logs::collect::tests::{test}"), "--test-threads=1"])
            .env("OXA_TEST_FULL_DISK", "1")
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&run.stderr));
        false
    }

    #[test]
    fn what_a_full_disk_does_not_take_is_counted() {
        if !on_a_full_disk("what_a_full_disk_does_not_take_is_counted") {
            return;
        }
        let mut f = fixture(Duration::from_secs(60));
        let file = name(A, 1, STDOUT_SUFFIX);
        f.append(&file, &b"kept\n".repeat(10));
        f.tick_at(0, &[], &[]);
        // Lines that need twice the room there is.
        f.append(&file, &b"gone\n".repeat(100));
        f.tick_at(1, &[], &[]);
        assert_eq!(std::fs::metadata(f.spool.join(spool_name(A))).map(|m| m.len()).ok(), Some(10 * 72));
        f.append(&file, b"kept too\n");
        f.tick_at(2, &[], &[]);
        f.tick_at(61, &[], &[]);
        let chunks = f.chunk_lines();
        assert_eq!(chunks.len(), 1);
        assert_eq!((chunks[0].0.lines, chunks[0].0.dropped_lines), (11, 100));
        let kept: Vec<&str> = chunks[0].1.iter().map(|l| l["line"].as_str().unwrap_or("")).collect();
        assert_eq!(kept, [vec!["kept"; 10], vec!["kept too"]].concat());
    }

    #[test]
    fn lines_are_written_once_their_place_has_made_room() {
        let mut f = fixture(Duration::from_secs(60));
        f.append(&name(A, 1, STDOUT_SUFFIX), b"one\ntwo\n");
        // The first write finds no room, the second does.
        std::os::unix::fs::symlink("/dev/full", f.spool.join(spool_name(A))).unwrap_or_else(|e| panic!("{e}"));
        f.tick_at(0, &[], &[]);
        f.tick_at(61, &[], &[]);
        let chunks = f.chunk_lines();
        assert_eq!(chunks.len(), 1);
        assert_eq!((chunks[0].0.lines, chunks[0].0.dropped_lines), (2, 0));
    }

    #[test]
    fn a_removed_container_is_read_to_its_end() {
        let mut f = fixture(Duration::from_secs(60));
        let live = name(A, 1, STDOUT_SUFFIX);
        f.append(&live, b"first\n");
        f.tick_at(0, &[], &[]);
        // The driver renames the file when it removes the container.
        f.append(&live, b"last words\nno newline");
        let gone = format!("{live}{GONE_SUFFIX}");
        std::fs::rename(f.logs.join(&live), f.logs.join(&gone)).unwrap_or_else(|e| panic!("{e}"));
        // A file that was never seen while it was live is read too.
        f.append(&format!("{}{GONE_SUFFIX}", name(B, 4, STDERR_SUFFIX)), b"short lived\n");
        f.tick_at(1, &[], &[]);
        assert_eq!(std::fs::read_dir(&f.logs).map(|d| d.count()).unwrap_or(9), 0);
        f.collector.close_all(f.start + Duration::from_secs(2));
        let chunks = f.chunk_lines();
        let lines_of = |id: &str| -> Vec<String> {
            chunks
                .iter()
                .filter(|(m, _)| m.instance_id == id)
                .flat_map(|(_, l)| l.iter().map(|l| l["line"].as_str().unwrap_or("").to_owned()))
                .collect()
        };
        assert_eq!(lines_of(A), ["first", "last words", "no newline"]);
        assert_eq!(lines_of(B), ["short lived"]);
    }

    #[test]
    fn the_last_lines_of_a_removed_container_do_not_wait() {
        let mut f = fixture(Duration::from_secs(60));
        let (out, err) = (name(A, 1, STDOUT_SUFFIX), name(A, 1, STDERR_SUFFIX));
        f.append(&out, b"building\n");
        f.append(&err, b"no such file\n");
        f.append(&name(B, 1, STDOUT_SUFFIX), b"still running\n");
        f.tick_at(0, &[], &[]);
        let logs = f.logs.clone();
        let remove = |file: &str| {
            std::fs::rename(logs.join(file), logs.join(format!("{file}{GONE_SUFFIX}")))
                .unwrap_or_else(|e| panic!("{e}"));
        };
        // The other half of its output is still open.
        remove(&out);
        f.tick_at(1, &[], &[]);
        assert_eq!(f.store.stats().0, 0);
        remove(&err);
        f.tick_at(2, &[], &[]);
        let chunks = f.chunk_lines();
        assert_eq!(chunks.len(), 1);
        assert_eq!((chunks[0].0.instance_id.as_str(), chunks[0].0.lines), (A, 2));
    }

    #[test]
    fn a_new_generation_and_a_quiet_partial_line() {
        let mut f = fixture(Duration::from_secs(60));
        f.append(&name(A, 1, STDOUT_SUFFIX), b"gen one\n");
        f.append(&name(A, 2, STDOUT_SUFFIX), b"gen two\nprompt> ");
        f.tick_at(0, &[], &[]);
        for s in 1..=3 {
            f.tick_at(s, &[], &[]);
        }
        f.collector.close_all(f.start + Duration::from_secs(4));
        let chunks = f.chunk_lines();
        assert_eq!(chunks.len(), 1);
        let mut lines: Vec<&str> = chunks[0].1.iter().map(|l| l["line"].as_str().unwrap_or("")).collect();
        lines.sort_unstable();
        assert_eq!(lines, ["gen one", "gen two", "prompt> "]);
    }

    #[test]
    fn a_spool_left_by_a_previous_run_becomes_a_chunk() {
        let mut f = fixture(Duration::from_secs(60));
        f.append(&name(A, 1, STDOUT_SUFFIX), b"before the restart\nsecond\n");
        f.tick_at(0, &[], &[]);
        assert_eq!(f.store.stats().0, 0);
        let Fixture { _dir, logs, spool, store, collector, .. } = f;
        drop(collector);
        std::fs::write(spool.join("garbage"), b"x").unwrap_or_else(|e| panic!("{e}"));
        let reopened =
            Collector::open(&logs, &spool, store.clone(), Duration::from_secs(60)).unwrap_or_else(|e| panic!("{e}"));
        drop(reopened);
        let chunk = store.next_to_upload().unwrap_or_else(|| panic!("no chunk"));
        assert_eq!((chunk.meta.instance_id.as_str(), chunk.meta.lines), (A, 2));
        assert!(chunk.meta.first_ts < chunk.meta.last_ts);
        assert_eq!(std::fs::read_dir(&spool).map(|d| d.count()).unwrap_or(9), 0);
    }
}
