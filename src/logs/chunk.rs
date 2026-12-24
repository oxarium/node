//! Closed log chunks waiting on the node's disk.
//!
//! A chunk is one zstd frame of NDJSON lines of one instance, next to a
//! small JSON file with what the control plane's index needs. Both live in
//! `<state>/logs/chunks`; the pair is removed when the control plane has
//! accepted the report that confirms the upload, or when the 64 MiB the
//! contract allows on the node are exceeded (oldest first).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ruzstd::encoding::{CompressionLevel, FrameCompressor};
use serde::{Deserialize, Serialize};

/// Contract: 64 MiB of unsent chunks on disk.
pub const MAX_PENDING_BYTES: u64 = 64 * 1024 * 1024;
const DISK_BLOCK: u64 = 4096;

/// What `POST /agent/v1/logs/chunks` is told about a chunk.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkMeta {
    pub instance_id: String,
    /// RFC 3339 with nanoseconds, as in the lines.
    pub first_ts: String,
    pub last_ts: String,
    pub lines: u64,
    /// Size of the stored (compressed) object.
    pub bytes: u64,
    pub dropped_lines: u64,
    /// Set once the chunk was uploaded: confirmed in the next report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// File name without extension.
    pub name: String,
    pub meta: ChunkMeta,
}

impl Chunk {
    /// What it takes on the disk: whole blocks, and its meta file. An app that
    /// prints a line now and then closes a chunk of 200 bytes a minute: counted
    /// by those, the cap would let hundreds of thousands of files wait, and as
    /// many entries in memory.
    fn on_disk(&self) -> u64 {
        self.meta.bytes.next_multiple_of(DISK_BLOCK) + DISK_BLOCK
    }
}

/// A reader or writer that remembers its first error and then behaves as
/// if it had reached its end: the compressor has no error path of its own.
struct Guarded<T> {
    inner: T,
    error: Option<io::Error>,
}

impl<T: Read> Read for Guarded<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.error.is_some() {
            return Ok(0);
        }
        match self.inner.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
            Err(e) => {
                self.error = Some(e);
                Ok(0)
            }
        }
    }
}

impl<T: Write> Write for Guarded<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.error.is_none()
            && let Err(e) = self.inner.write_all(buf)
        {
            self.error = Some(e);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Compresses `source` into one zstd frame at `target`; returns the size of
/// the frame. Memory use does not depend on the size of the source.
pub fn compress_file(source: &Path, target: &Path) -> io::Result<u64> {
    let mut reader = Guarded { inner: BufReader::with_capacity(64 * 1024, File::open(source)?), error: None };
    let mut writer = Guarded { inner: File::create(target)?, error: None };
    let mut compressor = FrameCompressor::new(CompressionLevel::Fastest);
    compressor.set_source(&mut reader);
    compressor.set_drain(&mut writer);
    compressor.compress();
    drop(compressor);
    if let Some(e) = reader.error.or(writer.error) {
        let _ = std::fs::remove_file(target);
        return Err(e);
    }
    writer.inner.metadata().map(|m| m.len())
}

#[derive(Default)]
struct Inner {
    chunks: VecDeque<Chunk>,
    /// On the disk ([`Chunk::on_disk`]).
    bytes: u64,
    next_seq: u64,
    /// For the cap, since the last upload.
    dropped_chunks: u64,
}

/// The chunks on disk, oldest first. Shared by the collector (adds), the
/// uploader (marks uploaded) and the reporter (confirms).
#[derive(Clone)]
pub struct ChunkStore {
    dir: PathBuf,
    max_bytes: u64,
    inner: Arc<Mutex<Inner>>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 96 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl ChunkStore {
    /// Opens the directory and takes over the chunks a previous run left.
    /// A chunk without its meta file was never complete and is removed.
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir)?.flatten() {
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else { continue };
            match file_name.rsplit_once('.') {
                Some((name, "json")) if valid_name(name) => {
                    let data = dir.join(format!("{name}.zst"));
                    let meta = std::fs::read(entry.path())
                        .ok()
                        .filter(|b| b.len() <= 4096)
                        .and_then(|b| serde_json::from_slice::<ChunkMeta>(&b).ok());
                    match meta {
                        Some(meta) if data.is_file() => found.push(Chunk { name: name.to_owned(), meta }),
                        _ => {
                            let _ = std::fs::remove_file(entry.path());
                            let _ = std::fs::remove_file(data);
                        }
                    }
                }
                Some((name, "zst")) if valid_name(name) => {
                    if !dir.join(format!("{name}.json")).is_file() {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
                _ => {
                    // A temporary file of an interrupted close.
                    if file_name.ends_with(".tmp") {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
        found.sort_by(|a, b| a.name.cmp(&b.name));
        let bytes = found.iter().map(Chunk::on_disk).sum();
        // Names sort by their sequence number: continue after the highest.
        let next_seq = found
            .iter()
            .filter_map(|c| c.name.split('-').next().and_then(|s| u64::from_str_radix(s, 16).ok()))
            .max()
            .map_or(0, |n| n + 1);
        let store = Self {
            dir: dir.to_owned(),
            max_bytes,
            inner: Arc::new(Mutex::new(Inner { chunks: found.into(), bytes, next_seq, dropped_chunks: 0 })),
        };
        store.enforce_cap();
        Ok(store)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn data_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.zst"))
    }

    fn meta_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    pub fn path_of(&self, chunk: &Chunk) -> PathBuf {
        self.data_path(&chunk.name)
    }

    fn write_meta(&self, name: &str, meta: &ChunkMeta) -> io::Result<()> {
        let bytes = serde_json::to_vec(meta).map_err(io::Error::other)?;
        let tmp = self.dir.join(format!("{name}.json.tmp"));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(tmp, self.meta_path(name))
    }

    /// Closes a spool file into a chunk. The spool file is removed in every
    /// case: output that cannot be stored is dropped, never kept growing.
    pub fn close(&self, spool: &Path, mut meta: ChunkMeta) -> io::Result<()> {
        let seq = {
            let mut inner = self.lock();
            inner.next_seq += 1;
            inner.next_seq - 1
        };
        let name = format!("{seq:016x}-{}", meta.instance_id);
        let tmp = self.dir.join(format!("{name}.zst.tmp"));
        let result = compress_file(spool, &tmp).and_then(|bytes| {
            meta.bytes = bytes;
            std::fs::rename(&tmp, self.data_path(&name))?;
            self.write_meta(&name, &meta)
        });
        let _ = std::fs::remove_file(spool);
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            let _ = std::fs::remove_file(self.data_path(&name));
            return Err(e);
        }
        {
            let chunk = Chunk { name, meta };
            let mut inner = self.lock();
            inner.bytes += chunk.on_disk();
            inner.chunks.push_back(chunk);
        }
        self.enforce_cap();
        Ok(())
    }

    fn remove_files(&self, name: &str) {
        let _ = std::fs::remove_file(self.data_path(name));
        let _ = std::fs::remove_file(self.meta_path(name));
    }

    /// Drops the oldest chunks beyond the cap; said once per outage.
    fn enforce_cap(&self) {
        let mut removed = Vec::new();
        let first = {
            let mut inner = self.lock();
            let first = inner.dropped_chunks == 0;
            while inner.bytes > self.max_bytes {
                let Some(chunk) = inner.chunks.pop_front() else { break };
                inner.bytes = inner.bytes.saturating_sub(chunk.on_disk());
                inner.dropped_chunks += 1;
                removed.push(chunk);
            }
            first
        };
        if first && !removed.is_empty() {
            tracing::warn!("log storage is unreachable and the node holds its limit of chunks; dropping the oldest");
        }
        for chunk in removed {
            self.remove_files(&chunk.name);
        }
    }

    /// The newest chunk that was not uploaded yet: after an outage people look
    /// for what happens now, and the backlog follows.
    pub fn next_to_upload(&self) -> Option<Chunk> {
        self.lock().chunks.iter().rfind(|c| c.meta.chunk_id.is_none()).cloned()
    }

    /// The chunks that were not uploaded yet, oldest first.
    #[cfg(test)]
    pub fn waiting(&self) -> Vec<Chunk> {
        self.lock().chunks.iter().filter(|c| c.meta.chunk_id.is_none()).cloned().collect()
    }

    /// Records the id the control plane gave an uploaded chunk.
    pub fn mark_uploaded(&self, name: &str, chunk_id: &str) {
        let meta = {
            let mut inner = self.lock();
            inner.dropped_chunks = 0;
            let Some(chunk) = inner.chunks.iter_mut().find(|c| c.name == name) else { return };
            chunk.meta.chunk_id = Some(chunk_id.to_owned());
            chunk.meta.clone()
        };
        if let Err(e) = self.write_meta(name, &meta) {
            // Not fatal: after a restart the chunk is requested again.
            tracing::debug!(error = %e, "cannot record an uploaded log chunk");
        }
    }

    /// Removes a chunk the control plane will never take.
    pub fn discard(&self, name: &str) {
        {
            let mut inner = self.lock();
            let Some(at) = inner.chunks.iter().position(|c| c.name == name) else { return };
            if let Some(chunk) = inner.chunks.remove(at) {
                inner.bytes = inner.bytes.saturating_sub(chunk.on_disk());
            }
        }
        self.remove_files(name);
    }

    /// Removes every chunk that was not uploaded: there is no storage for them.
    pub fn discard_waiting(&self) {
        let waiting = {
            let mut inner = self.lock();
            let (kept, waiting): (VecDeque<Chunk>, VecDeque<Chunk>) =
                inner.chunks.drain(..).partition(|c| c.meta.chunk_id.is_some());
            inner.bytes = kept.iter().map(Chunk::on_disk).sum();
            inner.chunks = kept;
            waiting
        };
        for chunk in waiting {
            self.remove_files(&chunk.name);
        }
    }

    /// Ids of uploaded chunks, for the `log_chunks` list of a report (at
    /// most `max`).
    pub fn uploaded(&self, max: usize) -> Vec<String> {
        self.lock().chunks.iter().filter_map(|c| c.meta.chunk_id.clone()).take(max).collect()
    }

    /// A report listing `ids` was accepted: those chunks are done.
    pub fn confirmed(&self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        let mut done = Vec::new();
        {
            let mut inner = self.lock();
            let mut kept = VecDeque::with_capacity(inner.chunks.len());
            let mut freed = 0;
            for chunk in inner.chunks.drain(..) {
                if chunk.meta.chunk_id.as_ref().is_some_and(|id| ids.contains(id)) {
                    freed += chunk.on_disk();
                    done.push(chunk.name);
                } else {
                    kept.push_back(chunk);
                }
            }
            inner.chunks = kept;
            inner.bytes = inner.bytes.saturating_sub(freed);
        }
        for name in done {
            self.remove_files(&name);
        }
    }

    /// `(chunks, bytes on the disk, chunks dropped for the cap since the last upload)`.
    pub fn stats(&self) -> (usize, u64, u64) {
        let inner = self.lock();
        (inner.chunks.len(), inner.bytes, inner.dropped_chunks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(instance: &str) -> ChunkMeta {
        ChunkMeta {
            instance_id: instance.to_owned(),
            first_ts: "2026-12-12T10:00:00.000000000Z".to_owned(),
            last_ts: "2026-12-12T10:00:59.000000000Z".to_owned(),
            lines: 2,
            bytes: 0,
            dropped_lines: 0,
            chunk_id: None,
        }
    }

    fn spool(dir: &Path, content: &[u8]) -> PathBuf {
        let path = dir.join("spool.ndjson");
        std::fs::write(&path, content).unwrap_or_else(|e| panic!("{e}"));
        path
    }

    fn decompress(path: &Path) -> Vec<u8> {
        let file = File::open(path).unwrap_or_else(|e| panic!("{e}"));
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(file).unwrap_or_else(|e| panic!("{e}"));
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).unwrap_or_else(|e| panic!("{e}"));
        out
    }

    const A: &str = "0193e2e0-0000-7000-8000-00000000000a";
    const B: &str = "0193e2e0-0000-7000-8000-00000000000b";

    #[test]
    fn close_upload_confirm() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = ChunkStore::open(&dir.path().join("chunks"), MAX_PENDING_BYTES).unwrap_or_else(|e| panic!("{e}"));
        let content = b"{\"ts\":\"t\",\"stream\":\"stdout\",\"line\":\"hello\"}\n".repeat(5000);
        let source = spool(dir.path(), &content);
        store.close(&source, meta(A)).unwrap_or_else(|e| panic!("{e}"));
        assert!(!source.exists());
        let chunk = store.next_to_upload().unwrap_or_else(|| panic!("no chunk"));
        assert_eq!(chunk.meta.instance_id, A);
        assert!(chunk.meta.bytes > 0 && chunk.meta.bytes < content.len() as u64 / 10, "{}", chunk.meta.bytes);
        assert_eq!(decompress(&store.path_of(&chunk)), content);
        assert!(store.uploaded(10).is_empty());

        store.mark_uploaded(&chunk.name, "chunk-1");
        assert!(store.next_to_upload().is_none());
        assert_eq!(store.uploaded(10), vec!["chunk-1".to_owned()]);
        // A restart keeps the id: the chunk is confirmed, not uploaded again.
        let reopened =
            ChunkStore::open(&dir.path().join("chunks"), MAX_PENDING_BYTES).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(reopened.uploaded(10), vec!["chunk-1".to_owned()]);
        reopened.confirmed(&["other".to_owned()]);
        assert_eq!(reopened.stats().0, 1);
        reopened.confirmed(&["chunk-1".to_owned()]);
        assert_eq!(reopened.stats(), (0, 0, 0));
        assert_eq!(std::fs::read_dir(dir.path().join("chunks")).map(|d| d.count()).unwrap_or(9), 0);
    }

    #[test]
    fn the_cap_drops_the_oldest() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        // Incompressible content, so sizes are predictable.
        let mut noise = Vec::new();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            noise.extend_from_slice(&x.to_le_bytes());
        }
        let store = ChunkStore::open(&dir.path().join("chunks"), 96 * 1024).unwrap_or_else(|e| panic!("{e}"));
        for instance in [A, B, A] {
            store.close(&spool(dir.path(), &noise), meta(instance)).unwrap_or_else(|e| panic!("{e}"));
        }
        let (chunks, bytes, dropped) = store.stats();
        assert_eq!((chunks, dropped), (2, 1));
        assert!(bytes <= 96 * 1024);
        // The first chunk (of A) went; B's is now the oldest, and the newest is uploaded first.
        let of = |chunks: Vec<Chunk>| chunks.into_iter().map(|c| c.meta.instance_id).collect::<Vec<_>>();
        assert_eq!(of(store.waiting()), [B, A]);
        assert_eq!(store.next_to_upload().map(|c| c.meta.instance_id), Some(A.to_owned()));
        // Sequence numbers continue after a restart.
        let reopened = ChunkStore::open(&dir.path().join("chunks"), 96 * 1024).unwrap_or_else(|e| panic!("{e}"));
        reopened.close(&spool(dir.path(), b"x\n"), meta(B)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(of(reopened.waiting()), [B, A, B]);
        // No storage at all: only what was uploaded and waits for its confirmation stays.
        let newest = reopened.next_to_upload().unwrap_or_else(|| panic!("no chunk"));
        assert!(newest.meta.bytes < 100, "{newest:?}");
        reopened.mark_uploaded(&newest.name, "chunk-1");
        reopened.discard_waiting();
        assert_eq!(reopened.stats(), (1, 2 * DISK_BLOCK, 0));
        assert_eq!(std::fs::read_dir(dir.path().join("chunks")).map(|d| d.count()).unwrap_or(9), 2);
    }

    #[test]
    fn small_chunks_count_as_the_disk_counts_them() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = ChunkStore::open(&dir.path().join("chunks"), 10 * DISK_BLOCK).unwrap_or_else(|e| panic!("{e}"));
        for _ in 0..20 {
            store.close(&spool(dir.path(), b"tick\n"), meta(A)).unwrap_or_else(|e| panic!("{e}"));
        }
        assert_eq!(store.stats(), (5, 10 * DISK_BLOCK, 15));
    }

    #[test]
    fn incomplete_pairs_are_removed_on_open() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let chunks = dir.path().join("chunks");
        std::fs::create_dir_all(&chunks).unwrap_or_else(|e| panic!("{e}"));
        for name in ["0000000000000001-x.zst", "0000000000000002-y.json", "0000000000000003-z.zst.tmp"] {
            std::fs::write(chunks.join(name), b"{}").unwrap_or_else(|e| panic!("{e}"));
        }
        let store = ChunkStore::open(&chunks, MAX_PENDING_BYTES).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(store.stats().0, 0);
        assert_eq!(std::fs::read_dir(&chunks).map(|d| d.count()).unwrap_or(9), 0);
    }

    #[test]
    fn a_missing_spool_is_an_error_not_a_chunk() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = ChunkStore::open(&dir.path().join("chunks"), MAX_PENDING_BYTES).unwrap_or_else(|e| panic!("{e}"));
        assert!(store.close(&dir.path().join("absent"), meta(A)).is_err());
        assert_eq!(store.stats().0, 0);
    }
}
