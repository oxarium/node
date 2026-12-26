//! Follows one log file written by a shim.
//!
//! The shim appends the instance's output to a regular file; the agent
//! reads what is new and, once it has kept those lines, gives the space back
//! with a hole punched over the part it has consumed, so the file is the
//! queue of unread output: an agent restart resumes at the first byte that
//! still holds data, with no offsets to persist, and the disk use of a file
//! stays near what was written since the last read. Where the filesystem
//! cannot punch holes the file is truncated once it was read to its end.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use nix::fcntl::{FallocateFlags, OFlag, fallocate};
use nix::unistd::{Whence, lseek};

/// Contract: lines longer than 16 KiB are cut.
pub const MAX_LINE: usize = 16 * 1024;
/// Without hole punching: the size at which a fully read file is emptied.
const TRUNCATE_AT: u64 = 1024 * 1024;

pub struct FileTail {
    file: File,
    ino: u64,
    /// Next byte to read.
    offset: u64,
    /// Everything before this was given back.
    punched: u64,
    partial: Vec<u8>,
    /// Inside a line whose first 16 KiB were already emitted.
    discarding: bool,
    /// Resumed inside a block that was zeroed by a punch.
    skip_nul: bool,
    punch: bool,
}

/// What one read found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadOutcome {
    pub bytes: u64,
    /// Bytes left unread because the budget ran out.
    pub backlog: u64,
}

impl FileTail {
    /// Opens a log file and positions at the first unread byte. Only a
    /// regular file is accepted; a link is never followed.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).bits())
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
        }
        let offset = match lseek(file.as_fd(), 0, Whence::SeekData) {
            Ok(pos) => u64::try_from(pos).unwrap_or(0),
            // No data at all: everything was consumed.
            Err(nix::errno::Errno::ENXIO) => meta.len(),
            Err(_) => 0,
        };
        Ok(Self {
            file,
            ino: meta.ino(),
            offset,
            punched: offset,
            partial: Vec::new(),
            discarding: false,
            // The consumed head of the first block that still holds data
            // reads as zeros.
            skip_nul: true,
            punch: true,
        })
    }

    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// Reads at most `budget` new bytes and calls `line` for every complete
    /// line (without its newline; `true` when it was cut at 16 KiB). They
    /// stay in the file until [`FileTail::release`].
    pub fn read(&mut self, budget: u64, buf: &mut [u8], mut line: impl FnMut(&[u8], bool)) -> io::Result<ReadOutcome> {
        let len = self.file.metadata()?.len();
        if len < self.offset {
            // Truncated behind our back (the size cap): start over.
            self.offset = 0;
            self.punched = 0;
            self.skip_nul = false;
        }
        let mut read = 0u64;
        while read < budget && self.offset < len && !buf.is_empty() {
            let want = usize::try_from((budget - read).min(len - self.offset)).unwrap_or(usize::MAX).min(buf.len());
            let n = self.file.read_at(&mut buf[..want], self.offset)?;
            if n == 0 {
                break;
            }
            self.offset += n as u64;
            read += n as u64;
            let mut data = &buf[..n];
            if self.skip_nul {
                let zeros = data.iter().take_while(|b| **b == 0).count();
                data = &data[zeros..];
                if data.is_empty() {
                    continue;
                }
                self.skip_nul = false;
            }
            self.feed(data, &mut line);
        }
        Ok(ReadOutcome { bytes: read, backlog: len.saturating_sub(self.offset) })
    }

    fn feed(&mut self, mut data: &[u8], line: &mut impl FnMut(&[u8], bool)) {
        while !data.is_empty() {
            match data.iter().position(|b| *b == b'\n') {
                Some(end) => {
                    let head = &data[..end];
                    if self.discarding {
                        self.discarding = false;
                    } else if self.partial.is_empty() {
                        let cut = head.len() > MAX_LINE;
                        line(trim_cr(&head[..head.len().min(MAX_LINE)]), cut);
                    } else {
                        let room = MAX_LINE - self.partial.len();
                        self.partial.extend_from_slice(&head[..head.len().min(room)]);
                        line(trim_cr(&self.partial), head.len() > room);
                        self.partial.clear();
                    }
                    data = &data[end + 1..];
                }
                None => {
                    if !self.discarding {
                        let room = MAX_LINE - self.partial.len();
                        self.partial.extend_from_slice(&data[..data.len().min(room)]);
                        if self.partial.len() >= MAX_LINE {
                            line(&self.partial, true);
                            self.partial.clear();
                            self.discarding = true;
                        }
                    }
                    break;
                }
            }
        }
        if self.partial.is_empty() && self.partial.capacity() > 1024 {
            self.partial = Vec::new();
        }
    }

    /// Emits a line that has no newline yet (the writer went quiet or is
    /// gone).
    pub fn flush_partial(&mut self, mut line: impl FnMut(&[u8], bool)) {
        if !self.partial.is_empty() {
            line(trim_cr(&self.partial), false);
            self.partial = Vec::new();
            // The rest of that line, if it ever comes, is its own line.
        }
    }

    pub fn has_partial(&self) -> bool {
        !self.partial.is_empty()
    }

    /// Skips everything unread; returns how many bytes that was.
    pub fn skip_to_end(&mut self) -> u64 {
        let len = self.file.metadata().map(|m| m.len()).unwrap_or(self.offset);
        let skipped = len.saturating_sub(self.offset);
        self.offset = self.offset.max(len);
        self.partial.clear();
        // The rest of the line the jump landed in is not a line of its own.
        self.discarding = skipped > 0;
        self.release();
        skipped
    }

    /// Gives the space of the lines that were read back to the filesystem: call it when they are kept. A line without
    /// its end stays, so that a new agent reads it from its beginning.
    pub fn release(&mut self) {
        if self.punch {
            // Whole blocks are freed, the consumed part of the last block
            // is zeroed: a later `open` finds that block and skips the zeros.
            let place = self.offset.saturating_sub(self.partial.len() as u64);
            if place > self.punched {
                let (Ok(start), Ok(length)) = (i64::try_from(self.punched), i64::try_from(place - self.punched)) else {
                    return;
                };
                let flags = FallocateFlags::FALLOC_FL_PUNCH_HOLE | FallocateFlags::FALLOC_FL_KEEP_SIZE;
                match fallocate(self.file.as_fd(), flags, start, length) {
                    Ok(()) => self.punched = place,
                    Err(_) => self.punch = false,
                }
            }
        } else if self.offset >= TRUNCATE_AT && self.partial.is_empty() {
            // The shim appends (`O_APPEND`): it continues at the new end.
            // Output written between the size check and the truncation is
            // lost; hole punching, where it works, has no such window.
            if self.file.metadata().is_ok_and(|m| m.len() == self.offset) && self.file.set_len(0).is_ok() {
                self.offset = 0;
                self.punched = 0;
            }
        }
    }
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn lines(tail: &mut FileTail, budget: u64) -> (Vec<(String, bool)>, ReadOutcome) {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 8192];
        let outcome = tail
            .read(budget, &mut buf, |l, cut| out.push((String::from_utf8_lossy(l).into_owned(), cut)))
            .unwrap_or_else(|e| panic!("{e}"));
        tail.release();
        (out, outcome)
    }

    fn append(path: &Path, data: &[u8]) {
        let mut f = std::fs::OpenOptions::new().append(true).create(true).open(path).unwrap_or_else(|e| panic!("{e}"));
        f.write_all(data).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn lines_partials_and_crlf() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("a.log");
        append(&path, b"one\ntwo\r\nthr");
        let mut tail = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let (got, outcome) = lines(&mut tail, u64::MAX);
        assert_eq!(got, vec![("one".to_owned(), false), ("two".to_owned(), false)]);
        assert_eq!(outcome, ReadOutcome { bytes: 12, backlog: 0 });
        assert!(tail.has_partial());
        append(&path, b"ee\n");
        assert_eq!(lines(&mut tail, u64::MAX).0, vec![("three".to_owned(), false)]);
        append(&path, b"tail without newline");
        assert!(lines(&mut tail, u64::MAX).0.is_empty());
        let mut flushed = Vec::new();
        tail.flush_partial(|l, _| flushed.push(String::from_utf8_lossy(l).into_owned()));
        assert_eq!(flushed, vec!["tail without newline".to_owned()]);
    }

    #[test]
    fn long_lines_are_cut_once() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("a.log");
        let mut data = vec![b'x'; MAX_LINE * 3 + 5];
        data.push(b'\n');
        data.extend_from_slice(b"next\n");
        append(&path, &data);
        let mut tail = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let (got, _) = lines(&mut tail, u64::MAX);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].0.len(), got[0].1), (MAX_LINE, true));
        assert_eq!(got[1], ("next".to_owned(), false));
    }

    #[test]
    fn budget_leaves_a_backlog_and_skip_drops_it() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("a.log");
        append(&path, &b"0123456789\n".repeat(1000));
        let mut tail = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let (got, outcome) = lines(&mut tail, 1100);
        assert_eq!(got.len(), 100);
        assert_eq!(outcome, ReadOutcome { bytes: 1100, backlog: 9900 });
        assert_eq!(tail.skip_to_end(), 9900);
        append(&path, b"rest of a skipped line\nfresh\n");
        // Skipping lands mid-stream: what follows up to the next newline
        // belongs to a line that was dropped.
        assert_eq!(lines(&mut tail, u64::MAX).0, vec![("fresh".to_owned(), false)]);
    }

    #[test]
    fn consumed_space_is_released_and_a_restart_resumes() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("a.log");
        let line = b"a line of ordinary application output, 64 bytes long, padded..\n";
        for _ in 0..8 {
            append(&path, &line.repeat(1024));
        }
        let mut tail = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let (got, _) = lines(&mut tail, u64::MAX);
        assert_eq!(got.len(), 8 * 1024);
        let meta = std::fs::metadata(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(meta.len(), 8 * 1024 * line.len() as u64);
        if !tail.punch {
            // A filesystem without hole punching: nothing more to check.
            return;
        }
        assert!(meta.blocks() * 512 <= 8192, "allocated {} bytes", meta.blocks() * 512);
        append(&path, b"unread one\nunread two\n");
        drop(tail);
        // A new agent finds the first byte that was not consumed.
        let mut again = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let (got, _) = lines(&mut again, u64::MAX);
        let texts: Vec<&str> = got.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(texts, ["unread one", "unread two"]);
        drop(again);
        // Everything consumed: nothing is read twice.
        let mut empty = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        assert!(lines(&mut empty, u64::MAX).0.is_empty());
        // A line without its end, and one that was read and not kept: the next agent reads both from their beginning.
        append(&path, b"kept\nhalf of a li");
        assert_eq!(lines(&mut empty, u64::MAX).0, vec![("kept".to_owned(), false)]);
        append(&path, b"ne\n");
        let mut buf = vec![0u8; 8192];
        let mut read = 0;
        empty.read(u64::MAX, &mut buf, |_, _| read += 1).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(read, 1);
        drop(empty);
        let mut last = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(lines(&mut last, u64::MAX).0, vec![("half of a line".to_owned(), false)]);
    }

    #[test]
    fn truncation_behind_the_reader_restarts_at_zero() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("a.log");
        append(&path, b"before\n");
        let mut tail = FileTail::open(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(lines(&mut tail, u64::MAX).0.len(), 1);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_len(0))
            .unwrap_or_else(|e| panic!("{e}"));
        append(&path, b"new\n");
        assert_eq!(lines(&mut tail, u64::MAX).0, vec![("new".to_owned(), false)]);
    }

    #[test]
    fn links_are_refused() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let target = dir.path().join("target");
        append(&target, b"x\n");
        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|e| panic!("{e}"));
        assert!(FileTail::open(&link).is_err());
    }
}
