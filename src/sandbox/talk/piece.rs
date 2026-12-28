//! The pieces that the agent and the program in a sandbox send each other. Each is written at once, and is so small that a
//! pipe takes all of it or nothing. So whoever ends in the middle of its work leaves no half of one behind.

use std::fmt;
use std::io::{self, BufRead};

use tokio::io::{AsyncRead, AsyncReadExt};

/// What a pipe takes as a whole or not at all (`PIPE_BUF`).
const WHOLE: usize = 4096;
/// A number, a kind and a length, big-endian.
pub const HEAD: usize = 8;
/// So much follows at most.
pub const MOST: usize = WHOLE - HEAD;
/// What is read at once.
const READ: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Stdin,
    Stdout,
    Stderr,
    /// In JSON, or the last part of one that is longer than a piece.
    Word,
    /// The bytes of a file.
    File,
    /// Of a word that goes on. Only the agent has any that long.
    Part,
    /// So many bytes were passed on and may come again: a `u32`.
    Credit,
    /// Nobody is at this end of the number any more.
    Over,
    /// This one and its content never change.
    Hello,
}

impl Kind {
    const ALL: [(u8, Self); 9] = [
        (0, Self::Stdin),
        (1, Self::Stdout),
        (2, Self::Stderr),
        (3, Self::Word),
        (4, Self::File),
        (5, Self::Part),
        (6, Self::Credit),
        (7, Self::Over),
        (255, Self::Hello),
    ];

    fn of(byte: u8) -> Option<Self> {
        Self::ALL.iter().find(|(is, _)| *is == byte).map(|(_, kind)| *kind)
    }

    fn byte(self) -> u8 {
        Self::ALL.iter().find(|(_, kind)| *kind == self).map_or(255, |(byte, _)| *byte)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Piece {
    pub number: u32,
    pub kind: Kind,
    pub content: Vec<u8>,
}

impl fmt::Debug for Piece {
    /// Without what is in it: that is somebody's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} of {}, {} bytes", self.kind, self.number, self.content.len())
    }
}

/// Puts a piece into `to`, in the place of what was there. Its content has [`MOST`] bytes at most.
pub fn put(to: &mut Vec<u8>, number: u32, kind: Kind, content: &[u8]) {
    let length = u32::try_from(content.len()).unwrap_or(u32::MAX);
    debug_assert!(content.len() <= MOST);
    to.clear();
    to.extend_from_slice(&number.to_be_bytes());
    to.push(kind.byte());
    to.extend_from_slice(&length.to_be_bytes()[1..]);
    to.extend_from_slice(content);
}

/// What a head says: the number, the kind, and how much follows.
fn head(bytes: [u8; HEAD]) -> io::Result<(u32, Kind, usize)> {
    let [n0, n1, n2, n3, kind, l0, l1, l2] = bytes;
    let length = u32::from_be_bytes([0, l0, l1, l2]) as usize;
    let kind = Kind::of(kind).filter(|_| length <= MOST).ok_or(io::ErrorKind::InvalidData)?;
    Ok((u32::from_be_bytes([n0, n1, n2, n3]), kind, length))
}

/// Waits for the next piece and does nothing else meanwhile. `None`: nobody writes any more.
pub fn read(from: &mut impl BufRead) -> io::Result<Option<Piece>> {
    if from.fill_buf()?.is_empty() {
        return Ok(None);
    }
    let mut bytes = [0; HEAD];
    from.read_exact(&mut bytes)?;
    let (number, kind, length) = head(bytes)?;
    let mut content = vec![0; length];
    from.read_exact(&mut content)?;
    Ok(Some(Piece { number, kind, content }))
}

/// Reads one piece after the other. Nothing is lost when a call is dropped before it has one.
pub struct Reader<R> {
    from: R,
    buffer: Vec<u8>,
    start: usize,
    end: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub fn new(from: R) -> Self {
        Self { from, buffer: vec![0; READ], start: 0, end: 0 }
    }

    /// The next piece. `None`: nobody writes any more. An error: what comes is none.
    pub async fn next(&mut self) -> io::Result<Option<Piece>> {
        loop {
            if let Some(piece) = self.take()? {
                return Ok(Some(piece));
            }
            if !self.more().await? {
                return if self.start == self.end { Ok(None) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
            }
        }
    }

    /// Passes over everything before `what`, which is the beginning of a piece. `false`: it does not come.
    pub async fn pass_to(&mut self, what: &[u8]) -> io::Result<bool> {
        loop {
            let here = &self.buffer[self.start..self.end];
            if let Some(at) = here.windows(what.len()).position(|bytes| bytes == what) {
                self.start += at;
                return Ok(true);
            }
            // It may have begun already.
            self.start = self.start.max((self.end + 1).saturating_sub(what.len()));
            if !self.more().await? {
                return Ok(false);
            }
        }
    }

    fn take(&mut self) -> io::Result<Option<Piece>> {
        let here = &self.buffer[self.start..self.end];
        let Some((bytes, rest)) = here.split_first_chunk::<HEAD>() else { return Ok(None) };
        let (number, kind, length) = head(*bytes)?;
        let Some(content) = rest.get(..length) else { return Ok(None) };
        let piece = Piece { number, kind, content: content.to_vec() };
        self.start += HEAD + length;
        Ok(Some(piece))
    }

    /// Reads on. `false`: that was all.
    async fn more(&mut self) -> io::Result<bool> {
        if self.start > 0 {
            self.buffer.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        // There is room: what is there is less than one piece.
        let read = self.from.read(&mut self.buffer[self.end..]).await?;
        self.end += read;
        Ok(read > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T, E: fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn bytes(number: u32, kind: Kind, content: &[u8]) -> Vec<u8> {
        let mut to = b"something older".to_vec();
        put(&mut to, number, kind, content);
        to
    }

    /// Gives what it has in steps of `step` bytes.
    fn reader(all: &[u8], step: usize) -> Reader<impl AsyncRead + Unpin + use<>> {
        let (from, mut to) = tokio::io::duplex(step);
        let all = all.to_vec();
        tokio::spawn(async move { tokio::io::AsyncWriteExt::write_all(&mut to, &all).await });
        Reader::new(from)
    }

    #[tokio::test]
    async fn what_was_written_is_read_however_it_is_cut() {
        let pieces = [
            (0, Kind::Hello, vec![7; 20]),
            (1, Kind::Word, b"{}".to_vec()),
            (u32::MAX, Kind::Stdout, vec![1; MOST]),
            (3, Kind::Over, Vec::new()),
            (4, Kind::File, vec![0; MOST]),
            (5, Kind::Credit, 65_536_u32.to_be_bytes().to_vec()),
        ];
        let all: Vec<u8> = pieces.iter().flat_map(|(number, kind, content)| bytes(*number, *kind, content)).collect();
        assert_eq!(bytes(4, Kind::File, &vec![0; MOST]).len(), WHOLE);
        for step in [1, 7, 4096, 1 << 20] {
            let mut reader = reader(&all, step);
            for (number, kind, content) in &pieces {
                let wanted = Piece { number: *number, kind: *kind, content: content.clone() };
                assert_eq!(ok(reader.next().await), Some(wanted), "in steps of {step}");
            }
            assert_eq!(ok(reader.next().await), None);
        }
        let mut waits = all.as_slice();
        for (number, kind, content) in pieces {
            assert_eq!(ok(read(&mut waits)), Some(Piece { number, kind, content }));
        }
        assert_eq!(ok(read(&mut waits)), None);
    }

    #[tokio::test]
    async fn what_is_no_piece_is_an_error() {
        let long = [0, 0, 0, 1, 1, 0, 0x10, 0];
        for (what, all) in [
            ("a kind that nobody knows", vec![0, 0, 0, 1, 9, 0, 0, 0]),
            ("one that is too long", [&long[..], &[0; WHOLE]].concat()),
            ("half a head", vec![0, 0, 0]),
            ("less than it says", vec![0, 0, 0, 1, 1, 0, 0, 5, 1, 2]),
        ] {
            assert!(reader(&all, 1 << 20).next().await.is_err() && read(&mut all.as_slice()).is_err(), "{what}");
        }
    }

    #[tokio::test]
    async fn an_answer_is_found_after_whatever_came_before_it() {
        let hello = bytes(0, Kind::Hello, &[7; 20]);
        // Half of a piece whose first half somebody else has read, and one that looks like the beginning of the answer.
        for before in [0, 1, 27, 4095, 16_384, 100_000] {
            let mut all: Vec<u8> = (0..before).map(|n| (n % 251) as u8).collect();
            all.extend_from_slice(&hello[..20]);
            all.extend_from_slice(&hello);
            all.extend_from_slice(&bytes(1, Kind::Over, &[]));
            for step in [1, 4096, 1 << 20] {
                let mut reader = reader(&all, step);
                assert!(ok(reader.pass_to(&hello[..24]).await), "after {before} in steps of {step}");
                assert_eq!(ok(reader.next().await).map(|piece| piece.content), Some(vec![7; 20]));
                assert_eq!(ok(reader.next().await).map(|piece| piece.kind), Some(Kind::Over));
            }
        }
        assert!(!ok(reader(&[0; 50_000], 4096).pass_to(&hello[..24]).await), "it never comes");
    }
}
