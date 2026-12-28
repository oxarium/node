//! What is in a file, in blocks: the ones that it had when the last list was made, as far as they are
//! still the same, and new ones.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

use nix::errno::Errno;
use nix::unistd::{Whence, lseek};
use ring::digest::{SHA256, digest};

use super::Error;
use super::list::Block;
use super::object::PART;

/// New content is cut into blocks that end at multiples of this, ...
const NEW: u64 = 1 << 20;
/// ... and what has changed in a file at multiples of this: it will change again.
const CHANGED: u64 = 64 << 10;
/// A larger file gets longer blocks, so that none has many more than this.
const COUNT: u64 = 1 << 18;
/// A shorter hole is read as the zeros it is.
const HOLE: u64 = 64 << 10;

pub fn sha256(content: &[u8]) -> Vec<u8> {
    digest(&SHA256, content).as_ref().to_vec()
}

/// A block of a file as it is now.
pub enum Now<'a> {
    /// As it was. Its content was read and is this.
    Same(Block, &'a [u8]),
    /// The content, and its SHA-256.
    New(&'a [u8], Vec<u8>),
}

/// The blocks that the file had, with their places.
pub type Had<'a> = dyn FnMut() -> Result<Option<(u64, Block)>, Error> + 'a;

/// Reads a file of this size. `in_place`: it is the file that had these blocks, not another one that
/// took its name. Returns the size that it really had: it may get shorter meanwhile.
pub fn read(
    file: &File,
    size: u64,
    in_place: bool,
    had: &mut Had<'_>,
    buffer: &mut Vec<u8>,
    each: &mut dyn FnMut(u64, Now<'_>) -> Result<(), Error>,
) -> Result<u64, Error> {
    let changed = CHANGED.max((size / COUNT).next_power_of_two()).min(PART as u64);
    let new = NEW.max(changed);
    let mut next = had()?;
    let mut at = 0;
    while at < size {
        let Some(data) = data_from(file, at, size)? else {
            // A hole, or the end of a file that has got shorter.
            let length = file.metadata().map_err(|e| Error::disk("reading a file", e))?.len();
            return Ok(size.min(length));
        };
        at = data;
        while next.as_ref().is_some_and(|(place, _)| *place < at) {
            next = had()?;
        }
        if let Some((_, block)) = next.take_if(|(place, _)| *place == at) {
            next = had()?;
            let end = at + u64::from(block.length);
            // The short end of a file that has grown since goes into one block with what was added.
            let grown = next.is_none() && end < size && u64::from(block.length) < changed;
            if end <= size && !grown {
                if fill(file, at, block.length as usize, buffer)? < block.length as usize {
                    return rest(at, buffer, each);
                }
                let hash = sha256(buffer);
                if hash == block.sha256 {
                    each(at, Now::Same(block, buffer))?;
                } else if in_place {
                    let mut left = buffer.as_slice();
                    while !left.is_empty() {
                        let length = left.len().min((changed - at % changed) as usize);
                        let (piece, after) = left.split_at(length);
                        each(at, Now::New(piece, sha256(piece)))?;
                        (left, at) = (after, at + length as u64);
                    }
                } else {
                    each(at, Now::New(buffer, hash))?;
                }
                at = end;
                continue;
            }
        }
        // Up to where an old block begins: from there on they may be the same again.
        let border = next.as_ref().map_or(size, |(place, _)| *place);
        let end = (at + new - at % new).min(border).min(size);
        let end = data_until(file, at, end)?;
        let length = (end - at) as usize;
        if fill(file, at, length, buffer)? < length {
            return rest(at, buffer, each);
        }
        each(at, Now::New(buffer, sha256(buffer)))?;
        at = end;
    }
    Ok(size)
}

/// The file ends inside of what was to be read.
fn rest(at: u64, buffer: &[u8], each: &mut dyn FnMut(u64, Now<'_>) -> Result<(), Error>) -> Result<u64, Error> {
    if !buffer.is_empty() {
        each(at, Now::New(buffer, sha256(buffer)))?;
    }
    Ok(at + buffer.len() as u64)
}

/// Reads this many bytes, or as many as there are. Returns how many.
pub fn fill(file: &File, at: u64, length: usize, buffer: &mut Vec<u8>) -> Result<usize, Error> {
    buffer.resize(length, 0);
    let mut read = 0;
    while read < length {
        match file.read_at(&mut buffer[read..], at + read as u64) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::disk("reading a file", e)),
        }
    }
    buffer.truncate(read);
    Ok(read)
}

fn seek(file: &File, at: u64, whence: Whence) -> Result<Option<u64>, Error> {
    let from = i64::try_from(at).map_err(|e| Error::disk("a very large file", io::Error::other(e)))?;
    match lseek(file, from, whence) {
        Ok(found) => Ok(Some(u64::try_from(found).unwrap_or(at))),
        // Nothing but a hole up to the end, or `at` is beyond it.
        Err(Errno::ENXIO) => Ok(None),
        // A file system that does not know about holes.
        Err(Errno::EINVAL) if matches!(whence, Whence::SeekData) => Ok(Some(at)),
        Err(Errno::EINVAL) => Ok(Some(u64::MAX)),
        Err(e) => Err(Error::disk("looking for data in a file", e.into())),
    }
}

/// Where data goes on. `None`: there is only a hole up to `size`.
fn data_from(file: &File, at: u64, size: u64) -> Result<Option<u64>, Error> {
    let data = seek(file, at, Whence::SeekData)?.filter(|data| *data < size);
    Ok(data.map(|data| if data - at < HOLE { at } else { data }))
}

/// Up to `end`, or to the hole before it.
fn data_until(file: &File, at: u64, end: u64) -> Result<u64, Error> {
    let mut from = at;
    while from < end {
        let hole = seek(file, from, Whence::SeekHole)?.unwrap_or(end);
        if hole >= end {
            break;
        }
        match seek(file, hole, Whence::SeekData)? {
            Some(data) if data - hole < HOLE => from = data,
            // Somebody may have made it just now.
            _ if hole <= at => break,
            _ => return Ok(hole),
        }
    }
    Ok(end)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::Write;

    use super::*;

    const KIB: u64 = 1 << 10;

    fn noise(length: u64) -> Vec<u8> {
        let mut noise = vec![0; length as usize];
        getrandom::fill(&mut noise).unwrap();
        noise
    }

    /// The places, lengths and whether they are new, and the blocks for the next time.
    type Seen = (Vec<(u64, u64, bool)>, Vec<(u64, Block)>);

    fn look(file: &File, in_place: bool, had: &[(u64, Block)]) -> Seen {
        let (mut seen, mut blocks) = (Vec::new(), Vec::new());
        let size = file.metadata().unwrap().len();
        let mut had = had.iter().cloned();
        let read = read(file, size, in_place, &mut || Ok(had.next()), &mut Vec::new(), &mut |at, now| {
            let (block, content, new) = match now {
                Now::Same(block, content) => (block, content, false),
                Now::New(content, sha256) => {
                    (Block { length: content.len() as u32, sha256, ..Block::default() }, content, true)
                }
            };
            let mut there = vec![0; content.len()];
            file.read_exact_at(&mut there, at).unwrap();
            assert!(there == content && block.sha256 == sha256(content), "at {at}");
            seen.push((at / KIB, content.len() as u64 / KIB, new));
            blocks.push((at, block));
            Ok(())
        });
        assert_eq!(read.unwrap(), size);
        (seen, blocks)
    }

    fn file(content: &[u8]) -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(content).unwrap();
        file
    }

    #[test]
    fn what_has_changed_is_cut_finer_from_then_on() {
        let file = file(&noise(2560 * KIB));
        let (seen, blocks) = look(&file, true, &[]);
        assert_eq!(seen, [(0, 1024, true), (1024, 1024, true), (2048, 512, true)]);
        let (seen, _) = look(&file, true, &blocks);
        assert_eq!(seen, [(0, 1024, false), (1024, 1024, false), (2048, 512, false)]);

        // Another byte than the one there, whatever the noise has.
        let change = |at: u64| {
            let mut byte = [0];
            file.read_exact_at(&mut byte, at).unwrap();
            file.write_all_at(&[!byte[0]], at).unwrap();
        };
        change(1100 * KIB);
        let (seen, blocks) = look(&file, true, &blocks);
        assert_eq!(seen.len(), 18);
        assert!(seen.iter().all(|(at, length, new)| *new == ((1024..2048).contains(at) && *length == 64)));

        // Another file under this name: it is not cut finer, and what is the same is still found.
        change(0);
        let (seen, _) = look(&file, false, &blocks);
        assert_eq!((seen[0], seen.iter().filter(|(_, _, new)| *new).count()), ((0, 1024, true), 1));

        change(1100 * KIB);
        let (seen, _) = look(&file, true, &blocks);
        let new: Vec<_> = seen.iter().filter(|(_, _, new)| *new).map(|(at, length, _)| (*at, *length)).collect();
        assert_eq!((new.len(), new[0], new[16]), (17, (0, 64), (1088, 64)));
    }

    #[test]
    fn a_file_that_grows_sends_what_was_added() {
        let file = file(&noise(100 * KIB));
        let (_, blocks) = look(&file, true, &[]);
        file.write_all_at(&noise(10 * KIB), 100 * KIB).unwrap();
        let (seen, blocks) = look(&file, true, &blocks);
        assert_eq!(seen, [(0, 100, false), (100, 10, true)]);
        // Short ends do not pile up.
        file.write_all_at(&noise(10 * KIB), 110 * KIB).unwrap();
        let (seen, blocks) = look(&file, true, &blocks);
        assert_eq!(seen, [(0, 100, false), (100, 20, true)]);
        file.write_all_at(&noise(3000 * KIB), 120 * KIB).unwrap();
        let (seen, blocks) = look(&file, true, &blocks);
        assert_eq!(seen, [(0, 100, false), (100, 924, true), (1024, 1024, true), (2048, 1024, true), (3072, 48, true)]);
        file.set_len(1100 * KIB).unwrap();
        let (seen, _) = look(&file, true, &blocks);
        assert_eq!(seen, [(0, 100, false), (100, 924, false), (1024, 76, true)]);
    }

    #[test]
    fn a_hole_is_not_read() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(5000 * KIB).unwrap();
        assert!(look(&file, true, &[]).0.is_empty());
        file.write_all_at(&noise(8 * KIB), 300 * KIB).unwrap();
        // After a hole of 12 KiB: one block with it. After one of 1 MiB: another block.
        file.write_all_at(&noise(4 * KIB), 320 * KIB).unwrap();
        file.write_all_at(&noise(100 * KIB), 1344 * KIB).unwrap();
        let (seen, blocks) = look(&file, true, &[]);
        assert_eq!(seen, [(300, 24, true), (1344, 100, true)]);
        assert_eq!(look(&file, true, &blocks).0, [(300, 24, false), (1344, 100, false)]);
        // Data where a hole was, before what was there.
        file.write_all_at(&noise(4 * KIB), 0).unwrap();
        assert_eq!(look(&file, true, &blocks).0, [(0, 4, true), (300, 24, false), (1344, 100, false)]);
    }

    #[test]
    fn a_file_that_gets_shorter_meanwhile_ends_where_it_ends() {
        let file = file(&noise(1500 * KIB));
        let mut lengths = Vec::new();
        let read = read(&file, 9000 * KIB, true, &mut || Ok(None), &mut Vec::new(), &mut |at, now| {
            let Now::New(content, _) = now else { panic!("nothing was there before") };
            lengths.push((at / KIB, content.len() as u64 / KIB));
            Ok(())
        });
        assert_eq!((read.unwrap(), lengths), (1500 * KIB, vec![(0, 1024), (1024, 476)]));
    }
}
