//! An object of a set (app-backups.md, "An object"): 48 bytes in the clear, then parts sealed with
//! ChaCha20-Poly1305. Its key comes from the set's key, a salt of its own and its name, so what was
//! changed, moved, swapped, cut off or stored under another name does not open.

use std::fmt;
use std::io::{self, Read, Write};

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use zeroize::Zeroizing;

use super::Error;

const MAGIC: [u8; 4] = *b"OXAB";
/// What this code writes and reads.
const FORMAT: u8 = 1;
pub const HEADER: usize = 48;
pub const SALT: usize = 32;
const TAG: usize = 16;
/// The content of a part, at most.
pub const PART: usize = 4 << 20;
/// A sealed part, at most: how its content is stored, the content, the tag.
const SEALED: usize = 1 + PART + TAG;
/// How the content of a part is stored.
const PLAIN: u8 = 0;
const ZSTD: u8 = 1;
const LEVEL: i32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Pack = 1,
    List = 2,
    Summary = 3,
}

/// The key of a set.
pub struct Key {
    bytes: Zeroizing<[u8; 32]>,
    id: [u8; 8],
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(…)")
    }
}

/// How much is derived, for `ring`.
struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

impl Key {
    pub fn new(bytes: [u8; 32]) -> Self {
        let named = Zeroizing::new([b"oxarium app backup key v1\0".as_slice(), &bytes].concat());
        let mut id = [0; 8];
        id.copy_from_slice(&digest(&SHA256, &named).as_ref()[..8]);
        Self { bytes: Zeroizing::new(bytes), id }
    }

    fn header(&self, kind: Kind, salt: &[u8; SALT]) -> [u8; HEADER] {
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(&MAGIC);
        header[4] = FORMAT;
        header[5] = kind as u8;
        header[8..16].copy_from_slice(&self.id);
        header[16..].copy_from_slice(salt);
        header
    }

    /// The object's own key.
    fn cipher(&self, salt: &[u8], name: &str) -> io::Result<LessSafeKey> {
        let broken = |_| io::Error::other("no key for an object");
        let mut key = Zeroizing::new([0; 32]);
        let secret = Salt::new(HKDF_SHA256, salt).extract(self.bytes.as_slice());
        let info = [b"oxarium app backup v1\0".as_slice(), name.as_bytes()];
        let length = Length(CHACHA20_POLY1305.key_len());
        secret.expand(&info, length).map_err(broken)?.fill(key.as_mut_slice()).map_err(broken)?;
        Ok(LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key.as_slice()).map_err(broken)?))
    }

    /// Numbers that nobody without the key knows, for one purpose always the same ones.
    pub fn numbers(&self, purpose: &[u8], count: usize) -> io::Result<Vec<u64>> {
        let broken = |_| io::Error::other("no numbers from a key");
        let mut bytes = Zeroizing::new(vec![0; 8 * count]);
        let secret = Salt::new(HKDF_SHA256, &[]).extract(self.bytes.as_slice());
        let (purpose, length) = ([purpose], Length(bytes.len()));
        secret.expand(&purpose, length).map_err(broken)?.fill(&mut bytes).map_err(broken)?;
        let (numbers, _) = bytes.as_chunks();
        Ok(numbers.iter().map(|eight| u64::from_be_bytes(*eight)).collect())
    }
}

fn nonce(place: u64, last: bool) -> Nonce {
    let mut nonce = [0; 12];
    nonce[0] = u8::from(last);
    nonce[4..].copy_from_slice(&place.to_be_bytes());
    Nonce::assume_unique_for_key(nonce)
}

/// Seals the parts of one object.
pub struct Sealer {
    cipher: LessSafeKey,
    header: [u8; HEADER],
    pub salt: [u8; SALT],
    zstd: zstd::bulk::Compressor<'static>,
}

impl Sealer {
    pub fn new(key: &Key, kind: Kind, name: &str) -> io::Result<Self> {
        let mut salt = [0; SALT];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(format!("no randomness: {e}")))?;
        let (cipher, header) = (key.cipher(&salt, name)?, key.header(kind, &salt));
        Ok(Self { cipher, header, salt, zstd: zstd::bulk::Compressor::new(LEVEL)? })
    }

    /// What the object begins with.
    pub fn header(&self) -> &[u8; HEADER] {
        &self.header
    }

    /// Appends a sealed part to `out`, which begins `before` bytes into the object. Returns its length.
    pub fn seal(&mut self, content: &[u8], last: bool, before: u64, out: &mut Vec<u8>) -> io::Result<usize> {
        if content.len() > PART {
            return Err(io::Error::other("a part is too long"));
        }
        let start = out.len();
        out.push(ZSTD);
        // With no more room than the content takes: what does not get smaller is stored as it is.
        out.resize(start + 1 + content.len(), 0);
        match self.zstd.compress_to_buffer(content, &mut out[start + 1..]) {
            Ok(length) if length < content.len() => out.truncate(start + 1 + length),
            _ => {
                out[start] = PLAIN;
                out[start + 1..].copy_from_slice(content);
            }
        }
        let place = before + start as u64;
        let sealed =
            self.cipher.seal_in_place_separate_tag(nonce(place, last), Aad::from(&self.header), &mut out[start..]);
        out.extend_from_slice(sealed.map_err(|_| io::Error::other("a part could not be sealed"))?.as_ref());
        Ok(out.len() - start)
    }
}

/// Opens the parts of one object.
pub struct Opener {
    cipher: LessSafeKey,
    header: [u8; HEADER],
    name: String,
}

impl Opener {
    /// For the object with this header. What it says is checked before anything is opened.
    pub fn new(key: &Key, kind: Kind, name: &str, header: &[u8; HEADER]) -> Result<Self, Error> {
        let object = || name.to_owned();
        if header[..4] != MAGIC || header[4] == 0 {
            return Err(Error::NotABackup { object: object() });
        }
        if header[4] > FORMAT {
            return Err(Error::LaterFormat { object: object(), format: header[4] });
        }
        if header[8..16] != key.id {
            return Err(Error::WrongKey { object: object() });
        }
        if header[5] != kind as u8 || header[6..8] != [0, 0] {
            return Err(Error::Damaged { object: object(), place: 0 });
        }
        let cipher = key.cipher(&header[16..], name).map_err(|e| Error::disk("the key of an object", e))?;
        Ok(Self { cipher, header: *header, name: object() })
    }

    /// For the object with this salt, whose header nobody has read.
    pub fn with_salt(key: &Key, kind: Kind, name: &str, salt: &[u8; SALT]) -> Result<Self, Error> {
        Self::new(key, kind, name, &key.header(kind, salt))
    }

    /// Opens a part where it lies and puts its content, of `length` at most, into `content`. Nothing is
    /// unpacked before the part has turned out to be what was sealed.
    pub fn open(
        &self,
        place: u64,
        last: bool,
        sealed: &mut [u8],
        content: &mut Vec<u8>,
        length: usize,
    ) -> Result<(), Error> {
        let damaged = || Error::Damaged { object: self.name.clone(), place };
        let opened = self.cipher.open_in_place(nonce(place, last), Aad::from(&self.header), sealed);
        let (stored_as, stored) = opened.map_err(|_| damaged())?.split_first().ok_or_else(damaged)?;
        content.clear();
        match *stored_as {
            PLAIN if stored.len() <= length => content.extend_from_slice(stored),
            ZSTD => {
                let unpacked = unpacked(stored).filter(|unpacked| *unpacked <= length).ok_or_else(damaged)?;
                content.resize(unpacked, 0);
                let done = zstd::bulk::decompress_to_buffer(stored, content.as_mut_slice());
                done.ok().filter(|done| *done == unpacked).ok_or_else(damaged)?;
            }
            _ => return Err(damaged()),
        }
        Ok(())
    }
}

/// How long the content of a zstd frame is. `None`: it is not one frame that says so, or it asks for
/// more memory than a part has.
fn unpacked(stored: &[u8]) -> Option<usize> {
    use zstd::zstd_safe::{FrameHeaderStatus, find_frame_compressed_size, get_frame_header};
    // Not one of those that are skipped.
    if !stored.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || find_frame_compressed_size(stored) != Ok(stored.len()) {
        return None;
    }
    let Ok(FrameHeaderStatus::Complete(header)) = get_frame_header(stored) else { return None };
    // A length that is not known is the largest number there is.
    let (length, window) = (usize::try_from(header.frameContentSize).ok()?, header.windowSize);
    (length <= PART && window <= PART as u64 && header.dictID == 0).then_some(length)
}

/// In the length of a part: it is the last one.
const LAST: u32 = 1 << 31;

/// Writes a list or a summary: what is written to it goes into parts, each with its length before it.
/// Without [`Writer::finish`] the object is cut off, and nobody accepts it.
pub struct Writer<W> {
    inner: W,
    sealer: Sealer,
    content: Vec<u8>,
    sealed: Vec<u8>,
    written: u64,
    /// How much content makes a part.
    part: usize,
}

impl<W: Write> Writer<W> {
    pub fn new(mut inner: W, key: &Key, kind: Kind, name: &str, part: usize) -> io::Result<Self> {
        let sealer = Sealer::new(key, kind, name)?;
        inner.write_all(sealer.header())?;
        let written = HEADER as u64;
        Ok(Self { inner, sealer, content: Vec::new(), sealed: Vec::new(), written, part: part.min(PART) })
    }

    /// Something that must not be torn into two parts.
    pub fn whole(&mut self, content: &[u8]) -> io::Result<()> {
        if !self.content.is_empty() && self.content.len() + content.len() > self.part {
            self.close(false)?;
        }
        self.content.extend_from_slice(content);
        Ok(())
    }

    fn close(&mut self, last: bool) -> io::Result<()> {
        self.sealed.clear();
        let length = self.sealer.seal(&self.content, last, self.written + 4, &mut self.sealed)?;
        let length = u32::try_from(length).map_err(io::Error::other)?;
        self.inner.write_all(&(length | if last { LAST } else { 0 }).to_be_bytes())?;
        self.inner.write_all(&self.sealed)?;
        self.written += 4 + u64::from(length);
        self.content.clear();
        Ok(())
    }

    /// The last part. Returns what was written to, and the object's length.
    pub fn finish(mut self) -> io::Result<(W, u64)> {
        self.close(true)?;
        self.inner.flush()?;
        Ok((self.inner, self.written))
    }
}

/// Anything, torn where a part is full.
impl<W: Write> Write for Writer<W> {
    fn write(&mut self, content: &[u8]) -> io::Result<usize> {
        if self.content.len() >= self.part {
            self.close(false)?;
        }
        let some = content.len().min(self.part - self.content.len());
        self.content.extend_from_slice(&content[..some]);
        Ok(some)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads a list or a summary. Gives out nothing of a part before it was opened. Its errors are
/// [`Error`]s, also as a [`Read`].
pub struct Reader<R> {
    inner: R,
    opener: Opener,
    place: u64,
    sealed: Vec<u8>,
    content: Vec<u8>,
    read: usize,
    ended: bool,
}

impl<R: Read> Reader<R> {
    pub fn new(mut inner: R, key: &Key, kind: Kind, name: &str) -> Result<Self, Error> {
        let mut header = [0; HEADER];
        inner.read_exact(&mut header).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => Error::NotABackup { object: name.to_owned() },
            _ => Error::disk(name, e),
        })?;
        let opener = Opener::new(key, kind, name, &header)?;
        let place = HEADER as u64;
        Ok(Self { inner, opener, place, sealed: Vec::new(), content: Vec::new(), read: 0, ended: false })
    }

    fn damaged(&self) -> Error {
        Error::Damaged { object: self.opener.name.clone(), place: self.place }
    }

    fn exactly(&mut self, length: usize) -> Result<(), Error> {
        self.sealed.resize(length, 0);
        self.inner.read_exact(&mut self.sealed).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => self.damaged(),
            _ => Error::disk(&self.opener.name, e),
        })
    }

    /// Opens the next part. `false`: that was the last one, and nothing follows it.
    fn part(&mut self) -> Result<bool, Error> {
        if self.ended {
            let mut more = Vec::new();
            let more = self.inner.by_ref().take(1).read_to_end(&mut more);
            return match more.map_err(|e| Error::disk(&self.opener.name, e))? {
                0 => Ok(false),
                _ => Err(self.damaged()),
            };
        }
        self.exactly(4)?;
        let length = self.sealed.iter().fold(0, |length: u32, b| length << 8 | u32::from(*b));
        let (last, length) = (length & LAST != 0, (length & !LAST) as usize);
        if !(1 + TAG..=SEALED).contains(&length) {
            return Err(self.damaged());
        }
        self.exactly(length)?;
        self.opener.open(self.place + 4, last, &mut self.sealed, &mut self.content, PART)?;
        self.place += 4 + length as u64;
        self.read = 0;
        self.ended = last;
        Ok(true)
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.read == self.content.len() {
            if out.is_empty() || !self.part()? {
                return Ok(0);
            }
        }
        let some = out.len().min(self.content.len() - self.read);
        out[..some].copy_from_slice(&self.content[self.read..self.read + some]);
        self.read += some;
        Ok(some)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const NAME: &str = "lists/0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";

    fn key() -> Key {
        Key::new([7; 32])
    }

    fn write(content: &[u8], part: usize) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), &key(), Kind::List, NAME, part).unwrap();
        writer.write_all(content).unwrap();
        let (object, length) = writer.finish().unwrap();
        assert_eq!(object.len() as u64, length);
        object
    }

    fn read(object: &[u8]) -> Result<Vec<u8>, Error> {
        let mut content = Vec::new();
        let mut reader = Reader::new(object, &key(), Kind::List, NAME)?;
        reader.read_to_end(&mut content).map_err(|e| Error::disk("an object", e))?;
        Ok(content)
    }

    #[test]
    fn what_was_written_is_read_in_parts_of_any_length() {
        let content: Vec<u8> = (0..10_000u32).flat_map(|n| (n / 7).to_le_bytes()).collect();
        for part in [1000, 4000, 40_000, 1 << 20] {
            for some in [&content[..], &content[..part.min(content.len())], &content[..1], &[]] {
                assert_eq!(read(&write(some, part)).unwrap(), some, "in parts of {part}");
            }
        }
    }

    #[test]
    fn what_does_not_get_smaller_is_stored_as_it_is() {
        let mut noise = vec![0; 5000];
        getrandom::fill(&mut noise).unwrap();
        // The header; a length, how it is stored, the content and the tag.
        assert_eq!(write(&noise, 1 << 20).len(), HEADER + 4 + 1 + 5000 + TAG);
        assert!(write(&[0; 5000], 1 << 20).len() < 150);
    }

    /// Frames that a later release may not write, since a reader of today could not hold them.
    #[test]
    fn a_frame_says_its_length_and_asks_for_no_more_than_a_part() {
        let content = b"the same again ".repeat(1000);
        let frame = zstd::bulk::compress(&content, 1).unwrap();
        assert_eq!(unpacked(&frame), Some(content.len()));
        assert_eq!(unpacked(&[&frame[..], &frame[..]].concat()), None, "two frames");
        assert_eq!(unpacked(&frame[..frame.len() - 1]), None, "cut off");
        assert_eq!(unpacked(b""), None);
        // By hand, RFC 8878: the magic number, what follows, a window, the length, and one raw block of a byte.
        let made = |more: &[u8]| [&[0x28, 0xb5, 0x2f, 0xfd][..], more, &[9, 0, 0, b'x']].concat();
        assert_eq!(unpacked(&made(&[0b1000_0000, 12 << 3, 1, 0, 0, 0])), Some(1), "a window of 4 MiB");
        assert_eq!(unpacked(&made(&[0b1000_0000, 12 << 3 | 1, 1, 0, 0, 0])), None, "a window of 4.5 MiB");
        assert_eq!(unpacked(&made(&[0, 0])), None, "no length");
        assert_eq!(unpacked(&made(&[0b1000_0001, 0, 7, 1, 0, 0, 0])), None, "a dictionary");
        let skipped = [&[0x50, 0x2a, 0x4d, 0x18, 1, 0, 0, 0, b'x'][..], &frame].concat();
        assert_eq!(unpacked(&skipped), None, "something to skip before it");
    }

    #[test]
    fn nothing_changed_moved_or_cut_off_opens() {
        let content = [b"of one part".repeat(9), b"of another".repeat(11), b"of the last".repeat(9)].concat();
        let object = write(&content, 99);
        for at in 0..object.len() {
            let mut changed = object.clone();
            changed[at] ^= 1;
            assert!(read(&changed).is_err(), "byte {at} changed");
            assert!(read(&object[..at]).is_err(), "cut off at {at}");
        }
        assert!(matches!(read(&[&object[..], b"x"].concat()), Err(Error::Damaged { .. })));
        assert!(matches!(read(b""), Err(Error::NotABackup { .. })));
        // One part taken out: the ones after it lie at another place. Each has its length before it.
        let length = |at: usize| 4 + (u32::from_be_bytes(object[at..at + 4].try_into().unwrap()) & !LAST) as usize;
        let second = HEADER + length(HEADER);
        let without = [&object[..second], &object[second + length(second)..]].concat();
        assert!(matches!(read(&without), Err(Error::Damaged { place, .. }) if place == second as u64 + 4));
    }

    #[test]
    fn an_object_opens_with_its_key_under_its_name_and_as_what_it_is() {
        let object = write(b"content", 99);
        let other =
            |key: &Key, kind, name| Reader::new(&object[..], key, kind, name).and_then(|mut r| r.part()).unwrap_err();
        assert!(matches!(other(&Key::new([8; 32]), Kind::List, NAME), Error::WrongKey { .. }));
        assert!(matches!(other(&key(), Kind::Summary, NAME), Error::Damaged { place: 0, .. }));
        assert!(matches!(other(&key(), Kind::List, "lists/another"), Error::Damaged { place: 52, .. }));
        let mut later = object.clone();
        later[4] = 2;
        assert!(matches!(read(&later), Err(Error::LaterFormat { format: 2, .. })));
        later[0] = b'x';
        assert!(matches!(read(&later), Err(Error::NotABackup { .. })));
    }

    #[test]
    fn an_entry_is_never_torn() {
        let mut writer = Writer::new(Vec::new(), &key(), Kind::List, NAME, 100).unwrap();
        for length in [60, 60, 30, 10, 1, 250, 5] {
            writer.whole(&vec![b'e'; length]).unwrap();
        }
        let object = writer.finish().unwrap().0;
        let mut reader = Reader::new(&object[..], &key(), Kind::List, NAME).unwrap();
        let mut parts = Vec::new();
        while reader.part().unwrap() {
            parts.push(reader.content.len());
        }
        assert_eq!(parts, [60, 100, 1, 250, 5]);
    }
}
