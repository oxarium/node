//! New content on its way into the storage, and which of the old content is still there.
//!
//! Blocks are sealed into a pack in memory; a full one is sent by another thread while the next is
//! filled. So a pack never touches the server's disk, and never more than [`BUFFERS`] take memory.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::Scope;

use super::list::{self, Block};
use super::object::{HEADER, Key, Kind, SALT, Sealer};
use super::store::{Body, Store};
use super::{Error, Id};

/// From this length on a pack is full.
const FULL: usize = 8 << 20;
/// How many packs are filled and sent at the same time.
const BUFFERS: usize = 3;
pub const PREFIX: &str = "packs/";

/// A pack by the backup that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    pub backup: Id,
    number: u32,
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}/{:06}", self.backup, self.number)
    }
}

impl Name {
    /// Of `packs/<backup id>/<n>`.
    pub fn of(text: &str) -> Option<Self> {
        let (backup, number) = text.strip_prefix(PREFIX)?.split_once('/')?;
        let name = Self { backup: backup.parse().ok()?, number: number.parse().ok()? };
        // One name for each pack, and no other that means the same.
        (name.to_string() == text).then_some(name)
    }
}

struct Known {
    name: Name,
    salt: [u8; SALT],
    /// It is in the storage as a whole, and what lies in it may stay there.
    usable: bool,
    bytes: u32,
    used: u64,
}

/// Every pack that a run comes across, under one number for the whole run.
#[derive(Default)]
pub struct Packs {
    /// What the storage has: their lengths.
    there: HashMap<Name, u32>,
    all: Vec<Known>,
    numbers: HashMap<Name, u32>,
}

impl Packs {
    /// Something that the storage has below [`PREFIX`].
    pub fn found(&mut self, name: Name, bytes: u64) {
        self.there.insert(name, u32::try_from(bytes).unwrap_or(0));
    }

    /// What is in this pack is to be sent once more: it is not there as a whole, or it is hardly used.
    pub fn give_up(&mut self, name: Name) {
        self.there.remove(&name);
    }

    pub fn has(&self, name: Name, bytes: u64) -> bool {
        self.there.get(&name).is_some_and(|there| u64::from(*there) == bytes)
    }

    fn add(&mut self, name: Name, salt: [u8; SALT], bytes: Option<u32>) -> Result<u32, Error> {
        let number =
            u32::try_from(self.all.len() + 1).map_err(|e| Error::disk("too many packs", std::io::Error::other(e)))?;
        self.all.push(Known { name, salt, usable: bytes.is_some(), bytes: bytes.unwrap_or(0), used: 0 });
        self.numbers.insert(name, number);
        Ok(number)
    }

    /// The number of a pack that an older list names. `0`: nothing in it can be used.
    pub fn number(&mut self, pack: &list::Pack) -> Result<u32, Error> {
        let (Some(name), Ok(salt)) = (Name::of(&pack.name), <[u8; SALT]>::try_from(pack.salt.as_slice())) else {
            return Ok(0);
        };
        let number = match self.numbers.get(&name) {
            Some(number) => *number,
            None => self.add(name, salt, self.there.get(&name).copied())?,
        };
        Ok(if self.all[number as usize - 1].usable { number } else { 0 })
    }

    /// As it stands in a list that calls it `there`.
    pub fn entry(&self, number: u32, there: u32) -> list::Pack {
        let known = &self.all[number as usize - 1];
        list::Pack { number: there, name: known.name.to_string(), salt: known.salt.to_vec() }
    }

    pub fn use_block(&mut self, block: &Block) {
        self.all[block.pack as usize - 1].used += u64::from(block.sealed);
    }

    /// Those of which something is used, by their names.
    pub fn used(&self) -> Vec<(Name, u32, u64)> {
        let used = self.all.iter().filter(|known| known.used > 0).map(|known| (known.name, known.bytes, known.used));
        let mut used: Vec<_> = used.collect();
        used.sort_unstable();
        used
    }

    pub fn len(&self) -> usize {
        self.all.len()
    }
}

/// A pack that is filled.
struct Open {
    number: u32,
    sealer: Sealer,
    bytes: Vec<u8>,
}

type Sent = Result<Vec<u8>, Error>;

/// Puts new blocks into packs and sends them.
pub struct Writer<'a> {
    key: &'a Key,
    backup: Id,
    count: u32,
    open: Option<Open>,
    full: Sender<(String, Vec<u8>)>,
    sent: Receiver<Sent>,
    /// Packs that are being sent.
    under_way: usize,
    /// What this run has sent.
    pub bytes: u64,
}

impl<'a> Writer<'a> {
    /// Its threads end when it is dropped.
    pub fn new<'scope>(key: &'a Key, backup: Id, store: &'scope dyn Store, scope: &'scope Scope<'scope, '_>) -> Self
    where
        'a: 'scope,
    {
        let (full, packs) = channel::<(String, Vec<u8>)>();
        let (done, sent) = channel();
        let packs = std::sync::Arc::new(Mutex::new(packs));
        for _ in 1..BUFFERS {
            let (packs, done) = (packs.clone(), done.clone());
            scope.spawn(move || {
                loop {
                    let next = packs.lock().map(|packs| packs.recv());
                    let Ok(Ok((name, bytes))) = next else { return };
                    let stored = store.put(&name, Body::Bytes(&bytes)).map_err(|e| Error::store(&name, e));
                    if done.send(stored.map(|()| bytes)).is_err() {
                        return;
                    }
                }
            });
        }
        Self { key, backup, count: 0, open: None, full, sent, under_way: 0, bytes: 0 }
    }

    /// Waits for a pack to be stored. Its memory is free again.
    fn stored(&mut self) -> Result<Vec<u8>, Error> {
        self.under_way -= 1;
        self.sent.recv().map_err(|e| Error::disk("sending a pack", std::io::Error::other(e)))?
    }

    fn begin(&mut self, packs: &mut Packs) -> Result<Open, Error> {
        let mut bytes =
            if self.under_way + 1 < BUFFERS { Vec::with_capacity(FULL + (1 << 20)) } else { self.stored()? };
        self.count += 1;
        let name = Name { backup: self.backup, number: self.count };
        let sealer = Sealer::new(self.key, Kind::Pack, &name.to_string()).map_err(|e| Error::disk("a pack", e))?;
        bytes.clear();
        bytes.extend_from_slice(sealer.header());
        Ok(Open { number: packs.add(name, sealer.salt, Some(0))?, sealer, bytes })
    }

    /// Takes a block of content. Where it lies then.
    pub fn put(&mut self, packs: &mut Packs, content: &[u8], sha256: Vec<u8>) -> Result<Block, Error> {
        let mut open = match self.open.take() {
            Some(open) => open,
            None => self.begin(packs)?,
        };
        let place = open.bytes.len();
        let sealed = open.sealer.seal(content, false, 0, &mut open.bytes).map_err(|e| Error::disk("a block", e))?;
        // None of them is longer than a few MiB.
        let short = |length: usize| u32::try_from(length).unwrap_or(u32::MAX);
        let (place, sealed, length) = (short(place), short(sealed), short(content.len()));
        let block = Block { skipped: 0, pack: open.number, place, sealed, length, sha256 };
        if open.bytes.len() >= FULL {
            self.close(packs, open)?;
        } else {
            self.open = Some(open);
        }
        Ok(block)
    }

    fn close(&mut self, packs: &mut Packs, open: Open) -> Result<(), Error> {
        let known = &mut packs.all[open.number as usize - 1];
        known.bytes = u32::try_from(open.bytes.len()).unwrap_or(u32::MAX);
        self.bytes += open.bytes.len() as u64;
        let name = known.name.to_string();
        self.under_way += 1;
        self.full
            .send((name, open.bytes))
            .map_err(|_| Error::disk("sending a pack", std::io::Error::other("nobody does it")))
    }

    /// Everything that was put is stored.
    pub fn finish(&mut self, packs: &mut Packs) -> Result<(), Error> {
        if let Some(open) = self.open.take_if(|open| open.bytes.len() > HEADER) {
            self.close(packs, open)?;
        }
        while self.under_way > 0 {
            self.stored()?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_pack_has_one_name() {
        let backup = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";
        for number in ["000001", "999999", "1000000"] {
            let text = format!("packs/{backup}/{number}");
            assert_eq!(Name::of(&text).unwrap().to_string(), text);
        }
        for wrong in ["1", "0000001", "+00001", "", "00000a"] {
            assert!(Name::of(&format!("packs/{backup}/{wrong}")).is_none(), "{wrong}");
        }
        assert!(Name::of("packs/x/000001").is_none() && Name::of(&format!("{backup}/000001")).is_none());
    }
}
