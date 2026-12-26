//! The databases of an app in its backup (app-backups.md, "A database in a list"). Each one comes as a
//! stream from its server, as it was when the app stood still. It is read once and goes into packs at
//! once. Of what the last backup has nothing is sent again, wherever it lies by now ([`super::cut`]).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, Read};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::Error;
use super::cut::Cutter;
use super::file::sha256;
use super::list::{self, BLOCKS, Block, Blocks, Entries, Is, Kind, Node, Out, POSTGRES, Takes};
use super::object::{self, Key, Reader};
use super::packs::{self, Packs};

/// The two files of a database: what its dump does not say, and the dump.
pub const ABOUT: &str = "about.json";
pub const DUMP: &str = "dump";
/// So much is read at a time: a pipe holds no more.
const READ: usize = 64 << 10;

/// What the dump of a database does not say.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    /// As `server_version_num`.
    pub server_version: u32,
    /// What it took in its server, its indexes among it.
    pub bytes: u64,
    /// Those that its owner may not create.
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub settings: Vec<Setting>,
}

/// A default that its owner has given the sessions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    pub of: Of,
    pub name: String,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Of {
    Role,
    Database,
    #[serde(rename = "role in database")]
    RoleInDatabase,
}

/// A database on its way out of its server.
pub struct Stream {
    pub about: About,
    pub content: Box<dyn Read>,
}

/// Where a block lies.
struct Place {
    pack: u32,
    place: u32,
    sealed: u32,
    length: u32,
}

/// The blocks that the databases had in the last backup, by their SHA-256. For the longest dump they
/// take about 20 MiB.
#[derive(Default)]
pub struct Known(HashMap<[u8; 32], Place>);

impl Known {
    /// From a list, in a file as it was stored.
    pub fn of(list: File, key: &Key, name: &str, packs: &mut Packs) -> Result<Self, Error> {
        let reader = Reader::new(BufReader::with_capacity(256 << 10, list), key, object::Kind::List, name)?;
        let mut entries = Entries::new(BufReader::with_capacity(64 << 10, reader));
        let (mut known, mut numbers, mut inside) = (HashMap::new(), Vec::new(), false);
        while let Some(is) = entries.entry().map_err(|e| list::error(name, e))? {
            let blocks = match is {
                Is::Pack(pack) => {
                    numbers.push(packs.number(&pack)?);
                    continue;
                }
                Is::Tree(tree) => {
                    inside = tree.kind == POSTGRES;
                    continue;
                }
                Is::Node(node) if inside => node.blocks,
                Is::Blocks(more) if inside => more.blocks,
                _ => continue,
            };
            for Block { pack, place, sealed, length, sha256, .. } in blocks {
                let own = (pack as usize).checked_sub(1).and_then(|own| numbers.get(own)).copied();
                // `0`: that pack is not there any more, or is to go.
                if let (Some(pack @ 1..), Ok(hash)) = (own, <[u8; 32]>::try_from(sha256)) {
                    known.insert(hash, Place { pack, place, sealed, length });
                }
            }
        }
        Ok(Self(known))
    }

    fn get(&self, sha256: &[u8], length: usize) -> Option<Block> {
        let at = self.0.get(sha256).filter(|at| at.length as usize == length)?;
        let Place { pack, place, sealed, length } = *at;
        Some(Block { skipped: 0, pack, place, sealed, length, sha256: sha256.to_vec() })
    }
}

/// Where new blocks go.
pub struct To<'r, 'a> {
    pub known: &'r Known,
    pub packs: &'r mut Packs,
    pub writer: &'r mut packs::Writer<'a>,
}

impl To<'_, '_> {
    pub fn put(&mut self, content: &[u8]) -> Result<Block, Error> {
        let hash = sha256(content);
        match self.known.get(&hash, content.len()) {
            Some(block) => Ok(block),
            None => self.writer.put(self.packs, content, hash),
        }
    }
}

/// A database that was read. How long its dump is, and how many entries with its blocks stand among
/// those of all databases: its length has to stand before them in the list.
pub struct Dump {
    pub about: Node,
    pub length: u64,
    pub entries: u64,
}

/// Reads a dump to its end and writes entries with its blocks to `out`. `each`: so many bytes were read.
/// Returns its length and the number of the entries.
pub fn read<T: Takes>(
    content: &mut dyn Read,
    mut cutter: Cutter,
    to: &mut To<'_, '_>,
    out: &mut Out<T>,
    each: &mut dyn FnMut(usize),
) -> Result<(u64, u64), Error> {
    let (mut buffer, mut open) = (vec![0; READ], Vec::with_capacity(cutter.longest()));
    let (mut length, mut entries, mut blocks) = (0, 0, Vec::new());
    loop {
        let read = match content.read(&mut buffer) {
            Ok(read) => read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::disk("reading a database", e)),
        };
        each(read);
        length += read as u64;
        let mut left = &buffer[..read];
        while !left.is_empty() {
            let end = cutter.end(left);
            let (here, after) = left.split_at(end.unwrap_or(left.len()));
            open.extend_from_slice(here);
            left = after;
            if end.is_some() {
                blocks.push(to.put(&open)?);
                open.clear();
            }
        }
        if read == 0 && !open.is_empty() {
            blocks.push(to.put(&open)?);
        }
        if blocks.len() >= BLOCKS || (read == 0 && !blocks.is_empty()) {
            let after = blocks.split_off(blocks.len().min(BLOCKS));
            entries += 1;
            write(out, to.packs, std::mem::replace(&mut blocks, after)).map_err(|e| Error::disk("a draft", e))?;
        }
        if read == 0 {
            return Ok((length, entries));
        }
    }
}

fn write<T: Takes>(out: &mut Out<T>, packs: &Packs, mut blocks: Vec<Block>) -> io::Result<()> {
    out.number(packs, &mut blocks)?;
    out.write(Is::Blocks(Blocks { blocks }))
}

/// A file of a database, or its directory, as it stands in the list.
pub fn node(name: &str, kind: Kind, moment: OffsetDateTime) -> Node {
    Node {
        name: name.as_bytes().to_vec(),
        kind: kind as i32,
        mode: if kind == Kind::Directory { 0o700 } else { 0o600 },
        mtime: moment.unix_timestamp(),
        mtime_ns: moment.nanosecond(),
        ..Node::default()
    }
}
