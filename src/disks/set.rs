//! What a set has in its storage, and how a backup in it is opened.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Seek, Write};
use std::path::Path;

use super::list::{self, Checked};
use super::object::{Key, Kind, Reader};
use super::packs::{self, Name};
use super::store::Store;
use super::summary::{self, Object, Summary};
use super::{Error, Id};

pub const LISTS: &str = "lists/";
/// How much of an object is asked for at a time.
const PIECE: usize = 4 << 20;

pub struct Set<'a> {
    pub store: &'a dyn Store,
    pub key: &'a Key,
}

#[derive(Default)]
pub struct Inventory {
    pub summaries: BTreeSet<Id>,
    pub lists: BTreeSet<Id>,
    pub packs: Vec<(Name, u64)>,
    /// Of everything, also of what is none of the three.
    pub bytes: u64,
}

/// Once more when an object is not what was stored: something may have changed it on its way, and that is
/// no reason to give a backup up.
fn twice<T>(read: impl Fn() -> Result<T, Error>) -> Result<T, Error> {
    read().or_else(|e| if e.is_damage() { read() } else { Err(e) })
}

impl Set<'_> {
    /// One listing of the whole set.
    pub fn inventory(&self) -> Result<Inventory, Error> {
        let mut there = Inventory::default();
        let mut each = |name: &str, bytes: u64| {
            there.bytes += bytes;
            if name.starts_with(packs::PREFIX) {
                there.packs.extend(Name::of(name).map(|name| (name, bytes)));
            } else if let Some(id) = name.strip_prefix(summary::PREFIX) {
                there.summaries.extend(id.parse::<Id>());
            } else if let Some(id) = name.strip_prefix(LISTS) {
                there.lists.extend(id.parse::<Id>());
            }
        };
        self.store.list(&mut each).map_err(|e| Error::store("its list of objects", e))?;
        Ok(there)
    }

    /// Appends a part of an object to `out`. One that is gone is as damaged as one can be.
    pub fn get(&self, name: &str, from: u64, length: usize, out: &mut Vec<u8>) -> Result<(), Error> {
        self.store.get(name, from, length, out).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Damaged { object: name.to_owned(), place: from },
            _ => Error::store(name, e),
        })
    }

    /// Hands out an object piece by piece.
    fn read(&self, name: &str, mut each: impl FnMut(&[u8]) -> Result<(), Error>) -> Result<(), Error> {
        let (mut from, mut piece) = (0, Vec::new());
        loop {
            piece.clear();
            self.get(name, from, PIECE, &mut piece)?;
            each(&piece)?;
            from += piece.len() as u64;
            if piece.len() < PIECE {
                return Ok(());
            }
        }
    }

    pub fn summary(&self, id: Id) -> Result<Summary, Error> {
        twice(|| {
            let mut object = Vec::new();
            self.read(&summary::name(id), |piece| {
                object.extend_from_slice(piece);
                Ok(())
            })?;
            Summary::open(object.as_slice(), self.key, id)
        })
    }

    /// The list of a backup in `file`, from its beginning. It was read to its end once, so that
    /// nobody finds out halfway that it is damaged. What is in the file already is used when it is
    /// this list.
    pub fn list(&self, object: &Object, file: &Path) -> Result<File, Error> {
        let check = |mut file: File| {
            check(&file, self.key, &object.name)?;
            file.rewind().map_err(|e| Error::disk("a list", e))?;
            Ok(file)
        };
        if let Ok(there) = File::open(file)
            && there.metadata().is_ok_and(|there| there.len() == object.bytes)
            && let Ok(there) = check(there)
        {
            return Ok(there);
        }
        let broken = |e| Error::disk("a list", e);
        let options = || File::options().read(true).write(true).create(true).truncate(true).open(file);
        twice(|| {
            let mut to = BufWriter::new(options().map_err(broken)?);
            self.read(&object.name, |piece| to.write_all(piece).map_err(broken))?;
            let mut file = to.into_inner().map_err(|e| broken(e.into_error()))?;
            file.rewind().map_err(broken)?;
            check(file)
        })
    }

    /// What is stored under this name is what this file has.
    pub fn is_stored(&self, name: &str, file: &File) -> Result<(), Error> {
        let damaged = |place| Error::Damaged { object: name.to_owned(), place };
        let length = file.metadata().map_err(|e| Error::disk("a list", e))?.len();
        twice(|| {
            let (mut at, mut same) = (0, Vec::new());
            self.read(name, |piece| {
                super::file::fill(file, at, piece.len(), &mut same)?;
                if same != piece {
                    return Err(damaged(at));
                }
                at += piece.len() as u64;
                Ok(())
            })?;
            if at == length { Ok(()) } else { Err(damaged(at)) }
        })
    }
}

/// Reads a list to its end.
fn check(file: &File, key: &Key, name: &str) -> Result<(), Error> {
    let reader = Reader::new(BufReader::with_capacity(256 << 10, file), key, Kind::List, name)?;
    let mut entries = Checked::new(BufReader::with_capacity(64 << 10, reader));
    while entries.entry().map_err(|e| list::error(name, e))?.is_some() {}
    Ok(())
}
