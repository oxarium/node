//! A list that a look at the disks goes along with: for every name of a disk it tells what was
//! there when the list was made. Both are in the same order, so nothing of it is kept in memory.

use std::cmp::Ordering;
use std::fs::File;
use std::io::{BufReader, Read, Seek};

use super::Error;
use super::list::{self, Block, DISK, Entries, Is, Kind, Node};
use super::object::{Key, Reader};
use super::packs::Packs;

/// What a name was.
pub struct Was {
    pub node: Node,
    /// The list is not cut off here: what it says about the file is everything.
    pub complete: bool,
    /// The content of a file with several names stands at the first one.
    pub has_content: bool,
}

pub struct Old {
    name: String,
    entries: Entries<Box<dyn Read>>,
    /// The next entry, never a pack.
    next: Option<Is>,
    /// Entries that are not read yet, in a list that is cut off.
    left: u64,
    /// How many entries follow the last name in it, when it is cut off.
    last_name: Option<u64>,
    /// The numbers of its packs in this run, by its own. `0`: not to be used.
    packs: Vec<u32>,
    /// How many of the open directories it does not have.
    beyond: usize,
    links: u64,
    /// Names in it that the disks do not have any more.
    pub gone: u64,
}

impl Old {
    /// The list of a backup, in a file as it was stored.
    pub fn stored(file: File, key: &Key, name: &str, packs: &mut Packs) -> Result<Self, Error> {
        let reader = Reader::new(BufReader::with_capacity(256 << 10, file), key, super::object::Kind::List, name)?;
        Self::new(name, Box::new(BufReader::with_capacity(64 << 10, reader)), u64::MAX, None, packs)
    }

    /// A draft of this run, complete.
    pub fn draft(file: File, packs: &mut Packs) -> Result<Self, Error> {
        Self::new("a draft", Box::new(BufReader::with_capacity(256 << 10, file)), u64::MAX, None, packs)
    }

    /// The draft of a run that was interrupted. The end of it may be missing, also in the middle of an
    /// entry, and then the last file may have more content than it says.
    pub fn leftover(mut file: File, packs: &mut Packs) -> Result<Self, Error> {
        let (mut count, mut last_name, mut ended) = (0, 0, false);
        let mut entries = Entries::new(BufReader::with_capacity(256 << 10, &file));
        while let Ok(Some(is)) = entries.entry() {
            count += 1;
            match is {
                Is::Node(_) => last_name = count,
                Is::End(_) => ended = true,
                _ => {}
            }
        }
        file.rewind().map_err(|e| Error::disk("a draft", e))?;
        let last_name = (!ended).then_some(count - last_name);
        Self::new("a draft", Box::new(BufReader::with_capacity(256 << 10, file)), count, last_name, packs)
    }

    fn new(
        name: &str,
        inner: Box<dyn Read>,
        left: u64,
        last_name: Option<u64>,
        packs: &mut Packs,
    ) -> Result<Self, Error> {
        let (name, entries) = (name.to_owned(), Entries::new(inner));
        let mut old =
            Self { name, entries, next: None, left, last_name, packs: Vec::new(), beyond: 0, links: 0, gone: 0 };
        old.advance(packs)?;
        Ok(old)
    }

    /// Takes the next entry.
    fn advance(&mut self, packs: &mut Packs) -> Result<Option<Is>, Error> {
        loop {
            let next =
                if self.left == 0 { None } else { self.entries.entry().map_err(|e| list::error(&self.name, e))? };
            self.left = self.left.saturating_sub(1);
            match next {
                Some(Is::Pack(pack)) => self.packs.push(packs.number(&pack)?),
                next => return Ok(std::mem::replace(&mut self.next, next)),
            }
        }
    }

    /// Goes to a tree. What it was at the top; `None`: the list does not have it.
    pub fn tree(&mut self, packs: &mut Packs, kind: &str, name: &str) -> Result<Option<Node>, Error> {
        (self.beyond, self.links) = (1, 0);
        while let Some(Is::Tree(tree)) = &self.next {
            match (tree.kind.as_str(), tree.name.as_str()).cmp(&(kind, name)) {
                Ordering::Greater => break,
                Ordering::Less => {
                    self.advance(packs)?;
                    self.gone += 1;
                    self.close(packs)?;
                }
                Ordering::Equal => {
                    let Some(Is::Tree(tree)) = self.advance(packs)? else { break };
                    (self.beyond, self.links) = (0, 0);
                    return Ok(tree.root);
                }
            }
        }
        Ok(None)
    }

    /// Skips to the end of the open directory.
    fn close(&mut self, packs: &mut Packs) -> Result<(), Error> {
        let mut open = 1;
        while open > 0 {
            match self.advance(packs)? {
                Some(Is::Up(_)) => open -= 1,
                Some(Is::Node(node)) => {
                    self.gone += 1;
                    self.links = self.links.max(node.link);
                    open += usize::from(node.is(Kind::Directory));
                }
                Some(_) => {}
                None => return Ok(()),
            }
        }
        Ok(())
    }

    /// What this name of the open directory was. The names have to be asked for in their order.
    pub fn node(&mut self, packs: &mut Packs, name: &[u8]) -> Result<Option<Was>, Error> {
        loop {
            match &self.next {
                _ if self.beyond > 0 => return Ok(None),
                Some(Is::Node(node)) if node.name.as_slice() <= name => {}
                // Of the file before.
                Some(Is::Blocks(_)) => {
                    self.advance(packs)?;
                    continue;
                }
                _ => return Ok(None),
            }
            let left = self.left;
            let Some(Is::Node(mut node)) = self.advance(packs)? else { return Ok(None) };
            let has_content = node.link == 0 || node.link > self.links;
            self.links = self.links.max(node.link);
            if node.name == name {
                self.translate(&mut node.blocks);
                let complete = self.last_name.is_none_or(|last| left > last);
                return Ok(Some(Was { node, complete, has_content }));
            }
            self.gone += 1;
            if node.is(Kind::Directory) {
                self.close(packs)?;
            }
        }
    }

    fn translate(&self, blocks: &mut [Block]) {
        for block in blocks {
            // `0` in a draft: content that was put aside then.
            let own = (block.pack as usize).checked_sub(1);
            block.pack = own.and_then(|own| self.packs.get(own)).copied().unwrap_or(0);
        }
    }

    /// More blocks of the file that was asked for last.
    pub fn more(&mut self, packs: &mut Packs) -> Result<Option<Vec<Block>>, Error> {
        if !matches!(self.next, Some(Is::Blocks(_))) {
            return Ok(None);
        }
        let Some(Is::Blocks(mut more)) = self.advance(packs)? else { return Ok(None) };
        self.translate(&mut more.blocks);
        Ok(Some(more.blocks))
    }

    /// The look goes into the directory that was asked for last. `has`: it was one here too.
    pub fn enter(&mut self, has: bool) {
        if self.beyond > 0 || !has {
            self.beyond += 1;
        }
    }

    /// The directory that was asked for last is none any more, or nobody goes into it.
    pub fn pass(&mut self, packs: &mut Packs) -> Result<(), Error> {
        if self.beyond == 0 { self.close(packs) } else { Ok(()) }
    }

    /// The look is through with the open directory.
    pub fn leave(&mut self, packs: &mut Packs) -> Result<(), Error> {
        if self.beyond > 0 {
            self.beyond -= 1;
            return Ok(());
        }
        self.close(packs)
    }

    /// The look is through with everything. Whether disks were left that nobody asked for. What comes
    /// after them is not looked at.
    pub fn end(&mut self) {
        if matches!(&self.next, Some(Is::Tree(tree)) if tree.kind == DISK) {
            self.gone += 1;
        }
    }
}
