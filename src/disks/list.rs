//! The list of a backup (app-backups.md, "A list"): every path of the disks, a protobuf message each,
//! in an order in which a list and a directory, or two lists, are read side by side.

use std::io::{self, Read};

use prost::Message;

use super::Error;
use super::object::SALT;
use super::packs::Packs;

/// An entry, at most.
const ENTRY: usize = 1 << 20;
/// How many blocks stand in one entry.
pub const BLOCKS: usize = 1024;

#[derive(Clone, PartialEq, Message)]
pub struct Entry {
    #[prost(oneof = "Is", tags = "1, 2, 3, 4, 5, 15")]
    pub is: Option<Is>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum Is {
    /// A disk begins.
    #[prost(message, tag = "1")]
    Tree(Tree),
    /// A name in the open directory. A directory is open from here to its `Up`.
    #[prost(message, tag = "2")]
    Node(Node),
    /// The open directory ends; when none is open, the tree.
    #[prost(message, tag = "3")]
    Up(Up),
    /// More blocks of the file just before.
    #[prost(message, tag = "4")]
    Blocks(Blocks),
    /// Gives a pack its number, before the first block in it. It may stand between a file and its
    /// `Blocks`.
    #[prost(message, tag = "5")]
    Pack(Pack),
    #[prost(message, tag = "15")]
    End(End),
}

#[derive(Clone, PartialEq, Message)]
pub struct Tree {
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub volume_id: String,
    /// The top directory, without a name.
    #[prost(message, optional, tag = "4")]
    pub root: Option<Node>,
}

/// The kind of a tree that is an app's disk.
pub const DISK: &str = "disk";
/// The kind of a tree that is a database ([`super::dump`]).
pub const POSTGRES: &str = "postgres";

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Kind {
    Unknown = 0,
    File = 1,
    Directory = 2,
    Symlink = 3,
    Fifo = 4,
}

#[derive(Clone, PartialEq, Message)]
pub struct Node {
    #[prost(bytes = "vec", tag = "1")]
    pub name: Vec<u8>,
    #[prost(enumeration = "Kind", tag = "2")]
    pub kind: i32,
    #[prost(uint32, tag = "3")]
    pub mode: u32,
    #[prost(uint32, tag = "4")]
    pub uid: u32,
    #[prost(uint32, tag = "5")]
    pub gid: u32,
    #[prost(sint64, tag = "6")]
    pub mtime: i64,
    #[prost(uint32, tag = "7")]
    pub mtime_ns: u32,
    #[prost(uint64, tag = "8")]
    pub size: u64,
    #[prost(bytes = "vec", tag = "9")]
    pub target: Vec<u8>,
    #[prost(message, repeated, tag = "10")]
    pub attributes: Vec<Attribute>,
    /// The first ones; more may follow in `Blocks`.
    #[prost(message, repeated, tag = "11")]
    pub blocks: Vec<Block>,
    /// A file with several names has the same number at each, within its tree, from 1 on in the order
    /// of their first names. The first one has the content.
    #[prost(uint64, tag = "12")]
    pub link: u64,
    // From here on only for the comparison of the next backup.
    #[prost(uint64, tag = "20")]
    pub inode: u64,
    #[prost(sint64, tag = "21")]
    pub ctime: i64,
    #[prost(uint32, tag = "22")]
    pub ctime_ns: u32,
    /// Its times say nothing about what was written to it afterwards.
    #[prost(bool, tag = "23")]
    pub young: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Attribute {
    #[prost(bytes = "vec", tag = "1")]
    pub name: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Block {
    /// Bytes since the block before that are a hole: zeros.
    #[prost(uint64, tag = "1")]
    pub skipped: u64,
    #[prost(uint32, tag = "2")]
    pub pack: u32,
    /// Of the sealed part in the pack.
    #[prost(uint32, tag = "3")]
    pub place: u32,
    #[prost(uint32, tag = "4")]
    pub sealed: u32,
    /// Of the content.
    #[prost(uint32, tag = "5")]
    pub length: u32,
    #[prost(bytes = "vec", tag = "6")]
    pub sha256: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Blocks {
    #[prost(message, repeated, tag = "1")]
    pub blocks: Vec<Block>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Pack {
    #[prost(uint32, tag = "1")]
    pub number: u32,
    /// Of the object: `packs/<backup id>/<n>`.
    #[prost(string, tag = "2")]
    pub name: String,
    /// The one in its header, so that a block is read with one request.
    #[prost(bytes = "vec", tag = "3")]
    pub salt: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Up {}

#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct End {
    #[prost(uint64, tag = "1")]
    pub files: u64,
    #[prost(uint64, tag = "2")]
    pub directories: u64,
    /// Symlinks and pipes.
    #[prost(uint64, tag = "3")]
    pub others: u64,
    /// The files' lengths.
    #[prost(uint64, tag = "4")]
    pub bytes: u64,
}

impl Node {
    /// As a file, for example. What it is not, it is not for anybody.
    pub fn is(&self, kind: Kind) -> bool {
        self.kind == kind as i32
    }
}

/// An entry as it stands in a list: its length, then the message.
pub fn encode(is: Is, out: &mut Vec<u8>) -> io::Result<()> {
    out.clear();
    Entry { is: Some(is) }.encode_length_delimited(out).map_err(io::Error::other)?;
    if out.len() > ENTRY { Err(io::Error::other("an entry of a list is too long")) } else { Ok(()) }
}

/// What entries are written to: a draft takes one after the other, an object never tears one.
pub trait Takes {
    fn entry(&mut self, entry: &[u8]) -> io::Result<()>;
}

impl<W: io::Write> Takes for io::BufWriter<W> {
    fn entry(&mut self, entry: &[u8]) -> io::Result<()> {
        io::Write::write_all(self, entry)
    }
}

impl<W: io::Write> Takes for super::object::Writer<W> {
    fn entry(&mut self, entry: &[u8]) -> io::Result<()> {
        self.whole(entry)
    }
}

/// Writes a list. Blocks come with the numbers that packs have in this run, and get those that the
/// packs have in the list: `1` for the first one that it needs, and so on.
pub struct Out<T> {
    pub to: T,
    numbers: Vec<u32>,
    count: u32,
    entry: Vec<u8>,
}

impl<T: Takes> Out<T> {
    pub fn new(to: T) -> Self {
        Self { to, numbers: Vec::new(), count: 0, entry: Vec::new() }
    }

    pub fn write(&mut self, is: Is) -> io::Result<()> {
        encode(is, &mut self.entry)?;
        self.to.entry(&self.entry)
    }

    /// Before the entry that these blocks go into. In a draft, `0` stays: content that was put aside.
    pub fn number(&mut self, packs: &Packs, blocks: &mut [Block]) -> io::Result<()> {
        for block in blocks.iter_mut().filter(|block| block.pack > 0) {
            let at = block.pack as usize - 1;
            if self.numbers.len() <= at {
                self.numbers.resize(packs.len(), 0);
            }
            if self.numbers[at] == 0 {
                self.count += 1;
                self.numbers[at] = self.count;
                self.write(Is::Pack(packs.entry(block.pack, self.count)))?;
            }
            block.pack = self.numbers[at];
        }
        Ok(())
    }
}

/// Reads entries. It believes only that their lengths are right.
pub struct Entries<R> {
    inner: R,
    buffer: Vec<u8>,
}

impl<R: Read> Entries<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, buffer: Vec::new() }
    }

    /// The next one, `None` at the end. A list that ends inside an entry is an
    /// [`io::ErrorKind::UnexpectedEof`].
    pub fn entry(&mut self) -> io::Result<Option<Is>> {
        let mut length = 0;
        for shift in (0..).step_by(7) {
            let mut byte = [0];
            if shift == 0 {
                // Between two entries is where a list may end.
                loop {
                    match self.inner.read(&mut byte) {
                        Ok(0) => return Ok(None),
                        Ok(_) => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(e),
                    }
                }
            } else {
                self.inner.read_exact(&mut byte)?;
            }
            length |= usize::from(byte[0] & 0x7f) << shift;
            if length > ENTRY || shift > 21 {
                return Err(wrong("an entry is too long"));
            }
            if byte[0] < 0x80 {
                break;
            }
        }
        self.buffer.resize(length, 0);
        self.inner.read_exact(&mut self.buffer)?;
        let entry = Entry::decode(self.buffer.as_slice()).map_err(|_| wrong("an entry is not one"))?;
        entry.is.map(Some).ok_or_else(|| wrong("an entry of a kind that this release does not know"))
    }
}

pub fn wrong(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("a list is not in order: {what}"))
}

/// A file in a list: its blocks one after the other, wherever they stand, with their places in it.
#[derive(Clone, Debug, PartialEq)]
pub struct Placed {
    pub at: u64,
    pub block: Block,
}

/// Goes through the entries of a list and refuses what is not in order, so that whoever restores
/// from it has names that are names, in directories that are directories.
pub struct Checked<R> {
    entries: Entries<R>,
    /// The last name in each open directory. Empty: no tree is open.
    open: Vec<Vec<u8>>,
    /// The last tree.
    tree: Option<(String, String)>,
    /// How far the blocks of the open file go, and its size. `None`: what follows belongs to no file.
    file: Option<(u64, u64)>,
    packs: usize,
    links: u64,
    count: End,
    ended: bool,
}

impl<R: Read> Checked<R> {
    pub fn new(inner: R) -> Self {
        let entries = Entries::new(inner);
        let (open, tree, file, count) = (Vec::new(), None, None, End::default());
        Self { entries, open, tree, file, packs: 0, links: 0, count, ended: false }
    }

    /// The next one, `None` after the last.
    pub fn entry(&mut self) -> io::Result<Option<Is>> {
        let Some(is) = self.entries.entry()? else {
            return if self.ended { Ok(None) } else { Err(wrong("it is cut off")) };
        };
        if self.ended {
            return Err(wrong("something follows its end"));
        }
        match &is {
            Is::Tree(tree) => self.begin(tree)?,
            Is::Node(node) => self.node(node)?,
            Is::Up(_) => {
                self.file = None;
                self.open.pop().ok_or_else(|| wrong("nothing is open that could end"))?;
            }
            Is::Blocks(more) => self.blocks(&more.blocks)?,
            Is::Pack(pack) => {
                self.packs += 1;
                if pack.number as usize != self.packs || pack.salt.len() != SALT {
                    return Err(wrong("a pack without its number or its salt"));
                }
            }
            Is::End(end) => {
                if !self.open.is_empty() || *end != self.count {
                    return Err(wrong("it does not have what its end says"));
                }
                self.ended = true;
            }
        }
        Ok(Some(is))
    }

    fn begin(&mut self, tree: &Tree) -> io::Result<()> {
        let this = Some((tree.kind.clone(), tree.name.clone()));
        if !self.open.is_empty()
            || this <= self.tree
            || !tree.root.as_ref().is_some_and(|root| root.is(Kind::Directory))
        {
            return Err(wrong("a tree"));
        }
        (self.tree, self.file, self.links) = (this, None, 0);
        self.open.push(Vec::new());
        Ok(())
    }

    fn node(&mut self, node: &Node) -> io::Result<()> {
        let last = self.open.last_mut().ok_or_else(|| wrong("a name outside of a tree"))?;
        let name = &node.name;
        let is_name = !matches!(name.as_slice(), b"" | b"." | b"..") && name.len() <= 255;
        if !is_name || name.contains(&b'/') || name.contains(&0) || name <= last {
            return Err(wrong("a name"));
        }
        last.clone_from(name);
        self.file = None;
        match Kind::try_from(node.kind) {
            Ok(Kind::File) => {
                self.count.files += 1;
                let first = node.link == 0 || node.link == self.links + 1;
                if first {
                    self.links = self.links.max(node.link);
                    self.count.bytes = self.count.bytes.saturating_add(node.size);
                    self.file = Some((0, node.size));
                } else if node.link > self.links {
                    return Err(wrong("the number of a file with several names"));
                }
                self.blocks(&node.blocks)?;
            }
            Ok(Kind::Directory) => {
                self.count.directories += 1;
                self.open.push(Vec::new());
            }
            Ok(Kind::Symlink) if !node.target.is_empty() && !node.target.contains(&0) => self.count.others += 1,
            Ok(Kind::Fifo) => self.count.others += 1,
            _ => return Err(wrong("something of a kind that this release does not know")),
        }
        Ok(())
    }

    fn blocks(&mut self, blocks: &[Block]) -> io::Result<()> {
        for block in blocks {
            let (end, size) = self.file.as_mut().ok_or_else(|| wrong("blocks without a file"))?;
            let known = (1..=self.packs).contains(&(block.pack as usize));
            let after = end.checked_add(block.skipped).and_then(|at| at.checked_add(u64::from(block.length)));
            match after {
                Some(after) if known && block.length > 0 && block.sha256.len() == 32 && after <= *size => *end = after,
                _ => return Err(wrong("a block")),
            }
        }
        Ok(())
    }
}

/// An error of [`Checked`] or [`Entries`] as one about this list.
pub fn error(name: &str, e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            Error::Damaged { object: name.to_owned(), place: 0 }
        }
        _ => Error::disk(name, e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn name(name: &str, kind: Kind) -> Node {
        Node { name: name.into(), kind: kind as i32, mode: 0o644, ..Node::default() }
    }

    fn tree(name: &str) -> Is {
        let root = Some(Node { kind: Kind::Directory as i32, ..Node::default() });
        Is::Tree(Tree { kind: DISK.to_owned(), name: name.to_owned(), volume_id: String::new(), root })
    }

    fn pack(number: u32) -> Is {
        Is::Pack(Pack { number, name: format!("packs/x/{number:06}"), salt: vec![1; SALT] })
    }

    fn block(skipped: u64, length: u32) -> Block {
        Block { skipped, pack: 1, place: 48, sealed: length + 17, length, sha256: vec![2; 32] }
    }

    fn list(entries: Vec<Is>) -> Vec<u8> {
        let (mut all, mut one) = (Vec::new(), Vec::new());
        for is in entries {
            encode(is, &mut one).unwrap();
            all.extend_from_slice(&one);
        }
        all
    }

    fn check(entries: Vec<Is>) -> io::Result<Vec<Is>> {
        let list = list(entries);
        let (mut checked, mut read) = (Checked::new(&list[..]), Vec::new());
        while let Some(is) = checked.entry()? {
            read.push(is);
        }
        Ok(read)
    }

    fn end(files: u64, directories: u64, others: u64, bytes: u64) -> Is {
        Is::End(End { files, directories, others, bytes })
    }

    #[test]
    fn a_list_in_order_is_read_as_it_was_written() {
        let file = Node { size: 100, blocks: vec![block(10, 30)], ..name("a", Kind::File) };
        let one = Node { link: 1, size: 5, ..name("one", Kind::File) };
        let same = Node { link: 1, size: 5, ..name("same", Kind::File) };
        let link = Node { target: b"/nowhere".to_vec(), ..name("z", Kind::Symlink) };
        let entries = vec![
            tree("data"),
            pack(1),
            Is::Node(file),
            Is::Blocks(Blocks { blocks: vec![block(0, 40)] }),
            Is::Node(name("d", Kind::Directory)),
            Is::Node(name("pipe", Kind::Fifo)),
            Is::Up(Up {}),
            Is::Node(one),
            Is::Node(same),
            Is::Node(link),
            Is::Up(Up {}),
            tree("uploads"),
            Is::Up(Up {}),
            end(3, 1, 2, 105),
        ];
        assert_eq!(check(entries.clone()).unwrap(), entries);
    }

    #[test]
    fn what_is_not_in_order_is_refused() {
        let file = |size, blocks| Is::Node(Node { size, blocks, ..name("a", Kind::File) });
        let up = || Is::Up(Up {});
        let wrong = [
            ("no end", vec![tree("d"), up()]),
            ("an open tree", vec![tree("d"), end(0, 0, 0, 0)]),
            ("another count", vec![tree("d"), up(), end(1, 0, 0, 0)]),
            ("more after the end", vec![end(0, 0, 0, 0), tree("d")]),
            ("a name outside", vec![file(0, vec![])]),
            ("trees out of order", vec![tree("d"), up(), tree("c")]),
            ("a tree twice", vec![tree("d"), up(), tree("d")]),
            ("a tree in a tree", vec![tree("d"), tree("e")]),
            ("names out of order", vec![tree("d"), Is::Node(name("b", Kind::Fifo)), Is::Node(name("a", Kind::Fifo))]),
            ("a name twice", vec![tree("d"), Is::Node(name("a", Kind::Fifo)), Is::Node(name("a", Kind::Fifo))]),
            ("up twice", vec![tree("d"), up(), up()]),
            ("a block without a pack", vec![tree("d"), file(9, vec![block(0, 9)])]),
            ("a block beyond the end", vec![tree("d"), pack(1), file(9, vec![block(1, 9)])]),
            ("a block without content", vec![tree("d"), pack(1), file(9, vec![block(0, 0)])]),
            ("a pack out of turn", vec![pack(2)]),
            ("blocks without a file", vec![tree("d"), pack(1), Is::Blocks(Blocks { blocks: vec![block(0, 1)] })]),
            ("a kind from the future", vec![tree("d"), Is::Node(Node { kind: 9, ..name("a", Kind::File) })]),
            ("a symlink to nothing", vec![tree("d"), Is::Node(name("a", Kind::Symlink))]),
            ("a link before its file", vec![tree("d"), Is::Node(Node { link: 2, ..name("a", Kind::File) })]),
        ];
        for (what, entries) in wrong {
            assert_eq!(check(entries).unwrap_err().kind(), io::ErrorKind::InvalidData, "{what}");
        }
        for bad in ["", ".", "..", "a/b", "/", "a\0"] {
            assert!(check(vec![tree("d"), Is::Node(name(bad, Kind::Fifo))]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_entry_of_an_unknown_kind_is_refused_and_an_unknown_field_is_not() {
        // Field 9 of an entry with nothing in it; and an entry's field 2, a node, with its name and
        // the number 7 in field 30.
        assert!(Entries::new(&[2, 9 << 3 | 2, 0][..]).entry().is_err());
        let entry = [8, 2 << 3 | 2, 6, 1 << 3 | 2, 1, b'a', 0xf0, 0x01, 7];
        assert!(matches!(Entries::new(&entry[..]).entry().unwrap(), Some(Is::Node(node)) if node.name == b"a"));
    }

    #[test]
    fn a_list_cut_off_inside_an_entry_says_so() {
        let list = list(vec![tree("data"), pack(1)]);
        let first = 1 + list[0] as usize;
        for cut in 0..list.len() {
            let mut entries = Entries::new(&list[..cut]);
            let mut count = 0;
            let last = loop {
                match entries.entry() {
                    Ok(Some(_)) => count += 1,
                    other => break other,
                }
            };
            assert_eq!(count, usize::from(cut >= first), "{cut}");
            assert_eq!(last.is_ok(), cut == 0 || cut == first, "{cut}");
        }
    }
}
