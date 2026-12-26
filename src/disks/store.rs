//! Where the objects of a set lie: a bucket, below the set's prefix.

use std::fs::File;
use std::io;

/// What an object is stored from.
pub enum Body<'a> {
    Bytes(&'a [u8]),
    /// A file from its beginning, and its length.
    File(&'a File, u64),
}

/// Names are those of app-backups.md ("Format"). An object that is not there is an
/// [`io::ErrorKind::NotFound`], a storage that refuses the key a `PermissionDenied`, and one without
/// room a `StorageFull`. Whatever is worth another try was tried again before it is an error.
pub trait Store: Sync {
    /// When this returns, the object is there as a whole.
    fn put(&self, name: &str, body: Body<'_>) -> io::Result<()>;

    /// Appends some bytes of an object to `out`: `length` of them, or as many as there are.
    fn get(&self, name: &str, from: u64, length: usize, out: &mut Vec<u8>) -> io::Result<()>;

    /// Every object of the set, with its length.
    fn list(&self, each: &mut dyn FnMut(&str, u64)) -> io::Result<()>;

    /// An object that is not there any more is none too many.
    fn delete(&self, names: &[String]) -> io::Result<()>;
}
