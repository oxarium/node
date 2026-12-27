//! Backups of the apps' disks (app-backups.md): directories go into a set of sealed objects, of which
//! each backup shares with the ones before it what has not changed, and come back from there.
//!
//! - [`object`]: how an object is sealed and opened.
//! - [`list`], [`summary`]: what a backup consists of.
//! - [`store`], [`set`]: where the objects lie, and which are there.
//! - [`packs`]: new content on its way there, and what of the old is still there.
//! - [`look`], [`file`], [`attributes`]: the disks, name by name, and what is in a file.
//! - [`ahead`]: how others help with that while the app stands still.
//! - [`old`]: a list that a look goes along with.
//! - [`dump`], [`cut`]: an app's databases, each of them a stream.
//! - [`backup`], [`clean`], [`restore`]: what a set is for. They leave [`room`] for the others.
//! - [`program`]: all of that as a program of its own, which does what an [`order`] says, at its
//!   [`pace`], with a set in a [`bucket`].
//!
//! What it holds in memory does not grow with the disks: lists are read and written name by name, and
//! only packs have their names kept.

use std::fmt;
use std::io;
use std::str::FromStr;

mod ahead;
mod attributes;
pub mod backup;
pub mod bucket;
pub mod clean;
mod cut;
pub mod dump;
mod file;
pub mod list;
mod look;
pub mod object;
mod old;
pub mod order;
pub mod pace;
mod packs;
pub mod program;
pub mod restore;
mod room;
pub mod set;
pub mod store;
pub mod summary;

/// The id of a backup, a UUID. They are in the order of time (UUIDv7).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(u128);

impl FromStr for Id {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let bytes = text.as_bytes();
        let dash = |at: usize| matches!(at, 8 | 13 | 18 | 23);
        let fits = |(at, b): (usize, &u8)| if dash(at) { *b == b'-' } else { matches!(b, b'0'..=b'9' | b'a'..=b'f') };
        if bytes.len() != 36 || !bytes.iter().enumerate().all(fits) {
            return Err(());
        }
        u128::from_str_radix(&text.replace('-', ""), 16).map(Self).map_err(|_| ())
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = format!("{:032x}", self.0);
        write!(f, "{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl Id {
    /// When it was made, in seconds: the first 48 bits are milliseconds.
    pub fn seconds(self) -> i64 {
        i64::try_from((self.0 >> 80) / 1000).unwrap_or(i64::MAX)
    }
}

/// Why a backup, a restore or a check has ended.
#[derive(Debug)]
pub enum Error {
    /// The disks of the app, or the folder for the work.
    Disk {
        what: String,
        source: io::Error,
    },
    /// The storage did not take an object, or did not give one.
    Store {
        object: String,
        source: io::Error,
    },
    NoRoom,
    /// The disks of a backup need more than the server has for them.
    TooLarge {
        needs: u64,
        free: u64,
    },
    TooDeep,
    /// The app went on before everything was seen.
    Late,
    NotABackup {
        object: String,
    },
    LaterFormat {
        object: String,
        format: u8,
    },
    WrongKey {
        object: String,
    },
    /// Changed, cut off or not what its name says. `place`: how far into the object.
    Damaged {
        object: String,
        place: u64,
    },
    NoBackup,
    /// A restore writes into empty directories only.
    NotEmpty {
        disk: String,
    },
    /// Its server does not give a database, or does not take it.
    Database {
        name: String,
        why: String,
    },
}

impl Error {
    /// An object is not what was stored, or came wrongly.
    fn is_damage(&self) -> bool {
        matches!(
            self,
            Self::NotABackup { .. } | Self::LaterFormat { .. } | Self::WrongKey { .. } | Self::Damaged { .. }
        )
    }

    /// For something that went wrong with a file, except when it is one of these errors on its way
    /// through a reader or a writer.
    pub fn disk(what: impl fmt::Display, source: io::Error) -> Self {
        match source.kind() {
            _ if source.get_ref().is_some_and(|e| e.is::<Self>()) => match source.downcast() {
                Ok(error) => error,
                Err(source) => Self::Disk { what: what.to_string(), source },
            },
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::NoRoom,
            _ => Self::Disk { what: what.to_string(), source },
        }
    }

    pub fn store(object: &str, source: io::Error) -> Self {
        Self::Store { object: object.to_owned(), source }
    }

    pub fn database(name: &str, why: impl fmt::Display) -> Self {
        Self::Database { name: name.to_owned(), why: why.to_string() }
    }

    /// As app-backups.md names it ("Server agent", failures).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Disk { .. } => "disk",
            Self::Store { source, .. } if source.kind() == io::ErrorKind::PermissionDenied => "storage_refused",
            Self::Store { source, .. } if source.kind() == io::ErrorKind::StorageFull => "no_room",
            Self::Store { .. } => "storage_unreachable",
            Self::NoRoom | Self::TooLarge { .. } => "no_room",
            Self::TooDeep => "too_deep",
            Self::Late => "late",
            Self::NotABackup { .. } | Self::Damaged { .. } => "damaged",
            Self::LaterFormat { .. } => "later_format",
            Self::WrongKey { .. } => "wrong_key",
            Self::NoBackup => "no_backup",
            Self::NotEmpty { .. } => "not_empty",
            Self::Database { .. } => "database",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disk { what, source } => write!(f, "{what}: {source}"),
            Self::Store { object, source } => write!(f, "the backup storage, {object}: {source}"),
            Self::NoRoom => f.write_str("there is not enough room on the server's disk"),
            Self::TooLarge { needs, free } => {
                let (needs, free) = (size(*needs), size(*free));
                write!(f, "what is in this backup needs {needs}, and the server has {free} for it")
            }
            Self::TooDeep => write!(f, "directories are nested deeper than {}", look::MAX_DEPTH),
            Self::Late => f.write_str("the app went on before all of its disks were seen"),
            Self::NotABackup { object } => write!(f, "{object} is not a part of a backup"),
            Self::LaterFormat { object, format } => {
                write!(f, "{object} was written by a newer release (format {format}): update the server first")
            }
            Self::WrongKey { object } => write!(f, "{object} was sealed with another key"),
            Self::Damaged { object, place } => write!(f, "{object} is damaged at byte {place}"),
            Self::NoBackup => f.write_str("there is no such backup"),
            Self::NotEmpty { disk } => write!(f, "the disk {disk} is not empty"),
            Self::Database { name, why } => write!(f, "the database {name}: {why}"),
        }
    }
}

/// For people.
fn size(bytes: u64) -> String {
    match bytes.div_ceil(1_000_000) {
        mb @ 0..1000 => format!("{mb} MB"),
        mb => format!("{}.{} GB", mb / 1000, mb % 1000 / 100),
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Disk { source, .. } | Self::Store { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        io::Error::other(error)
    }
}

/// One database of an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Database {
    /// The service of the compose file in whose place it is.
    pub name: String,
    /// What it is called in its server.
    pub database: String,
}

/// One disk of an app.
#[derive(Clone, Debug)]
pub struct Disk {
    /// Its key in the compose file.
    pub name: String,
    pub volume_id: String,
    pub path: std::path::PathBuf,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_a_uuid_in_small_letters() {
        let text = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";
        let id: Id = text.parse().unwrap();
        assert_eq!(id.to_string(), text);
        assert_eq!(id.seconds(), 0x0193_f5a0_1c2d / 1000);
        for wrong in ["", "0193f5a01c2d7e3f8a4b5c6d7e8f9a0b", "0193F5A0-1c2d-7e3f-8a4b-5c6d7e8f9a0b", "../0193f5a0"] {
            assert!(wrong.parse::<Id>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn an_error_keeps_its_code_on_its_way_through_a_reader() {
        let through = Error::disk("a list", Error::Damaged { object: "lists/x".to_owned(), place: 52 }.into());
        assert_eq!((through.code(), through.to_string().as_str()), ("damaged", "lists/x is damaged at byte 52"));
        assert_eq!(Error::disk("a list", io::ErrorKind::StorageFull.into()).code(), "no_room");
        assert_eq!(Error::store("lists/x", io::ErrorKind::PermissionDenied.into()).code(), "storage_refused");
        let large = Error::TooLarge { needs: 14_260_000_000, free: 999_000_000 };
        let said = "what is in this backup needs 14.2 GB, and the server has 999 MB for it";
        assert_eq!((large.code(), large.to_string().as_str()), ("no_room", said));
    }
}
