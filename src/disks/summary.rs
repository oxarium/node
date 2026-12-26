//! The summary of a backup (app-backups.md, "The summary"): what it is, its list, and which packs it
//! needs. It is written last, so a backup without one is none.

use std::io::{self, BufReader, BufWriter, Read, Write};

use serde::{Deserialize, Serialize};

use super::list::End;
use super::object::{Key, Kind, Reader, Writer};
use super::{Error, Id};

/// How much of a summary is sealed at a time.
const PART: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub id: String,
    /// `night`, `update`, `asked`.
    pub why: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    pub agent: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: time::OffsetDateTime,
    /// The time of which the disks are.
    #[serde(with = "time::serde::rfc3339")]
    pub moment: time::OffsetDateTime,
    pub whole: bool,
    pub stood_still_ms: u64,
    pub list: Object,
    pub trees: Vec<TreeSummary>,
    /// The files' lengths.
    pub bytes: u64,
    /// What this backup sent: its packs and its list.
    pub new_bytes: u64,
    pub packs: Vec<Pack>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Object {
    pub name: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSummary {
    pub kind: String,
    pub name: String,
    pub volume_id: String,
    pub files: u64,
    pub directories: u64,
    /// Symlinks and pipes.
    pub others: u64,
    pub bytes: u64,
    /// About what all of it takes on a disk: a hole in a file takes nothing.
    #[serde(default)]
    pub disk_bytes: u64,
    /// Sockets, devices, and extended attributes that nobody could take along.
    pub left_out: u64,
}

impl TreeSummary {
    pub fn count(&mut self, end: End) {
        (self.files, self.directories, self.others, self.bytes) = (end.files, end.directories, end.others, end.bytes);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pack {
    pub name: String,
    pub bytes: u64,
    /// The sealed bytes of it that this backup needs.
    pub used: u64,
}

pub const PREFIX: &str = "backups/";

pub fn name(id: Id) -> String {
    format!("{PREFIX}{id}")
}

impl Summary {
    /// The object as it is stored.
    pub fn seal(&self, key: &Key, id: Id) -> io::Result<Vec<u8>> {
        let mut writer = BufWriter::new(Writer::new(Vec::new(), key, Kind::Summary, &name(id), PART)?);
        serde_json::to_writer(&mut writer, self)?;
        writer.flush()?;
        let writer = writer.into_inner().map_err(|e| e.into_error())?;
        Ok(writer.finish()?.0)
    }

    pub fn open(object: impl Read, key: &Key, id: Id) -> Result<Self, Error> {
        let name = name(id);
        let mut reader = BufReader::new(Reader::new(object, key, Kind::Summary, &name)?);
        let summary: Self = match serde_json::from_reader(&mut reader) {
            Ok(summary) => summary,
            Err(e) if e.is_io() => return Err(Error::disk(&name, e.into())),
            Err(_) => return Err(Error::Damaged { object: name, place: 0 }),
        };
        // `from_reader` has read to the end, so also what follows the last part was looked at.
        if summary.id != id.to_string() {
            return Err(Error::Damaged { object: name, place: 0 });
        }
        Ok(summary)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    pub fn summary(id: Id, packs: usize) -> Summary {
        let at = time::OffsetDateTime::from_unix_timestamp(1_798_336_800).unwrap();
        let pack = |n| Pack { name: format!("packs/{id}/{n:06}"), bytes: 8 << 20, used: n as u64 };
        Summary {
            id: id.to_string(),
            why: "night".to_owned(),
            deployment_id: None,
            agent: "0.7.0".to_owned(),
            started_at: at,
            finished_at: at + time::Duration::seconds(9),
            moment: at + time::Duration::milliseconds(1200),
            whole: true,
            stood_still_ms: 640,
            list: Object { name: format!("lists/{id}"), bytes: 4711 },
            trees: vec![TreeSummary { kind: "disk".to_owned(), name: "db".to_owned(), ..TreeSummary::default() }],
            bytes: 1,
            new_bytes: 2,
            packs: (1..=packs).map(pack).collect(),
        }
    }

    #[test]
    fn a_summary_is_read_as_it_was_written() {
        let (key, id) = (Key::new([1; 32]), "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b".parse().unwrap());
        // Also one of more than a part.
        for packs in [0, 3, 40_000] {
            let summary = summary(id, packs);
            let object = summary.seal(&key, id).unwrap();
            assert_eq!(Summary::open(&object[..], &key, id).unwrap(), summary);
            let cut = &object[..object.len() - 1];
            assert!(matches!(Summary::open(cut, &key, id), Err(Error::Damaged { .. })));
            assert!(matches!(Summary::open(&[&object[..], b"x"].concat()[..], &key, id), Err(Error::Damaged { .. })));
        }
        let other = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0c".parse().unwrap();
        assert!(Summary::open(&summary(id, 1).seal(&key, id).unwrap()[..], &key, other).is_err());
    }
}
