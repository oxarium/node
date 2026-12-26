//! Room on the server's disk. A backup and a restore leave the agent's reserve alone: when less than that
//! is free, the databases on the server take no more writes.

use std::io;
use std::os::fd::AsFd;
use std::sync::{Mutex, PoisonError};

use nix::sys::statvfs::fstatvfs;

/// How much is written before the room is looked at again.
const STEP: u64 = 64 << 20;

pub struct Room {
    /// This much stays free.
    reserve: u64,
    /// So much may be written before the next look.
    left: Mutex<u64>,
}

impl Room {
    pub fn new(reserve: u64) -> Self {
        Self { reserve, left: Mutex::new(0) }
    }

    /// How much may be written where this file is.
    pub fn free(&self, file: impl AsFd) -> io::Result<u64> {
        let there = fstatvfs(file)?;
        Ok((there.blocks_available() * there.fragment_size()).saturating_sub(self.reserve))
    }

    /// Before so many bytes are written to a file. An error: there is no room for them.
    pub fn take(&self, file: impl AsFd, bytes: u64) -> io::Result<()> {
        let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
        if *left < bytes {
            *left = self.free(file)?.min(STEP.max(bytes));
            if *left < bytes {
                return Err(io::ErrorKind::StorageFull.into());
            }
        }
        *left -= bytes;
        Ok(())
    }
}
