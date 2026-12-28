//! The cgroup that has all sandboxes of a server: what they may hold together, and their share of the processors and of the
//! disk while others want the same.

use std::io;
use std::path::{Path, PathBuf};

use super::spec::Weights;
use crate::cgroup::{ROOM_FOR_FILES, ROOM_FOR_WRITERS, SANDBOXES, hand_down, memory_held, write};

/// Among the cgroups of the other containers, in `all`.
pub fn dir(all: &Path) -> PathBuf {
    all.join(SANDBOXES)
}

/// Makes the cgroup in `all`, that of all containers, or brings it to these numbers. Nothing may start in it before: it
/// would have the share of an app, and no limit but its own.
///
/// When the limit has become smaller than what they hold, nobody ends for it: it comes down with that, with every call.
/// Files have their room above it, once for all of them ([`crate::cgroup::hold_at`]).
pub fn set(all: &Path, memory_bytes: u64, weights: Weights) -> io::Result<()> {
    let dir = dir(all);
    std::fs::create_dir_all(&dir)?;
    hand_down(all, "memory")?;
    hand_down(all, "cpu")?;
    let high = memory_bytes.max(memory_held(&dir).unwrap_or(0)).saturating_add(ROOM_FOR_FILES);
    write(&dir, "memory.high", &high.to_string())?;
    write(&dir, "memory.max", &high.saturating_add(ROOM_FOR_WRITERS).to_string())?;
    write(&dir, "cpu.weight", &weights.cpu.to_string())?;
    // Not every kernel shares out a disk, and what a sandbox may write of it is a limit of its own.
    if let Err(e) = hand_down(all, "io").and_then(|()| write(&dir, "io.weight", &format!("default {}", weights.io))) {
        tracing::warn!(error = %e, "cannot set the I/O weight of the sandboxes");
    }
    // Without a file for it the server has no swap.
    match write(&dir, "memory.swap.max", "0") {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_smaller_limit_comes_down_with_what_the_sandboxes_hold() {
        const MIB: u64 = 1 << 20;
        let all = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let at = |file: &str| all.path().join(file);
        let read = |file: &str| std::fs::read_to_string(at(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        std::fs::write(at("cgroup.subtree_control"), "memory pids\n").unwrap_or_else(|e| panic!("{e}"));
        let weights = Weights { cpu: 10, io: 20 };
        let set = |mib: u64| set(all.path(), mib * MIB, weights).unwrap_or_else(|e| panic!("{e}"));
        let limits = || {
            ["high", "max"].map(|of| read(&format!("sandboxes/memory.{of}")).parse::<u64>().unwrap_or_default() / MIB)
        };
        set(400);
        assert_eq!(limits(), [432, 464]);
        let others = ["cpu.weight", "io.weight", "memory.swap.max"].map(|file| read(&format!("sandboxes/{file}")));
        assert_eq!(others, ["10", "default 20", "0"]);

        let holds = |mib: u64| {
            let stat = format!("anon {}\nfile {}\n", mib * MIB, 900 * MIB);
            std::fs::write(at("sandboxes/memory.current"), "1").unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(at("sandboxes/memory.stat"), stat).unwrap_or_else(|e| panic!("{e}"));
        };
        holds(300);
        set(200);
        assert_eq!(limits(), [332, 364], "nobody ends for it");
        holds(150);
        set(200);
        assert_eq!(limits(), [232, 264]);
    }
}
