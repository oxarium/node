//! A command is a session of its own: its first process, and all that came out of that one and did not leave it on purpose.
//! A group would not do, because a shell gives each of its jobs one.

use std::fs;

use rustix::process::{Pid, Signal, kill_process};

/// Sends a signal to each process of a session.
pub fn signal(session: i32, signal: Signal) {
    for pid in members(session) {
        // It may have ended meanwhile.
        let _ = kill_process(pid, signal);
    }
}

/// Whether nobody of it is left.
pub fn is_empty(session: i32) -> bool {
    members(session).is_empty()
}

fn members(session: i32) -> Vec<Pid> {
    let processes = fs::read_dir("/proc").into_iter().flatten().flatten();
    let pids = processes.filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok());
    pids.filter(|pid| fs::read(format!("/proc/{pid}/stat")).is_ok_and(|stat| lives_in(&stat, session)))
        .filter_map(Pid::from_raw)
        .collect()
}

/// `1 (name) S <parent> <group> <session> …`. The name is what the program says, brackets and all.
fn lives_in(stat: &[u8], session: i32) -> bool {
    let Some(name_ends) = stat.iter().rposition(|byte| *byte == b')') else { return false };
    let rest = String::from_utf8_lossy(&stat[name_ends + 1..]);
    let mut fields = rest.split_ascii_whitespace();
    // One that has ended waits for whoever asks how.
    fields.next().is_some_and(|state| state != "Z")
        && fields.nth(2).and_then(|of| of.parse::<i32>().ok()) == Some(session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_belongs_to_its_session_whatever_it_calls_itself() {
        assert!(lives_in(b"7 (sh) S 1 7 7 0 -1 4194304", 7));
        assert!(lives_in(b"9 (a) S 1 8 8) S 1 9 7 0 -1", 7));
        assert!(lives_in(b"9 (\xff\xfe) R 1 9 7 0 -1", 7));
        assert!(!lives_in(b"9 (sh) S 7 7 8 0 -1", 7), "it has left");
        assert!(!lives_in(b"9 (sh) Z 1 9 7 0 -1", 7), "it has ended");
        for torn in [&b""[..], b"9 (sh", b"9 (sh)", b"9 (sh) S 1 9"] {
            assert!(!lives_in(torn, 7));
        }
    }

    #[test]
    fn this_process_is_in_its_own() {
        let here = rustix::process::getsid(None).unwrap_or_else(|e| panic!("{e}"));
        assert!(!is_empty(here.as_raw_nonzero().get()));
        // No process has this number.
        assert!(is_empty(i32::MAX));
    }
}
