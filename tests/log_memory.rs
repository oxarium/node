//! What the log collector holds while instances print as fast as they can. A test binary of its own, with this one
//! test: it reads the memory of its process.

use std::collections::HashSet;
use std::io::Write;
use std::time::{Duration, Instant};

use oxarium_node::logs::chunk::{ChunkStore, MAX_PENDING_BYTES};
use oxarium_node::logs::collect::Collector;
use time::OffsetDateTime;

/// A number of `/proc/self/status`, in KiB.
fn kib(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_else(|e| panic!("{e}"));
    let line = status.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("no {name}"));
    line.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("{line}"))
}

#[test]
fn four_instances_that_print_empty_lines_take_little() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
    let logs = dir.path().join("log");
    std::fs::create_dir_all(&logs).unwrap_or_else(|e| panic!("{e}"));
    let store = ChunkStore::open(&dir.path().join("chunks"), MAX_PENDING_BYTES).unwrap_or_else(|e| panic!("{e}"));
    let mut collector = Collector::open(&logs, &dir.path().join("spool"), store.clone(), Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}"));
    let print = |bytes: &[u8]| {
        for instance in 0..4 {
            let name = format!("i-0193e2e0-0000-7000-8000-00000000000{instance}-g1.stdout.log");
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(logs.join(name))
                .unwrap_or_else(|e| panic!("{e}"));
            file.write_all(bytes).unwrap_or_else(|e| panic!("{e}"));
        }
    };
    let (start, wall) = (Instant::now(), OffsetDateTime::now_utc());
    let mut tick = |second: u64| {
        let after = Duration::from_secs(second);
        collector.tick(start + after, wall + after, &[], &HashSet::new(), &mut Vec::new());
    };
    print(b"hello\n");
    tick(0);

    let empty = vec![b'\n'; 4 << 20];
    // The most that this process has held starts at what it holds now.
    std::fs::write("/proc/self/clear_refs", "5").unwrap_or_else(|e| panic!("{e}"));
    let before = kib("VmRSS:");
    // The first second that they print, and a full minute's allowance after it.
    for second in [1, 2, 62, 63] {
        print(&empty);
        tick(second);
    }
    let more = kib("VmHWM:").saturating_sub(before);
    let (chunks, bytes, _) = store.stats();
    // Past the harness, which keeps the output of a test that passes: the run says the number.
    let said = format!("four_instances: {more} KiB more than {before}, {chunks} chunks of {bytes} bytes on the disk");
    writeln!(std::io::stderr(), "{said}").unwrap_or_else(|e| panic!("{e}"));
    assert!(chunks >= 4, "the lines were kept");
    assert!(more < 40 << 10, "{more} KiB more than {before}");
}
