//! What BuildKit calls instead of its runc (`images/builder/oxarium-runc`), with a runc of this test's own.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

const PROGRAM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../images/builder/oxarium-runc");

/// Calls it with `args`, and with a runc that does what `body` says; `$n` says there which call it is. Returns how it
/// ended, what it said, and each call of runc with the number of its process, where `me` is the program itself.
fn call(body: &str, args: &[&str]) -> (Option<i32>, String, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let (runc, calls) = (dir.path().join("buildkit-runc"), dir.path().join("calls"));
    let text = format!("#!/bin/sh\necho \"$$ $*\" >> {0}\nn=$(wc -l < {0})\n{body}\n", calls.display());
    std::fs::write(&runc, text).unwrap();
    std::fs::set_permissions(&runc, PermissionsExt::from_mode(0o755)).unwrap();
    let mut program = Command::new(PROGRAM);
    program.args(args).env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()));
    let program = program.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let me = format!("{} ", program.id());
    let output = program.wait_with_output().unwrap();
    let said = [output.stdout, output.stderr].concat();
    let calls = std::fs::read_to_string(&calls).unwrap();
    let calls = calls.lines().map(|line| line.strip_prefix(&me).map_or(line.to_owned(), |args| format!("me {args}")));
    (output.status.code(), String::from_utf8(said).unwrap(), calls.collect())
}

/// One test, so that nobody starts a program while another one is being written.
#[test]
fn a_container_is_deleted_when_nothing_of_its_step_runs_any_more() {
    let not_empty = "echo \"unable to destroy container: unable to remove container's cgroup: Failed to remove paths: \
                     map[cpu:/sys/fs/cgroup/cpu/x0m3]\" >&2; exit 1";
    let delete = ["--log", "/state/runc-log.json", "--log-format", "json", "delete", "x0m3"];
    let (status, said, calls) = call(&format!("[ \"$n\" -lt 4 ] || exit 0\n{not_empty}"), &delete);
    assert_eq!((status, said.as_str(), calls.len()), (Some(0), "", 4), "{calls:?}");
    assert!(calls.iter().all(|call| call.ends_with(&format!(" {}", delete.join(" ")))), "{calls:?}");

    // Another failure is no reason to wait, and is told as it is.
    let (status, said, calls) = call("echo 'container does not exist' >&2; exit 3", &delete);
    assert_eq!((status, said.as_str(), calls.len()), (Some(3), "container does not exist\n", 1));

    // BuildKit sends its signals to the process that it has started: runc is that one.
    let run = ["--log", "/state/runc-log.json", "run", "--bundle", "/state/executor/x0m3", "--keep", "x0m3"];
    let (status, said, calls) = call("echo of the step; exit 7", &run);
    assert_eq!((status, said.as_str()), (Some(7), "of the step\n"));
    assert_eq!(calls, [format!("me {}", run.join(" "))]);
}
