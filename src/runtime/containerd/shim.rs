//! The program that containerd has beside each task, its shim, when it does not do its work any more. containerd waits for
//! it for as long as it is there, and the task can be neither deleted nor started again. When it is gone, containerd cleans
//! up after it, and forgets the task.

use std::io;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use super::start_time;

const PROGRAMS: [&str; 2] = ["containerd-shim-runsc-v1", "containerd-shim-runc-v2"];

/// More than a process needs to be gone that is not held by the kernel.
const GONE_WITHIN: Duration = Duration::from_secs(2);

/// Ends the shim of a container and waits until it is gone. `false`: it has none.
pub(super) fn end(namespace: &str, container_id: &str) -> io::Result<bool> {
    let mut found = false;
    for entry in std::fs::read_dir("/proc")?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else { continue };
        let words = || std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
        // Every start asks for this, and hardly ever is one there.
        if !is_shim(&words(), namespace, container_id) {
            continue;
        }
        let Some(started) = start_time(pid) else { continue };
        // The pid alone could be another process's by now.
        if !is_shim(&words(), namespace, container_id) || start_time(pid) != Some(started) {
            continue;
        }
        match kill(Pid::from_raw(pid.cast_signed()), Signal::SIGKILL) {
            Ok(()) | Err(Errno::ESRCH) => found = true,
            Err(e) => return Err(e.into()),
        }
        let killed = Instant::now();
        while start_time(pid) == Some(started) && killed.elapsed() < GONE_WITHIN {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    Ok(found)
}

/// Whether a process with this command line is the shim of the container. containerd calls the same program to start a shim
/// and to clean up after one: then the last word says that, and stands alone.
fn is_shim(cmdline: &[u8], namespace: &str, container_id: &str) -> bool {
    let Ok(cmdline) = std::str::from_utf8(cmdline) else { return false };
    let mut words = cmdline.split_terminator('\0');
    let program = words.next().and_then(|path| path.rsplit('/').next()).unwrap_or_default();
    let options: Vec<&str> = words.filter(|word| *word != "-debug").collect();
    let says = |name: &str, value: &str| options.chunks(2).any(|pair| pair == [name, value]);
    PROGRAMS.contains(&program)
        && options.len().is_multiple_of(2)
        && says("-namespace", namespace)
        && says("-id", container_id)
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Child, Command};

    use super::*;

    #[test]
    fn a_shim_is_known_by_its_container() {
        let is = |line: &str| is_shim((line.replace(' ', "\0") + "\0").as_bytes(), "oxarium", "i-x-g1");
        for shim in [
            "/usr/local/bin/containerd-shim-runsc-v1 -namespace oxarium -address /run/containerd/containerd.sock -id i-x-g1",
            "/usr/local/bin/containerd-shim-runc-v2 -namespace oxarium -id i-x-g1 -address /run/containerd/containerd.sock",
            "/usr/local/bin/containerd-shim-runc-v2 -namespace oxarium -id i-x-g1 -address /run/containerd/containerd.sock -debug",
        ] {
            assert!(is(shim), "{shim}");
        }
        for other in [
            "",
            "/usr/local/bin/containerd-shim-runsc-v1 -namespace oxarium -address /a -id i-x-g10",
            "/usr/local/bin/containerd-shim-runsc-v1 -namespace moby -address /a -id i-x-g1",
            "/usr/local/bin/containerd-shim-runsc-v1 -namespace oxarium -address /a -publish-binary /b -id i-x-g1 start",
            "/usr/local/bin/containerd-shim-runsc-v1 -namespace oxarium -address /a -publish-binary /b -id i-x-g1 -bundle /c delete",
            "/usr/local/bin/runsc -namespace oxarium -id i-x-g1",
            "grep /containerd-shim-runsc-v1 -namespace oxarium -id i-x-g1",
        ] {
            assert!(!is(other), "{other}");
        }
    }

    #[test]
    fn only_the_shim_of_that_container_is_ended() {
        // A shell that looks like one.
        let shim = |id: &str| -> Child {
            let mut command = Command::new("sh");
            command.arg0("/bin/containerd-shim-runsc-v1");
            command.args(["-c", "while :; do sleep 0.2; done", "-namespace", "a-test", "-id", id]);
            command.spawn().unwrap_or_else(|e| panic!("{e}"))
        };
        let id = format!("i-{}-g1", std::process::id());
        let (mut one, mut other) = (shim(&id), shim(&format!("{id}0")));
        let end = || end("a-test", &id).unwrap_or_else(|e| panic!("{e}"));
        assert!(end());
        assert_eq!(start_time(one.id()), None, "it is gone by then");
        let status = one.wait().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(status.signal(), Some(9));
        assert!(!end(), "it is gone");
        assert!(matches!(other.try_wait(), Ok(None)), "the other one goes on");
        let _ = other.kill();
        let _ = other.wait();
    }
}
