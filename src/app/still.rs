//! Containers that stand still for a moment, so that what they write to their volumes can be read as
//! it was at one point in time (app-backups.md "One moment, not a smear"). The kernel freezes all of
//! their processes, and they go on where they were. Meanwhile nothing starts and nothing ends there
//! ([`super::volumes::VolumeLocks::still`]).
//!
//! An app that stays frozen is worse than a backup that fails. So it goes on by the clock of the thread
//! that froze it, whatever becomes of who asked for it, and an agent that starts lets everything go on
//! first ([`let_go_on`]).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::cgroup;

/// Some containers stand still. They go on when this is dropped, or when their time is over.
#[derive(Debug)]
pub struct Still {
    told: mpsc::Sender<()>,
    until: Instant,
    ended: JoinHandle<bool>,
}

impl Still {
    /// Freezes the containers with these cgroups for `limit`. An error: one of them did not come to a
    /// stop `within` the time for that, and they all go on. What is `held` is let go of after them.
    pub async fn begin(
        cgroups: Vec<PathBuf>,
        held: impl Send + 'static,
        within: Duration,
        limit: Duration,
    ) -> io::Result<Self> {
        let (told, go_on) = mpsc::channel();
        let (frozen, answer) = oneshot::channel();
        let ended = tokio::task::spawn_blocking(move || {
            let _held = held;
            let still = match Frozen::new(cgroups, within) {
                Ok(still) => still,
                Err(e) => {
                    let _ = frozen.send(Err(e));
                    return false;
                }
            };
            if frozen.send(Ok(Instant::now() + limit)).is_err() {
                return false;
            }
            // Also when nobody waits for it any more.
            let in_time = go_on.recv_timeout(limit).is_ok();
            drop(still);
            in_time
        });
        let until = answer.await.map_err(io::Error::other)??;
        Ok(Self { told, until, ended })
    }

    /// How long they stand still from now on.
    pub fn left(&self) -> Duration {
        self.until.saturating_duration_since(Instant::now())
    }

    /// Lets them go on. `true`: they had stood still until now.
    pub async fn go_on(self) -> bool {
        let _ = self.told.send(());
        self.ended.await.unwrap_or(false)
    }
}

struct Frozen(Vec<PathBuf>);

impl Frozen {
    fn new(cgroups: Vec<PathBuf>, within: Duration) -> io::Result<Self> {
        let still = Self(cgroups);
        for dir in &still.0 {
            cgroup::freeze(dir, true)?;
        }
        let until = Instant::now() + within;
        while !still.0.iter().all(|dir| cgroup::is_frozen(dir)) {
            if Instant::now() >= until {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(still)
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        for dir in &self.0 {
            if let Err(e) = cgroup::freeze(dir, false) {
                tracing::error!(cgroup = %dir.display(), error = %e, "a container cannot go on");
            }
        }
    }
}

/// Lets every container go on that an agent before this one left standing still. `parent`: the cgroup
/// that has them all.
pub fn let_go_on(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else { return };
    for dir in entries.filter_map(Result::ok).map(|entry| entry.path()) {
        if cgroup::wants_frozen(&dir) {
            tracing::warn!(cgroup = %dir.display(), "a container still stood still");
            drop(Frozen(vec![dir]));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;

    use super::*;

    /// Directories that look like cgroups. A thread does the kernel's part.
    struct Cgroups {
        root: tempfile::TempDir,
        dirs: Vec<PathBuf>,
    }

    const FROZEN: &str = "populated 1\nfrozen 1\n";
    const RUNS: &str = "populated 1\nfrozen 0\n";

    impl Cgroups {
        fn new(names: &[&str]) -> Self {
            let root = tempfile::tempdir().unwrap();
            let dirs: Vec<PathBuf> = names.iter().map(|name| root.path().join(name)).collect();
            for dir in &dirs {
                fs::create_dir(dir).unwrap();
                fs::write(dir.join("cgroup.freeze"), "0\n").unwrap();
                fs::write(dir.join("cgroup.events"), RUNS).unwrap();
            }
            Self { root, dirs }
        }

        fn wanted(&self) -> Vec<bool> {
            self.dirs.iter().map(|dir| cgroup::wants_frozen(dir)).collect()
        }

        /// What the kernel says once every process has stopped.
        fn stop(&self) {
            for dir in &self.dirs {
                fs::write(dir.join("cgroup.events"), FROZEN).unwrap();
            }
        }
    }

    const SOON: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(20);

    #[tokio::test]
    async fn they_stand_still_until_they_are_told_to_go_on() {
        let cgroups = Cgroups::new(&["db", "web"]);
        cgroups.stop();
        let still = Still::begin(cgroups.dirs.clone(), (), SOON, LONG).await.unwrap();
        assert_eq!(cgroups.wanted(), [true, true]);
        assert!(still.left() > Duration::from_secs(15) && still.left() <= LONG);
        assert!(still.go_on().await);
        assert_eq!(cgroups.wanted(), [false, false]);
    }

    #[tokio::test]
    async fn they_go_on_when_their_time_is_over() {
        let cgroups = Cgroups::new(&["db"]);
        cgroups.stop();
        let held = std::sync::Arc::new(());
        let still = Still::begin(cgroups.dirs.clone(), held.clone(), SOON, SOON).await.unwrap();
        assert_eq!(std::sync::Arc::strong_count(&held), 2);
        tokio::time::sleep(SOON * 6).await;
        assert_eq!(cgroups.wanted(), [false]);
        assert_eq!(std::sync::Arc::strong_count(&held), 1, "their next start does not wait for it either");
        assert_eq!(still.left(), Duration::ZERO);
        assert!(!still.go_on().await, "somebody may have written since");
    }

    #[tokio::test]
    async fn they_go_on_when_nobody_waits_for_them_any_more() {
        let cgroups = Cgroups::new(&["db"]);
        cgroups.stop();
        drop(Still::begin(cgroups.dirs.clone(), (), SOON, LONG).await.unwrap());
        for _ in 0..100 {
            if cgroups.wanted() == [false] {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("it still stands still");
    }

    #[tokio::test]
    async fn when_one_does_not_stop_they_all_go_on() {
        let cgroups = Cgroups::new(&["db", "web"]);
        fs::write(cgroups.dirs[0].join("cgroup.events"), FROZEN).unwrap();
        let refused = Still::begin(cgroups.dirs.clone(), (), SOON, LONG).await.map_err(|e| e.kind());
        assert_eq!(refused.err(), Some(io::ErrorKind::TimedOut));
        assert_eq!(cgroups.wanted(), [false, false]);
        // One that has ended meanwhile is no reason to wait.
        fs::remove_dir_all(&cgroups.dirs[1]).unwrap();
        assert!(Still::begin(cgroups.dirs.clone(), (), SOON, LONG).await.unwrap().go_on().await);
    }

    #[test]
    fn an_agent_that_starts_lets_everything_go_on() {
        let cgroups = Cgroups::new(&["db", "web"]);
        fs::write(cgroups.dirs[1].join("cgroup.freeze"), "1\n").unwrap();
        fs::write(cgroups.root.path().join("cgroup.procs"), "").unwrap();
        let_go_on(cgroups.root.path());
        assert_eq!(cgroups.wanted(), [false, false]);
        let_go_on(&cgroups.root.path().join("nothing"));
    }
}
