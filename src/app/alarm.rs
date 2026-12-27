//! The kernel tells as soon as an app has taken all of its limit.
//!
//! The usual looks at an app are 15 seconds apart, and one that leaks is above its limit in less. `memory.events` of its
//! cgroup counts each time that the kernel makes it wait ([`crate::cgroup::tell_at`]), and inotify tells that it has
//! changed. One inotify is enough for all apps, and it must not be more: a server has only 128 for each of its users.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use nix::sys::inotify::{AddWatchFlags, WatchDescriptor};
use tokio::sync::Notify;

use crate::inotify::Changes;

type Waiting = HashMap<WatchDescriptor, Arc<Notify>>;

struct Shared {
    changes: Changes,
    waiting: Mutex<Waiting>,
}

impl Shared {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The alarms of all apps of an agent.
#[derive(Clone)]
pub struct Alarms(Option<Arc<Shared>>);

impl Alarms {
    /// Without the kernel's help the usual looks have to do.
    pub fn start() -> Self {
        let changes = match Changes::new() {
            Ok(changes) => changes,
            Err(e) => {
                tracing::warn!(error = %e, "the kernel cannot tell when it holds an app's memory back");
                return Self(None);
            }
        };
        let shared = Arc::new(Shared { changes, waiting: Mutex::default() });
        let reads = shared.clone();
        tokio::spawn(async move {
            while let Ok(events) = reads.changes.next().await {
                for event in events {
                    if let Some(wake) = reads.waiting().remove(&event.wd) {
                        wake.notify_one();
                    }
                }
            }
        });
        Self(Some(shared))
    }

    /// Notifies `wake` once, the next time that the kernel holds the memory of a cgroup back: `events` is its
    /// `memory.events`, or `memory.events.local` for its own limit alone.
    pub fn set(&self, events: &Path, wake: &Arc<Notify>) -> Option<Alarm> {
        let shared = self.0.clone()?;
        let mut waiting = shared.waiting();
        let once = AddWatchFlags::IN_MODIFY | AddWatchFlags::IN_ONESHOT;
        let watch = shared.changes.add(events, once).ok()?;
        waiting.insert(watch, wake.clone());
        drop(waiting);
        Some(Alarm { shared, watch })
    }
}

/// Set for as long as it is kept.
pub struct Alarm {
    shared: Arc<Shared>,
    watch: WatchDescriptor,
}

impl Drop for Alarm {
    fn drop(&mut self) {
        // One that has told is gone by itself.
        if self.shared.waiting().remove(&self.watch).is_some() {
            self.shared.changes.remove(self.watch);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn an_alarm_tells_once_and_only_while_it_is_set() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let events = dir.path().join("memory.events");
        let held = |times: u32| {
            std::fs::write(&events, format!("low 0\nhigh {times}\nmax 0\n")).unwrap_or_else(|e| panic!("{e}"));
        };
        let alarms = Alarms::start();
        let wake = Arc::new(Notify::new());
        let told = async || tokio::time::timeout(Duration::from_millis(300), wake.notified()).await.is_ok();
        assert!(alarms.set(&events, &wake).is_none(), "a cgroup that is gone");

        held(0);
        let alarm = alarms.set(&events, &wake);
        assert!(alarm.is_some() && !told().await);
        held(1);
        assert!(told().await);
        held(2);
        assert!(!told().await, "once");
        drop(alarm);

        let alarm = alarms.set(&events, &wake);
        held(3);
        assert!(told().await, "and again when it is set again");
        drop(alarm);
        drop(alarms.set(&events, &wake));
        held(4);
        assert!(!told().await, "nobody waits for it any more");
        assert!(alarms.0.is_some_and(|shared| shared.waiting().is_empty()));
    }
}
