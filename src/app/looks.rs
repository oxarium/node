//! When the agent looks at the memory of a task, for as long as that runs ([`super::crawl`]).
//!
//! Near its limit it is looked at every second. Further below it the kernel tells when the task has taken all of its limit
//! ([`super::alarm`]), and the usual samples do for the rest.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use super::alarm::{Alarm, Alarms};
use super::crawl::{self, Crawl, Finds};
use super::pressure::Pressure;
use crate::cgroup::{MemoryLook, ROOM_FOR_FILES, hold_at, memory_look, room, set_room, tell_at};

/// The looks at one task.
pub struct Looks {
    /// Of which instance it is.
    id: String,
    alarms: Alarms,
    pressure: Pressure,
    crawl: Crawl,
    /// When the next look is due.
    pub next: Option<Instant>,
    /// Set while the task is not near its limit: who is told, and until when.
    held_back: Arc<Notify>,
    alarm: Option<Alarm>,
}

impl Looks {
    pub fn new(id: &str, alarms: Alarms, pressure: Pressure) -> Self {
        Self {
            id: id.to_owned(),
            alarms,
            pressure,
            crawl: Crawl::default(),
            next: None,
            held_back: Arc::default(),
            alarm: None,
        }
    }

    /// There is no task to look at, or it is about to end.
    pub fn stop(&mut self) {
        self.next = None;
        self.alarm = None;
        self.crawl.reset();
    }

    /// Returns when the kernel holds the task back. The next look is due then.
    pub async fn held_back(&mut self) {
        self.held_back.notified().await;
        self.alarm = None;
        self.next = Some(Instant::now());
    }

    /// Whether the next look is due. It is asked for once.
    pub fn due(&mut self, now: Instant) -> bool {
        self.next.take_if(|at| *at <= now).is_some()
    }

    /// One look at the task in this cgroup, which gives it the room for files that it needs. What else it finds is that the
    /// task is out of memory without the kernel's word. `usual`: from this look to the next while it is far from its limit.
    pub fn look(&mut self, now: Instant, dir: &Path, limit: u64, usual: Option<Duration>) -> Option<Finds> {
        let is_near = |look: &Option<MemoryLook>| look.as_ref().is_some_and(|look| crawl::near(look.current, limit));
        let mut look = memory_look(dir);
        if !is_near(&look) && self.alarm.is_none() {
            // Back to the usual samples, unless the kernel tells before the next one. What it took just now it does not tell.
            self.alarm = self.alarms.set(&dir.join("memory.events"), &self.held_back);
            look = memory_look(dir);
        }
        self.next = if is_near(&look) {
            hold_at(Some(dir), limit);
            Some(now + crawl::CHECK_EVERY)
        } else {
            // Room is there for as long as it is used. Without an alarm nobody would give it back in time.
            if look.is_some() && self.alarm.is_some() {
                tell_at(dir, limit);
            } else if look.is_some() {
                set_room(dir, limit, ROOM_FOR_FILES);
            }
            usual.map(|usual| now + usual)
        };
        let finds = self.crawl.observe(now, look, limit)?;
        if finds == Finds::NeedsRoom {
            self.give_room(dir, limit);
            return None;
        }
        Some(finds)
    }

    /// It reads the files that it uses again and again: more room for them, when the server has it.
    fn give_room(&mut self, dir: &Path, limit: u64) {
        let has = room(dir, limit);
        let Some(more) = crawl::more_room(has, self.pressure.available()) else { return };
        tracing::info!(instance = %self.id, mib = more >> 20, "an instance needs more room for its files above its limit");
        set_room(dir, limit, more);
        self.crawl.has_more_room(more - has);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const LIMIT: u64 = 128 * MIB;

    #[tokio::test]
    async fn a_task_is_looked_at_closely_only_near_its_limit() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let write = |file: &str, text: String| {
            std::fs::write(dir.path().join(file), text).unwrap_or_else(|e| panic!("{file}: {e}"));
        };
        let read = |file: &str| std::fs::read_to_string(dir.path().join(file)).unwrap_or_default();
        let holds = |own: u64, files: u64| {
            write("memory.stat", format!("anon {}\nfile {}\n", own * MIB, files * MIB));
            write("memory.current", format!("{}\n", (own + files) * MIB));
        };
        write("memory.events", "high 0\n".to_owned());
        let mut looks = Looks::new("one", Alarms::start(), Pressure::default());
        let (now, usual) = (Instant::now(), Duration::from_secs(15));
        assert!(!looks.due(now), "nobody has asked for one");
        looks.next = Some(now);
        assert!(looks.due(now) && !looks.due(now), "one for each time that is asked");

        // Far from its limit: the kernel tells when it has taken all of it.
        holds(20, 10);
        assert_eq!(looks.look(now, dir.path(), LIMIT, Some(usual)), None);
        assert_eq!((looks.next, read("memory.high")), (Some(now + usual), LIMIT.to_string()));
        write("memory.events", "high 1\n".to_owned());
        let told = tokio::time::timeout(Duration::from_secs(5), looks.held_back()).await;
        assert!(told.is_ok() && looks.due(Instant::now()));

        // At its limit with the files that it reads: there is room for them.
        holds(60, 68);
        assert_eq!(looks.look(now, dir.path(), LIMIT, None), None);
        assert_eq!(looks.next, Some(now + crawl::CHECK_EVERY));
        assert_eq!(read("memory.high"), (LIMIT + ROOM_FOR_FILES).to_string());

        // It keeps more than its limit itself.
        holds(129, 0);
        assert_eq!(looks.look(now, dir.path(), LIMIT, None), Some(Finds::Above));

        looks.next = Some(now);
        looks.stop();
        assert!(!looks.due(now));
    }
}
