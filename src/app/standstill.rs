//! When the server itself has no memory left, and stands still.
//!
//! All containers together have a limit, and when they come to it one of them ends ([`super::pressure`]). What the server
//! keeps beside that limit can be used up as well, and no limit tells it: by the names of the files that somebody has
//! looked at, which the kernel keeps in case that they are asked for again, or by a program that runs beside Oxarium. The
//! kernel then takes the pages of all programs from them, and each reads its own from the disk again at once. Nobody gets
//! on, the console and SSH neither, for minutes, until the kernel ends somebody.
//!
//! The agent's own program stays in memory, so it goes on, and looks at the server as a whole. It stands still when
//! somebody has waited for memory at least half of the time since the last look and less is left than programs need for
//! their pages ([`HARDLY_ANY`]). On the servers that were measured nobody waited for more than 37 % of five seconds as long
//! as they worked, however full they were, and somebody for 76 to 98 % when they stood still. Where a container waits at a
//! limit of its own, the server has more left.
//!
//! What costs nobody anything goes first: the names of all files, and those that have been idle longest sleep. When it
//! stands still again soon after, somebody has to end: the one that has to when all containers have used up their memory.
//! But nobody who holds too little to help ([`HELPS`]). When all are like that the memory is with a program beside Oxarium,
//! and that one is not the agent's to end.

use std::time::Duration;

use tokio::time::Instant;

use crate::cgroup::parse_stall;
use crate::metrics::mem_left;

/// The time between two looks that say something. What happens in less says little.
const SPAN: Duration = Duration::from_secs(4);
/// With less than this nobody has room for the pages of its program.
const HARDLY_ANY: u64 = 32 << 20;
/// Who holds less than this itself is soon back with as much as before, and the server has stood still all the while. Twice
/// what programs need for their pages.
pub const HELPS: u64 = 2 * HARDLY_ANY;
/// For so long the names of files are not worth asking for a second time.
const GIVEN_BACK: Duration = Duration::from_secs(60);

/// The memory of the whole server at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    /// For how long since its start somebody has waited for memory.
    pub waited: Duration,
    /// What it can still give out at once, in bytes.
    pub left: u64,
}

impl Look {
    /// `None` where the kernel does not count who waits.
    pub fn now() -> Option<Self> {
        let pressure = std::fs::read_to_string("/proc/pressure/memory").ok()?;
        Some(Self { waited: Duration::from_micros(parse_stall(&pressure, "some ")?), left: mem_left()? })
    }
}

/// What there is to do for a server that stands still.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finds {
    /// The names of files may be all that is in the way.
    Names,
    /// They are not. Somebody has to end.
    NoMemory,
}

/// The looks at the server.
#[derive(Debug, Default)]
pub struct StandStill {
    before: Option<(Instant, Look)>,
    gave_back: Option<Instant>,
}

impl StandStill {
    /// What was until now does not count.
    pub fn begin(&mut self, now: Instant, look: Option<Look>) {
        self.before = look.map(|look| (now, look));
    }

    pub fn observe(&mut self, now: Instant, look: Option<Look>) -> Option<Finds> {
        let (Some(look), Some((at, before))) = (look, self.before) else {
            self.begin(now, look);
            return None;
        };
        let span = now.duration_since(at);
        if span < SPAN {
            return None;
        }
        self.begin(now, Some(look));
        if look.left >= HARDLY_ANY || look.waited.saturating_sub(before.waited) * 2 < span {
            return None;
        }
        if self.gave_back.is_some_and(|at| now.duration_since(at) < GIVEN_BACK) {
            return Some(Finds::NoMemory);
        }
        self.gave_back = Some(now);
        Some(Finds::Names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_stands_still_when_somebody_waits_most_of_the_time_and_hardly_anything_is_left() {
        use Finds::{Names, NoMemory};
        // Looks so many seconds apart: the part of the time since the last one in which somebody waited, in percent, and
        // the MiB that are left. What each finds.
        let finds = |every: f64, looks: &[(u32, u64)]| {
            let (start, mut server, mut waited) = (Instant::now(), StandStill::default(), Duration::ZERO);
            let every = Duration::from_secs_f64(every);
            let mut look = |n: usize, (percent, left): (u32, u64)| {
                waited += every * percent / 100;
                let look = Look { waited, left: left << 20 };
                server.observe(start + every * u32::try_from(n).unwrap_or(0), Some(look))
            };
            looks.iter().enumerate().filter_map(|(n, one)| Some((n, look(n, *one)?))).collect::<Vec<_>>()
        };
        // One that stood still for a hundred seconds: ten to fifteen after it began somebody is told to end.
        assert_eq!(finds(5.0, &[(5, 12), (88, 0), (90, 0), (2, 1400)]), [(1, Names), (2, NoMemory)]);
        assert_eq!(finds(5.0, &[(5, 12), (88, 0), (10, 180), (5, 160)]), [(1, Names)], "it was the names");
        let works = |every: f64, looks: &[(u32, u64)]| finds(every, looks).is_empty();
        assert!(works(5.0, &[(37, 0); 100]), "it is full");
        assert!(works(5.0, &[(95, 150); 100]), "one container waits at its own limit");
        let taken = [(3, 60), (3, 40), (95, 0), (95, 0), (95, 0), (20, 200), (0, 1400), (0, 1400), (0, 1400)];
        assert!(works(0.5, &taken), "an app has taken it all, and has ended for it");
        // It looks closely, as all containers together are near their limit.
        assert_eq!(finds(0.5, &[(90, 0); 20]), [(8, Names), (16, NoMemory)]);
        // As long as it goes on, the next one ends, and now and then the names go again.
        let all = finds(5.0, &[(90, 0); 27]);
        assert_eq!(all.iter().filter(|(_, what)| *what == Names).map(|(n, _)| *n).collect::<Vec<_>>(), [1, 13, 25]);
        assert_eq!(all.len(), 26);
    }

    #[test]
    fn what_was_before_the_names_went_does_not_count() {
        let (start, mut server) = (Instant::now(), StandStill::default());
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let look = |waited: u64| Some(Look { waited: Duration::from_secs(waited), left: 0 });
        assert_eq!(server.observe(at(0), look(0)), None);
        assert_eq!(server.observe(at(5), look(5)), Some(Finds::Names));
        // That took three seconds, and everybody waited.
        server.begin(at(8), look(8));
        assert_eq!(server.observe(at(13), look(9)), None);
        // A kernel that does not count it, and one that has stopped to.
        assert_eq!(server.observe(at(18), None), None);
        assert_eq!(server.observe(at(23), look(23)), None);
        assert_eq!(StandStill::default().observe(at(0), None), None);
    }

    #[test]
    fn this_server_has_memory() {
        // Where the kernel counts who waits.
        assert!(Look::now().is_none_or(|look| look.left > HARDLY_ANY), "{:?}", Look::now());
    }
}
