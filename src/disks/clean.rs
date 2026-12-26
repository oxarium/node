//! Which backups go (app-backups.md, "Deleting"), and with them what nobody needs any more.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use super::packs::Name;
use super::set::{LISTS, Set};
use super::summary::{self, Summary};
use super::{Error, Id};

const DAY: i64 = 86_400;
/// How many backups go in one run, at most: a clock that is years ahead does not empty a set.
const AT_ONCE: usize = 3;

/// How long backups are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keep {
    /// Every backup of the last days.
    pub days: u32,
    /// After that the newest of each week, for so many weeks more.
    pub weeks: u32,
}

/// A week begins on Monday (UTC).
fn week(seconds: i64) -> i64 {
    // 1970 began on a Thursday.
    (seconds.div_euclid(DAY) + 3).div_euclid(7)
}

/// Those of `all` that may go, the oldest first. `all`: when they were made and whether they are whole,
/// the oldest first.
fn due(all: &[(i64, bool)], keep: Keep, now: i64) -> Vec<usize> {
    let days = i64::from(keep.days) * DAY;
    let better = |a: &usize, b: &usize| (all[*a].1, *a).cmp(&(all[*b].1, *b));
    let newest = (0..all.len()).max_by(better);
    let of_its_week = |n: usize| (0..all.len()).filter(|other| week(all[*other].0) == week(all[n].0)).max_by(better);
    let kept = |n: usize| {
        let age = now - all[n].0;
        let in_time = age <= days || (age <= days + i64::from(keep.weeks) * 7 * DAY && of_its_week(n) == Some(n));
        in_time || newest == Some(n)
    };
    (0..all.len()).filter(|n| !kept(*n)).take(AT_ONCE).collect()
}

/// What is there afterwards.
#[derive(Debug)]
pub struct Left {
    /// The oldest first, without their packs.
    pub backups: Vec<Summary>,
    /// Of the whole set.
    pub bytes: u64,
    /// How many objects went.
    pub deleted: usize,
}

/// Deletes the backups that `keep` does not cover any more, and whatever no backup needs. Nobody else
/// may work on the set meanwhile. `now`: in seconds.
pub fn run(set: &Set<'_>, keep: Keep, now: i64) -> Result<Left, Error> {
    let there = set.inventory()?;
    let mut backups = Vec::new();
    for id in &there.summaries {
        match set.summary(*id) {
            // A large set has many packs, and each of its backups names most of them.
            Ok(summary) => backups.push((*id, Some(Summary { packs: Vec::new(), ..summary }))),
            Err(e) if e.code() == "damaged" => {
                tracing::warn!(backup = %id, error = %e, "the summary of a backup is damaged");
                backups.push((*id, None));
            }
            Err(e) => return Err(e),
        }
    }
    let ages: Vec<_> = backups.iter().map(|(id, of)| (id.seconds(), of.as_ref().is_some_and(|of| of.whole))).collect();
    let mut deleted = 0;
    let mut delete = |names: Vec<String>| {
        deleted += names.len();
        if names.is_empty() { Ok(()) } else { set.store.delete(&names).map_err(|e| Error::store(&names[0], e)) }
    };
    let due = due(&ages, keep, now);
    delete(due.iter().map(|n| summary::name(backups[*n].0)).collect())?;
    let mut n = 0;
    backups.retain(|_| {
        n += 1;
        !due.contains(&(n - 1))
    });
    // What a backup needs whose summary nobody can read is not known: nothing else goes while it is there.
    if backups.iter().all(|(_, of)| of.is_some()) {
        let mut lists: BTreeSet<Id> = there.lists;
        let mut needed: HashSet<Name> = HashSet::new();
        for (id, _) in &backups {
            let summary = set.summary(*id)?;
            if let Some(Ok(list)) = summary.list.name.strip_prefix(LISTS).map(str::parse) {
                lists.remove(&list);
            }
            needed.extend(summary.packs.iter().filter_map(|pack| Name::of(&pack.name)));
        }
        delete(lists.iter().map(|id| format!("{LISTS}{id}")).collect())?;
        let packs = there.packs.iter().filter(|(name, _)| !needed.contains(name));
        delete(packs.map(|(name, _)| name.to_string()).collect())?;
    }
    let backups = backups.into_iter().filter_map(|(_, of)| of).collect();
    Ok(Left { backups, bytes: if deleted > 0 { set.inventory()?.bytes } else { there.bytes }, deleted })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const KEEP: Keep = Keep { days: 7, weeks: 4 };

    #[test]
    fn a_week_begins_on_monday() {
        // 2026-12-27 was a Sunday, 2026-12-28 a Monday.
        let sunday = 1_798_329_600;
        assert_eq!(sunday % DAY, 0);
        assert_eq!(week(sunday + DAY - 1), week(sunday - 6 * DAY));
        assert_eq!(week(sunday + DAY), week(sunday) + 1);
    }

    /// A backup each night for a year: every night the last week is there, and one of each week before.
    #[test]
    fn a_week_of_nights_and_a_month_of_weeks_stay() {
        let begin = 1_798_336_800;
        let mut all: Vec<(i64, bool)> = Vec::new();
        for night in 0..365 {
            let now = begin + night * DAY;
            all.push((now, true));
            for n in due(&all, KEEP, now).into_iter().rev() {
                all.remove(n);
            }
            let ages: Vec<i64> = all.iter().rev().map(|(at, _)| (now - at) / DAY).collect();
            let recent = night.min(7) + 1;
            assert_eq!(ages[..recent as usize], (0..recent).collect::<Vec<_>>()[..], "night {night}");
            if night >= 42 {
                let older = &ages[recent as usize..];
                assert!((3..=5).contains(&older.len()), "night {night}: {ages:?}");
                assert!(
                    older.is_sorted_by(|a, b| b - a == 7) && older[older.len() - 1] >= 28,
                    "night {night}: {ages:?}"
                );
            }
        }
    }

    #[test]
    fn a_whole_one_stays_before_one_that_is_not() {
        let now = 1_798_336_800;
        let ages = |all: &[(i64, bool)]| {
            let all: Vec<_> = all.iter().map(|(days, whole)| (now - days * DAY, *whole)).collect();
            due(&all, KEEP, now)
        };
        // The newest whole one stays, however old it is.
        assert_eq!(ages(&[(400, true), (300, true), (200, false), (1, false)]), [0, 2]);
        // Of a week the newest whole one, though there is a newer one.
        let of_a_week = |days| week(now - days * DAY);
        let monday = (20..27).find(|days| of_a_week(*days) != of_a_week(days + 1)).unwrap();
        assert_eq!(ages(&[(monday, true), (monday - 1, false), (0, true)]), [1]);
        // Three at a time.
        assert_eq!(ages(&(0..10).map(|n| (400 - n, true)).collect::<Vec<_>>()), [0, 1, 2]);
        assert_eq!(ages(&[(400, false)]), [0; 0]);
        assert_eq!(ages(&[]), [0; 0]);
    }
}
