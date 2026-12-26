//! Images that are fetched before something needs them (fleet-protocol.md "Image prefetch"): one at
//! a time, each with its own pause after a failure, and what the report says about them. A release
//! that has to stop the old container first, because both would write to one disk, waits for them.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use tokio::time::Instant;

use crate::backoff::Backoff;
use crate::protocol::types::{PrefetchReport, PrefetchState};
use crate::validate::{ImageRef, Prefetch};

/// The pause after a pull that failed: the first and the longest.
const PAUSE_MIN: Duration = Duration::from_secs(10);
const PAUSE_MAX: Duration = Duration::from_secs(600);
/// As much of an error as a report carries, in characters.
const MAX_MESSAGE: usize = 300;

struct Failure {
    backoff: Backoff,
    again: Instant,
    message: String,
}

#[derive(Default)]
pub(super) struct Ahead {
    in_flight: bool,
    /// The images that the node holds, and whether that has been looked at since images were last
    /// thrown away.
    held: HashMap<ImageRef, bool>,
    failed: HashMap<ImageRef, Failure>,
    /// What releases waited for when the list was last looked at.
    awaited: HashSet<ImageRef>,
    /// The disk is too full for what nobody needs yet.
    full: bool,
}

impl Ahead {
    pub fn in_flight(&self) -> bool {
        self.in_flight
    }

    /// The image whose turn it is; on a disk that is `full` only one that a release waits for. An
    /// image that has left the list is forgotten, its failures too: when it comes back, somebody
    /// asks for it again. So does a release that begins to wait for one: it counts its own tries.
    pub fn next<'a>(&mut self, list: &'a [Prefetch], full: bool, now: Instant) -> Option<&'a Prefetch> {
        let listed: HashSet<&ImageRef> = list.iter().map(|p| &p.image).collect();
        self.held.retain(|image, _| listed.contains(image));
        let awaited: HashSet<ImageRef> = list.iter().filter(|p| p.awaited).map(|p| p.image.clone()).collect();
        let before = std::mem::replace(&mut self.awaited, awaited);
        self.failed
            .retain(|image, _| listed.contains(image) && (before.contains(image) || !self.awaited.contains(image)));
        self.full = full;
        if self.in_flight {
            return None;
        }
        list.iter().filter(|p| p.awaited || !full).find(|p| {
            self.held.get(&p.image) != Some(&true) && self.failed.get(&p.image).is_none_or(|f| f.again <= now)
        })
    }

    pub fn started(&mut self) {
        self.in_flight = true;
    }

    pub fn ended(&mut self, image: ImageRef, result: Result<(), String>, now: Instant) {
        self.in_flight = false;
        match result {
            Ok(()) => {
                self.failed.remove(&image);
                self.held.insert(image, true);
            }
            Err(message) => {
                self.held.remove(&image);
                let failure = self.failed.entry(image).or_insert_with(|| Failure {
                    backoff: Backoff::new(PAUSE_MIN, PAUSE_MAX),
                    again: now,
                    message: String::new(),
                });
                failure.again = now + failure.backoff.next_delay();
                failure.message = message.chars().take(MAX_MESSAGE).collect();
            }
        }
    }

    /// Images are thrown away, all but `kept`: those are looked at once more, for somebody may have
    /// removed one by hand.
    pub fn collected(&mut self, kept: &HashSet<String>) {
        self.held.retain(|image, _| kept.contains(image.as_str()));
        for looked_at in self.held.values_mut() {
            *looked_at = false;
        }
    }

    /// When a pull that failed is due once more.
    pub fn next_try(&self, now: Instant) -> Option<Instant> {
        self.failed.values().map(|f| f.again).filter(|at| *at > now).min()
    }

    /// An image that is on its way, or waits for its turn, is not in it. `None`: the control plane
    /// asks for none.
    pub fn report(&self, list: &[Prefetch]) -> Option<Vec<PrefetchReport>> {
        if list.is_empty() {
            return None;
        }
        let of = |p: &Prefetch| {
            // Of the time before a release waited for it: `next` forgets it.
            let failure = self.failed.get(&p.image).filter(|_| !p.awaited || self.awaited.contains(&p.image));
            let state = match failure {
                Some(_) => PrefetchState::Failed,
                None if self.held.contains_key(&p.image) => PrefetchState::Held,
                None if self.full && !p.awaited => PrefetchState::NotNow,
                None => return None,
            };
            Some(PrefetchReport {
                image: p.image.as_str().to_owned(),
                state,
                tries: failure.map(|f| f.backoff.attempts()),
                message: failure.map(|f| f.message.clone()),
            })
        };
        Some(list.iter().filter_map(of).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(names: &[&str]) -> Vec<Prefetch> {
        let image = |name: &&str| match format!("registry:5000/acme/{name}:1").parse() {
            Ok(image) => Prefetch { image, postgres: false, awaited: false, pull: None },
            Err(_) => panic!("image reference"),
        };
        names.iter().map(image).collect()
    }

    /// `web=held` and so on, in the order of the report.
    fn said(ahead: &Ahead, list: &[Prefetch]) -> Vec<String> {
        let one = |r: PrefetchReport| {
            let name = r.image.trim_start_matches("registry:5000/acme/").trim_end_matches(":1").to_owned();
            match r.state {
                PrefetchState::Held => format!("{name}=held"),
                PrefetchState::NotNow => format!("{name}=not_now"),
                PrefetchState::Failed => {
                    format!("{name}=failed {} {}", r.tries.unwrap_or_default(), r.message.unwrap_or_default())
                }
            }
        };
        ahead.report(list).unwrap_or_default().into_iter().map(one).collect()
    }

    #[test]
    fn one_after_the_other_and_a_failure_holds_up_only_itself() {
        let (list, mut now, mut ahead) = (list(&["web", "db"]), Instant::now(), Ahead::default());
        assert_eq!(ahead.report(&[]), None, "nobody asks");
        assert_eq!(ahead.next(&list, false, now), Some(&list[0]));
        assert_eq!(ahead.report(&list), Some(vec![]), "asked, and nothing is known yet");
        ahead.started();
        assert_eq!(ahead.next(&list, false, now), None, "one at a time");
        ahead.ended(list[0].image.clone(), Err("no answer".to_owned()), now);
        assert_eq!(ahead.next(&list, false, now), Some(&list[1]));
        ahead.started();
        ahead.ended(list[1].image.clone(), Ok(()), now);
        assert_eq!(said(&ahead, &list), ["web=failed 1 no answer", "db=held"]);

        assert_eq!(ahead.next(&list, false, now), None);
        let again = ahead.next_try(now).unwrap_or(now);
        assert!(again > now && again <= now + PAUSE_MIN, "the first pause is short");
        now = again;
        assert_eq!(ahead.next(&list, false, now), Some(&list[0]));
        assert_eq!(ahead.next_try(now), None, "a time that has come wakes nobody");
        ahead.started();
        ahead.ended(list[0].image.clone(), Err("x".repeat(5000)), now);
        assert_eq!(
            ahead.report(&list).map(|r| (r[0].tries, r[0].message.as_ref().map(String::len))),
            Some((Some(2), Some(300)))
        );
        now += PAUSE_MAX;
        ahead.started();
        ahead.ended(list[0].image.clone(), Ok(()), now);
        assert_eq!(said(&ahead, &list), ["web=held", "db=held"]);
    }

    #[test]
    fn an_image_that_left_the_list_is_tried_afresh() {
        let (all, now, mut ahead) = (list(&["web", "db"]), Instant::now(), Ahead::default());
        ahead.ended(all[0].image.clone(), Err("no answer".to_owned()), now);
        assert_eq!(ahead.next(&all[1..], false, now), Some(&all[1]));
        assert_eq!(ahead.next(&all, false, now), Some(&all[0]), "no pause is left of the last time");
        assert_eq!(said(&ahead, &all), [""; 0]);
    }

    #[test]
    fn a_release_counts_its_own_tries() {
        let (mut list, now, mut ahead) = (list(&["web"]), Instant::now(), Ahead::default());
        for _ in 0..5 {
            ahead.ended(list[0].image.clone(), Err("no answer".to_owned()), now);
        }
        assert_eq!(ahead.next(&list, false, now), None);
        assert_eq!(said(&ahead, &list), ["web=failed 5 no answer"]);
        list[0].awaited = true;
        assert_eq!(said(&ahead, &list), [""; 0], "nothing was tried for the release yet");
        assert_eq!(ahead.next(&list, false, now), Some(&list[0]), "at once");
        ahead.ended(list[0].image.clone(), Err("no answer".to_owned()), now);
        assert_eq!(ahead.next(&list, false, now), None);
        assert_eq!(said(&ahead, &list), ["web=failed 1 no answer"]);
        list[0].awaited = false;
        assert_eq!(ahead.next(&list, false, now), None, "the pause stays when nobody waits any more");
        assert_eq!(said(&ahead, &list), ["web=failed 1 no answer"]);
    }

    #[test]
    fn a_full_disk_takes_only_what_a_release_waits_for() {
        let (mut list, now, mut ahead) = (list(&["web", "db"]), Instant::now(), Ahead::default());
        ahead.ended(list[1].image.clone(), Ok(()), now);
        assert_eq!(ahead.next(&list, true, now), None);
        assert_eq!(said(&ahead, &list), ["web=not_now", "db=held"]);
        assert_eq!(ahead.next(&list, false, now), Some(&list[0]), "there is room again");
        assert_eq!(said(&ahead, &list), ["db=held"]);
        list[0].awaited = true;
        assert_eq!(ahead.next(&list, true, now), Some(&list[0]));
        assert_eq!(said(&ahead, &list), ["db=held"], "on its way");
    }

    #[test]
    fn what_was_kept_stays_held_and_is_looked_at_once_more() {
        let (list, now, mut ahead) = (list(&["web", "db"]), Instant::now(), Ahead::default());
        for p in &list {
            ahead.ended(p.image.clone(), Ok(()), now);
        }
        ahead.collected(&HashSet::from([list[1].image.as_str().to_owned()]));
        assert_eq!(said(&ahead, &list), ["db=held"]);
        assert_eq!(ahead.next(&list, false, now), Some(&list[0]));
        ahead.ended(list[0].image.clone(), Ok(()), now);
        assert_eq!(ahead.next(&list, false, now), Some(&list[1]));
        assert_eq!(said(&ahead, &list), ["web=held", "db=held"], "no gap in the report meanwhile");
        ahead.ended(list[1].image.clone(), Ok(()), now);
        assert_eq!(ahead.next(&list, false, now), None);
    }
}
