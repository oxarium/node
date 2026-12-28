//! The images of sandboxes: how they come to the server, and how long they stay.
//!
//! Whoever makes a sandbox names an image that nobody here has looked into, and a layer may have a thousand times more in
//! it than it weighs. So what there is of an image is counted while it comes. One that is larger than an image may be, or
//! that fills the disk, is given up on the way, and goes with the container that it has come for.
//!
//! One that is there stays for a week after the last sandbox has begun with it, for the next one starts sooner that way.
//! When each was used last is written down (`sandbox-images.json`), and so is known to the agent after this one.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::pin::pin;
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, sleep, timeout};

use crate::metrics::{self, Disk};
use crate::runtime::{Fetched, PullAuth, Puller, RuntimeDriver, RuntimeError};
use crate::state::StateDir;
use crate::validate::ImageRef;

/// What may come out of the layers of an image: so many bytes, and so many files.
const UNPACKED: u64 = 8 << 30;
const FILES: u64 = 500_000;
/// They come one after the other. Nobody waits longer than this for one that comes slowly.
const TURN: Duration = Duration::from_secs(60);
/// So often the disk is looked at while one comes.
const LOOKS: Duration = Duration::from_secs(1);
/// And so often the image is counted, when the disk gives no reason to do it sooner.
const COUNTS: Duration = Duration::from_secs(10);
/// A count may take long, for each file of a layer that is being unpacked is looked at. The pause after it is so many times
/// longer.
const PAUSE: u32 = 10;

/// A use is not written down when one of this image was so many seconds ago.
const AGAIN_S: i64 = 3600;
/// So an image stays for at least a week.
const KEPT_S: i64 = 7 * 24 * 3600 + AGAIN_S;
/// And no more of them than this, however small they are.
const MOST_KEPT: usize = 200;

/// Words that the console knows.
const DISK_FULL: &str = "disk_full";
const TOO_LARGE: &str = "image_too_large";

/// The disk that images come to, and what one may bring there.
#[derive(Clone, Debug)]
pub struct Room {
    pub disk: PathBuf,
    /// The used share at which the disk counts as full.
    pub full: f64,
    pub unpacked: u64,
    pub files: u64,
}

impl Room {
    pub fn new(disk: PathBuf, full: f64) -> Self {
        Self { disk, full, unpacked: UNPACKED, files: FILES }
    }
}

/// When a sandbox has begun with each image, in seconds since 1970.
type Uses = BTreeMap<String, i64>;

pub struct Images {
    room: Room,
    turn: Semaphore,
    uses: Mutex<Uses>,
    state: StateDir,
}

impl Images {
    pub fn new(room: Room, state: StateDir) -> Self {
        let uses = state.read_json_opt(&state.sandbox_images_path()).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "it is not known any more when the images of sandboxes were used");
            None
        });
        Self { room, turn: Semaphore::new(1), uses: Mutex::new(uses.unwrap_or_default()), state }
    }

    /// A sandbox begins with this one.
    pub async fn used(&self, image: &ImageRef, now: OffsetDateTime) {
        let (mut uses, now) = (self.uses.lock().await, now.unix_timestamp());
        if uses.get(image.as_str()).is_some_and(|at| (now - AGAIN_S..=now).contains(at)) {
            return;
        }
        uses.insert(image.as_str().to_owned(), now);
        leave_out(&mut uses, now);
        let (state, all) = (self.state.clone(), uses.clone());
        let written = tokio::task::spawn_blocking(move || state.write_json(&state.sandbox_images_path(), &all)).await;
        if let Err(e) = written.unwrap_or_else(|e| Err(io::Error::other(e))) {
            tracing::warn!(error = %e, "cannot write down when the images of sandboxes were used");
        }
    }

    /// Those that stay, whether a sandbox has them now or not.
    pub async fn kept(&self, now: OffsetDateTime) -> Vec<String> {
        let mut uses = self.uses.lock().await;
        leave_out(&mut uses, now.unix_timestamp());
        uses.keys().cloned().collect()
    }

    /// The image is there when this returns, unless its layers have more than `packed` bytes. When this is dropped it does
    /// not come any further.
    pub async fn load<R: RuntimeDriver>(
        &self,
        puller: &Puller<R>,
        image: &ImageRef,
        auth: Option<&PullAuth>,
        packed: u64,
        container_id: &str,
    ) -> Result<(), RuntimeError> {
        let runtime = puller.runtime();
        if runtime.image_ready(image).await? {
            return Ok(());
        }
        let turn = self.turn.acquire().await;
        // It may have come for another one in the meantime.
        if runtime.image_ready(image).await? {
            return Ok(());
        }
        let before = metrics::disk(&self.room.disk);
        if before.used >= self.room.full {
            return Err(RuntimeError::Invalid(DISK_FULL.to_owned()));
        }
        let comes = async {
            let mut comes = pin!(puller.fetch(image, auth, container_id));
            if let Ok(come) = timeout(TURN, &mut comes).await {
                return come;
            }
            drop(turn);
            comes.await
        };
        let most = Fetched { packed, unpacked: self.room.unpacked, files: self.room.files };
        tokio::select! {
            come = comes => come,
            why = self.is_too_much(runtime, before, most, container_id) => Err(RuntimeError::Invalid(why.to_owned())),
        }
    }

    /// Returns when the image that comes has to be given up, with the reason.
    async fn is_too_much<R: RuntimeDriver>(
        &self,
        runtime: &R,
        before: Disk,
        most: Fetched,
        container_id: &str,
    ) -> &'static str {
        let mut counts = Counts::new(Instant::now(), before);
        loop {
            sleep(LOOKS).await;
            let (now, disk) = (Instant::now(), metrics::disk(&self.room.disk));
            if disk.used >= self.room.full {
                tracing::warn!(container = container_id, used = disk.used, "an image fills the disk");
                return DISK_FULL;
            }
            if !counts.is_due(now, &disk, &most) {
                continue;
            }
            match runtime.fetched(container_id).await {
                Ok(has) if has.packed > most.packed || has.unpacked > most.unpacked || has.files > most.files => {
                    tracing::warn!(container = container_id, ?has, ?most, "an image is too large");
                    return TOO_LARGE;
                }
                Ok(_) => {}
                Err(e) => tracing::debug!(container = container_id, error = %e, "an image cannot be counted"),
            }
            counts.done(now, Instant::now());
        }
    }
}

/// Of the images that nobody has used for long, and of those beyond the most that are kept.
fn leave_out(uses: &mut Uses, now: i64) {
    uses.retain(|_, at| {
        // The clock of the server may have been set back.
        *at = (*at).min(now);
        now - *at <= KEPT_S
    });
    while uses.len() > MOST_KEPT
        && let Some(first) = uses.iter().min_by_key(|(_, at)| **at).map(|(image, _)| image.clone())
    {
        uses.remove(&first);
    }
}

/// When an image that comes is counted: as soon as so much of the disk is gone that it may be too large, and now and then
/// in any case, for somebody else may have made room at the same time.
struct Counts {
    before: Disk,
    not_before: Instant,
    at_last: Instant,
}

impl Counts {
    fn new(now: Instant, before: Disk) -> Self {
        Self { before, not_before: now, at_last: now + COUNTS }
    }

    fn is_due(&self, now: Instant, disk: &Disk, most: &Fetched) -> bool {
        let bytes = self.before.free_bytes.saturating_sub(disk.free_bytes);
        let files = self.before.free_files.saturating_sub(disk.free_files);
        let is_enough = bytes > most.packed.min(most.unpacked) || files > most.files;
        now >= self.at_last || (is_enough && now >= self.not_before)
    }

    /// One has begun and is over.
    fn done(&mut self, begun: Instant, now: Instant) {
        self.not_before = now + (now - begun) * PAUSE;
        self.at_last = self.not_before.max(now + COUNTS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn image(name: &str) -> ImageRef {
        ok(format!("registry.example.com/{name}@sha256:{}", "a".repeat(64)).parse())
    }

    #[tokio::test]
    async fn an_image_stays_for_a_week_after_its_last_use() {
        let dir = ok(tempfile::tempdir());
        let state = ok(StateDir::open(dir.path()));
        let images = || Images::new(Room::new(dir.path().to_owned(), 0.8), state.clone());
        let at = |seconds: i64| ok(OffsetDateTime::from_unix_timestamp(1_800_000_000 + seconds));
        let names = |of: &[&str]| of.iter().map(|name| image(name).as_str().to_owned()).collect::<Vec<_>>();
        let (day, first) = (24 * 3600, images());
        assert_eq!(first.kept(at(0)).await, names(&[]));
        first.used(&image("a"), at(0)).await;
        first.used(&image("b"), at(day)).await;
        // Soon again: this one is not written down.
        let written = || ok(std::fs::read_to_string(state.sandbox_images_path()));
        let before = written();
        first.used(&image("b"), at(day + AGAIN_S)).await;
        assert_eq!(written(), before);
        assert_eq!(first.kept(at(7 * day)).await, names(&["a", "b"]));

        // The next agent knows it too.
        let next = images();
        assert_eq!(next.kept(at(8 * day + AGAIN_S)).await, names(&["b"]));
        next.used(&image("b"), at(9 * day)).await;
        assert_eq!(next.kept(at(16 * day)).await, names(&["b"]));
        assert_eq!(next.kept(at(17 * day)).await, names(&[]));

        // The clock was wrong when this one was used.
        next.used(&image("c"), at(9000 * day)).await;
        assert_eq!(next.kept(at(20 * day)).await, names(&["c"]));
        assert_eq!(next.kept(at(28 * day)).await, names(&[]));
        // Of what nobody can read nothing is known.
        ok(std::fs::write(state.sandbox_images_path(), "{"));
        assert_eq!(images().kept(at(20 * day)).await, names(&[]));
    }

    #[tokio::test]
    async fn of_too_many_images_the_last_ones_stay() {
        let dir = ok(tempfile::tempdir());
        let state = ok(StateDir::open(dir.path()));
        let uses: Uses = (0..500).map(|n| (format!("{n:03}"), 1000 + n)).collect();
        ok(state.write_json(&state.sandbox_images_path(), &uses));
        let images = Images::new(Room::new(dir.path().to_owned(), 0.8), state);
        let kept = images.kept(ok(OffsetDateTime::from_unix_timestamp(2000))).await;
        assert_eq!((kept.len(), kept[0].as_str(), kept[199].as_str()), (200, "300", "499"));
    }

    #[test]
    fn an_image_is_counted_when_it_may_be_too_large_and_now_and_then() {
        let begun = Instant::now();
        let after = |seconds: u64| begun + Duration::from_secs(seconds);
        let left = |free_bytes: u64, free_files: u64| Disk { free_bytes, free_files, used: 0.5 };
        let most = Fetched { packed: 100, unpacked: 400, files: 50 };
        let mut counts = Counts::new(begun, left(1000, 200));
        // As much as its layers may have is still no reason.
        assert!(!counts.is_due(after(1), &left(900, 150), &most));
        assert!(counts.is_due(after(1), &left(899, 200), &most), "more than its layers may have");
        assert!(counts.is_due(after(1), &left(1000, 149), &most), "more files than it may have");
        assert!(!counts.is_due(after(9), &left(5000, 900), &most), "somebody has made room");
        assert!(counts.is_due(after(10), &left(5000, 900), &most));
        // It has taken three seconds, and may take a tenth of the time.
        counts.done(after(10), after(13));
        assert!(!counts.is_due(after(42), &left(0, 0), &most));
        assert!(counts.is_due(after(43), &left(1000, 200), &most));
        // And this one no time at all.
        counts.done(after(43), after(43));
        assert!(counts.is_due(after(44), &left(0, 200), &most));
        assert!(!counts.is_due(after(52), &left(1000, 200), &most));
        assert!(counts.is_due(after(53), &left(1000, 200), &most));
    }
}
