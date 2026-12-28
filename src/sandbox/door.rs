//! How the commands of a sandbox find it, while it comes, lives and ends.
//!
//! A sandbox has a door from the first line that is written of it until that is removed. Its own task says there how it
//! stands ([`super::instance`]), and whoever has something for it waits there and asks nobody else ([`super::commands`]).

use std::collections::BTreeMap;
use std::future::pending;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Semaphore, SemaphorePermit, watch};

use super::record::Record;
use super::talk::Talk;
use super::talk::words::End;
use crate::exec::journal::How;
use crate::protocol::types::{EndedCommand, InstanceReport, SANDBOX_COMMANDS_MAX, SandboxEnd};
use crate::validate::parse_uuid;

/// How a sandbox has ended, as far as that concerns its commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    pub how: SandboxEnd,
    /// Whether one of them may have run.
    pub has_lived: bool,
    pub disk_full: bool,
}

impl Ended {
    /// `None`: it has not.
    pub fn of(record: &Record) -> Option<Self> {
        let end = record.end.as_ref()?;
        Some(Self { how: end.how, has_lived: record.since.is_some(), disk_full: end.disk_full })
    }
}

#[derive(Clone, Default)]
enum Stands {
    /// Nobody can talk to the program in it yet.
    #[default]
    Comes,
    Open(Talk),
    Ended(Ended),
}

#[derive(Default)]
pub struct Door {
    stands: watch::Sender<Stands>,
    /// The command that the sandbox was made for has ended.
    to_end: watch::Sender<bool>,
    news: watch::Sender<News>,
    /// What its commands have written comes out of it one after the other.
    pub output: tokio::sync::Mutex<()>,
    /// Who does something with a file in it.
    pub files: Places,
}

/// So many files of one sandbox go in or out at once.
const FILES: usize = 4;

pub struct Places(Semaphore);

impl Default for Places {
    fn default() -> Self {
        Self(Semaphore::new(FILES))
    }
}

impl Places {
    /// Returns when there is one.
    pub async fn wait(&self) -> Option<SemaphorePermit<'_>> {
        self.0.acquire().await.ok()
    }
}

/// The commands that have gone on without anybody and have ended, as the program in the sandbox says.
#[derive(Default)]
pub struct News {
    /// The control plane does not know of these,
    ended: Vec<EndedCommand>,
    /// and the program in the sandbox not yet that it does of these.
    known: Vec<String>,
}

impl Door {
    pub fn open(&self, talk: Talk) {
        self.stands.send_replace(Stands::Open(talk));
    }

    pub fn close(&self, ended: Ended) {
        self.stands.send_replace(Stands::Ended(ended));
    }

    /// Returns when the program in the sandbox can be talked to, or when the sandbox has ended.
    pub async fn opens(&self) -> Result<Talk, Ended> {
        match self.is(|stands| !matches!(stands, Stands::Comes)).await {
            Stands::Open(talk) => Ok(talk),
            Stands::Ended(ended) => Err(ended),
            Stands::Comes => pending().await,
        }
    }

    /// Returns when the sandbox has ended.
    pub async fn ended(&self) -> Ended {
        match self.is(|stands| matches!(stands, Stands::Ended(_))).await {
            Stands::Ended(ended) => ended,
            Stands::Comes | Stands::Open(_) => pending().await,
        }
    }

    async fn is(&self, what: impl FnMut(&Stands) -> bool) -> Stands {
        // It fails only without the other end, which is here.
        let stands = self.stands.subscribe().wait_for(what).await.map(|stands| stands.clone());
        stands.unwrap_or_default()
    }

    /// The command that the sandbox was made for has ended, and so the sandbox does.
    pub fn end_sandbox(&self) {
        self.to_end.send_replace(true);
    }

    pub fn is_to_end(&self) -> bool {
        *self.to_end.borrow()
    }

    /// Returns when the sandbox is to end because of that.
    pub async fn told_to_end(&self) {
        let _ = self.to_end.subscribe().wait_for(|to_end| *to_end).await;
    }

    /// The program in the sandbox says that a command has ended which nobody waits for. This returns when there is room for
    /// it. So whoever invents ends in there fills only what is his.
    pub async fn hears(&self, id: String, end: End) {
        // The ids are the control plane's.
        let Ok(id) = parse_uuid(&id) else { return };
        let has_room = |news: &News| news.ended.len() + news.known.len() < SANDBOX_COMMANDS_MAX;
        let _ = self.news.subscribe().wait_for(has_room).await;
        let how = How::from(end.how);
        let problem = how.problem().map(|word| word.as_str().to_owned());
        self.news.send_modify(|news| {
            news.ended.retain(|one| one.id != id);
            news.ended.push(EndedCommand { id, exit_code: how.exit_code(), problem });
        });
    }

    /// Those that the control plane does not know of.
    pub fn commands(&self) -> Vec<EndedCommand> {
        self.news.borrow().ended.clone()
    }

    /// Whoever says what [`Self::commands`] has says it anew when this changes.
    pub fn news(&self) -> watch::Receiver<News> {
        self.news.subscribe()
    }

    /// The control plane knows of these now.
    fn accepted(&self, commands: &[EndedCommand]) {
        self.news.send_modify(|news| {
            let ended = std::mem::take(&mut news.ended);
            let (known, left): (Vec<_>, Vec<_>) = ended.into_iter().partition(|one| commands.contains(one));
            news.known.extend(known.into_iter().map(|one| one.id));
            news.ended = left;
        });
    }

    /// The next one of which the program in the sandbox can hear that its end is known.
    pub async fn known(&self) -> String {
        let mut news = self.news.subscribe();
        loop {
            let mut next = None;
            self.news.send_if_modified(|news| {
                next = news.known.pop();
                next.is_some()
            });
            if let Some(id) = next {
                return id;
            }
            let _ = news.wait_for(|news| !news.known.is_empty()).await;
        }
    }
}

/// The doors of all sandboxes that are here.
#[derive(Default)]
pub struct Doors {
    all: Mutex<BTreeMap<String, Arc<Door>>>,
    /// There is one more.
    came: watch::Sender<()>,
}

impl Doors {
    fn all(&self) -> MutexGuard<'_, BTreeMap<String, Arc<Door>>> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The door of a sandbox, which is there from now on.
    pub fn make(&self, id: &str) -> Arc<Door> {
        let door = self.all().entry(id.to_owned()).or_default().clone();
        self.came.send_replace(());
        door
    }

    pub fn remove(&self, id: &str) {
        self.all().remove(id);
    }

    pub fn get(&self, id: &str) -> Option<Arc<Door>> {
        self.all().get(id).cloned()
    }

    /// Returns when the sandbox has one.
    pub async fn wait(&self, id: &str) -> Arc<Door> {
        let mut came = self.came.subscribe();
        loop {
            if let Some(door) = self.get(id) {
                return door;
            }
            let _ = came.changed().await;
        }
    }

    /// The control plane has taken these reports.
    pub fn accepted(&self, reports: &[InstanceReport]) {
        for report in reports {
            if let Some(sandbox) = report.sandbox.as_ref().filter(|sandbox| !sandbox.commands.is_empty())
                && let Some(door) = self.get(&report.id)
            {
                door.accepted(&sandbox.commands);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;
    use crate::protocol::types::SandboxReport;
    use crate::sandbox::talk::words;

    const SANDBOX: &str = "0193aaaa-0000-7000-8000-000000000001";

    fn id(n: usize) -> String {
        format!("0193bbbb-0000-7000-8000-{n:012}")
    }

    /// Nothing that a test waits for takes long, or it never comes.
    async fn soon<T>(what: impl Future<Output = T>) -> T {
        timeout(Duration::from_secs(20), what).await.unwrap_or_else(|_| panic!("it never comes"))
    }

    async fn is_quiet<T>(what: impl Future<Output = T>) -> bool {
        timeout(Duration::from_millis(50), what).await.is_err()
    }

    fn end(code: u8) -> End {
        words::How::ExitCode(code).into()
    }

    #[tokio::test]
    async fn whoever_waits_for_a_sandbox_hears_when_it_comes_and_when_it_ends() {
        let doors = Doors::default();
        assert!(is_quiet(doors.wait(SANDBOX)).await && doors.get(SANDBOX).is_none());
        let (door, ()) = soon(async {
            tokio::join!(doors.wait(SANDBOX), async {
                doors.make("another one");
                doors.make(SANDBOX);
            })
        })
        .await;
        assert!(Arc::ptr_eq(&door, &doors.make(SANDBOX)), "it has one door");

        assert!(is_quiet(door.opens()).await && is_quiet(door.ended()).await);
        let over = Ended { how: SandboxEnd::TimeOver, has_lived: true, disk_full: false };
        let (opens, ended, ()) =
            soon(async { tokio::join!(door.opens(), door.ended(), async { door.close(over) }) }).await;
        assert_eq!((opens.err(), ended), (Some(over), over));

        assert!(!door.is_to_end() && is_quiet(door.told_to_end()).await);
        door.end_sandbox();
        soon(door.told_to_end()).await;
        assert!(door.is_to_end());

        doors.remove(SANDBOX);
        assert!(doors.get(SANDBOX).is_none());
    }

    #[tokio::test]
    async fn the_ends_of_commands_wait_until_the_control_plane_knows_them() {
        let doors = Doors::default();
        let door = doors.make(SANDBOX);
        door.hears("../../etc".to_owned(), end(0)).await;
        for n in 0..SANDBOX_COMMANDS_MAX {
            soon(door.hears(id(n), end(3))).await;
        }
        assert!(is_quiet(door.hears(id(99), end(0))).await, "there is room for so many");
        let told = door.commands();
        assert_eq!(told.len(), SANDBOX_COMMANDS_MAX);
        assert_eq!(told[0], EndedCommand { id: id(0), exit_code: Some(3), problem: None });

        // Two of them were in a report.
        assert!(is_quiet(door.known()).await);
        let sandbox = SandboxReport { commands: told[..2].to_vec(), ..SandboxReport::default() };
        let report = InstanceReport { id: SANDBOX.to_owned(), sandbox: Some(sandbox), ..InstanceReport::default() };
        doors.accepted(&[InstanceReport::default(), report.clone()]);
        assert_eq!(door.commands(), told[2..]);
        // Whoever has invented them in there has no more room before he has listened.
        assert!(is_quiet(door.hears(id(99), end(0))).await);
        let known = [soon(door.known()).await, soon(door.known()).await];
        assert!(known.contains(&id(0)) && known.contains(&id(1)) && is_quiet(door.known()).await);
        soon(door.hears(id(99), words::How::TimedOut.into())).await;
        let last = EndedCommand { id: id(99), exit_code: None, problem: Some("timed_out".to_owned()) };
        assert_eq!(door.commands().last(), Some(&last));

        // The same report once more, and one of another sandbox.
        doors.accepted(&[report.clone(), InstanceReport { id: id(7), ..report }]);
        assert_eq!(door.commands().len(), SANDBOX_COMMANDS_MAX - 1);
    }
}
