//! Volumes that several containers want: two versions of a service do not write to one together,
//! none is deleted while a container is made that gets it, and none is written to while it is read as
//! it was at one moment ([`super::still`]).

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock, watch};

use super::container::Container;
use crate::runtime::ObservedWorkload;

/// Locks by name. One is there for as long as somebody has it.
#[derive(Default)]
struct Named<L>(Mutex<HashMap<String, Weak<L>>>);

impl<L: Default> Named<L> {
    fn get(&self, name: &str) -> Arc<L> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|_, lock| lock.strong_count() > 0);
        let lock = all.get(name).and_then(Weak::upgrade).unwrap_or_default();
        all.insert(name.to_owned(), Arc::downgrade(&lock));
        lock
    }
}

#[derive(Default)]
pub struct VolumeLocks {
    starts: Named<tokio::sync::Mutex<()>>,
    volumes: Named<RwLock<()>>,
    moves: Named<RwLock<()>>,
    /// How often something stood still.
    pauses: AtomicU64,
    resting: Resting,
}

type Resting = Arc<watch::Sender<BTreeSet<String>>>;

/// As long as it is there the services that write to some volumes end, and do not start again.
pub struct Rest {
    volumes: Vec<String>,
    resting: Resting,
}

impl Drop for Rest {
    fn drop(&mut self) {
        self.resting.send_modify(|all| all.retain(|id| !self.volumes.contains(id)));
    }
}

/// Everybody takes several locks in the same order.
fn in_order(volumes: &[String]) -> BTreeSet<&str> {
    volumes.iter().map(String::as_str).collect()
}

impl VolumeLocks {
    /// The turn of a service's container to start: from its look at what runs ([`other_writer`])
    /// until it runs itself.
    pub async fn turn(&self, service: &str) -> OwnedMutexGuard<()> {
        self.starts.get(service).lock_owned().await
    }

    /// For the time in which a container is made. `None` while the volume is deleted.
    pub fn hold(&self, volume_id: &str) -> Option<OwnedRwLockReadGuard<()>> {
        self.volumes.get(volume_id).try_read_owned().ok()
    }

    /// For its deletion. `None` while a container is made that gets it.
    pub fn take(&self, volume_id: &str) -> Option<OwnedRwLockWriteGuard<()>> {
        self.volumes.get(volume_id).try_write_owned().ok()
    }

    /// For the time in which a container that writes to these starts or ends: not while they stand
    /// still.
    pub async fn moving(&self, volumes: &[String]) -> Vec<OwnedRwLockReadGuard<()>> {
        let mut held = Vec::new();
        for id in in_order(volumes) {
            held.push(self.moves.get(id).read_owned().await);
        }
        held
    }

    /// For the time in which what writes to these stands still.
    pub async fn still(&self, volumes: &[String]) -> Vec<OwnedRwLockWriteGuard<()>> {
        let mut held = Vec::new();
        for id in in_order(volumes) {
            held.push(self.moves.get(id).write_owned().await);
        }
        self.pauses.fetch_add(1, Ordering::Relaxed);
        held
    }

    /// Asks a container that writes to these whether it is well, and once more when something stood
    /// still meanwhile: it could not answer then. The first of the two says how long that took.
    pub async fn ask<F>(&self, volumes: &[String], check: impl Fn() -> F) -> (Duration, Result<(), String>)
    where
        F: Future<Output = Result<(), String>>,
    {
        let since = tokio::time::Instant::now();
        loop {
            drop(self.moving(volumes).await);
            let (waited, pauses) = (since.elapsed(), self.pauses.load(Ordering::Relaxed));
            let answer = check().await;
            if answer.is_ok() || self.pauses.load(Ordering::Relaxed) == pauses {
                return (waited, answer);
            }
        }
    }

    /// Has the services that write to these end for a while.
    pub fn rest(&self, volumes: Vec<String>) -> Rest {
        self.resting.send_modify(|all| all.extend(volumes.iter().cloned()));
        Rest { volumes, resting: self.resting.clone() }
    }

    /// The volumes whose services rest.
    pub fn resting(&self) -> watch::Receiver<BTreeSet<String>> {
        self.resting.subscribe()
    }
}

/// Another version of `service` that may be at work in a volume to which `container` writes too.
/// One that does not say of which service it is counts as such.
pub fn other_writer<'a>(
    list: &'a [ObservedWorkload],
    container_id: &str,
    service: Option<&str>,
    container: &Container,
) -> Option<&'a ObservedWorkload> {
    list.iter().find(|w| {
        let same = service.is_none() || w.app.service.is_none() || service == w.app.service.as_deref();
        let writes = |id: &str| w.app.volumes.iter().any(|v| v.id == id && !v.read_only);
        w.container_id != container_id
            && same
            && w.may_run()
            && container.volumes.iter().any(|v| !v.read_only && writes(&v.id))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::container::Volume;
    use crate::runtime::{MountedVolume, ObservedApp, TaskState, TaskStatus, WorkloadKey, WorkloadKind};
    use crate::validate::Sandbox;

    const ID: &str = "0193aaaa-bbbb-7ccc-8ddd-0000000000a1";

    fn container(read_only: bool) -> Container {
        let volume = Volume { id: ID.to_owned(), path: "/data".to_owned(), read_only, copy: true };
        Container { volumes: vec![volume], ..Default::default() }
    }

    fn other(service: Option<&str>, read_only: bool, status: Option<TaskStatus>) -> [ObservedWorkload; 1] {
        [ObservedWorkload {
            key: WorkloadKey::new("0193aaaa-bbbb-7ccc-8ddd-000000000002", 1),
            container_id: "other".into(),
            image: "alpine".into(),
            sandbox: Sandbox::Gvisor,
            address: None,
            spec_hash: String::new(),
            task: status.map(|status| TaskState { pid: 7, status, exited_at: None }),
            kind: WorkloadKind::App,
            user: None,
            volume: None,
            app: ObservedApp {
                service: service.map(str::to_owned),
                volumes: vec![MountedVolume { id: ID.to_owned(), read_only }],
                stop_grace_s: None,
            },
        }]
    }

    #[test]
    fn versions_of_a_service_do_not_write_to_a_volume_together() {
        let running = Some(TaskStatus::Running);
        let waits = |service: Option<&str>, list: &[ObservedWorkload]| {
            other_writer(list, "own", service, &container(false)).is_some()
        };
        assert!(waits(Some("web"), &other(Some("web"), false, running)));
        assert!(waits(Some("web"), &other(Some("web"), false, Some(TaskStatus::Unknown))));
        assert!(waits(Some("web"), &other(None, false, running)));
        assert!(waits(None, &other(Some("web"), false, running)));
        // Another service may write to the same volume, and a version that only reads is no harm.
        assert!(!waits(Some("web"), &other(Some("worker"), false, running)));
        assert!(!waits(Some("web"), &other(Some("web"), true, running)));
        assert!(!waits(Some("web"), &other(Some("web"), false, Some(TaskStatus::Stopped { exit_code: 0 }))));
        assert!(!waits(Some("web"), &other(Some("web"), false, None)));
        let list = other(Some("web"), false, running);
        assert!(other_writer(&list, "own", Some("web"), &container(true)).is_none());
        assert!(other_writer(&list, "other", Some("web"), &container(false)).is_none(), "its own task");
    }

    #[tokio::test(start_paused = true)]
    async fn starts_of_a_service_take_turns() {
        let locks = VolumeLocks::default();
        let first = locks.turn("web").await;
        let second = tokio::time::timeout(Duration::from_secs(1), locks.turn("web")).await;
        assert!(second.is_err(), "the first one is still starting");
        drop(locks.turn("worker").await);
        drop(first);
        drop(locks.turn("web").await);
        drop(locks.turn("other").await);
        let left = locks.starts.0.lock().unwrap_or_else(PoisonError::into_inner).len();
        assert_eq!(left, 1, "nothing stays of the earlier ones");
    }

    #[test]
    fn a_volume_is_not_deleted_while_a_container_is_made() {
        let locks = VolumeLocks::default();
        let (one, two) = (locks.hold("a"), locks.hold("a"));
        assert!(one.is_some() && two.is_some());
        assert!(locks.take("a").is_none());
        drop(one);
        assert!(locks.take("a").is_none());
        drop(two);
        let taken = locks.take("a");
        assert!(taken.is_some() && locks.hold("a").is_none() && locks.hold("b").is_some());
        drop(taken);
        assert!(locks.hold("a").is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_starts_or_ends_while_the_volumes_stand_still() {
        let locks = VolumeLocks::default();
        let ids = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
        let (one, both, other) = (ids(&["a"]), ids(&["b", "a"]), ids(&["c"]));
        let soon = Duration::from_secs(1);
        let ending = locks.moving(&one).await;
        let starting = locks.moving(&both).await;
        assert!(tokio::time::timeout(soon, locks.still(&one)).await.is_err(), "one of them is still ending");
        drop((ending, starting));
        let still = locks.still(&both).await;
        assert!(tokio::time::timeout(soon, locks.moving(&one)).await.is_err());
        drop(locks.moving(&other).await);
        drop(still);
        drop(locks.moving(&both).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_container_that_stood_still_is_asked_once_more() {
        let locks = VolumeLocks::default();
        let ids = ["a".to_owned()];
        let (second, asked) = (Duration::from_secs(1), AtomicU64::new(0));
        let check = || async {
            tokio::time::sleep(second).await;
            if asked.fetch_add(1, Ordering::Relaxed) == 0 { Err("no answer".to_owned()) } else { Ok(()) }
        };
        let pause = async {
            tokio::time::sleep(second / 2).await;
            let still = locks.still(&ids).await;
            tokio::time::sleep(second * 4).await;
            drop(still);
        };
        let ((waited, answer), ()) = tokio::join!(locks.ask(&ids, check), pause);
        assert_eq!((waited, answer, asked.load(Ordering::Relaxed)), (second * 9 / 2, Ok(()), 2));
        // Where nothing stood still, the first answer counts.
        let sick = locks.ask(&ids, || async { Err("sick".to_owned()) }).await;
        assert_eq!(sick, (Duration::ZERO, Err("sick".to_owned())));
    }

    #[test]
    fn services_rest_while_it_is_asked_of_them() {
        let locks = VolumeLocks::default();
        let mut seen = locks.resting();
        let first = locks.rest(vec!["a".to_owned(), "b".to_owned()]);
        let second = locks.rest(vec!["c".to_owned()]);
        assert!(seen.has_changed().is_ok_and(|changed| changed));
        assert_eq!(seen.borrow_and_update().iter().map(String::as_str).collect::<String>(), "abc");
        drop(first);
        assert_eq!(seen.borrow_and_update().iter().map(String::as_str).collect::<String>(), "c");
        drop(second);
        assert!(seen.borrow_and_update().is_empty());
    }
}
