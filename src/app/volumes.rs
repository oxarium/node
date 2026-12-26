//! Volumes that several containers want: two versions of a service do not write to one together,
//! and none is deleted while a container is made that gets it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::{OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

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
    use std::time::Duration;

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
}
