//! The kernel's word that a file has changed.

use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::Path;

use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, InotifyEvent, WatchDescriptor};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// The inotify descriptor, for [`AsyncFd`].
struct InotifyFd(Inotify);

impl AsRawFd for InotifyFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_fd().as_raw_fd()
    }
}

/// The files that one watches, and what happens to them.
pub struct Changes(AsyncFd<InotifyFd>);

impl Changes {
    pub fn new() -> std::io::Result<Self> {
        let inotify = Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC).map_err(std::io::Error::from)?;
        // tokio 1.54 deprecates the safe constructor for types that merely
        // implement `AsRawFd` (tokio#8587: such a type could close or swap
        // its descriptor while it is registered). `InotifyFd` owns its
        // descriptor, never closes or replaces it, and lives inside the
        // `AsyncFd` until both are dropped, which is the contract of
        // `register_with_interest`; that one is `unsafe fn`, and this crate
        // forbids unsafe code.
        #[allow(deprecated)]
        let fd = AsyncFd::with_interest(InotifyFd(inotify), Interest::READABLE)?;
        Ok(Self(fd))
    }

    pub fn add(&self, file: &Path, flags: AddWatchFlags) -> std::io::Result<WatchDescriptor> {
        self.0.get_ref().0.add_watch(file, flags).map_err(std::io::Error::from)
    }

    /// Nothing happens when the kernel has taken it away already.
    pub fn remove(&self, watch: WatchDescriptor) {
        let _ = self.0.get_ref().0.rm_watch(watch);
    }

    /// Waits for the next events.
    pub async fn next(&self) -> std::io::Result<Vec<InotifyEvent>> {
        loop {
            let mut guard = self.0.readable().await?;
            if let Ok(events) = guard.try_io(|fd| fd.get_ref().0.read_events().map_err(std::io::Error::from)) {
                return events;
            }
        }
    }
}
