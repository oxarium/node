//! One background-work budget per node (YouTube P0 #38).
//!
//! Background work (base backups with their retention, later verification)
//! runs one job at a time and yields to foreground work. Foreground work
//! (restores of every kind, builds) has someone waiting for it: it never
//! queues behind a background job. It only marks the node busy while it
//! runs, and a scheduled background job does not start then. A scheduled job
//! also defers when memory is short or when CPU or I/O pressure (PSI) is
//! high. A requested one (`postgres.backup`) waits for its turn but ignores
//! pressure.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// `some avg10` of `/proc/pressure/cpu` above which background work waits.
pub const CPU_SOME_MAX: f64 = 50.0;
/// `full avg10` of `/proc/pressure/io` above which background work waits.
pub const IO_FULL_MAX: f64 = 20.0;

/// Why a scheduled background job did not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defer {
    /// A restore or build is running.
    Busy,
    /// Another background job has the node's turn.
    Turn,
    Memory,
    Cpu,
    Io,
}

impl Defer {
    pub fn as_str(self) -> &'static str {
        match self {
            Defer::Busy => "a restore or build is running",
            Defer::Turn => "another background job is running",
            Defer::Memory => "node memory is short",
            Defer::Cpu => "CPU pressure is high",
            Defer::Io => "I/O pressure is high",
        }
    }
}

struct Inner {
    background: Arc<Semaphore>,
    busy: AtomicUsize,
    /// `/proc/pressure`; `None` reads no pressure (tests, old kernels).
    pressure_dir: Option<PathBuf>,
}

#[derive(Clone)]
pub struct Budget {
    inner: Arc<Inner>,
}

/// Held while foreground work runs.
pub struct Busy {
    inner: Arc<Inner>,
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.inner.busy.fetch_sub(1, Ordering::AcqRel);
    }
}

impl std::fmt::Debug for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Busy")
    }
}

impl Budget {
    pub fn new(pressure_dir: Option<PathBuf>) -> Self {
        Self {
            inner: Arc::new(Inner { background: Arc::new(Semaphore::new(1)), busy: AtomicUsize::new(0), pressure_dir }),
        }
    }

    /// The node's: pressure from `/proc/pressure`.
    pub fn system() -> Self {
        Self::new(Some(PathBuf::from("/proc/pressure")))
    }

    /// Marks foreground work running until the guard is dropped.
    pub fn busy(&self) -> Busy {
        self.inner.busy.fetch_add(1, Ordering::AcqRel);
        Busy { inner: self.inner.clone() }
    }

    pub fn is_busy(&self) -> bool {
        self.inner.busy.load(Ordering::Acquire) > 0
    }

    /// Takes the background turn now, under a scheduled job's rules, or
    /// says why not (a restore verification, which must not block its
    /// instance's task while it waits).
    pub fn try_background(&self, memory_short: bool) -> Result<OwnedSemaphorePermit, Defer> {
        let permit = self.inner.background.clone().try_acquire_owned().map_err(|_| Defer::Turn)?;
        let dir = self.inner.pressure_dir.as_deref();
        if self.is_busy() {
            Err(Defer::Busy)
        } else if memory_short {
            Err(Defer::Memory)
        } else if dir.and_then(|d| avg10(&d.join("cpu"), "some")).is_some_and(|v| v > CPU_SOME_MAX) {
            Err(Defer::Cpu)
        } else if dir.and_then(|d| avg10(&d.join("io"), "full")).is_some_and(|v| v > IO_FULL_MAX) {
            Err(Defer::Io)
        } else {
            Ok(permit)
        }
    }

    /// Waits for the background turn. A `scheduled` job is then refused
    /// (its turn given back) when the node is busy, `memory_short`, or
    /// under CPU or I/O pressure.
    pub async fn background(&self, scheduled: bool, memory_short: bool) -> Result<OwnedSemaphorePermit, Defer> {
        // The semaphore is never closed.
        let permit = self.inner.background.clone().acquire_owned().await.map_err(|_| Defer::Busy)?;
        if scheduled {
            let dir = self.inner.pressure_dir.as_deref();
            let refused = if self.is_busy() {
                Some(Defer::Busy)
            } else if memory_short {
                Some(Defer::Memory)
            } else if dir.and_then(|d| avg10(&d.join("cpu"), "some")).is_some_and(|v| v > CPU_SOME_MAX) {
                Some(Defer::Cpu)
            } else if dir.and_then(|d| avg10(&d.join("io"), "full")).is_some_and(|v| v > IO_FULL_MAX) {
                Some(Defer::Io)
            } else {
                None
            };
            if let Some(why) = refused {
                return Err(why);
            }
        }
        Ok(permit)
    }
}

fn avg10(path: &Path, line: &str) -> Option<f64> {
    parse_avg10(&std::fs::read_to_string(path).ok()?, line)
}

/// `avg10` of the `some` or `full` line of a PSI file.
pub fn parse_avg10(text: &str, line: &str) -> Option<f64> {
    let rest = text.lines().find_map(|l| l.strip_prefix(line)?.strip_prefix(' '))?;
    rest.split_whitespace().find_map(|f| f.strip_prefix("avg10="))?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CPU: &str =
        "some avg10=61.20 avg60=12.00 avg300=3.00 total=123\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";

    #[test]
    fn psi_lines_are_read() {
        assert_eq!(parse_avg10(CPU, "some"), Some(61.2));
        assert_eq!(parse_avg10(CPU, "full"), Some(0.0));
        assert_eq!(parse_avg10("some avg10=x\n", "some"), None);
        assert_eq!(parse_avg10("", "some"), None);
    }

    #[tokio::test]
    async fn background_work_yields_to_foreground_work_and_pressure() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let budget = Budget::new(Some(dir.path().to_owned()));
        // No pressure files: nothing to wait for.
        let permit = budget.background(true, false).await.unwrap_or_else(|e| panic!("{e:?}"));
        drop(permit);
        assert_eq!(budget.background(true, true).await.err(), Some(Defer::Memory));

        let busy = budget.busy();
        assert_eq!(budget.background(true, false).await.err(), Some(Defer::Busy));
        assert!(budget.background(false, true).await.is_ok(), "a requested backup ignores the rest");
        drop(busy);
        assert!(!budget.is_busy());

        std::fs::write(dir.path().join("cpu"), CPU).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(budget.background(true, false).await.err(), Some(Defer::Cpu));
        std::fs::write(dir.path().join("cpu"), CPU.replace("61.20", "10.00")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.path().join("io"), "some avg10=30.0\nfull avg10=25.5 avg60=1\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(budget.background(true, false).await.err(), Some(Defer::Io));

        // One background job at a time.
        std::fs::remove_file(dir.path().join("io")).unwrap_or_else(|e| panic!("{e}"));
        {
            let held = budget.try_background(false).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(budget.try_background(false).err(), Some(Defer::Turn), "a try does not wait");
            drop(held);
            let busy = budget.busy();
            assert_eq!(budget.try_background(false).err(), Some(Defer::Busy));
            drop(busy);
            assert_eq!(budget.try_background(true).err(), Some(Defer::Memory));
        }
        let first = budget.background(true, false).await.unwrap_or_else(|e| panic!("{e:?}"));
        let second = tokio::time::timeout(std::time::Duration::from_millis(50), budget.background(false, false)).await;
        assert!(second.is_err(), "the second waits");
        drop(first);
        assert!(budget.background(false, false).await.is_ok());
    }
}
