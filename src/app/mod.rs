//! App instances: tenant `container` instances with the iteration-4 fields
//! (`fleet-protocol.md` "App instances", `compute.md` "Running services").
//!
//! Each app instance is supervised by its own task ([`instance`]), owned by
//! the reconciler, exactly like a Postgres instance: the reconciler
//! allocates its address and applies its firewall rules before the task
//! exists, hands it its spec and operations and merges its view into the
//! report. The task pulls the image, creates and starts the container,
//! waits for it to be ready, checks its health, restarts it when it exits
//! ([`crash`]) or is out of memory ([`crawl`]), puts it to sleep when
//! nothing is connected ([`idle`]),
//! wakes it for the wake API, runs one-offs once and cron instances once
//! per due minute ([`cron`]).
//!
//! Modules: [`spec`] (validation), [`files`] (the hosts file), [`probe`]
//! (readiness and health probes), [`looks`] (when a task's memory is looked
//! at), [`pressure`] (who sleeps first when memory is short, and who ends
//! when there is none), [`standstill`] (the server itself has none),
//! [`still`] (nobody writes to a volume for a moment), [`disks`] and
//! [`dumps`] (backups of the volumes and of the databases).

pub mod alarm;
pub mod build;
pub mod container;
pub mod crash;
pub mod crawl;
pub mod cron;
pub mod disks;
mod dumps;
pub mod files;
pub mod idle;
pub mod instance;
pub mod looks;
pub mod pressure;
pub mod probe;
pub mod spec;
pub mod stack;
pub mod standstill;
pub mod still;
pub mod volumes;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use time::OffsetDateTime;
use tokio::sync::{Notify, watch};

use self::volumes::VolumeLocks;
use crate::protocol::types::{AppReport, InstanceState};
use crate::validate::{ContainerSpec, RunState};

/// What the reconciler hands to an instance task.
#[derive(Clone, Debug, PartialEq)]
pub struct AppDesired {
    pub generation: u64,
    pub run: RunState,
    pub spec: Arc<ContainerSpec>,
    /// The names of its stack.
    pub names: Arc<stack::Names>,
}

/// Where an instance is in its life. Drives the wake API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Pending,
    Pulling,
    /// The task runs and is not ready yet.
    Starting,
    /// Ready (a cron instance: a run is in progress).
    Running,
    /// Being stopped for idleness.
    Dozing,
    Sleeping,
    /// A cron instance between runs.
    Armed,
    /// Exited; waiting for the restart backoff.
    Restarting,
    Stopping,
    /// Stopped on request, or a one-off that ended.
    Stopped,
    Failed,
    Retiring,
    /// Retired and cleaned up; the task has ended.
    Gone,
}

impl Phase {
    pub fn report_state(self) -> InstanceState {
        match self {
            Self::Pending | Self::Gone => InstanceState::Pending,
            Self::Pulling => InstanceState::Pulling,
            Self::Starting | Self::Restarting => InstanceState::Starting,
            Self::Running | Self::Dozing | Self::Armed => InstanceState::Running,
            Self::Sleeping => InstanceState::Sleeping,
            Self::Stopping | Self::Retiring => InstanceState::Stopping,
            Self::Stopped => InstanceState::Stopped,
            Self::Failed => InstanceState::Failed,
        }
    }

    /// A wake request can succeed by waiting.
    pub fn wakeable(self) -> bool {
        matches!(
            self,
            Self::Pending
                | Self::Pulling
                | Self::Starting
                | Self::Running
                | Self::Dozing
                | Self::Sleeping
                | Self::Restarting
        )
    }
}

/// What an instance task publishes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppView {
    pub generation: u64,
    pub phase: Phase,
    /// The reported state: the phase's, except that a crash loop stays
    /// `failed` until the instance ran stably.
    pub state: InstanceState,
    pub message: Option<String>,
    pub restarts: u32,
    pub started_at: Option<OffsetDateTime>,
    pub healthy: Option<bool>,
    pub address: Option<Ipv4Addr>,
    pub container_id: Option<String>,
    /// Those that the container writes to.
    pub volumes: Arc<[String]>,
    /// The port a woken client connects to (health port, else the first
    /// TCP port).
    pub port: Option<u16>,
    pub report: AppReport,
    /// `build` instances only.
    pub build: Option<build::BuildReport>,
}

impl AppView {
    /// Whether `new` differs in more than usage numbers (see
    /// [`AppReport::notable_change`]).
    pub fn notable_change(&self, new: &Self) -> bool {
        self.report.notable_change(&new.report)
            || self.generation != new.generation
            || self.phase != new.phase
            || self.state != new.state
            || self.message != new.message
            || self.restarts != new.restarts
            || self.started_at != new.started_at
            || self.healthy != new.healthy
            || self.address != new.address
            || self.container_id != new.container_id
            || self.port != new.port
            || self.build != new.build
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppOp {
    /// `instance.restart`.
    Restart,
    /// `instance.run`: start a run of a cron instance now.
    Run,
}

pub type OpResult = Result<serde_json::Value, String>;

/// What others need of an instance: the wake API, and the commands in its container
/// ([`crate::exec`]).
#[derive(Clone)]
pub struct WakeHandle {
    pub view: watch::Receiver<AppView>,
    pub wake: Arc<Notify>,
    pub uses: Uses,
    pub volume_locks: Arc<VolumeLocks>,
}

/// How many commands are open in an instance's container. While there is one it does not sleep.
#[derive(Clone, Default)]
pub struct Uses(Arc<AtomicUsize>);

/// One of them, until it is dropped.
pub struct Using(Uses);

impl Uses {
    /// To be called before the instance's phase is looked at: from then on it does not doze off.
    pub fn enter(&self) -> Using {
        self.0.fetch_add(1, Ordering::SeqCst);
        Using(self.clone())
    }

    pub fn any(&self) -> bool {
        self.0.load(Ordering::SeqCst) > 0
    }
}

impl Drop for Using {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::SeqCst);
    }
}
