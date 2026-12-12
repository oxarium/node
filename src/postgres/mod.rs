//! `postgres` instances (`database.md`, `fleet-protocol.md` "Postgres
//! instances").
//!
//! Each instance is supervised by its own task ([`instance`]), owned by the
//! reconciler: it prepares the volume, creates and starts the container,
//! bootstraps and converges the database over the local Unix socket,
//! puts it to sleep when idle, wakes it on request, takes base backups and
//! enforces the `dir` quota. The reconciler allocates its address, applies
//! the firewall rules before it starts, merges its view into the report and
//! dispatches operations to it. The wake API ([`wake`]) reaches the tasks
//! through a shared [`Registry`].
//!
//! Modules: [`spec`] (validation), [`sql`] and [`files`] (what is written),
//! [`wire`] (the protocol client), [`walg`] (backup tool commands).

pub mod files;
pub mod instance;
pub mod spec;
pub mod sql;
pub mod wake;
pub mod walg;
pub mod wire;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use time::OffsetDateTime;
use tokio::sync::{Notify, watch};

use crate::protocol::types::{InstanceState, PostgresReport};
use crate::validate::{Ipv4Net, RunState};

use self::spec::{Extension, PostgresSpec};

/// What the reconciler hands to an instance task.
#[derive(Clone, Debug, PartialEq)]
pub struct PgDesired {
    pub generation: u64,
    pub run: RunState,
    pub spec: Arc<PostgresSpec>,
    /// Sources that are "the node itself" (the bridge gateway).
    pub node_sources: Vec<Ipv4Net>,
}

/// Where an instance is in its life. Drives the wake API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Pending,
    Pulling,
    Starting,
    Restoring,
    Running,
    /// Going to sleep (WAL switch, archive, shutdown).
    Dozing,
    Sleeping,
    Stopping,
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
            Self::Starting | Self::Restoring => InstanceState::Starting,
            Self::Running | Self::Dozing => InstanceState::Running,
            Self::Sleeping => InstanceState::Sleeping,
            Self::Stopping | Self::Retiring => InstanceState::Stopping,
            Self::Stopped => InstanceState::Stopped,
            Self::Failed => InstanceState::Failed,
        }
    }

    /// A wake request can succeed by waiting (the contract's `409` covers
    /// restoring, stopped on purpose and failed).
    pub fn wakeable(self) -> bool {
        matches!(self, Self::Pending | Self::Pulling | Self::Starting | Self::Running | Self::Dozing | Self::Sleeping)
    }
}

/// What an instance task publishes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PgView {
    pub generation: u64,
    pub phase: Phase,
    pub message: Option<String>,
    pub restarts: u32,
    pub started_at: Option<OffsetDateTime>,
    pub address: Option<Ipv4Addr>,
    pub container_id: Option<String>,
    pub volume_id: String,
    pub report: PostgresReport,
}

#[derive(Clone, Debug)]
pub enum PgOp {
    Backup,
    SystemMigration { name: String, sql: String },
    ExtensionDrop(Extension),
}

pub type OpResult = Result<serde_json::Value, String>;

/// What the wake API needs of an instance.
#[derive(Clone)]
pub struct WakeHandle {
    pub view: watch::Receiver<PgView>,
    pub wake: Arc<Notify>,
}

/// Instances on this node by id (written by the reconciler, read by the
/// wake API).
#[derive(Clone, Default)]
pub struct Registry {
    inner: Arc<RwLock<HashMap<String, WakeHandle>>>,
}

impl Registry {
    pub fn insert(&self, id: String, handle: WakeHandle) {
        self.inner.write().unwrap_or_else(|p| p.into_inner()).insert(id, handle);
    }

    pub fn remove(&self, id: &str) {
        self.inner.write().unwrap_or_else(|p| p.into_inner()).remove(id);
    }

    pub fn get(&self, id: &str) -> Option<WakeHandle> {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).get(id).cloned()
    }

    pub fn len(&self) -> usize {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
