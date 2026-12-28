//! `oxarium-node`: the node agent of the fleet.
//!
//! The agent dials out to the control plane (mTLS), long-polls the desired
//! state of its node, converges the host to it through drivers (runtime,
//! network, storage) and reports what it observes. See
//! `contract/fleet-protocol.md` for the protocol and `README.md` for the
//! architecture.
//!
//! Module map:
//! - [`protocol`]: wire types and the HTTP client of the control plane.
//! - [`validate`]: turns untrusted desired-state documents into typed specs.
//! - [`identity`], [`tls`]: keys, CSRs, certificates, the CA pin verifier.
//! - [`state`]: the on-disk state directory (atomic writes, file modes).
//! - [`agent`]: the daemon (join, long-poll, report, renewal, fencing).
//! - [`reconciler`]: the level-triggered convergence loop.
//! - [`postgres`]: managed Postgres instances (lifecycle, sleep/wake,
//!   backups, quota).
//! - [`app`]: app instances (tenant containers: health, crash handling,
//!   sleep/wake, one-offs, cron).
//! - [`disks`]: backups of the apps' disks (`app-backups.md`): a program of its own in this binary.
//! - [`exec`]: commands that a person runs in the container of an app (`exec.md`).
//! - [`sandbox`]: containers for code that nobody has read yet (`sandboxes.md`).
//! - [`wake`]: the wake API of sleeping databases and apps.
//! - [`in_turn`]: the requests of a connection are served one after the other.
//! - [`logs`]: instance output as chunks for storage and as a live tail.
//! - [`secret`], [`cgroup`]: secret values; the start boost and OOM counter.
//! - [`named`]: locks by name.
//! - [`runtime`], [`network`], [`storage`]: driver traits and implementations.
//! - [`metrics`]: usage numbers from `/proc` and cgroups.

pub mod agent;
pub mod app;
pub mod backoff;
pub mod budget;
pub mod cgroup;
pub mod cli;
pub mod config;
pub mod disks;
pub mod exec;
pub mod identity;
pub mod in_turn;
mod inotify;
pub mod logs;
pub mod metrics;
pub mod named;
pub mod network;
pub mod postgres;
pub mod protocol;
pub mod reconciler;
pub mod runtime;
pub mod sandbox;
pub mod secret;
pub mod state;
pub mod storage;
pub mod telemetry;
pub mod tls;
pub mod validate;
pub mod wake;

/// Agent version reported to the control plane.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
