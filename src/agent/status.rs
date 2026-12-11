//! Local status (`status.json` in the state dir) for `oxarium-node status`.
//! Written by the daemon (atomically, rate-limited); read by the CLI. It
//! holds no secrets.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::protocol::types::{InstanceReport, OperationReport};
use crate::state::StateDir;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct LocalStatus {
    pub agent_version: String,
    pub pid: u32,
    /// `running`, `stopped`, `fenced`.
    pub phase: String,
    pub node_id: String,
    pub pool: String,
    pub server_url: String,
    pub overlay_address: String,
    pub instance_subnet: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    pub connected: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_report_at: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub certificate_not_after: Option<OffsetDateTime>,
    pub desired_generation: u64,
    pub observed_generation: u64,
    pub network_error: Option<String>,
    pub runtime_error: Option<String>,
    pub wireguard_public_key: String,
    pub peers_up: u32,
    pub instances: Vec<InstanceReport>,
    pub operations: Vec<OperationReport>,
}

pub fn write(state: &StateDir, status: &LocalStatus) {
    let result = serde_json::to_vec_pretty(status)
        .map_err(std::io::Error::other)
        .and_then(|bytes| crate::state::write_atomic_mode(&state.status_path(), &bytes, 0o600));
    if let Err(e) = result {
        tracing::debug!(error = %e, "cannot write status.json");
    }
}

pub fn read(state: &StateDir) -> std::io::Result<Option<LocalStatus>> {
    state.read_json_opt(&state.status_path())
}

/// Whether the agent that wrote the status is still alive.
pub fn process_alive(pid: u32) -> bool {
    pid != 0
        && std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|c| c.trim().starts_with("oxarium-node"))
            .unwrap_or(false)
}

fn ts(t: Option<OffsetDateTime>) -> String {
    t.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()).unwrap_or_else(|| "-".to_owned())
}

/// Human-readable rendering.
pub fn render(status: &LocalStatus, alive: bool) -> String {
    let mut out = String::new();
    let phase = if alive { status.phase.as_str() } else { "not running" };
    let _ = writeln!(out, "agent        {} ({phase}, pid {})", status.agent_version, status.pid);
    let _ = writeln!(out, "node         {} (pool {})", status.node_id, status.pool);
    let _ = writeln!(out, "server       {}", status.server_url);
    let _ = writeln!(
        out,
        "connected    {} (last report {})",
        if status.connected { "yes" } else { "no" },
        ts(status.last_report_at)
    );
    if let Some(e) = &status.last_error {
        let _ = writeln!(out, "last error   {e}");
    }
    let _ = writeln!(out, "certificate  valid until {}", ts(status.certificate_not_after));
    let _ =
        writeln!(out, "generation   desired {} / observed {}", status.desired_generation, status.observed_generation);
    let _ = writeln!(
        out,
        "network      overlay {} subnet {} peers up {}",
        status.overlay_address, status.instance_subnet, status.peers_up
    );
    if let Some(e) = &status.network_error {
        let _ = writeln!(out, "network err  {e}");
    }
    if let Some(e) = &status.runtime_error {
        let _ = writeln!(out, "runtime err  {e}");
    }
    let _ = writeln!(out, "instances    {}", status.instances.len());
    for i in &status.instances {
        let state = serde_json::to_value(i.state).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
        let _ = writeln!(
            out,
            "  {} g{} {:<8} {:<15} restarts {} {}{}",
            i.id,
            i.generation,
            state,
            i.address.as_deref().unwrap_or("-"),
            i.restarts,
            match i.healthy {
                Some(true) => "healthy",
                Some(false) => "unhealthy",
                None => "",
            },
            i.message.as_deref().map(|m| format!(" ({m})")).unwrap_or_default()
        );
    }
    out
}
