//! Network driver: the WireGuard mesh, instance attachment and the default
//! firewall policy.
//!
//! [`host::HostNetwork`] is the Linux implementation:
//! * [`wireguard`]: interface `oxarium0` via rtnetlink + the WireGuard generic
//!   netlink family; peers exactly as listed; overlay address and a route
//!   for the instance range.
//! * [`netns`] + [`cni`]: one pinned network namespace per container,
//!   attached to bridge `oxarium-br0` through the CNI `bridge` plugin with
//!   `static` IPAM (the agent allocates addresses from the node's instance
//!   subnet and records them on the container, so an address is stable
//!   across task restarts and agent restarts).
//! * [`firewall`]: an nftables table owned by the agent (default deny into
//!   instances except from the overlay, masquerade for outbound).

pub mod cni;
pub mod firewall;
pub mod host;
pub mod netns;
pub mod wireguard;

use std::fmt;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use crate::validate::{HostPort, Ipv4Net, NetworkConfig};

pub const WIREGUARD_INTERFACE: &str = "oxarium0";
pub const BRIDGE_INTERFACE: &str = "oxarium-br0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetError(pub String);

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NetError {}

impl From<std::io::Error> for NetError {
    fn from(e: std::io::Error) -> Self {
        Self(e.to_string())
    }
}

/// A `postgres` instance's address and the sources allowed on 5432.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PostgresIngress {
    pub address: Ipv4Addr,
    pub allow_from: Vec<Ipv4Net>,
}

/// Firewall rules that depend on the instances (in addition to the node
/// policy derived from [`NetworkConfig`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstanceRules {
    pub postgres: Vec<PostgresIngress>,
    /// Ports of host-network workloads.
    pub host_ports: Vec<HostPort>,
    /// The wake API's port on the overlay address.
    pub wake_port: Option<u16>,
    pub advertise_address: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshStatus {
    pub public_key: String,
    /// Peers with a handshake in the last 3 minutes.
    pub peers_up: u32,
}

pub trait NetworkDriver: Send + Sync + 'static {
    /// Converges the mesh, routes, bridge configuration and firewall to
    /// `config`. Idempotent; cheap when nothing changed.
    fn apply(&self, config: &NetworkConfig) -> impl Future<Output = Result<(), NetError>> + Send;

    /// Path of a container's network namespace (used in its OCI spec).
    fn netns_path(&self, container_id: &str) -> PathBuf;

    /// Ensures the container's namespace exists and is attached to the
    /// instance bridge with `address`. Idempotent.
    fn attach(&self, container_id: &str, address: Ipv4Addr) -> impl Future<Output = Result<(), NetError>> + Send;

    /// Detaches and deletes the container's namespace. Idempotent.
    fn detach(
        &self,
        container_id: &str,
        address: Option<Ipv4Addr>,
    ) -> impl Future<Output = Result<(), NetError>> + Send;

    fn status(&self) -> impl Future<Output = MeshStatus> + Send;

    /// Converges the instance-dependent firewall rules. Must be applied
    /// before an instance it covers starts listening. Idempotent.
    fn set_rules(&self, rules: &InstanceRules) -> impl Future<Output = Result<(), NetError>> + Send;

    /// Removes the mesh interface and firewall table (fencing).
    fn teardown(&self) -> impl Future<Output = Result<(), NetError>> + Send;
}
