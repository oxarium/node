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
//!   instances except from the overlay, masquerade for outbound), written
//!   again when another program deletes it.

pub mod cni;
pub mod conntrack;
pub mod firewall;
pub mod host;
pub mod netns;
mod nfnetlink;
pub mod sandbox;
mod tables;
pub mod wireguard;

use std::fmt;
use std::future::Future;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub use self::conntrack::{Connections, Flows};
pub use self::sandbox::SandboxRules;
use crate::validate::{EgressTarget, HostPort, Ipv4Net, NetworkConfig};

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

/// An isolated app instance (`isolation` of its spec).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppRules {
    pub address: Ipv4Addr,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    /// Opaque; only compared for equality.
    pub group: String,
    /// The same. Instances of one stack reach each other on every port.
    pub stack: Option<String>,
    pub ingress_from: Vec<Ipv4Net>,
    pub egress_routers: Vec<Ipv4Addr>,
}

/// An instance with `egress_to` (contract "Data API service").
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RestrictedRules {
    pub address: Ipv4Addr,
    /// The only destinations it may open connections to (TCP).
    pub egress_to: Vec<EgressTarget>,
    /// `Some` for a Data API instance (`identity: "data"`): only the nodes (where the HTTP
    /// routers run) open connections to it, on these TCP ports, and only such instances reach
    /// the DB routers' `data` listener.
    pub data_ports: Option<Vec<u16>>,
}

/// Firewall rules that depend on the instances (in addition to the node
/// policy derived from [`NetworkConfig`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstanceRules {
    pub postgres: Vec<PostgresIngress>,
    pub apps: Vec<AppRules>,
    /// DNS servers of the instances (reachable by isolated apps even when
    /// they are inside the fleet ranges).
    pub dns: Vec<Ipv4Addr>,
    /// Ports of host-network workloads.
    pub host_ports: Vec<HostPort>,
    /// Instances with `egress_to`.
    pub restricted: Vec<RestrictedRules>,
    /// One that is about to start stands here before it has its address.
    pub sandboxes: Vec<SandboxRules>,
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

    /// The same for a container that is to reach nothing: it has only the way back to the routers of the fleet, so
    /// whatever it calls fails at once and not after a timeout.
    fn attach_closed(&self, container_id: &str, address: Ipv4Addr)
    -> impl Future<Output = Result<(), NetError>> + Send;

    /// Detaches and deletes the container's namespace. Idempotent.
    fn detach(
        &self,
        container_id: &str,
        address: Option<Ipv4Addr>,
    ) -> impl Future<Output = Result<(), NetError>> + Send;

    /// Takes the network away from a container that runs on: `lo` is all that it has left. The next
    /// [`Self::attach`] gives it back. Idempotent.
    fn cut(&self, container_id: &str, address: Ipv4Addr) -> impl Future<Output = Result<(), NetError>> + Send;

    fn status(&self) -> impl Future<Output = MeshStatus> + Send;

    /// Converges the instance-dependent firewall rules. Must be applied
    /// before an instance it covers starts listening. Idempotent.
    fn set_rules(&self, rules: &InstanceRules) -> impl Future<Output = Result<(), NetError>> + Send;

    /// Inbound TCP connections to this node's instances, open and just ended,
    /// by (instance address, port), from a count at most `max_age` old. The
    /// agent's own probes ([`probe_socket`]) are not counted.
    fn connections(&self, max_age: Duration) -> impl Future<Output = Result<Arc<Connections>, NetError>> + Send;

    /// Whether an instance can be held to a number of connections here. The question changes nothing.
    fn counts_connections(&self) -> impl Future<Output = Result<bool, NetError>> + Send;

    /// Removes the mesh interface and firewall table (fencing).
    fn teardown(&self) -> impl Future<Output = Result<(), NetError>> + Send;
}

/// A TCP socket for the agent's own probes of an instance (health checks,
/// readiness polls): it carries [`conntrack::PROBE_MARK`], so the idle rule
/// does not count the probe as a client. Without the privilege to set the
/// mark (tests) the socket is returned unmarked.
pub fn probe_socket() -> std::io::Result<tokio::net::TcpSocket> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    let _ = nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::Mark, &conntrack::PROBE_MARK);
    Ok(socket)
}
