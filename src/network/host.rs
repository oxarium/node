//! Linux network driver: WireGuard mesh + CNI bridge + nftables.

use std::collections::HashSet;
use std::convert::Infallible;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use super::cni::{self, Cni};
use super::firewall::{Firewall, Policy};
use super::wireguard::Netlink;
use super::{
    BRIDGE_INTERFACE, Connections, InstanceRules, MeshStatus, NetError, NetworkDriver, WIREGUARD_INTERFACE, conntrack,
    netns, tables,
};
use crate::identity::WireguardKey;
use crate::validate::NetworkConfig;

pub struct HostNetwork {
    netlink: Netlink,
    cni: Cni,
    firewall: Firewall,
    netns_dir: PathBuf,
    key: WireguardKey,
    /// Port of the node's local object storage on the bridge gateway (self-host `--local-s3`).
    local_storage_port: Option<u16>,
    applied: Mutex<Applied>,
    /// The last connection count (shared by every instance's idle check).
    connections: Mutex<Option<(tokio::time::Instant, Arc<Connections>)>>,
}

/// Where the packets of a container go.
#[derive(Clone, Copy)]
enum Way {
    Everywhere,
    /// Only the nodes of the fleet, whose routers it answers. A connection to anywhere else fails at once.
    Overlay,
}

#[derive(Default)]
struct Applied {
    config: Option<NetworkConfig>,
    policy: Option<Policy>,
    rules: InstanceRules,
    /// The instances' rules were handed over since this process started. Until then a ruleset
    /// the agent left in the kernel before (a restart) stays as it is: the node's policy alone
    /// would open, for the moment until the instances' rules follow, what those rules close.
    rules_known: bool,
    /// There was no firewall for a while. What a sandbox has begun meanwhile is still to be forgotten.
    was_gone: bool,
}

impl Applied {
    /// Whether the kernel has the firewall that the agent before this one left there. When another program has deleted it
    /// since, it gets the same one again.
    async fn still_stands(&mut self, firewall: &Firewall) -> Result<bool, NetError> {
        if tables::both_exist()? {
            return Ok(true);
        }
        self.was_gone = true;
        Ok(firewall.apply_last().await)
    }

    /// Applies the firewall if the policy changed.
    async fn converge_firewall(
        &mut self,
        firewall: &Firewall,
        local_storage_port: Option<u16>,
    ) -> Result<(), NetError> {
        if self.config.is_none() {
            return Ok(());
        }
        if !self.rules_known && self.policy.is_none() && self.still_stands(firewall).await? {
            tracing::info!("keeping the firewall of the previous start until the instances' rules are known");
            return Ok(());
        }
        let Some(config) = self.config.as_ref() else { return Ok(()) };
        let policy = Policy {
            overlay_cidr: config.overlay_cidr,
            instance_cidr: config.instance_cidr,
            instance_subnet: config.instance_subnet,
            overlay_address: config.overlay_address,
            rules: self.rules.clone(),
            local_storage_port,
        };
        if self.policy.as_ref() != Some(&policy) {
            firewall.apply(&policy).await?;
            tracing::info!(
                subnet = %policy.instance_subnet,
                postgres = policy.rules.postgres.len(),
                apps = policy.rules.apps.len(),
                sandboxes = policy.rules.sandboxes.len(),
                host_ports = policy.rules.host_ports.len(),
                "firewall policy applied"
            );
            self.policy = Some(policy);
            // It would go on as something that the rules allow.
            if self.rules_known && std::mem::take(&mut self.was_gone) {
                forget_connections(self.rules.sandboxes.iter().map(|sandbox| sandbox.address).collect()).await;
            }
        }
        Ok(())
    }
}

impl HostNetwork {
    pub fn new(
        run_dir: &Path,
        cni_bin_dir: &Path,
        nft: &Path,
        key: WireguardKey,
        local_storage_port: Option<u16>,
    ) -> Result<Self, NetError> {
        let cni = Cni::new(cni_bin_dir);
        for plugin in ["bridge", "static", "loopback"] {
            if !cni.plugin_available(plugin) {
                return Err(NetError(format!("CNI plugin {plugin} not found in {}", cni_bin_dir.display())));
            }
        }
        Ok(Self {
            netlink: Netlink::open()?,
            cni,
            firewall: Firewall::new(nft).kept_in(run_dir.join("firewall.nft")),
            netns_dir: run_dir.join("netns"),
            key,
            local_storage_port,
            applied: Mutex::new(Applied::default()),
            connections: Mutex::new(None),
        })
    }

    /// Writes the firewall again as soon as another program has deleted it (`nft flush ruleset`, with
    /// which a reload of Debian's `/etc/nftables.conf` begins), or if one did while no agent ran. For as long as this one
    /// runs.
    pub async fn guard_firewall(self: Arc<Self>) {
        loop {
            let Err(e) = self.watch_firewall().await;
            tracing::error!(error = %e, "the firewall is not watched; trying again");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn watch_firewall(&self) -> Result<Infallible, NetError> {
        let deletions = tables::Deletions::subscribe()?;
        loop {
            if self.restore_firewall().await? {
                tracing::warn!("another program deleted the agent's firewall (nft flush ruleset?): written again");
            }
            deletions.next().await?;
        }
    }

    /// Writes the firewall when the kernel does not have it any more; whether that was so.
    async fn restore_firewall(&self) -> Result<bool, NetError> {
        let mut applied = self.applied.lock().await;
        if tables::both_exist()? {
            return Ok(false);
        }
        if applied.config.is_none() {
            // The agent has only just started, or (fenced) there is to be none any more.
            return applied.still_stands(&self.firewall).await;
        }
        applied.was_gone = true;
        applied.policy = None;
        applied.converge_firewall(&self.firewall, self.local_storage_port).await?;
        Ok(true)
    }

    fn marker(&self, container_id: &str) -> PathBuf {
        self.netns_dir.join(format!(".{container_id}.attached"))
    }

    fn unmark(&self, container_id: &str) -> Result<(), NetError> {
        match std::fs::remove_file(self.marker(container_id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn attach_to(&self, container_id: &str, address: Ipv4Addr, way: Way) -> Result<(), NetError> {
        let path = self.netns_path(container_id);
        let marker = self.marker(container_id);
        if netns::is_pinned(&path) && marker.exists() {
            return Ok(());
        }
        let config = self.subnet_config(address, way).await?;
        let pin = path.clone();
        tokio::task::spawn_blocking(move || netns::create(&pin))
            .await
            .map_err(|e| NetError(e.to_string()))?
            .map_err(|e| NetError(format!("cannot create the network namespace: {e}")))?;
        // `lo` first: a namespace made by the agent has it down.
        let attached = match self.cni.loopback_up(container_id, &path).await {
            Ok(()) => self.cni.exec(cni::Command::Add, container_id, Some(&path), &config).await,
            Err(e) => Err(e),
        };
        match attached {
            Ok(_) => {
                std::fs::write(&marker, address.to_string())?;
                Ok(())
            }
            Err(e) => {
                let _ = self.cni.exec(cni::Command::Del, container_id, Some(&path), &config).await;
                let pin = path.clone();
                let _ = tokio::task::spawn_blocking(move || netns::delete(&pin)).await;
                Err(e)
            }
        }
    }

    async fn subnet_config(&self, address: Ipv4Addr, way: Way) -> Result<serde_json::Value, NetError> {
        let applied = self.applied.lock().await;
        let config =
            applied.config.as_ref().ok_or_else(|| NetError("the node network is not configured yet".into()))?;
        let gateway =
            config.bridge_gateway().ok_or_else(|| NetError("instance subnet has no gateway address".into()))?;
        let way = match way {
            Way::Everywhere => None,
            Way::Overlay => Some(&config.overlay_cidr),
        };
        Ok(cni::bridge_config(&config.instance_subnet, gateway, address, way, uplink_mtu()))
    }
}

/// Takes the connections of these addresses out of the kernel's table. Without that they would stay in it for days.
async fn forget_connections(addresses: HashSet<Ipv4Addr>) {
    let forgotten = tokio::task::spawn_blocking(move || conntrack::forget(&addresses)).await;
    match forgotten.unwrap_or_else(|e| Err(io::Error::other(e))) {
        Ok(count) => tracing::debug!(count, "connections forgotten"),
        Err(e) => tracing::warn!(error = %e, "cannot forget the connections of an instance"),
    }
}

/// The largest packet the server's way out takes, when that is less than Ethernet's 1500 bytes:
/// providers that carry a server's packets inside their own leave 1450 or 1460. An instance that
/// counted on 1500 would ask the other side for packets that never arrive, and its downloads hang.
fn uplink_mtu() -> Option<u32> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    let path = Path::new("/sys/class/net").join(default_interface(&routes)?).join("mtu");
    smaller_than_ethernet(&std::fs::read_to_string(path).ok()?)
}

/// The interface of the default route with the lowest metric in `/proc/net/route`.
fn default_interface(routes: &str) -> Option<&str> {
    routes
        .lines()
        .filter_map(|route| {
            // Iface Destination Gateway Flags RefCnt Use Metric Mask …
            let mut fields = route.split_whitespace();
            let (interface, destination) = (fields.next()?, fields.next()?);
            let (metric, mask) = (fields.nth(4)?.parse::<u32>().ok()?, fields.next()?);
            (destination == "00000000" && mask == "00000000").then_some((metric, interface))
        })
        .min()
        .map(|(_, interface)| interface)
}

/// An interface's `mtu` file, when it says less than Ethernet's 1500 (and at least IPv4's 576).
fn smaller_than_ethernet(mtu: &str) -> Option<u32> {
    mtu.trim().parse().ok().filter(|mtu| (576..1500).contains(mtu))
}

fn enable_forwarding() -> Result<(), NetError> {
    let path = Path::new("/proc/sys/net/ipv4/ip_forward");
    if std::fs::read_to_string(path).map(|v| v.trim() == "1").unwrap_or(false) {
        return Ok(());
    }
    std::fs::write(path, b"1").map_err(|e| NetError(format!("cannot enable IPv4 forwarding: {e}")))
}

/// `net.ipv4.tcp_migrate_req=1` (Linux >= 5.14): connections queued on a closing `SO_REUSEPORT`
/// listener move to another listener of its group instead of being reset, so an in-place swap of
/// a host-network workload (the edge's http-router) refuses nothing (fleet-protocol.md, host
/// network). Best effort: without it a swap still works, a few queued connections may be reset.
fn enable_request_migration() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    let path = Path::new("/proc/sys/net/ipv4/tcp_migrate_req");
    if std::fs::read_to_string(path).map(|v| v.trim() == "1").unwrap_or(false) {
        return;
    }
    if let Err(e) = std::fs::write(path, b"1") {
        WARNED.call_once(|| {
            tracing::warn!(error = %e, "cannot set net.ipv4.tcp_migrate_req=1; swapping a host-network router may reset a few queued connections");
        });
    }
}

/// The connection tracking table's size: our rules track the edge's connections, and at a few
/// thousand new TLS connections a second the kernel's default (from the memory, often 16 384 or
/// less on a small server) fills, after which new connections are dropped.
const CONNTRACK_MAX: u64 = 65_536;
/// Seconds a closed connection stays in the table (the kernel's default is 120): at the edge's
/// rate of new connections these are most of the table.
const CONNTRACK_TIME_WAIT_S: u64 = 10;

/// A value raised to `floor` when it is lower; what an operator set higher stays.
fn at_least(current: u64, floor: u64) -> Option<u64> {
    (current < floor).then_some(floor)
}

/// A value lowered to `ceiling` when it is higher.
fn at_most(current: u64, ceiling: u64) -> Option<u64> {
    (current > ceiling).then_some(ceiling)
}

/// What a setting should become from what it is; `None`: it stays.
type Target = fn(u64) -> Option<u64>;

/// Writes `path` when `target` says so. `Ok(None)`: nothing to do.
fn adjust_sysctl(path: &Path, target: impl Fn(u64) -> Option<u64>) -> Result<Option<u64>, String> {
    let current = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let current = current.trim().parse::<u64>().map_err(|e| format!("{current:?}: {e}"))?;
    let Some(value) = target(current) else { return Ok(None) };
    std::fs::write(path, value.to_string()).map_err(|e| e.to_string())?;
    Ok(Some(value))
}

/// The firewall's table of connections fits the edge's load: `nf_conntrack_max` at least
/// [`CONNTRACK_MAX`] (never lowered) and closed connections out after [`CONNTRACK_TIME_WAIT_S`].
/// The files exist once the conntrack module is loaded, which the firewall's rules do, so this
/// runs after them. No `notrack`: an operator's own `ct state new` rules keep matching. Best
/// effort like [`enable_request_migration`]: a warning, never a failed start.
fn tune_conntrack() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    let settings: [(&str, Target); 2] = [
        ("/proc/sys/net/netfilter/nf_conntrack_max", |v| at_least(v, CONNTRACK_MAX)),
        ("/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_time_wait", |v| at_most(v, CONNTRACK_TIME_WAIT_S)),
    ];
    for (path, target) in settings {
        match adjust_sysctl(Path::new(path), target) {
            Ok(Some(value)) => tracing::info!(path, value, "connection tracking tuned for the edge"),
            Ok(None) => {}
            Err(error) => WARNED.call_once(|| {
                tracing::warn!(path, %error, "cannot tune connection tracking; under many new connections the table may fill");
            }),
        }
    }
}

impl NetworkDriver for HostNetwork {
    async fn apply(&self, config: &NetworkConfig) -> Result<(), NetError> {
        // Firewall first: no instance is attached before the default-deny
        // policy is in place. Then the bridge configuration (local
        // instances can run even if the mesh is broken), then the mesh.
        {
            let mut applied = self.applied.lock().await;
            let previous = applied.config.replace(config.clone());
            if let Err(e) = applied.converge_firewall(&self.firewall, self.local_storage_port).await {
                applied.config = previous;
                return Err(e);
            }
        }
        enable_forwarding()?;
        enable_request_migration();
        tune_conntrack();
        if self.local_storage_port.is_some() {
            // The local object storage binds the bridge gateway, so the bridge exists from the
            // start instead of from the first instance (the CNI plugin then uses it as it is).
            let gateway =
                config.bridge_gateway().ok_or_else(|| NetError("instance subnet has no gateway address".into()))?;
            let bridge = self.netlink.ensure_bridge_link(BRIDGE_INTERFACE).await?;
            self.netlink.ensure_address(bridge, gateway, config.instance_subnet.prefix()).await?;
        }
        let index = self.netlink.ensure_wireguard_link(WIREGUARD_INTERFACE).await?;
        let changed = self
            .netlink
            .configure(WIREGUARD_INTERFACE, self.key.private_bytes(), config.listen_port, &config.peers)
            .await?;
        if changed {
            tracing::info!(peers = config.peers.len(), "WireGuard configuration updated");
        }
        self.netlink.ensure_address(index, config.overlay_address, config.overlay_cidr.prefix()).await?;
        self.netlink.ensure_route(index, &config.instance_cidr).await?;
        Ok(())
    }

    fn netns_path(&self, container_id: &str) -> PathBuf {
        netns::pin_path(&self.netns_dir, container_id)
    }

    async fn attach(&self, container_id: &str, address: Ipv4Addr) -> Result<(), NetError> {
        self.attach_to(container_id, address, Way::Everywhere).await
    }

    async fn attach_closed(&self, container_id: &str, address: Ipv4Addr) -> Result<(), NetError> {
        self.attach_to(container_id, address, Way::Overlay).await
    }

    async fn detach(&self, container_id: &str, address: Option<Ipv4Addr>) -> Result<(), NetError> {
        let path = self.netns_path(container_id);
        let pinned = netns::is_pinned(&path);
        if let Some(address) = address
            && let Ok(config) = self.subnet_config(address, Way::Everywhere).await
            && let Err(e) =
                self.cni.exec(cni::Command::Del, container_id, pinned.then_some(path.as_path()), &config).await
        {
            tracing::warn!(container = container_id, error = %e, "CNI DEL failed; removing the namespace anyway");
        }
        let pin = path.clone();
        tokio::task::spawn_blocking(move || netns::delete(&pin))
            .await
            .map_err(|e| NetError(e.to_string()))?
            .map_err(|e| NetError(format!("cannot delete the network namespace: {e}")))?;
        // Nothing comes from there any more, and soon another instance has the address.
        if let Some(address) = address {
            forget_connections(HashSet::from([address])).await;
        }
        self.unmark(container_id)
    }

    async fn cut(&self, container_id: &str, address: Ipv4Addr) -> Result<(), NetError> {
        let path = self.netns_path(container_id);
        // The plugin says yes to a namespace that it does not find.
        if !netns::is_pinned(&path) {
            return Err(NetError("the network namespace is not there".into()));
        }
        let config = self.subnet_config(address, Way::Everywhere).await?;
        self.cni.exec(cni::Command::Del, container_id, Some(&path), &config).await?;
        self.unmark(container_id)
    }

    async fn set_rules(&self, rules: &InstanceRules) -> Result<(), NetError> {
        let mut applied = self.applied.lock().await;
        if applied.rules == *rules && applied.policy.is_some() {
            return Ok(());
        }
        let previous = std::mem::replace(&mut applied.rules, rules.clone());
        let known = std::mem::replace(&mut applied.rules_known, true);
        if applied.config.is_none() {
            return Err(NetError("the node network is not configured yet".into()));
        }
        if let Err(e) = applied.converge_firewall(&self.firewall, self.local_storage_port).await {
            applied.rules = previous;
            applied.rules_known = known;
            return Err(e);
        }
        Ok(())
    }

    async fn connections(&self, max_age: Duration) -> Result<Arc<Connections>, NetError> {
        // Callers queue here, so concurrent idle checks share one dump.
        let mut cached = self.connections.lock().await;
        if let Some((at, counts)) = cached.as_ref()
            && at.elapsed() <= max_age
        {
            return Ok(counts.clone());
        }
        let subnet = self
            .applied
            .lock()
            .await
            .config
            .as_ref()
            .map(|c| c.instance_subnet)
            .ok_or_else(|| NetError("the node network is not configured yet".into()))?;
        let counts = tokio::task::spawn_blocking(move || conntrack::connections(&subnet))
            .await
            .map_err(|e| NetError(e.to_string()))?
            .map_err(|e| NetError(format!("cannot read the connection tracking table: {e}")))?;
        let counts = Arc::new(counts);
        *cached = Some((tokio::time::Instant::now(), counts.clone()));
        Ok(counts)
    }

    async fn status(&self) -> MeshStatus {
        MeshStatus { public_key: self.key.public_base64(), peers_up: self.netlink.peers_up(WIREGUARD_INTERFACE).await }
    }

    async fn counts_connections(&self) -> Result<bool, NetError> {
        self.firewall.counts_connections().await
    }

    async fn teardown(&self) -> Result<(), NetError> {
        // First, so that the guard of the firewall does not write it again.
        let mut applied = self.applied.lock().await;
        *applied = Applied::default();
        let mut first_error = None;
        for name in [WIREGUARD_INTERFACE, BRIDGE_INTERFACE] {
            if let Err(e) = self.netlink.delete_link(name).await {
                first_error.get_or_insert(e);
            }
        }
        if let Err(e) = self.firewall.remove().await {
            first_error.get_or_insert(e);
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instances_take_the_packet_size_of_the_way_out_only_when_it_is_smaller() {
        let head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        let table = format!(
            "{head}wg0\t00005A0A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
             ens4\t00000000\t0102000A\t0003\t0\t0\t1024\t00000000\t0\t0\t0\n\
             ens3\t00000000\t0102000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        );
        assert_eq!(default_interface(&table), Some("ens3"), "the lowest metric");
        assert_eq!(default_interface(head), None, "no way out");
        assert_eq!(smaller_than_ethernet("1450\n"), Some(1450));
        for usual in ["1500\n", "9001\n", "68\n", ""] {
            assert_eq!(smaller_than_ethernet(usual), None, "{usual:?}");
        }
    }

    #[test]
    fn the_conntrack_table_only_grows_and_closed_connections_leave_soon() {
        // A small server's default is raised; an operator's larger table stays.
        assert_eq!(at_least(16_384, CONNTRACK_MAX), Some(65_536));
        assert_eq!(at_least(65_536, CONNTRACK_MAX), None);
        assert_eq!(at_least(262_144, CONNTRACK_MAX), None);
        // The kernel's 120 s goes to 10; an operator's shorter time stays.
        assert_eq!(at_most(120, CONNTRACK_TIME_WAIT_S), Some(10));
        assert_eq!(at_most(10, CONNTRACK_TIME_WAIT_S), None);
        assert_eq!(at_most(5, CONNTRACK_TIME_WAIT_S), None);
    }

    #[test]
    fn a_sysctl_is_written_only_when_its_target_says_so() {
        let dir = std::env::temp_dir().join(format!("oxarium-sysctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).ok();
        let file = dir.join("nf_conntrack_max");
        std::fs::write(&file, "16384\n").ok();
        assert_eq!(adjust_sysctl(&file, |v| at_least(v, CONNTRACK_MAX)), Ok(Some(65_536)));
        assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), Some("65536"));
        assert_eq!(adjust_sysctl(&file, |v| at_least(v, CONNTRACK_MAX)), Ok(None));
        // Not loaded (no file): an error, which the caller only warns about.
        assert!(adjust_sysctl(&dir.join("missing"), |v| at_least(v, 1)).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
