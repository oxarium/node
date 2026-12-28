//! All sandboxes of the server: which there are, what the control plane wants of each, and what it hears of them.
//!
//! The reconciler has them among its passes: it finds an address for each that is to start, and hands the rules of all to
//! the firewall before that. Everything else about one of them is the matter of its own task ([`super::instance`]).

use std::collections::BTreeMap;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::door::Doors;
use super::group::Group;
use super::images::{Images, Room};
use super::instance::{Order, Shared, Spawned, spawn};
use super::record::{Record, Records};
use super::spec::Network;
use super::talk::Pace;
use crate::app::instance::AppContext;
use crate::network::{NetworkDriver, SandboxRules};
use crate::protocol::types::{InstanceReport, InstanceState, SandboxEnd, SandboxReport};
use crate::runtime::{ObservedWorkload, RuntimeDriver};
use crate::validate::{DesiredSandbox, DesiredState, RunState};

pub struct Sandboxes<R, N> {
    shared: Arc<Shared<R, N>>,
    /// What holds them together.
    group: Option<Group>,
    /// What the agents before this one have written, until the first pass.
    left: BTreeMap<String, Record>,
    all: BTreeMap<String, One>,
    /// Why one that is wanted has not begun yet.
    waits: BTreeMap<String, String>,
}

/// One that is here, or was.
struct One {
    spawned: Spawned,
    address: Ipv4Addr,
    /// The last that this agent was told.
    network: Arc<Network>,
}

impl Drop for One {
    fn drop(&mut self) {
        // The agent ends. The sandbox goes on.
        self.spawned.task.abort();
    }
}

impl One {
    fn has_address(&self) -> bool {
        !self.address.is_unspecified() && !self.spawned.view.borrow().gone
    }
}

fn entry<'a>(desired: &'a DesiredState, id: &str) -> Option<&'a DesiredSandbox> {
    desired.sandboxes.iter().find(|entry| entry.id == id)
}

/// What is wanted of a sandbox now. One whose entry was refused goes on as it was told before, unless it is to stop. So does
/// one that is only missing from what is kept on the disk, which may be older than the sandbox.
fn order(desired: &DesiredState, id: &str, before: Option<Order>) -> Option<Order> {
    if let Some(entry) = entry(desired, id) {
        return Some(entry.into());
    }
    match desired.rejected.iter().find(|refused| refused.id == id) {
        Some(refused) if refused.stopped => before.map(|before| Order { run: RunState::Stopped, ..before }),
        None if desired.just_sent => None,
        _ => before,
    }
}

/// Of one that nobody lists any more, or of which nothing is known.
fn closed() -> Network {
    Network { internet: false, closed: Vec::new(), ingress_from: Vec::new(), connections: 1, connections_per_s: 1 }
}

impl<R: RuntimeDriver, N: NetworkDriver> Sandboxes<R, N> {
    /// `containers`: the cgroup of all containers. Without it nobody holds the sandboxes together, as where there are none.
    pub fn new(ctx: Arc<AppContext<R, N>>, containers: Option<PathBuf>, room: Room) -> io::Result<Self> {
        let records = Records::new(ctx.state.clone());
        let left = records.load()?;
        let group = containers.map(|all| Group::new(all, room.disk.clone()));
        let images = Images::new(room, ctx.state.clone());
        let doors = Arc::new(Doors::default());
        for id in left.keys() {
            // Whoever comes before the first pass sees that it was here.
            doors.make(id);
        }
        let shared = Shared { ctx, records, pace: Arc::new(Pace::default()), images, doors };
        Ok(Self { shared: Arc::new(shared), group, left, all: BTreeMap::new(), waits: BTreeMap::new() })
    }

    /// Where their commands find them.
    pub fn doors(&self) -> Arc<Doors> {
        self.shared.doors.clone()
    }

    /// The images that stay for the next ones.
    pub async fn kept_images(&self) -> Vec<String> {
        self.shared.images.kept(self.shared.ctx.clock.now()).await
    }

    /// Goes on with what the agents before this one have left, also while containerd is away.
    pub fn take_over(&mut self, desired: &DesiredState) {
        for (id, record) in std::mem::take(&mut self.left) {
            tracing::info!(instance = %id, gone = record.gone, "going on with a sandbox");
            self.look_after(desired, id, record);
        }
    }

    /// Removes the containers of which nothing is written. Nobody may have been forgotten since `observed` was seen.
    pub fn remove_unknown(&mut self, desired: &DesiredState, observed: Vec<ObservedWorkload>) {
        for found in observed {
            let id = found.key.instance_id;
            if !self.all.contains_key(&id) {
                tracing::warn!(instance = %id, "removing a sandbox of which nothing is written");
                let address = found.address.unwrap_or(Ipv4Addr::UNSPECIFIED);
                self.look_after(desired, id, Record::lost(address, "nothing was noted of it"));
            }
        }
    }

    fn look_after(&mut self, desired: &DesiredState, id: String, record: Record) {
        let network = entry(desired, &id).map_or_else(|| Arc::new(closed()), |entry| entry.spec.network.clone());
        let (address, order) = (record.address, order(desired, &id, Some(record.order())));
        let spawned = spawn(&self.shared, &id, record, order, None);
        self.all.insert(id, One { spawned, address, network });
    }

    /// Forgets those of which nobody wants to know anything any more. Returns whether there were any.
    pub fn reap(&mut self) -> bool {
        let before = self.all.len();
        self.all.retain(|_, one| !one.spawned.view.borrow().over);
        self.all.len() != before
    }

    /// The addresses that they have, and whose each is.
    pub fn addresses(&self) -> impl Iterator<Item = (Ipv4Addr, &str)> {
        self.all.iter().filter(|(_, one)| one.has_address()).map(|(id, one)| (one.address, id.as_str()))
    }

    /// Those that are to start, each once. Only what the control plane has just sent starts one: what is kept on the disk
    /// has none of its secrets, and may be long over.
    pub fn to_start<'a>(&mut self, desired: &'a DesiredState) -> Vec<&'a DesiredSandbox> {
        self.waits.clear();
        let refused = |id: &str| desired.carried.iter().any(|refused| refused.id == id);
        let is_new = |entry: &&DesiredSandbox| entry.desired == RunState::Running && !self.all.contains_key(&entry.id);
        let new = desired.sandboxes.iter().filter(is_new).filter(|entry| !refused(&entry.id));
        let waits_for = if !desired.just_sent {
            "the control plane"
        } else if desired.sandboxes_memory_bytes.is_none() {
            "what all sandboxes may hold together"
        } else {
            return new.collect();
        };
        self.waits = new.map(|entry| (entry.id.clone(), format!("waiting for {waits_for}"))).collect();
        Vec::new()
    }

    /// Why one that is to start cannot yet.
    pub fn wait(&mut self, id: &str, why: String) {
        self.waits.insert(id.to_owned(), why);
    }

    /// The rules of the firewall: for those that are here, and for the `new` ones before they are.
    pub fn rules(&self, desired: &DesiredState, new: &[(DesiredSandbox, Ipv4Addr)]) -> Vec<SandboxRules> {
        let here = self.all.iter().filter(|(_, one)| one.has_address()).map(|(id, one)| {
            let network = entry(desired, id).map_or(&one.network, |entry| &entry.spec.network);
            SandboxRules { address: one.address, network: network.clone() }
        });
        let new = new.iter().map(|(entry, address)| (*address, entry.spec.network.clone()));
        let mut rules: Vec<_> = here.chain(new.map(|(address, network)| SandboxRules { address, network })).collect();
        rules.sort_by_key(|rules| rules.address);
        rules
    }

    /// Tells each what is wanted of it now, and starts the `new` ones, when the firewall has their rules.
    pub async fn converge(&mut self, desired: &DesiredState, new: Vec<(DesiredSandbox, Ipv4Addr)>, has_rules: bool) {
        for (id, one) in &mut self.all {
            if let Some(entry) = entry(desired, id) {
                one.network = entry.spec.network.clone();
            }
            one.spawned.order.send_if_modified(|now| {
                let wanted = order(desired, id, *now);
                std::mem::replace(now, wanted) != wanted
            });
        }
        if self.all.is_empty() && new.is_empty() {
            return;
        }
        let held = self.hold_together(desired).await;
        if let Err(why) = &held {
            tracing::warn!(error = %why, "no sandbox starts");
        }
        for (entry, address) in new {
            if !has_rules {
                self.wait(&entry.id, "waiting for the firewall rules".to_owned());
            } else if let Err(why) = &held {
                self.wait(&entry.id, why.clone());
            } else {
                let order = Order::from(&entry);
                let record = Record::new(order, address, entry.spec.resources);
                let spawned = spawn(&self.shared, &entry.id, record, Some(order), Some(entry.spec.clone()));
                self.all.insert(entry.id, One { spawned, address, network: entry.spec.network.clone() });
            }
        }
    }

    /// The limit and the share of all of them. No sandbox starts without.
    async fn hold_together(&self, desired: &DesiredState) -> Result<(), String> {
        let weights = desired.sandboxes.first().map(|entry| entry.spec.weights);
        let known = (self.group.clone(), desired.sandboxes_memory_bytes, weights);
        let (Some(group), Some(bytes), Some(weights)) = known else { return Ok(()) };
        let set = tokio::task::spawn_blocking(move || group.set(bytes, weights)).await;
        set.map_err(|e| e.to_string())?.map_err(|e| format!("the sandboxes cannot be held to their memory: {e}"))
    }

    /// What the control plane hears of each that it lists, and of each that is still here.
    pub fn reports(&self, desired: &DesiredState) -> Vec<InstanceReport> {
        let refused: BTreeMap<&str, &str> = desired
            .rejected
            .iter()
            .chain(&desired.carried)
            .filter(|refused| refused.sandbox)
            .map(|refused| (refused.id.as_str(), refused.message.as_str()))
            .collect();
        let accepted = desired.sandboxes.iter().map(|entry| (entry.id.as_str(), entry.generation, entry.desired));
        let rejected = desired.rejected.iter().filter(|refused| refused.sandbox).map(|refused| {
            let run = if refused.stopped { RunState::Stopped } else { RunState::Running };
            (refused.id.as_str(), refused.generation, run)
        });
        let mut listed: BTreeMap<&str, (u64, RunState)> = BTreeMap::new();
        listed.extend(accepted.chain(rejected).map(|(id, generation, run)| (id, (generation, run))));
        let left = self.all.iter().filter(|(id, one)| {
            let view = one.spawned.view.borrow();
            !listed.contains_key(id.as_str()) && !view.gone
        });
        let left: Vec<InstanceReport> = left.map(|(_, one)| one.spawned.view.borrow().report.clone()).collect();
        let listed = listed.into_iter().map(|(id, (generation, run))| {
            let refused = refused.get(id).map(|why| (*why).to_owned());
            match self.all.get(id) {
                Some(one) => {
                    let mut report = one.spawned.view.borrow().report.clone();
                    report.message = report.message.or(refused);
                    report
                }
                None => self.never_here(id, generation, run, refused),
            }
        });
        listed.chain(left).collect()
    }

    /// Of one of which nothing was ever here.
    fn never_here(&self, id: &str, generation: u64, run: RunState, refused: Option<String>) -> InstanceReport {
        let (state, end, message) = match refused {
            _ if run == RunState::Stopped => (InstanceState::Stopped, Some(SandboxEnd::Ended), None),
            Some(why) => (InstanceState::Failed, Some(SandboxEnd::Failed), Some(why)),
            None => (InstanceState::Pending, None, self.waits.get(id).cloned()),
        };
        InstanceReport {
            id: id.to_owned(),
            generation,
            state,
            message,
            sandbox: Some(SandboxReport { end, ..SandboxReport::default() }),
            ..InstanceReport::default()
        }
    }
}

/// What there is of them on the server beside their containers goes: it leaves its fleet.
pub fn remove_all(state: &Path, run_dir: &Path) {
    let records = match std::fs::remove_dir_all(state) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    for e in [records, super::folder::remove_all(run_dir)].into_iter().filter_map(Result::err) {
        tracing::warn!(error = %e, "cannot remove what is left of the sandboxes");
    }
}
