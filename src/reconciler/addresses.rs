//! The instances' addresses on this node, and their rest: an address that its instance has left is
//! nobody else's for a minute.
//!
//! The routers know an instance by its address, and the control plane tells them whose it is. They
//! have all heard that an instance is gone by the time its address has a new owner. The instance
//! itself gets its address back at once.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::time::Instant;

use super::support;
use crate::state::StateDir;
use crate::validate::Ipv4Net;

pub const REST: Duration = Duration::from_secs(60);

struct Holder {
    instance: String,
    /// Since when the instance no longer has it.
    left: Option<Instant>,
}

/// Every address that an instance has, or had less than [`REST`] ago.
#[derive(Default)]
pub struct Addresses {
    known: BTreeMap<Ipv4Addr, Holder>,
    /// `addresses.json` says something else.
    unsaved: bool,
}

/// Why there is no address for an instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAddress {
    InUse(Ipv4Net),
    /// One rests: it is free within a minute.
    Resting(Ipv4Net),
}

impl fmt::Display for NoAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InUse(subnet) => write!(f, "no free address in {subnet}"),
            Self::Resting(subnet) => {
                write!(f, "waiting for a free address: all of {subnet} are in use or were less than a minute ago")
            }
        }
    }
}

impl Addresses {
    /// As the agent before this one knew them. Since when an address is left is not in the file: its
    /// rest begins `now`, unless its instance still has it ([`Self::observe`]).
    pub fn load(state: &StateDir, now: Instant) -> Self {
        let saved: Option<BTreeMap<Ipv4Addr, String>> =
            state.read_json_opt(&state.addresses_path()).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "ignoring unreadable addresses.json");
                None
            });
        let holder = |instance| Holder { instance, left: Some(now) };
        let known = saved.unwrap_or_default().into_iter().map(|(address, instance)| (address, holder(instance)));
        Self { known: known.collect(), unsaved: false }
    }

    /// Writes `addresses.json` if it says something else. The disk keeps nobody else waiting.
    pub async fn save(&mut self, state: &StateDir) {
        if !self.unsaved {
            return;
        }
        let known: BTreeMap<Ipv4Addr, String> = self.known.iter().map(|(a, h)| (*a, h.instance.clone())).collect();
        let state = state.clone();
        let written = tokio::task::spawn_blocking(move || state.write_json(&state.addresses_path(), &known)).await;
        match written.unwrap_or_else(|e| Err(io::Error::other(e))) {
            Ok(()) => self.unsaved = false,
            Err(e) => tracing::warn!(error = %e, "cannot persist addresses.json"),
        }
    }

    fn give(&mut self, address: Ipv4Addr, instance: &str) {
        self.known.insert(address, Holder { instance: instance.to_owned(), left: None });
        self.unsaved = true;
    }

    /// `used`: every address that an instance has now. The others that are known rest, and are free
    /// after that.
    pub fn observe(&mut self, used: &HashMap<Ipv4Addr, &str>, now: Instant) {
        for (address, instance) in used.iter().filter(|(address, _)| !address.is_unspecified()) {
            match self.known.get_mut(address) {
                Some(holder) if holder.instance == *instance => holder.left = None,
                _ => self.give(*address, instance),
            }
        }
        let before = self.known.len();
        self.known.retain(|address, holder| {
            used.contains_key(address) || now.saturating_duration_since(*holder.left.get_or_insert(now)) < REST
        });
        self.unsaved |= self.known.len() != before;
    }

    /// An address for `instance`, which has it from now on: the one it had last, else the lowest free
    /// one.
    pub fn allocate(&mut self, subnet: &Ipv4Net, instance: &str) -> Result<Ipv4Addr, NoAddress> {
        let mut resting = self.known.iter().filter(|(address, h)| h.left.is_some() && subnet.contains(**address));
        let own = resting.clone().find(|(_, h)| h.instance == instance).map(|(address, _)| *address);
        let taken: HashSet<Ipv4Addr> = self.known.keys().copied().collect();
        let Some(address) = own.or_else(|| support::allocate_address(subnet, &taken)) else {
            return Err(if resting.next().is_some() { NoAddress::Resting(*subnet) } else { NoAddress::InUse(*subnet) });
        };
        self.give(address, instance);
        Ok(address)
    }

    /// When the next address has rested.
    pub fn next_free(&self) -> Option<Instant> {
        self.known.values().filter_map(|h| h.left).min().map(|left| left + REST)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// Five addresses for instances: .2 to .6.
    fn subnet() -> Ipv4Net {
        "10.96.7.0/29".parse().unwrap()
    }

    fn at(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 96, 7, n)
    }

    fn observe(addresses: &mut Addresses, used: &[(u8, &str)], now: Instant) {
        addresses.observe(&used.iter().map(|(n, instance)| (at(*n), *instance)).collect(), now);
    }

    #[test]
    fn an_address_rests_after_its_instance_and_goes_back_to_it_at_once() {
        let (subnet, start) = (subnet(), Instant::now());
        let mut addresses = Addresses::default();
        assert_eq!(addresses.allocate(&subnet, "a"), Ok(at(2)));
        assert_eq!(addresses.allocate(&subnet, "b"), Ok(at(3)));
        observe(&mut addresses, &[(2, "a"), (3, "b")], start);
        assert_eq!(addresses.next_free(), None);

        observe(&mut addresses, &[(3, "b")], start);
        assert_eq!(addresses.next_free(), Some(start + REST));
        assert_eq!(addresses.allocate(&subnet, "c"), Ok(at(4)));
        assert_eq!(addresses.allocate(&subnet, "a"), Ok(at(2)));
        assert_eq!(addresses.allocate(&subnet, "b"), Ok(at(5)), "a new generation beside the old one");

        observe(&mut addresses, &[(3, "b"), (4, "c")], start + SECOND);
        observe(&mut addresses, &[(3, "b"), (4, "c")], start + REST);
        assert_eq!(addresses.allocate(&subnet, "d"), Ok(at(6)));
        observe(&mut addresses, &[(3, "b"), (4, "c"), (6, "d")], start + SECOND + REST);
        assert_eq!(addresses.allocate(&subnet, "e"), Ok(at(2)));
    }

    #[test]
    fn on_a_full_subnet_an_instance_waits_until_an_address_has_rested() {
        let (subnet, start) = (subnet(), Instant::now());
        let mut addresses = Addresses::default();
        let all = [(2, "a"), (3, "b"), (4, "c"), (5, "d"), (6, "e")];
        for (n, instance) in all {
            assert_eq!(addresses.allocate(&subnet, instance), Ok(at(n)));
        }
        observe(&mut addresses, &all, start);
        assert_eq!(addresses.allocate(&subnet, "f"), Err(NoAddress::InUse(subnet)));

        for now in [start, start + REST - SECOND] {
            observe(&mut addresses, &all[1..], now);
            assert_eq!(addresses.allocate(&subnet, "f"), Err(NoAddress::Resting(subnet)));
        }
        observe(&mut addresses, &all[1..], start + REST);
        assert_eq!(addresses.allocate(&subnet, "f"), Ok(at(2)));
    }

    #[tokio::test]
    async fn a_restart_of_the_agent_forgets_no_address() {
        let (subnet, start) = (subnet(), Instant::now());
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::open(dir.path()).unwrap();
        let mut before = Addresses::load(&state, start);
        for (n, instance) in [(2, "a"), (3, "b")] {
            assert_eq!(before.allocate(&subnet, instance), Ok(at(n)));
        }
        before.save(&state).await;

        let mut addresses = Addresses::load(&state, start);
        observe(&mut addresses, &[(3, "b")], start);
        assert_eq!(addresses.allocate(&subnet, "c"), Ok(at(4)));
        assert_eq!(addresses.allocate(&subnet, "a"), Ok(at(2)));
    }
}
