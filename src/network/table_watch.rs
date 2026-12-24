//! When another program deletes the agent's nftables tables.
//!
//! `nft flush ruleset` deletes everybody's, and Debian's `/etc/nftables.conf` begins with it: a
//! reload of the server's own firewall would leave the instances without theirs (who may reach
//! whom) and without a way out (masquerade), until some rule changes. The kernel tells every
//! change of its tables over netlink (`NFNLGRP_NFTABLES`); [`TableWatch`] reads there that one of
//! the agent's was deleted, and [`super::host::HostNetwork::guard_firewall`] writes them again.

use std::io;

use netlink_sys::{Socket, protocols::NETLINK_NETFILTER};
use nix::errno::Errno;
use nix::sys::socket::MsgFlags;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::firewall::TABLE;
use super::nfnetlink::{find, messages};

const NFNLGRP_NFTABLES: u32 = 7;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NEW_TABLE: u16 = NFNL_SUBSYS_NFTABLES << 8;
const DELETED_TABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 2;
const NFTA_TABLE_NAME: u16 = 1;
/// The kernel puts at most 8 KiB of events into a datagram.
const DATAGRAM: usize = 32 * 1024;

/// A subscription to the kernel's changes of nftables.
pub struct TableWatch {
    socket: AsyncFd<Socket>,
}

impl TableWatch {
    /// Every change from here on is told. Needs `CAP_NET_ADMIN` and a Tokio runtime.
    pub fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_NETFILTER)?;
        socket.bind_auto()?;
        socket.add_membership(NFNLGRP_NFTABLES)?;
        socket.set_non_blocking(true)?;
        Ok(Self { socket: AsyncFd::with_interest(socket, Interest::READABLE)? })
    }

    /// Returns when one of the agent's tables may be gone: deleted and not made again in what the
    /// kernel has told so far, or something was told that did not fit. The caller looks.
    pub async fn deleted(&self) -> io::Result<()> {
        let mut gone = Gone::default();
        loop {
            let mut ready = self.socket.readable().await?;
            let mut buffer = Vec::with_capacity(DATAGRAM);
            loop {
                buffer.clear();
                match ready.try_io(|s| s.get_ref().recv(&mut buffer, MsgFlags::MSG_TRUNC.bits())) {
                    Ok(Ok(length)) if length > buffer.len() => return Ok(()),
                    Ok(Ok(_)) => gone.follow(&buffer)?,
                    Ok(Err(e)) if e.raw_os_error() == Some(Errno::ENOBUFS as i32) => return Ok(()),
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => break,
                }
            }
            if gone.any() {
                return Ok(());
            }
        }
    }
}

/// The families (a bit each) whose table of the agent was deleted and not made again since. The
/// agent's own changes delete and make it in one transaction, so they end with nothing gone.
#[derive(Default)]
struct Gone(u32);

impl Gone {
    fn follow(&mut self, datagram: &[u8]) -> io::Result<()> {
        for message in messages(datagram) {
            let (kind, payload) = message?;
            // nfgenmsg (family, version, resource id), then the attributes.
            let (Some(&family), Some(attributes)) = (payload.first(), payload.get(4..)) else { continue };
            let Some(bit) = 1u32.checked_shl(family.into()) else { continue };
            if !matches!(kind, NEW_TABLE | DELETED_TABLE) || !agents(attributes) {
                continue;
            }
            if kind == NEW_TABLE { self.0 &= !bit } else { self.0 |= bit }
        }
        Ok(())
    }

    fn any(&self) -> bool {
        self.0 != 0
    }
}

/// Whether a table's attributes name the agent's (a C string).
fn agents(attributes: &[u8]) -> bool {
    find(attributes, NFTA_TABLE_NAME).and_then(|name| name.strip_suffix(&[0])) == Some(TABLE.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::super::nfnetlink::write::{attr, message};
    use super::*;

    const INET: u8 = 1;
    const BRIDGE: u8 = 7;

    fn event(kind: u16, family: u8, table: &str) -> Vec<u8> {
        let mut payload = vec![family, 0, 0, 0];
        payload.extend(attr(NFTA_TABLE_NAME, format!("{table}\0").as_bytes()));
        payload.extend(attr(2, &0u32.to_be_bytes())); // flags
        message(kind, &payload)
    }

    fn after(events: &[Vec<u8>]) -> bool {
        let mut gone = Gone::default();
        // One datagram or several, the outcome is the same.
        gone.follow(&events.concat()).unwrap_or_else(|e| panic!("{e}"));
        let mut one_by_one = Gone::default();
        for e in events {
            one_by_one.follow(e).unwrap_or_else(|e| panic!("{e}"));
        }
        assert_eq!(gone.any(), one_by_one.any());
        gone.any()
    }

    #[test]
    fn a_deleted_table_of_the_agent_is_gone_until_it_is_made_again() {
        let (new, deleted) = (NEW_TABLE, DELETED_TABLE);
        assert!(after(&[event(deleted, INET, TABLE)]));
        assert!(after(&[event(deleted, INET, "filter"), event(deleted, BRIDGE, TABLE)]));
        // The agent's own change: both tables deleted and made in one transaction.
        assert!(!after(&[
            event(deleted, INET, TABLE),
            event(new, INET, TABLE),
            event(deleted, BRIDGE, TABLE),
            event(new, BRIDGE, TABLE),
        ]));
        // Only one of the two came back.
        assert!(after(&[event(deleted, INET, TABLE), event(deleted, BRIDGE, TABLE), event(new, INET, TABLE)]));
    }

    #[test]
    fn other_tables_and_other_events_say_nothing() {
        let rule = (NFNL_SUBSYS_NFTABLES << 8) | 8; // a deleted rule
        assert!(!after(&[
            event(DELETED_TABLE, INET, "filter"),
            event(DELETED_TABLE, INET, "oxarium_node2"),
            event(NEW_TABLE, INET, TABLE),
            event(rule, INET, TABLE),
            message(DELETED_TABLE, &[]),
        ]));
        assert!(Gone::default().follow(&[64, 0, 0, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }
}
