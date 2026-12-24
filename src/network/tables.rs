//! The agent's nftables tables as the kernel has them: whether they are there, and when another
//! program deletes them.
//!
//! `nft flush ruleset` deletes everybody's, and Debian's `/etc/nftables.conf` begins with it: a
//! reload of the server's own firewall would leave the instances without theirs (who may reach
//! whom) and without a way out (masquerade), until some rule changes. The kernel tells every
//! change of its tables over netlink (`NFNLGRP_NFTABLES`); [`Deletions`] reads there that one of
//! the agent's was deleted, and [`super::host::HostNetwork::guard_firewall`] writes them again.

use std::future::poll_fn;
use std::io;
use std::task::Poll;

use netlink_sys::{AsyncSocket, Socket, SocketAddr, TokioSocket, protocols::NETLINK_NETFILTER};
use nix::errno::Errno;

use super::firewall::TABLE;
use super::nfnetlink::{NLM_F_REQUEST, NLMSG_ERROR, about, attribute, bad, find, message, messages, refusal};

const NFNLGRP_NFTABLES: u32 = 7;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NEW_TABLE: u16 = NFNL_SUBSYS_NFTABLES << 8;
const GET_TABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 1;
const DELETED_TABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 2;
const NFTA_TABLE_NAME: u16 = 1;
/// The families of the agent's two tables (`NFPROTO_*`).
const INET: u8 = 1;
const BRIDGE: u8 = 7;

/// The table's name as netlink carries it, a C string.
fn name() -> Vec<u8> {
    [TABLE.as_bytes(), &[0]].concat()
}

/// Whether the kernel has both tables of the agent.
pub fn both_exist() -> io::Result<bool> {
    let mut socket = Socket::new(NETLINK_NETFILTER)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    // The kernel answers inside the call that asks, so there is nothing to wait for.
    socket.set_non_blocking(true)?;
    for family in [INET, BRIDGE] {
        let table = about(family, &attribute(NFTA_TABLE_NAME, &name()));
        socket.send(&message(GET_TABLE, NLM_F_REQUEST, &table), 0)?;
        let (datagram, _) = socket.recv_from_full()?;
        match messages(&datagram).next().transpose()? {
            Some((NEW_TABLE, _)) => {}
            Some((NLMSG_ERROR, payload)) => {
                let error = refusal(payload);
                return if error.raw_os_error() == Some(Errno::ENOENT as i32) { Ok(false) } else { Err(error) };
            }
            _ => return Err(bad("an answer that is no table")),
        }
    }
    Ok(true)
}

/// A subscription to the kernel's changes of nftables.
pub struct Deletions {
    socket: TokioSocket,
}

impl Deletions {
    /// Every change from here on is told. Needs `CAP_NET_ADMIN` and a Tokio runtime.
    pub fn subscribe() -> io::Result<Self> {
        let mut socket = TokioSocket::new(NETLINK_NETFILTER)?;
        socket.socket_mut().bind_auto()?;
        socket.socket_ref().add_membership(NFNLGRP_NFTABLES)?;
        Ok(Self { socket })
    }

    /// Returns when one of the agent's tables may be gone: deleted and not made again in what the
    /// kernel has told so far, or it told more than the socket holds. The caller looks.
    pub async fn next(&self) -> io::Result<()> {
        let mut gone = Gone::default();
        poll_fn(|cx| {
            loop {
                match self.socket.poll_recv_from_full(cx) {
                    Poll::Ready(Ok((datagram, _))) => gone.follow(&datagram)?,
                    Poll::Ready(Err(e)) if e.raw_os_error() == Some(Errno::ENOBUFS as i32) => {
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending if gone.any() => return Poll::Ready(Ok(())),
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await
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
            let (Some(&family), Some(attributes)) = (payload.first(), payload.get(4..)) else { continue };
            let Some(bit) = 1u32.checked_shl(family.into()) else { continue };
            if !matches!(kind, NEW_TABLE | DELETED_TABLE) || find(attributes, NFTA_TABLE_NAME) != Some(&name()[..]) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: u16, family: u8, table: &str) -> Vec<u8> {
        let flags = attribute(2, &0u32.to_be_bytes());
        let named = attribute(NFTA_TABLE_NAME, format!("{table}\0").as_bytes());
        message(kind, 0, &about(family, &[named, flags].concat()))
    }

    fn after(events: &[Vec<u8>]) -> bool {
        // One datagram or several, the outcome is the same.
        let mut gone = Gone::default();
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
        let deleted_rule = (NFNL_SUBSYS_NFTABLES << 8) | 8;
        assert!(!after(&[
            event(DELETED_TABLE, INET, "filter"),
            event(DELETED_TABLE, INET, "oxarium_node2"),
            event(NEW_TABLE, INET, TABLE),
            event(deleted_rule, INET, TABLE),
            message(DELETED_TABLE, 0, &[]),
        ]));
        let cut_short = [64, 0, 0, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(Gone::default().follow(&cut_short).is_err());
    }
}
