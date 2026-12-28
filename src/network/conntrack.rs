//! The kernel's connection tracking table over ctnetlink (`NETLINK_NETFILTER`): the
//! inbound TCP connections per instance, the open ones and those that have just ended
//! ([`connections`]), and the end of all that an address has in it ([`forget`]).
//!
//! The connections are what the idle rule counts (`compute.md` "Sleep and wake"). The
//! table is the one place that sees every connection to an instance
//! whatever its sandbox (gVisor has its own network stack) without entering
//! its namespace. An entry counts when it is TCP, its original destination
//! is an instance address and it does not carry [`PROBE_MARK`]: the agent's own
//! health probes are sent from sockets with that mark, which a rule in the
//! agent's nftables table copies to the connection.
//!
//! Who has just gone was here. An app that closes after each answer has a
//! connection open for milliseconds, and a look every 15 s meets hardly any of
//! them, however many visitors there are. The entry stays for 10 s after the
//! end (`nf_conntrack_tcp_timeout_time_wait`, as `super::host` sets it): a look
//! sees two visits of three, and visits every ten seconds are never missed.
//!
//! Limits: a connection whose peer vanished without closing stays
//! `ESTABLISHED` until the kernel's timeout or the instance's keep-alive
//! ends it; frames switched on the bridge between two instances of one
//! node are tracked only when `br_netfilter` is loaded (app instances reach
//! each other through a router, never directly).
//!
//! Nobody tells the kernel that an instance is gone. An open connection of one stays
//! for five days: it takes a place in a table that the whole server shares, its
//! packets pass the firewall as part of something allowed, and it counts among those
//! of whoever has the address next.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};

use super::nfnetlink::{
    NLA_F_NESTED, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NLMSG_ERROR, about, attribute, bad, find, message, messages,
    refusal,
};
use crate::validate::Ipv4Net;

/// Socket mark of the agent's own probes ("oxpr").
pub const PROBE_MARK: u32 = 0x6f78_7072;

/// The connections to a port of an instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flows {
    /// In the handshake or established.
    pub open: u32,
    /// Ended a moment ago.
    pub ended: u32,
}

impl Flows {
    fn and(self, other: Self) -> Self {
        Self { open: self.open + other.open, ended: self.ended + other.ended }
    }
}

/// By (instance address, destination port).
pub type Connections = HashMap<(Ipv4Addr, u16), Flows>;

const NLMSG_DONE: u16 = 3;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const AF_INET: u8 = 2;
const IPPROTO_TCP: u8 = 6;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_PROTOINFO: u16 = 4;
const CTA_MARK: u16 = 8;
const CTA_ID: u16 = 12;
const CTA_ZONE: u16 = 18;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;

/// `SYN_SENT`, `SYN_RECV`, `ESTABLISHED` (of `enum tcp_conntrack`).
const OPEN_STATES: [u8; 3] = [1, 2, 3];
/// `FIN_WAIT`, `CLOSE_WAIT`, `LAST_ACK`, `TIME_WAIT`, `CLOSE`.
const ENDED_STATES: [u8; 5] = [4, 5, 6, 7, 8];

/// Where one conntrack entry leads and what it counts as, if it is an
/// unmarked TCP connection.
fn tcp_flow(attrs: &[u8]) -> Option<((Ipv4Addr, u16), Flows)> {
    let orig = find(attrs, CTA_TUPLE_ORIG)?;
    let proto = find(orig, CTA_TUPLE_PROTO)?;
    if find(proto, CTA_PROTO_NUM)? != [IPPROTO_TCP] {
        return None;
    }
    let flow = match find(find(find(attrs, CTA_PROTOINFO)?, CTA_PROTOINFO_TCP)?, CTA_PROTOINFO_TCP_STATE)? {
        [state] if OPEN_STATES.contains(state) => Flows { open: 1, ended: 0 },
        [state] if ENDED_STATES.contains(state) => Flows { open: 0, ended: 1 },
        _ => return None,
    };
    if let Some(mark) = find(attrs, CTA_MARK)
        && mark == PROBE_MARK.to_be_bytes()
    {
        return None;
    }
    let dst: [u8; 4] = find(find(orig, CTA_TUPLE_IP)?, CTA_IP_V4_DST)?.try_into().ok()?;
    let port: [u8; 2] = find(proto, CTA_PROTO_DST_PORT)?.try_into().ok()?;
    Some(((Ipv4Addr::from(dst), u16::from_be_bytes(port)), flow))
}

/// Hands the attributes of each entry in one datagram of a dump to `take`; `true` when the
/// dump is complete.
fn entries(data: &[u8], mut take: impl FnMut(&[u8])) -> io::Result<bool> {
    for message in messages(data) {
        let (kind, payload) = message?;
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => return Err(refusal(payload)),
            k if k == (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW => {
                // nfgenmsg (4 bytes), then the attributes.
                if let Some(attrs) = payload.get(4..) {
                    take(attrs);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// Adds the entries of one datagram of a dump to `out`; `true` when the
/// dump is complete.
fn count_datagram(data: &[u8], within: &Ipv4Net, out: &mut Connections) -> io::Result<bool> {
    entries(data, |attrs| {
        if let Some((key, flow)) = tcp_flow(attrs)
            && within.contains(key.0)
        {
            let known = out.entry(key).or_default();
            *known = known.and(flow);
        }
    })
}

/// A connection to the kernel, and what it has said last.
struct Table {
    socket: Socket,
    buffer: Vec<u8>,
}

impl Table {
    fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_NETFILTER)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self { socket, buffer: Vec::with_capacity(64 * 1024) })
    }

    fn said(&mut self) -> io::Result<&[u8]> {
        self.buffer.clear();
        let n = self.socket.recv(&mut self.buffer, 0)?;
        if n == 0 {
            return Err(bad("netlink socket closed before the answer was whole"));
        }
        Ok(&self.buffer[..n.min(self.buffer.len())])
    }

    /// The whole IPv4 table. `read` gets each datagram and says when the last has come.
    fn dump(&mut self, mut read: impl FnMut(&[u8]) -> io::Result<bool>) -> io::Result<()> {
        let get = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
        self.socket.send(&message(get, NLM_F_REQUEST | NLM_F_DUMP, &about(AF_INET, &[])), 0)?;
        while !read(self.said()?)? {}
        Ok(())
    }

    /// One message that the kernel answers with a yes or a no.
    fn ask(&mut self, wanted: &[u8]) -> io::Result<()> {
        self.socket.send(wanted, 0)?;
        match messages(self.said()?).next().transpose()? {
            Some((NLMSG_ERROR, payload)) => match refusal(payload) {
                // An error of the number 0 is its yes.
                e if e.raw_os_error() == Some(0) => Ok(()),
                e => Err(e),
            },
            _ => Err(bad("netlink: neither yes nor no")),
        }
    }
}

/// Dumps the IPv4 conntrack table and counts the TCP connections to
/// addresses in `within`. Blocking: call it on the blocking pool.
pub fn connections(within: &Ipv4Net) -> io::Result<Connections> {
    let mut out = Connections::new();
    Table::open()?.dump(|data| count_datagram(data, within, &mut out))?;
    Ok(out)
}

/// The message that takes this entry out of the table, if it is of a connection from or to one of
/// `addresses`. It says which one by its first packet, as the kernel has told it. Never leave that
/// out: a message without it empties the whole table.
fn deletion(attrs: &[u8], addresses: &HashSet<Ipv4Addr>) -> Option<Vec<u8>> {
    let orig = find(attrs, CTA_TUPLE_ORIG)?;
    let ip = find(orig, CTA_TUPLE_IP)?;
    let is_one = |side: u16| {
        let address = find(ip, side).and_then(|bytes| <[u8; 4]>::try_from(bytes).ok());
        address.is_some_and(|address| addresses.contains(&Ipv4Addr::from(address)))
    };
    if !is_one(CTA_IP_V4_SRC) && !is_one(CTA_IP_V4_DST) {
        return None;
    }
    let mut which = attribute(CTA_TUPLE_ORIG | NLA_F_NESTED, orig);
    for kind in [CTA_ZONE, CTA_ID] {
        which.extend(find(attrs, kind).map(|value| attribute(kind, value)).unwrap_or_default());
    }
    let delete = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;
    Some(message(delete, NLM_F_REQUEST | NLM_F_ACK, &about(AF_INET, &which)))
}

/// Takes every connection from or to these addresses out of the table, of whatever protocol, and
/// says how many there were. What still comes of one of them is something new to the firewall.
/// Blocking: call it on the blocking pool.
pub fn forget(addresses: &HashSet<Ipv4Addr>) -> io::Result<usize> {
    if addresses.is_empty() {
        return Ok(0);
    }
    let (mut table, mut theirs) = (Table::open()?, Vec::new());
    table.dump(|data| entries(data, |attrs| theirs.extend(deletion(attrs, addresses))))?;
    let mut forgotten = 0;
    for one in &theirs {
        match table.ask(one) {
            Ok(()) => forgotten += 1,
            // It has ended by itself meanwhile.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(forgotten)
}

/// Connections to `address` on any of `ports`.
pub fn count_for(connections: &Connections, address: Ipv4Addr, ports: &[u16]) -> Flows {
    ports.iter().filter_map(|p| connections.get(&(address, *p))).fold(Flows::default(), |sum, one| sum.and(*one))
}

#[cfg(test)]
mod tests {
    use super::super::nfnetlink::attribute as attr;
    use super::*;

    fn nested(kind: u16, children: &[Vec<u8>]) -> Vec<u8> {
        // The kernel sets NLA_F_NESTED on nested attributes.
        attr(kind | NLA_F_NESTED, &children.concat())
    }

    /// The first packet of a connection.
    fn began(src: [u8; 4], dst: [u8; 4], port: u16, proto: u8) -> Vec<u8> {
        nested(
            CTA_TUPLE_ORIG,
            &[
                nested(CTA_TUPLE_IP, &[attr(CTA_IP_V4_SRC, &src), attr(CTA_IP_V4_DST, &dst)]),
                nested(
                    CTA_TUPLE_PROTO,
                    &[
                        attr(CTA_PROTO_NUM, &[proto]),
                        attr(2, &40000u16.to_be_bytes()),
                        attr(CTA_PROTO_DST_PORT, &port.to_be_bytes()),
                    ],
                ),
            ],
        )
    }

    fn entry(dst: [u8; 4], port: u16, proto: u8, state: Option<u8>, mark: Option<u32>) -> Vec<u8> {
        let mut payload = vec![AF_INET, 0, 0, 0];
        payload.extend(began([10, 90, 0, 3], dst, port, proto));
        if let Some(state) = state {
            payload.extend(nested(
                CTA_PROTOINFO,
                &[nested(CTA_PROTOINFO_TCP, &[attr(CTA_PROTOINFO_TCP_STATE, &[state])])],
            ));
        }
        if let Some(mark) = mark {
            payload.extend(attr(CTA_MARK, &mark.to_be_bytes()));
        }
        message((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW, 0, &payload)
    }

    #[test]
    fn counts_unmarked_tcp_connections_to_instances_open_and_ended() {
        let within: Ipv4Net = "10.96.7.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        let app = [10, 96, 7, 5];
        let mut dump = Vec::new();
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(3), Some(0))); // established
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(1), None)); // SYN sent
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(4), Some(0))); // FIN_WAIT
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(7), Some(0))); // TIME_WAIT
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(8), Some(0))); // CLOSE
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(3), Some(PROBE_MARK))); // the agent's probe
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(7), Some(PROBE_MARK))); // and one that has ended
        dump.extend(entry(app, 8080, IPPROTO_TCP, Some(0), Some(0))); // no state yet
        dump.extend(entry(app, 9090, IPPROTO_TCP, Some(3), Some(0)));
        dump.extend(entry(app, 8080, 17, None, Some(0))); // UDP
        dump.extend(entry([10, 96, 8, 5], 8080, IPPROTO_TCP, Some(3), Some(0))); // another node's instance
        dump.extend(entry([1, 1, 1, 1], 443, IPPROTO_TCP, Some(3), Some(0))); // outbound
        let mut out = Connections::new();
        assert!(!count_datagram(&dump, &within, &mut out).unwrap_or_else(|e| panic!("{e}")));
        let address = Ipv4Addr::from(app);
        assert_eq!(out.get(&(address, 8080)), Some(&Flows { open: 2, ended: 3 }));
        assert_eq!(out.get(&(address, 9090)), Some(&Flows { open: 1, ended: 0 }));
        assert_eq!(out.len(), 2);
        assert_eq!(count_for(&out, address, &[8080, 9090, 7]), Flows { open: 3, ended: 3 });
        assert_eq!(count_for(&out, Ipv4Addr::new(10, 96, 7, 6), &[8080]), Flows::default());

        let done = message(NLMSG_DONE, 0, &0i32.to_ne_bytes());
        assert!(count_datagram(&done, &within, &mut out).unwrap_or_else(|e| panic!("{e}")));
    }

    #[test]
    fn errors_and_garbage_are_reported_not_counted() {
        let within: Ipv4Net = "10.96.7.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        let mut out = Connections::new();
        let denied = message(NLMSG_ERROR, 0, &(-1i32).to_ne_bytes());
        let error = count_datagram(&denied, &within, &mut out).err();
        assert_eq!(error.and_then(|e| e.raw_os_error()), Some(1));
        let mut truncated = entry([10, 96, 7, 5], 80, IPPROTO_TCP, Some(3), None);
        truncated.truncate(truncated.len() - 6);
        assert!(count_datagram(&truncated, &within, &mut out).is_err());
        // Attributes that lie about their length end the walk, they do not panic.
        let mut payload = vec![AF_INET, 0, 0, 0];
        payload.extend_from_slice(&[0xff, 0xff, 1, 0, 1, 2]);
        let odd = message((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW, 0, &payload);
        assert!(!count_datagram(&odd, &within, &mut out).unwrap_or(true));
        assert!(out.is_empty());
    }

    #[test]
    fn every_deletion_says_which_connection_and_only_those_of_the_addresses_go() {
        let (gone, web) = ([10, 96, 7, 5], [203, 0, 113, 2]);
        let addresses = HashSet::from([Ipv4Addr::from(gone), Ipv4Addr::new(10, 96, 7, 6)]);
        let (udp, id, zone) = (17, attr(CTA_ID, &[1, 2, 3, 4]), attr(CTA_ZONE, &[0, 7]));
        let from_it = began(gone, web, 443, IPPROTO_TCP);
        let to_it = began([10, 90, 0, 3], gone, 8080, IPPROTO_TCP);
        let its_question = began(gone, [10, 96, 7, 1], 53, udp);
        let mark = attr(CTA_MARK, &PROBE_MARK.to_be_bytes());
        let delete = |which: &[&[u8]]| {
            let kind = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;
            Some(message(kind, NLM_F_REQUEST | NLM_F_ACK, &about(AF_INET, &which.concat())))
        };
        let wanted = |attrs: &[&[u8]]| deletion(&attrs.concat(), &addresses);
        assert_eq!(wanted(&[&from_it, &mark, &id]), delete(&[&from_it, &id]));
        assert_eq!(wanted(&[&to_it, &id, &zone]), delete(&[&to_it, &zone, &id]));
        assert_eq!(wanted(&[&its_question]), delete(&[&its_question]));

        // Somebody else's, and one that a node has masqueraded: its answers go to the node, but it began at the instance.
        let others = began([10, 96, 7, 7], web, 443, IPPROTO_TCP);
        let answers = nested(2, &[nested(CTA_TUPLE_IP, &[attr(CTA_IP_V4_SRC, &web), attr(CTA_IP_V4_DST, &gone)])]);
        assert_eq!(wanted(&[&others, &id]), None);
        assert_eq!(wanted(&[&others, &answers, &id]), None);
        // Without its first packet there is no message at all, whatever else is known of it.
        assert_eq!(wanted(&[&answers, &id, &zone]), None);
        assert_eq!(wanted(&[&nested(CTA_TUPLE_ORIG, &[]), &id]), None);
        assert_eq!(wanted(&[]), None);
        assert_eq!(deletion(&from_it, &HashSet::new()), None);
    }
}
