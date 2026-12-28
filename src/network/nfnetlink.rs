//! What the agent says to the kernel's netfilter over netlink (`NETLINK_NETFILTER`), and how it reads
//! the answers: the messages of a datagram, the attributes of a message.

use std::io;

pub(super) const NLMSG_ERROR: u16 = 2;
pub(super) const NLM_F_REQUEST: u16 = 0x1;
pub(super) const NLM_F_ACK: u16 = 0x4;
pub(super) const NLM_F_DUMP: u16 = 0x300;
/// Of an attribute that has others in it.
pub(super) const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

pub(super) fn bad(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// The error in the payload of an [`NLMSG_ERROR`].
pub(super) fn refusal(payload: &[u8]) -> io::Error {
    let code = payload.get(..4).map_or(0, |b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
    io::Error::from_raw_os_error(code.saturating_neg())
}

fn padded(mut out: Vec<u8>) -> Vec<u8> {
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// One attribute, padded.
pub(super) fn attribute(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.extend_from_slice(&((payload.len() + 4) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    padded(out)
}

/// One message, padded (sequence 1; the kernel fills in the port id).
pub(super) fn message(kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 20);
    out.extend_from_slice(&((payload.len() + 16) as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&1u32.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    padded(out)
}

/// The payload of a message about `family`: `nfgenmsg` (family, version, resource id), attributes.
pub(super) fn about(family: u8, attributes: &[u8]) -> Vec<u8> {
    [&[family, 0, 0, 0][..], attributes].concat()
}

/// Iterates the messages of a datagram: type and payload (after the 16 bytes of `nlmsghdr`).
pub(super) fn messages(mut data: &[u8]) -> impl Iterator<Item = io::Result<(u16, &[u8])>> {
    std::iter::from_fn(move || {
        if data.len() < 16 {
            return None;
        }
        let len = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let kind = u16::from_ne_bytes([data[4], data[5]]);
        if len < 16 || len > data.len() {
            data = &[];
            return Some(Err(bad("truncated netlink message")));
        }
        let payload = &data[16..len];
        data = &data[len.next_multiple_of(4).min(data.len())..];
        Some(Ok((kind, payload)))
    })
}

/// Iterates netlink attributes (`len`, `type`, payload padded to 4 bytes).
pub(super) fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([data[0], data[1]]));
        let kind = u16::from_ne_bytes([data[2], data[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > data.len() {
            return None;
        }
        let payload = &data[4..len];
        data = &data[len.next_multiple_of(4).min(data.len())..];
        Some((kind, payload))
    })
}

pub(super) fn find(data: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(data).find(|(k, _)| *k == kind).map(|(_, p)| p)
}
