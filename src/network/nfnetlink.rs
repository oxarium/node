//! Reading what the kernel's netfilter says over netlink (`NETLINK_NETFILTER`): the messages of a
//! datagram and the attributes of a message.

use std::io;

const NLA_TYPE_MASK: u16 = 0x3fff;

pub(super) fn bad(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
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
        data = &data[((len + 3) & !3).min(data.len())..];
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
        data = &data[((len + 3) & !3).min(data.len())..];
        Some((kind, payload))
    })
}

pub(super) fn find(data: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(data).find(|(k, _)| *k == kind).map(|(_, p)| p)
}

/// Messages as the kernel writes them, for the tests of the readers.
#[cfg(test)]
pub(super) mod write {
    fn padded(mut out: Vec<u8>) -> Vec<u8> {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    pub fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((payload.len() + 4) as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        padded(out)
    }

    pub fn nested(kind: u16, children: &[Vec<u8>]) -> Vec<u8> {
        // The kernel sets NLA_F_NESTED on nested attributes.
        attr(kind | 0x8000, &children.concat())
    }

    pub fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((payload.len() + 16) as u32).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0u8; 10]);
        out.extend_from_slice(payload);
        padded(out)
    }
}
