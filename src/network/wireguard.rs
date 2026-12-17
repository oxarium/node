//! WireGuard mesh over netlink: the `oxarium0` link (rtnetlink), its overlay
//! address and the route for the instance range, and the device
//! configuration (generic netlink `wireguard` family). Peers are converged
//! by diff, so unchanged peers keep their sessions.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::{StreamExt, TryStreamExt};
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::route::RouteScope;
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute, WireguardCmd,
    WireguardMessage, WireguardPeer, WireguardPeerAttribute, WireguardPeerFlags,
};
use rtnetlink::{LinkBridge, LinkUnspec, LinkWireguard, RouteMessageBuilder};

use super::NetError;
use crate::validate::{Ipv4Net, Peer};

const PEERS_PER_MESSAGE: usize = 32;
const KEEPALIVE_S: u16 = 25;
const HANDSHAKE_FRESH_S: i64 = 180;
const ENODEV: i32 = 19;

fn nl(context: &str, e: impl std::fmt::Display) -> NetError {
    NetError(format!("{context}: {e}"))
}

/// One rtnetlink socket and one generic netlink socket, opened at startup
/// (each served by a small task that sleeps until a request is made).
pub struct Netlink {
    route: rtnetlink::Handle,
    genl: genetlink::GenetlinkHandle,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CurrentPeer {
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: BTreeSet<Ipv4Net>,
    pub last_handshake_s: i64,
}

#[derive(Clone, Debug, Default)]
pub struct CurrentDevice {
    pub private_key: Option<[u8; 32]>,
    pub listen_port: u16,
    pub peers: HashMap<[u8; 32], CurrentPeer>,
}

impl Netlink {
    pub fn open() -> Result<Self, NetError> {
        let (conn, route, _) = rtnetlink::new_connection().map_err(|e| nl("rtnetlink socket", e))?;
        tokio::spawn(conn);
        let (gconn, genl, _) = genetlink::new_connection().map_err(|e| nl("genetlink socket", e))?;
        tokio::spawn(gconn);
        Ok(Self { route, genl })
    }

    pub async fn link_index(&self, name: &str) -> Result<Option<u32>, NetError> {
        let mut links = self.route.link().get().match_name(name.to_owned()).execute();
        match links.try_next().await {
            Ok(Some(link)) => Ok(Some(link.header.index)),
            Ok(None) => Ok(None),
            Err(rtnetlink::Error::NetlinkError(e)) if e.code.map(|c| c.get().abs()) == Some(ENODEV) => Ok(None),
            Err(e) => Err(nl("get link", e)),
        }
    }

    /// Creates the WireGuard link if missing and sets it up.
    pub async fn ensure_wireguard_link(&self, name: &str) -> Result<u32, NetError> {
        let index = match self.link_index(name).await? {
            Some(i) => i,
            None => {
                self.route
                    .link()
                    .add(LinkWireguard::new(name).build())
                    .execute()
                    .await
                    .map_err(|e| nl("create WireGuard link (is the wireguard module loaded?)", e))?;
                self.link_index(name).await?.ok_or_else(|| NetError(format!("{name} vanished after creation")))?
            }
        };
        self.route
            .link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
            .map_err(|e| nl("set link up", e))?;
        Ok(index)
    }

    /// Creates the bridge if missing and sets it up (the CNI bridge plugin uses an existing one).
    pub async fn ensure_bridge_link(&self, name: &str) -> Result<u32, NetError> {
        let index = match self.link_index(name).await? {
            Some(i) => i,
            None => {
                self.route
                    .link()
                    .add(LinkBridge::new(name).build())
                    .execute()
                    .await
                    .map_err(|e| nl("create bridge", e))?;
                self.link_index(name).await?.ok_or_else(|| NetError(format!("{name} vanished after creation")))?
            }
        };
        self.route
            .link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
            .map_err(|e| nl("set link up", e))?;
        Ok(index)
    }

    pub async fn delete_link(&self, name: &str) -> Result<(), NetError> {
        if let Some(index) = self.link_index(name).await? {
            self.route.link().del(index).execute().await.map_err(|e| nl("delete link", e))?;
        }
        Ok(())
    }

    /// Exactly one IPv4 address on the link.
    pub async fn ensure_address(&self, index: u32, address: Ipv4Addr, prefix: u8) -> Result<(), NetError> {
        let mut present = false;
        let mut stale = Vec::new();
        let mut addrs = self.route.address().get().set_link_index_filter(index).execute();
        while let Some(msg) = addrs.try_next().await.map_err(|e| nl("list addresses", e))? {
            if msg.header.index != index {
                continue;
            }
            let ip = msg.attributes.iter().find_map(|a| match a {
                AddressAttribute::Address(IpAddr::V4(ip)) | AddressAttribute::Local(IpAddr::V4(ip)) => Some(*ip),
                _ => None,
            });
            match ip {
                Some(ip) if ip == address && msg.header.prefix_len == prefix => present = true,
                Some(_) => stale.push(msg),
                None => {}
            }
        }
        for msg in stale {
            self.route.address().del(msg).execute().await.map_err(|e| nl("delete stale address", e))?;
        }
        if !present {
            self.route
                .address()
                .add(index, IpAddr::V4(address), prefix)
                .replace()
                .execute()
                .await
                .map_err(|e| nl("add address", e))?;
        }
        Ok(())
    }

    /// `net dev <index> scope link`, replacing any existing route.
    pub async fn ensure_route(&self, index: u32, net: &Ipv4Net) -> Result<(), NetError> {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(net.addr(), net.prefix())
            .output_interface(index)
            .scope(RouteScope::Link)
            .build();
        self.route.route().add(route).replace().execute().await.map_err(|e| nl("add route", e))
    }

    async fn wg_request(&self, msg: WireguardMessage, dump: bool) -> Result<Vec<WireguardMessage>, NetError> {
        let mut nlmsg = NetlinkMessage::from(GenlMessage::from_payload(msg));
        nlmsg.header.flags = if dump { NLM_F_REQUEST | NLM_F_DUMP } else { NLM_F_REQUEST | NLM_F_ACK };
        let mut genl = self.genl.clone();
        let mut responses = genl.request(nlmsg).await.map_err(|e| nl("wireguard netlink", e))?;
        let mut out = Vec::new();
        while let Some(item) = responses.next().await {
            let item = item.map_err(|e| nl("wireguard netlink decode", e))?;
            match item.payload {
                NetlinkPayload::InnerMessage(genl) => out.push(genl.payload),
                NetlinkPayload::Error(e) if e.code.is_some() => return Err(nl("wireguard netlink", e.to_io())),
                _ => {}
            }
        }
        Ok(out)
    }

    pub async fn get_device(&self, name: &str) -> Result<CurrentDevice, NetError> {
        let messages = self
            .wg_request(
                WireguardMessage {
                    cmd: WireguardCmd::GetDevice,
                    attributes: vec![WireguardAttribute::IfName(name.to_owned())],
                },
                true,
            )
            .await?;
        let mut device = CurrentDevice::default();
        for message in messages {
            for attr in message.attributes {
                match attr {
                    WireguardAttribute::PrivateKey(k) if k != [0u8; 32] => device.private_key = Some(k),
                    WireguardAttribute::ListenPort(p) => device.listen_port = p,
                    WireguardAttribute::Peers(peers) => {
                        for WireguardPeer(attrs) in peers {
                            let mut key = None;
                            let mut peer = CurrentPeer::default();
                            for a in attrs {
                                match a {
                                    WireguardPeerAttribute::PublicKey(k) => key = Some(k),
                                    WireguardPeerAttribute::Endpoint(e) => peer.endpoint = Some(e),
                                    WireguardPeerAttribute::LastHandshake(t) => peer.last_handshake_s = t.seconds,
                                    WireguardPeerAttribute::AllowedIps(ips) => {
                                        for WireguardAllowedIp(ip_attrs) in ips {
                                            let addr = ip_attrs.iter().find_map(|x| match x {
                                                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(v4)) => Some(*v4),
                                                _ => None,
                                            });
                                            let cidr = ip_attrs.iter().find_map(|x| match x {
                                                WireguardAllowedIpAttr::Cidr(c) => Some(*c),
                                                _ => None,
                                            });
                                            if let (Some(a), Some(c)) = (addr, cidr)
                                                && let Ok(net) = Ipv4Net::new(a, c)
                                            {
                                                peer.allowed_ips.insert(net);
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(k) = key {
                                // A dump may split one peer across messages.
                                let entry = device.peers.entry(k).or_default();
                                entry.allowed_ips.extend(peer.allowed_ips);
                                entry.endpoint = peer.endpoint.or(entry.endpoint);
                                entry.last_handshake_s = entry.last_handshake_s.max(peer.last_handshake_s);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(device)
    }

    /// Converges the device: key, port and exactly the listed peers.
    /// Returns whether anything was changed.
    pub async fn configure(
        &self,
        name: &str,
        private_key: &[u8; 32],
        listen_port: u16,
        peers: &[Peer],
    ) -> Result<bool, NetError> {
        let current = self.get_device(name).await?;
        let mut device_attrs = Vec::new();
        if current.private_key.as_ref() != Some(private_key) {
            device_attrs.push(WireguardAttribute::PrivateKey(*private_key));
        }
        if current.listen_port != listen_port {
            device_attrs.push(WireguardAttribute::ListenPort(listen_port));
        }

        let mut changes: Vec<WireguardPeer> = Vec::new();
        let wanted: HashMap<[u8; 32], &Peer> = peers.iter().map(|p| (p.public_key, p)).collect();
        for key in current.peers.keys() {
            if !wanted.contains_key(key) {
                changes.push(WireguardPeer(vec![
                    WireguardPeerAttribute::PublicKey(*key),
                    WireguardPeerAttribute::Flags(WireguardPeerFlags::RemoveMe),
                ]));
            }
        }
        for peer in peers {
            let wanted_ips: BTreeSet<Ipv4Net> = peer.allowed_ips.iter().copied().collect();
            let up_to_date = current.peers.get(&peer.public_key).is_some_and(|c| {
                c.allowed_ips == wanted_ips && (peer.endpoint.is_none() || c.endpoint == peer.endpoint)
            });
            if up_to_date {
                continue;
            }
            let mut attrs = vec![
                WireguardPeerAttribute::PublicKey(peer.public_key),
                WireguardPeerAttribute::Flags(WireguardPeerFlags::ReplaceAllowedIps),
                WireguardPeerAttribute::PersistentKeepalive(KEEPALIVE_S),
                WireguardPeerAttribute::AllowedIps(
                    wanted_ips
                        .iter()
                        .map(|net| {
                            WireguardAllowedIp(vec![
                                WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
                                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(net.addr())),
                                WireguardAllowedIpAttr::Cidr(net.prefix()),
                            ])
                        })
                        .collect(),
                ),
            ];
            if let Some(endpoint) = peer.endpoint {
                attrs.push(WireguardPeerAttribute::Endpoint(endpoint));
            }
            changes.push(WireguardPeer(attrs));
        }

        if device_attrs.is_empty() && changes.is_empty() {
            return Ok(false);
        }
        let mut chunks: Vec<Vec<WireguardPeer>> =
            changes.chunks(PEERS_PER_MESSAGE).map(<[WireguardPeer]>::to_vec).collect();
        if chunks.is_empty() {
            chunks.push(Vec::new());
        }
        for (i, chunk) in chunks.into_iter().enumerate() {
            let mut attributes = vec![WireguardAttribute::IfName(name.to_owned())];
            if i == 0 {
                attributes.extend(device_attrs.iter().cloned());
            }
            if !chunk.is_empty() {
                attributes.push(WireguardAttribute::Peers(chunk));
            }
            self.wg_request(WireguardMessage { cmd: WireguardCmd::SetDevice, attributes }, false).await?;
        }
        Ok(true)
    }

    /// Peers with a handshake in the last 3 minutes.
    pub async fn peers_up(&self, name: &str) -> u32 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        match self.get_device(name).await {
            Ok(device) => device
                .peers
                .values()
                .filter(|p| p.last_handshake_s > 0 && now - p.last_handshake_s <= HANDSHAKE_FRESH_S)
                .count() as u32,
            Err(_) => 0,
        }
    }
}
