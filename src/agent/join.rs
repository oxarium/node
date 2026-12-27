//! `oxarium-node join`: redeems a join token for a node certificate.
//!
//! The token is sent only to a server whose certificate chain leads to the
//! pinned fleet CA ([`crate::tls::join_config`]). The node key and the
//! WireGuard key are generated here and never leave the node; the response
//! is checked (certificate issued for our key and the returned node id,
//! CA matching the pin) before anything is written.

use std::net::{IpAddr, Ipv4Addr};

use time::OffsetDateTime;

use super::AgentError;
use crate::config::Config;
use crate::identity::{self, NodeKey, WireguardKey};
use crate::protocol::types::{JoinRequest, JoinResponse, WireguardJoin};
use crate::protocol::{ControlPlane, ServerUrl};
use crate::state::{NodeRecord, StateDir, write_atomic, write_atomic_mode};
use crate::validate::{self, Ipv4Net};

pub struct JoinArgs {
    pub server: String,
    pub token: String,
    pub ca_pin: String,
}

/// Join tokens: `oxj_<26 base32>_<43 base62>` (checked loosely; the
/// server is the authority).
fn plausible_token(token: &str) -> bool {
    token.len() <= 128 && token.starts_with("oxj_") && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn hostname() -> String {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host: String =
        raw.trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.').take(253).collect();
    if host.is_empty() { "oxarium-node".to_owned() } else { host }
}

/// The local address used to reach the control plane (no packet is sent).
async fn detect_advertise_address(server: &ServerUrl) -> Option<IpAddr> {
    let authority = server.authority();
    let target = if authority.contains(':') { authority.to_owned() } else { format!("{authority}:443") };
    let addr = tokio::net::lookup_host(target).await.ok()?.find(|a| a.is_ipv4())?;
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(addr).ok()?;
    let local = socket.local_addr().ok()?.ip();
    (!local.is_unspecified() && !local.is_loopback()).then_some(local)
}

fn check_response(response: &JoinResponse, key: &NodeKey, pin: &str) -> Result<(), AgentError> {
    let bad = |m: String| AgentError::Protocol(format!("invalid join response: {m}"));
    validate::parse_uuid(&response.node_id).map_err(|e| bad(e.to_string()))?;
    let (_, cert) = identity::parse_cert_pem(&response.certificate_pem).map_err(|e| bad(e.to_string()))?;
    if cert.common_name.as_deref() != Some(response.node_id.as_str()) {
        return Err(bad("certificate CN is not the node id".into()));
    }
    let uri = format!("urn:oxarium:node:{}", response.node_id);
    if !cert.san_uris.contains(&uri) {
        return Err(bad(format!("certificate lacks SAN {uri}")));
    }
    if cert.spki_pin != key.spki_pin().map_err(|e| bad(e.to_string()))? {
        return Err(bad("certificate was not issued for this node's key".into()));
    }
    let (_, ca) = identity::parse_cert_pem(&response.ca_pem).map_err(|e| bad(e.to_string()))?;
    if !ca.is_ca || ca.spki_pin != pin {
        return Err(bad("the returned CA does not match the pinned CA".into()));
    }
    response.overlay_address.parse::<Ipv4Addr>().map_err(|e| bad(format!("overlay_address: {e}")))?;
    response.instance_subnet.parse::<Ipv4Net>().map_err(|e| bad(format!("instance_subnet: {e}")))?;
    if response.pool.is_empty() || response.pool.len() > 64 {
        return Err(bad("pool".into()));
    }
    Ok(())
}

pub async fn join(config: &Config, args: JoinArgs) -> Result<NodeRecord, AgentError> {
    let server = ServerUrl::parse(&args.server).map_err(|e| AgentError::Usage(e.to_string()))?;
    let pin = identity::normalize_pin(&args.ca_pin).map_err(|e| AgentError::Usage(e.to_string()))?;
    let pin_bytes = identity::parse_pin(&pin).map_err(|e| AgentError::Usage(e.to_string()))?;
    if !plausible_token(&args.token) {
        return Err(AgentError::Usage("the join token must look like oxj_<id>_<secret>".into()));
    }
    validate::validate_labels(&config.labels).map_err(|e| AgentError::Usage(e.to_string()))?;

    let state = StateDir::open(&config.state_dir).map_err(|e| AgentError::State(format!("state dir: {e}")))?;
    if state.is_joined() {
        return Err(AgentError::Usage(format!(
            "this node already joined a fleet (state in {}); remove that directory to join again",
            config.state_dir.display()
        )));
    }

    let advertise = match config.advertise_address {
        Some(ip) => ip,
        None => detect_advertise_address(&server)
            .await
            .ok_or_else(|| AgentError::Usage("cannot detect the advertise address; pass --advertise-address".into()))?,
    };

    let key = NodeKey::generate().map_err(|e| AgentError::State(e.to_string()))?;
    let wg = WireguardKey::generate().map_err(|e| AgentError::State(e.to_string()))?;
    let host = hostname();
    let request = JoinRequest {
        token: args.token,
        csr_pem: key.csr_pem(&host).map_err(|e| AgentError::State(e.to_string()))?,
        hostname: host,
        agent_version: crate::AGENT_VERSION.to_owned(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        capacity: crate::metrics::capacity(&config.disk_path, config.server_reserve_bytes),
        labels: config.labels.clone(),
        advertise_address: advertise.to_string(),
        wireguard: WireguardJoin { public_key: wg.public_base64(), listen_port: config.wireguard_listen_port },
    };
    let tls = crate::tls::join_config(pin_bytes).map_err(|e| AgentError::State(e.to_string()))?;
    let client = ControlPlane::new(server.clone(), tls);
    let response = client.join(&request).await.map_err(|e| {
        if e.is_token_invalid() {
            AgentError::Rejected("the join token is invalid, expired or already used".into())
        } else {
            AgentError::from_api(&e)
        }
    })?;
    check_response(&response, &key, &pin)?;

    // Keys and certificates first; node.json last (it marks "joined").
    let io = |e: std::io::Error| AgentError::State(format!("cannot write the state dir: {e}"));
    write_atomic(&state.key_path(), key.pem().as_bytes()).map_err(io)?;
    write_atomic(&state.wireguard_key_path(), wg.private_base64().as_bytes()).map_err(io)?;
    write_atomic_mode(&state.cert_path(), response.certificate_pem.as_bytes(), 0o644).map_err(io)?;
    write_atomic_mode(&state.ca_path(), response.ca_pem.as_bytes(), 0o644).map_err(io)?;
    let record = NodeRecord {
        node_id: response.node_id,
        server_url: server.as_string(),
        ca_pin: pin,
        pool: response.pool,
        overlay_address: response.overlay_address,
        instance_subnet: response.instance_subnet,
        advertise_address: Some(advertise),
        joined_at: OffsetDateTime::now_utc(),
        renew_after: response.renew_after,
    };
    state.write_node(&record).map_err(io)?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_shape() {
        assert!(plausible_token("oxj_01jabcdefghjkmnpqrstvwxyz0_abcDEF123"));
        assert!(!plausible_token("oxj_with space"));
        assert!(!plausible_token("token"));
        assert!(!plausible_token(&format!("oxj_{}", "a".repeat(200))));
    }
}
