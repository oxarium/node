//! Readiness and health probes of app instances: an HTTP `GET` (healthy on
//! 2xx/3xx) or a TCP accept. Probes are sent from sockets carrying the
//! agent's probe mark ([`crate::network::probe_socket`]), so the idle rule
//! does not count them as clients.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::reconciler::support;
use crate::validate::{ContainerSpec, Protocol};

/// What "ready" means for an instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Http {
        port: u16,
        path: String,
    },
    Tcp {
        port: u16,
    },
    /// No health check and no TCP port (a worker): ready once it runs.
    None,
}

impl Target {
    /// The health check of the spec; without one, or with a command in its place, the first TCP
    /// port.
    pub fn of(spec: &ContainerSpec) -> Self {
        let first = spec.ports.iter().find(|p| p.protocol == Protocol::Tcp).map(|p| p.container_port);
        let health = spec.health.as_ref();
        match (health.and_then(|h| h.port).or(first), health.and_then(|h| h.http_path.clone())) {
            (Some(port), Some(path)) => Self::Http { port, path },
            (Some(port), None) => Self::Tcp { port },
            (None, _) => Self::None,
        }
    }

    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Http { port, .. } | Self::Tcp { port } => Some(*port),
            Self::None => None,
        }
    }
}

async fn connect(address: Ipv4Addr, port: u16, timeout: Duration) -> Result<tokio::net::TcpStream, String> {
    let socket = crate::network::probe_socket().map_err(|e| format!("socket: {e}"))?;
    match tokio::time::timeout(timeout, socket.connect(SocketAddr::from((address, port)))).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(format!("connect: {e}")),
        Err(_) => Err("connect: timed out".to_owned()),
    }
}

/// One probe. `connect_timeout` bounds the TCP handshake on its own: a SYN
/// sent before the instance's network stack is up is retransmitted only
/// after a second, so a starting instance is probed with short attempts.
pub async fn check(
    target: &Target,
    address: Ipv4Addr,
    connect_timeout: Duration,
    timeout: Duration,
) -> Result<(), String> {
    match target {
        Target::None => Ok(()),
        Target::Tcp { port } => connect(address, *port, connect_timeout.min(timeout)).await.map(drop),
        Target::Http { port, path } => {
            let stream = connect(address, *port, connect_timeout.min(timeout)).await?;
            match tokio::time::timeout(timeout, support::http_get(stream, address, *port, path)).await {
                Ok(result) => result,
                Err(_) => Err(format!("no response within {}s", timeout.as_secs().max(1))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::validate::parse_container_spec;

    fn spec(extra: serde_json::Value) -> ContainerSpec {
        let mut v = serde_json::json!({
            "image": "registry.example.com/app@sha256:0000000000000000000000000000000000000000000000000000000000000001",
            "resources": { "cpu_millis": 250, "memory_bytes": 268435456 },
            "restart": "always",
        });
        if let (Some(base), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
            base.extend(extra.clone());
        }
        parse_container_spec(&v).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn the_target_is_the_health_check_or_the_first_tcp_port() {
        let ports = serde_json::json!([
            { "name": "dns", "container_port": 53, "protocol": "udp" },
            { "name": "http", "container_port": 8080, "protocol": "tcp" },
        ]);
        let http = spec(serde_json::json!({ "ports": ports, "health": { "http_path": "/healthz", "port": 9000 } }));
        assert_eq!(Target::of(&http), Target::Http { port: 9000, path: "/healthz".to_owned() });
        let tcp = spec(serde_json::json!({ "ports": ports, "health": { "port": 9000 } }));
        assert_eq!(Target::of(&tcp), Target::Tcp { port: 9000 });
        let plain = spec(serde_json::json!({ "ports": ports }));
        assert_eq!(Target::of(&plain), Target::Tcp { port: 8080 });
        assert_eq!(Target::of(&plain).port(), Some(8080));
        // A command says whether it is well; a router still needs its port.
        let asked = spec(serde_json::json!({ "ports": ports, "health": { "command": ["true"] } }));
        assert_eq!(Target::of(&asked).port(), Some(8080));
        let worker = spec(serde_json::json!({}));
        assert_eq!(Target::of(&worker), Target::None);
        assert_eq!(Target::of(&worker).port(), None);
    }

    #[tokio::test]
    async fn http_tcp_and_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap_or_else(|e| panic!("{e}"));
        let port = listener.local_addr().map(|a| a.port()).unwrap_or_default();
        tokio::spawn(async move {
            for status in ["204 No Content", "500 Internal Server Error"] {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let _ =
                        socket.write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes()).await;
                }
            }
            // Then: accepts and never answers.
            let _held = listener.accept().await;
            std::future::pending::<()>().await;
        });
        let ip = Ipv4Addr::LOCALHOST;
        let (short, long) = (Duration::from_millis(200), Duration::from_secs(2));
        let http = Target::Http { port, path: "/healthz".to_owned() };
        assert_eq!(check(&http, ip, short, long).await, Ok(()));
        assert_eq!(check(&http, ip, short, long).await, Err("HTTP 500".to_owned()));
        let silent = check(&http, ip, short, Duration::from_millis(300)).await;
        assert!(silent.is_err_and(|e| e.starts_with("no response")));
        assert_eq!(check(&Target::Tcp { port }, ip, short, long).await, Ok(()));
        assert_eq!(check(&Target::None, ip, short, long).await, Ok(()));

        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap_or_else(|e| panic!("{e}"));
        let closed_port = closed.local_addr().map(|a| a.port()).unwrap_or_default();
        drop(closed);
        assert!(
            check(&Target::Tcp { port: closed_port }, ip, short, long).await.is_err_and(|e| e.starts_with("connect"))
        );
    }
}
