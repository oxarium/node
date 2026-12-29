//! Readiness and health probes of app instances: an HTTP `GET` (healthy on
//! 2xx/3xx) or a TCP accept. Probes are sent from sockets carrying the
//! agent's probe mark ([`crate::network::probe_socket`]), so the idle rule
//! does not count them as clients.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::reconciler::support;
use crate::validate::{ContainerSpec, Protocol};

/// Where apps listen when nobody tells them where.
const USUAL: [u16; 17] =
    [80, 1337, 3000, 3001, 3333, 4000, 4173, 4321, 5000, 5173, 7860, 8000, 8080, 8081, 8501, 8888, 9000];

/// Where a container says which ports are open in it.
pub const TABLES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];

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
    /// A web server stands in front of the app in its own container, and is there before it: until the app is, it
    /// answers 502 or 504 to whoever comes. Every other answer is the app's. Once ready, the port is enough.
    Behind {
        port: u16,
        path: String,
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
            (Some(port), Some(path)) if health.is_some_and(|h| h.until_ready) => Self::Behind { port, path },
            (Some(port), Some(path)) => Self::Http { port, path },
            (Some(port), None) => Self::Tcp { port },
            (None, _) => Self::None,
        }
    }

    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Http { port, .. } | Self::Tcp { port } | Self::Behind { port, .. } => Some(*port),
            Self::None => None,
        }
    }

    /// What it is asked for once it is ready.
    pub fn while_it_runs(self) -> Self {
        if let Self::Behind { port, .. } = self { Self::Tcp { port } } else { self }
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
        Target::Behind { port, path } => {
            let stream = connect(address, *port, connect_timeout.min(timeout)).await?;
            match tokio::time::timeout(timeout, support::http_get(stream, address, *port, path)).await {
                Ok(Err(e)) if e == "HTTP 502" || e == "HTTP 504" => Err(e),
                _ => Ok(()),
            }
        }
        Target::Http { port, path } => {
            let stream = connect(address, *port, connect_timeout.min(timeout)).await?;
            match tokio::time::timeout(timeout, support::http_get(stream, address, *port, path)).await {
                Ok(result) => result,
                Err(_) => Err(format!("no response within {}s", timeout.as_secs().max(1))),
            }
        }
    }
}

/// Where something listens, as the [`TABLES`] of its container say.
fn listeners(tables: &str) -> Vec<SocketAddr> {
    let listener = |line: &str| {
        let mut fields = line.split_whitespace().skip(1);
        let (address, port) = fields.next()?.split_once(':')?;
        // Behind the other end of the connection stands its state.
        if fields.nth(1)? != "0A" {
            return None;
        }
        // The address stands there as one number of 32 bits or as four of them.
        let numbers = (0..address.len()).step_by(8).map(|at| u32::from_str_radix(address.get(at..at + 8)?, 16).ok());
        let numbers: Vec<[u8; 4]> = numbers.map(|number| number.map(u32::to_ne_bytes)).collect::<Option<_>>()?;
        let ip = match numbers[..] {
            [v4] => IpAddr::from(v4),
            _ => IpAddr::from(<[u8; 16]>::try_from(numbers.concat()).ok()?),
        };
        Some(SocketAddr::new(ip.to_canonical(), u16::from_str_radix(port, 16).ok()?))
    };
    tables.lines().filter_map(listener).collect()
}

/// What the last [`check`] of an instance that never got ready has met, for whoever has deployed it. Where its port is
/// closed, the instance is asked whether it is open `inside`, where only the app itself gets to it: what its [`TABLES`]
/// say, if it can be asked. And it is looked for on the ports that apps take by themselves.
pub async fn met(
    target: &Target,
    address: Ipv4Addr,
    error: &str,
    inside: impl Future<Output = Option<String>>,
) -> String {
    let Some(port) = target.port() else { return error.to_owned() };
    if let Target::Http { path, .. } | Target::Behind { path, .. } = target
        && !error.starts_with("connect: ")
    {
        return format!("GET {path} on port {port}: {error}");
    }
    if !error.contains("refused") {
        return format!("port {port}: {error}");
    }
    let mut inside = listeners(&inside.await.unwrap_or_default());
    inside.retain(|at| at.ip().is_loopback());
    if let Some(at) = inside.iter().find(|at| at.port() == port) {
        return format!("port {port} is open only inside the app ({}): it has to listen on 0.0.0.0", at.ip());
    }
    let mut open = Vec::new();
    for other in USUAL.into_iter().filter(|other| *other != port) {
        if connect(address, other, Duration::from_millis(200)).await.is_ok() {
            open.push(other.to_string());
        }
    }
    let nothing = format!("nothing listens on port {port}");
    if !open.is_empty() {
        return format!("{nothing}, but on {}", open.join(" and "));
    }
    match inside.iter().find(|at| USUAL.contains(&at.port())) {
        Some(at) => format!("{nothing}, only on {at} inside the app: it has to listen on 0.0.0.0:{port}"),
        None => nothing,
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
        let behind = serde_json::json!({ "http_path": "/", "until_ready": true, "port": 9000 });
        let behind = spec(serde_json::json!({ "ports": ports, "health": behind }));
        assert_eq!(Target::of(&behind), Target::Behind { port: 9000, path: "/".to_owned() });
        assert_eq!(Target::of(&behind).while_it_runs(), Target::Tcp { port: 9000 });
        assert_eq!(Target::of(&http).while_it_runs(), Target::of(&http));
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
        let target = Target::Tcp { port: closed_port };
        let Err(refused) = check(&target, ip, short, long).await else { panic!("something listens there") };
        assert!(refused.starts_with("connect"), "{refused}");
        let said = met(&target, ip, &refused, async { None }).await;
        assert!(said.starts_with(&format!("nothing listens on port {closed_port}")), "{said}");
        async fn nobody() -> Option<String> {
            panic!("the app is not asked")
        }
        assert_eq!(met(&http, ip, "HTTP 500", nobody()).await, format!("GET /healthz on port {port}: HTTP 500"));
        let late = met(&target, ip, "connect: timed out", nobody()).await;
        assert_eq!(late, format!("port {closed_port}: connect: timed out"));
    }

    #[tokio::test]
    async fn a_web_server_in_front_is_there_before_the_app() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap_or_else(|e| panic!("{e}"));
        let port = listener.local_addr().map(|a| a.port()).unwrap_or_default();
        tokio::spawn(async move {
            let said = ["502 Bad Gateway", "504 Gateway Timeout", "200 OK", "404 Not Found", "503 Service Unavailable"];
            for status in said {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let _ = socket.read(&mut [0u8; 1024]).await;
                    let _ =
                        socket.write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes()).await;
                }
            }
            // One that takes its time, and one that speaks something else.
            let _held = listener.accept().await;
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.write_all(b"220 ready\r\n").await;
            }
        });
        let target = Target::Behind { port, path: "/".to_owned() };
        let ask = || check(&target, Ipv4Addr::LOCALHOST, Duration::from_millis(200), Duration::from_millis(500));
        for not_yet in ["HTTP 502", "HTTP 504"] {
            let Err(e) = ask().await else { panic!("the app is not there yet") };
            assert_eq!(e, not_yet);
            let said = met(&target, Ipv4Addr::LOCALHOST, &e, async { None }).await;
            assert_eq!(said, format!("GET / on port {port}: {not_yet}"));
        }
        for _ in 0..5 {
            assert_eq!(ask().await, Ok(()));
        }
    }

    #[tokio::test]
    async fn an_app_that_listens_elsewhere_is_found() {
        // An address of its own: another test, or the computer itself, may have one of these on 127.0.0.1.
        let ip = Ipv4Addr::new(127, 77, 3, 9);
        let mut elsewhere = Vec::new();
        for port in [8000, 3000] {
            elsewhere.push(tokio::net::TcpListener::bind((ip, port)).await.unwrap_or_else(|e| panic!("{e}")));
        }
        let target = Target::Http { port: 8080, path: "/".to_owned() };
        let said = met(&target, ip, "connect: Connection refused (os error 111)", async { None }).await;
        assert_eq!(said, "nothing listens on port 8080, but on 3000 and 8000");
    }

    #[tokio::test]
    async fn an_app_that_listens_only_inside_itself_is_told_so() {
        // 127.0.0.1:8080, a connection to it, one of its own to elsewhere, and then [::1]:4173 and [::]:9229.
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 20418 1 0000000000000000
   1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 20421 1 0000000000000000
   2: 0900600A:0BB8 0100600A:1538 01 00000000:00000000 00:00000000 00000000  1000        0 20424 1 0000000000000000
";
        let v6 =
            "  sl  local_address                         remote_address                        st tx_queue rx_queue
   0: 00000000000000000000000001000000:104D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000
   1: 00000000000000000000000000000000:240D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000
";
        let at = |at: &str| at.parse::<SocketAddr>().unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(listeners(v4), [at("127.0.0.1:8080")]);
        assert_eq!(listeners(v6), [at("[::1]:4173"), at("[::]:9229")]);
        let mapped = "3: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A";
        assert_eq!(listeners(mapped), [at("127.0.0.1:8080")]);
        for other in [
            "",
            "3:",
            "3: 1F90 0 0A",
            "3: 0100007F:1F90",
            "3: 01007F:1F90 0 0A",
            "3: :1F90 0 0A",
            "3: é100007F:1F90 0 0A",
        ] {
            assert!(listeners(other).is_empty(), "{other:?}");
        }

        let ip = Ipv4Addr::new(127, 77, 3, 10);
        let both = format!("{v4}{v6}");
        let said = async |port: u16| {
            let refused = "connect: Connection refused (os error 111)";
            met(&Target::Tcp { port }, ip, refused, async { Some(both.clone()) }).await
        };
        assert_eq!(said(8080).await, "port 8080 is open only inside the app (127.0.0.1): it has to listen on 0.0.0.0");
        assert_eq!(said(4173).await, "port 4173 is open only inside the app (::1): it has to listen on 0.0.0.0");
        let elsewhere =
            "nothing listens on port 81, only on 127.0.0.1:8080 inside the app: it has to listen on 0.0.0.0:81";
        assert_eq!(said(81).await, elsewhere);
    }
}
