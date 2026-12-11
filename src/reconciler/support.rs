//! Small helpers of the reconciler: address allocation, the per-container
//! `/etc` files, HTTP health checks and log capping.

use std::collections::HashSet;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use http::header::{HOST, USER_AGENT};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;

use crate::state::write_atomic_mode;
use crate::validate::Ipv4Net;

/// Lowest free host address of `subnet`, skipping the network address,
/// the gateway (first host) and the broadcast address.
pub fn allocate_address(subnet: &Ipv4Net, used: &HashSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    let size = subnet.size();
    if size < 4 {
        return None;
    }
    let last = u32::try_from(size - 2).ok()?;
    (2..=last).filter_map(|n| subnet.nth(n)).find(|a| !used.contains(a))
}

pub fn etc_dir(run_dir: &Path, container_id: &str) -> PathBuf {
    run_dir.join("instances").join(container_id)
}

/// Writes `resolv.conf`, `hosts` and `hostname` for a container (bind
/// mounted read-only). Rewritten before every start: `/run` is a tmpfs.
pub fn write_etc_files(dir: &Path, hostname: &str, address: Ipv4Addr, dns: &[Ipv4Addr]) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut resolv = String::new();
    for server in dns {
        resolv.push_str(&format!("nameserver {server}\n"));
    }
    resolv.push_str("options ndots:1\n");
    let hosts = format!("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{address}\t{hostname}\n");
    write_atomic_mode(&dir.join("resolv.conf"), resolv.as_bytes(), 0o644)?;
    write_atomic_mode(&dir.join("hosts"), hosts.as_bytes(), 0o644)?;
    write_atomic_mode(&dir.join("hostname"), format!("{hostname}\n").as_bytes(), 0o644)
}

pub fn remove_etc_files(dir: &Path) {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(dir = %dir.display(), error = %e, "cannot remove instance files"),
    }
}

/// `GET http://<address>:<port><path>`; healthy on 2xx/3xx within
/// `timeout`. The response body is not read.
pub async fn http_check(address: Ipv4Addr, port: u16, path: &str, timeout: Duration) -> Result<(), String> {
    let check = async {
        let stream = tokio::net::TcpStream::connect((address, port)).await.map_err(|e| format!("connect: {e}"))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(|e| format!("http: {e}"))?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::get(path)
            .header(HOST, format!("{address}:{port}"))
            .header(USER_AGENT, concat!("oxarium-node-health/", env!("CARGO_PKG_VERSION")))
            .body(Empty::<Bytes>::new())
            .map_err(|e| format!("request: {e}"));
        let result = match request {
            Ok(request) => sender.send_request(request).await.map_err(|e| format!("http: {e}")),
            Err(e) => Err(e),
        };
        driver.abort();
        let status = result?.status();
        if status.is_success() || status.is_redirection() { Ok(()) } else { Err(format!("HTTP {}", status.as_u16())) }
    };
    match tokio::time::timeout(timeout, check).await {
        Ok(result) => result,
        Err(_) => Err(format!("no response within {}s", timeout.as_secs())),
    }
}

/// Truncates a container's log when it exceeds `max` bytes (the shim
/// appends with `O_APPEND`, so writing continues at the new end).
pub fn cap_log(log_dir: &Path, container_id: &str, max: u64) {
    let path = log_dir.join(format!("{container_id}.log"));
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && meta.is_file()
        && meta.len() > max
        && let Ok(file) = std::fs::OpenOptions::new().write(true).open(&path)
    {
        let _ = file.set_len(0);
        tracing::info!(container = container_id, max, "instance log exceeded its cap and was truncated");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_lowest_free_host_address() {
        let subnet: Ipv4Net = "10.96.7.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        let mut used = HashSet::new();
        assert_eq!(allocate_address(&subnet, &used), Some(Ipv4Addr::new(10, 96, 7, 2)));
        used.insert(Ipv4Addr::new(10, 96, 7, 2));
        used.insert(Ipv4Addr::new(10, 96, 7, 4));
        assert_eq!(allocate_address(&subnet, &used), Some(Ipv4Addr::new(10, 96, 7, 3)));
        for n in 2..=254u8 {
            used.insert(Ipv4Addr::new(10, 96, 7, n));
        }
        assert_eq!(allocate_address(&subnet, &used), None);
        let tiny: Ipv4Net = "10.96.7.0/31".parse().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(allocate_address(&tiny, &HashSet::new()), None);
    }

    #[test]
    fn etc_files() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let dir = tmp.path().join("x");
        write_etc_files(&dir, "i-abc-g1", Ipv4Addr::new(10, 96, 7, 2), &[Ipv4Addr::new(1, 1, 1, 1)])
            .unwrap_or_else(|e| panic!("{e}"));
        let resolv = std::fs::read_to_string(dir.join("resolv.conf")).unwrap_or_default();
        assert!(resolv.starts_with("nameserver 1.1.1.1\n"));
        let hosts = std::fs::read_to_string(dir.join("hosts")).unwrap_or_default();
        assert!(hosts.contains("10.96.7.2\ti-abc-g1"));
    }

    #[tokio::test]
    async fn http_check_reports_status_and_refusal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap_or_else(|e| panic!("{e}"));
        let port = listener.local_addr().map(|a| a.port()).unwrap_or_default();
        tokio::spawn(async move {
            for status in ["200 OK", "503 Service Unavailable"] {
                if let Ok((mut socket, _)) = listener.accept().await {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let _ = socket.read(&mut buf).await;
                    let _ =
                        socket.write_all(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").as_bytes()).await;
                }
            }
        });
        let ip = Ipv4Addr::LOCALHOST;
        assert_eq!(http_check(ip, port, "/health", Duration::from_secs(2)).await, Ok(()));
        assert_eq!(http_check(ip, port, "/health", Duration::from_secs(2)).await, Err("HTTP 503".to_owned()));
        assert!(http_check(ip, port, "/health", Duration::from_secs(2)).await.is_err());
    }
}
