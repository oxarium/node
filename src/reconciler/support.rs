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

/// Writes an `/etc` file unless it already has this content: every start
/// (and wake) of a database comes here, and the write fsyncs.
fn write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if std::fs::read(path).is_ok_and(|current| current == bytes) {
        return Ok(());
    }
    write_atomic_mode(path, bytes, 0o644)
}

/// Writes `resolv.conf`, `hosts` and `hostname` for a container (bind
/// mounted read-only). Checked before every start: `/run` is a tmpfs.
/// `extra_hosts` are static entries from the agent config (dev only).
pub fn write_etc_files(
    dir: &Path,
    hostname: &str,
    address: Ipv4Addr,
    dns: &[Ipv4Addr],
    extra_hosts: &[(String, Ipv4Addr)],
) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut resolv = String::new();
    for server in dns {
        resolv.push_str(&format!("nameserver {server}\n"));
    }
    resolv.push_str("options ndots:1\n");
    let mut hosts = format!("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{address}\t{hostname}\n");
    for (name, ip) in extra_hosts {
        hosts.push_str(&format!("{ip}\t{name}\n"));
    }
    write_if_changed(&dir.join("resolv.conf"), resolv.as_bytes())?;
    write_if_changed(&dir.join("hosts"), hosts.as_bytes())?;
    write_if_changed(&dir.join("hostname"), format!("{hostname}\n").as_bytes())
}

/// `/etc` files of a host-network workload: the node's own resolver
/// configuration and hosts file (the workload shares its network).
pub fn write_host_etc_files(dir: &Path, hostname: &str, extra_hosts: &[(String, Ipv4Addr)]) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let read = |p: &str, max: usize| -> String {
        std::fs::read(p).map(|b| String::from_utf8_lossy(&b[..b.len().min(max)]).into_owned()).unwrap_or_default()
    };
    let resolv = read("/etc/resolv.conf", 64 * 1024);
    let mut hosts = read("/etc/hosts", 256 * 1024);
    if hosts.is_empty() {
        hosts = "127.0.0.1\tlocalhost\n".to_owned();
    }
    if !hosts.ends_with('\n') {
        hosts.push('\n');
    }
    for (name, ip) in extra_hosts {
        hosts.push_str(&format!("{ip}\t{name}\n"));
    }
    write_if_changed(&dir.join("resolv.conf"), resolv.as_bytes())?;
    write_if_changed(&dir.join("hosts"), hosts.as_bytes())?;
    write_if_changed(&dir.join("hostname"), format!("{hostname}\n").as_bytes())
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
        http_get(stream, address, port, path).await
    };
    match tokio::time::timeout(timeout, check).await {
        Ok(result) => result,
        Err(_) => Err(format!("no response within {}s", timeout.as_secs())),
    }
}

/// Healthy when `address:port` accepts a TCP connection within `timeout`.
pub async fn tcp_check(address: Ipv4Addr, port: u16, timeout: Duration) -> Result<(), String> {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect((address, port))).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("connect: {e}")),
        Err(_) => Err(format!("no connection within {}s", timeout.as_secs())),
    }
}

/// The request of [`http_check`] on a connected stream.
pub async fn http_get(stream: tokio::net::TcpStream, address: Ipv4Addr, port: u16, path: &str) -> Result<(), String> {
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
}

/// Truncates a container's log files when one holds more than `max`
/// bytes on disk (the shim appends with `O_APPEND`, so writing continues
/// at the new end). The log collector normally gives the space back as it
/// reads; this is the bound for when it does not keep up or does not run.
pub fn cap_log(log_dir: &Path, container_id: &str, max: u64) {
    use std::os::unix::fs::MetadataExt;
    for suffix in [crate::logs::collect::STDOUT_SUFFIX, crate::logs::collect::STDERR_SUFFIX] {
        let path = log_dir.join(format!("{container_id}{suffix}"));
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.is_file()
            // Allocated size: the file is sparse where it was read.
            && meta.blocks().saturating_mul(512) > max
            && let Ok(file) = std::fs::OpenOptions::new().write(true).open(&path)
        {
            let _ = file.set_len(0);
            tracing::info!(container = container_id, max, "instance log exceeded its cap and was truncated");
        }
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
        write_etc_files(
            &dir,
            "i-abc-g1",
            Ipv4Addr::new(10, 96, 7, 2),
            &[Ipv4Addr::new(1, 1, 1, 1)],
            &[("oxarium-s3".to_owned(), Ipv4Addr::new(172, 18, 0, 9))],
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let resolv = std::fs::read_to_string(dir.join("resolv.conf")).unwrap_or_default();
        assert!(resolv.starts_with("nameserver 1.1.1.1\n"));
        let hosts = std::fs::read_to_string(dir.join("hosts")).unwrap_or_default();
        assert!(hosts.contains("10.96.7.2\ti-abc-g1"));
        assert!(hosts.contains("172.18.0.9\toxarium-s3"));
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
