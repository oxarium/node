//! Service identities of system workloads (`fleet-protocol.md` "Service
//! identity and host network").
//!
//! For an instance with `identity`, the agent generates a P-256 key, has
//! the control plane sign a CSR (`POST /agent/v1/instances/{id}/certificate`)
//! and writes `key.pem` (0600), `cert.pem` and `ca.pem` into a directory
//! owned by the workload's user, mounted read-only at
//! `/run/oxarium/identity/`. The key stays the same for the life of the
//! directory, so a renewal replaces `cert.pem` (and `ca.pem`) atomically
//! and the files always match. Renewal happens at 2/3 of the lifetime (or
//! the server's earlier hint), with backoff on failure.
//!
//! The directory lives under the agent's run directory (tmpfs): after a
//! reboot the workload gets a new key.

use std::collections::HashMap;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use tokio::task::JoinHandle;

use crate::backoff::Backoff;
use crate::identity::{self, NodeKey};
use crate::protocol::types::ServiceCertificateResponse;
use crate::state::write_atomic_owned;
use crate::validate::ServiceIdentity;

pub const MOUNT_PATH: &str = "/run/oxarium/identity";

/// Signs service certificates (the control plane client in the daemon).
pub trait CertificateIssuer: Send + Sync + 'static {
    fn issue<'a>(
        &'a self,
        instance_id: &'a str,
        csr_pem: String,
    ) -> Pin<Box<dyn Future<Output = Result<ServiceCertificateResponse, String>> + Send + 'a>>;
}

struct Entry {
    owner: (u32, u32),
    renewer: JoinHandle<()>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.renewer.abort();
    }
}

pub struct Identities {
    root: PathBuf,
    issuer: Option<Arc<dyn CertificateIssuer>>,
    entries: HashMap<String, Entry>,
}

fn san(identity: ServiceIdentity, instance_id: &str) -> String {
    format!("urn:oxarium:service:{}:{instance_id}", identity.as_str())
}

/// Checks an issued certificate and writes it; returns the renewal time.
fn store(
    dir: &Path,
    key: &NodeKey,
    identity: ServiceIdentity,
    instance_id: &str,
    response: &ServiceCertificateResponse,
    owner: (u32, u32),
) -> Result<OffsetDateTime, String> {
    let (_, cert) = identity::parse_cert_pem(&response.certificate_pem).map_err(|e| e.to_string())?;
    if !cert.san_uris.contains(&san(identity, instance_id)) {
        return Err("issued certificate names another identity".into());
    }
    if cert.spki_pin != key.spki_pin().map_err(|e| e.to_string())? {
        return Err("issued certificate is not for this key".into());
    }
    identity::parse_cert_pem(&response.ca_pem).map_err(|e| format!("ca_pem: {e}"))?;
    let io = |e: std::io::Error| format!("cannot write identity files: {e}");
    write_atomic_owned(&dir.join("ca.pem"), response.ca_pem.as_bytes(), 0o644, Some(owner)).map_err(io)?;
    write_atomic_owned(&dir.join("cert.pem"), response.certificate_pem.as_bytes(), 0o644, Some(owner)).map_err(io)?;
    Ok(cert.renew_at(response.renew_after))
}

async fn renew_loop(
    issuer: Arc<dyn CertificateIssuer>,
    dir: PathBuf,
    key: NodeKey,
    identity: ServiceIdentity,
    instance_id: String,
    owner: (u32, u32),
    mut renew_at: OffsetDateTime,
) {
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    loop {
        let wait = Duration::try_from(renew_at - OffsetDateTime::now_utc()).unwrap_or(Duration::ZERO);
        tokio::time::sleep(wait.max(Duration::from_secs(1))).await;
        let result = async {
            let csr = key.csr_pem(&instance_id).map_err(|e| e.to_string())?;
            let response = issuer.issue(&instance_id, csr).await?;
            store(&dir, &key, identity, &instance_id, &response, owner)
        }
        .await;
        match result {
            Ok(next) => {
                tracing::info!(instance = %instance_id, renew_at = %next, "service certificate renewed");
                backoff.reset();
                renew_at = next;
            }
            Err(e) => {
                let delay = backoff.next_delay();
                tracing::warn!(instance = %instance_id, error = %e, retry_in_s = delay.as_secs(), "service certificate renewal failed");
                renew_at =
                    OffsetDateTime::now_utc() + time::Duration::try_from(delay).unwrap_or(time::Duration::SECOND);
            }
        }
    }
}

impl Identities {
    pub fn new(run_dir: &Path, issuer: Option<Arc<dyn CertificateIssuer>>) -> Self {
        Self { root: run_dir.join("identity"), issuer, entries: HashMap::new() }
    }

    pub fn dir(&self, instance_id: &str) -> PathBuf {
        self.root.join(instance_id)
    }

    /// Makes sure the instance has a valid certificate on disk and a
    /// renewal task. Provisions (one control-plane call) when needed.
    pub async fn ensure(
        &mut self,
        instance_id: &str,
        identity: ServiceIdentity,
        owner: (u32, u32),
    ) -> Result<(), String> {
        if self.entries.get(instance_id).is_some_and(|e| e.owner == owner && !e.renewer.is_finished()) {
            return Ok(());
        }
        let Some(issuer) = self.issuer.clone() else { return Err("no certificate issuer".into()) };
        let dir = self.dir(instance_id);
        let io = |e: std::io::Error| format!("identity directory: {e}");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.root).map_err(io)?;
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io(e)),
        }
        std::os::unix::fs::chown(&dir, Some(owner.0), Some(owner.1)).map_err(io)?;

        // Reuse a key and certificate that are still good (agent restart).
        let existing = (|| {
            let key = NodeKey::from_pem(std::fs::read_to_string(dir.join("key.pem")).ok()?).ok()?;
            let (_, cert) = identity::parse_cert_pem(&std::fs::read_to_string(dir.join("cert.pem")).ok()?).ok()?;
            let valid = !cert.is_expired(OffsetDateTime::now_utc())
                && cert.san_uris.contains(&san(identity, instance_id))
                && key.spki_pin().ok()? == cert.spki_pin;
            valid.then(|| (key, cert.renew_at(None)))
        })();
        let (key, renew_at) = match existing {
            Some((key, renew_at)) => {
                // Ownership may have changed with a new image.
                for f in ["key.pem", "cert.pem", "ca.pem"] {
                    let _ = std::os::unix::fs::chown(dir.join(f), Some(owner.0), Some(owner.1));
                }
                (key, renew_at)
            }
            None => {
                let key = NodeKey::generate().map_err(|e| e.to_string())?;
                let csr = key.csr_pem(instance_id).map_err(|e| e.to_string())?;
                let response = issuer.issue(instance_id, csr).await?;
                write_atomic_owned(&dir.join("key.pem"), key.pem().as_bytes(), 0o600, Some(owner))
                    .map_err(|e| format!("cannot write identity files: {e}"))?;
                let renew_at = store(&dir, &key, identity, instance_id, &response, owner)?;
                tracing::info!(instance = instance_id, identity = identity.as_str(), %renew_at, "service certificate issued");
                (key, renew_at)
            }
        };
        let renewer = tokio::spawn(renew_loop(issuer, dir, key, identity, instance_id.to_owned(), owner, renew_at));
        self.entries.insert(instance_id.to_owned(), Entry { owner, renewer });
        Ok(())
    }

    /// Drops identities of instances not in `keep` (files and renewals).
    pub fn retain(&mut self, keep: &dyn Fn(&str) -> bool) {
        let gone: Vec<String> = self.entries.keys().filter(|id| !keep(id)).cloned().collect();
        for id in gone {
            self.entries.remove(&id);
            let _ = std::fs::remove_dir_all(self.dir(&id));
        }
        // Directories left by a previous agent process.
        if let Ok(list) = std::fs::read_dir(&self.root) {
            for entry in list.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !keep(&name) && !self.entries.contains_key(&name) {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
    }
}
