//! How an image comes to containerd: through its Transfer service, which fetches and unpacks it in one call.
//!
//! One that comes for a container which is still to be made ([`RuntimeDriver::fetch`]) has a lease of its own. Whatever is
//! made on the way belongs to that, so it can be counted while it comes, and all of it goes with the lease however far it
//! was.
//!
//! [`RuntimeDriver::fetch`]: crate::runtime::RuntimeDriver::fetch

use std::collections::HashMap;
use std::time::Duration;

use prost::Message;
use prost_types::Any;
use tonic::Code;

use super::api::containerd::services::transfer::v1 as transfer;
use super::api::containerd::types::transfer::{ImageStore, OciRegistry, UnpackConfiguration};
use super::{CALL_TIMEOUT, Containerd, TIMED_OUT, content, images, leases, request, snapshots, status, with_timeout};
use crate::runtime::{Fetched, IMAGE_TOO_LARGE, LABEL_MANAGED, PullAuth, RuntimeError};
use crate::validate::ImageRef;

const PULL_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// The lease of a container for its image.
fn lease_of(container_id: &str) -> String {
    format!("oxarium-fetch-{container_id}")
}

impl Containerd {
    /// With a `lease` all that is made on the way belongs to that.
    pub(super) async fn transfer_image(
        &self,
        image: &ImageRef,
        auth: Option<&PullAuth>,
        lease: Option<&str>,
    ) -> Result<(), RuntimeError> {
        let source = OciRegistry { reference: image.as_str().to_owned(), resolver: self.resolver_for(image, auth) };
        let destination = ImageStore {
            name: image.as_str().to_owned(),
            labels: HashMap::from([(LABEL_MANAGED.to_owned(), "true".to_owned())]),
            platforms: vec![Self::platform()],
            unpacks: vec![UnpackConfiguration {
                platform: Some(Self::platform()),
                snapshotter: self.config.snapshotter.clone(),
            }],
            ..Default::default()
        };
        let any = |type_url: &str, bytes: Vec<u8>| Any { type_url: type_url.to_owned(), value: bytes };
        let wanted = transfer::TransferRequest {
            source: Some(any("containerd.types.transfer.OCIRegistry", source.encode_to_vec())),
            destination: Some(any("containerd.types.transfer.ImageStore", destination.encode_to_vec())),
            options: Some(transfer::TransferOptions::default()),
        };
        let mut client = transfer::transfer_client::TransferClient::new(self.channel.clone());
        let error = match tokio::time::timeout(PULL_TIMEOUT, client.transfer(request(wanted, lease))).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => e,
            Err(_) => return Err(RuntimeError::Unavailable(TIMED_OUT.to_owned())),
        };
        let secrets: Vec<&str> = auth.iter().map(|a| a.token.expose()).collect();
        let said = |why: &str| crate::secret::redact(&format!("pull {image}: {why}"), &secrets);
        if broke_off(&error) {
            return Err(RuntimeError::Transfer(said(&error.message().chars().take(500).collect::<String>())));
        }
        Err(match status(error) {
            RuntimeError::Unavailable(m) => RuntimeError::Unavailable(m),
            e => RuntimeError::Image(said(&e.to_string())),
        })
    }

    pub(super) async fn fetch_image(
        &self,
        image: &ImageRef,
        auth: Option<&PullAuth>,
        container_id: &str,
        most: Fetched,
    ) -> Result<(), RuntimeError> {
        let lease = lease_of(container_id);
        self.create_lease(&lease).await?;
        self.transfer_image(image, auth, Some(&lease)).await?;
        // It may have come before anybody has counted it.
        let has = self.count_fetched(container_id).await?;
        if has.exceeds(&most) {
            tracing::warn!(container = container_id, ?has, ?most, "an image is too large");
            let unwanted = images::DeleteImageRequest { name: image.as_str().to_owned(), sync: false, target: None };
            if let Err(e) = with_timeout(CALL_TIMEOUT, self.images().delete(unwanted)).await {
                tracing::warn!(container = container_id, error = %e, "it stays until the next images are removed");
            }
            return Err(RuntimeError::Invalid(IMAGE_TOO_LARGE.to_owned()));
        }
        // From here on it all belongs to the image.
        self.delete_lease(&lease).await;
        Ok(())
    }

    /// Lets go of what has come for a container of an image that is not there. It is gone when this returns: containerd
    /// passes over what is let go of while it removes the files of a layer, until somebody changes something else.
    pub(super) async fn forget_fetched(&self, container_id: &str) {
        let wanted = leases::DeleteRequest { id: lease_of(container_id), sync: true };
        let _ = with_timeout(CALL_TIMEOUT, self.leases().delete(wanted)).await;
    }

    pub(super) async fn count_fetched(&self, container_id: &str) -> Result<Fetched, RuntimeError> {
        let wanted = leases::ListResourcesRequest { id: lease_of(container_id) };
        let listed = with_timeout(CALL_TIMEOUT, self.leases().list_resources(wanted)).await?.into_inner().resources;
        let mut fetched = Fetched::default();
        for leases::Resource { id, r#type: kind } in listed {
            let counted = match kind.split_once('/') {
                None if kind == "content" => self.count_blob(id, &mut fetched).await,
                None if kind == "ingests" => self.count_part(id, &mut fetched).await,
                Some(("snapshots", _)) => self.count_snapshot(id, &mut fetched).await,
                _ => Ok(()),
            };
            match counted {
                // It has become something else since it was listed: a part a layer, or a layer files.
                Ok(()) | Err(RuntimeError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(fetched)
    }

    async fn count_blob(&self, digest: String, fetched: &mut Fetched) -> Result<(), RuntimeError> {
        let info = with_timeout(CALL_TIMEOUT, self.content().info(content::InfoRequest { digest })).await?;
        fetched.packed += info.into_inner().info.map_or(0, |info| positive(info.size));
        Ok(())
    }

    /// Of a layer that still comes.
    async fn count_part(&self, r#ref: String, fetched: &mut Fetched) -> Result<(), RuntimeError> {
        let status = with_timeout(CALL_TIMEOUT, self.content().status(content::StatusRequest { r#ref })).await?;
        fetched.packed += status.into_inner().status.map_or(0, |status| positive(status.offset));
        Ok(())
    }

    /// What has come out of a layer. containerd looks at each file of one that is still being unpacked.
    async fn count_snapshot(&self, key: String, fetched: &mut Fetched) -> Result<(), RuntimeError> {
        let wanted = snapshots::UsageRequest { snapshotter: self.config.snapshotter.clone(), key };
        let usage = with_timeout(CALL_TIMEOUT, self.snapshots().usage(wanted)).await?.into_inner();
        fetched.unpacked += positive(usage.size);
        fetched.files += positive(usage.inodes);
        Ok(())
    }
}

fn positive(number: i64) -> u64 {
    u64::try_from(number).unwrap_or(0)
}

/// Whether a transfer failed on its way, and not by what the registry said. containerd has one code
/// for both, so its words have to do: all of them, since a signed address before them can be long.
fn broke_off(e: &tonic::Status) -> bool {
    const WORDS: &[&str] = &[
        "connection reset",
        "connection refused",
        "connection timed out",
        "network is unreachable",
        "no route to host",
        "broken pipe",
        "i/o timeout",
        "handshake timeout",
        "server misbehaving",
        "unexpected EOF",
        ": EOF",
        "http2: ",
        "stream error: ",
        "500 Internal Server Error",
        "502 Bad Gateway",
        "503 Service Unavailable",
        "504 Gateway Timeout",
    ];
    e.code() == Code::Unknown && WORDS.iter().any(|words| e.message().contains(words))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_that_broke_off_is_told_from_one_that_was_refused() {
        let unknown = |message: &str| broke_off(&tonic::Status::unknown(message));
        let signed = format!("https://cdn.example.com/blob?sig={}", "a".repeat(900));
        for message in [
            // As GitHub's registry did on 27 December 2026, in the middle of a layer.
            "failed to copy: read tcp 10.0.2.15:40888->185.199.110.154:443: read: connection reset by peer",
            "failed to resolve image: failed to do request: Head \"https://ghcr.io/v2/a/b/manifests/1\": dial tcp 140.82.121.34:443: connect: connection refused",
            "failed to resolve image: failed to do request: Head \"https://ghcr.io/v2/a/b/manifests/1\": net/http: TLS handshake timeout",
            "failed to copy: httpReadSeeker: failed open: unexpected status code https://ghcr.io/v2/a/b/blobs/sha256:00: 503 Service Unavailable",
            &format!("failed to copy: httpReadSeeker: failed open: failed to do request: Get \"{signed}\": EOF"),
        ] {
            assert!(unknown(message), "{message}");
        }
        for message in [
            "failed to resolve image: pull access denied, repository does not exist or may require authorization: server message: insufficient_scope: authorization failed",
            "failed to resolve image: unexpected status from HEAD request to https://registry-1.docker.io/v2/a/b/manifests/1: 429 Too Many Requests",
            "failed to extract layer sha256:00: write /var/lib/containerd/x: no space left on device",
        ] {
            assert!(!unknown(message), "{message}");
        }
        // One that is not there was not lost on the way, whatever its address says.
        assert!(!broke_off(&tonic::Status::not_found("docker.io/a/b: 503 Service Unavailable: not found")));
    }
}
