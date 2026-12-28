//! How an image comes to containerd: through its Transfer service, which fetches and unpacks it in one call.

use std::collections::HashMap;
use std::time::Duration;

use prost::Message;
use prost_types::Any;
use tonic::Code;

use super::api::containerd::services::transfer::v1 as transfer;
use super::api::containerd::types::transfer::{ImageStore, OciRegistry, UnpackConfiguration};
use super::{Containerd, TIMED_OUT, request, status};
use crate::runtime::{LABEL_MANAGED, PullAuth, RuntimeError};
use crate::validate::ImageRef;

const PULL_TIMEOUT: Duration = Duration::from_secs(20 * 60);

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
