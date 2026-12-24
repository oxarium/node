//! `PUT` of a closed chunk to the presigned URL the control plane handed
//! out. The node holds no bucket credentials: the URL is the credential,
//! valid for one object, and is never logged.
//!
//! Storage is reached over HTTPS (TLS 1.3, the public web PKI roots that
//! are compiled in). Plain HTTP stays inside the operator's own network: the
//! object storage on this server, or one at a private address. Hosts in
//! `insecure_upload_hosts` are exempt (tests).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use http::uri::Authority;
use http::{HeaderName, HeaderValue, Method, Request, Uri, header};
use http_body_util::BodyExt;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::io::AsyncReadExt;

use crate::protocol::client::{Body, ChannelBody};

const PUT_TIMEOUT: Duration = Duration::from_secs(120);
const READ_BLOCK: usize = 64 * 1024;
const MAX_HEADERS: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum PutError {
    /// The grant itself is unusable; asking again may give a better one.
    Grant(String),
    /// Storage answered with this status.
    Status(u16),
    Transport(String),
}

impl std::fmt::Display for PutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Grant(m) => write!(f, "unusable upload grant: {m}"),
            Self::Status(s) => write!(f, "storage answered HTTP {s}"),
            Self::Transport(m) => write!(f, "transport error: {m}"),
        }
    }
}

type PutClient = Client<HttpsConnector<HttpConnector>, Body>;

pub struct Uploader {
    insecure_hosts: Vec<String>,
    client: OnceLock<Result<PutClient, String>>,
}

/// Headers of the grant that are sent with the `PUT`. Framing headers are
/// the client's own business.
fn grant_headers(headers: &BTreeMap<String, String>) -> Result<Vec<(HeaderName, HeaderValue)>, PutError> {
    if headers.len() > MAX_HEADERS {
        return Err(PutError::Grant("too many headers".to_owned()));
    }
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name: HeaderName = name.parse().map_err(|_| PutError::Grant("invalid header name".to_owned()))?;
        if [header::HOST, header::CONTENT_LENGTH, header::TRANSFER_ENCODING, header::CONNECTION].contains(&name) {
            continue;
        }
        let value = HeaderValue::from_str(value).map_err(|_| PutError::Grant("invalid header value".to_owned()))?;
        out.push((name, value));
    }
    Ok(out)
}

/// Loopback, private and link-local addresses, and the range of carrier and
/// VPN networks (100.64.0.0/10).
fn is_inside(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || (a == 100 && b & 0xc0 == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Whether every address of the host is [`is_inside`].
async fn leads_inside(authority: &Authority) -> bool {
    let host = authority.host().trim_start_matches('[').trim_end_matches(']');
    let Ok(addresses) = tokio::net::lookup_host((host, authority.port_u16().unwrap_or(80))).await else { return false };
    let mut addresses = addresses.peekable();
    addresses.peek().is_some() && addresses.all(|a| is_inside(a.ip()))
}

impl Uploader {
    pub fn new(insecure_hosts: Vec<String>) -> Self {
        Self { insecure_hosts, client: OnceLock::new() }
    }

    /// Accepts `https://host[:port]/…`, and `http://` for a host inside the
    /// operator's own network. No credentials in the authority.
    async fn check_url(&self, url: &str) -> Result<Uri, PutError> {
        if url.len() > 8192 {
            return Err(PutError::Grant("URL too long".to_owned()));
        }
        let uri: Uri = url.parse().map_err(|_| PutError::Grant("not a URL".to_owned()))?;
        let authority = uri.authority().ok_or_else(|| PutError::Grant("no host".to_owned()))?;
        if authority.as_str().contains('@') {
            return Err(PutError::Grant("credentials in the URL".to_owned()));
        }
        let plain = match uri.scheme_str() {
            Some("https") => false,
            Some("http") => true,
            _ => return Err(PutError::Grant("unsupported scheme".to_owned())),
        };
        if plain && !self.insecure_hosts.iter().any(|h| h == authority.as_str()) && !leads_inside(authority).await {
            let host = authority.as_str();
            return Err(PutError::Grant(format!("plain HTTP only goes to a private address; {host} needs HTTPS")));
        }
        Ok(uri)
    }

    /// Built at the first upload: a node that never has logs to ship does
    /// not pay for it.
    fn client(&self) -> Result<&PutClient, PutError> {
        self.client
            .get_or_init(|| {
                let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
                let tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let mut http = HttpConnector::new();
                http.enforce_http(false);
                http.set_connect_timeout(Some(Duration::from_secs(10)));
                http.set_nodelay(true);
                let connector = hyper_rustls::HttpsConnectorBuilder::new()
                    .with_tls_config(tls)
                    .https_or_http()
                    .enable_http1()
                    .wrap_connector(http);
                Ok(Client::builder(TokioExecutor::new())
                    .pool_idle_timeout(Duration::from_secs(15))
                    .pool_max_idle_per_host(1)
                    .build(connector))
            })
            .as_ref()
            .map_err(|e| PutError::Transport(e.clone()))
    }

    /// Streams the file at `path` (`length` bytes) to `url`.
    pub async fn put(
        &self,
        url: &str,
        headers: &BTreeMap<String, String>,
        path: &Path,
        length: u64,
    ) -> Result<(), PutError> {
        let uri = self.check_url(url).await?;
        let extra = grant_headers(headers)?;
        let client = self.client()?;
        let mut file =
            tokio::fs::File::open(path).await.map_err(|e| PutError::Transport(format!("chunk file: {e}")))?;
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(2);
        let reader = tokio::spawn(async move {
            let mut left = length;
            while left > 0 {
                let mut block = vec![0u8; READ_BLOCK.min(usize::try_from(left).unwrap_or(READ_BLOCK))];
                match file.read(&mut block).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        block.truncate(n);
                        left -= n as u64;
                        if tx.send(Bytes::from(block)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        // S3 wants the length up front; a short file ends the request
        // early and the store refuses it.
        let mut builder = Request::builder().method(Method::PUT).uri(uri).header(header::CONTENT_LENGTH, length);
        for (name, value) in extra {
            builder = builder.header(name, value);
        }
        let request =
            builder.body(ChannelBody::new(rx, Some(length)).boxed()).map_err(|e| PutError::Transport(e.to_string()))?;
        let exchange = async {
            let response = client.request(request).await.map_err(|e| PutError::Transport(e.to_string()))?;
            let status = response.status();
            // The body of an error answer may quote the signed request: not read.
            drop(response);
            if status.is_success() { Ok(()) } else { Err(PutError::Status(status.as_u16())) }
        };
        let result = match tokio::time::timeout(PUT_TIMEOUT, exchange).await {
            Ok(result) => result,
            Err(_) => Err(PutError::Transport("timed out".to_owned())),
        };
        reader.abort();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn urls() {
        let uploader = Uploader::new(vec!["203.0.113.8:8333".to_owned()]);
        for good in [
            "https://bucket.r2.example.com/logs/x?X-Amz-Signature=abc",
            "http://203.0.113.8:8333/logs/x",
            // The storage on this server, and one in the operator's network.
            "http://10.96.0.1:3900/oxarium/logs/x?X-Amz-Signature=abc",
            "http://192.168.1.10:9000/x",
            "http://100.101.102.103:9000/x",
            "http://127.0.0.1/x",
            "http://localhost:9000/x",
            "http://[fd12:3456::1]:9000/x",
        ] {
            assert!(uploader.check_url(good).await.is_ok(), "{good}");
        }
        for bad in [
            "http://203.0.113.7:8333/logs/x",
            "http://203.0.113.8/logs/x",
            "http://100.128.0.1:9000/x",
            "http://[2001:db8::1]:9000/x",
            "http://[::ffff:203.0.113.7]:9000/x",
            "ftp://10.96.0.1:3900/x",
            "https://user:pw@host/x",
            "http://user:pw@10.96.0.1:3900/x",
            "/relative",
            "not a url",
        ] {
            assert!(matches!(uploader.check_url(bad).await, Err(PutError::Grant(_))), "{bad}");
        }
        // The refusal never repeats the URL (its query is a credential).
        let text = uploader
            .check_url("http://203.0.113.7:8333/x?X-Amz-Signature=secret")
            .await
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(text.contains("203.0.113.7:8333"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }

    #[test]
    fn headers() {
        let mut given = BTreeMap::new();
        given.insert("Content-Type".to_owned(), "application/zstd".to_owned());
        given.insert("x-amz-meta-lines".to_owned(), "12".to_owned());
        given.insert("Host".to_owned(), "evil".to_owned());
        given.insert("Content-Length".to_owned(), "1".to_owned());
        let names: Vec<String> =
            grant_headers(&given).unwrap_or_else(|e| panic!("{e}")).into_iter().map(|(n, _)| n.to_string()).collect();
        assert_eq!(names, ["content-type", "x-amz-meta-lines"]);
        let mut bad = BTreeMap::new();
        bad.insert("x bad".to_owned(), "v".to_owned());
        assert!(grant_headers(&bad).is_err());
        let mut bad = BTreeMap::new();
        bad.insert("x-ok".to_owned(), "line\nbreak".to_owned());
        assert!(grant_headers(&bad).is_err());
    }
}
