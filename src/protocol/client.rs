//! HTTP/1.1 client of the agent listener (`/agent/v1`).
//!
//! Connections are pooled (one long-poll and one report request in flight
//! at most), bodies are capped at 1 MiB in both directions, and every
//! request has a deadline. Non-2xx answers are decoded as RFC 9457 problems
//! so the caller can react to the contract's `code` values.

use std::convert::Infallible;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Frame, SizeHint};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::types::{
    JoinRequest, JoinResponse, LogChunkGrant, LogChunkRequest, Problem, RenewRequest, RenewResponse, Report,
    ReportResponse, ServiceCertificateResponse,
};

/// Contract: max body 1 MiB.
pub const MAX_BODY: usize = 1024 * 1024;
/// But for the server's state. It is one document, with every app's variables for each of its instances: some hundred
/// small projects are more than 1 MiB, and so is one app with 100 KiB of variables on ten instances.
pub const MAX_STATE: usize = 8 * 1024 * 1024;
/// Long-poll wait requested from the server (contract: 0–60, default 55).
pub const LONG_POLL_WAIT_S: u64 = 55;
const LONG_POLL_TIMEOUT: Duration = Duration::from_secs(75);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Contract: one live-tail request lasts at most 55 s.
pub const TAIL_REQUEST_S: u64 = 55;
const TAIL_TIMEOUT: Duration = Duration::from_secs(TAIL_REQUEST_S + 15);

/// Request body of every client of the agent.
pub type Body = BoxBody<Bytes, Infallible>;

/// A request body fed through a bounded channel: it ends when the sender
/// is dropped. Used for live-tail requests and chunk uploads, so neither
/// is ever held in memory as a whole.
pub struct ChannelBody {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    /// Bytes still to come, when the length is known up front.
    remaining: Option<u64>,
}

impl ChannelBody {
    pub fn new(rx: tokio::sync::mpsc::Receiver<Bytes>, length: Option<u64>) -> Self {
        Self { rx, remaining: length }
    }
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.rx.poll_recv(cx).map(|next| {
            next.map(|bytes| {
                if let Some(left) = &mut self.remaining {
                    *left = left.saturating_sub(bytes.len() as u64);
                }
                Ok(Frame::data(bytes))
            })
        })
    }

    fn size_hint(&self) -> SizeHint {
        match self.remaining {
            Some(left) => SizeHint::with_exact(left),
            None => SizeHint::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    InvalidUrl(String),
    Transport(String),
    Timeout,
    Http { status: u16, code: Option<String>, retry_after: Option<Duration> },
    Decode(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(e) => write!(f, "invalid control plane URL: {e}"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Timeout => f.write_str("request timed out"),
            Self::Http { status, code, .. } => {
                write!(f, "HTTP {status}")?;
                if let Some(code) = code {
                    write!(f, " ({code})")?;
                }
                Ok(())
            }
            Self::Decode(e) => write!(f, "unexpected response: {e}"),
        }
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    fn code(&self) -> Option<&str> {
        match self {
            Self::Http { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// `403 node_revoked`: the agent must fence itself.
    pub fn is_revoked(&self) -> bool {
        matches!(self, Self::Http { status: 403, .. }) && self.code() == Some("node_revoked")
    }

    /// `401 client_certificate_required` / `certificate_expired`.
    pub fn needs_renewal(&self) -> bool {
        matches!(self, Self::Http { status: 401, .. })
            && matches!(self.code(), Some("client_certificate_required" | "certificate_expired"))
    }

    /// `401 join_token_invalid`.
    pub fn is_token_invalid(&self) -> bool {
        matches!(self, Self::Http { status: 401, .. }) && self.code() == Some("join_token_invalid")
    }

    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Http { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Validated `https://host[:port][/prefix]` base URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerUrl {
    scheme_authority: String,
    prefix: String,
}

impl ServerUrl {
    pub fn parse(text: &str) -> Result<Self, ApiError> {
        let uri: Uri = text.trim().parse().map_err(|e| ApiError::InvalidUrl(format!("{e}")))?;
        if uri.scheme_str() != Some("https") {
            return Err(ApiError::InvalidUrl("the control plane URL must use https://".to_owned()));
        }
        let authority = uri.authority().ok_or_else(|| ApiError::InvalidUrl("missing host".to_owned()))?;
        if authority.as_str().contains('@') {
            return Err(ApiError::InvalidUrl("credentials in the URL are not allowed".to_owned()));
        }
        if uri.query().is_some() {
            return Err(ApiError::InvalidUrl("query strings are not allowed".to_owned()));
        }
        let prefix = uri.path().trim_end_matches('/').to_owned();
        Ok(Self { scheme_authority: format!("https://{authority}"), prefix })
    }

    /// `host[:port]` of the server.
    pub fn authority(&self) -> &str {
        self.scheme_authority.trim_start_matches("https://")
    }

    pub fn as_string(&self) -> String {
        format!("{}{}", self.scheme_authority, self.prefix)
    }

    fn endpoint(&self, path_and_query: &str) -> Result<Uri, ApiError> {
        format!("{}{}{}", self.scheme_authority, self.prefix, path_and_query)
            .parse()
            .map_err(|e| ApiError::InvalidUrl(format!("{e}")))
    }
}

#[derive(Clone)]
pub struct ControlPlane {
    base: ServerUrl,
    client: Client<HttpsConnector<HttpConnector>, Body>,
}

impl fmt::Debug for ControlPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlane").field("base", &self.base.as_string()).finish_non_exhaustive()
    }
}

impl ControlPlane {
    pub fn new(base: ServerUrl, tls: rustls::ClientConfig) -> Self {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(10)));
        http.set_keepalive(Some(Duration::from_secs(30)));
        http.set_nodelay(true);
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(50))
            .pool_max_idle_per_host(2)
            .http1_max_buf_size(256 * 1024)
            .build(https);
        Self { base, client }
    }

    pub fn base(&self) -> &ServerUrl {
        &self.base
    }

    async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
        limit: usize,
    ) -> Result<(StatusCode, Bytes), ApiError> {
        let (content_type, body) = match body {
            Some(bytes) => {
                if bytes.len() > MAX_BODY {
                    return Err(ApiError::Decode("request body larger than 1 MiB".to_owned()));
                }
                (Some("application/json"), Full::new(Bytes::from(bytes)).boxed())
            }
            None => (None, Full::new(Bytes::new()).boxed()),
        };
        self.exchange(method, path_and_query, content_type, body, timeout, limit).await
    }

    /// `limit`: how long the answer may be.
    async fn exchange(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&'static str>,
        body: Body,
        timeout: Duration,
        limit: usize,
    ) -> Result<(StatusCode, Bytes), ApiError> {
        let uri = self.base.endpoint(path_and_query)?;
        let mut builder = Request::builder().method(method).uri(uri).header(header::ACCEPT, "application/json");
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let request = builder.body(body).map_err(|e| ApiError::Transport(e.to_string()))?;
        let exchange = async {
            let response = self.client.request(request).await.map_err(|e| ApiError::Transport(error_chain(&e)))?;
            let status = response.status();
            let retry_after = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(|s| Duration::from_secs(s.min(3600)));
            let collected = Limited::new(response.into_body(), limit)
                .collect()
                .await
                .map_err(|e| ApiError::Decode(format!("response body: {e}")))?;
            Ok::<_, ApiError>((status, collected.to_bytes(), retry_after))
        };
        let (status, bytes, retry_after) =
            tokio::time::timeout(timeout, exchange).await.map_err(|_| ApiError::Timeout)??;
        if status.is_success() {
            return Ok((status, bytes));
        }
        let problem: Problem = serde_json::from_slice(&bytes).unwrap_or_default();
        let code = problem.code.filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        Err(ApiError::Http { status: status.as_u16(), code, retry_after })
    }

    async fn post_json<T: Serialize, R: DeserializeOwned>(&self, path: &str, body: &T) -> Result<R, ApiError> {
        let bytes = serde_json::to_vec(body).map_err(|e| ApiError::Decode(e.to_string()))?;
        let (_, response) = self.send(Method::POST, path, Some(bytes), REQUEST_TIMEOUT, MAX_BODY).await?;
        serde_json::from_slice(&response).map_err(|e| ApiError::Decode(e.to_string()))
    }

    /// `POST /agent/v1/join` (no client certificate; pinned CA).
    pub async fn join(&self, request: &JoinRequest) -> Result<JoinResponse, ApiError> {
        self.post_json("/agent/v1/join", request).await
    }

    /// `POST /agent/v1/certificate` (mTLS).
    pub async fn renew(&self, csr_pem: String) -> Result<RenewResponse, ApiError> {
        self.post_json("/agent/v1/certificate", &RenewRequest { csr_pem }).await
    }

    /// `POST /agent/v1/instances/{instance_id}/certificate` (mTLS): a
    /// service certificate for a system workload with an identity. The
    /// instance id is a validated UUID.
    pub async fn instance_certificate(
        &self,
        instance_id: &str,
        csr_pem: String,
    ) -> Result<ServiceCertificateResponse, ApiError> {
        self.post_json(&format!("/agent/v1/instances/{instance_id}/certificate"), &RenewRequest { csr_pem }).await
    }

    /// `GET /agent/v1/desired?since=&wait=`: `Some(body)` on 200, `None` on
    /// 204 (no change within `wait`). The body is validated by the caller.
    pub async fn desired(&self, since: u64, wait: u64) -> Result<Option<Bytes>, ApiError> {
        let path = format!("/agent/v1/desired?since={since}&wait={}", wait.min(60));
        let timeout = if wait == 0 { REQUEST_TIMEOUT } else { LONG_POLL_TIMEOUT };
        let (status, body) = self.send(Method::GET, &path, None, timeout, MAX_STATE).await?;
        match status {
            StatusCode::NO_CONTENT => Ok(None),
            StatusCode::OK => Ok(Some(body)),
            other => Err(ApiError::Decode(format!("unexpected status {other}"))),
        }
    }

    /// `POST /agent/v1/report` (mTLS).
    pub async fn report(&self, report: &Report) -> Result<ReportResponse, ApiError> {
        self.post_json("/agent/v1/report", report).await
    }

    /// `POST /agent/v1/logs/chunks` (mTLS): where to upload a closed chunk.
    pub async fn log_chunk(&self, chunk: &LogChunkRequest) -> Result<LogChunkGrant, ApiError> {
        self.post_json("/agent/v1/logs/chunks", chunk).await
    }

    /// `POST /agent/v1/logs/tail` (mTLS): NDJSON lines as they are sent on
    /// the channel; the request ends when the sender is dropped.
    pub async fn log_tail(&self, lines: tokio::sync::mpsc::Receiver<Bytes>) -> Result<(), ApiError> {
        let body = ChannelBody::new(lines, None).boxed();
        self.exchange(Method::POST, "/agent/v1/logs/tail", Some("application/x-ndjson"), body, TAIL_TIMEOUT, MAX_BODY)
            .await
            .map(drop)
    }
}

/// Flattens an error and its sources into one line (hyper's top-level
/// message alone is rarely actionable).
fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(s) = source {
        let msg = s.to_string();
        if !text.contains(&msg) {
            text.push_str(": ");
            text.push_str(&msg);
        }
        source = s.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls() {
        let u = ServerUrl::parse("https://cp.example.com:8443/").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(u.as_string(), "https://cp.example.com:8443");
        assert_eq!(
            u.endpoint("/agent/v1/join").map(|u| u.to_string()).ok().as_deref(),
            Some("https://cp.example.com:8443/agent/v1/join")
        );
        let p = ServerUrl::parse("https://cp.example.com/fleet").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(p.as_string(), "https://cp.example.com/fleet");
        assert!(ServerUrl::parse("http://cp.example.com").is_err());
        assert!(ServerUrl::parse("https://user:pw@cp.example.com").is_err());
        assert!(ServerUrl::parse("https://cp.example.com/?x=1").is_err());
        assert!(ServerUrl::parse("cp.example.com").is_err());
    }

    #[test]
    fn error_classes() {
        let revoked = ApiError::Http { status: 403, code: Some("node_revoked".into()), retry_after: None };
        assert!(revoked.is_revoked() && !revoked.needs_renewal());
        let other403 = ApiError::Http { status: 403, code: Some("forbidden".into()), retry_after: None };
        assert!(!other403.is_revoked());
        let expired = ApiError::Http { status: 401, code: Some("certificate_expired".into()), retry_after: None };
        assert!(expired.needs_renewal());
        let token = ApiError::Http { status: 401, code: Some("join_token_invalid".into()), retry_after: None };
        assert!(token.is_token_invalid() && !token.needs_renewal());
    }
}
