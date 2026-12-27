//! HTTP/1.1 client of the agent listener (`/agent/v1`).
//!
//! Connections are pooled (one long-poll and one report request in flight
//! at most), bodies are capped at 1 MiB in both directions, and every
//! request has a deadline. Non-2xx answers are decoded as RFC 9457 problems
//! so the caller can react to the contract's `code` values. Only the stream
//! of a command has a connection of its own ([`Line`]).

use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::select_ok;
use http::{Method, Request, Response, StatusCode, Uri, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::client::conn::http1;
use hyper::upgrade::Upgraded;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nix::sys::socket::{setsockopt, sockopt};
use rustls_pki_types::ServerName;
use serde::Serialize;
use serde::de::DeserializeOwned;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::Interest;
use tokio::net::{TcpSocket, TcpStream, lookup_host};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_rustls::TlsConnector;

use super::types::{
    JoinRequest, JoinResponse, LogChunkGrant, LogChunkRequest, Problem, RenewRequest, RenewResponse, Report,
    ReportResponse, ServiceCertificateResponse,
};

/// Contract: max body 1 MiB. Only what a build leaves behind may have 2 MiB.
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
/// For one try to open the stream of a command.
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_PROTOCOL: &str = "oxarium-exec";
/// As much of a stream waits in the kernel to be sent. It would be some MiB for a client that reads
/// nothing, and all of it counts as the agent's memory.
const STREAM_UNSENT: u32 = 128 * 1024;
/// So much may wait there to be read, by a command that reads nothing; the kernel makes it twice as
/// much. By itself it goes up to 6 MiB for each stream, or 32 with Linux 7.0. With less than this a
/// line of 30 ms is slower than it was.
const STREAM_UNREAD: usize = 2560 * 1024;
/// As many streams have that at a time.
static WIDE: Semaphore = Semaphore::const_new(4);
/// And this the others.
const STREAM_UNREAD_LESS: usize = 512 * 1024;
/// A host may have several addresses. The next one is tried so long after the one before.
const NEXT_ADDRESS: Duration = Duration::from_millis(300);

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

    /// Whether the same question may soon get another answer.
    pub fn may_change(&self) -> bool {
        match self {
            Self::Transport(_) | Self::Timeout => true,
            Self::Http { status, .. } => matches!(*status, 409 | 429 | 500..),
            Self::InvalidUrl(_) | Self::Decode(_) => false,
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

/// The connection of a command's stream, from the moment at which both sides have left HTTP.
pub struct Line {
    pub io: TokioIo<Upgraded>,
    pub other_side: OtherSide,
    /// Its place among the wide ones, for as long as it is there.
    _wide: Option<SemaphorePermit<'static>>,
}

/// A connection once more, to learn that its other side is gone while nobody reads from it.
pub struct OtherSide(TcpStream);

impl OtherSide {
    pub fn of(connection: &TcpStream) -> io::Result<Self> {
        TcpStream::from_std(connection.as_fd().try_clone_to_owned()?.into()).map(Self)
    }

    /// Returns when it has closed the connection, also if something that it sent before is still to
    /// be read.
    pub async fn leaves(&self) {
        while let Ok(ready) = self.0.ready(Interest::READABLE).await {
            if ready.is_read_closed() {
                return;
            }
            // What has come is read elsewhere. From here on only something new counts.
            let _ = self.0.try_io(Interest::READABLE, || io::Result::<()>::Err(io::ErrorKind::WouldBlock.into()));
        }
    }
}

#[derive(Clone)]
pub struct ControlPlane {
    base: ServerUrl,
    client: Client<HttpsConnector<HttpConnector>, Body>,
    streams: TlsConnector,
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
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(50))
            .pool_max_idle_per_host(2)
            .http1_max_buf_size(256 * 1024)
            .build(over_tls(http, tls.clone()));
        Self { base, client, streams: Arc::new(tls).into() }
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
            answer(response, limit).await
        };
        tokio::time::timeout(timeout, exchange).await.map_err(|_| ApiError::Timeout)?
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

    /// `PUT /agent/v1/builds/{deployment_id}/artifacts` (mTLS): what a build of this node leaves behind, as one
    /// `tar.zst`. It may come again. The deployment id is a validated UUID.
    pub async fn build_artifacts(&self, deployment_id: &str, archive: Bytes) -> Result<(), ApiError> {
        let path = format!("/agent/v1/builds/{deployment_id}/artifacts");
        let body = Full::new(archive).boxed();
        self.exchange(Method::PUT, &path, Some("application/zstd"), body, REQUEST_TIMEOUT, MAX_BODY).await.map(drop)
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

    /// `GET /agent/v1/streams/{operation_id}` (mTLS), on a connection of its own, which from `101` on
    /// belongs to a command and its client. The operation id is a validated UUID.
    pub async fn stream(&self, operation_id: &str) -> Result<Line, ApiError> {
        let uri = self.base.endpoint(&format!("/agent/v1/streams/{operation_id}"))?;
        let opens = open_line(&self.streams, uri);
        tokio::time::timeout(STREAM_TIMEOUT, opens).await.map_err(|_| ApiError::Timeout)?
    }
}

fn over_tls(http: HttpConnector, tls: rustls::ClientConfig) -> HttpsConnector<HttpConnector> {
    hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls).https_only().enable_http1().wrap_connector(http)
}

/// What a request was answered with, in at most `limit` bytes.
async fn answer(response: Response<Incoming>, limit: usize) -> Result<(StatusCode, Bytes), ApiError> {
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
    let bytes = collected.to_bytes();
    if status.is_success() {
        return Ok((status, bytes));
    }
    let problem: Problem = serde_json::from_slice(&bytes).unwrap_or_default();
    let code = problem.code.filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    Err(ApiError::Http { status: status.as_u16(), code, retry_after })
}

/// How much a new stream may leave unread, and its place if it is a wide one.
fn unread() -> (usize, Option<SemaphorePermit<'static>>) {
    let wide = WIDE.try_acquire().ok();
    (if wide.is_some() { STREAM_UNREAD } else { STREAM_UNREAD_LESS }, wide)
}

/// A connection for a stream, to the first address of the host that answers.
async fn connect(host: &str, port: u16, unread: usize) -> io::Result<TcpStream> {
    let addresses = (0..).zip(lookup_host((host, port)).await?);
    let tries: Vec<_> = addresses.map(|(nth, address)| Box::pin(reach(address, NEXT_ADDRESS * nth, unread))).collect();
    if tries.is_empty() {
        return Err(io::ErrorKind::HostUnreachable.into());
    }
    Ok(select_ok(tries).await?.0)
}

async fn reach(address: SocketAddr, later: Duration, unread: usize) -> io::Result<TcpStream> {
    tokio::time::sleep(later).await;
    let socket = if address.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
    socket.set_nodelay(true)?;
    let options = SockRef::from(&socket);
    options.set_tcp_notsent_lowat(STREAM_UNSENT)?;
    // Before it connects: how much may ever be on its way is settled with that. Only somebody who may
    // set up the network gets more than the system's limit, which as a rule is lower than ours.
    if setsockopt(&socket, sockopt::RcvBufForce, &unread).is_err() {
        options.set_recv_buffer_size(unread)?;
    }
    // A stream may be quiet for as long as its client likes. One that is gone without a word is
    // noticed within a minute.
    let quiet = TcpKeepalive::new().with_time(Duration::from_secs(25));
    options.set_tcp_keepalive(&quiet.with_interval(Duration::from_secs(10)).with_retries(3))?;
    socket.connect(address).await
}

async fn open_line(tls: &TlsConnector, uri: Uri) -> Result<Line, ApiError> {
    let transport = |e: hyper::Error| ApiError::Transport(error_chain(&e));
    let unreachable = |e: io::Error| ApiError::Transport(error_chain(&e));
    let request = Request::get(uri.path())
        .header(header::HOST, uri.authority().map_or("", |authority| authority.as_str()))
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, STREAM_PROTOCOL)
        .body(Empty::<Bytes>::new())
        .map_err(|e| ApiError::Transport(e.to_string()))?;
    // An IPv6 address stands in brackets there.
    let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
    let name = ServerName::try_from(host.to_owned()).map_err(|e| ApiError::InvalidUrl(e.to_string()))?;
    let (unread, wide) = unread();
    let tcp = connect(host, uri.port_u16().unwrap_or(443), unread).await.map_err(unreachable)?;
    let other_side = OtherSide::of(&tcp).map_err(unreachable)?;
    let io = TokioIo::new(tls.connect(name, tcp).await.map_err(unreachable)?);
    let (mut sender, connection) = http1::handshake(io).await.map_err(transport)?;
    tokio::spawn(connection.with_upgrades());
    let mut response = sender.send_request(request).await.map_err(transport)?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let io = hyper::upgrade::on(&mut response).await.map_err(transport)?;
        return Ok(Line { io: TokioIo::new(io), other_side, _wide: wide });
    }
    let (status, _) = answer(response, MAX_BODY).await?;
    Err(ApiError::Decode(format!("unexpected status {status}")))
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
    use tokio::io::AsyncWriteExt as _;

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
        let other = ApiError::Http { status: 409, code: Some("other_console".into()), retry_after: None };
        let nobody = ApiError::Http { status: 404, code: Some("not_found".into()), retry_after: None };
        assert!(other.may_change() && ApiError::Timeout.may_change() && !nobody.may_change());
    }

    fn ok<T>(result: io::Result<T>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    #[tokio::test]
    async fn a_few_streams_may_leave_more_unread_than_the_others() {
        let mut streams: Vec<_> = std::iter::repeat_with(unread).take(6).collect();
        let may = |streams: &[(usize, _)]| streams.iter().map(|(bytes, _)| bytes >> 10).collect::<Vec<_>>();
        assert_eq!(may(&streams), [2560, 2560, 2560, 2560, 512, 512]);
        streams.remove(1);
        streams.push(unread());
        assert_eq!(may(&streams), [2560, 2560, 2560, 512, 512, 2560]);

        let listener = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let port = ok(listener.local_addr()).port();
        let tcp = ok(connect("127.0.0.1", port, 20_000).await);
        assert_eq!(ok(SockRef::from(&tcp).recv_buffer_size()), 40_000);
        // Nobody ever listens here. A port that was closed a moment ago may answer still: a process that another test
        // starts holds it until its `exec`.
        let bound = ok(tokio::net::TcpSocket::new_v4());
        ok(bound.bind((std::net::Ipv4Addr::LOCALHOST, 0).into()));
        assert!(connect("127.0.0.1", ok(bound.local_addr()).port(), 20_000).await.is_err());
    }

    #[tokio::test]
    async fn the_other_side_leaves_while_nobody_reads() {
        let listener = ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let mut there = ok(TcpStream::connect(ok(listener.local_addr())).await);
        let (here, _) = ok(listener.accept().await);
        let other_side = ok(OtherSide::of(&here));
        let soon = Duration::from_millis(100);
        for text in [&b"one"[..], b"two"] {
            ok(there.write_all(text).await);
            assert!(tokio::time::timeout(soon, other_side.leaves()).await.is_err(), "it is there, and writes");
        }
        drop(there);
        assert!(tokio::time::timeout(Duration::from_secs(5), other_side.leaves()).await.is_ok());
        let mut unread = [0; 16];
        assert_eq!(here.try_read(&mut unread).ok(), Some(6), "nothing of it was taken");
    }
}
