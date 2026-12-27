//! A set in a bucket: the four calls of S3 that backups need, signed with signature version 4.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt, stream};
use http::{Method, Request, Response, StatusCode, Uri, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::{digest, hmac};
use time::OffsetDateTime;
use tokio::runtime::Runtime;
use tokio::time::{Instant, sleep, timeout};

use super::pace::Pace;
use super::store::{Body, Store};
use crate::postgres::spec::BackupStorage;

/// An answer that does not come for so long will not come any more.
const QUIET: Duration = Duration::from_secs(60);
/// A connection that sends less in a second is as good as none.
const SLOW: u64 = 16 << 10;
/// For so long a call is tried again and again.
const PATIENCE: Duration = Duration::from_secs(600);
/// How much is sent at a time.
const PIECE: usize = 64 << 10;
/// Objects that are deleted at the same time.
const TOGETHER: usize = 8;
/// A page of a listing has 1,000 names.
const PAGE: usize = 8 << 20;
/// Of an answer that says no.
const REFUSAL: usize = 64 << 10;

type Sending = UnsyncBoxBody<Bytes, io::Error>;

/// Bytes in a second, at most.
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    pub sent: Option<u64>,
    pub received: Option<u64>,
}

pub struct Bucket {
    runtime: Runtime,
    client: Client<HttpsConnector<HttpConnector>, Sending>,
    /// `https` or `http`, and the name of the host.
    scheme: String,
    host: String,
    /// Of a path: the bucket, unless its name is in that of the host.
    folder: String,
    /// What the names of the set's objects begin with.
    prefix: String,
    signer: Signer,
    sent: Option<Arc<Pace>>,
    received: Option<Arc<Pace>>,
}

/// What a request carries.
#[derive(Clone)]
enum Content {
    Nothing,
    Bytes(Bytes),
    File(Arc<File>, u64),
}

impl Content {
    fn length(&self) -> u64 {
        match self {
            Self::Nothing => 0,
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::File(_, length) => *length,
        }
    }

    /// Some of it from there on; nothing at its end.
    fn piece(&self, at: u64) -> io::Result<Bytes> {
        let some = usize::try_from(self.length() - at).unwrap_or(PIECE).min(PIECE);
        match self {
            Self::Bytes(bytes) if some > 0 => {
                let at = usize::try_from(at).map_err(io::Error::other)?;
                Ok(bytes.slice(at..at + some))
            }
            Self::File(file, _) if some > 0 => {
                let mut piece = vec![0; some];
                file.read_exact_at(&mut piece, at)?;
                Ok(piece.into())
            }
            _ => Ok(Bytes::new()),
        }
    }

    fn sha256(&self) -> io::Result<String> {
        let (mut hash, mut at) = (digest::Context::new(&digest::SHA256), 0);
        loop {
            let piece = self.piece(at)?;
            if piece.is_empty() {
                return Ok(hex(hash.finish().as_ref()));
            }
            hash.update(&piece);
            at += piece.len() as u64;
        }
    }

    /// As it is sent, no faster than `pace` lets it.
    fn sent(self, pace: Option<Arc<Pace>>) -> Sending {
        let pieces = stream::try_unfold(0, move |at| {
            let (piece, pace) = (self.piece(at), pace.clone());
            async move {
                let piece = piece?;
                if piece.is_empty() {
                    return Ok(None);
                }
                keep_to(pace.as_deref(), piece.len()).await;
                let next = at + piece.len() as u64;
                Ok(Some((Frame::data(piece), next)))
            }
        });
        StreamBody::new(pieces).boxed_unsync()
    }
}

async fn keep_to(pace: Option<&Pace>, bytes: usize) {
    if let Some(pace) = pace {
        sleep(pace.wait(bytes)).await;
    }
}

/// One call.
struct Ask<'a> {
    method: Method,
    /// An object, or nothing: the bucket.
    name: Option<&'a str>,
    /// Its parameters by name, encoded.
    query: String,
    range: Option<String>,
    content: Content,
    sha256: String,
}

/// Why a call did not go well, and whether another try may.
struct Failed {
    error: io::Error,
    again: bool,
    /// There is no such object, whoever says so.
    gone: bool,
}

impl Failed {
    fn now(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self { error: io::Error::other(error), again: true, gone: false }
    }
}

impl Bucket {
    pub fn new(storage: &BackupStorage, limits: Limits) -> io::Result<Self> {
        let endpoint: Uri = storage.endpoint.parse().map_err(io::Error::other)?;
        let (Some(scheme), Some(host)) = (endpoint.scheme_str(), endpoint.authority()) else {
            return Err(io::Error::other("the storage's endpoint has no host"));
        };
        let (host, folder) = if storage.force_path_style {
            (host.to_string(), format!("/{}/", storage.bucket))
        } else {
            (format!("{}.{host}", storage.bucket), "/".to_owned())
        };
        Ok(Self {
            runtime: tokio::runtime::Builder::new_current_thread().enable_all().build()?,
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(20))
                .build(crate::tls::web_connector().map_err(io::Error::other)?),
            scheme: scheme.to_owned(),
            host,
            folder,
            prefix: storage.prefix.clone(),
            signer: Signer {
                region: storage.region.clone(),
                key_id: storage.access_key_id.clone(),
                secret: storage.secret_access_key.clone(),
            },
            sent: limits.sent.map(|limit| Arc::new(Pace::new(limit))),
            received: limits.received.map(|limit| Arc::new(Pace::new(limit))),
        })
    }

    fn request(&self, ask: &Ask<'_>) -> Result<Request<Sending>, http::Error> {
        let path = match ask.name {
            // Names of a set, and the prefixes that the control plane takes, need no encoding.
            Some(name) => format!("{}{}{name}", self.folder, self.prefix),
            None => self.folder.trim_end_matches('/').to_owned() + if self.folder == "/" { "/" } else { "" },
        };
        let time = stamp(OffsetDateTime::now_utc());
        let mut headers = vec![("host", self.host.as_str())];
        headers.extend(ask.range.as_deref().map(|range| ("range", range)));
        headers.extend([("x-amz-content-sha256", ask.sha256.as_str()), ("x-amz-date", &time)]);
        let signature = self.signer.sign(ask.method.as_str(), &path, &ask.query, &headers, &time);
        let mark = if ask.query.is_empty() { "" } else { "?" };
        let uri = format!("{}://{}{path}{mark}{}", self.scheme, self.host, ask.query);
        let mut request = Request::builder().method(&ask.method).uri(uri).header(header::AUTHORIZATION, signature);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        // Said for a deletion as well: the server's own storage refuses a body without its length, also an empty one.
        if ask.method != Method::GET {
            request = request.header(header::CONTENT_LENGTH, ask.content.length());
        }
        request.body(ask.content.clone().sent(self.sent.clone()))
    }

    /// One try.
    async fn once(&self, ask: &Ask<'_>) -> Result<Response<Incoming>, Failed> {
        let request = self.request(ask);
        let request = request.map_err(|e| Failed { error: io::Error::other(e), again: false, gone: false })?;
        let long = QUIET + Duration::from_secs(ask.content.length() / SLOW);
        let answer = timeout(long, self.client.request(request)).await;
        let answer = answer.map_err(|_| Failed::now("no answer"))?.map_err(|e| Failed::now(told(&e)))?;
        let status = answer.status();
        if status.is_success() {
            return Ok(answer);
        }
        let text = text(answer, REFUSAL).await.unwrap_or_default();
        Err(refusal(status, &text))
    }

    /// Tries it until it goes well, or until there is no point in that any more.
    async fn patiently<T>(&self, mut call: impl AsyncFnMut() -> Result<T, Failed>) -> io::Result<T> {
        let (since, mut wait) = (Instant::now(), Duration::from_millis(500));
        loop {
            let failed = match call().await {
                Ok(done) => return Ok(done),
                Err(failed) => failed,
            };
            if !failed.again || since.elapsed() + wait > PATIENCE {
                return Err(failed.error);
            }
            tracing::warn!(error = %failed.error, wait_ms = wait.as_millis(), "the backup storage; trying again");
            sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(30));
        }
    }
}

/// An answer's body, no more than that much of it.
async fn text(answer: Response<Incoming>, most: usize) -> Result<String, Failed> {
    let (mut body, mut all) = (answer.into_body(), Vec::new());
    while let Some(frame) = timeout(QUIET, body.frame()).await.map_err(|_| Failed::now("the answer stopped"))? {
        if let Ok(data) = frame.map_err(|e| Failed::now(told(&e)))?.into_data() {
            all.extend_from_slice(&data);
        }
        if all.len() > most {
            return Err(Failed::now("the answer is too long"));
        }
    }
    String::from_utf8(all).map_err(Failed::now)
}

/// An error with its reasons: a client's own says little.
fn told(error: &dyn std::error::Error) -> String {
    let (mut text, mut next) = (error.to_string(), error.source());
    while let Some(reason) = next {
        text = format!("{text}: {reason}");
        next = reason.source();
    }
    text
}

fn refusal(status: StatusCode, xml: &str) -> Failed {
    // `unknown`: a body that is none of S3's.
    let say = |name| {
        let text = between(xml, name).next().map(plain).unwrap_or_default();
        text.chars().filter(|c| !c.is_control()).take(200).collect::<String>()
    };
    let (code, message) = (say("Code"), say("Message"));
    // A bucket that is not there is no missing object.
    let gone = status == StatusCode::NOT_FOUND && code != "NoSuchBucket";
    let kind = match status {
        StatusCode::INSUFFICIENT_STORAGE => io::ErrorKind::StorageFull,
        // Without a word of S3 it comes from whatever stands before a storage that is just starting.
        _ if gone && code.is_empty() => io::ErrorKind::Other,
        _ if gone => io::ErrorKind::NotFound,
        StatusCode::RANGE_NOT_SATISFIABLE => io::ErrorKind::UnexpectedEof,
        StatusCode::REQUEST_TIMEOUT | StatusCode::CONFLICT | StatusCode::TOO_MANY_REQUESTS => io::ErrorKind::Other,
        status if status.is_server_error() && status != StatusCode::NOT_IMPLEMENTED => io::ErrorKind::Other,
        _ => io::ErrorKind::PermissionDenied,
    };
    let text = [status.as_str(), &code, &message].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>();
    Failed { error: io::Error::new(kind, text.join(" ")), again: kind == io::ErrorKind::Other, gone }
}

/// What stands between `<name>` and `</name>`, one after the other.
fn between<'a>(xml: &'a str, name: &str) -> impl Iterator<Item = &'a str> + use<'a> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let mut rest = xml;
    std::iter::from_fn(move || {
        let from = rest.find(&open)? + open.len();
        let length = rest[from..].find(&close)?;
        let found = &rest[from..from + length];
        rest = &rest[from + length + close.len()..];
        Some(found)
    })
}

/// A text without XML's ways of writing five characters.
fn plain(text: &str) -> String {
    let marks = [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&apos;", "'"), ("&#34;", "\""), ("&#39;", "'")];
    marks.iter().fold(text.to_owned(), |text, (mark, is)| text.replace(mark, is)).replace("&amp;", "&")
}

fn encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

/// `20261226T171500Z`
fn stamp(at: OffsetDateTime) -> String {
    let (date, time) = (at.date(), at.time());
    let day = format!("{:04}{:02}{:02}", date.year(), u8::from(date.month()), date.day());
    format!("{day}T{:02}{:02}{:02}Z", time.hour(), time.minute(), time.second())
}

struct Signer {
    region: String,
    key_id: String,
    secret: crate::secret::Secret,
}

impl Signer {
    /// The `Authorization` of a request. `headers`: all that are signed, by name.
    fn sign(&self, method: &str, path: &str, query: &str, headers: &[(&str, &str)], time: &str) -> String {
        let names = headers.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(";");
        let lines: String = headers.iter().map(|(name, value)| format!("{name}:{value}\n")).collect();
        let content = headers.iter().find(|(name, _)| *name == "x-amz-content-sha256").map_or("", |(_, hash)| hash);
        let request = format!("{method}\n{path}\n{query}\n{lines}\n{names}\n{content}");
        let day = time.get(..8).unwrap_or_default();
        let scope = format!("{day}/{}/s3/aws4_request", self.region);
        let hash = hex(digest::digest(&digest::SHA256, request.as_bytes()).as_ref());
        let text = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{hash}");
        let mac = |key: &[u8], text: &str| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes());
        let first = zeroize::Zeroizing::new(format!("AWS4{}", self.secret.expose()));
        let mut key = mac(first.as_bytes(), day);
        for part in [self.region.as_str(), "s3", "aws4_request"] {
            key = mac(key.as_ref(), part);
        }
        let signature = hex(mac(key.as_ref(), &text).as_ref());
        let credential = format!("{}/{scope}", self.key_id);
        format!("AWS4-HMAC-SHA256 Credential={credential},SignedHeaders={names},Signature={signature}")
    }
}

/// The hash of nothing.
fn nothing() -> String {
    hex(digest::digest(&digest::SHA256, b"").as_ref())
}

impl Store for Bucket {
    fn put(&self, name: &str, body: Body<'_>) -> io::Result<()> {
        let content = match body {
            Body::Bytes(bytes) => Content::Bytes(Bytes::copy_from_slice(bytes)),
            Body::File(file, length) => Content::File(Arc::new(file.try_clone()?), length),
        };
        let sha256 = content.sha256()?;
        let ask = Ask { method: Method::PUT, name: Some(name), query: String::new(), range: None, content, sha256 };
        self.runtime.block_on(self.patiently(async || {
            // Its connection is good for the next one when the answer was read to its end.
            text(self.once(&ask).await?, REFUSAL).await.map(|_| ())
        }))
    }

    fn get(&self, name: &str, from: u64, length: usize, out: &mut Vec<u8>) -> io::Result<()> {
        if length == 0 {
            return Ok(());
        }
        let (before, until) = (out.len(), out.len() + length);
        let range = Some(format!("bytes={from}-{}", from + length as u64 - 1));
        let (content, sha256) = (Content::Nothing, nothing());
        let ask = Ask { method: Method::GET, name: Some(name), query: String::new(), range, content, sha256 };
        self.runtime.block_on(self.patiently(async || {
            out.truncate(before);
            let answer = match self.once(&ask).await {
                // It ends before that.
                Err(failed) if failed.error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                answer => answer?,
            };
            // One that does not know ranges gives all of it.
            let mut skip = if answer.status() == StatusCode::PARTIAL_CONTENT { 0 } else { from };
            let mut body = answer.into_body();
            while out.len() < until {
                let frame = timeout(QUIET, body.frame()).await.map_err(|_| Failed::now("the answer stopped"))?;
                let Some(frame) = frame else { break };
                let Ok(data) = frame.map_err(|e| Failed::now(told(&e)))?.into_data() else { continue };
                keep_to(self.received.as_deref(), data.len()).await;
                let passed = skip.min(data.len() as u64);
                skip -= passed;
                let data = data.get(usize::try_from(passed).unwrap_or(0)..).unwrap_or_default();
                out.extend_from_slice(&data[..data.len().min(until - out.len())]);
            }
            Ok(())
        }))
    }

    fn list(&self, each: &mut dyn FnMut(&str, u64)) -> io::Result<()> {
        let broken = || io::Error::other("the storage's listing cannot be read");
        let mut token = String::new();
        loop {
            let from =
                if token.is_empty() { String::new() } else { format!("continuation-token={}&", encoded(&token)) };
            let query = format!("{from}list-type=2&prefix={}", encoded(&self.prefix));
            let (content, sha256) = (Content::Nothing, nothing());
            let ask = Ask { method: Method::GET, name: None, query, range: None, content, sha256 };
            let page = self.patiently(async || text(self.once(&ask).await?, PAGE).await);
            let page = self.runtime.block_on(page)?;
            for object in between(&page, "Contents") {
                let of = |name| between(object, name).next().map(plain);
                let name = of("Key").ok_or_else(broken)?;
                let bytes = of("Size").and_then(|bytes| bytes.trim().parse().ok()).ok_or_else(broken)?;
                name.strip_prefix(&self.prefix).into_iter().for_each(|name| each(name, bytes));
            }
            let say = |name| between(&page, name).next().map(plain).unwrap_or_default();
            if say("IsTruncated") != "true" {
                return if page.contains("ListBucketResult") { Ok(()) } else { Err(broken()) };
            }
            let next = say("NextContinuationToken");
            if next.is_empty() || next == token {
                return Err(broken());
            }
            token = next;
        }
    }

    fn delete(&self, names: &[String]) -> io::Result<()> {
        let one = async |name: &String| {
            let (query, content, sha256) = (String::new(), Content::Nothing, nothing());
            let ask = Ask { method: Method::DELETE, name: Some(name), query, range: None, content, sha256 };
            let done = self.patiently(async || match self.once(&ask).await {
                Err(failed) if failed.gone => Ok(()),
                answer => text(answer?, REFUSAL).await.map(|_| ()),
            });
            done.await
        };
        self.runtime.block_on(stream::iter(names).map(one).buffer_unordered(TOGETHER).try_collect::<()>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of the S3 documentation ("Authenticating Requests: Using the Authorization Header").
    #[test]
    fn requests_are_signed_as_amazon_shows_it() {
        let secret = crate::secret::Secret::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned());
        let signer = Signer { region: "us-east-1".to_owned(), key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(), secret };
        let (host, time, none) = (("host", "examplebucket.s3.amazonaws.com"), "20130524T000000Z", nothing());
        let ends = [("x-amz-content-sha256", none.as_str()), ("x-amz-date", time)];
        let object = [host, ("range", "bytes=0-9"), ends[0], ends[1]];
        assert_eq!(
            signer.sign("GET", "/test.txt", "", &object, time),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,\
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        let listing = signer.sign("GET", "/", "max-keys=2&prefix=J", &[host, ends[0], ends[1]], time);
        assert!(listing.ends_with("=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"), "{listing}");
    }

    #[test]
    fn a_time_is_written_as_the_signature_wants_it() {
        let at = OffsetDateTime::from_unix_timestamp(1_798_336_805).unwrap_or(OffsetDateTime::UNIX_EPOCH);
        assert_eq!(stamp(at), "20261227T020005Z");
        assert_eq!(encoded("a/b+c=~_"), "a%2Fb%2Bc%3D~_");
    }

    #[test]
    fn a_refusal_says_why_and_whether_another_try_helps() {
        let xml = "<Error><Code>AccessDenied</Code><Message>Not &quot;you&quot;\n</Message></Error>";
        let refused = refusal(StatusCode::FORBIDDEN, xml);
        assert_eq!(refused.error.to_string(), "403 AccessDenied Not \"you\"");
        assert_eq!((refused.error.kind(), refused.again), (io::ErrorKind::PermissionDenied, false));
        for (status, code, kind) in [
            (404, "NoSuchKey", io::ErrorKind::NotFound),
            (404, "", io::ErrorKind::Other),
            (404, "NoSuchBucket", io::ErrorKind::PermissionDenied),
            (301, "PermanentRedirect", io::ErrorKind::PermissionDenied),
            (400, "AuthorizationHeaderMalformed", io::ErrorKind::PermissionDenied),
            (416, "InvalidRange", io::ErrorKind::UnexpectedEof),
            (429, "", io::ErrorKind::Other),
            (501, "NotImplemented", io::ErrorKind::PermissionDenied),
            (503, "SlowDown", io::ErrorKind::Other),
            (507, "", io::ErrorKind::StorageFull),
        ] {
            let status = StatusCode::from_u16(status).unwrap_or_default();
            let failed = refusal(status, &format!("<Code>{code}</Code>"));
            assert_eq!((failed.error.kind(), failed.again), (kind, kind == io::ErrorKind::Other), "{status} {code}");
        }
    }

    #[test]
    fn a_listing_is_read() {
        let xml = "<?xml version=\"1.0\"?><ListBucketResult xmlns=\"x\"><IsTruncated>false</IsTruncated>\
                   <Contents><Key>p/a</Key><Size>1</Size><Owner><ID>o</ID></Owner></Contents>\
                   <Contents><Key>p/b&amp;c</Key><Size>22</Size></Contents></ListBucketResult>";
        let keys: Vec<_> = between(xml, "Contents").filter_map(|c| between(c, "Key").next()).map(plain).collect();
        assert_eq!(keys, ["p/a", "p/b&c"]);
        assert_eq!(between(xml, "Nothing").count(), 0);
        assert_eq!(between("<Key>cut off", "Key").count(), 0);
    }
}
