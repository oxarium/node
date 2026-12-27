//! A bucket for the tests of the apps' backups: a small S3 server that checks who asks, and does what the
//! agent's client needs of one.

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::fmt::{Display, Write as _};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use http::{Method, Request, Response};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use oxarium_node::postgres::spec::BackupStorage;
use oxarium_node::secret::Secret;
use ring::{digest, hmac};
use serde_json::{Value, json};

const REGION: &str = "eu-test-1";
const KEY_ID: &str = "AKTEST";
pub const SECRET: &str = "a/secret+of=the-bucket";
/// Of the backups in it.
pub const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

pub fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

/// Content that does not get smaller.
pub fn noise(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state.to_le_bytes()
    };
    let mut noise = Vec::with_capacity(length + 8);
    while noise.len() < length {
        noise.extend_from_slice(&next());
    }
    noise.truncate(length);
    noise
}

/// What goes wrong with a request.
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// An answer that says no.
    Says(u16, &'static str),
    /// The connection ends after so many bytes of the answer's body.
    Cut(usize),
}

/// A bucket as S3 has it, as far as anybody here asks for it.
#[derive(Default)]
pub struct Shop {
    pub objects: Mutex<BTreeMap<String, Bytes>>,
    pub faults: Mutex<VecDeque<Fault>>,
    /// Methods and paths, one for each request.
    pub asked: Mutex<Vec<String>>,
    pub without_ranges: bool,
    /// See [`holds`](Self::holds).
    pub held: Mutex<Option<(Method, usize)>>,
}

type Answer = Response<BoxBody<Bytes, io::Error>>;

fn answer(status: u16, body: impl Into<Bytes>) -> Answer {
    let body = Full::new(body.into()).map_err(|never| match never {}).boxed();
    ok(Response::builder().status(status).body(body), "an answer")
}

fn refusal(status: u16, code: &str) -> Answer {
    answer(status, format!("<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>No &amp; no</Message></Error>"))
}

/// Is it signed by who has the key? As the documentation of signature version 4 describes it.
fn signed(request: &Request<Bytes>) -> Result<(), String> {
    let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
    let sent = header("authorization");
    let part = |name: &str| {
        let from = sent.find(name).map_or(sent.len(), |at| at + name.len());
        sent[from..].split(',').next().unwrap_or_default().to_owned()
    };
    let (names, time) = (part("SignedHeaders="), header("x-amz-date"));
    let hash = hex(digest::digest(&digest::SHA256, request.body()).as_ref());
    if header("x-amz-content-sha256") != hash {
        return Err("another content".to_owned());
    }
    let mut query: Vec<&str> = request.uri().query().unwrap_or_default().split('&').collect();
    query.sort_unstable();
    let lines: String = names.split(';').map(|name| format!("{name}:{}\n", header(name).trim())).collect();
    let (method, path) = (request.method(), request.uri().path());
    let canonical = format!("{method}\n{path}\n{}\n{lines}\n{names}\n{hash}", query.join("&"));
    let day = &time[..8];
    let scope = format!("{day}/{REGION}/s3/aws4_request");
    let hashed = hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref());
    let sign =
        |key: &[u8], text: &str| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text.as_bytes()).as_ref().to_vec();
    let mut key = format!("AWS4{SECRET}").into_bytes();
    for text in [day, REGION, "s3", "aws4_request"] {
        key = sign(&key, text);
    }
    let expected = hex(&sign(&key, &format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{hashed}")));
    let covered = ["host", "x-amz-content-sha256", "x-amz-date"].iter().all(|h| names.split(';').any(|n| n == *h));
    if part("Credential=") != format!("{KEY_ID}/{scope}") || part("Signature=") != expected || !covered {
        return Err("another signature".to_owned());
    }
    Ok(())
}

impl Shop {
    fn answer(&self, request: &Request<Bytes>) -> Answer {
        // As the server's own storage does it.
        if request.headers().contains_key("transfer-encoding") {
            return refusal(411, "MissingContentLength");
        }
        if let Err(e) = signed(request) {
            println!("{} {}: {e}", request.method(), request.uri());
            return refusal(403, "SignatureDoesNotMatch");
        }
        let Some(name) = request.uri().path().strip_prefix("/bucket") else { return refusal(404, "NoSuchBucket") };
        let name = name.trim_start_matches('/').to_owned();
        let mut objects = lock(&self.objects);
        match *request.method() {
            Method::PUT => {
                objects.insert(name, request.body().clone());
                answer(200, "")
            }
            Method::DELETE => answer(if objects.remove(&name).is_some() { 204 } else { 404 }, ""),
            Method::GET if name.is_empty() => self.page(&objects, request.uri().query().unwrap_or_default()),
            Method::GET => {
                let Some(object) = objects.get(&name) else { return refusal(404, "NoSuchKey") };
                let range = request.headers().get("range").and_then(|v| v.to_str().ok()).unwrap_or_default();
                let range = range.strip_prefix("bytes=").and_then(|range| range.split_once('-'));
                match range.and_then(|(from, to)| Some((from.parse::<usize>().ok()?, to.parse::<usize>().ok()?))) {
                    Some(_) if self.without_ranges => answer(200, object.clone()),
                    Some((from, _)) if from >= object.len() => refusal(416, "InvalidRange"),
                    Some((from, to)) => answer(206, object.slice(from..object.len().min(to + 1))),
                    None => answer(200, object.clone()),
                }
            }
            _ => refusal(405, "MethodNotAllowed"),
        }
    }

    /// Three names on a page. The token for the next one has characters that a query cannot have.
    fn page(&self, objects: &BTreeMap<String, Bytes>, query: &str) -> Answer {
        let value = |name: &str| {
            let of = query.split('&').find_map(|part| part.strip_prefix(name)?.strip_prefix('='));
            of.unwrap_or_default().replace("%2F", "/").replace("%2B", "+").replace("%3D", "=").replace("%20", " ")
        };
        let (prefix, token) = (value("prefix"), value("continuation-token"));
        let after = token.strip_prefix("+=/").unwrap_or_default();
        let left: Vec<_> =
            objects.iter().filter(|(name, _)| name.starts_with(&prefix) && name.as_str() > after).collect();
        let mut xml = "<?xml version=\"1.0\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/\">".to_owned();
        for (name, object) in left.iter().take(3) {
            let _ = write!(
                xml,
                "<Contents><Key>{name}</Key><ETag>&quot;x&quot;</ETag><Size>{}</Size></Contents>",
                object.len()
            );
        }
        let more = left.len() > 3;
        let _ = write!(xml, "<IsTruncated>{more}</IsTruncated>");
        if let (true, Some((last, _))) = (more, left.get(2)) {
            let _ = write!(xml, "<NextContinuationToken>+=/{last}</NextContinuationToken>");
        }
        answer(200, xml + "</ListBucketResult>")
    }

    async fn serve(self: Arc<Self>, request: Request<Incoming>) -> Result<Answer, Infallible> {
        let (parts, body) = request.into_parts();
        let Ok(body) = body.collect().await else { return Ok(refusal(400, "IncompleteBody")) };
        let request = Request::from_parts(parts, body.to_bytes());
        lock(&self.asked).push(format!("{} {}", request.method(), request.uri().path()));
        while self.is_held(&request) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let fault = lock(&self.faults).pop_front();
        Ok(match fault {
            Some(Fault::Says(status, code)) => refusal(status, code),
            Some(Fault::Cut(at)) => {
                let (parts, body) = self.answer(&request).into_parts();
                let body = body.collect().await.map(|body| body.to_bytes()).unwrap_or_default();
                let length = body.len();
                let some = [Ok(Frame::data(body.slice(..at.min(length)))), Err(io::Error::other("cut"))];
                let mut answer = Response::from_parts(parts, StreamBody::new(stream::iter(some)).boxed());
                answer.headers_mut().insert("content-length", ok((length.max(at + 1)).to_string().parse(), "a length"));
                answer
            }
            None => self.answer(&request),
        })
    }

    /// Opens it. Where it is.
    pub fn open(self: &Arc<Self>) -> SocketAddr {
        let listener = ok(std::net::TcpListener::bind("127.0.0.1:0"), "a port");
        ok(listener.set_nonblocking(true), "a port");
        let at = ok(listener.local_addr(), "a port");
        let shop = self.clone();
        std::thread::spawn(move || {
            let runtime = ok(tokio::runtime::Builder::new_current_thread().enable_all().build(), "a runtime");
            runtime.block_on(async move {
                let listener = ok(tokio::net::TcpListener::from_std(listener), "a port");
                while let Ok((line, _)) = listener.accept().await {
                    let shop = shop.clone();
                    let service = service_fn(move |request| shop.clone().serve(request));
                    let http = hyper::server::conn::http1::Builder::new();
                    tokio::spawn(async move { http.serve_connection(TokioIo::new(line), service).await });
                }
            });
        });
        at
    }

    pub fn goes_wrong(&self, faults: &[Fault]) {
        lock(&self.faults).extend(faults);
        lock(&self.asked).clear();
    }

    /// The next `first` requests with this method for packs are answered, and those after them wait until
    /// it [goes on](Self::goes_on): so whoever sends them is on its way for as long as a test looks at it.
    pub fn holds(&self, method: Method, first: usize) {
        *lock(&self.held) = Some((method, first));
    }

    pub fn goes_on(&self) {
        *lock(&self.held) = None;
    }

    fn is_held(&self, request: &Request<Bytes>) -> bool {
        let mut held = lock(&self.held);
        let is_meant = |method: &Method| request.method() == method && request.uri().path().contains("/packs/");
        match &mut *held {
            Some((method, left)) if is_meant(method) => match left.checked_sub(1) {
                Some(rest) => {
                    *left = rest;
                    false
                }
                None => true,
            },
            _ => false,
        }
    }

    pub fn asked(&self) -> usize {
        lock(&self.asked).len()
    }
}

pub fn storage(at: SocketAddr, prefix: &str) -> BackupStorage {
    BackupStorage {
        endpoint: format!("http://{at}"),
        region: REGION.to_owned(),
        bucket: "bucket".to_owned(),
        prefix: prefix.to_owned(),
        access_key_id: KEY_ID.to_owned(),
        secret_access_key: Secret::new(SECRET.to_owned()),
        force_path_style: true,
    }
}

/// The parameters that every operation on the disks of an app has.
pub fn params(at: SocketAddr, set: &str) -> Value {
    let s = storage(at, &format!("apps/{set}/"));
    json!({
        "set_id": set,
        "storage": {
            "endpoint": s.endpoint, "region": s.region, "bucket": s.bucket, "prefix": s.prefix,
            "access_key_id": s.access_key_id, "secret_access_key": SECRET, "force_path_style": true
        },
        "encryption_key": KEY
    })
}
