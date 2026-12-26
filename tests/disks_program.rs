//! `oxarium-node disks` as the agent runs it, without its container: an order on the standard input, a
//! socket where somebody answers for the agent, and a bucket.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::fmt::{Display, Write as _};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use futures_util::stream;
use http::{Method, Request, Response};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use oxarium_node::disks::bucket::{Bucket, Limits};
use oxarium_node::disks::order::{CHECK, Order, Outcome, Places, RESTORE, Reply, Say};
use oxarium_node::disks::store::{Body, Store};
use oxarium_node::postgres::spec::BackupStorage;
use oxarium_node::secret::Secret;
use ring::{digest, hmac};
use serde_json::{Value, json};

const MIB: usize = 1 << 20;
const REGION: &str = "eu-test-1";
const KEY_ID: &str = "AKTEST";
const SECRET: &str = "a/secret+of=the-bucket";
const SET: &str = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";

fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

/// Content that does not get smaller.
fn noise(seed: u64, length: usize) -> Vec<u8> {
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
enum Fault {
    /// An answer that says no.
    Says(u16, &'static str),
    /// The connection ends after so many bytes of the answer's body.
    Cut(usize),
}

/// A bucket as S3 has it, as far as anybody here asks for it.
#[derive(Default)]
struct Shop {
    objects: Mutex<BTreeMap<String, Bytes>>,
    faults: Mutex<VecDeque<Fault>>,
    /// Methods and paths, one for each request.
    asked: Mutex<Vec<String>>,
    without_ranges: bool,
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
    fn open(self: &Arc<Self>) -> SocketAddr {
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

    fn goes_wrong(&self, faults: &[Fault]) {
        lock(&self.faults).extend(faults);
        lock(&self.asked).clear();
    }

    fn asked(&self) -> usize {
        lock(&self.asked).len()
    }
}

fn storage(at: SocketAddr, prefix: &str) -> BackupStorage {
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

fn names(bucket: &Bucket) -> Vec<(String, u64)> {
    let mut names = Vec::new();
    ok(bucket.list(&mut |name, bytes| names.push((name.to_owned(), bytes))), "a listing");
    names
}

#[test]
fn a_bucket_keeps_what_it_is_given() {
    for without_ranges in [false, true] {
        let shop = Arc::new(Shop { without_ranges, ..Shop::default() });
        lock(&shop.objects).insert("elsewhere/1".to_owned(), Bytes::from("not ours"));
        let bucket = ok(Bucket::new(&storage(shop.open(), "apps/1/"), Limits::default()), "a bucket");
        assert!(names(&bucket).is_empty());
        let content = noise(1, 3 * MIB + 5);
        let mut file = ok(tempfile::tempfile(), "a file");
        ok(file.write_all(&content), "a file");
        // Longer than what is stored of it.
        ok(file.write_all(b"more"), "a file");
        ok(bucket.put("large", Body::File(&file, content.len() as u64)), "a file");
        ok(bucket.put("empty", Body::Bytes(b"")), "nothing");
        for n in 0..5 {
            ok(bucket.put(&format!("packs/{n}"), Body::Bytes(&noise(n, 100))), "some bytes");
        }
        let expected = [("empty", 0), ("large", content.len() as u64)].map(|(name, bytes)| (name.to_owned(), bytes));
        let packs = (0..5).map(|n| (format!("packs/{n}"), 100));
        assert_eq!(names(&bucket), expected.into_iter().chain(packs).collect::<Vec<_>>());
        for (from, length) in [(0, 10), (MIB + 1, 2 * MIB), (0, content.len()), (content.len() - 3, 100), (9 * MIB, 1)]
        {
            let mut out = b"before".to_vec();
            ok(bucket.get("large", from as u64, length, &mut out), "a part");
            let end = content.len().min(from + length);
            assert_eq!(out, [b"before", &content[from.min(end)..end]].concat(), "{from}, {length}");
        }
        let missing = bucket.get("nothing", 0, 10, &mut Vec::new()).map_err(|e| e.kind());
        assert_eq!(missing, Err(io::ErrorKind::NotFound));
        let all: Vec<String> = names(&bucket).into_iter().map(|(name, _)| name).chain(["gone".to_owned()]).collect();
        ok(bucket.delete(&all), "all of them");
        assert_eq!(lock(&shop.objects).keys().collect::<Vec<_>>(), ["elsewhere/1"]);
    }
}

#[test]
fn a_bucket_that_stumbles_is_asked_again() {
    let shop = Arc::new(Shop::default());
    let bucket = ok(Bucket::new(&storage(shop.open(), "apps/1/"), Limits::default()), "a bucket");
    let content = noise(2, 200_000);
    shop.goes_wrong(&[Fault::Says(503, "SlowDown"), Fault::Says(429, "")]);
    ok(bucket.put("one", Body::Bytes(&content)), "a third try");
    assert_eq!(shop.asked(), 3);
    shop.goes_wrong(&[Fault::Cut(70_000), Fault::Says(500, "InternalError")]);
    let mut out = Vec::new();
    ok(bucket.get("one", 1000, 150_000, &mut out), "a third try");
    assert!(out == content[1000..151_000], "what came of the first try is not in it");
    assert_eq!(shop.asked(), 3);
    shop.goes_wrong(&[Fault::Cut(20)]);
    assert_eq!(names(&bucket), [("one".to_owned(), 200_000)]);
    // Those are answers, and asking again would not give another one.
    for (status, code, kind, text) in [
        (403, "AccessDenied", io::ErrorKind::PermissionDenied, "403 AccessDenied No & no"),
        (404, "NoSuchBucket", io::ErrorKind::PermissionDenied, "404 NoSuchBucket No & no"),
        (507, "InsufficientStorage", io::ErrorKind::StorageFull, "507 InsufficientStorage No & no"),
    ] {
        shop.goes_wrong(&[Fault::Says(status, code)]);
        let refused = bucket.put("two", Body::Bytes(b"x")).map_err(|e| (e.kind(), e.to_string()));
        assert_eq!(refused, Err((kind, text.to_owned())));
        assert_eq!(shop.asked(), 1);
    }
    // Another key than the bucket's.
    let other = BackupStorage { secret_access_key: Secret::new("another".to_owned()), ..storage(shop.open(), "a/") };
    let refused = ok(Bucket::new(&other, Limits::default()), "a bucket").list(&mut |_, _| {});
    assert_eq!(refused.map_err(|e| e.kind()), Err(io::ErrorKind::PermissionDenied));
}

#[test]
fn a_bucket_gets_no_more_than_its_limit() {
    let shop = Arc::new(Shop::default());
    let limits = Limits { sent: Some(4 * MIB as u64), received: Some(8 * MIB as u64) };
    let bucket = ok(Bucket::new(&storage(shop.open(), "apps/1/"), limits), "a bucket");
    let content = noise(3, 4 * MIB);
    let since = std::time::Instant::now();
    ok(bucket.put("one", Body::Bytes(&content)), "some bytes");
    let sent = since.elapsed().as_secs_f64();
    ok(bucket.get("one", 0, content.len(), &mut Vec::new()), "some bytes");
    let received = since.elapsed().as_secs_f64() - sent;
    println!("{sent:.2} s and {received:.2} s");
    assert!((0.85..3.0).contains(&sent) && (0.4..2.0).contains(&received), "{sent} s and {received} s");
}

/// Answers for the agent, and notes what it hears.
struct Agent {
    socket: PathBuf,
    heard: Arc<Mutex<Vec<Say>>>,
}

impl Agent {
    /// `restarts`: so often the line ends instead of an answer, and somebody else listens after that.
    fn new(dir: &Path, restarts: usize) -> Self {
        let (socket, heard) = (dir.join("socket"), Arc::new(Mutex::new(Vec::new())));
        let restarts = Arc::new(Mutex::new(restarts));
        let listener = ok(UnixListener::bind(&socket), "a socket");
        let of = heard.clone();
        std::thread::spawn(move || {
            for line in listener.incoming() {
                let Ok(line) = line else { return };
                let (heard, restarts) = (of.clone(), restarts.clone());
                std::thread::spawn(move || Self::hear(&line, &heard, &restarts));
            }
        });
        Self { socket, heard }
    }

    fn hear(line: &UnixStream, heard: &Mutex<Vec<Say>>, restarts: &Mutex<usize>) {
        for text in BufReader::new(line).lines() {
            let Ok(text) = text else { return };
            let say: Say = ok(serde_json::from_str(&text), &text);
            let reply = match &say {
                Say::StandStill => Reply { for_ms: 10_000, stood_still: false },
                Say::GoOn => Reply { for_ms: 0, stood_still: true },
                Say::Progress(_) => {
                    lock(heard).push(say);
                    continue;
                }
            };
            lock(heard).push(say);
            {
                let mut left = lock(restarts);
                if *left > 0 {
                    *left -= 1;
                    return;
                }
            }
            let mut to = line;
            ok(writeln!(to, "{}", ok(serde_json::to_string(&reply), "a reply")), "a reply");
        }
    }
}

/// An app with two disks, and the bucket for its backups.
struct World {
    temp: tempfile::TempDir,
    shop: Arc<Shop>,
    at: SocketAddr,
}

impl World {
    fn new() -> Self {
        let shop = Arc::new(Shop::default());
        let world = Self { temp: ok(tempfile::tempdir(), "a directory"), at: shop.open(), shop };
        for disk in ["disks/db", "disks/files"] {
            ok(fs::create_dir_all(world.path(disk)), "a disk");
        }
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    /// Runs the program with an operation's parameters. What it says, and its log.
    fn run(&self, kind: &str, more: Value, disks: &str, agent: &Agent) -> (Outcome, String) {
        let s = storage(self.at, &format!("apps/{SET}/"));
        let mut params = json!({
            "set_id": SET,
            "storage": {
                "endpoint": s.endpoint, "region": s.region, "bucket": s.bucket, "prefix": s.prefix,
                "access_key_id": s.access_key_id, "secret_access_key": SECRET, "force_path_style": true
            },
            "encryption_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
        });
        let volume = |name: &str, n| json!({ "name": name, "volume_id": format!("0193aaaa-bbbb-7ccc-8ddd-{n:012}") });
        if kind != CHECK {
            params["disks"] = json!([volume("files", 1), volume("db", 2)]);
        }
        for (name, value) in more.as_object().into_iter().flatten() {
            params[name] = value.clone();
        }
        let order = ok(Order::parse(kind, &params), "an order");
        let disk = |disk: &oxarium_node::disks::order::Volume| self.path(disks).join(&disk.name);
        let places = Places {
            disks: order.disks.iter().map(disk).collect(),
            work: self.path("work"),
            agent: agent.socket.clone(),
            reserve_bytes: 0,
        };
        let input = self.path("order");
        ok(fs::write(&input, &*order.write(&places)), "the order");
        let mut program = Command::new(env!("CARGO_BIN_EXE_oxarium-node"));
        let input = ok(File::open(&input), "the order");
        let program = program.arg("disks").env_clear().stdin(input).stdout(Stdio::piped()).stderr(Stdio::piped());
        let output = ok(program.output(), "the program");
        let (text, log) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        let outcome: Outcome = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}\n{log}"));
        assert_eq!(output.status.success(), matches!(outcome, Outcome::Done(_)));
        assert!(!text.contains(SECRET) && !log.contains(SECRET));
        (outcome, log.into_owned())
    }

    fn done(&self, kind: &str, more: Value, disks: &str, agent: &Agent) -> Value {
        match self.run(kind, more, disks, agent) {
            (Outcome::Done(result), _) => result,
            (Outcome::Failed(why), log) => panic!("{kind}: {why}\n{log}"),
        }
    }
}

fn backup(n: u32) -> Value {
    json!({ "backup_id": format!("0193f5a0-1c2d-7e3f-8a4b-{n:012}"), "why": "night", "keep": { "days": 40_000, "weeks": 4 } })
}

/// The whole way: twice into the bucket, checked there, and back onto new disks.
#[test]
fn the_program_does_what_its_order_says() {
    let world = World::new();
    let agent = Agent::new(world.temp.path(), 0);
    // At the pace of the storage that takes more than a second.
    let (db, picture) = (noise(4, 5 * MIB), noise(5, 50 * MIB));
    ok(fs::write(world.path("disks/db/data"), &db), "a file");
    ok(fs::write(world.path("disks/files/picture"), &picture), "a file");
    let first = world.done("disks.backup", backup(1), "disks", &agent);
    assert_eq!((&first["whole"], &first["bytes"]), (&json!(true), &json!(55 * MIB)), "{first}");
    assert!(first.get("packs").is_none() && first["trees"].as_array().is_some_and(|trees| trees.len() == 2));
    assert_eq!(first["backups"].as_array().map(Vec::len), Some(1));
    ok(fs::write(world.path("disks/files/note"), "new"), "a file");
    let second = world.done("disks.backup", backup(2), "disks", &agent);
    assert!(second["new_bytes"].as_u64().is_some_and(|bytes| bytes < 5000), "{second}");
    let stored: usize = lock(&world.shop.objects).values().map(Bytes::len).sum();
    assert_eq!(second["stored_bytes"], json!(stored));
    let known: Vec<&Value> = second["backups"].as_array().into_iter().flatten().map(|b| &b["id"]).collect();
    assert_eq!(known, [&first["id"], &second["id"]]);

    let found = world.done(CHECK, json!({ "newest": true }), "", &agent);
    assert_eq!((&found["backup_id"], &found["damaged"]), (&second["id"], &json!([])), "{found}");
    assert!(found["bytes_read"].as_u64().is_some_and(|bytes| bytes > 55 * MIB as u64));

    for disk in ["new/db", "new/files"] {
        ok(fs::create_dir_all(world.path(disk)), "a disk");
    }
    let restored = world.done(RESTORE, json!({ "backup_id": first["id"] }), "new", &agent);
    assert_eq!((&restored["files"], &restored["disks"]), (&json!(2), &json!(["db", "files"])), "{restored}");
    assert!(ok(fs::read(world.path("new/db/data")), "a file") == db);
    assert!(ok(fs::read(world.path("new/files/picture")), "a file") == picture);
    assert!(!world.path("new/files/note").exists());
    // What is there already is nobody's to write over.
    let (again, _) = world.run(RESTORE, json!({ "newest": true }), "new", &agent);
    assert!(matches!(&again, Outcome::Failed(why) if why.starts_with("not_empty: ")), "{again:?}");
    let heard = lock(&agent.heard);
    let far = |say: &Say| matches!(say, Say::Progress(point) if point.done_bytes > 0);
    println!("{} times it said how far it was: {heard:?}", heard.len());
    assert!(heard.iter().any(far));
}

/// Somebody writes all the time, and the agent goes away while the app is to stand still.
#[test]
fn the_app_stands_still_when_it_must_and_the_agent_may_go_away() {
    let world = World::new();
    let agent = Agent::new(world.temp.path(), 1);
    ok(fs::write(world.path("disks/db/data"), noise(6, MIB)), "a file");
    let (log, enough) = (world.path("disks/files/log"), Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let writer = std::thread::spawn({
        let enough = enough.clone();
        move || {
            let mut log = ok(File::create(log), "a file");
            while !enough.load(std::sync::atomic::Ordering::Relaxed) {
                ok(log.write_all(b"one more line\n"), "a line");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    });
    let done = world.done("disks.backup", backup(1), "disks", &agent);
    enough.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(writer.join().is_ok());
    assert_eq!(done["whole"], json!(true), "{done}");
    let heard: Vec<Say> = lock(&agent.heard).iter().filter(|say| !matches!(say, Say::Progress(_))).cloned().collect();
    assert_eq!(heard, [Say::StandStill, Say::StandStill, Say::GoOn], "the first one had no answer");
}

#[test]
fn what_went_wrong_has_a_name() {
    let world = World::new();
    let agent = Agent::new(world.temp.path(), 0);
    ok(fs::write(world.path("disks/db/data"), noise(7, MIB)), "a file");
    let why = |outcome: &Outcome| match outcome {
        Outcome::Failed(why) => why.split(':').next().unwrap_or_default().to_owned(),
        Outcome::Done(result) => panic!("{result}"),
    };
    let (none, _) = world.run(CHECK, json!({ "newest": true }), "", &agent);
    assert_eq!(why(&none), "no_backup");
    world.shop.goes_wrong(&[Fault::Says(403, "InvalidAccessKeyId")]);
    let (refused, _) = world.run("disks.backup", backup(1), "disks", &agent);
    assert_eq!(why(&refused), "storage_refused");
    world.done("disks.backup", backup(2), "disks", &agent);
    let (other, _) = world.run(
        CHECK,
        json!({ "newest": true, "encryption_key": "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=" }),
        "",
        &agent,
    );
    assert_eq!(why(&other), "wrong_key");
}
