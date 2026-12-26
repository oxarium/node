//! `oxarium-node disks` as the agent runs it, without its container: an order on the standard input, a
//! socket where somebody answers for the agent, and a bucket.

#[path = "common/bucket.rs"]
mod bucket;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use bytes::Bytes;
use oxarium_node::disks::bucket::{Bucket, Limits};
use oxarium_node::disks::dump::About;
use oxarium_node::disks::order::{CHECK, Failed, Order, Outcome, Places, RESTORE, Reply, Say};
use oxarium_node::disks::store::{Body, Store};
use oxarium_node::postgres::spec::BackupStorage;
use oxarium_node::secret::Secret;
use serde_json::{Value, json};

use bucket::{Fault, SECRET, Shop, lock, noise, ok, params, storage};

const MIB: usize = 1 << 20;
const SET: &str = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b";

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
    databases: Arc<Databases>,
}

/// Whoever has the other ends of the pipes.
#[derive(Default)]
struct Databases {
    dir: PathBuf,
    content: Mutex<BTreeMap<String, Vec<u8>>>,
    at_work: Mutex<Option<JoinHandle<()>>>,
    asked: Mutex<usize>,
}

impl Databases {
    fn dump(self: &Arc<Self>, name: &str) -> Reply {
        let Some(content) = lock(&self.content).get(name).cloned() else {
            let failed = Failed { name: name.to_owned(), why: "nobody knows it".to_owned() };
            return Reply { failed: Some(failed), ..Reply::default() };
        };
        // Somebody reads there already, or this would wait.
        let mut pipe = ok(File::options().write(true).open(self.dir.join(name)), "a pipe");
        let about = About { server_version: 180_004, bytes: content.len() as u64, ..About::default() };
        let work = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            ok(pipe.write_all(&content), "a dump");
        });
        *lock(&self.at_work) = Some(work);
        Reply { about: serde_json::to_value(about).ok(), ..Reply::default() }
    }

    fn fill(self: &Arc<Self>, name: &str) -> Reply {
        let (this, name) = (self.clone(), name.to_owned());
        let work = std::thread::spawn(move || {
            // Whoever writes has to wait for that.
            std::thread::sleep(Duration::from_millis(100));
            let mut content = Vec::new();
            ok(ok(File::open(this.dir.join(&name)), "a pipe").read_to_end(&mut content), "a dump");
            lock(&this.content).insert(format!("new {name}"), content);
        });
        *lock(&self.at_work) = Some(work);
        Reply::default()
    }

    /// The first time nobody knows.
    fn end(&self) -> Reply {
        let mut asked = lock(&self.asked);
        *asked += 1;
        if *asked % 2 == 1 {
            return Reply { not_yet: true, ..Reply::default() };
        }
        let work = lock(&self.at_work).take();
        assert!(work.is_some_and(|work| work.join().is_ok()));
        Reply::default()
    }
}

impl Agent {
    /// `restarts`: so often the line ends instead of an answer, and somebody else listens after that.
    fn new(dir: &Path, restarts: usize) -> Self {
        let (socket, heard) = (dir.join("socket"), Arc::new(Mutex::new(Vec::new())));
        let databases = Arc::new(Databases { dir: dir.join("pipes"), ..Databases::default() });
        let restarts = Arc::new(Mutex::new(restarts));
        let listener = ok(UnixListener::bind(&socket), "a socket");
        let of = (heard.clone(), databases.clone());
        std::thread::spawn(move || {
            for line in listener.incoming() {
                let Ok(line) = line else { return };
                let ((heard, databases), restarts) = (of.clone(), restarts.clone());
                std::thread::spawn(move || Self::hear(&line, &heard, &databases, &restarts));
            }
        });
        Self { socket, heard, databases }
    }

    fn hear(line: &UnixStream, heard: &Mutex<Vec<Say>>, databases: &Arc<Databases>, restarts: &Mutex<usize>) {
        for text in BufReader::new(line).lines() {
            let Ok(text) = text else { return };
            let say: Say = ok(serde_json::from_str(&text), &text);
            let reply = match &say {
                Say::StandStill => Reply { for_ms: 10_000, ..Reply::default() },
                Say::GoOn => Reply { stood_still: true, ..Reply::default() },
                Say::Dump { name } => databases.dump(name),
                Say::Fill { name, .. } => databases.fill(name),
                Say::Dumped { .. } | Say::Filled { .. } => databases.end(),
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
        for disk in ["disks/db", "disks/files", "pipes"] {
            ok(fs::create_dir_all(world.path(disk)), "a disk");
        }
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    /// Runs the program with an operation's parameters. What it says, and its log.
    fn run(&self, kind: &str, more: Value, disks: &str, agent: &Agent) -> (Outcome, String) {
        let mut params = params(self.at, SET);
        let volume = |name: &str, n| json!({ "name": name, "volume_id": format!("0193aaaa-bbbb-7ccc-8ddd-{n:012}") });
        if kind != CHECK {
            params["disks"] = json!([volume("files", 1), volume("db", 2)]);
        }
        for (name, value) in more.as_object().into_iter().flatten() {
            params[name] = value.clone();
        }
        let order = ok(Order::parse(kind, &params), "an order");
        let disk = |disk: &oxarium_node::disks::order::Volume| self.path(disks).join(&disk.name);
        let pipe = |database: &oxarium_node::disks::order::Database| {
            let pipe = self.path("pipes").join(&database.name);
            let _ = fs::remove_file(&pipe);
            ok(nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU), "a pipe");
            pipe
        };
        let places = Places {
            disks: order.disks.iter().map(disk).collect(),
            databases: order.databases.iter().map(pipe).collect(),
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
    assert_eq!(first["backups"][0]["disks"], json!(["db", "files"]));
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

/// Databases go through pipes, one after the other, and whoever has their other ends takes his time.
#[test]
fn databases_go_through_their_pipes() {
    let world = World::new();
    let agent = Agent::new(world.temp.path(), 0);
    let of = |name: &str, n: u32| json!({ "name": name, "instance_id": "0193aaaa-bbbb-7ccc-8ddd-0000000000d1", "database": format!("a_{n:08}") });
    let more = |more: Value| {
        let mut all = json!({ "databases": [of("db", 1), of("queue", 2)] });
        for (name, value) in more.as_object().into_iter().flatten() {
            all[name] = value.clone();
        }
        all
    };
    let (db, queue) = (noise(8, 9 * MIB), noise(9, 10));
    lock(&agent.databases.content).insert("db".to_owned(), db.clone());
    let (none, _) = world.run("disks.backup", more(backup(1)), "disks", &agent);
    assert_eq!(none, Outcome::Failed("database: the database queue: nobody knows it".to_owned()));
    lock(&agent.databases.content).insert("queue".to_owned(), queue.clone());
    ok(fs::write(world.path("disks/db/data"), b"on a disk"), "a file");
    let done = world.done("disks.backup", more(backup(2)), "disks", &agent);
    let trees = done["trees"].as_array().into_iter().flatten().map(|tree| (&tree["kind"], &tree["name"]));
    let expected = [("disk", "db"), ("disk", "files"), ("postgres", "db"), ("postgres", "queue")];
    let expected = expected.map(|(kind, name)| (json!(kind), json!(name)));
    assert_eq!(trees.collect::<Vec<_>>(), expected.iter().map(|(kind, name)| (kind, name)).collect::<Vec<_>>());
    let known = &done["backups"][0];
    assert_eq!((&known["disks"], &known["databases"]), (&json!(["db", "files"]), &json!(["db", "queue"])));

    for disk in ["new/db", "new/files"] {
        ok(fs::create_dir_all(world.path(disk)), "a disk");
    }
    let restored = world.done(RESTORE, more(json!({ "newest": true })), "new", &agent);
    assert_eq!((&restored["disks"], &restored["databases"]), (&json!(["db", "files"]), &json!(["db", "queue"])));
    assert_eq!(restored["files"], json!(1), "of the disks");
    let content = lock(&agent.databases.content);
    assert!(content["new db"] == db && content["new queue"] == queue);
    let heard = lock(&agent.heard);
    let fill = heard.iter().find_map(|say| match say {
        Say::Fill { name, was, about } if name == "queue" => Some((was.clone(), about["bytes"].clone())),
        _ => None,
    });
    assert_eq!(fill, Some(("a_00000002".to_owned(), json!(10))));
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
