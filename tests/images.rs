//! Images that come for sandboxes, with a real containerd and a registry that the test plays: one that takes more than an
//! image may, or that fills the disk, is given up on the way, one that nobody wants any more stops, and nothing stays of
//! either.
//!
//! Needs root and a containerd at `$OXA_TEST_CONTAINERD_SOCKET`, with `ctr` in `$OXA_TEST_SHIM_DIR`; ignored by default. CI
//! runs it as root (`.github/workflows/ci.yml`, "gVisor on a real kernel"), one test after the other.

mod common;
#[allow(dead_code)]
#[path = "common/node.rs"]
mod node;

use std::collections::{HashMap, HashSet};
use std::io::{self, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use node::{MIB, containerd, ok, setting};
use oxarium_node::config::Config;
use oxarium_node::metrics::{Disk, disk};
use oxarium_node::runtime::containerd::Containerd;
use oxarium_node::runtime::{Fetched, Puller, RuntimeDriver, RuntimeError};
use oxarium_node::sandbox::images::{Images, Room};
use oxarium_node::state::StateDir;
use oxarium_node::validate::ImageRef;
use serde_json::json;
use sha2::{Digest as _, Sha256};

const NAMESPACE: &str = "oxarium-images-test";
/// The container that they come for. Nobody makes it.
const CONTAINER: &str = "s-0193aaaa-0000-7000-8000-000000000001";
const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const PACKED: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
/// What an image may take in most of these tests, and more than any of them has.
const PLENTY: Fetched = Fetched { packed: 1024 * MIB, unpacked: 64 * 1024 * MIB, files: 10_000_000 };

/// What a registry sends of a layer when it has sent all that the layer has.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    Ends,
    /// Nothing more, and the connection stays.
    Waits,
    /// More, for as long as somebody takes it.
    GoesOn,
}

#[derive(Clone)]
struct Blob {
    media: &'static str,
    bytes: Arc<Vec<u8>>,
    /// What is said of its size.
    size: usize,
    then: Then,
}

impl Blob {
    fn whole(media: &'static str, bytes: Vec<u8>) -> Self {
        Self { media, size: bytes.len(), bytes: Arc::new(bytes), then: Then::Ends }
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", HEXLOWER.encode(&Sha256::digest(bytes)))
}

/// A registry on this machine, over plain HTTP.
struct Registry {
    host: String,
    blobs: Arc<Mutex<HashMap<String, Blob>>>,
}

impl Registry {
    fn start() -> Self {
        let listener = ok(TcpListener::bind("127.0.0.1:0"), "a port");
        let host = ok(listener.local_addr(), "a port").to_string();
        let blobs: Arc<Mutex<HashMap<String, Blob>>> = Arc::default();
        let all = blobs.clone();
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let all = all.clone();
                // Whoever goes away while it is answered has given up.
                thread::spawn(move || answer(client, &all));
            }
        });
        Self { host, blobs }
    }

    fn put(&self, digest: String, blob: Blob) {
        self.blobs.lock().unwrap_or_else(PoisonError::into_inner).insert(digest, blob);
    }

    /// An image with this one layer.
    fn image(&self, name: &str, layer: Blob) -> ImageRef {
        let whole = digest(&layer.bytes);
        let architecture = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
        // Only of a layer that is not packed is this what comes out. Nobody gets that far with the others.
        let rootfs = json!({ "type": "layers", "diff_ids": [&whole] });
        let config = json!({ "architecture": architecture, "os": "linux", "config": {}, "rootfs": rootfs }).to_string();
        let config = Blob::whole("application/vnd.oci.image.config.v1+json", config.into_bytes());
        let config_digest = digest(&config.bytes);
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": config.media, "digest": &config_digest, "size": config.size },
            "layers": [{ "mediaType": layer.media, "digest": &whole, "size": layer.size }]
        });
        let manifest = Blob::whole("application/vnd.oci.image.manifest.v1+json", manifest.to_string().into_bytes());
        let reference = format!("{}/{name}@{}", self.host, digest(&manifest.bytes));
        self.put(digest(&manifest.bytes), manifest);
        self.put(config_digest, config);
        self.put(whole, layer);
        ok(reference.parse(), "an image")
    }
}

fn answer(mut client: TcpStream, blobs: &Mutex<HashMap<String, Blob>>) -> io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte)?;
        head.extend(byte);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut words = head.split_whitespace();
    let (method, path) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
    let digest = path.rsplit('/').next().unwrap_or_default();
    let found = blobs.lock().unwrap_or_else(PoisonError::into_inner).get(digest).cloned();
    let Some(blob) = found else {
        return client.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    };
    let mut head = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nDocker-Content-Digest: {digest}\r\n", blob.media);
    if blob.then != Then::GoesOn {
        head += &format!("Content-Length: {}\r\n", blob.size);
    }
    client.write_all(format!("{head}Connection: close\r\n\r\n").as_bytes())?;
    if method == "HEAD" {
        return Ok(());
    }
    client.write_all(&blob.bytes)?;
    match blob.then {
        Then::Ends => Ok(()),
        Then::Waits => client.read(&mut byte).map(drop),
        Then::GoesOn => loop {
            client.write_all(&[0; 1 << 16])?;
        },
    }
}

/// How a file of so many bytes begins in a tar archive.
fn file(name: &str, bytes: u64) -> [u8; 512] {
    let mut head = [0; 512];
    let size = format!("{bytes:011o}");
    let fields = [(0, name), (100, "0000644"), (108, "0000000"), (116, "0000000"), (124, &size), (136, "00000000000")];
    // The sum is over the field that it goes to as well, which has blanks until then.
    let others = [(148, "        "), (156, "0"), (257, "ustar"), (263, "00")];
    for (at, text) in fields.into_iter().chain(others) {
        head[at..at + text.len()].copy_from_slice(text.as_bytes());
    }
    let sum: u32 = head.iter().map(|&byte| u32::from(byte)).sum();
    head[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    head
}

/// A layer with so many empty files.
fn files(count: u32) -> Blob {
    let mut tar: Vec<u8> = (0..count).flat_map(|n| file(&format!("many/{n}"), 0)).collect();
    tar.extend([0; 1024]);
    Blob::whole(TAR, tar)
}

/// One that weighs some megabytes and has a file of so many bytes in it, all of them zero.
fn zeros(folder: &Path, bytes: u64) -> Blob {
    let (head, layer) = (folder.join("head"), folder.join("layer"));
    ok(std::fs::write(&head, file("zeros", bytes)), "a layer");
    let packs = "{ cat \"$1\"; head -c \"$2\" /dev/zero; } | gzip -1 > \"$3\"";
    let mut shell = Command::new("sh");
    shell.args(["-c", packs, "sh"]).arg(&head).arg((bytes + 1024).to_string()).arg(&layer);
    assert!(ok(shell.status(), "gzip").success());
    Blob::whole(PACKED, ok(std::fs::read(&layer), "a layer"))
}

/// A containerd that belongs to this test alone, as an agent has it.
struct Server {
    config: Config,
    runtime: Arc<Containerd>,
    puller: Puller<Containerd>,
    registry: Registry,
    /// Where containerd keeps its images.
    images: PathBuf,
    folder: tempfile::TempDir,
}

impl Server {
    fn new() -> Self {
        common::init_logs();
        let folder = ok(tempfile::tempdir(), "a folder");
        let registry = Registry::start();
        let socket = setting("OXA_TEST_CONTAINERD_SOCKET", "/run/containerd/containerd.sock");
        let images = socket.parent().map(|own| own.join("root")).filter(|own| own.exists());
        let config = Config {
            state_dir: folder.path().join("state"),
            run_dir: folder.path().join("run"),
            log_dir: folder.path().join("log"),
            containerd_socket: socket,
            containerd_namespace: NAMESPACE.into(),
            insecure_registries: vec![registry.host.clone()],
            shim_search_path: vec![setting("OXA_TEST_SHIM_DIR", "/usr/local/bin")],
            ..Config::default()
        };
        let runtime = Arc::new(containerd(&config));
        let images = images.unwrap_or_else(|| config.disk_path.clone());
        Self { puller: Puller::new(runtime.clone()), config, runtime, registry, images, folder }
    }

    /// All that containerd has here.
    fn all(&self) -> String {
        let ctr = setting("OXA_TEST_SHIM_DIR", "/usr/local/bin").join("ctr");
        let ask = |what: &[&str]| {
            let mut ctr = Command::new(&ctr);
            ctr.arg("--address").arg(&self.config.containerd_socket).args(["-n", NAMESPACE]).args(what);
            let said = ok(ctr.output(), "ctr");
            assert!(said.status.success(), "{what:?}: {}", String::from_utf8_lossy(&said.stderr));
            format!("== {what:?}\n{}", String::from_utf8_lossy(&said.stdout))
        };
        let snapshots = ["snapshots", "--snapshotter", self.config.snapshotter.as_str(), "ls"];
        [&["content", "ls", "-q"][..], &snapshots, &["leases", "ls"], &["images", "ls", "-q"]].map(ask).concat()
    }

    fn disk(&self) -> Disk {
        disk(&self.images)
    }

    /// The share of the disk that is used when so many bytes more are.
    fn with(&self, bytes: u64) -> f64 {
        let now = self.disk();
        let all = now.free_bytes as f64 / (1.0 - now.used);
        now.used + bytes as f64 / all
    }

    /// What a sandbox with this image would have.
    fn for_sandboxes(&self, full: f64, most: Fetched) -> Images {
        let state = ok(StateDir::open(&self.config.state_dir), "the state");
        let room = Room { disk: self.images.clone(), full, unpacked: most.unpacked, files: most.files };
        Images::new(room, state)
    }

    async fn load(&self, full: f64, most: Fetched, image: &ImageRef) -> Result<(), RuntimeError> {
        let (images, began) = (self.for_sandboxes(full, most), Instant::now());
        let come = images.load(&self.puller, image, None, most.packed, CONTAINER).await;
        println!("{}: {come:?} after {} ms", image.as_str(), began.elapsed().as_millis());
        come
    }

    /// What a sandbox does at its end. Nothing stays but what was there `before`.
    async fn leaves(&self, before: &(String, Disk)) {
        ok(self.runtime.remove(CONTAINER, Duration::ZERO).await, "the container");
        let began = Instant::now();
        loop {
            let (all, disk) = (self.all(), self.disk());
            let bytes = before.1.free_bytes.saturating_sub(disk.free_bytes) / MIB;
            let files = before.1.free_files.saturating_sub(disk.free_files);
            if all == before.0 && bytes < 100 && files < 5000 {
                println!("  as before after {} ms, but for {bytes} MiB and {files} files", began.elapsed().as_millis());
                return;
            }
            assert!(began.elapsed() < Duration::from_secs(60), "{bytes} MiB, {files} files and {all}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn given_up(why: &str) -> Result<(), RuntimeError> {
    Err(RuntimeError::Invalid(why.to_owned()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and containerd: CI runs it as root"]
async fn an_image_that_takes_too_much_is_given_up_and_leaves_nothing() {
    let server = Server::new();
    let before = (server.all(), server.disk());
    let zeros = server.registry.image("zeros", zeros(server.folder.path(), 2048 * MIB));
    let most = Fetched { unpacked: 256 * MIB, ..PLENTY };
    assert_eq!(server.load(1.0, most, &zeros).await, given_up("image_too_large"));
    server.leaves(&before).await;

    let files = server.registry.image("files", files(100_000));
    let most = Fetched { files: 20_000, ..PLENTY };
    assert_eq!(server.load(1.0, most, &files).await, given_up("image_too_large"));
    server.leaves(&before).await;

    // The most of a layer that never comes to its end.
    let layer = Blob { size: 512 << 20, then: Then::Waits, ..Blob::whole(TAR, vec![7; 64 << 20]) };
    let heavy = server.registry.image("heavy", layer);
    let most = Fetched { packed: 32 * MIB, ..PLENTY };
    assert_eq!(server.load(1.0, most, &heavy).await, given_up("image_too_large"));
    server.leaves(&before).await;

    assert_eq!(server.load(server.with(512 * MIB), PLENTY, &zeros).await, given_up("disk_full"));
    server.leaves(&before).await;
    assert_eq!(server.load(server.disk().used - 0.01, PLENTY, &zeros).await, given_up("disk_full"));
    server.leaves(&before).await;

    // One that is there before anybody has looked at it. It weighs a little more than a million bytes.
    let quick = server.registry.image("quick", self::files(2_000));
    for most in [Fetched { files: 1_000, ..PLENTY }, Fetched { packed: 1_000_000, ..PLENTY }] {
        let began = Instant::now();
        assert_eq!(server.load(1.0, most, &quick).await, given_up("image_too_large"));
        println!("  given up after {} ms", began.elapsed().as_millis());
        assert!(!ok(server.runtime.image_ready(&quick).await, "the image"));
        server.leaves(&before).await;
    }

    // containerd takes no more of a layer than its size is said to be.
    let layer = Blob { size: 1000, then: Then::GoesOn, ..Blob::whole(TAR, vec![7; 1000]) };
    let more = server.load(1.0, PLENTY, &server.registry.image("more", layer)).await;
    assert!(matches!(&more, Err(RuntimeError::Image(why)) if why.contains("expected size")), "{more:?}");
    server.leaves(&before).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and containerd: CI runs it as root"]
async fn an_image_that_nobody_wants_any_more_stops_and_leaves_nothing() {
    let server = Server::new();
    let before = (server.all(), server.disk());
    let zeros = server.registry.image("zeros", zeros(server.folder.path(), 2048 * MIB));
    let unwanted = tokio::time::timeout(Duration::from_millis(900), server.load(1.0, PLENTY, &zeros)).await;
    assert!(unwanted.is_err(), "it was there too soon");
    let there = ok(server.runtime.fetched(CONTAINER).await, "what has come");
    assert!(there.packed > MIB && there.packed < 64 * MIB, "{there:?}");
    println!("  {there:?} is still there");
    // It does not go on by itself.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!ok(server.runtime.image_ready(&zeros).await, "the image"));
    server.leaves(&before).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and containerd: CI runs it as root"]
async fn an_image_that_is_there_belongs_to_no_container() {
    let server = Server::new();
    let before = (server.all(), server.disk());
    let image = server.registry.image("small", files(100));
    assert_eq!(server.load(1.0, PLENTY, &image).await, Ok(()));
    assert!(!server.all().contains(CONTAINER), "{}", server.all());
    ok(server.runtime.remove(CONTAINER, Duration::ZERO).await, "the container");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(ok(server.runtime.image_ready(&image).await, "the image"));
    // Not even a full disk needs a place for it any more.
    assert_eq!(server.load(0.0, PLENTY, &image).await, Ok(()));
    assert_eq!(ok(server.runtime.gc_images(&HashSet::new()).await, "the images"), 1);
    server.leaves(&before).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root and containerd: CI runs it as root"]
async fn an_image_goes_also_while_the_files_of_another_are_removed() {
    let server = Server::new();
    let before = (server.all(), server.disk());
    let (long, other) = (server.registry.image("a", files(60_000)), server.registry.image("b", files(10_000)));
    for image in [&long, &other] {
        assert_eq!(server.load(1.0, PLENTY, image).await, Ok(()));
    }
    let (full, began) = (server.disk().free_files, Instant::now());
    let wanted = HashSet::from([other.as_str().to_owned()]);
    assert_eq!(ok(server.runtime.gc_images(&wanted).await, "the first one"), 1);
    while server.disk().free_files < full + 1000 {
        assert!(began.elapsed() < Duration::from_secs(30), "its files stay");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    println!("  its files go after {} ms", began.elapsed().as_millis());
    assert_eq!(ok(server.runtime.gc_images(&HashSet::new()).await, "the other one"), 1);
    println!("  {} of them have gone by then", server.disk().free_files.saturating_sub(full));
    server.leaves(&before).await;
}
