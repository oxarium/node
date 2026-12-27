//! Builds on a real kernel: the whole agent against the fake control plane, with the builder's image as a release has
//! it. What a build finds outside of its server is in a network namespace, at a public address: a registry, and the
//! servers of a repository.
//!
//! - a repository becomes an app, over HTTPS with a token and over SSH with a key, and the next commit takes from the
//!   layer cache what has not changed;
//! - a step of a build finds nothing that opens the repository or the registry: in no file, no variable and no process;
//! - a build goes on while the agent restarts, and what it leaves behind arrives;
//! - what a project says in `oxarium.toml` is in its images and in what the control plane gets, and no secret is;
//! - a compose file of a repository says which images there are, and is read as somebody means it who develops with it;
//! - a service of a project keeps its disk: what its image has there is in it at first, the versions write to it one
//!   after the other, and nobody else stands still for its backup;
//! - a build finds a server that has made its certificates itself, and to which no DNS leads;
//! - a build that needs more memory or more time than it has says so.
//!
//! Needs what `containers.rs` needs, and Docker with `oxarium-builder:1` and `oxarium-static:1` (`images/*/build.sh`),
//! `git`, `curl`, `sshd` in /usr/sbin, and a kernel that forwards to everybody; ignored by default. CI runs it as root
//! (`.github/workflows/builds.yml`), one test after the other.

#[path = "common/bucket.rs"]
mod bucket;
mod common;
#[allow(dead_code)]
#[path = "common/node.rs"]
mod node;
#[allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
#[path = "../builder/tests/server/mod.rs"]
mod server;

use std::collections::BTreeSet;
use std::fs::File;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use nix::sched::{CloneFlags, setns};
use node::{MIB, Node, app, id, ok, setting, tcp};
use oxarium_node::runtime::RuntimeDriver;
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use serde_json::{Value, json};
use server::{AUTHOR, Https, Key, NAME, PASSWORD, Repository, Ssh, answer_of};
use tempfile::TempDir;

const NAMESPACE: &str = "oxa-internet";
const ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const REGISTRY: &str = "198.51.100.7:5000";
/// Where the images of the project lie.
const PREFIX: &str = "198.51.100.7:5000/p4k9x2m7qa";
const PUSH_TOKEN: &str = "opens-the-registry-7719";
const BUSYBOX: &str =
    "docker.io/library/busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";

fn docker(args: &[&str]) -> String {
    answer_of(Command::new("docker").args(args))
}

/// A registry at a public address, and room for other servers beside it.
struct Internet {
    /// The registry, at each address that it has.
    registry: Vec<Child>,
    dir: TempDir,
}

impl Internet {
    fn start() -> Self {
        // Of a test that broke off.
        Self::remove();
        for line in [
            "netns add oxa-internet",
            "link add oxa-internet type veth peer name eth0 netns oxa-internet",
            "address add 198.51.100.1/24 dev oxa-internet",
            "link set oxa-internet up",
            "-n oxa-internet address add 198.51.100.7/24 dev eth0",
            "-n oxa-internet link set eth0 up",
            "-n oxa-internet link set lo up",
            "-n oxa-internet route add default via 198.51.100.1",
        ] {
            answer_of(Command::new("ip").args(line.split(' ')));
        }
        let dir = ok(tempfile::tempdir(), "tempdir");
        let at = |name: &str| dir.path().join(name).display().to_string();
        let image = docker(&["create", "registry:3.1.4"]);
        docker(&["cp", &format!("{image}:/bin/registry"), &at("registry")]);
        docker(&["rm", &image]);
        let mut internet = Self { registry: Vec::new(), dir };
        internet.serve(&format!("{{ addr: \"{REGISTRY}\" }}"), &[&format!("http://{REGISTRY}/v2/")]);
        internet
    }

    /// Starts the registry at one more address, and waits until `curl` finds it there.
    fn serve(&mut self, http: &str, curl: &[&str]) {
        let at = |name: &str| self.dir.path().join(name).display().to_string();
        let settings = format!(
            "version: 0.1\nlog: {{ level: error }}\nhttp: {http}\n\
             storage: {{ filesystem: {{ rootdirectory: \"{}\" }} }}\n",
            at("images")
        );
        let file = at(&format!("registry-{}.yml", self.registry.len()));
        ok(std::fs::write(&file, settings), "the registry's settings");
        let mut registry = Command::new("ip");
        registry.args(["netns", "exec", NAMESPACE, &at("registry"), "serve", &file]);
        registry.env("OTEL_TRACES_EXPORTER", "none").stdin(Stdio::null()).stdout(Stdio::null());
        self.registry.push(ok(registry.spawn(), "the registry"));
        let began = Instant::now();
        while !ok(Command::new("curl").arg("-fsS").args(curl).status(), "curl").success() {
            assert!(began.elapsed() < Duration::from_secs(20), "the registry does not answer");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// The same registry over HTTPS, with the certificate of `server`. Says what it is called there.
    fn serve_as(&mut self, server: &Https) -> String {
        let file = |name: &str| server.ca().with_file_name(name).display().to_string();
        let http = format!(
            "{{ addr: \"{ADDRESS}:5443\", tls: {{ certificate: \"{}\", key: \"{}\" }} }}",
            file("cert.pem"),
            file("key.pem")
        );
        self.serve(&http, &["--cacert", &file("ca.pem"), &format!("https://{ADDRESS}:5443/v2/")]);
        format!("{NAME}:5443")
    }

    fn remove() {
        for line in ["link delete oxa-internet", "netns delete oxa-internet"] {
            let _ = Command::new("ip").args(line.split(' ')).stderr(Stdio::null()).status();
        }
    }

    /// A listener at the public address. It stays there, whoever uses it.
    fn listen(port: u16) -> TcpListener {
        let there = move || {
            let namespace = ok(File::open(format!("/run/netns/{NAMESPACE}")), "the namespace");
            ok(setns(namespace, CloneFlags::CLONE_NEWNET), "setns");
            ok(TcpListener::bind((ADDRESS, port)), "a listener")
        };
        std::thread::spawn(there).join().unwrap_or_else(|_| panic!("no listener"))
    }

    /// Puts an image that Docker has into the registry, and says where it is.
    fn publish(&self, image: &str, name: &str) -> String {
        let (archive, there) = (self.dir.path().join("image.tar"), format!("{REGISTRY}/{name}:1"));
        docker(&["tag", image, &there]);
        docker(&["save", "--output", &archive.display().to_string(), &there]);
        docker(&["rmi", &there]);
        let containerd = |args: &[&str]| {
            let mut ctr = Command::new(setting("OXA_TEST_SHIM_DIR", "/usr/local/bin").join("ctr"));
            ctr.arg("--address").arg(setting("OXA_TEST_CONTAINERD_SOCKET", "/run/containerd/containerd.sock"));
            answer_of(ctr.args(["--namespace", "oxarium-publish", "images"]).args(args))
        };
        containerd(&["import", "--no-unpack", &archive.display().to_string()]);
        containerd(&["push", "--plain-http", &there]);
        containerd(&["remove", "--sync", &there]);
        let kinds = "Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, \
                     application/vnd.docker.distribution.manifest.v2+json";
        let address = format!("http://{REGISTRY}/v2/{name}/manifests/1");
        let head = answer_of(Command::new("curl").args(["-fsSI", "-H", kinds, &address])).to_lowercase();
        let digest = head.lines().find_map(|line| line.strip_prefix("docker-content-digest: ")).map(str::trim);
        format!("{REGISTRY}/{name}@{}", digest.unwrap_or_else(|| panic!("no digest: {head}")))
    }

    fn busybox(&self) -> String {
        docker(&["pull", "--quiet", BUSYBOX]);
        self.publish(BUSYBOX, "busybox")
    }

    /// The builder of a release, except that everybody trusts the certificate of `server` there, and that the registry
    /// has none.
    fn builder(&self, server: &Https) -> String {
        let context = self.dir.path().join("builder");
        let recipe = format!(
            "FROM oxarium-builder:1\nENV OXARIUM_BUILD_HTTP_REGISTRIES={REGISTRY}\nCOPY ca.pem /ca.pem\n\
             RUN cat /ca.pem >> /etc/ssl/certs/ca-certificates.crt\n"
        );
        ok(std::fs::create_dir_all(&context), "a folder");
        ok(std::fs::copy(server.ca(), context.join("ca.pem")), "the certificate");
        ok(std::fs::write(context.join("Dockerfile"), recipe), "the Dockerfile");
        docker(&["build", "--quiet", "--tag", "oxarium-builder:test", &context.display().to_string()]);
        self.publish("oxarium-builder:test", "oxarium/builder")
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        for registry in &mut self.registry {
            let _ = registry.kill();
            let _ = registry.wait();
        }
        Self::remove();
    }
}

/// The `n`th build. The agent brings what it leaves behind.
fn build(n: u8, builder: &str, source: &Value, extra: &Value) -> Value {
    let mut spec = json!({
        "image": builder,
        "deployment_id": id("dddd", n),
        "source": source,
        "services": [],
        "build_env": {},
        "push": { "registry": REGISTRY, "repository_prefix": PREFIX, "username": "oxa-build", "token": PUSH_TOKEN },
        "cache": true,
        "static_base": null,
        "max_image_bytes": 1024 * MIB,
        "resources": { "cpu_millis": 2000, "memory_bytes": 1024 * MIB, "disk_bytes": 4096 * MIB, "pids": 512 },
        "weights": { "cpu": 10, "io": 10 },
        "timeout_s": 900
    });
    if let (Some(spec), Some(extra)) = (spec.as_object_mut(), extra.as_object()) {
        spec.extend(extra.clone());
    }
    json!({ "id": id("aaaa", n), "workload_id": id("5555", n), "generation": 1, "kind": "build",
            "desired_state": "running", "spec": spec })
}

impl Node {
    async fn with_registry() -> Self {
        Self::start_with(|config| {
            config.insecure_registries = vec![REGISTRY.to_owned()];
            config.log_chunk_seconds = 1;
        })
        .await
    }

    /// Waits for the end of build `n`, and returns what was reported of it.
    async fn built(&self, n: u8) -> Value {
        let over = || {
            let instance = self.reported("instances", &id("aaaa", n))?;
            (instance["state"] == "stopped" || instance["state"] == "failed").then_some(instance)
        };
        let instance = self.until(&format!("the end of build {n}"), 900, over).await;
        println!("== build {n}: {instance}");
        instance["build"].clone()
    }

    /// All that build `n` has said, as the control plane has it. For one that came to its end by itself.
    async fn said(&self, n: u8) -> String {
        let all = || {
            let lines = self.cp.log_lines(&id("aaaa", n)).ok()?;
            let lines: Vec<&str> = lines.iter().filter_map(|line| line["line"].as_str()).collect();
            lines.iter().any(|line| line.contains("with exit code")).then(|| lines.join("\n"))
        };
        let said = self.until(&format!("the log of build {n}"), 60, all).await;
        println!("== build {n} said:\n{said}");
        said
    }

    /// Nothing of these is in what the agent says and reports, nor what opens the repository in its files.
    fn keeps_to_itself(&self, secrets: &[String], opens: &[String]) {
        let report = self.cp.node(&self.id).and_then(|node| node.last_report).unwrap_or_default();
        none_of(secrets, &report.to_string());
        none_of(secrets, &common::captured_logs());
        assert_eq!(holds(secrets, &[&self.config.log_dir]), "");
        assert_eq!(holds(opens, &[&self.config.state_dir, &self.config.run_dir]), "");
    }

    /// The image of a service that a build has made.
    fn image(build: &Value, service: &str) -> String {
        let services = build["services"].as_array().cloned().unwrap_or_default();
        let made = services.iter().find(|made| made["name"] == service);
        let digest = made.and_then(|made| made["digest"].as_str()).unwrap_or_else(|| panic!("no {service}: {build}"));
        format!("{PREFIX}/{service}@{digest}")
    }

    /// Runs an image as instance `n`, and returns what it answers.
    async fn page(&self, n: u8, image: &str, port: u16) -> String {
        let health = json!({ "http_path": "/", "port": port, "interval_s": 2, "timeout_s": 2 });
        let health = json!({ "ports": tcp(port), "health": health, "stop_grace_s": 1 });
        self.set(vec![app(n, 1, image, &health)]);
        let instance = self.running(n, 1, 120).await;
        let address = instance["address"].as_str().unwrap_or_default();
        answer_of(Command::new("curl").args(["-fsS", &format!("http://{address}:{port}/")]))
    }
}

/// What is on the disk of all that lies below a folder, in MiB.
fn on_disk(folder: &Path) -> u64 {
    fn blocks(folder: &Path) -> u64 {
        let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
        entries
            .filter_map(|e| Some((e.metadata().ok()?, e.path())))
            .map(|(m, path)| m.blocks() + if m.is_dir() { blocks(&path) } else { 0 })
            .sum()
    }
    blocks(folder) / 2048
}

/// What a cgroup holds and could not give back, in MiB.
fn held(cgroup: &Path) -> u64 {
    let stat = std::fs::read_to_string(cgroup.join("memory.stat")).unwrap_or_default();
    let of = |name: &str| {
        let line = stat.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
        line.and_then(|n| n.parse::<u64>().ok()).unwrap_or_default()
    };
    (of("anon") + of("shmem") + of("kernel") - of("slab_reclaimable").min(of("kernel"))) >> 20
}

/// Builds the projects of `$PROJECTS`: repositories with a file `NAME.json` beside each, `{ fails, seen }`. Each gets
/// the first of `$SIZES` (MiB) that is enough, and is built once more after a small change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement"]
async fn measure_what_projects_need() {
    let folder = setting("PROJECTS", "source");
    let sizes = std::env::var("SIZES").unwrap_or_else(|_| "512 768 1536 3072".into());
    let sizes: Vec<u64> = sizes.split(' ').filter_map(|size| size.parse().ok()).collect();
    let mut names: Vec<String> = ok(std::fs::read_dir(&folder), "the projects")
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.strip_suffix(".json").map(str::to_owned))
        .collect();
    names.sort_unstable();
    let internet = Internet::start();
    let repository = Repository::new();
    let git = |args: &[&str]| repository.git(&[&["-c", "safe.directory=*"][..], args].concat());
    for name in &names {
        let source = folder.join(name).display().to_string();
        git(&["clone", "--quiet", "--bare", &source, &format!("served/{name}.git")]);
    }
    let https = Https::on(Internet::listen(443), &repository);
    let builder = internet.builder(&https);
    let static_base = internet.publish("oxarium-static:1", "oxarium/static");
    let node = Node::with_registry().await;
    let mut n = 0;
    for name in &names {
        let about = ok(std::fs::read(folder.join(format!("{name}.json"))), "what it expects");
        let about: Value = ok(serde_json::from_slice(&about), "what it expects");
        let fails = about["fails"].as_str().unwrap_or_default();
        let source = json!({ "type": "git", "clone_url": https.url(&format!("/open/{name}.git")) });
        let mut enough = None;
        let mut build_with = async |size: u64, what: &str| {
            n += 1;
            let prefix = format!("{REGISTRY}/{name}");
            let push = json!({ "registry": REGISTRY, "repository_prefix": prefix, "username": "oxa-build",
                               "token": PUSH_TOKEN });
            let more = json!({
                "static_base": static_base, "push": push, "build_env": about["seen"],
                "build_env_mark": "0123456789abcdef", "max_image_bytes": 4096 * MIB,
                "resources": { "cpu_millis": 2000, "memory_bytes": size * MIB, "disk_bytes": 12288 * MIB, "pids": 512 }
            });
            node.set(vec![build(n, &builder, &source, &more)]);
            let began = Instant::now();
            let (mut memory, mut disk, mut phases) = (0, 0, Vec::<(String, u64)>::new());
            let report = loop {
                assert!(began.elapsed() < Duration::from_secs(1200), "{name} does not end");
                let cgroup = node.runtime.cgroup_dir(&format!("i-{}-g1", id("aaaa", n))).unwrap_or_default();
                memory = memory.max(held(&cgroup));
                disk = disk.max(on_disk(&node.config.build_dir));
                if let Some(instance) = node.reported("instances", &id("aaaa", n)) {
                    let phase = instance["build"]["phase"].as_str().unwrap_or_default();
                    if !phase.is_empty() && phases.last().is_none_or(|(last, _)| last != phase) {
                        phases.push((phase.to_owned(), began.elapsed().as_secs()));
                    }
                    if instance["state"] == "stopped" || instance["state"] == "failed" {
                        break instance["build"].clone();
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            };
            let seconds = began.elapsed().as_secs();
            let detail = report["failure_detail"].as_str().unwrap_or_default().to_owned();
            let refused = !fails.is_empty() && detail.contains(fails);
            let end = match report["failure"].as_str() {
                None => "built".to_owned(),
                Some(_) if refused => "refused as it should be".to_owned(),
                Some(failure) => format!("{failure} ({})", detail.replace('\n', " / ")),
            };
            let images: Vec<String> = report["services"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|service| {
                    let size = service["image_bytes"].as_u64().unwrap_or_default() >> 20;
                    format!("{} {} {size} MiB port {}", service["name"], service["framework"], service["port"])
                })
                .collect();
            println!(
                "project: {name} | {what} | {size} MiB | {end} | {seconds} s | held {memory} MiB | disk {disk} MiB | \
                 {phases:?} | {}",
                images.join(", ")
            );
            let good = report["failure"].is_null();
            if !good && !refused {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let lines = node.cp.log_lines(&id("aaaa", n)).unwrap_or_default();
                let lines: Vec<&str> = lines.iter().filter_map(|line| line["line"].as_str()).collect();
                println!("== the last it said:\n{}\n== {report}", lines[lines.len().saturating_sub(60)..].join("\n"));
            }
            let first = report["services"][0].clone();
            node.set(vec![]);
            let left = || std::fs::read_dir(&node.config.build_dir).map_or(0, Iterator::count);
            node.until("nothing of it is left on the disk", 120, || (left() == 0).then_some(())).await;
            (good, refused, first)
        };
        for size in &sizes {
            let (good, refused, first) = build_with(*size, "first").await;
            if good {
                enough = Some((*size, first));
            }
            if good || refused {
                break;
            }
        }
        let Some((size, first)) = enough else { continue };
        let image = |first: &Value| {
            let of = |field: &str| first[field].as_str().unwrap_or_default().to_owned();
            format!("{REGISTRY}/{name}/{}@{}", of("name"), of("digest"))
        };
        // As the image of a server is fetched: the next step of this try runs it.
        docker(&["pull", "--quiet", &image(&first)]);
        docker(&["tag", &image(&first), &format!("tried-{name}")]);
        let work = format!("work-{name}");
        git(&["clone", "--quiet", &format!("served/{name}.git"), &work]);
        let readme = repository.work().with_file_name(&work).join("README.md");
        let text = std::fs::read_to_string(&readme).unwrap_or_default();
        ok(std::fs::write(&readme, text + "\na small change\n"), "README.md");
        git(&["-C", &work, "add", "--all"]);
        git(&["-C", &work, "commit", "--quiet", "-m", "a small change"]);
        git(&["-C", &work, "push", "--quiet", "origin", "HEAD"]);
        build_with(size, "again").await;
    }
    node.end().await;
}

/// Not one of these may be in there.
fn none_of(secrets: &[String], text: &str) {
    for secret in secrets {
        assert!(!text.contains(secret.as_str()), "{secret} was said");
    }
}

/// The files below these folders that have one of them in it.
fn holds(secrets: &[String], folders: &[&Path]) -> String {
    let mut grep = Command::new("grep");
    grep.args(["--recursive", "--files-with-matches", "--fixed-strings", "--no-messages"]);
    for secret in secrets {
        grep.args(["-e", secret]);
    }
    let found = ok(grep.args(folders).output(), "grep");
    String::from_utf8_lossy(&found.stdout).into_owned()
}

fn basic(user: &str, password: &str) -> String {
    BASE64.encode(format!("{user}:{password}").as_bytes())
}

/// A step of a build. It looks for what stands (backwards) in /backwards wherever it can look, and says where it was. It
/// writes it down itself, to show that it would find it, and leaves nothing of it in the image.
const LOOKS: &str = r#"
rev /backwards > /planted
places=$(awk '$3 !~ /^(proc|sysfs|cgroup|cgroup2|devpts|mqueue)$/ { print $2 }' /proc/mounts)
find / $places -xdev -type f 2>/dev/null | sort -u | while read -r file; do
  if grep -qFf /planted "$file" 2>/dev/null; then echo "looks: in the file $file"; fi
done
if env | grep -qFf /planted; then echo "looks: in a variable"; fi
for process in /proc/[0-9]*; do
  for part in environ cmdline root/run/oxarium/build/spec.json root/workspace/.oxarium/status.json; do
    if grep -qFf /planted "$process/$part" 2>/dev/null; then echo "looks: in $process/$part"; fi
  done
  for part in root/run/oxarium/build root/workspace; do
    if [ -e "$process/$part" ]; then echo "looks: there is $process/$part"; fi
  done
  echo "sees: $(tr '\0' ' ' < "$process/cmdline")"
done
echo "sees: that is all"
rm /planted
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs what containers.rs needs, Docker with the images of builds, git and sshd: CI runs it as root"]
async fn a_repository_becomes_an_app_and_no_step_sees_what_opens_it() {
    let internet = Internet::start();
    let (own, key) = (Key::new("ed25519"), Key::new("ed25519"));
    let private = key.private();
    let mut opens = vec![PASSWORD.to_owned(), basic("ayu", PASSWORD)];
    opens.extend(private.lines().filter(|line| line.len() >= 16 && !line.starts_with('-')).map(str::to_owned));
    let secrets = [opens.clone(), vec![PUSH_TOKEN.to_owned(), basic("oxa-build", PUSH_TOKEN)]].concat();

    let repository = Repository::new();
    let recipe = format!(
        "FROM {}\nCOPY looks.sh backwards /\nRUN sh /looks.sh\nCOPY index.html /www/\nUSER 10001\nEXPOSE 8080\n\
         CMD [\"httpd\", \"-f\", \"-p\", \"8080\", \"-h\", \"/www\"]\n",
        internet.busybox()
    );
    repository.write("Dockerfile", &recipe);
    repository.write("looks.sh", LOOKS);
    let backwards: Vec<String> = secrets.iter().map(|secret| secret.chars().rev().collect()).collect();
    repository.write("backwards", &(backwards.join("\n") + "\n"));
    repository.write("index.html", "of the first commit");
    let first = repository.commit("A first page");
    repository.push("main");
    let https = Https::on(Internet::listen(443), &repository);
    let ssh = Ssh::on(Internet::listen(22), &repository, &own, &key);
    let builder = internet.builder(&https);

    let mut node = Node::with_registry().await;
    let source = json!({ "type": "git", "clone_url": https.url("/closed/app.git"), "username": "ayu",
                         "token": PASSWORD });
    node.set(vec![build(1, &builder, &source, &json!({}))]);
    let report = node.built(1).await;
    let said = node.said(1).await;
    assert_eq!((&report["phase"], &report["failure"]), (&json!("done"), &Value::Null));
    let took = json!({ "sha": first, "branch": "main", "message": "A first page", "author": AUTHOR, "host_key": null });
    assert_eq!(report["source"], took);
    let found = |word: &str| -> Vec<String> {
        said.lines().filter_map(|line| line.split_once(word)).map(|(_, what)| what.trim().to_owned()).collect()
    };
    // It would have found it, and there was nothing else.
    assert_eq!(found(" looks: "), ["in the file /planted"]);
    let sees = found(" sees: ");
    assert!(sees.last().is_some_and(|last| last == "that is all"), "{sees:?}");
    assert!(sees.iter().all(|process| !process.contains("oxarium") && !process.contains("buildkit")), "{sees:?}");
    none_of(&secrets, &said);
    assert!(node.cp.artifacts(&id("dddd", 1)).is_some_and(|archive| !archive.is_empty()));
    assert_eq!(node.page(2, &Node::image(&report, "web"), 8080).await, "of the first commit");

    // The next commit comes over SSH, from a server that nobody knows yet, and the agent ends meanwhile.
    repository.write("index.html", "of the second commit");
    let second = repository.commit("A second page");
    repository.push("main");
    let source = json!({ "type": "git", "clone_url": ssh.url, "branch": "main", "expected": second,
                         "ssh": { "private_key": private, "host_keys": null } });
    node.set(vec![build(3, &builder, &source, &json!({}))]);
    node.until("its source is there", 120, || {
        let build = node.reported("instances", &id("aaaa", 3))?["build"].clone();
        (build["source"]["sha"].is_string() && build["phase"] != "fetching").then_some(())
    })
    .await;
    node.keeps_to_itself(&secrets, &opens);
    node.restart().await;
    let report = node.built(3).await;
    let said = node.said(3).await;
    assert_eq!((&report["phase"], &report["failure"]), (&json!("done"), &Value::Null));
    assert_eq!((&report["source"]["sha"], &report["source"]["host_key"]), (&json!(second), &json!(own.public())));
    assert!(said.contains(" CACHED") && !said.contains(" looks: "), "the step was run once more");
    none_of(&secrets, &said);
    node.keeps_to_itself(&secrets, &opens);
    assert!(node.cp.artifacts(&id("dddd", 3)).is_some_and(|archive| !archive.is_empty()));
    assert_eq!(node.page(4, &Node::image(&report, "web"), 8080).await, "of the second commit");
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs what containers.rs needs, Docker with the images of builds, git and sshd: CI runs it as root"]
async fn what_a_project_says_in_its_file_is_in_its_images_and_no_secret_is() {
    const MARKER: &str = "of-the-build-93ab";
    const OTHER: &str = "nobody-listed-it-1b2c";
    const PUBLIC: &str = "https://everybody-reads-it.test";
    let internet = Internet::start();
    let repository = Repository::new();
    // One service of files, and one that only the file knows. Quotes and a comma: its command arrives as one.
    repository.write(
        "oxarium.toml",
        "[services.web]\nroot = \"site\"\n\n[services.api]\nkind = \"api\"\nroot = \"services/api\"\n\
         start = \"node src/index.js --greeting 'hello, builder'\"\nport = 9000\nbuild_env = [\"SITE_MARKER\"]\n\n\
         [database]\nmigrations = \"db/migrations\"\nseed = \"db/seed.sql\"\n",
    );
    repository.write("site/index.html", "a page of files");
    repository.write(
        "services/api/package.json",
        r#"{ "name": "api", "version": "1.0.0", "private": true, "scripts": { "build": "node build.js" } }"#,
    );
    repository.write(
        "services/api/build.js",
        "const { SITE_MARKER, OTHER_VARIABLE, VITE_ADDRESS } = process.env;\n\
         const long = (value) => (value || '').length;\n\
         console.log('it builds for', VITE_ADDRESS, 'with', SITE_MARKER, 'and', OTHER_VARIABLE);\n\
         const built = { marker: long(SITE_MARKER), other: long(OTHER_VARIABLE), address: VITE_ADDRESS };\n\
         require('fs').writeFileSync('built.json', JSON.stringify(built));\n",
    );
    repository.write(
        "services/api/src/index.js",
        "const built = require('../built.json');\n\
         const answer = JSON.stringify({ said: process.argv.slice(2), built, uid: process.getuid() });\n\
         require('http').createServer((req, res) => res.end(answer)).listen(process.env.PORT);\n",
    );
    repository.write("db/migrations/0001_a.sql", "create table a (id int primary key);\n");
    repository.write("db/migrations/0002_b.sql", "alter table a add column b text;\n");
    repository.write("db/seed.sql", "insert into a values (1, 'x');\n");
    repository.commit("A site and its API");
    repository.push("main");
    let https = Https::on(Internet::listen(443), &repository);
    let builder = internet.builder(&https);
    let static_base = internet.publish("oxarium-static:1", "oxarium/static");

    let node = Node::with_registry().await;
    let source = json!({ "type": "git", "clone_url": https.url("/closed/app.git"), "username": "ayu",
                         "token": PASSWORD });
    // The file lists a variable that this build does not see: it ends before its first step, and says which.
    let more = json!({ "static_base": static_base, "build_env": { "OTHER_VARIABLE": OTHER, "VITE_ADDRESS": PUBLIC },
                       "build_env_mark": "0123456789abcdef", "build_env_unseen": ["SITE_MARKER", "STRIPE_SECRET_KEY"] });
    node.set(vec![build(4, &builder, &source, &more)]);
    let report = node.built(4).await;
    assert_eq!((&report["phase"], &report["failure"]), (&json!("detecting"), &json!("build_env_missed")));
    let of = |name: &str| {
        let services = report["services"].as_array().cloned().unwrap_or_default();
        services.into_iter().find(|service| service["name"] == name).unwrap_or_default()
    };
    assert_eq!((&of("api")["build_env"], &of("web")["build_env"]), (&json!(["SITE_MARKER"]), &Value::Null));
    assert!(report["failure_detail"].as_str().is_some_and(|why| why.contains("SITE_MARKER")), "{report}");
    let said = node.said(4).await;
    assert!(!said.contains("it builds for") && !said.contains("buildkitd: "), "a step has run");

    // The control plane shows it, and begins once more. Every service sees all that a build gets.
    let more = json!({ "static_base": static_base, "build_env_mark": "fedcba9876543210",
                       "build_env": { "SITE_MARKER": MARKER, "OTHER_VARIABLE": OTHER, "VITE_ADDRESS": PUBLIC },
                       "build_env_unseen": ["STRIPE_SECRET_KEY"] });
    node.set(vec![build(1, &builder, &source, &more)]);
    let report = node.built(1).await;
    let said = node.said(1).await;
    assert_eq!((&report["phase"], &report["failure"]), (&json!("done"), &Value::Null));
    let ports = report["services"].as_array().into_iter().flatten().map(|service| service["port"].clone());
    assert_eq!(ports.collect::<Vec<_>>(), [json!(9000), json!(8080)]);
    assert!(said.contains(&format!("it builds for {PUBLIC} with ")), "what every visitor can read is not hidden");
    let archive = internet.dir.path().join("artifacts.tar.zst");
    ok(std::fs::write(&archive, node.cp.artifacts(&id("dddd", 1)).unwrap_or_default()), "the archive");
    let list = answer_of(Command::new("tar").arg("-tf").arg(&archive));
    let mut list: Vec<&str> = list.lines().collect();
    list.sort_unstable();
    let expected = ["migrations/0001_a.sql", "migrations/0002_b.sql", "oxarium.toml", "result.json", "seed.sql"];
    assert_eq!(list, expected);

    assert_eq!(node.page(2, &Node::image(&report, "web"), 8080).await, "a page of files");
    let answer = node.page(3, &Node::image(&report, "api"), 9000).await;
    let answer: Value = ok(serde_json::from_str(&answer), &answer);
    let built = json!({ "marker": MARKER.len(), "other": OTHER.len(), "address": PUBLIC });
    assert_eq!(answer, json!({ "said": ["--greeting", "hello, builder"], "built": built, "uid": 10001 }));

    // Neither the log nor the layers and the configuration of an image that the agent has fetched.
    let secrets = [PASSWORD, PUSH_TOKEN, MARKER, OTHER].map(str::to_owned);
    none_of(&secrets, &said);
    let images = setting("OXA_TEST_CONTAINERD_SOCKET", "/run/containerd/containerd.sock").with_file_name("root");
    assert!(images.is_dir(), "{} has the images", images.display());
    assert_eq!(holds(&secrets, &[&images]), "");
    node.keeps_to_itself(&secrets, &secrets[..1]);
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs what containers.rs needs, Docker with the images of builds, git and sshd: CI runs it as root"]
async fn a_compose_file_says_which_images_there_are() {
    const ANSWER: &str = "nobody-else-knows-it-5d11";
    let internet = Internet::start();
    let busybox = internet.busybox();
    let repository = Repository::new();
    // Its author develops in `web`, with the folder over that of the image.
    repository.write(
        "docker-compose.yml",
        r#"services:
  web:
    build: { context: ./web, target: dev }
    volumes: ["./web:/www"]
    ports: ["8080:8080"]
  api:
    build: { context: ./api, args: { SAYS: "of an argument" } }
    environment: ["KEY=${API_KEY:?}"]
    ports: ["9000:9000"]
  jobs:
    build: { context: ./api, args: { SAYS: "of an argument" } }
    command: sleep 1000
  cache:
    image: redis:8-alpine
    volumes: ["./cache.conf:/etc/cache.conf:ro"]
"#,
    );
    repository.write(
        "web/Dockerfile",
        &format!(
            "FROM {busybox} AS base\nWORKDIR /www\nFROM base AS dev\nCMD [\"sh\", \"-c\", \"exit 1\"]\n\
             FROM base\nCOPY . .\nEXPOSE 8080\nCMD [\"httpd\", \"-f\", \"-p\", \"8080\"]\n"
        ),
    );
    repository.write("web/index.html", "as it was built");
    repository.write(
        "api/Dockerfile",
        &format!(
            "FROM {busybox}\nARG SAYS\nRUN mkdir /www && echo \"$SAYS\" > /www/index.html\nVOLUME /kept\nEXPOSE 9000\n\
             CMD [\"httpd\", \"-f\", \"-p\", \"9000\", \"-h\", \"/www\"]\n"
        ),
    );
    repository.write("cache.conf", "maxmemory 64mb\n");
    repository.commit("Several services");
    repository.push("main");
    let https = Https::on(Internet::listen(443), &repository);
    let builder = internet.builder(&https);
    let node = Node::with_registry().await;
    let source = json!({ "type": "git", "clone_url": https.url("/open/app.git") });
    let gathered = |n: u8| -> Value {
        let archive = internet.dir.path().join("compose.tar.zst");
        ok(std::fs::write(&archive, node.cp.artifacts(&id("dddd", n)).unwrap_or_default()), "the archive");
        let file = answer_of(Command::new("tar").arg("-xOf").arg(&archive).arg("compose.json"));
        ok(serde_json::from_str(&file), "compose.json")
    };

    // Nobody has said what runs here: one of its apps, or all that the file lists.
    node.set(vec![build(1, &builder, &source, &json!({}))]);
    let report = node.built(1).await;
    assert_eq!(report["failure"], "detection_failed", "{report}");
    let apps = report["choice"]["apps"].as_array().into_iter().flatten().map(|app| app["name"].clone());
    assert_eq!(apps.collect::<Vec<_>>(), ["api", "web"]);
    let offer = &report["choice"]["compose"];
    assert_eq!(offer["file"], "docker-compose.yml", "{report}");
    let listed = json!([
        { "name": "web", "built": true, "started": true },
        { "name": "api", "built": true, "started": true },
        { "name": "jobs", "built": true, "started": true },
        { "name": "cache", "image": "redis:8-alpine", "started": true }
    ]);
    assert_eq!(offer["services"], listed);
    assert_eq!(gathered(1)["file"], "docker-compose.yml");

    // Somebody chose the file, and has not answered what it asks.
    let chosen = json!({ "compose": { "file": "docker-compose.yml" } });
    node.set(vec![build(2, &builder, &source, &chosen)]);
    let report = node.built(2).await;
    assert_eq!(report["failure"], "config_invalid", "{report}");
    assert_eq!(report["failure_detail"], "docker-compose.yml needs a value for API_KEY");

    let mut answered = chosen;
    answered["build_env"] = json!({ "API_KEY": ANSWER });
    node.set(vec![build(3, &builder, &source, &answered)]);
    let report = node.built(3).await;
    let said = node.said(3).await;
    assert_eq!((&report["phase"], &report["failure"]), (&json!("done"), &Value::Null));
    let images = report["services"].as_array().into_iter().flatten().map(|made| (&made["name"], &made["port"]));
    assert_eq!(images.collect::<Vec<_>>(), [(&json!("web"), &json!(8080)), (&json!("api"), &json!(9000))]);
    // What the control plane reads the file with once more.
    let all = gathered(3);
    let builds = &all["builds"];
    assert_eq!((&builds["web"]["stage"], &builds["web"]["left_out"]), (&json!(""), &json!(["/www"])), "{builds}");
    assert_eq!((&builds["api"]["image"], &builds["jobs"]["image"]), (&json!("api"), &json!("api")));
    let config = &builds["jobs"]["config"];
    assert_eq!((&config["volumes"], &config["ports"]), (&json!(["/kept"]), &json!([9000])), "{builds}");
    assert_eq!(all["files"]["cache.conf"]["text"], "maxmemory 64mb\n");
    none_of(&[ANSWER.to_owned()], &format!("{all}{said}"));

    assert_eq!(node.page(4, &Node::image(&report, "web"), 8080).await, "as it was built");
    assert_eq!(node.page(5, &Node::image(&report, "api"), 9000).await.trim(), "of an argument");
    node.end().await;
}

/// It writes to its disk all the time, says there when it begins, and takes three seconds for its end.
const KEEPS: &str = r#"
cd /data
echo "$WORD begins" >> log
rm -f parts/gone
trap 'for n in 1 2 3; do echo "$WORD ends" >> log; sleep 1; done; exit 0' TERM
httpd -f -p "$PORT" -h /www &
while :; do n=$((n + 1)); echo $n > now; done
"#;

/// Instance `n` of service `of` of a project's own code, as the control plane sends one that has a disk: it is in no
/// stack, and has no name of its own.
fn with_a_disk(n: u8, of: u8, image: &str, word: &str) -> Value {
    let health = json!({ "http_path": "/", "port": 8080, "interval_s": 2, "timeout_s": 2, "failure_threshold": 3,
                         "start_timeout_s": 60 });
    let service = json!({ "id": id("5555", of), "environment_id": id("eeee", 1), "deployment_id": id("dddd", n),
                          "kind": "web" });
    let fields = json!({
        "env": { "PORT": "8080" },
        "secret_env": { "WORD": word },
        "ports": tcp(8080),
        "health": health,
        "stop_grace_s": 10,
        "service": service,
        "volumes": [{ "id": id("cccc", of), "path": "/data", "read_only": false, "copy": true }]
    });
    app(n, 1, image, &fields)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs what containers.rs needs, Docker with the images of builds, git and sshd: CI runs it as root"]
async fn a_service_of_a_project_keeps_its_disk_from_one_version_to_the_next() {
    let internet = Internet::start();
    let repository = Repository::new();
    let recipe = format!(
        "FROM {}\nCOPY keeps.sh /\nCOPY index.html /www/\n\
         RUN mkdir -p /data/parts && echo 'of the image' | tee /data/parts/kept > /data/parts/gone \\\n\
         && chown -R 10001:10002 /data && chmod 750 /data /data/parts && chmod 600 /data/parts/*\n\
         USER 10001\nEXPOSE 8080\nCMD [\"sh\", \"/keeps.sh\"]\n",
        internet.busybox()
    );
    repository.write("Dockerfile", &recipe);
    repository.write("keeps.sh", KEEPS);
    repository.write("index.html", "a page");
    repository.commit("A service that writes");
    repository.push("main");
    let https = Https::on(Internet::listen(443), &repository);
    let builder = internet.builder(&https);
    let node = Node::with_registry().await;
    let source = json!({ "type": "git", "clone_url": https.url("/open/app.git"), "branch": "main" });
    node.set(vec![build(9, &builder, &source, &json!({}))]);
    let image = Node::image(&node.built(9).await, "web");

    // Beside it a service with another disk, and one without any.
    let mut without = with_a_disk(3, 3, &image, "three");
    without["spec"]["volumes"] = json!([]);
    let others = [with_a_disk(2, 2, &image, "two"), without];
    let with_others = |own: Value| {
        let mut all = others.to_vec();
        all.push(own);
        all
    };
    node.set(with_others(with_a_disk(1, 1, &image, "one")));
    for n in 1..=3 {
        node.running(n, 1, 120).await;
    }
    let disk = node.data(1);
    for (path, mode) in [("", 0o4_0750), ("parts", 0o4_0750), ("parts/kept", 0o10_0600)] {
        let found = ok(std::fs::metadata(disk.join(path)), path);
        assert_eq!((found.uid(), found.gid(), found.mode()), (10001, 10002, mode), "/data/{path} of the image");
    }

    // The kernel says of each container when it stops and when it goes on.
    let told = ok(inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC), "inotify");
    let watched = [1, 2, 3].map(|n| {
        let cgroup = node.runtime.cgroup_dir(&format!("i-{}-g1", id("aaaa", n))).unwrap_or_default();
        ok(inotify::add_watch(&told, cgroup.join("cgroup.events"), WatchFlags::MODIFY), "a watch")
    });
    let shop = Arc::new(bucket::Shop::default());
    let mut order = bucket::params(shop.open(), &id("5e75", 1));
    order["backup_id"] = json!(id("bbbb", 1));
    order["why"] = json!("night");
    order["disks"] = json!([{ "name": "data", "volume_id": id("cccc", 1) }]);
    order["keep"] = json!({ "days": 40_000, "weeks": 4 });
    let saved = node.ended(1, "disks.backup", order).await;
    assert_eq!(saved["result"]["whole"], json!(true), "{saved}");
    let mut stood = BTreeSet::new();
    let mut buffer = [MaybeUninit::uninit(); 4096];
    let mut events = inotify::Reader::new(&told, &mut buffer);
    while let Ok(event) = events.next() {
        stood.insert(event.wd());
    }
    assert_eq!(stood, BTreeSet::from([watched[0]]), "only the one that writes to that disk: {saved}");

    // The next version of it is another instance, and the first one leaves for it.
    node.set(with_others(with_a_disk(4, 1, &image, "four")));
    node.running(4, 1, 60).await;
    let log = ok(std::fs::read_to_string(disk.join("log")), "what they have said");
    assert_eq!(log, "one begins\none ends\none ends\none ends\nfour begins\n", "one after the other");
    // What the image has there does not come once more.
    assert!(disk.join("parts/kept").exists() && !disk.join("parts/gone").exists(), "as the first one has left it");
    node.end().await;
}

/// As on a server at home: it has made its certificates itself, and nobody but it knows where its names lead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs what containers.rs needs, Docker with the images of builds, git and sshd: CI runs it as root"]
async fn a_server_with_certificates_of_its_own_is_found() {
    let mut internet = Internet::start();
    let repository = Repository::new();
    repository.write("Dockerfile", "FROM scratch\nCOPY README.md /\nCMD [\"/README.md\"]\n");
    repository.commit("A page");
    repository.push("main");
    let https = Https::on(Internet::listen(443), &repository);
    let registry = internet.serve_as(&https);
    // This builder is as it was released: nothing in it knows of the server.
    let builder = internet.publish("oxarium-builder:1", "oxarium/builder");
    let node = Node::with_registry().await;
    let source = json!({ "type": "git", "clone_url": format!("https://{NAME}/open/app.git") });
    let mut more = json!({
        "ca": ok(std::fs::read_to_string(https.ca()), "the certificate"),
        "hosts": { (NAME): ADDRESS.to_string() },
        "push": { "registry": registry, "repository_prefix": format!("{registry}/p4k9x2m7qa"),
                  "username": "oxa-build", "token": PUSH_TOKEN }
    });
    node.set(vec![build(1, &builder, &source, &more)]);
    let report = node.built(1).await;
    assert_eq!((&report["phase"], &report["failure"]), (&json!("done"), &Value::Null));
    assert!(report["services"][0]["image_bytes"].as_u64().is_some_and(|bytes| bytes > 0), "{report}");
    let said = node.said(1).await;
    assert!(said.contains("service web: layer cache exported"), "the cache goes the same way");

    // Without its certificate the same server is a stranger.
    more["ca"] = Value::Null;
    node.set(vec![build(2, &builder, &source, &more)]);
    let report = node.built(2).await;
    let why = report["failure_detail"].as_str().unwrap_or_default();
    assert!(why.starts_with(&format!("the certificate of {NAME} is none that can be trusted")), "{report}");
    node.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs what containers.rs needs, Docker with the images of builds, git and sshd: CI runs it as root"]
async fn a_build_that_needs_more_than_it_has_says_so() {
    let internet = Internet::start();
    let busybox = internet.busybox();
    let repository = Repository::new();
    let steps = [
        ("eats", "awk 'BEGIN { s = \"x\"; while (1) s = s s }'"),
        ("writes", "dd if=/dev/zero of=/large bs=1M count=3000"),
        ("sleeps", "sleep 3600"),
    ];
    for (branch, step) in steps {
        repository.write("Dockerfile", &format!("FROM {busybox}\nRUN {step}\n"));
        repository.commit(branch);
        repository.push(branch);
    }
    let https = Https::on(Internet::listen(443), &repository);
    let builder = internet.builder(&https);
    let node = Node::with_registry().await;
    let source = |branch: &str| json!({ "type": "git", "clone_url": https.url("/open/app.git"), "branch": branch });
    let little = json!({ "cpu_millis": 1500, "memory_bytes": 512 * MIB, "disk_bytes": 1024 * MIB, "pids": 300 });
    node.set(vec![build(1, &builder, &source("eats"), &json!({ "resources": little }))]);
    let report = node.built(1).await;
    assert_eq!(report["failure"], "build_out_of_memory", "{report}");
    node.set(vec![build(2, &builder, &source("writes"), &json!({ "resources": little }))]);
    let report = node.built(2).await;
    assert_eq!(report["failure"], "build_failed", "{report}");
    assert!(report["failure_detail"].as_str().is_some_and(|why| why.contains("no space left")), "{report}");

    node.set(vec![build(3, &builder, &source("sleeps"), &json!({ "resources": little, "timeout_s": 60 }))]);
    node.until("its step runs", 60, || {
        let build = node.reported("instances", &id("aaaa", 3))?["build"].clone();
        (build["phase"] == "building").then_some(())
    })
    .await;
    let cgroup = node.runtime.cgroup_dir(&format!("i-{}-g1", id("aaaa", 3))).unwrap_or_default();
    let set = |file: &str| std::fs::read_to_string(cgroup.join(file)).unwrap_or_default().trim().to_owned();
    // The kernel tells at its limit. Its files have 32 MiB above that then, and one that writes faster than the disk as
    // much again.
    let high = set("memory.high");
    assert!([512, 544].map(|mib| (mib * MIB).to_string()).contains(&high), "memory.high: {high}");
    for (file, value) in [
        ("memory.max", (576 * MIB).to_string()),
        ("memory.swap.max", "0".into()),
        ("memory.oom.group", "1".into()),
        ("pids.max", "300".into()),
        ("cpu.max", "150000 100000".into()),
        ("cpu.weight", "10".into()),
    ] {
        assert_eq!(set(file), value, "{file}");
    }
    let report = node.built(3).await;
    assert_eq!((&report["failure"], &report["source"]["branch"]), (&json!("build_timeout"), &json!("sleeps")));
    node.set(vec![]);
    let left = || std::fs::read_dir(&node.config.build_dir).map_or(0, Iterator::count);
    node.until("nothing of them is left on the disk", 60, || (left() == 0).then_some(())).await;
    node.end().await;
}
