//! A repository by its address: the builder itself, as the agent starts it, and a Git server of this test's own, over
//! HTTPS and over SSH. Nothing listens anywhere but on the loopback.
//!
//! They need `git`, and `sshd` in /usr/sbin (openssh-server). No repository here has anything that a build knows what to
//! do with: one that has got its source ends with `detection_failed`, before BuildKit would be needed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use serde_json::{Value, json};
use tempfile::TempDir;

const AUTHOR: &str = "Ayu Lestari";
const PASSWORD: &str = "a password of two-5512 words";

// ----------------------------------------------------------------- the servers

/// What `program` answers. It has to succeed.
fn answer_of(program: &mut Command) -> String {
    let output = program.output().unwrap();
    assert!(output.status.success(), "{program:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// A repository, and the work tree of whoever pushes to it.
struct Repository(TempDir);

impl Repository {
    /// With one commit on `main`.
    fn new() -> Self {
        let repository = Self(tempfile::tempdir().unwrap());
        repository.git(&["init", "--quiet", "--bare", "-b", "main", "served/app.git"]);
        repository.git(&["init", "--quiet", "-b", "main", "work"]);
        repository.commit("first");
        repository.push("main");
        repository
    }

    fn served(&self) -> PathBuf {
        self.0.path().join("served")
    }

    fn git(&self, args: &[&str]) -> String {
        let mut git = Command::new("git");
        git.args(args).current_dir(self.0.path()).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        for who in ["AUTHOR", "COMMITTER"] {
            git.env(format!("GIT_{who}_NAME"), AUTHOR).env(format!("GIT_{who}_EMAIL"), "ayu@example.com");
        }
        answer_of(&mut git)
    }

    /// A commit that is not pushed yet. Its only file says which one it is.
    fn commit(&self, message: &str) -> String {
        std::fs::write(self.0.path().join("work/README.md"), message).unwrap();
        self.git(&["-C", "work", "add", "README.md"]);
        self.git(&["-C", "work", "commit", "--quiet", "-m", message]);
        self.git(&["-C", "work", "rev-parse", "HEAD"])
    }

    fn push(&self, branch: &str) {
        self.git(&["-C", "work", "push", "--quiet", "../served/app.git", &format!("HEAD:refs/heads/{branch}")]);
    }
}

/// Serves a repository over HTTPS: at /open, at /closed for whoever knows the password, and at two addresses that are
/// not its own any more.
struct Https {
    port: u16,
    /// Holds its certificate.
    dir: TempDir,
    /// What was asked for, and with which `Authorization`.
    seen: Arc<Mutex<Vec<String>>>,
}

/// ring, as in the builder.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl Https {
    fn of(repository: &Repository) -> Self {
        let own = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::try_from(own.signing_key.serialize_der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![own.cert.der().clone()], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Self { port, dir: tempfile::tempdir().unwrap(), seen: Arc::default() };
        std::fs::write(server.ca(), own.cert.pem()).unwrap();
        let (tls, seen, root) = (Arc::new(tls), server.seen.clone(), repository.served());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (tls, seen, root) = (tls.clone(), seen.clone(), root.clone());
                std::thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(tls).unwrap();
                    let stream = BufReader::new(rustls::StreamOwned::new(connection, stream));
                    // Whoever does not trust the certificate has gone.
                    let _ = serve(stream, &root, port, &seen);
                });
            }
        });
        server
    }

    fn ca(&self) -> PathBuf {
        self.dir.path().join("ca.pem")
    }

    fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.port)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    fn build(&self, source: Value) -> Built {
        build(source, Some(&self.ca()))
    }
}

type Tls = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

/// One request of a connection, and its answer.
fn serve(mut stream: BufReader<Tls>, root: &Path, port: u16, seen: &Mutex<Vec<String>>) -> std::io::Result<()> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head)? == 0 {
            return Ok(());
        }
    }
    let header = |name: &str| {
        let value = |line: &str| {
            line.split_once(": ").filter(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.to_owned())
        };
        head.lines().find_map(value).unwrap_or_default()
    };
    let mut body = vec![0; header("content-length").parse().unwrap_or(0)];
    stream.read_exact(&mut body)?;
    let asked: Vec<&str> = head.split(' ').collect();
    let (path, query) = asked[1].split_once('?').unwrap_or((asked[1], ""));
    seen.lock().unwrap().push(format!("{path} {}", header("authorization")));

    let sent_on = |to: &str| ("302 Found".to_owned(), format!("Location: {to}?{query}\r\n"), Vec::new());
    let (_, place, rest) = {
        let mut parts = path.splitn(3, '/');
        (parts.next(), parts.next().unwrap_or_default(), parts.next().unwrap_or_default())
    };
    let is_known = header("authorization") == format!("Basic {}", BASE64.encode(format!("ayu:{PASSWORD}").as_bytes()));
    let (status, headers, content) = match place {
        // As GitLab does it.
        "moved" => sent_on(&format!("https://127.0.0.1:{port}/open/{}", rest.replacen("app/", "app.git/", 1))),
        "away" => {
            let (other, rest) = rest.split_once('/').unwrap();
            sent_on(&format!("https://127.0.0.1:{other}/open/{rest}"))
        }
        "closed" if !is_known => {
            ("401 Unauthorized".to_owned(), "WWW-Authenticate: Basic realm=\"git\"\r\n".to_owned(), Vec::new())
        }
        "open" | "closed" => {
            let mut backend = Command::new("git")
                .arg("http-backend")
                .env("GIT_PROJECT_ROOT", root)
                .env("GIT_HTTP_EXPORT_ALL", "1")
                .env("PATH_INFO", format!("/{rest}"))
                .env("QUERY_STRING", query)
                .env("REQUEST_METHOD", asked[0])
                .env("CONTENT_TYPE", header("content-type"))
                .env("CONTENT_LENGTH", header("content-length"))
                .env("HTTP_CONTENT_ENCODING", header("content-encoding"))
                .env("GIT_PROTOCOL", header("git-protocol"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            backend.stdin.take().unwrap().write_all(&body)?;
            let answer = backend.wait_with_output()?.stdout;
            let end = answer.windows(4).position(|bytes| bytes == b"\r\n\r\n").unwrap();
            let headers = String::from_utf8(answer[..end + 2].to_vec()).unwrap();
            let status = headers.lines().find_map(|line| line.strip_prefix("Status: ")).unwrap_or("200 OK").to_owned();
            (status, headers, answer[end + 4..].to_vec())
        }
        _ => ("404 Not Found".to_owned(), String::new(), Vec::new()),
    };
    let stream = stream.get_mut();
    let length = content.len();
    write!(stream, "HTTP/1.1 {status}\r\n{headers}Content-Length: {length}\r\nConnection: close\r\n\r\n")?;
    stream.write_all(&content)?;
    stream.conn.send_close_notify();
    stream.flush()
}

/// A pair of keys: a server's, or that of whoever wants to get in.
struct Key(TempDir);

impl Key {
    fn new(kind: &str) -> Self {
        let key = Self(tempfile::tempdir().unwrap());
        answer_of(Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-C", "", "-f"]).arg(key.file()));
        key
    }

    fn file(&self) -> PathBuf {
        self.0.path().join("key")
    }

    fn private(&self) -> String {
        std::fs::read_to_string(self.file()).unwrap()
    }

    /// `type base64`.
    fn public(&self) -> String {
        std::fs::read_to_string(self.file().with_extension("pub")).unwrap().trim().to_owned()
    }

    fn fingerprint(&self) -> String {
        let said = answer_of(Command::new("ssh-keygen").arg("-lf").arg(self.file()));
        said.split(' ').nth(1).unwrap().to_owned()
    }
}

/// Serves a repository over SSH, as this test's own user. Each connection has an `sshd` of its own, which ends with it.
struct Ssh {
    url: String,
    _dir: TempDir,
}

impl Ssh {
    /// `own`: its key. `allowed`: the one that it lets in.
    fn of(repository: &Repository, own: &Key, allowed: &Key) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("sshd_config");
        // It does not take GIT_PROTOCOL, as one that nobody has set up for Git: then git speaks its first protocol.
        let text = format!(
            "HostKey {}\nAuthorizedKeysFile {}\nPidFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n\
             KbdInteractiveAuthentication no\nLogLevel ERROR\n",
            own.file().display(),
            allowed.file().with_extension("pub").display()
        );
        std::fs::write(&settings, text).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut sshd = Command::new("/usr/sbin/sshd");
                sshd.args(["-i", "-e", "-f"]).arg(&settings).stderr(Stdio::null());
                sshd.stdin(OwnedFd::from(stream.try_clone().unwrap())).stdout(OwnedFd::from(stream));
                let mut sshd = sshd.spawn().expect("sshd is needed: openssh-server");
                std::thread::spawn(move || sshd.wait());
            }
        });
        let user = answer_of(Command::new("id").arg("-un"));
        let path = repository.served().join("app.git");
        Self { url: format!("ssh://{user}@127.0.0.1:{port}{}", path.display()), _dir: dir }
    }

    fn build(&self, key: &Key, host_keys: Value, more: Value) -> Built {
        let mut source =
            json!({ "clone_url": self.url, "ssh": { "private_key": key.private(), "host_keys": host_keys } });
        source.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        build(source, None)
    }
}

// ------------------------------------------------------------------ the builder

/// A build that is over.
struct Built {
    dir: TempDir,
    status: Value,
}

fn build(mut source: Value, ca: Option<&Path>) -> Built {
    let dir = tempfile::tempdir().unwrap();
    for name in ["run", "workspace"] {
        std::fs::create_dir(dir.path().join(name)).unwrap();
    }
    // What opens the repository, in each form in which somebody could print it.
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let (token, key) = (text(&source["token"]), text(&source["ssh"]["private_key"]));
    let basic = BASE64.encode(format!("{}:{token}", text(&source["username"])).as_bytes());
    let mut secrets: Vec<String> = [token, basic].into_iter().filter(|_| source["token"].is_string()).collect();
    secrets.extend(key.lines().filter(|line| line.len() >= 16 && !line.starts_with('-')).map(str::to_owned));

    source["type"] = "git".into();
    let spec = json!({
        "deployment_id": "0193", "source": source, "timeout_s": 60,
        "push": { "registry": "registry.example.com", "repository_prefix": "registry.example.com/p",
                  "username": "oxa-build", "token": "push-token" },
    });
    std::fs::write(dir.path().join("run/spec.json"), spec.to_string()).unwrap();
    let mut builder = Command::new(env!("CARGO_BIN_EXE_oxarium-build"));
    builder
        .env("OXARIUM_BUILD_DIR", dir.path().join("run"))
        .env("OXARIUM_BUILD_WORKSPACE", dir.path().join("workspace"))
        .env("OXARIUM_BUILD_TEMPLATES", concat!(env!("CARGO_MANIFEST_DIR"), "/../images/builder/templates"));
    if let Some(ca) = ca {
        builder.env("OXARIUM_BUILD_CA", ca);
    }
    let output = builder.output().unwrap();
    let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    println!("{said}");
    let status = std::fs::read(dir.path().join("run/status.json")).unwrap();
    let built = Built { dir, status: serde_json::from_slice(&status).unwrap() };
    // Not in the log, not in the report, and not in a file once the source is there.
    let is_there = built.status["phase"] != "fetching";
    let files = if is_there { files_of(built.dir.path()) } else { vec![(PathBuf::from("status.json"), status)] };
    for (file, content) in files.into_iter().chain([(PathBuf::from("the log"), said.into_bytes())]) {
        let content = String::from_utf8_lossy(&content);
        for secret in &secrets {
            assert!(!content.contains(secret.as_str()), "{secret} is in {}", file.display());
        }
    }
    built
}

/// Every file of a directory.
fn files_of(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let entries = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path());
    entries
        .flat_map(
            |path| if path.is_dir() { files_of(&path) } else { vec![(path.clone(), std::fs::read(path).unwrap())] },
        )
        .collect()
}

impl Built {
    /// What it has taken. The source has to be there.
    fn took(&self) -> &Value {
        assert_eq!(self.status["failure"], "detection_failed", "{}", self.status);
        assert!(!self.dir.path().join("run/spec.json").exists());
        assert!(!self.dir.path().join("workspace/src/.git").exists());
        &self.status["source"]
    }

    /// The file of the commit.
    fn file(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("workspace/src/README.md")).unwrap()
    }

    /// Why the source is not there.
    fn why(&self) -> &str {
        assert_eq!(self.status["failure"], "source_fetch_failed", "{}", self.status);
        self.status["failure_detail"].as_str().unwrap()
    }
}

// -------------------------------------------------------------------- the tests

#[test]
fn a_public_repository_is_known_by_its_address_alone() {
    let repository = Repository::new();
    let sha = repository.commit(&format!("Second\n\n{}", "more ".repeat(200)));
    repository.push("main");
    let server = Https::of(&repository);
    let built = server.build(json!({ "clone_url": server.url("/open/app.git") }));
    let took = built.took();
    assert_eq!((&took["sha"], &took["branch"]), (&json!(sha), &json!("main")));
    assert_eq!((&took["author"], &took["host_key"]), (&json!(AUTHOR), &Value::Null));
    let message = took["message"].as_str().unwrap();
    assert!(message.starts_with("Second\n\nmore more") && message.len() == 500, "{message}");
    assert!(built.file().starts_with("Second"));
    assert!(server.seen().iter().all(|request| request.ends_with(' ')), "{:?}", server.seen());
}

#[test]
fn a_password_opens_a_repository_over_https() {
    let repository = Repository::new();
    let server = Https::of(&repository);
    let url = server.url("/closed/app.git");
    let built = server.build(json!({ "clone_url": url, "username": "ayu", "token": PASSWORD, "branch": "main" }));
    assert_eq!((&built.took()["branch"], built.file().as_str()), (&json!("main"), "first"));

    let built = server.build(json!({ "clone_url": url, "username": "ayu", "token": "another-password-771" }));
    assert_eq!(built.why(), "127.0.0.1 does not take this token for the repository");
    let built = server.build(json!({ "clone_url": url }));
    assert!(built.why().starts_with("127.0.0.1 asks who we are"), "{}", built.why());
}

#[test]
fn a_server_may_send_on_to_itself_and_to_nobody_else() {
    let repository = Repository::new();
    let (server, other) = (Https::of(&repository), Https::of(&repository));
    let source = |path: &str| json!({ "clone_url": server.url(path), "username": "ayu", "token": PASSWORD });
    let built = server.build(source("/moved/app"));
    assert_eq!((&built.took()["branch"], built.file().as_str()), (&json!("main"), "first"));

    let built = server.build(source(&format!("/away/{}/app.git", other.port)));
    let to = other.url("/open/app.git");
    assert!(built.why().contains(&format!("sends this address on to {to}")), "{}", built.why());
    assert!(other.seen().is_empty(), "{:?}", other.seen());
}

#[test]
fn who_is_not_there_and_who_cannot_be_trusted_is_said() {
    let repository = Repository::new();
    let (server, other) = (Https::of(&repository), Https::of(&repository));
    let built = server.build(json!({ "clone_url": server.url("/elsewhere/app.git") }));
    assert_eq!(built.why(), "127.0.0.1 has no repository at this address, or it is private");
    let built = other.build(json!({ "clone_url": server.url("/open/app.git") }));
    assert!(built.why().starts_with("the certificate of 127.0.0.1 is none that can be trusted"), "{}", built.why());

    let nobody = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let key = Key::new("ed25519");
    let ssh = json!({ "private_key": key.private(), "host_keys": null });
    for source in [
        json!({ "clone_url": format!("https://127.0.0.1:{nobody}/app.git") }),
        json!({ "clone_url": format!("ssh://git@127.0.0.1:{nobody}/app.git"), "ssh": ssh }),
    ] {
        assert_eq!(build(source, None).why(), format!("127.0.0.1 does not answer on port {nobody}"));
    }
}

#[test]
fn a_key_opens_a_repository_over_ssh_and_the_servers_own_is_learned_once() {
    let repository = Repository::new();
    let (own, key) = (Key::new("ecdsa"), Key::new("ed25519"));
    let server = Ssh::of(&repository, &own, &key);
    let built = server.build(&key, Value::Null, json!({}));
    let took = built.took();
    assert_eq!((&took["branch"], &took["message"]), (&json!("main"), &json!("first")));
    assert_eq!((&took["host_key"], built.file().as_str()), (&json!(own.public()), "first"));

    let built = server.build(&key, json!([own.public()]), json!({ "branch": "main" }));
    assert_eq!((&built.took()["host_key"], built.file().as_str()), (&Value::Null, "first"));

    let built = server.build(&Key::new("ed25519"), json!([own.public()]), json!({}));
    assert!(built.why().starts_with("127.0.0.1 does not let the key in"), "{}", built.why());
}

#[test]
fn a_server_that_shows_another_key_gets_nothing() {
    let repository = Repository::new();
    let key = Key::new("ed25519");
    let known = Key::new("ed25519");
    // Another one of the same kind, and one of another kind.
    for own in [Key::new("ed25519"), Key::new("rsa")] {
        let built = Ssh::of(&repository, &own, &key).build(&key, json!([known.public()]), json!({}));
        let shown = format!("{} instead of {}", own.fingerprint(), known.fingerprint());
        assert!(built.why().contains(&shown), "{}", built.why());
    }
}

#[test]
fn a_branch_a_commit_or_a_repository_that_is_gone_is_said() {
    let repository = Repository::new();
    let (own, key) = (Key::new("ed25519"), Key::new("ed25519"));
    let https = Https::of(&repository);
    let ssh = Ssh::of(&repository, &own, &key);
    let sha = "0123456789abcdef0123456789abcdef01234567";
    for (more, want) in [
        (json!({ "branch": "gone" }), "the repository has no branch gone".to_owned()),
        (json!({ "sha": sha }), format!("the repository has no commit {sha}")),
    ] {
        let mut source = json!({ "clone_url": https.url("/open/app.git") });
        source.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        assert_eq!(https.build(source).why(), want);
        assert_eq!(ssh.build(&key, Value::Null, more).why(), want);
    }
    let nothing = Ssh { url: ssh.url.replace("app.git", "none.git"), _dir: tempfile::tempdir().unwrap() };
    let built = nothing.build(&key, Value::Null, json!({}));
    assert!(built.why().starts_with("127.0.0.1 lets the key in, but not into this repository: "), "{}", built.why());

    std::fs::remove_dir_all(repository.served().join("app.git")).unwrap();
    repository.git(&["init", "--quiet", "--bare", "-b", "main", "served/app.git"]);
    let built = https.build(json!({ "clone_url": https.url("/open/app.git") }));
    assert!(built.why().contains("the repository is empty"), "{}", built.why());
}

#[test]
fn an_older_commit_comes_from_every_server() {
    let repository = Repository::new();
    let first = repository.git(&["-C", "work", "rev-parse", "HEAD"]);
    repository.commit("second");
    repository.push("main");
    let (own, key) = (Key::new("ed25519"), Key::new("ed25519"));
    let https = Https::of(&repository);
    // Over SSH the server hands out the heads of its branches only.
    let ssh = Ssh::of(&repository, &own, &key);
    for built in [
        https.build(json!({ "clone_url": https.url("/open/app.git"), "sha": first })),
        ssh.build(&key, Value::Null, json!({ "sha": first })),
    ] {
        let took = built.took();
        assert_eq!((&took["sha"], &took["branch"]), (&json!(first), &Value::Null));
        assert_eq!(built.file(), "first");
    }
}

#[test]
fn a_commit_that_arrives_late_is_waited_for() {
    let repository = Repository::new();
    let server = Https::of(&repository);
    let expected = repository.commit("second");
    let source =
        |branch: &str| json!({ "clone_url": server.url("/open/app.git"), "branch": branch, "expected": expected });
    // The branch is there with an older commit, and it is not there at all yet.
    for branch in ["main", "new"] {
        let built = std::thread::scope(|scope| {
            let built = scope.spawn(|| server.build(source(branch)));
            std::thread::sleep(Duration::from_secs(3));
            repository.push(branch);
            built.join().unwrap()
        });
        assert_eq!((&built.took()["sha"], built.file().as_str()), (&json!(expected), "second"));
    }
}

#[test]
fn a_commit_that_never_arrives_is_not_waited_for_long() {
    let repository = Repository::new();
    let head = repository.git(&["-C", "work", "rev-parse", "HEAD"]);
    let server = Https::of(&repository);
    let began = Instant::now();
    let built = server.build(json!({ "clone_url": server.url("/open/app.git"), "branch": "main",
        "expected": "0123456789abcdef0123456789abcdef01234567" }));
    assert_eq!((&built.took()["sha"], built.file().as_str()), (&json!(head), "first"));
    assert!((10..30).contains(&began.elapsed().as_secs()), "{:?}", began.elapsed());
}
