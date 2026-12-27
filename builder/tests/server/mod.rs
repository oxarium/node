//! A repository, and servers that have it: over HTTPS and over SSH. Tests of the builder and of the agent use them.
//!
//! They need `git`, and `sshd` in /usr/sbin (openssh-server).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use data_encoding::BASE64;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tempfile::TempDir;

pub const AUTHOR: &str = "Ayu Lestari";
pub const PASSWORD: &str = "a password of two-5512 words";
/// What a server is called beside its address. No DNS knows it.
pub const NAME: &str = "server.example.test";

/// What `program` answers. It has to succeed.
pub fn answer_of(program: &mut Command) -> String {
    let output = program.output().unwrap();
    assert!(output.status.success(), "{program:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// A repository, and the work tree of whoever pushes to it.
pub struct Repository(TempDir);

impl Repository {
    /// With one commit on `main`.
    pub fn new() -> Self {
        let repository = Self(tempfile::tempdir().unwrap());
        repository.git(&["init", "--quiet", "--bare", "-b", "main", "served/app.git"]);
        repository.git(&["init", "--quiet", "-b", "main", "work"]);
        repository.commit("first");
        repository.push("main");
        repository
    }

    pub fn served(&self) -> PathBuf {
        self.0.path().join("served")
    }

    /// The work tree.
    pub fn work(&self) -> PathBuf {
        self.0.path().join("work")
    }

    pub fn git(&self, args: &[&str]) -> String {
        let mut git = Command::new("git");
        git.args(args).current_dir(self.0.path()).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        for who in ["AUTHOR", "COMMITTER"] {
            git.env(format!("GIT_{who}_NAME"), AUTHOR).env(format!("GIT_{who}_EMAIL"), "ayu@example.com");
        }
        answer_of(&mut git)
    }

    /// A file of the next commit.
    pub fn write(&self, path: &str, content: &str) {
        let file = self.work().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }

    /// A commit that is not pushed yet. Its README says which one it is.
    pub fn commit(&self, message: &str) -> String {
        self.write("README.md", message);
        self.git(&["-C", "work", "add", "--all"]);
        self.git(&["-C", "work", "commit", "--quiet", "-m", message]);
        self.git(&["-C", "work", "rev-parse", "HEAD"])
    }

    pub fn push(&self, branch: &str) {
        self.git(&["-C", "work", "push", "--quiet", "../served/app.git", &format!("HEAD:refs/heads/{branch}")]);
    }
}

/// Serves a repository over HTTPS: at /open, at /closed for whoever knows the password, and at two addresses that are
/// not its own any more.
pub struct Https {
    at: SocketAddr,
    /// Holds its certificate, `cert.pem` with `key.pem`, and that of the CA of its own that has signed it.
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
    pub fn of(repository: &Repository) -> Self {
        Self::on(TcpListener::bind("127.0.0.1:0").unwrap(), repository)
    }

    pub fn on(listener: TcpListener, repository: &Repository) -> Self {
        let at = listener.local_addr().unwrap();
        let (mut ca, signs) = (CertificateParams::default(), KeyPair::generate().unwrap());
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.distinguished_name.push(DnType::CommonName, "The CA of a test");
        let (mut own, key) =
            (CertificateParams::new([at.ip().to_string(), NAME.to_owned()]).unwrap(), KeyPair::generate().unwrap());
        own.use_authority_key_identifier_extension = true;
        let server = Self { at, dir: tempfile::tempdir().unwrap(), seen: Arc::default() };
        std::fs::write(server.ca(), ca.self_signed(&signs).unwrap().pem()).unwrap();
        let own = own.signed_by(&key, &Issuer::new(ca, signs)).unwrap();
        std::fs::write(server.ca().with_file_name("cert.pem"), own.pem()).unwrap();
        std::fs::write(server.ca().with_file_name("key.pem"), key.serialize_pem()).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![own.der().clone()], key)
            .unwrap();
        let (tls, seen, root) = (Arc::new(tls), server.seen.clone(), repository.served());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (tls, seen, root) = (tls.clone(), seen.clone(), root.clone());
                std::thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(tls).unwrap();
                    let stream = BufReader::new(rustls::StreamOwned::new(connection, stream));
                    // Whoever does not trust the certificate has gone.
                    let _ = serve(stream, &root, at, &seen);
                });
            }
        });
        server
    }

    pub fn ca(&self) -> PathBuf {
        self.dir.path().join("ca.pem")
    }

    pub fn port(&self) -> u16 {
        self.at.port()
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.at)
    }

    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

type Tls = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

/// One request of a connection, and its answer.
fn serve(mut stream: BufReader<Tls>, root: &Path, at: SocketAddr, seen: &Mutex<Vec<String>>) -> std::io::Result<()> {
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
        "moved" => sent_on(&format!("https://{at}/open/{}", rest.replacen("app/", "app.git/", 1))),
        "away" => {
            let (other, rest) = rest.split_once('/').unwrap();
            sent_on(&format!("https://{}:{other}/open/{rest}", at.ip()))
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
pub struct Key(TempDir);

impl Key {
    pub fn new(kind: &str) -> Self {
        let key = Self(tempfile::tempdir().unwrap());
        answer_of(Command::new("ssh-keygen").args(["-q", "-t", kind, "-N", "", "-C", "", "-f"]).arg(key.file()));
        key
    }

    fn file(&self) -> PathBuf {
        self.0.path().join("key")
    }

    pub fn private(&self) -> String {
        std::fs::read_to_string(self.file()).unwrap()
    }

    /// `type base64`.
    pub fn public(&self) -> String {
        std::fs::read_to_string(self.file().with_extension("pub")).unwrap().trim().to_owned()
    }

    pub fn fingerprint(&self) -> String {
        let said = answer_of(Command::new("ssh-keygen").arg("-lf").arg(self.file()));
        said.split(' ').nth(1).unwrap().to_owned()
    }
}

/// Serves a repository over SSH, as this test's own user. Each connection has an `sshd` of its own, which ends with it.
pub struct Ssh {
    pub url: String,
    /// Holds its settings.
    _dir: TempDir,
}

impl Ssh {
    /// `own`: its key. `allowed`: the one that it lets in.
    pub fn of(repository: &Repository, own: &Key, allowed: &Key) -> Self {
        Self::on(TcpListener::bind("127.0.0.1:0").unwrap(), repository, own, allowed)
    }

    pub fn on(listener: TcpListener, repository: &Repository, own: &Key, allowed: &Key) -> Self {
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
        // Its service makes this folder, and as root it does not start without it.
        if answer_of(Command::new("id").arg("-u")) == "0" {
            std::fs::create_dir_all("/run/sshd").unwrap();
        }
        let at = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut sshd = Command::new("/usr/sbin/sshd");
                sshd.args(["-i", "-e", "-f"]).arg(&settings);
                sshd.stdin(OwnedFd::from(stream.try_clone().unwrap())).stdout(OwnedFd::from(stream));
                let mut sshd = sshd.spawn().expect("sshd is needed: openssh-server");
                std::thread::spawn(move || sshd.wait());
            }
        });
        let user = answer_of(Command::new("id").arg("-un"));
        let path = repository.served().join("app.git");
        Self { url: format!("ssh://{user}@{at}{}", path.display()), _dir: dir }
    }
}
