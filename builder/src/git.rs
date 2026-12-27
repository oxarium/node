//! A Git repository: how its server lets the build in, whom the build trusts there, which commit it takes, and what went
//! wrong in words for the person who linked it (compute.md, "Any other Git").
//!
//! `git` and `ssh` read only the files that are written here. They ask nobody, run no hook and speak to one server. The
//! files are gone when [`fetch`] returns.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use data_encoding::{BASE64, BASE64_NOPAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::buildkit::{Output, relay, write_private};
use crate::http;
use crate::redact::Redactor;
use crate::spec::{Git, Ssh, http_url, is_branch};

/// As much of an answer is read; a server may never stop.
const MOST_ANSWER: u64 = 1024 * 1024;
/// A server may tell of a push before its repository has it.
const LATE: Duration = Duration::from_secs(10);
const LATE_STEP: Duration = Duration::from_secs(1);
/// So often a server may send us on to another of its addresses.
const SENT_ON: usize = 3;
const MESSAGE_CHARS: usize = 500;
const AUTHOR_CHARS: usize = 100;
/// Git's words for a branch that is not there.
const NO_BRANCH: &str = "find remote ref";
/// What git adds to each failure over SSH, whatever it was.
const SAYS_NOTHING: [&str; 3] = [
    "fatal: Could not read from remote repository.",
    "Please make sure you have the correct access rights",
    "and the repository exists.",
];
/// The kinds of keys that a server may have, with the signatures that are taken from each. The best first.
const KINDS: [(&str, &str); 5] = [
    ("ssh-ed25519", "ssh-ed25519"),
    ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"),
    ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384"),
    ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521"),
    ("ssh-rsa", "rsa-sha2-512,rsa-sha2-256"),
];

/// What the build has taken (`source` of its report). All of it is somebody else's text.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Taken {
    pub sha: String,
    /// The one that was asked for, or the repository's default one. `None`: a commit was asked for.
    pub branch: Option<String>,
    pub message: String,
    pub author: String,
    /// The server's key, when nobody knew it before.
    pub host_key: Option<String>,
}

/// Where a fetch happens.
#[derive(Clone, Copy, Debug)]
pub struct Places<'a> {
    /// For the files with what opens the repository. It is made here, and it is gone afterwards.
    pub private: &'a Path,
    pub home: &'a Path,
    /// An empty directory for the files of the commit.
    pub into: &'a Path,
    /// A file with the certificates that are trusted instead of the image's own.
    pub ca: Option<&'a Path>,
}

/// The server of an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub scheme: String,
    /// Without the brackets of an IPv6 address.
    pub host: String,
    pub port: u16,
}

/// Scheme and `host[:port]` of an address, without who asks.
fn place(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let place = authority.rsplit_once('@').map_or(authority, |(_, place)| place);
    (!place.is_empty()).then_some((scheme, place))
}

impl Server {
    pub fn of(url: &str) -> Option<Self> {
        let (scheme, place) = place(url)?;
        let (host, port) = match place.strip_prefix('[') {
            Some(rest) => {
                let (host, rest) = rest.split_once(']')?;
                (host, rest.strip_prefix(':'))
            }
            None => place.split_once(':').map_or((place, None), |(host, port)| (host, Some(port))),
        };
        let port = match (port, scheme) {
            (Some(port), _) => port.parse().ok()?,
            (None, "ssh") => 22,
            (None, "https") => 443,
            (None, _) => 80,
        };
        (!host.is_empty()).then(|| Self { scheme: scheme.to_owned(), host: host.to_ascii_lowercase(), port })
    }
}

/// `type base64` of a server's key, from a line that may say more. `None`: it is none that ssh takes.
pub fn host_key(line: &str) -> Option<String> {
    let mut words = line.split_ascii_whitespace();
    let (kind, key) = (words.next()?, words.next()?);
    let blob = BASE64.decode(key.as_bytes()).ok()?;
    let named = blob.strip_prefix(&u32::try_from(kind.len()).ok()?.to_be_bytes())?.starts_with(kind.as_bytes());
    (named && KINDS.iter().any(|(known, _)| *known == kind)).then(|| format!("{kind} {key}"))
}

/// `SHA256:…`, as `ssh` shows a key.
fn fingerprint(host_key: &str) -> Option<String> {
    let blob = BASE64.decode(host_key.split(' ').nth(1)?.as_bytes()).ok()?;
    Some(format!("SHA256:{}", BASE64_NOPAD.encode(&Sha256::digest(blob))))
}

/// A value of a git setting.
fn quoted(value: &str) -> Result<String, String> {
    if value.chars().any(char::is_control) {
        return Err("a git setting has control characters".into());
    }
    Ok(format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// The only configuration that git reads (the system's and the user's are off): the address, what opens it, and
/// everything that could run code or reach another server switched off.
fn configuration(url: &str, basic: Option<&str>, ssh: Option<&str>, ca: Option<&Path>) -> Result<String, String> {
    let (scheme, place) = place(url).ok_or("the address has no server")?;
    let mut text = format!(
        "[core]\n\thooksPath = /dev/null\n\tfsmonitor = false\n\tattributesFile = /dev/null\n\
         [protocol]\n\tallow = never\n[protocol \"{scheme}\"]\n\tallow = always\n\
         [http]\n\tfollowRedirects = false\n\tlowSpeedLimit = 1\n\tlowSpeedTime = 120\n[credential]\n\thelper =\n\
         [fetch]\n\trecurseSubmodules = false\n[submodule]\n\trecurse = false\n\
         [gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n[advice]\n\tdetachedHead = false\n[init]\n\tdefaultBranch = build\n\
         [i18n]\n\tlogOutputEncoding = UTF-8\n[log]\n\tshowSignature = false\n\tmailmap = false\n\
         [remote \"origin\"]\n\turl = {}\n",
        quoted(url)?
    );
    if let Some(basic) = basic {
        // It goes to this server only.
        text.push_str(&format!("[http {}]\n\textraHeader = ", quoted(&format!("{scheme}://{place}/"))?));
        text.push_str(&format!("{}\n", quoted(&format!("Authorization: Basic {basic}"))?));
    }
    if let Some(ssh) = ssh {
        text.push_str(&format!("[core]\n\tsshCommand = {}\n[ssh]\n\tvariant = ssh\n", quoted(ssh)?));
    }
    if let Some(ca) = ca {
        text.push_str(&format!("[http]\n\tsslCAInfo = {}\n", quoted(&ca.to_string_lossy())?));
    }
    Ok(text)
}

/// One word of a command line that a shell reads.
fn word(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

/// The files of SSH, next to each other.
#[derive(Clone, Debug)]
struct SshFiles {
    key: PathBuf,
    known: PathBuf,
    said: PathBuf,
}

impl SshFiles {
    fn write(private: &Path, ssh: &Ssh, server: &Server) -> std::io::Result<Self> {
        let files =
            Self { key: private.join("key"), known: private.join("known_hosts"), said: private.join("ssh.log") };
        write_private(&files.key, format!("{}\n", ssh.private_key.expose().trim_end()).as_bytes())?;
        std::fs::set_permissions(&files.key, std::fs::Permissions::from_mode(0o400))?;
        let name = if server.port == 22 { server.host.clone() } else { format!("[{}]:{}", server.host, server.port) };
        let known: String = ssh.host_keys.iter().flatten().map(|key| format!("{name} {key}\n")).collect();
        write_private(&files.known, known.as_bytes())?;
        Ok(files)
    }

    /// `ssh` without anybody's configuration, agent or answer. Its own words go to a file: at this level they name the
    /// key that the server shows, whatever happens then.
    fn command(&self, known: Option<&[String]>) -> String {
        let known_kinds: Vec<&str> = known.iter().copied().flatten().filter_map(|key| key.split(' ').next()).collect();
        let mut kinds = KINDS;
        // Asked for another kind first, a server with several keys would show one that nobody knows.
        kinds.sort_by_key(|(kind, _)| !known_kinds.contains(kind));
        let kinds = kinds.map(|(_, signatures)| signatures).join(",");
        let options = [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "PreferredAuthentications=publickey",
            // One that nobody knows is taken and reported.
            if known.is_some() { "StrictHostKeyChecking=yes" } else { "StrictHostKeyChecking=accept-new" },
            &format!("UserKnownHostsFile={}", word(&self.known)),
            "GlobalKnownHostsFile=/dev/null",
            "HashKnownHosts=no",
            "UpdateHostKeys=no",
            "VerifyHostKeyDNS=no",
            &format!("HostKeyAlgorithms={kinds}"),
            "ConnectTimeout=20",
            "ServerAliveInterval=15",
            "ServerAliveCountMax=4",
            "ClearAllForwardings=yes",
            "ForwardAgent=no",
            "PermitLocalCommand=no",
        ]
        .map(|option| format!(" -o {option}"));
        format!("ssh -F /dev/null -v -E {} -i {}{}", word(&self.said), word(&self.key), options.concat())
    }
}

/// Why something did not work.
enum Trouble {
    /// The last words of git.
    Git(Vec<String>),
    Other(String),
}

impl From<String> for Trouble {
    fn from(text: String) -> Self {
        Self::Other(text)
    }
}

struct Fetch<'a> {
    source: &'a Git,
    places: Places<'a>,
    redactor: &'a Redactor,
    server: Server,
    /// Where the repository is: another address of the same server than the one that was given, once it says so.
    url: String,
    ssh: Option<SshFiles>,
}

/// Brings the files of one commit into `places.into`, without the repository.
pub fn fetch(source: &Git, places: Places<'_>, redactor: &Redactor) -> Result<Taken, String> {
    let _ = std::fs::remove_dir_all(places.private);
    let taken = Fetch::new(source, places, redactor).and_then(|mut fetch| {
        let taken = fetch.take();
        taken.map_err(|trouble| fetch.why(trouble))
    });
    // Whatever came of it: what opens the repository goes.
    let gone = std::fs::remove_dir_all(places.private).map_err(|e| format!("the files of git: {e}"));
    let taken = taken?;
    gone?;
    // The build is about the files, not about the repository.
    std::fs::remove_dir_all(places.into.join(".git")).map_err(|e| format!("git: {e}"))?;
    Ok(taken)
}

impl<'a> Fetch<'a> {
    fn new(source: &'a Git, places: Places<'a>, redactor: &'a Redactor) -> Result<Self, String> {
        let url = source.clone_url.expose().to_owned();
        let server = Server::of(&url).ok_or("the address of the repository has no server")?;
        let written = |e: std::io::Error| format!("the files of git: {e}");
        crate::private_dir(places.private).map_err(written)?;
        let ssh = source.ssh.as_ref().map(|ssh| SshFiles::write(places.private, ssh, &server)).transpose();
        let fetch = Self { source, places, redactor, server, url, ssh: ssh.map_err(written)? };
        fetch.configure()?;
        Ok(fetch)
    }

    fn settings(&self) -> PathBuf {
        self.places.private.join("gitconfig")
    }

    fn configure(&self) -> Result<(), String> {
        let known = self.source.ssh.as_ref().and_then(|ssh| ssh.host_keys.as_deref());
        let ssh = self.ssh.as_ref().map(|files| files.command(known));
        let text = configuration(&self.url, self.source.basic().as_deref(), ssh.as_deref(), self.places.ca)?;
        write_private(&self.settings(), text.as_bytes()).map_err(|e| format!("the files of git: {e}"))
    }

    /// A git command that reads this configuration only, and never asks anything.
    fn command(&self) -> Command {
        let mut command = Command::new("git");
        command
            .env_clear()
            .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .env("HOME", self.places.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.settings())
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "/bin/false")
            .env("GIT_LFS_SKIP_SMUDGE", "1")
            .env("LC_ALL", "C")
            .arg("-C")
            .arg(self.places.into);
        command
    }

    /// Runs git, and returns what it answers. What it says on the way is in the build's log.
    fn git(&self, args: &[&str]) -> Result<String, Trouble> {
        let failed = |e: std::io::Error| Trouble::Other(format!("git cannot be run: {e}"));
        let mut command = self.command();
        command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().map_err(failed)?;
        let (answers, says) = (child.stdout.take(), child.stderr.take());
        let output = Output::default();
        let mut answer = Vec::new();
        std::thread::scope(|scope| {
            scope.spawn(|| says.map(|says| relay(says, "git: ", self.redactor, &output)));
            // Reading less than it writes ends it.
            answers.map(|answers| answers.take(MOST_ANSWER).read_to_end(&mut answer)).transpose()
        })
        .map_err(failed)?;
        if child.wait().map_err(failed)?.success() {
            Ok(String::from_utf8_lossy(&answer).into_owned())
        } else {
            Err(Trouble::Git(output.tail()))
        }
    }

    /// The same for a command that speaks to the server.
    fn ask(&mut self, args: &[&str]) -> Result<String, Trouble> {
        for _ in 0..=SENT_ON {
            // What SSH has said is about this command only.
            if let Some(files) = &self.ssh {
                let _ = std::fs::remove_file(&files.said);
            }
            match self.git(args) {
                Err(Trouble::Git(said))
                    if said.iter().any(|line| line.contains("requested URL returned error: 30")) =>
                {
                    self.url = self.sent_on()?;
                    self.configure()?;
                }
                answer => return answer,
            }
        }
        Err(Trouble::Other(format!("{} sends this address on again and again", self.server.host)))
    }

    /// The address to which the server sends us on (GitLab: to the one with `.git`). Another server gets nothing: what
    /// opens the repository was given for this one.
    fn sent_on(&self) -> Result<String, String> {
        let host = &self.server.host;
        let asked = format!("{}/info/refs?service=git-upload-pack", self.url.trim_end_matches('/'));
        let agent = http::agent(Duration::from_secs(30), self.places.ca)?;
        let to = http::sent_on(&agent, &asked, self.source.basic().as_deref()).map_err(|e| format!("{host}: {e}"))?;
        let to = match place(&self.url).filter(|_| to.starts_with('/')) {
            Some((scheme, place)) => format!("{scheme}://{place}{to}"),
            None => to,
        };
        let Some((to, _)) = to.split_once("/info/refs") else {
            return Err(format!("{host} has no repository at this address, or it is private"));
        };
        if Server::of(to).as_ref() != Some(&self.server) || !http_url(to) {
            let to: String = to.chars().filter(|c| !c.is_control()).take(200).collect();
            return Err(format!(
                "{host} sends this address on to {to}: link the repository by the address that it has now"
            ));
        }
        Ok(to.to_owned())
    }

    fn load(&mut self, what: &str) -> Result<(), Trouble> {
        self.ask(&["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "origin", what]).map(drop)
    }

    fn take(&mut self) -> Result<Taken, Trouble> {
        self.git(&["init", "--quiet", "--template=", "."])?;
        let source = self.source;
        let branch = match (&source.sha, &source.branch) {
            (Some(sha), _) => {
                self.commit(sha)?;
                None
            }
            (None, Some(branch)) => Some(branch.clone()),
            (None, None) => Some(self.default_branch()?),
        };
        if let Some(branch) = &branch {
            self.head(branch)?;
        }
        let taken = source.sha.as_deref().unwrap_or("FETCH_HEAD");
        self.git(&["checkout", "--quiet", "--detach", "--no-recurse-submodules", taken])?;
        let about = self.git(&["log", "-1", "--format=%H%x00%an%x00%B", "HEAD"])?;
        let mut parts = about.splitn(3, '\0').map(str::trim);
        let sha = parts.next().unwrap_or_default().to_owned();
        if source.sha.as_ref().is_some_and(|asked| *asked != sha) {
            return Err(Trouble::Other("the commit that came is not the one of the build spec".into()));
        }
        let mut text = |most: usize| self.redactor.text(parts.next().unwrap_or_default()).chars().take(most).collect();
        let (author, message) = (text(AUTHOR_CHARS), text(MESSAGE_CHARS));
        Ok(Taken { sha, branch, message, author, host_key: self.learned() })
    }

    /// The head of a branch. When a push has named the commit that it should be, it is waited for: the server may tell of
    /// it before its repository has it. The commit itself is never asked for: whoever can send such a message could name
    /// any other.
    fn head(&mut self, branch: &str) -> Result<(), Trouble> {
        let (name, expected) = (format!("refs/heads/{branch}"), self.source.expected.clone());
        let began = Instant::now();
        loop {
            let loaded = self.load(&name);
            let late = match &loaded {
                Ok(()) => {
                    let head = self.git(&["rev-parse", "FETCH_HEAD"])?;
                    expected.as_deref().is_some_and(|expected| expected != head.trim())
                }
                Err(Trouble::Git(said)) => expected.is_some() && said.iter().any(|line| line.contains(NO_BRANCH)),
                Err(Trouble::Other(_)) => false,
            };
            if !late || began.elapsed() >= LATE {
                return loaded;
            }
            std::thread::sleep(LATE_STEP);
        }
    }

    /// One commit, whatever branch it is on.
    fn commit(&mut self, sha: &str) -> Result<(), Trouble> {
        match self.load(sha) {
            // An old server hands out the heads of branches only. Then all of them are looked through.
            Err(Trouble::Git(said)) if said.iter().any(|line| line.contains("unadvertised object")) => {
                let all = "+refs/heads/*:refs/remotes/origin/*";
                self.ask(&["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "origin", all])?;
                self.git(&["cat-file", "-e", sha]).map(drop).map_err(|_| Trouble::Git(said))
            }
            loaded => loaded,
        }
    }

    fn default_branch(&mut self) -> Result<String, Trouble> {
        let answer = self.ask(&["ls-remote", "--symref", "origin", "HEAD"])?;
        let named = |line: &str| line.strip_suffix("\tHEAD")?.strip_prefix("ref: refs/heads/").map(str::to_owned);
        let name = answer.lines().find_map(named).filter(|name| is_branch(name));
        name.ok_or_else(|| {
            Trouble::Other(
                "there is no default branch: the repository is empty, or there is none at this address".into(),
            )
        })
    }

    /// The key that the server has shown, when none was known.
    fn learned(&self) -> Option<String> {
        self.source.ssh.as_ref().filter(|ssh| ssh.host_keys.is_none())?;
        let known = std::fs::read_to_string(&self.ssh.as_ref()?.known).ok()?;
        known.lines().find_map(|line| host_key(line.split_once(' ')?.1))
    }

    /// What went wrong, for the person who has linked the repository.
    fn why(&self, trouble: Trouble) -> String {
        let git = match trouble {
            Trouble::Other(text) => return text,
            Trouble::Git(said) => said,
        };
        let ssh = self.ssh.as_ref().and_then(|files| std::fs::read(&files.said).ok()).unwrap_or_default();
        let ssh: Vec<String> = String::from_utf8_lossy(&ssh).lines().map(|line| self.redactor.line(line)).collect();
        let has = |words: &str| git.iter().chain(&ssh).any(|line| line.contains(words));
        let Server { host, port, .. } = &self.server;
        let last = git.iter().rev().map(|line| line.trim()).find(|line| !SAYS_NOTHING.contains(line));
        let last = last.unwrap_or("no reason given");
        if has("Host key verification failed") {
            let shown = ssh.iter().rev().find_map(|line| line.split_once("Server host key: ")?.1.split(' ').nth(1));
            let known = self.source.ssh.iter().flat_map(|ssh| ssh.host_keys.iter().flatten());
            let known = known.filter_map(|key| fingerprint(key)).collect::<Vec<_>>().join(" or ");
            return format!(
                "{host} shows another key than the one that is known: {} instead of {known}. Nothing was sent to it. If the \
                 server has a new key, let the known one be forgotten",
                shown.unwrap_or("one without a fingerprint")
            );
        }
        if has("Permission denied (") {
            return format!("{host} does not let the key in: add it to the repository as a deploy key");
        }
        if has("ould not resolve host") {
            return format!("there is no server named {host}");
        }
        if ["connect to host ", "Failed to connect to ", "onnection timed out"].iter().any(|words| has(words)) {
            return format!("{host} does not answer on port {port}");
        }
        if has(NO_BRANCH) {
            return format!("the repository has no branch {}", self.source.branch.as_deref().unwrap_or_default());
        }
        if has("not our ref") || has("unadvertised object") {
            return format!("the repository has no commit {}", self.source.sha.as_deref().unwrap_or_default());
        }
        if self.ssh.is_some() && has(SAYS_NOTHING[0]) {
            if has("Authenticated to ") {
                return format!("{host} lets the key in, but not into this repository: {last}");
            }
            let last =
                ssh.iter().rev().find(|line| !["debug1: ", "OpenSSH_"].iter().any(|word| line.starts_with(word)));
            return format!("no connection to {host}: {}", last.map_or("no reason given", |line| line.trim()));
        }
        if has("certificate") {
            return format!("the certificate of {host} is none that can be trusted: {last}");
        }
        let refused =
            ["Authentication failed", "could not read Username", "returned error: 401", "returned error: 403"];
        match (refused.iter().any(|words| has(words)), &self.source.token) {
            (true, Some(_)) => format!("{host} does not take this token for the repository"),
            (true, None) => {
                format!("{host} asks who we are: the repository is private, or there is none at this address")
            }
            _ if has("' not found") => format!("{host} has no repository at this address, or it is private"),
            _ => format!("git: {last}"),
        }
    }
}

// The rest is in tests/repository.rs, with a server.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::tests::HOST_KEY;

    #[test]
    fn servers() {
        let of = |url: &str| Server::of(url).map(|server| format!("{} {} {}", server.scheme, server.host, server.port));
        for (url, server) in [
            ("https://Git.Example.com/a/b", "https git.example.com 443"),
            ("https://user:pw@git.example.com:3000/a", "https git.example.com 3000"),
            ("ssh://git@git.example.com/a", "ssh git.example.com 22"),
            ("ssh://git@[2001:db8::1]:2222/a", "ssh 2001:db8::1 2222"),
            ("ssh://git@[2001:db8::1]/a", "ssh 2001:db8::1 22"),
        ] {
            assert_eq!(of(url).as_deref(), Some(server), "{url}");
        }
        for url in ["", "git.example.com/a", "https:///a", "https://h:port/a", "https://h:70000/a", "ssh://git@[::1/a"]
        {
            assert_eq!(of(url), None, "{url}");
        }
    }

    #[test]
    fn keys_of_servers() {
        assert_eq!(host_key(&format!("{HOST_KEY} root@git")).as_deref(), Some(HOST_KEY));
        // As `ssh-keygen -lf` shows it.
        assert_eq!(fingerprint(HOST_KEY).as_deref(), Some("SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg"));
        let other_name = HOST_KEY.replace("ssh-ed25519", "ssh-rsa");
        for none in ["", "ssh-ed25519", "ssh-ed25519 !!!", "ssh-ed25519 AAAA", &other_name, "ssh-dss AAAAB3NzaC1kc3M="]
        {
            assert_eq!(host_key(none), None, "{none}");
        }
    }

    #[test]
    fn the_settings_of_git() {
        let settings = configuration("https://github.com/acme/app.git", Some("Z2hz"), None, None).unwrap();
        for want in [
            "hooksPath = /dev/null",
            "[protocol]\n\tallow = never",
            "[protocol \"https\"]\n\tallow = always",
            "followRedirects = false",
            "recurseSubmodules = false",
            "url = \"https://github.com/acme/app.git\"",
            "[http \"https://github.com/\"]\n\textraHeader = \"Authorization: Basic Z2hz\"",
        ] {
            assert!(settings.contains(want), "{want}\n{settings}");
        }
        assert!(!settings.contains("protocol \"http\"") && !settings.contains("sshCommand"));
        // What is in the address stays there, and the header goes to this server only.
        let settings = configuration("http://user:pw@git.internal:3000/a/b.git", Some("t"), None, None).unwrap();
        assert!(settings.contains("[http \"http://git.internal:3000/\"]") && settings.contains("[protocol \"http\"]"));
        // A value cannot open a section of its own.
        let settings = configuration("https://h/a\"]\\x.git", None, None, None).unwrap();
        assert!(
            settings.contains(r#"url = "https://h/a\"]\\x.git""#) && !settings.contains("extraHeader"),
            "{settings}"
        );
        assert!(configuration("https://h/a\n[core]\n\tsshCommand=x", None, None, None).is_err());
        assert!(configuration("https:///a", None, None, None).is_err());
    }

    #[test]
    fn the_command_line_of_ssh() {
        let files = SshFiles { key: "/run/it's/key".into(), known: "/run/known".into(), said: "/run/log".into() };
        let unknown = files.command(None);
        assert!(unknown.starts_with("ssh -F /dev/null -v -E '/run/log' -i '/run/it'\\''s/key' -o BatchMode=yes"));
        assert!(unknown.contains(" -o StrictHostKeyChecking=accept-new "), "{unknown}");
        assert!(unknown.contains(" -o HostKeyAlgorithms=ssh-ed25519,"), "{unknown}");
        let known = files.command(Some(&["ssh-rsa AAAA".to_owned()]));
        assert!(known.contains(" -o StrictHostKeyChecking=yes "), "{known}");
        assert!(known.contains(" -o HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256,ssh-ed25519,"), "{known}");
    }
}
