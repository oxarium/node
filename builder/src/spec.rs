//! The build spec the agent writes to `/run/oxarium/build/spec.json`
//! (`fleet-protocol.md`, "Build instances").
//!
//! The agent has already checked it; it is checked again here because the
//! values end up in arguments of other programs. No error names a value of
//! a secret field, and [`Secret`] never prints itself.

use std::collections::BTreeMap;
use std::fmt;

use data_encoding::BASE64;
use serde::Deserialize;

use crate::{git, paths};

/// Who asks for a repository when nobody else is named: GitHub's name for the token of an app.
const APP_USER: &str = "x-access-token";

/// A value that must not reach a log, an argument list or `status.json`.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    #[cfg(test)]
    pub fn new(value: &str) -> Self {
        Self(value.to_owned())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[secret]")
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Source {
    Archive { url: Secret, sha256: String },
    Git(Git),
}

/// A repository by its address, and what opens it.
#[derive(Clone, Debug, Deserialize)]
pub struct Git {
    pub clone_url: Secret,
    pub sha: Option<String>,
    /// Its head is taken. With neither of them it is the head of the repository's default branch.
    pub branch: Option<String>,
    /// The commit that a push has named. The head of the branch may become it a little later.
    pub expected: Option<String>,
    pub username: Option<String>,
    pub token: Option<Secret>,
    pub ssh: Option<Ssh>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Ssh {
    /// A file as OpenSSH writes it.
    pub private_key: Secret,
    /// The server's, as `type base64`. `None`: nobody knows it yet.
    pub host_keys: Option<Vec<String>>,
}

impl Git {
    /// User name and token as HTTP Basic sends them.
    pub fn basic(&self) -> Option<String> {
        let token = self.token.as_ref()?.expose();
        let user = self.username.as_deref().unwrap_or(APP_USER);
        Some(BASE64.encode(format!("{user}:{token}").as_bytes()))
    }

    /// The address is none unless somebody has written a password into it: people should read which server it was.
    fn secrets(&self) -> Vec<String> {
        let url = self.clone_url.expose();
        let has_password = self.ssh.is_none() && url.split('/').nth(2).is_some_and(|place| place.contains('@'));
        let mut secrets: Vec<String> = has_password.then(|| url.to_owned()).into_iter().collect();
        secrets.extend(self.token.iter().map(|token| token.expose().to_owned()));
        secrets.extend(self.basic());
        // What is printed is looked through line by line.
        let key = self.ssh.iter().flat_map(|ssh| ssh.private_key.expose().lines());
        secrets.extend(key.filter(|line| line.len() >= 16 && !line.starts_with('-')).map(str::to_owned));
        secrets
    }
}

/// A service the project already has; `None` is decided by the builder.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct SpecService {
    pub name: String,
    /// It came with the file of another version: this one has it only where its own file names it.
    #[serde(default)]
    pub if_listed: bool,
    pub root: Option<String>,
    pub builder: Option<String>,
    pub dockerfile: Option<String>,
    pub build: Option<String>,
    pub start: Option<String>,
    pub output: Option<String>,
    pub port: Option<u32>,
    /// Name and folder of each disk that it has.
    pub disks: Option<BTreeMap<String, String>>,
    pub repository: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Push {
    pub registry: String,
    pub repository_prefix: String,
    pub username: String,
    pub token: Secret,
}

/// A compose file of the repository, which says what runs in place of services.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Compose {
    /// Its path from the top. `None`: the one that lies there.
    pub file: Option<String>,
    /// The text of an `oxarium.json`, in place of the one beside the file.
    pub settings: Option<String>,
}

/// The agent enforces the limits. The builder sizes the source by the disk, and by the memory how much runs at once.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Resources {
    #[serde(default)]
    pub disk_bytes: u64,
    #[serde(default)]
    pub memory_bytes: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Spec {
    pub deployment_id: String,
    /// `None` once it is there: the build goes on without what opened it.
    pub source: Option<Source>,
    #[serde(default)]
    pub services: Vec<SpecService>,
    pub compose: Option<Compose>,
    /// The variables of the project that its builds see.
    #[serde(default)]
    pub build_env: BTreeMap<String, Secret>,
    /// Another one with every change of them: a layer of the cache knows nothing of the secrets that it was made with.
    pub build_env_mark: Option<String>,
    /// The names of those that builds do not see.
    #[serde(default)]
    pub build_env_unseen: Vec<String>,
    /// Where each service will be found, and as `*` where one will that the project does not have yet, with a `*` in
    /// the place of its name.
    #[serde(default)]
    pub addresses: BTreeMap<String, String>,
    pub push: Push,
    #[serde(default)]
    pub cache: bool,
    pub static_base: Option<String>,
    pub artifacts_url: Option<Secret>,
    /// Certificates that this build trusts beside the usual ones: of a server that has made its own.
    pub ca: Option<String>,
    pub max_image_bytes: Option<u64>,
    #[serde(default)]
    pub resources: Resources,
    pub timeout_s: u64,
}

pub const MAX_SERVICES: usize = 10;
pub const MAX_SPEC_BYTES: u64 = 1024 * 1024;

fn hex(s: &str, lengths: &[usize]) -> bool {
    lengths.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `http://` or `https://` followed by a host, nothing a command line or a
/// configuration file could misread.
pub fn http_url(url: &str) -> bool {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        && url.len() <= 8192
        && url.bytes().all(|b| b.is_ascii_graphic())
}

/// `ssh://user@host[:port]/path`, of characters that neither `git` nor `ssh` nor a shell takes for something else.
fn ssh_url(url: &str) -> bool {
    let plain = |text: &str, more: &[u8]| {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b) || more.contains(&b))
    };
    let Some((place, path)) = url.strip_prefix("ssh://").and_then(|rest| rest.split_once('/')) else { return false };
    let Some((user, _)) = place.split_once('@') else { return false };
    let Some(server) = git::Server::of(url) else { return false };
    url.len() <= 8192
        && plain(user, b"")
        && plain(&server.host, b":")
        && !user.starts_with('-')
        && !server.host.starts_with('-')
        && plain(path, b"/~+%")
}

/// A branch as git names one (the control plane's rule).
pub fn is_branch(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with(['-', '/'])
        && !name.ends_with(['/', '.'])
        && !["..", "//", "@{"].iter().any(|part| name.contains(part))
        && !name.contains(|c: char| c.is_control() || " ~^:?*[\\".contains(c))
}

pub fn valid_env_key(key: &str) -> bool {
    let b = key.as_bytes();
    !b.is_empty()
        && b.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// How the names begin whose values a framework writes into the pages of a site, where every visitor reads them.
const PUBLIC_PREFIXES: [&str; 9] = [
    "NEXT_PUBLIC_",
    "VITE_",
    "PUBLIC_",
    "NUXT_PUBLIC_",
    "REACT_APP_",
    "GATSBY_",
    "EXPO_PUBLIC_",
    "NG_APP_",
    "VUE_APP_",
];

pub fn is_public_key(key: &str) -> bool {
    PUBLIC_PREFIXES.iter().any(|start| key.starts_with(start))
}

/// The name without such a beginning.
pub fn without_public(key: &str) -> &str {
    PUBLIC_PREFIXES.iter().find_map(|start| key.strip_prefix(start)).unwrap_or(key)
}

/// Parses and checks the spec. The error is safe to report.
pub fn parse(text: &[u8]) -> Result<Spec, String> {
    // serde_json's messages can quote the offending value, which may be a
    // secret: only the position is reported.
    let spec: Spec = serde_json::from_slice(text).map_err(|e| {
        format!("spec.json is not a build spec ({:?} error at line {} column {})", e.classify(), e.line(), e.column())
    })?;
    check(&spec)?;
    Ok(spec)
}

fn check_git(source: &Git) -> Result<(), String> {
    let url = source.clone_url.expose();
    match &source.ssh {
        Some(ssh) => {
            if !ssh_url(url) {
                return Err("spec: source.clone_url must be ssh://user@host/path when a key opens it".into());
            }
            let key = ssh.private_key.expose();
            let is_key = key.starts_with("-----BEGIN ") && key.trim_end().ends_with(" PRIVATE KEY-----");
            if !is_key || key.len() > 16 * 1024 || !key.bytes().all(|b| b.is_ascii_graphic() || b" \n".contains(&b)) {
                return Err("spec: source.ssh.private_key is not a private key".into());
            }
            if ssh
                .host_keys
                .as_ref()
                .is_some_and(|keys| keys.is_empty() || keys.iter().any(|key| git::host_key(key).as_ref() != Some(key)))
            {
                return Err("spec: source.ssh.host_keys must be keys of a server".into());
            }
        }
        None if !http_url(url) => return Err("spec: source.clone_url must be an http(s) URL".into()),
        None => {}
    }
    if source.ssh.is_some() && source.token.is_some() {
        return Err("spec: source has a token and a key".into());
    }
    for (field, commit) in [("sha", &source.sha), ("expected", &source.expected)] {
        if commit.as_ref().is_some_and(|commit| !hex(commit, &[40, 64])) {
            return Err(format!("spec: source.{field} must be a full commit id"));
        }
    }
    if source.branch.as_ref().is_some_and(|branch| !is_branch(branch)) {
        return Err("spec: source.branch is not a branch".into());
    }
    let is_text = |text: &str| !text.is_empty() && !text.contains(char::is_control);
    if source.username.as_ref().is_some_and(|name| !is_text(name) || name.contains(':')) {
        return Err("spec: source.username is not a user name".into());
    }
    if source.token.as_ref().is_some_and(|token| !is_text(token.expose())) {
        return Err("spec: source.token is empty or has control characters".into());
    }
    Ok(())
}

fn check(spec: &Spec) -> Result<(), String> {
    let id = spec.deployment_id.as_bytes();
    if id.is_empty() || id.len() > 64 || !id.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    {
        return Err("spec: deployment_id must be lowercase letters, digits and dashes (max 64)".into());
    }
    match &spec.source {
        Some(Source::Archive { url, sha256 }) => {
            if !http_url(url.expose()) {
                return Err("spec: source.url must be an http(s) URL".into());
            }
            if !hex(sha256, &[64]) {
                return Err("spec: source.sha256 must be 64 lowercase hex digits".into());
            }
        }
        Some(Source::Git(source)) => check_git(source)?,
        None => {}
    }
    if spec.artifacts_url.as_ref().is_some_and(|u| !http_url(u.expose())) {
        return Err("spec: artifacts_url must be an http(s) URL".into());
    }
    if spec.ca.as_ref().is_some_and(|ca| !ca.contains("-----BEGIN CERTIFICATE-----")) {
        return Err("spec: ca has no certificate".into());
    }
    let push = &spec.push;
    if !paths::is_registry_host(&push.registry) {
        return Err("spec: push.registry must be a registry host".into());
    }
    if !paths::is_repository(&push.repository_prefix)
        || !push.repository_prefix.starts_with(&format!("{}/", push.registry))
    {
        return Err("spec: push.repository_prefix must be a repository path under push.registry".into());
    }
    if push.username.is_empty()
        || push.username.len() > 128
        || !push.username.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err("spec: push.username is not a user name".into());
    }
    let token = push.token.expose();
    if token.is_empty() || token.chars().any(char::is_control) {
        return Err("spec: push.token is empty or has control characters".into());
    }
    if spec.services.len() > MAX_SERVICES {
        return Err(format!("spec: more than {MAX_SERVICES} services"));
    }
    if let Some(compose) = &spec.compose {
        if !spec.services.is_empty() {
            return Err("spec: a compose file says itself which services there are".into());
        }
        if compose.file.as_ref().is_some_and(|file| !paths::is_contained(file)) {
            return Err("spec: compose.file must be a relative path inside the repository".into());
        }
    }
    for (i, service) in spec.services.iter().enumerate() {
        if !paths::is_service_name(&service.name) {
            return Err(format!("spec: services[{i}].name is not a service name"));
        }
        if spec.services[..i].iter().any(|s| s.name == service.name) {
            return Err(format!("spec: service {} is listed twice", service.name));
        }
        if let Some(repository) = &service.repository
            && (!paths::is_repository(repository) || !repository.starts_with(&format!("{}/", push.repository_prefix)))
        {
            return Err(format!(
                "spec: the repository of service {} is not under push.repository_prefix",
                service.name
            ));
        }
    }
    for (key, value) in &spec.build_env {
        if !valid_env_key(key) {
            return Err("spec: a build_env key is not a variable name".into());
        }
        if value.expose().contains('\0') {
            return Err(format!("spec: build_env {key} contains a NUL byte"));
        }
    }
    if spec.build_env_mark.as_ref().is_some_and(|mark| !hex(mark, &[16])) {
        return Err("spec: build_env_mark must be 16 lowercase hex digits".into());
    }
    if !spec.build_env_unseen.iter().all(|name| valid_env_key(name)) {
        return Err("spec: build_env_unseen has something else than variable names".into());
    }
    if !spec.addresses.values().all(|address| http_url(address) && address.len() <= 300) {
        return Err("spec: addresses has something else than http(s) URLs".into());
    }
    if let Some(base) = &spec.static_base
        && !paths::is_image_reference(base)
    {
        return Err("spec: static_base is not an image reference".into());
    }
    if spec.timeout_s == 0 || spec.timeout_s > 24 * 3600 {
        return Err("spec: timeout_s must be between 1 and 86400".into());
    }
    Ok(())
}

impl Spec {
    /// Where a service will be found, as far as the control plane knows.
    pub fn address_of(&self, service: &str) -> Option<String> {
        let of_a_new_one = || self.addresses.get("*").map(|address| address.replace('*', service));
        self.addresses.get(service).cloned().or_else(of_a_new_one)
    }

    /// Every secret value of the spec, for the redactor.
    pub fn secrets(&self) -> Vec<String> {
        let mut secrets = vec![self.push.token.expose().to_owned()];
        match &self.source {
            Some(Source::Archive { url, .. }) => secrets.push(url.expose().to_owned()),
            Some(Source::Git(source)) => secrets.extend(source.secrets()),
            None => {}
        }
        secrets.extend(self.artifacts_url.iter().map(|u| u.expose().to_owned()));
        secrets
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const TOKEN: &str = "push-token-5512-secret";
    pub const SOURCE_URL: &str = "https://s3.example.com/src/a.tar.zst?X-Amz-Signature=source-signature-771";
    pub const ARTIFACTS_URL: &str = "https://s3.example.com/art/a?X-Amz-Signature=artefact-signature-993";
    pub const ENV_VALUE: &str = "build-env-value-8821";

    /// The example of the contract.
    pub fn document() -> serde_json::Value {
        serde_json::json!({
            "image": "registry.example.com/oxarium-builder:1@sha256:aa",
            "deployment_id": "01938f4e-7a1b-7c3d-9e2f-0123456789ab",
            "source": { "type": "archive", "url": SOURCE_URL, "sha256": "ab".repeat(32) },
            "services": [
                { "name": "web", "root": "apps/web", "builder": "auto", "dockerfile": null, "build": null,
                  "start": null, "output": null, "port": 8080, "repository": "registry.example.com/p4k9x2m7qa/web" }
            ],
            "build_env": { "SENTRY_AUTH_TOKEN": ENV_VALUE }, "build_env_mark": "0123456789abcdef",
            "build_env_unseen": ["STRIPE_SECRET_KEY"],
            "addresses": { "web": "https://shop.example.com", "*": "https://*-p4k9x2m7qa.apps.example.com" },
            "push": { "registry": "registry.example.com", "repository_prefix": "registry.example.com/p4k9x2m7qa",
                      "username": "oxa-build", "token": TOKEN },
            "cache": true,
            "static_base": format!("registry.example.com/oxarium/static:1@sha256:{}", "cd".repeat(32)),
            "artifacts_url": ARTIFACTS_URL,
            "max_image_bytes": 1073741824u64,
            "resources": { "cpu_millis": 1000, "memory_bytes": 402653184u64, "disk_bytes": 2147483648u64, "pids": 512 },
            "weights": { "cpu": 10, "io": 10 },
            "timeout_s": 900
        })
    }

    pub fn spec_of(document: &serde_json::Value) -> Result<Spec, String> {
        parse(document.to_string().as_bytes())
    }

    #[test]
    fn contract_example() {
        let spec = spec_of(&document()).unwrap();
        assert_eq!(spec.deployment_id, "01938f4e-7a1b-7c3d-9e2f-0123456789ab");
        assert!(matches!(&spec.source, Some(Source::Archive { url, .. }) if url.expose() == SOURCE_URL));
        assert_eq!(spec.services[0].root.as_deref(), Some("apps/web"));
        assert_eq!(spec.services[0].builder.as_deref(), Some("auto"));
        assert_eq!(spec.services[0].start, None);
        assert_eq!(spec.services[0].port, Some(8080));
        assert_eq!(spec.build_env["SENTRY_AUTH_TOKEN"].expose(), ENV_VALUE);
        assert_eq!(spec.address_of("web").as_deref(), Some("https://shop.example.com"));
        assert_eq!(spec.address_of("api").as_deref(), Some("https://api-p4k9x2m7qa.apps.example.com"));
        assert_eq!((spec.build_env_mark.as_deref(), spec.build_env_unseen.len()), (Some("0123456789abcdef"), 1));
        assert!(spec.cache);
        assert_eq!(spec.max_image_bytes, Some(1073741824));
        assert_eq!((spec.resources.disk_bytes, spec.resources.memory_bytes), (2147483648, 402653184));
        assert_eq!(spec.timeout_s, 900);
        let mut secrets = spec.secrets();
        secrets.sort();
        assert_eq!(secrets, [ARTIFACTS_URL, SOURCE_URL, TOKEN]);
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    /// Of nobody: written for this test.
    const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA-first-line\nb3BlbnNzaC1r-second-line\n\
        c2hvcnQ=\n-----END OPENSSH PRIVATE KEY-----\n";
    pub const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4";

    fn git_of(source: serde_json::Value) -> Result<Git, String> {
        let mut d = document();
        d["source"] = source;
        d["source"]["type"] = "git".into();
        match spec_of(&d)?.source {
            Some(Source::Git(source)) => Ok(source),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_repository_over_https() {
        let github =
            serde_json::json!({ "clone_url": "https://github.com/a/b.git", "sha": SHA, "token": "ghs_clone-token-1" });
        let source = git_of(github.clone()).unwrap();
        assert_eq!(source.sha.as_deref(), Some(SHA));
        let basic = BASE64.encode(b"x-access-token:ghs_clone-token-1");
        assert_eq!(source.basic().as_ref(), Some(&basic));
        // The address is no secret, or nobody would read which server has not answered.
        assert_eq!(source.secrets(), ["ghs_clone-token-1", &basic]);

        // Any other Git: by a branch, and with a password as people have them.
        let source = git_of(serde_json::json!({ "clone_url": "https://git.example.com/a/b", "branch": "feature/x",
            "expected": SHA, "username": "jürgen", "token": "two words" }))
        .unwrap();
        assert_eq!((source.branch.as_deref(), source.expected.as_deref()), (Some("feature/x"), Some(SHA)));
        assert_eq!(source.basic(), Some(BASE64.encode("jürgen:two words".as_bytes())));
        let open = git_of(serde_json::json!({ "clone_url": "https://git.example.com/a/b", "sha": null })).unwrap();
        assert!(open.secrets().is_empty() && open.basic().is_none() && open.sha.is_none() && open.branch.is_none());

        for (field, value) in [
            ("sha", "main"),
            ("expected", "0123"),
            ("branch", "a..b"),
            ("branch", "-x"),
            ("branch", ""),
            ("username", "a:b"),
            ("token", "a\nb"),
            ("token", ""),
            ("clone_url", "ssh://git@git.example.com/a/b"),
            ("clone_url", "file:///etc"),
        ] {
            let mut wrong = github.clone();
            wrong[field] = value.into();
            let error = git_of(wrong).unwrap_err();
            assert!(error.contains(&format!("source.{field}")), "{field}: {error}");
        }
    }

    #[test]
    fn a_repository_over_ssh() {
        let good = serde_json::json!({ "clone_url": "ssh://git@git.example.com:2222/a/b.git",
            "ssh": { "private_key": KEY, "host_keys": [HOST_KEY] } });
        let source = git_of(good.clone()).unwrap();
        // Line by line, as it would be printed. What every key has is no secret.
        assert_eq!(source.secrets(), ["b3BlbnNzaC1rZXktdjEA-first-line", "b3BlbnNzaC1r-second-line"]);
        let mut unknown = good.clone();
        unknown["ssh"]["host_keys"] = serde_json::Value::Null;
        assert!(git_of(unknown).unwrap().ssh.unwrap().host_keys.is_none());

        for url in ["ssh://git@[2001:db8::1]:2222/a/b.git", "ssh://git@git.example.com/~a/b%20c+d.git"] {
            let mut right = good.clone();
            right["clone_url"] = url.into();
            assert!(git_of(right).is_ok(), "{url}");
        }
        for url in [
            "https://git.example.com/a/b.git",
            "ssh://git.example.com/a/b.git",
            "ssh://-oProxyCommand=x@git.example.com/a/b.git",
            "ssh://git@-oProxyCommand=x/a/b.git",
            "ssh://git@git.example.com:x/a/b.git",
            "ssh://git@git.example.com/a;b",
            "ssh://git@git.example.com/a'b",
            "ssh://git@git.example.com/",
            "ssh://git:password@git.example.com/a/b",
        ] {
            let mut wrong = good.clone();
            wrong["clone_url"] = url.into();
            assert!(git_of(wrong).unwrap_err().contains("source.clone_url"), "{url}");
        }
        for (pointer, value) in [
            ("/ssh/private_key", serde_json::json!("not a key")),
            ("/ssh/private_key", serde_json::json!(KEY.replace("first", "fi\rst"))),
            ("/ssh/host_keys", serde_json::json!([])),
            ("/ssh/host_keys", serde_json::json!([format!("{HOST_KEY} root@git")])),
            ("/ssh/host_keys", serde_json::json!([format!("{HOST_KEY}\n* {HOST_KEY}")])),
            ("/ssh/host_keys", serde_json::json!(["ssh-ed25519 AAAA"])),
        ] {
            let mut wrong = good.clone();
            *wrong.pointer_mut(pointer).unwrap() = value;
            let error = git_of(wrong).unwrap_err();
            assert!(error.contains("source.ssh") && !error.contains("first"), "{pointer}: {error}");
        }
        let mut both = good;
        both["token"] = "t".into();
        assert!(git_of(both).unwrap_err().contains("a token and a key"));
    }

    #[test]
    fn a_build_goes_on_without_its_source() {
        let mut d = document();
        d["source"] = serde_json::Value::Null;
        let spec = spec_of(&d).unwrap();
        assert!(spec.source.is_none());
        assert!(!spec.secrets().iter().any(|secret| secret.contains("source-signature")));
    }

    #[test]
    fn refused_values_and_errors_without_secrets() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("/deployment_id", "a,push=false".into()),
            ("/deployment_id", "".into()),
            ("/source/url", "file:///etc/passwd".into()),
            ("/source/url", format!("{SOURCE_URL} --upload-file /x").into()),
            ("/source/sha256", "AB".repeat(32).into()),
            ("/source/type", "svn".into()),
            ("/artifacts_url", format!("ftp://x/{ARTIFACTS_URL}").into()),
            ("/push/registry", "registry.example.com/x".into()),
            ("/push/repository_prefix", "other.example.com/p4k9x2m7qa".into()),
            ("/push/repository_prefix", "registry.example.com/p,push=false".into()),
            ("/push/username", "a b".into()),
            ("/push/token", format!("{TOKEN}\n").into()),
            ("/push/token", 7.into()),
            ("/services/0/name", "Web".into()),
            ("/services/0/repository", "registry.example.com/other/web".into()),
            ("/services/0/repository", "registry.example.com/p4k9x2m7qa/web,name=evil".into()),
            ("/services/0/port", ENV_VALUE.into()),
            ("/build_env/NEXT_PUBLIC_API_URL", serde_json::json!([ENV_VALUE])),
            ("/build_env/bad-key", ENV_VALUE.into()),
            ("/build_env_mark", "one more".into()),
            ("/build_env_unseen", serde_json::json!(["A", "a b"])),
            ("/static_base", "registry.example.com/static:1 --opt x".into()),
            ("/timeout_s", 0.into()),
        ];
        for (pointer, value) in cases {
            let mut d = document();
            match d.pointer_mut(pointer) {
                Some(slot) => *slot = value,
                None => {
                    let (parent, key) = pointer.rsplit_once('/').unwrap();
                    d.pointer_mut(parent).unwrap()[key] = value;
                }
            }
            let error = spec_of(&d).expect_err(pointer);
            for secret in [TOKEN, SOURCE_URL, ARTIFACTS_URL, ENV_VALUE, "signature"] {
                assert!(!error.contains(secret), "{pointer}: {error}");
            }
        }
        assert!(parse(b"{").is_err());
        let debug = format!("{:?}", spec_of(&document()).unwrap());
        for secret in [TOKEN, SOURCE_URL, ARTIFACTS_URL, ENV_VALUE] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }

    #[test]
    fn unknown_fields_are_ignored_and_optional_ones_may_be_absent() {
        let mut d = document();
        d["later_field"] = 1.into();
        for key in ["services", "build_env", "cache", "static_base", "artifacts_url", "max_image_bytes"] {
            d.as_object_mut().unwrap().remove(key);
        }
        let spec = spec_of(&d).unwrap();
        assert!(spec.services.is_empty() && spec.build_env.is_empty() && !spec.cache);
        assert!(spec.static_base.is_none() && spec.artifacts_url.is_none() && spec.max_image_bytes.is_none());
    }
}
