//! The build spec the agent writes to `/run/oxarium/build/spec.json`
//! (`fleet-protocol.md`, "Build instances").
//!
//! The agent has already checked it; it is checked again here because the
//! values end up in arguments of other programs. No error names a value of
//! a secret field, and [`Secret`] never prints itself.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

use crate::paths;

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
    Git { clone_url: Secret, sha: String, token: Option<Secret> },
}

/// A service the project already has; `None` is decided by the builder.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct SpecService {
    pub name: String,
    pub root: Option<String>,
    pub builder: Option<String>,
    pub dockerfile: Option<String>,
    pub build: Option<String>,
    pub start: Option<String>,
    pub output: Option<String>,
    pub port: Option<u32>,
    pub repository: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Push {
    pub registry: String,
    pub repository_prefix: String,
    pub username: String,
    pub token: Secret,
}

/// The agent enforces the limits; the builder only sizes the source by the disk.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Resources {
    #[serde(default)]
    pub disk_bytes: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Spec {
    pub deployment_id: String,
    pub source: Source,
    #[serde(default)]
    pub services: Vec<SpecService>,
    #[serde(default)]
    pub build_env: BTreeMap<String, Secret>,
    pub push: Push,
    #[serde(default)]
    pub cache: bool,
    pub static_base: Option<String>,
    pub artifacts_url: Option<Secret>,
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
fn http_url(url: &str) -> bool {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"));
    rest.is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        && url.len() <= 8192
        && url.bytes().all(|b| b.is_ascii_graphic())
}

pub fn valid_env_key(key: &str) -> bool {
    let b = key.as_bytes();
    !b.is_empty()
        && b.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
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

fn check(spec: &Spec) -> Result<(), String> {
    let id = spec.deployment_id.as_bytes();
    if id.is_empty() || id.len() > 64 || !id.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    {
        return Err("spec: deployment_id must be lowercase letters, digits and dashes (max 64)".into());
    }
    match &spec.source {
        Source::Archive { url, sha256 } => {
            if !http_url(url.expose()) {
                return Err("spec: source.url must be an http(s) URL".into());
            }
            if !hex(sha256, &[64]) {
                return Err("spec: source.sha256 must be 64 lowercase hex digits".into());
            }
        }
        Source::Git { clone_url, sha, token } => {
            if !http_url(clone_url.expose()) {
                return Err("spec: source.clone_url must be an http(s) URL".into());
            }
            if !hex(sha, &[40, 64]) {
                return Err("spec: source.sha must be a full commit id".into());
            }
            if token
                .as_ref()
                .is_some_and(|t| t.expose().is_empty() || !t.expose().bytes().all(|b| b.is_ascii_graphic()))
            {
                return Err("spec: source.token must be printable ASCII".into());
            }
        }
    }
    if spec.artifacts_url.as_ref().is_some_and(|u| !http_url(u.expose())) {
        return Err("spec: artifacts_url must be an http(s) URL".into());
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
    /// Every secret value of the spec, for the redactor.
    pub fn secrets(&self) -> Vec<String> {
        let mut secrets = vec![self.push.token.expose().to_owned()];
        match &self.source {
            Source::Archive { url, .. } => secrets.push(url.expose().to_owned()),
            Source::Git { clone_url, token, .. } => {
                secrets.push(clone_url.expose().to_owned());
                secrets.extend(token.iter().map(|t| t.expose().to_owned()));
            }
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
            "build_env": { "NEXT_PUBLIC_API_URL": ENV_VALUE },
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
        assert!(matches!(&spec.source, Source::Archive { url, .. } if url.expose() == SOURCE_URL));
        assert_eq!(spec.services[0].root.as_deref(), Some("apps/web"));
        assert_eq!(spec.services[0].builder.as_deref(), Some("auto"));
        assert_eq!(spec.services[0].start, None);
        assert_eq!(spec.services[0].port, Some(8080));
        assert_eq!(spec.build_env["NEXT_PUBLIC_API_URL"].expose(), ENV_VALUE);
        assert!(spec.cache);
        assert_eq!(spec.max_image_bytes, Some(1073741824));
        assert_eq!(spec.resources.disk_bytes, 2147483648);
        assert_eq!(spec.timeout_s, 900);
        let mut secrets = spec.secrets();
        secrets.sort();
        assert_eq!(secrets, [ARTIFACTS_URL, SOURCE_URL, TOKEN]);
    }

    #[test]
    fn git_source() {
        let mut d = document();
        d["source"] = serde_json::json!({ "type": "git", "clone_url": "https://github.com/a/b.git",
            "sha": "0123456789abcdef0123456789abcdef01234567", "token": "ghs_clone-token-1" });
        let spec = spec_of(&d).unwrap();
        assert!(matches!(&spec.source, Source::Git { token: Some(t), .. } if t.expose() == "ghs_clone-token-1"));
        assert!(spec.secrets().contains(&"ghs_clone-token-1".to_owned()));
        d["source"]["sha"] = "main".into();
        assert!(spec_of(&d).unwrap_err().contains("source.sha"));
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
