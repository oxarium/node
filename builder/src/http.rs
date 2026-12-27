//! The builder's HTTP requests: the source archive, the artefact upload and
//! the pushed manifest. No redirect is followed, no proxy is read from the
//! environment, and every error text is redacted by the caller before it is
//! shown (a URL here is a presigned secret).

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::{BASE64, HEXLOWER};
use sha2::{Digest, Sha256};
use ureq::tls::{PemItem, RootCerts, TlsConfig, TlsProvider, parse_pem};

/// ring, as everywhere in the fleet (builds statically, no C++ toolchain).
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Where the image has the certificates that everybody trusts.
const USUAL: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Writes them and those of the spec into one file: `git`, BuildKit and [`agent`] read it instead of the usual one.
pub fn trust(own: &str, file: &Path) -> Result<(), String> {
    let mut all = std::fs::read_to_string(USUAL).map_err(|e| format!("{USUAL}: {e}"))?;
    all.push('\n');
    all.push_str(own);
    std::fs::write(file, all).map_err(|e| format!("{}: {e}", file.display()))
}

/// `ca`: a file with the certificates that are trusted instead of the usual ones.
pub fn agent(timeout: Duration, ca: Option<&Path>) -> Result<ureq::Agent, String> {
    let roots = match ca {
        Some(file) => {
            let pem = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let certificates = parse_pem(&pem).filter_map(|item| match item {
                Ok(PemItem::Certificate(certificate)) => Some(certificate),
                _ => None,
            });
            RootCerts::Specific(Arc::new(certificates.collect()))
        }
        None => RootCerts::WebPki,
    };
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(provider())
        .build();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .timeout_connect(Some(Duration::from_secs(20).min(timeout)))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .proxy(None)
        .user_agent("oxarium-build")
        .tls_config(tls)
        .build()
        .new_agent();
    Ok(agent)
}

/// Where the server of `url` sends whoever asks for it.
pub fn sent_on(agent: &ureq::Agent, url: &str, basic: Option<&str>) -> Result<String, String> {
    let mut request = agent.get(url);
    if let Some(basic) = basic {
        request = request.header("Authorization", format!("Basic {basic}"));
    }
    let response = request.call().map_err(|e| format!("request failed: {e}"))?;
    let to = response.headers().get("location").filter(|_| response.status().is_redirection());
    let to = to.and_then(|to| to.to_str().ok()).ok_or("it sends on, but not where to")?;
    Ok(to.to_owned())
}

/// Downloads `url` to `destination` (at most `max_bytes`) and returns the
/// SHA-256 of what was written.
pub fn download(agent: &ureq::Agent, url: &str, destination: &Path, max_bytes: u64) -> Result<String, String> {
    let mut response = agent.get(url).call().map_err(|e| format!("request failed: {e}"))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("the source URL answered {status}"));
    }
    if response.body().content_length().is_some_and(|n| n > max_bytes) {
        return Err(format!("the source is larger than {max_bytes} bytes"));
    }
    let mut reader = response.body_mut().with_config().limit(max_bytes + 1).reader();
    let mut file = std::fs::File::create(destination).map_err(|e| format!("cannot store the source: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buffer).map_err(|e| format!("download failed: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(format!("the source is larger than {max_bytes} bytes"));
        }
        hasher.update(&buffer[..n]);
        file.write_all(&buffer[..n]).map_err(|e| format!("cannot store the source: {e}"))?;
    }
    Ok(HEXLOWER.encode(&hasher.finalize()))
}

/// `PUT`s the artefact archive to its presigned URL.
pub fn put(agent: &ureq::Agent, url: &str, body: &[u8]) -> Result<(), String> {
    let response = agent
        .put(url)
        .header("Content-Type", "application/zstd")
        .send(body)
        .map_err(|e| format!("request failed: {e}"))?;
    match response.status().as_u16() {
        200..=299 => Ok(()),
        status => Err(format!("the artefact URL answered {status}")),
    }
}

/// A registry and the credentials of the spec.
pub struct Registry<'a> {
    pub agent: &'a ureq::Agent,
    /// `host[:port]`.
    pub host: &'a str,
    /// Plain HTTP: only for hosts the image's configuration lists.
    pub plain_http: bool,
    pub username: &'a str,
    pub token: &'a str,
}

const MANIFEST_TYPES: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, \
     application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json";
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// What the registry holds under the digest of a pushed image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pushed {
    /// Compressed: its layers and its configuration.
    pub bytes: u64,
    /// The one port that it says it listens on.
    pub port: Option<u16>,
}

fn percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The parameters of a `WWW-Authenticate` challenge: scheme and `key="value"` pairs.
pub fn challenge(header: &str) -> (String, Vec<(String, String)>) {
    let (scheme, rest) = header.trim().split_once(' ').unwrap_or((header.trim(), ""));
    let mut pairs = Vec::new();
    let mut rest = rest.trim_start();
    while let Some((key, after)) = rest.split_once('=') {
        let key = key.trim().trim_start_matches(',').trim().to_ascii_lowercase();
        let (value, tail) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
            None => after.split_once(',').unwrap_or((after, "")),
        };
        pairs.push((key, value.to_owned()));
        rest = tail.trim_start().trim_start_matches(',').trim_start();
    }
    (scheme.to_ascii_lowercase(), pairs)
}

impl Registry<'_> {
    fn basic(&self) -> String {
        format!("Basic {}", BASE64.encode(format!("{}:{}", self.username, self.token).as_bytes()))
    }

    /// The `Authorization` value for pulling from `name`, by the challenge the registry sent.
    fn authorization(&self, name: &str, header: &str) -> Result<String, String> {
        let (scheme, pairs) = challenge(header);
        let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        match scheme.as_str() {
            "basic" => Ok(self.basic()),
            "bearer" => {
                let realm = get("realm").ok_or("the registry's challenge has no realm")?;
                // The password goes to the token service: over TLS, unless the registry itself is plain HTTP.
                if !(realm.starts_with("https://") || (self.plain_http && realm.starts_with("http://"))) {
                    return Err("the registry's token service is not an https URL".into());
                }
                let separator = if realm.contains('?') { '&' } else { '?' };
                let url = format!(
                    "{realm}{separator}service={}&scope={}",
                    percent(get("service").unwrap_or("")),
                    percent(&format!("repository:{name}:pull"))
                );
                let mut response = self
                    .agent
                    .get(&url)
                    .header("Authorization", self.basic())
                    .call()
                    .map_err(|e| format!("the registry's token service failed: {e}"))?;
                let status = response.status().as_u16();
                if status != 200 {
                    return Err(format!("the registry's token service answered {status}"));
                }
                let body = response
                    .body_mut()
                    .with_config()
                    .limit(64 * 1024)
                    .read_to_vec()
                    .map_err(|e| format!("token: {e}"))?;
                let json: serde_json::Value =
                    serde_json::from_slice(&body).map_err(|_| "the token answer is not JSON")?;
                let token = json
                    .get("token")
                    .or_else(|| json.get("access_token"))
                    .and_then(|t| t.as_str())
                    .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
                    .ok_or("the token answer has no token")?;
                Ok(format!("Bearer {token}"))
            }
            _ => Err("the registry asks for an unknown authentication scheme".into()),
        }
    }

    /// What the registry holds under `digest`, of `manifests` or `blobs`.
    fn read(&self, name: &str, kind: &str, digest: &str) -> Result<serde_json::Value, String> {
        let scheme = if self.plain_http { "http" } else { "https" };
        let url = format!("{scheme}://{}/v2/{name}/{kind}/{digest}", self.host);
        let get = |authorization: Option<&str>| {
            let mut request = self.agent.get(&url).header("Accept", MANIFEST_TYPES);
            if let Some(value) = authorization {
                request = request.header("Authorization", value);
            }
            request.call().map_err(|e| format!("the registry cannot be reached: {e}"))
        };
        let mut response = get(None)?;
        if response.status().as_u16() == 401 {
            let header = response
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .ok_or("the registry answered 401 without a challenge")?
                .to_owned();
            response = get(Some(&self.authorization(name, &header)?))?;
        }
        if response.status().is_redirection() {
            // Blobs may lie elsewhere, under an address that lets in whoever has it: no password goes there.
            let to = response.headers().get("location").and_then(|to| to.to_str().ok()).unwrap_or_default();
            let to = if to.starts_with('/') { format!("{scheme}://{}{to}", self.host) } else { to.to_owned() };
            if !(to.starts_with("https://") || (self.plain_http && to.starts_with("http://"))) {
                return Err("the registry sends on to no https URL".into());
            }
            response = self.agent.get(&to).call().map_err(|e| format!("the registry's storage: {e}"))?;
        }
        let status = response.status().as_u16();
        if status != 200 {
            return Err(format!("the registry answered {status} for the pushed image"));
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_MANIFEST_BYTES)
            .read_to_vec()
            .map_err(|e| format!("the pushed image cannot be read: {e}"))?;
        // What the registry holds under the digest is what was pushed.
        let actual = format!("sha256:{}", HEXLOWER.encode(&Sha256::digest(&body)));
        if actual != digest {
            return Err("what the registry holds does not match the pushed digest".into());
        }
        serde_json::from_slice(&body).map_err(|_| "the pushed manifest is not JSON".into())
    }

    /// The port in the configuration of the image that `manifest` describes. An image without one is as good.
    fn port(&self, name: &str, manifest: &serde_json::Value, own: Option<u16>) -> Option<u16> {
        let digest = manifest.pointer("/config/digest")?.as_str()?;
        if !crate::paths::is_image_reference(&format!("{}/{name}@{digest}", self.host)) {
            return None;
        }
        port_of(&self.read(name, "blobs", digest).ok()?, own)
    }

    /// The image `repository@digest`. Also proves the registry holds the manifest. `own`: the port that the project's
    /// own Dockerfile exposes.
    pub fn pushed(&self, repository: &str, digest: &str, own: Option<u16>) -> Result<Pushed, String> {
        let name = repository
            .strip_prefix(self.host)
            .and_then(|r| r.strip_prefix('/'))
            .ok_or("repository outside the registry")?;
        let manifest = self.read(name, "manifests", digest)?;
        match manifest.get("manifests").and_then(|m| m.as_array()) {
            // An index: the images in it (attestations are not images).
            Some(children) => {
                let mut all = Pushed { bytes: 0, port: None };
                for child in children.iter().take(16) {
                    let kind = child.pointer("/annotations/vnd.docker.reference.type").and_then(|v| v.as_str());
                    if kind == Some("attestation-manifest") {
                        continue;
                    }
                    let digest = child
                        .get("digest")
                        .and_then(|d| d.as_str())
                        .ok_or("the pushed index has an entry without digest")?;
                    if !crate::paths::is_image_reference(&format!("{repository}@{digest}")) {
                        return Err("the pushed index has an invalid digest".into());
                    }
                    let manifest = self.read(name, "manifests", digest)?;
                    all.bytes = all.bytes.saturating_add(manifest_bytes(&manifest)?);
                    all.port = all.port.or_else(|| self.port(name, &manifest, own));
                }
                Ok(all)
            }
            None => Ok(Pushed { bytes: manifest_bytes(&manifest)?, port: self.port(name, &manifest, own) }),
        }
    }
}

/// The TCP port that an image's configuration tells: the one that its command names, else the one of its `EXPOSE`, of
/// which that of the project's `own` Dockerfile counts first.
pub fn port_of(configuration: &serde_json::Value, own: Option<u16>) -> Option<u16> {
    let words = |part: &str| configuration.pointer(part).and_then(|part| part.as_array()).into_iter().flatten();
    let command: Vec<&str> =
        words("/config/Entrypoint").chain(words("/config/Cmd")).filter_map(|word| word.as_str()).collect();
    let exposed = || {
        let ports = configuration.pointer("/config/ExposedPorts")?.as_object()?;
        crate::port::of_exposed(ports.keys().map(String::as_str))
    };
    crate::port::in_command(&command.join(" ")).or(own).or_else(exposed)
}

/// Sum of the sizes an image manifest lists.
pub fn manifest_bytes(manifest: &serde_json::Value) -> Result<u64, String> {
    let layers = manifest.get("layers").and_then(|l| l.as_array()).ok_or("the pushed manifest lists no layers")?;
    let size = |v: &serde_json::Value| {
        v.get("size").and_then(|s| s.as_u64()).ok_or("the pushed manifest has an entry without size")
    };
    let mut total = manifest.get("config").map(size).transpose()?.unwrap_or(0);
    for layer in layers {
        total = total.saturating_add(size(layer)?);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_of_an_image() {
        let of = |ports: serde_json::Value| port_of(&serde_json::json!({ "config": { "ExposedPorts": ports } }), None);
        assert_eq!(of(serde_json::json!({ "3000/tcp": {} })), Some(3000));
        assert_eq!(of(serde_json::json!({ "3000": {}, "514/udp": {} })), Some(3000));
        assert_eq!(of(serde_json::json!({ "80/tcp": {} })), Some(80));
        assert_eq!(of(serde_json::json!({ "2019/tcp": {}, "443/tcp": {}, "443/udp": {}, "80/tcp": {} })), Some(80));
        assert_eq!(of(serde_json::json!({ "3000/tcp": {}, "9000/tcp": {} })), None);
        assert_eq!(of(serde_json::json!({ "0/tcp": {} })), None);
        assert_eq!(of(serde_json::json!({ "70000/tcp": {} })), None);
        assert_eq!(port_of(&serde_json::json!({ "config": {} }), None), None);
        // An nginx with settings of the project's own.
        let nginx = serde_json::json!({ "config": { "ExposedPorts": { "80/tcp": {}, "8080/tcp": {} } } });
        assert_eq!((port_of(&nginx, None), port_of(&nginx, Some(8080))), (Some(80), Some(8080)));
        // The example in FastAPI's documentation names it in its command only.
        let command = serde_json::json!(["fastapi", "run", "app/main.py", "--port", "80"]);
        assert_eq!(port_of(&serde_json::json!({ "config": { "Cmd": command } }), Some(3000)), Some(80));
        let both =
            serde_json::json!({ "Entrypoint": ["gunicorn"], "Cmd": ["-b", ":5000"], "ExposedPorts": { "80/tcp": {} } });
        assert_eq!(port_of(&serde_json::json!({ "config": both }), None), Some(5000));
    }

    #[test]
    fn challenges() {
        let (scheme, pairs) = challenge(
            r#"Bearer realm="https://cp.example.com/v1/registry/token",service="oxarium-registry",scope="repository:a/b:pull""#,
        );
        assert_eq!(scheme, "bearer");
        assert_eq!(
            pairs,
            [
                ("realm".to_owned(), "https://cp.example.com/v1/registry/token".to_owned()),
                ("service".to_owned(), "oxarium-registry".to_owned()),
                ("scope".to_owned(), "repository:a/b:pull".to_owned()),
            ]
        );
        assert_eq!(
            challenge(r#"Basic realm="Registry Realm""#),
            ("basic".to_owned(), vec![("realm".to_owned(), "Registry Realm".to_owned())])
        );
        assert_eq!(
            challenge("Bearer realm=x, service=y").1,
            [("realm".to_owned(), "x".to_owned()), ("service".to_owned(), "y".to_owned())]
        );
        assert_eq!(challenge("Negotiate"), ("negotiate".to_owned(), vec![]));
        assert_eq!(percent("repository:a/b:pull"), "repository%3Aa%2Fb%3Apull");
    }

    #[test]
    fn manifest_sizes() {
        let manifest = serde_json::json!({ "config": { "size": 1000 }, "layers": [ { "size": 20 }, { "size": 300 } ] });
        assert_eq!(manifest_bytes(&manifest), Ok(1320));
        assert!(manifest_bytes(&serde_json::json!({ "manifests": [] })).is_err());
        assert!(manifest_bytes(&serde_json::json!({ "layers": [ { "digest": "x" } ] })).is_err());
    }

    #[test]
    fn the_password_is_not_sent_to_a_plain_http_token_service() {
        let agent = agent(Duration::from_secs(1), None).unwrap();
        let registry =
            Registry { agent: &agent, host: "r.example.com", plain_http: false, username: "oxa-build", token: "t" };
        let error =
            registry.authorization("a/b", r#"Bearer realm="http://evil.example.com/token",service="x""#).unwrap_err();
        assert!(error.contains("not an https URL"), "{error}");
        assert_eq!(
            registry.authorization("a/b", "Basic realm=x").unwrap(),
            format!("Basic {}", BASE64.encode(b"oxa-build:t"))
        );
    }
}
