//! Everything the builder prints or reports passes through here: the secret
//! values of the spec are replaced, control characters are dropped.

use data_encoding::BASE64;

use crate::spec::{Spec, is_public_key};

pub const MASK: &str = "[redacted]";

/// `build_env` values shorter than this are not replaced: a value like `1`
/// or `true` is no secret, and replacing it would garble every log line.
const MIN_ENV_SECRET: usize = 4;

#[derive(Clone, Debug, Default)]
pub struct Redactor {
    /// Longest first, so a secret that contains another is replaced whole.
    secrets: Vec<String>,
}

impl Redactor {
    pub fn new(mut secrets: Vec<String>) -> Self {
        secrets.retain(|s| !s.is_empty());
        secrets.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        secrets.dedup();
        Self { secrets }
    }

    pub fn of(spec: &Spec) -> Self {
        let mut secrets = spec.secrets();
        // Credentials also travel as HTTP Basic.
        let token = spec.push.token.expose();
        secrets.push(BASE64.encode(format!("{}:{token}", spec.push.username).as_bytes()));
        // A presigned URL is secret in its query; error texts may quote parts of it.
        for url in spec.secrets() {
            if let Some((_, query)) = url.split_once('?') {
                secrets.push(query.to_owned());
                secrets.extend(
                    query
                        .split('&')
                        .filter_map(|p| p.split_once('='))
                        .map(|(_, v)| v.to_owned())
                        .filter(|v| v.len() >= 16),
                );
            }
        }
        let private = spec.build_env.iter().filter(|(name, _)| !is_public_key(name));
        secrets.extend(private.map(|(_, v)| v.expose().to_owned()).filter(|v| v.len() >= MIN_ENV_SECRET));
        Self::new(secrets)
    }

    /// One line of text without secrets and without control characters.
    pub fn line(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for secret in &self.secrets {
            if text.contains(secret.as_str()) {
                text = text.replace(secret.as_str(), MASK);
            }
        }
        text.chars().filter(|c| !c.is_control() || *c == '\t').collect()
    }

    /// The same for a text of several lines.
    pub fn text(&self, text: &str) -> String {
        text.lines().map(|line| self.line(line)).collect::<Vec<_>>().join("\n")
    }

    /// For `failure_detail`: one line, at most 500 characters.
    pub fn detail(&self, text: &str) -> String {
        let flat: String = text.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect();
        self.line(flat.trim()).chars().take(500).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::tests::{ARTIFACTS_URL, ENV_VALUE, SOURCE_URL, TOKEN, document, spec_of};

    #[test]
    fn every_secret_of_the_spec_is_replaced() {
        let mut d = document();
        d["build_env"]["DEBUG"] = "1".into();
        d["build_env"]["MULTI"] = "line one\nline two".into();
        d["build_env"]["NEXT_PUBLIC_SITE"] = "shop.example.com".into();
        let redactor = Redactor::of(&spec_of(&d).unwrap());
        let basic = BASE64.encode(format!("oxa-build:{TOKEN}").as_bytes());
        let text = format!(
            "GET {SOURCE_URL} failed; PUT {ARTIFACTS_URL}; Authorization: Basic {basic}; password {TOKEN}; \
             env {ENV_VALUE}; signature X-Amz-Signature=source-signature-771; step 1 of 12"
        );
        let clean = redactor.line(&text);
        for secret in
            [TOKEN, SOURCE_URL, ARTIFACTS_URL, ENV_VALUE, basic.as_str(), "source-signature-771", "artefact-signature"]
        {
            assert!(!clean.contains(secret), "{secret}: {clean}");
        }
        // A short build variable is left alone.
        assert!(clean.ends_with("step 1 of 12"), "{clean}");
        // What every visitor reads is no secret.
        assert_eq!(redactor.line("built for shop.example.com"), "built for shop.example.com");
        assert_eq!(redactor.line("Pushed"), "Pushed");
        assert_eq!(redactor.line("a\x1b[2Jb\x07c\td"), "a[2Jbc\td");
    }

    #[test]
    fn git_token_and_its_basic_form() {
        let mut d = document();
        d["source"] = serde_json::json!({ "type": "git", "clone_url": "https://user:pw-in-url-771@git.example.com/a/b.git",
            "sha": "0123456789abcdef0123456789abcdef01234567", "token": "ghs_clone-token-1" });
        let redactor = Redactor::of(&spec_of(&d).unwrap());
        let basic = BASE64.encode(b"x-access-token:ghs_clone-token-1");
        let clean = redactor.line(&format!(
            "fatal: unable to access 'https://user:pw-in-url-771@git.example.com/a/b.git/': ghs_clone-token-1 {basic}"
        ));
        assert_eq!(clean, format!("fatal: unable to access '{MASK}/': {MASK} {MASK}"));
    }

    #[test]
    fn detail_is_one_bounded_line() {
        let redactor = Redactor::new(vec!["hunter2-secret".into(), String::new()]);
        let detail = redactor.detail(&format!("  first\nsecond hunter2-secret\r\n{}", "x".repeat(600)));
        assert!(detail.starts_with("first second [redacted]  xxx"), "{detail}");
        assert_eq!(detail.chars().count(), 500);
        assert_eq!(redactor.text("Fix\r\n\nhunter2-secret\x1b[2J\n"), "Fix\n\n[redacted][2J");
        // The longer secret wins over one it contains.
        let nested = Redactor::new(vec!["abcd".into(), "abcdefgh".into()]);
        assert_eq!(nested.line("abcdefgh abcd"), "[redacted] [redacted]");
    }
}
