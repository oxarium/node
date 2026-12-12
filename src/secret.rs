//! Secret values from the desired state.
//!
//! [`Secret`] has no `Serialize` and prints as `<redacted>`: a secret cannot
//! reach a log line, a report or a state file by accident. The value is
//! zeroed when dropped.

use std::fmt;

use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Replaces every occurrence of a secret in `text` (tool and runtime error
/// messages that may echo a credential).
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_owned();
    for secret in secrets {
        if secret.len() >= 4 && out.contains(secret) {
            out = out.replace(secret, "<redacted>");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_never_print() {
        let s = Secret::new("hunter2-value".to_owned());
        assert_eq!(format!("{s:?}"), "<redacted>");
        assert_eq!(format!("{:?}", Some(&s)), "Some(<redacted>)");
        assert_eq!(s.expose(), "hunter2-value");
    }

    #[test]
    fn redaction_replaces_every_occurrence() {
        assert_eq!(redact("a tok123 b tok123", &["tok123"]), "a <redacted> b <redacted>");
        // Too short to be a credential: replacing it would shred the text.
        assert_eq!(redact("abc", &["b"]), "abc");
    }
}
