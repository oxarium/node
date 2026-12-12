//! Which builder a service directory needs (`compute.md`, "Detection",
//! DP-03). First match wins; `builder` in `oxarium.toml` overrides.

use std::path::Path;

use serde_json::Value;

use crate::paths::Checkout;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Builder {
    Dockerfile,
    Nextjs,
    Vite,
    Bun,
    Node,
    Go,
    Rust,
    Python,
    Static,
}

impl Builder {
    pub const ALL: [Self; 9] = [
        Self::Dockerfile,
        Self::Nextjs,
        Self::Vite,
        Self::Bun,
        Self::Node,
        Self::Go,
        Self::Rust,
        Self::Python,
        Self::Static,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dockerfile => "dockerfile",
            Self::Nextjs => "nextjs",
            Self::Vite => "vite",
            Self::Bun => "bun",
            Self::Node => "node",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Static => "static",
        }
    }

    /// A `builder` value (`auto` is not a builder).
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.as_str() == name)
    }

    /// `runtime` of the report: what runs the result.
    pub fn runtime(self) -> &'static str {
        match self {
            Self::Vite | Self::Static => "static",
            _ => "container",
        }
    }
}

/// `package.json`, as far as the builder reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Package {
    pub depends_on_next: bool,
    pub depends_on_vite: bool,
    /// The `start` script.
    pub start: Option<String>,
}

const MAX_PACKAGE_BYTES: u64 = 1024 * 1024;

/// Reads `<dir>/package.json`; `None` when there is none or it is not JSON.
pub fn package(checkout: &Checkout, dir: &Path) -> Option<Package> {
    let bytes = checkout.read(dir, "package.json", MAX_PACKAGE_BYTES).ok()??;
    let json: Value = serde_json::from_slice(&bytes).ok()?;
    let depends = |name: &str| {
        ["dependencies", "devDependencies"].iter().any(|section| json.get(section).and_then(|d| d.get(name)).is_some())
    };
    let start = json
        .get("scripts")
        .and_then(|s| s.get("start"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(Package { depends_on_next: depends("next"), depends_on_vite: depends("vite"), start })
}

/// The builder for `dir`, by the contract's table. `None`: `detection_failed`.
pub fn detect(checkout: &Checkout, dir: &Path) -> Option<Builder> {
    let has = |name: &str| checkout.has_file(dir, name);
    if has("Dockerfile") {
        return Some(Builder::Dockerfile);
    }
    if let Some(package) = package(checkout, dir) {
        if package.depends_on_next {
            return Some(Builder::Nextjs);
        }
        if package.depends_on_vite && package.start.is_none() {
            return Some(Builder::Vite);
        }
        if has("bun.lock") || has("bun.lockb") {
            return Some(Builder::Bun);
        }
        return Some(Builder::Node);
    }
    if has("go.mod") {
        return Some(Builder::Go);
    }
    if has("Cargo.toml") {
        return Some(Builder::Rust);
    }
    if has("pyproject.toml") || has("requirements.txt") {
        return Some(Builder::Python);
    }
    if has("index.html") {
        return Some(Builder::Static);
    }
    None
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn dir(files: &[(&str, &str)]) -> (tempfile::TempDir, Checkout) {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let checkout = Checkout::open(dir.path()).unwrap();
        (dir, checkout)
    }

    #[test]
    fn order_of_the_contract() {
        let next = r#"{"dependencies": {"next": "16.5.1", "react": "19.3.1"}, "scripts": {"start": "next start"}}"#;
        let vite = r#"{"devDependencies": {"vite": "8.4.2"}, "scripts": {"build": "vite build"}}"#;
        let vite_server = r#"{"devDependencies": {"vite": "8.4.2"}, "scripts": {"start": "node server.js"}}"#;
        let node = r#"{"dependencies": {"hono": "5.0.1"}, "scripts": {"start": "node src/index.js"}}"#;
        for (files, want) in [
            (vec![("Dockerfile", "FROM scratch"), ("package.json", next)], Some(Builder::Dockerfile)),
            (vec![("package.json", next), ("bun.lock", "")], Some(Builder::Nextjs)),
            (vec![("package.json", vite), ("index.html", "")], Some(Builder::Vite)),
            (vec![("package.json", vite_server)], Some(Builder::Node)),
            (vec![("package.json", node), ("bun.lockb", "")], Some(Builder::Bun)),
            (vec![("package.json", node), ("go.mod", "")], Some(Builder::Node)),
            (vec![("go.mod", "module x"), ("Cargo.toml", "")], Some(Builder::Go)),
            (vec![("Cargo.toml", "[package]"), ("requirements.txt", "")], Some(Builder::Rust)),
            (vec![("pyproject.toml", ""), ("index.html", "")], Some(Builder::Python)),
            (vec![("requirements.txt", "")], Some(Builder::Python)),
            (vec![("index.html", "<html>")], Some(Builder::Static)),
            (vec![("README.md", "")], None),
            (vec![("package.json", "not json"), ("index.html", "")], Some(Builder::Static)),
        ] {
            let (_tmp, checkout) = dir(&files);
            assert_eq!(detect(&checkout, checkout.root()), want, "{:?}", files.iter().map(|f| f.0).collect::<Vec<_>>());
        }
    }

    #[test]
    fn signals_behind_links_that_leave_the_checkout_do_not_count() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("package.json"), r#"{"dependencies": {"next": "1"}}"#).unwrap();
        let (tmp, checkout) = dir(&[("index.html", "")]);
        std::os::unix::fs::symlink(outside.path().join("package.json"), tmp.path().join("package.json")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("package.json"), tmp.path().join("Dockerfile")).unwrap();
        assert_eq!(package(&checkout, checkout.root()), None);
        assert_eq!(detect(&checkout, checkout.root()), Some(Builder::Static));
    }

    #[test]
    fn package_fields_and_names() {
        let (_tmp, checkout) =
            dir(&[("package.json", r#"{"dependencies": {"next": "1"}, "scripts": {"start": " next start "}}"#)]);
        assert_eq!(
            package(&checkout, checkout.root()),
            Some(Package { depends_on_next: true, depends_on_vite: false, start: Some("next start".into()) })
        );
        for name in ["dockerfile", "nextjs", "vite", "static", "node", "bun", "go", "rust", "python"] {
            assert_eq!(Builder::parse(name).map(Builder::as_str), Some(name));
        }
        assert_eq!(Builder::parse("auto"), None);
        assert_eq!(Builder::Vite.runtime(), "static");
        assert_eq!(Builder::Nextjs.runtime(), "container");
    }
}
