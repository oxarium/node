//! What a service directory is (`compute.md`, "Detection", DP-03): its
//! builder, the framework as people call it, what its build leaves and what
//! starts it. First match wins; `builder` in `oxarium.toml` overrides.

use std::path::Path;

use crate::choice::Unclear;
use crate::paths::Checkout;
use crate::{go, javascript, php, port, python, ruby, rust};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Builder {
    Dockerfile,
    Php,
    Nextjs,
    Vite,
    Bun,
    Node,
    Go,
    Rust,
    Python,
    Ruby,
    Static,
}

impl Builder {
    pub const ALL: [Self; 11] = [
        Self::Dockerfile,
        Self::Php,
        Self::Nextjs,
        Self::Vite,
        Self::Bun,
        Self::Node,
        Self::Go,
        Self::Rust,
        Self::Python,
        Self::Ruby,
        Self::Static,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dockerfile => "dockerfile",
            Self::Php => "php",
            Self::Nextjs => "nextjs",
            Self::Vite => "vite",
            Self::Bun => "bun",
            Self::Node => "node",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Ruby => "ruby",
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

/// What was found. All but the builder is a default: `oxarium.toml` and the spec replace it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub builder: Builder,
    /// As people call it.
    pub framework: Option<&'static str>,
    /// The build command, where the project's own `build` script is not it.
    pub build: Option<String>,
    /// The start command.
    pub start: Option<String>,
    /// `vite`: the folder that the build writes. `php`: the one that is served.
    pub output: Option<String>,
    /// The routes are in the browser: a path that names no file gets the start page.
    pub spa: bool,
    /// All that the server needs of what was built.
    pub keep: Option<&'static str>,
    /// What its scripts do to the tables of its database, before each release.
    pub release: Option<String>,
    /// Nobody says that it runs by itself: there is no more than what a package for others has too, such as a file of a
    /// usual name, or a build.
    pub guessed: bool,
    /// Its own Dockerfile names no port.
    pub silent: bool,
    /// More that the builder's Dockerfile asks for.
    pub args: Vec<(&'static str, String)>,
    /// It brings a Dockerfile and is built without it: why, for whoever reads the log.
    pub instead: Option<&'static str>,
}

impl Found {
    pub fn new(builder: Builder) -> Self {
        Self {
            builder,
            framework: None,
            build: None,
            start: None,
            output: None,
            spa: false,
            keep: None,
            release: None,
            guessed: false,
            silent: false,
            args: Vec::new(),
            instead: None,
        }
    }
}

const MAX_TEXT_BYTES: u64 = 8 * 1024 * 1024;

/// The text of the first of these files that is there.
pub fn text(checkout: &Checkout, dir: &Path, names: &[&str]) -> Option<String> {
    let bytes = names.iter().find_map(|name| checkout.read(dir, name, MAX_TEXT_BYTES).ok().flatten())?;
    // The shell of Windows writes UTF-16: `pip freeze > requirements.txt`.
    Some(match bytes.strip_prefix(&[0xff, 0xfe]) {
        Some(wide) => {
            let units: Vec<u16> = wide.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
            String::from_utf16_lossy(&units)
        }
        None => String::from_utf8_lossy(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes)).into_owned(),
    })
}

/// What `dir` is, by the contract's table. `Ok(None)`: nothing known. `Err`:
/// known, and why it cannot run as it is.
pub fn detect(checkout: &Checkout, dir: &Path) -> Result<Option<Found>, Unclear> {
    let has = |name: &str| checkout.has_file(dir, name);
    if has("Dockerfile") && !ruby::has_the_usual_image(checkout, dir) {
        let silent = text(checkout, dir, &["Dockerfile"]).is_some_and(|own| port::is_silent(&own));
        return Ok(Some(Found { silent, ..Found::new(Builder::Dockerfile) }));
    }
    // Before package.json: PHP projects build their styles with it.
    if let Some(folder) = php::served(checkout, dir) {
        return Ok(Some(php::found(checkout, dir, Some(folder))));
    }
    // Python projects and Rails as well.
    if has("manage.py") {
        return Ok(Some(python::found(checkout, dir)));
    }
    if ruby::answers(checkout, dir) {
        return Ok(Some(ruby::found(checkout, dir)));
    }
    if let Some(package) = javascript::package(checkout, dir) {
        return Ok(javascript::detect(checkout, dir, &package)?);
    }
    if has("go.mod") {
        return go::found(checkout, dir).map(Some);
    }
    if has("Cargo.toml") {
        return rust::found(checkout, dir).map(Some);
    }
    if python::FILES.iter().any(|name| has(name)) {
        return Ok(Some(python::found(checkout, dir)));
    }
    if ruby::FILES.iter().any(|name| has(name)) {
        let found = ruby::found(checkout, dir);
        // Pages may have a Gemfile for what checks them.
        if found.start.is_some() || !has("index.html") {
            return Ok(Some(found));
        }
    }
    // Pages of files with a form that PHP answers: served as files, its source could be read by anybody.
    if checkout.has_extension(dir, "php") || has("composer.json") {
        return Ok(Some(php::found(checkout, dir, has("index.html").then_some("."))));
    }
    if has("index.html") {
        return Ok(Some(named(checkout, dir, Builder::Static)));
    }
    Ok(None)
}

/// What is known about `dir` when its builder is given.
pub fn named(checkout: &Checkout, dir: &Path, builder: Builder) -> Found {
    let javascript = || {
        let package = javascript::package(checkout, dir)?;
        let found = javascript::detect(checkout, dir, &package).ok()??;
        match (builder, found.builder) {
            (a, b) if a == b => Some(found),
            // The same start command, whichever of the two runs it.
            (Builder::Node, Builder::Bun) | (Builder::Bun, Builder::Node) => Some(Found { builder, ..found }),
            _ => None,
        }
    };
    let server = |builder| Found { start: Some("server".to_owned()), ..Found::new(builder) };
    let found = match builder {
        Builder::Php => Some(php::found(checkout, dir, php::served(checkout, dir))),
        Builder::Python => Some(python::found(checkout, dir)),
        Builder::Ruby => Some(ruby::found(checkout, dir)),
        Builder::Nextjs | Builder::Vite | Builder::Node | Builder::Bun => javascript(),
        // Which program it is, is asked only where nobody says how it is built.
        Builder::Go => Some(go::found(checkout, dir).unwrap_or_else(|_| server(builder))),
        Builder::Rust => Some(rust::found(checkout, dir).unwrap_or_else(|_| server(builder))),
        Builder::Dockerfile | Builder::Static => None,
    };
    found.unwrap_or_else(|| Found::new(builder))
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

    /// What the top of these files is.
    pub fn what(files: &[(&str, &str)]) -> Result<Option<Found>, String> {
        let (_tmp, checkout) = dir(files);
        detect(&checkout, checkout.root()).map_err(|why| why.detail)
    }

    #[test]
    fn order_of_the_contract() {
        let next = r#"{"dependencies": {"next": "16.5.1", "react": "19.3.1"}, "scripts": {"start": "next start"}}"#;
        let vite = r#"{"devDependencies": {"vite": "8.4.2"}, "scripts": {"build": "vite build"}}"#;
        let vite_server = r#"{"devDependencies": {"vite": "8.4.2"}, "scripts": {"start": "node server.js"}}"#;
        let node = r#"{"dependencies": {"hono": "5.0.1"}, "scripts": {"start": "node src/index.js"}}"#;
        let bun = r#"{"dependencies": {"elysia": "2"}, "scripts": {"start": "bun run src/index.ts"}}"#;
        for (files, want) in [
            (vec![("Dockerfile", "FROM scratch"), ("package.json", next)], Some(Builder::Dockerfile)),
            (vec![("Dockerfile", "FROM scratch"), ("index.php", "")], Some(Builder::Dockerfile)),
            (vec![("public/index.php", ""), ("package.json", vite)], Some(Builder::Php)),
            (vec![("index.php", ""), ("index.html", "")], Some(Builder::Php)),
            (vec![("package.json", next), ("bun.lock", "")], Some(Builder::Nextjs)),
            (vec![("package.json", vite), ("index.html", "")], Some(Builder::Vite)),
            (vec![("package.json", vite_server)], Some(Builder::Node)),
            (vec![("package.json", bun), ("bun.lock", "")], Some(Builder::Bun)),
            // Bun installs it, and it starts with Node.js as it says.
            (vec![("package.json", node), ("bun.lockb", "")], Some(Builder::Node)),
            (vec![("package.json", node), ("go.mod", "")], Some(Builder::Node)),
            (vec![("go.mod", "module x"), ("Cargo.toml", "")], Some(Builder::Go)),
            (vec![("Cargo.toml", "[package]"), ("requirements.txt", "")], Some(Builder::Rust)),
            (vec![("pyproject.toml", ""), ("index.html", "")], Some(Builder::Python)),
            (vec![("requirements.txt", "")], Some(Builder::Python)),
            // Styles built with npm beside a Django project.
            (vec![("manage.py", ""), ("package.json", vite)], Some(Builder::Python)),
            (vec![("index.html", "<html>")], Some(Builder::Static)),
            (vec![("README.md", "")], None),
            (vec![("package.json", "not json"), ("index.html", "")], Some(Builder::Static)),
        ] {
            let found = what(&files).unwrap().map(|found| found.builder);
            assert_eq!(found, want, "{:?}", files.iter().map(|f| f.0).collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_page_with_php_beside_it_is_never_served_as_files() {
        let found =
            what(&[("index.html", "<form action=contact.php>"), ("contact.php", "<?php $key = 1;")]).unwrap().unwrap();
        assert_eq!(
            (found.builder, found.output.as_deref(), found.start.as_deref()),
            (Builder::Php, Some("."), Some("serve"))
        );
        // Nothing answers visitors here: it says itself what it starts.
        let found = what(&[("composer.json", "{}"), ("bin/run", "")]).unwrap().unwrap();
        assert_eq!((found.builder, found.output, found.start), (Builder::Php, None, None));
    }

    #[test]
    fn signals_behind_links_that_leave_the_checkout_do_not_count() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("package.json"), r#"{"dependencies": {"next": "1"}}"#).unwrap();
        std::fs::write(outside.path().join("a.php"), "").unwrap();
        let (tmp, checkout) = dir(&[("index.html", "")]);
        std::os::unix::fs::symlink(outside.path().join("package.json"), tmp.path().join("package.json")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("package.json"), tmp.path().join("Dockerfile")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("a.php"), tmp.path().join("a.php")).unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("sub")).unwrap();
        assert_eq!(javascript::package(&checkout, checkout.root()), None);
        assert_eq!(detect(&checkout, checkout.root()).unwrap().map(|f| f.builder), Some(Builder::Static));
        assert_eq!(checkout.files(checkout.root(), ".php", 10), [""; 0]);
    }

    #[test]
    fn texts_as_windows_writes_them() {
        let (tmp, checkout) = dir(&[]);
        let write = |name: &str, bytes: &[u8]| std::fs::write(tmp.path().join(name), bytes).unwrap();
        let wide: Vec<u8> = "\u{feff}flask==3.1\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        write("wide.txt", &wide);
        write("marked.txt", b"\xef\xbb\xbfflask");
        assert_eq!(text(&checkout, checkout.root(), &["none.txt", "wide.txt"]).as_deref(), Some("flask==3.1\r\n"));
        assert_eq!(text(&checkout, checkout.root(), &["marked.txt"]).as_deref(), Some("flask"));
    }

    #[test]
    fn names_of_builders() {
        for builder in Builder::ALL {
            assert_eq!(Builder::parse(builder.as_str()), Some(builder));
            assert!(crate::config::BUILDERS.contains(&builder.as_str()));
        }
        assert_eq!(Builder::parse("auto"), None);
        assert_eq!(Builder::Vite.runtime(), "static");
        assert_eq!(Builder::Nextjs.runtime(), "container");
    }

    #[test]
    fn a_builder_that_is_given_keeps_what_fits_it() {
        let node = r#"{"dependencies": {"express": "5"}, "scripts": {"start": "node server.js"}}"#;
        let (_tmp, checkout) = dir(&[("package.json", node), ("web/index.php", "")]);
        let root = checkout.root();
        let bun = named(&checkout, root, Builder::Bun);
        assert_eq!(
            (bun.builder, bun.framework, bun.start.as_deref()),
            (Builder::Bun, Some("Express"), Some("node server.js"))
        );
        assert_eq!(named(&checkout, root, Builder::Vite), Found::new(Builder::Vite));
        assert_eq!(named(&checkout, root, Builder::Php).output.as_deref(), Some("web"));
        assert_eq!(named(&checkout, root, Builder::Go).start.as_deref(), Some("server"));
        assert_eq!(named(&checkout, root, Builder::Static), Found::new(Builder::Static));
    }
}
