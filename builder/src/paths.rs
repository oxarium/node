//! Names and paths that come from the spec or from the repository: what
//! they may look like, and how a repository path is resolved so that it
//! cannot leave the checkout (no absolute path, no `..`, no link out).

use std::path::{Component, Path, PathBuf};

/// Service names: `^[a-z][a-z0-9-]{0,19}$` (contract).
pub fn is_service_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 20
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `host` or `host:port`.
pub fn is_registry_host(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    !name.is_empty()
        && host.len() <= 255
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && port.is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// `host[:port]/path/of/lowercase/components`, without tag or digest. The
/// characters are the ones a BuildKit option list (`a=b,c=d`) cannot misread.
pub fn is_repository(repository: &str) -> bool {
    let Some((host, path)) = repository.split_once('/') else { return false };
    is_registry_host(host)
        && repository.len() <= 255
        && path.split('/').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part.as_bytes()[part.len() - 1].is_ascii_alphanumeric()
        })
}

/// A repository with an optional tag and an optional `@sha256:` digest.
pub fn is_image_reference(reference: &str) -> bool {
    let (name, digest) = match reference.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (reference, None),
    };
    let digest_ok = digest.is_none_or(|d| {
        d.strip_prefix("sha256:")
            .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    });
    let slash = name.rfind('/').unwrap_or(0);
    let (repository, tag) = match name[slash..].rfind(':') {
        Some(colon) => (&name[..slash + colon], Some(&name[slash + colon + 1..])),
        None => (name, None),
    };
    let tag_ok = tag.is_none_or(|t| {
        !t.is_empty() && t.len() <= 128 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    });
    digest_ok && tag_ok && is_repository(repository)
}

/// A relative path of normal components (`.` allowed): no root, no `..`.
pub fn is_contained(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.chars().any(char::is_control)
        && Path::new(path).components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// What is read of one directory at most.
const MAX_ENTRIES: usize = 2000;

/// The checkout: every path of the repository is resolved through it.
#[derive(Clone, Debug)]
pub struct Checkout {
    /// Canonical (no link in it).
    root: PathBuf,
}

impl Checkout {
    pub fn open(dir: &Path) -> Result<Self, String> {
        let root = dir.canonicalize().map_err(|e| format!("the checkout cannot be opened: {e}"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `relative` (from the repository) under `base` (already resolved), with
    /// every link followed: the result exists and is inside the checkout.
    /// `None` when it does not exist; an error when it points outside.
    pub fn resolve(&self, base: &Path, relative: &str) -> Result<Option<PathBuf>, String> {
        if !is_contained(relative) {
            return Err(format!("{relative:?} must be a relative path inside the repository"));
        }
        if !base.starts_with(&self.root) {
            return Err("internal: base outside the checkout".into());
        }
        let path = match base.join(relative).canonicalize() {
            Ok(path) => path,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{relative:?} cannot be resolved: {e}")),
        };
        if !path.starts_with(&self.root) {
            return Err(format!("{relative:?} points outside the repository"));
        }
        Ok(Some(path))
    }

    /// A regular file inside the checkout, at most `max` bytes. `None`: no
    /// such file (or a directory).
    pub fn read(&self, base: &Path, relative: &str, max: u64) -> Result<Option<Vec<u8>>, String> {
        let Some(path) = self.resolve(base, relative)? else { return Ok(None) };
        let meta = std::fs::metadata(&path).map_err(|e| format!("{relative:?} cannot be read: {e}"))?;
        if !meta.is_file() {
            return Ok(None);
        }
        if meta.len() > max {
            return Err(format!("{relative:?} is larger than {max} bytes"));
        }
        std::fs::read(&path).map(Some).map_err(|e| format!("{relative:?} cannot be read: {e}"))
    }

    /// Whether `relative` is a regular file inside the checkout. A link that
    /// leaves it counts as absent.
    pub fn has_file(&self, base: &Path, relative: &str) -> bool {
        matches!(self.resolve(base, relative), Ok(Some(p)) if p.is_file())
    }

    /// Whether `base` holds a regular file with this extension.
    pub fn has_extension(&self, base: &Path, extension: &str) -> bool {
        self.entries(base).iter().any(|(name, dir)| !dir && Path::new(name).extension().is_some_and(|e| e == extension))
    }

    /// The names in a directory of the checkout, and whether each is a
    /// directory itself, in their order. Links are left out.
    fn list(&self, base: &Path) -> Vec<(String, bool)> {
        if !base.starts_with(&self.root) {
            return Vec::new();
        }
        let list = std::fs::read_dir(base).into_iter().flatten().flatten().take(MAX_ENTRIES);
        let mut names: Vec<(String, bool)> = list
            .filter_map(|entry| {
                let kind = entry.file_type().ok().filter(|kind| kind.is_file() || kind.is_dir())?;
                Some((entry.file_name().into_string().ok()?, kind.is_dir()))
            })
            .collect();
        names.sort_unstable();
        names
    }

    /// The same without what no source lies in.
    pub fn entries(&self, base: &Path) -> Vec<(String, bool)> {
        const NO_SOURCE: [&str; 6] = ["node_modules", "vendor", "venv", "__pycache__", "tests", "test"];
        let mut names = self.list(base);
        names.retain(|(name, _)| !name.starts_with('.') && !NO_SOURCE.contains(&name.as_str()));
        names
    }

    /// The names of its files, those too that begin with a dot.
    pub fn file_names(&self, base: &Path) -> Vec<String> {
        self.list(base).into_iter().filter(|(_, is_dir)| !is_dir).map(|(name, _)| name).collect()
    }

    /// All files under `base` by their paths from there, hidden ones too, but none of Git's own. A link counts where
    /// it leads to a file of the checkout. `None`: there are more than `max`.
    pub fn all(&self, base: &Path, max: usize) -> Option<Vec<String>> {
        let (mut found, mut open, mut looked_into) = (Vec::new(), vec![String::new()], 0);
        while let Some(folder) = open.pop() {
            looked_into += 1;
            if looked_into > MAX_ENTRIES {
                return None;
            }
            let here = std::fs::read_dir(base.join(&folder)).into_iter().flatten().flatten();
            for entry in here.filter(|_| base.starts_with(&self.root)) {
                let (Ok(name), Ok(kind)) = (entry.file_name().into_string(), entry.file_type()) else { continue };
                let path = if folder.is_empty() { name } else { format!("{folder}/{name}") };
                if kind.is_dir() {
                    if entry.file_name() != ".git" {
                        open.push(path);
                    }
                } else if self.has_file(base, &path) {
                    found.push(path);
                }
                if found.len() > max || open.len() > MAX_ENTRIES {
                    return None;
                }
            }
        }
        found.sort_unstable();
        Some(found)
    }

    /// Files under `base` whose names end so, by their paths from there: at
    /// most `max`, the nearest first, three directories deep.
    pub fn files(&self, base: &Path, end: &str, max: usize) -> Vec<String> {
        let mut found = Vec::new();
        let mut level = vec![String::new()];
        for _ in 0..4 {
            let mut next = Vec::new();
            for directory in &level {
                for (name, is_dir) in self.entries(&base.join(directory)) {
                    let path = if directory.is_empty() { name } else { format!("{directory}/{name}") };
                    match is_dir {
                        true if next.len() < MAX_ENTRIES => next.push(path),
                        false if path.ends_with(end) && found.len() < max => found.push(path),
                        _ => {}
                    }
                }
            }
            level = next;
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn names() {
        for ok in ["web", "a", "api-2", "a2345678901234567890"] {
            assert!(is_service_name(ok), "{ok}");
        }
        for bad in ["", "Web", "2a", "-a", "a_b", "a23456789012345678901", "a/b", "a.b"] {
            assert!(!is_service_name(bad), "{bad}");
        }
        for ok in ["registry.example.com", "regauth:5000", "localhost:5490", "10.0.0.1:5000"] {
            assert!(is_registry_host(ok), "{ok}");
        }
        for bad in ["", "a/b", "a:", "a:port", "a b", "a,b", "-a.com", "a..b", "A.com", "user@host"] {
            assert!(!is_registry_host(bad), "{bad}");
        }
        for ok in ["registry.example.com/p4k9x2m7qa", "regauth:5000/apps/web", "r.io/a/b_c/d-e.f"] {
            assert!(is_repository(ok), "{ok}");
        }
        for bad in [
            "web",
            "r.io/",
            "r.io/a//b",
            "r.io/a:tag",
            "r.io/a@sha256:x",
            "r.io/a,push=false",
            "r.io/a b",
            "r.io/A",
            "r.io/../a",
            "r.io/a=b",
            "r.io/-a",
        ] {
            assert!(!is_repository(bad), "{bad}");
        }
        let digest = "ab".repeat(32);
        for ok in [
            "r.io/oxarium/static".to_owned(),
            "r.io/oxarium/static:1".to_owned(),
            format!("reg:5000/oxarium/static:1@sha256:{digest}"),
            format!("reg:5000/oxarium/static@sha256:{digest}"),
        ] {
            assert!(is_image_reference(&ok), "{ok}");
        }
        for bad in ["r.io/a:1@sha256:abc", "r.io/a:1,x=y", "r.io/a:", "r.io/a:1 2", "static:1", "r.io/a@md5:00"] {
            assert!(!is_image_reference(bad), "{bad}");
        }
    }

    #[test]
    fn contained_paths() {
        for ok in [".", "apps/web", "./db/migrations", "a/./b", "Dockerfile", "with space/x"] {
            assert!(is_contained(ok), "{ok}");
        }
        for bad in ["", "/", "/etc", "..", "a/../b", "a/..", "../a", "a\0b", "a\nb"] {
            assert!(!is_contained(bad), "{bad:?}");
        }
    }

    #[test]
    fn resolution_never_leaves_the_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(outside.join("dir")).unwrap();
        std::fs::write(outside.join("secret.json"), "token").unwrap();
        std::fs::create_dir_all(repo.join("apps/web")).unwrap();
        std::fs::write(repo.join("apps/web/package.json"), "{}").unwrap();
        symlink(&outside, repo.join("escape")).unwrap();
        symlink(outside.join("secret.json"), repo.join("apps/web/Dockerfile")).unwrap();
        symlink("../../../outside/secret.json", repo.join("apps/web/relative")).unwrap();
        symlink("web/package.json", repo.join("apps/inside")).unwrap();
        symlink("/", repo.join("slash")).unwrap();
        // The checkout itself may be reached through a link.
        symlink(&repo, tmp.path().join("link")).unwrap();
        let checkout = Checkout::open(&tmp.path().join("link")).unwrap();
        let root = checkout.root().to_path_buf();
        assert_eq!(root, repo.canonicalize().unwrap());

        let web = checkout.resolve(&root, "apps/web").unwrap().unwrap();
        assert_eq!(web, root.join("apps/web"));
        assert_eq!(checkout.read(&web, "package.json", 10).unwrap().unwrap(), b"{}");
        assert_eq!(checkout.read(&root, "apps/inside", 10).unwrap().unwrap(), b"{}");
        assert!(checkout.read(&web, "package.json", 1).unwrap_err().contains("larger"));
        assert_eq!(checkout.resolve(&root, "missing").unwrap(), None);
        assert_eq!(checkout.read(&root, "apps", 10).unwrap(), None);
        for (base, path) in [
            (&root, "escape"),
            (&root, "escape/dir"),
            (&root, "escape/secret.json"),
            (&web, "Dockerfile"),
            (&web, "relative"),
            (&root, "slash"),
            (&root, "slash/etc/passwd"),
        ] {
            assert!(checkout.resolve(base, path).unwrap_err().contains("outside"), "{path}");
            assert!(checkout.read(base, path, 100).is_err(), "{path}");
            assert!(!checkout.has_file(base, path), "{path}");
        }
        for path in ["/etc/passwd", "../outside/secret.json", "apps/../../outside"] {
            assert!(checkout.resolve(&root, path).unwrap_err().contains("relative path"), "{path}");
        }
        assert!(checkout.resolve(&outside, "dir").is_err());
        assert!(checkout.has_file(&web, "package.json"));
        let all = |base: &Path, max| checkout.all(base, max);
        assert_eq!(all(&root, 10).unwrap(), ["apps/inside", "apps/web/package.json"]);
        assert_eq!((all(&root, 2).map(|all| all.len()), all(&root, 1)), (Some(2), None));
        assert_eq!(all(&outside, 10).unwrap(), Vec::<String>::new());
    }
}
