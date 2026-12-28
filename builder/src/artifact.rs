//! The artefact archive the control plane reads after the build: one
//! `tar.zst` of at most 2 MiB with `result.json` (the final `build` block)
//! and, when the source has them, `oxarium.toml`, `migrations/*.sql` and
//! `seed.sql`, or `compose.json` where a compose file says what runs.

use crate::config::Config;
use crate::paths::Checkout;

pub const MAX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_MIGRATIONS: usize = 200;
/// Before compression; the archive limit is checked afterwards.
pub const MAX_SQL_BYTES: u64 = 16 * 1024 * 1024;

/// The files of the source that travel in the archive, as `(name, content)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceFiles(pub Vec<(String, Vec<u8>)>);

fn migration_name(name: &str) -> bool {
    name.len() <= 200
        && name.ends_with(".sql")
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Collects `oxarium.toml` (as it is in the source) and the SQL files its
/// `[database]` section names. Errors are `config_invalid` details.
pub fn collect(checkout: &Checkout, config_text: Option<&str>, config: Option<&Config>) -> Result<SourceFiles, String> {
    let mut files = Vec::new();
    let root = checkout.root();
    if let Some(text) = config_text {
        files.push((crate::config::FILE.to_owned(), text.as_bytes().to_vec()));
    }
    let Some(config) = config else { return Ok(SourceFiles(files)) };
    let mut budget = MAX_SQL_BYTES;
    if let Some(dir) = &config.migrations {
        let resolved = checkout.resolve(root, dir).map_err(|e| format!("database.migrations: {e}"))?;
        let Some(resolved) = resolved.filter(|p| p.is_dir()) else {
            return Err(format!("database.migrations: {dir:?} is not a directory of the repository"));
        };
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&resolved).map_err(|e| format!("database.migrations: {e}"))? {
            let name = entry.map_err(|e| format!("database.migrations: {e}"))?.file_name();
            match name.to_str() {
                Some(name) if name.ends_with(".sql") => {
                    if !migration_name(name) {
                        return Err(format!(
                            "database.migrations: {name:?} is not a usable file name (letters, digits, . _ -)"
                        ));
                    }
                    names.push(name.to_owned());
                }
                _ => {}
            }
        }
        if names.len() > MAX_MIGRATIONS {
            return Err(format!("database.migrations: more than {MAX_MIGRATIONS} files"));
        }
        names.sort_unstable();
        for name in names {
            // Through the checkout again: a link out of the repository is refused.
            let content = checkout
                .read(&resolved, &name, budget)
                .map_err(|e| format!("database.migrations: {e}"))?
                .ok_or_else(|| format!("database.migrations: {name:?} is not a file"))?;
            budget -= content.len() as u64;
            files.push((format!("migrations/{name}"), content));
        }
    }
    if let Some(seed) = &config.seed {
        let content = checkout
            .read(root, seed, budget)
            .map_err(|e| format!("database.seed: {e}"))?
            .ok_or_else(|| format!("database.seed: {seed:?} is not a file of the repository"))?;
        files.push(("seed.sql".to_owned(), content));
    }
    Ok(SourceFiles(files))
}

/// The archive: `result.json` first, then the source files.
pub fn pack(result_json: &str, files: &SourceFiles) -> Result<Vec<u8>, String> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut add = |name: &str, content: &[u8]| -> Result<(), String> {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_size(content.len() as u64);
        builder.append_data(&mut header, name, content).map_err(|e| format!("cannot pack {name}: {e}"))
    };
    add("result.json", result_json.as_bytes())?;
    for (name, content) in &files.0 {
        add(name, content)?;
    }
    let tar = builder.into_inner().map_err(|e| format!("cannot pack the artefacts: {e}"))?;
    let packed = ruzstd::encoding::compress_to_vec(&tar[..], ruzstd::encoding::CompressionLevel::Fastest);
    if packed.len() > MAX_BYTES {
        return Err(format!(
            "the artefact archive ({}) is larger than 2 MiB: {} bytes",
            files.0.iter().map(|(name, _)| name.as_str()).take(5).collect::<Vec<_>>().join(", "),
            packed.len()
        ));
    }
    Ok(packed)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::detect::tests::dir;

    fn unpacked(archive: &[u8]) -> Vec<(String, String)> {
        let decoder = ruzstd::decoding::StreamingDecoder::new(archive).unwrap();
        let mut tar = tar::Archive::new(decoder);
        tar.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let mut text = String::new();
                e.read_to_string(&mut text).unwrap();
                (e.path().unwrap().to_str().unwrap().to_owned(), text)
            })
            .collect()
    }

    const TOML: &str = "[database]\nmigrations = \"db/migrations\"\nseed = \"db/seed.sql\"\n";

    #[test]
    fn archive_content() {
        let (_tmp, checkout) = dir(&[
            ("oxarium.toml", TOML),
            ("db/migrations/0002_b.sql", "create table b();"),
            ("db/migrations/0001_a.sql", "create table a();"),
            ("db/migrations/README.md", "notes"),
            ("db/migrations/sub/0003.sql", "ignored"),
            ("db/seed.sql", "insert into a default values;"),
        ]);
        let config = crate::config::parse(TOML).unwrap();
        let files = collect(&checkout, Some(TOML), Some(&config)).unwrap();
        let archive = pack(r#"{"phase":"done"}"#, &files).unwrap();
        assert_eq!(
            unpacked(&archive),
            [
                ("result.json".to_owned(), r#"{"phase":"done"}"#.to_owned()),
                ("oxarium.toml".to_owned(), TOML.to_owned()),
                ("migrations/0001_a.sql".to_owned(), "create table a();".to_owned()),
                ("migrations/0002_b.sql".to_owned(), "create table b();".to_owned()),
                ("seed.sql".to_owned(), "insert into a default values;".to_owned()),
            ]
        );
        // Without a file: the result alone.
        let (_tmp, checkout) = dir(&[("index.html", "")]);
        let files = collect(&checkout, None, None).unwrap();
        assert_eq!(unpacked(&pack("{}", &files).unwrap()), [("result.json".to_owned(), "{}".to_owned())]);
    }

    #[test]
    fn refused_sources() {
        let config = crate::config::parse(TOML).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("spec.json"), "secret").unwrap();
        // A migration and a seed that are links out of the repository.
        let (tmp, checkout) = dir(&[("db/migrations/0001_a.sql", "x"), ("db/seed.sql", "y")]);
        std::os::unix::fs::symlink(outside.path().join("spec.json"), tmp.path().join("db/migrations/0002_leak.sql"))
            .unwrap();
        assert!(collect(&checkout, None, Some(&config)).unwrap_err().contains("outside the repository"));
        let (tmp, checkout) = dir(&[("db/migrations/0001_a.sql", "x")]);
        std::os::unix::fs::symlink(outside.path().join("spec.json"), tmp.path().join("db/seed.sql")).unwrap();
        assert!(collect(&checkout, None, Some(&config)).unwrap_err().contains("database.seed"));
        // The directory itself is a link out.
        let (tmp, checkout) = dir(&[("db/seed.sql", "y")]);
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("db/migrations")).unwrap();
        assert!(collect(&checkout, None, Some(&config)).unwrap_err().contains("database.migrations"));
        // Missing directory, missing seed, odd names.
        let (_tmp, checkout) = dir(&[("db/seed.sql", "y")]);
        assert!(collect(&checkout, None, Some(&config)).unwrap_err().contains("not a directory"));
        let (_tmp, checkout) = dir(&[("db/migrations/0001_a.sql", "x")]);
        assert!(collect(&checkout, None, Some(&config)).unwrap_err().contains("database.seed"));
        let (_tmp, checkout) = dir(&[("db/migrations/a b.sql", "x"), ("db/seed.sql", "y")]);
        assert!(collect(&checkout, None, Some(&config)).unwrap_err().contains("usable file name"));
    }

    #[test]
    fn two_mebibytes_at_most() {
        // Incompressible content: a simple generator, no dependency.
        let mut state = 0x9e3779b97f4a7c15u64;
        let noise: Vec<u8> = (0..3 * 1024 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        let files = SourceFiles(vec![("migrations/0001.sql".to_owned(), noise)]);
        assert!(pack("{}", &files).unwrap_err().contains("larger than 2 MiB"));
        let small = SourceFiles(vec![("migrations/0001.sql".to_owned(), vec![b'a'; 3 * 1024 * 1024])]);
        assert!(pack("{}", &small).unwrap().len() < MAX_BYTES);
    }
}
