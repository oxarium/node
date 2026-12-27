//! Rust: the binary that answers, and the framework by its name.

use std::path::Path;

use toml::{Table, Value};

use crate::choice::{self, Unclear};
use crate::detect::{Builder, Found, text};
use crate::paths::Checkout;

/// Frameworks by the crate that they are.
const FRAMEWORKS: [(&str, &str); 8] = [
    ("loco-rs", "Loco"),
    ("leptos", "Leptos"),
    ("axum", "Axum"),
    ("actix-web", "Actix Web"),
    ("rocket", "Rocket"),
    ("poem", "Poem"),
    ("salvo", "Salvo"),
    ("warp", "Warp"),
];

/// Crates that link with a library of the system, the crate that some take in its place, and Alpine's packages: what a
/// build needs, and what the program needs when it runs.
const LIBRARIES: [(&str, &str, &str, &str); 3] = [
    ("pq-sys", "pq-src", "libpq-dev", "libpq"),
    ("mysqlclient-sys", "mysqlclient-src", "mariadb-connector-c-dev", "mariadb-connector-c"),
    // It compiles its own SQLite when it has a compiler for it.
    ("libsqlite3-sys", "cc", "sqlite-dev", "sqlite-libs"),
];

/// What of the system the crates of `Cargo.lock` link with.
fn libraries(lock: &Table) -> (String, String) {
    let packages = lock.get("package").and_then(Value::as_array).into_iter().flatten();
    let mut found: Vec<(&str, &str)> = packages
        .filter_map(|package| {
            let name = package.get("name")?.as_str()?;
            let (_, own, build, run) = LIBRARIES.iter().find(|(known, ..)| *known == name)?;
            let mut with = package.get("dependencies").and_then(Value::as_array).into_iter().flatten();
            // `cc`, or `cc 1.2.3` where the project has two of them.
            let has_own = with.any(|name| name.as_str().and_then(|name| name.split(' ').next()) == Some(*own));
            (!has_own).then_some((*build, *run))
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    let words =
        |of: fn(&(&'static str, &'static str)) -> &'static str| found.iter().map(of).collect::<Vec<_>>().join(" ");
    (words(|(build, _)| *build), words(|(_, run)| *run))
}

/// The binaries of a package, the one that `cargo run` would take first.
fn binaries(checkout: &Checkout, dir: &Path, manifest: &Table) -> Vec<String> {
    let package = manifest.get("package").and_then(Value::as_table);
    let of_package = |key: &str| package.and_then(|p| p.get(key)).and_then(Value::as_str);
    if let Some(name) = of_package("default-run") {
        return vec![name.to_owned()];
    }
    let named = manifest.get("bin").and_then(Value::as_array).into_iter().flatten();
    let mut names: Vec<String> =
        named.filter_map(|bin| bin.get("name").and_then(Value::as_str)).map(str::to_owned).collect();
    if names.is_empty()
        && let Some(name) = of_package("name").filter(|_| checkout.has_file(dir, "src/main.rs"))
    {
        names.push(name.to_owned());
    }
    // A name that may stand in a command line of the build.
    names.retain(|name| {
        !name.starts_with('-') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    names
}

pub fn found(checkout: &Checkout, dir: &Path) -> Result<Found, Unclear> {
    let manifest =
        |dir: &Path| text(checkout, dir, &["Cargo.toml"]).and_then(|t| t.parse::<Table>().ok()).unwrap_or_default();
    let top = manifest(dir);
    let mut packages = vec![(top.clone(), binaries(checkout, dir, &top))];
    if packages[0].1.is_empty() && top.contains_key("workspace") {
        // The members of a workspace lie one or two levels below it.
        let below = checkout.entries(dir).into_iter().filter(|(_, is_dir)| *is_dir).flat_map(|(name, _)| {
            let inside = checkout.entries(&dir.join(&name)).into_iter().filter(|(_, is_dir)| *is_dir);
            let mut paths: Vec<String> = inside.map(|(inner, _)| format!("{name}/{inner}")).collect();
            paths.push(name);
            paths
        });
        packages = below
            .filter(|path| checkout.has_file(dir, &format!("{path}/Cargo.toml")))
            .map(|path| {
                let member = manifest(&dir.join(&path));
                let names = binaries(checkout, &dir.join(&path), &member);
                (member, names)
            })
            .filter(|(_, names)| !names.is_empty())
            .collect();
    }
    // What a member of a workspace is made with, it says itself.
    let made_with = |manifest: &Table| {
        let uses = |name: &str| manifest.get("dependencies").is_some_and(|list| list.get(name).is_some());
        FRAMEWORKS.iter().find(|(name, _)| uses(name)).map(|(_, name)| *name)
    };
    let programs: Vec<(&str, Option<&'static str>)> = packages
        .iter()
        .flat_map(|(manifest, names)| names.iter().map(|name| (name.as_str(), made_with(manifest))))
        .collect();
    let names: Vec<&str> = programs.iter().map(|(name, _)| *name).collect();
    if let [first, _, ..] = names.as_slice() {
        let build = |name: &str| format!("cargo build --release --bin {name}");
        let detail = format!(
            "this project holds more than one binary: {}. Name one in Cargo.toml: default-run = \"{first}\" under [package], or in oxarium.toml: build = \"{}\"",
            names.join(", "),
            build(first)
        );
        return Err(Unclear { detail, apps: choice::programs(Builder::Rust, &programs, build) });
    }
    let lock = text(checkout, dir, &["Cargo.lock"]).and_then(|text| text.parse::<Table>().ok()).unwrap_or_default();
    let (system_build, system) = libraries(&lock);
    Ok(Found {
        framework: packages.iter().find_map(|(manifest, _)| made_with(manifest)),
        start: Some("server".to_owned()),
        args: vec![
            ("BIN", names.first().copied().unwrap_or_default().to_owned()),
            ("SYSTEM_BUILD", system_build),
            ("SYSTEM", system),
        ],
        ..Found::new(Builder::Rust)
    })
}

#[cfg(test)]
mod tests {
    use crate::detect::Found;
    use crate::detect::tests::what;

    fn bin(found: &Found) -> &str {
        found.args.iter().find(|(name, _)| *name == "BIN").map(|(_, value)| value.as_str()).unwrap_or_default()
    }

    #[test]
    fn the_binary_of_a_project() {
        let shop = "[package]\nname = \"shop\"\n\n[dependencies]\naxum = \"0.8\"\n";
        let found = what(&[("Cargo.toml", shop), ("src/main.rs", "")]).unwrap().unwrap();
        assert_eq!((found.framework, bin(&found), found.start.as_deref()), (Some("Axum"), "shop", Some("server")));
        let two = format!("{shop}\n[[bin]]\nname = \"web\"\n\n[[bin]]\nname = \"worker\"\n");
        let why = what(&[("Cargo.toml", &two), ("src/main.rs", "")]).unwrap_err();
        assert!(why.contains("more than one binary: web, worker. Name one") && why.contains("--bin web"), "{why}");
        let named = two.replace("name = \"shop\"", "name = \"shop\"\ndefault-run = \"worker\"");
        assert_eq!(bin(&what(&[("Cargo.toml", &named)]).unwrap().unwrap()), "worker");
    }

    #[test]
    fn libraries_of_the_system() {
        let of = |lock: &str| {
            let manifest = "[package]\nname = \"shop\"\n\n[dependencies]\nrocket = \"0.5\"\n";
            let found = what(&[("Cargo.toml", manifest), ("src/main.rs", ""), ("Cargo.lock", lock)]);
            let args = found.unwrap().unwrap().args;
            let arg = |key: &str| args.iter().find(|(name, _)| *name == key).unwrap().1.clone();
            format!("{} | {}", arg("SYSTEM_BUILD"), arg("SYSTEM"))
        };
        let package = |name: &str, needs: &str| {
            format!("[[package]]\nname = \"{name}\"\nversion = \"0.7.2\"\ndependencies = [{needs}]\n\n")
        };
        assert_eq!(of(""), " | ");
        assert_eq!(of(&package("pq-sys", "\"libc\", \"pkg-config\"")), "libpq-dev | libpq");
        assert_eq!(of(&package("pq-sys", "\"libc\", \"pq-src\"")), " | ");
        let sqlite = package("libsqlite3-sys", "\"cc 1.2.50\", \"pkg-config\"");
        assert_eq!(of(&sqlite), " | ");
        let both = package("libsqlite3-sys", "\"pkg-config\"") + &package("pq-sys", "");
        assert_eq!(of(&both), "libpq-dev sqlite-dev | libpq sqlite-libs");
    }

    #[test]
    fn the_one_binary_of_a_workspace() {
        let top = "[workspace]\nmembers = [\"crates/*\"]\n";
        let web = "[package]\nname = \"web\"\n\n[dependencies]\nactix-web = \"4\"\n";
        let found = what(&[
            ("Cargo.toml", top),
            ("crates/web/Cargo.toml", web),
            ("crates/web/src/main.rs", ""),
            ("crates/core/Cargo.toml", "[package]\nname = \"core\""),
            ("crates/core/src/lib.rs", ""),
        ]);
        let found = found.unwrap().unwrap();
        assert_eq!((found.framework, bin(&found)), (Some("Actix Web"), "web"));
        // Cargo says itself what it misses.
        assert_eq!(bin(&what(&[("Cargo.toml", top)]).unwrap().unwrap()), "");
    }
}
