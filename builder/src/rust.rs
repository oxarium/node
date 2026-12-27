//! Rust: the binary that answers, and the framework by its name.

use std::path::Path;

use toml::{Table, Value};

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

pub fn found(checkout: &Checkout, dir: &Path) -> Result<Found, String> {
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
    let names: Vec<&String> = packages.iter().flat_map(|(_, names)| names).collect();
    if let [first, _, ..] = names.as_slice() {
        let list = names.iter().map(|name| name.as_str()).collect::<Vec<_>>().join(", ");
        return Err(format!(
            "this project holds more than one binary: {list}. Name one in Cargo.toml: default-run = \"{first}\" under [package], or in oxarium.toml: build = \"cargo build --release --bin {first}\""
        ));
    }
    let uses = |name: &str| {
        let in_table = |table: &Table| table.get("dependencies").is_some_and(|list| list.get(name).is_some());
        packages.iter().any(|(manifest, _)| in_table(manifest))
    };
    Ok(Found {
        framework: FRAMEWORKS.iter().find(|(name, _)| uses(name)).map(|(_, name)| *name),
        start: Some("server".to_owned()),
        args: vec![("BIN", names.first().map(|name| (*name).clone()).unwrap_or_default())],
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
