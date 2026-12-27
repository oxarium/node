//! Go: the program that answers, and the framework by its name.

use std::path::Path;

use crate::choice::{self, Unclear};
use crate::detect::{Builder, Found, text};
use crate::paths::Checkout;

/// Frameworks by the module that they are.
const FRAMEWORKS: [(&str, &str); 9] = [
    ("github.com/pocketbase/pocketbase", "PocketBase"),
    ("github.com/gin-gonic/gin", "Gin"),
    ("github.com/labstack/echo", "Echo"),
    ("github.com/gofiber/fiber", "Fiber"),
    ("github.com/go-chi/chi", "Chi"),
    ("github.com/gorilla/mux", "Gorilla"),
    ("github.com/beego/beego", "Beego"),
    ("github.com/danielgtaylor/huma", "Huma"),
    ("connectrpc.com/connect", "Connect"),
];

/// Modules that are partly written in C.
const WITH_C: [&str; 4] = [
    "github.com/mattn/go-sqlite3",
    "github.com/confluentinc/confluent-kafka-go",
    "github.com/chai2010/webp",
    "github.com/marcboeker/go-duckdb",
];

/// Whether the files of a directory are a program and not a package.
fn is_program(checkout: &Checkout, dir: &Path) -> bool {
    let names = checkout.entries(dir).into_iter().filter(|(name, is_dir)| !is_dir && name.ends_with(".go"));
    names.map(|(name, _)| name).filter(|name| !name.ends_with("_test.go")).any(|name| {
        let code = text(checkout, dir, &[&name]).unwrap_or_default();
        code.lines().map(str::trim).any(|line| line == "package main" || line.starts_with("package main "))
    })
}

/// The program of a module made with this framework: at its top, or below `cmd`.
fn program(checkout: &Checkout, dir: &Path, module: &str, framework: Option<&'static str>) -> Result<String, Unclear> {
    if is_program(checkout, dir) {
        return Ok(".".to_owned());
    }
    let cmd = dir.join("cmd");
    if is_program(checkout, &cmd) {
        return Ok("./cmd".to_owned());
    }
    let mut programs: Vec<String> = checkout
        .entries(&cmd)
        .into_iter()
        .filter(|(name, is_dir)| *is_dir && plain(name) && is_program(checkout, &cmd.join(name)))
        .map(|(name, _)| name)
        .collect();
    let own = module.rsplit('/').find(|part| !part.is_empty()).unwrap_or(module);
    let usual = ["server", "web", "api", "app", "http", own];
    if let Some(name) = usual.iter().find(|name| programs.iter().any(|program| program == *name)) {
        return Ok(format!("./cmd/{name}"));
    }
    match programs.len() {
        // Go says itself what it misses.
        0 => Ok(".".to_owned()),
        1 => Ok(format!("./cmd/{}", programs.remove(0))),
        _ => {
            let build = |name: &str| format!("go build -o server ./cmd/{name}");
            let detail = format!(
                "this module holds more than one program: {}. Name one in oxarium.toml: build = \"{}\"",
                programs.join(", "),
                build(&programs[0])
            );
            let programs: Vec<_> = programs.iter().map(|name| (name.as_str(), framework)).collect();
            Err(Unclear { detail, apps: choice::programs(Builder::Go, &programs, build) })
        }
    }
}

/// A name that may stand in a command line of the build.
fn plain(name: &str) -> bool {
    !name.starts_with('-') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

pub fn found(checkout: &Checkout, dir: &Path) -> Result<Found, Unclear> {
    let list = text(checkout, dir, &["go.mod"]).unwrap_or_default();
    let requires = |module: &str| {
        list.lines().map(|line| line.trim().trim_start_matches("require ").trim_start()).any(|line| {
            // `github.com/labstack/echo/v5 v5.0.1`
            line.strip_prefix(module).is_some_and(|rest| rest.starts_with([' ', '/']))
        })
    };
    let module = list.lines().find_map(|line| line.trim().strip_prefix("module ")).unwrap_or_default().trim();
    let framework = FRAMEWORKS.iter().find(|(module, _)| requires(module)).map(|(_, name)| *name);
    let package = program(checkout, dir, module, framework)?;
    let c = WITH_C.iter().any(|module| requires(module));
    // Its program says what it can do, and does nothing, until it is told to serve.
    let serve = if framework == Some("PocketBase") { " serve --http=0.0.0.0:$PORT" } else { "" };
    Ok(Found {
        framework,
        start: Some(format!("server{serve}")),
        args: vec![("PACKAGE", package), ("CGO", if c { "1" } else { "" }.to_owned())],
        ..Found::new(Builder::Go)
    })
}

#[cfg(test)]
mod tests {
    use crate::detect::Found;
    use crate::detect::tests::what;

    fn arg(found: &Found, key: &str) -> String {
        found.args.iter().find(|(name, _)| *name == key).map(|(_, value)| value.clone()).unwrap_or_default()
    }

    #[test]
    fn the_program_of_a_module() {
        let main = "// Shop.\npackage main\n\nfunc main() {}\n";
        let list = "module example.com/shop\n\ngo 1.25\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.11.0\n)\n";
        let package = |files: &[(&str, &str)]| {
            let mut all = vec![("go.mod", list)];
            all.extend_from_slice(files);
            what(&all).map(|found| arg(&found.unwrap(), "PACKAGE"))
        };
        assert_eq!(package(&[("main.go", main), ("cmd/x/main.go", main)]).unwrap(), ".");
        assert_eq!(package(&[("shop.go", "package shop"), ("cmd/x/main.go", main)]).unwrap(), "./cmd/x");
        assert_eq!(package(&[("cmd/main.go", main)]).unwrap(), "./cmd");
        assert_eq!(package(&[("cmd/a/main.go", main), ("cmd/server/main.go", main)]).unwrap(), "./cmd/server");
        assert_eq!(package(&[("cmd/a/main.go", main), ("cmd/shop/main.go", main)]).unwrap(), "./cmd/shop");
        assert_eq!(package(&[("cmd/a/main.go", main), ("cmd/lib/lib.go", "package lib")]).unwrap(), "./cmd/a");
        assert_eq!(package(&[("shop.go", "package shop")]).unwrap(), ".");
        let two = package(&[("cmd/a/main.go", main), ("cmd/b/main.go", main)]).unwrap_err();
        assert!(two.contains("more than one program: a, b. Name one") && two.contains("./cmd/a"), "{two}");
        // A test beside the package is no program.
        assert_eq!(package(&[("main_test.go", main), ("cmd/x/main.go", main)]).unwrap(), "./cmd/x");
    }

    #[test]
    fn frameworks_and_what_is_written_in_c() {
        let of = |list: &str| what(&[("go.mod", list), ("main.go", "package main")]).unwrap().unwrap();
        let echo = of(
            "module x\nrequire github.com/labstack/echo/v5 v5.0.1\nrequire github.com/mattn/go-sqlite3 v1.14.32 // indirect\n",
        );
        assert_eq!(
            (echo.framework, echo.start.as_deref(), arg(&echo, "CGO").as_str()),
            (Some("Echo"), Some("server"), "1")
        );
        let pocketbase = of("module x\nrequire github.com/pocketbase/pocketbase v0.36.0\n");
        assert_eq!(pocketbase.start.as_deref(), Some("server serve --http=0.0.0.0:$PORT"));
        let none = of("module github.com/gin-gonic/gin\n");
        assert_eq!((none.framework, arg(&none, "CGO").as_str()), (None, ""));
    }
}
