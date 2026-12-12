//! What is built: the services of the spec and of `oxarium.toml` merged
//! (the file wins, a service only in the file is built too), each with its
//! detected builder, build context, Dockerfile and arguments.

use std::path::{Path, PathBuf};

use crate::config::{self, Config};
use crate::detect::{self, Builder};
use crate::paths::Checkout;
use crate::spec::{Spec, SpecService};
use crate::status::{Fail, Failure};

/// One service, ready for BuildKit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePlan {
    pub name: String,
    /// Where it is pushed, without tag.
    pub repository: String,
    pub builder: Builder,
    /// The start command reported (`None`: the image's own, or none needed).
    pub start: Option<String>,
    /// Build context: a directory inside the checkout.
    pub context: PathBuf,
    /// Directory and name of the Dockerfile (a template's or the user's).
    pub dockerfile_dir: PathBuf,
    pub dockerfile_name: String,
    /// `--opt build-arg:` values.
    pub args: Vec<(String, String)>,
    /// The `build_env` variables it sees. `None`: all of the spec.
    pub build_env: Option<Vec<String>>,
}

/// The services to build, in name order, each a merge of the two sources.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Merged {
    name: String,
    root: String,
    builder: Option<Builder>,
    dockerfile: Option<String>,
    build: Option<String>,
    start: Option<String>,
    output: Option<String>,
    port: u32,
    repository: String,
    build_env: Option<Vec<String>>,
}

fn invalid(detail: impl Into<String>) -> Fail {
    Fail::new(Failure::ConfigInvalid, detail)
}

fn merge(spec: &Spec, config: Option<&Config>) -> Result<Vec<Merged>, Fail> {
    let mut names: Vec<&str> = spec.services.iter().map(|s| s.name.as_str()).collect();
    if let Some(config) = config {
        names.extend(config.services.keys().map(String::as_str));
    }
    if names.is_empty() {
        // No file and no service yet: the project has one service, `web`.
        names.push("web");
    }
    names.sort_unstable();
    names.dedup();
    if names.len() > crate::spec::MAX_SERVICES {
        return Err(invalid(format!("more than {} services", crate::spec::MAX_SERVICES)));
    }
    let empty_spec = SpecService::default();
    let empty_file = config::Service::default();
    let mut merged = Vec::with_capacity(names.len());
    for name in names {
        let from_spec = spec.services.iter().find(|s| s.name == name).unwrap_or(&empty_spec);
        let from_file = config.and_then(|c| c.services.get(name)).unwrap_or(&empty_file);
        let pick = |file: &Option<String>, spec: &Option<String>| file.clone().or_else(|| spec.clone());
        let builder = match pick(&from_file.builder, &from_spec.builder).as_deref() {
            None | Some("auto") => None,
            Some(other) => Some(Builder::parse(other).ok_or_else(|| {
                invalid(format!("service {name}: builder must be one of {}", config::BUILDERS.join(", ")))
            })?),
        };
        let root = pick(&from_file.root, &from_spec.root).unwrap_or_else(|| ".".to_owned());
        let dockerfile = pick(&from_file.dockerfile, &from_spec.dockerfile);
        let output = pick(&from_file.output, &from_spec.output);
        // The file was checked when it was parsed; the spec's values are checked here.
        for (key, value) in [("root", Some(&root)), ("dockerfile", dockerfile.as_ref()), ("output", output.as_ref())] {
            if value.is_some_and(|v| !crate::paths::is_contained(v)) {
                return Err(invalid(format!("service {name}: {key} must be a relative path inside the repository")));
            }
        }
        let build = pick(&from_file.build, &from_spec.build);
        let start = pick(&from_file.start, &from_spec.start);
        for (key, value) in [("build", &build), ("start", &start)] {
            if value.as_ref().is_some_and(|v| !config::valid_command(v)) {
                return Err(invalid(format!("service {name}: {key} must be one line of at most 1000 bytes")));
            }
        }
        let port = from_file.port.or(from_spec.port).unwrap_or(8080);
        if !(1..=65535).contains(&port) {
            return Err(invalid(format!("service {name}: port must be a number from 1 to 65535")));
        }
        let repository =
            from_spec.repository.clone().unwrap_or_else(|| format!("{}/{name}", spec.push.repository_prefix));
        merged.push(Merged {
            name: name.to_owned(),
            root,
            builder,
            dockerfile,
            build,
            start,
            output,
            port,
            repository,
            build_env: from_file.build_env.clone(),
        });
    }
    Ok(merged)
}

/// Plans every service. `templates` holds `<builder>/Dockerfile`.
pub fn plan(
    spec: &Spec,
    config: Option<&Config>,
    checkout: &Checkout,
    templates: &Path,
) -> Result<Vec<ServicePlan>, Fail> {
    merge(spec, config)?.into_iter().map(|m| service(spec, m, checkout, templates)).collect()
}

fn service(spec: &Spec, m: Merged, checkout: &Checkout, templates: &Path) -> Result<ServicePlan, Fail> {
    let name = &m.name;
    let directory = |relative_to: &Path, path: &str, what: &str| -> Result<PathBuf, Fail> {
        match checkout.resolve(relative_to, path).map_err(|e| invalid(format!("service {name}: {what} {e}")))? {
            Some(dir) if dir.is_dir() => Ok(dir),
            _ => Err(invalid(format!("service {name}: {what} {path:?} is not a directory of the repository"))),
        }
    };
    let root = directory(checkout.root(), &m.root, "root")?;
    let builder = match m.builder {
        Some(builder) => builder,
        None => detect::detect(checkout, &root).ok_or_else(|| {
            Fail::new(Failure::DetectionFailed, format!("service {name}: no known framework in {:?}", m.root))
        })?,
    };
    let unsupported = |key: &str, hint: &str| {
        invalid(format!("service {name}: {key} is not used by the {} builder; {hint}", builder.as_str()))
    };
    let mut args = Vec::new();
    let mut context = root.clone();
    let mut dockerfile_dir = templates.join(builder.as_str());
    let mut dockerfile_name = "Dockerfile".to_owned();
    let mut start = m.start.clone();
    let static_base = || {
        spec.static_base.clone().map(|base| ("STATIC_BASE".to_owned(), base)).ok_or_else(|| {
            Fail::new(
                Failure::BuildFailed,
                format!("service {name}: the build spec has no static_base for a static service"),
            )
        })
    };
    let required_start = |start: Option<String>| {
        start.ok_or_else(|| {
            Fail::new(
                Failure::StartCommandRequired,
                format!(
                    "service {name}: the {} builder needs a start command (start in oxarium.toml)",
                    builder.as_str()
                ),
            )
        })
    };
    let build_arg = |args: &mut Vec<(String, String)>| {
        if let Some(build) = &m.build {
            args.push(("BUILD".to_owned(), build.clone()));
        }
    };
    match builder {
        Builder::Dockerfile => {
            let path = m.dockerfile.as_deref().unwrap_or("Dockerfile");
            let file =
                match checkout.resolve(&root, path).map_err(|e| invalid(format!("service {name}: dockerfile {e}")))? {
                    Some(file) if file.is_file() => file,
                    _ => {
                        return Err(invalid(format!(
                            "service {name}: dockerfile {path:?} is not a file of the repository"
                        )));
                    }
                };
            // Resolved: the directory is inside the checkout and the name is the real file's.
            match (file.parent(), file.file_name().and_then(|n| n.to_str())) {
                (Some(dir), Some(file_name)) => {
                    dockerfile_dir = dir.to_path_buf();
                    dockerfile_name = file_name.to_owned();
                }
                _ => return Err(invalid(format!("service {name}: dockerfile {path:?} has no usable name"))),
            }
        }
        Builder::Static => {
            if m.build.is_some() {
                return Err(unsupported("build", "use builder = \"vite\" or a Dockerfile"));
            }
            context = directory(&root, m.output.as_deref().unwrap_or("."), "output")?;
            args.push(static_base()?);
            start = None;
        }
        Builder::Vite => {
            args.push(static_base()?);
            args.push(("OUTPUT".to_owned(), m.output.clone().unwrap_or_else(|| "dist".to_owned())));
            build_arg(&mut args);
            start = None;
        }
        Builder::Nextjs => {
            if m.start.is_some() {
                return Err(unsupported(
                    "start",
                    "the standalone server is started with node server.js (use builder = \"node\" for another command)",
                ));
            }
            build_arg(&mut args);
            start = Some("node server.js".to_owned());
        }
        Builder::Node | Builder::Bun => {
            let script = || detect::package(checkout, &root).and_then(|p| p.start);
            start = Some(required_start(m.start.clone().or_else(script))?);
            build_arg(&mut args);
        }
        Builder::Go | Builder::Rust => {
            if m.build.is_some() {
                return Err(unsupported("build", "use a Dockerfile for another build command"));
            }
            start = Some(m.start.clone().unwrap_or_else(|| "/app/server".to_owned()));
        }
        Builder::Python => {
            start = Some(required_start(m.start.clone())?);
            build_arg(&mut args);
        }
    }
    if builder != Builder::Dockerfile {
        args.push(("PORT".to_owned(), m.port.to_string()));
        if let (Some(start), false) = (&start, builder == Builder::Nextjs) {
            args.push(("START".to_owned(), start.clone()));
        }
    }
    Ok(ServicePlan {
        name: m.name,
        repository: m.repository,
        builder,
        start,
        context,
        dockerfile_dir,
        dockerfile_name,
        args,
        build_env: m.build_env,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::detect::tests::dir;
    use crate::spec::tests::{document, spec_of};

    const TEMPLATES: &str = "/usr/share/oxarium-builder/templates";

    fn plan_of(
        spec: &serde_json::Value,
        toml: Option<&str>,
        files: &[(&str, &str)],
    ) -> (tempfile::TempDir, Result<Vec<ServicePlan>, Fail>) {
        let (tmp, checkout) = dir(files);
        let config = toml.map(|t| config::parse(t).unwrap());
        let plans = plan(&spec_of(spec).unwrap(), config.as_ref(), &checkout, Path::new(TEMPLATES));
        (tmp, plans)
    }

    fn arg<'a>(plan: &'a ServicePlan, key: &str) -> Option<&'a str> {
        plan.args.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    const NODE: &str = r#"{"dependencies": {"hono": "5"}, "scripts": {"start": "node src/index.js"}}"#;

    #[test]
    fn spec_only_detection_fills_what_is_null() {
        let (tmp, plans) = plan_of(&document(), None, &[("apps/web/package.json", NODE)]);
        let plans = plans.unwrap();
        assert_eq!(plans.len(), 1);
        let web = &plans[0];
        assert_eq!((web.name.as_str(), web.builder), ("web", Builder::Node));
        assert_eq!(web.repository, "registry.example.com/p4k9x2m7qa/web");
        assert_eq!(web.context, tmp.path().canonicalize().unwrap().join("apps/web"));
        assert_eq!(web.dockerfile_dir, Path::new(TEMPLATES).join("node"));
        assert_eq!(web.start.as_deref(), Some("node src/index.js"));
        assert_eq!(
            web.args,
            [("PORT".to_owned(), "8080".to_owned()), ("START".to_owned(), "node src/index.js".to_owned())]
        );
        assert_eq!(web.build_env, None);
    }

    #[test]
    fn the_file_wins_and_file_only_services_are_built_under_the_prefix() {
        let mut spec = document();
        spec["services"][0]["start"] = "node old.js".into();
        spec["services"][0]["port"] = 3000.into();
        spec["services"].as_array_mut().unwrap().push(serde_json::json!({ "name": "legacy", "root": "legacy",
            "builder": "static", "repository": "registry.example.com/p4k9x2m7qa/legacy-repo" }));
        let toml = r#"
[services.web]
root = "front"
builder = "node"
start = "node new.js"
build = "npm run compile"
build_env = ["NEXT_PUBLIC_API_URL"]
[services.api]
kind = "api"
root = "back"
port = 9000
"#;
        let (_tmp, plans) = plan_of(
            &spec,
            Some(toml),
            &[
                ("front/package.json", NODE),
                ("back/go.mod", "module x"),
                ("legacy/index.html", ""),
                ("apps/web/index.html", ""),
            ],
        );
        let plans = plans.unwrap();
        assert_eq!(plans.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["api", "legacy", "web"]);
        let (api, legacy, web) = (&plans[0], &plans[1], &plans[2]);
        // Only in the file: pushed to <repository_prefix>/<name>.
        assert_eq!(api.repository, "registry.example.com/p4k9x2m7qa/api");
        assert_eq!(
            (api.builder, api.start.as_deref(), arg(api, "PORT")),
            (Builder::Go, Some("/app/server"), Some("9000"))
        );
        assert_eq!(api.build_env, None);
        // Only in the spec: built as the spec says.
        assert_eq!(legacy.repository, "registry.example.com/p4k9x2m7qa/legacy-repo");
        assert_eq!((legacy.builder, legacy.start.as_deref()), (Builder::Static, None));
        assert!(arg(legacy, "STATIC_BASE").unwrap().starts_with("registry.example.com/oxarium/static:1@sha256:"));
        // In both: the file's root, builder, start and build; the spec's port where the file has none.
        assert!(web.context.ends_with("front"));
        assert_eq!((web.builder, web.start.as_deref()), (Builder::Node, Some("node new.js")));
        assert_eq!(
            (arg(web, "BUILD"), arg(web, "START"), arg(web, "PORT")),
            (Some("npm run compile"), Some("node new.js"), Some("3000"))
        );
        assert_eq!(web.build_env, Some(vec!["NEXT_PUBLIC_API_URL".to_owned()]));
    }

    #[test]
    fn no_service_anywhere_is_one_web_service_at_the_root() {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let (tmp, plans) = plan_of(&spec, None, &[("index.html", "<html>"), ("assets/a.css", "")]);
        let plans = plans.unwrap();
        assert_eq!(plans.len(), 1);
        assert_eq!((plans[0].name.as_str(), plans[0].builder), ("web", Builder::Static));
        assert_eq!(plans[0].repository, "registry.example.com/p4k9x2m7qa/web");
        assert_eq!(plans[0].context, tmp.path().canonicalize().unwrap());
    }

    #[test]
    fn builders_and_their_start_commands() {
        let next = r#"{"dependencies": {"next": "16"}, "scripts": {"build": "next build", "start": "next start"}}"#;
        let vite = r#"{"devDependencies": {"vite": "8"}}"#;
        let bare = r#"{"dependencies": {}}"#;
        let failure = |files: &[(&str, &str)], toml: &str| {
            let fail = plan_of(&document(), Some(toml), files).1.unwrap_err();
            (fail.failure, fail.detail)
        };
        let one = |files: &[(&str, &str)], toml: &str| plan_of(&document(), Some(toml), files).1.unwrap().remove(0);
        let web = "[services.web]\nroot = \".\"\n";

        let p = one(&[("package.json", next)], web);
        assert_eq!((p.builder, p.start.as_deref(), arg(&p, "START")), (Builder::Nextjs, Some("node server.js"), None));
        let p = one(&[("package.json", vite)], &format!("{web}output = \"build\"\n"));
        assert_eq!((p.builder, p.start.as_deref(), arg(&p, "OUTPUT")), (Builder::Vite, None, Some("build")));
        assert!(arg(&p, "STATIC_BASE").is_some());
        let p = one(&[("package.json", NODE), ("bun.lock", "")], web);
        assert_eq!((p.builder, p.start.as_deref()), (Builder::Bun, Some("node src/index.js")));
        let p = one(&[("Cargo.toml", "")], &format!("{web}start = \"/app/server --serve\"\n"));
        assert_eq!((p.builder, arg(&p, "START")), (Builder::Rust, Some("/app/server --serve")));
        let p = one(&[("requirements.txt", "")], &format!("{web}start = \"gunicorn app:app\"\n"));
        assert_eq!((p.builder, p.start.as_deref()), (Builder::Python, Some("gunicorn app:app")));
        // `builder` overrides detection.
        let p = one(&[("package.json", next), ("index.html", "")], &format!("{web}builder = \"static\"\n"));
        assert_eq!(p.builder, Builder::Static);
        // A static site in a sub-directory: the context is that directory.
        let p = one(&[("public/index.html", "")], &format!("{web}builder = \"static\"\noutput = \"public\"\n"));
        assert!(p.context.ends_with("public"));
        // A Dockerfile elsewhere in the service.
        let p = one(
            &[("docker/Dockerfile.prod", "FROM scratch"), ("go.mod", "")],
            &format!("{web}builder = \"dockerfile\"\ndockerfile = \"docker/Dockerfile.prod\"\n"),
        );
        assert_eq!(
            (p.builder, p.dockerfile_name.as_str(), p.start.as_deref()),
            (Builder::Dockerfile, "Dockerfile.prod", None)
        );
        assert!(p.dockerfile_dir.ends_with("docker") && p.args.is_empty());

        assert_eq!(failure(&[("README.md", "")], web).0, Failure::DetectionFailed);
        assert_eq!(failure(&[("package.json", bare)], web).0, Failure::StartCommandRequired);
        assert_eq!(failure(&[("pyproject.toml", "")], web).0, Failure::StartCommandRequired);
        assert_eq!(failure(&[("index.html", "")], "[services.web]\nroot = \"missing\"\n").0, Failure::ConfigInvalid);
        assert_eq!(failure(&[("go.mod", "")], &format!("{web}builder = \"dockerfile\"\n")).0, Failure::ConfigInvalid);
        assert_eq!(failure(&[("go.mod", "")], &format!("{web}build = \"make\"\n")).0, Failure::ConfigInvalid);
        assert_eq!(
            failure(&[("package.json", next)], &format!("{web}start = \"next start\"\n")).0,
            Failure::ConfigInvalid
        );
        let mut spec = document();
        spec.as_object_mut().unwrap().remove("static_base");
        assert_eq!(plan_of(&spec, Some(web), &[("index.html", "")]).1.unwrap_err().failure, Failure::BuildFailed);
    }

    #[test]
    fn nothing_from_the_repository_or_the_spec_leaves_the_checkout() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("spec.json"), "{}").unwrap();
        std::fs::write(outside.path().join("index.html"), "").unwrap();
        let attempt = |spec: &serde_json::Value, toml: Option<&str>| {
            let (tmp, checkout) = dir(&[("site/index.html", ""), ("app/go.mod", "")]);
            symlink(outside.path(), tmp.path().join("out")).unwrap();
            symlink(outside.path().join("spec.json"), tmp.path().join("app/Dockerfile")).unwrap();
            symlink(outside.path(), tmp.path().join("site/assets")).unwrap();
            let config = toml.map(|t| config::parse(t).unwrap());
            plan(&spec_of(spec).unwrap(), config.as_ref(), &checkout, Path::new(TEMPLATES))
                .map_err(|f| (f.failure, f.detail))
        };
        // A root, an output and a Dockerfile behind a link that leaves the checkout.
        for toml in [
            "[services.web]\nroot = \"out\"\n",
            "[services.web]\nroot = \"site\"\nbuilder = \"static\"\noutput = \"assets\"\n",
            "[services.web]\nroot = \"app\"\nbuilder = \"dockerfile\"\n",
            "[services.web]\nroot = \"site\"\nbuilder = \"dockerfile\"\ndockerfile = \"assets/spec.json\"\n",
        ] {
            let (failure, detail) = attempt(&document(), Some(toml)).expect_err(toml);
            assert_eq!(failure, Failure::ConfigInvalid, "{toml}");
            assert!(detail.contains("outside the repository"), "{toml}: {detail}");
        }
        // The linked Dockerfile is no detection signal either: the Go builder is used.
        let plans = attempt(&document(), Some("[services.web]\nroot = \"app\"\n")).unwrap();
        assert_eq!(plans[0].builder, Builder::Go);
        // The same values from the spec (the control plane's copy of an earlier file).
        for (key, value) in
            [("root", "../outside"), ("root", "/etc"), ("root", "out"), ("dockerfile", "/etc/passwd"), ("output", "..")]
        {
            let mut spec = document();
            spec["services"][0]["root"] = "site".into();
            spec["services"][0]["builder"] = if key == "dockerfile" { "dockerfile" } else { "static" }.into();
            spec["services"][0][key] = value.into();
            let (failure, _) = attempt(&spec, None).expect_err(value);
            assert_eq!(failure, Failure::ConfigInvalid, "{key} = {value}");
        }
        let mut spec = document();
        spec["services"][0]["builder"] = "nix".into();
        assert_eq!(attempt(&spec, None).unwrap_err().0, Failure::ConfigInvalid);
        spec["services"][0]["builder"] = "static".into();
        spec["services"][0]["root"] = "site".into();
        spec["services"][0]["start"] = "a\nb".into();
        assert_eq!(attempt(&spec, None).unwrap_err().0, Failure::ConfigInvalid);
    }
}
