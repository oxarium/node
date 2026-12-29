//! What is built: the services of the spec and of `oxarium.toml` merged
//! (the file wins, a service only in the file is built too), each with its
//! detected builder, build context, Dockerfile and arguments.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::address;
use crate::choice::{self, App, Choice, Unclear};
use crate::command;
use crate::config::{self, Config};
use crate::detect::{self, Builder, Found};
use crate::disk::{self, Project};
use crate::dockerfile;
use crate::javascript;
use crate::needs::{self, Needs};
use crate::paths::Checkout;
use crate::port;
use crate::ruby;
use crate::spec::{Spec, SpecService};
use crate::status::{Fail, Failure};

/// One service, ready for BuildKit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePlan {
    pub name: String,
    /// Where it is pushed, without tag.
    pub repository: String,
    pub builder: Builder,
    /// What the project is made with, as people call it.
    pub framework: Option<&'static str>,
    /// The folder that it was found in, when nobody has said one.
    pub root: Option<String>,
    /// What it needs beside its code.
    pub needs: Needs,
    /// Why it is built without the Dockerfile that it brings.
    pub instead: Option<&'static str>,
    /// The start command reported (`None`: the image's own, or none needed).
    pub start: Option<String>,
    /// Build context: a directory inside the checkout.
    pub context: PathBuf,
    /// The same from the top of the repository, when a Dockerfile is written for another folder than its own.
    pub from: Option<String>,
    /// Directory and name of the Dockerfile (a template's or the user's).
    pub dockerfile_dir: PathBuf,
    pub dockerfile_name: String,
    /// The stage that is the result. `None`: the last one.
    pub target: Option<String>,
    /// `--opt build-arg:` values.
    pub args: Vec<(String, String)>,
    /// Out of what the project has and its builds do not see: what the file lists for this one.
    pub missed: Vec<String>,
    /// The same of what the code reads.
    pub unseen: Vec<String>,
    /// Variables that the project's own Dockerfile mounts as secrets, each by its name.
    pub secrets: Vec<String>,
    /// The port that its own Dockerfile exposes.
    pub exposed: Option<u16>,
    /// The port that the code beside its own Dockerfile names, for an image that says nothing of one.
    pub port: Option<u16>,
}

impl ServicePlan {
    /// The plan as somebody reads it, or a script.
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "name": self.name, "builder": self.builder.as_str(), "framework": self.framework, "root": self.root,
            "needs": self.needs, "runtime": self.builder.runtime(), "start": self.start, "exposed": self.exposed, "port": self.port,
            "context": self.context,
            "dockerfile": self.dockerfile_dir.join(&self.dockerfile_name), "target": self.target,
            "args": self.args.iter().cloned().collect::<std::collections::BTreeMap<_, _>>(),
        })
        .to_string()
    }
}

/// The services to build, in name order, each a merge of the two sources.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Merged {
    name: String,
    /// `None`: nobody named one.
    root: Option<String>,
    builder: Option<Builder>,
    dockerfile: Option<String>,
    build: Option<String>,
    start: Option<String>,
    output: Option<String>,
    port: Option<u32>,
    /// The folders of its disks.
    disks: Vec<String>,
    repository: String,
    build_env: Option<Vec<String>>,
    /// The file's release command, for the service whose image it runs in.
    release: Option<String>,
}

impl Merged {
    /// Whether what is set for it has the image of its own Dockerfile in mind: that has other folders, another port and
    /// other commands than one of the templates.
    fn is_for_its_own_image(&self) -> bool {
        let is_ours = |disk: &String| [disk::FOLDER, "/app"].iter().any(|ours| Path::new(disk).starts_with(ours));
        let is_said = self.dockerfile.is_some() || self.start.is_some() || self.port.is_some();
        is_said || !self.disks.iter().all(is_ours)
    }
}

/// How a program says that something is not there which a variable would hold.
const MISSES: [&str; 11] = [
    "environment",
    "env var",
    "api key",
    "apikey",
    "api_key",
    "credential",
    "not set",
    "not provided",
    "is required",
    "is missing",
    "missing required",
];

/// Which of the variables that a build does not see may be why it has failed. Those that its last lines name, or
/// all of them where these say that something is not there. A build fails for other reasons too.
pub fn missed_by(unseen: &[String], output: &[String]) -> Vec<String> {
    let words: BTreeSet<&str> =
        output.iter().flat_map(|line| line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')).collect();
    let named: Vec<String> = unseen.iter().filter(|name| words.contains(name.as_str())).cloned().collect();
    if !named.is_empty() {
        return named;
    }
    let misses =
        output.iter().map(|line| line.to_ascii_lowercase()).any(|line| MISSES.iter().any(|m| line.contains(m)));
    if misses { unseen.to_vec() } else { Vec::new() }
}

/// What the names for its own address say while it is built. Those that somebody has set are left out, whether builds
/// see them or not.
fn own_address(spec: &Spec, service: &str, needs: &Needs) -> Vec<(String, String)> {
    let Some(address) = spec.address_of(service) else { return Vec::new() };
    let is_set = |name: &String| spec.build_env.contains_key(name) || spec.build_env_unseen.contains(name);
    let open = needs.address.iter().filter(|(name, _)| !is_set(name));
    open.filter_map(|(name, part)| Some((name.clone(), address::value(&address, part)?))).collect()
}

fn invalid(detail: impl Into<String>) -> Fail {
    Fail::new(Failure::ConfigInvalid, detail)
}

fn merge(spec: &Spec, config: Option<&Config>) -> Result<Vec<Merged>, Fail> {
    let mut names: Vec<&str> = spec.services.iter().filter(|s| !s.if_listed).map(|s| s.name.as_str()).collect();
    if let Some(config) = config {
        names.extend(config.services.keys().map(String::as_str));
    }
    if names.is_empty() {
        // Nobody names one: the project has one service, `web`.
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
        let root = pick(&from_file.root, &from_spec.root);
        let dockerfile = pick(&from_file.dockerfile, &from_spec.dockerfile);
        let output = pick(&from_file.output, &from_spec.output);
        // The file was checked when it was parsed; the spec's values are checked here.
        for (key, value) in [("root", root.as_ref()), ("dockerfile", dockerfile.as_ref()), ("output", output.as_ref())]
        {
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
        let port = from_file.port.or(from_spec.port);
        if port.is_some_and(|port| !(1..=65535).contains(&port)) {
            return Err(invalid(format!("service {name}: port must be a number from 1 to 65535")));
        }
        let disks = from_file.disks.as_ref().or(from_spec.disks.as_ref());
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
            disks: disks.into_iter().flat_map(|disks| disks.values().cloned()).collect(),
            repository,
            build_env: from_file.build_env.clone(),
            release: None,
        });
    }
    if let Some(release) = config.and_then(|config| config.release.as_ref()) {
        let of = match &release.service {
            Some(service) => merged.iter_mut().find(|m| m.name == *service),
            None => merged.first_mut(),
        };
        if let Some(of) = of {
            of.release = Some(release.command.clone());
        }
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
    // Which services there are, the file says where it names some.
    let is_open = config.is_none_or(|config| config.services.is_empty());
    let planned: Result<_, Fail> =
        merge(spec, config)?.into_iter().map(|m| service(spec, m, checkout, templates)).collect();
    planned.map_err(|why| Fail { choice: why.choice.filter(|_| is_open), ..why })
}

/// Where a service is and what it is.
struct Place {
    root: PathBuf,
    /// The way there from the top of the repository, when nobody has said it.
    found_in: Option<String>,
    found: Found,
}

fn find(m: &Merged, checkout: &Checkout) -> Result<Place, Fail> {
    let name = &m.name;
    let written = m.root.as_deref().unwrap_or(".");
    let root = directory(checkout, checkout.root(), written, name, "root")?;
    if let Some(builder) = m.builder {
        let found = detect::named(checkout, &root, builder);
        return Ok(Place { root, found_in: None, found });
    }
    let failed = |why: Unclear| {
        let choice = (!why.apps.is_empty()).then(|| Choice { service: name.clone(), apps: why.apps, compose: None });
        Fail { choice, ..Fail::new(Failure::DetectionFailed, format!("service {name}: {}", why.detail)) }
    };
    let below = |path: &str| {
        let path = path.to_owned();
        move |why: Unclear| Unclear {
            apps: why.apps.into_iter().map(|app| App { root: path.clone(), ..app }).collect(),
            ..why
        }
    };
    let mut found = match detect::detect(checkout, &root) {
        // Which of several programs it is, `build` says.
        Err(_) if m.build.is_some() && checkout.has_file(&root, "go.mod") => {
            Some(detect::named(checkout, &root, Builder::Go))
        }
        Err(_) if m.build.is_some() && checkout.has_file(&root, "Cargo.toml") => {
            Some(detect::named(checkout, &root, Builder::Rust))
        }
        found => found.map_err(below(written)).map_err(failed)?,
    };
    let starts = |found: &Found| found.start.is_some() || !matches!(found.builder, Builder::Node | Builder::Bun);
    let runs = found.as_ref().is_some_and(|found| m.start.is_some() || starts(found));
    let nothing = |found: Option<Found>| {
        // It is known, and does not say how it starts.
        found
            .map(|found| Place { root: root.clone(), found_in: None, found })
            .ok_or_else(|| failed(format!("no known framework in {written:?}").into()))
    };
    // Nobody said where the service lies: it may be the one app of the repository, a directory below.
    if runs || !matches!(written, "." | "./") {
        return nothing(found.take());
    }
    let inside = |path: &Path| checkout.entries(path).into_iter().filter(|(_, is_dir)| *is_dir).map(|(name, _)| name);
    let mut folders: BTreeSet<String> = inside(&root).collect();
    let usual = ["apps", "packages", "services"].map(str::to_owned);
    for above in usual.into_iter().chain(javascript::folders(checkout, &root)) {
        let Ok(Some(path)) = checkout.resolve(&root, &above) else { continue };
        folders.extend(inside(&path).map(|name| format!("{above}/{name}")));
    }
    let mut apps: Vec<(String, Found)> = Vec::new();
    let mut several: Vec<Unclear> = Vec::new();
    for path in &folders {
        match detect::detect(checkout, &root.join(path)) {
            Ok(Some(found))
                if found.start.is_some()
                    || found.builder.runtime() == "static"
                    || matches!(found.builder, Builder::Dockerfile | Builder::Nextjs) =>
            {
                apps.push((path.clone(), found));
            }
            Err(why) if !why.apps.is_empty() => {
                let detail = format!("in {path}, with root = {path:?}: {}", why.detail);
                several.push(below(path)(Unclear { detail, ..why }));
            }
            _ => {}
        }
    }
    // The packages that apps stand on have a file of a usual name or a build too, and nobody starts them.
    let packages: Vec<_> = folders.iter().filter_map(|path| javascript::package(checkout, &root.join(path))).collect();
    let is_app = |(path, found): &(String, Found)| {
        let above = path.rsplit('/').nth(1);
        let package = || javascript::package(checkout, &root.join(path));
        !found.guessed
            || matches!(above, Some("apps" | "services"))
            || (above != Some("packages") && package().is_none_or(|package| !package.is_for(&packages)))
    };
    if apps.iter().any(is_app) {
        apps.retain(is_app);
    }
    match apps.len() {
        0 if several.is_empty() => nothing(found.take()),
        0 => Err(failed(several.remove(0))),
        1 => {
            let (path, found) = apps.remove(0);
            Ok(Place { root: root.join(&path), found_in: Some(path), found })
        }
        _ => {
            let list: Vec<String> = apps
                .iter()
                .take(8)
                .map(|(path, found)| format!("{path} ({})", found.framework.unwrap_or(found.builder.as_str())))
                .collect();
            let detail = format!(
                "this repository holds more than one app: {}. Name the directory of one as root in oxarium.toml",
                list.join(", ")
            );
            let programs = several.into_iter().flat_map(|why| why.apps);
            Err(failed(Unclear { detail, apps: choice::together(choice::in_folders(&apps), programs) }))
        }
    }
}

fn directory(checkout: &Checkout, base: &Path, path: &str, name: &str, what: &str) -> Result<PathBuf, Fail> {
    match checkout.resolve(base, path).map_err(|e| invalid(format!("service {name}: {what} {e}")))? {
        Some(dir) if dir.is_dir() => Ok(dir),
        _ => Err(invalid(format!("service {name}: {what} {path:?} is not a directory of the repository"))),
    }
}

fn service(spec: &Spec, m: Merged, checkout: &Checkout, templates: &Path) -> Result<ServicePlan, Fail> {
    let name = &m.name;
    let Place { root, found_in, mut found } = find(&m, checkout)?;
    if found.instead.is_some() && m.builder.is_none() && m.is_for_its_own_image() {
        found = detect::named(checkout, &root, Builder::Dockerfile);
    }
    let mut builder = found.builder;
    let unsupported = |key: &str, hint: &str| {
        let builder = found.builder.as_str();
        invalid(format!("service {name}: {key} is not used by the {builder} builder; {hint}"))
    };
    let mut args: Vec<(String, String)> = Vec::new();
    let mut context = root.clone();
    let mut dockerfile_dir = templates.join(builder.as_str());
    let mut dockerfile_name = "Dockerfile".to_owned();
    let mut from = None;
    let mut target: Option<&str> = None;
    let procfile = |kind: &str| {
        let text = detect::text(checkout, &root, &["Procfile"])?;
        command::of_a_procfile(&text, kind).filter(|_| matches!(builder, Builder::Python | Builder::Ruby))
    };
    let mut start = m.start.clone().or_else(|| procfile("web")).or_else(|| found.start.clone());
    let output = m.output.clone().or_else(|| found.output.clone());
    let static_base = || {
        spec.static_base.clone().map(|base| ("STATIC_BASE".to_owned(), base)).ok_or_else(|| {
            Fail::new(
                Failure::BuildFailed,
                format!("service {name}: the build spec has no static_base for a static service"),
            )
        })
    };
    let is_told = !matches!(builder, Builder::Node | Builder::Bun | Builder::Python | Builder::Php | Builder::Ruby);
    if start.is_none() && !is_told {
        return Err(Fail::new(
            Failure::StartCommandRequired,
            format!("service {name}: the {} builder needs a start command (start in oxarium.toml)", builder.as_str()),
        ));
    }
    // An app of a JavaScript workspace is installed and built with all of it.
    let whole = matches!(builder, Builder::Nextjs | Builder::Vite | Builder::Node | Builder::Bun)
        .then(|| javascript::workspace(checkout, &root))
        .flatten();
    let top = whole.clone().unwrap_or_else(|| root.clone());
    let package = javascript::package(checkout, &root).unwrap_or_default();
    let written = (builder == Builder::Dockerfile)
        .then(|| detect::text(checkout, &root, &[m.dockerfile.as_deref().unwrap_or("Dockerfile")]))
        .flatten();
    let below = whole.as_deref().and_then(|whole| root.strip_prefix(whole).ok()?.to_str()).unwrap_or_default();
    let inside = format!("/app/{below}");
    let project = Project {
        checkout,
        dir: &root,
        inside: inside.trim_end_matches('/'),
        builder,
        framework: found.framework,
        start: start.as_deref(),
        dockerfile: written.as_deref(),
        disks: &m.disks,
    };
    let mut needs = needs::needs(project, whole.as_deref());
    // What the scripts say themselves counts more than what a framework usually does.
    let mut build = m.build.clone().or_else(|| found.build.clone());
    let mut tables = found.release.clone();
    if let (None, None, true, Some((rest, own))) =
        (&whole, &build, builder.runtime() == "container" && builder != Builder::Dockerfile, package.build_apart())
    {
        build = Some(rest);
        tables =
            Some(tables.filter(|tables| *tables != own).map_or(own.clone(), |tables| format!("{own} && {tables}")));
    }
    if let (None, true, Some(first)) = (&whole, m.build.is_none(), needs::writes_a_client(checkout, &root, &package)) {
        build = Some(format!("{first} && {}", build.as_deref().unwrap_or("npm run build --if-present")));
    }
    needs.release = tables.or_else(|| procfile("release")).or(needs.release);
    if m.release.is_some() {
        // The file has the word, and the control plane reads it there.
        needs.release = None;
    }
    // The command before a release does not see a disk: what makes the tables of a file runs where the code does.
    let in_a_file = needs.disk.is_some() && needs.database.is_none();
    let at_start = needs.release.take_if(|_| in_a_file);
    let release = m.release.as_ref().or(needs.release.as_ref()).or(at_start.as_ref()).cloned();
    let at_start = at_start.as_deref().map(command::before);
    if let Some(build) = build {
        args.push(("BUILD".to_owned(), build));
    }
    args.extend(found.args.iter().map(|(key, value)| ((*key).to_owned(), value.clone())));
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
            context = dockerfile::context(checkout, &root, written.as_deref().unwrap_or_default());
            if let (true, Ok(path)) = (context != root, context.strip_prefix(checkout.root())) {
                from = Some(path.display().to_string());
            }
            args.clear();
        }
        Builder::Static => {
            if m.build.is_some() {
                return Err(unsupported("build", "use builder = \"vite\" or a Dockerfile"));
            }
            context = directory(checkout, &root, output.as_deref().unwrap_or("."), name, "output")?;
            args.push(static_base()?);
            start = None;
        }
        Builder::Nextjs | Builder::Vite | Builder::Node | Builder::Bun => {
            dockerfile_dir = templates.join("javascript");
            target = Some(match builder {
                Builder::Nextjs => {
                    if m.start.is_some() {
                        return Err(unsupported(
                            "start",
                            "the standalone server is started with node server.js (use builder = \"node\" for another command)",
                        ));
                    }
                    start = Some("node server.js".to_owned());
                    args.push(("BEFORE".to_owned(), at_start.clone().unwrap_or_default()));
                    if release.is_some() { "next-release" } else { "next" }
                }
                Builder::Vite => {
                    args.push(static_base()?);
                    args.push(("OUTPUT".to_owned(), output.unwrap_or_default()));
                    if found.spa {
                        args.push(("SPA".to_owned(), "1".to_owned()));
                    }
                    start = None;
                    "files"
                }
                _ => {
                    if let (Some(start), None) = (&m.start, m.builder) {
                        builder = javascript::runs(start, builder == Builder::Bun);
                    }
                    if let (Some(keep), None, None, None) = (found.keep, &m.start, &release, &needs.disk) {
                        args.push(("KEEP".to_owned(), keep.to_owned()));
                    }
                    if builder == Builder::Bun { "bun-server" } else { "server" }
                }
            });
            let tools = javascript::tools(checkout, whole.as_deref(), &root, &package, start.as_deref());
            if let Some(whole) = &whole {
                args.push(("DIR".to_owned(), below.to_owned()));
                if let (false, Some(build)) = (args.iter().any(|(key, _)| key == "BUILD"), &tools.build_with) {
                    args.push(("BUILD".to_owned(), build.clone()));
                }
                context.clone_from(whole);
            }
            args.push(("NODE".to_owned(), tools.node.to_string()));
            args.push(("MANAGER".to_owned(), tools.manager.to_owned()));
            args.push(("MANAGER_PACKAGE".to_owned(), tools.manager_package));
            args.push(("SYSTEM".to_owned(), tools.system.to_owned()));
            if tools.all_packages || release.as_deref().is_some_and(|command| package.starts_with_tools(command)) {
                args.push(("PACKAGES".to_owned(), "all".to_owned()));
            }
            // Some code looks for these as soon as it is read, and a build reads all of it.
            let database = needs.database.as_ref().map(|_| "DATABASE_URL".to_owned());
            let files = needs.disk.iter().flat_map(|disk| &disk.variables);
            let files = files.map(|(name, value)| format!("{name}={}", disk::while_built(value)));
            let own = own_address(spec, &m.name, &needs).into_iter().map(|(name, value)| format!("{name}={value}"));
            let names: Vec<String> = needs.secrets.keys().cloned().chain(database).chain(files).chain(own).collect();
            args.push(("STAND_INS".to_owned(), names.join(" ")));
            // Other code calls an address as soon as it has one: these only for a build that fails without.
            let kinds = needs.database.iter().map(|names| ("postgres", names));
            let kinds = kinds.chain(needs.addons.iter().map(|(kind, names)| (*kind, names)));
            let addresses: Vec<String> = kinds
                .flat_map(|(kind, names)| names.iter().map(move |(name, part)| (name, needs::stand_in(kind, part))))
                .filter_map(|(name, value)| Some(format!("{name}={}", value?)))
                .collect();
            args.push(("ADDRESSES".to_owned(), addresses.join(" ")));
        }
        Builder::Php => {
            args.push(("ROOT".to_owned(), output.unwrap_or_else(|| ".".to_owned())));
            let below = package.builds_below();
            args.push(("ASSETS".to_owned(), if package.builds() || below { "npm" } else { "none" }.to_owned()));
            if below && !args.iter().any(|(name, _)| name == "BUILD") {
                args.push(("BUILD".to_owned(), "npm run build --workspaces --if-present".to_owned()));
            }
        }
        Builder::Ruby => {
            let line = ruby::line(checkout, &root);
            let line = line.map_err(|why| Fail::new(Failure::DetectionFailed, format!("service {name}: {why}")))?;
            args.push(("RUBY".to_owned(), line));
        }
        Builder::Go | Builder::Rust | Builder::Python => {}
    }
    if builder != Builder::Dockerfile {
        if let (Some(command), None) = (&start, &m.start)
            && let Some(name) = port::other_name(checkout, &root, builder)
        {
            start = Some(format!("{name}=$PORT {command}"));
        }
        if let (Some(before), Some(command)) = (&at_start, &start) {
            start = Some(format!("{before} && {command}"));
        }
        // Where nobody named one: the one that its command or the code names, else 8080.
        let runs = start.as_deref().filter(|_| builder != Builder::Nextjs || m.start.is_some());
        let told = runs.is_some_and(|start| start.contains("PORT"));
        let named = || runs.and_then(port::in_command);
        let written = || port::written(checkout, &root, builder).filter(|_| !told);
        let port = m.port.or_else(|| named().or_else(written).map(u32::from));
        args.push(("PORT".to_owned(), port.unwrap_or(8080).to_string()));
        if let (Some(start), false) = (&start, builder == Builder::Nextjs) {
            args.push(("START".to_owned(), command::in_place(start)));
        }
    }
    let writes = !matches!(builder, Builder::Nextjs | Builder::Php);
    let disk = needs.disk.as_ref().filter(|_| builder != Builder::Dockerfile);
    if let Some((kept, room)) = disk.and_then(|disk| disk::room(disk, writes)) {
        args.push(("KEPT".to_owned(), kept));
        args.push(("ROOM".to_owned(), room.to_owned()));
    }
    // An argument that says nothing is the Dockerfile's own default.
    args.retain(|(_, value)| !value.is_empty());
    let mut secrets = Vec::new();
    let unseen = if builder == Builder::Dockerfile {
        let text = detect::text(checkout, &dockerfile_dir, &[&dockerfile_name]).unwrap_or_default();
        let wanted = command::of_a_dockerfile(&text);
        for (name, value) in &spec.build_env {
            if wanted.args.contains(name) {
                args.push((name.clone(), value.expose().to_owned()));
            }
            if wanted.secrets.contains(name) {
                secrets.push(name.clone());
            }
        }
        args.extend(own_address(spec, &m.name, &needs).into_iter().filter(|(name, _)| wanted.args.contains(name)));
        let known = |name: &&String| wanted.args.contains(*name) || wanted.secrets.contains(*name);
        spec.build_env_unseen.iter().filter(known).cloned().collect()
    } else {
        if let (Some(mark), true) = (&spec.build_env_mark, builder != Builder::Static) {
            args.push(("BUILD_ENV_MARK".to_owned(), mark.clone()));
        }
        needs::named_in(checkout, &top, builder, &spec.build_env_unseen)
    };
    let exposed = written.as_deref().and_then(port::in_dockerfile);
    let port = if builder == Builder::Dockerfile { port::written(checkout, &root, builder) } else { None };
    let listed = m.build_env.unwrap_or_default();
    let missed = spec.build_env_unseen.iter().filter(|name| listed.contains(name)).cloned().collect();
    Ok(ServicePlan {
        name: m.name,
        repository: m.repository,
        builder,
        framework: found.framework,
        root: found_in,
        needs,
        instead: found.instead,
        start,
        context,
        from,
        dockerfile_dir,
        dockerfile_name,
        target: target.map(str::to_owned),
        args,
        missed,
        unseen,
        secrets,
        exposed,
        port,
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
    fn what_waits_for_the_release() {
        let schema =
            "generator client {\n  output = \"../generated\"\n}\ndatasource db {\n  provider = \"postgresql\"\n}\n";
        let plan = |toml: Option<&str>, package: &str| {
            let mut spec = document();
            spec["services"] = serde_json::json!([]);
            let (_tmp, plans) =
                plan_of(&spec, toml, &[("package.json", package), ("prisma/schema.prisma", schema), ("a.js", "")]);
            plans.unwrap().remove(0)
        };
        let next = r#"{"dependencies": {"next": "16"}, "devDependencies": {"prisma": "7"}, "scripts": {"build": "prisma migrate deploy && next build"}}"#;
        let found = plan(None, next);
        assert_eq!(
            (found.target.as_deref(), arg(&found, "BUILD")),
            (Some("next-release"), Some("prisma generate && next build"))
        );
        assert_eq!(
            (found.needs.release.as_deref(), found.needs.database.is_some()),
            (Some("prisma migrate deploy"), true)
        );
        assert_eq!(arg(&found, "STAND_INS"), Some("DATABASE_URL"));
        // The file has the word, and its command runs in the same image.
        let told = plan(Some("[release]\ncommand = \"npx prisma db push\"\n"), next);
        assert_eq!((told.target.as_deref(), told.needs.release), (Some("next-release"), None));

        let node = r#"{"devDependencies": {"prisma": "7"}, "scripts": {"postinstall": "prisma generate", "start": "prisma migrate deploy && node a.js"}}"#;
        let found = plan(None, node);
        assert_eq!(
            (found.start.as_deref(), found.needs.release.as_deref()),
            (Some("node a.js"), Some("prisma migrate deploy"))
        );
        assert_eq!((arg(&found, "PACKAGES"), arg(&found, "BUILD")), (Some("all"), None));
    }

    #[test]
    fn the_usual_image_of_rails_and_what_is_set_for_it() {
        let entrypoint = "#!/bin/bash -e\nexec \"${@}\"\n";
        let files = [
            ("config/application.rb", "class Application < Rails::Application\n"),
            ("config/environments/production.rb", "  config.active_storage.service = :local\n"),
            ("app/models/user.rb", "class User\n  has_one_attached :avatar\nend\n"),
            ("Gemfile", "gem \"rails\"\ngem \"pg\"\n"),
            ("config/database.yml", "production:\n  adapter: postgresql\n"),
            ("Dockerfile", include_str!("ruby/Dockerfile.rails")),
            ("bin/docker-entrypoint", entrypoint),
        ];
        let plan = |more: serde_json::Value| {
            let mut spec = document();
            let mut service = serde_json::json!({ "name": "web", "repository": "registry.example.com/p4k9x2m7qa/web" });
            service.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            spec["services"] = serde_json::json!([service]);
            let plan = plan_of(&spec, None, &files).1.unwrap().remove(0);
            let disk = plan.needs.disk.clone().and_then(|disk| disk.path);
            (plan.builder, plan.needs.release.clone(), disk)
        };
        // The disk is for what visitors send: the tables are made before the release.
        let ours = (Builder::Ruby, Some("bundle exec rails db:prepare".to_owned()), Some("/data".to_owned()));
        assert_eq!(plan(serde_json::json!({})), ours);
        assert_eq!(plan(serde_json::json!({ "disks": { "data": "/data" } })), ours, "the disk that it got from here");
        let own = (Builder::Dockerfile, None, Some("/rails/storage".to_owned()));
        for set in [
            serde_json::json!({ "disks": { "data": "/rails/storage" } }),
            serde_json::json!({ "port": 80 }),
            serde_json::json!({ "start": "./bin/thrust ./bin/rails server" }),
            serde_json::json!({ "builder": "dockerfile" }),
        ] {
            assert_eq!(plan(set.clone()), own, "{set}");
        }
        let (builder, ..) = plan(serde_json::json!({ "builder": "ruby", "port": 3000 }));
        assert_eq!(builder, Builder::Ruby, "somebody has said so");
    }

    /// Only a build that fails without them gets these.
    #[test]
    fn addresses_for_a_build_that_asks() {
        let next = r#"{"dependencies": {"next": "16", "pg": "8", "ioredis": "5"}, "scripts": {"build": "next build"}}"#;
        let example = "POSTGRES_URL=postgres://a@b/c\nREDIS_HOST=localhost\nAUTH_SECRET=";
        let found = unnamed(&[("package.json", next), (".env.example", example)]).unwrap();
        assert_eq!(arg(&found, "STAND_INS"), Some("AUTH_SECRET DATABASE_URL"));
        assert_eq!(
            arg(&found, "ADDRESSES"),
            Some("POSTGRES_URL=postgresql://build:build@127.0.0.1:5432/build REDIS_HOST=127.0.0.1")
        );
    }

    /// The command before a release does not see the disk that the file is on.
    #[test]
    fn a_database_that_is_a_file() {
        let plan = |toml: Option<&str>, files: &[(&str, &str)]| {
            let mut spec = document();
            spec["services"] = serde_json::json!([]);
            plan_of(&spec, toml, files).1.unwrap().remove(0)
        };
        let prisma = "datasource db {\n  provider = \"sqlite\"\n}\n";
        let config = "defineConfig({\n  datasource: { url: process.env.DATABASE_URL },\n})";
        let next = r#"{"dependencies": {"next": "16"}, "devDependencies": {"prisma": "7"}, "scripts": {"build": "next build"}}"#;
        let files = [("package.json", next), ("prisma/schema.prisma", prisma), ("prisma.config.ts", config)];
        let found = plan(None, &files);
        assert_eq!((found.target.as_deref(), found.needs.release.as_deref()), (Some("next-release"), None));
        assert_eq!((arg(&found, "BEFORE"), arg(&found, "PACKAGES")), (Some("prisma db push"), Some("all")));
        assert_eq!((arg(&found, "STAND_INS"), arg(&found, "ROOM")), (Some("DATABASE_URL=file:/tmp/app.db"), None));
        assert_eq!(found.start.as_deref(), Some("prisma db push && node server.js"));

        let named = |toml: Option<&str>| {
            plan(toml, &[("package.json", next), ("lib/db.ts", "import 'node:sqlite'\nopen('store/shop.db')")])
        };
        let found = named(None);
        assert_eq!(
            (found.target.as_deref(), arg(&found, "KEPT"), arg(&found, "BEFORE")),
            (Some("next"), Some("store/"), None)
        );
        assert!(arg(&found, "ROOM").is_some_and(|room| room.contains("ln -s")));
        // Whoever has set a disk where the file is needs no link there.
        let set = named(Some("[services.web]\ndisks = { store = \"/app/store\" }\n"));
        assert_eq!(
            (set.needs.disk.unwrap().path.as_deref(), arg(&found, "KEPT")),
            (Some("/app/store"), Some("store/"))
        );
        assert_eq!(set.args.iter().find(|(name, _)| matches!(name.as_str(), "KEPT" | "ROOM")), None);

        let node = r#"{"dependencies": {"drizzle-orm": "1", "better-sqlite3": "12"}, "devDependencies": {"drizzle-kit": "1"}, "scripts": {"start": "node a.js"}}"#;
        let config = "defineConfig({\n  dialect: 'sqlite',\n  dbCredentials: { url: process.env.DB_FILE_NAME! },\n})";
        let files =
            [("package.json", node), ("drizzle.config.ts", config), ("drizzle/meta/_journal.json", "{}"), ("a.js", "")];
        let found = plan(None, &files);
        assert_eq!(found.start.as_deref(), Some("drizzle-kit migrate && node a.js"));
        assert_eq!((found.needs.release, found.needs.disk.is_some()), (None, true));

        // Both go into the folder that was built, one after the other.
        let adonis = r#"{"dependencies": {"@adonisjs/core": "7", "@adonisjs/lucid": "22", "better-sqlite3": "12"}}"#;
        let config = "defineConfig({ connection: { filename: app.tmpPath('db.sqlite3') } })";
        let tables = ("database/migrations/1_users.ts", "");
        let found = plan(None, &[("package.json", adonis), ("config/database.ts", config), tables]);
        let start = "(cd build && node ace migration:run --force) && cd build && node bin/server.js";
        assert_eq!((found.start.as_deref(), arg(&found, "KEPT")), (Some(start), Some("build/tmp/")));
    }

    #[test]
    fn a_procfile_says_how_python_starts() {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let files = [
            ("requirements.txt", "Django"),
            ("manage.py", "'DJANGO_SETTINGS_MODULE', 'shop.settings'"),
            ("Procfile", "web: gunicorn shop.wsgi --workers 3\nrelease: ./release.sh\n"),
        ];
        let plan = plan_of(&spec, None, &files).1.unwrap().remove(0);
        assert_eq!(
            (plan.start.as_deref(), plan.needs.release.as_deref()),
            (Some("gunicorn shop.wsgi --workers 3"), Some("./release.sh"))
        );
    }

    #[test]
    fn a_repository_of_two_next_apps() {
        let app = r#"{"dependencies": {"next": "16"}, "scripts": {"build": "next build", "start": "next start"}}"#;
        let top =
            r#"{"workspaces": ["apps/*"], "scripts": {"build": "turbo run build"}, "devDependencies": {"turbo": "2"}}"#;
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let files = [("package.json", top), ("apps/docs/package.json", app), ("apps/web/package.json", app)];
        let why = plan_of(&spec, None, &files).1.unwrap_err();
        assert!(why.detail.contains("more than one app: apps/docs (Next.js), apps/web (Next.js)"), "{why:?}");
        let choice = why.choice.unwrap();
        let apps: Vec<_> =
            choice.apps.iter().map(|app| (app.name.as_str(), app.root.as_str(), app.framework)).collect();
        let next = Some("Next.js");
        assert_eq!(
            (choice.service.as_str(), apps),
            ("web", vec![("docs", "apps/docs", next), ("web", "apps/web", next)])
        );
        // The file says which services there are.
        let toml = "[services.site]\nkind = \"web\"\n";
        let why = plan_of(&spec, Some(toml), &files).1.unwrap_err();
        assert_eq!((why.failure, why.choice), (Failure::DetectionFailed, None));
        // Where it was found is what its service gets as its root.
        let (_tmp, plans) = plan_of(&spec, None, &files[..2]);
        let plan = plans.unwrap().remove(0);
        assert_eq!((plan.builder, plan.root.as_deref()), (Builder::Nextjs, Some("apps/docs")));
        spec["services"] = serde_json::json!([{ "name": "web", "root": "apps/web" }]);
        let (_tmp, plans) = plan_of(&spec, None, &files);
        assert_eq!(plans.unwrap()[0].root, None);
    }

    #[test]
    fn what_others_stand_on_is_no_app() {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let top = r#"{"workspaces": ["apps/*", "packages/*", "sites/*"], "scripts": {"build": "turbo run build"}}"#;
        // Nobody says how it starts, and it lies where the apps lie.
        let api =
            r#"{"name": "api", "exports": {}, "dependencies": {"hono": "5", "shared": "*"}, "scripts": {"dev": "x"}}"#;
        let web =
            r#"{"name": "web", "dependencies": {"next": "16", "@a/ui": "*"}, "scripts": {"build": "next build"}}"#;
        let shop = r#"{"name": "shop", "devDependencies": {"vite": "8"}, "scripts": {"build": "vite build"}}"#;
        let files = [
            ("package.json", top),
            ("apps/api/package.json", api),
            ("apps/api/src/index.ts", ""),
            ("apps/web/package.json", web),
            ("packages/ui/package.json", r#"{"name": "@a/ui", "exports": {}, "dependencies": {"next": "16"}}"#),
            ("packages/words/package.json", r#"{"name": "words", "scripts": {"build": "tsc"}}"#),
            ("server/package.json", r#"{"name": "server", "scripts": {"dev": "nodemon index.js"}}"#),
            ("server/index.js", ""),
            ("shared/package.json", r#"{"name": "shared", "main": "index.js"}"#),
            ("shared/index.js", ""),
            ("sites/shop/package.json", shop),
        ];
        let why = plan_of(&spec, None, &files).1.unwrap_err();
        let roots: Vec<String> = why.choice.unwrap().apps.into_iter().map(|app| app.root).collect();
        assert_eq!(roots, ["apps/api", "apps/web", "server", "sites/shop"]);
        // One that stands on nobody's word runs when it is the only one.
        let (_tmp, plans) = plan_of(&spec, None, &files[6..8]);
        assert_eq!(plans.unwrap()[0].start.as_deref(), Some("node index.js"));
    }

    #[test]
    fn a_dockerfile_of_a_worker_names_no_port() {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let files = [
            ("vote/Dockerfile", "FROM python\nEXPOSE 80\n"),
            ("worker/Dockerfile", "FROM node AS build\nEXPOSE 9229\nFROM node\nCMD [\"node\", \"a.js\"]\n"),
        ];
        let choice = plan_of(&spec, None, &files).1.unwrap_err().choice.unwrap();
        let kinds: Vec<_> = choice.apps.iter().map(|app| (app.name.as_str(), app.kind)).collect();
        assert_eq!(kinds, [("vote", "web"), ("worker", "worker")]);
    }

    #[test]
    fn a_folder_of_several_programs() {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let main = "package main\n";
        let server = [
            ("server/go.mod", "module x\nrequire github.com/gin-gonic/gin v1.11.0\n"),
            ("server/cmd/api/main.go", main),
            ("server/cmd/mail-worker/main.go", main),
            ("server/cmd/tool/main.go", main),
        ];
        // Nobody is asked where one of them has a usual name.
        let (_tmp, plans) = plan_of(&spec, None, &server);
        let plan = plans.unwrap().remove(0);
        assert_eq!((plan.root.as_deref(), arg(&plan, "PACKAGE")), (Some("server"), Some("./cmd/api")));
        let server = [server[0], ("server/cmd/shop/main.go", main), server[2]];
        let why = plan_of(&spec, None, &server).1.unwrap_err();
        let said = |why: &Fail| {
            let apps = why.choice.iter().flat_map(|choice| &choice.apps);
            apps.map(|app| (app.name.clone(), app.kind, app.root.clone(), app.build.clone())).collect::<Vec<_>>()
        };
        assert!(why.detail.contains("in server, with root = \"server\": this module holds"), "{why:?}");
        let program = |name: &str, kind| {
            (name.to_owned(), kind, "server".to_owned(), Some(format!("go build -o server ./cmd/{name}")))
        };
        assert_eq!(said(&why), [program("mail-worker", "worker"), program("shop", "web")]);
        // Beside apps in folders of their own, all of them are there to choose from.
        let page = r#"{"dependencies": {"next": "16"}}"#;
        let beside = [&server[..], &[("docs/package.json", page), ("site/package.json", page)]].concat();
        let why = plan_of(&spec, None, &beside).1.unwrap_err();
        let names: Vec<String> = said(&why).into_iter().map(|(name, ..)| name).collect();
        assert_eq!(names, ["docs", "site", "mail-worker", "shop"], "{why:?}");
        // Chosen, it is built as it says.
        let chosen = |name: &str| serde_json::json!({ "name": name, "root": "server", "build": format!("go build -o server ./cmd/{name}") });
        spec["services"] = serde_json::json!([chosen("mail-worker"), chosen("shop")]);
        let (_tmp, plans) = plan_of(&spec, None, &server);
        assert_eq!(plans.unwrap().iter().map(|plan| plan.builder).collect::<Vec<_>>(), [Builder::Go, Builder::Go]);
    }

    #[test]
    fn the_port_that_the_code_names() {
        let port = |toml: Option<&str>, start: &str, code: &str| {
            let package = format!(r#"{{"scripts": {{"start": "{start}"}}}}"#);
            let mut spec = document();
            spec["services"] = serde_json::json!([]);
            let (_tmp, plans) = plan_of(&spec, toml, &[("package.json", &package), ("index.js", code)]);
            arg(&plans.unwrap()[0], "PORT").unwrap().to_owned()
        };
        assert_eq!(port(None, "node index.js", "app.listen(3000)"), "3000");
        assert_eq!(port(None, "node index.js", "app.listen(process.env.PORT ?? 3000)"), "8080");
        assert_eq!(port(None, "x --port $PORT", "metrics.listen(9000)"), "8080");
        assert_eq!(port(None, "node index.js", "app.listen(process.env.APP_PORT || 3000)"), "8080");
        assert_eq!(port(None, "x --port 5000", "metrics.listen(9000)"), "5000");
        assert_eq!(port(None, "PORT=5000 node index.js", "app.listen(process.env.PORT)"), "5000");
        let file = "[services.web]\nkind = \"web\"\nport = 4000\n";
        assert_eq!(port(Some(file), "node index.js", "app.listen(3000)"), "4000");
    }

    #[test]
    fn the_port_of_the_code_beside_a_dockerfile() {
        let port = |code: &str| {
            let mut spec = document();
            spec["services"] = serde_json::json!([]);
            let (_tmp, plans) = plan_of(&spec, None, &[("Dockerfile", "FROM node:24"), ("src/main.ts", code)]);
            plans.unwrap()[0].port
        };
        assert_eq!(port("app.listen(3000)"), Some(3000));
        assert_eq!(port("app.listen(process.env.PORT || 3000)"), None);
        assert_eq!(port("console.log(1)"), None);
    }

    #[test]
    fn its_own_address_while_it_is_built() {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let package = r#"{"scripts": {"build": "next build"}, "dependencies": {"next": "16.3.0"}}"#;
        let example =
            "NEXT_PUBLIC_APP_URL=http://localhost:3000\nNEXTAUTH_URL=http://localhost:3000/api/auth\nALLOWED_HOSTS=*";
        let files = [("package.json", package), (".env.example", example)];
        let one = |spec: &serde_json::Value, toml: Option<&str>| plan_of(spec, toml, &files).1.unwrap().remove(0);
        let found = one(&spec, None);
        let all = "ALLOWED_HOSTS=shop.example.com NEXTAUTH_URL=https://shop.example.com/api/auth \
                   NEXT_PUBLIC_APP_URL=https://shop.example.com";
        assert_eq!(arg(&found, "STAND_INS"), Some(all));
        // What somebody has set stays, also when builds do not see it.
        spec["build_env"] = serde_json::json!({ "NEXT_PUBLIC_APP_URL": "https://www.example.com" });
        spec["build_env_unseen"] = serde_json::json!(["NEXTAUTH_URL"]);
        assert_eq!(arg(&one(&spec, None), "STAND_INS"), Some("ALLOWED_HOSTS=shop.example.com"));
        // Of a service that the project does not have yet, and of one whose address nobody knows.
        let toml = Some("[services.shop]\nkind = \"web\"\n");
        spec["addresses"] = serde_json::json!({ "*": "https://*-p4k9x2m7qa.apps.example.com" });
        let of_a_new_one = "ALLOWED_HOSTS=shop-p4k9x2m7qa.apps.example.com";
        assert_eq!(arg(&one(&spec, toml), "STAND_INS"), Some(of_a_new_one));
        spec["addresses"] = serde_json::json!({});
        assert_eq!(arg(&one(&spec, toml), "STAND_INS"), None);

        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let dockerfile = "FROM node:24\nARG NEXT_PUBLIC_SITE_URL\nARG VERSION=1\nRUN npm run build";
        let found = plan_of(&spec, None, &[("Dockerfile", dockerfile)]).1.unwrap();
        assert_eq!(found[0].args, [("NEXT_PUBLIC_SITE_URL".to_owned(), "https://shop.example.com".to_owned())]);
    }

    #[test]
    fn a_dockerfile_that_is_written_for_the_top() {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        let of = |dockerfile: &str| {
            let files = [("apps/web/Dockerfile", dockerfile), ("apps/web/server.js", ""), ("words/index.js", "")];
            let (tmp, plans) = plan_of(&spec, None, &files);
            let plan = plans.unwrap().remove(0);
            let context = plan.context.strip_prefix(tmp.path().canonicalize().unwrap()).unwrap().display().to_string();
            assert!(plan.dockerfile_dir.ends_with("apps/web"));
            (plan.root, context, plan.from)
        };
        let web = Some("apps/web".to_owned());
        assert_eq!(
            of("FROM node\nCOPY words ./words\nCOPY apps/web .\n"),
            (web.clone(), String::new(), Some(String::new()))
        );
        assert_eq!(of("FROM node\nCOPY server.js .\n"), (web.clone(), "apps/web".to_owned(), None));
    }

    #[test]
    fn the_port_that_a_dockerfile_exposes() {
        let port = |dockerfile: &str| {
            let mut spec = document();
            spec["services"] = serde_json::json!([]);
            plan_of(&spec, None, &[("Dockerfile", dockerfile)]).1.unwrap()[0].exposed
        };
        assert_eq!(port("FROM nginx\nCOPY nginx.conf /etc/nginx/\nEXPOSE 8080"), Some(8080));
        assert_eq!(port("FROM nginx"), None);
        // Of an earlier stage, a variable, and one that is for a debugger beside it.
        assert_eq!(port("FROM node AS build\nEXPOSE 9229\nFROM nginx"), None);
        assert_eq!(port("FROM node\nENV PORT 3000\nEXPOSE $PORT 9229/tcp"), None);
        assert_eq!(port("FROM node\nEXPOSE 3000\nexpose 9229"), None);
        assert_eq!(port("FROM caddy\nEXPOSE 80 443 443/udp"), Some(80));
    }

    #[test]
    fn spec_only_detection_fills_what_is_null() {
        let (tmp, plans) = plan_of(&document(), None, &[("apps/web/package.json", NODE)]);
        let plans = plans.unwrap();
        assert_eq!(plans.len(), 1);
        let web = &plans[0];
        assert_eq!((web.name.as_str(), web.builder), ("web", Builder::Node));
        assert_eq!(web.repository, "registry.example.com/p4k9x2m7qa/web");
        assert_eq!(web.context, tmp.path().canonicalize().unwrap().join("apps/web"));
        assert_eq!(web.dockerfile_dir, Path::new(TEMPLATES).join("javascript"));
        assert_eq!((web.framework, web.target.as_deref()), (Some("Hono"), Some("server")));
        assert_eq!(web.start.as_deref(), Some("node src/index.js"));
        let args: Vec<(&str, &str)> = web.args.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect();
        let mark = ("BUILD_ENV_MARK", "0123456789abcdef");
        assert_eq!(
            args,
            [("NODE", "24"), ("MANAGER", "npm"), ("PORT", "8080"), ("START", "exec node src/index.js"), mark]
        );
        assert!(web.missed.is_empty() && web.unseen.is_empty() && web.secrets.is_empty());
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
build_env = ["SENTRY_AUTH_TOKEN", "STRIPE_SECRET_KEY", "NOWHERE"]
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
        assert_eq!((api.builder, api.start.as_deref(), arg(api, "PORT")), (Builder::Go, Some("server"), Some("9000")));
        assert!(api.missed.is_empty());
        // Only in the spec: built as the spec says.
        assert_eq!(legacy.repository, "registry.example.com/p4k9x2m7qa/legacy-repo");
        assert_eq!((legacy.builder, legacy.start.as_deref()), (Builder::Static, None));
        assert!(arg(legacy, "STATIC_BASE").unwrap().starts_with("registry.example.com/oxarium/static:1@sha256:"));
        // In both: the file's root, builder, start and build; the spec's port where the file has none.
        assert!(web.context.ends_with("front"));
        assert_eq!((web.builder, web.start.as_deref()), (Builder::Node, Some("node new.js")));
        assert_eq!(
            (arg(web, "BUILD"), arg(web, "START"), arg(web, "PORT")),
            (Some("npm run compile"), Some("exec node new.js"), Some("3000"))
        );
        assert_eq!(web.missed, ["STRIPE_SECRET_KEY"], "one is there already, and one is nowhere");
    }

    #[test]
    fn a_service_from_another_file_is_built_where_this_one_names_it() {
        let mut spec = document();
        spec["services"] = serde_json::json!([
            { "name": "jobs", "if_listed": true, "root": ".", "builder": "auto", "start": null },
            { "name": "web", "if_listed": true, "root": null, "builder": "auto", "port": 3000 },
        ]);
        let built = |spec: &serde_json::Value, toml: Option<&str>| -> Vec<(String, Option<String>)> {
            let plans = plan_of(spec, toml, &[("package.json", NODE)]).1.unwrap();
            plans.iter().map(|plan| (plan.name.clone(), arg(plan, "PORT").map(str::to_owned))).collect()
        };
        let service = |name: &str, port: &str| (name.to_owned(), Some(port.to_owned()));
        assert_eq!(built(&spec, Some("[services.jobs]\nport = 4000\n")), [service("jobs", "4000")]);
        assert_eq!(built(&spec, Some("[services.web]\n")), [service("web", "3000")]);
        // None is named: it is the one of every project, with what somebody has set by hand.
        assert_eq!(built(&spec, None), [service("web", "3000")]);
        // One that a person has made is there whatever the file names.
        spec["services"][1]["if_listed"] = false.into();
        let both = [service("jobs", "4000"), service("web", "3000")];
        assert_eq!(built(&spec, Some("[services.jobs]\nport = 4000\n")), both);
    }

    #[test]
    fn what_a_failed_build_may_have_missed() {
        let unseen = ["DATABASE_URL", "STRIPE_SECRET_KEY"].map(str::to_owned);
        let missed = |output: &str| missed_by(&unseen, &output.lines().map(str::to_owned).collect::<Vec<_>>());
        assert_eq!(missed("Error: STRIPE_SECRET_KEY is not set"), ["STRIPE_SECRET_KEY"]);
        assert_eq!(missed("compiled\nError: Neither apiKey nor config.authenticator provided"), unseen);
        assert!(missed("Type error: Property 'x' does not exist on type 'Y'.").is_empty());
        assert!(missed("Module not found: Can't resolve 'left-pad'").is_empty());
    }

    #[test]
    fn variables_for_a_dockerfile_of_ones_own() {
        let mut spec = document();
        spec["build_env"] = serde_json::json!({
            "NEXT_PUBLIC_API_URL": "https://api.example.com", "NPM_TOKEN": "npm_1", "UNUSED": "1",
        });
        spec["build_env_unseen"] = serde_json::json!(["STRIPE_SECRET_KEY", "OTHER"]);
        let dockerfile = "FROM node:24\nARG NEXT_PUBLIC_API_URL\narg STRIPE_SECRET_KEY=none\n\
            RUN --mount=type=secret,id=NPM_TOKEN,env=NPM_TOKEN npm ci\nCMD node .\n";
        let (_tmp, plans) = plan_of(&spec, None, &[("apps/web/Dockerfile", dockerfile)]);
        let web = plans.unwrap().remove(0);
        assert_eq!(web.builder, Builder::Dockerfile);
        assert_eq!(web.args, [("NEXT_PUBLIC_API_URL".to_owned(), "https://api.example.com".to_owned())]);
        assert_eq!((web.secrets, web.unseen), (vec!["NPM_TOKEN".to_owned()], vec!["STRIPE_SECRET_KEY".to_owned()]));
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
        assert_eq!((p.target.as_deref(), arg(&p, "BUILD")), (Some("next"), None));
        let p = one(&[("package.json", vite)], &format!("{web}output = \"build\"\n"));
        assert_eq!((p.builder, p.start.as_deref(), arg(&p, "OUTPUT")), (Builder::Vite, None, Some("build")));
        assert_eq!(
            (p.target.as_deref(), arg(&p, "SPA"), arg(&p, "BUILD")),
            (Some("files"), Some("1"), Some("vite build"))
        );
        assert!(arg(&p, "STATIC_BASE").is_some());
        // Bun installs, and what starts it says what runs it.
        let p = one(&[("package.json", NODE), ("bun.lock", "")], web);
        assert_eq!((p.builder, p.target.as_deref(), arg(&p, "MANAGER")), (Builder::Node, Some("server"), Some("bun")));
        let p = one(&[("package.json", NODE), ("bun.lock", "")], &format!("{web}start = \"bun src/index.js\"\n"));
        assert_eq!((p.builder, p.target.as_deref()), (Builder::Bun, Some("bun-server")));
        let p = one(&[("package.json", NODE)], &format!("{web}builder = \"bun\"\n"));
        assert_eq!(
            (p.builder, p.target.as_deref(), p.start.as_deref()),
            (Builder::Bun, Some("bun-server"), Some("node src/index.js"))
        );
        let p = one(&[("Cargo.toml", "")], &format!("{web}start = \"server --serve\"\n"));
        assert_eq!((p.builder, arg(&p, "START")), (Builder::Rust, Some("exec server --serve")));
        // A PHP project, with styles that npm builds.
        let styles = r#"{"scripts": {"build": "vite build"}}"#;
        let p = one(&[("public/index.php", ""), ("package.json", styles)], web);
        assert_eq!((p.builder, arg(&p, "ROOT"), arg(&p, "ASSETS")), (Builder::Php, Some("public"), Some("npm")));
        // The same in a package below, which the top one only names.
        let top = r#"{"workspaces": ["resources/site"]}"#;
        let p = one(&[("public/index.php", ""), ("package.json", top)], web);
        let below = "npm run build --workspaces --if-present";
        assert_eq!((arg(&p, "ASSETS"), arg(&p, "BUILD")), (Some("npm"), Some(below)));
        let p = one(&[("public/index.php", ""), ("package.json", top)], &format!("{web}build = \"make\"\n"));
        assert_eq!((arg(&p, "ASSETS"), arg(&p, "BUILD")), (Some("npm"), Some("make")));
        assert_eq!((p.start.as_deref(), arg(&p, "START")), (Some("serve"), Some("exec serve")));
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
        assert_eq!(failure(&[("index.html", "")], &format!("{web}build = \"make\"\n")).0, Failure::ConfigInvalid);
        // Two programs, and the build command that says which.
        let two = [("go.mod", "module x"), ("cmd/a/main.go", "package main"), ("cmd/b/main.go", "package main")];
        assert_eq!(failure(&two, web).0, Failure::DetectionFailed);
        let p = one(&two, &format!("{web}build = \"go build -o server ./cmd/b\"\n"));
        assert_eq!((p.builder, arg(&p, "BUILD")), (Builder::Go, Some("go build -o server ./cmd/b")));
        assert_eq!(
            failure(&[("package.json", next)], &format!("{web}start = \"next start\"\n")).0,
            Failure::ConfigInvalid
        );
        let mut spec = document();
        spec.as_object_mut().unwrap().remove("static_base");
        assert_eq!(plan_of(&spec, Some(web), &[("index.html", "")]).1.unwrap_err().failure, Failure::BuildFailed);
    }

    /// A project whose one service, `web`, says nothing of itself.
    fn unnamed(files: &[(&str, &str)]) -> Result<ServicePlan, Fail> {
        let mut spec = document();
        spec["services"] = serde_json::json!([]);
        plan_of(&spec, None, files).1.map(|mut plans| plans.remove(0))
    }

    #[test]
    fn the_one_app_of_a_repository_is_found_below_its_top() {
        let tools = r#"{"devDependencies": {"prettier": "3"}}"#;
        for files in [
            vec![("README.md", ""), ("web/package.json", NODE)],
            vec![("frontend/package.json", NODE), ("docs/README.md", "")],
            vec![("apps/web/package.json", NODE), ("packages/ui/package.json", tools)],
        ] {
            let found = unnamed(&files).unwrap();
            assert_eq!((found.builder, found.framework), (Builder::Node, Some("Hono")), "{files:?}");
        }
        // The top starts nothing, or only says how all of it is developed.
        let top = r#"{"scripts": {"test": "jest", "dev": "turbo dev"}, "devDependencies": {"turbo": "2"}}"#;
        let one = [("package.json", top), ("apps/web/package.json", NODE), ("apps/web/index.js", "")];
        assert_eq!(unnamed(&one).unwrap().framework, Some("Hono"));
        let alone = unnamed(&[("package.json", top), ("docs/README.md", "")]).unwrap_err();
        assert_eq!(alone.failure, Failure::StartCommandRequired);
        // A package that the app stands on has a file of a usual name, and nobody starts that.
        let library = r#"{"name": "@shop/api", "main": "src/index.js"}"#;
        let files = [one[0], one[1], ("packages/api/package.json", library), ("packages/api/src/index.js", "")];
        assert_eq!(unnamed(&files).unwrap().framework, Some("Hono"));
        // Which of two it is, nobody can know: it says what is there.
        let two = unnamed(&[("api/go.mod", "module x"), ("web/package.json", NODE)]).unwrap_err();
        assert_eq!(two.failure, Failure::DetectionFailed);
        assert!(two.detail.contains("api (go), web (Hono)"), "{}", two.detail);
        assert_eq!(unnamed(&[("README.md", "")]).unwrap_err().failure, Failure::DetectionFailed);
        // A root that somebody named is the root.
        let named = plan_of(&document(), Some("[services.web]\nroot = \"site\"\n"), &[("site/web/package.json", NODE)]);
        assert_eq!(named.1.unwrap_err().failure, Failure::DetectionFailed);
    }

    #[test]
    fn an_app_of_a_workspace_is_built_from_the_top() {
        let top = r#"{"workspaces": ["apps/*", "packages/*"]}"#;
        let next = r#"{"name": "web", "dependencies": {"next": "16", "ui": "*"}, "scripts": {"build": "next build"}}"#;
        let (tmp, plans) = plan_of(
            &document(),
            None,
            &[("package.json", top), ("pnpm-lock.yaml", "lockfileVersion: '9.0'"), ("apps/web/package.json", next)],
        );
        let web = plans.unwrap().remove(0);
        assert_eq!(web.context, tmp.path().canonicalize().unwrap());
        assert_eq!(
            (web.builder, arg(&web, "DIR"), arg(&web, "MANAGER")),
            (Builder::Nextjs, Some("apps/web"), Some("pnpm"))
        );
        assert_eq!(arg(&web, "BUILD"), Some("cd /app && pnpm --filter web... run build"));
    }

    #[test]
    fn a_plan_as_somebody_reads_it() {
        let json: serde_json::Value =
            serde_json::from_str(&unnamed(&[("package.json", NODE)]).unwrap().to_json()).unwrap();
        assert_eq!((&json["framework"], &json["runtime"]), (&"Hono".into(), &"container".into()));
        assert_eq!((&json["target"], &json["args"]["START"]), (&"server".into(), &"exec node src/index.js".into()));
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
