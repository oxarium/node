//! A compose file of the repository that says what runs: what is built for its services, and what else of the repository
//! belongs to them. The control plane reads the file with the same reader (`oxa-compose`) once more, out of what is
//! gathered here.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use oxa_compose::{
    Finding, Given, Image, ImageHealth, Mounted, Plan, Repository, RepositoryFile, Settings, Unfit, Wanted, Wants,
};
use serde_json::Value;

use crate::alone::{self, Made, Subject, joined, or_top};
use crate::artifact::SourceFiles;
use crate::by_hand::{self, Place};
use crate::choice::{Listed, Offer};
use crate::detect::Builder;
use crate::entry::Entry;
use crate::needs::Needs;
use crate::paths::{self, Checkout};
use crate::plan::ServicePlan;
use crate::spec::Spec;
use crate::status::{Fail, Failure};

const MAX_COMPOSE: u64 = 256 * 1024;
/// What the reader takes for one service.
const MAX_FILES: usize = 64;
const MAX_BYTES: u64 = 512 * 1024;
/// All that the services of a file get together, for the control plane.
const MAX_TOGETHER: usize = 1024 * 1024;
const MAX_IMAGES: usize = 10;
const MAX_LISTED: usize = 60;
/// Beside the compose file: what a person is asked, and what Oxarium makes by itself.
const SETTINGS: &str = "oxarium.json";
/// The file with all of it, in the archive for the control plane.
const GATHERED: &str = "compose.json";

/// How a compose file at the top is called: first those that are for a server.
const FOR_SERVERS: [&str; 4] =
    ["compose.prod", "compose.production", "docker-compose.prod", "docker-compose.production"];
const PLAIN: [&str; 2] = ["compose", "docker-compose"];

/// Out of an image's configuration, as the control plane takes it of other images.
const MAX_WORDS: usize = 256;
const MAX_VOLUMES: usize = 32;
const MAX_PORTS: usize = 64;

/// What a compose file runs.
pub struct App {
    repository: Repository,
    settings: Option<Settings>,
    wants: Wants,
    /// What is built for its services, by their names in the file.
    made: BTreeMap<String, Made>,
    /// The values that the project has, and the names of those that builds do not see.
    kept: BTreeMap<String, Arc<str>>,
    hidden: BTreeSet<String>,
    /// What nobody can run, whatever the answers are.
    refused: Vec<String>,
    /// What is said of the rest: what is done in another way here than on somebody's own computer.
    notes: Vec<String>,
}

/// The compose file at the top of the repository.
pub fn find(checkout: &Checkout) -> Option<String> {
    let there = |name: &&str| {
        let files = ["yaml", "yml"].map(|ending| format!("{name}.{ending}"));
        files.into_iter().find(|file| checkout.has_file(checkout.root(), file))
    };
    let mut for_servers = FOR_SERVERS.iter().filter_map(there);
    let Some(plain) = PLAIN.iter().find_map(there) else { return for_servers.next() };
    let all = services(checkout, &plain);
    // One that only adds to the plain one says too little by itself, or has fewer services.
    let is_whole = |file: &String| {
        services(checkout, file)
            .is_some_and(|own| all.as_ref().is_none_or(|all| !(own.is_subset(all) && own.len() < all.len())))
    };
    for_servers.find(is_whole).or(Some(plain))
}

/// The names of its services. `None`: Docker Compose would not run it.
fn services(checkout: &Checkout, file: &str) -> Option<BTreeSet<String>> {
    let compose = text(checkout, file, MAX_COMPOSE).ok()??;
    let repository = Repository { file: file.to_owned(), compose, ..Repository::default() };
    let given = Given { repository: Some(&repository), ..Given::default() };
    let wants = Wants::of(&repository.compose, &given).ok()?;
    Some(wants.services.into_iter().map(|service| service.name).collect())
}

fn text(checkout: &Checkout, path: &str, max: u64) -> Result<Option<String>, String> {
    let bytes = checkout.read(checkout.root(), path, max)?;
    bytes.map(|bytes| String::from_utf8(bytes).map_err(|_| format!("{path:?} is not UTF-8"))).transpose()
}

/// The files of the repository that were looked at, by the paths that somebody asked for.
struct Gathered<'c> {
    checkout: &'c Checkout,
    at: BTreeMap<String, Result<Vec<(String, RepositoryFile)>, Unfit>>,
    bytes: usize,
}

impl Gathered<'_> {
    /// Whether a service can get what lies there.
    fn fits(&mut self, path: &str) -> bool {
        self.look(path).is_ok()
    }

    fn look(&mut self, path: &str) -> &Result<Vec<(String, RepositoryFile)>, Unfit> {
        let checkout = self.checkout;
        self.at.entry(path.to_owned()).or_insert_with(|| files(checkout, path))
    }

    /// Whether something is there. The repository has it then, or says why nobody can get it.
    fn take(&mut self, path: &str, repository: &mut Repository) -> bool {
        let found = self.look(path).clone();
        let new = |files: &Vec<(String, RepositoryFile)>| -> usize {
            files.iter().filter(|(path, _)| !repository.files.contains_key(path)).map(|(_, file)| file.text.len()).sum()
        };
        match found.map(|files| (new(&files), files)) {
            Ok((_, files)) if files.is_empty() => return false,
            Ok((bytes, files)) if self.bytes + bytes <= MAX_TOGETHER => {
                self.bytes += bytes;
                repository.files.extend(files);
            }
            Ok(_) => _ = repository.unfit.insert(path.to_owned(), Unfit::TooLarge),
            Err(unfit) => _ = repository.unfit.insert(path.to_owned(), unfit),
        }
        true
    }
}

/// The file at a path from the top, or all files of the folder there.
fn files(checkout: &Checkout, path: &str) -> Result<Vec<(String, RepositoryFile)>, Unfit> {
    let root = checkout.root();
    let Ok(Some(at)) = checkout.resolve(root, or_top(path)) else { return Ok(Vec::new()) };
    let names = if at.is_dir() { checkout.all(&at, MAX_FILES).ok_or(Unfit::TooLarge)? } else { vec![String::new()] };
    let (mut files, mut left) = (Vec::new(), MAX_BYTES);
    for name in names {
        let path = joined(path, &name);
        let bytes = match checkout.read(root, &path, left) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(_) => return Err(Unfit::TooLarge),
        };
        left -= bytes.len() as u64;
        let text = String::from_utf8(bytes).ok().filter(|text| !text.contains('\0')).ok_or(Unfit::NoText)?;
        let mode = std::fs::metadata(root.join(&path)).map(|meta| meta.permissions().mode()).unwrap_or_default();
        files.push((path, RepositoryFile { executable: mode & 0o111 != 0, text }));
    }
    Ok(files)
}

/// The files of a folder that show what a file with variables would have, the most fitting one first.
fn examples(checkout: &Checkout, folder: &str) -> Vec<String> {
    let Ok(Some(at)) = checkout.resolve(checkout.root(), or_top(folder)) else { return Vec::new() };
    let mut names = checkout.file_names(&at);
    names.retain(|name| oxa_compose::is_example(name));
    let rank = |name: &String| {
        let words: Vec<String> = name.split(['.', '-', '_']).map(str::to_ascii_lowercase).collect();
        let has = |all: &[&str]| words.iter().any(|word| all.contains(&word.as_str()));
        match words.iter().filter(|word| !word.is_empty()).count() {
            2 => 0,
            _ if has(&["compose", "docker"]) => 1,
            _ if has(&["prod", "production"]) => 2,
            _ if has(&["ci", "dev", "development", "local", "test"]) => 4,
            _ => 3,
        }
    };
    names.sort_by_key(rank);
    names.into_iter().map(|name| joined(folder, &name)).collect()
}

fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

impl App {
    /// Reads a compose file and what belongs to it. Err: the repository has no such file.
    pub fn read(spec: &Spec, checkout: &Checkout, file: &str) -> Result<Self, String> {
        let compose = text(checkout, file, MAX_COMPOSE)?.ok_or_else(|| format!("{file:?} is not in the repository"))?;
        let mut app = Self {
            repository: Repository { file: file.to_owned(), compose, ..Repository::default() },
            settings: None,
            wants: Wants::default(),
            made: BTreeMap::new(),
            kept: spec.build_env.iter().map(|(name, value)| (name.clone(), value.expose().into())).collect(),
            hidden: spec.build_env_unseen.iter().cloned().collect(),
            refused: Vec::new(),
            notes: Vec::new(),
        };
        let mut gathered = Gathered { checkout, at: BTreeMap::new(), bytes: 0 };
        let folder = folder_of(file);
        if !gathered.take(&joined(folder, ".env"), &mut app.repository)
            && let Some(example) = examples(checkout, folder).into_iter().next()
            && gathered.take(&example, &mut app.repository)
        {
            app.repository.example = Some(example);
        }
        app.repository.settings = text(checkout, &joined(folder, SETTINGS), MAX_COMPOSE)?;
        // What somebody has set in the console lies over what the repository has.
        let given = spec.compose.as_ref().and_then(|compose| compose.settings.as_deref());
        let settings = match (app.repository.settings.as_deref(), given) {
            (Some(own), Some(given)) => Some(oxa_compose::overlay(own, given)),
            (own, given) => given.or(own).map(str::to_owned),
        };
        match settings.as_deref().map(Settings::read).transpose() {
            Ok(settings) => app.settings = settings,
            Err(wrong) => app.refused.extend(wrong.iter().map(|finding| format!("{SETTINGS}: {finding}"))),
        }
        match Wants::of(&app.repository.compose, &app.given(&BTreeMap::new())) {
            Ok(wants) => app.wants = wants,
            Err(finding) => {
                app.refused.push(format!("{file}: {finding}"));
                return Ok(app);
            }
        }
        app.gather(checkout, gathered);
        Ok(app)
    }

    /// Looks into the Dockerfiles, and takes what the services get of the repository.
    fn gather(&mut self, checkout: &Checkout, mut gathered: Gathered<'_>) {
        for path in &self.wants.env_files {
            if !gathered.take(path, &mut self.repository) {
                for example in examples(checkout, folder_of(path)) {
                    gathered.take(&example, &mut self.repository);
                }
            }
        }
        let args = self.args();
        let none = Vec::new();
        let mut entries: BTreeMap<&str, Entry> = BTreeMap::new();
        for wanted in &self.wants.built {
            let same = |other: &&Wanted| {
                other.service != wanted.service
                    && (&other.context, &other.dockerfile, &other.inline)
                        == (&wanted.context, &wanted.dockerfile, &wanted.inline)
            };
            let mut others = self.wants.built.iter().filter(same);
            let subject = Subject {
                checkout,
                wanted,
                mounts: self.wants.mounted.iter().filter(|mount| mount.service == wanted.service).collect(),
                args: args.get(&wanted.service).unwrap_or(&none),
                is_one_of_several: others.any(|other| other.has_ports || !wanted.has_ports),
            };
            let made = alone::decide(&subject, &mut |path| gathered.fits(path));
            entries.insert(&wanted.service, Entry::of(&subject, &made));
            self.made.insert(wanted.service.clone(), made);
        }
        let is_left_out = |mount: &&Mounted| {
            let made = self.made.get(&mount.service).map(|made| &made.says);
            made.is_some_and(|says| {
                says.not_started
                    || mount.target.as_ref().is_some_and(|to| says.left_out.contains(&crate::image::clean(to)))
            })
        };
        for mount in self.wants.mounted.iter().filter(|mount| !is_left_out(mount)) {
            gathered.take(&mount.path, &mut self.repository);
        }
        let says = self.made.iter().map(|(service, made)| (service.clone(), made.says.clone()));
        self.repository.builds = says.collect();

        let runs = |service: &&oxa_compose::Listed| {
            service.started && self.made.get(&service.name).is_none_or(|made| !made.says.not_started)
        };
        let place = |service: &'_ oxa_compose::Listed| {
            let wanted = self.wants.built.iter().find(|wanted| wanted.service == service.name);
            let as_built = self.made.get(&service.name).is_some_and(|made| made.says.as_built);
            let as_named = || Entry { does: service.starts.join(" "), ..Entry::default() };
            Place {
                service: service.name.clone(),
                names: service.names.clone(),
                entry: entries.remove(service.name.as_str()).unwrap_or_else(as_named),
                instead: if as_built { service.starts.clone() } else { Vec::new() },
                context: wanted.map(|wanted| wanted.context.clone()),
                keeps: service.keeps,
            }
        };
        let places: Vec<Place> = self.wants.services.iter().filter(runs).map(place).collect();
        let mut folders = vec![folder_of(&self.repository.file)];
        folders.extend(self.wants.built.iter().map(|wanted| wanted.context.as_str()));
        let example = self.repository.example.as_ref().and_then(|path| self.repository.files.get(path));
        let sets = [self.repository.compose.as_str(), example.map_or("", |file| &file.text)].join("\n");
        self.repository.release = by_hand::find(checkout, &folders, &places, &self.repository.file, &sets);
    }

    /// The values for the `ARG`s of each Dockerfile, as far as they are known before somebody has read it.
    fn args(&self) -> BTreeMap<String, Vec<(String, String)>> {
        let Ok(plan) = Plan::of(&self.repository.compose, &self.given(&BTreeMap::new())) else {
            return BTreeMap::new();
        };
        let args =
            plan.services.iter().filter_map(|service| Some((&service.compose_name, &service.build.as_ref()?.args)));
        args.map(|(service, args)| {
            let args = args.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
            (service.clone(), args)
        })
        .collect()
    }

    fn given<'g>(&'g self, addresses: &'g BTreeMap<String, String>) -> Given<'g> {
        Given {
            settings: self.settings.as_ref(),
            kept: &self.kept,
            addresses,
            repository: Some(&self.repository),
            hidden: &self.hidden,
            ..Given::default()
        }
    }

    pub fn file(&self) -> &str {
        &self.repository.file
    }

    /// Line by line, for the log: what stands in its way, and what is done in another way than the file says it.
    pub fn says(&self) -> impl Iterator<Item = &str> {
        self.refused.iter().chain(&self.notes).map(String::as_str)
    }

    /// For somebody who tries this: what is known of its services.
    pub fn to_json(&self) -> Value {
        let (offer, files) = (self.offer(false), self.repository.files.keys().collect::<Vec<_>>());
        let Repository { builds, example, unfit, release, .. } = &self.repository;
        serde_json::json!({
            "compose": offer, "builds": builds, "example": example, "files": files, "unfit": unfit,
            "refused": self.refused, "notes": self.notes, "release": release,
        })
    }

    /// The one of a repository that is set up for Oxarium: its compose file has an `oxarium.json` beside it.
    pub fn made_for_oxarium(spec: &Spec, checkout: &Checkout) -> Option<Self> {
        if !checkout.has_file(checkout.root(), SETTINGS) {
            return None;
        }
        Self::read(spec, checkout, &find(checkout)?).ok()
    }

    /// One that somebody can run in place of the apps that were found, or because there are none.
    pub fn in_place_of(spec: &Spec, checkout: &Checkout, apps: usize) -> Option<Self> {
        let app = Self::read(spec, checkout, &find(checkout)?).ok()?;
        // Often it only has the databases that somebody needs beside the code.
        let is_one = !app.wants.built.is_empty() || (apps == 0 && app.has_a_page());
        is_one.then_some(app)
    }

    /// What the control plane reads the file with.
    pub fn archive(&self) -> SourceFiles {
        SourceFiles(vec![(GATHERED.to_owned(), self.repository.to_json().into_bytes())])
    }

    /// As one of the things that a person can run. `wanted`: the repository has it set up for Oxarium.
    pub fn offer(&self, wanted: bool) -> Offer {
        let is_idle = |name: &String| self.made.get(name).is_some_and(|made| made.says.not_started);
        let listed = |service: &oxa_compose::Listed| Listed {
            name: service.name.clone(),
            built: service.built,
            image: service.image.clone(),
            started: service.started && !is_idle(&service.name),
        };
        let services = self.wants.services.iter().take(MAX_LISTED).map(listed).collect();
        Offer { file: self.repository.file.clone(), wanted, services }
    }

    /// Whether somebody could open something of it.
    fn has_a_page(&self) -> bool {
        let plan = Plan::of(&self.repository.compose, &self.given(&BTreeMap::new()));
        plan.is_ok_and(|plan| !(plan.web.is_empty() && plan.web_choices.is_empty()))
    }

    /// What is built, one for each image. `texts`: a folder of the builder's own for the Dockerfiles that stand in the
    /// compose file.
    pub fn plans(&mut self, spec: &Spec, checkout: &Checkout, texts: &Path) -> Result<Vec<ServicePlan>, Fail> {
        let invalid = |detail: String| Fail::new(Failure::ConfigInvalid, detail);
        if let Some(first) = self.refused.first() {
            return Err(invalid(first.clone()));
        }
        let read = |app: &Self, addresses: &BTreeMap<String, String>| {
            Plan::of(&app.repository.compose, &app.given(addresses))
                .map_err(|finding| invalid(format!("{}: {finding}", app.repository.file)))
        };
        // The addresses go by the names that the services get.
        let plan = read(self, &BTreeMap::new())?;
        let address = |web: &oxa_compose::Web| {
            let service = plan.services.iter().find(|service| service.compose_name == web.service)?;
            Some((web.service.clone(), spec.address_of(&service.name)?))
        };
        let addresses: BTreeMap<String, String> = plan.web.iter().filter_map(address).collect();
        let plan = read(self, &addresses)?;
        // What a person has to say is not wrong with the file, and all of it stands in one line below.
        let is_open = |finding: &&Finding| finding.key.as_ref().is_some_and(|key| key.starts_with("values."));
        let line = |finding: &Finding| format!("{}: {finding}", self.repository.file);
        let refused = plan.errors.iter().filter(|finding| !is_open(finding)).map(line).collect();
        (self.refused, self.notes) = (refused, plan.notes.iter().map(line).collect());
        if let Some(first) = self.refused.first() {
            return Err(invalid(first.clone()));
        }
        let named = |names: Vec<&str>| names.join(", ");
        let wrong: Vec<&str> = plan.wrong.iter().map(|(name, _)| name.as_str()).collect();
        if !wrong.is_empty() {
            return Err(invalid(format!("{} needs a value for {}", self.repository.file, named(wrong))));
        }
        let open: BTreeSet<&str> =
            plan.services.iter().filter_map(|s| s.build.as_ref()).flat_map(|b| &b.open).map(String::as_str).collect();
        if !open.is_empty() {
            let names = named(open.into_iter().collect());
            let detail = format!("{} names {names} for a build, which does not see it yet", self.repository.file);
            return Err(Fail::new(Failure::BuildEnvMissed, detail));
        }

        let mut plans: Vec<(&oxa_compose::Build, &Made, ServicePlan)> = Vec::new();
        for service in &plan.services {
            let (Some(build), Some(made)) = (&service.build, self.made.get(&service.compose_name)) else { continue };
            let is_same = |(other, its, _): &&(&oxa_compose::Build, &Made, ServicePlan)| {
                (&other.context, &other.inline, &other.args) == (&build.context, &build.inline, &build.args)
                    && (&its.dockerfile, &its.target) == (&made.dockerfile, &made.target)
            };
            let image = match plans.iter().find(is_same) {
                Some((_, _, plan)) => plan.name.clone(),
                None => {
                    let plan = planned(spec, checkout, (&service.name, build, made), texts)
                        .map_err(|why| invalid(format!("{}: {}: {why}", self.repository.file, service.compose_name)))?;
                    plans.push((build, made, plan));
                    service.name.clone()
                }
            };
            if let Some(says) = self.repository.builds.get_mut(&service.compose_name) {
                says.image = image;
            }
        }
        if plans.len() > MAX_IMAGES {
            let (file, count) = (&self.repository.file, plans.len());
            return Err(invalid(format!("{file}: {count} images are built for it, and {MAX_IMAGES} are the most")));
        }
        Ok(plans.into_iter().map(|(_, _, plan)| plan).collect())
    }

    /// What a finished image says about itself: the control plane asks nobody else.
    pub fn is_built(&mut self, image: &str, configuration: Option<&Value>) {
        let config = configuration.map(said_by);
        for says in self.repository.builds.values_mut().filter(|says| says.image == image) {
            says.config.clone_from(&config);
        }
    }
}

/// How one image is built.
fn planned(
    spec: &Spec,
    checkout: &Checkout,
    (name, build, made): (&str, &oxa_compose::Build, &Made),
    texts: &Path,
) -> Result<ServicePlan, String> {
    let root = checkout.root();
    let context =
        checkout.resolve(root, or_top(&build.context))?.filter(|at| at.is_dir()).ok_or("its folder is gone")?;
    let file = match &build.inline {
        Some(text) => {
            let folder = texts.join(name);
            let file = folder.join("Dockerfile");
            let written = std::fs::create_dir_all(&folder).and_then(|()| std::fs::write(&file, text.as_bytes()));
            written.map_err(|e| format!("its Dockerfile cannot be written: {e}"))?;
            file
        }
        None => checkout.resolve(root, &made.dockerfile)?.filter(|at| at.is_file()).ok_or("its Dockerfile is gone")?,
    };
    let (Some(dockerfile_dir), Some(dockerfile_name)) =
        (file.parent(), file.file_name().and_then(|name| name.to_str()))
    else {
        return Err("its Dockerfile has no usable name".to_owned());
    };
    let repository = format!("{}/{name}", spec.push.repository_prefix);
    if !paths::is_repository(&repository) {
        return Err("its name is none for an image".to_owned());
    }
    Ok(ServicePlan {
        name: name.to_owned(),
        repository,
        builder: Builder::Dockerfile,
        framework: None,
        root: None,
        needs: Needs::default(),
        instead: None,
        start: None,
        from: (dockerfile_dir != context && build.inline.is_none()).then(|| build.context.clone()),
        context,
        dockerfile_dir: dockerfile_dir.to_path_buf(),
        dockerfile_name: dockerfile_name.to_owned(),
        target: made.target.clone(),
        args: build.args.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
        missed: Vec::new(),
        unseen: Vec::new(),
        secrets: Vec::new(),
        exposed: made.says.ports.first().copied(),
        port: None,
    })
}

/// What an image's configuration says of volumes, ports, its command and its check.
fn said_by(configuration: &Value) -> Image {
    let own = &configuration["config"];
    let words = |list: &Value| -> Option<Vec<String>> {
        let words = list.as_array().filter(|words| words.len() <= MAX_WORDS)?;
        words.iter().map(|word| word.as_str().map(str::to_owned)).collect()
    };
    let names = |of: &'static str| own[of].as_object().into_iter().flat_map(|object| object.keys());
    let port = |port: &String| {
        let (number, protocol) = port.split_once('/').unwrap_or((port.as_str(), "tcp"));
        number.parse::<u16>().ok().filter(|number| *number > 0 && protocol == "tcp")
    };
    let folder = |path: &String| path.starts_with('/').then(|| crate::image::clean(path)).filter(|path| path != "/");
    let check = &own["Healthcheck"];
    let number = |key: &'static str| check[key].as_i64().unwrap_or(0).max(0);
    let mut image = Image {
        volumes: names("Volumes").filter_map(folder).collect(),
        ports: names("ExposedPorts").filter_map(port).collect(),
        command: words(&own["Cmd"]).unwrap_or_default(),
        health: words(&check["Test"]).filter(|test| !test.is_empty()).map(|test| ImageHealth {
            test,
            interval: number("Interval"),
            timeout: number("Timeout"),
            start_period: number("StartPeriod"),
            retries: number("Retries"),
        }),
    };
    image.volumes.sort_unstable();
    image.volumes.truncate(MAX_VOLUMES);
    image.ports.sort_unstable();
    image.ports.dedup();
    image.ports.truncate(MAX_PORTS);
    image
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;
    use crate::spec::tests::spec_of;

    fn read(files: &[(&str, &str)], spec: &Spec) -> (tempfile::TempDir, Checkout, App) {
        let (tmp, checkout) = dir(files);
        let app = App::read(spec, &checkout, "compose.yaml").unwrap();
        (tmp, checkout, app)
    }

    fn spec() -> Spec {
        let mut json = crate::spec::tests::document();
        json["services"] = serde_json::json!([]);
        spec_of(&json).unwrap()
    }

    /// The Dockerfile and the stage of a service, and what is said of it.
    fn made(app: &App, service: &str) -> String {
        let Made { dockerfile, target, says } = &app.made[service];
        let mut all = vec![format!("{dockerfile}{}", target.as_ref().map(|t| format!("#{t}")).unwrap_or_default())];
        all.extend(says.as_built.then(|| "as built".to_owned()));
        all.extend(says.not_started.then(|| "not started".to_owned()));
        all.extend(says.left_out.iter().map(|to| format!("without {to}")));
        all.extend(says.fault.map(|fault| format!("{fault:?}")));
        all.join(", ")
    }

    const VOTE: &str = "FROM python:3.11-slim AS base\nWORKDIR /usr/local/app\nCOPY requirements.txt ./\n\
        FROM base AS dev\nRUN pip install watchdog\nCMD [\"python\", \"app.py\"]\n\
        FROM base AS final\nCOPY . .\nEXPOSE 80\nCMD [\"gunicorn\", \"app:app\", \"-b\", \"0.0.0.0:80\"]\n";
    const RESULT: &str = "FROM node:18-slim\nWORKDIR /usr/local/app\nCOPY package*.json ./\nRUN npm ci\nCOPY . .\n\
        ENV PORT=80\nEXPOSE 80\nCMD [\"node\", \"server.js\"]\n";
    const VOTING: &str = "services:
  vote:
    build: { context: ./vote, target: dev }
    volumes: [./vote:/usr/local/app]
    ports: ['8080:80']
  result:
    build: ./result
    entrypoint: nodemon --inspect=0.0.0.0 server.js
    volumes: [./result:/usr/local/app]
    ports: ['8081:80', '127.0.0.1:9229:9229']
  worker:
    build: { context: ./worker }
  redis:
    image: redis:alpine
    volumes: [./healthchecks:/healthchecks]
  seed:
    build: ./seed-data
    profiles: [seed]
";

    fn voting() -> Vec<(&'static str, &'static str)> {
        vec![
            ("compose.yaml", VOTING),
            ("vote/Dockerfile", VOTE),
            ("vote/app.py", "from flask import Flask"),
            ("vote/requirements.txt", "flask"),
            ("vote/templates/index.html", "<html>"),
            ("result/Dockerfile", RESULT),
            ("result/server.js", "listen()"),
            ("result/package.json", r#"{ "scripts": { "start": "node server.js" } }"#),
            (
                "worker/Dockerfile",
                "FROM mcr.microsoft.com/dotnet/runtime:7.0\nCOPY . /app\nENTRYPOINT [\"dotnet\", \"Worker.dll\"]",
            ),
            ("worker/Program.cs", "class Program {}"),
            ("healthchecks/redis.sh", "#!/bin/sh"),
            ("seed-data/Dockerfile", "FROM python:3.9-slim"),
        ]
    }

    #[test]
    fn the_voting_app() {
        let spec = spec();
        let (tmp, checkout, mut app) = read(&voting(), &spec);
        assert_eq!(made(&app, "vote"), "vote/Dockerfile#final, without /usr/local/app");
        assert_eq!(made(&app, "result"), "result/Dockerfile, as built, without /usr/local/app");
        assert_eq!(made(&app, "worker"), "worker/Dockerfile");
        assert_eq!(app.repository.files.keys().collect::<Vec<_>>(), ["healthchecks/redis.sh"]);

        let plans = app.plans(&spec, &checkout, &tmp.path().join("texts")).unwrap();
        let of = |plan: &ServicePlan| (plan.name.clone(), plan.target.clone(), plan.exposed);
        assert_eq!(
            plans.iter().map(of).collect::<Vec<_>>(),
            [
                ("vote".to_owned(), Some("final".to_owned()), Some(80)),
                ("result".to_owned(), None, Some(80)),
                ("worker".to_owned(), None, None),
            ]
        );
        assert_eq!(plans[0].repository, format!("{}/vote", spec.push.repository_prefix));
        assert_eq!(plans[0].context, checkout.root().join("vote"));

        // What the control plane gets says the same, with what the images say about themselves.
        app.is_built(
            "vote",
            Some(&serde_json::json!({ "config": {
            "ExposedPorts": { "80/tcp": {} }, "Cmd": ["gunicorn"], "Volumes": { "/data/": {}, "relative": {} }
        } })),
        );
        let SourceFiles(files) = app.archive();
        assert_eq!(files[0].0, "compose.json");
        let back = Repository::read(std::str::from_utf8(&files[0].1).unwrap()).unwrap();
        assert_eq!((&*back.file, &*back.compose), ("compose.yaml", VOTING));
        let vote = &back.builds["vote"];
        let config = vote.config.as_ref().unwrap();
        assert_eq!(
            (&*vote.image, &config.ports[..], &config.volumes[..]),
            ("vote", &[80][..], &["/data".to_owned()][..])
        );
        assert!(back.builds["result"].config.is_none());

        let offer = app.offer(false);
        let listed = |name: &str| offer.services.iter().find(|service| service.name == name).unwrap();
        assert_eq!((offer.services.len(), listed("redis").image.as_deref()), (5, Some("redis:alpine")));
        assert_eq!((listed("vote").built, listed("vote").started, listed("seed").started), (true, true, false));
    }

    /// One service with this under its name, and these files.
    fn one(service: &str, files: &[(&str, &str)]) -> String {
        let compose = format!("services:\n  web:\n{service}");
        let all: Vec<_> = files.iter().copied().chain([("compose.yaml", &*compose)]).collect();
        let (_tmp, _, app) = read(&all, &spec());
        made(&app, "web")
    }

    #[test]
    fn what_is_built_for_somebody_who_develops() {
        let mounted = "    build: .\n    ports: ['3000:3000']\n    volumes: ['.:/app', /app/node_modules]\n";
        let copied = "FROM node:24\nWORKDIR /app\nCOPY . .\nCMD [\"node\", \"index.js\"]";
        let code = ("index.js", "listen()");
        assert_eq!(one(mounted, &[("Dockerfile", copied), code]), "Dockerfile, without /app");
        let watched = format!("{mounted}    command: npm run dev\n");
        let package = ("package.json", r#"{ "scripts": { "dev": "node --watch index.js" } }"#);
        assert_eq!(one(&watched, &[("Dockerfile", copied), code, package]), "Dockerfile, as built, without /app");
        // There is nothing else that could run.
        let only = "FROM node:24\nWORKDIR /app\nCOPY . .\nCMD [\"npm\", \"run\", \"dev\"]";
        assert_eq!(one(&watched, &[("Dockerfile", only), code, package]), "Dockerfile, without /app");
        // Another Dockerfile is for servers.
        let named = watched.replace("build: .", "build: { context: ., dockerfile: Dockerfile.dev }");
        let bare = "FROM node:24\nWORKDIR /app\nCOPY package.json .";
        let both = [("Dockerfile.dev", bare), ("Dockerfile", copied), code, package];
        assert_eq!(one(&named, &both), "Dockerfile, as built, without /app");
        // An image without the code needs somebody's folder.
        let many = "    build: .\n    volumes: ['.:/app']\n    command: php -S 0.0.0.0:80\n";
        let large = "a".repeat(600 * 1024);
        let php = [("Dockerfile", "FROM php:8.4\nWORKDIR /app"), ("index.php", "<?php"), ("large.php", &*large)];
        assert_eq!(one(many, &php), "Dockerfile, without /app, NoCode");
        // Only the build knows where the code goes: into the folder that the file lies over.
        let served = many.replace("php -S 0.0.0.0:80", "gunicorn shop:app");
        let elsewhere = [("Dockerfile", "FROM our/base\nCOPY . $APP_HOME"), ("shop.py", "app = 1"), php[2]];
        assert_eq!(one(&served, &elsewhere), "Dockerfile, without /app");
        assert_eq!(one("    build: ./web\n", &[]), "web/Dockerfile, NoDockerfile");
        assert_eq!(
            one("    build: { context: ., target: gone }\n", &[("Dockerfile", copied)]),
            "Dockerfile#gone, NoStage"
        );
    }

    #[test]
    fn what_only_writes_for_somebody() {
        let compose = "services:
  web:
    build: { context: ., target: app }
    ports: ['8000:8000']
    volumes: ['.:/app']
  js:
    build: { context: ., target: assets }
    command: ../run yarn:build:js
    volumes: ['.:/app']
";
        let dockerfile = "FROM node:24 AS assets\nWORKDIR /app/assets\nCOPY assets .\nRUN yarn build\n\
            FROM python:3.14 AS app\nWORKDIR /app\nCOPY --from=assets /app/public /public\nCOPY . .\n\
            CMD [\"gunicorn\", \"config.wsgi\"]";
        let files = [("compose.yaml", compose), ("Dockerfile", dockerfile), ("app.py", ""), ("assets/app.js", "")];
        let (_tmp, _, app) = read(&files, &spec());
        assert_eq!(made(&app, "web"), "Dockerfile#app, without /app");
        assert_eq!(made(&app, "js"), "Dockerfile#assets, not started");
        assert!(!app.offer(false).services.iter().any(|service| service.name == "js" && service.started));
    }

    #[test]
    fn which_file() {
        let found = |files: &[(&str, &str)]| find(&dir(files).1);
        let (web, two) = ("services: { web: { image: a } }", "services: { web: { image: a }, db: { image: b } }");
        assert_eq!(found(&[("README.md", "")]), None);
        assert_eq!(found(&[("docker-compose.yml", web), ("compose.yaml", web)]).unwrap(), "compose.yaml");
        assert_eq!(
            found(&[("compose.yml", web), ("docker-compose.prod.yml", two)]).unwrap(),
            "docker-compose.prod.yml"
        );
        assert_eq!(found(&[("docker-compose.production.yaml", web)]).unwrap(), "docker-compose.production.yaml");
        // It only adds to the plain one.
        let adds = "services: { web: { restart: always } }";
        assert_eq!(found(&[("compose.yml", two), ("compose.prod.yml", adds)]).unwrap(), "compose.yml");
        assert_eq!(found(&[("compose.yml", two), ("compose.prod.yml", web)]).unwrap(), "compose.yml");
    }

    #[test]
    fn what_somebody_can_run_in_place_of_apps() {
        let spec = spec();
        let offered = |compose: &str, apps: usize| {
            let (_tmp, checkout) = dir(&[("compose.yaml", compose)]);
            App::in_place_of(&spec, &checkout, apps).is_some()
        };
        let built = "services: { web: { build: . } }";
        let others = "services: { a: { image: n8nio/n8n, ports: ['5678:5678'] }, b: { image: c, ports: ['80:81'] } }";
        // Only what the code beside it needs.
        let needed = "services: { db: { image: 'postgres:18' } }";
        assert_eq!([built, others, needed, "services: ["].map(|file| offered(file, 0)), [true, true, false, false]);
        assert_eq!([built, others, needed].map(|file| offered(file, 3)), [true, false, false]);

        let set_up = |files: &[(&str, &str)]| {
            let (_tmp, checkout) = dir(files);
            let (plans, files) = crate::from_code(&spec, &checkout, Path::new("templates"));
            let choice = plans.err().and_then(|why| why.choice);
            let compose = choice.and_then(|choice| choice.compose);
            // The control plane reads the file as soon as somebody can choose it.
            assert_eq!(files.is_some_and(|files| files.0.iter().any(|(name, _)| name == GATHERED)), compose.is_some());
            compose.map(|offer| offer.wanted)
        };
        let dockerfile = ("Dockerfile", "FROM node:24\nCMD node index.js");
        assert_eq!(set_up(&[("compose.yaml", built), dockerfile]), None, "one app: nothing is said of the file");
        assert_eq!(set_up(&voting()), Some(false));
        assert_eq!(set_up(&[("compose.yaml", built), dockerfile, (SETTINGS, "{}")]), Some(true));
        // Whoever has written that wants to know what is wrong with it.
        assert_eq!(set_up(&[("compose.yaml", "services: ["), dockerfile, (SETTINGS, "{")]), Some(true));
        let services = ("oxarium.toml", "[services.api]\nroot = \".\"");
        assert_eq!(set_up(&[("compose.yaml", built), dockerfile, (SETTINGS, "{}"), services]), None);
    }

    #[test]
    fn values_and_errors() {
        let spec = spec();
        let failed = |compose: &str| {
            let (tmp, checkout, mut app) = read(&[("compose.yaml", compose), ("Dockerfile", "FROM node:24")], &spec);
            let why = app.plans(&spec, &checkout, tmp.path()).err().unwrap();
            // The control plane says the rest.
            assert_eq!(app.archive().0.len(), 1);
            (why.failure, why.detail, app.says().count())
        };
        let (failure, detail, lines) =
            failed("services: { web: { build: ., network_mode: host, volumes: ['/var/run/docker.sock:/x'] } }");
        assert_eq!(failure, Failure::ConfigInvalid);
        assert!(detail.starts_with("compose.yaml: line 1, column "), "{detail}");
        assert!(lines > 1, "{lines}");
        let (failure, detail, _) = failed("services: { web: { build: ., environment: ['KEY=${API_KEY:?}'] } }");
        assert_eq!((failure, &*detail), (Failure::ConfigInvalid, "compose.yaml needs a value for API_KEY"));
        assert_eq!(failed("services: [").0, Failure::ConfigInvalid);
    }

    #[test]
    fn settings_that_somebody_gives() {
        let compose = "services: { a: { build: ., ports: ['80:80'] }, b: { build: ., ports: ['81:81'] } }";
        let own = (SETTINGS, r#"{ "name": "Own", "web": [{ "service": "b", "port": 81 }] }"#);
        let web = |given: &str, files: &[(&str, &str)]| {
            let mut json = crate::spec::tests::document();
            json["services"] = serde_json::json!([]);
            json["compose"] = serde_json::json!({ "file": "compose.yaml", "settings": given });
            let (_tmp, _, app) = read(files, &spec_of(&json).unwrap());
            assert!(app.refused.is_empty(), "{:?}", app.refused);
            // The control plane gets what the repository has, and knows the others itself.
            assert_eq!(app.repository.settings.as_deref(), files.iter().find(|f| f.0 == SETTINGS).map(|f| f.1));
            Plan::of(&app.repository.compose, &app.given(&BTreeMap::new())).unwrap().web[0].service.clone()
        };
        let file = ("compose.yaml", compose);
        let dockerfile = ("Dockerfile", "FROM node:24\nCOPY . .\nCMD node index.js");
        assert_eq!(web(r#"{ "name": "Given" }"#, &[file, dockerfile, own]), "b");
        let to = |service: &str, port: u16| format!(r#"{{ "web": [{{ "service": "{service}", "port": {port} }}] }}"#);
        assert_eq!(web(&to("a", 80), &[file, dockerfile, own]), "a");
        assert_eq!(web(&to("b", 81), &[file, dockerfile]), "b");
    }

    #[test]
    fn one_image_for_several_services() {
        let compose = "services:
  api: { build: { context: ., args: [A=1] }, command: node api.js, ports: ['80:80'] }
  jobs: { build: { context: ., args: [A=1] }, command: node jobs.js }
  other: { build: { context: ., args: [A=2] } }
  inline: { build: { context: ., dockerfile_inline: \"FROM node:24\\nCMD node x.js\" } }
";
        let spec = spec();
        let files = [("compose.yaml", compose), ("Dockerfile", "FROM node:24\nARG A\nCOPY . .\nCMD node index.js")];
        let (tmp, checkout, mut app) = read(&files, &spec);
        let texts = tmp.path().join("texts");
        let plans = app.plans(&spec, &checkout, &texts).unwrap();
        assert_eq!(plans.iter().map(|plan| &*plan.name).collect::<Vec<_>>(), ["api", "other", "inline"]);
        assert_eq!(plans[0].args, [("A".to_owned(), "1".to_owned())]);
        assert_eq!(app.repository.builds["jobs"].image, "api");
        assert_eq!(
            (&plans[2].dockerfile_dir, &plans[2].context),
            (&texts.join("inline"), &checkout.root().to_path_buf())
        );
        assert_eq!(std::fs::read_to_string(texts.join("inline/Dockerfile")).unwrap(), "FROM node:24\nCMD node x.js");
    }
}
