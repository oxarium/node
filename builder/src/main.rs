//! `oxarium-build`: the entry point of the `oxarium-builder` image, run by
//! a node agent as an instance of kind `build` (`fleet-protocol.md`, "Build
//! instances"). It reads `/run/oxarium/build/spec.json`, fetches the
//! source into `/workspace`, plans every service (spec, `oxarium.toml`,
//! detection, or a compose file), builds and pushes each with BuildKit,
//! keeps `status.json` current, uploads the artefact archive and exits 0
//! when every service succeeded.
//!
//! The source is untrusted: nothing from it or from the spec is run through
//! a shell by this program, its paths are resolved inside the checkout, and
//! no secret of the spec reaches a log or the status, or an argument list:
//! only a variable that the project's own Dockerfile declares as an `ARG`.
//!
//! It has two halves. The first one fetches the source and then becomes the
//! second one, a new program: what opens the source is in no file and in no
//! process any more when the first step of a build runs.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod address;
mod alone;
mod artifact;
mod buildkit;
mod button;
mod by_hand;
mod choice;
mod command;
mod compose;
mod config;
mod detect;
mod developing;
mod disk;
mod dockerfile;
mod entry;
mod fetch;
mod git;
mod go;
mod http;
mod image;
mod javascript;
mod needs;
mod paths;
mod php;
mod plan;
mod port;
mod python;
mod reason;
mod redact;
mod ruby;
mod rust;
mod script;
mod spec;
mod status;
mod tls;

use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use choice::Choice;
use redact::Redactor;
use serde::{Deserialize, Serialize};
use spec::{Source, Spec};
use status::{Fail, Failure, Phase, ServiceStatus, Status, StatusFile};

/// Source size (compressed) the contract allows.
const MAX_SOURCE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SOURCE_ENTRIES: u64 = 500_000;
/// Unpacked source when the spec gives no disk size.
const DEFAULT_DISK_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MEMORY_EVENTS: &str = "/sys/fs/cgroup/memory.events";
/// What the agent sends to the control plane when the spec has no address for it.
const ARTIFACTS: &str = "artifacts.tar.zst";
/// The end of a build's output, where a variable is looked for that it lacks.
const LAST_LINES: usize = 40;
/// The argument of the second half.
const SOURCE_IS_THERE: &str = "source-is-there";

/// Where things are; the defaults are the contract's, the variables exist for tests.
struct Places {
    build_dir: PathBuf,
    workspace: PathBuf,
    templates: PathBuf,
    http_registries: Vec<String>,
}

impl Places {
    fn from_env() -> Self {
        let path =
            |name: &str, default: &str| std::env::var_os(name).map_or_else(|| PathBuf::from(default), PathBuf::from);
        Self {
            build_dir: path("OXARIUM_BUILD_DIR", "/run/oxarium/build"),
            workspace: path("OXARIUM_BUILD_WORKSPACE", "/workspace"),
            templates: path("OXARIUM_BUILD_TEMPLATES", "/usr/share/oxarium-builder/templates"),
            http_registries: buildkit::http_registries(
                &std::env::var("OXARIUM_BUILD_HTTP_REGISTRIES").unwrap_or_default(),
            ),
        }
    }

    fn state(&self) -> PathBuf {
        self.workspace.join(".oxarium")
    }

    fn source(&self) -> PathBuf {
        self.workspace.join("src")
    }

    /// On the instance's tmpfs.
    fn secrets(&self) -> PathBuf {
        self.build_dir.join(".secrets")
    }
}

/// What a half of the builder begins with.
#[derive(Default, Serialize, Deserialize)]
struct Given {
    /// The build spec as the agent has written it. The second half has it without its source.
    spec: String,
    /// How long the first half has taken.
    elapsed_ms: u64,
    taken: Option<git::Taken>,
}

impl Given {
    fn by_the_agent(places: &Places) -> Result<Self, String> {
        let mut spec = String::new();
        std::fs::File::open(places.build_dir.join("spec.json"))
            .and_then(|file| file.take(spec::MAX_SPEC_BYTES + 1).read_to_string(&mut spec))
            .map_err(|e| format!("spec.json cannot be read: {e}"))?;
        if spec.len() as u64 > spec::MAX_SPEC_BYTES {
            return Err("spec.json is larger than 1 MiB".into());
        }
        Ok(Self { spec, ..Self::default() })
    }

    fn by_the_first_half(places: &Places) -> Result<Self, String> {
        let file = places.secrets().join("given.json");
        let given = std::fs::read(&file).map_err(|e| format!("the first half has left nothing: {e}"))?;
        std::fs::remove_file(&file).map_err(|e| format!("what the first half has left: {e}"))?;
        serde_json::from_slice(&given).map_err(|_| "the first half has left something else".into())
    }

    /// Becomes the second half. Returns only when that did not work.
    fn go_on(mut self, places: &Places) -> Result<(), String> {
        let mut spec: serde_json::Value = serde_json::from_str(&self.spec).map_err(|_| "the spec is not JSON")?;
        spec["source"] = serde_json::Value::Null;
        self.spec = spec.to_string();
        let given = serde_json::to_vec(&self).map_err(|e| e.to_string())?;
        buildkit::write_private(&places.secrets().join("given.json"), &given).map_err(|e| e.to_string())?;
        std::fs::remove_file(places.build_dir.join("spec.json")).map_err(|e| format!("spec.json: {e}"))?;
        let program = std::env::current_exe().map_err(|e| e.to_string())?;
        Err(std::process::Command::new(program).arg(SOURCE_IS_THERE).exec().to_string())
    }
}

/// The status and the only way it is written or printed.
struct Reporter {
    status: Mutex<Status>,
    file: StatusFile,
    redactor: Redactor,
}

impl Reporter {
    fn lock(&self) -> MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn update(&self, change: impl FnOnce(&mut Status)) {
        let mut status = self.lock();
        change(&mut status);
        if let Err(e) = self.file.write(&status) {
            eprintln!("oxarium-build: status.json cannot be written: {e}");
        }
    }

    fn log(&self, text: &str) {
        println!("oxarium-build: {}", self.redactor.line(text));
    }

    /// Prints the failure. Returns the status that says so, which nobody can read yet.
    fn failed(&self, fail: &Fail) -> Status {
        let detail = self.redactor.detail(&fail.detail);
        eprintln!(
            "oxarium-build: {}: {detail}",
            serde_json::to_value(fail.failure).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
        );
        let mut status = self.lock().clone();
        status.failure = Some(fail.failure);
        status.failure_detail = Some(detail);
        status.choice = fail.choice.clone();
        for service in &mut status.services {
            if service.state == "building" {
                service.state = "failed";
            }
        }
        status
    }
}

fn main() {
    let places = Places::from_env();
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    std::process::exit(match arguments.as_slice() {
        [word, directory] if word == "plan" => show(&places, Path::new(directory)),
        [word, directory, file] if word == "plan" => show_compose(Path::new(directory), &file.to_string_lossy()),
        [word] if word == "why" => why(),
        [word] if word == "port" => port(),
        [word] if word == SOURCE_IS_THERE => run(&places, true),
        _ => run(&places, false),
    });
}

/// `oxarium-build why`: what a deployment would say of the failed build whose output comes in. For `builder/try`.
fn why() -> i32 {
    let (redactor, output) = (Redactor::new(Vec::new()), buildkit::Output::default());
    for line in std::io::stdin().lines().map_while(Result::ok) {
        let line = redactor.line(line.trim_end_matches('\r'));
        if !line.is_empty() {
            output.push(&line);
        }
    }
    let tail = output.tail();
    let short = if reason::ran_out(&tail) { "out of memory: " } else { "" };
    println!("{short}{}", redactor.detail(&reason::of(&tail)));
    0
}

/// `oxarium-build port`: the port that an image tells whose configuration comes in, with what the plan says is
/// `exposed`, or nothing. For `builder/try`.
fn port() -> i32 {
    let configuration: serde_json::Value = serde_json::from_reader(std::io::stdin()).unwrap_or_default();
    let own = configuration.get("exposed").and_then(|port| port.as_u64()).and_then(|port| u16::try_from(port).ok());
    println!("{}", http::port_of(&configuration, own).map(|port| port.to_string()).unwrap_or_default());
    0
}

/// `oxarium-build plan <directory>`: prints what would be built from a
/// directory, one JSON object for each service, or what there is to choose
/// from, and builds nothing.
fn show(places: &Places, directory: &Path) -> i32 {
    let plans = || -> Result<Vec<plan::ServicePlan>, String> {
        let checkout = paths::Checkout::open(directory)?;
        let (found, _) = from_code(&nothing_to_push()?, &checkout, &places.templates);
        found.map_err(|fail| {
            if let Some(choice) = &fail.choice {
                println!("{}", serde_json::json!({ "choice": choice }));
            }
            fail.detail
        })
    };
    shown(plans())
}

/// `oxarium-build plan <directory> <file>`: the same out of a compose file, and what is made of the services in it.
fn show_compose(directory: &Path, file: &str) -> i32 {
    let plans = || -> Result<Vec<plan::ServicePlan>, String> {
        let (checkout, spec) = (paths::Checkout::open(directory)?, nothing_to_push()?);
        let mut app = compose::App::read(&spec, &checkout, file)?;
        let texts = std::env::temp_dir().join(format!("oxarium-build-{}", std::process::id()));
        let plans = app.plans(&spec, &checkout, &texts);
        let _ = std::fs::remove_dir_all(&texts);
        println!("{}", app.to_json());
        plans.map_err(|fail| fail.detail)
    };
    shown(plans())
}

/// A spec where nothing is fetched or pushed: its values stand where a build has its own.
fn nothing_to_push() -> Result<Spec, String> {
    spec::parse(
        br#"{ "deployment_id": "plan", "timeout_s": 60, "static_base": "registry.invalid/static:1",
            "source": null, "addresses": { "*": "https://app.example.com" },
            "push": { "registry": "registry.invalid", "repository_prefix": "registry.invalid/plan",
                      "username": "plan", "token": "plan" } }"#,
    )
}

fn shown(plans: Result<Vec<plan::ServicePlan>, String>) -> i32 {
    match plans {
        Ok(plans) => {
            for plan in &plans {
                println!("{}", plan.to_json());
            }
            0
        }
        Err(detail) => {
            eprintln!("oxarium-build: {detail}");
            1
        }
    }
}

/// What is built out of a repository whose code says it, or its `oxarium.toml`, and what of it the control plane gets.
fn from_code(
    spec: &Spec,
    checkout: &paths::Checkout,
    templates: &Path,
) -> (Result<Vec<plan::ServicePlan>, Fail>, Option<artifact::SourceFiles>) {
    let read = || -> Result<_, String> {
        let text = checkout.read(checkout.root(), config::FILE, config::MAX_BYTES);
        let text = text.map_err(|e| format!("{}: {e}", config::FILE))?.map(String::from_utf8).transpose();
        let text = text.map_err(|_| format!("{} is not UTF-8", config::FILE))?;
        let config = text.as_deref().map(config::parse).transpose()?;
        Ok((text, config))
    };
    let invalid = |detail: String| Fail::new(Failure::ConfigInvalid, detail);
    let (text, config) = match read() {
        Ok(read) => read,
        Err(detail) => return (Err(invalid(detail)), None),
    };
    // Nobody has said yet what runs here.
    let is_open = spec.services.is_empty() && config.as_ref().is_none_or(|config| config.services.is_empty());
    if is_open && let Some(app) = compose::App::made_for_oxarium(spec, checkout) {
        let detail = format!("{} says what runs here", app.file());
        let choice = Choice { service: "web".to_owned(), apps: Vec::new(), compose: Some(app.offer(true).into()) };
        let fail = Fail { choice: Some(choice), ..Fail::new(Failure::DetectionFailed, detail) };
        return (Err(fail), Some(app.archive()));
    }
    match plan::plan(spec, config.as_ref(), checkout, templates) {
        Ok(plans) => match artifact::collect(checkout, text.as_deref(), config.as_ref()) {
            Ok(files) => (Ok(plans), Some(files)),
            Err(detail) => (Err(invalid(detail)), None),
        },
        Err(why) if is_open && matches!(why.failure, Failure::DetectionFailed | Failure::StartCommandRequired) => {
            let apps = why.choice.as_ref().map_or(0, |choice| choice.apps.len());
            let Some(app) = compose::App::in_place_of(spec, checkout, apps) else { return (Err(why), None) };
            let choice = why.choice.unwrap_or(Choice { service: "web".to_owned(), apps: Vec::new(), compose: None });
            let choice = Choice { compose: Some(app.offer(false).into()), ..choice };
            (Err(Fail { choice: Some(choice), ..why }), Some(app.archive()))
        }
        Err(why) => (Err(why), None),
    }
}

fn run(places: &Places, source_is_there: bool) -> i32 {
    let file = StatusFile::new(&places.build_dir);
    let started = Instant::now();
    // Before the spec is known there is no secret to hide and nothing of it is printed.
    let (given, failure) = if source_is_there {
        (Given::by_the_first_half(places), Failure::BuildFailed)
    } else {
        (Given::by_the_agent(places), Failure::ConfigInvalid)
    };
    let read = given.and_then(|given| spec::parse(given.spec.as_bytes()).map(|spec| (given, spec)));
    let (given, spec) = match read {
        Ok(read) => read,
        Err(detail) => {
            let reporter = Reporter { status: Mutex::default(), file, redactor: Redactor::default() };
            let failed = reporter.failed(&Fail::new(failure, detail));
            reporter.update(|status| *status = failed);
            return failure.exit_code();
        }
    };
    let started = started.checked_sub(Duration::from_millis(given.elapsed_ms)).unwrap_or(started);
    let status = Status { source: given.taken.clone(), ..Status::default() };
    let reporter = Arc::new(Reporter { status: Mutex::new(status), file, redactor: Redactor::of(&spec) });
    if !source_is_there {
        reporter.update(|_| {});
    }
    watchdog(&reporter, started, spec.timeout_s);

    let mut build = Build { spec: &spec, places, reporter: &reporter, daemon: None, files: None };
    let outcome = if source_is_there { build.run() } else { build.fetch(given, started) };
    let code = match &outcome {
        Ok(()) => 0,
        Err(fail) => {
            let failed = reporter.failed(fail);
            // It comes first: who reads of the failure takes what the build has left at once, or goes on without it.
            if let Err(e) = build.upload(&failed) {
                reporter.log(&format!("the artefact archive: {e}"));
            }
            reporter.update(|status| *status = failed);
            fail.failure.exit_code()
        }
    };
    build.cleanup();
    reporter.log(&format!("finished in {:.1} s with exit code {code}", started.elapsed().as_secs_f64()));
    code
}

/// Ends the build when it runs out of time: the status says so, and the
/// exit of this process (PID 1 of the instance) ends everything in it.
fn watchdog(reporter: &Arc<Reporter>, started: Instant, timeout_s: u64) {
    // A little earlier than the agent's own limit, so that the status is written.
    let limit = Duration::from_secs(timeout_s - (timeout_s / 10).min(5));
    let reporter = reporter.clone();
    std::thread::spawn(move || {
        std::thread::sleep(limit.saturating_sub(started.elapsed()));
        let mut status = reporter.lock();
        if status.phase == Phase::Done && status.failure.is_none() {
            return;
        }
        status.failure = Some(Failure::BuildTimeout);
        status.failure_detail = Some(format!("the build did not finish within {timeout_s} s"));
        let _ = reporter.file.write(&status);
        eprintln!("oxarium-build: build_timeout: the build did not finish within {timeout_s} s");
        // The lock is held: nothing replaces this status.
        std::process::exit(Failure::BuildTimeout.exit_code());
    });
}

struct Build<'a> {
    spec: &'a Spec,
    places: &'a Places,
    reporter: &'a Reporter,
    daemon: Option<buildkit::Process>,
    /// What travels in the artefact archive, once the source is read.
    files: Option<artifact::SourceFiles>,
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

impl Build<'_> {
    fn internal(&self, what: &str, e: impl std::fmt::Display) -> Fail {
        Fail::new(Failure::BuildFailed, format!("{what}: {e}"))
    }

    /// The file with the certificates that this build trusts, where they are not only the usual ones.
    fn ca(&self) -> Option<PathBuf> {
        self.spec.ca.as_ref().map(|_| self.places.secrets().join("ca.pem"))
    }

    /// The first half: brings the source and becomes the second one. Returns only when something went wrong.
    fn fetch(&self, given: Given, started: Instant) -> Result<(), Fail> {
        let (state, source, secrets) = (self.places.state(), self.places.source(), self.places.secrets());
        if self.spec.resources.memory_bytes > 0 {
            self.reporter.log(&format!("{} MiB of memory for this build", self.spec.resources.memory_bytes >> 20));
        }
        // A workspace is used once; whatever is there is not the source.
        for dir in [&state, &source, &secrets] {
            if dir.symlink_metadata().is_ok() {
                std::fs::remove_dir_all(dir).map_err(|e| self.internal("the workspace cannot be prepared", e))?;
            }
        }
        for dir in [&state, &state.join("run"), &state.join("home"), &state.join("tmp"), &source, &secrets] {
            private_dir(dir).map_err(|e| self.internal("the workspace cannot be prepared", e))?;
        }
        if let (Some(own), Some(file)) = (&self.spec.ca, self.ca()) {
            http::trust(own, &file).map_err(|e| self.internal("the certificates", e))?;
        }
        let taken = self.source().map_err(|detail| Fail::new(Failure::SourceFetchFailed, detail))?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let given = Given { elapsed_ms, taken, ..given };
        given.go_on(self.places).map_err(|e| self.internal("the builder cannot go on with the source", e))
    }

    /// The second half.
    fn run(&mut self) -> Result<(), Fail> {
        let spec = self.spec;
        let (state, secrets) = (self.places.state(), self.places.secrets());
        let dirs = buildkit::Dirs { state: state.clone(), secrets: secrets.clone(), ca: self.ca() };

        self.reporter.update(|s| s.phase = Phase::Detecting);
        let checkout = paths::Checkout::open(&self.places.source()).map_err(|e| self.internal("the source", e))?;
        let (plans, mut app) = match &spec.compose {
            Some(compose) => self.compose(compose, &checkout).map(|(plans, app)| (plans, Some(app)))?,
            None => {
                let (plans, files) = from_code(spec, &checkout, &self.places.templates);
                self.files = files;
                (plans?, None)
            }
        };
        for plan in &plans {
            self.reporter.log(&format!(
                "service {}: {}builder {}, runtime {}, start {}",
                plan.name,
                plan.framework.map(|name| format!("{name}, ")).unwrap_or_default(),
                plan.builder.as_str(),
                plan.builder.runtime(),
                plan.start.as_deref().unwrap_or("-")
            ));
            if let Some(why) = plan.instead {
                self.reporter.log(&format!("service {}: {why}", plan.name));
            }
            for line in plan.needs.sentences() {
                self.reporter.log(&format!("service {}: {line}", plan.name));
            }
        }
        self.reporter.update(|s| {
            s.services = plans
                .iter()
                .map(|plan| ServiceStatus {
                    name: plan.name.clone(),
                    state: "pending",
                    builder: Some(plan.builder.as_str()),
                    framework: plan.framework,
                    root: plan.root.clone(),
                    needs: plan.needs.clone(),
                    runtime: Some(plan.builder.runtime()),
                    digest: None,
                    image_bytes: None,
                    port: None,
                    start: plan.start.clone(),
                    build_env: plan.missed.clone(),
                    duration_ms: None,
                })
                .collect();
        });

        let missed: std::collections::BTreeSet<&str> =
            plans.iter().flat_map(|plan| &plan.missed).map(String::as_str).collect();
        if !missed.is_empty() {
            let names = missed.into_iter().collect::<Vec<_>>().join(", ");
            let detail = format!("{} lists {names} for the build, which does not see it yet", config::FILE);
            return Err(Fail::new(Failure::BuildEnvMissed, detail));
        }

        self.reporter.update(|s| s.phase = Phase::Building);
        private_dir(&secrets.join("docker")).map_err(|e| self.internal("the registry credentials", e))?;
        let docker_config = buildkit::docker_config(&spec.push.registry, &spec.push.username, &spec.push.token);
        buildkit::write_private(&secrets.join("docker/config.json"), docker_config.as_bytes())
            .map_err(|e| self.internal("the registry credentials", e))?;
        let daemon_config = state.join("buildkitd.toml");
        let memory = spec.resources.memory_bytes;
        std::fs::write(&daemon_config, buildkit::daemon_config(&dirs, &self.places.http_registries, memory))
            .map_err(|e| self.internal("the BuildKit configuration", e))?;
        self.daemon = Some(
            buildkit::start_daemon(&dirs, &daemon_config, &self.reporter.redactor)
                .map_err(|e| self.classify(0, false, format!("BuildKit: {e}")))?,
        );
        for plan in &plans {
            let configuration = self.service(plan, &dirs)?;
            if let Some(app) = &mut app {
                app.is_built(&plan.name, configuration.as_ref());
            }
        }
        if let Some(app) = &app {
            self.files = Some(app.archive());
        }

        // The final block is what the archive holds; it is written once the upload is through.
        let mut done = self.reporter.lock().clone();
        done.phase = Phase::Done;
        done.current_service = None;
        self.upload(&done).map_err(|e| Fail::new(Failure::BuildFailed, format!("the artefact archive: {e}")))?;
        self.reporter.update(|s| *s = done);
        // The control plane takes the images now; the cache follows.
        if spec.cache {
            for plan in &plans {
                self.export_cache(plan, &dirs);
            }
        }
        Ok(())
    }

    /// What is built for the services of a compose file. The control plane gets what it reads the file with also when
    /// something is wrong with it, and tells the person all of it.
    fn compose(
        &mut self,
        given: &spec::Compose,
        checkout: &paths::Checkout,
    ) -> Result<(Vec<plan::ServicePlan>, compose::App), Fail> {
        let invalid = |detail: String| Fail::new(Failure::ConfigInvalid, detail);
        let file = given.file.clone().or_else(|| compose::find(checkout));
        let file = file.ok_or_else(|| invalid("the repository has no compose file at its top".to_owned()))?;
        let mut app = compose::App::read(self.spec, checkout, &file).map_err(invalid)?;
        let plans = app.plans(self.spec, checkout, &self.places.state().join("compose"));
        self.files = Some(app.archive());
        for line in app.says() {
            self.reporter.log(line);
        }
        Ok((plans?, app))
    }

    /// Exports the layer cache of a service after the build is reported done
    /// (fleet-protocol.md "`done` comes before the cache export"). A failure is
    /// only logged: the image is pushed and taken already.
    fn export_cache(&self, plan: &plan::ServicePlan, dirs: &buildkit::Dirs) {
        let name = &plan.name;
        let started = Instant::now();
        self.reporter.log(&format!("service {name}: exporting the layer cache"));
        match self.cache_pass(plan, dirs) {
            Ok(()) => self
                .reporter
                .log(&format!("service {name}: layer cache exported in {:.1} s", started.elapsed().as_secs_f64())),
            Err(e) => self.reporter.log(&format!("service {name}: the layer cache was not exported: {e}")),
        }
    }

    fn cache_pass(&self, plan: &plan::ServicePlan, dirs: &buildkit::Dirs) -> Result<(), String> {
        let spec = self.spec;
        // The same inputs as the build, the secrets included, so that every step is answered from the local state.
        let secrets = buildkit::SecretFiles::write(&dirs.secrets, &spec.build_env, &plan.secrets)
            .map_err(|e| format!("the build variables: {e}"))?;
        let address = dirs.socket();
        let tag = format!("d-{}", spec.deployment_id);
        let metadata_file = dirs.state.join("metadata.json");
        let run = buildkit::BuildRun {
            address: &address,
            tag: &tag,
            cache: true,
            secrets: &secrets,
            metadata_file: &metadata_file,
        };
        let waited = buildkit::buildctl(dirs, &buildkit::cache_export_arguments(plan, &run), &self.reporter.redactor)
            .and_then(|process| process.wait(|_| {}));
        let (status, output) = waited.map_err(|e| format!("buildctl: {e}"))?;
        if status.success() { Ok(()) } else { Err(buildkit::failure_line(&output.tail())) }
    }

    /// Brings the source, and says what was taken from a repository.
    fn source(&self) -> Result<Option<git::Taken>, String> {
        let (source, ca) = (self.places.source(), self.ca());
        match self.spec.source.as_ref().ok_or("the build spec has no source")? {
            Source::Archive { url, sha256 } => {
                self.reporter.log("fetching the source archive");
                let archive = self.places.state().join("source.tar.zst");
                let agent = http::agent(Duration::from_secs(self.spec.timeout_s), ca.as_deref())?;
                let actual = http::download(&agent, url.expose(), &archive, MAX_SOURCE_BYTES)?;
                if &actual != sha256 {
                    return Err("the source archive does not have the SHA-256 of the build spec".into());
                }
                let disk = match self.spec.resources.disk_bytes {
                    0 => DEFAULT_DISK_BYTES,
                    bytes => bytes,
                };
                let limits = fetch::Limits { bytes: disk, entries: MAX_SOURCE_ENTRIES };
                let bytes = fetch::unpack_zst(&archive, &source, limits)?;
                let _ = std::fs::remove_file(&archive);
                self.reporter.log(&format!("source unpacked: {bytes} bytes"));
                Ok(None)
            }
            Source::Git(repository) => {
                self.reporter.log(&format!("fetching {}", repository.clone_url.expose()));
                let places = git::Places {
                    private: &self.places.secrets().join("git"),
                    home: &self.places.state().join("home"),
                    into: &source,
                    ca: ca.as_deref(),
                };
                let taken = git::fetch(repository, places, &self.reporter.redactor)?;
                let branch = taken.branch.as_deref().map(|branch| format!(" of {branch}")).unwrap_or_default();
                self.reporter.log(&format!("commit {}{branch}", taken.sha));
                Ok(Some(taken))
            }
        }
    }

    /// `build_out_of_memory` when the cgroup counted an OOM kill since `before`, or a program says that it `ran_out`.
    fn classify(&self, before: u64, ran_out: bool, detail: String) -> Fail {
        let now = buildkit::oom_kills(&std::fs::read_to_string(MEMORY_EVENTS).unwrap_or_default());
        if now > before {
            Fail::new(Failure::BuildOutOfMemory, format!("the build was killed at its memory limit ({detail})"))
        } else if ran_out {
            Fail::new(Failure::BuildOutOfMemory, detail)
        } else {
            Fail::new(Failure::BuildFailed, detail)
        }
    }

    /// Builds and pushes an image. Returns what it says about itself.
    fn service(&self, plan: &plan::ServicePlan, dirs: &buildkit::Dirs) -> Result<Option<serde_json::Value>, Fail> {
        let spec = self.spec;
        let name = &plan.name;
        let started = Instant::now();
        let set = |change: &dyn Fn(&mut ServiceStatus)| {
            self.reporter.update(|s| {
                if let Some(service) = s.services.iter_mut().find(|s| &s.name == name) {
                    change(service);
                }
            });
        };
        self.reporter.update(|s| {
            s.phase = Phase::Building;
            s.current_service = Some(name.clone());
        });
        set(&|s| s.state = "building");
        let from = plan.from.as_deref().map(|from| match from {
            "" => ", from the top of the repository".to_owned(),
            folder => format!(", from {folder}"),
        });
        let from = from.unwrap_or_default();
        self.reporter.log(&format!("building service {name} with the {} builder{from}", plan.builder.as_str()));

        let secrets = buildkit::SecretFiles::write(&dirs.secrets, &spec.build_env, &plan.secrets)
            .map_err(|e| self.internal("the build variables", e))?;
        let metadata_file = dirs.state.join("metadata.json");
        let _ = std::fs::remove_file(&metadata_file);
        let address = dirs.socket();
        let tag = format!("d-{}", spec.deployment_id);
        let run = buildkit::BuildRun {
            address: &address,
            tag: &tag,
            cache: spec.cache,
            secrets: &secrets,
            metadata_file: &metadata_file,
        };
        let oom_before = buildkit::oom_kills(&std::fs::read_to_string(MEMORY_EVENTS).unwrap_or_default());
        let process = buildkit::buildctl(dirs, &buildkit::build_arguments(plan, &run), &self.reporter.redactor)
            .map_err(|e| self.internal("buildctl cannot be run", e))?;
        let mut pushing = false;
        let (status, output) = process
            .wait(|output| {
                if !pushing && output.exporting() {
                    pushing = true;
                    self.reporter.update(|s| s.phase = Phase::Pushing);
                }
            })
            .map_err(|e| self.internal("buildctl", e))?;
        drop(secrets);
        if !status.success() {
            let tail = output.tail();
            let why = reason::of(&tail);
            let mut last = tail.get(tail.len().saturating_sub(LAST_LINES)..).unwrap_or_default().to_vec();
            last.push(why.clone());
            let missed = plan::missed_by(&plan.unseen, &last);
            if !missed.is_empty() {
                self.reporter.log(&format!(
                    "the code reads {}, which builds do not see (variables of the project say which builds see)",
                    missed.join(", ")
                ));
                set(&|s| s.build_env.clone_from(&missed));
            }
            return Err(self.classify(oom_before, reason::ran_out(&tail), format!("service {name}: {why}")));
        }
        self.reporter.update(|s| s.phase = Phase::Pushing);
        let digest =
            std::fs::read(&metadata_file).ok().and_then(|bytes| buildkit::pushed_digest(&bytes)).ok_or_else(|| {
                Fail::new(Failure::BuildFailed, format!("service {name}: BuildKit reported no image digest"))
            })?;
        // The registry is asked for what it holds under that digest: its
        // compressed size, and the proof that the push arrived.
        let agent =
            http::agent(Duration::from_secs(60), self.ca().as_deref()).map_err(|e| self.internal("the registry", e))?;
        let registry = http::Registry {
            agent: &agent,
            host: &spec.push.registry,
            plain_http: self.places.http_registries.contains(&spec.push.registry),
            username: &spec.push.username,
            token: spec.push.token.expose(),
        };
        let http::Pushed { bytes: image_bytes, configuration } = registry
            .pushed(&plan.repository, &digest)
            .map_err(|e| Fail::new(Failure::BuildFailed, format!("service {name}: {e}")))?;
        let port = configuration.as_ref().and_then(|configuration| http::port_of(configuration, plan.exposed));
        if let Some(max) = spec.max_image_bytes
            && image_bytes > max
        {
            return Err(Fail::new(
                Failure::BuildFailed,
                format!("image_too_large: service {name} is {image_bytes} bytes compressed, the limit is {max}"),
            ));
        }
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        set(&|s| {
            s.state = "succeeded";
            s.digest = Some(digest.clone());
            s.image_bytes = Some(image_bytes);
            s.port = port.or(plan.port);
            s.duration_ms = Some(duration_ms);
        });
        self.reporter.log(&format!(
            "service {name}: pushed {}@{digest} ({image_bytes} bytes) in {duration_ms} ms",
            plan.repository
        ));
        Ok(configuration)
    }

    /// Packs the artefact archive with `result` as `result.json`, and uploads it or leaves it to the agent.
    fn upload(&self, result: &Status) -> Result<(), String> {
        let empty = artifact::SourceFiles::default();
        let archive = artifact::pack(&result.to_json(), self.files.as_ref().unwrap_or(&empty))?;
        let Some(url) = &self.spec.artifacts_url else {
            // Whoever sees it sees all of it.
            let unfinished = self.places.build_dir.join(".artifacts.tmp");
            return buildkit::write_private(&unfinished, &archive)
                .and_then(|()| std::fs::rename(&unfinished, self.places.build_dir.join(ARTIFACTS)))
                .map_err(|e| e.to_string());
        };
        let agent = http::agent(Duration::from_secs(120), self.ca().as_deref())?;
        http::put(&agent, url.expose(), &archive)?;
        self.reporter.log(&format!("artefact archive uploaded: {} bytes", archive.len()));
        Ok(())
    }

    fn cleanup(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            daemon.stop(Duration::from_secs(5));
        }
        let _ = std::fs::remove_dir_all(self.places.secrets());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_failed_build_leaves_is_there_before_anybody_reads_that_it_has_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let places = Places {
            build_dir: tmp.path().join("build"),
            workspace: tmp.path().join("workspace"),
            templates: tmp.path().join("templates"),
            http_registries: Vec::new(),
        };
        for dir in [places.source(), places.secrets(), places.state()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let file = "services:\n  panel:\n    build: .\n    privileged: true\n";
        std::fs::write(places.source().join("compose.yaml"), file).unwrap();
        let mut spec = spec::tests::document();
        for (name, value) in [
            ("source", serde_json::Value::Null),
            ("services", serde_json::json!([])),
            ("compose", serde_json::json!({ "file": "compose.yaml" })),
            ("artifacts_url", serde_json::Value::Null),
        ] {
            spec[name] = value;
        }
        let given = Given { spec: spec.to_string(), ..Given::default() };
        std::fs::write(places.secrets().join("given.json"), serde_json::to_vec(&given).unwrap()).unwrap();

        assert_eq!(run(&places, true), Failure::ConfigInvalid.exit_code());
        let status: serde_json::Value =
            serde_json::from_slice(&std::fs::read(places.build_dir.join("status.json")).unwrap()).unwrap();
        assert_eq!(status["failure"], "config_invalid", "{status}");
        let written = |name: &str| std::fs::metadata(places.build_dir.join(name)).unwrap().modified().unwrap();
        assert!(written(ARTIFACTS) <= written("status.json"));
    }
}
