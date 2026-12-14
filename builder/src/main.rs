//! `oxarium-build`: the entry point of the `oxarium-builder` image, run by
//! a node agent as an instance of kind `build` (`fleet-protocol.md`, "Build
//! instances"). It reads `/run/oxarium/build/spec.json`, fetches the
//! source into `/workspace`, plans every service (spec, `oxarium.toml`,
//! detection), builds and pushes each with BuildKit (rootless), keeps
//! `status.json` current, uploads the artefact archive and exits 0 when
//! every service succeeded.
//!
//! The source is untrusted: nothing from it or from the spec is run through
//! a shell by this program, its paths are resolved inside the checkout, and
//! no secret of the spec reaches a log, an argument list or the status.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod artifact;
mod buildkit;
mod config;
mod detect;
mod fetch;
mod http;
mod paths;
mod plan;
mod redact;
mod spec;
mod status;

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use redact::Redactor;
use spec::{Source, Spec};
use status::{Fail, Failure, Phase, ServiceStatus, Status, StatusFile};

/// Source size (compressed) the contract allows.
const MAX_SOURCE_BYTES: u64 = 100 * 1024 * 1024;
const MAX_SOURCE_ENTRIES: u64 = 500_000;
/// Unpacked source when the spec gives no disk size.
const DEFAULT_DISK_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MEMORY_EVENTS: &str = "/sys/fs/cgroup/memory.events";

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

    /// Records the failure. Returns the final status.
    fn fail(&self, fail: &Fail) -> Status {
        let detail = self.redactor.detail(&fail.detail);
        eprintln!(
            "oxarium-build: {}: {detail}",
            serde_json::to_value(fail.failure).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
        );
        self.update(|status| {
            status.failure = Some(fail.failure);
            status.failure_detail = Some(detail);
            for service in &mut status.services {
                if service.state == "building" {
                    service.state = "failed";
                }
            }
        });
        self.lock().clone()
    }
}

fn main() {
    std::process::exit(run(&Places::from_env()));
}

fn run(places: &Places) -> i32 {
    let file = StatusFile::new(&places.build_dir);
    let started = Instant::now();
    // Before the spec is known there is no secret to hide and nothing of it is printed.
    let spec = std::fs::File::open(places.build_dir.join("spec.json"))
        .and_then(|f| {
            use std::io::Read;
            let mut bytes = Vec::new();
            f.take(spec::MAX_SPEC_BYTES + 1).read_to_end(&mut bytes)?;
            Ok(bytes)
        })
        .map_err(|e| format!("spec.json cannot be read: {e}"))
        .and_then(|bytes| {
            if bytes.len() as u64 > spec::MAX_SPEC_BYTES {
                Err("spec.json is larger than 1 MiB".to_owned())
            } else {
                spec::parse(&bytes)
            }
        });
    let spec = match spec {
        Ok(spec) => spec,
        Err(detail) => {
            let reporter = Reporter { status: Mutex::default(), file, redactor: Redactor::default() };
            reporter.fail(&Fail::new(Failure::ConfigInvalid, detail));
            return Failure::ConfigInvalid.exit_code();
        }
    };
    let reporter = Arc::new(Reporter { status: Mutex::default(), file, redactor: Redactor::of(&spec) });
    reporter.update(|_| {});
    watchdog(&reporter, started, spec.timeout_s);

    let mut build = Build { spec: &spec, places, reporter: &reporter, daemon: None, files: None, secrets: None };
    let outcome = build.run();
    let code = match &outcome {
        Ok(()) => 0,
        Err(fail) => {
            let status = reporter.fail(fail);
            // Best effort: the control plane also gets the failure in the instance report.
            let _ = build.upload(&status);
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
    secrets: Option<PathBuf>,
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

    fn run(&mut self) -> Result<(), Fail> {
        let spec = self.spec;
        let state = self.places.workspace.join(".oxarium");
        let source = self.places.workspace.join("src");
        // A workspace is used once; whatever is there is not the source.
        for dir in [&state, &source] {
            if dir.symlink_metadata().is_ok() {
                std::fs::remove_dir_all(dir).map_err(|e| self.internal("the workspace cannot be prepared", e))?;
            }
        }
        for dir in [state.clone(), state.join("run"), state.join("home"), state.join("tmp"), source.clone()] {
            private_dir(&dir).map_err(|e| self.internal("the workspace cannot be prepared", e))?;
        }
        // Secrets on the instance's tmpfs when it is writable, else in the workspace.
        let secrets = [self.places.build_dir.join(".secrets"), state.join("secrets")]
            .into_iter()
            .find(|dir| {
                let _ = std::fs::remove_dir_all(dir);
                private_dir(dir).is_ok()
            })
            .ok_or_else(|| self.internal("no place for the credentials", "not writable"))?;
        self.secrets = Some(secrets.clone());
        let dirs = buildkit::Dirs { state: state.clone(), secrets: secrets.clone() };

        self.fetch(&state, &source, &secrets)?;

        self.reporter.update(|s| s.phase = Phase::Detecting);
        let checkout = paths::Checkout::open(&source).map_err(|e| self.internal("the source", e))?;
        let invalid = |detail: String| Fail::new(Failure::ConfigInvalid, detail);
        let config_text = checkout
            .read(checkout.root(), config::FILE, config::MAX_BYTES)
            .map_err(|e| invalid(format!("{}: {e}", config::FILE)))?
            .map(|bytes| String::from_utf8(bytes).map_err(|_| invalid(format!("{} is not UTF-8", config::FILE))))
            .transpose()?;
        let config = config_text.as_deref().map(config::parse).transpose().map_err(invalid)?;
        let plans = plan::plan(spec, config.as_ref(), &checkout, &self.places.templates)?;
        self.files = Some(artifact::collect(&checkout, config_text.as_deref(), config.as_ref()).map_err(invalid)?);
        for plan in &plans {
            self.reporter.log(&format!(
                "service {}: builder {}, runtime {}, start {}",
                plan.name,
                plan.builder.as_str(),
                plan.builder.runtime(),
                plan.start.as_deref().unwrap_or("-")
            ));
        }
        self.reporter.update(|s| {
            s.services = plans
                .iter()
                .map(|plan| ServiceStatus {
                    name: plan.name.clone(),
                    state: "pending",
                    builder: Some(plan.builder.as_str()),
                    runtime: Some(plan.builder.runtime()),
                    digest: None,
                    image_bytes: None,
                    start: plan.start.clone(),
                    duration_ms: None,
                })
                .collect();
        });

        self.reporter.update(|s| s.phase = Phase::Building);
        private_dir(&secrets.join("docker")).map_err(|e| self.internal("the registry credentials", e))?;
        let docker_config = buildkit::docker_config(&spec.push.registry, &spec.push.username, &spec.push.token);
        buildkit::write_private(&secrets.join("docker/config.json"), docker_config.as_bytes())
            .map_err(|e| self.internal("the registry credentials", e))?;
        let daemon_config = state.join("buildkitd.toml");
        std::fs::write(&daemon_config, buildkit::daemon_config(&dirs, &self.places.http_registries))
            .map_err(|e| self.internal("the BuildKit configuration", e))?;
        self.daemon = Some(
            buildkit::start_daemon(&dirs, &daemon_config, &self.reporter.redactor)
                .map_err(|e| self.classify(0, format!("BuildKit: {e}")))?,
        );
        for plan in &plans {
            self.service(plan, &dirs)?;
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
        // The same inputs as the build, the secret included, so that every step is answered from the local state.
        let env = buildkit::build_env_file(&spec.build_env, plan.build_env.as_deref());
        let secret_file = dirs.secrets.join("build.env");
        if !env.is_empty() {
            buildkit::write_private(&secret_file, env.as_bytes()).map_err(|e| format!("the build variables: {e}"))?;
        }
        let address = dirs.socket();
        let tag = format!("d-{}", spec.deployment_id);
        let metadata_file = dirs.state.join("metadata.json");
        let run = buildkit::BuildRun {
            address: &address,
            tag: &tag,
            cache: true,
            secret_file: (!env.is_empty()).then_some(secret_file.as_path()),
            metadata_file: &metadata_file,
        };
        let waited = buildkit::buildctl(dirs, &buildkit::cache_export_arguments(plan, &run), &self.reporter.redactor)
            .and_then(|process| process.wait(|_| {}));
        let _ = std::fs::remove_file(&secret_file);
        let (status, output) = waited.map_err(|e| format!("buildctl: {e}"))?;
        if status.success() { Ok(()) } else { Err(buildkit::failure_line(&output.tail())) }
    }

    fn fetch(&self, state: &Path, source: &Path, secrets: &Path) -> Result<(), Fail> {
        let failed = |detail: String| Fail::new(Failure::SourceFetchFailed, detail);
        match &self.spec.source {
            Source::Archive { url, sha256 } => {
                self.reporter.log("fetching the source archive");
                let archive = state.join("source.tar.zst");
                let agent = http::agent(Duration::from_secs(self.spec.timeout_s));
                let actual = http::download(&agent, url.expose(), &archive, MAX_SOURCE_BYTES).map_err(failed)?;
                if &actual != sha256 {
                    return Err(failed("the source archive does not have the SHA-256 of the build spec".into()));
                }
                let disk = match self.spec.resources.disk_bytes {
                    0 => DEFAULT_DISK_BYTES,
                    bytes => bytes,
                };
                let limits = fetch::Limits { bytes: disk, entries: MAX_SOURCE_ENTRIES };
                let bytes = fetch::unpack_zst(&archive, source, limits).map_err(failed)?;
                let _ = std::fs::remove_file(&archive);
                self.reporter.log(&format!("source unpacked: {bytes} bytes"));
            }
            Source::Git { clone_url, sha, token } => {
                self.reporter.log(&format!("fetching commit {sha}"));
                let config = secrets.join("gitconfig");
                let text =
                    fetch::git_config(clone_url.expose(), token.as_ref().map(spec::Secret::expose)).map_err(failed)?;
                buildkit::write_private(&config, text.as_bytes()).map_err(|e| failed(format!("git: {e}")))?;
                let result = self.git_fetch(&config, &state.join("home"), source, sha);
                let _ = std::fs::remove_file(&config);
                result.map_err(failed)?;
                // The build context is the tree; the repository data is not part of it.
                std::fs::remove_dir_all(source.join(".git")).map_err(|e| failed(format!("git: {e}")))?;
            }
        }
        Ok(())
    }

    fn git_fetch(&self, config: &Path, home: &Path, source: &Path, sha: &str) -> Result<(), String> {
        for step in fetch::git_steps(sha) {
            let mut command = fetch::git(config, home, source);
            command.args(&step);
            let process = buildkit::Process::spawn(command, "git: ", &self.reporter.redactor)
                .map_err(|e| format!("git cannot be run: {e}"))?;
            let (status, output) = process.wait(|_| {}).map_err(|e| format!("git: {e}"))?;
            if !status.success() {
                return Err(format!("git {} failed: {}", step[0], output.tail().last().cloned().unwrap_or_default()));
            }
        }
        let mut command = fetch::git(config, home, source);
        let head = command
            .args(["rev-parse", "HEAD"])
            .stderr(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("git: {e}"))?;
        if !head.status.success() || String::from_utf8_lossy(&head.stdout).trim() != sha {
            return Err("the fetched commit is not the one of the build spec".into());
        }
        Ok(())
    }

    /// `build_out_of_memory` when the cgroup counted an OOM kill since `before`.
    fn classify(&self, before: u64, detail: String) -> Fail {
        let now = buildkit::oom_kills(&std::fs::read_to_string(MEMORY_EVENTS).unwrap_or_default());
        if now > before {
            Fail::new(Failure::BuildOutOfMemory, format!("the build was killed at its memory limit ({detail})"))
        } else {
            Fail::new(Failure::BuildFailed, detail)
        }
    }

    fn service(&self, plan: &plan::ServicePlan, dirs: &buildkit::Dirs) -> Result<(), Fail> {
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
        self.reporter.log(&format!("building service {name} with the {} builder", plan.builder.as_str()));

        let env = buildkit::build_env_file(&spec.build_env, plan.build_env.as_deref());
        let secret_file = dirs.secrets.join("build.env");
        if env.is_empty() {
            let _ = std::fs::remove_file(&secret_file);
        } else {
            buildkit::write_private(&secret_file, env.as_bytes())
                .map_err(|e| self.internal("the build variables", e))?;
        }
        let metadata_file = dirs.state.join("metadata.json");
        let _ = std::fs::remove_file(&metadata_file);
        let address = dirs.socket();
        let tag = format!("d-{}", spec.deployment_id);
        let run = buildkit::BuildRun {
            address: &address,
            tag: &tag,
            cache: spec.cache,
            secret_file: (!env.is_empty()).then_some(secret_file.as_path()),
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
        let _ = std::fs::remove_file(&secret_file);
        if !status.success() {
            return Err(
                self.classify(oom_before, format!("service {name}: {}", buildkit::failure_line(&output.tail())))
            );
        }
        self.reporter.update(|s| s.phase = Phase::Pushing);
        let digest =
            std::fs::read(&metadata_file).ok().and_then(|bytes| buildkit::pushed_digest(&bytes)).ok_or_else(|| {
                Fail::new(Failure::BuildFailed, format!("service {name}: BuildKit reported no image digest"))
            })?;
        // The registry is asked for what it holds under that digest: its
        // compressed size, and the proof that the push arrived.
        let agent = http::agent(Duration::from_secs(60));
        let registry = http::Registry {
            agent: &agent,
            host: &spec.push.registry,
            plain_http: self.places.http_registries.contains(&spec.push.registry),
            username: &spec.push.username,
            token: spec.push.token.expose(),
        };
        let image_bytes = registry
            .image_bytes(&plan.repository, &digest)
            .map_err(|e| Fail::new(Failure::BuildFailed, format!("service {name}: {e}")))?;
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
            s.duration_ms = Some(duration_ms);
        });
        self.reporter.log(&format!(
            "service {name}: pushed {}@{digest} ({image_bytes} bytes) in {duration_ms} ms",
            plan.repository
        ));
        Ok(())
    }

    /// Packs and uploads the artefact archive with `result` as `result.json`.
    fn upload(&self, result: &Status) -> Result<(), String> {
        let Some(url) = &self.spec.artifacts_url else { return Ok(()) };
        let empty = artifact::SourceFiles::default();
        let archive = artifact::pack(&result.to_json(), self.files.as_ref().unwrap_or(&empty))?;
        let agent = http::agent(Duration::from_secs(120));
        http::put(&agent, url.expose(), &archive)?;
        self.reporter.log(&format!("artefact archive uploaded: {} bytes", archive.len()));
        Ok(())
    }

    fn cleanup(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            daemon.stop(Duration::from_secs(5));
        }
        if let Some(secrets) = self.secrets.take() {
            let _ = std::fs::remove_dir_all(secrets);
        }
    }
}
