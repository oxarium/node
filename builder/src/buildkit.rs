//! BuildKit: the daemon inside the instance and one `buildctl` run per
//! service. The instance is a gVisor sandbox and the daemon its root, so each
//! step of a build is a container like any other, with processes of its own:
//! it sees neither the daemon nor this program. Every value from the spec or
//! the repository is one argument of an argument list (no shell); secrets
//! travel in files.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::BASE64;

use crate::plan::ServicePlan;
use crate::redact::Redactor;
use crate::spec::Secret;

/// Id of the optional BuildKit secret with the `build_env` variables (the
/// same as the CLI's local builds).
pub const BUILD_ENV_SECRET: &str = "oxarium_build_env";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Runs the steps: BuildKit's runc, which waits here for the end of what a step has left running.
const RUNC: &str = "/usr/local/bin/oxarium-runc";
/// Longest piece of output handled as one line.
const MAX_LINE: u64 = 8 * 1024;
/// What is wrong often stands far above the end: below it come stacks, hints and the other errors.
const TAIL_LINES: usize = 400;
/// Stands in front of the reason when the disk was full.
pub const NO_SPACE: &str = "no space left: ";
/// With less memory the steps of a build run one after another. Two stages of a Dockerfile, a compiler in each, are
/// too much for it then, and one after the other they take little longer.
const ROOM_FOR_SEVERAL_STEPS: u64 = 1280 << 20;

/// Where BuildKit keeps its files (all under the workspace) and where the
/// secrets are (a tmpfs when the instance has one).
#[derive(Clone, Debug)]
pub struct Dirs {
    /// `<workspace>/.oxarium`.
    pub state: PathBuf,
    pub secrets: PathBuf,
    /// A file with the certificates that are trusted instead of the image's own. No step of a build sees it.
    pub ca: Option<PathBuf>,
}

impl Dirs {
    pub fn socket(&self) -> String {
        format!("unix://{}", self.state.join("run/buildkitd.sock").display())
    }

    fn environment(&self, command: &mut Command) {
        command
            .env_clear()
            .env("PATH", PATH)
            .env("HOME", self.state.join("home"))
            .env("USER", "root")
            .env("XDG_RUNTIME_DIR", self.state.join("run"))
            .env("TMPDIR", self.state.join("tmp"))
            .env("DOCKER_CONFIG", self.secrets.join("docker"));
        if let Some(ca) = &self.ca {
            command.env("SSL_CERT_FILE", ca);
        }
    }
}

/// A file only this user reads, replaced if it exists.
pub fn write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(content)
}

/// `config.json` of the registry client: the push credentials.
pub fn docker_config(registry: &str, username: &str, token: &Secret) -> String {
    let auth = BASE64.encode(format!("{username}:{}", token.expose()).as_bytes());
    serde_json::json!({ "auths": { registry: { "auth": auth } } }).to_string()
}

/// `buildkitd.toml`. `http_registries` are spoken to without TLS (a
/// development registry named by the image's environment, never by the spec).
pub fn daemon_config(dirs: &Dirs, http_registries: &[String], memory_bytes: u64) -> String {
    let quote = |text: &str| serde_json::Value::from(text).to_string();
    let at_once = if memory_bytes < ROOM_FOR_SEVERAL_STEPS { "  max-parallelism = 1\n" } else { "" };
    let mut config = format!(
        "root = {}\n[grpc]\n  address = [{}]\n[worker.oci]\n  enabled = true\n  rootless = false\n  noProcessSandbox = false\n  \
         gc = false\n  binary = {}\n{at_once}[worker.containerd]\n  enabled = false\n",
        quote(&dirs.state.join("buildkit").to_string_lossy()),
        quote(&dirs.socket()),
        quote(RUNC)
    );
    for host in http_registries {
        config.push_str(&format!("[registry.{}]\n  http = true\n", quote(host)));
    }
    config
}

/// The hosts of `OXARIUM_BUILD_HTTP_REGISTRIES` (comma separated) that are host names.
pub fn http_registries(value: &str) -> Vec<String> {
    value.split(',').map(str::trim).filter(|h| crate::paths::is_registry_host(h)).map(str::to_owned).collect()
}

/// The `KEY='value'` lines of the build secret.
fn build_env_file(env: &BTreeMap<String, Secret>) -> String {
    let mut text = String::new();
    for (key, value) in env {
        text.push_str(key);
        text.push_str("='");
        text.push_str(&value.expose().replace('\'', "'\\''"));
        text.push_str("'\n");
    }
    text
}

/// The variables of a build as files, by the names that a Dockerfile mounts them with. They are gone with this value.
#[derive(Debug)]
pub struct SecretFiles(Vec<(String, PathBuf)>);

impl SecretFiles {
    /// All of them in one file for the templates, and each of `alone` in its own.
    pub fn write(dir: &Path, env: &BTreeMap<String, Secret>, alone: &[String]) -> std::io::Result<Self> {
        let mut files = Self(Vec::new());
        if env.is_empty() {
            return Ok(files);
        }
        let mut add = |name: &str, path: PathBuf, text: &str| {
            files.0.push((name.to_owned(), path.clone()));
            write_private(&path, text.as_bytes())
        };
        add(BUILD_ENV_SECRET, dir.join("build.env"), &build_env_file(env))?;
        for name in alone {
            if let Some(value) = env.get(name) {
                add(name, dir.join(format!("{name}.value")), value.expose())?;
            }
        }
        Ok(files)
    }
}

impl Drop for SecretFiles {
    fn drop(&mut self) {
        for (_, path) in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// What one `buildctl build` needs besides the plan.
#[derive(Clone, Debug)]
pub struct BuildRun<'a> {
    pub address: &'a str,
    /// `d-<deployment id>`.
    pub tag: &'a str,
    pub cache: bool,
    pub secrets: &'a SecretFiles,
    pub metadata_file: &'a Path,
}

/// `buildctl` arguments for one service: build and push the image, with the
/// layer cache imported when `cache` is set. The cache is exported by a
/// second pass, [`cache_export_arguments`], once the build is reported done.
pub fn build_arguments(plan: &ServicePlan, run: &BuildRun) -> Vec<OsString> {
    let mut args = solve_arguments(plan, run);
    args.extend(["--output".into(), format!("type=image,name={}:{},push=true", plan.repository, run.tag).into()]);
    if run.cache {
        args.extend(["--import-cache".into(), format!("type=registry,ref={}", cache_reference(plan)).into()]);
    }
    args.extend(["--metadata-file".into(), run.metadata_file.into()]);
    args
}

/// `buildctl` arguments that export the layer cache of a service built just
/// before with [`build_arguments`]: the same solve, answered from BuildKit's
/// local state, with no image output (fleet-protocol.md: "`done` comes before
/// the cache export"). The layers that only the cache has are packed with zstd,
/// several times faster than gzip.
pub fn cache_export_arguments(plan: &ServicePlan, run: &BuildRun) -> Vec<OsString> {
    let mut args = solve_arguments(plan, run);
    let cache = format!("type=registry,ref={},mode=max,compression=zstd", cache_reference(plan));
    args.extend(["--export-cache".into(), cache.into()]);
    args
}

fn cache_reference(plan: &ServicePlan) -> String {
    format!("{}:buildcache", plan.repository)
}

/// What both passes solve: the same inputs give the same cache keys.
fn solve_arguments(plan: &ServicePlan, run: &BuildRun) -> Vec<OsString> {
    let pair = |key: &str, value: &Path| {
        let mut text = OsString::from(key);
        text.push(value);
        text
    };
    let mut args: Vec<OsString> = vec![
        "--addr".into(),
        run.address.into(),
        "build".into(),
        "--progress=plain".into(),
        "--frontend".into(),
        "dockerfile.v0".into(),
        "--local".into(),
        pair("context=", &plan.context),
        "--local".into(),
        pair("dockerfile=", &plan.dockerfile_dir),
        "--opt".into(),
        format!("filename={}", plan.dockerfile_name).into(),
    ];
    if let Some(target) = &plan.target {
        args.extend(["--opt".into(), format!("target={target}").into()]);
    }
    for (key, value) in &plan.args {
        args.extend(["--opt".into(), format!("build-arg:{key}={value}").into()]);
    }
    for (name, file) in &run.secrets.0 {
        args.extend(["--secret".into(), pair(&format!("id={name},src="), file)]);
    }
    args
}

/// The pushed manifest's digest from buildctl's metadata file.
pub fn pushed_digest(metadata: &[u8]) -> Option<String> {
    let json: serde_json::Value = serde_json::from_slice(metadata).ok()?;
    let digest = json.get("containerimage.digest")?.as_str()?;
    let hex = digest.strip_prefix("sha256:")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| digest.to_owned())
}

/// The end of a process's output, and whether it reached the export.
#[derive(Debug, Default)]
pub struct Output {
    tail: Mutex<VecDeque<String>>,
    exporting: AtomicBool,
}

impl Output {
    pub fn exporting(&self) -> bool {
        self.exporting.load(Ordering::Relaxed)
    }

    pub fn tail(&self) -> Vec<String> {
        self.tail.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }

    pub fn push(&self, line: &str) {
        if line.contains("exporting to image") || line.contains("pushing layers") {
            self.exporting.store(true, Ordering::Relaxed);
        }
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        if tail.len() == TAIL_LINES {
            tail.pop_front();
        }
        tail.push_back(line.to_owned());
    }
}

/// Copies a stream to the build log line by line, redacted.
pub fn relay(stream: impl Read, prefix: &str, redactor: &Redactor, output: &Output) {
    let mut reader = BufReader::new(stream);
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        match (&mut reader).take(MAX_LINE).read_until(b'\n', &mut bytes) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let text = String::from_utf8_lossy(&bytes);
        let line = redactor.line(text.trim_end_matches(['\n', '\r']));
        if line.is_empty() {
            continue;
        }
        println!("{prefix}{line}");
        output.push(&line);
    }
}

/// A running process whose output goes to the build log.
pub struct Process {
    child: Child,
    pub output: Arc<Output>,
    readers: Vec<std::thread::JoinHandle<()>>,
}

impl Process {
    pub fn spawn(mut command: Command, prefix: &'static str, redactor: &Redactor) -> std::io::Result<Self> {
        let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let output = Arc::new(Output::default());
        let mut readers = Vec::new();
        let streams: [Option<Box<dyn Read + Send>>; 2] = [
            child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
            child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
        ];
        for stream in streams.into_iter().flatten() {
            let (redactor, output) = (redactor.clone(), output.clone());
            readers.push(std::thread::spawn(move || relay(stream, prefix, &redactor, &output)));
        }
        Ok(Self { child, output, readers })
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Waits for the end; `tick` runs about five times a second meanwhile.
    pub fn wait(mut self, mut tick: impl FnMut(&Output)) -> std::io::Result<(ExitStatus, Arc<Output>)> {
        let status = loop {
            if let Some(status) = self.child.try_wait()? {
                break status;
            }
            tick(&self.output);
            std::thread::sleep(Duration::from_millis(200));
        };
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
        Ok((status, self.output))
    }

    /// SIGTERM, then SIGKILL after `grace`.
    pub fn stop(mut self, grace: Duration) {
        if let Ok(pid) = i32::try_from(self.child.id()) {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGTERM);
        }
        let until = Instant::now() + grace;
        while Instant::now() < until {
            if matches!(self.child.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts `buildkitd` and waits until it answers.
pub fn start_daemon(dirs: &Dirs, config: &Path, redactor: &Redactor) -> Result<Process, String> {
    let mut command = Command::new("buildkitd");
    command.arg("--config").arg(config);
    dirs.environment(&mut command);
    let mut daemon =
        Process::spawn(command, "buildkitd: ", redactor).map_err(|e| format!("BuildKit cannot be started: {e}"))?;
    let address = dirs.socket();
    let until = Instant::now() + Duration::from_secs(90);
    loop {
        if let Ok(Some(status)) = daemon.try_wait() {
            return Err(format!(
                "BuildKit ended at start ({status}): {}",
                daemon.output.tail().last().cloned().unwrap_or_default()
            ));
        }
        let mut probe = Command::new("buildctl");
        probe
            .args(["--addr", &address, "debug", "workers"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        dirs.environment(&mut probe);
        if probe.status().is_ok_and(|s| s.success()) {
            return Ok(daemon);
        }
        if Instant::now() > until {
            daemon.stop(Duration::from_secs(2));
            return Err("BuildKit did not start within 90 s".into());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Runs `buildctl` with `args`.
pub fn buildctl(dirs: &Dirs, args: &[OsString], redactor: &Redactor) -> std::io::Result<Process> {
    let mut command = Command::new("buildctl");
    command.args(args);
    dirs.environment(&mut command);
    Process::spawn(command, "", redactor)
}

/// `oom_kill` of the instance's cgroup (`memory.events`); 0 when unreadable.
pub fn oom_kills(memory_events: &str) -> u64 {
    memory_events
        .lines()
        .find_map(|line| line.strip_prefix("oom_kill ").and_then(|n| n.trim().parse().ok()))
        .unwrap_or(0)
}

/// The line of a failed build's output in which BuildKit says why. `reason` has the words of the program in it.
pub fn failure_line(tail: &[String]) -> String {
    // BuildKit's words, and those of the programs that a step runs.
    let no_space = tail.iter().any(|l| l.to_ascii_lowercase().contains("no space left on device"));
    let line = tail
        .iter()
        .rev()
        .find(|l| l.starts_with("error:") || l.starts_with("Error:"))
        .or_else(|| tail.iter().rev().find(|l| l.contains("ERROR")))
        .or_else(|| tail.last())
        .cloned()
        .unwrap_or_else(|| "the build ended without output".to_owned());
    if no_space { format!("{NO_SPACE}{line}") } else { line }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Builder;

    fn dirs() -> Dirs {
        Dirs { state: "/workspace/.oxarium".into(), secrets: "/run/oxarium/build/.secrets".into(), ca: None }
    }

    fn plan() -> ServicePlan {
        ServicePlan {
            name: "web".into(),
            repository: "registry.example.com/p4k9x2m7qa/web".into(),
            builder: Builder::Node,
            framework: None,
            root: None,
            needs: crate::needs::Needs::default(),
            instead: None,
            start: Some("node -e \"a,b\" --x=y".into()),
            context: "/workspace/src/apps/web, x=y".into(),
            from: None,
            dockerfile_dir: "/usr/share/oxarium-builder/templates/javascript".into(),
            dockerfile_name: "Dockerfile".into(),
            target: Some("server".into()),
            args: vec![("PORT".into(), "8080".into()), ("START".into(), "node -e \"a,b\" --x=y; $(id)".into())],
            missed: Vec::new(),
            unseen: Vec::new(),
            secrets: Vec::new(),
            exposed: None,
            port: None,
        }
    }

    #[test]
    fn arguments_are_single_values_without_secrets() {
        let secrets = SecretFiles(vec![
            (BUILD_ENV_SECRET.to_owned(), "/run/oxarium/build/.secrets/build.env".into()),
            ("NPM_TOKEN".to_owned(), "/run/oxarium/build/.secrets/NPM_TOKEN.value".into()),
        ]);
        let run = BuildRun {
            address: "unix:///workspace/.oxarium/run/buildkitd.sock",
            tag: "d-0193",
            cache: true,
            secrets: &secrets,
            metadata_file: Path::new("/workspace/.oxarium/metadata.json"),
        };
        let args: Vec<String> = build_arguments(&plan(), &run).into_iter().map(|a| a.into_string().unwrap()).collect();
        assert_eq!(
            args,
            [
                "--addr",
                "unix:///workspace/.oxarium/run/buildkitd.sock",
                "build",
                "--progress=plain",
                "--frontend",
                "dockerfile.v0",
                "--local",
                "context=/workspace/src/apps/web, x=y",
                "--local",
                "dockerfile=/usr/share/oxarium-builder/templates/javascript",
                "--opt",
                "filename=Dockerfile",
                "--opt",
                "target=server",
                "--opt",
                "build-arg:PORT=8080",
                "--opt",
                // One argument, whatever the command contains: nothing here is run by a shell.
                "build-arg:START=node -e \"a,b\" --x=y; $(id)",
                "--secret",
                "id=oxarium_build_env,src=/run/oxarium/build/.secrets/build.env",
                "--secret",
                "id=NPM_TOKEN,src=/run/oxarium/build/.secrets/NPM_TOKEN.value",
                "--output",
                "type=image,name=registry.example.com/p4k9x2m7qa/web:d-0193,push=true",
                "--import-cache",
                "type=registry,ref=registry.example.com/p4k9x2m7qa/web:buildcache",
                "--metadata-file",
                "/workspace/.oxarium/metadata.json",
            ]
        );
        // The export pass solves the same inputs, without an image output.
        let export: Vec<String> =
            cache_export_arguments(&plan(), &run).into_iter().map(|a| a.into_string().unwrap()).collect();
        assert_eq!(export[..22], args[..22]);
        assert_eq!(
            export[22..],
            [
                "--export-cache",
                "type=registry,ref=registry.example.com/p4k9x2m7qa/web:buildcache,mode=max,compression=zstd"
            ]
        );
        let bare = BuildRun { cache: false, secrets: &SecretFiles(Vec::new()), ..run };
        let args = build_arguments(&plan(), &bare);
        assert!(!args.iter().any(|a| a == "--secret" || a == "--import-cache" || a == "--export-cache"));
    }

    #[test]
    fn secrets_are_in_files_only() {
        let token = Secret::new("push-token-5512-secret");
        let config = docker_config("registry.example.com", "oxa-build", &token);
        let json: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(json["auths"]["registry.example.com"]["auth"], BASE64.encode(b"oxa-build:push-token-5512-secret"));

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.json");
        std::fs::write(&path, "old").unwrap();
        write_private(&path, config.as_bytes()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), config);

        let env: BTreeMap<String, Secret> = [
            ("A".to_owned(), Secret::new("plain")),
            ("B".to_owned(), Secret::new("it's $(id) `x` \"q\"\nline")),
            ("C".to_owned(), Secret::new("other")),
        ]
        .into();
        let files = SecretFiles::write(tmp.path(), &env, &["C".to_owned(), "MISSING".to_owned()]).unwrap();
        let written: Vec<(&str, String)> =
            files.0.iter().map(|(name, path)| (name.as_str(), std::fs::read_to_string(path).unwrap())).collect();
        let all = "A='plain'\nB='it'\\''s $(id) `x` \"q\"\nline'\nC='other'\n".to_owned();
        assert_eq!(written, [(BUILD_ENV_SECRET, all), ("C", "other".to_owned())]);
        drop(files);
        assert!(!tmp.path().join("build.env").exists() && !tmp.path().join("C.value").exists());
        assert!(SecretFiles::write(tmp.path(), &BTreeMap::new(), &[]).unwrap().0.is_empty());

        // The daemon and the client get no variable of the builder's own environment.
        let mut command = Command::new("buildctl");
        dirs().environment(&mut command);
        let names: Vec<_> = command.get_envs().map(|(k, _)| k.to_str().unwrap().to_owned()).collect();
        assert_eq!(names, ["DOCKER_CONFIG", "HOME", "PATH", "TMPDIR", "USER", "XDG_RUNTIME_DIR"]);
    }

    #[test]
    fn daemon_configuration() {
        let config = daemon_config(&dirs(), &http_registries("regauth:5000, bad host,,registry:5000"), 784 << 20);
        let parsed: toml::Table = config.parse().unwrap();
        assert_eq!(parsed["root"].as_str(), Some("/workspace/.oxarium/buildkit"));
        assert_eq!(parsed["grpc"]["address"][0].as_str(), Some("unix:///workspace/.oxarium/run/buildkitd.sock"));
        for shared in ["rootless", "noProcessSandbox"] {
            assert_eq!(parsed["worker"]["oci"][shared].as_bool(), Some(false), "a step has its own processes");
        }
        assert_eq!(parsed["worker"]["oci"]["binary"].as_str(), Some("/usr/local/bin/oxarium-runc"));
        assert_eq!(parsed["worker"]["oci"]["max-parallelism"].as_integer(), Some(1), "one compiler at a time");
        assert_eq!(parsed["registry"]["regauth:5000"]["http"].as_bool(), Some(true));
        assert_eq!(parsed["registry"].as_table().unwrap().len(), 2);
        let large = daemon_config(&dirs(), &[], 1552 << 20);
        assert!(!large.contains("registry") && !large.contains("max-parallelism"), "{large}");
    }

    #[test]
    fn output_is_redacted_bounded_and_watched() {
        let redactor = Redactor::new(vec!["push-token-5512-secret".into()]);
        let output = Output::default();
        let long = "x".repeat(20_000);
        let text = format!(
            "#1 [internal] load\n\n#2 password push-token-5512-secret\r\n{long}\n#9 exporting to image\nerror: failed\n"
        );
        relay(text.as_bytes(), "", &redactor, &output);
        let tail = output.tail();
        assert_eq!(tail[0], "#1 [internal] load");
        assert_eq!(tail[1], "#2 password [redacted]");
        assert!(tail[2].len() == 8192 && tail.len() == 7, "{}", tail.len());
        assert!(output.exporting());
        assert_eq!(failure_line(&tail), "error: failed");
        let quiet = Output::default();
        relay(&b"step\n"[..], "", &redactor, &quiet);
        assert!(!quiet.exporting());
        for i in 0..TAIL_LINES + 9 {
            quiet.push(&format!("line {i}"));
        }
        assert_eq!(quiet.tail().len(), TAIL_LINES);
    }

    #[test]
    fn failures_and_metadata() {
        let lines = |text: &[&str]| text.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            failure_line(&lines(&["#5 ERROR: exit code 1", "------", "error: failed to solve: exit code 1", "tip"])),
            "error: failed to solve: exit code 1"
        );
        assert_eq!(
            failure_line(&lines(&["#5 ERROR: process did not complete", "------"])),
            "#5 ERROR: process did not complete"
        );
        for said in ["write /x: no space left on device", "#5 1.2 dd: error writing '/x': No space left on device"] {
            assert_eq!(
                failure_line(&lines(&[said, "error: failed to solve"])),
                "no space left: error: failed to solve"
            );
        }
        assert_eq!(failure_line(&[]), "the build ended without output");
        assert_eq!(oom_kills("low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\noom_group_kill 0\n"), 2);
        assert_eq!(oom_kills(""), 0);
        let digest = format!("sha256:{}", "ab".repeat(32));
        let metadata =
            serde_json::json!({ "containerimage.digest": digest, "containerimage.descriptor": {} }).to_string();
        assert_eq!(pushed_digest(metadata.as_bytes()), Some(digest));
        assert_eq!(pushed_digest(br#"{"containerimage.digest":"sha256:xyz"}"#), None);
        assert_eq!(pushed_digest(b"{}"), None);
    }
}
