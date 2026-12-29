//! `oxarium.toml`: how the repository is built and started (`compute.md`,
//! "Configuration in the repository"). Unknown keys and wrong types fail the
//! build with `config_invalid` and the offending key; nothing is guessed.

use std::collections::BTreeMap;

use crate::paths::{is_contained, is_service_name};
use crate::spec::{MAX_SERVICES, valid_env_key};

pub const FILE: &str = "oxarium.toml";
/// The contract's size limit for the file.
pub const MAX_BYTES: u64 = 64 * 1024;
/// Managed variables are never visible to a build.
const MANAGED_VARIABLES: [&str; 2] = ["DATABASE_URL", "DATABASE_MIGRATION_URL"];

/// Those that the control plane takes: what is none of the builder's business is left to it.
const SERVICE_KEYS: [&str; 18] = [
    "kind",
    "root",
    "builder",
    "dockerfile",
    "build",
    "start",
    "output",
    "port",
    "build_env",
    "health",
    "public",
    "schedule",
    "timeout_s",
    "stop_grace_s",
    // `deploy = { strategy = "recreate" }` is `deploy_strategy`.
    "deploy",
    "deploy_strategy",
    "disks",
    "mount",
];
const HEALTH_KEYS: [&str; 4] = ["path", "interval_s", "timeout_s", "start_timeout_s"];
const DATABASE_KEYS: [&str; 2] = ["migrations", "seed"];
const RELEASE_KEYS: [&str; 2] = ["command", "service"];
pub const BUILDERS: [&str; 12] =
    ["auto", "dockerfile", "nextjs", "vite", "static", "node", "bun", "go", "rust", "python", "php", "ruby"];
const KINDS: [&str; 4] = ["web", "api", "worker", "cron"];
/// Longest `build` or `start` command.
pub const MAX_COMMAND_BYTES: usize = 1000;

/// What the file says about building one service. `None`: not in the file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Service {
    pub root: Option<String>,
    /// `auto` is kept as it is written.
    pub builder: Option<String>,
    pub dockerfile: Option<String>,
    pub build: Option<String>,
    pub start: Option<String>,
    pub output: Option<String>,
    pub port: Option<u32>,
    pub build_env: Option<Vec<String>>,
    /// Name and folder of each. The control plane says which of them can be.
    pub disks: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub services: BTreeMap<String, Service>,
    /// Directory of `*.sql` files.
    pub migrations: Option<String>,
    pub seed: Option<String>,
    /// The control plane runs it; the image it runs in is made here.
    pub release: Option<Release>,
}

/// The release command and the service whose image it runs in (`None`: the first).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Release {
    pub command: String,
    pub service: Option<String>,
}

pub fn valid_command(command: &str) -> bool {
    !command.trim().is_empty() && command.len() <= MAX_COMMAND_BYTES && !command.chars().any(char::is_control)
}

fn string(table: &toml::Table, key: &str, section: &str) -> Result<Option<String>, String> {
    match table.get(key) {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{section}{key} must be a string")),
    }
}

fn unknown(table: &toml::Table, known: &[&str], section: &str) -> Result<(), String> {
    match table.keys().find(|k| !known.contains(&k.as_str())) {
        Some(key) => Err(format!("unknown key {section}{key}")),
        None => Ok(()),
    }
}

fn table<'a>(value: &'a toml::Value, name: &str) -> Result<&'a toml::Table, String> {
    value.as_table().ok_or_else(|| format!("{name} must be a table"))
}

fn contained(value: Option<String>, key: &str, section: &str) -> Result<Option<String>, String> {
    match value {
        Some(path) if !is_contained(&path) => {
            Err(format!("{section}{key} must be a relative path inside the repository"))
        }
        other => Ok(other),
    }
}

fn command(value: Option<String>, key: &str, section: &str) -> Result<Option<String>, String> {
    match value {
        Some(text) if !valid_command(&text) => {
            Err(format!("{section}{key} must be one line of at most {MAX_COMMAND_BYTES} bytes"))
        }
        other => Ok(other),
    }
}

fn service(name: &str, value: &toml::Value) -> Result<Service, String> {
    let section = format!("services.{name}.");
    let t = table(value, &format!("services.{name}"))?;
    unknown(t, &SERVICE_KEYS, &section)?;
    if let Some(health) = t.get("health") {
        unknown(table(health, &format!("{section}health"))?, &HEALTH_KEYS, &format!("{section}health."))?;
    }
    if let Some(kind) = string(t, "kind", &section)?
        && !KINDS.contains(&kind.as_str())
    {
        return Err(format!("{section}kind must be one of {}", KINDS.join(", ")));
    }
    let builder = string(t, "builder", &section)?;
    if let Some(builder) = &builder
        && !BUILDERS.contains(&builder.as_str())
    {
        return Err(format!("{section}builder must be one of {}", BUILDERS.join(", ")));
    }
    let port = match t.get("port") {
        None => None,
        Some(toml::Value::Integer(p)) if (1..=65535).contains(p) => u32::try_from(*p).ok(),
        Some(_) => return Err(format!("{section}port must be a number from 1 to 65535")),
    };
    let build_env = match t.get("build_env") {
        None => None,
        Some(toml::Value::Array(list)) => {
            let mut keys = Vec::with_capacity(list.len());
            for item in list {
                let key = item
                    .as_str()
                    .filter(|k| valid_env_key(k))
                    .ok_or_else(|| format!("{section}build_env must list variable names"))?;
                if MANAGED_VARIABLES.contains(&key) {
                    return Err(format!(
                        "{section}build_env: {key} is managed by the platform and never visible to a build"
                    ));
                }
                keys.push(key.to_owned());
            }
            Some(keys)
        }
        Some(_) => return Err(format!("{section}build_env must be a list of variable names")),
    };
    let disks = match t.get("disks") {
        None => None,
        Some(disks) => {
            let disks = table(disks, &format!("{section}disks"))?.iter();
            let folders = disks.map(|(name, folder)| Some((name.clone(), folder.as_str()?.to_owned())));
            Some(folders.collect::<Option<_>>().ok_or_else(|| format!("{section}disks: each is a name and a folder"))?)
        }
    };
    Ok(Service {
        root: contained(string(t, "root", &section)?, "root", &section)?,
        builder,
        dockerfile: contained(string(t, "dockerfile", &section)?, "dockerfile", &section)?,
        build: command(string(t, "build", &section)?, "build", &section)?,
        start: command(string(t, "start", &section)?, "start", &section)?,
        output: contained(string(t, "output", &section)?, "output", &section)?,
        port,
        build_env,
        disks,
    })
}

/// Parses and checks the file's text. The error is the `failure_detail`.
pub fn parse(text: &str) -> Result<Config, String> {
    if text.len() as u64 > MAX_BYTES {
        return Err(format!("{FILE} is larger than 64 KiB"));
    }
    let root: toml::Table = text.parse().map_err(|e: toml::de::Error| format!("{FILE}: {}", e.message()))?;
    let mut config = Config::default();
    for (key, value) in &root {
        match key.as_str() {
            "services" => {
                let services = table(value, "services").map_err(|e| format!("{FILE}: {e}"))?;
                if services.len() > MAX_SERVICES {
                    return Err(format!("{FILE}: at most {MAX_SERVICES} services per project"));
                }
                for (name, value) in services {
                    if !is_service_name(name) {
                        return Err(format!(
                            "{FILE}: invalid service name {name:?}: a lowercase letter, then lowercase letters, digits \
                             and dashes (max 20)"
                        ));
                    }
                    config.services.insert(name.clone(), service(name, value).map_err(|e| format!("{FILE}: {e}"))?);
                }
            }
            "database" => {
                let t = table(value, "database").map_err(|e| format!("{FILE}: {e}"))?;
                unknown(t, &DATABASE_KEYS, "database.").map_err(|e| format!("{FILE}: {e}"))?;
                let get = |key: &str| {
                    string(t, key, "database.")
                        .and_then(|v| contained(v, key, "database."))
                        .map_err(|e| format!("{FILE}: {e}"))
                };
                config.migrations = get("migrations")?;
                config.seed = get("seed")?;
            }
            "release" => {
                let t = table(value, "release").map_err(|e| format!("{FILE}: {e}"))?;
                unknown(t, &RELEASE_KEYS, "release.").map_err(|e| format!("{FILE}: {e}"))?;
                let get = |key: &str| string(t, key, "release.").map_err(|e| format!("{FILE}: {e}"));
                config.release =
                    Some(Release { command: get("command")?.unwrap_or_default(), service: get("service")? });
            }
            other => return Err(format!("{FILE}: unknown key {other}")),
        }
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of `compute.md`.
    pub const CONTRACT_EXAMPLE: &str = r#"
[services.web]
kind = "web"
root = "apps/web"                 # default "."
builder = "auto"
dockerfile = "Dockerfile"
build = "pnpm build"
start = "node server.js"
output = "dist"
port = 8080
build_env = ["NEXT_PUBLIC_API_URL"]
health = { path = "/healthz", interval_s = 10, timeout_s = 2, start_timeout_s = 60 }

[services.api]
kind = "api"
root = "apps/api"
public = true
mount = { service = "web", path = "/api" }   # also served under the web service's hosts

[services.jobs]
kind = "worker"
root = "apps/api"
start = "node dist/worker.js"

[services.nightly]
kind = "cron"
root = "apps/api"
start = "node dist/nightly.js"
schedule = "0 18 * * *"
timeout_s = 900

[database]
migrations = "db/migrations"
seed = "db/seed.sql"

[release]
command = "npx prisma migrate deploy"
service = "api"
"#;

    #[test]
    fn contract_example() {
        let config = parse(CONTRACT_EXAMPLE).unwrap();
        assert_eq!(config.services.keys().collect::<Vec<_>>(), ["api", "jobs", "nightly", "web"]);
        assert_eq!(
            config.services["web"],
            Service {
                root: Some("apps/web".into()),
                builder: Some("auto".into()),
                dockerfile: Some("Dockerfile".into()),
                build: Some("pnpm build".into()),
                start: Some("node server.js".into()),
                output: Some("dist".into()),
                port: Some(8080),
                build_env: Some(vec!["NEXT_PUBLIC_API_URL".into()]),
                disks: None,
            }
        );
        assert_eq!(config.services["api"].build_env, None);
        assert_eq!(config.migrations.as_deref(), Some("db/migrations"));
        assert_eq!(config.seed.as_deref(), Some("db/seed.sql"));
        let release = Release { command: "npx prisma migrate deploy".into(), service: Some("api".into()) };
        assert_eq!(config.release, Some(release));
        assert_eq!(parse("").unwrap(), Config::default());
        // How it is replaced and stopped is the control plane's.
        for how in ["deploy_strategy = \"recreate\"", "deploy = { strategy = \"recreate\" }"] {
            let config = parse(&format!("[services.web]\n{how}\nstop_grace_s = 30\n")).unwrap();
            assert_eq!(config.services["web"], Service::default());
        }
    }

    #[test]
    fn unknown_keys_and_bad_values_name_the_key() {
        for (text, want) in [
            ("[service.web]", "unknown key service"),
            ("[services.web]\nmemory = 5", "unknown key services.web.memory"),
            ("[services.web]\nruntime = \"static\"", "unknown key services.web.runtime"),
            ("[services.web]\nhealth = { port = 1 }", "unknown key services.web.health.port"),
            ("[database]\nurl = \"x\"", "unknown key database.url"),
            ("[release]\nimage = \"x\"", "unknown key release.image"),
            ("[services.Web]", "invalid service name"),
            ("[services.web]\nkind = \"job\"", "services.web.kind"),
            ("[services.web]\nbuilder = \"nix\"", "services.web.builder"),
            ("[services.web]\nroot = \"/etc\"", "services.web.root"),
            ("[services.web]\nroot = \"a/../../b\"", "services.web.root"),
            ("[services.web]\ndockerfile = \"../Dockerfile\"", "services.web.dockerfile"),
            ("[services.web]\noutput = \"/\"", "services.web.output"),
            ("[services.web]\nroot = 7", "services.web.root must be a string"),
            ("[services.web]\nstart = \"a\\nb\"", "services.web.start"),
            ("[services.web]\nbuild = \"\"", "services.web.build"),
            ("[services.web]\nport = 0", "services.web.port"),
            ("[services.web]\nport = \"8080\"", "services.web.port"),
            ("[services.web]\nbuild_env = [\"a-b\"]", "services.web.build_env"),
            ("[services.web]\nbuild_env = \"A\"", "services.web.build_env"),
            ("[services.web]\nbuild_env = [\"DATABASE_URL\"]", "managed by the platform"),
            ("[database]\nmigrations = \"../m\"", "database.migrations"),
            ("[database]\nseed = \"/s.sql\"", "database.seed"),
            ("services = 1", "services must be a table"),
            ("[services.web", "oxarium.toml:"),
        ] {
            let error = parse(text).expect_err(text);
            assert!(error.contains(want), "{text}: {error}");
        }
        let many: String = (0..11).map(|i| format!("[services.s{i}]\n")).collect();
        assert!(parse(&many).unwrap_err().contains("at most 10"));
        assert!(parse(&format!("# {}", "x".repeat(70_000))).unwrap_err().contains("64 KiB"));
    }
}
