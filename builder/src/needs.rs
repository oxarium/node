//! What a project needs beside its code, as far as its code says so: keys that
//! are made once, its database, the command before each release, and what only
//! a person can answer. The control plane decides what comes of it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::detect::{Builder, text};
use crate::disk::{self, Disk, Project};
use crate::javascript::{self, Package};
use crate::paths::Checkout;
use crate::spec::valid_env_key;
use crate::{address, button, php, port, python, ruby, tls};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Needs {
    /// Variables that take any value, as long as nobody knows it and it stays: by name, how it is made.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, &'static str>,
    /// It works with PostgreSQL. `DATABASE_URL` says where it is, and each of these names a part of that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<Names>,
    /// It takes that database only with TLS ([`tls`]).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tls: bool,
    /// What brings the tables up to date, before each release.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// It keeps its data in a file of its own, SQLite's for example.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<Disk>,
    /// What else it works with, by the name of the add-on: `redis`, `mysql`, `mongodb`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub addons: BTreeMap<&'static str, Names>,
    /// The names under which it reads its own address, and which part of it each takes ([`address::names`]).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub address: Names,
    /// What its example of a `.env` lists besides.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub variables: Vec<Asked>,
    /// What it is told for good, as long as nobody says otherwise: `WEB_CONCURRENCY` = `0`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub values: BTreeMap<String, String>,
    /// Its database can only be one at Neon: its driver speaks to no other.
    #[serde(skip)]
    pub at_neon: bool,
}

/// Variables, and which part of an address each takes: `host`, `port`, `user`, `password`, `name`, `url`,
/// `direct_url` (past the pooler), `type:` and the word that the project has for this kind of database, or `schema:` and
/// the name of a schema of its own, whose address Rails is told.
pub type Names = BTreeMap<String, String>;

/// A variable that a person has to look at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Asked {
    pub name: String,
    /// What stands in the example. Empty where it is, or where it might open something.
    pub example: String,
}

impl Needs {
    /// For the log of the build.
    pub fn sentences(&self) -> Vec<String> {
        let mut said = Vec::new();
        if !self.secrets.is_empty() {
            let names: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
            said.push(format!("keys that are made for it: {}", names.join(", ")));
        }
        if self.database.is_some() {
            said.push("it works with PostgreSQL".to_owned());
        }
        if self.tls {
            said.push("its code takes that with TLS only".to_owned());
        }
        if !self.values.is_empty() {
            let values: Vec<String> = self.values.iter().map(|(name, value)| format!("{name}={value}")).collect();
            said.push(format!("it is told {}", values.join(", ")));
        }
        if self.at_neon {
            said.push(
                "its driver speaks to databases at Neon only, so the address has to come from there; with the package pg \
                 it works with a database of this server"
                    .to_owned(),
            );
        }
        for (addon, names) in &self.addons {
            let names: Vec<&str> = names.keys().map(String::as_str).collect();
            said.push(format!("it works with {addon}: {}", names.join(", ")));
        }
        if !self.address.is_empty() {
            let names: Vec<&str> = self.address.keys().map(String::as_str).collect();
            said.push(format!("it gets its own address as {}", names.join(", ")));
        }
        if let Some(command) = &self.release {
            said.push(format!("before each release: {command}"));
        }
        if let Some(disk) = self.disk.as_ref().filter(|disk| !disk.only_read) {
            let mut line = "it keeps its data in a file, which needs a disk".to_owned();
            if let Some(path) = &disk.path {
                line += &format!(" at {path}");
            }
            let names: Vec<&str> = disk.variables.keys().map(String::as_str).collect();
            if !names.is_empty() {
                line += &format!("; {} says where the file is", names.join(", "));
            }
            said.push(line);
        }
        if !self.variables.is_empty() {
            let names: Vec<&str> = self.variables.iter().map(|asked| asked.name.as_str()).collect();
            said.push(format!("its example of a .env also lists {}", names.join(", ")));
        }
        said
    }
}

const MAX_FILES: usize = 300;
const MAX_ASKED: usize = 50;
const MAX_EXAMPLE_CHARS: usize = 200;

/// Keys that a project makes up for itself, and the form that its framework wants.
const OWN_KEYS: [(&str, &str); 43] = [
    ("ACCESS_TOKEN_SALT", "hex:32"),
    ("ACCESS_TOKEN_SECRET", "hex:32"),
    ("ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY", "hex:32"),
    ("ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT", "hex:32"),
    ("ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY", "hex:32"),
    ("ADMIN_JWT_SECRET", "hex:32"),
    ("API_TOKEN_SALT", "hex:32"),
    ("APP_KEY", "base64:32"),
    ("APP_KEYS", "hex:32"),
    ("APP_SECRET", "hex:16"),
    ("APP_SECRET_KEY", "hex:32"),
    ("AUTH_CONFIRM_EMAIL_SECRET", "hex:32"),
    ("AUTH_FORGOT_SECRET", "hex:32"),
    ("AUTH_JWT_SECRET", "hex:32"),
    ("AUTH_REFRESH_SECRET", "hex:32"),
    ("AUTH_SECRET", "hex:32"),
    ("BETTER_AUTH_SECRET", "hex:32"),
    ("COOKIE_PASSWORD", "hex:32"),
    ("COOKIE_SECRET", "hex:32"),
    ("CRON_SECRET", "hex:32"),
    ("CSRF_SECRET", "hex:32"),
    ("DJANGO_SECRET_KEY", "hex:32"),
    ("FLASK_SECRET_KEY", "hex:32"),
    ("HMAC_KEY", "hex:32"),
    ("HMAC_SECRET", "hex:32"),
    ("HONEYPOT_SECRET", "hex:32"),
    ("JWT_ACCESS_SECRET", "hex:32"),
    ("JWT_REFRESH_SECRET", "hex:32"),
    ("JWT_SECRET", "hex:32"),
    ("JWT_SECRET_KEY", "hex:32"),
    ("NEXTAUTH_SECRET", "hex:32"),
    ("NUXT_SESSION_PASSWORD", "hex:32"),
    ("PAYLOAD_SECRET", "hex:32"),
    ("REFRESH_TOKEN_SECRET", "hex:32"),
    ("SECRET_KEY", "hex:32"),
    ("SECRET_KEY_BASE", "hex:64"),
    ("SECURITY_SALT", "hex:32"),
    ("SESSION_KEY", "hex:32"),
    ("SESSION_PASSWORD", "hex:32"),
    ("SESSION_SECRET", "hex:32"),
    ("SESSION_SECRET_KEY", "hex:32"),
    ("TOKEN_SECRET", "hex:32"),
    ("TRANSFER_TOKEN_SALT", "hex:32"),
];

/// What the platform says itself, or what only the own computer needs.
const GIVEN: [&str; 15] = [
    "APP_DEBUG",
    "APP_ENV",
    "APP_PORT",
    "AUTH_TRUST_HOST",
    "DATABASE_URL",
    "DEBUG",
    "HOST",
    "HOSTNAME",
    "HTTP_PORT",
    "LISTEN_PORT",
    "NODE_ENV",
    "NODE_PORT",
    "PORT",
    "SERVER_PORT",
    "TZ",
];

const OF_LARAVEL: [&str; 16] = [
    "APP_",
    "AWS_",
    "BCRYPT_",
    "BROADCAST_",
    "CACHE_",
    "DB_",
    "FILESYSTEM_",
    "LOG_",
    "MAIL_",
    "MEMCACHED_",
    "PHP_",
    "PUSHER_",
    "QUEUE_",
    "REDIS_",
    "SESSION_",
    "VITE_",
];

const EXAMPLES: [&str; 10] = [
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.example.local",
    ".env.local.example",
    ".env.production.example",
    "env.example",
    "example.env",
    "sample.env",
];

/// `env-example-relational`, `.env.prod.sample`: an example of a `.env` under a name of its own.
fn is_an_example(name: &str) -> bool {
    const NONE: [&str; 13] =
        ["md", "js", "mjs", "ts", "json", "yml", "yaml", "py", "sh", "test", "testing", "e2e", "ci"];
    let name = name.to_ascii_lowercase();
    let has = |words: &[&str]| name.split(['.', '-', '_']).any(|word| words.contains(&word));
    has(&["env", "dotenv"]) && has(&["example", "sample", "template", "dist"]) && !has(&NONE)
}

/// The example of a `.env` that lies in a folder. Of several with names of their own the one that its Dockerfile takes.
fn example(checkout: &Checkout, dir: &Path, dockerfile: Option<&str>) -> Option<String> {
    text(checkout, dir, &EXAMPLES).or_else(|| {
        let mut names = checkout.file_names(dir);
        names.retain(|name| is_an_example(name));
        names.sort_by_key(|name| (!dockerfile.is_some_and(|text| text.contains(name.as_str())), name.len()));
        text(checkout, dir, &[names.first()?])
    })
}

/// The lines of a `.env`: names and what stands behind them.
pub fn lines(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((name, value)) = line.split_once('=') else { continue };
        let name = name.trim();
        if line.starts_with('#') || !valid_env_key(name) || found.iter().any(|(known, _)| known == name) {
            continue;
        }
        let value = value.trim();
        let value = match value.chars().next() {
            Some(quote @ ('"' | '\'' | '`')) => value[1..].split(quote).next().unwrap_or_default(),
            Some('#') => "",
            _ => value.split(" #").next().unwrap_or_default().trim_end(),
        };
        found.push((name.to_owned(), value.to_owned()));
    }
    found
}

/// Whose address the beginning of a name speaks of: that of the project's own database, or the kind it names.
const WHOSE: [(&str, Option<&str>); 16] = [
    ("SQLALCHEMY_DATABASE_", None),
    ("DATABASE_", None),
    ("TYPEORM_", None),
    ("DB_", None),
    ("SQL_", None),
    ("POSTGRESQL_", Some("postgres")),
    ("POSTGRES_", Some("postgres")),
    ("PG_", Some("postgres")),
    ("PG", Some("postgres")),
    ("MYSQL_", Some("mysql")),
    ("MYSQL", Some("mysql")),
    ("MARIADB_", Some("mysql")),
    ("MONGODB_", Some("mongodb")),
    ("MONGO_", Some("mongodb")),
    ("REDIS_", Some("redis")),
    ("REDIS", Some("redis")),
];

/// The end of such a name, and the part of the address that it takes.
const PARTS: [(&str, &str); 33] = [
    ("HOST", "host"),
    ("HOSTNAME", "host"),
    ("SERVER", "host"),
    ("PORT", "port"),
    ("USER", "user"),
    ("USERNAME", "user"),
    ("PASSWORD", "password"),
    ("PASS", "password"),
    ("PWD", "password"),
    ("NAME", "name"),
    ("DATABASE", "name"),
    ("DB", "name"),
    ("DBNAME", "name"),
    ("URL", "url"),
    ("URI", "url"),
    ("DSN", "url"),
    ("CONNECTION_STRING", "url"),
    ("CONNECTION_URL", "url"),
    ("CONNECTION_URI", "url"),
    ("PRISMA_URL", "url"),
    ("DIRECT_URL", "direct_url"),
    ("URL_NON_POOLING", "direct_url"),
    ("URL_UNPOOLED", "direct_url"),
    ("MIGRATION_URL", "direct_url"),
    ("CONNECTION", "type"),
    ("TYPE", "type"),
    ("DIALECT", "type"),
    ("CLIENT", "type"),
    ("DRIVER", "type"),
    ("ENGINE", "type"),
    ("PROVIDER", "type"),
    ("SSLMODE", "sslmode"),
    ("SSL_MODE", "sslmode"),
];

/// Postgres is reached inside the server's own network here, without TLS: what a project has for that is told so, by one
/// of the words that Postgres has for it. Go's `lib/pq` asks for TLS where nobody says anything.
const WITHOUT_TLS: &str = "type:disable";
const TLS_WORDS: [&str; 7] = ["", "disable", "allow", "prefer", "require", "verify-ca", "verify-full"];

/// `POSTGRES_USER`: whose address, and which part of it.
fn part_of(name: &str) -> Option<(Option<&'static str>, &'static str)> {
    if matches!(name, "DIRECT_URL" | "DIRECT_DATABASE_URL") {
        return Some((None, "direct_url"));
    }
    WHOSE.iter().find_map(|(begin, whose)| {
        let end = name.strip_prefix(begin)?;
        let part = PARTS.iter().find(|(known, _)| *known == end)?.1;
        // Redis has numbers for its databases, and one kind.
        (*whose != Some("redis") || !matches!(part, "name" | "type")).then_some((*whose, part))
    })
}

/// A kind of database, the words that speak of it, and its port.
const KINDS: [(&str, &[&str], &str); 5] = [
    ("postgres", &["postgres", "pgsql", "prisma+postgres"], "5432"),
    ("mysql", &["mysql", "mariadb"], "3306"),
    ("mongodb", &["mongo"], "27017"),
    ("redis", &["redis"], "6379"),
    ("sqlite", &["sqlite", "file:", "libsql"], "none"),
];

/// The kind of database that an example speaks of: `postgres://…`, `3306`, `pgsql`.
fn kind_in(part: &str, value: &str) -> Option<&'static str> {
    let value = value.to_ascii_lowercase();
    if part == "type" && value == "pg" {
        return Some("postgres");
    }
    let found = KINDS.iter().find(|(_, words, port)| match part {
        "port" => value == *port,
        "type" if !value.contains("://") => words.iter().any(|word| value.contains(word)),
        "type" | "url" | "direct_url" => words.iter().any(|word| value.starts_with(word)),
        _ => false,
    });
    found.map(|(kind, ..)| *kind)
}

/// `CELERY_BROKER_URL=redis://…`: its example says what an address of any other name leads to. One for tests, or for the
/// copy that Prisma compares with, is not wanted here.
fn by_example(name: &str, value: &str) -> Option<(Option<&'static str>, &'static str)> {
    let is_one = ["URL", "URI", "DSN"].iter().any(|end| name.ends_with(end)) && value.contains("://");
    let is_wanted = !name.split('_').any(|word| matches!(word, "TEST" | "TESTING" | "SHADOW" | "OLD" | "LEGACY"));
    let kind = kind_in("url", value).filter(|kind| *kind != "sqlite" && is_one && is_wanted)?;
    Some((Some(kind), "url"))
}

/// What stands for a part of an address while something is built. It leads nowhere.
pub fn stand_in(kind: &str, part: &str) -> Option<String> {
    let (scheme, port) = match kind {
        "postgres" => ("postgresql", 5432),
        "mysql" => ("mysql", 3306),
        "mongodb" => ("mongodb", 27017),
        "redis" => ("redis", 6379),
        _ => return None,
    };
    Some(match part {
        "host" => "127.0.0.1".to_owned(),
        "port" => port.to_string(),
        "user" | "password" | "name" => "build".to_owned(),
        "url" | "direct_url" if kind == "redis" => format!("{scheme}://127.0.0.1:{port}"),
        part if part.starts_with("schema:") => return stand_in(kind, "url"),
        "url" | "direct_url" => format!("{scheme}://build:build@127.0.0.1:{port}/build"),
        part => part.strip_prefix("type:")?.to_owned(),
    })
}

/// Whether what stands in an example might open something: it is not repeated.
fn is_private(name: &str, value: &str) -> bool {
    let word = |part: &str| name.split('_').any(|word| word == part);
    ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASS", "PWD", "SALT", "DSN", "CREDENTIALS", "PRIVATE"]
        .iter()
        .any(|part| word(part))
        || value.split_once("://").is_some_and(|(_, rest)| rest.split('/').next().unwrap_or(rest).contains('@'))
}

/// Own keys, the parts of an address and the project's own one, where a line of code reads them from its environment.
fn read_in(file: &str, line: &str, names: &mut BTreeSet<String>) {
    let small = line.to_ascii_lowercase();
    // A file that is all about it says it only once: `env.ts`, `config/database.ts`.
    if !small.contains("env") && !small.contains("config") && !file.contains("env") && !file.contains("config") {
        return;
    }
    // `SECRET_KEY = os.environ["SHOP_KEY"]`: the name on the left is the code's own.
    let line = match line.split_once('=') {
        Some((left, right)) if !left.contains(['(', '[', '{', '\'', '"']) => right,
        _ => line,
    };
    for word in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if OWN_KEYS.iter().any(|(name, _)| *name == word) || part_of(word).is_some() || address::is_asked(word, line) {
            names.insert(word.to_owned());
        }
    }
}

/// Which of these variables the code names somewhere below `dir`.
pub fn named_in(checkout: &Checkout, dir: &Path, builder: Builder, names: &[String]) -> Vec<String> {
    let ends: &[&str] = match builder {
        Builder::Nextjs | Builder::Node | Builder::Bun | Builder::Vite => {
            &[".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx", ".svelte", ".vue", ".astro"]
        }
        Builder::Go => &[".go"],
        Builder::Rust => &[".rs"],
        Builder::Python => &[".py"],
        Builder::Php => &[".php"],
        Builder::Ruby => &[".rb"],
        Builder::Dockerfile | Builder::Static => &[],
    };
    let mut left: Vec<&String> = names.iter().collect();
    for file in ends.iter().flat_map(|end| checkout.files(dir, end, MAX_FILES)) {
        if left.is_empty() {
            break;
        }
        let code = text(checkout, dir, &[&file]).unwrap_or_default();
        let words: BTreeSet<&str> = code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').collect();
        left.retain(|name| !words.contains(name.as_str()));
    }
    names.iter().filter(|name| !left.contains(name)).cloned().collect()
}

/// How the files end in which its code is.
fn ends_of(builder: Builder) -> &'static [&'static str] {
    match builder {
        Builder::Nextjs | Builder::Node | Builder::Bun | Builder::Vite => {
            &[".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx", ".svelte", ".vue", ".astro"]
        }
        Builder::Go => &[".go"],
        Builder::Rust => &[".rs"],
        Builder::Python => &[".py"],
        Builder::Ruby => &[".rb"],
        // It says how it is built, and not in which language.
        Builder::Dockerfile => &[
            ".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx", ".svelte", ".vue", ".astro", ".go", ".rs", ".py",
            ".rb", ".ex", ".exs", ".java", ".kt", ".cs",
        ],
        // Laravel's own files name every variable that there is.
        Builder::Php | Builder::Static => &[],
    }
}

/// Whether its code takes a database only with TLS, or that of the workspace that it belongs to.
fn insists_on_tls(checkout: &Checkout, dir: &Path, whole: Option<&Path>, builder: Builder) -> bool {
    const SETTINGS: [&str; 3] = ["config/database.php", "config/database.yml", "config/packages/doctrine.yaml"];
    let says = |dir: &Path, file: &str| text(checkout, dir, &[file]).is_some_and(|code| tls::insists(&code));
    SETTINGS.iter().any(|file| says(dir, file))
        || [Some(dir), whole].into_iter().flatten().any(|dir| {
            let mut files = ends_of(builder).iter().flat_map(|end| checkout.files(dir, end, MAX_FILES));
            files.any(|file| says(dir, &file))
        })
}

fn read_by_the_code(checkout: &Checkout, dir: &Path, builder: Builder) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for file in ends_of(builder).iter().flat_map(|end| checkout.files(dir, end, MAX_FILES)) {
        let code = text(checkout, dir, &[&file]).unwrap_or_default();
        code.lines().for_each(|line| read_in(&file, line, &mut names));
    }
    names
}

/// The names for its own address. What the repository says for production itself stays as it is.
fn own_address(project: Project<'_>, listed: &[(String, String)], read: &BTreeSet<String>) -> Names {
    let Project { checkout, dir, builder, framework, dockerfile, .. } = project;
    let files = [".env.production", ".env"].map(|file| lines(&text(checkout, dir, &[file]).unwrap_or_default()));
    let committed: Vec<(String, String)> = files.into_iter().flatten().collect();
    let of = |list: &[(String, String)], name: &str| list.iter().any(|(known, _)| known == name);
    let mut all = listed.to_vec();
    all.extend(committed.iter().filter(|(name, _)| !of(listed, name)).cloned());
    let port = dockerfile.map_or_else(|| port::written(checkout, dir, builder), port::in_dockerfile);
    // What a Dockerfile of its own takes while it is built.
    let taken = dockerfile.into_iter().flat_map(str::lines).filter_map(|line| {
        let name = line.trim().strip_prefix("ARG ")?.split('=').next()?.trim();
        address::is_asked(name, line).then(|| name.to_owned())
    });
    let mut names = address::names(&all, &read.iter().cloned().chain(taken).collect(), builder, framework, port);
    names.retain(|name, _| !committed.iter().any(|(known, value)| known == name && address::is_settled(value)));
    names
}

/// `whole`: the top of the workspace that it belongs to.
pub fn needs(project: Project<'_>, whole: Option<&Path>) -> Needs {
    let Project { checkout, dir, builder, framework, start, .. } = project;
    let mut needs = Needs::default();
    let runs = builder.runtime() == "container";
    let example = |dir: &Path| example(checkout, dir, project.dockerfile);
    let mut listed = lines(&example(dir).or_else(|| whole.and_then(example)).unwrap_or_default());
    let mut read = read_by_the_code(checkout, dir, builder);
    needs.address = own_address(project, &listed, &read);
    if framework == Some("Symfony") || listed.is_empty() {
        // Its own defaults, which it reads itself: what is empty there has to come from somewhere.
        listed = lines(&text(checkout, dir, &[".env"]).unwrap_or_default());
        listed.retain(|(name, value)| value.is_empty() || name == "DATABASE_URL");
    }
    let mut random = Vec::new();
    for one in button::asked(checkout, dir).into_iter().filter(|_| runs) {
        if one.random {
            random.push(one.name);
        } else if !listed.iter().any(|(known, _)| *known == one.name) {
            listed.push((one.name, String::new()));
        }
    }
    let named = |name: &str| listed.iter().find(|(known, _)| known == name).map(|(_, value)| value.as_str());
    for (name, kind) in OWN_KEYS.into_iter().filter(|_| runs) {
        if named(name).is_some() || read.contains(name) {
            needs.secrets.insert(name.to_owned(), kind);
        }
    }
    for name in random.into_iter().filter(|name| part_of(name).is_none()) {
        needs.secrets.entry(name).or_insert("hex:32");
    }

    if framework == Some("Strapi") {
        needs.secrets.insert("ENCRYPTION_KEY".to_owned(), "hex:16");
    }
    let mut known = match builder {
        _ if !runs => Known::default(),
        Builder::Php => php::needs(checkout, dir, framework),
        Builder::Python => python::needs(checkout, dir, framework, start),
        Builder::Ruby => ruby::needs(checkout, dir),
        // Its package.json is there for its pages.
        Builder::Dockerfile if ruby::is_rails(checkout, dir) => ruby::needs(checkout, dir),
        _ => match javascript::package(checkout, dir) {
            Some(package) if !matches!(builder, Builder::Go | Builder::Rust) => {
                let mut known = of_a_package(checkout, whole, dir, &package, start);
                if builder == Builder::Dockerfile {
                    // Its package.json may be there for its pages alone.
                    known.speaks.extend(by_its_lists(checkout, dir));
                }
                known
            }
            _ => Known { speaks: by_its_lists(checkout, dir), ..Known::default() },
        },
    };
    needs.secrets.append(&mut known.secrets);
    needs.values.append(&mut known.values);
    read.extend(known.reads.drain(..).map(str::to_owned));

    // Its database: what its example says, else what it has a driver for.
    let all = || listed.iter().map(|(name, value)| (name.as_str(), value.as_str()));
    let own = all().find_map(|(name, value)| match part_of(name)? {
        (None, part) => kind_in(part, value),
        _ => None,
    });
    let main = own.or_else(|| known.speaks.iter().copied().find(|kind| *kind != "redis"));
    // Or what the names beside it speak of: an empty `DATABASE_URL` and a `POSTGRES_PASSWORD`.
    let main = main.or_else(|| all().filter_map(|(name, _)| part_of(name)?.0).find(|kind| *kind != "redis"));
    // Its example lists Redis whether it is used or not.
    let without_redis =
        framework == Some("Laravel") && !all().any(|(name, value)| value == "redis" && !name.starts_with("REDIS_"));
    let mut kinds: BTreeMap<&'static str, Names> = BTreeMap::new();
    let code = read.iter().filter(|name| named(name).is_none()).map(|name| (name.as_str(), ""));
    for (name, value) in all().chain(code).filter(|_| runs) {
        let Some((whose, part)) = part_of(name).or_else(|| by_example(name, value)) else { continue };
        let Some(kind) = whose.or(main).filter(|kind| *kind != "redis" || !without_redis) else { continue };
        let word = value.len() <= 40 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b));
        let part = match part {
            "sslmode" if kind == "postgres" && TLS_WORDS.contains(&value) => WITHOUT_TLS.to_owned(),
            "sslmode" => continue,
            "type" if value.contains("://") => "url".to_owned(),
            // Which word it wants is only known from its example.
            "type" if value.is_empty() || !word => continue,
            "type" => format!("type:{value}"),
            part => part.to_owned(),
        };
        kinds.entry(kind).or_default().insert(name.to_owned(), part);
    }
    // A name for the password alone leads nowhere.
    kinds.retain(|_, names| names.values().any(|part| matches!(part.as_str(), "host" | "url")));
    let in_a_file = kinds.remove("sqlite").is_some();
    if known.at_neon {
        // One of here would not answer it: whoever has one there says where it is.
        let names = kinds.remove("postgres").unwrap_or_default();
        let new = names.into_iter().filter(|(name, part)| part == "url" && named(name).is_none());
        let new: Vec<(String, String)> = new.map(|(name, _)| (name, String::new())).collect();
        listed.extend(new);
        needs.at_neon = true;
    }
    needs.database = kinds.remove("postgres").or_else(|| known.database.then(Names::new));
    if let Some(names) = &mut needs.database {
        names.append(&mut known.names);
        // Every environment with a database has this one.
        names.remove("DATABASE_URL");
        if framework == Some("Strapi") {
            // It takes SQLite where nobody says otherwise.
            names.insert("DATABASE_CLIENT".to_owned(), "type:postgres".to_owned());
        }
        if text(checkout, dir, &["go.mod"]).is_some_and(|its| its.contains("github.com/lib/pq ")) {
            names.insert("PGSSLMODE".to_owned(), WITHOUT_TLS.to_owned());
        }
        needs.tls = insists_on_tls(checkout, dir, whole, builder);
    }
    needs.addons = kinds;
    if runs && needs.database.is_none() {
        let files = known.files.map(|folder| Disk { links: BTreeSet::from([format!("{folder}/")]), ..Disk::default() });
        needs.disk = project.disk(&listed, known.disk.or(files).or_else(|| in_a_file.then(Disk::default)));
    } else if runs {
        needs.disk = known.files.and_then(|folder| project.disk_for_files(folder));
    }
    for name in known.asks {
        if !listed.iter().any(|(known, _)| known == name) {
            listed.push((name.to_owned(), String::new()));
        }
    }
    // A Dockerfile brings what it needs, and says itself when it runs it.
    let keeps = needs.database.is_some() || needs.disk.is_some() || needs.addons.contains_key("mysql");
    needs.release = known.release.filter(|_| keeps && builder != Builder::Dockerfile);

    let taken = |name: &String| {
        let of_a_database = needs.database.iter().chain(needs.addons.values()).any(|names| names.contains_key(name));
        let of_a_file = needs.disk.as_ref().is_some_and(|disk| disk.variables.contains_key(name));
        of_a_database || of_a_file || needs.address.contains_key(name)
    };
    listed.retain(|(name, _)| {
        let given = GIVEN.contains(&name.as_str()) && (name != "DATABASE_URL" || needs.database.is_some());
        // Laravel's own names: its configuration has an answer for each of them.
        let of_laravel =
            matches!(framework, Some("Laravel" | "Statamic")) && OF_LARAVEL.iter().any(|start| name.starts_with(start));
        !given && !of_laravel && !taken(name) && !needs.secrets.contains_key(name) && !needs.values.contains_key(name)
    });
    needs.variables = listed
        .into_iter()
        .take(MAX_ASKED)
        .map(|(name, value)| {
            let shown = !is_private(&name, &value) && !value.chars().any(char::is_control);
            let example = if shown { value.chars().take(MAX_EXAMPLE_CHARS).collect() } else { String::new() };
            Asked { name, example }
        })
        .collect();
    needs
}

/// What a language knows of its frameworks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Known {
    pub secrets: BTreeMap<String, &'static str>,
    /// It works with a PostgreSQL, whatever its code says.
    pub database: bool,
    /// What it has drivers for: then the address that it reads is one of these.
    pub speaks: Vec<&'static str>,
    /// The only one that it has for PostgreSQL speaks to Neon's servers, in a way of their own.
    pub at_neon: bool,
    /// Names beside `DATABASE_URL` that its framework reads by itself, and which part of the address each takes.
    pub names: Names,
    /// The same of its other servers: `REDIS_URL`.
    pub reads: Vec<&'static str>,
    /// What only a person can say, though no example lists it.
    pub asks: Vec<&'static str>,
    pub values: BTreeMap<String, String>,
    pub release: Option<String>,
    /// Where its data lies, when it lies in a file.
    pub disk: Option<Disk>,
    /// The folder in which what visitors send lies, wherever its data does.
    pub files: Option<&'static str>,
}

/// The kinds of database that it has a driver for.
pub fn speaks(drivers: &[(&'static str, &[&str])], has: impl Fn(&str) -> bool) -> Vec<&'static str> {
    drivers.iter().filter(|(_, names)| names.iter().any(|name| has(name))).map(|(kind, _)| *kind).collect()
}

/// The same by the lists of packages that lie there, whatever the language.
fn by_its_lists(checkout: &Checkout, dir: &Path) -> Vec<&'static str> {
    const LISTS: [&str; 10] = [
        "go.mod",
        "Cargo.toml",
        "requirements.txt",
        "pyproject.toml",
        "Pipfile",
        "Gemfile",
        "mix.exs",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    ];
    const DRIVERS: [(&str, &[&str]); 4] = [
        (
            "postgres",
            &[
                "jackc/pgx",
                "lib/pq",
                "pgdriver",
                "postgres",
                "psycopg",
                "asyncpg",
                "gem \"pg\"",
                "gem 'pg'",
                "postgrex",
            ],
        ),
        ("mysql", &["mysql", "mariadb"]),
        ("mongodb", &["mongo"]),
        ("redis", &["redis", "redigo", "redix"]),
    ];
    let lists: String = LISTS.iter().filter_map(|file| text(checkout, dir, &[file])).collect();
    speaks(&DRIVERS, |name| lists.contains(name))
}

/// The schema of Prisma, in one file or in a folder of them.
fn prisma_schema(checkout: &Checkout, dir: &Path) -> Option<String> {
    let files = ["prisma/schema.prisma", "schema.prisma", "prisma/schema/schema.prisma", "src/prisma/schema.prisma"];
    text(checkout, dir, &files).or_else(|| {
        let file = checkout
            .files(dir, ".prisma", 20)
            .into_iter()
            .find(|file| text(checkout, dir, &[file]).is_some_and(|schema| schema.contains("datasource")))?;
        text(checkout, dir, &[&file])
    })
}

/// What brings the tables of a schema of Prisma up to date. Without migrations they follow the schema, and what would
/// lose data is refused.
fn updates_tables(checkout: &Checkout, dir: &Path) -> &'static str {
    let has_migrations = checkout.has_file(dir, "prisma/migrations/migration_lock.toml")
        || !checkout.files(dir, "migration.sql", 1).is_empty();
    if has_migrations { "prisma migrate deploy" } else { "prisma db push" }
}

/// Prisma writes the code of its client, often to a folder that is not in the repository. Its older versions do
/// it when they are installed, the others only when they are told: `None`, when a script does.
pub fn writes_a_client(checkout: &Checkout, dir: &Path, package: &Package) -> Option<String> {
    let schema = prisma_schema(checkout, dir).filter(|_| package.has("prisma"))?;
    let late = package.major("prisma").is_some_and(|major| major >= 7) || schema.contains("output");
    let told = |command| package.says(&["install", "postinstall", "prepare", "prebuild", "build"], command);
    // Queries of its own in `prisma/sql` are compared with the tables. Those of a file can be made for that, in one
    // that does not stay.
    let compares = !checkout.files(&dir.join("prisma/sql"), ".sql", 1).is_empty() && !told("prisma generate --sql");
    let elsewhere = schema.contains("env(") || package.major("prisma").is_some_and(|major| major >= 7);
    if compares && elsewhere && prisma_provider(&schema) == Some("sqlite") {
        return Some(format!("{} && prisma generate --sql", updates_tables(checkout, dir)));
    }
    (late && !told("prisma generate")).then(|| "prisma generate".to_owned())
}

/// `provider = "postgresql"` behind `datasource`.
fn prisma_provider(schema: &str) -> Option<&str> {
    let block = schema.split_once("datasource ")?.1.split('}').next()?;
    let line = block.lines().map(str::trim).find(|line| line.starts_with("provider"))?;
    line.split(['"', '\'']).nth(1)
}

fn of_a_package(
    checkout: &Checkout,
    whole: Option<&Path>,
    dir: &Path,
    package: &Package,
    start: Option<&str>,
) -> Known {
    const DRIVERS: [(&str, &[&str]); 4] = [
        (
            "postgres",
            &[
                "pg",
                "postgres",
                "pg-promise",
                "slonik",
                "@neondatabase/serverless",
                "@vercel/postgres",
                "@prisma/adapter-pg",
                "@auth/pg-adapter",
                "@payloadcms/db-postgres",
                "@databases/pg",
                "@mikro-orm/postgresql",
            ],
        ),
        ("mysql", &["mysql2", "mysql", "mariadb", "@mikro-orm/mysql", "@prisma/adapter-mariadb"]),
        ("mongodb", &["mongoose", "mongodb", "@payloadcms/db-mongodb", "@mikro-orm/mongodb"]),
        ("redis", &["ioredis", "redis", "bullmq", "bull", "connect-redis", "@keyv/redis"]),
    ];
    // Over HTTPS, and to nobody else.
    const OF_NEON: [&str; 3] = ["@neondatabase/serverless", "@vercel/postgres", "@prisma/adapter-neon"];
    let mut known = Known { speaks: speaks(&DRIVERS, |name| package.has(name)), ..Known::default() };
    let own = |command: &str| start.is_some_and(|start| start.contains(command));
    known.at_neon = OF_NEON.iter().any(|name| package.has(name))
        && !DRIVERS[0].1.iter().any(|name| !OF_NEON.contains(name) && package.has(name))
        // Prisma speaks to every PostgreSQL, unless it is told to take that way.
        && (!package.has("@prisma/client") || package.has("@prisma/adapter-neon"));

    if package.has("prisma") || package.has("@prisma/client") {
        // In a workspace the schema often lies in a package of its own: that one brings its tables up to date.
        if let Some(schema) = prisma_schema(checkout, dir) {
            let in_a_file = prisma_provider(&schema) == Some("sqlite");
            if in_a_file {
                let config = text(checkout, dir, &["prisma.config.ts", "prisma.config.js", "prisma.config.mjs"]);
                let folder = if checkout.has_file(dir, "schema.prisma") { "" } else { "prisma" };
                known.disk = Some(disk::of_prisma(&schema, folder, &config.unwrap_or_default()));
            }
            if in_a_file || matches!(prisma_provider(&schema), Some("postgresql" | "postgres" | "mysql")) {
                known.database = !in_a_file && prisma_provider(&schema) != Some("mysql");
                known.release = (!own("prisma migrate") && !own("prisma db push"))
                    .then(|| updates_tables(checkout, dir).to_owned());
            }
        } else if whole.is_some() && known.speaks.is_empty() {
            known.speaks.push("postgres");
        }
    } else if package.has("drizzle-orm") {
        let config = text(checkout, dir, &["drizzle.config.ts", "drizzle.config.js", "drizzle.config.mjs"]);
        let config = config.unwrap_or_default();
        let postgres = ["postgresql", "\"pg\"", "'pg'"].iter().any(|name| config.contains(name));
        known.database |= postgres;
        let in_a_file = ["\"sqlite\"", "'sqlite'"].iter().any(|name| config.contains(name));
        if in_a_file {
            let kind = if package.has("@libsql/client") { "file:" } else { "" };
            known.disk = Some(disk::named_by(&[&config], kind));
        }
        // Many a project does it itself, with the function that Drizzle has for it: at its start, or by a script.
        let itself = [".ts", ".js", ".mjs"].iter().any(|end| {
            let files = checkout.files(dir, end, MAX_FILES);
            files.iter().any(|file| text(checkout, dir, &[file]).is_some_and(|code| code.contains("/migrator")))
        });
        let folder = javascript::setting(&config, "out").unwrap_or_else(|| "drizzle".to_owned());
        let folder = folder.trim_start_matches("./").trim_end_matches('/');
        let has_migrations = checkout.has_file(dir, &format!("{folder}/meta/_journal.json"))
            || !checkout.files(dir, "meta/_journal.json", 1).is_empty()
            // From its version 1 on each has a folder of its own.
            || !checkout.files(&dir.join(folder), "/migration.sql", 1).is_empty();
        let one = postgres || in_a_file || ["\"mysql\"", "'mysql'"].iter().any(|name| config.contains(name));
        if one && has_migrations && !itself && package.has("drizzle-kit") && !own("drizzle-kit") {
            known.release = Some("drizzle-kit migrate".to_owned());
        }
    } else if package.has("@adonisjs/lucid") && !checkout.files(&dir.join("database/migrations"), ".ts", 1).is_empty() {
        known.release = Some("cd build && node ace migration:run --force".to_owned());
    }
    if known.release.is_none() && !package.has("prisma") {
        known.release = package.updates_tables();
    }
    known.database &= !known.at_neon;
    known
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;

    fn of(builder: Builder, framework: Option<&str>, start: Option<&str>, files: &[(&str, &str)]) -> Needs {
        let (_tmp, checkout) = dir(files);
        let dir = checkout.root();
        needs(
            Project {
                checkout: &checkout,
                dir,
                inside: "/app",
                builder,
                framework,
                start,
                dockerfile: None,
                disks: &[],
            },
            None,
        )
    }

    fn keys(needs: &Needs) -> Vec<&str> {
        needs.secrets.keys().map(String::as_str).collect()
    }

    fn asked(needs: &Needs) -> Vec<(&str, &str)> {
        needs.variables.iter().map(|asked| (asked.name.as_str(), asked.example.as_str())).collect()
    }

    #[test]
    fn what_a_button_elsewhere_makes_at_random() {
        let button = r#"{"env": {"SECRET_KEY_BASE": {"generator": "secret"}, "ENCRYPTION_PRIMARY_KEY": {"generator": "secret"},
            "POSTGRES_PASSWORD": {"generator": "secret"}, "SMTP_HOST": {"description": "for mail"}, "MAIL_FROM": {}}}"#;
        let files =
            [("Gemfile", "gem \"sinatra\""), ("app.json", button), (".env.example", "MAIL_FROM=me@example.com")];
        let found = of(Builder::Ruby, None, None, &files);
        let kinds: Vec<(&str, &str)> = found.secrets.iter().map(|(name, kind)| (name.as_str(), *kind)).collect();
        assert_eq!(kinds, [("ENCRYPTION_PRIMARY_KEY", "hex:32"), ("SECRET_KEY_BASE", "hex:32")]);
        assert_eq!(asked(&found), [("MAIL_FROM", "me@example.com"), ("SMTP_HOST", "")]);
        // One whose length is known, because the framework says it, keeps that.
        let rails = "module Shop; class Application < Rails::Application; end; end";
        let found = of(Builder::Ruby, None, None, &[files[0], files[1], ("config/application.rb", rails)]);
        assert_eq!(found.secrets.get("SECRET_KEY_BASE"), Some(&"hex:64"));
    }

    #[test]
    fn a_database_with_tls_only() {
        let package = ("package.json", r#"{"dependencies": {"pg": "8"}}"#);
        let pool = |ssl: &str| format!("new Pool({{ connectionString: process.env.DATABASE_URL, {ssl} }})");
        let (insists, plain) = (pool("ssl: { rejectUnauthorized: false }"), pool("max: 5"));
        let found = of(Builder::Node, None, None, &[package, ("src/db.ts", &insists)]);
        assert_eq!((found.database.is_some(), found.tls), (true, true));
        assert_eq!(serde_json::to_value(&found).unwrap()["tls"], true);
        let found = of(Builder::Node, None, None, &[package, ("src/db.ts", &plain)]);
        assert_eq!((found.database.is_some(), found.tls), (true, false));
        // One without a database asks something else for TLS.
        let found = of(Builder::Node, None, None, &[("package.json", "{}"), ("src/mail.ts", "smtp({ ssl: true })")]);
        assert_eq!((found.database.is_some(), found.tls), (false, false));
        // Its settings, where they are no code.
        let rails = "module Shop; class Application < Rails::Application; end; end";
        let settings = "production:\n  adapter: postgresql\n  url: <%= ENV[\"DATABASE_URL\"] %>\n  sslmode: require\n";
        let lock = "GEM\n  specs:\n    pg (1.6.2)\n    rails (8.1.4)\n";
        let files = [("Gemfile.lock", lock), ("config/application.rb", rails)];
        let found = of(Builder::Ruby, None, None, &[files[0], files[1], ("config/database.yml", settings)]);
        assert_eq!((found.database.is_some(), found.tls), (true, true));
        // The connection is made in a package beside it.
        let (_tmp, checkout) = dir(&[("apps/web/package.json", package.1), ("packages/db/index.ts", &insists)]);
        let web = checkout.root().join("apps/web");
        assert!(insists_on_tls(&checkout, &web, Some(checkout.root()), Builder::Node));
        assert!(!insists_on_tls(&checkout, &web, None, Builder::Node));
    }

    #[test]
    fn the_example_of_an_env_file() {
        let example = "# The shop\nDATABASE_URL=\"postgresql://shop:shop@localhost:5432/shop\"\nJWT_SECRET=change-me\n\
             export SMTP_HOST=smtp.example.com # for mail\nSTRIPE_SECRET_KEY=sk_test_123\nPORT=3000\nNODE_ENV=development\n\
             NEXT_PUBLIC_NAME='My shop'\n#OLD=1\nnot a line\nSMTP_HOST=twice\nCACHE=redis://me:pw@cache:6379\n";
        let found = of(Builder::Node, None, None, &[("package.json", "{}"), (".env.example", example)]);
        assert_eq!(keys(&found), ["JWT_SECRET"]);
        assert_eq!(found.database, Some(Names::new()));
        assert_eq!(
            asked(&found),
            [
                ("SMTP_HOST", "smtp.example.com"),
                ("STRIPE_SECRET_KEY", ""),
                ("NEXT_PUBLIC_NAME", "My shop"),
                ("CACHE", "")
            ]
        );
        // Another database than the one that is there.
        let mysql =
            of(Builder::Node, None, None, &[("package.json", "{}"), (".env.sample", "DATABASE_URL=mysql://a@b/c")]);
        assert_eq!((&mysql.database, asked(&mysql)), (&None, vec![]));
        assert_eq!(names(&mysql.addons["mysql"]), [("DATABASE_URL", "url")]);
        // Files for visitors: nothing of it is there when somebody looks at them.
        let site = of(
            Builder::Vite,
            Some("React"),
            None,
            &[("package.json", "{}"), (".env.example", "VITE_API=https://a\nJWT_SECRET=")],
        );
        assert_eq!(
            (keys(&site), site.database.is_some(), asked(&site)),
            (vec![], false, vec![("VITE_API", "https://a"), ("JWT_SECRET", "")])
        );
    }

    fn names(names: &Names) -> Vec<(&str, &str)> {
        names.iter().map(|(name, part)| (name.as_str(), part.as_str())).collect()
    }

    #[test]
    fn its_own_address() {
        let package = ("package.json", r#"{"dependencies": {"next": "16"}}"#);
        let example =
            "NEXTAUTH_URL=http://localhost:3000\nNEXT_PUBLIC_API=http://localhost:8000\nSITE_URL=http://localhost:3000";
        let code = "export const url = process.env.NEXT_PUBLIC_APP_URL;\nconst shop = process.env.WEBSITE_URL ?? 'https://shop.oxarium.dev';";
        let settled = "SITE_URL=https://www.oxarium.dev\nNEXT_PUBLIC_BASE_URL=http://localhost:3000";
        let files = [package, (".env.example", example), ("src/env.ts", code), (".env.production", settled)];
        let found = of(Builder::Nextjs, Some("Next.js"), None, &files);
        let own = [("NEXTAUTH_URL", "url"), ("NEXT_PUBLIC_APP_URL", "url"), ("NEXT_PUBLIC_BASE_URL", "url")];
        assert_eq!(names(&found.address), own);
        assert_eq!(
            asked(&found),
            [("NEXT_PUBLIC_API", "http://localhost:8000"), ("SITE_URL", "http://localhost:3000")]
        );
        assert_eq!(
            found.sentences()[0],
            "it gets its own address as NEXTAUTH_URL, NEXT_PUBLIC_APP_URL, NEXT_PUBLIC_BASE_URL"
        );
        // The pages of a site know it too.
        let page = ("src/pages/index.astro", "const site = import.meta.env.PUBLIC_SITE_URL;");
        let site = of(Builder::Vite, Some("Astro"), None, &[("package.json", "{}"), page]);
        assert_eq!(names(&site.address), [("PUBLIC_SITE_URL", "url")]);
        let laravel =
            of(Builder::Php, Some("Laravel"), None, &[(".env.example", "APP_URL=http://localhost\nAPP_NAME=a")]);
        assert_eq!((names(&laravel.address), asked(&laravel)), (vec![("APP_URL", "url")], vec![]));
        let symfony = [(".env", "APP_SECRET=\nDEFAULT_URI=http://localhost\nMAILER_DSN=null://null")];
        assert_eq!(names(&of(Builder::Php, Some("Symfony"), None, &symfony).address), [("DEFAULT_URI", "url")]);
    }

    #[test]
    fn an_address_in_parts() {
        let of = |package: &str, example: &str, code: &str| {
            of(
                Builder::Node,
                None,
                None,
                &[("package.json", package), (".env.example", example), ("src/config.ts", code)],
            )
        };
        let pg = r#"{"dependencies": {"typeorm": "1", "pg": "8"}}"#;
        let example = "DB_TYPE=postgres\nDB_HOST=localhost\nDB_PORT=5432\nDB_USERNAME=me\nDB_PASSWORD=me\nDB_NAME=shop\nDB_SCHEMA=public\nLOG=info";
        let found = of(pg, example, "");
        assert_eq!(
            names(found.database.as_ref().unwrap()),
            [
                ("DB_HOST", "host"),
                ("DB_NAME", "name"),
                ("DB_PASSWORD", "password"),
                ("DB_PORT", "port"),
                ("DB_TYPE", "type:postgres"),
                ("DB_USERNAME", "user")
            ]
        );
        assert_eq!(asked(&found), [("DB_SCHEMA", "public"), ("LOG", "info")]);
        // Whatever its example asks for, there is no TLS on the way to it. A word of its own for that is its own affair.
        let tls = "DB_HOST=localhost\nDB_SSLMODE=require\nPG_SSL_MODE=\nPOSTGRES_SSL_MODE=on";
        let found = of(pg, tls, "");
        let wants = [("DB_HOST", "host"), ("DB_SSLMODE", "type:disable"), ("PG_SSL_MODE", "type:disable")];
        assert_eq!(names(found.database.as_ref().unwrap()), wants);
        assert_eq!(asked(&found), [("POSTGRES_SSL_MODE", "on")]);
        // Only the code says so, and which of the two it is, its driver.
        let code = "export default { host: process.env.DB_HOST, pass: process.env.DB_PASS };";
        assert_eq!(names(of(pg, "", code).database.as_ref().unwrap()), [("DB_HOST", "host"), ("DB_PASS", "password")]);
        let mysql =
            of(r#"{"dependencies": {"mysql2": "3", "ioredis": "5"}}"#, "REDIS_HOST=localhost\nREDIS_DB=0", code);
        assert_eq!(mysql.database, None);
        assert_eq!(names(&mysql.addons["mysql"]), [("DB_HOST", "host"), ("DB_PASS", "password")]);
        assert_eq!(
            (names(&mysql.addons["redis"]), asked(&mysql)),
            (vec![("REDIS_HOST", "host")], vec![("REDIS_DB", "0")])
        );
        // The first user of a database is for a compose file.
        let example = "DATABASE_URL=postgres://a@b/c\nDIRECT_URL=postgres://a@b/c\nMONGO_INITDB_ROOT_USERNAME=a";
        let compose = of(pg, example, "");
        assert_eq!(names(compose.database.as_ref().unwrap()), [("DIRECT_URL", "direct_url")]);
        assert_eq!(asked(&compose), [("MONGO_INITDB_ROOT_USERNAME", "a")]);
        // A file beside the code.
        let file = of("{}", "DATABASE_URL=file:./dev.db\nMAIL=a", "");
        let disk = file.disk.as_ref().unwrap();
        assert_eq!((file.database.is_none(), file.addons.len(), asked(&file)), (true, 0, vec![("MAIL", "a")]));
        assert_eq!(
            (disk.path.as_deref(), names(&disk.variables)),
            (Some("/data"), vec![("DATABASE_URL", "file:/data/dev.db")])
        );
        assert_eq!(
            file.sentences()[0],
            "it keeps its data in a file, which needs a disk at /data; DATABASE_URL says where the file is"
        );
        // Any other name, by what its example leads to; not one for tests, or for the copy that Prisma compares with.
        let example = "CELERY_BROKER_URL=redis://localhost:6379/0\nSHADOW_DATABASE_URL=postgres://a@b/c\n\
             ANALYTICS_DSN=postgres://a@b/c\nAPI_URL=https://example.com";
        let found = of(pg, example, "");
        assert_eq!(names(&found.addons["redis"]), [("CELERY_BROKER_URL", "url")]);
        assert_eq!(names(found.database.as_ref().unwrap()), [("ANALYTICS_DSN", "url")]);
        assert_eq!(asked(&found), [("SHADOW_DATABASE_URL", ""), ("API_URL", "https://example.com")]);
        // An empty address, and beside it a name that says whose it is.
        let found = of("{}", "DATABASE_URL=\nPOSTGRES_PASSWORD=\nMEILI_HOST=", "");
        assert_eq!(names(found.database.as_ref().unwrap()), [("POSTGRES_PASSWORD", "password")]);
        assert_eq!(asked(&found), [("MEILI_HOST", "")]);
        // One beside PostgreSQL is for its tests, or for an earlier time.
        assert_eq!(of(pg, "DATABASE_URL=postgres://a@b/c\nOLD=file:./dev.db", "").disk, None);
    }

    #[test]
    fn an_example_with_a_name_of_its_own() {
        for name in ["env-example-relational", ".env.prod.sample", "dotenv.template", ".env-dist"] {
            let found = of(Builder::Node, None, None, &[("package.json", "{}"), (name, "JWT_SECRET=")]);
            assert_eq!(keys(&found), ["JWT_SECRET"], "{name}");
        }
        for name in ["env.example.md", ".env.test.example", "env.sample.ts", "environment.example", ".env"] {
            assert!(!is_an_example(name), "{name}");
        }
        // Of two the one that its Dockerfile takes.
        let (_tmp, checkout) = dir(&[("env-example-document", "A=1"), ("env-example-relational", "B=1")]);
        let takes = Some("COPY env-example-relational .env");
        assert_eq!(example(&checkout, checkout.root(), takes).as_deref(), Some("B=1"));
        assert_eq!(example(&checkout, checkout.root(), None).as_deref(), Some("A=1"));
    }

    #[test]
    fn what_stands_for_an_address_while_it_is_built() {
        let stands = |kind, part| stand_in(kind, part).unwrap_or_default();
        assert_eq!(stands("postgres", "url"), "postgresql://build:build@127.0.0.1:5432/build");
        assert_eq!(stands("redis", "url"), "redis://127.0.0.1:6379");
        assert_eq!((stands("mysql", "port"), stands("mysql", "type:mysql")), ("3306".to_owned(), "mysql".to_owned()));
        assert_eq!(stand_in("sqlite", "url"), None);
    }

    #[test]
    fn what_the_code_reads() {
        let of_code = |package: &str, file: &str, code: &str| {
            of(Builder::Node, None, None, &[("package.json", package), (file, code)])
        };
        let code = "const secret = process.env.SESSION_SECRET;\nconst AUTH_SECRET = 'fixed';\nconst stripe = process.env.STRIPE_SECRET_KEY;";
        assert_eq!(keys(&of_code("{}", "index.js", code)), ["SESSION_SECRET"]);
        assert_eq!(keys(&of_code("{}", "src/env.ts", "  JWT_SECRET: z.string().min(32),")), ["JWT_SECRET"]);
        let reads = "const pool = new Pool({ connectionString: process.env.DATABASE_URL });";
        assert!(of_code(r#"{"dependencies": {"pg": "8"}}"#, "db.js", reads).database.is_some());
        // Whose driver is for something else.
        let mysql = of_code(r#"{"dependencies": {"mysql2": "3"}}"#, "db.js", reads);
        assert_eq!((mysql.database, names(&mysql.addons["mysql"])), (None, vec![("DATABASE_URL", "url")]));
        assert_eq!(of_code(r#"{"dependencies": {"pg": "8"}}"#, "db.js", "new Pool({ host: 'db' })").database, None);
        let python = "import os\nSECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', 'no')\n";
        assert_eq!(
            keys(&of(Builder::Python, Some("Django"), None, &[("shop/settings.py", python)])),
            ["DJANGO_SECRET_KEY"]
        );
        let go = [
            ("go.mod", "require github.com/jackc/pgx/v5 v5.7"),
            ("main.go", "pgx.Connect(ctx, os.Getenv(\"DATABASE_URL\"))"),
        ];
        assert_eq!(of(Builder::Go, None, None, &go).database, Some(Names::new()));
        // One that asks for TLS where nobody says anything, also behind a tool for migrations or in a Dockerfile.
        let pq = [("go.mod", "require (\n\tgithub.com/lib/pq v1.12.3 // indirect\n)"), go[1]];
        for builder in [Builder::Go, Builder::Dockerfile] {
            assert_eq!(names(of(builder, None, None, &pq).database.as_ref().unwrap()), [("PGSSLMODE", "type:disable")]);
        }
    }

    #[test]
    fn a_dockerfile_of_its_own() {
        let files = [
            ("package.json", r#"{"dependencies": {"next": "16", "pg": "8"}}"#),
            ("src/lib/keys.ts", "export const secret = process.env.APP_SECRET || process.env.DATABASE_URL;"),
        ];
        let found = of(Builder::Dockerfile, None, None, &files);
        assert_eq!((keys(&found), found.database.as_ref()), (vec!["APP_SECRET"], Some(&Names::new())));
        // What it leaves empty in the `.env` that belongs to its code.
        let defaults = "OPENAI_KEY=#yours\nMONGODB_URL=# or none\nMONGODB_NAME=chat\nTITLE=Chat\nCOLOR=a #b";
        let found = of(Builder::Dockerfile, None, None, &[("package.json", "{}"), (".env", defaults)]);
        assert_eq!(names(&found.addons["mongodb"]), [("MONGODB_URL", "url")]);
        assert_eq!(asked(&found), [("OPENAI_KEY", "")]);
        let ruby = [("Gemfile", "gem 'rails'\ngem 'mysql2'"), ("config/shop.rb", "url = ENV['DATABASE_URL'] # env")];
        let found = of(Builder::Dockerfile, None, None, &ruby);
        assert_eq!(names(&found.addons["mysql"]), [("DATABASE_URL", "url")]);
    }

    #[test]
    fn a_driver_for_neon_only() {
        let code = ("db.ts", "const sql = neon(process.env.POSTGRES_URL!);\nconst other = process.env.DATABASE_URL;");
        let found = |package: &str| of(Builder::Nextjs, Some("Next.js"), None, &[("package.json", package), code]);
        let only = found(r#"{"dependencies": {"@neondatabase/serverless": "1", "drizzle-orm": "0.45"}}"#);
        assert!(only.database.is_none() && only.addons.is_empty());
        assert_eq!(asked(&only), [("DATABASE_URL", ""), ("POSTGRES_URL", "")]);
        assert!(only.sentences().iter().any(|line| line.contains("at Neon only")));
        // With another one beside it that one is taken.
        let both = found(r#"{"dependencies": {"@neondatabase/serverless": "1", "pg": "8"}}"#);
        assert_eq!(both.database.as_ref().map(BTreeMap::len), Some(1));
        assert!(!both.at_neon && both.variables.is_empty());
    }

    #[test]
    fn variables_that_the_code_names() {
        let (_tmp, checkout) = dir(&[
            ("lib/pay.ts", "export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!)"),
            ("lib/notes.md", "RESEND_API_KEY"),
            ("node_modules/x/index.js", "process.env.AWS_SECRET"),
            ("page.svelte", "import { MAIL_KEY } from '$env/static/private'"),
        ]);
        let names = ["AWS_SECRET", "MAIL_KEY", "RESEND_API_KEY", "STRIPE_SECRET", "STRIPE_SECRET_KEY"];
        let names: Vec<String> = names.map(str::to_owned).to_vec();
        let found = |builder| named_in(&checkout, checkout.root(), builder, &names);
        assert_eq!(found(Builder::Nextjs), ["MAIL_KEY", "STRIPE_SECRET_KEY"]);
        assert!(found(Builder::Go).is_empty());
    }

    #[test]
    fn frameworks_with_tables() {
        let release = |needs: Needs| (needs.database.is_some(), needs.release);
        let some = |text: &str| Some(text.to_owned());
        let laravel = of(
            Builder::Php,
            Some("Laravel"),
            Some("serve"),
            &[
                ("artisan", ""),
                ("database/migrations/a.php", ""),
                (".env.example", "APP_KEY=\nDB_HOST=\nMAIL_FROM=a@example.com\nMIDTRANS_KEY="),
            ],
        );
        assert_eq!((keys(&laravel), asked(&laravel)), (vec!["APP_KEY"], vec![("MIDTRANS_KEY", "")]));
        assert!(laravel.addons.is_empty());
        assert_eq!(release(laravel), (true, some("php artisan migrate --force")));
        // One that knows no other database than MySQL.
        let files = [
            ("artisan", ""),
            ("app/Config/database.php", "'connections' => ['mysql' => ['driver' => 'mysql']]"),
            ("database/migrations/a.php", ""),
            (".env.example", "DB_HOST=localhost\nDB_DATABASE=wiki"),
        ];
        let wiki = of(Builder::Php, Some("Laravel"), Some("serve"), &files);
        assert_eq!(names(&wiki.addons["mysql"]), [("DB_DATABASE", "name"), ("DB_HOST", "host")]);
        assert_eq!(release(wiki), (false, some("php artisan migrate --force")));
        // It runs with PostgreSQL as well; whoever needs the other one adds it.
        let example =
            "DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PASSWORD=\nREDIS_HOST=127.0.0.1\nQUEUE_CONNECTION=redis";
        let older = of(Builder::Php, Some("Laravel"), Some("serve"), &[("artisan", ""), (".env.example", example)]);
        assert_eq!((older.database, names(&older.addons["redis"])), (Some(Names::new()), vec![("REDIS_HOST", "host")]));
        assert_eq!(
            names(&older.addons["mysql"]),
            [("DB_CONNECTION", "type:mysql"), ("DB_HOST", "host"), ("DB_PASSWORD", "password")]
        );
        // Its recipe has moved them.
        for folder in ["migrations", "src/Migrations"] {
            let file = format!("{folder}/Version1.php");
            let files = [(".env", "APP_SECRET=\nDATABASE_URL=\"postgresql://app@127.0.0.1/app\""), (file.as_str(), "")];
            let symfony = of(Builder::Php, Some("Symfony"), Some("serve"), &files);
            assert_eq!(keys(&symfony), ["APP_SECRET"]);
            let command = "php bin/console doctrine:migrations:migrate --no-interaction --allow-no-migration";
            assert_eq!(release(symfony), (true, some(command)));
        }
        let django = of(Builder::Python, Some("Django"), None, &[("requirements.txt", "Django")]);
        assert_eq!(release(django), (true, some("python manage.py migrate --noinput")));
        let elsewhere = of(Builder::Python, Some("Django"), None, &[("requirements.txt", "Django\nmysqlclient")]);
        assert_eq!(release(elsewhere), (false, None));
        let flask = [
            ("requirements.txt", "flask\nflask-migrate\npsycopg2"),
            ("migrations/env.py", "current_app"),
            ("shop.py", "URI = os.environ['DATABASE_URL']"),
        ];
        assert_eq!(
            release(of(Builder::Python, Some("Flask"), Some("gunicorn 'shop:app' --bind 0.0.0.0:$PORT"), &flask)),
            (true, some("flask --app 'shop:app' db upgrade"))
        );
    }

    #[test]
    fn prisma_and_drizzle() {
        let of = |package: &str, start: Option<&str>, files: &[(&str, &str)]| {
            let mut all = vec![("package.json", package)];
            all.extend_from_slice(files);
            let needs = of(Builder::Node, None, start, &all);
            (needs.database.is_some(), needs.release, needs.disk.is_some())
        };
        let some = |text: &str| Some(text.to_owned());
        let prisma = r#"{"dependencies": {"@prisma/client": "7"}, "devDependencies": {"prisma": "7"}}"#;
        let schema = |provider: &str| {
            format!(
                "generator client {{\n  provider = \"prisma-client\"\n}}\ndatasource db {{\n  provider = \"{provider}\"\n}}\n"
            )
        };
        let postgres = schema("postgresql");
        assert_eq!(of(prisma, None, &[("prisma/schema.prisma", &postgres)]), (true, some("prisma db push"), false));
        let migrated = [("prisma/schema.prisma", postgres.as_str()), ("prisma/migrations/1_init/migration.sql", "")];
        assert_eq!(of(prisma, None, &migrated), (true, some("prisma migrate deploy"), false));
        assert_eq!(of(prisma, Some("prisma migrate deploy && node a.js"), &migrated), (true, None, false));
        // Its tables are in that file: who makes them, the plan says.
        let push = some("prisma db push");
        assert_eq!(of(prisma, None, &[("prisma/schema.prisma", &schema("sqlite"))]), (false, push, true));
        assert_eq!(of(prisma, None, &[("prisma/schema.prisma", &schema("mysql"))]), (false, None, false));

        let drizzle =
            r#"{"dependencies": {"drizzle-orm": "0.45", "pg": "8"}, "devDependencies": {"drizzle-kit": "0.31"}}"#;
        let config = ("drizzle.config.ts", "export default defineConfig({ dialect: 'postgresql' })");
        let journal = ("drizzle/meta/_journal.json", "{}");
        assert_eq!(of(drizzle, None, &[config, journal]), (true, some("drizzle-kit migrate"), false));
        assert_eq!(of(drizzle, None, &[config]), (true, None, false));
        // Where the configuration says, however deep that is; from its version 1 on each has a folder of its own.
        let config_of = |out: &str| format!("defineConfig({{\n  dialect: 'postgresql',\n  out: '{out}',\n}})");
        let (deep, new) = (config_of("./src/lib/db/migrations"), config_of("./src/db/drizzle"));
        let journal_of = ("src/lib/db/migrations/meta/_journal.json", "{}");
        let migrated = (true, some("drizzle-kit migrate"), false);
        assert_eq!(of(drizzle, None, &[("drizzle.config.ts", &deep), journal_of]), migrated);
        let one = ("src/db/drizzle/20261201_first/migration.sql", "");
        assert_eq!(of(drizzle, None, &[("drizzle.config.ts", &new), one]), migrated);
        let itself = ("src/db.ts", "import { migrate } from 'drizzle-orm/node-postgres/migrator';");
        assert_eq!(of(drizzle, None, &[config, journal, itself]), (true, None, false));
        assert_eq!(of(r#"{"dependencies": {"better-sqlite3": "12"}}"#, None, &[]), (false, None, true));
        let config = ("drizzle.config.ts", "defineConfig({ dialect: 'sqlite' })");
        assert_eq!(of(drizzle, None, &[config, journal]), (false, some("drizzle-kit migrate"), true));
    }

    /// Without an example the variable stands where the address is asked for.
    #[test]
    fn where_the_file_is_said() {
        let of = |package: &str, files: &[(&str, &str)]| {
            let mut all = vec![("package.json", package)];
            all.extend_from_slice(files);
            let disk = of(Builder::Node, None, None, &all).disk.unwrap();
            disk.variables.into_iter().next().map(|(name, value)| format!("{name}={value}"))
        };
        let prisma = r#"{"devDependencies": {"prisma": "7"}}"#;
        let old = "datasource db {\n  provider = \"sqlite\"\n  url      = env(\"DB_FILE\")\n}";
        let new = "datasource db {\n  provider = \"sqlite\"\n}";
        let new = &*format!("{new}\nmodel Link {{\n  url String @unique\n}}");
        let config = "export default defineConfig({ datasource: {\n  url: process.env[\"DATABASE_URL\"],\n} })";
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(of(prisma, &[("prisma/schema.prisma", old)]), some("DB_FILE=file:/data/app.db"));
        let files = [("prisma/schema.prisma", new), ("prisma.config.ts", config)];
        assert_eq!(of(prisma, &files), some("DATABASE_URL=file:/data/app.db"));
        assert_eq!(of(prisma, &[("prisma/schema.prisma", new)]), None);
        let config = "defineConfig({\n  dialect: 'sqlite',\n  dbCredentials: { url: process.env.DB_FILE_NAME! },\n})";
        let drizzle = |driver: &str| format!(r#"{{"dependencies": {{"drizzle-orm": "0.45", "{driver}": "1"}}}}"#);
        let files = [("drizzle.config.ts", config)];
        assert_eq!(of(&drizzle("@libsql/client"), &files), some("DB_FILE_NAME=file:/data/app.db"));
        assert_eq!(of(&drizzle("better-sqlite3"), &files), some("DB_FILE_NAME=/data/app.db"));
    }
}
