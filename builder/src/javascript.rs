//! Everything with a `package.json`: its framework, its package manager, the
//! Node.js it asks for, and how it starts on a server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::command::{begins, parts, program};
use crate::detect::{Builder, Found, text};
use crate::paths::Checkout;

const MAX_PACKAGE_BYTES: u64 = 1024 * 1024;
/// Files of one kind that are looked through.
const MAX_CODE: usize = 300;

/// `package.json`, as far as the builder reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Package {
    pub name: Option<String>,
    /// It is the top of several packages.
    workspaces: bool,
    /// Where they lie, as it says: `apps/*`.
    members: Vec<String>,
    /// It is there for others: they import it.
    imported: bool,
    /// What it runs with, and the version it names.
    needs: BTreeMap<String, String>,
    /// What it is developed with.
    tools: BTreeMap<String, String>,
    /// Without the empty ones.
    scripts: BTreeMap<String, String>,
    main: Option<String>,
    /// `packageManager`, else that of `devEngines`.
    manager: Option<String>,
    /// `volta.node`, else `engines.node`, else that of `devEngines`.
    node: Option<String>,
}

/// Reads `<dir>/package.json`; `None` when there is none or it is not JSON.
pub fn package(checkout: &Checkout, dir: &Path) -> Option<Package> {
    let bytes = checkout.read(dir, "package.json", MAX_PACKAGE_BYTES).ok()??;
    let json: Value = serde_json::from_slice(&bytes).ok()?;
    let strings = |section: &str| -> BTreeMap<String, String> {
        let entries = json.get(section).and_then(Value::as_object).into_iter().flatten();
        entries
            .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.trim().to_owned())))
            .filter(|(_, value)| !value.is_empty())
            .collect()
    };
    let one = |path: &str| json.pointer(path).and_then(Value::as_str).map(|s| s.trim().to_owned());
    let members = json.pointer("/workspaces/packages").or_else(|| json.get("workspaces")).and_then(Value::as_array);
    Some(Package {
        name: one("/name"),
        workspaces: json.get("workspaces").is_some(),
        members: members.into_iter().flatten().filter_map(|path| path.as_str().map(str::to_owned)).collect(),
        imported: ["exports", "types", "typings"].iter().any(|key| json.get(key).is_some()),
        needs: strings("dependencies"),
        tools: strings("devDependencies"),
        scripts: strings("scripts"),
        main: one("/main"),
        manager: one("/packageManager").or_else(|| {
            let (name, version) = (one("/devEngines/packageManager/name")?, one("/devEngines/packageManager/version"));
            // A range here, and mostly one version: of a range its first number.
            let version = version.unwrap_or_default();
            let first = || first_number(&version).map(|major| major.to_string());
            let version = plain_version(&version).map(str::to_owned).or_else(first).unwrap_or_default();
            Some(format!("{name}@{version}"))
        }),
        node: one("/volta/node").or_else(|| one("/engines/node")).or_else(|| one("/devEngines/runtime/version")),
    })
}

impl Package {
    fn version(&self, name: &str) -> Option<&str> {
        self.needs.get(name).or_else(|| self.tools.get(name)).map(String::as_str)
    }

    pub fn has(&self, name: &str) -> bool {
        self.version(name).is_some()
    }

    /// The first number of the version it names: `^7.1` is 7.
    pub fn major(&self, name: &str) -> Option<u32> {
        first_number(self.version(name)?)
    }

    pub fn script(&self, name: &str) -> Option<&str> {
        self.scripts.get(name).map(String::as_str)
    }

    /// Whether it has a `build` script.
    pub fn builds(&self) -> bool {
        self.script("build").is_some()
    }

    /// It has nothing to build itself, and names packages below it that may.
    pub fn builds_below(&self) -> bool {
        self.workspaces && !self.builds()
    }

    /// Whether the last that its build does is the build of other packages: `turbo run build`, `pnpm -r build`.
    fn builds_others(&self) -> bool {
        let mut all = Vec::new();
        flat(self, self.script("build").unwrap_or_default(), "", 0, &mut all);
        let Some(last) = all.last() else { return false };
        let mut words = program(without_runner(last)).split_whitespace();
        let of_packages: &[&str] = match words.next().unwrap_or_default() {
            "turbo" | "nx" | "lerna" | "moon" | "rush" => return true,
            "npm" => &["-w", "-ws", "--workspace", "--workspaces"],
            "pnpm" => &["-r", "-F", "--recursive", "--filter"],
            "yarn" => &["workspace", "workspaces"],
            "bun" => &["-F", "--filter", "--workspaces"],
            _ => return false,
        };
        words.any(|word| of_packages.contains(&word.split('=').next().unwrap_or(word)))
    }

    /// Whether it is there for others: it says so, or one of these needs it.
    pub fn is_for(&self, others: &[Self]) -> bool {
        self.imported || self.name.as_ref().is_some_and(|name| others.iter().any(|other| other.has(name)))
    }
}

/// The folders whose folders are the packages of the workspace in `dir`, as it says: `apps` of `apps/*`.
pub fn folders(checkout: &Checkout, dir: &Path) -> Vec<String> {
    let mut members = package(checkout, dir).map(|package| package.members).unwrap_or_default();
    // Of this file no more than its lists: `  - "apps/*"`.
    let listed = text(checkout, dir, &["pnpm-workspace.yaml"]).unwrap_or_default();
    members.extend(listed.lines().filter_map(|line| Some(line.trim().strip_prefix("- ")?.to_owned())));
    let folder = |member: &String| {
        let member = member.split(" #").next().unwrap_or_default().trim().trim_matches(['"', '\'']);
        let folder = member.trim_start_matches("./").trim_end_matches(['*', '/']);
        let is_one = member.ends_with('*') && !folder.contains(['*', '!']) && crate::paths::is_contained(folder);
        is_one.then(|| folder.to_owned())
    };
    members.iter().filter_map(folder).collect()
}

/// The workspace that the package in `dir` belongs to, when that is a
/// directory above it.
pub fn workspace(checkout: &Checkout, dir: &Path) -> Option<PathBuf> {
    let above = dir.ancestors().skip(1).take_while(|above| above.starts_with(checkout.root()));
    let mut above = above.filter(|above| {
        checkout.has_file(above, "pnpm-workspace.yaml") || package(checkout, above).is_some_and(|p| p.workspaces)
    });
    above.next().map(Path::to_path_buf)
}

fn first_number(text: &str) -> Option<u32> {
    let digits = text.trim_start_matches(|c: char| !c.is_ascii_digit());
    digits.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

// ---------------------------------------------------------------------------
// Start scripts
// ---------------------------------------------------------------------------

/// Commands for the own computer: they build again with every change.
const DEVELOPMENT: [&str; 27] = [
    "browser-sync",
    "gulp",
    "grunt",
    "live-server",
    "lite-server",
    "parcel",
    "concurrently",
    "turbo",
    "nx",
    "lerna",
    "vite",
    "ng serve",
    "ng s",
    "react-scripts start",
    "next dev",
    "nuxt dev",
    "nuxi dev",
    "nuxt preview",
    "nuxi preview",
    "astro",
    "docusaurus",
    "gatsby",
    "webpack serve",
    "webpack-dev-server",
    "vue-cli-service serve",
    "nest start",
    "expo start",
];

/// Commands that build: on the server that is done before the start.
const BUILDING: [&str; 18] = [
    "gulp build",
    "grunt build",
    "parcel build",
    "tsc",
    "tsup",
    "swc",
    "babel",
    "webpack",
    "rollup",
    "esbuild",
    "vite build",
    "next build",
    "nest build",
    "nuxt build",
    "nuxi build",
    "astro build",
    "react-scripts build",
    "prisma generate",
];

/// What brings the tables of a database up to date. A build has no database,
/// and a start would do it each time that the app wakes up: it is done once, before the release.
/// By the program, or the beginning of its name, and what it is told.
const TABLES: [(&str, &[&str]); 12] = [
    ("prisma", &["migrate", "deploy"]),
    ("prisma", &["db", "push"]),
    ("drizzle-kit", &["migrate"]),
    ("drizzle-kit", &["push"]),
    ("typeorm", &["migration:run"]),
    ("knex", &["migrate:latest"]),
    ("kysely", &["migrate:latest"]),
    ("sequelize", &["db:migrate"]),
    ("node-pg-migrate", &["up"]),
    ("mikro-orm", &["migration:up"]),
    ("payload", &["migrate"]),
    ("ace", &["migration:run"]),
];
/// The names of a program that a project has for it: `tsx lib/db/migrate`.
const MIGRATES: [&str; 8] =
    ["migrate", "migration", "migrations", "migrator", "run-migrations", "runMigrations", "db-migrate", "migrate-db"];
/// Scripts that nothing calls but the one who brings a new version, those for a server first.
const FOR_A_RELEASE: [&str; 14] = [
    "db:migrate:deploy",
    "db:migrate:prod",
    "db:deploy",
    "migrate:deploy",
    "migrate:prod",
    "migration:run:prod",
    "db:migrate",
    "migrate",
    "migrate:latest",
    "migrate:up",
    "migration:run",
    "migrations:run",
    "db:migration:run",
    "db:migrations:run",
];

/// `npx prisma` is `prisma` here: the programs of the packages are on the path. And `dotenv -- next start` is
/// `next start`: the variables of a server are there without a file.
fn without_runner(mut part: &str) -> &str {
    const RUNNERS: [&str; 8] =
        ["npx --yes ", "npx -y ", "npx ", "bunx ", "pnpm exec ", "pnpm dlx ", "yarn exec ", "npm exec -- "];
    let reads_a_file = |tool: &str| begins(tool, "dotenv") || begins(tool, "dotenvx run");
    loop {
        let behind = || part.split_once(" -- ").filter(|(tool, _)| reads_a_file(tool)).map(|(_, rest)| rest);
        match RUNNERS.iter().find_map(|runner| part.strip_prefix(runner)).or_else(behind) {
            Some(rest) => part = rest.trim_start(),
            None => return part,
        }
    }
}

fn is_for_tables(part: &str) -> bool {
    let words: Vec<&str> = program(without_runner(part)).split_whitespace().collect();
    // `typeorm-ts-node-commonjs`, `./node_modules/typeorm/cli.js`
    let is = |word: &str, tool: &str| {
        word.split('/').any(|name| name.strip_prefix(tool).is_some_and(|rest| rest.is_empty() || rest.starts_with('-')))
    };
    let told = |(tool, told): &(&str, &[&str])| {
        let at = words.iter().position(|word| is(word, tool));
        at.is_some_and(|at| told.iter().all(|word| words[at + 1..].contains(word)))
    };
    let runs = ["node", "tsx", "ts-node", "bun", "vite-node", "jiti", "esno"];
    let own = |word: &&str| {
        let file = word.rsplit('/').next().unwrap_or(word);
        !word.starts_with('-') && MIGRATES.contains(&file.split('.').next().unwrap_or(file))
    };
    TABLES.iter().any(told) || (words.first().is_some_and(|first| runs.contains(first)) && words.iter().any(own))
}

/// Servers that a start script often fetches with `npx`: these are there before it starts.
const FETCHED: [(&str, &str); 5] = [
    ("serve", "serve@14"),
    ("http-server", "http-server@14"),
    ("json-server", "json-server@0.17"),
    ("srvx", "srvx@1"),
    ("tsx", "tsx@4"),
];

/// `serve -s dist`: the folder that is served, and whether its routes are in the browser.
fn served_folder(command: &str) -> Option<(String, bool)> {
    let mut words = command.split_whitespace();
    if !matches!(words.next()?.split('@').next(), Some("serve")) {
        return None;
    }
    let (mut folder, mut spa) = (".", false);
    while let Some(word) = words.next() {
        match word {
            "-s" | "--single" => spa = true,
            "-l" | "--listen" | "-p" | "--port" => {
                words.next();
            }
            "-n" | "--no-clipboard" | "-L" | "--no-request-logging" | "-C" | "--cors" => {}
            word if word.starts_with('-') || word.contains(['$', '"', '\'', '`']) => return None,
            word => folder = word,
        }
    }
    let folder = folder.trim_start_matches("./").trim_end_matches('/');
    (folder != "." && crate::paths::is_contained(folder)).then(|| (folder.to_owned(), spa))
}

/// What a start script does on a server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Start {
    /// What it builds first.
    build: Vec<String>,
    /// What it does to the tables of its database.
    tables: Vec<String>,
    command: Vec<String>,
}

impl Start {
    fn release(&self) -> Option<String> {
        (!self.tables.is_empty()).then(|| self.tables.join(" && "))
    }
}

/// `npm run x`, `yarn x` and so on: the name of the script and what it is given.
fn names_script<'a>(package: &Package, part: &'a str) -> Option<(&'a str, &'a str)> {
    let (manager, rest) = part.split_once(' ')?;
    let rest = rest.trim_start();
    let rest = match manager {
        "npm" if begins(rest, "start") => rest,
        "npm" => rest.strip_prefix("run-script ").or_else(|| rest.strip_prefix("run "))?.trim_start(),
        "yarn" | "pnpm" | "bun" => rest.strip_prefix("run ").unwrap_or(rest).trim_start(),
        _ => return None,
    };
    let (name, given) = rest.split_once(' ').unwrap_or((rest, ""));
    let given = given.trim();
    package.script(name)?;
    Some((name, given.strip_prefix("-- ").unwrap_or(given)))
}

/// `run-s db:migrate build:next`: the scripts that run one after another.
fn in_turn<'a>(package: &Package, part: &'a str) -> Option<Vec<&'a str>> {
    let mut words = part.split_whitespace();
    let tool = words.next()?;
    let (flags, names): (Vec<&str>, Vec<&str>) = words.partition(|word| word.starts_with('-'));
    let in_turn = tool == "run-s" || (tool == "npm-run-all" && !flags.iter().any(|flag| flag.contains('p')));
    // `build:*` runs them in the order of the file, which is not known here.
    (in_turn && !names.is_empty() && names.iter().all(|name| package.script(name).is_some())).then_some(names)
}

/// The parts of a script, those of the scripts that it names in their place.
/// `but`: a script that is left out.
fn flat(package: &Package, command: &str, but: &str, depth: u8, all: &mut Vec<String>) {
    for part in parts(command) {
        if let Some(names) = in_turn(package, part).filter(|_| depth < 5) {
            for script in names.into_iter().filter(|name| *name != but).filter_map(|name| package.script(name)) {
                flat(package, script, but, depth + 1, all);
            }
            continue;
        }
        match names_script(package, part) {
            Some((name, _)) if name == but => {}
            Some((name, given)) if depth < 5 => {
                let script = package.script(name).unwrap_or_default();
                let whole = if given.is_empty() { script.to_owned() } else { format!("{script} {given}") };
                flat(package, &whole, but, depth + 1, all);
            }
            _ => all.push(part.to_owned()),
        }
    }
}

/// A start script as a server runs it: no npm stands between the server and
/// the signal to stop, and what is done once is taken out.
fn unfold(package: &Package, command: &str, start: &mut Start) {
    let mut all = Vec::new();
    flat(package, command, "build", 0, &mut all);
    for part in &all {
        let bare = without_runner(part);
        let is_one_of = |list: &[&str]| list.iter().any(|words| begins(program(bare), words));
        // `webpack` builds, `webpack serve` is for the own computer; `vite` the other way round.
        let builds = is_one_of(&BUILDING)
            && !["webpack serve", "tsc --watch", "tsc -w"].iter().any(|w| begins(program(bare), w));
        let list = match (is_for_tables(bare), builds) {
            (true, _) => &mut start.tables,
            (_, true) => &mut start.build,
            _ => &mut start.command,
        };
        list.push(bare.to_owned());
    }
}

impl Package {
    /// How the server starts by its scripts. `None`: they only say how it is developed.
    fn started_by(&self, scripts: &[&str]) -> Option<Start> {
        scripts.iter().filter_map(|name| Some((name, self.script(name)?))).find_map(|(name, command)| {
            let mut start = Start::default();
            // npm runs the one before by itself.
            unfold(self, self.script(&format!("pre{name}")).unwrap_or_default(), &mut start);
            unfold(self, command, &mut start);
            if let Some(last) = start.command.last_mut()
                && let Some(rest) = last.strip_prefix("nodemon ")
            {
                *last = format!("node {rest}");
            }
            let development = |part: &String| {
                let program = program(part);
                DEVELOPMENT.iter().any(|words| begins(program, words))
                    || program.contains(" --watch")
                    || begins(program, "nodemon")
            };
            (!start.command.is_empty() && !start.command.iter().any(development)).then_some(start)
        })
    }

    /// What a script does that the command names, with the scripts that this one names in their places. `None`: it
    /// names none.
    pub fn script_of(&self, command: &str) -> Option<Vec<String>> {
        names_script(self, command)?;
        let mut all = Vec::new();
        flat(self, command, "", 0, &mut all);
        Some(all)
    }

    /// Whether one of these scripts, or one that it names, runs this.
    pub fn says(&self, scripts: &[&str], command: &str) -> bool {
        let mut all = Vec::new();
        for script in scripts.iter().filter_map(|name| self.script(name)) {
            flat(self, script, "", 0, &mut all);
        }
        all.iter().any(|part| part.contains(command))
    }

    /// The build without what it does to the tables of a database, and that by
    /// itself. `None`: it leaves them alone.
    pub fn build_apart(&self) -> Option<(String, String)> {
        let mut all = Vec::new();
        for script in ["prebuild", "build", "postbuild"].iter().filter_map(|name| self.script(name)) {
            flat(self, script, "", 0, &mut all);
        }
        let (tables, rest): (Vec<&str>, Vec<&str>) =
            all.iter().map(String::as_str).partition(|part| is_for_tables(part));
        let tables: Vec<&str> = tables.into_iter().map(without_runner).collect();
        let rest = if rest.is_empty() { "true".to_owned() } else { rest.join(" && ") };
        (!tables.is_empty()).then(|| (rest, tables.join(" && ")))
    }

    /// What brings its tables up to date, by a script that neither its build nor its start names.
    pub fn updates_tables(&self) -> Option<String> {
        FOR_A_RELEASE.iter().filter_map(|name| self.script(name)).find_map(|script| {
            let mut all = Vec::new();
            flat(self, script, "", 0, &mut all);
            let parts: Vec<&str> = all.iter().map(|part| without_runner(part)).collect();
            (!parts.is_empty() && parts.iter().all(|part| is_for_tables(part))).then(|| parts.join(" && "))
        })
    }

    /// Whether the command needs what is installed for development only.
    pub fn starts_with_tools(&self, command: &str) -> bool {
        command.split_whitespace().any(|word| {
            let word = word.trim_matches(['"', '\'']);
            let mut names = word.split('/');
            let package = match names.next() {
                Some(scope) if scope.starts_with('@') => format!("{scope}/{}", names.next().unwrap_or_default()),
                Some(name) => name.to_owned(),
                None => return false,
            };
            let tool = |name: &str| self.tools.contains_key(name) && !self.needs.contains_key(name);
            tool(&package) || tool(&format!("{package}-cli"))
        })
    }
}

// ---------------------------------------------------------------------------
// Tools: the package manager and Node.js
// ---------------------------------------------------------------------------

/// What builds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tools {
    /// The Node.js release line.
    pub node: u32,
    /// `npm`, `pnpm`, `yarn` or `bun`.
    pub manager: &'static str,
    /// What npm installs to have that manager; empty: it is there.
    pub manager_package: String,
    /// Packages of the system that it needs.
    pub system: &'static str,
    /// The server starts with something that is installed for development.
    pub all_packages: bool,
    /// In a workspace: what builds the app and the packages it stands on.
    pub build_with: Option<String>,
}

/// The release lines with security fixes; the first is taken where nothing is asked for.
const NODES: [(u32, u32, u32); 3] = [(24, 24, 0), (22, 24, 0), (26, 15, 1)];

/// One version of a range, `None` where it says nothing (`20`, `20.x`).
type Partial = (u32, Option<u32>, Option<u32>);

fn partial(text: &str) -> Option<Option<Partial>> {
    let text = text.trim_start_matches(['v', '=']);
    let text = text.split(['-', '+']).next()?;
    let mut numbers = text.split('.').map(|n| match n {
        "x" | "X" | "*" | "" => Some(None),
        n => n.parse::<u32>().ok().map(Some),
    });
    let major = numbers.next()??;
    let (minor, patch) = (numbers.next().unwrap_or(Some(None))?, numbers.next().unwrap_or(Some(None))?);
    Some(major.map(|major| (major, minor, minor.and(patch))))
}

/// Whether a version is in a range as npm writes it. `None`: it cannot be read.
fn within(range: &str, version: (u32, u32, u32)) -> Option<bool> {
    let mut any = false;
    for choice in range.split("||") {
        let choice = match choice.split_once(" - ") {
            Some((from, to)) => format!(">={} <={}", from.trim(), to.trim()),
            None => choice.to_owned(),
        };
        // An operator may stand apart from its version.
        let mut words: Vec<String> = Vec::new();
        for word in choice.split_whitespace() {
            match words.last_mut() {
                Some(last) if last.bytes().all(|b| b"<>=^~".contains(&b)) => last.push_str(word),
                _ => words.push(word.to_owned()),
            }
        }
        let mut all = true;
        for word in &words {
            let digits = word.trim_start_matches(['<', '>', '=', '^', '~']);
            let Some((major, minor, patch)) = partial(digits)? else { continue };
            let low = (major, minor.unwrap_or(0), patch.unwrap_or(0));
            // The first version after all that this one names.
            let after = match (minor, patch) {
                (None, _) => (major + 1, 0, 0),
                (Some(minor), None) => (major, minor + 1, 0),
                (Some(minor), Some(patch)) => (major, minor, patch + 1),
            };
            all &= match &word[..word.len() - digits.len()] {
                ">=" => version >= low,
                ">" => version >= after,
                "<" => version < low,
                "<=" => version < after,
                "^" => version >= low && version < (major + 1, 0, 0),
                "~" => version >= low && version < minor.map_or((major + 1, 0, 0), |minor| (major, minor + 1, 0)),
                "" | "=" => version >= low && version < after,
                _ => return None,
            };
        }
        any |= all;
    }
    Some(any)
}

/// The Node.js it asks for, or the nearest that still gets security fixes.
fn node(checkout: &Checkout, dirs: &[&Path], packages: &[&Package]) -> u32 {
    let written = dirs.iter().find_map(|dir| text(checkout, dir, &[".nvmrc", ".node-version"]));
    let written = written.as_deref().map(str::trim).filter(|text| text.contains(|c: char| c.is_ascii_digit()));
    let asked = written.or_else(|| packages.iter().find_map(|package| package.node.as_deref()));
    let Some(asked) = asked else { return NODES[0].0 };
    if let Some(found) = NODES.iter().find(|version| within(asked, **version) == Some(true)) {
        return found.0;
    }
    let oldest = NODES.iter().map(|n| n.0).min().unwrap_or(NODES[0].0);
    match first_number(asked) {
        Some(major) if major <= oldest => oldest,
        Some(major) => NODES.iter().map(|n| n.0).filter(|n| *n >= major).min().unwrap_or(NODES[0].0),
        None => NODES[0].0,
    }
}

/// A version as it may stand in a command line of the build.
fn plain_version(version: &str) -> Option<&str> {
    let version = version.split('+').next()?;
    let fits = !version.is_empty()
        && version.len() <= 40
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    fits.then_some(version)
}

/// The lockfiles, each with the manager that writes it.
const LOCKS: [(&str, &str); 6] = [
    ("pnpm", "pnpm-lock.yaml"),
    ("yarn", "yarn.lock"),
    ("bun", "bun.lock"),
    ("bun", "bun.lockb"),
    ("npm", "package-lock.json"),
    ("npm", "npm-shrinkwrap.json"),
];

/// Whether a lockfile lies in `dir` itself.
pub fn is_locked(checkout: &Checkout, dir: &Path) -> bool {
    LOCKS.iter().any(|(_, file)| checkout.has_file(dir, file))
}

fn manager(checkout: &Checkout, dir: &Path, package: &Package) -> (&'static str, String) {
    let named = package.manager.as_deref().and_then(|m| m.split_once('@'));
    let is_named = |manager: &str| named.is_some_and(|(name, _)| name == manager);
    let locks = LOCKS.into_iter().filter(|(_, file)| checkout.has_file(dir, file));
    let locks: Vec<&str> = locks.map(|(manager, _)| manager).collect();
    // Of several lockfiles the one of the manager that is named counts, and a name without a lockfile only when there is none.
    let name = match locks.iter().find(|manager| is_named(manager)).or(locks.first()) {
        Some(manager) => manager,
        None => ["pnpm", "yarn", "bun"].into_iter().find(|manager| is_named(manager)).unwrap_or("npm"),
    };
    let version = named.filter(|(n, _)| *n == name).and_then(|(_, version)| plain_version(version));
    let from_npm = match (name, version) {
        ("pnpm", Some(version)) => format!("pnpm@{version}"),
        ("pnpm", None) => {
            let lock = text(checkout, dir, &["pnpm-lock.yaml"]).unwrap_or_default();
            let line = lock.lines().take(5).find_map(|line| line.strip_prefix("lockfileVersion:"));
            let major = match line.and_then(first_number) {
                Some(5) => 7,
                Some(6) => 8,
                _ => 10,
            };
            format!("pnpm@{major}")
        }
        ("yarn", Some(version)) if first_number(version) == Some(1) => format!("yarn@{version}"),
        ("yarn", Some(version)) => format!("@yarnpkg/cli-dist@{version}"),
        ("yarn", None) => {
            let lock = text(checkout, dir, &["yarn.lock"]).unwrap_or_default();
            let mut lines = lock.lines().skip_while(|line| *line != "__metadata:");
            // The version that a lockfile of the later Yarn names is its own: 8 came with Yarn 4.
            match lines.nth(1).and_then(|line| line.trim().strip_prefix("version:")).and_then(first_number) {
                Some(format) if format >= 8 => "@yarnpkg/cli-dist@4".to_owned(),
                Some(_) => "@yarnpkg/cli-dist@3".to_owned(),
                None => String::new(),
            }
        }
        _ => String::new(),
    };
    (name, from_npm)
}

/// Building one app of a workspace takes the packages it stands on, built before it.
fn build_with(manager: &str, manager_package: &str, whole: &Package, app: &Package) -> Option<String> {
    let name = app.name.as_deref().filter(|name| {
        !name.starts_with('-') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"@/_.-".contains(&b))
    })?;
    if whole.has("turbo") {
        return Some(format!("cd /app && turbo run build --filter={name}"));
    }
    match manager {
        "pnpm" => Some(format!("cd /app && pnpm --filter {name}... run build")),
        "yarn" if manager_package.starts_with("@yarnpkg/") => {
            Some(format!("cd /app && yarn workspaces foreach -Rt --from {name} run build"))
        }
        _ if whole.builds() => Some("cd /app && npm run build".to_owned()),
        _ => None,
    }
}

/// The package manager, the Node.js and what else building and running take.
/// `whole` is the workspace that the package in `dir` belongs to.
pub fn tools(checkout: &Checkout, whole: Option<&Path>, dir: &Path, package: &Package, start: Option<&str>) -> Tools {
    let top = whole.unwrap_or(dir);
    let above = whole.and_then(|whole| self::package(checkout, whole)).unwrap_or_default();
    let named = if whole.is_some() { &above } else { package };
    let (manager, manager_package) = manager(checkout, top, named);
    // Prisma's engines before version 7 load the system's OpenSSL.
    let prisma = ["prisma", "@prisma/client"].iter().find_map(|name| package.major(name));
    Tools {
        node: node(checkout, &[dir, top], &[package, &above]),
        manager,
        system: if prisma.is_some_and(|major| major < 7) { "openssl" } else { "" },
        all_packages: start.is_some_and(|start| package.starts_with_tools(start)),
        build_with: whole.and_then(|_| build_with(manager, &manager_package, &above, package)),
        manager_package,
    }
}

// ---------------------------------------------------------------------------
// Frameworks
// ---------------------------------------------------------------------------

/// How the result of a framework's build runs.
#[derive(Clone, Copy, Debug)]
enum Run {
    /// Files for visitors in this folder. `true`: its routes are in the browser.
    Files(&'static str, bool),
    /// A server: what this script starts, or else this command.
    Server(&'static str, &'static str),
    /// A server that is all in `.output`.
    Nitro,
    /// It is set up for another host: its framework's own adapter for a server takes the place of that one.
    Elsewhere,
    /// No more than a name: its scripts say the rest.
    Scripts,
}

struct Framework {
    name: &'static str,
    package: &'static str,
    /// A second package that has to be there too.
    with: Option<&'static str>,
    /// What builds it when there is no `build` script.
    build: &'static str,
    run: Run,
}

const fn row(
    name: &'static str,
    package: &'static str,
    with: Option<&'static str>,
    build: &'static str,
    run: Run,
) -> Framework {
    Framework { name, package, with, build, run }
}

/// Which adapter for a server goes with which version of its framework. A later one gets the newest.
const ASTRO_NODE: [(u32, u32); 6] = [(2, 5), (3, 6), (4, 8), (5, 9), (6, 10), (7, 11)];
const SVELTE_NODE: [(u32, u32); 3] = [(1, 1), (2, 5), (3, 6)];

/// First match wins, so what stands on something else of the list comes before it.
const FRAMEWORKS: [Framework; 37] = [
    row("Astro", "astro", Some("@astrojs/node"), "astro build", Run::Server("start", "node dist/server/entry.mjs")),
    row("Astro", "astro", Some("@astrojs/vercel"), "astro build", Run::Elsewhere),
    row("Astro", "astro", Some("@astrojs/netlify"), "astro build", Run::Elsewhere),
    row("Astro", "astro", Some("@astrojs/cloudflare"), "astro build", Run::Elsewhere),
    row("Astro", "astro", None, "astro build", Run::Files("dist", false)),
    row("SvelteKit", "@sveltejs/kit", Some("@sveltejs/adapter-static"), "vite build", Run::Files("build", false)),
    row("SvelteKit", "@sveltejs/kit", Some("@sveltejs/adapter-node"), "vite build", Run::Server("start", "node build")),
    row("SvelteKit", "@sveltejs/kit", Some("@sveltejs/adapter-vercel"), "vite build", Run::Elsewhere),
    row("SvelteKit", "@sveltejs/kit", Some("@sveltejs/adapter-netlify"), "vite build", Run::Elsewhere),
    row("SvelteKit", "@sveltejs/kit", Some("@sveltejs/adapter-cloudflare"), "vite build", Run::Elsewhere),
    row("SvelteKit", "@sveltejs/kit", None, "vite build", Run::Server("start", "node build")),
    row("Nuxt", "nuxt", None, "nuxt build", Run::Nitro),
    row("TanStack Start", "@tanstack/react-start", None, "vite build", Run::Nitro),
    row("TanStack Start", "@tanstack/solid-start", None, "vite build", Run::Nitro),
    row("SolidStart", "@solidjs/start", None, "vite build", Run::Nitro),
    row("Docusaurus", "@docusaurus/core", None, "docusaurus build", Run::Files("build", false)),
    row("Gatsby", "gatsby", None, "gatsby build", Run::Files("public", false)),
    row("Create React App", "react-scripts", None, "react-scripts build", Run::Files("build", true)),
    row("Vue CLI", "@vue/cli-service", None, "vue-cli-service build", Run::Files("dist", true)),
    row("Eleventy", "@11ty/eleventy", None, "eleventy", Run::Files("_site", false)),
    row("Hexo", "hexo", None, "hexo generate", Run::Files("public", false)),
    row("Expo", "expo", None, "expo export --platform web", Run::Files("dist", true)),
    row("NestJS", "@nestjs/core", None, "nest build", Run::Server("start:prod", "node dist/main")),
    row("Strapi", "@strapi/strapi", None, "strapi build", Run::Server("start", "strapi start")),
    // Its build is a project of its own, in a folder; its start script is meant for that one.
    row("AdonisJS", "@adonisjs/core", None, "node ace build", Run::Server("", "cd build && node bin/server.js")),
    row(
        "React Router",
        "@react-router/serve",
        None,
        "react-router build",
        Run::Server("start", "react-router-serve ./build/server/index.js"),
    ),
    row(
        "React Router",
        "@react-router/dev",
        None,
        "react-router build",
        Run::Server("start", "react-router-serve ./build/server/index.js"),
    ),
    row(
        "Remix",
        "@remix-run/serve",
        None,
        "remix vite:build",
        Run::Server("start", "remix-serve ./build/server/index.js"),
    ),
    row(
        "Remix",
        "@remix-run/dev",
        None,
        "remix vite:build",
        Run::Server("start", "remix-serve ./build/server/index.js"),
    ),
    row("Hono", "hono", None, "", Run::Scripts),
    row("Fastify", "fastify", None, "", Run::Scripts),
    row("Elysia", "elysia", None, "", Run::Scripts),
    row("Express", "express", None, "", Run::Scripts),
    row("Koa", "koa", None, "", Run::Scripts),
    row("Socket.IO", "socket.io", None, "", Run::Scripts),
    row("Telegraf", "telegraf", None, "", Run::Scripts),
    row("discord.js", "discord.js", None, "", Run::Scripts),
];

/// Pages that Vite builds in the browser's own code, by the library they are written with.
const LIBRARIES: [(&str, &str); 6] = [
    ("react", "React"),
    ("vue", "Vue"),
    ("svelte", "Svelte"),
    ("solid-js", "Solid"),
    ("preact", "Preact"),
    ("lit", "Lit"),
];

/// The lines of a configuration file without those of comment.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.starts_with("//") && !line.starts_with('*'))
}

/// What a configuration file sets `key` to, when it is written there: `outDir: 'build'`, `ssr: false`.
pub fn setting(text: &str, key: &str) -> Option<String> {
    lines(text).find_map(|line| {
        line.match_indices(key).find_map(|(at, _)| {
            let before = line[..at].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.' || c == '$') {
                return None;
            }
            let rest =
                line[at + key.len()..].trim_start_matches(['"', '\'']).trim_start().strip_prefix(':')?.trim_start();
            let value = match rest.chars().next()? {
                quote @ ('"' | '\'' | '`') => rest[1..].split(quote).next()?,
                _ => rest.split(|c: char| !c.is_alphanumeric()).next()?,
            };
            (!value.is_empty()).then(|| value.to_owned())
        })
    })
}

fn config(checkout: &Checkout, dir: &Path, name: &str) -> String {
    let names = ["ts", "mts", "js", "mjs", "cjs"].map(|end| format!("{name}.config.{end}"));
    text(checkout, dir, &names.each_ref().map(String::as_str)).unwrap_or_default()
}

/// `node scripts/start.js`: a script that opens the pages on the own computer. On a server they are files.
fn shows_only(checkout: &Checkout, dir: &Path, start: &Start) -> bool {
    const TOOLS: [&str; 5] = ["browser-sync", "browserSync", "concurrently", "live-server", "webpack-dev-server"];
    let file = start.command.last().and_then(|last| program(last).strip_prefix("node "));
    let code = file.and_then(|file| text(checkout, dir, &[file.trim()])).unwrap_or_default();
    TOOLS.iter().any(|tool| code.contains(tool))
}

/// The files of a project in which its pages and what answers for them lie.
fn code<'a>(checkout: &'a Checkout, dir: &'a Path) -> impl Iterator<Item = String> + 'a {
    let ends = [".astro", ".svelte", ".vue", ".ts", ".js", ".mjs", ".tsx", ".jsx"];
    let files = ends.into_iter().flat_map(move |end| checkout.files(&dir.join("src"), end, MAX_CODE));
    files.filter_map(move |file| text(checkout, &dir.join("src"), &[&file]))
}

/// What only Cloudflare hands to a project, as its code reads it. With `?.` it has an answer for its lack.
fn binding(checkout: &Checkout, dir: &Path) -> Option<&'static str> {
    const BINDINGS: [&str; 4] = ["platform.env", "platform!.env", "locals.runtime.env", "cloudflare:workers"];
    code(checkout, dir).find_map(|code| BINDINGS.into_iter().find(|words| code.contains(words)))
}

/// Whether some page of an Astro project is made when somebody asks for it. The others are files.
fn answers_itself(checkout: &Checkout, dir: &Path, config: &str) -> bool {
    matches!(setting(config, "output").as_deref(), Some("server" | "hybrid"))
        || code(checkout, dir).any(|code| {
            let code: String = code.split_whitespace().collect();
            ["prerender=false", "server:defer", "defineAction("].iter().any(|words| code.contains(words))
        })
}

/// A folder that a configuration names, when it is one inside the service.
fn folder(value: Option<String>) -> Option<String> {
    let value = value?;
    let folder = value.trim_start_matches("./").trim_end_matches('/');
    (crate::paths::is_contained(folder) && folder != ".").then(|| folder.to_owned())
}

/// Angular says in `angular.json` where its build goes.
fn angular(checkout: &Checkout, dir: &Path, package: &Package) -> Found {
    let json: Value =
        text(checkout, dir, &["angular.json"]).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let project = json.get("projects").and_then(Value::as_object).and_then(|all| {
        let kind = |p: &Value| p.get("projectType").and_then(Value::as_str) == Some("application");
        all.iter().find(|(_, p)| kind(p)).or_else(|| all.iter().next())
    });
    let options = project
        .and_then(|(_, p)| p.pointer("/architect/build/options").or_else(|| p.pointer("/targets/build/options")));
    let option = |name: &str| options.and_then(|o| o.get(name));
    let named =
        option("outputPath").and_then(|path| path.as_str().or_else(|| path.get("base").and_then(Value::as_str)));
    let whole = folder(named.map(str::to_owned))
        .or_else(|| project.map(|(name, _)| format!("dist/{name}")))
        .unwrap_or_else(|| "dist".to_owned());
    let build = package.script("build").is_none().then(|| "ng build".to_owned());
    let found = Found { framework: Some("Angular"), build, ..Found::new(Builder::Vite) };
    let server = package.has("@angular/ssr")
        && option("ssr").is_some_and(|ssr| *ssr != Value::Bool(false))
        && option("outputMode").and_then(Value::as_str) != Some("static");
    if server {
        return Found { builder: Builder::Node, start: Some(format!("node {whole}/server/server.mjs")), ..found };
    }
    // The application builder of today puts the pages into `browser`.
    Found { output: Some(format!("{whole}/browser")), spa: true, ..found }
}

/// VitePress and VuePress lie beside their pages, often in `docs`, with a script of a name of its own.
fn pages(package: &Package, name: &'static str, command: &'static str) -> Found {
    let building = format!("{command} build");
    let script = package.scripts.iter().find(|(_, text)| text.contains(&building));
    let beside = script
        .and_then(|(_, text)| text.split(&building).nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .filter(|word| !word.starts_with(['-', '&', '|', ';']));
    let output = match folder(beside.map(str::to_owned)) {
        Some(beside) => format!("{beside}/.{command}/dist"),
        None => format!(".{command}/dist"),
    };
    let build = match script {
        Some((script, _)) if script == "build" => None,
        Some((script, _)) => Some(format!("npm run {script}")),
        None => Some(building),
    };
    Found { framework: Some(name), build, output: Some(output), ..Found::new(Builder::Vite) }
}

/// The builder that runs a command: Bun's own, or Node.js.
pub fn runs(command: &str, bun: bool) -> Builder {
    let word = parts(command).pop().map(program).and_then(|p| p.split_whitespace().next()).unwrap_or("");
    match word {
        "bun" | "bunx" => Builder::Bun,
        "node" => Builder::Node,
        _ if bun => Builder::Bun,
        _ => Builder::Node,
    }
}

/// What a `package.json` is. `Ok(None)`: no more than the top of a workspace.
/// `Err`: known, and why it cannot run as it is.
pub fn detect(checkout: &Checkout, dir: &Path, package: &Package) -> Result<Option<Found>, String> {
    let mut found = known(checkout, dir, package)?;
    let start = package.started_by(&["start:prod", "start:production", "start"]);
    if found.release.is_none() && found.builder.runtime() == "container" {
        found.release = start.as_ref().and_then(Start::release);
    }
    found.guessed |= package.imported && start.is_none();
    let top = package.workspaces || checkout.has_file(dir, "pnpm-workspace.yaml");
    // What the packages are tested or written with may stand there too.
    let is_app = if package.builds_others() {
        start.is_some()
    } else {
        found.start.is_some() || (found.framework.is_some() && !found.guessed)
    };
    Ok((!top || is_app).then_some(found))
}

fn known(checkout: &Checkout, dir: &Path, package: &Package) -> Result<Found, String> {
    let bun = manager(checkout, dir, package).0 == "bun";
    let own_build =
        |command: &str| (package.script("build").is_none() && !command.is_empty()).then(|| command.to_owned());
    let files = |framework, command: &str, output: String, spa| Found {
        framework,
        build: own_build(command),
        output: Some(output),
        spa,
        ..Found::new(Builder::Vite)
    };
    let server = |framework, command: &str, start: Start| {
        let start_command = start.command.join(" && ");
        // What the start script would build is built once, before. It knows better than what is usual.
        let first = (package.script("build").is_none() && !start.build.is_empty()).then(|| start.build.join(" && "));
        let build = first.or_else(|| own_build(command));
        let fetched = |part: &String| {
            let name = program(part).split([' ', '@']).next().unwrap_or_default();
            FETCHED.iter().find(|(known, _)| *known == name && !package.has(name)).map(|(_, with)| *with)
        };
        let add: Vec<&str> = start.command.iter().filter_map(fetched).collect();
        Found {
            framework,
            build,
            start: Some(start_command.clone()),
            release: start.release(),
            args: if add.is_empty() { Vec::new() } else { vec![("ADD", add.join(" "))] },
            ..Found::new(runs(&start_command, bun))
        }
    };
    let command = |text: &str| Start { command: vec![text.to_owned()], ..Start::default() };

    if package.has("next") {
        let next = Some("Next.js");
        let own = package.started_by(&["start:prod", "start"]);
        let own = own.filter(|start| start.command.iter().all(|part| !begins(program(part), "next")));
        let build = package.script("build").unwrap_or_default();
        if setting(&config(checkout, dir, "next"), "output").as_deref() == Some("export")
            || build.contains("next export")
        {
            return Ok(files(next, "next build", "out".into(), false));
        }
        // A server of its own around Next.js starts as it says.
        return Ok(match own {
            Some(own) => server(next, "next build", own),
            None => Found { framework: next, build: own_build("next build"), ..Found::new(Builder::Nextjs) },
        });
    }
    if package.has("@angular/core") {
        return Ok(angular(checkout, dir, package));
    }
    if package.has("vitepress") {
        return Ok(pages(package, "VitePress", "vitepress"));
    }
    if package.has("vuepress") {
        return Ok(pages(package, "VuePress", "vuepress"));
    }
    let known = FRAMEWORKS.iter().find(|f| package.has(f.package) && f.with.is_none_or(|with| package.has(with)));
    if let Some(known) = known {
        let name = Some(known.name);
        match known.run {
            Run::Scripts => {}
            Run::Elsewhere => {
                if known.with.is_some_and(|theirs| theirs.ends_with("cloudflare"))
                    && let Some(binding) = binding(checkout, dir)
                {
                    return Err(format!(
                        "this {} app reads {binding}, which only Cloudflare has: it runs here when it reads its \
                         environment instead, and an address for each database or bucket",
                        known.name
                    ));
                }
                let version = |list: &[(u32, u32)]| {
                    let major = package.major(known.package);
                    let fits = list.iter().find(|(framework, _)| Some(*framework) == major);
                    fits.map(|(_, adapter)| adapter.to_string()).unwrap_or_default()
                };
                let (adapter, start) = if known.package == "astro" {
                    let config = config(checkout, dir, "astro");
                    let folder = folder(setting(&config, "outDir")).unwrap_or_else(|| "dist".to_owned());
                    if !answers_itself(checkout, dir, &config) {
                        let found = files(name, known.build, folder, false);
                        return Ok(Found { args: vec![("ADAPTER", "astro files".to_owned())], ..found });
                    }
                    (format!("astro {}", version(&ASTRO_NODE)), format!("node {folder}/server/entry.mjs"))
                } else {
                    (format!("svelte {}", version(&SVELTE_NODE)), "node build".to_owned())
                };
                // Its start script, when there is one, is for that other host.
                let found = server(name, known.build, command(&start));
                return Ok(Found { args: vec![("ADAPTER", adapter.trim_end().to_owned())], ..found });
            }
            Run::Files(output, spa) => {
                let named = match known.package {
                    "astro" => folder(setting(&config(checkout, dir, "astro"), "outDir")),
                    _ => None,
                };
                return Ok(files(name, known.build, named.unwrap_or_else(|| output.to_owned()), spa));
            }
            // Nuxt before version 3 is a server of another kind.
            Run::Nitro if package.major("nuxt").is_some_and(|major| major < 3) => {
                let own = package.started_by(&["start"]).unwrap_or_else(|| command("nuxt start"));
                return Ok(server(name, known.build, own));
            }
            // Without Nitro its build leaves a handler and the files beside it.
            Run::Nitro
                if known.name == "TanStack Start"
                    && !["nitro", "nitropack", "@tanstack/nitro-v2-vite-plugin"]
                        .iter()
                        .any(|name| package.has(name)) =>
            {
                let own = package.started_by(&["start:prod", "start"]);
                let own = own.unwrap_or_else(|| command("srvx --prod -s ../client dist/server/server.js"));
                return Ok(server(name, known.build, own));
            }
            Run::Nitro => {
                let build = package.script("build").unwrap_or_default();
                if build.contains("nuxt generate") || build.contains("nuxi generate") {
                    return Ok(files(name, known.build, ".output/public".into(), true));
                }
                let own = package.started_by(&["start:prod", "start"]);
                let own = own.filter(|start| start.command.iter().any(|part| part.contains(".output/server")));
                return Ok(match own {
                    Some(own) => server(name, known.build, own),
                    None => {
                        let found = server(name, known.build, command("node .output/server/index.mjs"));
                        Found { keep: Some(".output"), ..found }
                    }
                });
            }
            Run::Server(script, usual) => {
                let own = package.started_by(&[script]);
                let set = match known.name {
                    "React Router" => Some("react-router"),
                    "Remix" => Some("vite"),
                    _ => None,
                };
                if set.is_some_and(|file| setting(&config(checkout, dir, file), "ssr").as_deref() == Some("false")) {
                    return Ok(files(name, known.build, "build/client".into(), true));
                }
                let mut args = Vec::new();
                if known.package.ends_with("/dev") && own.is_none() {
                    // What it builds is for workers, and not for a server.
                    let workers = ["@cloudflare/vite-plugin", "@react-router/cloudflare", "@remix-run/cloudflare"];
                    if workers.iter().any(|name| package.has(name)) {
                        let (serve, _) = usual.split_once(' ').unwrap_or((usual, ""));
                        return Err(format!(
                            "{} is set up for Cloudflare's workers here: with its own server, {serve}, it runs here too",
                            known.name
                        ));
                    }
                    // The server that its framework has for it, in the version of the rest.
                    args.push(("ADAPTER", if set == Some("vite") { "remix" } else { "react-router" }.to_owned()));
                }
                let mut found = server(name, known.build, own.unwrap_or_else(|| command(usual)));
                found.args.extend(args);
                // adapter-auto takes adapter-node where this variable stands: it is another host's name for it.
                let auto = known.package == "@sveltejs/kit" && package.has("@sveltejs/adapter-auto");
                let build = match known.package {
                    _ if auto => Some("GCP_BUILDPACKS=1 npm run build".to_owned()),
                    // It does not start before all variables of its example are there. Those of its environment
                    // count more than this file.
                    "@adonisjs/core" if checkout.has_file(dir, ".env.example") => {
                        let build = package.script("build").map_or(known.build, |_| "npm run build");
                        Some(format!("{build} && cp -n .env.example build/.env"))
                    }
                    _ => found.build,
                };
                return Ok(Found { build, ..found });
            }
        }
    }
    let name = known.map(|known| known.name);
    let start = package.started_by(&["start:prod", "start:production", "start"]);
    if let Some(start) = start.filter(|start| !shows_only(checkout, dir, start)) {
        // A server that only hands out files: ours takes less memory.
        if let ([one], Some((output, spa))) =
            (start.command.as_slice(), start.command.first().and_then(|c| served_folder(c)))
            && !one.contains("&&")
        {
            let library = LIBRARIES.iter().find(|(package_name, _)| package.has(package_name)).map(|(_, name)| *name);
            return Ok(files(name.or(library), "", output, spa));
        }
        return Ok(server(name, "", start));
    }
    if package.has("vite") {
        let library =
            LIBRARIES.iter().find(|(package_name, _)| package.has(package_name)).map_or("Vite", |(_, name)| name);
        let output = folder(setting(&config(checkout, dir, "vite"), "outDir")).unwrap_or_else(|| "dist".to_owned());
        // Tests need it too, where there is no page.
        let is_built = package.says(&["build", "dev", "start", "preview"], "vite");
        let guessed = !is_built && !checkout.has_file(dir, "index.html");
        return Ok(Found { guessed, ..files(Some(library), "vite build", output, true) });
    }
    let main = package.main.iter().map(String::as_str);
    let usual = [
        "server.js",
        "index.js",
        "app.js",
        "main.js",
        "server.mjs",
        "index.mjs",
        "src/server.js",
        "src/index.js",
        "server.ts",
        "index.ts",
        "src/server.ts",
        "src/index.ts",
        "src/main.ts",
    ];
    let runs = |file: &str| [".js", ".mjs", ".cjs", ".ts", ".mts"].iter().any(|end| file.ends_with(end));
    let file = main.chain(usual).find(|file| runs(file) && checkout.has_file(dir, file));
    if let Some(file) = file {
        let runtime = if bun { "bun" } else { "node" };
        return Ok(Found { guessed: true, ..server(name, "", command(&format!("{runtime} {file}"))) });
    }
    // Something that only builds: its pages are looked for when they are there.
    let has_page = checkout.has_file(dir, "index.html");
    if package.script("build").is_some() || has_page {
        let build = package.script("build").is_none().then(|| "true".to_owned());
        return Ok(Found { build, guessed: !has_page, ..Found::new(Builder::Vite) });
    }
    Ok(Found { framework: name, ..Found::new(if bun { Builder::Bun } else { Builder::Node }) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::{dir, what};

    /// `package.json` with these packages, tools and scripts.
    fn json(needs: &[&str], tools: &[&str], scripts: &[(&str, &str)]) -> String {
        let list = |names: &[&str]| -> serde_json::Map<String, Value> {
            names
                .iter()
                .map(|name| match name.rsplit_once('=') {
                    Some((name, version)) => (name.to_owned(), version.into()),
                    None => ((*name).to_owned(), "^1.0.0".into()),
                })
                .collect()
        };
        let scripts: BTreeMap<&str, &str> = scripts.iter().copied().collect();
        serde_json::json!({ "name": "app", "dependencies": list(needs), "devDependencies": list(tools), "scripts": scripts })
            .to_string()
    }

    fn found(package: &str, files: &[(&str, &str)]) -> Found {
        let mut all = vec![("package.json", package)];
        all.extend_from_slice(files);
        what(&all).unwrap().unwrap()
    }

    #[test]
    fn frameworks_as_their_create_commands_make_them() {
        let build = [("dev", "vite dev"), ("build", "vite build"), ("preview", "vite preview")];
        let started = [("build", "x build"), ("start", "node own.js")];
        for (needs, scripts, name, builder, start, output) in [
            (vec!["astro"], &build[..], "Astro", Builder::Vite, None, Some("dist")),
            (
                vec!["astro", "@astrojs/node"],
                &build[..],
                "Astro",
                Builder::Node,
                Some("node dist/server/entry.mjs"),
                None,
            ),
            (vec!["astro", "@astrojs/node"], &started[..], "Astro", Builder::Node, Some("node own.js"), None),
            (
                vec!["@sveltejs/kit", "@sveltejs/adapter-auto"],
                &build[..],
                "SvelteKit",
                Builder::Node,
                Some("node build"),
                None,
            ),
            (
                vec!["@sveltejs/kit", "@sveltejs/adapter-static"],
                &build[..],
                "SvelteKit",
                Builder::Vite,
                None,
                Some("build"),
            ),
            (vec!["nuxt=^4.1.0"], &build[..], "Nuxt", Builder::Node, Some("node .output/server/index.mjs"), None),
            (vec!["nuxt=^2.15.8"], &[("start", "nuxt start")][..], "Nuxt", Builder::Node, Some("nuxt start"), None),
            (
                vec!["@tanstack/react-start", "vite", "nitro"],
                &build[..],
                "TanStack Start",
                Builder::Node,
                Some("node .output/server/index.mjs"),
                None,
            ),
            (
                vec!["@tanstack/react-start", "vite"],
                &build[..],
                "TanStack Start",
                Builder::Node,
                Some("srvx --prod -s ../client dist/server/server.js"),
                None,
            ),
            (
                vec!["@docusaurus/core"],
                &[("start", "docusaurus start"), ("build", "docusaurus build")][..],
                "Docusaurus",
                Builder::Vite,
                None,
                Some("build"),
            ),
            (
                vec!["react-scripts"],
                &[("start", "react-scripts start")][..],
                "Create React App",
                Builder::Vite,
                None,
                Some("build"),
            ),
            (
                vec!["@nestjs/core"],
                &[("start", "nest start"), ("start:prod", "node dist/main")][..],
                "NestJS",
                Builder::Node,
                Some("node dist/main"),
                None,
            ),
            (
                vec!["@react-router/serve", "@react-router/dev"],
                &[("start", "react-router-serve ./build/server/index.js")][..],
                "React Router",
                Builder::Node,
                Some("react-router-serve ./build/server/index.js"),
                None,
            ),
            (vec!["react", "vite"], &build[..], "React", Builder::Vite, None, Some("dist")),
            (
                vec!["express"],
                &[("start", "node index.js"), ("dev", "nodemon index.js")][..],
                "Express",
                Builder::Node,
                Some("node index.js"),
                None,
            ),
            (
                vec!["next=16"],
                &[("build", "next build"), ("start", "next start")][..],
                "Next.js",
                Builder::Nextjs,
                None,
                None,
            ),
            (
                vec!["next=16"],
                &[("start", "NODE_ENV=production node server.js")][..],
                "Next.js",
                Builder::Node,
                Some("NODE_ENV=production node server.js"),
                None,
            ),
        ] {
            let found = found(&json(&needs, &[], scripts), &[]);
            assert_eq!(
                (found.framework, found.builder, found.start.as_deref(), found.output.as_deref()),
                (Some(name), builder, start, output),
                "{needs:?}"
            );
        }
    }

    #[test]
    fn what_a_build_needs_when_there_is_no_script_for_it() {
        assert_eq!(found(&json(&["astro"], &[], &[]), &[]).build.as_deref(), Some("astro build"));
        assert_eq!(found(&json(&["astro"], &[], &[("build", "astro check && astro build")]), &[]).build, None);
        assert_eq!(found(&json(&[], &["vite"], &[]), &[]).build.as_deref(), Some("vite build"));
        let svelte = found(&json(&[], &["@sveltejs/kit", "@sveltejs/adapter-auto"], &[("build", "vite build")]), &[]);
        assert_eq!(svelte.build.as_deref(), Some("GCP_BUILDPACKS=1 npm run build"));
        assert_eq!(found(&json(&["nuxt=4"], &[], &[("build", "nuxt build")]), &[]).keep, Some(".output"));
    }

    #[test]
    fn configurations_that_change_the_result() {
        let next = json(&["next"], &[], &[("build", "next build")]);
        let export = found(&next, &[("next.config.ts", "const c = {\n  output: 'export',\n}")]);
        assert_eq!((export.builder, export.output.as_deref()), (Builder::Vite, Some("out")));
        let not = found(&next, &[("next.config.ts", "const c = {\n  // output: 'export',\n  output: 'standalone' }")]);
        assert_eq!(not.builder, Builder::Nextjs);
        let vite = found(
            &json(&["react"], &["vite"], &[("build", "vite build")]),
            &[("vite.config.ts", "export default defineConfig({ build: { outDir: './build/' } })")],
        );
        assert_eq!((vite.output.as_deref(), vite.spa), (Some("build"), true));
        // Out of the service: as if nothing stood there.
        let out = found(&json(&["react"], &["vite"], &[]), &[("vite.config.js", "outDir: '../server/public'")]);
        assert_eq!(out.output.as_deref(), Some("dist"));
        let router = json(&["@react-router/serve", "@react-router/dev"], &[], &[("start", "react-router-serve x")]);
        let spa = found(&router, &[("react-router.config.ts", "export default { ssr: false } satisfies Config;")]);
        assert_eq!((spa.builder, spa.output.as_deref(), spa.spa), (Builder::Vite, Some("build/client"), true));
        let generated = found(&json(&["nuxt=^4"], &[], &[("build", "nuxt generate")]), &[]);
        assert_eq!((generated.builder, generated.output.as_deref()), (Builder::Vite, Some(".output/public")));
    }

    #[test]
    fn a_project_for_another_host_gets_the_adapter_for_a_server() {
        let is = |needs: &[&str], files: &[(&str, &str)]| {
            let found = found(&json(needs, &[], &[("build", "x"), ("start", "wrangler dev")]), files);
            let adapter = found.args.into_iter().find(|(name, _)| *name == "ADAPTER").map(|(_, value)| value);
            (adapter.unwrap_or_default(), found.start.or(found.output).unwrap_or_default())
        };
        let becomes = |adapter: &str, runs: &str| (adapter.to_owned(), runs.to_owned());
        let vercel = ["@sveltejs/kit=^2.5.0", "@sveltejs/adapter-vercel"];
        assert_eq!(is(&vercel, &[]), becomes("svelte 5", "node build"));
        assert_eq!(is(&["@sveltejs/kit=next", "@sveltejs/adapter-netlify"], &[]), becomes("svelte", "node build"));
        // Pages that are made while it is built are files, and need no server.
        let astro = ["astro=^5.1.0", "@astrojs/cloudflare"];
        let page = [("src/pages/index.astro", "---\nexport const prerender = false;\n---")];
        assert_eq!(is(&astro, &[]), becomes("astro files", "dist"));
        assert_eq!(is(&astro, &page), becomes("astro 9", "node dist/server/entry.mjs"));
        let config =
            [("astro.config.mjs", "export default defineConfig({\n  output: 'server',\n  outDir: './out',\n})")];
        assert_eq!(is(&astro, &config), becomes("astro 9", "node out/server/entry.mjs"));
        // What only that host hands to it.
        let reads = [("src/routes/+page.server.ts", "export const load = ({ platform }) => platform!.env.DB")];
        let kit = json(&["@sveltejs/kit", "@sveltejs/adapter-cloudflare"], &[], &[("build", "vite build")]);
        let why = what(&[("package.json", &kit), reads[0]]).unwrap_err();
        assert!(why.starts_with("this SvelteKit app reads platform!.env, which only Cloudflare has"), "{why}");
    }

    #[test]
    fn react_router_without_a_server_of_its_own() {
        let is = |needs: &[&str], scripts: &[(&str, &str)], files: &[(&str, &str)]| {
            let found = found(&json(needs, &["vite"], scripts), files);
            let adapter = found.args.into_iter().find(|(name, _)| *name == "ADAPTER").map(|(_, value)| value);
            (found.framework, adapter.unwrap_or_default(), found.start.or(found.output).unwrap_or_default())
        };
        let becomes = |name, adapter: &str, runs: &str| (Some(name), adapter.to_owned(), runs.to_owned());
        let router = ["@react-router/dev", "@react-router/node"];
        let start = "react-router-serve ./build/server/index.js";
        assert_eq!(is(&router, &[], &[]), becomes("React Router", "react-router", start));
        assert_eq!(is(&router, &[("start", "node server.js")], &[]), becomes("React Router", "", "node server.js"));
        let files = [("react-router.config.ts", "export default { ssr: false };")];
        assert_eq!(is(&router, &[], &files), becomes("React Router", "", "build/client"));
        assert_eq!(
            is(&["@remix-run/dev", "@remix-run/react"], &[], &[]),
            becomes("Remix", "remix", "remix-serve ./build/server/index.js")
        );
        let workers = json(&["@react-router/dev", "@cloudflare/vite-plugin"], &[], &[("build", "react-router build")]);
        let why = what(&[("package.json", &workers)]).unwrap_err();
        assert!(why.contains("Cloudflare's workers") && why.contains("react-router-serve"), "{why}");
    }

    #[test]
    fn angular_says_where_its_build_goes() {
        let package = json(&["@angular/core"], &[], &[("start", "ng serve"), ("build", "ng build")]);
        let angular = |options: &str| {
            let file = format!(
                r#"{{"projects": {{"shop": {{"projectType": "application", "architect": {{"build": {{"options": {options}}}}}}}}}}}"#
            );
            found(&package, &[("angular.json", &file)])
        };
        let page = angular("{}");
        assert_eq!((page.builder, page.output.as_deref(), page.spa), (Builder::Vite, Some("dist/shop/browser"), true));
        assert_eq!(angular(r#"{"outputPath": "dist/x"}"#).output.as_deref(), Some("dist/x/browser"));
        assert_eq!(angular(r#"{"outputPath": {"base": "out"}}"#).output.as_deref(), Some("out/browser"));
        let package = json(&["@angular/core", "@angular/ssr"], &[], &[("build", "ng build")]);
        let options = r#"{"projects": {"shop": {"architect": {"build": {"options": {"ssr": {"entry": "src/server.ts"}, "outputMode": "server"}}}}}}"#;
        let server = found(&package, &[("angular.json", options)]);
        assert_eq!(
            (server.builder, server.start.as_deref()),
            (Builder::Node, Some("node dist/shop/server/server.mjs"))
        );
    }

    #[test]
    fn documentation_beside_its_pages() {
        let package =
            json(&[], &["vitepress"], &[("docs:build", "vitepress build docs"), ("docs:dev", "vitepress dev docs")]);
        let docs = found(&package, &[]);
        assert_eq!(
            (docs.build.as_deref(), docs.output.as_deref()),
            (Some("npm run docs:build"), Some("docs/.vitepress/dist"))
        );
        let package = json(&[], &["vitepress"], &[("build", "vitepress build")]);
        let docs = found(&package, &[]);
        assert_eq!((docs.build.as_deref(), docs.output.as_deref()), (None, Some(".vitepress/dist")));
    }

    #[test]
    fn a_start_script_as_a_server_runs_it() {
        let start = |scripts: &[(&str, &str)]| {
            let found = found(&json(&["express"], &["prisma"], scripts), &[]);
            (found.build, found.start)
        };
        let some = |text: &str| Some(text.to_owned());
        // No npm stands between the server and the signal to stop.
        assert_eq!(start(&[("start", "npm run serve"), ("serve", "node a.js")]), (None, some("node a.js")));
        assert_eq!(
            start(&[("start", "yarn serve --port 80"), ("serve", "node a.js")]),
            (None, some("node a.js --port 80"))
        );
        // What is built once is not built again with every start.
        assert_eq!(
            start(&[("build", "tsc"), ("start", "npm run build && node dist/a.js")]),
            (None, some("node dist/a.js"))
        );
        assert_eq!(start(&[("start", "tsc && node dist/a.js")]), (some("tsc"), some("node dist/a.js")));
        // It builds in its own way, without the tool that its framework usually has for it.
        let nest = json(&["@nestjs/core"], &[], &[("prestart:prod", "tsc"), ("start:prod", "node dist/main.js")]);
        assert_eq!(found(&nest, &[]).build.as_deref(), Some("tsc"));
        assert_eq!(
            start(&[("build", "tsc"), ("start", "npx prisma migrate deploy && node dist/a.js")]),
            (None, some("node dist/a.js"))
        );
        assert_eq!(
            start(&[("prestart", "tsc && node env.js"), ("start", "node a.js")]),
            (some("tsc"), some("node env.js && node a.js"))
        );
        // For the own computer: the file behind it, or the script for the server.
        assert_eq!(start(&[("start", "nodemon a.js")]), (None, some("node a.js")));
        assert_eq!(start(&[("start", "nodemon a.js"), ("start:prod", "node b.js")]), (None, some("node b.js")));
        assert_eq!(start(&[("start", "webpack serve"), ("start:prod", "node b.js")]), (None, some("node b.js")));
        // Scripts that name each other come to an end.
        assert!(start(&[("start", "npm run a"), ("a", "npm run start")]).1.is_some());
        assert!(start(&[("start", "run-s a"), ("a", "run-s start")]).1.is_some());
        assert_eq!(
            start(&[("start", "run-s build serve"), ("build", "tsc"), ("serve", "dotenv -e .env -- node a.js")]),
            (None, some("node a.js"))
        );
        // It opens the finished pages on the own computer: on a server these are files.
        let package = json(&[], &["browser-sync"], &[("build", "node build.js"), ("start", "node scripts/start.js")]);
        let shown = |code: &str| found(&package, &[("scripts/start.js", code), ("dist/index.html", "")]).start;
        assert_eq!(shown("require('http')"), some("node scripts/start.js"));
        assert_eq!(shown("concurrently([{ command: 'browser-sync dist' }])"), None);
    }

    #[test]
    fn the_tables_wait_for_the_release() {
        let release = |needs: &[&str], scripts: &[(&str, &str)]| found(&json(needs, &["prisma"], scripts), &[]).release;
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(
            release(&["hono"], &[("start", "npx prisma migrate deploy && node a.js")]),
            some("prisma migrate deploy")
        );
        assert_eq!(
            release(&["hono"], &[("prestart", "npm run db"), ("db", "prisma db push"), ("start", "node a.js")]),
            some("prisma db push")
        );
        assert_eq!(
            release(&["next"], &[("start", "prisma migrate deploy && next start")]),
            some("prisma migrate deploy")
        );
        assert_eq!(release(&["hono"], &[("start", "node a.js"), ("db", "prisma db push")]), None);

        let apart = |scripts: &[(&str, &str)]| {
            let (_tmp, checkout) = dir(&[("package.json", &json(&["next"], &["prisma"], scripts))]);
            package(&checkout, checkout.root()).unwrap().build_apart()
        };
        assert_eq!(
            apart(&[
                ("build", "prisma generate && npx prisma migrate deploy && next build"),
                ("postbuild", "next-sitemap")
            ]),
            Some(("prisma generate && next build && next-sitemap".to_owned(), "prisma migrate deploy".to_owned()))
        );
        assert_eq!(
            apart(&[("build", "npm run db:migrate && next build"), ("db:migrate", "drizzle-kit migrate")]),
            Some(("next build".to_owned(), "drizzle-kit migrate".to_owned()))
        );
        assert_eq!(apart(&[("build", "prisma generate && next build")]), None);
        let both = Some(("next build".to_owned(), "drizzle-kit migrate".to_owned()));
        let steps = [("db:migrate", "dotenv -c -- drizzle-kit migrate"), ("build:next", "next build")];
        assert_eq!(apart(&[("build", "run-s db:migrate build:next"), steps[0], steps[1]]), both);
        assert_eq!(apart(&[("build", "npm-run-all -s db:migrate build:next"), steps[0], steps[1]]), both);
        // At the same time, or by a pattern: these stay as they are.
        assert_eq!(apart(&[("build", "npm-run-all -p db:migrate build:next"), steps[0], steps[1]]), None);
        // A program of the project's own.
        assert_eq!(
            apart(&[("build", "tsx lib/db/migrate && next build")]),
            Some(("next build".to_owned(), "tsx lib/db/migrate".to_owned()))
        );
        assert_eq!(apart(&[("build", "node scripts/migrate-images.js && next build")]), None);
    }

    #[test]
    fn a_script_that_nothing_calls_but_a_release() {
        let updates = |scripts: &[(&str, &str)]| {
            let (_tmp, checkout) = dir(&[("package.json", &json(&["pg"], &["tsx", "typeorm"], scripts))]);
            package(&checkout, checkout.root()).unwrap().updates_tables()
        };
        assert_eq!(updates(&[("db:migrate", "npx tsx src/db/migrate.ts")]).as_deref(), Some("tsx src/db/migrate.ts"));
        assert_eq!(
            updates(&[
                ("typeorm", "node --require ts-node/register ./node_modules/typeorm/cli.js"),
                ("migration:run", "npm run typeorm -- --dataSource=src/data-source.ts migration:run")
            ])
            .as_deref(),
            Some(
                "node --require ts-node/register ./node_modules/typeorm/cli.js --dataSource=src/data-source.ts migration:run"
            )
        );
        // The one for a server first.
        assert_eq!(
            updates(&[("migrate", "knex migrate:latest"), ("migrate:deploy", "knex migrate:latest --env production")])
                .as_deref(),
            Some("knex migrate:latest --env production")
        );
        assert_eq!(updates(&[("migrate", "docker compose up -d && knex migrate:latest")]), None);
    }

    #[test]
    fn servers_that_a_start_script_fetches() {
        let of = |needs: &[&str], start: &str| found(&json(needs, &["vite"], &[("start", start)]), &[]);
        let add = |found: &Found| found.args.iter().find(|(key, _)| *key == "ADD").map(|(_, value)| value.clone());
        let page = of(&["react"], "npx --yes serve -s dist -l 3000");
        assert_eq!(
            (page.builder, page.output.as_deref(), page.spa, page.framework),
            (Builder::Vite, Some("dist"), true, Some("React"))
        );
        let pages = of(&[], "serve ./out");
        assert_eq!((pages.builder, pages.output.as_deref(), pages.spa), (Builder::Vite, Some("out"), false));
        // Settings of its own, and the whole project: these need the server itself.
        for start in ["serve -c serve.json dist", "serve", "serve $DIR"] {
            let own = of(&[], start);
            assert_eq!(
                (own.builder, own.start.as_deref(), add(&own).as_deref()),
                (Builder::Node, Some(start), Some("serve@14"))
            );
        }
        let tsx = of(&["hono"], "npx tsx src/index.ts");
        assert_eq!((tsx.start.as_deref(), add(&tsx).as_deref()), (Some("tsx src/index.ts"), Some("tsx@4")));
        assert_eq!(add(&of(&["hono", "tsx"], "npx tsx src/index.ts")), None);
        assert_eq!(add(&of(&["express"], "node index.js")), None);
    }

    #[test]
    fn without_a_start_script() {
        let package = json(&["express"], &[], &[("dev", "nodemon app.js")]);
        assert_eq!(found(&package, &[("app.js", "")]).start.as_deref(), Some("node app.js"));
        let main = r#"{"main": "lib/server.js", "dependencies": {"koa": "2"}}"#;
        assert_eq!(
            found(main, &[("lib/server.js", ""), ("index.js", "")]).start.as_deref(),
            Some("node lib/server.js")
        );
        // Both of them run TypeScript as it is.
        let typed = found(
            r#"{"module": "src/index.js", "dependencies": {"elysia": "1"}}"#,
            &[("src/index.ts", ""), ("bun.lock", "")],
        );
        assert_eq!((typed.framework, typed.start.as_deref()), (Some("Elysia"), Some("bun src/index.ts")));
        let bare = found(r#"{"dependencies": {}}"#, &[]);
        assert_eq!((bare.builder, bare.start), (Builder::Node, None));
        // Pages with tools beside them, and something that only builds.
        let pages = found(&json(&[], &["prettier"], &[]), &[("index.html", "")]);
        assert_eq!((pages.builder, pages.build.as_deref()), (Builder::Vite, Some("true")));
        let built = found(&json(&[], &["some-generator"], &[("build", "some-generator")]), &[]);
        assert_eq!((built.builder, built.build, built.output), (Builder::Vite, None, None));
    }

    #[test]
    fn the_top_of_a_workspace_is_no_app() {
        let top = r#"{"workspaces": ["apps/*"], "scripts": {"build": "turbo run build", "start": "turbo run start"}}"#;
        assert_eq!(what(&[("package.json", top)]), Ok(None));
        assert_eq!(what(&[("package.json", r#"{"scripts": {"build": "x"}}"#), ("pnpm-workspace.yaml", "")]), Ok(None));
        let app = r#"{"workspaces": ["packages/*"], "dependencies": {"next": "16"}}"#;
        assert_eq!(found(app, &[]).framework, Some("Next.js"));

        // What is there for the packages, or for their tests, says nothing about the top.
        let top = |build: &str, more: &str| {
            let tools = r#""devDependencies": {"vite": "8", "next": "16"}"#;
            let scripts = format!(r#"{{"build": "{build}", "test": "vitest"{more}}}"#);
            what(&[("package.json", &format!(r#"{{"workspaces": ["apps/*"], {tools}, "scripts": {scripts}}}"#))])
                .unwrap()
        };
        let handed_on = [
            "turbo run build",
            "prisma generate && turbo build",
            "nx run-many -t build",
            "pnpm -r build",
            "pnpm --filter=web build",
            "npm run build --workspaces",
            "npm run build -w apps/web",
            "yarn workspaces foreach -A run build",
            "bun run --filter '*' build",
        ];
        for build in handed_on {
            assert_eq!(top(build, ""), None, "{build}");
        }
        let started = top("turbo run build", r#", "start": "node apps/api/dist/main.js""#).unwrap();
        assert_eq!(started.start.as_deref(), Some("node apps/api/dist/main.js"));
        for build in ["next build", "pnpm --filter ui build && next build"] {
            assert_eq!(top(build, "").unwrap().framework, Some("Next.js"), "{build}");
        }
        let tested = r#"{"workspaces": ["apps/*"], "devDependencies": {"vite": "8"}, "scripts": {"test": "vitest"}}"#;
        assert_eq!(what(&[("package.json", tested)]), Ok(None));
        assert_eq!(found(tested, &[("index.html", "")]).framework, Some("Vite"));
    }

    #[test]
    fn where_a_workspace_has_its_packages() {
        let of = |files: &[(&str, &str)]| {
            let (_tmp, checkout) = dir(files);
            folders(&checkout, checkout.root())
        };
        let npm = r#"{"workspaces": ["apps/*", "./sites/**", "web", "!apps/old", "*", "../x/*", "a/*/b/*"]}"#;
        assert_eq!(of(&[("package.json", npm)]), ["apps", "sites"]);
        assert_eq!(of(&[("package.json", r#"{"workspaces": {"packages": ["ee/apps/*"]}}"#)]), ["ee/apps"]);
        let pnpm = "packages:\n  - \"apps/*\"\n  - 'libs/**' # shared\n  - web\nonlyBuiltDependencies:\n  - esbuild\n";
        assert_eq!(of(&[("package.json", "{}"), ("pnpm-workspace.yaml", pnpm)]), ["apps", "libs"]);
        assert!(of(&[("go.mod", "module x")]).is_empty());
    }

    fn tools_of(package: &str, files: &[(&str, &str)], start: Option<&str>) -> Tools {
        let mut all = vec![("package.json", package)];
        all.extend_from_slice(files);
        let (_tmp, checkout) = dir(&all);
        let package = super::package(&checkout, checkout.root()).unwrap();
        tools(&checkout, None, checkout.root(), &package, start)
    }

    #[test]
    fn the_package_manager_follows_the_lockfile() {
        let manager = |package: &str, files: &[(&str, &str)]| {
            let tools = tools_of(package, files, None);
            (tools.manager, tools.manager_package)
        };
        let is = |name: &'static str, package: &str| (name, package.to_owned());
        assert_eq!(manager("{}", &[]), is("npm", ""));
        assert_eq!(manager("{}", &[("package-lock.json", "")]), is("npm", ""));
        assert_eq!(manager("{}", &[("pnpm-lock.yaml", "lockfileVersion: '6.0'\n")]), is("pnpm", "pnpm@8"));
        assert_eq!(manager("{}", &[("pnpm-lock.yaml", "lockfileVersion: 5.4\n")]), is("pnpm", "pnpm@7"));
        assert_eq!(manager("{}", &[("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")]), is("pnpm", "pnpm@10"));
        let named = r#"{"packageManager": "pnpm@9.1.2+sha512.abc"}"#;
        assert_eq!(manager(named, &[("pnpm-lock.yaml", ""), ("package-lock.json", "")]), is("pnpm", "pnpm@9.1.2"));
        assert_eq!(manager(named, &[("package-lock.json", "")]), is("npm", ""));
        assert_eq!(manager(named, &[]), is("pnpm", "pnpm@9.1.2"));
        let npm = r#"{"packageManager": "npm@11.0.0"}"#;
        assert_eq!(manager(npm, &[("yarn.lock", ""), ("package-lock.json", "")]), is("npm", ""));
        assert_eq!(manager("{}", &[("yarn.lock", "# yarn lockfile v1\n"), ("package-lock.json", "")]), is("yarn", ""));
        let berry = "# This file\n\n__metadata:\n  version: 8\n  cacheKey: 10\n";
        assert_eq!(manager("{}", &[("yarn.lock", berry)]), is("yarn", "@yarnpkg/cli-dist@4"));
        assert_eq!(manager("{}", &[("yarn.lock", "__metadata:\n  version: 6\n")]), is("yarn", "@yarnpkg/cli-dist@3"));
        let yarn = r#"{"packageManager": "yarn@4.9.1"}"#;
        assert_eq!(manager(yarn, &[("yarn.lock", berry)]), is("yarn", "@yarnpkg/cli-dist@4.9.1"));
        assert_eq!(manager("{}", &[("bun.lock", "")]), is("bun", ""));
        let tool = r#"{"devEngines": {"packageManager": {"name": "pnpm", "version": "11.1.2", "onFail": "download"}}}"#;
        assert_eq!(manager(tool, &[("pnpm-lock.yaml", "")]), is("pnpm", "pnpm@11.1.2"));
        let range = r#"{"devEngines": {"packageManager": {"name": "pnpm", "version": "^11"}}}"#;
        assert_eq!(manager(range, &[("pnpm-lock.yaml", "")]), is("pnpm", "pnpm@11"));
        // Nothing but a version reaches the command line of the build.
        let bad = r#"{"packageManager": "pnpm@9; curl x"}"#;
        assert_eq!(manager(bad, &[("pnpm-lock.yaml", "")]), is("pnpm", "pnpm@10"));
    }

    #[test]
    fn the_node_that_is_asked_for() {
        let node =
            |asked: &str| tools_of(&serde_json::json!({ "engines": { "node": asked } }).to_string(), &[], None).node;
        assert_eq!(tools_of("{}", &[], None).node, 24);
        for (asked, want) in [
            (">=18", 24),
            ("22.x", 22),
            ("^22.11.0", 22),
            (">=20 <23", 22),
            ("18.x || 20.x || 22.x", 22),
            ("26", 26),
            (">= 25", 26),
            ("20 - 22", 22),
            // No longer repaired by anybody: the nearest that is.
            ("18.x", 22),
            ("~16.20", 22),
            ("23", 24),
            ("99", 24),
            ("lts/*", 24),
            ("nonsense", 24),
            ("", 24),
        ] {
            assert_eq!(node(asked), want, "{asked}");
        }
        assert_eq!(tools_of("{}", &[(".nvmrc", "v22.3.0\n")], None).node, 22);
        let tool = r#"{"devEngines": {"runtime": {"name": "node", "version": "^22.4.0"}}}"#;
        assert_eq!(tools_of(tool, &[], None).node, 22);
        assert_eq!(tools_of(r#"{"engines": {"node": "22"}}"#, &[(".nvmrc", "lts/*")], None).node, 22);
    }

    #[test]
    fn ranges() {
        for (range, version, want) in [
            ("*", (24, 0, 0), true),
            (">=22.5 <24", (22, 24, 0), true),
            (">22", (22, 24, 0), false),
            ("<=22", (22, 24, 0), true),
            ("<22", (22, 0, 0), false),
            ("~22.5", (22, 24, 0), false),
            ("=22.24.0", (22, 24, 0), true),
            ("v22", (22, 24, 0), true),
        ] {
            assert_eq!(within(range, version), Some(want), "{range}");
        }
        assert_eq!(within("latest", (22, 0, 0)), None);
    }

    #[test]
    fn what_only_development_installs_and_the_server_needs() {
        let package = json(&["express"], &["tsx", "dotenv-cli", "typescript", "@x/run"], &[]);
        let all = |start: &str| tools_of(&package, &[], Some(start)).all_packages;
        assert!(all("tsx src/index.ts") && all("dotenv -e .env -- node a.js") && all("node --import tsx a.ts"));
        assert!(all("node -r @x/run/register a.js"));
        assert!(!all("node dist/index.js") && !all("express"));
        let prisma =
            |version: &str| tools_of(&json(&[&format!("@prisma/client={version}")], &[], &[]), &[], None).system;
        assert_eq!((prisma("^6.2.0"), prisma("^7.0.0")), ("openssl", ""));
    }

    #[test]
    fn an_app_of_a_workspace() {
        let app = r#"{"name": "@shop/web", "dependencies": {"next": "16"}, "scripts": {"build": "next build"}}"#;
        let plan = |top: &str, files: &[(&str, &str)]| {
            let mut all = vec![("package.json", top), ("apps/web/package.json", app)];
            all.extend_from_slice(files);
            let (_tmp, checkout) = dir(&all);
            let inside = checkout.root().join("apps/web");
            let whole = workspace(&checkout, &inside);
            let package = super::package(&checkout, &inside).unwrap();
            let tools = tools(&checkout, whole.as_deref(), &inside, &package, None);
            (whole.is_some_and(|whole| whole == checkout.root()), tools.manager, tools.build_with)
        };
        let pnpm = [("pnpm-workspace.yaml", "packages:\n  - apps/*\n"), ("pnpm-lock.yaml", "lockfileVersion: '9.0'")];
        assert_eq!(plan("{}", &pnpm), (true, "pnpm", Some("cd /app && pnpm --filter @shop/web... run build".into())));
        let turbo = r#"{"workspaces": ["apps/*"], "devDependencies": {"turbo": "2"}}"#;
        assert_eq!(plan(turbo, &[]), (true, "npm", Some("cd /app && turbo run build --filter=@shop/web".into())));
        let plain = r#"{"workspaces": ["apps/*"]}"#;
        assert_eq!(plan(plain, &[("yarn.lock", "")]), (true, "yarn", None));
        // Two projects side by side are none.
        assert!(!plan("{}", &[]).0);
    }
}
