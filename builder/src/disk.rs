//! Where a project keeps its data when that is a file of its own, SQLite's most often: in one folder of its image, which
//! a disk can take the place of. Variables lead the code there, and where its files have fixed names, links do. The
//! control plane decides what comes of it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::detect::{Builder, text};
use crate::image::Dockerfile;
use crate::paths::Checkout;
use crate::spec::valid_env_key;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Disk {
    /// The folder that would hold it. None: only the code knows where the file lies.
    pub path: Option<String>,
    /// `DATABASE_URL` = `file:/data/app.db`: with these the code looks there.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub variables: BTreeMap<String, String>,
    /// What the code itself names, as seen from the project's folder, or from the top: the image has a link in the place
    /// of each, to the file of the same name in the folder, or to the folder itself for one that ends with `/`.
    #[serde(skip)]
    pub links: BTreeSet<String>,
    /// The repository brings the file, and nothing in its code writes to one, as far as anybody can see. A disk would
    /// keep it as it is today, whatever the repository brings tomorrow.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub only_read: bool,
}

/// Where the variables and the links lead.
pub const FOLDER: &str = "/data";
const MAX_FILES: usize = 300;

/// The last step of an image, for each folder that the code runs in: it puts the links, whose names are in `KEPT`.
const LINKED: &str = include_str!("linked.sh");
/// The same where nobody knows which file it will be: the code can write beside itself.
const WRITABLE: &str = "cd \"$1\" && find . \\( -name node_modules -o -name vendor -o -name .next \\) -prune \
     -o \\( -type d -o -name '*.db' -o -name '*.sqlite*' \\) -exec chown 10001:10001 {} +";

// ------------------------------------------------------------------ the address of a file

/// `sqlite:///./app.db?mode=rwc` in its parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Address<'a> {
    /// `sqlite`, `sqlite+aiosqlite`, `file`. None: it is a path and nothing else.
    kind: Option<&'a str>,
    /// How many `/` stand before the path. With `kind` they say whether a path begins at the top.
    slashes: usize,
    path: &'a str,
    options: &'a str,
}

/// Neither a shell nor a file knows it for something else than a name.
fn is_plain(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

/// `shop.db`
fn is_a_database(name: &str) -> bool {
    const ENDS: [&str; 5] = [".db", ".db3", ".sqlite", ".sqlite3", ".s3db"];
    ENDS.iter().any(|end| name.strip_suffix(end).is_some_and(|name| !name.is_empty()))
}

/// What such a value says, if it is the file of a database.
fn address(value: &str) -> Option<Address<'_>> {
    let (address, options) = value.split_at(value.find('?').unwrap_or(value.len()));
    let (kind, rest) = match address.split_once(':') {
        Some((kind, rest)) if kind == "file" || (kind.starts_with("sqlite") && is_plain(kind)) => (Some(kind), rest),
        Some(_) => return None,
        None => (None, address),
    };
    let path = rest.trim_start_matches('/');
    let found = Address { kind, slashes: rest.len() - path.len(), path, options };
    let is_one = match kind {
        Some("file") => is_a_database(found.base()) || !path.contains('.'),
        Some(_) => true,
        None => is_a_database(found.base()) && !value.contains(char::is_whitespace),
    };
    (is_one && !found.base().is_empty() && !path.contains(":memory:")).then_some(found)
}

impl<'a> Address<'a> {
    fn base(self) -> &'a str {
        self.path.rsplit('/').next().unwrap_or(self.path)
    }

    /// Whether the path begins at the top: `/data/app.db`, `file:///data/app.db`, and in Python `sqlite:////data/app.db`.
    fn is_whole(self, builder: Builder) -> bool {
        let slashes = match (self.kind, builder) {
            (None, _) => 1,
            (Some(kind), Builder::Python | Builder::Php) if kind != "file" => 4,
            _ => 3,
        };
        self.slashes == 1 || self.slashes == slashes
    }

    /// The same file in `folder`. `file:./dev.db` is `file:/data/dev.db` there.
    fn moved_to(self, folder: &str, builder: Builder) -> String {
        let file = format!("{folder}/{}", if is_plain(self.base()) { self.base() } else { "app.db" });
        let Some(kind) = self.kind else { return file };
        // SQLAlchemy and Doctrine count the slash that a path begins with beside the three of the address.
        let before = match (self.slashes, builder) {
            (0 | 1, _) => "",
            (_, Builder::Python | Builder::Php) => "///",
            _ => "//",
        };
        format!("{kind}:{before}{file}{}", self.options)
    }

    /// Where the file lies, as seen from the project's folder, `inside`, or from the top when it is somewhere else.
    /// `from`: the folder that a path begins at which does not begin at the top. None: nobody can say it.
    fn place(self, from: &str, inside: &str, builder: Builder) -> Option<String> {
        const OF_THE_SYSTEM: [&str; 11] =
            ["bin", "boot", "dev", "etc", "lib", "proc", "run", "sbin", "sys", "tmp", "usr"];
        let whole = self.is_whole(builder);
        let mut parts: Vec<&str> = Vec::new();
        for part in (if whole { "" } else { from }).split('/').chain(self.path.split('/')) {
            match part {
                "" | "." => {}
                ".." => drop(parts.pop()?),
                part if is_plain(part) => parts.push(part),
                _ => return None,
            }
        }
        let path = parts.join("/");
        if !whole {
            return Some(path);
        }
        let of_the_project = inside.trim_start_matches('/');
        match path.strip_prefix(of_the_project).and_then(|below| below.strip_prefix('/')) {
            Some(below) => Some(below.to_owned()),
            None => (!OF_THE_SYSTEM.contains(parts.first()?)).then(|| format!("/{path}")),
        }
    }
}

/// The same variable while it is built: nothing of that file stays.
pub fn while_built(value: &str) -> String {
    match address(value) {
        Some(found) => Address { options: "", ..found }.moved_to("/tmp", Builder::Node),
        None => "/tmp".to_owned(),
    }
}

// ------------------------------------------------------------------ what a line of code says

/// What stands between quotes. Between those of the last kind there may be more of the others.
fn quoted(line: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for quotes in [&['"', '\''][..], &['`']] {
        let mut rest = line;
        while let Some(from) = rest.find(quotes) {
            let (quote, inside) = rest[from..].split_at(1);
            let Some(to) = inside.find(quote) else { break };
            found.push(&inside[..to]);
            rest = &inside[to + 1..];
        }
    }
    found
}

fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|word| !word.is_empty())
}

/// The name of a variable that may lead to a file: not `NODE_ENV`, and not `PORT`.
fn is_a_variable(word: &str) -> bool {
    let right = word.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    right && word.len() > 2 && !word.ends_with("ENV") && !word.ends_with("PORT") && valid_env_key(word)
}

/// A folder and not a file, by its name: `DATA_DIR`.
fn is_a_folder(variable: &str) -> bool {
    ["DIR", "DIRECTORY", "FOLDER"].iter().any(|end| variable.ends_with(end))
}

/// `TEST_DATABASE_URL`
fn is_of_the_tests(variable: &str) -> bool {
    variable.contains("TEST")
}

/// The variable that a line reads: `process.env.DB_FILE`, `os.getenv("DB_FILE", …)`, `env::var("DB_FILE")`.
fn variable_in(line: &str) -> Option<&str> {
    let at = line.to_ascii_lowercase().find("env")?;
    words(line.get(at + 3..)?).find(|word| is_a_variable(word))
}

/// The name that a line gives a value to: `path := …`, `const path: string = …`.
fn assigned(line: &str) -> Option<&str> {
    const BEFORE: [&str; 10] = ["const", "let", "var", "mut", "export", "static", "pub", "self", "this", "if"];
    let (name, value) = line.split_once('=')?;
    let compares = value.starts_with(['=', '>']) || name.ends_with(['!', '<', '>']);
    words(name).find(|word| !compares && !BEFORE.contains(word))
}

/// The folder that a path begins at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    /// The one that the code runs in.
    Runs,
    /// The one of the file with the line.
    Here,
    /// The project's.
    Top,
    /// Only the code knows it.
    Nobody,
}

/// What puts paths together.
const JOINS: [&str; 5] = ["join(", "Join(", "joinpath(", "resolve(", "URL("];
/// `AdonisJS` has a folder for such files, in the one that it runs in: `app.tmpPath('db.sqlite3')`.
const OF_ADONIS: (&str, &str) = ("app.tmpPath(", "build/tmp");

/// A line with the value of the variable in the place where it reads it, if that is only a part of a path there:
/// `app.tmpPath(env.get('DB_DATABASE'))` with `DB_DATABASE=db.sqlite3`. `listed`: what the example of a `.env` says.
/// Else the line says it itself, for when the variable is not set.
fn put_in(line: &str, variable: &str, listed: Option<&str>) -> Option<String> {
    let (before, behind) = line.split_once(variable)?;
    // What reads it: `process.env.`, `env.get('`, `$_ENV['`.
    let quoted_by = ['"', '\''].into_iter().find(|quote| before.ends_with(*quote));
    let before = before.trim_end_matches(['"', '\'']).trim_end_matches(['(', '[']);
    let before = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'));
    let behind = quoted_by.map_or(behind, |quote| {
        let behind = behind.trim_start_matches(quote);
        behind.strip_prefix([')', ']']).unwrap_or(behind)
    });
    let of_the_line = || quoted(behind).into_iter().next().filter(|_| behind.trim_start().starts_with(['|', '?', ',']));
    let value = listed.or_else(of_the_line)?;
    address(value).filter(|address| address.kind.is_none() && address.slashes == 0)?;
    // `./data/${process.env.DB_FILE}`
    if let (Some(before), Some(behind)) = (before.strip_suffix("${"), behind.strip_prefix('}')) {
        return before.ends_with('/').then(|| format!("{before}{value}{behind}"));
    }
    let joined = before.trim_end();
    let folder = joined.trim_end_matches(['+', '.']).trim_end();
    let is_a_part = joined.ends_with(OF_ADONIS.0)
        || joined.ends_with(',') && ["join(", "Join("].iter().any(|join| joined.contains(join))
        || folder.len() < joined.len() && ["/'", "/\""].iter().any(|end| folder.ends_with(end));
    is_a_part.then(|| format!("{before}'{value}'{behind}"))
}

/// The file that a line names, and where its path begins.
fn file_in(line: &str) -> Option<(String, From)> {
    const RUNS: [&str; 2] = ["process.cwd()", "os.getcwd()"];
    const HERE: [&str; 4] = ["import.meta.dirname", "__dirname", "__DIR__", "__file__"];
    // What may stand between these and the path.
    const STEPS: [&str; 5] = ["absolute", "join", "parent", "path", "resolve"];
    if let Some((_, rest)) = line.split_once(OF_ADONIS.0) {
        let file = quoted(rest).into_iter().find(|part| address(part).is_some())?;
        return Some((format!("{}/{file}", OF_ADONIS.1), From::Top));
    }
    for (marks, from) in [(&RUNS[..], From::Runs), (&HERE[..], From::Here)] {
        let Some((_, rest)) = marks.iter().find_map(|mark| line.split_once(mark)) else { continue };
        // `${process.cwd()}/data/app.db`
        let parts = match rest.strip_prefix('}') {
            Some(rest) => vec![rest.split(['`', '"', '\'']).next().unwrap_or(rest)],
            None => quoted(rest),
        };
        let last = parts.iter().position(|part| address(part).is_some())?;
        let path = parts[..=last].join("/");
        let between = rest.split(parts[last]).next().unwrap_or_default();
        let knows = |word: &str| STEPS.contains(&word) || parts[..last].iter().any(|part| part.contains(word));
        let from = if words(between).all(knows) { from } else { From::Nobody };
        return Some((path.trim_start_matches('/').to_owned(), from));
    }
    let value = quoted(line).into_iter().find(|value| address(value).is_some())?;
    let before = line.split(value).next().unwrap_or_default();
    let before = before.trim_end_matches(['"', '\'', '`']).trim_end();
    let is_a_part = before.ends_with(['+', '.', '/', '%']) || JOINS.iter().any(|join| before.contains(join));
    Some((value.to_owned(), if is_a_part { From::Nobody } else { From::Runs }))
}

// ------------------------------------------------------------------ what the project says

/// A project, as far as this has to know it.
#[derive(Clone, Copy)]
pub struct Project<'a> {
    pub checkout: &'a Checkout,
    pub dir: &'a Path,
    /// The folder of the image that its code runs in.
    pub inside: &'a str,
    pub builder: Builder,
    pub framework: Option<&'a str>,
    pub start: Option<&'a str>,
    /// What its own Dockerfile says.
    pub dockerfile: Option<&'a str>,
    /// The folders of the disks that it has.
    pub disks: &'a [String],
}

/// What its code says about its files.
#[derive(Default)]
struct Written {
    /// It uses SQLite at all.
    opens: bool,
    /// What the example of a `.env` says of them.
    listed: BTreeMap<String, String>,
    variables: BTreeMap<String, String>,
    /// Where they lie as long as no variable says otherwise.
    places: BTreeSet<String>,
    /// There is one that no variable names, and nobody can say its place.
    unknown: bool,
    /// Something puts more into a database.
    writes: bool,
    /// There is one that it opens for reading alone.
    reads: bool,
}

impl Project<'_> {
    /// Where its data lies. None: it keeps nothing in a file, as far as anybody can see. `listed`: what its example of
    /// a `.env` says. `known`: what its tools do, if they work with one.
    pub fn disk(self, listed: &[(String, String)], known: Option<Disk>) -> Option<Disk> {
        let at = |path: String| Some(Disk { path: Some(path), ..Disk::default() });
        if let Some(folder) = self.dockerfile.and_then(|dockerfile| self.of_an_image(dockerfile)) {
            return at(folder);
        }
        let mut written = Written { opens: known.is_some() || self.has_a_driver(), ..Written::default() };
        for (name, value) in listed.iter().filter(|(name, _)| !is_of_the_tests(name)) {
            if let Some(address) = address(value) {
                written.opens = true;
                written.listed.insert(name.clone(), value.clone());
                written.variables.insert(name.clone(), address.moved_to(FOLDER, self.builder));
                // Prisma's begin at the folder of its schema.
                let places = ["", "prisma"].iter().filter_map(|from| address.place(from, self.inside, self.builder));
                written.places.extend(places.filter(|place| self.checkout.has_file(self.dir, place)));
            }
        }
        let ends: &[&str] = match self.builder {
            Builder::Nextjs | Builder::Node | Builder::Bun => &[".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx"],
            Builder::Go => &[".go"],
            Builder::Rust => &[".rs"],
            Builder::Python => &[".py"],
            Builder::Php => &[".php"],
            Builder::Ruby => &[".rb"],
            // What an image of its own does with its code nobody knows here.
            Builder::Dockerfile | Builder::Vite | Builder::Static => &[],
        };
        let beside = self.beside();
        let is_code = |file: &String| !["test", ".spec.", "seed"].iter().any(|word| file.contains(word));
        for file in ends.iter().flat_map(|end| self.checkout.files(self.dir, end, MAX_FILES)).filter(is_code) {
            let code = text(self.checkout, self.dir, &[&file]).unwrap_or_default();
            self.read(&file, &code, beside, &mut written);
        }
        if let Some(known) = known {
            // Its tools read the variable that their settings name, whatever the code says of itself.
            for (name, value) in known.variables {
                written.variables.entry(name).or_insert(value);
            }
            written.places.extend(known.links);
        }
        if !written.opens {
            return None;
        }
        if self.framework == Some("PocketBase") {
            return at(format!("{}/pb_data", self.inside));
        }
        // A disk that is there already.
        let whole = |place: &String| {
            if place.starts_with('/') { place.clone() } else { format!("{}/{place}", self.inside) }
        };
        let is_in = |place: &String, disk: &str| {
            whole(place).strip_prefix(disk.trim_end_matches('/')).is_some_and(|below| below.starts_with('/'))
        };
        if let Some(disk) = self.disks.iter().find(|disk| written.places.iter().any(|place| is_in(place, disk))) {
            return at(disk.clone());
        }
        let is_known = !written.places.is_empty() && !written.unknown;
        if written.variables.is_empty() && !is_known {
            return (written.unknown || !written.reads).then(Disk::default);
        }
        // Rails and the like write, and no line of the code shows how.
        let writes = written.writes || self.builder == Builder::Ruby;
        let only_read = !writes && written.places.iter().any(|place| self.checkout.has_file(self.dir, place));
        written.places.retain(|place| !is_in(place, FOLDER));
        let Some(links) = self.links(&written.places) else {
            let path = (!written.variables.is_empty()).then(|| FOLDER.to_owned());
            return Some(Disk { path, variables: written.variables, links: BTreeSet::new(), only_read });
        };
        Some(Disk { path: Some(FOLDER.to_owned()), variables: written.variables, links, only_read })
    }

    /// The one for what visitors send, beside a database. `folder`: where the project puts it.
    pub fn disk_for_files(self, folder: &str) -> Option<Disk> {
        let at = |path: String| Some(Disk { path: Some(path), ..Disk::default() });
        if let Some(dockerfile) = self.dockerfile {
            let top = folder_of(dockerfile)?;
            return at(self.of_an_image(dockerfile).unwrap_or(format!("{}/{folder}", top.trim_end_matches('/'))));
        }
        let place = format!("{}/{folder}", self.inside);
        match self.disks.iter().find(|disk| Path::new(&place).starts_with(disk)) {
            Some(disk) => at(disk.clone()),
            None => Some(Disk {
                links: BTreeSet::from([format!("{folder}/")]),
                ..Disk { path: Some(FOLDER.to_owned()), ..Disk::default() }
            }),
        }
    }

    /// The links for these files. None: two of them have one name, and would be one file there.
    fn links(self, places: &BTreeSet<String>) -> Option<BTreeSet<String>> {
        let parts = |place: &'_ String| match place.rsplit_once('/') {
            Some((folder, name)) => (folder.to_owned(), name.to_owned()),
            None => (String::new(), place.clone()),
        };
        let names: BTreeSet<String> = places.iter().map(|place| parts(place).1).collect();
        if names.len() != places.len() {
            return None;
        }
        let folders: BTreeSet<String> =
            places.iter().map(|place| parts(place).0).filter(|dir| !dir.is_empty()).collect();
        // A folder with nothing else in it: whatever the program puts there beside its database stays with it.
        let is_free = |folder: &String| {
            let inside = self.checkout.entries(&self.dir.join(folder));
            !folder.starts_with('/') && inside.iter().all(|(name, is_dir)| !is_dir && is_a_database(name))
        };
        match folders.first().filter(|folder| folders.len() == 1 && is_free(folder)) {
            Some(folder) => {
                let beside = places.iter().filter(|place| !place.contains('/')).cloned();
                Some(beside.chain([format!("{folder}/")]).collect())
            }
            None => Some(places.clone()),
        }
    }

    /// Whether what it is made with has SQLite in it.
    fn has_a_driver(self) -> bool {
        const JAVASCRIPT: (&str, &[&str]) = ("package.json", &["\"better-sqlite3\"", "\"sqlite3\"", "\"sqlite\""]);
        const GO: (&str, &[&str]) = ("go.mod", &["sqlite", "pocketbase"]);
        const RUST: (&str, &[&str]) = ("Cargo.toml", &["sqlite"]);
        const RUBY: (&str, &[&str]) = ("Gemfile", &["sqlite3"]);
        let lists: &[(&str, &[&str])] = match self.builder {
            Builder::Go => &[GO],
            Builder::Rust => &[RUST],
            Builder::Nextjs | Builder::Node | Builder::Bun => &[JAVASCRIPT],
            Builder::Ruby => &[RUBY],
            Builder::Dockerfile => &[JAVASCRIPT, GO, RUST, RUBY],
            _ => &[],
        };
        lists.iter().any(|(file, words)| {
            let list = text(self.checkout, self.dir, &[file]).unwrap_or_default();
            words.iter().any(|word| list.contains(word))
        })
    }

    /// The folder that a path begins at which does not begin at the top, as seen from the project's. None: its command
    /// goes elsewhere first.
    fn beside(self) -> Option<&'static str> {
        if self.start.is_some_and(|start| start.contains("cd ") || start.contains("chdir")) {
            return None;
        }
        let lists = ["requirements.txt", "pyproject.toml", "Pipfile"];
        let flask = |list: &&str| {
            let list = text(self.checkout, self.dir, &[list]).unwrap_or_default().to_ascii_lowercase();
            list.contains("flask-sqlalchemy")
        };
        Some(if self.builder == Builder::Python && lists.iter().any(flask) { "instance" } else { "" })
    }

    /// `beside`: where the path of an address begins ([`Self::beside`]).
    fn read(self, file: &str, code: &str, beside: Option<&str>, written: &mut Written) {
        const OPENS: [&str; 8] = [
            "node:sqlite",
            "bun:sqlite",
            "sqlite3.connect(",
            "aiosqlite.connect(",
            "sqlite+aiosqlite:",
            "new SQLite3(",
            "'sqlite:",
            "\"sqlite:",
        ];
        // In small letters, as the two below.
        const WRITES: [&str; 13] = [
            "insert",
            "create table",
            "delete from",
            "replace into",
            ".create(",
            ".createmany(",
            ".save(",
            ".update({",
            ".updatemany(",
            ".upsert(",
            ".deletemany(",
            ".commit()",
            "session.add",
        ];
        const ONLY_READS: [&str; 4] = ["readonly", "read_only", "mode=ro", "immutable=1"];
        let small = code.to_ascii_lowercase();
        written.writes |= WRITES.iter().any(|word| small.contains(word)) || updates(&small);
        let builder = self.builder;
        // Pydantic reads each field of such a class from the variable of that name.
        let fields = builder == Builder::Python && code.contains("BaseSettings") && !code.contains("env_prefix");
        let settings = builder != Builder::Python && (file.contains("env") || file.contains("config"));
        // What holds a variable: `path := os.Getenv("DB_PATH")`.
        let mut holds: BTreeMap<&str, &str> = BTreeMap::new();
        let (mut before, mut read) = ("", None);
        for line in code.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let hash = matches!(builder, Builder::Python | Builder::Php | Builder::Ruby) && line.starts_with('#');
            if hash || line.starts_with("//") || line.starts_with('*') {
                continue;
            }
            // It goes on where the one before it has stopped.
            let goes_on = before.ends_with(['=', '(', '|', '?']) || line.starts_with(['.', '|', '?']);
            read = variable_in(line).or(read.filter(|_| goes_on));
            before = line;
            // `env('DATABASE_TEST_URL', 'sqlite://127.0.0.1/tmp/tests.sqlite')`: what only its tests keep.
            if read.is_some_and(is_of_the_tests) {
                continue;
            }
            written.opens |= OPENS.iter().any(|word| line.contains(word));
            if let (Some(name), Some(variable)) = (assigned(line), read) {
                holds.insert(name, variable);
            }
            // Only a part of the path. Python takes the last one that begins at the top, wherever it stands.
            let part = read.filter(|_| builder != Builder::Python).and_then(|name| {
                put_in(line, name, written.listed.get(name).map(String::as_str)).inspect(|_| {
                    written.variables.remove(name);
                })
            });
            let is_a_part = part.is_some();
            let line = part.as_deref().unwrap_or(line);
            let Some((value, from)) = file_in(line) else { continue };
            let Some(address) = address(&value) else { continue };
            if address.kind == Some("file") && !is_a_database(address.base()) {
                continue;
            }
            let small = line.to_ascii_lowercase();
            if ONLY_READS.iter().any(|word| small.contains(word)) && !small.contains("false") {
                written.reads = true;
                continue;
            }
            written.opens |= address.kind.is_some();

            let first = words(line).next().unwrap_or_default();
            let field = first.to_ascii_uppercase();
            let is_first = line.strip_prefix(first).is_some_and(|rest| rest.starts_with([':', ' ', '=']));
            let of_the_line = || match first {
                // `DATABASE_URL: z.string().default("file:./dev.db")` in `env.ts`
                _ if settings && is_first && is_a_variable(first) => Some(first),
                _ if fields && is_first && is_a_variable(&field) => Some(&*field),
                _ => None,
            };
            let joins = JOINS.iter().any(|join| line.contains(join));
            let falls_back = ["||", "??", " or "].iter().any(|or| line.contains(or));
            let held = || {
                let is_it =
                    |word: &str, of: &str| assigned(line) == Some(word) || falls_back || (joins && is_a_folder(of));
                words(line).find_map(|word| holds.get(word).copied().filter(|of| is_it(word, of)))
            };
            let place = || {
                let folder = self.begins(file, line, from, address, beside)?;
                address.place(&folder, self.inside, builder)
            };
            let variable = if is_a_part { None } else { read.or_else(of_the_line).or_else(held) };
            match variable {
                Some(name) if is_a_folder(name) => {
                    written.variables.entry(name.to_owned()).or_insert_with(|| FOLDER.to_owned());
                }
                // It is a part of the path, or there is more behind it.
                Some(name) if from == From::Nobody && !is_the_whole(line, name) => written.unknown = true,
                Some(name) => {
                    written.variables.entry(name.to_owned()).or_insert_with(|| address.moved_to(FOLDER, builder));
                    written.places.extend(place());
                }
                // That is meant to be gone.
                None if address.is_whole(builder) && address.path.starts_with("tmp/") => {}
                None => match place() {
                    Some(path) => drop(written.places.insert(path)),
                    None => written.unknown = true,
                },
            }
        }
    }

    /// The folder that the path of a file begins at which a line names, as seen from the project's.
    fn begins(self, file: &str, line: &str, from: From, address: Address<'_>, beside: Option<&str>) -> Option<String> {
        let folder = file.rsplit_once('/').map_or("", |(folder, _)| folder);
        match from {
            From::Nobody => None,
            From::Top => Some(String::new()),
            _ if address.is_whole(self.builder) => Some(String::new()),
            From::Runs => match self.builder {
                // A page runs in the folder of the one that was asked for, which mostly lies at the top.
                Builder::Php => folder.is_empty().then(String::new),
                _ if address.kind.is_none_or(|kind| kind == "file") => beside.map(|_| String::new()),
                _ => beside.map(str::to_owned),
            },
            From::Here => {
                let alone = matches!(self.framework, None | Some("Express" | "Fastify" | "Hono" | "Koa" | "Elysia"));
                let as_it_lies = match self.builder {
                    Builder::Python | Builder::Php => true,
                    // What is built lies in another folder than its source, though as deep.
                    Builder::Node | Builder::Bun => alone && (!file.ends_with("ts") || address.path.starts_with("..")),
                    _ => false,
                };
                // `Path(__file__).parent.parent`, `dirname(dirname(__file__))`, `dirname(__DIR__)`
                let steps = line.matches(".parent").count() + line.matches("dirname(").count();
                let up = if line.contains("__DIR__") { steps } else { steps.saturating_sub(1) };
                as_it_lies.then(|| format!("{folder}{}", "/..".repeat(up)))
            }
        }
    }

    /// The folder that an image of its own says that it keeps: `VOLUME /data`, `VOLUME ["/data"]`.
    fn of_an_image(self, dockerfile: &str) -> Option<String> {
        if let Some(volume) = instruction(dockerfile, "VOLUME") {
            let first = quoted(volume).first().copied().or_else(|| volume.split_whitespace().next())?;
            let first = first.trim_end_matches('/');
            let can = first.starts_with('/') && first != "/app" && first.split('/').all(is_plain);
            return can.then(|| first.to_owned());
        }
        // Rails, whose own Dockerfile says nothing of it.
        let settings = text(self.checkout, self.dir, &["config/database.yml"])?;
        let at = folder_of(dockerfile)?;
        let is_it = settings.contains("sqlite3") && settings.contains("storage/");
        is_it.then(|| format!("{}/storage", at.trim_end_matches('/')))
    }
}

/// SQL that changes rows, in small letters and however it is broken into lines: `update words as w set seen = 1`.
/// In a sentence about the set of something no column follows.
fn updates(small: &str) -> bool {
    let quotes = ['"', '\'', '`'];
    small.split("update ").skip(1).any(|rest| {
        let mut words = rest.split_whitespace();
        words.by_ref().take(4).any(|word| word.trim_end_matches(quotes) == "set")
            && words.next().is_some_and(|column| {
                column.contains('=')
                    || column.starts_with(['"', '\'', '`', '$', '{', '%', '[', '+', '.'])
                    || words.next().is_some_and(|next| next.starts_with('='))
            })
    })
}

/// Whether a variable is all of the path, and what stands behind it is there for when it is not set:
/// `process.env.DB_FILE || join(root, "app.db")`.
fn is_the_whole(line: &str, variable: &str) -> bool {
    match line.split_once(variable) {
        Some((before, behind)) => {
            let falls_back = behind.trim_start_matches(['"', '\'', ']', ')']).trim_start();
            !JOINS.iter().any(|join| before.contains(join)) && falls_back.starts_with(['|', '?', ',', 'o'])
        }
        // It is read in another line, and only its value stands in this one.
        None => true,
    }
}

/// What stands behind an instruction in the last stage of a Dockerfile, the last of its kind.
fn instruction<'a>(dockerfile: &'a str, name: &str) -> Option<&'a str> {
    let lines = dockerfile.lines().filter_map(|line| line.trim().split_once(char::is_whitespace));
    lines.fold(None, |found, (word, rest)| match word {
        word if word.eq_ignore_ascii_case("FROM") => None,
        word if word.eq_ignore_ascii_case(name) => Some(rest.trim()),
        _ => found,
    })
}

/// The folder that an image starts in, whichever of its stages says so.
fn folder_of(dockerfile: &str) -> Option<String> {
    let image = Dockerfile::read(dockerfile, &[]);
    let folder = image.folder(image.stage(None)?)?;
    (folder.starts_with('/') && folder != "/").then(|| folder.to_owned())
}

/// The disk of a project whose settings ask for the address with `url = env("DATABASE_URL")`. `kind`: how one begins.
pub fn named_by(settings: &[&str], kind: &str) -> Disk {
    let mut lines = settings.iter().flat_map(|text| text.lines()).filter(|line| line.contains("url"));
    let name = lines.find_map(variable_in);
    Disk {
        variables: name.map(|name| (name.to_owned(), format!("{kind}{FOLDER}/app.db"))).into_iter().collect(),
        ..Disk::default()
    }
}

/// The same of Prisma. Its schema may say the address itself, `url = "file:./dev.db"`, and that begins at its `folder`.
pub fn of_prisma(schema: &str, folder: &str, config: &str) -> Disk {
    let mut disk = named_by(&[schema, config], "file:");
    if disk.variables.is_empty() {
        let mut urls = schema.lines().filter(|line| words(line).next() == Some("url"));
        disk.links.extend(urls.find_map(|line| address(quoted(line).first()?)?.place(folder, "/app", Builder::Node)));
    }
    disk
}

/// What makes room for the files in the image of a project: the last step of its template. None: nothing is to do.
/// `writes`: whether its code can write beside itself anyway.
pub fn room(disk: &Disk, writes: bool) -> Option<(String, &'static str)> {
    match disk {
        Disk { path: None, .. } if !writes => Some((String::new(), WRITABLE)),
        Disk { links, .. } if links.is_empty() => None,
        Disk { links, .. } => Some((links.iter().map(String::as_str).collect::<Vec<_>>().join(" "), LINKED)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;

    #[test]
    fn the_same_file_on_a_disk() {
        let moved = |value: &str, builder| address(value).map(|address| address.moved_to(FOLDER, builder));
        for (value, builder, there) in [
            ("file:./dev.db", Builder::Node, "file:/data/dev.db"),
            ("file:./prisma/dev.db?connection_limit=1", Builder::Node, "file:/data/dev.db?connection_limit=1"),
            ("file:///srv/dev.db", Builder::Node, "file:///data/dev.db"),
            ("file:local", Builder::Node, "file:/data/local"),
            ("./data/app.sqlite", Builder::Node, "/data/app.sqlite"),
            ("app.db", Builder::Go, "/data/app.db"),
            ("sqlite:data.db", Builder::Rust, "sqlite:/data/data.db"),
            ("sqlite://data.db?mode=rwc", Builder::Rust, "sqlite:///data/data.db?mode=rwc"),
            ("sqlite:///./app.db", Builder::Python, "sqlite:////data/app.db"),
            ("sqlite+aiosqlite:///db/app.sqlite3", Builder::Python, "sqlite+aiosqlite:////data/app.sqlite3"),
            ("sqlite:///%kernel.project_dir%/var/data_%kernel.environment%.db", Builder::Php, "sqlite:////data/app.db"),
        ] {
            assert_eq!(moved(value, builder).as_deref(), Some(there), "{value}");
        }
        for other in [
            "",
            ".db",
            "sqlite",
            "sqlite::memory:",
            "sqlite://",
            "sqlite$(x):a.db",
            "file::memory:?cache=shared",
            "file:../lib/key.pem",
            "postgres://a@b/app.db",
            "C:\\app.db",
            "my app.db",
            "app.json",
        ] {
            assert_eq!(moved(other, Builder::Node), None, "{other}");
        }
        assert_eq!(while_built("file:/data/dev.db?connection_limit=1"), "file:/tmp/dev.db");
        assert_eq!(while_built("sqlite:///data/data.db"), "sqlite:///tmp/data.db");
        assert_eq!(while_built("/data/app.db"), "/tmp/app.db");
        assert_eq!(while_built("/data"), "/tmp");
    }

    /// The folder, the variables and the links in one line, `-` for a file that only the code knows.
    fn found_beside(
        disks: &[&str],
        builder: Builder,
        framework: Option<&str>,
        files: &[(&str, &str)],
    ) -> Option<String> {
        let (_tmp, checkout) = dir(files);
        let of = |name: &str| text(&checkout, checkout.root(), &[name]);
        let dockerfile = of("Dockerfile");
        let disks: Vec<String> = disks.iter().map(|&disk| disk.to_owned()).collect();
        let project = Project {
            checkout: &checkout,
            dir: checkout.root(),
            inside: "/app",
            builder,
            framework,
            start: None,
            dockerfile: dockerfile.as_deref(),
            disks: &disks,
        };
        let disk = project.disk(&crate::needs::lines(&of(".env.example").unwrap_or_default()), None)?;
        let mut line = disk.path.unwrap_or_else(|| "-".to_owned());
        disk.variables.iter().for_each(|(name, value)| line += &format!(" {name}={value}"));
        disk.links.iter().for_each(|link| line += &format!(" @{link}"));
        Some(if disk.only_read { line + ", only read" } else { line })
    }

    fn found(builder: Builder, framework: Option<&str>, files: &[(&str, &str)]) -> Option<String> {
        found_beside(&[], builder, framework, files)
    }

    #[track_caller]
    fn is(found: Option<String>, expected: &str) {
        assert_eq!(found.as_deref(), Some(expected));
    }

    const DRIVER: &str = r#"{"dependencies": {"better-sqlite3": "12"}}"#;

    #[test]
    fn a_variable_leads_there() {
        let example = ".env.example";
        let listed = [
            ("package.json", "{}"),
            (example, "DATABASE_URL=\"file:./dev.db\"\nTEST_DATABASE_URL=file:./test.db\nPORT=3000"),
            ("db.js", "new Database(process.env.DATABASE_URL)"),
        ];
        is(found(Builder::Node, None, &listed), "/data DATABASE_URL=file:/data/dev.db");
        // One that comes with the repository is there from the first day on.
        let with_it = [listed[0], listed[1], ("prisma/schema.prisma", ""), ("prisma/dev.db", "")];
        is(found(Builder::Node, None, &with_it), "/data DATABASE_URL=file:/data/dev.db @prisma/dev.db, only read");
        let mut with_more = with_it.to_vec();
        with_more.push(("links.js", "await db.link.create({ data })"));
        is(found(Builder::Node, None, &with_more), "/data DATABASE_URL=file:/data/dev.db @prisma/dev.db");
        for (code, disk) in [
            ("new Database(process.env.DB_FILE ?? './data/shop.db');", "DB_FILE=/data/shop.db @data/"),
            ("open(join(process.env.DATA_DIR ?? '.', 'shop.db'))", "DATA_DIR=/data"),
            ("const dir = process.env.DATA_DIR || './data';\nopen(join(dir, 'shop.db'));", "DATA_DIR=/data"),
            (
                "const file =\n  process.env.DB_FILE ||\n  join(process.cwd(), 'data', 'shop.db');",
                "DB_FILE=/data/shop.db @data/",
            ),
            ("let file = process.env.DB_FILE;\nif (!file) file = 'shop.db';", "DB_FILE=/data/shop.db @shop.db"),
            ("const file = process.env.DB_FILE;\nopen(file || 'shop.db');", "DB_FILE=/data/shop.db @shop.db"),
            ("open(process.env.DB_FILE || join(root, 'shop.db'))", "DB_FILE=/data/shop.db"),
        ] {
            is(found(Builder::Node, None, &[("package.json", DRIVER), ("db.js", code)]), &format!("/data {disk}"));
        }
        let schema = "export const env = {\n  DATABASE_URL: z.string().default('file:./shop.db'),\n}";
        is(
            found(Builder::Node, None, &[("package.json", "{}"), ("src/env.ts", schema)]),
            "/data DATABASE_URL=file:/data/shop.db @shop.db",
        );
        let go = |code: &str| {
            let list = ("go.mod", "require modernc.org/sqlite v1.40.0");
            found(Builder::Go, None, &[list, ("main.go", code)])
        };
        let idiom = "path := os.Getenv(\"DB_PATH\")\nif path == \"\" {\n\tpath = \"data/shop.db\"\n}";
        is(go(idiom), "/data DB_PATH=/data/shop.db @data/");
        is(go("path := getEnv(\"DB_PATH\", \"shop.db\")"), "/data DB_PATH=/data/shop.db @shop.db");
        is(go("\tFile string `env:\"DB_FILE\" envDefault:\"shop.db\"`"), "/data DB_FILE=/data/shop.db @shop.db");
        let rust = "let url = env::var(\"DATABASE_URL\")\n    .unwrap_or_else(|_| \"sqlite:shop.db\".to_owned());";
        is(
            found(Builder::Rust, None, &[("Cargo.toml", "rusqlite = \"0.40\""), ("src/main.rs", rust)]),
            "/data DATABASE_URL=sqlite:/data/shop.db @shop.db",
        );
    }

    #[test]
    fn a_variable_that_is_only_a_part_of_the_path() {
        let listed = (".env.example", "DB_FILE=shop.db");
        let node = |code: &str| found(Builder::Node, None, &[("package.json", DRIVER), listed, ("config/db.ts", code)]);
        // AdonisJS, which runs in the folder that it was built into.
        is(node("filename: app.tmpPath(env.get('DB_FILE')),"), "/data @build/tmp/");
        is(node("filename: app.tmpPath(env.get('DB_FILE', 'a.db')),"), "/data @build/tmp/");
        let without = [("package.json", DRIVER), ("config/db.ts", "filename: app.tmpPath('shop.db'),")];
        is(found(Builder::Node, None, &without), "/data @build/tmp/");
        is(node("new Database(join(process.cwd(), 'data', process.env.DB_FILE))"), "/data @data/");
        is(node("new Database(`./data/${process.env.DB_FILE}`)"), "/data @data/");
        is(node("new Database(__dirname + '/../' + process.env['DB_FILE'])"), "/data @shop.db");
        is(node("new Database(join(folder, process.env.DB_FILE))"), "-");
        // All of it, or the last part of an address that says where it begins.
        is(node("new Database(resolve(process.env.DB_FILE))"), "/data DB_FILE=/data/shop.db");
        is(node("connect('file:' + process.env.DB_FILE)"), "/data DB_FILE=/data/shop.db");
        let php = "$db = new PDO('sqlite:' . __DIR__ . '/data/' . getenv('DB_FILE'));";
        is(found(Builder::Php, None, &[("index.php", ""), listed, ("db.php", php)]), "/data @data/");
        // There the last one that begins at the top counts.
        let python = "import sqlite3\nsqlite3.connect(os.path.join(HERE, os.environ['DB_FILE']))";
        is(found(Builder::Python, None, &[listed, ("app.py", python)]), "/data DB_FILE=/data/shop.db");
    }

    #[test]
    fn links_where_the_code_names_its_file() {
        let node = |code: &str| found(Builder::Node, None, &[("package.json", DRIVER), ("src/db.js", code)]);
        is(node("new Database('shop.db')"), "/data @shop.db");
        is(node("new Database('./data/shop.db')"), "/data @data/");
        is(node("new Database(path.join(process.cwd(), 'data', 'shop.db'))"), "/data @data/");
        is(node("new Database(`${process.cwd()}/data/shop.db`)"), "/data @data/");
        is(node("new Database(path.join(__dirname, '..', 'shop.db'))"), "/data @shop.db");
        is(node("new Database(path.join(__dirname, 'shop.db'))"), "/data @src/shop.db");
        is(node("new Database('/app/shop.db')"), "/data @shop.db");
        is(node("new Database('/var/lib/shop/shop.db')"), "/data @/var/lib/shop/shop.db");
        is(node("new Database('/data/shop.db')"), "/data");
        is(node("open(process.env.NODE_ENV === 'test' ? ':memory:' : 'shop.db')"), "/data @shop.db");
        // A folder of two, or one with more in it: only the files.
        is(node("open('data/shop.db')\nopen('store/users.db')"), "/data @data/shop.db @store/users.db");
        let files = [("package.json", DRIVER), ("a.js", "open('data/shop.db')\nopen('b.db')"), ("data/list.json", "")];
        is(found(Builder::Node, None, &files), "/data @b.db @data/shop.db");
        is(found(Builder::Node, None, &[files[0], files[1], ("data/shop.db", "")]), "/data @b.db @data/, only read");
        // Built from pieces, or two of one name.
        for code in [
            "new Database(join(root, 'shop.db'))",
            "new Database(join(process.cwd(), folder, 'shop.db'))",
            "new Database(folder + '/shop.db')",
            "new Database(join(root, process.env.DB_FILE ?? 'shop.db'))",
            "new Database('a/shop.db'); \nnew Database('b/shop.db')",
            "new Database('../shop.db')",
            "new Database('/etc/shop.db')",
            "new Database(file)",
            "// new Database('shop.db')",
            "new Database('/tmp/shop.db')",
        ] {
            is(node(code), "-");
        }
        // Without SQLite such a name is something else.
        let of = |code: &str| found(Builder::Node, None, &[("package.json", "{}"), ("src/a.ts", code)]);
        assert_eq!(of("open('./data/shop.db'); fetch('file:///etc/passwd')"), None);
        is(of("import { DatabaseSync } from 'node:sqlite';\nnew DatabaseSync('data/shop.db')"), "/data @data/");
        // What is built lies elsewhere.
        is(of("import 'node:sqlite'\nopen(join(__dirname, 'shop.db'))"), "-");
        is(of("import 'node:sqlite'\nopen(join(__dirname, '../shop.db'))"), "/data @shop.db");
    }

    #[test]
    fn a_file_that_is_only_read() {
        let of = |code: &str, brought: bool| {
            let files = [("package.json", DRIVER), ("src/db.js", code), ("data/words.db", "")];
            found(Builder::Node, None, &files[..if brought { 3 } else { 2 }])
        };
        let opens = "const db = new Database('data/words.db');";
        is(of(opens, true), "/data @data/, only read");
        is(of(opens, false), "/data @data/");
        for writes in [
            "db.exec('INSERT INTO words VALUES (1)')",
            "db.exec(`create table if not exists t (a)`)",
            "db.exec('UPDATE words SET seen = seen + 1')",
            "db.prepare(`update \"words\" as w\n   set seen=?`)",
            "db.exec('DELETE FROM words')",
            "await prisma.word.createMany({ data })",
        ] {
            is(of(&format!("{opens}\n{writes}"), true), "/data @data/");
        }
        for reads in
            ["// To update the set of words, build again.", "createHash('sha1').update(name)", "update", "update set"]
        {
            is(of(&format!("{opens}\n{reads}"), true), "/data @data/, only read");
        }
        // The code says so itself.
        let reads = "const words = new Database('data/words.db', { readonly: true });";
        assert_eq!(of(reads, true), None);
        is(of(&format!("{reads}\nconst db = new Database('users.db');"), true), "/data @users.db");
        is(of("new Database('data/words.db', { readonly: false })", false), "/data @data/");
        let python = "sqlite3.connect('file:words.db?mode=ro', uri=True)";
        assert_eq!(found(Builder::Python, None, &[("requirements.txt", "flask"), ("app.py", python)]), None);
    }

    #[test]
    fn a_disk_that_is_there_already() {
        let files = [("package.json", DRIVER), ("db.js", "open(process.env.DB_FILE ?? 'data/shop.db')")];
        let beside = |disk: &str| found_beside(&[disk], Builder::Node, None, &files);
        is(beside("/app/data"), "/app/data");
        is(beside("/app/data/"), "/app/data/");
        for elsewhere in ["/app/dat", "/data", "/uploads"] {
            is(beside(elsewhere), "/data DB_FILE=/data/shop.db @data/");
        }
    }

    #[test]
    fn other_languages() {
        let python =
            |code: &str| found(Builder::Python, None, &[("requirements.txt", "fastapi"), ("app/main.py", code)]);
        is(
            python("DB = os.getenv(\"DB_URL\", \"sqlite:///./shop.db\")"),
            "/data DB_URL=sqlite:////data/shop.db @shop.db",
        );
        let settings = "class Settings(BaseSettings):\n    database_url: str = \"sqlite+aiosqlite:///./shop.db\"\n";
        is(python(settings), "/data DATABASE_URL=sqlite+aiosqlite:////data/shop.db @shop.db");
        is(python("db = sqlite3.connect('shop.db')"), "/data @shop.db");
        is(python("sqlite3.connect(Path(__file__).parent.parent / \"shop.db\")"), "/data @shop.db");
        is(python("sqlite3.connect(os.path.join(os.path.dirname(__file__), 'shop.db'))"), "/data @app/shop.db");
        is(python("engine = create_engine('sqlite:///shop.db')"), "/data @shop.db");
        is(python("sqlite3.connect(os.path.join(BASE_DIR, 'shop.db'))"), "-");
        assert_eq!(python("print('no database')"), None);
        let flask = |code: &str| {
            let list = ("requirements.txt", "Flask==3.1.2\nFlask-SQLAlchemy==3.1.1");
            let code = format!("app.config['SQLALCHEMY_DATABASE_URI'] = {code}");
            found(Builder::Python, Some("Flask"), &[list, ("app.py", &code)])
        };
        is(flask("'sqlite:///shop.db'"), "/data @instance/");
        is(
            flask("os.environ.get('DATABASE_URL', 'sqlite:///shop.db')"),
            "/data DATABASE_URL=sqlite:////data/shop.db @instance/",
        );
        assert_eq!(flask("os.environ['DATABASE_URL']"), None);
        let pocketbase = ("go.mod", "require github.com/pocketbase/pocketbase v0.36.0");
        is(found(Builder::Go, Some("PocketBase"), &[pocketbase]), "/app/pb_data");
        assert_eq!(found(Builder::Go, None, &[("go.mod", "require github.com/jackc/pgx/v5 v5.7")]), None);
        let php = |file: &str, code: &str| found(Builder::Php, None, &[("index.php", ""), (file, code)]);
        is(php("db.php", "$db = new PDO('sqlite:shop.db');"), "/data @shop.db");
        is(php("inc/db.php", "$db = new PDO('sqlite:' . __DIR__ . '/../data/shop.db');"), "/data @data/");
        is(php("inc/db.php", "$db = new PDO('sqlite:' . dirname(__DIR__) . '/shop.db');"), "/data @shop.db");
        is(php("inc/db.php", "$db = new PDO('sqlite:shop.db');"), "-");
        // CakePHP brings this with it.
        let of_tests = "'test' => ['url' => env('DATABASE_TEST_URL', 'sqlite://127.0.0.1/tmp/tests.sqlite')],";
        assert_eq!(php("config/app_local.example.php", of_tests), None);
        assert_eq!(php("db.php", "// new PDO('sqlite:shop.db');"), None);
        assert_eq!(found(Builder::Static, None, &[("index.html", ""), ("a.js", "'sqlite:a.db'")]), None);
    }

    #[test]
    fn an_image_of_its_own() {
        let image = |dockerfile: &str| found(Builder::Dockerfile, None, &[("Dockerfile", dockerfile)]);
        is(image("FROM alpine\nVOLUME /var/lib/shop/\nCMD shop"), "/var/lib/shop");
        is(image("FROM alpine\nVOLUME [\"/data\", \"/config\"]"), "/data");
        // That of an earlier stage is not in the result.
        assert_eq!(image("FROM golang AS build\nVOLUME /cache\nFROM alpine\nCMD shop"), None);
        assert_eq!(image("FROM alpine\nVOLUME $DATA"), None);
        let own = ("Dockerfile", "FROM node:24");
        is(
            found(Builder::Dockerfile, None, &[own, (".env.example", "DB_FILE=./shop.db")]),
            "/data DB_FILE=/data/shop.db",
        );
        is(found(Builder::Dockerfile, None, &[own, ("package.json", DRIVER)]), "-");
        let rails = [
            ("Dockerfile", include_str!("ruby/Dockerfile.rails")),
            ("Gemfile", "gem \"sqlite3\", \">= 2.1\""),
            (
                "config/database.yml",
                "default:\n  adapter: sqlite3\nproduction:\n  database: storage/production.sqlite3",
            ),
        ];
        is(found(Builder::Dockerfile, None, &rails), "/rails/storage");
    }

    #[test]
    fn the_schema_of_prisma_says_it() {
        let of = |url: &str, folder: &str| {
            let schema = format!(
                "datasource db {{\n  provider = \"sqlite\"\n  url      = {url}\n}}\nmodel Link {{\n  url String\n}}"
            );
            let disk = of_prisma(&schema, folder, "");
            (disk.variables.into_iter().next(), disk.links.into_iter().next())
        };
        let some = |text: &str| Some(text.to_owned());
        let variable = Some(("DB_URL".to_owned(), "file:/data/app.db".to_owned()));
        assert_eq!(of("env(\"DB_URL\")", "prisma"), (variable, None));
        assert_eq!(of("\"file:./dev.db\"", "prisma"), (None, some("prisma/dev.db")));
        assert_eq!(of("\"file:../store/dev.db\"", "prisma"), (None, some("store/dev.db")));
        assert_eq!(of("\"file:dev.db\"", ""), (None, some("dev.db")));
    }

    /// The step that makes room, with a folder of the test in the place of `/data`, and nobody else's files.
    #[test]
    fn what_was_there_moves_along() {
        let tmp = tempfile::tempdir().unwrap();
        let at = |path: &str| tmp.path().join(path);
        for (file, says) in [("app/data/shop.db", "a shop"), ("app/users.db", "users"), ("app/src/db.js", "code")] {
            std::fs::create_dir_all(at(file).parent().unwrap()).unwrap();
            std::fs::write(at(file), says).unwrap();
        }
        let disk = Disk {
            path: Some(FOLDER.to_owned()),
            links: ["data/", "users.db", "src/new.db", "a/b/c.db"].map(str::to_owned).into(),
            ..Disk::default()
        };
        let (kept, room) = super::room(&disk, true).unwrap();
        assert!(room.contains("chown -hR 10001:10001 ") && room.contains("chown -R 10001:10001 "));
        let room = room.replace(FOLDER, at("disk").to_str().unwrap()).replace("chown ", "true ");
        let ran =
            std::process::Command::new("sh").args(["-ec", &room, "room"]).arg(at("app")).env("KEPT", kept).status();
        assert!(ran.unwrap().success());
        let read = |path: &str| std::fs::read_to_string(at(path)).unwrap();
        assert_eq!(
            (read("disk/shop.db"), read("disk/users.db"), read("app/src/db.js")),
            ("a shop".into(), "users".into(), "code".into())
        );
        std::fs::write(at("app/a/b/c.db"), "new").unwrap();
        assert_eq!(
            (read("app/data/shop.db"), read("app/users.db"), read("disk/c.db")),
            ("a shop".into(), "users".into(), "new".into())
        );
        assert_eq!(std::fs::read_link(at("app/src/new.db")).unwrap(), at("disk/new.db"));

        // Without a name the code can write beside itself, where it cannot anyway.
        assert_eq!(super::room(&Disk::default(), true), None);
        assert_eq!(super::room(&Disk::default(), false).map(|(kept, _)| kept).as_deref(), Some(""));
        assert_eq!(super::room(&Disk { links: BTreeSet::new(), ..disk }, false), None);
    }
}
