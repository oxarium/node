//! What people have to run by hand in a service of a compose file before it works: what brings the tables of its
//! database up to date (`docker compose exec web python manage.py migrate`). The documents of the repository say it, and
//! so do its scripts. The control plane runs it before each release, and a person sees it before the first one.

use std::collections::{BTreeMap, BTreeSet};

use crate::alone::{below, joined, or_top};
use crate::entry::Entry;
use crate::paths::Checkout;

const MAX_BYTES: u64 = 512 * 1024;
const MAX_FILES: usize = 300;
/// How deep a command lies in the quotes of others.
const MAX_DEPTH: usize = 3;
/// What the reader takes for one service.
const MAX_CHARS: usize = 500;
/// For so many lines a document goes on in a shell that it has opened.
const SESSION: usize = 15;
/// So many other words may stand between those of a tool: `goose -dir migrations postgres "$DATABASE" up`.
const BETWEEN: usize = 3;

/// Where a repository has its documents and scripts. All that lies below one with documents counts.
const FOLDERS: [&str; 9] =
    ["", ".github", ".github/workflows", "bin", "deploy", "deployment", "doc", "docs", "scripts"];
/// Words in the name of a file about a server of one's own: such a file is read first.
const FOR_SERVERS: [&str; 7] = ["deploy", "hosting", "install", "prod", "release", "selfhost", "setup"];
/// The endings of files that people read.
const PROSE: [&str; 5] = ["adoc", "md", "mdx", "rst", "txt"];

/// Flags of `docker compose exec` and `run` with a value behind them.
const TAKES: [&str; 13] = [
    "-e",
    "--env",
    "--env-file",
    "--index",
    "-l",
    "--label",
    "--name",
    "-p",
    "--publish",
    "--pull",
    "-u",
    "--user",
    "-v",
];

/// The tools that update tables, with the words behind them.
const TOOLS: [&[&str]; 32] = [
    &["ace", "migration:run"],
    &["aerich", "upgrade"],
    &["airflow", "db", "migrate"],
    &["alembic", "upgrade"],
    &["artisan", "migrate"],
    &["atlas", "migrate", "apply"],
    &["console", "doctrine:migrations:migrate"],
    &["console", "doctrine:schema:update"],
    &["dbmate", "migrate"],
    &["dbmate", "up"],
    &["diesel", "migration", "run"],
    &["django-admin", "migrate"],
    &["drizzle-kit", "migrate"],
    &["drizzle-kit", "push"],
    &["flask", "db", "upgrade"],
    &["goose", "up"],
    &["knex", "migrate:latest"],
    &["manage.py", "migrate"],
    &["migrate", "up"],
    &["mikro-orm", "migration:up"],
    &["mix", "ecto.migrate"],
    &["prisma", "db", "push"],
    &["prisma", "migrate", "deploy"],
    &["rails", "db:migrate"],
    &["rails", "db:prepare"],
    &["rake", "db:migrate"],
    &["sequelize", "db:migrate"],
    &["sequelize-cli", "db:migrate"],
    &["sqlx", "migrate", "run"],
    &["superset", "db", "upgrade"],
    &["typeorm", "migration:run"],
    &["typeorm-ts-node-commonjs", "migration:run"],
];
/// What starts do besides, and nobody is to do by hand.
const ALSO: [&[&str]; 9] = [
    &["manage.py", "collectstatic"],
    &["mix", "ecto.setup"],
    &["prisma", "migrate", "dev"],
    &["rails", "db:create"],
    &["rails", "db:schema:load"],
    &["rails", "db:setup"],
    &["rake", "db:create"],
    &["rake", "db:prepare"],
    &["rake", "db:setup"],
];
/// Tools that an image has only when it is made of one with this in its name.
const TOOLCHAINS: [(&str, &str); 3] = [("cargo", "rust"), ("go", "golang"), ("mix", "elixir")];
const INTERPRETERS: [&str; 11] =
    ["ash", "bash", "bun", "node", "php", "python", "python3", "ruby", "sh", "ts-node", "tsx"];
/// Whatever runs a script by its name.
const RUNNERS: [&str; 9] = ["bun", "composer", "just", "make", "npm", "pnpm", "poe", "task", "yarn"];
/// Whatever runs a tool out of the packages of a project.
const STARTERS: [&str; 10] = ["bundle", "bunx", "dotenv", "hatch", "npx", "pdm", "pipenv", "poetry", "uv", "uvx"];
/// What a variable says for no.
const NO: [&str; 5] = ["0", "disabled", "false", "no", "off"];
const YES: [&str; 4] = ["1", "on", "true", "yes"];
/// With these `migrate` writes a new migration, and another word runs it.
const WRITERS: [&str; 3] = ["aerich", "flask", "superset"];
/// A command with one of these words does something else, or undoes it.
const NEVER: [&str; 34] = [
    "accept",
    "check",
    "clean",
    "create",
    "dev",
    "development",
    "down",
    "downgrade",
    "drop",
    "dry",
    "dump",
    "fake",
    "flush",
    "fresh",
    "generate",
    "help",
    "init",
    "list",
    "make",
    "new",
    "plan",
    "pretend",
    "refresh",
    "reset",
    "revert",
    "rollback",
    "seed",
    "show",
    "sql",
    "stamp",
    "status",
    "test",
    "tests",
    "undo",
];

/// A service that somebody can run something in.
pub struct Place {
    pub service: String,
    /// The names of its container, where the file has some.
    pub names: Vec<String>,
    pub entry: Entry,
    /// What the compose file has it start, where its image starts something else here: that was for developing.
    pub instead: Vec<String>,
    /// The folder that its image is built from. `None`: it is not built here.
    pub context: Option<String>,
    /// It has a disk, so what is written there stays.
    pub keeps: bool,
}

impl Place {
    fn is_called(&self, word: &str) -> bool {
        // `shop-web-1`: Docker Compose calls the container so by itself.
        let first = word.strip_suffix("-1").or_else(|| word.strip_suffix("_1"));
        let before = first.and_then(|first| first.strip_suffix(self.service.as_str()));
        word == self.service
            || self.names.iter().any(|name| name == word)
            || before.is_some_and(|before| before.ends_with(['-', '_']))
    }

    /// What of these words has to be done before it starts, as somebody writes it in a terminal of its container.
    fn steps(&self, said: &Said) -> Vec<Step> {
        let before = &self.entry.before;
        // `docker compose run` gives every command to what the image starts. In a container that runs already it is
        // left out, and is still needed where it makes everything ready first.
        let is_given = (said.is_run && !said.is_typed) || self.entry.hands_on;
        let is_given = is_given && !before.is_empty() && before.iter().all(|word| is_plain(word));
        let mut all = steps(&said.command, said.is_typed);
        if all.is_empty() && is_given && said.is_run && !said.is_typed {
            // `docker compose run web migrate`: a program with parts.
            return step(&[&before[..], &said.command].concat(), false).into_iter().collect();
        }
        all.retain(|step| self.has(step));
        for step in &mut all {
            if let Some(folder) = &said.folder {
                step.line = format!("cd {folder} && {}", step.line);
            }
            if is_given {
                let is_one = !step.line.contains(" && ");
                let line = if is_one { step.line.clone() } else { format!("sh -c \"{}\"", step.line) };
                step.line = format!("{} {line}", before.join(" "));
            }
        }
        all
    }

    /// Whether its image has the tool, and what the step writes stays.
    fn has(&self, step: &Step) -> bool {
        let (tool, on) = (step.words.first().map_or("", |word| base(word)), &self.entry.on);
        let is_missing = TOOLCHAINS.iter().any(|(name, image)| *name == tool && !on.is_empty() && !on.contains(image));
        // Where the tools are, nobody has made a release of it yet.
        let is_too_early = step.sign.first().is_some_and(|word| word == "eval") && on.contains("elixir");
        !is_missing && !is_too_early && (step.kind == Kind::Tables || self.keeps)
    }

    /// Whether what another service does when it starts can be meant for this one: it runs the same code, or an image
    /// from elsewhere.
    fn is_with(&self, other: &Self) -> bool {
        let (Some(own), Some(others)) = (&self.context, &other.context) else { return true };
        below(own, others).is_some() || below(others, own).is_some()
    }
}

/// What is run in a service once, before it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Step {
    kind: Kind,
    /// As the service runs it.
    line: String,
    /// The command itself.
    words: Vec<String>,
    /// The words of it that say what it does, where nobody knows more of it.
    sign: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Tables,
    /// The files for browsers, which another service has to find.
    Pages,
}

impl Step {
    fn of(kind: Kind, words: &[&str], sign: &[&str]) -> Self {
        let owned = |words: &[&str]| words.iter().map(|word| (*word).to_owned()).collect();
        Self { kind, line: words.join(" "), words: owned(words), sign: owned(sign) }
    }
}

/// What a document says about a service.
struct Found<'p> {
    /// 0: it names the compose file that runs here. 1: it names none. 2: only others.
    rank: u8,
    place: &'p Place,
    step: Step,
    /// What the step does, with its scripts ([`does`]).
    does: BTreeSet<&'static str>,
    /// A start does that by itself.
    is_done: bool,
}

/// One line for each service that has something to do first. `folders`: those of the compose file and of what is built.
/// `file`: the compose file. `sets`: its text, and what else has variables for it.
pub fn find(
    checkout: &Checkout,
    folders: &[&str],
    places: &[Place],
    file: &str,
    sets: &str,
) -> BTreeMap<String, String> {
    let mut said: Vec<Said> = Vec::new();
    for place in places.iter().filter(|place| !place.instead.is_empty()) {
        said.push(Said::by_the_file(place, file));
    }
    for path in documents(checkout, folders) {
        let Ok(Some(bytes)) = checkout.read(checkout.root(), &path, MAX_BYTES) else { continue };
        let is_prose = path.rsplit_once('.').is_some_and(|(_, ending)| PROSE.contains(&ending));
        said.extend(everything_said(&String::from_utf8_lossy(&bytes), is_prose));
    }
    let mut all: Vec<Found<'_>> = Vec::new();
    for said in &said {
        let called = places.iter().filter(|place| place.is_called(&said.service));
        let Some(place) = called.max_by_key(|place| place.service.len()) else { continue };
        let rank = said.rank(file);
        for step in place.steps(said) {
            let same = |other: &Found<'_>| std::ptr::eq(other.place, place) && other.step.line == step.line;
            if !all.iter().any(|other| same(other) && other.rank <= rank) {
                let text = place.entry.text_of(checkout, &step.words);
                all.push(Found { rank, place, does: does(&tokens(&text)), step, is_done: false });
            }
        }
    }
    all.sort_by_key(|found| found.rank);

    let mut lines = BTreeMap::new();
    for place in places {
        let mut own: Vec<&mut Found<'_>> = all.iter_mut().filter(|found| std::ptr::eq(found.place, place)).collect();
        if own.is_empty() {
            continue;
        }
        let does_it = |other: &&Place| place.is_with(other) && !waits_for_a_variable(&other.entry, sets);
        let starts: Vec<&str> = places.iter().filter(does_it).map(|other| other.entry.does.as_str()).collect();
        let starts = starts.join("\n");
        let starts = tokens(&starts);
        let by_itself = does(&starts);
        for found in &mut own {
            let sign: Vec<&str> = found.step.sign.iter().map(String::as_str).collect();
            found.is_done =
                if found.does.is_empty() { follows(&starts, &sign) } else { found.does.is_subset(&by_itself) };
        }
        let mut steps: Vec<&Found<'_>> = Vec::new();
        for kind in [Kind::Tables, Kind::Pages] {
            let mut of_it = own.iter().map(|found| &**found).filter(|found| found.step.kind == kind);
            // Where a start does it, that is all, whatever else somebody may do by hand.
            if of_it.clone().any(|found| found.is_done) {
                continue;
            }
            let is_in = |one: &Found<'_>, other: &Found<'_>| !one.does.is_empty() && one.does.is_subset(&other.does);
            steps.extend(of_it.find(|&found| !steps.iter().any(|&other| is_in(found, other))));
        }
        let line = steps.iter().map(|found| found.step.line.as_str()).collect::<Vec<_>>().join(" && ");
        if (1..=MAX_CHARS).contains(&line.len()) {
            lines.insert(place.service.clone(), line);
        }
    }
    lines
}

/// Whether a start does it only when a variable says so that nothing sets: `if [ "$RUN_MIGRATIONS" = "true" ]`. Then
/// it is left to somebody's hand. Where that is wrong it is done twice, which does no harm.
fn waits_for_a_variable(entry: &Entry, sets: &str) -> bool {
    let is_letter = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
    let says_when = |name: &&str| {
        let is_other = |word: &str| ["DIR", "DISABLE", "FILE", "NO", "PATH", "SKIP", "TABLE", "URL"].contains(&word);
        name.contains("MIGRAT") && !name.split('_').any(is_other)
    };
    let mut names = entry.does.split(|c| !is_letter(c)).filter(says_when);
    names.any(|name| {
        let lines = || entry.does.lines().filter(|line| line.contains(name));
        let asks = |line: &str| ["if", "[", "test ", "&&", "||", "?"].iter().any(|sign| line.contains(sign));
        let is_set = |line: &str| {
            let value = line.split_once(name).filter(|_| !line.trim_start().starts_with('#')).map(|(_, value)| value);
            words_in(value.unwrap_or_default()).last().is_some_and(|value| !NO.contains(&value.as_str()))
        };
        lines().any(asks) && !lines().any(is_yes_by_itself) && !sets.lines().chain(entry.dockerfile.lines()).any(is_set)
    })
}

/// `${RUN_MIGRATIONS:-true}`, `os.getenv("RUN_MIGRATIONS", "true")`, `RUN_MIGRATIONS !== "false"`.
fn is_yes_by_itself(line: &str) -> bool {
    let is_yes = |text: &str| words_in(text).first().is_some_and(|word| YES.contains(&word.as_str()));
    let has_default = [":-", ":=", ", "].iter().any(|before| line.split(before).skip(1).any(is_yes));
    has_default || (line.contains("!=") && words_in(line).iter().any(|word| NO.contains(&word.as_str())))
}

/// Its words, in small letters.
fn words_in(text: &str) -> Vec<String> {
    let words = text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty());
    words.map(str::to_ascii_lowercase).collect()
}

/// The files that may say it, those about a server first.
fn documents(checkout: &Checkout, folders: &[&str]) -> Vec<String> {
    let mut all: BTreeSet<(u8, String)> = BTreeSet::new();
    let own = folders.iter().copied().filter(|folder| !FOLDERS.contains(folder));
    for folder in FOLDERS.into_iter().chain(own) {
        let Ok(Some(at)) = checkout.resolve(checkout.root(), or_top(folder)) else { continue };
        let below = matches!(folder, "doc" | "docs").then(|| checkout.all(&at, MAX_FILES)).flatten();
        let names = below.unwrap_or_else(|| checkout.file_names(&at));
        let ranked = names.iter().filter_map(|name| Some((rank(folder, name)?, joined(folder, name))));
        all.extend(ranked);
    }
    all.into_iter().take(MAX_FILES).map(|(_, path)| path).collect()
}

fn rank(folder: &str, path: &str) -> Option<u8> {
    let path = path.to_ascii_lowercase();
    let name = base(&path);
    let (stem, ending) = name.rsplit_once('.').unwrap_or((name, ""));
    if ["changelog", "changes", "history", "license", "news"].contains(&stem) {
        return None;
    }
    let has = |words: &[&str]| words.iter().any(|word| path.replace(['-', '_'], "").contains(word));
    match ending {
        _ if ["makefile", "justfile", "package.json", "composer.json"].contains(&name) => Some(2),
        "yml" | "yaml" if folder != ".github/workflows" && !name.contains("gitlab-ci") && stem != "taskfile" => None,
        "yml" | "yaml" | "sh" | "bash" | "md" | "mdx" | "rst" | "adoc" | "txt" => {
            Some(if has(&FOR_SERVERS) { 0 } else { 2 - u8::from(stem == "readme") })
        }
        "" if ["bin", "scripts", "deploy"].contains(&folder) => Some(2),
        _ => None,
    }
}

/// Its lines, those that go on behind a `\` as one.
fn lines(text: &str) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut goes_on = false;
    for line in text.lines() {
        let (part, open) = line.trim_end().strip_suffix('\\').map_or((line, false), |part| (part, true));
        match all.last_mut().filter(|_| goes_on) {
            Some(last) => last.extend([" ", part.trim_start()]),
            None => all.push(part.to_owned()),
        }
        goes_on = open;
    }
    all
}

/// The commands of a line, each as its words, as a shell reads them.
fn commands(line: &str) -> Vec<Vec<String>> {
    let (mut all, mut word, mut is_word) = (vec![Vec::new()], String::new(), false);
    let mut rest = line.chars();
    while let Some(c) = rest.next() {
        let begins = !is_word || word.ends_with('=');
        match c {
            // One in the middle of a word is an apostrophe, and so is one that nothing ends.
            '"' | '\'' if begins && rest.as_str().contains(c) => {
                is_word = true;
                while let Some(inside) = rest.next().filter(|inside| *inside != c) {
                    let escaped = if inside == '\\' && c == '"' { rest.next() } else { None };
                    word.push(escaped.unwrap_or(inside));
                }
                continue;
            }
            '\\' => {
                word.extend(rest.next());
                is_word = true;
                continue;
            }
            '#' if !is_word => break,
            '`' | ';' | '|' | '&' | '<' | '>' | '(' | ')' => {}
            c if c.is_whitespace() || c == '[' || c == ']' => {}
            c => {
                word.push(c);
                is_word = true;
                continue;
            }
        }
        if let Some(last) = all.last_mut().filter(|_| std::mem::take(&mut is_word)) {
            last.push(std::mem::take(&mut word));
        }
        if !(c.is_whitespace() || c == '[' || c == ']') {
            all.push(Vec::new());
        }
    }
    if let Some(last) = all.last_mut().filter(|_| is_word) {
        last.push(word);
    }
    for command in &mut all {
        // The end of a sentence, or of a line in a list.
        if let Some(last) =
            command.last_mut().filter(|last| !last.contains(char::is_whitespace) && !last.ends_with("..."))
        {
            last.truncate(last.trim_end_matches(['.', ',', ':', '"', '\'']).len());
        }
        command.retain(|word| !word.is_empty());
    }
    all.retain(|command| !command.is_empty());
    all
}

/// `docker compose exec -T web python manage.py migrate` in a line.
#[derive(Clone)]
struct Said {
    service: String,
    command: Vec<String>,
    /// `run`: the image's own entry point gets the command.
    is_run: bool,
    /// Where it goes first: `-w /app/api`.
    folder: Option<String>,
    /// The compose files that it names.
    files: Vec<String>,
    /// Somebody types it in a shell that is open there already.
    is_typed: bool,
}

impl Said {
    /// What the compose file itself would have a service start.
    fn by_the_file(place: &Place, file: &str) -> Self {
        Self {
            service: place.service.clone(),
            command: place.instead.clone(),
            is_run: false,
            folder: None,
            files: vec![file.to_owned()],
            is_typed: false,
        }
    }

    fn rank(&self, file: &str) -> u8 {
        if self.files.is_empty() { 1 } else { 2 - 2 * u8::from(self.files.iter().any(|name| base(name) == base(file))) }
    }

    /// `docker compose exec web bash`: what comes next is typed there.
    fn is_shell(&self) -> bool {
        let is_flag = |word: &String| word.starts_with('-') && !word.contains('c');
        let first = self.command.first().map_or("", |word| base(word));
        ["ash", "bash", "sh", "zsh"].contains(&first) && self.command[1..].iter().all(is_flag)
    }
}

/// All that a text has somebody run in a service. One for people may open a shell there, and go on in it.
fn everything_said(text: &str, is_prose: bool) -> Vec<Said> {
    let mut all: Vec<Said> = Vec::new();
    let (mut shell, mut left, mut is_code) = (None::<Said>, 0, false);
    for line in lines(text) {
        let own = said(&line, 0);
        let start = line.trim_start();
        // One that begins and ends in this line has nothing of the next ones.
        let is_fence = ["```", "~~~"].iter().any(|fence| start.starts_with(fence) && !start[3..].contains(fence));
        is_code ^= is_fence;
        let is_heading = !is_code && start.starts_with('#');
        if is_heading || start == "exit" || line.contains("docker") {
            shell = None;
        }
        if let Some(shell) = shell.as_ref().filter(|_| left > 0 && !is_fence) {
            let command = |command: Vec<String>| Said { command, is_typed: true, ..shell.clone() };
            all.extend(typed(&line, is_code).into_iter().flat_map(commands).map(command));
            left -= 1;
        }
        if let Some(opened) = own.iter().find(|said| is_prose && said.is_shell()) {
            (shell, left) = (Some(opened.clone()), SESSION);
        }
        all.extend(own);
    }
    all
}

/// What of a line somebody types: all of a line of code, or what stands between backticks.
fn typed(line: &str, is_code: bool) -> Vec<&str> {
    if is_code || line.starts_with('\t') || line.starts_with("    ") {
        vec![behind_prompt(line.trim())]
    } else {
        line.split('`').skip(1).step_by(2).map(behind_prompt).collect()
    }
}

/// `root@1b2c:/app# rails db:migrate`: what stands behind the `#`.
fn behind_prompt(line: &str) -> &str {
    let behind = |end: &str| line.split_once(end).filter(|(before, _)| !before.trim_end().contains(' '));
    ["$ ", "# ", "> ", "% "].into_iter().find_map(behind).map_or(line, |(_, behind)| behind.trim_start())
}

fn said(line: &str, depth: usize) -> Vec<Said> {
    let mut all = Vec::new();
    for words in commands(line) {
        // `ssh server "cd shop && docker compose exec web …"`, or a script of a `package.json`.
        for word in words.iter().filter(|word| depth < MAX_DEPTH && word.contains(char::is_whitespace)) {
            all.extend(said(word, depth + 1));
        }
        for (at, verb) in words.iter().enumerate().filter(|(_, word)| ["exec", "run"].contains(&word.as_str())) {
            let (mut rest, mut folder) = (words[at + 1..].iter(), None);
            let service = loop {
                match rest.next() {
                    // It is another program then.
                    Some(flag) if flag.starts_with("--entrypoint") => break None,
                    Some(flag) if ["-w", "--workdir"].contains(&flag.as_str()) => folder = rest.next().cloned(),
                    Some(flag) if flag.starts_with("--workdir=") => {
                        folder = flag.split_once('=').map(|(_, folder)| folder.to_owned());
                    }
                    Some(flag) if TAKES.contains(&flag.as_str()) => _ = rest.next(),
                    Some(flag) if flag.starts_with('-') => {}
                    other => break other,
                }
            };
            let command: Vec<String> = rest.cloned().collect();
            // Behind `--` it is for another program: `kubectl exec web -- …`.
            let service = service.filter(|_| command.first().is_some_and(|first| first != "--"));
            let fits = folder.as_ref().is_none_or(|folder| is_plain(folder));
            all.extend(service.filter(|_| fits).map(|service| Said {
                service: service.clone(),
                command,
                is_run: verb == "run",
                folder,
                files: files(&words[..at]),
                is_typed: false,
            }));
        }
    }
    all
}

/// The files behind `docker compose -f`.
fn files(words: &[String]) -> Vec<String> {
    let of = |(at, word): (usize, &String)| match word.as_str() {
        "-f" | "--file" => words.get(at + 1).cloned(),
        word => word.strip_prefix("--file=").map(str::to_owned),
    };
    words.iter().enumerate().filter_map(of).collect()
}

/// What a command does of all this. A shell may have several of them, and goes into a folder first.
fn steps(words: &[String], is_typed: bool) -> Vec<Step> {
    let is_shell = words.first().is_some_and(|first| ["ash", "bash", "sh"].contains(&base(first)));
    let inside = words.iter().position(|word| word.starts_with('-') && !word.starts_with("--") && word.ends_with('c'));
    let Some(inside) = inside.filter(|_| is_shell) else { return step(words, is_typed).into_iter().collect() };
    let mut before = String::new();
    let mut all = Vec::new();
    for words in words.get(inside + 1).map(|text| commands(text)).unwrap_or_default() {
        if [".", "cd", "export", "source"].contains(&words[0].as_str()) && words.iter().all(|word| is_plain(word)) {
            before.push_str(&words.join(" "));
            before.push_str(" && ");
        } else if let Some(step) = step(&words, false) {
            all.push(Step { line: format!("{before}{}", step.line), ..step });
        }
    }
    all
}

/// `is_typed`: these are words out of a text for people, so only what certainly is a command counts.
fn step(words: &[String], is_typed: bool) -> Option<Step> {
    if let [program, eval, call] = words
        && eval == "eval"
    {
        // `bin/shop eval "Shop.Release.migrate()"`: a release of Elixir, which needs no brackets there.
        let call = call.strip_suffix("()").unwrap_or(call);
        let is_one = call.ends_with(".Release.migrate") && [program, call].into_iter().all(is_plain);
        return is_one.then(|| Step::of(Kind::Tables, &[program, eval, call], &[eval, call]));
    }
    if words.is_empty() || !words.iter().all(|word| is_plain(word)) {
        return None;
    }
    let names: Vec<&str> = words.iter().map(|word| base(word)).collect();
    let all: Vec<&str> = words.iter().map(String::as_str).collect();
    let is_tool = |name: &str| TOOLS.iter().chain(&ALSO).any(|tool| tool[0] == name);
    let known = |name: &str| [&INTERPRETERS[..], &RUNNERS, &STARTERS].concat().contains(&name) || is_tool(name);
    if is_typed && !(known(names[0]) || all[0].contains('/')) {
        return None;
    }
    let task = |name: &str| names.iter().position(|word| *word == name);

    if let Some(at) = task("rails").or_else(|| task("rake")) {
        // The first time it makes the database, and later it brings it up to date.
        let makes = ["db:create", "db:schema:load", "db:setup"];
        if names[at..].iter().any(|word| makes.contains(word)) {
            let mut command = all[..=at].to_vec();
            command.push("db:prepare");
            return Some(Step::of(Kind::Tables, &command, &["rails", "db:prepare"]));
        }
    }
    if let Some(at) = task("artisan").filter(|at| names.get(at + 1) == Some(&"migrate")) {
        // It asks somebody on a server, unless it is told not to. Its examples come once, by hand.
        let mut command: Vec<&str> = all.iter().copied().filter(|word| !word.starts_with("--seed")).collect();
        if !command.contains(&"--force") {
            command.insert(at + 2, "--force");
        }
        return harmless(&command).then(|| Step::of(Kind::Tables, &command, &["artisan", "migrate"]));
    }
    if let Some(at) = task("prisma").filter(|at| names[at + 1..].starts_with(&["migrate", "dev"])) {
        // That one writes new migrations too, and asks somebody. A server runs those that are there.
        let mut command = all[..=at].to_vec();
        command.extend(["migrate", "deploy"]);
        if let Some(schema) = all.iter().position(|word| word.starts_with("--schema")) {
            command.extend(&all[schema..all.len().min(schema + if all[schema] == "--schema" { 2 } else { 1 })]);
        }
        let is_one = !all.contains(&"--create-only") && harmless(&command);
        return is_one.then(|| Step::of(Kind::Tables, &command, &["prisma", "migrate"]));
    }
    // `make` itself makes nothing new.
    if !harmless(&all[usize::from(RUNNERS.contains(&names[0]))..]) {
        return None;
    }
    if let Some(at) = task("manage.py").filter(|at| names.get(at + 1) == Some(&"collectstatic")) {
        let mut command = all;
        if !command.iter().any(|word| ["--noinput", "--no-input"].contains(word)) {
            command.insert(at + 2, "--noinput");
        }
        return Some(Step::of(Kind::Pages, &command, &["manage.py", "collectstatic"]));
    }
    if let Some(tool) = TOOLS.iter().find(|tool| runs(&names, tool)) {
        let mut command = all;
        if tool[0] == "console" && !command.iter().any(|word| ["-n", "--no-interaction"].contains(word)) {
            command.push("--no-interaction");
        }
        // Behind Django's own there is the name of one app, and what somebody wants of that.
        let last = names.last().is_some_and(|last| *last == "migrate" || last.starts_with('-'));
        return (tool[0] != "manage.py" || last).then(|| Step::of(Kind::Tables, &command, tool));
    }
    if names.iter().any(|name| WRITERS.contains(name)) {
        return None;
    }
    let at = by_name(&names, &all)?;
    // `migrate` alone says little: `make migrate`.
    let says_enough = at == 0 || names[at].contains(['.', ':', '-', '_']);
    Some(Step::of(Kind::Tables, &all, &names[if says_enough { at } else { at - 1 }..=at]))
}

/// Which of the words is the script, or the part of a program, that updates tables by its name.
fn by_name(names: &[&str], words: &[&str]) -> Option<usize> {
    let is_migration = |name: &str| {
        let parts: Vec<&str> = name.split(['-', '_', '.', ':']).collect();
        let says = |word: &&str| ["migrate", "migration", "migrations", "migrator", "prestart"].contains(word);
        parts.iter().any(says) || parts.windows(2).any(|pair| pair == ["pre", "start"])
    };
    if INTERPRETERS.contains(&names[0]) && !(names[0] == "bun" && names.get(1) == Some(&"run")) {
        let at = 1 + words[1..].iter().position(|word| !word.starts_with('-'))?;
        return is_migration(names[at]).then_some(at);
    }
    if RUNNERS.contains(&names[0]) {
        let is_script = |name: &str| is_migration(name) || ["db:deploy", "db:push", "db:upgrade"].contains(&name);
        return (1..names.len()).find(|at| !words[*at].starts_with('-') && is_script(names[*at]));
    }
    // A script of its own, or a program with a part for it. One word alone may be for the image's entrypoint.
    if words[0].contains('/') && is_migration(names[0]) {
        return Some(0);
    }
    let last = names.len() - 1;
    ((1..4).contains(&last) && ["migrate", "migrations"].contains(&names[last])).then_some(last)
}

/// Whether the words of a tool stand there in its order.
fn runs(names: &[&str], tool: &[&str]) -> bool {
    let mut rest = names.iter();
    tool.iter().all(|word| rest.any(|name| name == word))
}

/// The words of a text, without what a shell or a list writes around them. `;` stands wherever a command ends.
fn tokens(text: &str) -> Vec<&str> {
    let around = |c: char| c.is_whitespace() || "\"',<>[]{}\\".contains(c);
    let mut all = Vec::new();
    for command in text.split(['\n', '`', ';', '|', '&', '(', ')']) {
        all.extend(command.split(around).filter(|word| !word.is_empty()));
        all.push(";");
    }
    all
}

/// What a text does of all this, by the names of the tools. There are many ways to write the same.
fn does(text: &[&str]) -> BTreeSet<&'static str> {
    let of = |tool: &&'static [&'static str]| match tool[0] {
        "manage.py" if tool[1] == "collectstatic" => "collectstatic",
        "django-admin" => "manage.py",
        "rake" => "rails",
        "sequelize-cli" => "sequelize",
        "typeorm-ts-node-commonjs" => "typeorm",
        name => name,
    };
    let mut all: BTreeSet<&str> = TOOLS.iter().chain(&ALSO).filter(|tool| follows(text, tool)).map(of).collect();
    // What Phoenix has in place of `mix` once it is built.
    if text.iter().any(|word| word.contains("Release.migrate") || word.ends_with("bin/migrate")) {
        all.insert("mix");
    }
    all
}

/// Whether a tool and the words behind it stand there in their order, with little between them.
fn follows(text: &[&str], tool: &[&str]) -> bool {
    let Some((first, rest)) = tool.split_first() else { return false };
    text.iter().enumerate().any(|(at, word)| base(word) == *first && goes_on(&text[at + 1..], rest))
}

fn goes_on(text: &[&str], words: &[&str]) -> bool {
    let Some((next, rest)) = words.split_first() else { return true };
    let mut others = 0;
    for (at, word) in text.iter().enumerate() {
        if base(word) == *next {
            return goes_on(&text[at + 1..], rest);
        }
        others += usize::from(!word.starts_with('-'));
        if *word == ";" || others > BETWEEN {
            return false;
        }
    }
    false
}

fn harmless(words: &[&str]) -> bool {
    let mut parts = words.iter().flat_map(|word| word.split(|c: char| !c.is_ascii_alphanumeric()));
    !parts.any(|part| NEVER.contains(&part))
}

/// Nothing in it is for a shell, and nothing has to be put in by whoever reads it.
fn is_plain(word: &str) -> bool {
    let fits = |c: char| c.is_ascii_alphanumeric() || "-_./:=@,+%".contains(c);
    word.chars().all(fits) && !word.contains("...")
}

fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    fn place(service: &str, names: &[&str], entry: Entry) -> Place {
        let names = names.iter().map(|name| (*name).to_owned()).collect();
        Place { service: service.to_owned(), names, entry, instead: Vec::new(), context: None, keeps: true }
    }

    fn first(line: &str) -> Option<String> {
        let web = place("web", &[], Entry::default());
        let all = said(line, 0).into_iter().filter(|said| web.is_called(&said.service));
        all.flat_map(|said| web.steps(&said)).map(|step| step.line).next()
    }

    #[test]
    fn what_is_run_before_a_start() {
        for (command, wanted) in [
            ("python manage.py migrate", "python manage.py migrate"),
            ("/venv/bin/python ./manage.py migrate --noinput", "/venv/bin/python ./manage.py migrate --noinput"),
            ("uv run alembic -c db/alembic.ini upgrade head", "uv run alembic -c db/alembic.ini upgrade head"),
            ("python -m alembic upgrade head", "python -m alembic upgrade head"),
            ("bash scripts/prestart.sh", "bash scripts/prestart.sh"),
            ("./pre_start.sh", "./pre_start.sh"),
            ("python -m app.scripts.migrate", "python -m app.scripts.migrate"),
            ("php artisan migrate", "php artisan migrate --force"),
            ("php artisan migrate --seed --force", "php artisan migrate --force"),
            ("bin/console doctrine:migrations:migrate", "bin/console doctrine:migrations:migrate --no-interaction"),
            ("bin/console d:m:m -n", ""),
            ("bundle exec rails db:create db:migrate", "bundle exec rails db:prepare"),
            ("bin/rails db:migrate", "bin/rails db:migrate"),
            ("rake db:setup", "rake db:prepare"),
            ("npx prisma migrate deploy", "npx prisma migrate deploy"),
            ("npm run db:migrate", "npm run db:migrate"),
            ("pnpm --filter api migration:run", "pnpm --filter api migration:run"),
            ("yarn db:push", "yarn db:push"),
            ("bun run migrate", "bun run migrate"),
            ("./server db migrate", "./server db migrate"),
            ("python manage.py collectstatic", "python manage.py collectstatic --noinput"),
            ("sh -c \"cd backend && alembic upgrade head && pytest\"", "cd backend && alembic upgrade head"),
            ("npx prisma migrate dev --name init", "npx prisma migrate deploy"),
            ("pnpm prisma migrate dev --schema db/a.prisma", "pnpm prisma migrate deploy --schema db/a.prisma"),
            ("flask db upgrade", "flask db upgrade"),
            ("/app/bin/shop eval \"Shop.Release.migrate()\"", "/app/bin/shop eval Shop.Release.migrate"),
            ("bin/shop eval 'Shop.Release.migrate'", "bin/shop eval Shop.Release.migrate"),
            ("bin/shop eval 'Shop.Release.seed()'", ""),
            ("bin/shop eval '$(x).Release.migrate()'", ""),
            // What undoes it, makes new ones, is for one part, or is no update of tables.
            ("alembic downgrade -1", ""),
            ("alembic revision --autogenerate -m x", ""),
            ("python manage.py makemigrations", ""),
            ("python manage.py migrate shop 0002", ""),
            ("php artisan migrate:fresh", ""),
            ("php artisan migrate --pretend", ""),
            ("npx prisma migrate dev --create-only", ""),
            ("flask db migrate", ""),
            ("npx prisma db push --accept-data-loss", ""),
            ("npm run migrate:create", ""),
            ("rails db:reset", ""),
            ("python init_db.py", ""),
            ("python manage.py loaddata <file>", ""),
            ("python manage.py migrate --database=$DB", ""),
            ("./manage.sh migrations...", ""),
            ("migrate", ""),
            ("bash", ""),
            ("pytest", ""),
        ] {
            let found = first(&format!("docker compose exec web {command}")).unwrap_or_default();
            assert_eq!(found, wanted, "{command}");
        }
    }

    #[test]
    fn how_people_write_it() {
        const COMMAND: &str = "python manage.py migrate";
        for line in [
            "$ docker-compose -f docker-compose.prod.yml run --rm -e A=1 web python manage.py migrate",
            "Don't forget to run `docker compose exec web python manage.py migrate` first.",
            "Then run docker compose exec web python manage.py migrate.",
            "\t$(COMPOSE) exec -T web python manage.py migrate # the tables",
            "\t@$(DC) run --rm web sh -c 'python manage.py wait && python manage.py migrate'",
            "    \"migrate\": \"docker compose exec web python manage.py migrate\",",
            "    \"x\": \"docker compose run web sh -c \\\"python manage.py migrate\\\"\"",
            "ssh a@b \"cd shop && docker compose exec -T web python manage.py migrate && echo done\"",
            "docker compose up -d && docker compose exec --user root web python manage.py migrate",
            "script: ['docker compose exec web python manage.py migrate']",
        ] {
            assert_eq!(first(line).as_deref(), Some(COMMAND), "{line}");
        }
        for flag in ["-w /srv", "--workdir /srv", "--workdir=/srv"] {
            let line = format!("docker compose exec {flag} web {COMMAND}");
            assert_eq!(first(&line).unwrap_or_default(), format!("cd /srv && {COMMAND}"));
        }
        for line in [
            "docker compose run --entrypoint python web manage.py migrate",
            "docker compose exec -w $PWD web python manage.py migrate",
            "docker compose exec worker python manage.py migrate",
            "kubectl exec -it web -- python manage.py migrate",
            "docker compose up web",
        ] {
            assert_eq!(first(line), None, "{line}");
        }
        assert_eq!(lines("a \\\n   b\nc"), ["a  b", "c"]);
    }

    #[test]
    fn behind_what_its_image_starts() {
        let entry = |before: &[&str], hands_on| {
            let before = before.iter().map(|word| (*word).to_owned()).collect();
            place("web", &[], Entry { before, hands_on, ..Entry::default() })
        };
        let first = |place: &Place, line: &str| {
            let said = said(line, 0).pop().unwrap();
            place.steps(&said).pop().map(|step| step.line).unwrap_or_default()
        };
        let script = entry(&["/entrypoint"], true);
        let (one, two) = ("python manage.py migrate", "sh -c 'cd api && alembic upgrade head'");
        for verb in ["exec", "run"] {
            assert_eq!(first(&script, &format!("docker compose {verb} web {one}")), format!("/entrypoint {one}"));
        }
        let wanted = "/entrypoint sh -c \"cd api && alembic upgrade head\"";
        assert_eq!(first(&script, &format!("docker compose exec web {two}")), wanted);
        let there = "docker compose exec -w /srv web ./manage.py migrate";
        assert_eq!(first(&script, there), "/entrypoint sh -c \"cd /srv && ./manage.py migrate\"");
        assert_eq!(first(&script, "docker compose run web migrate"), "/entrypoint migrate");
        // A program takes what it is told as its own words, when somebody runs its image.
        let program = entry(&["/app/shop"], false);
        assert_eq!(first(&program, "docker compose run --rm web migrate up"), "/app/shop migrate up");
        assert_eq!(first(&program, "docker compose exec web migrate"), "");
        assert_eq!(first(&program, "docker compose exec web ./shop migrate"), "./shop migrate");
        let django = entry(&["python", "manage.py"], false);
        assert_eq!(first(&django, "docker compose run web migrate"), "python manage.py migrate");
        assert_eq!(first(&entry(&["sh", "-c", "a $@"], false), "docker compose run web migrate"), "");
    }

    /// `file`: the compose file.
    fn found(files: &[(&str, &str)], places: &[Place], file: &str) -> Vec<String> {
        let (_tmp, checkout) = dir(files);
        let all = find(&checkout, &["", "backend"], places, file, "");
        all.into_iter().map(|(service, line)| format!("{service}: {line}")).collect()
    }

    fn starts(service: &str, does: &str, context: Option<&str>) -> Place {
        let entry = Entry { does: does.to_owned(), ..Entry::default() };
        Place { context: context.map(str::to_owned), ..place(service, &[], entry) }
    }

    #[test]
    fn where_it_stands() {
        let places = [place("web", &["shop_app"], Entry::default()), place("my-web", &[], Entry::default())];
        let readme = "docker compose exec web python manage.py collectstatic --no-input\n\
                      docker compose exec web python manage.py migrate --plan\n\
                      docker compose exec web python manage.py migrate\n\
                      docker compose exec my-web alembic upgrade head";
        let deploy = "set -e\ndocker exec shop_app python manage.py migrate --noinput";
        let files = [("README.md", readme), ("scripts/deploy.sh", deploy)];
        // Whoever deploys it knows best.
        let web = "web: python manage.py migrate --noinput && python manage.py collectstatic --no-input";
        assert_eq!(found(&files, &places, ""), ["my-web: alembic upgrade head", web]);
        // Its files are gone with the container that wrote them, unless it has a disk.
        let [web, other] = places;
        let places = [Place { keeps: false, ..web }, other];
        let web = "web: python manage.py migrate --noinput";
        assert_eq!(found(&files, &places, ""), ["my-web: alembic upgrade head", web]);
        let numbered = [("docs/a/deep.md", "docker exec -it shop-my-web-1 alembic upgrade head")];
        assert_eq!(found(&numbered, &places, ""), ["my-web: alembic upgrade head"]);
        let beside = [("backend/README.md", "docker compose exec my-web alembic upgrade head")];
        assert_eq!(found(&beside, &places, ""), ["my-web: alembic upgrade head"]);
        let old = [("CHANGELOG.md", readme), ("docker-compose.yml", readme), ("main.py", readme)];
        assert_eq!(found(&old, &places, ""), [""; 0]);
    }

    #[test]
    fn what_a_start_does_nobody_does_before_it() {
        const BOTH: [&str; 2] = ["api: python manage.py migrate", "web: alembic upgrade head"];
        let readme = "docker compose exec api python manage.py migrate\ndocker compose exec web alembic upgrade head";
        let files = [("README.md", readme)];
        let with = |more: Vec<Place>| {
            let own = [starts("api", "gunicorn shop", Some("api")), starts("web", "node .", Some("web"))];
            found(&files, &own.into_iter().chain(more).collect::<Vec<_>>(), "")
        };
        assert_eq!(with(vec![]), BOTH);
        // A service with the same code, or with an image from elsewhere, may be there for it.
        for does in ["python manage.py wait &&\n python manage.py migrate --noinput;", "django-admin migrate"] {
            assert_eq!(with(vec![starts("job", does, Some("api/jobs"))]), BOTH[1..], "{does}");
            assert_eq!(with(vec![starts("job", does, None)]), BOTH[1..], "{does}");
            assert_eq!(with(vec![starts("job", does, Some("jobs"))]), BOTH, "{does}");
        }

        let is_done = |command: &str, does: &str| {
            let readme = format!("docker compose exec web {command}\ndocker compose exec web python -m tool.migrate");
            found(&[("README.md", &readme)], &[starts("web", does, None)], "").is_empty()
        };
        for (command, does) in [
            ("mix ecto.migrate", "/app/bin/shop eval Shop.Release.migrate"),
            ("mix ecto.migrate", "/app/bin/migrate && /app/bin/server"),
            ("rails db:migrate", "bundle exec rake db:prepare\nbundle exec puma"),
            ("npx prisma db push", "npx prisma migrate deploy --schema=a && node ."),
            ("alembic upgrade head", "uv run alembic -c db/alembic.ini upgrade head"),
            ("goose up", "goose -dir migrations postgres \"$DATABASE\" up"),
            ("npm run db:migrate", "yarn db:migrate && node ."),
            ("make migrate", "make -s migrate run"),
        ] {
            assert!(is_done(command, does), "{command}: {does}");
        }
        for (command, does) in [
            ("alembic upgrade head", "alembic current; ./serve --name upgrade"),
            ("alembic upgrade head", "alembic a b c d upgrade head"),
            ("rails db:migrate", "rails db:migrate:status"),
            ("make migrate", "make run"),
        ] {
            assert!(!is_done(command, does), "{command}: {does}");
        }
    }

    #[test]
    fn a_start_that_does_it_when_a_variable_says_so() {
        let waits = |does: &str, sets: &str, dockerfile: &str| {
            let entry = Entry { does: does.to_owned(), dockerfile: dockerfile.to_owned(), ..Entry::default() };
            waits_for_a_variable(&entry, sets)
        };
        let shell = "if [ \"$RUN_MIGRATIONS\" = \"true\" ]; then\n  rails db:migrate\nfi";
        for does in [
            shell,
            "[ \"x$APP_MIGRATE\" = 'xon' ] && rails db:migrate",
            "if (process.env.RUN_MIGRATIONS === \"true\") {",
            "if os.environ.get(\"AUTO_MIGRATE\"):\n    migrate()",
            "RUN_MIGRATIONS=${RUN_MIGRATIONS:-false}\nif [ \"$RUN_MIGRATIONS\" = true ]; then",
        ] {
            assert!(waits(does, "", ""), "{does}");
        }
        for does in [
            "rails db:migrate",
            "RUN_MIGRATIONS=\"${RUN_MIGRATIONS:-true}\"\nif [ \"$RUN_MIGRATIONS\" = \"true\" ]; then",
            "if (process.env.RUN_MIGRATIONS !== \"false\") {",
            "if os.getenv(\"RUN_MIGRATIONS\", \"True\") == \"True\":",
            "if [ \"$SKIP_MIGRATIONS\" != 1 ]; then",
            "[ -d \"$MIGRATIONS_DIR\" ] && alembic upgrade head",
            "goose -table $GOOSE_MIGRATIONS up",
        ] {
            assert!(!waits(does, "", ""), "{does}");
        }
        for (sets, is_set) in [
            ("      RUN_MIGRATIONS: \"true\"", true),
            ("      - RUN_MIGRATIONS=1", true),
            ("RUN_MIGRATIONS: ${RUN_MIGRATIONS}", true),
            ("RUN_MIGRATIONS: ${RUN_MIGRATIONS:-False}", false),
            ("  # RUN_MIGRATIONS: true", false),
            ("  OTHER: 1", false),
        ] {
            assert_eq!(waits(shell, sets, ""), !is_set, "{sets}");
        }
        assert!(!waits(shell, "", "FROM ruby\nENV RUN_MIGRATIONS=true"));

        let web = Place { entry: Entry { does: shell.to_owned(), ..Entry::default() }, ..starts("web", "", None) };
        let readme = [("README.md", "docker compose exec web rails db:migrate")];
        assert_eq!(found(&readme, &[web], ""), ["web: rails db:migrate"]);
    }

    #[test]
    fn which_of_several_counts() {
        let web = || place("web", &[], Entry::default());
        // Who names the file that runs here, and then whoever names none.
        let own = "docker compose -f ops/prod.yml run web ./prod_migrate.sh";
        let none = "docker compose run web ./migrate.sh";
        let other = "docker compose --file=local.yml run web ./local_migrate.sh";
        for (lines, wanted) in [
            ([other, none, own].join("\n"), "web: ./prod_migrate.sh"),
            ([other, none].join("\n"), "web: ./migrate.sh"),
            (other.to_owned(), "web: ./local_migrate.sh"),
        ] {
            assert_eq!(found(&[("README.md", &lines)], &[web()], "prod.yml"), [wanted]);
        }
        // What the file did for developing is needed on a server too.
        let instead = words("python manage.py migrate");
        let places = [Place { instead, ..web() }];
        assert_eq!(found(&[("README.md", none)], &places, "a.yml"), ["web: python manage.py migrate"]);
        // An image has the tools of the one that it is made of.
        let on = |on: &str| place("web", &[], Entry { on: on.to_owned(), ..Entry::default() });
        let readme = [("README.md", "docker compose exec web mix ecto.migrate")];
        for (image, count) in [("hexpm/elixir:1.18", 1), ("", 1), ("debian:trixie-slim", 0)] {
            assert_eq!(found(&readme, &[on(image)], "").len(), count, "{image}");
        }
        let readme = [("README.md", "docker compose exec web bin/shop eval Shop.Release.migrate")];
        for (image, count) in [("hexpm/elixir:1.18", 0), ("", 1), ("debian:trixie-slim", 1)] {
            assert_eq!(found(&readme, &[on(image)], "").len(), count, "{image}");
        }
    }

    #[test]
    fn in_a_shell_that_is_open_there() {
        let of = |text: &str| found(&[("README.md", text)], &[place("web", &[], Entry::default())], "").join("");
        for text in [
            "```\ndocker compose exec web bash\nroot@1b2c:/app# rails db:migrate\n```",
            "Open a shell with `docker compose run --rm web bash -l`, and run `rails db:migrate` in it.\n\
             Then run `rails db:migrate` there.",
            "```sh\ndocker compose exec web sh\n```\n\nIn there:\n\n```sh\n# The tables\nbin/rails db:migrate # now\n```",
            "::\n\n    $ docker compose exec web bash\n    $ rails db:migrate\n",
        ] {
            assert!(["web: rails db:migrate", "web: bin/rails db:migrate"].contains(&of(text).as_str()), "{text}");
        }
        for text in [
            "docker compose exec web bash\n\n## Without Docker\n\n    rails db:migrate",
            "docker compose exec web bash\n\nNow rails db:migrate brings the tables.\n    Run rails db:migrate again.",
            "```\ndocker compose exec web bash\nexit\nrails db:migrate\n```",
            "```\ndocker compose exec web bash\ndocker compose up\nrails db:migrate\n```",
            "```\ndocker compose exec web bash\n# Run the migrations\n```",
            "```\ndocker compose exec db bash\nrails db:migrate\n```",
        ] {
            assert_eq!(of(text), "", "{text}");
        }
    }
}
