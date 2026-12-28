//! What a Dockerfile makes, as far as its text says it: out of which of its stages an image comes, what these take out
//! of the repository and where that goes, and what the image starts.

use std::collections::{BTreeMap, BTreeSet};

use crate::dockerfile::instructions;

const MAX_INSTRUCTIONS: usize = 5000;
/// Of a text with its variables filled in: a variable can stand in itself, twice in every line.
const MAX_TEXT: usize = 4 * 1024;

/// Words in the names of stages and files that are for the developer's own computer.
const DEVELOPING: [&str; 9] = ["debug", "dev", "develop", "development", "lint", "local", "test", "testing", "tests"];

/// Images that start nothing by themselves: whoever makes something of them says what runs. All but a few run their
/// commands at the top.
const BARE: [&str; 33] = [
    "alpine",
    "amazoncorretto",
    "amazonlinux",
    "archlinux",
    "buildpack-deps",
    "bun",
    "busybox",
    "centos",
    "composer",
    "dart",
    "debian",
    "deno",
    "eclipse-temurin",
    "elixir",
    "erlang",
    "fedora",
    "gcc",
    "golang",
    "gradle",
    "haskell",
    "maven",
    "node",
    "openjdk",
    "perl",
    "php",
    "pypy",
    "python",
    "rockylinux",
    "ruby",
    "rust",
    "scratch",
    "ubuntu",
    "uv",
];
/// The same for all images whose way there has this in it.
const BARE_BELOW: [&str; 4] = ["chainguard", "devcontainers", "distroless", "dotnet"];
const FOLDERS: [(&str, &str); 4] =
    [("bun", "/home/bun/app"), ("composer", "/app"), ("golang", "/go"), ("php", "/var/www/html")];
/// Web servers, by their names and a word of their tags, with the port at which they answer.
const SERVERS: [(&str, &str, u16); 6] = [
    ("caddy", "", 80),
    ("httpd", "", 80),
    ("nginx", "", 80),
    ("nginx-unprivileged", "", 8080),
    ("php", "apache", 80),
    ("wordpress", "", 80),
];

/// Words in the names of stages that say nothing of the app that is made there.
const COMMON: [&str; 12] = [
    "app",
    "base",
    "build",
    "builder",
    "common",
    "dependencies",
    "deps",
    "install",
    "installer",
    "node",
    "server",
    "setup",
];

/// Whether something with this name is for the developer's own computer: `dev`, `Dockerfile.local`.
pub fn is_for_developing(name: &str) -> bool {
    words_of(name).any(|word| DEVELOPING.contains(&word.as_str()))
}

fn words_of(name: &str) -> impl Iterator<Item = String> + '_ {
    let words = name.split(|c: char| !c.is_ascii_alphanumeric());
    words.filter(|word| !word.is_empty()).map(str::to_ascii_lowercase)
}

/// The words of a name without those that say that it is for developing.
pub fn what_for(name: &str) -> Vec<String> {
    words_of(name).filter(|word| !DEVELOPING.contains(&word.as_str())).collect()
}

/// Something out of the folder that an image is built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Take {
    /// The way there from that folder, which is an empty text itself. It may end with a pattern: `src/*.py`.
    pub from: String,
    /// Where it goes in the image. `None`: only the build knows.
    pub to: Option<String>,
    /// That is a folder, also for one file.
    pub into: bool,
}

impl Take {
    /// Where a file goes, by its path from the folder that the image is built from. `None`: this does not take it.
    /// `Some(None)`: only the build knows where to.
    pub fn place_of(&self, file: &str) -> Option<Option<String>> {
        let mut parts = file.split('/');
        for named in self.from.split('/').filter(|part| !part.is_empty()) {
            if !fits(named.as_bytes(), parts.next()?.as_bytes()) {
                return None;
            }
        }
        // Of a folder all that is in it is taken, and not the folder itself.
        let rest: Vec<&str> = parts.collect();
        let name = file.rsplit('/').next().filter(|_| rest.is_empty() && self.into);
        let place = |to: &String| clean(&format!("{to}/{}{}", rest.join("/"), name.unwrap_or_default()));
        Some(self.to.as_ref().map(place))
    }
}

/// Whether a name is one of those that a pattern stands for.
pub fn fits(pattern: &[u8], name: &[u8]) -> bool {
    // Where the last `*` stands, and what of the name it has taken so far.
    let (mut p, mut n, mut star) = (0, 0, None);
    while n < name.len() {
        // `[a-z]` is one letter, and here it may be any.
        let set = (pattern.get(p) == Some(&b'[')).then(|| pattern[p..].iter().position(|b| *b == b']')).flatten();
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(_) if set.is_some() => (p, n) = (p + set.unwrap_or_default() + 1, n + 1),
            Some(letter) if *letter == b'?' || *letter == name[n] => (p, n) = (p + 1, n + 1),
            _ => {
                let Some((at, taken)) = star else { return false };
                star = Some((at, taken + 1));
                (p, n) = (at + 1, taken + 1);
            }
        }
    }
    pattern[p..].iter().all(|b| *b == b'*')
}

type Variables = BTreeMap<String, String>;

#[derive(Clone, Debug, Default)]
struct Stage {
    /// In small letters. Empty: it has none.
    name: String,
    /// The image from elsewhere that it is made of, in small letters. Empty: only the build knows it.
    on: String,
    /// The stage that it begins with. `None`: an image from elsewhere.
    begins_with: Option<usize>,
    copies_from: BTreeSet<usize>,
    takes: Vec<Take>,
    /// Where its commands run, as far as that is known.
    folder: Option<String>,
    variables: Variables,
    /// Its own ones first.
    ports: Vec<u16>,
    entrypoint: Vec<String>,
    command: Vec<String>,
    /// The command is this stage's, and not that of what it begins with.
    own_command: bool,
    /// The image from elsewhere starts something.
    by_itself: bool,
}

#[derive(Debug, Default)]
pub struct Dockerfile {
    stages: Vec<Stage>,
}

impl Dockerfile {
    /// `args` go before the defaults that it has for its `ARG`s.
    pub fn read(text: &str, args: &[(String, String)]) -> Self {
        let given = |name: &str| args.iter().rfind(|(key, _)| key == name).map(|(_, value)| value.clone());
        // Those before the first stage are there for every `FROM`, and for a stage that names them again.
        let mut shared = Variables::new();
        let mut stages: Vec<Stage> = Vec::new();
        for line in instructions(text).into_iter().take(MAX_INSTRUCTIONS) {
            let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((&line, ""));
            let (word, rest) = (word.to_ascii_uppercase(), rest.trim());
            if word == "FROM" {
                let stage = Stage::from(rest, &stages, &shared);
                stages.push(stage);
            } else if let Some((stage, before)) = stages.split_last_mut() {
                if word == "ARG" {
                    let known =
                        |name: &str, own: Option<String>| given(name).or(own).or_else(|| shared.get(name).cloned());
                    stage.arguments(rest, known);
                } else {
                    stage.read(&word, rest, before);
                }
            } else if word == "ARG" {
                for (name, value) in pairs(rest) {
                    let own = value.and_then(|value| filled(&value, &shared));
                    if let Some(value) = given(&name).or(own) {
                        shared.insert(name, value);
                    }
                }
            }
        }
        Self { stages }
    }

    /// The stage of this name or number, or else the last one. `None`: there is no such stage.
    pub fn stage(&self, named: Option<&str>) -> Option<usize> {
        match named {
            Some(name) => find(&self.stages, name),
            None => self.stages.len().checked_sub(1),
        }
    }

    /// What is made for a server, where this stage is not: `api-prod` beside `api-dev`, and else the last one that is
    /// not for developing.
    pub fn product(&self, instead_of: usize) -> Option<usize> {
        let name = self.name(instead_of);
        let is_first = is_for_developing(name);
        let own: Vec<String> = what_for(name).into_iter().filter(|word| !COMMON.contains(&word.as_str())).collect();
        let is_one = |at: &usize| {
            // What stands before a stage that nobody develops in is a part of it.
            *at != instead_of && (is_first || *at > instead_of) && !is_for_developing(self.name(*at))
        };
        let alike = |at: &usize| {
            let words = what_for(self.name(*at));
            own.iter().all(|word| words.contains(word))
        };
        let all = || (0..self.stages.len()).rev().filter(is_one);
        all().find(alike).or_else(|| all().next())
    }

    /// How `--target` calls a stage. `None`: it is the last one, which is made without that.
    pub fn target(&self, stage: usize) -> Option<String> {
        let name = self.name(stage);
        let is_last = stage + 1 == self.stages.len();
        if name.is_empty() { (!is_last).then(|| stage.to_string()) } else { Some(name.to_owned()) }
    }

    fn name(&self, stage: usize) -> &str {
        self.stages.get(stage).map(|stage| stage.name.as_str()).unwrap_or_default()
    }

    /// Whether somebody develops in this stage, by its name.
    pub fn is_for_developing(&self, stage: usize) -> bool {
        is_for_developing(self.name(stage))
    }

    /// The image from elsewhere that it is made of, in small letters. Empty: only the build knows it.
    pub fn on(&self, stage: usize) -> &str {
        self.stages.get(stage).map(|stage| stage.on.as_str()).unwrap_or_default()
    }

    /// Where its commands start, as far as that is known.
    pub fn folder(&self, stage: usize) -> Option<&str> {
        self.stages.get(stage)?.folder.as_deref()
    }

    /// The ports that its image exposes, those that the Dockerfile names itself first.
    pub fn ports(&self, stage: usize) -> &[u16] {
        self.stages.get(stage).map(|stage| &stage.ports[..]).unwrap_or_default()
    }

    /// What its image starts, word by word. What stands before the command is there with every other command too.
    pub fn entrypoint(&self, stage: usize) -> &[String] {
        self.stages.get(stage).map(|stage| &stage.entrypoint[..]).unwrap_or_default()
    }

    pub fn command(&self, stage: usize) -> &[String] {
        self.stages.get(stage).map(|stage| &stage.command[..]).unwrap_or_default()
    }

    /// Whether its image runs a program without being told one.
    pub fn runs(&self, stage: usize) -> bool {
        self.stages
            .get(stage)
            .is_some_and(|stage| !stage.command.is_empty() || !stage.entrypoint.is_empty() || stage.by_itself)
    }

    /// Whether what it starts is all in its `ENTRYPOINT`, which then takes what others say as its words.
    pub fn is_open(&self, stage: usize) -> bool {
        self.stages.get(stage).is_some_and(|stage| stage.command.is_empty() && !stage.entrypoint.is_empty())
    }

    /// Whether a later stage copies something out of it.
    pub fn is_copied_from(&self, stage: usize) -> bool {
        self.stages.iter().any(|later| later.copies_from.contains(&stage))
    }

    /// What this stage, and all that it is made of, take out of the folder.
    pub fn takes(&self, stage: usize) -> Vec<&Take> {
        let (mut all, mut open) = (BTreeSet::from([stage]), vec![stage]);
        while let Some(stage) = open.pop().and_then(|at| self.stages.get(at)) {
            for other in stage.begins_with.iter().chain(&stage.copies_from) {
                if all.insert(*other) {
                    open.push(*other);
                }
            }
        }
        all.into_iter().filter_map(|at| self.stages.get(at)).flat_map(|stage| &stage.takes).collect()
    }
}

/// The stage with this name, or this number.
fn find(stages: &[Stage], name: &str) -> Option<usize> {
    let is_it = |stage: &Stage| !stage.name.is_empty() && stage.name.eq_ignore_ascii_case(name);
    stages.iter().rposition(is_it).or_else(|| name.parse().ok().filter(|at| *at < stages.len()))
}

impl Stage {
    /// `node:24 AS build`.
    fn from(rest: &str, before: &[Self], shared: &Variables) -> Self {
        let mut words = rest.split_whitespace().filter(|word| !word.starts_with("--"));
        let image = words.next().and_then(|image| filled(image, shared)).unwrap_or_default();
        let named = words.next().is_some_and(|word| word.eq_ignore_ascii_case("as"));
        let name = words.next().filter(|_| named).unwrap_or_default().to_ascii_lowercase();
        // Only a name counts here: `FROM 0` is an image.
        let at = before.iter().rposition(|stage| !stage.name.is_empty() && stage.name.eq_ignore_ascii_case(&image));
        match at.map(|at| (at, &before[at])) {
            Some((at, base)) => Self {
                name,
                begins_with: Some(at),
                copies_from: BTreeSet::new(),
                takes: Vec::new(),
                own_command: false,
                ..base.clone()
            },
            None => Self { name, ..Self::elsewhere(&image) },
        }
    }

    fn elsewhere(image: &str) -> Self {
        let path = image.split('@').next().unwrap_or_default();
        let (above, last) = path.rsplit_once('/').unwrap_or(("", path));
        let (last, tag) = last.split_once(':').unwrap_or((last, ""));
        let server = SERVERS.iter().find(|(name, word, _)| *name == last && tag.contains(word));
        let below = above.split('/').any(|part| BARE_BELOW.contains(&part));
        let is_bare = below || BARE.contains(&last);
        let own = FOLDERS.iter().find(|(name, _)| *name == last).map(|(_, folder)| *folder);
        Self {
            on: image.to_ascii_lowercase(),
            folder: own.or(is_bare.then_some("/")).map(str::to_owned),
            ports: server.map(|(_, _, port)| *port).into_iter().collect(),
            by_itself: server.is_some() || tag.contains("fpm") || !(is_bare || image.is_empty()),
            ..Self::default()
        }
    }

    fn arguments(&mut self, rest: &str, known: impl Fn(&str, Option<String>) -> Option<String>) {
        for (name, value) in pairs(rest) {
            let own = value.and_then(|value| filled(&value, &self.variables));
            // `ENV` counts more, also one of what it begins with.
            if let Some(value) = known(&name, own) {
                self.variables.entry(name).or_insert(value);
            }
        }
    }

    fn read(&mut self, word: &str, rest: &str, before: &[Self]) {
        match word {
            "ENV" => {
                // `ENV NAME a value` is an old way for one of them.
                let is_old = !rest.split_whitespace().next().unwrap_or_default().contains('=');
                let old = || {
                    rest.split_once(char::is_whitespace).map(|(name, v)| (name.to_owned(), Some(v.trim().to_owned())))
                };
                let all: Vec<(String, Option<String>)> = if is_old { old().into_iter().collect() } else { pairs(rest) };
                for (name, value) in all {
                    match value.and_then(|value| filled(&value, &self.variables)) {
                        Some(value) => self.variables.insert(name, value),
                        None => self.variables.remove(&name),
                    };
                }
            }
            "WORKDIR" => self.folder = self.place(words(rest).first().map(String::as_str).unwrap_or_default()),
            "EXPOSE" => {
                let port = |word: &str| -> Option<u16> {
                    filled(word, &self.variables)?.trim_end_matches("/tcp").parse().ok()
                };
                let mut ports: Vec<u16> = rest.split_whitespace().filter_map(port).filter(|port| *port > 0).collect();
                ports.append(&mut self.ports);
                self.ports = ports;
            }
            "CMD" => (self.command, self.own_command) = (program(rest), true),
            "ENTRYPOINT" => {
                self.entrypoint = program(rest);
                // It is nothing for the command of what this begins with.
                if !self.own_command {
                    self.command.clear();
                }
            }
            "COPY" | "ADD" => self.copy(rest, before),
            "RUN" => {
                for mount in rest.split_whitespace().take_while(|word| word.starts_with("--")) {
                    self.mount(mount, before);
                }
            }
            _ => {}
        }
    }

    /// A path of the image as its commands see it.
    fn place(&self, path: &str) -> Option<String> {
        let path = filled(path, &self.variables)?;
        if path.starts_with('/') {
            Some(clean(&path))
        } else {
            Some(clean(&format!("{}/{path}", self.folder.as_ref()?)))
        }
    }

    fn copy(&mut self, rest: &str, before: &[Self]) {
        let (flags, paths) = flags(rest);
        if let Some(from) = flags.iter().find_map(|flag| flag.strip_prefix("--from=")) {
            self.copies_from.extend(filled(from, &self.variables).and_then(|from| find(before, &from)));
            return;
        }
        let mut paths: Vec<String> =
            if paths.starts_with('[') { serde_json::from_str(paths).unwrap_or_default() } else { words(paths) };
        let Some(to) = paths.pop() else { return };
        let into = paths.len() > 1 || to.ends_with('/') || matches!(to.rsplit('/').next(), Some("." | ".."));
        let to = self.place(&to);
        let from = |path: &String| filled(path, &self.variables).and_then(|path| source(&path));
        let takes: Vec<Take> = paths.iter().filter_map(from).map(|from| Take { from, to: to.clone(), into }).collect();
        self.takes.extend(takes);
    }

    /// `RUN --mount=type=bind,target=.`: a command sees the folder, or something of it, and nothing of it stays.
    fn mount(&mut self, flag: &str, before: &[Self]) {
        let Some(fields) = flag.strip_prefix("--mount=") else { return };
        let of = |keys: &[&str]| {
            let mut pairs = fields.split(',').filter_map(|field| field.split_once('='));
            pairs.find(|(key, _)| keys.contains(key)).and_then(|(_, value)| filled(value, &self.variables))
        };
        if of(&["type"]).is_some_and(|kind| kind != "bind") {
            return;
        }
        if let Some(from) = of(&["from"]) {
            self.copies_from.extend(find(before, &from));
            return;
        }
        let to = of(&["target", "destination", "dst"]).and_then(|to| self.place(&to));
        if let Some(from) = source(&of(&["source", "src"]).unwrap_or_default()) {
            self.takes.push(Take { from, to, into: false });
        }
    }
}

/// `--from=build a b c`: the flags, and what stands behind them.
fn flags(text: &str) -> (Vec<&str>, &str) {
    let (mut all, mut rest) = (Vec::new(), text.trim_start());
    while rest.starts_with("--") {
        let (flag, behind) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        all.push(flag);
        rest = behind.trim_start();
    }
    (all, rest)
}

/// What `COPY` and `ADD` name, as a path from the folder. `None`: it lies elsewhere.
fn source(path: &str) -> Option<String> {
    if path.contains("://") || path.starts_with("git@") || path.starts_with("<<") {
        return None;
    }
    let parts: Vec<&str> = path.split('/').filter(|part| !matches!(*part, "" | "." | "..")).collect();
    Some(parts.join("/"))
}

/// The words of `CMD` and `ENTRYPOINT`.
fn program(rest: &str) -> Vec<String> {
    let listed = rest.starts_with('[').then(|| serde_json::from_str::<Vec<String>>(rest).ok()).flatten();
    listed
        .unwrap_or_else(|| if rest.is_empty() { Vec::new() } else { ["/bin/sh", "-c", rest].map(str::to_owned).into() })
}

/// `A=1 B="2 3" C`: names, and their values where they have one.
fn pairs(text: &str) -> Vec<(String, Option<String>)> {
    let pair = |word: String| match word.split_once('=') {
        Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
        None => (word, None),
    };
    words(text).into_iter().map(pair).collect()
}

/// The words of a line, without their quotes.
fn words(text: &str) -> Vec<String> {
    let (mut all, mut word, mut quote, mut any) = (Vec::new(), String::new(), None, false);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(open) if c == open => quote = None,
            None if c == '"' || c == '\'' => (quote, any) = (Some(c), true),
            None if c.is_whitespace() => {
                if any || !word.is_empty() {
                    all.push(std::mem::take(&mut word));
                    any = false;
                }
            }
            _ if c == '\\' && quote != Some('\'') => word.extend(chars.next()),
            _ => word.push(c),
        }
    }
    if any || !word.is_empty() {
        all.push(word);
    }
    all
}

/// A text with its variables filled in. `None`: it names one that is not known here.
fn filled(text: &str, variables: &Variables) -> Option<String> {
    let (mut all, mut rest) = (String::new(), text);
    while let Some((before, after)) = rest.split_once('$') {
        all.push_str(before);
        let (name, other, behind) = match after.strip_prefix('{') {
            Some(inside) => {
                let (inside, behind) = inside.split_once('}')?;
                let (name, other) = inside.split_once(":-").map_or((inside, None), |(name, other)| (name, Some(other)));
                (name, other, behind)
            }
            None => {
                let end = after.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(after.len());
                let (name, behind) = after.split_at(end);
                (name, None, behind)
            }
        };
        let own = variables.get(name).map(String::as_str).filter(|value| !value.is_empty() || other.is_none());
        all.push_str(own.or(other)?);
        rest = behind;
        if all.len() > MAX_TEXT {
            return None;
        }
    }
    all.push_str(rest);
    Some(all)
}

/// A path of an image without `.`, `..` and what is said twice.
pub fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Dockerfile {
        Dockerfile::read(text, &[])
    }

    fn starts(file: &Dockerfile, stage: usize) -> String {
        [file.entrypoint(stage), file.command(stage)].concat().join(" ")
    }

    /// `from > to`, with a slash behind a folder that one file goes into.
    fn takes(file: &Dockerfile, stage: Option<&str>) -> Vec<String> {
        let shown = |take: &&Take| {
            let to = take.to.as_deref().unwrap_or("?");
            format!("{} > {to}{}", take.from, if take.into && !to.ends_with('/') { "/" } else { "" })
        };
        file.takes(file.stage(stage).unwrap()).iter().map(shown).collect()
    }

    const VOTE: &str = r#"
FROM python:3.11-slim AS base
WORKDIR /usr/local/app
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

FROM base AS dev
RUN pip install watchdog
ENV FLASK_ENV=development
CMD ["python", "app.py"]

FROM base AS final
COPY . .
EXPOSE 80
CMD ["gunicorn", "app:app", "-b", "0.0.0.0:80", "--log-file", "-", "--access-logfile", "-", "--workers", "4", "--keep-alive", "0"]
"#;

    #[test]
    fn stage_by_stage() {
        let file = read(VOTE);
        assert_eq!((file.stage(Some("Dev")), file.stage(None)), (Some(1), Some(2)));
        assert_eq!((file.stage(Some("0")), file.stage(Some("3")), file.stage(Some("prod"))), (Some(0), None, None));
        assert_eq!(takes(&file, Some("dev")), ["requirements.txt > /usr/local/app/requirements.txt"]);
        assert_eq!(takes(&file, None), ["requirements.txt > /usr/local/app/requirements.txt", " > /usr/local/app/"]);
        assert_eq!((file.ports(1), file.ports(2), file.folder(2)), (&[][..], &[80][..], Some("/usr/local/app")));
        assert_eq!((starts(&file, 0).as_str(), starts(&file, 1).as_str()), ("", "python app.py"));
        assert_eq!((file.runs(0), file.runs(1)), (false, true));
        assert_eq!(read("").stage(None), None);
    }

    #[test]
    fn what_an_image_is_made_of() {
        let file = read(
            "ARG VERSION=24\nFROM node:$VERSION AS build\nWORKDIR /app\nCOPY --link web/package*.json web/\nCOPY web web\n\
             FROM golang:1.26 AS api\nRUN --mount=type=cache,target=/go/pkg --mount=type=bind,target=. go build -o /api .\n\
             FROM nginx:alpine\nCOPY --from=build /app/web/dist /usr/share/nginx/html\nCOPY --from=1 /api /api\n\
             ADD https://example.com/a.tar.gz /a\nCOPY conf/site.conf /etc/nginx/conf.d\n",
        );
        assert_eq!(
            takes(&file, None),
            ["web/package*.json > /app/web/", "web > /app/web", " > /go", "conf/site.conf > /etc/nginx/conf.d",]
        );
        assert_eq!(takes(&file, Some("api")), [" > /go"]);
        assert!(file.is_copied_from(0) && file.is_copied_from(1) && !file.is_copied_from(2));
        // Nginx starts by itself, and answers at the port that it has always had.
        assert_eq!((file.ports(2), starts(&file, 2).as_str(), file.runs(2)), (&[80][..], "", true));
    }

    #[test]
    fn variables() {
        let text = "ARG BASE=python:3.14\nARG HOME=/srv\nFROM ${BASE} AS app\nARG HOME\nENV APP_HOME=$HOME/app \\\n  PORT=8000\n\
                    ENV NAME a longer value\nWORKDIR ${APP_HOME}\nCOPY src \"$APP_HOME/src\"\nCOPY . ${UNKNOWN}/x\n\
                    EXPOSE $PORT/tcp 5000/udp 70000\nCMD gunicorn -b :$PORT\n";
        let file = read(text);
        assert_eq!(takes(&file, None), ["src > /srv/app/src", " > ?"]);
        assert_eq!(file.ports(0), [8000]);
        assert_eq!(file.command(0), ["/bin/sh", "-c", "gunicorn -b :$PORT"]);
        let args = [("HOME".to_owned(), "/opt".to_owned())];
        assert_eq!(takes(&Dockerfile::read(text, &args), None), ["src > /opt/app/src", " > ?"]);
        let own = |text: &str| filled(text, &Variables::from([("A".into(), "1".into()), ("E".into(), String::new())]));
        let all = ["$A-${A}", "${B:-x}", "${E:-x}", "${E}", "$B", "${A", "no", "$A_"].map(own);
        let wanted = [Some("1-1"), Some("x"), Some("x"), Some(""), None, None, Some("no"), None];
        assert_eq!(all, wanted.map(|text| text.map(str::to_owned)));
        // It would be longer than the memory of any server.
        let grows = format!("FROM scratch\nENV A=aaaaaaaaaaaaaaaa\n{}COPY . /$A\n", "ENV A=$A$A\n".repeat(60));
        assert_eq!(takes(&read(&grows), None), [" > ?"]);
    }

    #[test]
    fn what_it_starts() {
        let starts = |text: &str| {
            let file = read(text);
            let last = file.stage(None).unwrap();
            (starts(&file, last), file.runs(last), file.is_open(last))
        };
        let of = |words: &str, runs: bool, is_open: bool| (words.to_owned(), runs, is_open);
        assert_eq!(starts("FROM node\nCMD [\"npm\", \"start\"]"), of("npm start", true, false));
        // Words behind an entry point of what it begins with belong to that one.
        assert_eq!(
            starts("FROM node AS a\nENTRYPOINT [\"./run.sh\"]\nCMD [\"web\"]\nFROM a\nCMD [\"jobs\"]"),
            of("./run.sh jobs", true, false)
        );
        assert_eq!(
            starts("FROM node AS a\nCMD [\"web\"]\nFROM a\nENTRYPOINT [\"./run.sh\"]"),
            of("./run.sh", true, true)
        );
        assert_eq!(starts("FROM python\nENTRYPOINT [\"/entrypoint.sh\"]"), of("/entrypoint.sh", true, true));
        for bare in
            ["node:24-alpine", "docker.io/library/python", "scratch", "gcr.io/distroless/nodejs24", "php:8.4-cli"]
        {
            assert_eq!(starts(&format!("FROM {bare}")), of("", false, false), "{bare}");
        }
        for own in ["php:8.4-apache", "php:8.4-fpm-alpine", "httpd", "ghost:6", "quay.io/keycloak/keycloak@sha256:ab"] {
            assert_eq!(starts(&format!("FROM --platform=linux/amd64 {own}")), of("", true, false), "{own}");
        }
    }

    #[test]
    fn texts_inside_of_a_dockerfile() {
        let file = read(
            "FROM alpine\nCOPY <<EOF /a.conf\nCOPY b c\nEXPOSE 1\nEOF\nRUN <<-'END' sh\n  COPY d e\n  END\nEXPOSE 2\nCOPY f /\n",
        );
        assert_eq!((takes(&file, None), file.ports(0)), (vec!["f > /".to_owned()], &[2][..]));
    }

    #[test]
    fn the_stage_for_a_server() {
        let product = |stages: &[&str], of: &str| {
            let text: String = stages.iter().map(|name| format!("FROM node AS {name}\n")).collect();
            let file = read(&text);
            let of = file.stage(Some(of).filter(|of| !of.is_empty())).unwrap();
            file.product(of).map(|at| stages[at].to_owned()).unwrap_or_default()
        };
        assert_eq!(product(&["base", "dev", "final"], "dev"), "final");
        assert_eq!(product(&["prod", "dev", "test"], "dev"), "prod");
        assert_eq!(product(&["base", "dev"], "dev"), "base");
        // One that is only a part of the others, and one that all others are parts of.
        assert_eq!(product(&["deps", "builder", "dev", "runner"], "builder"), "runner");
        assert_eq!(product(&["deps", "builder", "runner"], "runner"), "");
        // Several apps in one file.
        let apps = ["api-dev", "api-prod", "web-dev", "web-prod"];
        assert_eq!((product(&apps, "api-dev"), product(&apps, "web-dev")), ("api-prod".into(), "web-prod".into()));
        assert_eq!(product(&["app-dev", "production"], "app-dev"), "production");
        assert_eq!(product(&["shop-dev", "production"], "shop-dev"), "production");

        let file = read("FROM node AS a\nFROM node\nFROM node");
        assert_eq!([0, 1, 2].map(|at| file.target(at)), [Some("a".to_owned()), Some("1".to_owned()), None]);
    }

    #[test]
    fn where_a_file_goes() {
        let place = |from: &str, to: Option<&str>, into: bool, file: &str| {
            Take { from: from.into(), to: to.map(str::to_owned), into }.place_of(file)
        };
        let to = |path: &str| Some(Some(path.to_owned()));
        assert_eq!(place("", Some("/app"), false, "src/a.py"), to("/app/src/a.py"));
        assert_eq!(place("src", Some("/app"), true, "src/web/a.py"), to("/app/web/a.py"));
        assert_eq!(place("src", Some("/app"), true, "srcs/a.py"), None);
        assert_eq!(place("src/a.py", Some("/app/b.py"), false, "src/a.py"), to("/app/b.py"));
        assert_eq!(place("src/a.py", Some("/app"), true, "src/a.py"), to("/app/a.py"));
        assert_eq!(place("src/*.py", Some("/"), true, "src/a.py"), to("/a.py"));
        assert_eq!(place("src/*.py", Some("/"), true, "src/web/a.py"), None);
        assert_eq!(place("packages/*", Some("/p"), true, "packages/ui/a.js"), to("/p/a.js"));
        assert_eq!(place("package*.json", Some("/p"), true, "package-lock.json"), to("/p/package-lock.json"));
        assert_eq!(place("", None, false, "a.py"), Some(None));

        let all = [("*", "a", true), ("a*c", "abcbc", true), ("a*c", "abcb", false), ("yarn.lock*", "yarn.lock", true)];
        for (pattern, name, wanted) in all.into_iter().chain([
            ("?.js", "a.js", true),
            ("?.js", ".js", false),
            ("package[s]", "packages", true),
            ("package[s]", "package", false),
            ("a", "", false),
            ("", "", true),
        ]) {
            assert_eq!(fits(pattern.as_bytes(), name.as_bytes()), wanted, "{pattern} {name}");
        }
    }

    #[test]
    fn names_for_developing() {
        for name in ["dev", "Dockerfile.dev", "web-local", "development", "Dockerfile_test"] {
            assert!(is_for_developing(name), "{name}");
        }
        for name in ["", "final", "device", "Dockerfile", "latest", "contest", "Dockerfile.prod"] {
            assert!(!is_for_developing(name), "{name}");
        }
    }

    #[test]
    fn words_of_a_line() {
        assert_eq!(words("a  \"b c\"d 'e \\' f\\ g \"\""), ["a", "b cd", "e \\", "f g", ""]);
        assert_eq!((clean("/a/./b//../c/"), clean("/"), clean("..")), ("/a/c".into(), "/".into(), "/".into()));
    }
}
