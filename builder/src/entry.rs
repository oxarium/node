//! What a service of a compose file does when it starts, with the scripts of the repository that it runs then.

use std::collections::{BTreeSet, HashMap};

use crate::alone::{Made, Subject, files, joined, or_top, words};
use crate::image::{Dockerfile, clean};
use crate::javascript::{Package, package};
use crate::paths::Checkout;
use crate::script::with_words;

const MAX_BYTES: u64 = 256 * 1024;
const MAX_SCRIPTS: usize = 20;
/// Where a program without a path lies.
const PROGRAMS: [&str; 5] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/bin"];
/// What runs the scripts of a `package.json`: one that is named, or all behind it.
const RUNS_ONE: [&str; 4] = ["bun", "npm", "pnpm", "yarn"];
const RUNS_ALL: [&str; 3] = ["npm-run-all", "run-p", "run-s"];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// What stands before every command, word by word.
    pub before: Vec<String>,
    /// That is a script which runs whatever it is told: `exec "$@"`.
    pub hands_on: bool,
    /// Its words, and the texts of its scripts.
    pub does: String,
    /// The text of its Dockerfile.
    pub dockerfile: String,
    /// The image from elsewhere that it runs in, in small letters. Empty: nobody knows.
    pub on: String,
    pub there: Places,
    pub works_in: String,
    pub package: Option<Package>,
}

impl Entry {
    pub fn of(subject: &Subject<'_>, made: &Made) -> Self {
        let wanted = subject.wanted;
        let text = wanted.inline.clone().or_else(|| read(subject.checkout, &made.dockerfile)).unwrap_or_default();
        let dockerfile = Dockerfile::read(&text, subject.args);
        let Some(stage) = dockerfile.stage(made.target.as_deref()) else { return Self::default() };
        let (before, command) = if made.says.as_built {
            (dockerfile.entrypoint(stage), dockerfile.command(stage))
        } else {
            words(wanted, &dockerfile, stage)
        };
        let checkout = subject.checkout;
        let there = Places::of(subject, &dockerfile, stage);
        let works_in = wanted.working_dir.as_deref().or(dockerfile.folder(stage)).unwrap_or("/").to_owned();
        let scripts = before.iter().filter_map(|word| read(checkout, there.source(word, &works_in)?));
        let hands_on = scripts.into_iter().any(|text| text.contains("$@") || text.contains("${@"));
        let folder = there.source("package.json", &works_in).map(|path| path.rsplit_once('/').map_or("", |(at, _)| at));
        let at = folder.and_then(|folder| checkout.resolve(checkout.root(), or_top(folder)).ok()?);
        let package = at.and_then(|at| package(checkout, &at));
        let on = dockerfile.on(stage).to_owned();
        let words = [before, command].concat();
        let before = before.to_vec();
        let mut entry =
            Self { before, hands_on, does: String::new(), dockerfile: String::new(), on, there, works_in, package };
        entry.does = entry.text_of(checkout, &words);
        entry.dockerfile = text;
        entry
    }

    /// The words of a command, and behind them the texts of all scripts that it runs.
    pub fn text_of(&self, checkout: &Checkout, words: &[String]) -> String {
        let (mut all, mut seen) = (words.join(" "), BTreeSet::new());
        let mut open = vec![all.clone()];
        let mut is_new = |name: String| seen.len() < MAX_SCRIPTS && seen.insert(name);
        let script = |path: &str| read(checkout, path).map(|text| without_comments(&text));
        // One that the command names itself gets the words behind it.
        for (at, word) in words.iter().enumerate() {
            let path = self.there.source(word, &self.works_in).filter(|path| is_new((*path).to_owned()));
            if let Some(script) = path.and_then(script) {
                let script = with_words(&script, &words[at + 1..]);
                all.extend(["\n", &script]);
                open.push(script);
            }
        }
        while let Some(text) = open.pop() {
            let mut found: Vec<String> = Vec::new();
            for path in pieces(&text).filter_map(|word| self.there.source(word, &self.works_in)) {
                if is_new(path.to_owned()) {
                    found.extend(script(path));
                }
            }
            let names = self.scripts_in(&text).into_iter();
            for name in names.flat_map(|name| [format!("pre{name}"), name.to_owned(), format!("post{name}")]) {
                let script = self.package.as_ref().and_then(|package| package.script(&name));
                found.extend(script.filter(|_| is_new(format!("package.json: {name}"))).map(str::to_owned));
            }
            for script in &found {
                all.extend(["\n", script.as_str()]);
            }
            open.append(&mut found);
        }
        all
    }

    /// The scripts of its `package.json` that a text runs: `npm run start:web`, `yarn migrate`.
    fn scripts_in<'t>(&self, text: &'t str) -> Vec<&'t str> {
        let Some(package) = &self.package else { return Vec::new() };
        let words: Vec<&str> = pieces(text).filter(|word| !["run", "run-script"].contains(word)).collect();
        let of = |(at, word): (usize, &&'t str)| {
            let most = match base(word) {
                one if RUNS_ONE.contains(&one) => 1,
                one if RUNS_ALL.contains(&one) => MAX_SCRIPTS,
                _ => 0,
            };
            let behind = words[at + 1..].iter().copied().take(most);
            behind.take_while(|name| package.script(name).is_some()).collect::<Vec<_>>()
        };
        words.iter().enumerate().flat_map(of).collect()
    }
}

/// Which file of the repository lies where in the container.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Places {
    at: HashMap<String, String>,
    /// Those that only the build knows a place for, by their names.
    somewhere: HashMap<String, String>,
}

impl Places {
    fn of(subject: &Subject<'_>, dockerfile: &Dockerfile, stage: usize) -> Self {
        let (mut at, mut somewhere) = (HashMap::new(), HashMap::new());
        let resolved = |path: &str| subject.checkout.resolve(subject.checkout.root(), or_top(path)).ok().flatten();
        let context = &subject.wanted.context;
        let all = resolved(context).map(|folder| files(subject.checkout, &folder)).unwrap_or_default();
        // What is copied last lies there in the end.
        for take in dockerfile.takes(stage) {
            for file in &all {
                match take.place_of(file) {
                    Some(Some(place)) => _ = at.insert(place, joined(context, file)),
                    Some(None) => _ = somewhere.insert(base(file).to_owned(), joined(context, file)),
                    None => {}
                }
            }
        }
        for mount in &subject.mounts {
            let (Some(to), Some(from)) = (&mount.target, resolved(&mount.path)) else { continue };
            let inside = if from.is_dir() { files(subject.checkout, &from) } else { vec![String::new()] };
            for file in inside {
                at.insert(clean(&format!("{to}/{file}")), joined(&mount.path, &file));
            }
        }
        Self { at, somewhere }
    }

    /// The file that a word of a command is.
    fn source(&self, word: &str, works_in: &str) -> Option<&str> {
        let is_whole = word.starts_with('/');
        let whole = is_whole.then(|| clean(word));
        let from = |folder: &str| clean(&format!("{folder}/{word}"));
        let there = whole.into_iter().chain([works_in].into_iter().chain(PROGRAMS).filter(|_| !is_whole).map(from));
        let known = there.into_iter().find_map(|place| self.at.get(&place));
        known.or_else(|| self.somewhere.get(base(word))).map(String::as_str)
    }
}

fn read(checkout: &Checkout, path: &str) -> Option<String> {
    let bytes = checkout.read(checkout.root(), path, MAX_BYTES).ok()??;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The words of a script that can be names of files.
fn pieces(text: &str) -> impl Iterator<Item = &str> {
    let ends = |c: char| c.is_whitespace() || "\"'`;&|()<>=,[]{}".contains(c);
    text.split(ends).filter(|word| word.len() > 1 && !word.starts_with(['-', '$']))
}

/// The same text without the lines that say nothing to the shell. Those that go on behind a `\` are one.
fn without_comments(text: &str) -> String {
    let lines = text.lines().filter(|line| !line.trim_start().starts_with('#'));
    lines.collect::<Vec<_>>().join("\n").replace("\\\n", " ")
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use oxa_compose::{FromDockerfile, Mounted, Wanted};

    use super::*;
    use crate::detect::tests::dir;

    fn of(files: &[(&str, &str)], change: impl FnOnce(&mut Wanted, &mut Vec<Mounted>)) -> Entry {
        let (_tmp, checkout) = dir(files);
        let mut wanted = Wanted {
            service: "web".to_owned(),
            context: String::new(),
            dockerfile: "Dockerfile".to_owned(),
            inline: None,
            target: None,
            entrypoint: None,
            command: None,
            working_dir: None,
            has_ports: true,
        };
        let mut mounts = Vec::new();
        change(&mut wanted, &mut mounts);
        let made = Made { dockerfile: "Dockerfile".to_owned(), target: None, says: FromDockerfile::default() };
        let subject = Subject {
            checkout: &checkout,
            wanted: &wanted,
            mounts: mounts.iter().collect(),
            args: &[],
            is_one_of_several: false,
        };
        Entry::of(&subject, &made)
    }

    #[test]
    fn its_scripts() {
        let files = [
            (
                "Dockerfile",
                "FROM python:3\nWORKDIR /app\nCOPY ops/production/entry /entrypoint\nCOPY ops/production/start.sh ./run.sh\n\
                 COPY src /app/src\nENTRYPOINT [\"/entrypoint\"]\nCMD [\"sh\", \"run.sh\"]\n",
            ),
            ("ops/production/entry", "#!/bin/sh\n# migrate here\nexport A=1\nexec \"$@\"\n"),
            ("ops/production/start.sh", "set -e\n./src/tables.sh --all;\nexec gunicorn shop\n"),
            ("ops/local/start.sh", "python manage.py migrate\n"),
            ("src/tables.sh", "alembic \\\nupgrade head\n"),
        ];
        let entry = of(&files, |_, _| {});
        assert_eq!((entry.before, entry.hands_on), (vec!["/entrypoint".to_owned()], true));
        assert_eq!(
            entry.does,
            "/entrypoint sh run.sh\nexport A=1\nexec \"$@\"\nset -e\n./src/tables.sh --all;\nexec gunicorn shop\n\
             alembic  upgrade head"
        );

        // The file has words of its own, and one of its mounts lies over what the image has.
        let entry = of(&files, |wanted, mounts| {
            wanted.entrypoint = Some(vec!["sh".to_owned(), "/app/run.sh".to_owned()]);
            let target = Some("/app/run.sh".to_owned());
            mounts.push(Mounted { service: "web".to_owned(), path: "ops/local/start.sh".to_owned(), target });
        });
        assert!(!entry.hands_on);
        assert_eq!(entry.does, "sh /app/run.sh\npython manage.py migrate");
    }

    #[test]
    fn where_nobody_knows_a_place() {
        let files = [
            ("Dockerfile", "FROM a/b\nCOPY docker-entrypoint.sh $BIN/\nENTRYPOINT [\"docker-entrypoint.sh\"]\n"),
            ("docker-entrypoint.sh", "exec gosu app \"${@}\"\n"),
        ];
        let entry = of(&files, |_, _| {});
        assert!(entry.hands_on, "{entry:?}");
        assert_eq!(of(&[("Dockerfile", "")], |_, _| {}), Entry::default());
    }

    #[test]
    fn what_its_scripts_do_with_its_words() {
        const RAILS: &str = "#!/bin/bash -e\nif [ \"${1}\" == \"./bin/rails\" ] && [ \"${2}\" == \"server\" ]; then\n  \
                             ./bin/rails db:prepare\nfi\nexec \"${@}\"\n";
        let files = [
            (
                "Dockerfile",
                "FROM registry.example.com/Ruby:3 AS base\nWORKDIR /rails\nFROM base AS build\nCOPY . .\nFROM base\n\
                 COPY --from=build /rails /rails\nENTRYPOINT [\"/rails/bin/docker-entrypoint\"]\n\
                 CMD [\"./bin/rails\", \"server\"]\n",
            ),
            ("bin/docker-entrypoint", RAILS),
        ];
        let entry = of(&files, |_, _| {});
        assert!(entry.does.contains("db:prepare") && entry.hands_on);
        assert_eq!(entry.on, "registry.example.com/ruby:3");
        let entry =
            of(&files, |wanted, _| wanted.command = Some(["bash", "-c", "bin/dev"].map(str::to_owned).to_vec()));
        assert!(!entry.does.contains("db:prepare") && entry.hands_on);
    }

    #[test]
    fn the_scripts_of_a_package() {
        let package = r#"{ "scripts": {
            "prestart": "node wait.js", "start": "run-s db:deploy serve", "db:deploy": "prisma migrate deploy",
            "serve": "node server.js", "test": "vitest", "both": "npm-run-all --parallel serve test"
        } }"#;
        let files = [
            ("Dockerfile", "FROM node\nWORKDIR /app\nCOPY api/ .\nCMD [\"npm\", \"start\"]"),
            ("api/package.json", package),
        ];
        let entry = of(&files, |_, _| {});
        let lines = |text: String| text.lines().map(str::to_owned).collect::<BTreeSet<_>>();
        let wanted = ["npm start", "node wait.js", "run-s db:deploy serve", "prisma migrate deploy", "node server.js"];
        assert_eq!(lines(entry.does.clone()), wanted.map(str::to_owned).into());
        let (_tmp, checkout) = dir(&files);
        let text = |words: &str| {
            let words: Vec<String> = words.split(' ').map(str::to_owned).collect();
            lines(entry.text_of(&checkout, &words))
        };
        assert_eq!(
            text("yarn --silent run db:deploy"),
            ["yarn --silent run db:deploy", "prisma migrate deploy"].map(str::to_owned).into()
        );
        assert_eq!(text("npm run both").len(), 4);
        assert_eq!(text("npm install serve"), ["npm install serve".to_owned()].into());
    }
}
