//! What a container is started for, by its command. On the developer's own computer it builds again with every change
//! of the code, which nobody makes on a server.

use crate::command::{begins, program};
use crate::image::is_for_developing;
use crate::javascript::Package;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purpose {
    /// It only writes files, again with every change of others: styles, scripts of a page.
    Writing,
    Developing,
    /// It runs what was made. Whatever nobody knows here does so too.
    Running,
}

const MAX_DEPTH: u8 = 5;

/// Servers and helpers for the own computer, by their names.
const TOOLS: [&str; 34] = [
    "CompileDaemon",
    "air",
    "bacon",
    "browser-sync",
    "cargo-watch",
    "chokidar",
    "concurrently",
    "debugpy",
    "dlv",
    "entr",
    "gow",
    "guard",
    "hivemind",
    "lite-server",
    "live-server",
    "modd",
    "node-dev",
    "nodemon",
    "npm-watch",
    "onchange",
    "overmind",
    "ptw",
    "reflex",
    "runserver",
    "runserver_plus",
    "start-storybook",
    "ts-node-dev",
    "tsnd",
    "watchexec",
    "watchfiles",
    "watchman",
    "watchmedo",
    "webpack-dev-server",
    "webpack-serve",
];

/// The same with what they are told.
const COMMANDS: [&str; 50] = [
    "astro dev",
    "cargo run",
    "cargo watch",
    "convex dev",
    "craco start",
    "django-admin runserver",
    "docusaurus start",
    "dotnet run",
    "dotnet watch",
    "ember s",
    "ember serve",
    "expo start",
    "fastapi dev",
    "flask run",
    "gatsby develop",
    "go run",
    "gradle bootRun",
    "gradle quarkusDev",
    "gradlew bootRun",
    "gradlew quarkusDev",
    "medusa develop",
    "mix phx.server",
    "mvn quarkus:dev",
    "mvn spring-boot:run",
    "mvnw quarkus:dev",
    "mvnw spring-boot:run",
    "next dev",
    "ng s",
    "ng serve",
    "nuxi dev",
    "nuxt dev",
    "nx serve",
    "php -S",
    "php artisan serve",
    "quart run",
    "quasar dev",
    "react-app-rewired start",
    "react-router dev",
    "react-scripts start",
    "remix dev",
    "remix vite:dev",
    "rw dev",
    "storybook dev",
    "strapi develop",
    "symfony serve",
    "symfony server:start",
    "vite dev",
    "vite serve",
    "vue-cli-service serve",
    "wrangler dev",
];

/// What makes files: with `--watch` it does nothing else.
const WRITERS: [&str; 15] = [
    "babel",
    "encore",
    "esbuild",
    "grunt",
    "gulp",
    "node-sass",
    "parcel",
    "postcss",
    "rollup",
    "sass",
    "swc",
    "tailwindcss",
    "tsc",
    "tsup",
    "webpack",
];

/// Other builds, which an image has behind it.
const BUILDS: [&str; 14] = [
    "astro build",
    "docusaurus build",
    "gatsby build",
    "nest build",
    "next build",
    "ng build",
    "nuxi build",
    "nuxt build",
    "prisma generate",
    "react-scripts build",
    "remix build",
    "svelte-kit sync",
    "turbo build",
    "vite build",
];

/// Words of a shell, and small things that are done before a program starts.
const SMALL: [&str; 49] = [
    ".",
    ":",
    "[",
    "[[",
    "}",
    ")",
    "apk",
    "apt",
    "apt-get",
    "cat",
    "cd",
    "chmod",
    "chown",
    "corepack",
    "cp",
    "curl",
    "date",
    "done",
    "echo",
    "esac",
    "exit",
    "export",
    "false",
    "fi",
    "git",
    "id",
    "ln",
    "ls",
    "mkdir",
    "mv",
    "nc",
    "pg_isready",
    "printf",
    "pwd",
    "rm",
    "set",
    "source",
    "stty",
    "test",
    "touch",
    "trap",
    "true",
    "ulimit",
    "umask",
    "wait",
    "wait-for",
    "wait-for-it",
    "wait-for-it.sh",
    "wait-on",
];

/// Whoever brings packages, with the words that do it. An image has them.
const INSTALLS: [(&str, &[&str]); 18] = [
    ("bun", &["i", "install"]),
    ("bundle", &["check", "config", "install"]),
    ("cargo", &["build", "fetch", "install"]),
    ("composer", &["dump-autoload", "install", "update"]),
    ("dotnet", &["build", "restore"]),
    ("gem", &["install"]),
    ("go", &["build", "get", "install", "mod"]),
    ("mix", &["compile", "deps.get", "local.hex", "local.rebar"]),
    ("npm", &["ci", "config", "i", "install", "link", "rebuild", "update"]),
    ("pdm", &["install", "sync"]),
    ("pip", &["install"]),
    ("pip3", &["install"]),
    ("pipenv", &["install", "sync"]),
    ("playwright", &["install"]),
    ("pnpm", &["add", "config", "i", "install"]),
    ("poetry", &["config", "install", "lock"]),
    ("uv", &["pip", "sync"]),
    ("yarn", &["config", "install", "set"]),
];

/// Programs that start the one behind them.
const RUNNERS: [&str; 34] = [
    "bundle exec",
    "bunx",
    "command",
    "cross-env",
    "cross-env-shell",
    "do",
    "docker-entrypoint.sh",
    "docker-php-entrypoint",
    "doppler run",
    "dotenv",
    "dotenvx run",
    "dumb-init",
    "else",
    "env",
    "exec",
    "hatch run",
    "infisical run",
    "nohup",
    "npm exec",
    "npx",
    "pdm run",
    "pipenv run",
    "pnpm dlx",
    "pnpm exec",
    "poetry run",
    "rye run",
    "sudo",
    "then",
    "time",
    "tini",
    "uv run",
    "wait-for-it",
    "yarn dlx",
    "yarn exec",
];
/// Of these, those whose own words end with a `--`.
const WITH_AN_END: [&str; 6] = ["doppler", "dotenv", "dotenvx", "infisical", "wait-for", "wait-for-it"];

/// What a command, as a container has it, is there for. `packages`: where its scripts may lie. `None`: it prepares
/// something, and starts nothing.
pub fn purpose(words: &[String], packages: &[Package]) -> Option<Purpose> {
    let is_shell = |word: &String| ["ash", "bash", "dash", "sh", "zsh"].contains(&tool(word));
    // Behind something that only hands the signals on.
    let hands_on = |word: &String| ["dumb-init", "tini", "--", "-g"].contains(&tool(word));
    let words = &words[words.iter().take_while(|word| hands_on(word)).count()..];
    if words.first().is_some_and(is_shell) {
        let flags = words[1..].iter().take_while(|word| word.starts_with('-')).count();
        let text = words.get(flags + 1);
        return match text {
            // It waits for somebody to come in.
            None => Some(Purpose::Developing),
            Some(script) if words[1..=flags].iter().any(|flag| flag.contains('c')) => of_a_script(script, packages, 0),
            Some(file) => Some(by_name(file)),
        };
    }
    of_a_part(&words.join(" "), packages, 0)
}

/// The most that one of its parts does.
fn of_a_script(script: &str, packages: &[Package], depth: u8) -> Option<Purpose> {
    let mut all: Option<Purpose> = None;
    for part in parts(script) {
        all = all.max(of_a_part(part, packages, depth));
    }
    all
}

/// The parts of a shell's text, at `&&`, `||`, `|`, `&`, `;` and the ends of its lines, where these are not in quotes.
fn parts(script: &str) -> Vec<&str> {
    let bytes = script.as_bytes();
    let (mut parts, mut from, mut quote) = (Vec::new(), 0, None);
    for (at, byte) in bytes.iter().enumerate() {
        match (quote, byte) {
            (Some(open), byte) if open == byte => quote = None,
            (None, b'"' | b'\'') => quote = Some(byte),
            // `2>&1` and `&>log` are one word.
            (None, b'&') if script[..at].ends_with('>') || bytes.get(at + 1) == Some(&b'>') => {}
            (None, b'&' | b'|' | b';' | b'\n') => {
                parts.push(script[from..at].trim());
                from = at + 1;
            }
            _ => {}
        }
    }
    parts.push(script.get(from..).unwrap_or_default().trim());
    parts.retain(|part| !part.is_empty());
    parts
}

/// `/app/node_modules/.bin/vite`: `vite`.
fn tool(word: &str) -> &str {
    let word = word.trim_matches(['"', '\'']);
    word.rsplit('/').next().unwrap_or(word)
}

/// What a file or a script is there for, by its name alone.
fn by_name(name: &str) -> Purpose {
    let words: Vec<&str> = name.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let is = |all: &[&str]| words.iter().any(|word| all.contains(word));
    let develops = is_for_developing(name) || is(&["hot", "watch"]);
    if develops && !is(&["prod", "production"]) { Purpose::Developing } else { Purpose::Running }
}

/// The command without what only starts it: `exec bundle exec rails s` is `rails s`.
fn bare(part: &str) -> &str {
    let mut rest = part.trim_start_matches(['(', '{', '!', ' ']);
    loop {
        rest = program(rest);
        // `/usr/bin/tini -- node x`, `./node_modules/.bin/vite`
        let word = rest.split_whitespace().next().unwrap_or_default();
        rest = rest.get(word.len() - tool(word).len()..).unwrap_or(rest);
        let word = tool(word);
        let ends = || rest.split_once(" -- ").filter(|_| WITH_AN_END.contains(&word.trim_end_matches(".sh")));
        let behind = |runner: &&str| rest.strip_prefix(*runner).filter(|behind| behind.starts_with(' '));
        let behind = ends().map(|(_, behind)| behind).or_else(|| RUNNERS.iter().find_map(behind));
        let Some(behind) = behind else { return rest };
        rest = behind.trim_start();
        // Its flags.
        while let Some((_, after)) = rest.split_once(' ').filter(|(word, _)| word.starts_with('-')) {
            rest = after.trim_start();
        }
    }
}

fn of_a_part(part: &str, packages: &[Package], depth: u8) -> Option<Purpose> {
    // What a loop or a question looks at is no program of the app.
    if ["case ", "elif ", "for ", "if ", "until ", "while "].iter().any(|word| part.starts_with(word)) {
        return None;
    }
    let text = bare(part);
    let words: Vec<&str> = text.split_whitespace().map(|word| word.trim_matches(['"', '\''])).collect();
    let (first, rest) = words.split_first()?;
    // `python -m flask run`, `python3 -u manage.py runserver`
    let file = rest.iter().position(|word| !word.starts_with('-')).filter(|_| first.starts_with("python"));
    let (first, rest) = file.map_or((*first, rest), |at| (rest[at], &rest[at + 1..]));
    let first = tool(first);
    if let Some(purpose) = of_a_package_manager(first, rest, text, packages, depth) {
        return purpose;
    }
    let told = |word: &str| rest.iter().find(|word| !word.starts_with('-')).is_some_and(|told| *told == word);
    let installs = |(name, words): &(&str, &[&str])| *name == first && words.iter().any(|word| told(word));
    let is_short = first == "sleep" && rest.first().is_some_and(|time| is_short(time));
    if is_short || SMALL.contains(&first) || INSTALLS.iter().any(installs) {
        return None;
    }
    let has = |flags: &[&str]| rest.iter().any(|word| flags.contains(&word.split('=').next().unwrap_or_default()));
    let watches = has(&["--watch", "-watch"]) || told("watch");
    let whole = format!("{first} {}", rest.join(" "));
    if WRITERS.contains(&first) {
        let is_open = rest.iter().all(|word| word.starts_with('-'));
        let serves = told("serve") || told("dev-server") || has(&["--serve"]);
        return if serves || (first == "parcel" && !watches && !told("build")) {
            Some(Purpose::Developing)
        } else {
            let again = watches || has(&["-w"]) || (is_open && matches!(first, "gulp" | "grunt"));
            again.then_some(Purpose::Writing)
        };
    }
    if BUILDS.iter().any(|words| begins(&whole, words)) {
        return watches.then_some(Purpose::Writing);
    }
    let develops = match first {
        "sleep" => true,
        "tail" => has(&["-f", "-F", "--follow"]),
        // Without a word they develop.
        "next" | "nuxt" | "vite" => rest.first().is_none_or(|word| word.starts_with('-')),
        "composer" | "deno" | "foreman" | "honcho" | "just" | "make" | "moon" | "nx" | "rake" | "task" | "turbo" => {
            rest.iter().any(|word| by_name(word) == Purpose::Developing)
        }
        _ => false,
    };
    let develops = develops
        || watches
        || has(&["--auto-reload", "--dev", "--hot", "--inspect", "--inspect-brk", "--reload"])
        || TOOLS.contains(&first)
        || rest.iter().any(|word| ["debugpy", "runserver", "runserver_plus"].contains(word))
        || COMMANDS.iter().any(|words| begins(&whole, words));
    Some(if develops { Purpose::Developing } else { by_name(first) })
}

/// A few seconds, and not the whole day.
fn is_short(time: &str) -> bool {
    time.trim_end_matches('s').parse::<f64>().is_ok_and(|seconds| seconds < 600.0)
}

/// `None`: it is none. A script counts by what it does where a package has it, and else by its name.
fn of_a_package_manager(
    first: &str,
    rest: &[&str],
    text: &str,
    packages: &[Package],
    depth: u8,
) -> Option<Option<Purpose>> {
    if !matches!(first, "npm" | "yarn" | "pnpm" | "bun") {
        return None;
    }
    let Some(command) = rest.first() else { return Some((first != "yarn").then_some(Purpose::Running)) };
    let installs = |(name, words): &(&str, &[&str])| *name == first && words.contains(command);
    if INSTALLS.iter().any(installs) {
        return Some(None);
    }
    if first == "bun" && !matches!(*command, "run" | "dev" | "start") {
        return None;
    }
    if let (true, Some(parts)) = (depth < MAX_DEPTH, packages.iter().find_map(|package| package.script_of(text))) {
        let mut all: Option<Purpose> = None;
        for part in &parts {
            all = all.max(of_a_part(part, packages, depth + 1));
        }
        return Some(all);
    }
    // `pnpm --filter web dev`, `npm run dev --workspace=web`: the name of a script is not the last word always.
    let names = rest.iter().filter(|word| !word.starts_with('-') && !matches!(**word, "run" | "run-script"));
    let of_names: Vec<Purpose> = names.map(|name| by_name(name)).collect();
    if of_names.contains(&Purpose::Developing) {
        return Some(Some(Purpose::Developing));
    }
    Some(if rest.contains(&"build") { None } else { Some(Purpose::Running) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;
    use crate::javascript;

    const PACKAGE: &str = r#"{ "scripts": {
        "dev": "next dev", "start": "node server.js", "build": "next build", "css": "tailwindcss -i a.css -o b.css --watch",
        "start:dev": "npm run build && nest start --watch", "all": "concurrently \"npm:*\"", "watch": "npm run dev",
        "serve": "vite preview", "again": "npm run again"
    } }"#;

    fn of(command: &str) -> Option<Purpose> {
        let (_tmp, checkout) = dir(&[("package.json", PACKAGE)]);
        let package = javascript::package(&checkout, checkout.root()).unwrap();
        let words: Vec<String> = match command.strip_prefix("sh -c ") {
            Some(script) => ["sh", "-c", script].map(str::to_owned).into(),
            None => command.split_whitespace().map(str::to_owned).collect(),
        };
        purpose(&words, &[package])
    }

    #[test]
    fn commands_that_run_what_was_made() {
        for command in [
            "node server.js",
            "npm start",
            "npm run serve",
            "yarn start",
            "npm run something",
            "yarn watch-production",
            "gunicorn app:app -b 0.0.0.0:80",
            "gunicorn -c python:config.gunicorn hello.app:create_app()",
            "bundle exec rails s -p 3000 -b 0.0.0.0",
            "bundle exec sidekiq -C config/sidekiq.yml",
            "celery -A config worker",
            "uvicorn main:app --host 0.0.0.0",
            "python app.py",
            "python -m http.server",
            "fastapi run --workers 4",
            "docker/entrypoints/rails.sh",
            "./bin/docker-entrypoint-api.sh",
            "/usr/bin/tini -- node server.js",
            "sh -c npm run dev; node server.js",
            "sh -c python manage.py migrate && python manage.py runserver 0.0.0.0:8000",
            "sh -c alembic upgrade head && uvicorn main:app --reload",
            "bash scripts/prestart.sh",
            "caddy run --config /etc/caddy/Caddyfile",
            "run web",
            "nginx -g daemon off;",
            "python device.py",
            "npm run again",
            "uv run --frozen python -m app",
            "dotenv -e .env -- node server.js",
        ] {
            assert_eq!(of(command), Some(Purpose::Running), "{command}");
        }
    }

    #[test]
    fn commands_for_the_own_computer() {
        for command in [
            "npm run dev",
            "npm run start:dev",
            "npm run watch",
            "npm run all",
            "yarn dev --host",
            "yarn develop",
            "pnpm --filter web dev",
            "npm run dev --workspace=web",
            "nodemon --inspect=0.0.0.0 server.js",
            "npx nodemon index.js",
            "node --watch server.js",
            "node --inspect=0.0.0.0:9229 server.js",
            "./node_modules/.bin/next dev",
            "vite",
            "npx vite --host 0.0.0.0",
            "tsx watch src/index.ts",
            "bun --hot src/index.ts",
            "bun run dev",
            "flask run --host=0.0.0.0",
            "python -m flask run",
            "python manage.py runserver 0.0.0.0:8000",
            "python3 -u manage.py runserver",
            "uv run fastapi dev",
            "poetry run uvicorn main:app --reload",
            "python -m debugpy --listen 0.0.0.0:5678 -m uvicorn main:app",
            "watchmedo auto-restart -- celery -A config worker",
            "air -c .air.toml",
            "go run ./cmd/api",
            "cargo watch -x run",
            "dotnet watch run",
            "./mvnw spring-boot:run",
            "php artisan serve --host=0.0.0.0",
            "bin/dev",
            "./scripts/dev.sh",
            "sh scripts/dev.sh",
            "make dev",
            "foreman start -f Procfile.dev",
            "tail -f /dev/null",
            "sleep infinity",
            "bash",
            "sh -c npm install && npm run dev",
            "sh -c yarn && yarn dev",
            "sh -c until nc -z db 5432; do sleep 1; done; npm run dev",
            "sh -c rm -f tmp/pids/server.pid && bin/dev",
            "sh -c cd web && npm i && exec npx next dev 2>&1",
            "wait-for-it.sh db:5432 -- npm run dev",
            "webpack serve --mode development",
            "uv run --no-sync fastapi dev",
        ] {
            assert_eq!(of(command), Some(Purpose::Developing), "{command}");
        }
        // With no package to look into, the name of a script counts.
        let words = ["tini", "--", "bash", "-lc", "npm run dev"].map(str::to_owned);
        assert_eq!(purpose(&words, &[]), Some(Purpose::Developing));
    }

    #[test]
    fn commands_that_write_files_or_start_nothing() {
        for command in [
            "npm run css",
            "npx tailwindcss -i a.css -o b.css --watch",
            "tsc -w",
            "npx webpack --watch",
            "vite build --watch",
            "sass --watch a:b",
            "sh -c npm ci && npx postcss a -o b --watch",
        ] {
            assert_eq!(of(command), Some(Purpose::Writing), "{command}");
        }
        for command in ["npm install", "yarn", "npm run build", "sh -c npm ci && npx prisma generate", "tsc"] {
            assert_eq!(of(command), None, "{command}");
        }
        assert_eq!(purpose(&[], &[]), None);
    }

    #[test]
    fn parts_of_a_script() {
        assert_eq!(parts("a && b || c; d | e & f\ng"), ["a", "b", "c", "d", "e", "f", "g"]);
        assert_eq!(parts("a 'b && c' 2>&1 \"d; e\" &> f"), ["a 'b && c' 2>&1 \"d; e\" &> f"]);
        assert_eq!(parts(" ; "), [""; 0]);
    }
}
