//! Python: the framework, and the server that answers for it. Which Python a
//! project runs with is asked while it is built: the newest that everything
//! it needs has finished packages for (`templates/python`).

use std::collections::BTreeSet;
use std::path::Path;

use crate::detect::{Builder, Found, text};
use crate::needs::{Known, speaks};
use crate::paths::Checkout;

/// What says that a directory is a Python project.
pub const FILES: [&str; 5] = ["requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "uv.lock"];

/// Files that are looked into for the application.
const MAX_FILES: usize = 300;

/// The name of a package as every index writes it.
fn normal(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace(['_', '.'], "-")
}

/// The name at the start of a requirement: `uvicorn[standard]>=0.30 ; python_version > "3.8"`.
fn required(line: &str) -> Option<String> {
    let line = line.trim();
    let name = line.split(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))).next()?;
    (name.starts_with(|c: char| c.is_ascii_alphanumeric())).then(|| normal(name))
}

/// The packages that a project names, wherever it writes them down.
fn packages(checkout: &Checkout, dir: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for file in ["requirements.txt", "requirements/base.txt", "requirements/production.txt", "requirements/prod.txt"] {
        names.extend(text(checkout, dir, &[file]).unwrap_or_default().lines().filter_map(required));
    }
    let table = |file: &str| text(checkout, dir, &[file]).and_then(|t| t.parse::<toml::Table>().ok());
    if let Some(project) = table("pyproject.toml") {
        let project = toml::Value::Table(project);
        let at = |path: &[&str]| path.iter().try_fold(&project, |value, key| value.get(key));
        let list = at(&["project", "dependencies"]).and_then(toml::Value::as_array).into_iter().flatten();
        names.extend(list.filter_map(toml::Value::as_str).filter_map(required));
        let poetry = at(&["tool", "poetry", "dependencies"]).and_then(toml::Value::as_table).into_iter().flatten();
        names.extend(poetry.map(|(name, _)| normal(name)));
    }
    if let Some(pipfile) = table("Pipfile") {
        let list = pipfile.get("packages").and_then(toml::Value::as_table).into_iter().flatten();
        names.extend(list.map(|(name, _)| normal(name)));
    }
    names
}

/// The Python that a project asks for, as uv reads it: `3.12`, `>=3.10,<3.13`. Empty: none.
fn asked(checkout: &Checkout, dir: &Path) -> String {
    let table = |file: &str| text(checkout, dir, &[file]).and_then(|t| t.parse::<toml::Table>().ok());
    // `3.11.9`, `python-3.11.9`, `cpython-3.11`: the newest of that line has its repairs.
    let line = |text: String| {
        let first = text.lines().map(str::trim).find(|line| !line.is_empty() && !line.starts_with('#'))?.to_owned();
        let version = first.trim_start_matches(|c: char| !c.is_ascii_digit());
        let mut numbers = version.split(|c: char| !c.is_ascii_digit()).take(2);
        Some(format!("{}.{}", numbers.next()?, numbers.next().filter(|n| !n.is_empty())?))
    };
    let named = text(checkout, dir, &[".python-version", "runtime.txt"]).and_then(line);
    let project = || {
        let project = toml::Value::Table(table("pyproject.toml")?);
        let own = project.get("project").and_then(|p| p.get("requires-python")).and_then(toml::Value::as_str);
        let poetry = || project.get("tool")?.get("poetry")?.get("dependencies")?.get("python")?.as_str();
        own.map(str::to_owned).or_else(|| poetry().map(caret))
    };
    let pipfile = || table("Pipfile")?.get("requires")?.get("python_version")?.as_str().map(str::to_owned);
    let asked = named.or_else(project).or_else(pipfile).unwrap_or_default();
    let plain = asked.bytes().all(|b| b.is_ascii_digit() || b"<>=!~.*, ".contains(&b));
    if plain { asked.replace(' ', "") } else { String::new() }
}

/// Poetry's `^3.10` and `~3.11` in the words of everybody else.
fn caret(range: &str) -> String {
    let numbers: Vec<u32> =
        range.trim_start_matches(['^', '~']).split('.').map_while(|n| n.trim().parse().ok()).collect();
    match (range.chars().next(), numbers.as_slice()) {
        (Some('^'), [major, ..]) => format!(">={},<{}", &range[1..], major + 1),
        (Some('~'), [major, minor, ..]) if !range.starts_with("~=") => {
            format!(">={},<{major}.{}", &range[1..], minor + 1)
        }
        _ => range.to_owned(),
    }
}

/// `src/shop/main.py` as Python imports it, and the folder it is imported from.
fn module(file: &str) -> (String, Option<&'static str>) {
    let (path, from) = match file.strip_prefix("src/") {
        Some(rest) => (rest, Some("src")),
        None => (file, None),
    };
    let path = path.strip_suffix(".py").unwrap_or(path);
    let path = path.strip_suffix("/__init__").unwrap_or(path);
    (path.replace('/', "."), from)
}

/// The variable of a line such as `app = FastAPI(title="Shop")` or `app: Flask = Flask(__name__)`.
fn assigned<'a>(line: &'a str, class: &str) -> Option<&'a str> {
    // Inside a function it is nobody's to import.
    if line.starts_with(char::is_whitespace) {
        return None;
    }
    let (left, right) = line.split_once('=')?;
    let right = right.trim_start();
    let right = right.rsplit_once('.').filter(|(module, _)| !module.contains('(')).map_or(right, |(_, class)| class);
    let called = right.strip_prefix(class).is_some_and(|rest| rest.trim_start().starts_with('('));
    let name = left.split(':').next()?.trim();
    let plain = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    (called && plain).then_some(name)
}

/// An application that a server imports.
struct Application {
    module: String,
    from: Option<&'static str>,
    name: String,
}

/// Looks for what makes the application, in the files that usually hold it first.
fn application(checkout: &Checkout, dir: &Path, files: &[String], class: &str) -> Option<Application> {
    let usual = |file: &str| {
        let name = file.rsplit('/').next().unwrap_or(file);
        ["main.py", "app.py", "server.py", "api.py", "application.py", "wsgi.py", "asgi.py", "run.py", "__init__.py"]
            .iter()
            .position(|usual| *usual == name)
            .unwrap_or(usize::MAX)
    };
    let mut files: Vec<&String> = files.iter().collect();
    files.sort_by_key(|file| (file.matches('/').count(), usual(file)));
    let mut factory = None;
    for file in files {
        let Some(code) = text(checkout, dir, &[file]) else { continue };
        let found = |name: &str| {
            let (module, from) = module(file);
            Application { module, from, name: name.to_owned() }
        };
        if let Some(name) = code.lines().find_map(|line| assigned(line, class)) {
            return Some(found(name));
        }
        // A function that makes it: `def create_app():`.
        if factory.is_none() && code.contains(&format!("{class}(")) {
            let makes = |line: &&str| line.starts_with("def create_app(") || line.starts_with("def make_app(");
            if let Some(line) = code.lines().find(makes) {
                let name = line.trim_start_matches("def ").split('(').next().unwrap_or_default();
                factory = Some(found(&format!("{name}()")));
            }
        }
    }
    factory
}

/// The settings that `manage.py` names: `shop.settings`.
fn django_settings(code: &str) -> Option<String> {
    let line = code.lines().find(|line| line.contains("DJANGO_SETTINGS_MODULE"))?;
    let after = line.split_once("DJANGO_SETTINGS_MODULE")?.1;
    let after = after.trim_start_matches(['"', '\'']);
    let start = after.find(['"', '\''])?;
    let value = after[start + 1..].split(['"', '\'']).next()?;
    let plain = value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
    (plain && !value.is_empty()).then(|| value.to_owned())
}

/// Gunicorn answers `$PORT`; how many processes it takes is up to `WEB_CONCURRENCY`.
fn gunicorn(target: &str, from: Option<&str>) -> String {
    let from = from.map(|from| format!(" --pythonpath {from}")).unwrap_or_default();
    format!("gunicorn '{target}' --bind 0.0.0.0:$PORT --access-logfile -{from}")
}

fn uvicorn(target: &str, from: Option<&str>) -> String {
    let from = from.map(|from| format!(" --app-dir {from}")).unwrap_or_default();
    let factory = if target.ends_with("()") { " --factory" } else { "" };
    format!("uvicorn {}{factory} --host 0.0.0.0 --port $PORT --proxy-headers{from}", target.trim_end_matches("()"))
}

/// The packages of the system behind some of Python's: to build them, and to run them.
const SYSTEM: [(&str, &str, &str); 14] = [
    ("psycopg2", "libpq-dev", "libpq5"),
    ("psycopg", "", "libpq5"),
    ("mysqlclient", "default-libmysqlclient-dev pkg-config", "libmariadb3"),
    ("flask-mysqldb", "default-libmysqlclient-dev pkg-config", "libmariadb3"),
    ("opencv-python", "", "libgl1 libglib2.0-0t64"),
    ("weasyprint", "", "libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0"),
    ("cairosvg", "", "libcairo2"),
    ("python-magic", "", "libmagic1t64"),
    ("pydub", "", "ffmpeg"),
    ("ffmpeg-python", "", "ffmpeg"),
    ("moviepy", "", "ffmpeg"),
    ("openai-whisper", "", "ffmpeg"),
    ("pytesseract", "", "tesseract-ocr"),
    ("pdf2image", "", "poppler-utils"),
];

/// A Python project.
pub fn found(checkout: &Checkout, dir: &Path) -> Found {
    let packages = packages(checkout, dir);
    let has = |name: &str| packages.contains(name);
    let files = checkout.files(dir, ".py", MAX_FILES);
    let there = |names: &[&str]| names.iter().find(|name| checkout.has_file(dir, name)).map(|name| (*name).to_owned());
    // A server that the project does not name itself, and what stands beside it.
    let mut add = Vec::new();

    let django = text(checkout, dir, &["manage.py"]).as_deref().and_then(django_settings);
    let (framework, start) = if let Some(settings) = &django {
        add.extend(["whitenoise", "psycopg[binary]"].iter().filter(|name| match **name {
            "psycopg[binary]" => !["psycopg", "psycopg2", "psycopg2-binary"].iter().any(|name| has(name)),
            name => !has(name),
        }));
        let project = settings.split(".settings").next().unwrap_or(settings).to_owned();
        let asgi = checkout.has_file(dir, &format!("{}/asgi.py", project.replace('.', "/")));
        let start = if asgi && (has("channels") || has("daphne")) && !has("gunicorn") {
            add.extend((!has("daphne")).then_some("daphne"));
            format!("daphne -b 0.0.0.0 -p $PORT {project}.asgi:application")
        } else {
            add.extend((!has("gunicorn")).then_some("gunicorn"));
            gunicorn(&format!("{project}.wsgi:application"), None)
        };
        (Some("Django"), Some(start))
    } else {
        // What answers with ASGI, what answers with WSGI, and what brings a server of its own.
        const ASGI: [(&str, &str, &str); 5] = [
            ("fastapi", "FastAPI", "FastAPI"),
            ("litestar", "Litestar", "Litestar"),
            ("quart", "Quart", "Quart"),
            ("starlette", "Starlette", "Starlette"),
            ("falcon", "Falcon", "App"),
        ];
        let asgi = ASGI
            .iter()
            .filter(|(package, ..)| has(package))
            .find_map(|(_, name, class)| application(checkout, dir, &files, class).map(|app| (*name, app)));
        if let Some((name, app)) = asgi {
            add.extend((!has("uvicorn")).then_some("uvicorn"));
            (Some(name), Some(uvicorn(&format!("{}:{}", app.module, app.name), app.from)))
        } else if let Some(app) = has("flask").then(|| application(checkout, dir, &files, "Flask")).flatten() {
            add.extend((!has("gunicorn")).then_some("gunicorn"));
            (Some("Flask"), Some(gunicorn(&format!("{}:{}", app.module, app.name), app.from)))
        } else {
            own_server(&packages, &there)
        }
    };
    let build: Vec<&str> = SYSTEM.iter().filter(|(name, ..)| has(name)).map(|(_, build, _)| *build).collect();
    let run: Vec<&str> = SYSTEM.iter().filter(|(name, ..)| has(name)).map(|(.., run)| *run).collect();
    let words = |list: Vec<&str>| {
        let words: BTreeSet<&str> = list.into_iter().flat_map(str::split_whitespace).collect();
        words.into_iter().collect::<Vec<_>>().join(" ")
    };
    Found {
        framework,
        start,
        args: vec![
            ("PYTHON", asked(checkout, dir)),
            ("ADD", add.join(" ")),
            ("DJANGO", django.unwrap_or_default()),
            ("SYSTEM_BUILD", words(build)),
            ("SYSTEM", words(run)),
        ],
        ..Found::new(Builder::Python)
    }
}

/// What the frameworks need beside the code.
pub fn needs(checkout: &Checkout, dir: &Path, framework: Option<&str>, start: Option<&str>) -> Known {
    let packages = packages(checkout, dir);
    let has = |name: &str| packages.contains(name);
    let drivers: [(&str, &[&str]); 4] = [
        ("postgres", &["psycopg", "psycopg2", "psycopg2-binary", "psycopg-binary", "asyncpg", "pg8000", "aiopg"]),
        ("mysql", &["mysqlclient", "pymysql", "aiomysql", "asyncmy", "mysql-connector-python"]),
        ("mongodb", &["pymongo", "motor", "mongoengine", "beanie", "djongo"]),
        ("redis", &["redis", "django-redis", "channels-redis", "aioredis", "rq"]),
    ];
    let mut known = Known { speaks: speaks(&drivers, has), ..Known::default() };
    if framework == Some("Django") {
        // Its users and its sessions are tables. A driver for another database says that it has one elsewhere.
        let elsewhere = ["cx-oracle", "oracledb", "mssql-django"].iter().any(|name| has(name));
        known.database = !elsewhere && !known.speaks.iter().any(|kind| matches!(*kind, "mysql" | "mongodb"));
        if known.database && !known.speaks.contains(&"postgres") {
            // Its driver comes with the build.
            known.speaks.insert(0, "postgres");
        }
        known.release = Some("python manage.py migrate --noinput".to_owned());
        return known;
    }
    let tells = |file: &str| {
        let code = text(checkout, dir, &[file]).unwrap_or_default();
        ["environ", "getenv", "settings", "config.py", "current_app"].iter().any(|word| code.contains(word))
    };
    if has("flask-migrate") && checkout.has_file(dir, "migrations/env.py") {
        // Gunicorn's `shop:app` is Flask's too.
        let app = start.filter(|start| !start.contains("--pythonpath")).and_then(|start| {
            let mut words = start.split_whitespace().map(|word| word.trim_matches(['\'', '"']));
            words.find(|word| word.contains(':') && word.starts_with(|c: char| c.is_ascii_alphabetic()))
        });
        known.release = app.map(|app| format!("flask --app '{app}' db upgrade"));
    } else if has("alembic") && checkout.has_file(dir, "alembic.ini") {
        let script = ["alembic/env.py", "migrations/env.py"].into_iter().find(|file| checkout.has_file(dir, file));
        known.release = script.filter(|file| tells(file)).map(|_| "alembic upgrade head".to_owned());
    }
    known
}

/// Programs that listen by themselves, and those that only run.
fn own_server(
    packages: &BTreeSet<String>,
    there: &dyn Fn(&[&str]) -> Option<String>,
) -> (Option<&'static str>, Option<String>) {
    let has = |name: &str| packages.contains(name);
    let usual = || {
        there(&[
            "main.py",
            "app.py",
            "server.py",
            "run.py",
            "bot.py",
            "api.py",
            "wsgi.py",
            "src/main.py",
            "src/app.py",
            "app/main.py",
        ])
    };
    if has("streamlit") {
        let page = there(&["streamlit_app.py", "Home.py", "app.py", "main.py", "src/app.py", "src/main.py"]);
        let start = page.map(|page| {
            format!("streamlit run {page} --server.address 0.0.0.0 --server.port $PORT --server.headless true --browser.gatherUsageStats false")
        });
        return (Some("Streamlit"), start);
    }
    if has("chainlit") {
        let start = there(&["app.py", "main.py"])
            .map(|file| format!("chainlit run {file} --headless --host 0.0.0.0 --port $PORT"));
        return (Some("Chainlit"), start);
    }
    let start = usual().map(|file| format!("python {file}"));
    let name = [
        ("gradio", "Gradio"),
        ("dash", "Dash"),
        ("nicegui", "NiceGUI"),
        ("python-fasthtml", "FastHTML"),
        ("sanic", "Sanic"),
        ("aiohttp", "aiohttp"),
        ("tornado", "Tornado"),
        ("bottle", "Bottle"),
        ("discord-py", "discord.py"),
        ("aiogram", "aiogram"),
        ("python-telegram-bot", "Telegram bot"),
    ];
    let name = name.into_iter().find(|(package, _)| has(package)).map(|(_, name)| name);
    (name, start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::{dir, what};

    fn found(files: &[(&str, &str)]) -> Found {
        what(files).unwrap().unwrap()
    }

    fn arg(found: &Found, key: &str) -> String {
        found.args.iter().find(|(name, _)| *name == key).map(|(_, value)| value.clone()).unwrap_or_default()
    }

    const MANAGE: &str =
        "import os\n\ndef main():\n    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')\n";

    #[test]
    fn django() {
        let project = found(&[("manage.py", MANAGE), ("requirements.txt", "Django==5.2\n"), ("shop/asgi.py", "")]);
        assert_eq!(project.framework, Some("Django"));
        assert_eq!(
            project.start.as_deref(),
            Some("gunicorn 'shop.wsgi:application' --bind 0.0.0.0:$PORT --access-logfile -")
        );
        assert_eq!(arg(&project, "ADD"), "whitenoise psycopg[binary] gunicorn");
        assert_eq!(arg(&project, "DJANGO"), "shop.settings");
        let project = found(&[
            ("manage.py", &MANAGE.replace("shop.settings", "shop.settings.production")),
            ("requirements.txt", "django\ngunicorn>=23\npsycopg2==2.9.10\nwhitenoise\n"),
        ]);
        assert!(project.start.unwrap().starts_with("gunicorn 'shop.wsgi:application'"));
        assert_eq!(
            arg(&found(&[("manage.py", MANAGE), ("requirements.txt", "channels\n")]), "ADD"),
            "whitenoise psycopg[binary] gunicorn"
        );
        let sockets = found(&[("manage.py", MANAGE), ("requirements.txt", "channels\ndaphne"), ("shop/asgi.py", "")]);
        assert_eq!(sockets.start.as_deref(), Some("daphne -b 0.0.0.0 -p $PORT shop.asgi:application"));
    }

    #[test]
    fn applications_wherever_they_lie() {
        let fast = "from fastapi import FastAPI\n\napp = FastAPI(title=\"Shop\")\n";
        let start = |files: &[(&str, &str)]| {
            let found = found(files);
            (found.framework, found.start.unwrap_or_default())
        };
        let end = "--host 0.0.0.0 --port $PORT --proxy-headers";
        assert_eq!(
            start(&[("requirements.txt", "fastapi[standard]"), ("main.py", fast)]),
            (Some("FastAPI"), format!("uvicorn main:app {end}"))
        );
        assert_eq!(
            start(&[
                ("pyproject.toml", "[project]\ndependencies = [\"FastAPI>=0.1\"]"),
                ("src/shop/main.py", fast),
                ("scripts/x.py", "")
            ])
            .1,
            format!("uvicorn shop.main:app {end} --app-dir src")
        );
        assert_eq!(
            start(&[
                ("requirements.txt", "fastapi"),
                ("app/__init__.py", ""),
                ("app/server.py", "import fastapi\napi: fastapi.FastAPI = fastapi.FastAPI()")
            ])
            .1,
            format!("uvicorn app.server:api {end}")
        );
        let made = "from fastapi import FastAPI\ndef create_app():\n    app = FastAPI()\n    return app\n";
        assert_eq!(
            start(&[("requirements.txt", "fastapi"), ("web.py", made)]).1,
            format!("uvicorn web:create_app --factory {end}")
        );
        let flask = "from flask import Flask\napp = Flask(__name__)\n";
        assert_eq!(
            start(&[("requirements.txt", "flask==3.1"), ("app.py", flask)]),
            (Some("Flask"), "gunicorn 'app:app' --bind 0.0.0.0:$PORT --access-logfile -".to_owned())
        );
        let made = "from flask import Flask\ndef create_app(config=None):\n    app = Flask(__name__)\n    return app\n";
        assert!(
            start(&[("requirements.txt", "flask"), ("shop/__init__.py", made)])
                .1
                .starts_with("gunicorn 'shop:create_app()'")
        );
        assert!(start(&[("requirements.txt", "streamlit"), ("app.py", "")]).1.starts_with("streamlit run app.py "));
        assert_eq!(
            start(&[("requirements.txt", "gradio"), ("app.py", "")]),
            (Some("Gradio"), "python app.py".to_owned())
        );
        assert_eq!(found(&[("requirements.txt", "requests")]).start, None);
    }

    #[test]
    fn packages_of_the_system() {
        let found = found(&[
            ("requirements.txt", "# list\npsycopg2==2.9\nopencv_python\nOpenAI-Whisper\n-r other.txt\n"),
            ("main.py", ""),
        ]);
        assert_eq!(arg(&found, "SYSTEM_BUILD"), "libpq-dev");
        assert_eq!(arg(&found, "SYSTEM"), "ffmpeg libgl1 libglib2.0-0t64 libpq5");
    }

    #[test]
    fn the_python_that_is_asked_for() {
        let python = |files: &[(&str, &str)]| {
            let (_tmp, checkout) = dir(files);
            asked(&checkout, checkout.root())
        };
        assert_eq!(python(&[]), "");
        assert_eq!(python(&[(".python-version", "3.12.4\n"), ("runtime.txt", "python-3.9.1")]), "3.12");
        assert_eq!(python(&[("runtime.txt", "python-3.11.9\n")]), "3.11");
        assert_eq!(python(&[("pyproject.toml", "[project]\nrequires-python = \">=3.10, <3.13\"")]), ">=3.10,<3.13");
        let poetry =
            |range: &str| python(&[("pyproject.toml", &format!("[tool.poetry.dependencies]\npython = \"{range}\""))]);
        assert_eq!(poetry("^3.10"), ">=3.10,<4");
        assert_eq!(poetry("~3.11"), ">=3.11,<3.12");
        assert_eq!(poetry(">=3.9,<4.0"), ">=3.9,<4.0");
        assert_eq!(poetry("$(x)"), "");
        assert_eq!(python(&[("Pipfile", "[requires]\npython_version = \"3.12\"")]), "3.12");
    }
}
