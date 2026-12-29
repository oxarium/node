//! The port that the code names itself: many an app listens on 3000 and never asks for `$PORT`.

use std::path::Path;

use crate::detect::{Builder, text};
use crate::paths::Checkout;

const MAX_FILES: usize = 300;

/// Where an app finds its database, its mail and its queues.
const OF_OTHERS: [u16; 11] = [1025, 1433, 2525, 3306, 5432, 5672, 6379, 9042, 9092, 9200, 27017];

/// Under which an app asks for its port, when it does not call it `PORT`.
const OTHER_NAMES: [&str; 9] = [
    "APP_PORT",
    "API_PORT",
    "BACKEND_PORT",
    "EXPRESS_PORT",
    "HTTP_PORT",
    "LISTEN_PORT",
    "NODE_PORT",
    "SERVER_PORT",
    "WEB_PORT",
];

/// The port that a command names itself: `uvicorn main:app --port 8000`, `gunicorn -b 0.0.0.0:8000`,
/// `PORT=3000 node index.js`. `None` as well when there are two of them.
pub fn in_command(command: &str) -> Option<u16> {
    let mut port = None;
    let mut before = "";
    for word in command.split_whitespace().map(|word| word.trim_matches(['"', '\'', ';', ')'])) {
        let (name, value) = word.split_once('=').unwrap_or((before, word));
        before = word;
        let value = value.trim_matches(['"', '\'']);
        let address = value.rsplit_once(':');
        let number = match name {
            "--port" | "-p" | "--listen" | "-l" | "--server.port" | "-Dserver.port" | "PORT" | "http.server"
            | "runserver" => address.map_or(value, |(_, number)| number),
            // A bare number is something else to some programs.
            "--bind" | "-b" | "--http" | "-S" => address.map_or("", |(_, number)| number),
            _ => continue,
        };
        let Some(found) = number.parse::<u16>().ok().filter(|port| *port >= 80) else { continue };
        if port.replace(found).is_some_and(|other| other != found) {
            return None;
        }
    }
    port
}

/// What a project's own Dockerfile exposes, in its last stage. What it stands on may expose others: nginx does.
fn exposed(dockerfile: &str) -> Vec<&str> {
    let mut exposed: Vec<&str> = Vec::new();
    for (word, rest) in dockerfile.lines().filter_map(|line| line.trim().split_once(char::is_whitespace)) {
        if word.eq_ignore_ascii_case("FROM") {
            exposed.clear();
        } else if word.eq_ignore_ascii_case("EXPOSE") {
            exposed.extend(rest.split_whitespace());
        }
    }
    exposed
}

/// Whether a project's own Dockerfile names no port at all.
pub fn is_silent(dockerfile: &str) -> bool {
    exposed(dockerfile).is_empty()
}

/// The port that a project's own Dockerfile exposes.
pub fn in_dockerfile(dockerfile: &str) -> Option<u16> {
    let exposed = exposed(dockerfile);
    // What a variable stands for is known when the image is there.
    if exposed.iter().any(|port| port.contains('$')) { None } else { of_exposed(exposed.into_iter()) }
}

/// Of several nobody can say which one answers visitors, unless 80 is one of them.
pub fn of_exposed<'a>(ports: impl Iterator<Item = &'a str>) -> Option<u16> {
    let tcp: Vec<u16> = ports.filter_map(|port| port.strip_suffix("/tcp").unwrap_or(port).parse().ok()).collect();
    match tcp[..] {
        [port] if port > 0 => Some(port),
        // Caddy names 80, 443 and the port of its settings. Here nobody but the router comes, and without TLS.
        _ => tcp.contains(&80).then_some(80),
    }
}

/// The code of the app, file by file.
fn code(checkout: &Checkout, dir: &Path, builder: Builder) -> Vec<String> {
    let ends: &[&str] = match builder {
        Builder::Node | Builder::Bun => &[".js", ".mjs", ".cjs", ".ts", ".mts"],
        Builder::Go => &[".go"],
        Builder::Rust => &[".rs"],
        Builder::Python => &[".py"],
        Builder::Ruby => &[".rb"],
        Builder::Dockerfile => &[".js", ".mjs", ".cjs", ".ts", ".mts", ".go", ".rs", ".py"],
        _ => &[],
    };
    let files = ends.iter().flat_map(|end| checkout.files(dir, end, MAX_FILES)).filter(|file| is_of_the_app(file));
    files.filter_map(|file| text(checkout, dir, &[&file])).collect()
}

/// The name under which the code asks for its port, where that is not `PORT`.
pub fn other_name(checkout: &Checkout, dir: &Path, builder: Builder) -> Option<&'static str> {
    let code = code(checkout, dir, builder);
    if code.iter().any(|code| asks(code)) {
        return None;
    }
    let mut names = code.iter().flat_map(|code| code.lines()).filter(|line| !is_comment(line)).filter_map(asked_as);
    let first = names.next()?;
    names.all(|name| name == first).then_some(first)
}

/// `app.listen(process.env.APP_PORT || 5000)`, `port: config.get('APP_PORT')`
fn asked_as(line: &str) -> Option<&'static str> {
    let in_a_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    OTHER_NAMES.into_iter().find(|name| {
        let Some(at) = line.find(name) else { return false };
        let (before, after) = (&line[..at], &line[at + name.len()..]);
        let small = before.to_ascii_lowercase();
        !before.ends_with(in_a_name)
            && !after.starts_with(in_a_name)
            && (small.contains("listen") || small.split(|c| !in_a_name(c)).any(|word| word == "port"))
    })
}

/// The one port that the code listens on. `None`: it asks for `$PORT`, or it cannot be told.
pub fn written(checkout: &Checkout, dir: &Path, builder: Builder) -> Option<u16> {
    let mut port = None;
    for code in code(checkout, dir, builder) {
        if asks(&code) {
            return None;
        }
        for found in code.lines().filter(|line| !is_comment(line)).flat_map(listens) {
            if port.replace(found).is_some_and(|other| other != found) {
                return None;
            }
        }
    }
    port
}

/// Not a test, a tool's settings or an example beside it.
fn is_of_the_app(file: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file);
    let beside =
        |folder: &str| matches!(folder, "examples" | "example" | "docs" | "e2e" | "scripts" | "benches" | "benchmarks");
    !([".config.", ".test.", ".spec.", "_test."].iter().any(|part| name.contains(part))
        || name.starts_with("test_")
        || file.split('/').any(beside))
}

fn is_comment(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("//") || line.starts_with('#') || line.starts_with('*') || line.starts_with("/*")
}

/// Whether it takes the port from its environment.
fn asks(code: &str) -> bool {
    let word = |at: usize| !code[at..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let taken_apart = |end: usize| {
        let from = code[..end].rfind('{').unwrap_or(end);
        code[from..end].split(|c: char| !c.is_ascii_alphanumeric() && c != '_').any(|name| name == "PORT")
    };
    ["\"PORT\"", "'PORT'", "`PORT`"].iter().any(|name| code.contains(name))
        || code.match_indices("env.PORT").any(|(at, name)| word(at + name.len()))
        // `const { PORT = 3000 } = process.env`
        || code.match_indices("} = process.env").chain(code.match_indices("} = Bun.env")).any(|(at, _)| taken_apart(at))
}

/// The ports that a line of code listens on.
fn listens(line: &str) -> Vec<u16> {
    let in_a_name = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
    let mut ports = Vec::new();
    let mut at = 0;
    while let Some(from) = line[at..].find(|c: char| c.is_ascii_digit()).map(|found| at + found) {
        let end = line[from..].find(|c: char| !c.is_ascii_digit()).map_or(line.len(), |length| from + length);
        at = end;
        let (before, after) = (&line[..from], &line[end..]);
        let Some(port) = line[from..end].parse().ok().filter(|port| *port >= 1024 && !OF_OTHERS.contains(port)) else {
            continue;
        };
        if !before.ends_with(in_a_name) && !after.starts_with(in_a_name) && names_a_port(before, after) {
            ports.push(port);
        }
    }
    ports
}

/// Whether a number between these two is a port that is listened on.
fn names_a_port(before: &str, after: &str) -> bool {
    // `":3000"`, `"0.0.0.0:3000"`
    if let (Some(address), true) = (before.strip_suffix(':'), after.starts_with(['"', '\'', '`'])) {
        return ["", "0.0.0.0", "[::]"]
            .iter()
            .any(|host| address.strip_suffix(host).is_some_and(|rest| rest.ends_with(['"', '\'', '`'])));
    }
    let before = before.trim_end();
    // `listen(3000`
    if before.strip_suffix('(').is_some_and(|call| call.to_ascii_lowercase().ends_with("listen")) {
        return true;
    }
    // `("0.0.0.0", 3000)`, `("", 8000)`, `([0, 0, 0, 0], 3000)`
    if let Some(host) = before.strip_suffix(',') {
        return ["\"0.0.0.0\"", "'0.0.0.0'", "(\"\"", "(''", "0, 0, 0, 0]", "UNSPECIFIED"]
            .iter()
            .any(|every| host.trim_end().ends_with(every));
    }
    // `port: 3000`, `"port": 3000`, `const PORT = 3000`, `port := 3000`, `let port: u16 = 3000`
    let name = match before.strip_suffix('=') {
        Some(left) => match left.rsplit_once(':') {
            Some((name, kind)) if !kind.contains(['(', ',', '{']) => name,
            _ => left,
        },
        None => match before.strip_suffix(':') {
            Some(left) => left,
            None => return false,
        },
    };
    let name = name.trim_end().trim_end_matches(['"', '\'']);
    let rest = name.len() - name.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_').len();
    name[name.len() - rest..].eq_ignore_ascii_case("port")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;

    #[test]
    fn what_a_command_names() {
        for (command, port) in [
            ("fastapi run app/main.py --port 80", Some(80)),
            ("uvicorn main:app --host 0.0.0.0 --port=8000 --workers 4", Some(8000)),
            ("gunicorn app:app -w 4 -b 0.0.0.0:5000", Some(5000)),
            ("gunicorn app:app --bind=:5000", Some(5000)),
            ("/bin/sh -c python manage.py migrate && python manage.py runserver 0.0.0.0:8000", Some(8000)),
            ("python -m http.server 3000", Some(3000)),
            ("PORT=3000 node index.js", Some(3000)),
            ("sh -c \"PORT='3000' node index.js\"", Some(3000)),
            ("serve -s dist -l tcp://0.0.0.0:3000", Some(3000)),
            ("java -jar app.jar --server.port=8081", Some(8081)),
            ("php -S 0.0.0.0:8080 -t public", Some(8080)),
            ("node a.js --port 3000 & node b.js --port 3000", Some(3000)),
            ("node a.js --port 3000 & node b.js --port 4000", None),
            ("uvicorn main:app --port $PORT", None),
            ("uvicorn main:app --port ${PORT:-8000}", None),
            ("PORT=${PORT:-3000} node index.js", None),
            ("uwsgi -b 32768", None),
            ("ssh -p 22", None),
            ("node --inspect=9229 index.js 3000", None),
            ("", None),
        ] {
            assert_eq!(in_command(command), port, "{command}");
        }
    }

    #[test]
    fn what_a_line_listens_on() {
        for line in [
            "  port: 3000,",
            "app.listen(3000, () => {",
            "const PORT = 3000;",
            "const port: number = 3000",
            "serve({ fetch: app.fetch, port: 3000 }, (info) => {",
            "new Elysia().get('/', () => 'hi').listen(3000)",
            "app.run(host=\"0.0.0.0\", port=3000)",
            "server = HTTPServer((\"\", 3000), Handler)",
            "log.Fatal(http.ListenAndServe(\":3000\", nil))",
            "port := 3000",
            "let listener = TcpListener::bind(\"0.0.0.0:3000\").await?;",
            "HttpServer::new(App::new).bind((\"0.0.0.0\", 3000))?",
            "let addr = SocketAddr::from(([0, 0, 0, 0], 3000));",
            "let port: u16 = 3000;",
            "{ \"port\": 3000 }",
        ] {
            assert_eq!(listens(line), [3000], "{line}");
        }
        for line in [
            "const url = 'http://localhost:3000';",
            "redis = Redis(host=\"cache\", port=6379)",
            "export: 3000",
            "const viewport = 3000",
            "setTimeout(3000)",
            "timeout = 3000",
            "const version = '1:3000'",
            "ports: [3000]",
            "port: 30000000",
            "port: 80",
            "x3000",
        ] {
            assert_eq!(listens(line), [] as [u16; 0], "{line}");
        }
    }

    #[test]
    fn a_port_by_another_name() {
        let name = |code: &str| {
            let (_tmp, checkout) = dir(&[("src/index.ts", code)]);
            other_name(&checkout, checkout.root(), Builder::Node)
        };
        assert_eq!(name("app.listen(process.env.APP_PORT || 5000)"), Some("APP_PORT"));
        assert_eq!(name("const port = config.get('SERVER_PORT');\napp.listen(port)"), Some("SERVER_PORT"));
        assert_eq!(name("const APP_PORT = process.env.APP_PORT;\napp.listen(APP_PORT)"), Some("APP_PORT"));
        // Where another app is, both of them, and one that asks for `PORT` first.
        assert_eq!(name("fetch(`http://api:${process.env.API_PORT}`)"), None);
        assert_eq!(name("a.listen(env.APP_PORT);\nb.listen(env.WEB_PORT)"), None);
        assert_eq!(name("app.listen(process.env.PORT || process.env.APP_PORT)"), None);
    }

    #[test]
    fn the_port_of_an_app() {
        let port = |files: &[(&str, &str)]| {
            let (_tmp, checkout) = dir(files);
            written(&checkout, checkout.root(), Builder::Node)
        };
        assert_eq!(port(&[("src/index.ts", "serve({ fetch, port: 3000 })")]), Some(3000));
        assert_eq!(port(&[("src/index.ts", "// port: 4000\nserve({ port: 3000 })")]), Some(3000));
        // The tests, and what the tools listen on.
        let beside = [("vite.config.ts", "port: 5173"), ("a.test.js", "port: 1234"), ("i.js", "app.listen(3000)")];
        assert_eq!(port(&beside), Some(3000));
        for asks in [
            "listen(process.env.PORT || 3000)",
            "const { PORT = 3000 } = process.env;\napp.listen(PORT)",
            "const port = config.get('PORT', 3000); const p = { port: 3000 }",
        ] {
            assert_eq!(port(&[("index.js", asks)]), None, "{asks}");
        }
        assert_eq!(port(&[("index.js", "const c = process.env.PORTAL;\napp.listen(3000)")]), Some(3000));
        // Two of them: it is not for this to say which.
        assert_eq!(port(&[("a.js", "app.listen(3000)"), ("b.js", "metrics.listen(9090)")]), None);
    }
}
