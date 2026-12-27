//! Start commands, as far as they are read: a shell runs them, and the server
//! has to take its place, or the signal to stop would never reach it.

use std::collections::BTreeSet;

/// Splits a command at `&&`, where it is not in quotes.
pub fn parts(command: &str) -> Vec<&str> {
    let bytes = command.as_bytes();
    let (mut parts, mut from, mut at, mut quote) = (Vec::new(), 0, 0, None);
    while at < bytes.len() {
        match (quote, bytes[at]) {
            (Some(open), b) if b == open => quote = None,
            (None, b @ (b'"' | b'\'')) => quote = Some(b),
            (None, b'\\') => at += 1,
            (None, b'&') if bytes.get(at + 1) == Some(&b'&') => {
                parts.push(command[from..at].trim());
                at += 1;
                from = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(command.get(from..).unwrap_or("").trim());
    parts.retain(|part| !part.is_empty());
    parts
}

/// `NAME=value`, before a command.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// The command itself, behind the variables that stand before it.
pub fn program(part: &str) -> &str {
    let mut rest = part.trim_start();
    while let Some((word, after)) = rest.split_once(char::is_whitespace) {
        // A value in quotes may hold spaces: such a part is left as it is.
        if !is_assignment(word) || word.contains(['"', '\'']) {
            break;
        }
        rest = after.trim_start();
    }
    rest
}

/// Whether `command` is `words`, or `words` with something behind it.
pub fn begins(command: &str, words: &str) -> bool {
    command.strip_prefix(words).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// What is not in quotes.
fn bare(command: &str) -> String {
    let (mut quote, mut bare) = (None, String::new());
    for c in command.chars() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None => bare.push(c),
        }
    }
    bare
}

/// The command with `exec` before the server it ends with: the server then
/// takes the shell's place and hears that it is to stop.
pub fn in_place(command: &str) -> String {
    let Some(last) = parts(command).pop() else { return command.to_owned() };
    let program = program(last);
    let word = program.split_whitespace().next().unwrap_or("");
    let compound = bare(program).contains(['|', ';', '&', '(', ')', '{', '}', '\n', '`', '<', '>']);
    let shell =
        ["exec", "cd", ".", "if", "for", "while", "until", "case", "export", "set", "eval", "!", ""].contains(&word);
    if compound || shell || is_assignment(word) {
        return command.to_owned();
    }
    match command.trim_end().strip_suffix(program) {
        Some(before) => format!("{before}exec {program}"),
        None => command.to_owned(),
    }
}

/// A command before another one. What goes into a folder does so in a shell of its own: the other
/// begins where it would have.
pub fn before(command: &str) -> String {
    let moves = parts(command).iter().any(|part| begins(part, "cd"));
    if moves { format!("({command})") } else { command.to_owned() }
}

/// What a `Procfile` says for one kind of process: `web: gunicorn shop.wsgi`.
pub fn of_a_procfile(text: &str, kind: &str) -> Option<String> {
    let command = text.lines().find_map(|line| line.trim().strip_prefix(kind)?.trim_start().strip_prefix(':'))?.trim();
    crate::config::valid_command(command).then(|| command.to_owned())
}

/// Variables that a Dockerfile asks for, by name.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// `ARG NAME`
    pub args: BTreeSet<String>,
    /// `RUN --mount=type=secret,id=NAME`
    pub secrets: BTreeSet<String>,
}

pub fn of_a_dockerfile(text: &str) -> Wanted {
    let mut wanted = Wanted::default();
    for line in text.lines() {
        let (instruction, rest) = line.trim().split_once(char::is_whitespace).unwrap_or_default();
        if instruction.eq_ignore_ascii_case("ARG") {
            wanted.args.extend(rest.split_whitespace().map(|arg| arg.split('=').next().unwrap_or(arg).to_owned()));
        }
        // Not only behind `RUN`: a long one goes on in the next line.
        for mount in line.split_whitespace().filter_map(|word| word.strip_prefix("--mount=")) {
            let fields: Vec<(&str, &str)> = mount.split(',').filter_map(|field| field.split_once('=')).collect();
            if fields.contains(&("type", "secret")) {
                wanted.secrets.extend(fields.iter().filter(|(key, _)| *key == "id").map(|(_, id)| (*id).to_owned()));
            }
        }
    }
    wanted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dockerfile() {
        let wanted = of_a_dockerfile(
            "FROM node:24\nARG A\n arg B=1 C\n# ARG D\nARGUMENT E\nRUN --mount=type=cache,target=/x \\\n  \
             --mount=type=secret,id=NPM_TOKEN,env=NPM_TOKEN npm ci\nENV F=1\n",
        );
        assert_eq!(wanted.args.iter().collect::<Vec<_>>(), ["A", "B", "C"]);
        assert_eq!(wanted.secrets.iter().collect::<Vec<_>>(), ["NPM_TOKEN"]);
    }

    #[test]
    fn a_procfile() {
        let text = "# processes\nrelease: python manage.py migrate\nweb: gunicorn shop.wsgi --log-file -\nwebhook: x\n";
        assert_eq!(of_a_procfile(text, "web").as_deref(), Some("gunicorn shop.wsgi --log-file -"));
        assert_eq!(of_a_procfile(text, "release").as_deref(), Some("python manage.py migrate"));
        assert_eq!(of_a_procfile(text, "worker"), None);
        assert_eq!(of_a_procfile("web:", "web"), None);
    }

    #[test]
    fn the_server_takes_the_shells_place() {
        for (command, want) in [
            ("node server.js", "exec node server.js"),
            ("NODE_ENV=production node dist/index.js", "NODE_ENV=production exec node dist/index.js"),
            ("A=1 B=2 node x", "A=1 B=2 exec node x"),
            ("prisma migrate deploy && node dist/main.js", "prisma migrate deploy && exec node dist/main.js"),
            ("cd server && node index.js", "cd server && exec node index.js"),
            ("(cd a && node b) && cd a && node c", "(cd a && node b) && cd a && exec node c"),
            ("sh -c 'a && b' x", "exec sh -c 'a && b' x"),
            ("gunicorn 'shop:app()' --bind 0.0.0.0:$PORT", "exec gunicorn 'shop:app()' --bind 0.0.0.0:$PORT"),
            // Left as they are: the shell has to stay, or stands there already.
            ("exec node x", "exec node x"),
            ("node a.js | tee log", "node a.js | tee log"),
            ("a; b", "a; b"),
            ("node $(cat name)", "node $(cat name)"),
            ("NAME=\"a b\" node x", "NAME=\"a b\" node x"),
            ("cd server", "cd server"),
            ("", ""),
        ] {
            assert_eq!(in_place(command), want, "{command}");
        }
    }

    #[test]
    fn a_command_before_another() {
        assert_eq!(before("drizzle-kit migrate"), "drizzle-kit migrate");
        assert_eq!(before("cd build && node ace migration:run"), "(cd build && node ace migration:run)");
        assert_eq!(before("cdk deploy"), "cdk deploy");
    }

    #[test]
    fn parts_and_programs() {
        assert_eq!(parts("a && b 'c && d' && \"e && f\""), ["a", "b 'c && d'", "\"e && f\""]);
        assert_eq!(parts("a \\&\\& b"), ["a \\&\\& b"]);
        assert_eq!(parts("  "), [""; 0]);
        assert_eq!(program("PORT=1 X_2=b node --x=1 a.js"), "node --x=1 a.js");
        assert_eq!(program("node a=b"), "node a=b");
        assert!(begins("vite --port 3", "vite") && begins("vite", "vite") && !begins("vitest", "vite"));
    }
}
