//! Why a build has failed, in the words of the program that a step of it ran.
//!
//! BuildKit says which command has ended with which code. What was wrong stands above that, among all that the
//! program has printed: a package that nobody has, a type that does not fit, a file that is not there.

use crate::buildkit;

/// What fits beside the name of the service in `failure_detail`.
const LONGEST: usize = 420;
/// From here on one more error adds nothing.
const ENOUGH: usize = 120;

/// The templates try some things twice, and say so. Only the last try counts.
const AGAIN: [&str; 4] =
    ["then once more.", "fetching a compiler.", "installing by package.json.", "with one that leads nowhere."];

/// They say that something is wrong, and what comes below.
const ANNOUNCES: [&str; 12] = [
    "build error occurred",
    "build failed",
    "[vite]: build failed",
    "error during build",
    "error: build failed",
    "error: command failed",
    "error: the gems could not be installed",
    "error: turbopack build failed",
    "error: the packages could not be installed",
    "failed to compile",
    "failed to type check",
    "problem 1",
];

/// What programs add to their errors.
const ASIDE: [&str; 23] = [
    "a complete log of this run",
    "a package version that doesn't exist",
    "code ",
    "command ",
    "elifecycle",
    "errno ",
    "error  run failed",
    "error code",
    "error command failed with exit code",
    "error: command finished",
    "error: aborting due to",
    "error: could not compile",
    "error: script \"",
    "exit status ",
    "for more information",
    "in most cases you or one of your dependencies",
    "lifecycle script",
    "location ",
    "path ",
    "plugin: ",
    "signal ",
    "syscall ",
    "workspace ",
];

/// npm puts one of these in front of some errors, in small letters.
const NPM_NAMES: [&str; 7] = ["enoent ", "engine ", "network ", "nospc ", "notarget ", "notsup ", "rofs "];

/// A program has failed over one of these, when no line has the form of an error.
const HINTS: [&str; 16] = [
    "can't",
    "cannot",
    "could not",
    "couldn't",
    "denied",
    "error",
    "failed",
    "invalid",
    "killed",
    "missing",
    "no such file",
    "not found",
    "refused",
    "timed out",
    "unable to",
    "unexpected",
];

/// Of a failed build's output what says why, on one line.
pub fn of(output: &[String]) -> String {
    let line = buildkit::failure_line(output);
    let (space, line) =
        line.strip_prefix(buildkit::NO_SPACE).map_or(("", line.as_str()), |line| (buildkit::NO_SPACE, line));
    format!("{space}{}", said(output).unwrap_or_else(|| of_buildkit(line).to_owned()))
}

/// Whether a program of the step that has failed got no more memory, by its own limit and not by the kernel's hand:
/// Node takes half of what there is and no more.
pub fn ran_out(output: &[String]) -> bool {
    const SAYS: [&str; 6] = [
        "JavaScript heap out of memory",
        "fatal error: runtime: out of memory",
        "java.lang.OutOfMemoryError",
        "Cannot allocate memory",
        "std::bad_alloc",
        "ENOMEM",
    ];
    failed(output).is_some_and(|step| of_step(output, step).any(|line| SAYS.iter().any(|says| line.contains(says))))
}

/// `BuildKit`'s own words, without the way that the error took through it.
fn of_buildkit(line: &str) -> &str {
    let way = ["error: ", "ERROR: ", "failed to build: ", "failed to solve: ", "failed to compute cache key: "];
    let line = way.iter().fold(line, |line, step| line.strip_prefix(step).unwrap_or(line));
    // `failed to calculate checksum of ref …: "/no-such-file": not found`
    let file = line.strip_prefix("failed to calculate checksum of ref ").and_then(|line| line.split_once(": "));
    file.map_or(line, |(_, file)| file)
}

fn said(output: &[String]) -> Option<String> {
    let step = failed(output)?;
    let mut lines: Vec<String> =
        of_step(output, step).map(|line| without_task(&without_colours(line)).to_owned()).collect();
    if let Some(at) = lines.iter().rposition(|line| AGAIN.iter().any(|again| line.trim_end().ends_with(again)))
        && lines.iter().skip(at + 1).any(|line| !line.trim().is_empty())
    {
        lines.drain(..=at);
    }
    let said = ours(&lines)
        .or_else(|| exception(&lines))
        .or_else(|| gem(&lines))
        .or_else(|| errors(&lines))
        .or_else(|| hint(&lines))?;
    Some(if said.chars().count() > LONGEST {
        format!("{}…", said.chars().take(LONGEST).collect::<String>())
    } else {
        said
    })
}

/// The number of the step that has failed. Those that ran beside it were stopped, and a cache that is not there
/// yet is an error too, before all of them.
fn failed(output: &[String]) -> Option<&str> {
    output.iter().rev().find_map(|line| {
        let (step, rest) = line.strip_prefix('#')?.split_once(' ')?;
        let error = rest.strip_prefix("ERROR: ")?;
        (!error.ends_with("context canceled")).then_some(step)
    })
}

/// What the program of a step has printed: `#21 3.217 words`.
fn of_step<'a>(output: &'a [String], step: &'a str) -> impl Iterator<Item = &'a str> {
    output.iter().filter_map(move |line| {
        let (number, rest) = line.strip_prefix('#')?.split_once(' ')?;
        let (time, words) = rest.split_once(' ').unwrap_or((rest, ""));
        let timed = time.starts_with(|c: char| c.is_ascii_digit()) && time.parse::<f64>().is_ok();
        (number == step && timed).then_some(words)
    })
}

/// The log keeps no control characters, so that `[31m` is what is left of a colour.
fn without_colours(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some((before, after)) = rest.split_once('[') {
        out.push_str(before);
        let code = after.trim_start_matches(|c: char| c.is_ascii_digit() || c == ';');
        if code.len() < after.len() && code.starts_with(['m', 'K', 'G', 'A']) {
            rest = &code[1..];
        } else {
            out.push('[');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Turborepo puts the package and its task in front of each line: `web:build: `.
fn without_task(line: &str) -> &str {
    let task = |word: &str| {
        word.strip_suffix(':').and_then(|word| word.split_once(':')).is_some_and(|(package, task)| {
            !package.is_empty() && task.starts_with(|c: char| c.is_ascii_alphabetic()) && !task.contains([':', '/'])
        })
    };
    line.split_once(' ').filter(|(word, _)| task(word)).map_or(line, |(_, rest)| rest)
}

/// Without what programs draw in front of their errors.
fn words(line: &str) -> &str {
    let line = line.trim().trim_start_matches(|c: char| c.is_whitespace() || "×✗✖✘⨯❌>│├╰└─▶•".contains(c));
    let line = line.strip_prefix("- ").unwrap_or(line);
    // Node's, below the stack of an error that has come from another.
    line.strip_prefix("[cause]: ").unwrap_or(line)
}

/// How npm begins the lines of its errors.
fn npm(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let rest = line.strip_prefix("npm error").or_else(|| line.strip_prefix("npm ERR!"))?.trim();
    Some(NPM_NAMES.iter().find_map(|name| rest.strip_prefix(name)).unwrap_or(rest))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Empty, a line of the code, a line of a stack, or what a program adds to its errors.
    Nothing,
    /// Says that there is an error; what is wrong comes below.
    Announces,
    Error,
    /// `./app/page.tsx:3:9`
    Place,
    Other,
}

fn kind(line: &str) -> Kind {
    let from_npm = npm(line);
    let words = words(from_npm.unwrap_or(line));
    let lower = words.to_ascii_lowercase();
    let starts = |with: &[&str]| with.iter().any(|w| lower.starts_with(w));
    // `12 | const a = 1`, `^^^^`, `at render (/app/page.js:1:2)`
    let code = lower.trim_start_matches(|c: char| c.is_ascii_digit() || c == ' ').starts_with(['|', '│']);
    let frame = starts(&["at "]) && lower.contains(['(', '/', ':', '<']);
    // `ERROR (node:18) ExperimentalWarning: …`: some tools print all that Node says as errors of theirs.
    let warned = lower.split_once("(node:").is_some_and(|(_, rest)| rest.contains("warning:"));
    if !lower.contains(char::is_alphabetic) || code || frame || warned || starts(&["warn", "npm warn", "npm notice"]) {
        return Kind::Nothing;
    }
    // Nuxt's `[error] ✗ Build failed in 411ms`
    let announced = self::words(lower.strip_prefix("[error] ").unwrap_or(&lower));
    if ANNOUNCES.iter().any(|with| announced.starts_with(with)) {
        return Kind::Announces;
    }
    if starts(&ASIDE) || lower.contains("exited with code") || of_eslint(line, "warning").is_some() {
        return Kind::Nothing;
    }
    if place(line).is_some() {
        return Kind::Place;
    }
    if from_npm.is_some()
        || of_eslint(line, "error").is_some()
        || line.trim_start().starts_with(['×', '✗', '✖', '✘', '⨯', '❌'])
        || names_error(words, &lower)
    {
        return Kind::Error;
    }
    Kind::Other
}

fn names_error(words: &str, lower: &str) -> bool {
    // `error: …`, `error[E0425]: …`, `ERROR in ./src/index.js`, `[ERROR] …`, `fatal: …`
    let bare = lower.trim_start_matches('[');
    let begins = ["error", "fatal", "panic"]
        .iter()
        .any(|w| bare.strip_prefix(w).is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric())));
    // Those of apt, pnpm and bundlers. Go's modules say in the same way what they fetch.
    let known =
        ["e: ", "err_pnpm_", "failed to ", "module not found", "php fatal"].iter().any(|w| lower.starts_with(w))
            || lower.starts_with("go: ") && (sounds(lower) || lower.contains("requires go"));
    // `TypeError: …`, `Type error: …`, `django.db.utils.OperationalError: …`
    let named = words.split_once(": ").is_some_and(|(name, _)| {
        name.len() < 80 && (name.ends_with("Error") || name.ends_with("Exception") || name.ends_with(" error"))
    });
    // `src/index.ts(3,5): error TS2322: …`, `main.c:3:1: fatal error: …`, `./main.go:5:2: undefined: name`
    let compiler = [": error ", ": error:", ": fatal error:"].iter().any(|w| lower.contains(w));
    let go = words.split_once(".go:").is_some_and(|(file, rest)| {
        !file.contains(char::is_whitespace) && rest.starts_with(|c: char| c.is_ascii_digit())
    });
    begins || known || named || compiler || go
}

fn sounds(lower: &str) -> bool {
    HINTS.iter().any(|hint| lower.contains(hint))
}

/// `ESLint` names the file on a line of its own, and below it `  2:9  error  'a' is never used  no-unused-vars`.
fn of_eslint<'a>(line: &'a str, level: &str) -> Option<(&'a str, &'a str)> {
    let (at, rest) = line.strip_prefix("  ")?.trim_start().split_once(char::is_whitespace)?;
    let (row, column) = at.split_once(':')?;
    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    let said = rest.trim_start().strip_prefix(level)?;
    (number(row) && number(column) && said.starts_with(char::is_whitespace)).then_some((at, said.trim()))
}

/// Where in the code: `./app/page.tsx:3:9`, `--> src/main.rs:2:5`, `src/main.ts:1:14:`.
fn place(line: &str) -> Option<&str> {
    let line = line.trim();
    let line = line.strip_prefix("-->").unwrap_or(line).trim_start().trim_end_matches(':');
    let numbered = line.rsplit_once(':').is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let one_word = !line.is_empty() && !line.contains(char::is_whitespace) && !line.contains("://");
    (one_word && (line.starts_with("./") || numbered && line.contains(['.', '/']))).then_some(line)
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Python's: what stands below the last of its stacks, and the last line of the project's own code in it.
fn exception(lines: &[String]) -> Option<String> {
    let from = lines.iter().rposition(|line| line.trim_start().starts_with("Traceback (most recent call last)"))?;
    let (head, stack) = lines.get(from..)?.split_first()?;
    let at = stack.iter().position(|line| !line.trim().is_empty() && indent(line) <= indent(head))?;
    let own = stack.iter().take(at).rev().find_map(|line| {
        let (file, rest) = line.trim().strip_prefix("File \"/app/")?.split_once("\", line ")?;
        let number: String = rest.chars().take_while(char::is_ascii_digit).collect();
        (!file.starts_with(".venv/")).then(|| format!("{file}:{number}: "))
    });
    Some(format!("{}{}", own.unwrap_or_default(), stack.get(at)?.trim()))
}

/// What a template says itself. It knows more than the program that gave up.
fn ours(lines: &[String]) -> Option<String> {
    let said = lines.iter().rev().find(|line| line.contains(": builds have to see "))?;
    Some(said.trim().trim_start_matches("Error: ").to_owned())
}

/// Bundler's: the gem whose own script has given up, and what that has looked for last. When it was the gem's code that
/// did not compile, the compiler has said why.
fn gem(lines: &[String]) -> Option<String> {
    let said = |line: &str| line.trim().strip_prefix("An error occurred while installing ").map(str::to_owned);
    let at = lines.iter().rposition(|line| said(line).is_some())?;
    let before = lines.get(..at)?;
    before.iter().rposition(|line| line.contains("extconf.rb failed"))?;
    let gem = said(lines.get(at)?)?;
    let gem = gem.split_once(", and Bundler").map_or(gem.as_str(), |(gem, _)| gem);
    let missed = before.iter().rev().find_map(|line| line.trim().strip_prefix("checking for ")?.strip_suffix("... no"));
    Some(missed.map_or_else(
        || format!("the gem {gem} could not be compiled"),
        |what| format!("the gem {gem} needs {what}, which is not there"),
    ))
}

/// The first lines that have the form of an error, each with its place in the code.
fn errors(lines: &[String]) -> Option<String> {
    // A line that says nothing is not looked at again.
    let lines: Vec<(Kind, &str)> = lines.iter().map(|line| (kind(line), line.as_str())).collect();
    let conflict = lines.iter().position(|(_, line)| npm(line) == Some("Could not resolve dependency:"));
    let mut out = String::new();
    let mut announced = false;
    let mut at = 0;
    while let Some(&(kind, line)) = lines.get(at) {
        let here = at;
        at += 1;
        if kind == Kind::Announces {
            announced = !line.trim_end().ends_with('.');
        }
        if kind != Kind::Error && !(kind == Kind::Other && announced) {
            continue;
        }
        announced = false;
        let linted = of_eslint(line, "error").map(|(at, said)| {
            let file = lines.iter().take(here).rev().map(|(_, line)| *line).find(|line| line.starts_with('/'));
            let file = file.map_or("", |file| file.trim_start_matches("/app/"));
            format!("{file}:{at}: {said}")
        });
        let said = linted.as_deref().unwrap_or_else(|| words(npm(line).unwrap_or(line)));
        // Yarn puts its own word in front of that of Node.
        let said = said.strip_prefix("error ").filter(|rest| rest.starts_with("Error: ")).unwrap_or(said);
        let mut said = said.split_whitespace().collect::<Vec<_>>().join(" ");
        // What it announces stands below it, and may go on over some lines. So does what a mere name stands for.
        if said.ends_with(':') || said.rsplit_once(": ").is_some_and(|(_, last)| is_name(last)) {
            at += along(lines.get(at..).unwrap_or_default(), &mut said);
        }
        at += causes(lines.get(at..).unwrap_or_default(), &mut said);
        let printed = |(_, line): &&(Kind, &str)| !line.trim().is_empty();
        let before = lines.iter().take(here).rev().find(printed);
        let after = lines.iter().skip(at).filter(printed).take(2);
        let place =
            before.into_iter().chain(after).filter(|(kind, _)| *kind == Kind::Place).find_map(|(_, l)| place(l));
        if let Some(place) = place
            && !said.contains(place)
        {
            said = format!("{place}: {said}");
        }
        if !out.contains(&said) {
            if !out.is_empty() {
                out.truncate(out.trim_end_matches('.').len());
                out.push_str("; ");
            }
            out.push_str(&said);
        }
        // npm first says all that it has found.
        if let Some(wanted) = conflict.and_then(|at| lines.get(at + 1)).and_then(|(_, line)| npm(line)) {
            out.push_str("; ");
            out.push_str(wanted);
            break;
        }
        if out.chars().count() >= ENOUGH {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Adds the next line that says something, and what it is wrapped into. How many lines that were.
fn along(lines: &[(Kind, &str)], said: &mut String) -> usize {
    let Some(first) = lines.iter().position(|(_, line)| !line.trim().is_empty()) else { return 0 };
    if !matches!(lines.get(first), Some((Kind::Other, _))) {
        return 0;
    }
    let mut taken = first;
    for (_, line) in lines.iter().skip(first) {
        let more = line.trim_start().starts_with(['├', '╰', '└']) || indent(line) > 2;
        if line.trim().is_empty() || taken > first && !more || said.chars().count() > LONGEST {
            break;
        }
        said.push(' ');
        said.push_str(words(line));
        taken += 1;
    }
    taken
}

/// `config_file_unsupported`
fn is_name(word: &str) -> bool {
    word.contains('_') && word.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Adds what has caused the error: uv says `cause: …`, Cargo `Caused by:` with the words below it. How many lines
/// that were.
fn causes(lines: &[(Kind, &str)], said: &mut String) -> usize {
    let mut printed = lines.iter().enumerate().filter(|(_, (_, line))| !line.trim().is_empty());
    let mut taken = 0;
    while let Some((at, (_, line))) = printed.next()
        && said.chars().count() < LONGEST
    {
        let (at, cause) = match line.trim().split_once(':') {
            Some(("cause" | "Caused by", "")) => match printed.next() {
                Some((below, (_, line))) => (below, line.trim()),
                None => break,
            },
            Some(("cause" | "Caused by", cause)) => (at, cause.trim()),
            _ => break,
        };
        said.push_str(": ");
        said.push_str(cause);
        taken = at + 1;
    }
    taken
}

/// Without a line that has the form of an error: the last that sounds like one, else the last at all.
fn hint(lines: &[String]) -> Option<String> {
    let some = || lines.iter().rev().filter(|line| !matches!(kind(line), Kind::Nothing | Kind::Announces));
    let any = || lines.iter().rev().find(|line| line.contains(char::is_alphabetic));
    some()
        .find(|line| sounds(&line.to_ascii_lowercase()))
        .or_else(|| some().next())
        .or_else(any)
        .map(|line| words(line).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The end of a build as `BuildKit` prints it: step 9 has printed `lines` and ended with 1.
    fn build(lines: &str) -> Vec<String> {
        let mut out = vec!["#8 0.2 Error: of a step that went well".to_owned(), "#8 DONE 0.4s".to_owned()];
        out.extend(lines.lines().map(|line| format!("#9 3.217 {line}")));
        out.push("#10 CANCELED".to_owned());
        out.push(
            "#9 ERROR: process \"/bin/sh -c build-project\" did not complete successfully: exit code: 1".to_owned(),
        );
        out.extend(["------", " > [build 8/8] RUN build-project:"].map(str::to_owned));
        out.extend(lines.lines().rev().take(10).map(|line| format!("3.217 {line}")));
        out.push(
            "error: failed to solve: process \"/bin/sh -c build-project\" did not complete successfully: exit code: 1"
                .to_owned(),
        );
        out
    }

    #[test]
    fn a_key_that_the_build_has_to_see() {
        let lines = "bin/rails aborted!
NoMethodError: undefined method '[]' for nil (NoMethodError)

    credentials.stripe[:price]
                      ^^^^^^^^
/app/config/initializers/shop.rb:3:in '<main>'
Error: the code reads its credentials while its pages are made: builds have to see RAILS_MASTER_KEY";
        let why = "the code reads its credentials while its pages are made: builds have to see RAILS_MASTER_KEY";
        assert_eq!(of(&build(lines)), why);
    }

    #[test]
    fn bundler_names_the_gem() {
        let nowhere =
            "Could not find gem 'no-such-gem' in rubygems repository https://rubygems.org/ or installed locally.";
        let lines = format!(
            "Fetching gem metadata from https://rubygems.org/...\n{nowhere}\nError: the gems could not be installed"
        );
        assert_eq!(of(&build(&lines)), nowhere);
        let gave_up = "Installing ruby-ldap 0.9.20 with native extensions
Gem::Ext::BuildError: ERROR: Failed to build gem native extension.

    current directory: /usr/local/bundle/ruby/3.4.0/gems/ruby-ldap-0.9.20
/usr/local/bin/ruby extconf.rb
checking for ldap.h... no
*** extconf.rb failed ***
Could not create Makefile due to some reason, probably lack of necessary
libraries and/or headers.

An error occurred while installing ruby-ldap (0.9.20), and Bundler cannot
continue.
Error: the gems could not be installed";
        assert_eq!(of(&build(gave_up)), "the gem ruby-ldap (0.9.20) needs ldap.h, which is not there");
        // Its code did not compile: what the script has not found was no matter.
        let compiler = "checking for strlcpy()... no
creating Makefile
main.c:3:10: fatal error: shop.h: No such file or directory
make failed, exit code 2

An error occurred while installing shop (1.0.0), and Bundler cannot continue.
Error: the gems could not be installed";
        assert_eq!(of(&build(compiler)), "main.c:3:10: fatal error: shop.h: No such file or directory");
    }

    #[test]
    fn a_program_that_got_no_more_memory() {
        let printed = "- Building admin panel\n\n<--- Last few GCs --->\n\n\
                       FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\n\
                       ----- Native stack trace -----\n\n 1: 0x93a9b0  [node]\nAborted (core dumped)";
        assert!(ran_out(&build(printed)));
        assert_eq!(
            of(&build(printed)),
            "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory"
        );
        assert!(!ran_out(&build("Error: Cannot find module 'heap'")));
        // One that was tried before and went another way.
        let mut other = vec!["#8 0.2 JavaScript heap out of memory".to_owned()];
        other.extend(build("error TS2322: no"));
        assert!(!ran_out(&other));
    }

    #[test]
    fn next() {
        let printed = r#"  Creating an optimized production build ...

> Build error occurred
Error: Turbopack build failed with 1 error:
./app/api/notes/route.ts:6:14
Error: Route segment config "dynamic" is not compatible with `nextConfig.cacheComponents`. Please remove it.
  4 | if (!secret || secret.length < 32) throw new Error("AUTH_SECRET is missing");
> 6 | export const dynamic = "force-dynamic";
    |              ^^^^^^^
  8 |

Ecmascript file had an error


    at printBuildErrors (/app/node_modules/next/dist/build/print-build-errors.js:134:15)
    at async build (/app/node_modules/next/dist/build/index.js:491:16)"#;
        assert_eq!(
            of(&build(printed)),
            "./app/api/notes/route.ts:6:14: Error: Route segment config \"dynamic\" is not compatible with \
             `nextConfig.cacheComponents`. Please remove it."
        );
    }

    #[test]
    fn nuxt() {
        let printed = r#"[error] [31m✗[39m Build failed in 411ms
[error] [31mBuild failed with 1 error:

Error: [vite]: Rolldown failed to resolve import "no-such-package" from "/app/app/app.vue".
This is most likely unintended because it can break your application at runtime.
    at logger (file:///app/node_modules/rolldown/dist/shared/create-bundler-option-8Hl3JQTn.mjs:61:3)"#;
        assert_eq!(
            of(&build(printed)),
            "Error: [vite]: Rolldown failed to resolve import \"no-such-package\" from \"/app/app/app.vue\"."
        );
        // What Node.js only warns of, printed as if it were an error.
        let printed = "ERROR  (node:18) ExperimentalWarning: SQLite is an experimental feature\n\
                       ERROR  Cannot find module '#content/server'";
        assert_eq!(of(&build(printed)), "ERROR Cannot find module '#content/server'");
    }

    #[test]
    fn the_last_attempt_counts() {
        let printed = "Error: POSTGRES_URL environment variable is not set\n\
                       The code asks for the address of its database while it is built: once more, with one that leads nowhere.\n\
                       Error: Neither apiKey nor config.authenticator provided";
        assert_eq!(of(&build(printed)), "Error: Neither apiKey nor config.authenticator provided");
    }

    #[test]
    fn a_script_of_a_package() {
        let printed = "Prisma schema loaded from prisma/schema.prisma.
Error: Prisma schema validation - (get-config wasm)
Error code: P1012
error: Error validating: This line is invalid. It does not start with any known Prisma schema keyword.
  -->  prisma/schema.prisma:5
   | 
 4 | model Note { id Int @id @default(autoincrement())
 5 |   text String }
   | 

Validation Error Count: 5
[Context: getConfig]

Prisma CLI Version : 6.19.0
npm error code 1
npm error path /app
npm error command failed
npm error command sh -c prisma generate
npm error A complete log of this run can be found in: /root/.npm/_logs/2026-12-27T09_11_04_790Z-debug-0.log
Error: the packages could not be installed";
        assert_eq!(
            of(&build(printed)),
            "Error: Prisma schema validation - (get-config wasm); prisma/schema.prisma:5: error: \
             Error validating: This line is invalid. It does not start with any known Prisma schema keyword."
        );
    }

    #[test]
    fn without_the_form_of_an_error() {
        assert_eq!(
            of(&build("moving\nmv: cannot stat '.output': No such file or directory")),
            "mv: cannot stat '.output': No such file or directory"
        );
        assert_eq!(of(&build("one\n\x1b[31mtwo".replace('\x1b', "").as_str())), "two");
        assert_eq!(of(&build("")), "process \"/bin/sh -c build-project\" did not complete successfully: exit code: 1");
        let copied = "error: failed to solve: failed to compute cache key: failed to calculate checksum of ref \
                      c646cyx5sc0w::4gwwu69c9s40: \"/no-such-file\": not found";
        assert_eq!(of(&[copied.to_owned()]), "\"/no-such-file\": not found");
        assert_eq!(
            of(&["#9 1.2 cp: No space left on device".to_owned(), copied.to_owned()]),
            "no space left: \"/no-such-file\": not found"
        );
    }

    #[test]
    fn what_has_caused_it() {
        let uv = "error: No solution found when resolving dependencies
  cause: Because there is no version of flask==1.0 and you require flask==1.0, your requirements are unsatisfiable.
Installing needs more than the lists of packages: once more, with the whole project.
Not everything it needs is finished for any Python: fetching a compiler.
error: No solution found when resolving dependencies
  cause: Because there is no version of flask==99.0 and you require flask==99.0, we can conclude that your \
requirements are unsatisfiable.
Error: the packages could not be installed";
        assert_eq!(
            of(&build(uv)),
            "error: No solution found when resolving dependencies: Because there is no version of flask==99.0 and you \
             require flask==99.0, we can conclude that your requirements are unsatisfiable."
        );
        let cargo = "error: failed to parse manifest at `/src/Cargo.toml`

Caused by:
  no targets specified in the manifest
  either src/lib.rs, src/main.rs, a [lib] section, or [[bin]] section must be present";
        assert_eq!(
            of(&build(cargo)),
            "error: failed to parse manifest at `/src/Cargo.toml`: no targets specified in the manifest"
        );
        let vite = "error during build:
  Plugin: [35mvite-plugin-sveltekit-resolve-root[31m
  SvelteKit error: config_file_unsupported
  `svelte.config.js` is no longer used. Please pass configuration via the `sveltekit(...)` plugin in your Vite config.
  https://svelte.dev/e/kit/config_file_unsupported
      at BasicMinimalPluginContext.handler (file:///app/node_modules/@sveltejs/kit/src/exports/vite/index.js:280:9)";
        assert_eq!(
            of(&build(vite)),
            "SvelteKit error: config_file_unsupported `svelte.config.js` is no longer used. Please pass configuration \
             via the `sveltekit(...)` plugin in your Vite config."
        );
    }

    #[test]
    fn of_eslint_and_node() {
        let printed = "
/app/src/App.tsx
   1:10  warning  'useState' is defined but never used  no-unused-vars
  12:9   error    'total' is assigned a value but never used  @typescript-eslint/no-unused-vars

✖ 2 problems (1 error, 1 warning)
";
        assert_eq!(
            of(&build(printed)),
            "src/App.tsx:12:9: 'total' is assigned a value but never used @typescript-eslint/no-unused-vars; \
             2 problems (1 error, 1 warning)"
        );
        let printed = "TypeError: fetch failed
    at node:internal/deps/undici/undici:14902:13
    at async prerender (file:///app/scripts/pages.mjs:3:15) {
  [cause]: Error: getaddrinfo ENOTFOUND api.example.com
      at GetAddrInfoReqWrap.onlookupall [as oncomplete] (node:dns:122:26) {
    errno: -3008,
    code: 'ENOTFOUND'
  }
}";
        assert_eq!(of(&build(printed)), "TypeError: fetch failed; Error: getaddrinfo ENOTFOUND api.example.com");
    }

    #[test]
    fn of_npm_and_yarn() {
        let npm = "npm error code ETARGET
npm error notarget No matching version found for express@^99.0.0.
npm error notarget In most cases you or one of your dependencies are requesting a package version that doesn't exist.
npm error A complete log of this run can be found in: /root/.npm/_logs/2026-12-27T17_56_42_125Z-debug-0.log
Error: the packages could not be installed";
        assert_eq!(of(&build(npm)), "No matching version found for express@^99.0.0.");
        let yarn = "yarn install v1.22.22
[1/4] Resolving packages...
error Error: https://registry.yarnpkg.com/no-such-package: Not found
    at params.callback [as _callback] (/usr/local/lib/node_modules/yarn/lib/cli.js:66680:18)
info Visit https://yarnpkg.com/en/docs/cli/install for documentation about this command.";
        assert_eq!(of(&build(yarn)), "Error: https://registry.yarnpkg.com/no-such-package: Not found");
    }
}
