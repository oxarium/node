//! A shell script as it runs with the words that it is given. The entry point of an image often looks at them:
//! `if [ "$1" = "server" ]; then rails db:prepare; fi`.

use crate::image::fits;

/// The script without the parts that certainly do not run with these words. Whatever nobody can tell from here stays.
pub fn with_words(script: &str, words: &[String]) -> String {
    let mut left = String::new();
    let mut blocks: Vec<Block> = Vec::new();
    // In a function the words are those that it is called with.
    let (mut known, mut in_function) = (Some(words), false);
    let Some(parts) = parts(script) else { return script.to_owned() };
    for (text, end) in parts {
        let mut rest = text.trim();
        let given = known.filter(|_| !in_function);
        loop {
            if let Some(Block { kind: Kind::Case { of, asks: asks @ true }, now, taken }) = blocks.last_mut()
                && !rest.is_empty()
                && first(rest) != "esac"
            {
                let Some((pattern, behind)) = rest.split_once(')') else { return script.to_owned() };
                *now = if *taken { Some(false) } else { is_case(pattern, of.as_deref()) };
                *taken |= *now == Some(true);
                (*asks, rest) = (false, behind.trim_start());
                continue;
            }
            let word = first(rest);
            let behind = rest[word.len()..].trim_start();
            match word {
                "if" => blocks.push(Block::of(holds(behind, given))),
                "elif" | "else" => {
                    let Some(block) = blocks.last_mut() else { return script.to_owned() };
                    let own = if word == "elif" { holds(behind, given) } else { None };
                    block.now = if block.taken { Some(false) } else { own };
                    block.taken |= block.now == Some(true);
                }
                "case" => {
                    let Some((of, others)) = behind.split_once(" in") else { return script.to_owned() };
                    let of = given.and_then(|given| match &values(of, given)[..] {
                        [(_, value)] => value.clone(),
                        _ => None,
                    });
                    blocks.push(Block { kind: Kind::Case { of, asks: true }, now: Some(false), taken: false });
                    rest = others.trim_start();
                    continue;
                }
                "fi" | "esac" => {
                    let Some(_) = blocks.pop() else { return script.to_owned() };
                }
                _ => {}
            }
            if !matches!(word, "do" | "else" | "esac" | "fi" | "then") || behind.is_empty() {
                break;
            }
            rest = behind;
        }
        let runs = blocks.iter().all(|block| block.now != Some(false));
        if runs {
            left.push_str(text);
            left.push_str(end);
            if first(rest) == "shift" || rest.starts_with("set -- ") {
                known = None;
            }
        }
        in_function = (in_function || is_function(rest)) && rest != "}";
        if let Some(Block { kind: Kind::Case { asks, .. }, .. }) = blocks.last_mut().filter(|_| end == ";;") {
            *asks = true;
        }
    }
    if blocks.is_empty() { left } else { script.to_owned() }
}

struct Block {
    kind: Kind,
    /// Whether the part of it that is read now runs. `None`: nobody can tell.
    now: Option<bool>,
    /// One of its parts certainly runs, so no later one does.
    taken: bool,
}

enum Kind {
    If,
    Case {
        of: Option<String>,
        /// A pattern comes next.
        asks: bool,
    },
}

impl Block {
    fn of(now: Option<bool>) -> Self {
        Self { kind: Kind::If, now, taken: now == Some(true) }
    }
}

fn first(text: &str) -> &str {
    text.split_whitespace().next().unwrap_or_default()
}

fn is_function(text: &str) -> bool {
    let name = first(text);
    let has_none = name.ends_with("()") || text[name.len()..].trim_start().starts_with("()");
    name == "function" || (has_none && !name.contains('='))
}

/// The commands of a script, each with what ends it: a new line, `;` or `;;`. `None`: a quote in it has no end, so it
/// is none, or has a text in it that is no script.
fn parts(script: &str) -> Option<Vec<(&str, &str)>> {
    let bytes = script.as_bytes();
    let (mut all, mut from, mut at) = (Vec::new(), 0, 0);
    // How deep it stands in the `$(…)` of others.
    let (mut quote, mut depth) = (None, 0_usize);
    while at < bytes.len() {
        let byte = bytes[at];
        match (quote, byte) {
            (Some(b'\''), b'\'') | (Some(b'"'), b'"') => quote = None,
            (Some(b'\''), _) => {}
            (_, b'\\') => at += 1,
            (Some(_), _) => {}
            (None, b'\'' | b'"') => quote = Some(byte),
            (None, b'#') if at == 0 || bytes[at - 1].is_ascii_whitespace() => {
                at = script[at..].find('\n').map_or(bytes.len(), |end| at + end);
                continue;
            }
            (None, b'(') if depth > 0 || (at > 0 && bytes[at - 1] == b'$') => depth += 1,
            (None, b')') if depth > 0 => depth -= 1,
            (None, b'\n' | b';') if depth == 0 => {
                let end = if script[at..].starts_with(";;") { at + 2 } else { at + 1 };
                all.push((&script[from..at], &script[at..end]));
                (from, at) = (end, end);
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    all.push((script.get(from..)?, ""));
    quote.is_none().then_some(all)
}

/// Whether the question behind `if` is answered with yes. `None`: only the shell knows.
fn holds(question: &str, given: Option<&[String]>) -> Option<bool> {
    let (given, question) = (given?, question.trim());
    if !question.trim_start_matches(['!', ' ']).starts_with(['[', 't']) {
        return None;
    }
    let (all, any) = (question.contains("&&"), question.contains("||"));
    if !all && !any {
        return is_true(question, given);
    }
    if (all && any) || question.contains("! ") {
        return None;
    }
    let answers: Vec<_> = question.split(if all { "&&" } else { "||" }).map(|part| is_true(part, given)).collect();
    // One of them settles it, whatever the others say.
    if answers.contains(&Some(any)) { Some(any) } else { (!answers.contains(&None)).then_some(all) }
}

/// `[ "$1" = "server" ]`, or one part of a longer question.
fn is_true(question: &str, given: &[String]) -> Option<bool> {
    let all = values(question, given);
    let is_around = |word: &str| ["[", "[[", "]", "]]", "test"].contains(&word);
    let is_whole = all.iter().any(|(word, _)| is_around(word));
    let words: Vec<_> = all.iter().filter(|(word, _)| !is_around(word)).collect();
    let (is_not, words) = match words.split_first() {
        Some(((word, _), rest)) if word == "!" => (true, rest),
        _ => (false, &words[..]),
    };
    let number = |value: &Option<String>| value.as_ref()?.parse::<i64>().ok();
    let answer = match words {
        [(_, value)] if is_whole => !value.as_ref()?.is_empty(),
        [(word, _), (_, value)] if word == "-n" => !value.as_ref()?.is_empty(),
        [(word, _), (_, value)] if word == "-z" => value.as_ref()?.is_empty(),
        [(_, one), (word, _), (_, other)] => match word.as_str() {
            "=" | "==" => one.as_ref()? == other.as_ref()?,
            "!=" => one.as_ref()? != other.as_ref()?,
            "-eq" => number(one)? == number(other)?,
            "-ne" => number(one)? != number(other)?,
            "-lt" => number(one)? < number(other)?,
            "-le" => number(one)? <= number(other)?,
            "-gt" => number(one)? > number(other)?,
            "-ge" => number(one)? >= number(other)?,
            _ => return None,
        },
        _ => return None,
    };
    Some(answer != is_not)
}

/// The words of a question as somebody has written them, with what they stand for. `None`: only the shell knows.
fn values(text: &str, given: &[String]) -> Vec<(String, Option<String>)> {
    let mut all: Vec<(String, Option<String>)> = Vec::new();
    let (mut quote, mut is_word) = (None, false);
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let mut taken = c.len_utf8();
        if quote.is_none() && c.is_whitespace() {
            is_word = false;
            rest = &rest[taken..];
            continue;
        }
        if !std::mem::replace(&mut is_word, true) {
            all.push((String::new(), Some(String::new())));
        }
        let Some((word, value)) = all.last_mut() else { break };
        let mut add = |text: Option<&str>| match text {
            Some(text) => value.iter_mut().for_each(|value| value.push_str(text)),
            None => *value = None,
        };
        match (quote, c) {
            (Some(open), c) if open == c => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None | Some('"'), '$') => {
                let (length, stands_for) = expanded(&rest[1..], given);
                taken += length;
                add(stands_for.as_deref());
            }
            (None | Some('"'), '`') | (None, '*' | '?') => add(None),
            _ => add(Some(&rest[..taken])),
        }
        word.push_str(&rest[..taken]);
        rest = &rest[taken..];
    }
    all
}

/// What stands behind a `$`: how long that is, and what it stands for.
fn expanded(text: &str, given: &[String]) -> (usize, Option<String>) {
    let of = |name: &str| match name {
        "#" => Some(given.len().to_string()),
        "@" | "*" => Some(given.join(" ")),
        "0" => None,
        _ => name.parse::<usize>().ok().map(|n| given.get(n.wrapping_sub(1)).cloned().unwrap_or_default()),
    };
    if let Some(inside) = text.strip_prefix('{') {
        let Some(end) = inside.find('}') else { return (text.len(), None) };
        let whole = &inside[..end];
        let value = if let Some((name, other)) = whole.split_once(":-").or_else(|| whole.split_once('-')) {
            // `${@: -2:1}` has a `-` too.
            if name.starts_with('@') {
                slice(whole, given)
            } else {
                let other = || (!other.contains('$')).then(|| other.trim_matches(['"', '\'']).to_owned());
                of(name).and_then(|value| if value.is_empty() { other() } else { Some(value) })
            }
        } else if whole.starts_with("@:") {
            slice(whole, given)
        } else {
            of(whole)
        };
        return (end + 2, value);
    }
    let length = text.chars().next().map_or(0, |c| match c {
        '0'..='9' | '#' | '@' | '*' => 1,
        _ => text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(text.len()),
    });
    (length, of(&text[..length]).filter(|_| length > 0))
}

/// `@: -2:1`, `@:1:1`: some of the words, counted from the end or from the first.
fn slice(text: &str, given: &[String]) -> Option<String> {
    let mut parts = text.strip_prefix("@:")?.split(':');
    let from: i64 = parts.next()?.trim().parse().ok()?;
    let count: usize = parts.next().map_or(Ok(usize::MAX), |count| count.trim().parse()).ok()?;
    let from = if from < 0 { i64::try_from(given.len()).ok()? + from } else { (from > 0).then_some(from - 1)? };
    let some = given.iter().skip(usize::try_from(from).ok()?).take(count);
    Some(some.map(String::as_str).collect::<Vec<_>>().join(" "))
}

/// Whether a part of `case` is the one for this word: `server|web*`.
fn is_case(pattern: &str, word: Option<&str>) -> Option<bool> {
    let word = word?;
    let all = || pattern.trim_start_matches('(').split('|').map(|one| one.trim().trim_matches(['"', '\'']));
    if all().any(|one| !one.contains('$') && fits(one.as_bytes(), word.as_bytes())) {
        return Some(true);
    }
    (!pattern.contains('$')).then_some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is left of a script, line by line, without what only holds it together.
    fn left(script: &str, words: &str) -> String {
        let words: Vec<String> = words.split_whitespace().map(str::to_owned).collect();
        let left = with_words(script, &words);
        let around = ["if", "elif", "else", "fi", "case", "esac", "then", ""];
        left.lines().map(str::trim).filter(|line| !around.contains(&first(line))).collect::<Vec<_>>().join(" | ")
    }

    #[test]
    fn what_an_entry_point_asks_for() {
        for question in [
            r#"[ "${1}" == "./bin/rails" ] && [ "${2}" == "server" ]"#,
            r#"[ "${@: -2:1}" == "./bin/rails" ] && [ "${@: -1:1}" == "server" ]"#,
            r#"[[ $1 = ./bin/rails && "$2" = 'server' ]]"#,
            r#"[ "$*" = "./bin/rails server" ]"#,
            r#"[ "x$2" = "xserver" ]"#,
            r#"[ $# -eq 2 ]"#,
            r#"! [ "$2" != "server" ]"#,
            r#"test "$2" = server"#,
            r#"[ "$1" = "x" ] || [ "${2:-web}" = "server" ]"#,
        ] {
            let script = format!("set -e\nif {question}; then\n  ./bin/rails db:prepare\nfi\nexec \"$@\"\n");
            assert_eq!(
                left(&script, "./bin/rails server"),
                r#"set -e | ./bin/rails db:prepare | exec "$@""#,
                "{question}"
            );
            assert_eq!(left(&script, "bash -c rails"), r#"set -e | exec "$@""#, "{question}");
        }
    }

    #[test]
    fn what_nobody_can_tell_stays() {
        for question in [
            r#"[ "$MIGRATE" = "yes" ]"#,
            r#"[ "$1" = "$PROGRAM" ]"#,
            "[ -f /app/ready ]",
            "grep -q web",
            "is_first",
            r#"[[ "$1" == we* ]]"#,
            r#"[ "$1" = "web" ] && is_first"#,
            r#"[ "$(whoami)" = "root" ]"#,
            r#"[ "$1" = a -o "$2" = b ]"#,
            r#"[ "${3:-$PROGRAM}" = "web" ]"#,
        ] {
            let script = format!("if {question}; then\n  one\nelse\n  two\nfi");
            assert_eq!(left(&script, "web"), "one | two", "{question}");
        }
        // The words are other ones in a function, and after they have been changed.
        let script = "ask() {\n  if [ \"$1\" = a ]; then\n    one\n  fi\n}\nshift\nif [ \"$1\" = a ]; then\n  two\nfi";
        assert_eq!(left(script, "web"), "ask() { | one | } | shift | two");
        assert_eq!(left("one # don't; stop\nif [ \"$1\" = a ]; then\n  two\nfi", "web"), "one # don't; stop");
        for broken in ["echo don't\nif [ \"$1\" = a ]; then\n  one\nfi", "if [ \"$1\" = a ]; then\n  one"] {
            assert_eq!(with_words(broken, &["b".to_owned()]), broken);
        }
    }

    #[test]
    fn one_of_several() {
        let script = "if [ \"$1\" = web ]; then one; elif [ \"$1\" = worker ]; then\n  two\nelse\n  three\nfi";
        let words = |word: &str| vec![word.to_owned()];
        assert!(with_words(script, &words("web")).contains("then one"));
        assert_eq!(
            (left(script, "web"), left(script, "worker"), left(script, "x")),
            ("".into(), "two".into(), "three".into())
        );
        let script = "case \"$1\" in\n  web|server)\n    one\n    ;;\n  work*) two; more ;;\n  *)\n    exec \"$@\" ;;\nesac\nlast";
        assert_eq!(left(script, "server"), "web|server) | one | ;; | last");
        assert!(with_words(script, &words("worker")).contains("two; more ;;"));
        assert_eq!(left(script, "sh -c x"), "*) | exec \"$@\" ;; | last");
        let inside = "case $1 in web) if [ \"$2\" = a ]; then\n  one\nfi ;; esac";
        assert_eq!(
            (left(inside, "web a"), left(inside, "web b"), left(inside, "x")),
            ("one".into(), "".into(), "".into())
        );
    }
}
