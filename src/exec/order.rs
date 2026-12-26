//! `instance.exec` as the control plane sends it. What it says is checked here once more, and
//! no error repeats a word of the command, a value of `env` or a byte of `stdin`.

use std::fmt;

use data_encoding::BASE64;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::runtime::Window;
use crate::secret::Secret;
use crate::validate::{ValidationError, check_env_key, parse_uuid};

pub const KIND: &str = "instance.exec";

pub const DEFAULT_TIMEOUT_S: u32 = 60;
const MAX_TIMEOUT_S: u64 = 3600;
const MAX_WORDS: usize = 64;
const MAX_COMMAND_BYTES: usize = 8 * 1024;
const MAX_ENV: usize = 16;
/// The console takes 32 KiB of values.
const MAX_ENV_BYTES: usize = 64 * 1024;
const MAX_STDIN_BYTES: usize = 64 * 1024;

/// One `instance.exec` of a desired state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub id: String,
    /// `None`: it has none that can be read, and is taken for over.
    pub deadline: Option<OffsetDateTime>,
    /// `Err`: what is wrong with it, for the agent's own log.
    pub command: Result<Command, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub instance_id: String,
    /// `None`: a shell, `bash` if the container has one, else `sh`.
    pub words: Option<Vec<String>>,
    /// Variables beside those of the container, or in their place.
    pub env: Vec<(String, Secret)>,
    pub stdin: Option<Input>,
    /// Not for one with a stream.
    pub timeout_s: u32,
    /// Its input and output go through a connection of their own.
    pub stream: bool,
    /// Only with a stream: the terminal that it runs in.
    pub terminal: Option<Window>,
}

/// What a command reads. It never prints, and is zeroed when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Input(Zeroizing<Vec<u8>>);

impl Input {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Whether an entry of `operations` is one.
pub fn is_order(operation: &Value) -> bool {
    operation.get("kind").and_then(Value::as_str) == Some(KIND)
}

/// Fails only for one without a usable id: nobody could be told of that.
pub fn parse(operation: &Value) -> Result<Order, ValidationError> {
    let id = operation.get("id").and_then(Value::as_str);
    let id = parse_uuid(id.ok_or_else(|| ValidationError("a command without id".to_owned()))?)?;
    let deadline = operation.get("deadline").and_then(Value::as_str).filter(|text| text.len() <= 40);
    let deadline = deadline.and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok());
    let command = command(operation.get("params").unwrap_or(&Value::Null));
    Ok(Order { id, deadline, command })
}

fn command(params: &Value) -> Result<Command, String> {
    let wrong = |field: &str, rule: &str| Err(format!("params.{field} must {rule}"));
    // One that is null is one that is not there.
    let field = |name: &str| params.get(name).filter(|value| !value.is_null());
    let Some(instance_id) = field("instance_id").and_then(Value::as_str).and_then(|id| parse_uuid(id).ok()) else {
        return wrong("instance_id", "be a UUID");
    };
    let words = match field("command") {
        None => None,
        Some(list) => match words(list) {
            Some(words) => Some(words),
            None => return wrong("command", "be 1 to 64 words of 8 KiB together, the first not empty, none with NUL"),
        },
    };
    let env = match field("env") {
        None => Vec::new(),
        Some(map) => match env(map) {
            Some(env) => env,
            None => return wrong("env", "be up to 16 names of variables with their text, 64 KiB together"),
        },
    };
    let stdin = match field("stdin") {
        None => None,
        Some(text) => match text.as_str().and_then(|text| BASE64.decode(text.as_bytes()).ok()) {
            Some(bytes) if bytes.len() <= MAX_STDIN_BYTES => Some(Input::new(bytes)),
            _ => return wrong("stdin", "be base64 of at most 64 KiB"),
        },
    };
    let timeout_s = match field("timeout_s") {
        None => DEFAULT_TIMEOUT_S,
        Some(value) => match value.as_u64().filter(|s| (1..=MAX_TIMEOUT_S).contains(s)) {
            Some(seconds) => seconds as u32,
            None => return wrong("timeout_s", "be between 1 and 3600"),
        },
    };
    let stream = match field("stream") {
        None => false,
        Some(value) => match value.as_bool() {
            Some(stream) => stream,
            None => return wrong("stream", "be true or false"),
        },
    };
    let terminal = match field("terminal") {
        None => None,
        Some(size) => match window(size) {
            Some(window) => Some(window),
            None => return wrong("terminal", "have cols and rows from 1 to 10000"),
        },
    };
    // One without a stream has no client who sits in front of it, and one with a stream reads what that one types.
    if terminal.is_some() && !stream {
        return wrong("terminal", "be null without a stream");
    }
    if stdin.is_some() && stream {
        return wrong("stdin", "be null with a stream");
    }
    Ok(Command { instance_id, words, env, stdin, timeout_s, stream, terminal })
}

/// The size of a terminal, as the control plane writes it.
pub fn window(size: &Value) -> Option<Window> {
    let length = |name: &str| {
        let length = u16::try_from(size.get(name)?.as_u64()?).ok()?;
        (1..=10_000).contains(&length).then_some(length)
    };
    Some(Window { cols: length("cols")?, rows: length("rows")? })
}

fn words(list: &Value) -> Option<Vec<String>> {
    let list = list.as_array().filter(|list| (1..=MAX_WORDS).contains(&list.len()))?;
    let words = list.iter().map(|word| word.as_str().map(str::to_owned)).collect::<Option<Vec<String>>>()?;
    let fits = words.iter().map(String::len).sum::<usize>() <= MAX_COMMAND_BYTES;
    (fits && !words[0].is_empty() && !words.iter().any(|word| word.contains('\0'))).then_some(words)
}

fn env(map: &Value) -> Option<Vec<(String, Secret)>> {
    let map = map.as_object().filter(|map| map.len() <= MAX_ENV)?;
    let mut env = Vec::with_capacity(map.len());
    let mut bytes = 0;
    for (name, value) in map {
        let value = value.as_str().filter(|value| !value.contains('\0'))?;
        // Those of an app from a compose file may have names that no shell knows.
        check_env_key("env", name, true).ok()?;
        bytes += name.len() + value.len();
        env.push((name.clone(), Secret::new(value.to_owned())));
    }
    (bytes <= MAX_ENV_BYTES).then_some(env)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ID: &str = "0193aaaa-0000-7000-8000-000000000001";
    const APP: &str = "0193bbbb-0000-7000-8000-000000000002";

    fn order(params: &Value) -> Order {
        let operation = json!({ "id": ID, "kind": KIND, "params": params, "deadline": "2026-12-26T20:00:30Z" });
        assert!(is_order(&operation));
        parse(&operation).unwrap_or_else(|e| panic!("{e}"))
    }

    fn refused(name: &str, value: Value) -> String {
        let mut params = json!({ "instance_id": APP, "command": ["id"] });
        params[name] = value;
        match order(&params).command {
            Err(why) => why,
            Ok(command) => panic!("{command:?}"),
        }
    }

    #[test]
    fn an_order_as_the_console_sends_it() {
        let whole = order(&json!({
            "instance_id": APP, "command": ["php", "occ", ""], "env": { "OC_PASS": "hunter2-value", "a.b": "" },
            "stdin": BASE64.encode(b"line\n"), "terminal": null, "timeout_s": 5, "stream": false
        }));
        assert_eq!(whole.deadline.map(OffsetDateTime::unix_timestamp), Some(1_798_315_230));
        let command = whole.command.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(command.instance_id, APP);
        assert_eq!(command.words.as_deref(), Some(&["php".to_owned(), "occ".to_owned(), String::new()][..]));
        let env: Vec<(&str, &str)> = command.env.iter().map(|(name, value)| (name.as_str(), value.expose())).collect();
        assert_eq!(env, [("OC_PASS", "hunter2-value"), ("a.b", "")]);
        assert_eq!(command.stdin.as_ref().map(Input::expose), Some(&b"line\n"[..]));
        assert_eq!((command.timeout_s, command.stream), (5, false));
        // Nothing of what is secret prints.
        let printed = format!("{command:?}");
        assert!(!printed.contains("hunter2") && !printed.contains("108, 105"), "{printed}");
    }

    #[test]
    fn what_is_null_is_not_there() {
        let blank = json!({
            "instance_id": APP, "command": null, "env": null, "stdin": null, "terminal": null, "timeout_s": null,
            "stream": true
        });
        let command = order(&blank).command.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((command.words, command.env.len(), command.stdin), (None, 0, None));
        assert_eq!((command.timeout_s, command.stream, command.terminal), (DEFAULT_TIMEOUT_S, true, None));
    }

    #[test]
    fn a_shell_in_a_terminal() {
        let of = |more: Value| {
            let mut params = json!({ "instance_id": APP, "command": null, "terminal": { "cols": 120, "rows": 40 } });
            if let (Some(params), Some(more)) = (params.as_object_mut(), more.as_object()) {
                params.extend(more.clone());
            }
            order(&params).command.map(|command| command.terminal)
        };
        assert_eq!(of(json!({ "stream": true })), Ok(Some(Window { cols: 120, rows: 40 })));
        assert!(of(json!({ "stream": false })).is_err_and(|why| why.starts_with("params.terminal must")));
        let typed = json!({ "stream": true, "stdin": BASE64.encode(b"hunter2") });
        assert!(of(typed).is_err_and(|why| why.starts_with("params.stdin must") && !why.contains("hunter2")));
        for size in [
            json!({ "cols": 0, "rows": 1 }),
            json!({ "cols": 1, "rows": 10_001 }),
            json!({ "cols": 80 }),
            json!([80, 24]),
        ] {
            assert!(
                of(json!({ "stream": true, "terminal": size }))
                    .is_err_and(|why| why.starts_with("params.terminal must"))
            );
        }
    }

    #[test]
    fn wrong_ones_are_refused_without_their_words() {
        let long = "x".repeat(MAX_COMMAND_BYTES + 1);
        for wrong in [json!([]), json!([""]), json!("id"), json!(["id", 7]), json!(["a\0b"]), json!([long])] {
            assert!(refused("command", wrong).starts_with("params.command must"));
        }
        assert!(refused("command", json!(vec!["x"; MAX_WORDS + 1])).starts_with("params.command must"));
        for wrong in [json!({ "A": 7 }), json!({ "A=B": "hunter2" }), json!({ "A": "hunter2\0" }), json!(["A=1"])] {
            let why = refused("env", wrong);
            assert!(why.starts_with("params.env must") && !why.contains("hunter2"), "{why}");
        }
        assert!(refused("env", json!({ "A": "x".repeat(MAX_ENV_BYTES) })).starts_with("params.env"));
        for wrong in [json!("hunter2!"), json!(7), json!(BASE64.encode(&vec![0; MAX_STDIN_BYTES + 1]))] {
            let why = refused("stdin", wrong);
            assert!(why.starts_with("params.stdin must") && !why.contains("hunter2"), "{why}");
        }
        for wrong in [json!(0), json!(3601), json!(-1), json!("60")] {
            assert!(refused("timeout_s", wrong).starts_with("params.timeout_s"));
        }
        assert!(refused("stream", json!("true")).starts_with("params.stream"));
        assert!(refused("instance_id", json!("x")).starts_with("params.instance_id"));
    }

    #[test]
    fn one_without_a_deadline_has_none_and_one_without_an_id_is_nothing() {
        for deadline in [json!(null), json!("soon"), json!(7)] {
            let operation = json!({ "id": ID, "kind": KIND, "params": {}, "deadline": deadline });
            assert_eq!(parse(&operation).map(|order| order.deadline), Ok(None));
        }
        assert!(parse(&json!({ "kind": KIND })).is_err());
        assert!(parse(&json!({ "id": "../x", "kind": KIND })).is_err());
        assert!(!is_order(&json!({ "id": ID, "kind": "instance.run" })));
    }
}
