//! `instance.exec` as the control plane sends it, and what it asks of the commands in a sandbox beside that. What it says is
//! checked here once more, and no error repeats a word of the command, a value of `env` or a byte of `stdin`.

use std::fmt;

use data_encoding::BASE64;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::runtime::Window;
use crate::sandbox::spec::MAX_LIFETIME_S;
use crate::secret::Secret;
use crate::validate::{ValidationError, check_env_key, parse_uuid};

pub const KIND: &str = "instance.exec";
/// A question about a command in a sandbox.
const ABOUT: &str = "sandbox.command";
/// Something that is wanted with a file in one.
const FILE: &str = "sandbox.file";

const DEFAULT_TIMEOUT_S: u32 = 60;
const MAX_TIMEOUT_S: u32 = 3600;
const MAX_WORDS: usize = 64;
const MAX_COMMAND_BYTES: usize = 8 * 1024;
const MAX_ENV: usize = 64;
/// The console takes 32 KiB of values.
const MAX_ENV_BYTES: usize = 64 * 1024;
const MAX_STDIN_BYTES: usize = 64 * 1024;
/// No path in a sandbox is longer.
pub const MAX_PATH_BYTES: usize = 1024;
const MAX_PATTERNS: usize = 16;

/// One of the `operations` of a desired state that are about commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub id: String,
    /// `None`: it has none that can be read, and is taken for over.
    pub deadline: Option<OffsetDateTime>,
    /// `Err`: what is wrong with it, for the agent's own log.
    pub what: Result<What, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Run(Command),
    Look(Look),
    Handle(Handle),
}

impl What {
    pub fn instance_id(&self) -> &str {
        match self {
            Self::Run(command) => &command.instance_id,
            Self::Look(look) => &look.instance_id,
            Self::Handle(handle) => &handle.instance_id,
        }
    }
}

/// Something with a file in a sandbox, or with a folder. The bytes go through a stream.
#[derive(Clone, PartialEq, Eq)]
pub struct Handle {
    pub instance_id: String,
    pub does: Does,
    pub path: String,
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} in {}", self.does, self.instance_id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Does {
    Put,
    /// Also what is in a folder.
    Get,
    Delete,
}

/// How does a command stand that goes on in a sandbox without anybody, and what has it written of late?
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    pub instance_id: String,
    /// The order that has started it.
    pub command_id: String,
    /// It is to end first.
    pub end: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub instance_id: String,
    /// `None`: a shell, `bash` if the container has one, else `sh`. There may be none in one that is only listed on.
    pub words: Option<Vec<String>>,
    /// Variables beside those of the container, or in their place.
    pub env: Vec<(String, Secret)>,
    pub stdin: Option<Input>,
    /// `None`: as long as its client stays, or its sandbox lives.
    pub timeout_s: Option<u32>,
    /// Its input and output go through a connection of their own.
    pub stream: bool,
    /// Only with a stream: the terminal that it runs in.
    pub terminal: Option<Window>,
    pub in_sandbox: InSandbox,
}

/// What only a command in a sandbox can be asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InSandbox {
    /// Where it begins, when that is not the sandbox's own folder.
    pub folder: Option<String>,
    /// It goes on without anybody, and nobody waits for its end.
    pub detach: bool,
    /// The sandbox ends with it, whatever becomes of it.
    pub then_end: bool,
    /// Its client has files for it, and it starts when they are all there. What it writes comes after its end.
    pub takes_files: bool,
    /// Its client gets the files that these name after its end.
    pub collect: Vec<String>,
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
    matches!(operation.get("kind").and_then(Value::as_str), Some(KIND | ABOUT | FILE))
}

/// Fails only for one without a usable id: nobody could be told of that.
pub fn parse(operation: &Value) -> Result<Order, ValidationError> {
    let id = operation.get("id").and_then(Value::as_str);
    let id = parse_uuid(id.ok_or_else(|| ValidationError("a command without id".to_owned()))?)?;
    let deadline = operation.get("deadline").and_then(Value::as_str).filter(|text| text.len() <= 40);
    let deadline = deadline.and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok());
    // One that was handed out before is listed on with the first of all times, and may come without what it was: nothing
    // begins with it any more, and it is there to be spoken of.
    let is_new = deadline.is_some_and(|deadline| deadline > OffsetDateTime::UNIX_EPOCH);
    let params = operation.get("params").unwrap_or(&Value::Null);
    let what = match operation.get("kind").and_then(Value::as_str) {
        Some(ABOUT) => look(params).map(What::Look),
        Some(FILE) => handle(params, is_new).map(What::Handle),
        _ => command(params, is_new).map(What::Run),
    };
    Ok(Order { id, deadline, what })
}

fn wrong<T>(field: &str, rule: &str) -> Result<T, String> {
    Err(format!("params.{field} must {rule}"))
}

/// One that is null is one that is not there.
fn field<'a>(params: &'a Value, name: &str) -> Option<&'a Value> {
    params.get(name).filter(|value| !value.is_null())
}

fn uuid(params: &Value, name: &str) -> Result<String, String> {
    match field(params, name).and_then(Value::as_str).and_then(|id| parse_uuid(id).ok()) {
        Some(id) => Ok(id),
        None => wrong(name, "be a UUID"),
    }
}

fn look(params: &Value) -> Result<Look, String> {
    let end = match params.get("do").and_then(Value::as_str) {
        Some("look") => false,
        Some("end") => true,
        _ => return wrong("do", "be look or end"),
    };
    Ok(Look { instance_id: uuid(params, "instance_id")?, command_id: uuid(params, "command_id")?, end })
}

fn handle(params: &Value, is_new: bool) -> Result<Handle, String> {
    let does = match params.get("do").and_then(Value::as_str) {
        Some("put") => Does::Put,
        // Whoever asks does not know which of the two is there.
        Some("get" | "list") => Does::Get,
        Some("delete") => Does::Delete,
        _ => return wrong("do", "be put, get, list or delete"),
    };
    let path = match params.get("path").and_then(Value::as_str) {
        Some("") if !is_new => String::new(),
        _ => path(params, "path")?,
    };
    Ok(Handle { instance_id: uuid(params, "instance_id")?, does, path })
}

fn path(params: &Value, name: &str) -> Result<String, String> {
    match params.get(name).and_then(Value::as_str).filter(|path| is_path(path)) {
        Some(path) => Ok(path.to_owned()),
        None => wrong(name, "be a path of at most 1024 bytes without control characters"),
    }
}

fn command(params: &Value, is_new: bool) -> Result<Command, String> {
    let field = |name: &str| field(params, name);
    let flag = |name: &str| match field(name) {
        None => Ok(false),
        Some(value) => value.as_bool().map_or_else(|| wrong(name, "be true or false"), Ok),
    };
    let instance_id = uuid(params, "instance_id")?;
    let words = match field("command") {
        None => None,
        Some(Value::Array(list)) if list.is_empty() && !is_new => Some(Vec::new()),
        Some(list) => match words(list) {
            Some(words) => Some(words),
            None => return wrong("command", "be 1 to 64 words of 8 KiB together, the first not empty, none with NUL"),
        },
    };
    let env = match field("env") {
        None => Vec::new(),
        Some(map) => match env(map) {
            Some(env) => env,
            None => return wrong("env", "be up to 64 names of variables with their text, 64 KiB together"),
        },
    };
    let stdin = match field("stdin") {
        None => None,
        Some(text) => match text.as_str().and_then(|text| BASE64.decode(text.as_bytes()).ok()) {
            Some(bytes) if bytes.len() <= MAX_STDIN_BYTES => Some(Input::new(bytes)),
            _ => return wrong("stdin", "be base64 of at most 64 KiB"),
        },
    };
    let (stream, detach, then_end) = (flag("stream")?, flag("detach")?, flag("then_end")?);
    // What goes on without anybody may do so for as long as its sandbox lives.
    let most_s = if detach { MAX_LIFETIME_S } else { MAX_TIMEOUT_S };
    let timeout_s = match field("timeout_s") {
        None => None,
        Some(value) => match value.as_u64().and_then(|s| u32::try_from(s).ok()).filter(|s| (1..=most_s).contains(s)) {
            Some(seconds) => Some(seconds),
            None => return wrong("timeout_s", &format!("be between 1 and {most_s}")),
        },
    };
    let folder = field("folder").map(|_| path(params, "folder")).transpose()?;
    let (takes_files, collect) = (flag("takes_files")?, field("collect").map_or_else(|| Some(Vec::new()), patterns));
    let Some(collect) = collect else {
        return wrong("collect", "be up to 16 patterns of at most 1024 bytes without control characters");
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
    // Whoever brings files does not type.
    if stdin.is_some() && stream && !takes_files {
        return wrong("stdin", "be null with a stream");
    }
    if terminal.is_some() && takes_files {
        return wrong("terminal", "be null for a command that takes files");
    }
    // Nobody waits for the end of a detached one, neither its client nor whoever would end the sandbox then.
    if detach && (stream || then_end) {
        return wrong("detach", "be false with a stream and with then_end");
    }
    for (name, is_asked) in [("takes_files", takes_files), ("collect", !collect.is_empty())] {
        if is_asked && !stream {
            return wrong(name, "come with a stream");
        }
    }
    let timeout_s = timeout_s.or((!stream && !detach).then_some(DEFAULT_TIMEOUT_S));
    let in_sandbox = InSandbox { folder, detach, then_end, takes_files, collect };
    Ok(Command { instance_id, words, env, stdin, timeout_s, stream, terminal, in_sandbox })
}

/// Whether nobody mistakes it for anything else. That holds for what is asked and for what comes out of a sandbox.
pub fn is_path(text: &str) -> bool {
    (1..=MAX_PATH_BYTES).contains(&text.len()) && !text.contains(char::is_control)
}

fn patterns(list: &Value) -> Option<Vec<String>> {
    let list = list.as_array().filter(|list| list.len() <= MAX_PATTERNS)?;
    list.iter().map(|one| one.as_str().filter(|one| is_path(one)).map(str::to_owned)).collect()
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

    fn order(kind: &str, params: &Value) -> Order {
        let operation = json!({ "id": ID, "kind": kind, "params": params, "deadline": "2026-12-26T20:00:30Z" });
        assert!(is_order(&operation));
        parse(&operation).unwrap_or_else(|e| panic!("{e}"))
    }

    fn command(params: &Value) -> Result<Command, String> {
        order(KIND, params).what.map(|what| match what {
            What::Run(command) => command,
            other => panic!("{other:?}"),
        })
    }

    fn with(name: &str, value: Value) -> Result<Command, String> {
        let mut params = json!({ "instance_id": APP, "command": ["id"] });
        params[name] = value;
        command(&params)
    }

    fn refused(name: &str, value: Value) -> String {
        with(name, value).err().unwrap_or_else(|| panic!("{name} is taken"))
    }

    #[test]
    fn an_order_as_the_console_sends_it() {
        let whole = json!({
            "instance_id": APP, "command": ["php", "occ", ""], "env": { "OC_PASS": "hunter2-value", "a.b": "" },
            "stdin": BASE64.encode(b"line\n"), "terminal": null, "timeout_s": 5, "stream": false
        });
        assert_eq!(order(KIND, &whole).deadline.map(OffsetDateTime::unix_timestamp), Some(1_798_315_230));
        let command = command(&whole).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(command.instance_id, APP);
        assert_eq!(command.words.as_deref(), Some(&["php".to_owned(), "occ".to_owned(), String::new()][..]));
        let env: Vec<(&str, &str)> = command.env.iter().map(|(name, value)| (name.as_str(), value.expose())).collect();
        assert_eq!(env, [("OC_PASS", "hunter2-value"), ("a.b", "")]);
        assert_eq!(command.stdin.as_ref().map(Input::expose), Some(&b"line\n"[..]));
        assert_eq!((command.timeout_s, command.stream), (Some(5), false));
        assert_eq!(command.in_sandbox, InSandbox::default());
        // Nothing of what is secret prints.
        let printed = format!("{command:?}");
        assert!(!printed.contains("hunter2") && !printed.contains("108, 105"), "{printed}");
    }

    #[test]
    fn what_is_null_is_not_there() {
        let mut blank = json!({
            "instance_id": APP, "command": null, "env": null, "stdin": null, "terminal": null, "timeout_s": null,
            "folder": null, "detach": null, "then_end": null, "takes_files": null, "collect": null, "stream": true
        });
        let found = command(&blank).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((found.words, found.env.len(), found.stdin), (None, 0, None));
        assert_eq!((found.timeout_s, found.stream, found.terminal), (None, true, None));
        assert_eq!(found.in_sandbox, InSandbox::default());
        // Without a client there is a time by which it ends.
        blank["stream"] = Value::Null;
        assert_eq!(command(&blank).map(|command| (command.timeout_s, command.stream)), Ok((Some(60), false)));
    }

    #[test]
    fn what_only_a_sandbox_knows_of_a_command() {
        let of = |more: Value| {
            let mut params = json!({ "instance_id": APP, "command": ["id"] });
            if let (Some(params), Some(more)) = (params.as_object_mut(), more.as_object()) {
                params.extend(more.clone());
            }
            command(&params).map(|command| (command.timeout_s, command.in_sandbox))
        };
        let folder = Some("src/web app".to_owned());
        let expected = InSandbox { folder, then_end: true, ..InSandbox::default() };
        assert_eq!(of(json!({ "folder": "src/web app", "then_end": true, "stream": true })), Ok((None, expected)));
        let detached = InSandbox { detach: true, ..InSandbox::default() };
        assert_eq!(of(json!({ "detach": true })), Ok((None, detached.clone())), "until the end of the sandbox");
        for seconds in [7, 86_400, MAX_LIFETIME_S] {
            assert_eq!(of(json!({ "detach": true, "timeout_s": seconds })), Ok((Some(seconds), detached.clone())));
        }
        let longer = of(json!({ "detach": true, "timeout_s": MAX_LIFETIME_S + 1 }));
        assert_eq!(longer.err().as_deref(), Some("params.timeout_s must be between 1 and 604800"));
        for with in ["stream", "then_end"] {
            assert!(of(json!({ "detach": true, with: true })).is_err_and(|why| why.starts_with("params.detach must")));
        }
        for wrong in [json!(""), json!("a\nb"), json!("\u{9b}"), json!("x".repeat(MAX_PATH_BYTES + 1)), json!(7)] {
            assert!(refused("folder", wrong).starts_with("params.folder must"));
        }
        for name in ["detach", "then_end", "takes_files", "collect"] {
            assert!(refused(name, json!("yes")).starts_with(&format!("params.{name} must")));
        }
        // Files need somebody who has them, or takes them.
        let collect = vec!["out/*.png".to_owned()];
        let files = InSandbox { takes_files: true, collect: collect.clone(), ..InSandbox::default() };
        assert_eq!(of(json!({ "stream": true, "takes_files": true, "collect": collect })), Ok((None, files)));
        // Then it types nothing, and what the command reads comes with the order.
        let input = json!({ "stream": true, "takes_files": true, "stdin": BASE64.encode(b"line") });
        assert!(of(input).is_ok());
        let window = json!({ "stream": true, "takes_files": true, "terminal": { "cols": 80, "rows": 24 } });
        assert!(of(window).is_err_and(|why| why.starts_with("params.terminal must be null")));
        for (name, nothing, some) in
            [("takes_files", json!(false), json!(true)), ("collect", json!([]), json!(collect))]
        {
            assert!(with(name, nothing).is_ok());
            assert_eq!(refused(name, some), format!("params.{name} must come with a stream"));
        }
        for wrong in [json!(vec!["a"; 17]), json!(["a\nb"]), json!([""]), json!([7])] {
            assert!(refused("collect", wrong).starts_with("params.collect must be up to 16 patterns"));
        }
    }

    #[test]
    fn what_is_wanted_with_a_file() {
        let of = |does: &str, path: Value| order(FILE, &json!({ "instance_id": APP, "do": does, "path": path })).what;
        let handle = |does| What::Handle(Handle { instance_id: APP.to_owned(), does, path: "out/a b".to_owned() });
        for (word, does) in [("put", Does::Put), ("get", Does::Get), ("list", Does::Get), ("delete", Does::Delete)] {
            assert_eq!(of(word, json!("out/a b")), Ok(handle(does)));
        }
        assert!(of("move", json!("a")).is_err_and(|why| why.starts_with("params.do must")));
        for wrong in [json!(""), json!("a\nb"), json!("x".repeat(MAX_PATH_BYTES + 1)), Value::Null] {
            assert!(of("get", wrong).is_err_and(|why| why.starts_with("params.path must")));
        }
        assert!(!format!("{:?}", handle(Does::Put)).contains("a b"), "whose file it is stays between them");
    }

    #[test]
    fn one_that_is_only_listed_on_may_come_without_what_it_was() {
        let of = |kind: &str, params: &Value, deadline: &Value| {
            let operation = json!({ "id": ID, "kind": kind, "params": params, "deadline": deadline });
            parse(&operation).unwrap_or_else(|e| panic!("{e}")).what
        };
        let command = json!({
            "instance_id": APP, "command": [], "env": {}, "stdin": null, "terminal": null, "timeout_s": 60,
            "stream": false, "then_end": true
        });
        let file = json!({ "instance_id": APP, "do": "put", "path": "", "bytes": 7 });
        for over in [json!("1970-01-01T00:00:00Z"), Value::Null] {
            let Ok(What::Run(found)) = of(KIND, &command, &over) else { panic!("it is not taken") };
            assert_eq!((found.words, found.in_sandbox.then_end), (Some(Vec::new()), true));
            let Ok(What::Handle(found)) = of(FILE, &file, &over) else { panic!("it is not taken") };
            assert_eq!((found.instance_id.as_str(), found.path.as_str()), (APP, ""));
        }
        // Nothing begins without it.
        let new = json!("2026-12-26T20:00:30Z");
        assert!(of(KIND, &command, &new).is_err_and(|why| why.starts_with("params.command must")));
        assert!(of(FILE, &file, &new).is_err_and(|why| why.starts_with("params.path must")));
    }

    #[test]
    fn a_question_about_a_command() {
        let of = |asks: &str| {
            let params = json!({ "instance_id": APP, "command_id": ID, "do": asks });
            order(ABOUT, &params).what
        };
        let look = |end| What::Look(Look { instance_id: APP.to_owned(), command_id: ID.to_owned(), end });
        assert_eq!((of("look"), of("end")), (Ok(look(false)), Ok(look(true))));
        assert!(of("kill").is_err_and(|why| why.starts_with("params.do must")));
        for name in ["instance_id", "command_id"] {
            let mut params = json!({ "instance_id": APP, "command_id": ID, "do": "look" });
            params[name] = json!("../x");
            assert!(order(ABOUT, &params).what.is_err_and(|why| why == format!("params.{name} must be a UUID")));
        }
    }

    #[test]
    fn a_shell_in_a_terminal() {
        let of = |more: Value| {
            let mut params = json!({ "instance_id": APP, "command": null, "terminal": { "cols": 120, "rows": 40 } });
            if let (Some(params), Some(more)) = (params.as_object_mut(), more.as_object()) {
                params.extend(more.clone());
            }
            command(&params).map(|command| command.terminal)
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
        let many: serde_json::Map<String, Value> = (0..=MAX_ENV).map(|n| (format!("A{n}"), json!(""))).collect();
        assert!(refused("env", many.into()).starts_with("params.env must be up to 64 "));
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
