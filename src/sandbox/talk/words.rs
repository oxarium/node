//! What the agent and the program in a sandbox say to each other, in JSON.
//!
//! The program may be of the release before the agent's, because a sandbox keeps the one that it was started with. So a
//! field that is new here has a default, and what the other release says is still understood. The two versions
//! ([`VERSION`]) are told in the greeting.

use serde::{Deserialize, Serialize};

use crate::exec::journal::{self, Word};
use crate::exec::order::Input;
use crate::secret::Secret;

/// Goes up with everything here that the program of the release before does not understand.
pub const VERSION: u32 = 1;
/// The agent talks to a program of this version and of all after it, up to its own.
pub const OLDEST: u32 = 1;

/// The first word of a number: what the agent wants.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ask {
    /// Once for each sandbox, before anything runs in it. Answered with [`Answer::Begun`], also when it had begun already.
    Begin(Begin),
    /// It may live for so long from now on.
    Life { left_ms: u64 },
    /// Answered with [`Answer::Started`] or [`Answer::Ended`]. Nothing starts when whoever has asked for it is gone. So what
    /// one agent has asked for either is known when the next one has greeted, or it never runs.
    Run(Run),
    /// What a command has written of late, unless somebody was in front of it, then [`Answer::Running`], [`Answer::Ended`] or
    /// [`Answer::Unknown`].
    Look { id: String },
    /// Answered when it has ended, with the last two of these words. What it has written is not among that: whoever asks may
    /// have no room for it yet.
    Wait {
        id: String,
        /// It is to end: SIGTERM, and SIGKILL after five seconds.
        end: bool,
    },
    /// Each detached command that has run and ended and of which nobody was told, those before this word too
    /// ([`Answer::Over`]).
    News,
    /// The end of this command is known now.
    Told { id: String },
    /// Something is wanted with files: what follows are [`Want`] and [`Found`].
    Files {
        /// Where their paths begin, as with [`Run::folder`].
        folder: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Begin {
    /// What every command finds: the variables of the image, and those of the order.
    #[serde(with = "variables")]
    pub env: Vec<(String, Secret)>,
    /// Whom every command runs as.
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    /// Where commands begin. It is made when it is missing, and is that user's then.
    pub folder: String,
    pub left_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    /// `None`: a shell, `bash` if there is one, else `sh`.
    pub words: Option<Vec<String>>,
    /// Beside those of the sandbox, or in their place.
    #[serde(with = "variables")]
    pub env: Vec<(String, Secret)>,
    /// Another one than the sandbox's, or one below it.
    pub folder: Option<String>,
    /// All that it reads, unless somebody is there who gives it more.
    #[serde(with = "input")]
    pub stdin: Option<Input>,
    pub timeout_ms: Option<u64>,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Its input and output go over the number that it was asked for with, and it ends with whoever is there.
    Stream { terminal: Option<Size> },
    /// It goes on without anybody, and somebody waits for its end.
    Wait,
    /// It goes on without anybody, and its end is news.
    Detach,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Size {
    pub cols: u16,
    pub rows: u16,
}

/// What comes after the first word of a command with a stream.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum More {
    /// It has read all.
    Eof,
    Size(Size),
}

/// What the agent wants with files, one after the other. Each has an answer, and the last word of that is [`Found::Done`] or
/// [`Found::Not`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Want {
    /// Its bytes follow, and then [`Self::Whole`]. Until that the file is as it was, or not there. That it cannot be done may
    /// be said before.
    Put {
        path: String,
    },
    Whole,
    /// Answered with [`Found::File`] and its bytes, or with [`Found::Folder`] and what is in it.
    Get {
        path: String,
        /// A larger one is not wanted.
        bytes: u64,
        /// Of a folder so much, the first ones by their names.
        entries: usize,
    },
    /// Also a folder with all that is in it. It is done when nothing is there.
    Delete {
        path: String,
    },
    /// Answered with [`Found::File`] for each one, with its bytes unless there is no room for them.
    Collect(Collect),
}

/// The files that these patterns name, in the order of their names.
#[derive(Debug, Serialize, Deserialize)]
pub struct Collect {
    pub patterns: Vec<String>,
    /// So many at most.
    pub files: usize,
    /// So large at most, and so much together.
    pub each: u64,
    pub together: u64,
}

/// What the program in a sandbox says about files. None of this has to be true either.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    /// Its bytes follow until the next word, never more than it says.
    File {
        path: String,
        bytes: u64,
        /// None follow: it is too large.
        left_out: bool,
    },
    Folder,
    Entry(Entry),
    Done {
        /// This was not all.
        more: bool,
    },
    Not(Why),
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub kind: Is,
    pub bytes: u64,
    /// Since 1970.
    pub modified_s: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Is {
    File,
    Folder,
    Link,
    Other,
}

/// Why something was not done with a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    NotFound,
    /// It is a folder or a device.
    NotAFile,
    /// The user of the commands may not.
    NotAllowed,
    TooLarge,
    DiskFull,
    /// It did not work, and nobody has a word for it.
    Failed,
}

/// What the program in a sandbox says. Somebody else in there may be stronger than it, so none of this has to be true.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Begun {
        /// `false`: it is not there and cannot be made.
        folder: bool,
    },
    Started,
    Ended(End),
    Running {
        /// It has written more than is kept.
        cut: bool,
    },
    Unknown,
    Over {
        id: String,
        end: End,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub how: How,
    /// Nothing more could be written into the sandbox when it ended.
    #[serde(default)]
    pub disk_full: bool,
    /// A part of what it wrote is lost.
    #[serde(default)]
    pub cut: bool,
}

/// The ends that the program in a sandbox can know of. That the sandbox itself has ended, and why, the agent knows alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// 128 + n after the signal n.
    ExitCode(u8),
    TimedOut,
    /// After these it has not run.
    NotFound,
    NoShell,
    NotStarted,
    TooMany,
}

impl How {
    pub fn has_run(self) -> bool {
        matches!(self, Self::ExitCode(_) | Self::TimedOut)
    }
}

impl From<How> for End {
    fn from(how: How) -> Self {
        Self { how, disk_full: false, cut: false }
    }
}

/// As the control plane hears it.
impl From<How> for journal::How {
    fn from(how: How) -> Self {
        Self::Failed(match how {
            How::ExitCode(code) => return Self::ExitCode(code.into()),
            How::TimedOut => Word::TimedOut,
            How::NotFound => Word::NotFound,
            How::NoShell => Word::NoShell,
            How::NotStarted => Word::NotStarted,
            How::TooMany => Word::TooMany,
        })
    }
}

impl From<Why> for Word {
    fn from(why: Why) -> Self {
        match why {
            Why::NotFound => Self::NotFound,
            Why::NotAFile => Self::NotAFile,
            Why::NotAllowed => Self::NotAllowed,
            Why::TooLarge => Self::TooLarge,
            Why::DiskFull => Self::DiskFull,
            Why::Failed => Self::UnknownEnd,
        }
    }
}

/// Variables with their values. [`Secret`] cannot be written out by itself: this is for the pipe into the sandbox alone,
/// where everybody may read them.
mod variables {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::secret::Secret;

    pub fn serialize<S: Serializer>(env: &[(String, Secret)], to: S) -> Result<S::Ok, S::Error> {
        to.collect_seq(env.iter().map(|(name, value)| (name, value.expose())))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<(String, Secret)>, D::Error> {
        let env = Vec::<(String, String)>::deserialize(from)?;
        Ok(env.into_iter().map(|(name, value)| (name, Secret::new(value))).collect())
    }
}

/// What a command reads, as base64.
mod input {
    use data_encoding::BASE64;
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    use crate::exec::order::Input;

    pub fn serialize<S: Serializer>(input: &Option<Input>, to: S) -> Result<S::Ok, S::Error> {
        match input {
            Some(input) => to.serialize_some(Zeroizing::new(BASE64.encode(input.expose())).as_str()),
            None => to.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Input>, D::Error> {
        let text = Option::<String>::deserialize(from)?.map(Zeroizing::new);
        let bytes = text.map(|text| BASE64.decode(text.as_bytes())).transpose();
        // The parser's own error would say which byte it was.
        Ok(bytes.map_err(|_| D::Error::custom("this is not base64"))?.map(Input::new))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    /// As it stands in the pipe. A sandbox lives on when the agent is replaced: what one release writes the next one reads.
    #[test]
    fn what_is_said_looks_like_this() {
        let run = Run {
            id: "a".to_owned(),
            words: Some(vec!["sh".to_owned(), "-c".to_owned(), "cat".to_owned()]),
            env: vec![("KEY".to_owned(), Secret::new("hunter2-value".to_owned()))],
            folder: None,
            stdin: Some(Input::new(b"\0line\n".to_vec())),
            timeout_ms: Some(60_000),
            mode: Mode::Stream { terminal: Some(Size { cols: 80, rows: 24 }) },
        };
        let printed = format!("{run:?}");
        assert!(!printed.contains("hunter2") && !printed.contains("108, 105"), "{printed}");
        let begin = Begin {
            env: vec![("PATH".to_owned(), Secret::new("/bin".to_owned()))],
            uid: 1000,
            gid: 1000,
            groups: vec![27],
            folder: "/work".to_owned(),
            left_ms: 900_000,
        };
        let asks = [
            (
                Ask::Run(run),
                json!({ "run": {
                    "id": "a", "words": ["sh", "-c", "cat"], "env": [["KEY", "hunter2-value"]], "folder": null,
                    "stdin": "AGxpbmUK", "timeout_ms": 60_000, "mode": { "stream": { "terminal": { "cols": 80, "rows": 24 } } }
                } }),
            ),
            (
                Ask::Begin(begin),
                json!({ "begin": {
                    "env": [["PATH", "/bin"]], "uid": 1000, "gid": 1000, "groups": [27], "folder": "/work",
                    "left_ms": 900_000
                } }),
            ),
            (Ask::Life { left_ms: 5 }, json!({ "life": { "left_ms": 5 } })),
            (Ask::Look { id: "a".to_owned() }, json!({ "look": { "id": "a" } })),
            (Ask::Wait { id: "a".to_owned(), end: true }, json!({ "wait": { "id": "a", "end": true } })),
            (Ask::News, json!("news")),
            (Ask::Told { id: "a".to_owned() }, json!({ "told": { "id": "a" } })),
        ];
        for (ask, text) in asks {
            assert_eq!(ok(serde_json::to_value(&ask)), text);
            let read: Ask = ok(serde_json::from_value(text.clone()));
            assert_eq!(ok(serde_json::to_value(&read)), text);
        }
        let end = End { how: How::ExitCode(137), disk_full: true, cut: false };
        let answers = [
            (Answer::Begun { folder: true }, json!({ "begun": { "folder": true } })),
            (Answer::Started, json!("started")),
            (Answer::Ended(end), json!({ "ended": { "how": { "exit_code": 137 }, "disk_full": true, "cut": false } })),
            (Answer::Running { cut: true }, json!({ "running": { "cut": true } })),
            (Answer::Unknown, json!("unknown")),
            (
                Answer::Over { id: "a".to_owned(), end: How::TimedOut.into() },
                json!({ "over": { "id": "a", "end": { "how": "timed_out", "disk_full": false, "cut": false } } }),
            ),
        ];
        for (answer, text) in answers {
            assert_eq!(ok(serde_json::to_value(&answer)), text);
            assert_eq!(ok(serde_json::from_value::<Answer>(text)), answer);
        }
        assert_eq!(ok(serde_json::to_value(More::Eof)), json!("eof"));
        assert_eq!(
            ok(serde_json::to_value(More::Size(Size { cols: 1, rows: 2 }))),
            json!({ "size": { "cols": 1, "rows": 2 } })
        );
    }

    #[test]
    fn what_a_stranger_says_in_its_place_is_no_answer() {
        for text in [
            json!({ "ended": { "how": "container_ended" } }),
            json!({ "ended": { "how": { "exit_code": 256 } } }),
            json!({ "ended": { "how": { "exit_code": -1 } } }),
            json!({ "ended": {} }),
            json!({ "begun": { "folder": "yes" } }),
            json!({ "started": {}, "ended": {} }),
            json!("over"),
            json!([]),
        ] {
            assert!(serde_json::from_value::<Answer>(text.clone()).is_err(), "{text}");
        }
        let wrong = json!({ "run": { "id": "a", "words": null, "env": [], "folder": null, "stdin": "hunter2!",
                                     "timeout_ms": null, "mode": "wait" } });
        let Err(e) = serde_json::from_value::<Ask>(wrong) else { panic!("it was taken") };
        assert!(!e.to_string().contains("hunter2"), "{e}");
    }
}
