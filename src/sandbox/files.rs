//! Files on their way into a sandbox and out of it: what a command finds when it starts and what it has made, and the one
//! that somebody puts there, reads or deletes.
//!
//! A process in the sandbox does the work ([`super::inside`]), the client has the bytes or takes them
//! ([`crate::exec::stream`]), and here one piece after the other goes through. Nothing is gathered. What comes out of the
//! sandbox may be a lie: no number counts beyond the limits that stand here, and what is no path is left out.

use std::io::{self, Write as _};
use std::mem::take;

use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{AsyncRead, AsyncWrite};

use super::talk::wire::Gone;
use super::talk::words::{Collect, Entry, Found, Want, Why};
use super::talk::{Comes, Files, Talk};
use crate::exec::order::{Does, Handle, is_path};
use crate::exec::stream::{Piece, piece, say, send_file};

/// The largest file that goes in or out.
const LARGEST: u64 = 100 * 1024 * 1024;
/// So much of a folder is told.
const ENTRIES: usize = 1000;
/// So many files of a command come out after its end, so large at most, and so much together.
const COLLECTED: usize = 100;
const EACH: u64 = 1024 * 1024;
const TOGETHER: u64 = 8 * EACH;
/// What is told of a folder goes in pieces of about this size.
const AT_ONCE: usize = 16 * 1024;
/// The last second of the year 9999: nobody reads a later one.
const LAST_S: i64 = 253_402_300_799;

/// Why something with a file has not come to its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Not {
    Possible(Why),
    /// Whoever did it in the sandbox has gone, or says what cannot be true.
    Known,
    /// The client has gone, or says what nobody understands.
    Wanted,
}

impl From<Why> for Not {
    fn from(why: Why) -> Self {
        Self::Possible(why)
    }
}

impl From<Gone> for Not {
    fn from(_: Gone) -> Self {
        Self::Known
    }
}

impl From<io::Error> for Not {
    fn from(_: io::Error) -> Self {
        Self::Wanted
    }
}

/// Puts the files there that the client has for a command, until it says that this was all. An error comes with the path of
/// the file that is not there.
pub async fn bring(
    talk: &Talk,
    folder: Option<String>,
    from: &mut (impl AsyncRead + Unpin),
) -> Result<(), (Not, Option<String>)> {
    let mut files = talk.files(folder).await.map_err(|gone| (gone.into(), None))?;
    loop {
        match piece(from).await {
            Ok(Piece::File { path, bytes }) => {
                let brought = put(&mut files, &path, bytes, from).await;
                brought.map_err(|not| (not, Some(path)))?;
            }
            Ok(Piece::Go) => return Ok(()),
            Ok(Piece::Size(_) | Piece::Other) => {}
            Ok(Piece::Typed(_) | Piece::End | Piece::Bytes(_)) | Err(_) => return Err((Not::Wanted, None)),
        }
    }
}

/// Does what is wanted with one file.
pub async fn handle(talk: &Talk, handle: &Handle, line: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Result<(), Not> {
    let mut files = talk.files(None).await?;
    match handle.does {
        Does::Put => loop {
            match piece(line).await? {
                Piece::File { bytes, .. } => return put(&mut files, &handle.path, bytes, line).await,
                Piece::Other => {}
                _ => return Err(Not::Wanted),
            }
        },
        Does::Get => get(&mut files, &handle.path, line).await,
        Does::Delete => {
            files.want(&Want::Delete { path: handle.path.clone() }).await?;
            Ok(files.done().await??)
        }
    }
}

async fn put(files: &mut Files, path: &str, bytes: u64, from: &mut (impl AsyncRead + Unpin)) -> Result<(), Not> {
    if bytes > LARGEST {
        return Err(Why::TooLarge.into());
    }
    files.want(&Want::Put { path: path.to_owned() }).await?;
    let mut left = bytes;
    loop {
        match piece(from).await? {
            Piece::Bytes(bytes) if bytes.expose().is_empty() => break,
            Piece::Bytes(bytes) => {
                left = left.checked_sub(bytes.expose().len() as u64).ok_or(Not::Wanted)?;
                files.give(bytes.expose()).await??;
            }
            Piece::Size(_) | Piece::Other => {}
            _ => return Err(Not::Wanted),
        }
    }
    files.want(&Want::Whole).await?;
    Ok(files.done().await??)
}

async fn get(files: &mut Files, path: &str, to: &mut (impl AsyncWrite + Unpin)) -> Result<(), Not> {
    files.want(&Want::Get { path: path.to_owned(), bytes: LARGEST, entries: ENTRIES }).await?;
    match files.next().await? {
        Comes::Found(Found::File { bytes, left_out: false, .. }) if bytes <= LARGEST => {
            say(to, &json!({ "file": { "path": path, "bytes": bytes, "left_out": null } })).await?;
            loop {
                match files.next().await? {
                    Comes::Bytes(bytes) => send_file(to, &bytes).await?,
                    Comes::Found(Found::Done { .. }) => break,
                    Comes::Found(Found::Not(why)) => return Err(why.into()),
                    Comes::Found(_) => return Err(Not::Known),
                }
            }
            Ok(send_file(to, &[]).await?)
        }
        Comes::Found(Found::Folder) => list(files, path, to).await,
        Comes::Found(Found::Not(why)) => Err(why.into()),
        _ => Err(Not::Known),
    }
}

/// Tells what is in a folder, one after the other.
async fn list(files: &mut Files, path: &str, to: &mut (impl AsyncWrite + Unpin)) -> Result<(), Not> {
    say(to, &json!({ "folder": { "path": path } })).await?;
    let mut text = format!(r#"{{"path":{},"entries":["#, json!(path)).into_bytes();
    let (mut said, mut comma, mut left_out) = (0, "", false);
    let more = loop {
        match files.next().await? {
            Comes::Found(Found::Entry(entry)) if said < ENTRIES => {
                said += 1;
                if is_path(&entry.name) && !entry.name.contains('/') {
                    write!(text, "{comma}{}", told(&entry))?;
                    comma = ",";
                } else {
                    left_out = true;
                }
            }
            Comes::Found(Found::Done { more }) => break more || left_out,
            Comes::Found(Found::Not(why)) => return Err(why.into()),
            _ => return Err(Not::Known),
        }
        if text.len() >= AT_ONCE {
            send_file(to, &take(&mut text)).await?;
        }
    };
    write!(text, r#"],"truncated":{more}}}"#)?;
    send_file(to, &text).await?;
    Ok(send_file(to, &[]).await?)
}

fn told(entry: &Entry) -> serde_json::Value {
    let at = OffsetDateTime::from_unix_timestamp(entry.modified_s.clamp(0, LAST_S));
    let at = at.unwrap_or(OffsetDateTime::UNIX_EPOCH).format(&Rfc3339).unwrap_or_default();
    json!({ "name": entry.name, "kind": entry.kind, "bytes": entry.bytes, "modified_at": at })
}

/// Gives the client what a command has made. `true`: some of it has not come.
pub async fn collect(
    talk: &Talk,
    folder: Option<String>,
    patterns: Vec<String>,
    to: &mut (impl AsyncWrite + Unpin),
) -> bool {
    let mut open = false;
    match each(talk, folder, patterns, to, &mut open).await {
        Ok(more) => more,
        Err(Not::Wanted) => true,
        Err(Not::Known | Not::Possible(_)) => {
            // Whoever reads this knows where the last one ends.
            if open {
                let _ = send_file(to, &[]).await;
            }
            true
        }
    }
}

/// `open`: the end of a file is still to be said.
async fn each(
    talk: &Talk,
    folder: Option<String>,
    patterns: Vec<String>,
    to: &mut (impl AsyncWrite + Unpin),
    open: &mut bool,
) -> Result<bool, Not> {
    let mut files = talk.files(folder).await?;
    files.want(&Want::Collect(Collect { patterns, files: COLLECTED, each: EACH, together: TOGETHER })).await?;
    let (mut said, mut room, mut lost) = (0, TOGETHER, false);
    loop {
        let found = match files.next().await? {
            Comes::Found(found) => found,
            Comes::Bytes(bytes) => {
                if *open {
                    send_file(to, &bytes).await?;
                }
                continue;
            }
        };
        if take(open) {
            send_file(to, &[]).await?;
        }
        match found {
            Found::File { path, bytes, left_out } if said < COLLECTED => {
                said += 1;
                if !left_out {
                    room = room.checked_sub(bytes).filter(|_| bytes <= EACH).ok_or(Not::Known)?;
                }
                if is_path(&path) {
                    let why = left_out.then_some("too_large");
                    say(to, &json!({ "file": { "path": path, "bytes": bytes, "left_out": why } })).await?;
                    *open = !left_out;
                } else {
                    lost = true;
                }
            }
            Found::Done { more } => return Ok(more || lost),
            Found::Not(why) => return Err(why.into()),
            _ => return Err(Not::Known),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::exec::stream::HEAD;
    use crate::sandbox::talk::piece::Kind;
    use crate::sandbox::talk::tests::{Says, talk_to};
    use crate::sandbox::talk::words::Is;

    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e:?}"))
    }

    // What the program in a sandbox says, true or not.
    fn word(found: &Found) -> (Kind, Vec<u8>) {
        (Kind::Word, ok(serde_json::to_vec(found)))
    }

    fn file(path: &str, bytes: u64) -> (Kind, Vec<u8>) {
        word(&Found::File { path: path.to_owned(), bytes, left_out: false })
    }

    fn left_out() -> (Kind, Vec<u8>) {
        word(&Found::File { path: "a".to_owned(), bytes: 9, left_out: true })
    }

    fn entry(name: &str, modified_s: i64) -> (Kind, Vec<u8>) {
        word(&Found::Entry(Entry { name: name.to_owned(), kind: Is::File, bytes: 1, modified_s }))
    }

    fn bytes(count: usize) -> (Kind, Vec<u8>) {
        (Kind::File, vec![7; count])
    }

    fn done() -> (Kind, Vec<u8>) {
        word(&Found::Done { more: false })
    }

    /// The pieces that a client gets.
    fn pieces(mut from: &[u8]) -> Vec<(u8, &[u8])> {
        let mut pieces = Vec::new();
        while let Some((head, rest)) = from.split_at_checked(HEAD) {
            let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
            let (content, rest) = rest.split_at(length);
            pieces.push((head[0], content));
            from = rest;
        }
        pieces
    }

    /// Which files a client hears of, and how much of each has come when it is told that this was all.
    fn heard(from: &[u8]) -> Vec<String> {
        let (mut heard, mut came) = (Vec::new(), 0);
        for (channel, content) in pieces(from) {
            if channel == 3 {
                let word: Value = ok(serde_json::from_slice(content));
                let file = &word["file"];
                let why = file["left_out"].as_str().map(|why| format!(", {why}")).unwrap_or_default();
                heard.push(format!("{} of {}{why}", file["path"].as_str().unwrap_or("?"), file["bytes"]));
                came = 0;
            } else if content.is_empty() {
                heard.push(format!("{came} came"));
            } else {
                came += content.len();
            }
        }
        heard
    }

    fn texts(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|&text| text.to_owned()).collect()
    }

    async fn collected(says: Says) -> (Vec<String>, bool) {
        let ((talk, _talks), mut to) = (talk_to(says).await, Vec::new());
        let more = collect(&talk, None, vec!["**".to_owned()], &mut to).await;
        // A program that lies about its files has no commands less for that.
        assert!(!talk.is_over());
        (heard(&to), more)
    }

    #[tokio::test]
    async fn no_lie_about_what_a_command_has_made_goes_beyond_the_limits() {
        let cases: [(&str, Says, &[&str], bool); 9] = [
            ("nothing", |_| vec![done()], &[], false),
            (
                "one that is shorter than it was",
                |_| vec![file("a", 3), bytes(2), file("b", 0), done()],
                &["a of 3", "2 came", "b of 0", "0 came"],
                false,
            ),
            (
                "names that are none",
                |_| {
                    let long = file(&"x".repeat(1025), 1);
                    vec![file("a\nb", 3), bytes(3), long, bytes(1), file("", 0), file("c", 1), bytes(1), done()]
                },
                &["c of 1", "1 came"],
                true,
            ),
            (
                "one that is too large",
                |_| vec![file("a", 1), bytes(1), file("b", EACH + 1), bytes(9), done()],
                &["a of 1", "1 came"],
                true,
            ),
            ("more than it has", |_| vec![file("a", 3), bytes(4), done()], &["a of 3", "0 came"], true),
            ("bytes of none", |_| vec![bytes(1), done()], &[], true),
            ("bytes of one without", |_| vec![left_out(), bytes(1), done()], &["a of 9, too_large"], true),
            ("a folder", |_| vec![word(&Found::Folder), done()], &[], true),
            ("no answer", |_| vec![(Kind::Word, b"{}".to_vec()), done()], &[], true),
        ];
        for (what, says, said, more) in cases {
            assert_eq!(collected(says).await, (texts(said), more), "{what}");
        }
        let (heard, more) =
            collected(|_| (0..=COLLECTED).map(|n| file(&n.to_string(), 0)).chain([done()]).collect()).await;
        assert_eq!((heard.len(), more), (2 * COLLECTED, true), "one more than there may be");
        let (heard, more) = collected(|_| (0..9).map(|n| file(&n.to_string(), EACH)).chain([done()]).collect()).await;
        assert_eq!((heard.len(), more), (2 * 8, true), "all of them are too much");
    }

    async fn got(says: Says) -> (Vec<u8>, Result<(), Not>) {
        let ((talk, _talks), mut to) = (talk_to(says).await, Vec::new());
        let got = get(&mut ok(talk.files(None).await), "in", &mut to).await;
        assert!(!talk.is_over());
        (to, got)
    }

    type Gets = (&'static str, Says, &'static [&'static str], Result<(), Not>);

    #[tokio::test]
    async fn no_lie_about_one_file_goes_beyond_its_limit() {
        let cases: [Gets; 7] = [
            ("another name", |_| vec![file("a", 3), bytes(3), done()], &["in of 3", "3 came"], Ok(())),
            ("one that is too large", |_| vec![file("in", LARGEST + 1), bytes(9)], &[], Err(Not::Known)),
            ("one without its bytes", |_| vec![left_out()], &[], Err(Not::Known)),
            ("two of them", |_| vec![file("in", 1), bytes(1), file("in", 1)], &["in of 1"], Err(Not::Known)),
            ("no file", |_| vec![done()], &[], Err(Not::Known)),
            ("none there", |_| vec![word(&Found::Not(Why::NotFound))], &[], Err(Not::Possible(Why::NotFound))),
            (
                "one that cannot be read to its end",
                |_| vec![file("in", 3), bytes(1), word(&Found::Not(Why::Failed))],
                &["in of 3"],
                Err(Not::Possible(Why::Failed)),
            ),
        ];
        for (what, says, said, has) in cases {
            let (to, got) = got(says).await;
            assert_eq!((heard(&to), got), (texts(said), has), "{what}");
        }
    }

    #[tokio::test]
    async fn whatever_is_said_of_a_folder_becomes_a_list() {
        let (to, said) = got(|_| {
            let (first, last) = (entry("a", i64::MIN), entry("b", i64::MAX));
            vec![word(&Found::Folder), first, entry("../c", 0), entry("d\n", 0), entry("", 0), last, done()]
        })
        .await;
        assert_eq!(said, Ok(()));
        let pieces = pieces(&to);
        assert_eq!((pieces[0], pieces[pieces.len() - 1].1), ((3, &br#"{"folder":{"path":"in"}}"#[..]), &b""[..]));
        let list: Vec<u8> = pieces[1..].iter().flat_map(|(_, content)| content.to_vec()).collect();
        let one = |name: &str, at: &str| json!({ "name": name, "kind": "file", "bytes": 1, "modified_at": at });
        let entries = [one("a", "1970-01-01T00:00:00Z"), one("b", "9999-12-31T23:59:59Z")];
        let whole = json!({ "path": "in", "entries": entries, "truncated": true });
        assert_eq!(ok(serde_json::from_slice::<Value>(&list)), whole);
        let wrong: [Says; 2] = [
            |_| {
                let entries = (0..=ENTRIES).map(|n| entry(&n.to_string(), 0));
                [word(&Found::Folder)].into_iter().chain(entries).chain([done()]).collect()
            },
            |_| vec![word(&Found::Folder), file("a", 1), done()],
        ];
        for says in wrong {
            assert_eq!(got(says).await.1, Err(Not::Known));
        }
    }

    type Brings = (&'static str, Says, Vec<Vec<u8>>, Result<(), (Not, Option<&'static str>)>);

    #[tokio::test]
    async fn a_file_for_a_command_comes_whole_or_is_named() {
        let sent = |channel: u8, content: &[u8]| {
            let length = ok(u32::try_from(content.len())).to_be_bytes();
            [&[channel][..], &length, content].concat()
        };
        let file = |bytes: u64| sent(3, json!({ "file": { "path": "a", "bytes": bytes } }).to_string().as_bytes());
        // More than may be on its way.
        let large = || vec![file(3 << 15), sent(4, &[7; 1 << 15]), sent(4, &[7; 1 << 15]), sent(4, &[7; 1 << 15])];
        let cases: [Brings; 8] = [
            ("nothing", |_| vec![], vec![sent(3, br#"{"go":true}"#)], Ok(())),
            ("a client that types", |_| vec![], vec![sent(0, b"x")], Err((Not::Wanted, None))),
            (
                "one that is too large",
                |_| vec![],
                vec![file(LARGEST + 1)],
                Err((Not::Possible(Why::TooLarge), Some("a"))),
            ),
            ("more than it has", |_| vec![], vec![file(2), sent(4, b"abc")], Err((Not::Wanted, Some("a")))),
            ("a client that leaves", |_| vec![], vec![file(2), sent(4, b"a")], Err((Not::Wanted, Some("a")))),
            (
                "a disk that is full",
                |_| vec![word(&Found::Not(Why::DiskFull))],
                large(),
                Err((Not::Possible(Why::DiskFull), Some("a"))),
            ),
            ("done before it has all", |_| vec![done()], large(), Err((Not::Known, Some("a")))),
            (
                "something else",
                |_| vec![word(&Found::Folder)],
                vec![file(0), sent(4, b"")],
                Err((Not::Known, Some("a"))),
            ),
        ];
        for (what, says, client, has) in cases {
            let (talk, _talks) = talk_to(says).await;
            let brought = bring(&talk, None, &mut &client.concat()[..]).await;
            assert_eq!(brought, has.map_err(|(not, path)| (not, path.map(str::to_owned))), "{what}");
            assert!(!talk.is_over(), "{what}");
        }
    }
}
