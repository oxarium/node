//! `oxarium-static`: the file server of static services.
//!
//! Serves the files under `/srv` on `$PORT` (default 8080) and nothing
//! else: `GET` and `HEAD`, a content type by file extension, `index.html`
//! for a directory, `about.html` for `/about`, no directory listing, no
//! file outside the root (also not through a symbolic link), no dot-files.
//! A `404.html` at the top is the page for what is not there, and `app.js.gz`
//! is sent for `app.js` to whoever takes it so. A browser asks each time
//! whether a file is still the same, except for those whose name changes
//! with what is in them; it may ask for a part, as players of videos do.
//! It runs as a non-root user
//! on a read-only root filesystem, needs no writable path, and ends at
//! once on `SIGTERM` (after the responses in flight), so that putting a
//! static site to sleep takes no time.
//!
//! Environment:
//! * `PORT`: the port to listen on (default 8080).
//! * `OXARIUM_STATIC_ROOT`: the directory to serve (default `/srv`).
//! * `OXARIUM_STATIC_SPA=1`: a path that names no file and has no
//!   extension gets `/index.html` (client-side routing). Off by default;
//!   a `200.html` at the top is that page without being asked.
//!
//! One small thread per connection (at most [`MAX_CONNECTIONS`]); files are
//! streamed in 16 KiB pieces, so memory does not grow with file size.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::sys::signal::{SigSet, Signal};

const MAX_CONNECTIONS: usize = 256;
const THREAD_STACK: usize = 64 * 1024;
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// A connection without a request for this long is closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Responses in flight get this long after `SIGTERM`.
const DRAIN: Duration = Duration::from_secs(5);
const CHUNK: usize = 16 * 1024;

fn main() {
    // Blocked before any thread exists, so that every thread inherits the
    // mask and the signal is taken only by the thread waiting for it.
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    if let Err(e) = signals.thread_block() {
        eprintln!("oxarium-static: cannot block signals: {e}");
    }

    let port = match std::env::var("PORT") {
        Ok(v) => match v.parse::<u16>() {
            Ok(p) if p != 0 => p,
            _ => {
                eprintln!("oxarium-static: PORT must be a port number");
                std::process::exit(2);
            }
        },
        Err(_) => 8080,
    };
    let root = std::env::var_os("OXARIUM_STATIC_ROOT").map_or_else(|| PathBuf::from("/srv"), PathBuf::from);
    let root = match root.canonicalize() {
        Ok(r) if r.is_dir() => r,
        _ => {
            eprintln!("oxarium-static: {} is not a directory", root.display());
            std::process::exit(2);
        }
    };
    let spa = std::env::var("OXARIUM_STATIC_SPA").is_ok_and(|v| v == "1" || v == "true");
    let listener = match TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("oxarium-static: cannot listen on port {port}: {e}");
            std::process::exit(1);
        }
    };
    println!("oxarium-static: serving {} on port {port}", root.display());

    let server = Arc::new(Server {
        root,
        spa,
        active: Slots::default(),
        busy: AtomicUsize::new(0),
        stopping: AtomicBool::new(false),
    });
    {
        let server = server.clone();
        let spawned = std::thread::Builder::new().stack_size(THREAD_STACK).spawn(move || {
            let _ = signals.wait();
            server.stopping.store(true, Ordering::SeqCst);
            // Idle connections are simply dropped; a response being
            // written is allowed to finish.
            let deadline = Instant::now() + DRAIN;
            while server.busy.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::process::exit(0);
        });
        if let Err(e) = spawned {
            eprintln!("oxarium-static: cannot start the signal thread: {e}");
            std::process::exit(1);
        }
    }

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        // At the limit, the next connection waits in the listen queue.
        server.active.acquire(MAX_CONNECTIONS);
        let worker = server.clone();
        let spawned = std::thread::Builder::new().stack_size(THREAD_STACK).spawn(move || {
            let _ = serve(&worker, stream);
            worker.active.release();
        });
        if spawned.is_err() {
            server.active.release();
        }
    }
}

/// A counting semaphore (std has none).
#[derive(Default)]
struct Slots {
    used: Mutex<usize>,
    freed: Condvar,
}

impl Slots {
    fn acquire(&self, max: usize) {
        let mut used = self.used.lock().unwrap_or_else(|p| p.into_inner());
        while *used >= max {
            used = self.freed.wait(used).unwrap_or_else(|p| p.into_inner());
        }
        *used += 1;
    }

    fn release(&self) {
        let mut used = self.used.lock().unwrap_or_else(|p| p.into_inner());
        *used = used.saturating_sub(1);
        self.freed.notify_one();
    }
}

struct Server {
    root: PathBuf,
    spa: bool,
    active: Slots,
    /// Requests being answered right now.
    busy: AtomicUsize,
    stopping: AtomicBool,
}

#[derive(Default)]
struct Request {
    head_only: bool,
    target: String,
    keep_alive: bool,
    /// The browser takes what is packed with gzip.
    gzip: bool,
    range: Option<String>,
    if_range: Option<String>,
    if_none_match: Option<String>,
    if_modified_since: Option<String>,
}

enum Parsed {
    Request(Request),
    /// The connection ended (or idled out) between requests.
    Closed,
    Bad(u16),
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Parsed {
    let mut line = Vec::with_capacity(256);
    let mut total = 0usize;
    let mut first: Option<(String, String, bool)> = None;
    let mut keep_alive = true;
    let mut request = Request::default();
    loop {
        line.clear();
        let limit = (MAX_HEAD_BYTES - total + 1) as u64;
        match reader.by_ref().take(limit).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return Parsed::Closed,
            Ok(n) => total += n,
        }
        if total > MAX_HEAD_BYTES || line.last() != Some(&b'\n') {
            return Parsed::Bad(431);
        }
        let Ok(text) = std::str::from_utf8(&line) else { return Parsed::Bad(400) };
        let text = text.trim_end_matches(['\r', '\n']);
        match &first {
            None => {
                if text.is_empty() {
                    // A stray empty line before the request line is allowed.
                    continue;
                }
                let mut parts = text.split(' ');
                let (Some(method), Some(target), Some(version), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Parsed::Bad(400);
                };
                let http11 = match version {
                    "HTTP/1.1" => true,
                    "HTTP/1.0" => false,
                    _ => return Parsed::Bad(505),
                };
                keep_alive = http11;
                first = Some((method.to_owned(), target.to_owned(), http11));
            }
            Some(_) if text.is_empty() => break,
            Some(_) => {
                let Some((name, value)) = text.split_once(':') else { return Parsed::Bad(400) };
                let value = value.trim();
                if name.eq_ignore_ascii_case("connection") {
                    if value.eq_ignore_ascii_case("close") {
                        keep_alive = false;
                    } else if value.eq_ignore_ascii_case("keep-alive") {
                        keep_alive = true;
                    }
                } else if (name.eq_ignore_ascii_case("content-length") && value != "0")
                    || name.eq_ignore_ascii_case("transfer-encoding")
                {
                    // No request has a body here; one that claims to is
                    // answered and the connection closed, never parsed.
                    keep_alive = false;
                } else if name.eq_ignore_ascii_case("accept-encoding") {
                    request.gzip = takes_gzip(value);
                } else {
                    let field = [
                        ("range", &mut request.range),
                        ("if-range", &mut request.if_range),
                        ("if-none-match", &mut request.if_none_match),
                        ("if-modified-since", &mut request.if_modified_since),
                    ];
                    if let Some((_, field)) = field.into_iter().find(|(known, _)| name.eq_ignore_ascii_case(known)) {
                        *field = Some(value.to_owned());
                    }
                }
            }
        }
    }
    let Some((method, target, _)) = first else { return Parsed::Bad(400) };
    let head_only = match method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => return Parsed::Bad(405),
    };
    Parsed::Request(Request { head_only, target, keep_alive, ..request })
}

/// Whether `Accept-Encoding` names gzip, and not to refuse it.
fn takes_gzip(value: &str) -> bool {
    value.split(',').any(|choice| {
        let mut parts = choice.split(';').map(str::trim);
        let named = parts.next().is_some_and(|name| name.eq_ignore_ascii_case("gzip"));
        named && !parts.any(|part| part.strip_prefix("q=").is_some_and(|q| q.trim_end_matches(['0', '.']).is_empty()))
    })
}

/// What a request path resolves to.
#[derive(Debug, PartialEq, Eq)]
enum Resolved {
    File(PathBuf),
    /// A directory asked for without the final `/`.
    Redirect(String),
    NotFound,
    BadRequest,
}

/// Decodes `%xx`; `None` for a malformed escape or bytes that are not UTF-8.
fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            let hex = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Maps a request target to a file under `root`. Nothing outside `root`
/// is ever named: `..` is refused before the filesystem is asked, and the
/// canonical path (symbolic links resolved) must still be inside `root`.
fn resolve(root: &Path, target: &str, spa: bool) -> Resolved {
    let path = target.split(['?', '#']).next().unwrap_or("");
    if !path.starts_with('/') {
        return Resolved::BadRequest;
    }
    let Some(decoded) = percent_decode(path) else { return Resolved::BadRequest };
    if decoded.contains(['\0', '\\']) {
        return Resolved::BadRequest;
    }
    let mut relative = PathBuf::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Resolved::BadRequest,
            // Dot-files (.env, .git, .htpasswd) are never served; the
            // one public convention is `.well-known`.
            s if s.starts_with('.') && s != ".well-known" => return Resolved::NotFound,
            s => relative.push(s),
        }
    }
    let wants_directory = decoded.ends_with('/');
    let inside = |candidate: &Path| candidate.canonicalize().ok().filter(|real| real.starts_with(root));
    let found = inside(&root.join(&relative));
    match found {
        Some(real) if real.is_dir() => {
            if !wants_directory {
                // Relative links in the page need the directory's own URL.
                // The location is rebuilt from the cleaned segments, so it
                // is always a path on this site.
                let query = target.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or(""));
                let mut location = String::from("/");
                for segment in relative.iter().filter_map(|s| s.to_str()) {
                    location.push_str(&percent_encode(segment));
                    location.push('/');
                }
                if let Some(q) = query.filter(|q| !q.is_empty() && q.bytes().all(|b| b.is_ascii_graphic())) {
                    location.push('?');
                    location.push_str(q);
                }
                return Resolved::Redirect(location);
            }
            match inside(&real.join("index.html")) {
                Some(index) if index.is_file() => Resolved::File(index),
                _ => Resolved::NotFound,
            }
        }
        Some(real) if real.is_file() && !wants_directory => Resolved::File(real),
        _ if relative.extension().is_some() || relative.as_os_str().is_empty() => Resolved::NotFound,
        _ => {
            // `/about` is `about.html` for many generators; then the page of the routes in the browser.
            let mut page = root.join(&relative).into_os_string();
            page.push(".html");
            let page = (!wants_directory).then(|| PathBuf::from(page));
            let routes = root.join(if spa { "index.html" } else { "200.html" });
            let mut pages = page.into_iter().chain([routes]).filter_map(|page| inside(&page));
            pages.find(|page| page.is_file()).map_or(Resolved::NotFound, Resolved::File)
        }
    }
}

fn percent_encode(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The content type of a file by its extension.
fn content_type(path: &Path) -> &'static str {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    match extension.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "csv" => "text/csv; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        _ => "application/octet-stream",
    }
}

/// Whether a build has put a sum of the content into the file's name: such a
/// file never changes, another content has another name.
fn never_changes(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    if !["js", "mjs", "css", "woff2", "wasm"].iter().any(|end| name.ends_with(&format!(".{end}"))) {
        return false;
    }
    if ["_astro/", "_app/immutable/", "_next/static/", "_nuxt/", "_expo/static/"]
        .iter()
        .any(|dir| path.starts_with(dir))
    {
        return true;
    }
    // `index-DZ1oiS2b.js` as Vite names them, `main.8a2b3c4d.js` as webpack does.
    let Some((stem, _)) = name.rsplit_once('.') else { return false };
    let stem = stem.strip_suffix(".chunk").unwrap_or(stem);
    let has = |text: &str, kind: fn(&char) -> bool| text.chars().any(|c| kind(&c));
    let vite = stem.len() > 9 && stem.is_ascii() && stem.as_bytes()[stem.len() - 9] == b'-' && {
        let sum = &stem[stem.len() - 8..];
        sum.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && has(sum, char::is_ascii_uppercase)
            && has(sum, char::is_ascii_lowercase)
    };
    let webpack = stem.rsplit_once('.').is_some_and(|(_, sum)| {
        (8..=20).contains(&sum.len())
            && sum.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && has(sum, char::is_ascii_digit)
            && has(sum, char::is_ascii_lowercase)
    });
    (path.starts_with("assets/") && (vite || webpack)) || (path.starts_with("static/") && webpack)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        301 => "Moved Permanently",
        304 => "Not Modified",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        416 => "Range Not Satisfiable",
        431 => "Request Header Fields Too Large",
        505 => "HTTP Version Not Supported",
        _ => "Internal Server Error",
    }
}

const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// An HTTP date (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn http_date(at: SystemTime) -> String {
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let (h, m, s) = ((secs % 86_400) / 3600, (secs % 3600) / 60, secs % 60);
    // Civil date from the day number (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{}, {day:02} {} {year} {h:02}:{m:02}:{s:02} GMT",
        WEEKDAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize]
    )
}

fn write_head(
    out: &mut impl Write,
    status: u16,
    headers: &[(&str, &str)],
    length: u64,
    keep_alive: bool,
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    head.push_str(&format!("Date: {}\r\n", http_date(SystemTime::now())));
    head.push_str(&format!("Content-Length: {length}\r\n"));
    head.push_str("X-Content-Type-Options: nosniff\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(if keep_alive { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" });
    out.write_all(head.as_bytes())
}

fn write_plain(out: &mut impl Write, status: u16, head_only: bool, keep_alive: bool) -> io::Result<()> {
    let body = format!("{status} {}\n", reason(status));
    let mut headers = vec![("Content-Type", "text/plain; charset=utf-8")];
    if status == 405 {
        headers.push(("Allow", "GET, HEAD"));
    }
    write_head(out, status, &headers, body.len() as u64, keep_alive)?;
    if !head_only {
        out.write_all(body.as_bytes())?;
    }
    out.flush()
}

/// The part of a file that `Range` asks for: where it begins, and how much it
/// is. `Ok(None)`: all of it. `Err`: the file ends before it.
fn part(asked: Option<&str>, length: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some((from, to)) = asked.and_then(|a| a.strip_prefix("bytes=")).and_then(|a| a.split_once('-')) else {
        return Ok(None);
    };
    let (from, to) = (from.trim().parse::<u64>(), to.trim().parse::<u64>());
    let (from, end) = match (from, to) {
        (Ok(from), Ok(to)) if to >= from => (from, to.saturating_add(1).min(length)),
        // `bytes=500-`; what is behind the line is not a number then.
        (Ok(from), Err(_)) if asked.is_some_and(|a| a.trim_end().ends_with('-')) => (from, length),
        // `bytes=-500`: the last ones.
        (Err(_), Ok(last)) if asked.is_some_and(|a| a.starts_with("bytes=-")) => (length - last.min(length), length),
        // Several parts at once, or no range at all: the whole file is an answer, too.
        _ => return Ok(None),
    };
    if from >= length { Err(()) } else { Ok(Some((from, end - from))) }
}

/// Answers with a file: whole, packed, the part that is asked for, or that it is still the same.
fn send(server: &Server, out: &mut impl Write, request: &Request, path: &Path, status: u16) -> io::Result<()> {
    let mut packed = path.as_os_str().to_owned();
    packed.push(".gz");
    let packed =
        PathBuf::from(packed).canonicalize().ok().filter(|real| real.starts_with(&server.root) && real.is_file());
    let small = packed.as_ref().filter(|_| request.gzip && request.range.is_none());
    let opened = File::open(small.map_or(path, PathBuf::as_path)).and_then(|f| f.metadata().map(|m| (f, m)));
    let Ok((mut file, meta)) = opened else {
        return write_plain(out, 404, request.head_only, request.keep_alive);
    };
    let changed = meta.modified().ok();
    let modified = changed.map(http_date).unwrap_or_default();
    let since = changed.and_then(|at| at.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
    let tag = format!("\"{since:x}-{:x}\"", meta.len());
    let name = path.strip_prefix(&server.root).ok().and_then(Path::to_str).unwrap_or_default();
    let keep = if status == 200 && never_changes(name) {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=0, must-revalidate"
    };
    let mut headers = vec![("Content-Type", content_type(path)), ("Cache-Control", keep), ("ETag", &tag)];
    if !modified.is_empty() {
        headers.push(("Last-Modified", &modified));
    }
    if packed.is_some() {
        headers.push(("Vary", "Accept-Encoding"));
    }
    if small.is_some() {
        headers.push(("Content-Encoding", "gzip"));
    }
    // The same date and no later one: after a way back to an older release the file is another, and older.
    let same = match (&request.if_none_match, &request.if_modified_since) {
        (Some(tags), _) => tags.split(',').any(|t| t.trim() == "*" || t.trim().trim_start_matches("W/") == tag),
        (None, Some(date)) => !modified.is_empty() && *date == modified,
        (None, None) => false,
    };
    if status == 200 && same {
        write_head(out, 304, &headers, meta.len(), request.keep_alive)?;
        return out.flush();
    }
    let wanted = request
        .range
        .as_deref()
        .filter(|_| status == 200 && request.if_range.as_ref().is_none_or(|known| *known == tag || *known == modified));
    if status == 200 && small.is_none() {
        headers.push(("Accept-Ranges", "bytes"));
    }
    let (mut left, whole) = (meta.len(), meta.len());
    let place;
    match part(wanted, whole) {
        Err(()) => {
            place = format!("bytes */{whole}");
            write_head(out, 416, &[("Content-Range", &place)], 0, request.keep_alive)?;
            return out.flush();
        }
        Ok(Some((from, length))) => {
            file.seek(SeekFrom::Start(from))?;
            place = format!("bytes {from}-{}/{whole}", from + length - 1);
            headers.push(("Content-Range", &place));
            left = length;
            write_head(out, 206, &headers, left, request.keep_alive)?;
        }
        Ok(None) => write_head(out, status, &headers, left, request.keep_alive)?,
    }
    if !request.head_only {
        // Exactly the announced length, also if the file changes.
        let mut buffer = [0u8; CHUNK];
        while left > 0 {
            let want = usize::try_from(left).map_or(CHUNK, |l| l.min(CHUNK));
            let n = file.read(&mut buffer[..want])?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            out.write_all(&buffer[..n])?;
            left -= n as u64;
        }
    }
    out.flush()
}

fn respond(server: &Server, out: &mut impl Write, request: &Request) -> io::Result<()> {
    match resolve(&server.root, &request.target, server.spa) {
        Resolved::File(path) => send(server, out, request, &path, 200),
        Resolved::Redirect(location) => {
            write_head(out, 301, &[("Location", &location)], 0, request.keep_alive)?;
            out.flush()
        }
        Resolved::NotFound => match server.root.join("404.html").canonicalize() {
            Ok(page) if page.starts_with(&server.root) && page.is_file() => send(server, out, request, &page, 404),
            _ => write_plain(out, 404, request.head_only, request.keep_alive),
        },
        Resolved::BadRequest => write_plain(out, 400, request.head_only, request.keep_alive),
    }
}

fn serve(server: &Server, stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_nodelay(true)?;
    let mut out = stream.try_clone()?;
    let mut reader = BufReader::with_capacity(2048, stream);
    loop {
        let parsed = read_request(&mut reader);
        // Counted before the flag is read: the signal thread either sees
        // this request or this request sees the flag.
        server.busy.fetch_add(1, Ordering::SeqCst);
        if server.stopping.load(Ordering::SeqCst) {
            server.busy.fetch_sub(1, Ordering::SeqCst);
            break;
        }
        let (result, again) = match parsed {
            Parsed::Request(request) => (respond(server, &mut out, &request), request.keep_alive),
            Parsed::Bad(status) => (write_plain(&mut out, status, false, false), false),
            Parsed::Closed => (Ok(()), false),
        };
        server.busy.fetch_sub(1, Ordering::SeqCst);
        if result.is_err() || !again {
            break;
        }
    }
    let _ = out.shutdown(Shutdown::Both);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn site() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let root = tmp.path().join("srv");
        let write = |path: &str, text: &str| {
            let path = tmp.path().join(path);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
            }
            std::fs::write(path, text).unwrap_or_else(|e| panic!("{e}"));
        };
        write("srv/index.html", "<h1>home</h1>");
        write("srv/assets/app.js", "console.log(1)");
        write("srv/docs/index.html", "docs");
        write("srv/empty/.keep", "");
        write("srv/my file.txt", "spaced");
        write("srv/.env", "SECRET=1");
        write("srv/.well-known/security.txt", "contact");
        write("secret.txt", "outside");
        symlink(tmp.path().join("secret.txt"), root.join("leak.txt")).unwrap_or_else(|e| panic!("{e}"));
        symlink(tmp.path(), root.join("up")).unwrap_or_else(|e| panic!("{e}"));
        symlink(root.join("assets/app.js"), root.join("alias.js")).unwrap_or_else(|e| panic!("{e}"));
        let root = root.canonicalize().unwrap_or_else(|e| panic!("{e}"));
        (tmp, root)
    }

    #[test]
    fn files_and_directories() {
        let (_tmp, root) = site();
        let file = |p: &str| Resolved::File(root.join(p));
        assert_eq!(resolve(&root, "/", false), file("index.html"));
        assert_eq!(resolve(&root, "/index.html", false), file("index.html"));
        assert_eq!(resolve(&root, "/assets/app.js?v=3", false), file("assets/app.js"));
        assert_eq!(resolve(&root, "/docs/", false), file("docs/index.html"));
        assert_eq!(resolve(&root, "//docs/./", false), file("docs/index.html"));
        assert_eq!(resolve(&root, "/my%20file.txt", false), file("my file.txt"));
        assert_eq!(resolve(&root, "/.well-known/security.txt", false), file(".well-known/security.txt"));
        // A link to a file inside the root is fine.
        assert_eq!(resolve(&root, "/alias.js", false), file("assets/app.js"));
        // A directory without the slash redirects to itself with it.
        assert_eq!(resolve(&root, "/docs", false), Resolved::Redirect("/docs/".into()));
        assert_eq!(resolve(&root, "/docs?a=1", false), Resolved::Redirect("/docs/?a=1".into()));
        // No listing: a directory without index.html is not found.
        assert_eq!(resolve(&root, "/assets/", false), Resolved::NotFound);
        assert_eq!(resolve(&root, "/empty/", false), Resolved::NotFound);
        assert_eq!(resolve(&root, "/missing.html", false), Resolved::NotFound);
        // A file is not a directory.
        assert_eq!(resolve(&root, "/index.html/", false), Resolved::NotFound);
    }

    #[test]
    fn nothing_outside_the_root_is_served() {
        let (_tmp, root) = site();
        for target in [
            "/../secret.txt",
            "/..",
            "/assets/../../secret.txt",
            "/%2e%2e/secret.txt",
            "/%2E%2E/%2E%2E/etc/passwd",
            "/assets/..%2f..%2fsecret.txt",
            "/..%5csecret.txt",
            "/a%00b",
            "/%zz",
            "/%",
            "/%ff",
            "secret.txt",
            "http://example.com/",
            "",
        ] {
            assert_eq!(resolve(&root, target, true), Resolved::BadRequest, "{target}");
        }
        for target in
            ["/leak.txt", "/up/secret.txt", "/up/", "/up", "/.env", "/.git/config", "/docs/.htpasswd", "/etc/passwd"]
        {
            assert_eq!(resolve(&root, target, false), Resolved::NotFound, "{target}");
        }
        // A redirect never leaves the site.
        assert_eq!(resolve(&root, "//docs", false), Resolved::Redirect("/docs/".into()));
        assert_eq!(resolve(&root, "/%2F%2Fexample.com/..%2F", false), Resolved::BadRequest);
    }

    #[test]
    fn spa_fallback_is_opt_in_and_only_for_routes() {
        let (_tmp, root) = site();
        assert_eq!(resolve(&root, "/dashboard/settings", false), Resolved::NotFound);
        assert_eq!(resolve(&root, "/dashboard/settings", true), Resolved::File(root.join("index.html")));
        // A missing asset stays a 404, and a link out of the root stays hidden.
        assert_eq!(resolve(&root, "/assets/missing.js", true), Resolved::NotFound);
        assert_eq!(resolve(&root, "/.env", true), Resolved::NotFound);
        // The page that says itself that it is for every route.
        std::fs::write(root.join("200.html"), "routes").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(resolve(&root, "/dashboard/settings", false), Resolved::File(root.join("200.html")));
        assert_eq!(resolve(&root, "/dashboard/settings", true), Resolved::File(root.join("index.html")));
    }

    #[test]
    fn a_page_is_found_without_its_extension() {
        let (tmp, root) = site();
        std::fs::write(root.join("about.html"), "about").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("docs/intro.html"), "intro").unwrap_or_else(|e| panic!("{e}"));
        symlink(tmp.path().join("secret.txt"), root.join("leak.html")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(resolve(&root, "/about", false), Resolved::File(root.join("about.html")));
        assert_eq!(resolve(&root, "/docs/intro?a=1", true), Resolved::File(root.join("docs/intro.html")));
        assert_eq!(resolve(&root, "/leak", false), Resolved::NotFound);
        // The folder is before the page of its name, and a page is no folder.
        std::fs::write(root.join("docs.html"), "page").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(resolve(&root, "/docs", false), Resolved::Redirect("/docs/".into()));
        assert_eq!(resolve(&root, "/about/", false), Resolved::NotFound);
        assert_eq!(resolve(&root, "/about.html/x", false), Resolved::NotFound);
    }

    #[test]
    fn names_that_change_with_their_content() {
        for name in [
            "assets/index-DZ1oiS2b.js",
            "assets/index-Bk_U-Xwz.css",
            "assets/js/main.1a2b3c4d.js",
            "static/js/main.8a2b3c4d.js",
            "static/js/787.28cb0dcd.chunk.js",
            "_astro/hoisted.js",
            "_app/immutable/entry/start.x.js",
            "_next/static/chunks/main.js",
        ] {
            assert!(never_changes(name), "{name}");
        }
        for name in [
            "index.html",
            "assets/app.js",
            "assets/theme-dark2024.css",
            "assets/logo-original.css",
            "assets/index-DZ1oiS2b.html",
            "_nuxt/builds/latest.json",
            "js/index-DZ1oiS2b.js",
            "assets/jquery-3.7.1.min.js",
            "assets/caf\u{e9}-1.js",
            "service-worker.js",
        ] {
            assert!(!never_changes(name), "{name}");
        }
    }

    #[test]
    fn parts_of_a_file() {
        assert_eq!(part(None, 10), Ok(None));
        assert_eq!(part(Some("bytes=0-3"), 10), Ok(Some((0, 4))));
        assert_eq!(part(Some("bytes=4-"), 10), Ok(Some((4, 6))));
        assert_eq!(part(Some("bytes=4-99"), 10), Ok(Some((4, 6))));
        assert_eq!(part(Some("bytes=-3"), 10), Ok(Some((7, 3))));
        assert_eq!(part(Some("bytes=-99"), 10), Ok(Some((0, 10))));
        for whole in ["bytes=0-1,4-5", "bytes=5-2", "bytes=a-b", "bytes=-", "bytes", "lines=0-3", "bytes=1-x"] {
            assert_eq!(part(Some(whole), 10), Ok(None), "{whole}");
        }
        assert_eq!(part(Some("bytes=10-"), 10), Err(()));
        assert_eq!(part(Some("bytes=-0"), 10), Err(()));
        assert_eq!(part(Some("bytes=0-0"), 0), Err(()));
    }

    #[test]
    fn who_takes_gzip() {
        for yes in ["gzip", "gzip, deflate, br", "br;q=1.0, GZIP;q=0.8"] {
            assert!(takes_gzip(yes), "{yes}");
        }
        for no in ["", "br", "gzip;q=0", "gzip;q=0.000", "*"] {
            assert!(!takes_gzip(no), "{no}");
        }
    }

    #[test]
    fn content_types() {
        for (name, expected) in [
            ("index.html", "text/html; charset=utf-8"),
            ("a/b/STYLE.CSS", "text/css; charset=utf-8"),
            ("app.js", "text/javascript; charset=utf-8"),
            ("chunk.mjs", "text/javascript; charset=utf-8"),
            ("data.json", "application/json"),
            ("logo.svg", "image/svg+xml"),
            ("photo.JPG", "image/jpeg"),
            ("pic.png", "image/png"),
            ("font.woff2", "font/woff2"),
            ("mod.wasm", "application/wasm"),
            ("favicon.ico", "image/x-icon"),
            ("site.webmanifest", "application/manifest+json"),
            ("README", "application/octet-stream"),
            ("archive.unknown", "application/octet-stream"),
        ] {
            assert_eq!(content_type(Path::new(name)), expected, "{name}");
        }
    }

    #[test]
    fn dates() {
        assert_eq!(http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(UNIX_EPOCH + Duration::from_secs(784_111_777)), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(http_date(UNIX_EPOCH + Duration::from_secs(1_709_164_800)), "Thu, 29 Feb 2024 00:00:00 GMT");
        assert_eq!(http_date(UNIX_EPOCH + Duration::from_secs(1_798_761_599)), "Thu, 31 Dec 2026 23:59:59 GMT");
    }

    fn start(spa: bool) -> (tempfile::TempDir, std::net::SocketAddr) {
        let (tmp, root) = site();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap_or_else(|e| panic!("{e}"));
        let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let server = Arc::new(Server {
            root,
            spa,
            active: Slots::default(),
            busy: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        });
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let server = server.clone();
                std::thread::spawn(move || serve(&server, stream));
            }
        });
        (tmp, addr)
    }

    /// Sends raw bytes and returns everything the server answers.
    fn exchange(addr: std::net::SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("{e}"));
        stream.write_all(request.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        answer
    }

    fn get(addr: std::net::SocketAddr, target: &str) -> String {
        exchange(addr, &format!("GET {target} HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n"))
    }

    #[test]
    fn serves_over_http() {
        let (_tmp, addr) = start(false);
        let home = get(addr, "/");
        assert!(home.starts_with("HTTP/1.1 200 OK\r\n"), "{home}");
        assert!(home.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert!(home.contains("Content-Length: 13\r\n") && home.ends_with("\r\n\r\n<h1>home</h1>"));
        assert!(home.contains("X-Content-Type-Options: nosniff\r\n") && home.contains("Last-Modified: "));
        let js = get(addr, "/assets/app.js");
        assert!(js.contains("Content-Type: text/javascript; charset=utf-8\r\n") && js.ends_with("console.log(1)"));

        let head = exchange(addr, "HEAD /docs/ HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n") && head.contains("Content-Length: 4\r\n"));
        assert!(head.ends_with("\r\n\r\n"), "a HEAD answer has no body: {head}");

        let redirect = get(addr, "/docs");
        assert!(redirect.starts_with("HTTP/1.1 301 ") && redirect.contains("Location: /docs/\r\n"), "{redirect}");
        assert!(get(addr, "/assets/").starts_with("HTTP/1.1 404 "), "no directory listing");
        assert!(get(addr, "/../secret.txt").starts_with("HTTP/1.1 400 "));
        assert!(get(addr, "/leak.txt").starts_with("HTTP/1.1 404 "));
        assert!(!get(addr, "/up/secret.txt").contains("outside"));
        assert!(!get(addr, "/.env").contains("SECRET"));

        let post = exchange(addr, "POST / HTTP/1.1\r\nHost: site\r\nContent-Length: 0\r\n\r\n");
        assert!(post.starts_with("HTTP/1.1 405 ") && post.contains("Allow: GET, HEAD\r\n"), "{post}");
        assert!(exchange(addr, "GET / HTTP/2.0\r\n\r\n").starts_with("HTTP/1.1 505 "));
        assert!(exchange(addr, "nonsense\r\n\r\n").starts_with("HTTP/1.1 400 "));
        let long = format!("GET / HTTP/1.1\r\nX-Long: {}\r\n\r\n", "a".repeat(MAX_HEAD_BYTES));
        assert!(exchange(addr, &long).starts_with("HTTP/1.1 431 "));
    }

    fn ask(addr: std::net::SocketAddr, target: &str, headers: &str) -> String {
        exchange(addr, &format!("GET {target} HTTP/1.1\r\nHost: site\r\nConnection: close\r\n{headers}\r\n"))
    }

    fn header(answer: &str, name: &str) -> Option<String> {
        let line = answer.lines().find_map(|line| line.strip_prefix(&format!("{name}: ")))?;
        Some(line.trim_end().to_owned())
    }

    #[test]
    fn a_browser_asks_whether_a_file_is_still_the_same() {
        let (tmp, addr) = start(false);
        let first = get(addr, "/assets/app.js");
        assert_eq!(header(&first, "Cache-Control").as_deref(), Some("public, max-age=0, must-revalidate"));
        let (tag, date) = (header(&first, "ETag").unwrap(), header(&first, "Last-Modified").unwrap());
        for headers in [
            format!("If-None-Match: {tag}\r\n"),
            format!("If-None-Match: \"other\", W/{tag}\r\n"),
            format!("If-Modified-Since: {date}\r\n"),
        ] {
            let again = ask(addr, "/assets/app.js", &headers);
            assert!(again.starts_with("HTTP/1.1 304 Not Modified\r\n") && again.ends_with("\r\n\r\n"), "{again}");
        }
        let later = "If-Modified-Since: Thu, 31 Dec 2099 23:59:59 GMT\r\n";
        assert!(ask(addr, "/assets/app.js", later).starts_with("HTTP/1.1 200 "), "only the same date is the same file");
        let other = format!("If-None-Match: \"other\"\r\nIf-Modified-Since: {date}\r\n");
        assert!(ask(addr, "/assets/app.js", &other).starts_with("HTTP/1.1 200 "), "the tag goes before the date");
        std::fs::write(tmp.path().join("srv/assets/index-DZ1oiS2b.js"), "1").unwrap();
        let fixed = get(addr, "/assets/index-DZ1oiS2b.js");
        assert_eq!(header(&fixed, "Cache-Control").as_deref(), Some("public, max-age=31536000, immutable"));
    }

    #[test]
    fn a_player_asks_for_a_part() {
        let (_tmp, addr) = start(false);
        let whole = get(addr, "/assets/app.js");
        assert_eq!(header(&whole, "Accept-Ranges").as_deref(), Some("bytes"));
        let first = ask(addr, "/assets/app.js", "Range: bytes=0-6\r\n");
        assert!(first.starts_with("HTTP/1.1 206 Partial Content\r\n") && first.ends_with("\r\n\r\nconsole"), "{first}");
        assert_eq!(header(&first, "Content-Range").as_deref(), Some("bytes 0-6/14"));
        assert_eq!(header(&first, "Content-Length").as_deref(), Some("7"));
        assert!(ask(addr, "/assets/app.js", "Range: bytes=-3\r\n").ends_with("\r\n\r\n(1)"));
        let beyond = ask(addr, "/assets/app.js", "Range: bytes=14-\r\n");
        assert!(beyond.starts_with("HTTP/1.1 416 ") && beyond.contains("Content-Range: bytes */14\r\n"), "{beyond}");
        let changed = ask(addr, "/assets/app.js", "Range: bytes=0-6\r\nIf-Range: \"old\"\r\n");
        assert!(changed.starts_with("HTTP/1.1 200 ") && changed.ends_with("console.log(1)"), "{changed}");
    }

    #[test]
    fn the_packed_file_goes_to_who_takes_it() {
        let (tmp, addr) = start(false);
        let srv = tmp.path().join("srv");
        std::fs::write(srv.join("assets/app.js.gz"), "small").unwrap();
        let small = ask(addr, "/assets/app.js", "Accept-Encoding: gzip, br\r\n");
        assert!(small.contains("Content-Encoding: gzip\r\n") && small.ends_with("\r\n\r\nsmall"), "{small}");
        assert!(small.contains("Content-Type: text/javascript; charset=utf-8\r\n"));
        let plain = get(addr, "/assets/app.js");
        assert!(!plain.contains("Content-Encoding") && plain.ends_with("console.log(1)"), "{plain}");
        for answer in [&small, &plain] {
            assert_eq!(header(answer, "Vary").as_deref(), Some("Accept-Encoding"));
        }
        assert_ne!(header(&small, "ETag"), header(&plain, "ETag"));
        // A part is of the file as it is, and a packed file that lies outside is none.
        assert!(ask(addr, "/assets/app.js", "Accept-Encoding: gzip\r\nRange: bytes=0-6\r\n").ends_with("console"));
        symlink(tmp.path().join("secret.txt"), srv.join("index.html.gz")).unwrap();
        assert!(ask(addr, "/", "Accept-Encoding: gzip\r\n").ends_with("<h1>home</h1>"));
    }

    #[test]
    fn a_site_has_its_own_page_for_what_is_missing() {
        let (tmp, addr) = start(false);
        std::fs::write(tmp.path().join("srv/404.html"), "nothing here").unwrap();
        let missing = get(addr, "/no/such/page");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\n") && missing.ends_with("nothing here"), "{missing}");
        assert!(missing.contains("Content-Type: text/html; charset=utf-8\r\n"));
        let tag = header(&missing, "ETag").unwrap();
        assert!(ask(addr, "/no/such/page", &format!("If-None-Match: {tag}\r\n")).starts_with("HTTP/1.1 404 "));
    }

    #[test]
    fn keeps_connections_alive_between_requests() {
        let (_tmp, addr) = start(true);
        let two = "GET /assets/app.js HTTP/1.1\r\nHost: site\r\n\r\nGET /some/route HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n";
        let answer = exchange(addr, two);
        assert_eq!(answer.matches("HTTP/1.1 200 OK").count(), 2, "{answer}");
        assert!(answer.contains("Connection: keep-alive\r\n") && answer.ends_with("<h1>home</h1>"));
        // HTTP/1.0 closes after one answer.
        let old = exchange(addr, "GET / HTTP/1.0\r\n\r\n");
        assert!(old.contains("Connection: close\r\n") && old.ends_with("<h1>home</h1>"));
    }
}
