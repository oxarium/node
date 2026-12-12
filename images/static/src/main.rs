//! `oxarium-static`: the file server of static services.
//!
//! Serves the files under `/srv` on `$PORT` (default 8080) and nothing
//! else: `GET` and `HEAD`, a content type by file extension, `index.html`
//! for a directory, no directory listing, no file outside the root (also
//! not through a symbolic link), no dot-files. It runs as a non-root user
//! on a read-only root filesystem, needs no writable path, and ends at
//! once on `SIGTERM` (after the responses in flight), so that putting a
//! static site to sleep takes no time.
//!
//! Environment:
//! * `PORT`: the port to listen on (default 8080).
//! * `OXARIUM_STATIC_ROOT`: the directory to serve (default `/srv`).
//! * `OXARIUM_STATIC_SPA=1`: a path that names no file and has no
//!   extension gets `/index.html` (client-side routing). Off by default.
//!
//! One small thread per connection (at most [`MAX_CONNECTIONS`]); files are
//! streamed in 16 KiB pieces, so memory does not grow with file size.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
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

struct Request {
    head_only: bool,
    target: String,
    keep_alive: bool,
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
    Parsed::Request(Request { head_only, target, keep_alive })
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
        _ => {
            let has_extension = relative.extension().is_some();
            if spa && !has_extension {
                match inside(&root.join("index.html")) {
                    Some(index) if index.is_file() => Resolved::File(index),
                    _ => Resolved::NotFound,
                }
            } else {
                Resolved::NotFound
            }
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

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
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

fn respond(server: &Server, out: &mut impl Write, request: &Request) -> io::Result<()> {
    match resolve(&server.root, &request.target, server.spa) {
        Resolved::File(path) => {
            let opened = File::open(&path).and_then(|f| f.metadata().map(|m| (f, m)));
            let Ok((mut file, meta)) = opened else {
                return write_plain(out, 404, request.head_only, request.keep_alive);
            };
            let modified = meta.modified().map(http_date).unwrap_or_default();
            let mut headers = vec![("Content-Type", content_type(&path))];
            if !modified.is_empty() {
                headers.push(("Last-Modified", &modified));
            }
            write_head(out, 200, &headers, meta.len(), request.keep_alive)?;
            if !request.head_only {
                // Exactly the announced length, also if the file changes.
                let mut left = meta.len();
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
        Resolved::Redirect(location) => {
            write_head(out, 301, &[("Location", &location)], 0, request.keep_alive)?;
            out.flush()
        }
        Resolved::NotFound => write_plain(out, 404, request.head_only, request.keep_alive),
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
