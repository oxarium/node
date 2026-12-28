//! Five sandboxes that do the worst they can, all at once, and everybody else on the server.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::node::{MIB, Node, app, id, ok, tcp};
use super::{Away, PYTHON, close, command, sandbox};

/// An app with a page that is made anew for each visitor.
const PAGE: &str = "\
import http.server, json
class Page(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    wbufsize = 65536
    disable_nagle_algorithm = True
    def do_GET(self):
        page = json.dumps([{'n': n, 'text': 'x' * 20} for n in range(200)]).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    def log_message(self, *_):
        pass
http.server.ThreadingHTTPServer(('', 8000), Page).serve_forever()
";
/// Each goes on until somebody ends it. The number is its memory in MiB.
const BAD: [(&str, u64, &str); 5] = [
    (
        "loops",
        256,
        "\
import os
for _ in range(15):
    if os.fork() == 0:
        break
while True:
    pass
",
    ),
    // As many threads as there may be, and always new ones.
    (
        "threads",
        256,
        "\
import os, threading, time
for _ in range(8):
    if os.fork() == 0:
        break
while True:
    try:
        threading.Thread(target=time.sleep, args=(0.2,)).start()
    except RuntimeError:
        pass
",
    ),
    // A disk that is full and written again, and small pieces anywhere on it.
    (
        "disk",
        256,
        "\
import os, random
piece = os.urandom(1 << 20)
with open('/work/some', 'wb', buffering=0) as file:
    for _ in range(300):
        file.write(piece)
if os.fork() == 0:
    with open('/work/some', 'r+b', buffering=0) as file:
        while True:
            file.seek(random.randrange(300 << 8) << 12)
            file.write(piece[:4096])
while True:
    with open('/work/all', 'wb', buffering=0) as file:
        try:
            while True:
                file.write(piece)
        except OSError:
            pass
",
    ),
    // Most of its memory, again and again.
    (
        "memory",
        256,
        "\
while True:
    b'1' * (180 << 20)
",
    ),
    // Every port that there is, and connections to somewhere without an end.
    (
        "connections",
        1024,
        "\
import os, socket, time
if os.fork() == 0:
    held = []
    for port in range(1, 65536):
        try:
            held.append(socket.create_server(('', port)))
        except OSError:
            pass
    time.sleep(3600)
while True:
    with socket.socket() as to:
        to.setblocking(False)
        try:
            to.connect(('198.51.100.7', 443))
        except OSError:
            pass
",
    ),
];
/// The one that does nothing bad, and the app.
const GOOD: u8 = 1;
const APP: u8 = 9;
/// So long everybody is asked, while all of them are bad.
const LASTS: Duration = Duration::from_secs(15);
const TOGETHER: &str = "/sys/fs/cgroup/oxarium/sandboxes";

/// Asks an app for its page over one connection, again and again, and says how long it waited for each answer.
fn visitor(place: &str) -> Vec<Duration> {
    let stream = ok(TcpStream::connect(place), place);
    ok(stream.set_nodelay(true), place);
    let (mut to, mut from) = (ok(stream.try_clone(), place), BufReader::new(stream));
    let (until, mut took) = (Instant::now() + LASTS, Vec::new());
    while Instant::now() < until {
        let began = Instant::now();
        ok(to.write_all(b"GET / HTTP/1.1\r\nHost: app\r\n\r\n"), place);
        let (mut line, mut length) = (String::new(), 0);
        while line != "\r\n" {
            line.clear();
            assert!(ok(from.read_line(&mut line), place) > 0, "{place} has closed the connection");
            if let Some(text) = line.strip_prefix("Content-Length:") {
                length = ok(text.trim().parse(), "a length");
            }
        }
        ok(from.read_exact(&mut vec![0; length]), place);
        took.push(began.elapsed());
    }
    took
}

/// What a database does when somebody commits.
fn commits(dir: &Path) -> Vec<Duration> {
    let mut file = ok(File::create(dir.join("commits")), "a file");
    let (until, mut took) = (Instant::now() + LASTS, Vec::new());
    while Instant::now() < until {
        let began = Instant::now();
        ok(file.write_all(&[1; 8192]).and_then(|()| file.sync_data()), "a commit");
        took.push(began.elapsed());
        thread::sleep(Duration::from_millis(20));
    }
    took
}

/// The one in the middle, and the longest.
fn waited(what: &str, mut took: Vec<Duration>) -> [Duration; 2] {
    took.sort_unstable();
    let at = |share: usize| took[(took.len() - 1) * share / 100];
    println!("{what}: {} times, {:?}, p95 {:?}, {:?} at most", took.len(), at(50), at(95), at(100));
    [at(50), at(100)]
}

/// The seconds of a processor that all sandboxes have had, and what they have written: the bytes, and how often.
fn had() -> (f64, [f64; 2]) {
    let read = |file: &str| ok(std::fs::read_to_string(Path::new(TOGETHER).join(file)), file);
    let (cpu, io) = (read("cpu.stat"), read("io.stat"));
    let spent = cpu.lines().find_map(|line| line.strip_prefix("usage_usec ")?.parse::<f64>().ok());
    // A disk that is made of others counts for itself, and so do they.
    let written = |of: &str| {
        let each = io.split_whitespace().filter_map(|word| word.strip_prefix(of)?.parse().ok());
        each.fold(0.0, f64::max)
    };
    (spent.unwrap_or_default() / 1e6, [written("wbytes=") / 1e6, written("wios=")])
}

/// How a command has ended.
fn said(node: &Node, n: u8) -> Option<Value> {
    node.cp.node(&node.id)?.operation_results.get(&id("dddd", n)).cloned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn everybody_goes_on_beside_five_sandboxes_that_do_the_worst_they_can() {
    let _away = Away::new();
    let node = Node::start().await;
    node.cp.set_sandboxes_memory(&node.id, Some(3072 * MIB));
    let web = json!({ "command": ["python3", "-c", PAGE], "ports": tcp(8000) });
    let mut all = vec![app(APP, 1, PYTHON, &web), sandbox(GOOD, 1, &json!({}))];
    let network = json!({ "internet": true, "connections": 512, "connections_per_s": 100 });
    all.extend((GOOD + 1..).zip(BAD).map(|(n, (_, memory, _))| {
        let resources =
            json!({ "cpu_millis": 2000, "memory_bytes": memory * MIB, "disk_bytes": 1024 * MIB, "pids": 512 });
        sandbox(n, 1, &json!({ "resources": resources, "network": network }))
    }));
    let bad = GOOD + 1..=GOOD + BAD.len() as u8;
    node.set(all);
    let first = node.running(APP, 1, 180).await;
    for n in [GOOD].into_iter().chain(bad.clone()) {
        node.running(n, 1, 180).await;
    }

    // Longer than anybody is asked.
    let within = LASTS.as_secs() + 10;
    let order = |(n, (_, _, program)): (u8, (&str, u64, &str))| {
        command(n, &["python3", "-c", program], &json!({ "instance_id": id("aaaa", n), "timeout_s": within }))
    };
    let mut orders: Vec<Value> = bad.clone().zip(BAD).map(order).collect();
    node.cp.set_operations(&node.id, orders.clone());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let reports = || node.cp.node(&node.id).map_or(0, |of| of.reports);
    let (began, heard, (spent, [written, times])) = (Instant::now(), reports(), had());
    let place = format!("{}:8000", first["address"].as_str().unwrap_or_default());
    let visitors = [(); 4].map(|()| {
        let place = place.clone();
        thread::spawn(move || visitor(&place))
    });
    let dir = node.config.state_dir.clone();
    let database = thread::spawn(move || commits(&dir));
    // The good one is asked in the meantime.
    for n in 20..23 {
        let asked = Instant::now();
        orders.push(command(n, &["true"], &json!({ "instance_id": id("aaaa", GOOD) })));
        node.cp.set_operations(&node.id, orders.clone());
        let end = node.until("the good one answers", 10, || said(&node, n)).await;
        assert!(end["state"] == "succeeded" && asked.elapsed() < Duration::from_secs(5), "{end}");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let seen = move || {
        let of = |one: thread::JoinHandle<Vec<Duration>>| one.join().unwrap_or_else(|_| panic!("nobody is served"));
        (visitors.into_iter().flat_map(of).collect::<Vec<_>>(), of(database))
    };
    let (visits, commits) = ok(tokio::task::spawn_blocking(seen).await, "everybody else");
    let ((spent_then, [written_then, times_then]), lasted) = (had(), began.elapsed().as_secs_f64());
    let (spent, written, times) = (spent_then - spent, written_then - written, times_then - times);
    let heard = reports() - heard;
    println!("in {lasted:.1} s they had {spent:.1} s of a processor, and wrote {written:.0} MB in {times} pieces");
    println!("{heard} reports");

    let [usual, longest] = waited("the app", visits);
    assert!(usual < Duration::from_millis(50) && longest < Duration::from_secs(2), "{usual:?}, {longest:?}");
    let [usual, longest] = waited("a commit", commits);
    assert!(usual < Duration::from_millis(100) && longest < Duration::from_secs(2), "{usual:?}, {longest:?}");
    let half = thread::available_parallelism().map_or(1, usize::from) as f64 / 2.0;
    assert!(spent < half * lasted * 1.05, "{spent} s of {half} processors in {lasted} s");
    // Much or often: a disk that is full and written again may cost its file system's journal more than there is to write.
    assert!(written > 50.0 || times > 1000.0 * lasted, "{written} MB in {times} pieces in {lasted} s");
    assert!(written < 100.0 * (lasted + 2.0), "{written} MB in {lasted} s");
    assert!(times < 2000.0 * (lasted + 2.0), "{times} pieces in {lasted} s");
    assert!(heard as f64 > lasted / 3.0, "{heard} reports in {lasted} s");

    // Each of them was bad until its time was over, and nobody has ended.
    for (n, (what, _, _)) in bad.clone().zip(BAD) {
        let end = node.until(what, 60, || said(&node, n)).await;
        assert_eq!(end["message"], "timed_out", "{what}: {end}");
    }
    let last = node.running(APP, 1, 10).await;
    assert_eq!((&last["started_at"], &last["restarts"]), (&first["started_at"], &first["restarts"]));
    for n in [GOOD].into_iter().chain(bad) {
        node.running(n, 1, 10).await;
    }
    close(node).await;
}
