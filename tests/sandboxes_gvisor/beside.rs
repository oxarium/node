//! What an app, its neighbours and the console notice while five sandboxes beside them do the worst they can: each of
//! the five alone, and all together, by how they are held.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use oxarium_node::runtime::RuntimeDriver as _;
use serde_json::{Map, Value, json};

use super::node::{MIB, Node, app, id, ok, tcp};
use super::{Away, PYTHON, close, command, sandbox};

/// An app with a small page that is made anew for each visitor.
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
    // As many processes and threads as there may be, and always new ones.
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
    // A disk that is full, and written again.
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
    // Every port, and connections to everywhere.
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
/// Something small a hundred times a second: how late it begins, and how long it takes.
const TICKS: &str = "\
import json, sys, time
until = time.perf_counter() + float(sys.argv[1])
late, work, due = [], [], 0
while due < until:
    due = time.perf_counter() + 0.01
    time.sleep(0.01)
    began = time.perf_counter()
    n = 0
    for i in range(15000):
        n += i
    work.append(time.perf_counter() - began)
    late.append(began - due)
def at(all, share):
    return round(sorted(all)[int((len(all) - 1) * share)] * 1000, 3)
print('SEEN', json.dumps({f'{name} p{int(share * 100)}': at(all, share)
                          for name, all in (('late', late), ('work', work)) for share in (0.5, 0.95, 0.99)}))
";
/// What a database does when it commits: at the end of a file that grows, or in a file that it uses again and again.
const COMMITS: &str = "\
import json, os, sys, time
until, again = time.perf_counter() + float(sys.argv[1]), sys.argv[2] == 'again'
place = '/var/tmp/oxa-' + sys.argv[2]
file = os.open(place, os.O_WRONLY | (0 if again else os.O_CREAT | os.O_TRUNC), 0o600)
took, at = [], 0
while time.perf_counter() < until:
    if again:
        os.lseek(file, at, 0)
        at = (at + 8192) % (16 << 20)
    began = time.perf_counter()
    os.write(file, b'x' * 8192)
    os.fdatasync(file)
    took.append(time.perf_counter() - began)
    time.sleep(0.02)
took.sort()
print('SEEN', json.dumps({f'p{int(share * 100)}': round(took[int((len(took) - 1) * share)] * 1000, 3)
                          for share in (0.5, 0.95, 0.99, 1)}))
";
/// The one that does nothing bad.
const GOOD: u8 = 1;
const APP: u8 = 9;
const ROOT: &str = "/sys/fs/cgroup";
const TOGETHER: &str = "/sys/fs/cgroup/oxarium/sandboxes";
/// So long somebody visits the app, in each of the two ways.
const VISITS: Duration = Duration::from_secs(5);
const ROUNDS: usize = 3;

fn read(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path).unwrap_or_default().trim().to_owned()
}

/// The number of the disk that has this on it, as the kernel's files name it.
fn disk_of(path: &Path) -> String {
    let device = ok(std::fs::metadata(path), "a folder").dev();
    let (major, minor) = (nix::sys::stat::major(device), nix::sys::stat::minor(device));
    let its = ok(Path::new(&format!("/sys/dev/block/{major}:{minor}")).canonicalize(), "a disk");
    let whole = if its.join("partition").exists() { its.parent().map(Path::to_path_buf) } else { Some(its) };
    read(whole.unwrap_or_default().join("dev"))
}

/// Asks an app for its page over one connection, waits for so long after each answer, and says how long each took.
fn visitor(place: &str, until: Instant, pause: Duration) -> Vec<Duration> {
    let stream = ok(TcpStream::connect(place), place);
    ok(stream.set_nodelay(true), place);
    let (mut to, mut from) = (ok(stream.try_clone(), place), BufReader::new(stream));
    let mut took = Vec::new();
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
        thread::sleep(pause);
    }
    took
}

/// How long so many visitors at once had to wait for each answer, the shortest first.
fn visits(place: &str, visitors: usize, pause: Duration) -> Vec<Duration> {
    let until = Instant::now() + VISITS;
    let mut took: Vec<_> = thread::scope(|scope| {
        let each: Vec<_> = (0..visitors).map(|_| scope.spawn(|| visitor(place, until, pause))).collect();
        each.into_iter().flat_map(|one| one.join().unwrap_or_else(|_| panic!("no visitor"))).collect()
    });
    took.sort_unstable();
    took
}

/// In milliseconds, of a list with the shortest first.
fn at(took: &[Duration], share: f64) -> f64 {
    took[((took.len() - 1) as f64 * share) as usize].as_secs_f64() * 1000.0
}

fn median(mut numbers: Vec<f64>) -> f64 {
    numbers.sort_unstable_by(f64::total_cmp);
    numbers[numbers.len() / 2]
}

/// The measurement starts this test in a process of its own, which has the place of a router.
#[test]
#[ignore = "the visitors of the measurement below"]
fn the_visitors() {
    let Ok(place) = std::env::var("OXA_TEST_VISITS") else { return };
    // One after the other, as fast as the app answers.
    let busy = visits(&place, 4, Duration::ZERO);
    // Now and then, as most apps are visited: it sleeps in between.
    let calm = visits(&place, 2, Duration::from_millis(20));
    let seen = json!({
        "answers a second": busy.len() as f64 / VISITS.as_secs_f64(),
        "busy p50": at(&busy, 0.5), "busy p95": at(&busy, 0.95), "busy p99": at(&busy, 0.99),
        "calm p50": at(&calm, 0.5), "calm p95": at(&calm, 0.95), "calm p99": at(&calm, 0.99),
    });
    println!("\nSEEN {seen}");
}

/// Starts a program in a cgroup of its own with this share of the processors.
fn start_in(group: &str, weight: u32, words: &[&str], place: &str) -> Child {
    let dir = Path::new(ROOT).join(group);
    ok(std::fs::create_dir_all(&dir), group);
    ok(std::fs::write(dir.join("cpu.weight"), weight.to_string()), group);
    let enters = format!("echo $$ > {}/cgroup.procs && exec \"$@\"", dir.display());
    let mut program = Command::new("sh");
    program.args(["-c", &enters, "sh"]).args(words).env("OXA_TEST_VISITS", place);
    ok(program.stdin(Stdio::null()).stdout(Stdio::piped()).spawn(), group)
}

/// What was seen, by name.
type Seen = Vec<(String, f64)>;

/// What a program has seen, when it is through.
fn seen_by(name: &str, program: Child) -> Seen {
    let said = ok(program.wait_with_output(), name);
    let said = String::from_utf8_lossy(&said.stdout).into_owned();
    let line = said.lines().find_map(|line| line.strip_prefix("SEEN ")).unwrap_or_else(|| panic!("{name}: {said}"));
    let seen: Map<String, Value> = ok(serde_json::from_str(line), name);
    seen.into_iter().map(|(what, number)| (format!("{name}: {what}"), number.as_f64().unwrap_or(f64::NAN))).collect()
}

/// The seconds that went, by who had the processors, and those in which somebody in the app waited for one.
fn spent(app: &Path, disk: &str) -> Seen {
    let stat = read("/proc/stat");
    let ticks = stat.lines().next().unwrap_or_default().split_whitespace().skip(1);
    let ticks = ticks.map(|ticks| ticks.parse::<f64>().unwrap_or(f64::NAN) / 100.0);
    let names = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"];
    let mut spent: Seen = names.iter().zip(ticks).map(|(name, s)| (format!("server: {name}, s"), s)).collect();
    let last_number = |text: &str, line: &str| {
        let line = text.lines().find(|one| one.starts_with(line)).unwrap_or_default().to_owned();
        line.rsplit([' ', '=']).next().and_then(|number| number.parse::<f64>().ok()).unwrap_or(f64::NAN) / 1e6
    };
    let had = |dir: &Path| last_number(&read(dir.join("cpu.stat")), "usage_usec");
    spent.push(("server: the sandboxes had, s".to_owned(), had(Path::new(TOGETHER))));
    spent.push(("server: the app had, s".to_owned(), had(app)));
    spent.push(("server: the app waited, s".to_owned(), last_number(&read(app.join("cpu.pressure")), "some")));
    let io = read(Path::new(TOGETHER).join("io.stat"));
    let of_disk = io.lines().find(|line| line.split(' ').next() == Some(disk)).unwrap_or_default();
    for (what, name, one) in [
        ("rbytes=", "read, MB", 1e6),
        ("wbytes=", "wrote, MB", 1e6),
        ("rios=", "read, times", 1.0),
        ("wios=", "wrote, times", 1.0),
    ] {
        let number = of_disk.split(' ').find_map(|word| word.strip_prefix(what)?.parse::<f64>().ok());
        spent.push((format!("server: the sandboxes {name}"), number.unwrap_or(0.0) / one));
    }
    spent
}

struct World {
    node: Node,
    /// The app's address, and its cgroup.
    place: String,
    app: PathBuf,
    disk: String,
    next: u8,
}

impl World {
    /// An order that nobody has given before.
    fn order(&mut self, n: u8, words: &[&str], timeout_s: u64) -> Value {
        self.next += 1;
        command(self.next, words, &json!({ "instance_id": id("aaaa", n), "timeout_s": timeout_s }))
    }

    fn told(&self, order: &Value) -> Option<Value> {
        self.node.cp.node(&self.node.id)?.operation_results.get(order["id"].as_str()?).cloned()
    }

    /// What is seen while these do what they can.
    async fn look(&mut self, bad: &[usize]) -> Seen {
        let seconds = VISITS.as_secs() * 2;
        let mut orders = Vec::new();
        for n in bad {
            orders.push(self.order(GOOD + 1 + *n as u8, &["python3", "-c", BAD[*n].2], seconds + 6));
        }
        if !orders.is_empty() {
            self.node.cp.set_operations(&self.node.id, orders.clone());
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        let (before, exe, lasts) =
            (spent(&self.app, &self.disk), ok(std::env::current_exe(), "this program"), seconds.to_string());
        let own = [exe.to_str().unwrap_or_default(), "--exact", "beside::the_visitors", "--ignored", "--nocapture"];
        let ticks = ["python3", "-I", "-c", TICKS, &lasts];
        let programs = [
            ("the app", start_in("oxarium/visitors", 2000, &own, &self.place)),
            ("another app", start_in("oxarium/ticks", 200, &ticks, "")),
            ("the console", start_in("console-ticks", 100, &ticks, "")),
            ("a commit", start_in("oxarium/commits", 200, &["python3", "-I", "-c", COMMITS, &lasts, "more"], "")),
            ("the same place", start_in("oxarium/again", 200, &["python3", "-I", "-c", COMMITS, &lasts, "again"], "")),
        ];
        let all = move || programs.into_iter().flat_map(|(name, program)| seen_by(name, program)).collect::<Seen>();
        let mut seen = ok(tokio::task::spawn_blocking(all).await, "the programs");
        let after = spent(&self.app, &self.disk);
        seen.extend(before.into_iter().zip(after).map(|((name, before), (_, after))| (name, after - before)));

        let probe = self.order(GOOD, &["true"], 60);
        orders.push(probe.clone());
        let began = Instant::now();
        self.node.cp.set_operations(&self.node.id, orders.clone());
        while self.told(&probe).is_none() {
            assert!(began.elapsed() < Duration::from_secs(60), "the good one does not answer");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        seen.push(("a command in the good one".to_owned(), began.elapsed().as_secs_f64() * 1000.0));
        for order in &orders[..bad.len()] {
            let end = self.node.until("it stops", 90, || self.told(order)).await;
            if end["message"] != "timed_out" {
                println!("NOT bad until its end: {end} of {}", order["params"]["instance_id"]);
            }
        }
        seen
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, cgroup v2, containerd, runsc, CNI plugins and nft: CI runs it as root"]
async fn an_app_beside_five_bad_sandboxes_answers_as_before() {
    let _away = Away::new();
    let node = Node::start().await;
    node.cp.set_sandboxes_memory(&node.id, Some(3072 * MIB));
    let web = json!({ "command": ["python3", "-c", PAGE], "ports": tcp(8000) });
    let network = json!({ "internet": true, "connections": 512, "connections_per_s": 100 });
    ok(std::fs::write("/var/tmp/oxa-again", vec![0; 16 << 20]), "a file for commits");
    let mut all = vec![app(APP, 1, PYTHON, &web), sandbox(GOOD, 1, &json!({ "lifetime_s": 3600 }))];
    all.extend((GOOD + 1..).zip(&BAD).map(|(n, (_, memory, _))| {
        let resources =
            json!({ "cpu_millis": 2000, "memory_bytes": memory * MIB, "disk_bytes": 1024 * MIB, "pids": 512 });
        sandbox(n, 1, &json!({ "resources": resources, "network": network, "lifetime_s": 3600 }))
    }));
    node.set(all);
    let first = node.running(APP, 1, 180).await;
    for n in GOOD..=GOOD + BAD.len() as u8 {
        node.running(n, 1, 180).await;
    }
    let place = format!("{}:8000", first["address"].as_str().unwrap_or_default());
    let its = ok(node.runtime.list().await, "list").into_iter().find(|one| one.key.instance_id == id("aaaa", APP));
    let its = its.and_then(|one| node.runtime.cgroup_dir(&one.container_id)).unwrap_or_else(|| panic!("no cgroup"));
    let cpus = thread::available_parallelism().map_or(1, usize::from);
    let disk = disk_of(&node.config.state_dir);
    let of = ["cpuset.cpus.effective", "cpu.weight", "io.max"].map(|file| read(Path::new(TOGETHER).join(file)));
    println!("{cpus} processors, theirs: {of:?}, the disk {disk}, the app in {}", its.display());
    let mut world = World { node, place, app: its, disk, next: 20 };
    let mut looks: Vec<(&str, Vec<usize>, Vec<Seen>)> = vec![("nobody", Vec::new(), Vec::new())];
    looks.extend(BAD.iter().enumerate().map(|(n, (what, ..))| (*what, vec![n], Vec::new())));
    looks.push(("all five", (0..BAD.len()).collect(), Vec::new()));
    for round in 0..ROUNDS {
        let mut order: Vec<usize> = (0..looks.len()).collect();
        order.rotate_left(round * looks.len() / ROUNDS);
        for n in order {
            let bad = looks[n].1.clone();
            let seen = world.look(&bad).await;
            looks[n].2.push(seen);
        }
    }
    let names: Vec<String> = looks[0].2[0].iter().map(|(name, _)| name.clone()).collect();
    for (n, name) in names.iter().enumerate() {
        println!("== {name}");
        let quiet = median(looks[0].2.iter().map(|seen| seen[n].1).collect());
        for (who, _, seen) in &looks {
            let each: Vec<f64> = seen.iter().map(|seen| seen[n].1).collect();
            let rounds = each.iter().map(|number| format!("{number:.2}")).collect::<Vec<_>>().join(" ");
            let middle = median(each);
            println!("RESULT {name} | {who} | {middle:.2} | {:+.0} % | {rounds}", (middle / quiet - 1.0) * 100.0);
        }
    }

    let last = world.node.running(APP, 1, 10).await;
    assert_eq!(first["started_at"], last["started_at"], "the app has ended");
    for group in ["oxarium/visitors", "oxarium/ticks", "oxarium/commits", "oxarium/again", "console-ticks"] {
        ok(std::fs::remove_dir(Path::new(ROOT).join(group)), group);
    }
    for file in ["/var/tmp/oxa-again", "/var/tmp/oxa-more"] {
        ok(std::fs::remove_file(file), file);
    }
    close(world.node).await;
}
