//! Files that go into a sandbox and come out of it: those of a command, and one by itself.

use std::os::unix::fs::PermissionsExt;

use super::commands::{answer, ended, listed_again, order, order_id, problem, run, streamed, with};
use super::*;
use crate::common::{Came, Client};

/// It is in the files, and nowhere else.
const WORD: &str = "what-somebody-has-in-a-file";

/// Something with a file in sandbox 1.
fn file(n: u8, what: &str, path: &str) -> Value {
    order(n, "sandbox.file", json!({ "instance_id": id(1), "do": what, "path": path }))
}

/// What a client gets of a whole file.
fn came(path: &str, bytes: &[u8]) -> Came {
    let said = json!({ "file": { "path": path, "bytes": bytes.len(), "left_out": null } });
    Came { said, bytes: bytes.to_vec(), whole: true }
}

fn left_out(path: &str, bytes: u64) -> Came {
    let said = json!({ "file": { "path": path, "bytes": bytes, "left_out": "too_large" } });
    Came { said, bytes: Vec::new(), whole: true }
}

/// The last word when that was done which was wanted.
fn is_done() -> Option<Value> {
    ended(0).map(|end| with(end, json!({ "exit_code": null })))
}

fn truncated(end: Option<Value>) -> Option<Value> {
    end.map(|end| with(end, json!({ "files_truncated": true })))
}

fn names(folder: &Path) -> Vec<String> {
    let all = fs::read_dir(folder).into_iter().flatten().flatten();
    let mut names: Vec<_> = all.filter_map(|entry| entry.file_name().into_string().ok()).collect();
    names.sort_unstable();
    names
}

impl World {
    /// A place in the folder of a sandbox.
    fn work(&self, sandbox: u8, name: &str) -> PathBuf {
        self.temp.path().join(format!("work-{sandbox}")).join(name)
    }

    /// Lets somebody do something with a file, and says what that one gets and hears at last.
    async fn handles(&self, order: &Value) -> (Vec<Came>, Option<Value>) {
        let mut client = self.client(order).await;
        let end = client.end().await;
        (std::mem::take(&mut client.files), end)
    }

    async fn puts(&self, n: u8, path: &str, bytes: &[u8]) -> Option<Value> {
        let mut client = self.client(&file(n, "put", path)).await;
        client.brings(path, bytes).await;
        client.end().await
    }

    /// So many files are on their way into a sandbox.
    fn drafts(&self, sandbox: u8) -> usize {
        names(&self.work(sandbox, "")).iter().filter(|name| name.starts_with(".oxarium-")).count()
    }

    /// A client whose file has begun to come.
    async fn begins(&self, order: &Value) -> Client {
        let mut client = self.client(order).await;
        client.says(json!({ "file": { "path": "file", "bytes": 8 } })).await;
        client.send(4, b"four").await;
        eventually("it is on its way", WAIT, || (self.drafts(1) == 1).then_some(())).await;
        client
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_goes_into_a_sandbox_and_comes_out_of_it() {
    let world = World::with_running(1).await;
    let all: Vec<u8> = WORD.bytes().cycle().take(3_000_000).collect();
    assert_eq!(world.puts(1, "in/of somebody.bin", &all).await, is_done());
    assert_eq!(answer(&world.end(1).await), json!({}));
    let there = world.work(1, "in/of somebody.bin");
    assert!(ok(fs::read(&there), "the file") == all);
    assert_eq!(ok(fs::metadata(&there), "the file").permissions().mode() & 0o777, 0o644);
    let (files, end) = world.handles(&file(2, "get", "in/of somebody.bin")).await;
    assert!(files == [came("in/of somebody.bin", &all)], "it is another one");
    assert_eq!(end, is_done());

    // Whoever asks does not have to know which of the two is there.
    ok(fs::write(world.work(1, "b"), "12345"), "a file");
    for (n, what) in [(3, "get"), (4, "list")] {
        let (files, end) = world.handles(&file(n, what, ".")).await;
        assert_eq!((files.len(), end), (1, is_done()), "{files:?}");
        assert_eq!((&files[0].said, files[0].whole), (&json!({ "folder": { "path": "." } }), true));
        let mut list: Value = ok(serde_json::from_slice(&files[0].bytes), "a list");
        for entry in list["entries"].as_array_mut().into_iter().flatten() {
            let at = OffsetDateTime::parse(entry["modified_at"].as_str().unwrap_or_default(), &Rfc3339);
            assert!(OffsetDateTime::now_utc() - ok(at, "a time") < Duration::from_secs(120), "{entry}");
            entry["modified_at"] = Value::Null;
        }
        let entry = |name: &str, kind: &str, bytes: u64| json!({ "name": name, "kind": kind, "bytes": bytes, "modified_at": null });
        assert_eq!(
            list,
            json!({ "path": ".", "entries": [entry("b", "file", 5), entry("in", "folder", 0)], "truncated": false })
        );
    }

    for n in [5, 6] {
        assert_eq!(world.handles(&file(n, "delete", "in")).await, (vec![], is_done()));
    }
    assert_eq!(names(&world.work(1, "")), ["b"]);
    assert_eq!(world.handles(&file(7, "get", "in/of somebody.bin")).await, (vec![], problem("not_found")));
    assert_eq!(world.word(7).await, "not_found");
    world.keeps(&[WORD, "of somebody"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_cannot_be_done_with_a_file_has_one_word_and_changes_nothing() {
    const LARGE: u64 = 100 * MIB + 1;
    let world = World::with_running(1).await;
    ok(fs::create_dir(world.work(1, "folder")), "a folder");
    ok(fs::write(world.work(1, "file"), "as it was"), "a file");
    ok(nix::unistd::mkfifo(&world.work(1, "pipe"), nix::sys::stat::Mode::S_IRWXU), "a pipe");
    ok(ok(fs::File::create(world.work(1, "large")), "a file").set_len(LARGE), "a large file");
    for (n, path, word) in [(1, "folder", "not_a_file"), (2, "pipe", "not_a_file"), (3, "file/below", "not_found")] {
        assert_eq!(world.puts(n, path, b"x").await, problem(word), "{path}");
        assert_eq!(world.word(n).await, word);
    }
    for (n, path, word) in [(4, "nothing", "not_found"), (5, "pipe", "not_a_file"), (6, "large", "too_large")] {
        assert_eq!(world.handles(&file(n, "get", path)).await, (vec![], problem(word)), "{path}");
    }

    // One client says that more comes than may, one sends more than it has said, and one leaves in the middle.
    for (n, bytes, word) in [(7, LARGE, "too_large"), (8, 3, "unknown_end")] {
        let mut client = world.client(&file(n, "put", "file")).await;
        client.says(json!({ "file": { "path": "file", "bytes": bytes } })).await;
        client.send(4, b"four").await;
        assert_eq!(client.end().await, problem(word));
    }
    drop(world.begins(&file(9, "put", "file")).await);
    assert_eq!(world.word(9).await, "unknown_end");
    eventually("nothing is left of it", WAIT, || (world.drafts(1) == 0).then_some(())).await;

    let elsewhere = |n: u8, sandbox: u8| {
        with(file(n, "get", "a"), json!({ "params": { "instance_id": id(sandbox), "do": "get", "path": "a" } }))
    };
    world.list(vec![world.entry(1, 1, json!({})), stopped(world.entry(2, 1, json!({})))]);
    world.is(2, "stopped").await;
    world.ask(&[file(10, "get", "a\nb"), file(11, "move", "a"), elsewhere(12, 2), elsewhere(13, 3)]);
    for (n, word) in [(10, "not_started"), (11, "not_started"), (12, "not_running"), (13, "not_running")] {
        assert_eq!((n, world.word(n).await.as_str()), (n, word));
    }
    assert_eq!(names(&world.work(1, "")), ["file", "folder", "large", "pipe"]);
    assert_eq!(ok(fs::read_to_string(world.work(1, "file")), "the file"), "as it was");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_finds_its_files_and_gives_what_it_has_made() {
    let world = World::with_running(1).await;
    let (ran, outside) = (world.file("ran"), world.file("outside"));
    let script = format!(
        "echo ran > {}; cat in/a.txt empty; mkdir -p out/deep; cp in/a.txt out/deep/copy
         echo made > made.txt; ln -s made.txt link.txt; exit 3",
        ran.display()
    );
    let more = json!({ "takes_files": true, "collect": ["*.txt", "out/**"], "folder": "below", "then_end": true });
    let mut client = world.client(&streamed(1, &script, more)).await;
    client.brings("in/a.txt", WORD.as_bytes()).await;
    client.brings("empty", b"").await;
    client.brings(&outside.display().to_string(), b"x").await;
    eventually("its last file is there", WAIT, || outside.exists().then_some(())).await;
    sleep(Duration::from_millis(200)).await;
    assert!(!ran.exists(), "nobody has said that these are all");
    client.says(json!({ "go": true })).await;
    assert_eq!(client.end().await, ended(3));
    assert_eq!((client.stdout.as_slice(), &client.told[0]), (WORD.as_bytes(), &json!({ "started": {} })));
    assert_eq!(client.files, [came("made.txt", b"made\n"), came("out/deep/copy", WORD.as_bytes())]);
    assert_eq!(answer(&world.end(1).await), json!({ "exit_code": 3 }));
    assert_eq!(world.is(1, "stopped").await["sandbox"]["end"], "ended");
    world.keeps(&[WORD]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_does_not_start_without_its_files() {
    let world = World::with_running(1).await;
    ok(fs::create_dir(world.work(1, "folder")), "a folder");
    let ran = world.file("ran");
    let (script, takes) = (format!("echo ran > {}", ran.display()), json!({ "takes_files": true }));
    let mut client = world.client(&streamed(1, &script, takes.clone())).await;
    client.brings("first", b"x").await;
    client.brings("folder", b"x").await;
    let why = json!({ "file": { "path": "folder", "problem": "not_a_file" } });
    assert_eq!(client.end().await, problem("not_started").map(|end| with(end, why)));
    assert_eq!(world.word(1).await, "not_started");
    assert_eq!(names(&world.work(1, "")), ["first", "folder"]);

    // Its client leaves before it has said that these are all.
    let mut client = world.client(&streamed(2, &script, takes.clone())).await;
    client.brings("first", b"x").await;
    drop(client);
    assert_eq!(world.word(2).await, "not_started");
    // Without a client nobody has them, and nobody takes them.
    world.ask(&[run(3, &script, takes), run(4, &script, json!({ "collect": ["*"] }))]);
    for n in [3, 4] {
        assert_eq!(world.word(n).await, "not_started");
    }
    assert!(!ran.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn so_much_comes_out_of_what_a_command_has_made() {
    let world = World::with_running(1).await;
    let script = "for n in $(seq -w 0 100); do echo $n > f$n; done
        head -c 1048576 /dev/zero > fits; head -c 1048577 /dev/zero > large";
    let mut client = world.client(&streamed(1, script, json!({ "collect": ["*"] }))).await;
    assert_eq!(client.end().await, truncated(ended(0)));
    let hundred: Vec<_> = (0..100).map(|n| came(&format!("f{n:03}"), format!("{n:03}\n").as_bytes())).collect();
    assert_eq!(client.files, hundred);

    // Each has a size that is too large, and so do all together.
    let fits = vec![0; MIB as usize];
    let script = "for n in 1 2 3 4 5 6 7 8; do cp fits g$n; done; echo small > g9";
    let mut client = world.client(&streamed(2, script, json!({ "collect": ["nothing", "large", "g*"] }))).await;
    assert_eq!(client.end().await, ended(0));
    let eight = (1..=8).map(|n| came(&format!("g{n}"), &fits));
    let expected: Vec<_> = eight.chain([left_out("g9", 6), left_out("large", MIB + 1)]).collect();
    assert!(client.files == expected, "{:?}", client.files.iter().map(|file| &file.said).collect::<Vec<_>>());

    // What it had made when its time was over is worth something too.
    let more = json!({ "collect": ["late"], "timeout_s": 1 });
    let mut client = world.client(&streamed(3, "echo made > late; exec sleep 60", more)).await;
    assert_eq!((client.end().await, &client.files), (problem("timed_out"), &vec![came("late", b"made\n")]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_files_of_a_sandbox_go_at_once_and_the_others_wait() {
    let world = World::with_running(2).await;
    let mut orders: Vec<Value> = (1..=5).map(|n| file(n, "put", &format!("f{n}"))).collect();
    orders.push(order(6, "sandbox.file", json!({ "instance_id": id(2), "do": "put", "path": "other" })));
    let streams: Vec<_> = (1..=6).map(|n| world.cp().expect_stream(&order_id(n), 0)).collect();
    world.ask(&orders);
    let mut clients = Vec::new();
    for stream in streams {
        let mut client = Client::joined(stream).await;
        client.says(json!({ "file": { "path": "f", "bytes": 1 } })).await;
        clients.push(client);
    }
    eventually("four are on their way", WAIT, || (world.drafts(1) == 4).then_some(())).await;
    // That of another sandbox waits for nobody.
    let mut other = clients.pop().unwrap_or_else(|| panic!("no client"));
    for part in [&b"x"[..], b""] {
        other.send(4, part).await;
    }
    assert_eq!(other.end().await, is_done());
    assert_eq!((world.drafts(1), names(&world.work(2, ""))), (4, vec!["other".to_owned()]));
    for client in &mut clients {
        for part in [&b"x"[..], b""] {
            client.send(4, part).await;
        }
    }
    for client in &mut clients {
        assert_eq!(client.end().await, is_done());
    }
    assert_eq!(names(&world.work(1, "")), ["f1", "f2", "f3", "f4", "f5"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_is_as_it_was_when_its_agent_or_its_sandbox_goes() {
    let mut world = World::with_running(1).await;
    assert_eq!(world.puts(1, "file", b"as it was").await, is_done());
    let order = file(2, "put", "file");
    let mut client = world.begins(&order).await;
    world.stop().await;
    assert_eq!(client.end().await, None);
    world.ask(&[listed_again(&order)]);
    world.start();
    assert_eq!(world.word(2).await, "unknown_end");
    eventually("nothing is left of it", WAIT, || (world.drafts(1) == 0).then_some(())).await;
    assert_eq!(ok(fs::read_to_string(world.work(1, "file")), "the file"), "as it was");

    let mut client = world.begins(&file(3, "put", "file")).await;
    world.runtime.crash(&name(1), 137);
    assert_eq!(client.end().await, problem("not_running"));
    assert_eq!(world.word(3).await, "not_running");
    assert_eq!(ok(fs::read_to_string(world.work(1, "file")), "the file"), "as it was");
}
