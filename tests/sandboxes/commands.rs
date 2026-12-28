//! The commands of sandboxes: those that come before their sandbox does, those with somebody in front of them, those that go
//! on without anybody, and what the next agent makes of them. None of them runs twice.

use std::ops::Range;

use data_encoding::BASE64;
use sha2::Digest as _;

use super::*;
use crate::common::Client;

/// Ends with 5 when it is told that its client has left, and after a while in any case.
const LISTENS: &str = "trap 'exit 5' HUP; echo begun; for i in $(seq 1200); do sleep 0.05; done";

/// The last word to the client of a command that has ended by itself.
pub fn ended(exit_code: u32) -> Option<Value> {
    last_word(json!(exit_code), Value::Null)
}

/// To that of one that has not.
pub fn problem(word: &str) -> Option<Value> {
    last_word(Value::Null, json!(word))
}

fn last_word(exit_code: Value, problem: Value) -> Option<Value> {
    let nothing_is_missing = json!({ "truncated": false, "disk_full": false, "files_truncated": false });
    Some(with(nothing_is_missing, json!({ "exit_code": exit_code, "problem": problem })))
}

/// To one that did not get all that the command has written.
fn cut(end: Option<Value>) -> Option<Value> {
    end.map(|end| with(end, json!({ "truncated": true })))
}

impl World {
    /// With sandboxes that run, from the first one on.
    pub async fn with_running(sandboxes: u8) -> Self {
        let world = Self::new().await;
        world.list((1..=sandboxes).map(|n| world.entry(n, 1, json!({}))).collect());
        for n in 1..=sandboxes {
            world.is(n, "running").await;
        }
        world
    }

    /// The control plane lists these orders from now on.
    pub fn ask(&self, orders: &[Value]) {
        self.cp().set_operations(&self.node, orders.to_vec());
    }

    /// Asks for a command, and is its client.
    pub async fn client(&self, order: &Value) -> Client {
        let stream = self.cp().expect_stream(order["id"].as_str().unwrap_or_default(), 0);
        self.ask(std::slice::from_ref(order));
        Client::joined(stream).await
    }

    /// The first end that the control plane was told.
    pub async fn end(&self, n: u8) -> Value {
        let found = || self.cp().node(&self.node)?.operation_results.get(&order_id(n)).cloned();
        eventually(&format!("the end of order {n}"), WAIT, found).await
    }

    /// The word for one that has failed.
    pub async fn word(&self, n: u8) -> String {
        let end = self.end(n).await;
        assert_eq!(end["state"], "failed", "{end}");
        end["message"].as_str().unwrap_or_default().to_owned()
    }

    async fn told_to_run(&self, n: u8) {
        eventually(&format!("order {n} is told to run"), WAIT, || {
            let report = self.cp().node(&self.node)?.last_report?;
            let mut orders = report["operations"].as_array()?.iter();
            orders.any(|order| order["id"] == order_id(n) && order["state"] == "running").then_some(())
        })
        .await;
    }

    /// Asks how command 1 stands, with one order after the other, until that is so.
    async fn stands(&self, orders: Range<u8>, is: impl Fn(&Value) -> bool) -> Value {
        for n in orders {
            self.ask(&[look(n, 1, "look")]);
            let seen = answer(&self.end(n).await);
            if is(&seen) {
                return seen;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("it never comes");
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    async fn has(&self, name: &str) {
        eventually(name, WAIT, || self.file(name).exists().then_some(())).await;
    }

    fn make(&self, name: &str) {
        ok(fs::write(self.file(name), ""), name);
    }

    /// A script that writes one line into the file `n` when it begins, and goes on when there is a file `go`.
    fn script(&self, n: u8, then: &str) -> String {
        self.waits(n, "go", then)
    }

    /// It waits for a minute at most: nobody ends it when its sandbox is a process that is killed.
    fn waits(&self, n: u8, file: &str, then: &str) -> String {
        let (began, file) = (self.file(&n.to_string()), self.file(file));
        let waits = format!("for i in $(seq 3000); do [ -e {} ] && break; sleep 0.02; done", file.display());
        format!("echo begun; echo ran >> {}; {waits}; {then}", began.display())
    }
}

pub fn order_id(n: u8) -> String {
    format!("0193dddd-0000-7000-8000-0000000000{n:02}")
}

/// `value` with the fields of `more`, some of them in the place of its own.
pub fn with(mut value: Value, more: Value) -> Value {
    for (name, field) in more.as_object().into_iter().flatten() {
        value[name] = field.clone();
    }
    value
}

/// An order as the control plane lists it at first.
pub fn order(n: u8, kind: &str, params: Value) -> Value {
    let deadline = (OffsetDateTime::now_utc() + Duration::from_secs(600)).format(&Rfc3339);
    json!({ "id": order_id(n), "kind": kind, "params": params, "deadline": ok(deadline, "a time") })
}

/// A command in sandbox 1.
pub fn run(n: u8, script: &str, more: Value) -> Value {
    let params = json!({ "instance_id": id(1), "command": ["sh", "-c", script], "env": {}, "stdin": null,
                         "terminal": null, "timeout_s": 60, "stream": false });
    order(n, "instance.exec", with(params, more))
}

/// One with a client in front of it.
pub fn streamed(n: u8, script: &str, more: Value) -> Value {
    run(n, script, with(json!({ "timeout_s": null, "stream": true }), more))
}

/// A question about a command in sandbox 1, or with `end` the wish that it ends.
fn look(n: u8, command: u8, what: &str) -> Value {
    look_in(1, n, command, what)
}

fn look_in(sandbox: u8, n: u8, command: u8, what: &str) -> Value {
    order(n, "sandbox.command", json!({ "instance_id": id(sandbox), "command_id": order_id(command), "do": what }))
}

/// The same once the control plane has handed it out: without its secrets and what it was, and too late for a start.
pub fn listed_again(order: &Value) -> Value {
    let mut again = order.clone();
    let without = match again["kind"].as_str() {
        Some("instance.exec") => json!({ "command": [], "env": {}, "stdin": null }),
        Some("sandbox.file") => json!({ "path": "" }),
        _ => json!({}),
    };
    again["params"] = with(again["params"].clone(), without);
    again["deadline"] = json!("1970-01-01T00:00:00Z");
    again
}

/// What an order that has succeeded was answered with, and what a command has written as text.
pub fn answer(end: &Value) -> Value {
    assert_eq!((&end["state"], &end["message"]), (&json!("succeeded"), &Value::Null), "{end}");
    let mut answer = end["result"].clone();
    for name in ["stdout", "stderr"] {
        let bytes = answer[name].as_str().map(|text| ok(BASE64.decode(text.as_bytes()), "an output"));
        if let Some(bytes) = bytes {
            answer[name] = json!(String::from_utf8_lossy(&bytes));
        }
    }
    answer
}

/// The answer to one that has ended by itself.
fn done(exit_code: u32, stdout: &str, stderr: &str) -> Value {
    json!({ "exit_code": exit_code, "stdout": stdout, "stderr": stderr, "truncated": false })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_waits_for_its_sandbox_and_answers_with_what_it_has_written() {
    const VALUE: &str = "a-word-for-one-command";
    const INPUT: &str = "what-one-command-reads";
    let world = World::new().await;
    *lock(&world.network.refuses_sandboxes) = true;
    world.list(vec![world.entry(1, 1, json!({}))]);
    let more = json!({ "env": { "WORD": VALUE }, "stdin": BASE64.encode(INPUT.as_bytes()), "folder": "below/it" });
    world.ask(&[run(1, &world.script(1, "pwd; cat; echo \"$OPEN $WORD\" >&2; exit 3"), more)]);
    world.told_to_run(1).await;
    assert!(world.container(1).is_none() && !world.file("1").exists());

    *lock(&world.network.refuses_sandboxes) = false;
    world.has("1").await;
    world.keeps(&[VALUE, INPUT]);
    world.make("go");
    let end = world.end(1).await;
    let folder = ok(fs::canonicalize(world.temp.path()), "a folder").join("work-1/below/it");
    let written = format!("begun\n{}\n{INPUT}", folder.display());
    assert_eq!(answer(&end), done(3, &written, &format!("yes {VALUE}\n")));

    // Nobody keeps it when the control plane has it: not the server, and not the sandbox.
    let kept = || fs::read_dir(world.config.run_dir.join("commands")).map_or(0, Iterator::count);
    eventually("what it wrote is gone", WAIT, || (kept() == 0).then_some(())).await;
    world.keeps(&[VALUE, INPUT]);
    for n in 2.. {
        world.ask(&[look(n, 1, "look")]);
        if world.end(n).await["message"] == "not_found" {
            break;
        }
        assert!(n < 20, "it is known there still");
    }
    assert!(!world.config.state_dir.join("commands.json").exists(), "it was noted on the disk");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_does_not_run_in_a_sandbox_says_why_in_one_word() {
    let world = World::with_running(1).await;
    world.list(vec![world.entry(1, 1, json!({})), stopped(world.entry(2, 1, json!({})))]);
    world.is(2, "stopped").await;
    let program = |name: &str| json!({ "command": [name] });
    let to = |n: u8| json!({ "instance_id": id(n) });
    let cases = [
        (run(1, "", program("no-such-program")), "not_found"),
        (run(2, "", program("/etc/passwd")), "not_found"),
        // This one was never there, and the next one nobody lists.
        (run(3, "true", to(2)), "not_started"),
        (run(4, "true", to(3)), "not_running"),
        (run(5, "true", json!({ "detach": true, "then_end": true })), "not_started"),
        (run(6, "true", json!({ "timeout_s": 0 })), "not_started"),
        (with(run(7, "true", json!({})), json!({ "deadline": "2026-12-26T00:00:00Z" })), "not_started"),
        (run(8, "", with(json!({ "detach": true }), program("no-such-program"))), "not_found"),
        (look(9, 40, "look"), "not_found"),
        (look(10, 40, "end"), "not_found"),
        (look_in(2, 11, 1, "look"), "not_running"),
        (look_in(3, 12, 1, "end"), "not_running"),
    ];
    world.ask(&cases.iter().map(|(order, _)| order.clone()).collect::<Vec<_>>());
    for (n, (_, word)) in (1..).zip(&cases) {
        assert_eq!((n, world.word(n).await.as_str()), (n, *word));
        assert_eq!(world.end(n).await["result"], json!({}), "{n}: nothing was written");
    }
    world.ask(&[run(20, "echo still here", json!({}))]);
    assert_eq!(answer(&world.end(20).await), done(0, "still here\n", ""));
    assert_eq!(world.cp().node(&world.node).map(|node| node.ended_commands), Some(vec![]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eight_commands_run_in_one_sandbox_and_as_many_in_the_next() {
    let world = World::with_running(2).await;
    let other = json!({ "instance_id": id(2) });
    let mut orders: Vec<Value> = (1..=9).map(|n| run(n, &world.script(n, "echo done"), json!({}))).collect();
    orders.push(run(10, &world.script(10, "echo done"), other));
    world.ask(&orders);
    let has_ended =
        |n: &u8| world.cp().node(&world.node).is_some_and(|node| node.operation_results.contains_key(&order_id(*n)));
    let refused = eventually("one is refused", WAIT, || (1..=10).find(has_ended)).await;
    assert_eq!((refused < 10, world.word(refused).await.as_str()), (true, "too_many"));
    for n in (1..=10).filter(|n| *n != refused) {
        world.has(&n.to_string()).await;
    }
    world.make("go");
    for n in (1..=10).filter(|n| *n != refused) {
        assert_eq!(answer(&world.end(n).await), done(0, "begun\ndone\n", ""));
    }
    world.ask(&[run(11, "echo free", json!({}))]);
    assert_eq!(answer(&world.end(11).await), done(0, "free\n", ""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_and_a_command_in_a_sandbox_hear_each_other() {
    const TYPED: &str = "typed-by-somebody";
    const VALUE: &str = "a-word-for-this-command";
    let world = World::with_running(1).await;
    let script = "read -r line; echo \"got $line\"; echo \"$WORD\" >&2; cat; exit 3";
    let mut client = world.client(&streamed(1, script, json!({ "env": { "WORD": VALUE } }))).await;
    client.types(&format!("{TYPED}\n")).await;
    client.sees("got ").await;
    assert_eq!(client.told, [json!({ "started": {} })]);
    client.types("one ").await;
    client.sees("one ").await;
    client.types("two").await;
    client.says(json!({ "eof": true })).await;
    assert_eq!(client.end().await, ended(3));
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    assert_eq!((text(&client.stdout), text(&client.stderr)), (format!("got {TYPED}\none two"), format!("{VALUE}\n")));
    assert_eq!(answer(&world.end(1).await), json!({ "exit_code": 3 }));
    world.keeps(&[TYPED, VALUE]);

    // A terminal has a size, which changes, and what is typed there has an end that is a key.
    let script = "stty size; [ -t 0 ] && [ -t 2 ] && echo a terminal
        for i in $(seq 1200); do [ \"$(stty size)\" = '30 100' ] || break; sleep 0.05; done; stty size
        read -r line; echo \"[$line]\"; cat; exit 6";
    let terminal = json!({ "terminal": { "cols": 100, "rows": 30 } });
    let mut client = world.client(&streamed(2, script, terminal)).await;
    client.sees("30 100\r\na terminal\r\n").await;
    client.says(json!({ "resize": { "cols": 90, "rows": 20 } })).await;
    client.sees("20 90\r\n").await;
    client.types("typed\n").await;
    client.sees("[typed]").await;
    client.says(json!({ "eof": true })).await;
    assert_eq!((client.end().await, client.stderr.is_empty()), (ended(6), true));

    let mut client = world.client(&streamed(3, "", json!({ "command": ["no-such-program"] }))).await;
    assert_eq!((client.end().await, client.told.len()), (problem("not_found"), 1));
    assert_eq!(world.word(3).await, "not_found");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_reads_slowly_gets_all_of_a_sandbox() {
    let world = World::with_running(1).await;
    let numbers = |to: u32| (1..=to).map(|n| format!("{n}\n")).collect::<String>().into_bytes();
    let mut client = world.client(&streamed(1, "seq 1 3000000; echo end >&2", json!({}))).await;
    client.sees("1\n").await;
    sleep(Duration::from_secs(2)).await;
    assert!(!world.cp().node(&world.node).is_some_and(|node| node.operation_results.contains_key(&order_id(1))));
    // It holds up nobody else.
    world.ask(&[streamed(1, "", json!({})), run(2, "echo quick", json!({}))]);
    assert_eq!(answer(&world.end(2).await), done(0, "quick\n", ""));
    assert_eq!(client.end().await, ended(0));
    assert!(client.stdout == numbers(3_000_000), "{} bytes", client.stdout.len());
    assert_eq!(client.stderr, b"end\n");

    // The other way, with the end of what is typed behind it.
    let mut client = world.client(&streamed(3, "sleep 1; sha256sum", json!({}))).await;
    let all = numbers(300_000);
    for part in all.chunks(32 * 1024) {
        client.send(0, part).await;
    }
    client.says(json!({ "eof": true })).await;
    assert_eq!(client.end().await, ended(0));
    let sum = data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(&all));
    assert_eq!(String::from_utf8_lossy(&client.stdout), format!("{sum}  -\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_that_takes_files_says_at_its_end_what_it_has_written_last() {
    const INPUT: &str = "what-one-command-reads";
    let mut world = World::with_running(1).await;
    let takes = |n: u8, script: &str, more: Value| streamed(n, script, with(json!({ "takes_files": true }), more));
    let input = json!({ "stdin": BASE64.encode(INPUT.as_bytes()) });
    let order = takes(1, &world.script(1, "cat; seq 1 20000; echo of it >&2; exit 4"), input);
    let mut client = world.client(&order).await;
    client.says(json!({ "go": true })).await;
    world.has("1").await;
    let comes = tokio::time::timeout(Duration::from_millis(500), client.sees("begun")).await;
    assert!(comes.is_err(), "it has not ended yet");
    assert_eq!(client.told, [json!({ "started": {} })]);
    world.make("go");
    assert_eq!(client.end().await, cut(ended(4)));
    let all = format!("begun\n{INPUT}{}", (1..=20_000).map(|n| format!("{n}\n")).collect::<String>());
    assert!(client.stdout == all.as_bytes()[all.len() - 64 * 1024..], "{} bytes", client.stdout.len());
    assert_eq!(client.stderr, b"of it\n");
    assert_eq!(answer(&world.end(1).await), json!({ "exit_code": 4 }));
    world.keeps(&[INPUT]);

    // Nobody wants to hear of it any more when its client has gone, or the agent that was in front of it.
    let listens = |n: u8| {
        let began = world.file(&n.to_string());
        let waits = "for i in $(seq 1200); do sleep 0.05; done 2> /dev/null";
        takes(n, &format!("trap 'exit 6' TERM; echo ran >> {}; {waits}", began.display()), json!({}))
    };
    let (second, third) = (listens(2), listens(3));
    for (n, order) in [(2, &second), (3, &third)] {
        let mut client = world.client(order).await;
        client.says(json!({ "go": true })).await;
        world.has(&n.to_string()).await;
        if n == 3 {
            world.stop().await;
            assert_eq!(client.end().await, None);
            world.ask(&[listed_again(order)]);
            world.start();
        }
        drop(client);
        assert_eq!((n, answer(&world.end(n).await)), (n, json!({ "exit_code": 6 })));
        assert_eq!(ok(fs::read_to_string(world.file(&n.to_string())), "what it wrote"), "ran\n");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_in_a_sandbox_ends_with_its_client_and_never_begins_without_it() {
    let world = World::with_running(1).await;
    let mut client = world.client(&streamed(1, LISTENS, json!({}))).await;
    client.sees("begun\n").await;
    drop(client);
    assert_eq!(answer(&world.end(1).await), json!({ "exit_code": 5 }));

    // One leaves while the sandbox still comes. The other one stays, and what it types waits.
    *lock(&world.network.refuses_sandboxes) = true;
    world.list(vec![world.entry(1, 1, json!({})), world.entry(2, 1, json!({}))]);
    let there = |n: u8, then: &str| streamed(n, &world.script(n, then), json!({ "instance_id": id(2) }));
    let streams = [2, 3].map(|n| world.cp().expect_stream(&order_id(n), 0));
    world.ask(&[there(2, "true"), there(3, "read -r line; echo \"got $line\"")]);
    let [leaves, stays] = streams;
    let (leaves, mut stays) = (Client::joined(leaves).await, Client::joined(stays).await);
    stays.types("early\n").await;
    drop(leaves);
    assert_eq!(world.word(2).await, "not_started");
    assert!(world.container(2).is_none());
    world.make("go");
    *lock(&world.network.refuses_sandboxes) = false;
    assert_eq!(stays.end().await, ended(0));
    assert_eq!(String::from_utf8_lossy(&stays.stdout), "begun\ngot early\n");
    assert!(!world.file("2").exists(), "it ran for nobody");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_command_goes_on_and_its_end_comes_with_a_report() {
    let world = World::with_running(1).await;
    let ends = |n: u8, more: Value| with(json!({ "id": order_id(n), "exit_code": null, "problem": null }), more);
    let ended = || world.cp().node(&world.node).map(|node| node.ended_commands).unwrap_or_default();
    let detached = json!({ "detach": true, "timeout_s": null });
    // A shell says there that the `sleep` in front of it was ended too.
    let script = "echo begun; echo oops >&2; trap 'echo bye; exit 4' TERM
        for i in $(seq 1200); do sleep 0.05; done 2> /dev/null";
    world.ask(&[run(1, script, detached.clone())]);
    assert_eq!(answer(&world.end(1).await), json!({ "started": true }));
    let so_far = json!({ "running": true, "exit_code": null, "problem": null, "stdout": "begun\n", "stderr": "oops\n",
                         "truncated": false });
    world.stands(2..20, |seen| *seen == so_far).await;
    assert!(ended().is_empty());

    // Somebody ends it, and hears what became of it.
    world.ask(&[look(20, 1, "end")]);
    let at_last = with(so_far, json!({ "running": false, "exit_code": 4, "stdout": "begun\nbye\n" }));
    assert_eq!(answer(&world.end(20).await), at_last);
    eventually("its end is told", WAIT, || (!ended().is_empty()).then_some(())).await;
    assert_eq!(ended(), [ends(1, json!({ "exit_code": 4 }))]);
    world.says(1, "silent about it", |report| report["sandbox"]["commands"] == json!([])).await;
    // What it has written is still there for whoever asks.
    world.ask(&[look(21, 1, "look")]);
    assert_eq!(answer(&world.end(21).await), at_last);

    // Several at once, and one whose time is over.
    let mut orders: Vec<Value> = (30..37).map(|n| run(n, "exit 9", detached.clone())).collect();
    orders.push(run(37, "exec sleep 60", json!({ "detach": true, "timeout_s": 1 })));
    world.ask(&orders);
    for n in 30..38 {
        assert_eq!(answer(&world.end(n).await), json!({ "started": true }));
    }
    eventually("all ends are told", WAIT, || (ended().len() == 9).then_some(())).await;
    let told = ended();
    assert!((30..37).all(|n| told.contains(&ends(n, json!({ "exit_code": 9 })))), "{told:?}");
    assert!(told.contains(&ends(37, json!({ "problem": "timed_out" }))), "{told:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_agent_asks_in_the_sandbox_what_has_become_of_a_command() {
    let mut world = World::with_running(1).await;
    let orders = [
        run(1, &world.script(1, "echo done"), json!({})),
        run(2, &world.waits(2, "alone", "echo alone; exit 7"), json!({})),
        run(3, &world.script(3, "true"), json!({ "detach": true })),
        streamed(4, &format!("echo ran >> {}; {LISTENS}", world.file("4").display()), json!({})),
    ];
    let stream = world.cp().expect_stream(&order_id(4), 0);
    world.ask(&orders);
    let mut client = Client::joined(stream).await;
    client.sees("begun\n").await;
    for name in ["1", "2", "3"] {
        world.has(name).await;
    }
    assert_eq!(answer(&world.end(3).await), json!({ "started": true }));
    world.stop().await;
    assert_eq!(client.end().await, None, "nobody has said how it ended");
    // Nobody has heard the word of the third one, and the second one ends while no agent is there.
    world.cp().forget_result(&world.node, &order_id(3));
    world.make("alone");
    sleep(Duration::from_millis(500)).await;

    let never = run(5, "echo ran", json!({}));
    let elsewhere = run(6, "echo ran", json!({ "instance_id": id(9) }));
    let question = look(7, 3, "look");
    let all: Vec<Value> = orders.iter().chain([&never, &elsewhere, &question]).map(listed_again).collect();
    world.ask(&all);
    world.start();
    assert_eq!(answer(&world.end(2).await), done(7, "begun\nalone\n", ""));
    assert_eq!(answer(&world.end(3).await), json!({ "started": true }));
    assert_eq!(answer(&world.end(4).await), json!({ "exit_code": 5 }));
    assert_eq!(world.word(5).await, "not_started");
    // Of a sandbox that nobody lists nothing is left, and nobody can say what has run in it.
    assert_eq!(world.word(6).await, "unknown_end");
    assert_eq!(answer(&world.end(7).await)["running"], true);
    world.told_to_run(1).await;
    world.make("go");
    assert_eq!(answer(&world.end(1).await), done(0, "begun\ndone\n", ""));
    let detached = || (world.cp().node(&world.node)?.ended_commands.len() == 1).then_some(());
    eventually("the end of the detached one is told", WAIT, detached).await;
    for name in ["1", "2", "3", "4"] {
        assert_eq!(ok(fs::read_to_string(world.file(name)), name), "ran\n", "{name} has run once");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sandbox_ends_with_the_command_that_it_was_made_for() {
    let mut world = World::with_running(3).await;
    let last = |n: u8, script: &str, more: Value| {
        run(n, script, with(json!({ "instance_id": id(n), "then_end": true }), more))
    };
    let third = last(3, &world.script(3, "echo done"), json!({}));
    let none = json!({ "command": ["no-such-program"] });
    world.ask(&[last(1, "echo done; exit 3", json!({})), last(2, "", none), third.clone()]);
    assert_eq!(answer(&world.end(1).await), done(3, "done\n", ""));
    assert_eq!(world.word(2).await, "not_found");
    for n in [1, 2] {
        let over = world.is(n, "stopped").await;
        assert_eq!((&over["sandbox"]["end"], &over["message"]), (&json!("ended"), &Value::Null), "{over}");
        assert!(world.has_gone(n));
    }

    // Its command ends while no agent is there, and it goes on until the next one comes.
    world.has("3").await;
    world.stop().await;
    world.make("go");
    sleep(Duration::from_millis(500)).await;
    assert!(world.runtime.task_running(&name(3)));
    world.ask(&[listed_again(&third)]);
    world.start();
    assert_eq!(answer(&world.end(3).await), done(0, "begun\ndone\n", ""));
    let over = world.is(3, "stopped").await;
    assert_eq!(over["sandbox"]["end"], "ended", "{over}");
    assert_eq!(world.runtime.sandbox_starts().len(), 3, "their entries are still there, and none starts again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_says_how_its_sandbox_has_ended() {
    let mut world = World::with_running(5).await;
    let runs = |n: u8| run(n, &world.script(n, "true"), json!({ "instance_id": id(n) }));
    let cases = [
        (1, "memory.events", "oom 1\noom_kill 1\n", 137, "out_of_memory"),
        (2, "pids.events", "max 4\n", 2, "too_many_processes"),
        (3, "memory.events", "oom 0\noom_kill 0\n", 3, "container_ended"),
    ];
    world.ask(&[runs(1), runs(2), runs(3)]);
    for (n, file, text, exit_code, word) in cases {
        world.has(&n.to_string()).await;
        ok(fs::write(world.cgroup(n).join(file), text), "a cgroup");
        world.runtime.crash(&name(n), exit_code);
        assert_eq!((n, world.word(n).await.as_str()), (n, word));
    }

    // Somebody ends it while a client is in front of its command.
    let mut client = world.client(&streamed(4, LISTENS, json!({ "instance_id": id(4) }))).await;
    client.sees("begun\n").await;
    world.list(vec![stopped(world.entry(4, 2, json!({}))), world.entry(5, 1, json!({}))]);
    assert_eq!(client.end().await, cut(problem("container_ended")));
    assert_eq!(world.word(4).await, "container_ended");

    // While no agent is there nobody can say what was before: that it ended, or that its sandbox did.
    let fifth = runs(5);
    world.ask(std::slice::from_ref(&fifth));
    world.has("5").await;
    world.stop().await;
    world.runtime.crash(&name(5), 137);
    world.ask(&[listed_again(&fifth)]);
    world.start();
    assert_eq!(world.word(5).await, "unknown_end");
}
