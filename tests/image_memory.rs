//! What an image's metadata takes in memory while the agent reads it. Whoever made the image wrote it, a registry and
//! containerd take 4 MiB of it, and the agent has 256 MiB for everything it does.

use std::fmt::Display;
use std::fs;
use std::process::Command;

use oxarium_node::runtime::containerd::image::{ImageConfig, Resolved, resolve_blob};

/// The longest that the agent reads.
const BLOB: usize = 4 << 20;

/// Set in the process that the measured test has for itself.
const ALONE: &str = "OXARIUM_TEST_ALONE";

fn ok<T, E: Display>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what}: {e}"))
}

/// A number of this process's status, in KiB.
fn kib(name: &str) -> u64 {
    let status = ok(fs::read_to_string("/proc/self/status"), "status");
    let line = status.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_default();
    ok(line.trim_start_matches(':').trim().trim_end_matches(" kB").parse(), name)
}

/// What `work` answers, and how many KiB the process had meanwhile more than before, at the most.
fn most<T>(work: impl FnOnce() -> T) -> (T, u64) {
    // The highest number begins again.
    ok(fs::write("/proc/self/clear_refs", "5"), "clear_refs");
    let before = kib("VmRSS");
    let answer = work();
    (answer, kib("VmHWM").saturating_sub(before))
}

/// `one` again and again between `before` and `after`, as much of it as a blob may have.
fn filled(before: &str, one: &str, after: &str) -> Vec<u8> {
    let times = (BLOB - before.len() - after.len()) / (one.len() + 1);
    let mut blob = before.to_owned();
    for i in 0..times {
        if i > 0 {
            blob.push(',');
        }
        blob.push_str(one);
    }
    blob.push_str(after);
    assert!(blob.len() <= BLOB && blob.len() > BLOB - 200, "{} bytes", blob.len());
    blob.into_bytes()
}

#[test]
fn an_images_metadata_takes_about_its_length() {
    if std::env::var_os(ALONE).is_none() {
        let mut again = Command::new(ok(std::env::current_exe(), "this test"));
        again.args(["--exact", "an_images_metadata_takes_about_its_length", "--nocapture"]).env(ALONE, "yes");
        assert!(ok(again.status(), "the test in its own process").success(), "failed in its own process, see above");
        return;
    }
    let digest = format!("sha256:{}", "1".repeat(64));
    let named = format!(r#"{{"config":{{"digest":"{digest}"}},"#);
    let entry = format!(r#"{{"digest":"{digest}","platform":{{"architecture":"amd64","os":"linux"}}}}"#);
    let mut worst = 0;
    let mut held = |what: &str, blob: &[u8], (kib, any): (u64, u64)| {
        println!("{what}, {} bytes: {kib} KiB, as any JSON {any} KiB", blob.len());
        assert!(kib < 12 * 1024, "{what}: {kib} KiB");
        worst = worst.max(any);
    };
    let any_json = |blob: &[u8]| most(|| serde_json::from_slice::<serde_json::Value>(blob).is_ok());

    // Manifests, with the smallest values there are where nobody looks.
    for one in [r#"{"":0}"#, "[0]", "{}", "0", r#""""#] {
        for (before, after) in [(r#""layers":["#, "]}"), (r#""annotations":{"x":["#, "]}}")] {
            let blob = filled(&format!("{named}{before}"), one, after);
            let (found, kib) = most(|| resolve_blob("", &blob, "amd64"));
            assert!(matches!(found, Ok(Resolved::Config(d)) if d.digest == digest), "{one}");
            held(&format!("a manifest full of {one}"), &blob, (kib, any_json(&blob).1));
        }
    }
    // Indexes: entries of no use, and entries that all fit.
    for one in [r#"{"digest":""}"#, &entry] {
        let blob = filled(&format!(r#"{{"manifests":[{entry},"#), one, "]}");
        let (found, kib) = most(|| resolve_blob("", &blob, "amd64"));
        assert!(matches!(found, Ok(Resolved::Manifest(d)) if d.digest == digest), "{one}");
        held(&format!("an index full of {one}"), &blob, (kib, any_json(&blob).1));
    }
    // Configurations: a long history, and layers that are none.
    let layers = format!(r#"{{"rootfs":{{"diff_ids":["{digest}""#);
    for (before, one, after) in
        [(format!(r#"{layers}]}},"history":["#), r#"{"":0}"#, "]}"), (format!("{layers},"), r#""""#, "]}}")]
    {
        let blob = filled(&before, one, after);
        let (config, kib) = most(|| ImageConfig::parse(&blob));
        let layers = ok(config, one).chain_id();
        assert_eq!(layers.is_ok(), before.contains("history"), "{layers:?}");
        held(&format!("a configuration full of {one}"), &blob, (kib, any_json(&blob).1));
    }
    // What the image brings for its process: more than a container may get is refused, and not held to its end.
    for list in ["Env", "Entrypoint", "Cmd"] {
        for one in [r#""""#, r#""A=b""#] {
            let blob = filled(&format!(r#"{{"config":{{"{list}":["#), one, "]}}");
            let (config, kib) = most(|| ImageConfig::parse(&blob));
            assert!(ok(config, list).process().check_size().is_err());
            held(&format!("a configuration with {list} full of {one}"), &blob, (kib, any_json(&blob).1));
        }
    }
    // What it is about: the same blobs read as any JSON.
    assert!(worst > 200 * 1024, "{worst} KiB");
}
