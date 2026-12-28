//! The desired state on disk (`desired.json`), by which a server goes on without its control
//! plane. It is the document as it came, but for two things. What the files of apps hold
//! (`spec.files[].content`, `spec.folders[].files[].content`) and what opens the repository of a
//! build (`spec.source.token`, `spec.source.ssh.private_key`) is sealed with a key made from the
//! node's own, so that a copy of this file alone does not tell it. And what carries secrets but
//! begins only with the control plane is not in it: the operations on the disks of apps (the keys to
//! an app's backups), the commands to run in containers (what they are given to read), and of a
//! sandbox its secret variables and what its image is fetched with.

use std::collections::BTreeMap;
use std::io;

use data_encoding::BASE64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use serde_json::Value;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::protocol::client::MAX_STATE;
use crate::state::{StateDir, write_atomic};

/// The state as it is kept may be longer than it came: a refused entry is in it as it was accepted before.
const MAX_BYTES: u64 = 2 * MAX_STATE as u64;
/// Before a sealed content. No base64 begins like this.
const SEALED: &str = "sealed:";
/// How the kinds of the operations begin that are not kept.
const NOT_KEPT: [&str; 3] = ["disks.", "sandbox.", crate::exec::order::KIND];
/// What an instance has that holds something to seal.
const SEALED_IN: [&str; 2] = ["\"files\"", "\"clone_url\""];
/// Of a build. They are text, while a file comes as base64.
const SEALED_TEXTS: [&str; 2] = ["/spec/source/token", "/spec/source/ssh/private_key"];
/// The kind of instances that never start from this file, and what of their spec is not kept.
const SANDBOX: &str = "\"sandbox\"";
const NOT_KEPT_OF_A_SANDBOX: [&str; 2] = ["secret_env", "image_pull"];

pub struct Kept {
    state: StateDir,
    key: LessSafeKey,
}

impl Kept {
    /// `node_key`: the node's private key, which stays the same as long as the node does.
    pub fn new(state: StateDir, node_key: &str) -> io::Result<Self> {
        let digest = Sha256::new().chain_update("oxarium desired state: files\0").chain_update(node_key).finalize();
        let key = UnboundKey::new(&AES_256_GCM, &digest).map_err(|_| io::Error::other("no key to seal with"))?;
        Ok(Self { state, key: LessSafeKey::new(key) })
    }

    pub fn read(&self) -> io::Result<Vec<u8>> {
        let document = self.state.read_limited(&self.state.desired_path(), MAX_BYTES)?;
        // One that this key does not open stays as it is, and its instance is refused.
        let opened = change(&document, |content, is_text| {
            let opened = self.open(content);
            let text = |opened: String| String::from_utf8(BASE64.decode(opened.as_bytes()).ok()?).ok();
            Ok(if is_text { opened.and_then(text) } else { opened })
        })?;
        Ok(opened.unwrap_or(document))
    }

    pub fn write(&self, document: &[u8]) -> io::Result<()> {
        let sealed = change(document, |content, is_text| {
            let sealed = if is_text { self.seal(&BASE64.encode(content.as_bytes())) } else { self.seal(content) };
            sealed.map(Some)
        })?;
        write_atomic(&self.state.desired_path(), sealed.as_deref().unwrap_or(document))
    }

    fn seal(&self, content: &str) -> io::Result<String> {
        // What is no base64 is refused, now and when it is read again.
        let Ok(mut sealed) = BASE64.decode(content.as_bytes()) else { return Ok(SEALED.to_owned()) };
        let mut nonce = [0; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut sealed)
            .map_err(|_| io::Error::other("cannot seal a file"))?;
        Ok(format!("{SEALED}{}", BASE64.encode(&[&nonce[..], &sealed].concat())))
    }

    fn open(&self, content: &str) -> Option<String> {
        let sealed = Zeroizing::new(BASE64.decode(content.strip_prefix(SEALED)?.as_bytes()).ok()?);
        let (nonce, bytes) = sealed.split_at_checked(NONCE_LEN)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut bytes = Zeroizing::new(bytes.to_vec());
        let content = self.key.open_in_place(nonce, Aad::empty(), &mut bytes).ok()?;
        Some(BASE64.encode(content))
    }
}

/// Puts what these files hold through `with`.
fn change_files(files: Option<&mut Value>, with: &impl Fn(&str, bool) -> io::Result<Option<String>>) -> io::Result<()> {
    for file in files.and_then(Value::as_array_mut).into_iter().flatten() {
        if let Some(Value::String(content)) = file.get_mut("content")
            && let Some(changed) = with(content, false)?
        {
            *content = changed;
        }
    }
    Ok(())
}

/// The document with what is to be sealed put through `with` (`None`: as it is; `true`: it is text), and
/// without what is not kept. `None`: it has neither. Only instances that have something to seal or not to
/// keep are looked into; the rest is long, and stays as it is.
fn change(document: &[u8], with: impl Fn(&str, bool) -> io::Result<Option<String>>) -> io::Result<Option<Vec<u8>>> {
    // Every app has a field of this name. Here it is a value.
    let sandbox = |text: &str| text.split(SANDBOX).skip(1).any(|after| !after.trim_start().starts_with(':'));
    let changes = |text: &str| SEALED_IN.iter().any(|name| text.contains(name)) || sandbox(text);
    let not_kept = |text: &str| NOT_KEPT.iter().any(|kind| text.contains(&format!("\"{kind}")));
    let text = std::str::from_utf8(document).map_err(io::Error::other)?;
    if !changes(text) && !not_kept(text) {
        return Ok(None);
    }
    let top: BTreeMap<String, &RawValue> = serde_json::from_str(text)?;
    let mut out = Vec::with_capacity(document.len() + document.len() / 8);
    for (i, (name, value)) in top.iter().enumerate() {
        out.push(if i == 0 { b'{' } else { b',' });
        serde_json::to_writer(&mut out, name)?;
        out.push(b':');
        if name == "operations" && not_kept(value.get()) {
            let mut entries: Vec<Value> = serde_json::from_str(value.get())?;
            entries.retain(|entry| {
                let kind = entry["kind"].as_str().unwrap_or_default();
                !NOT_KEPT.iter().any(|begin| kind.starts_with(begin))
            });
            serde_json::to_writer(&mut out, &entries)?;
            continue;
        }
        if name != "instances" {
            out.extend_from_slice(value.get().as_bytes());
            continue;
        }
        let entries: Vec<&RawValue> = serde_json::from_str(value.get())?;
        out.push(b'[');
        for (i, entry) in entries.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            if !changes(entry.get()) {
                out.extend_from_slice(entry.get().as_bytes());
                continue;
            }
            let mut entry: Value = serde_json::from_str(entry.get())?;
            if entry["kind"] == "sandbox"
                && let Some(Value::Object(spec)) = entry.get_mut("spec")
            {
                spec.retain(|name, _| !NOT_KEPT_OF_A_SANDBOX.contains(&name.as_str()));
            }
            change_files(entry.pointer_mut("/spec/files"), &with)?;
            let folders = entry.pointer_mut("/spec/folders").and_then(Value::as_array_mut);
            for folder in folders.into_iter().flatten() {
                change_files(folder.get_mut("files"), &with)?;
            }
            for place in SEALED_TEXTS {
                if let Some(Value::String(content)) = entry.pointer_mut(place)
                    && let Some(changed) = with(content, true)?
                {
                    *content = changed;
                }
            }
            serde_json::to_writer(&mut out, &entry)?;
        }
        out.push(b']');
    }
    out.push(b'}');
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    fn kept(dir: &tempfile::TempDir, key: &str) -> Kept {
        ok(Kept::new(ok(StateDir::open(dir.path())), key))
    }

    fn on_disk(kept: &Kept) -> String {
        ok(std::fs::read_to_string(kept.state.desired_path()))
    }

    fn document(files: &Value) -> Vec<u8> {
        ok(serde_json::to_vec(&json!({
            "generation": 7,
            "network": { "overlay_cidr": "10.90.0.0/16" },
            "instances": [
                { "id": "a", "spec": { "image": "alpine", "env": { "files": "no files" } } },
                { "id": "b", "spec": { "image": "alpine", "files": files } }
            ]
        })))
    }

    #[test]
    fn what_files_hold_is_sealed_on_disk_and_comes_back() {
        let dir = ok(tempfile::tempdir());
        let kept = kept(&dir, "the node's key");
        let secret = BASE64.encode(b"password = hunter2-value");
        let first = document(&json!([
            { "path": "/etc/app.conf", "content": secret, "mode": "0400" },
            { "path": "/etc/empty", "content": "" }
        ]));
        ok(kept.write(&first));
        let disk = on_disk(&kept);
        assert!(!disk.contains(&secret) && !disk.contains("hunter2") && disk.contains("/etc/app.conf"), "{disk}");
        let read: Value = ok(serde_json::from_slice(&ok(kept.read())));
        assert_eq!(read, ok(serde_json::from_slice::<Value>(&first)));
        // The same content twice does not look the same.
        ok(kept.write(&first));
        assert_ne!(on_disk(&kept), disk);
    }

    #[test]
    fn what_the_files_of_folders_hold_is_sealed_too() {
        let dir = ok(tempfile::tempdir());
        let kept = kept(&dir, "the node's key");
        let secret = BASE64.encode(b"password = hunter2-value");
        let folders = json!([
            { "path": "/etc/app/conf.d", "files": [{ "path": "own.conf", "content": secret }, { "path": "b" }] },
            { "path": "/wrong", "files": 7 },
            7
        ]);
        let state = json!({ "generation": 7, "instances": [{ "id": "a", "spec": { "folders": folders } }] });
        ok(kept.write(&ok(serde_json::to_vec(&state))));
        let disk = on_disk(&kept);
        assert!(disk.contains("own.conf") && disk.contains(SEALED) && !disk.contains(&secret), "{disk}");
        assert_eq!(ok(serde_json::from_slice::<Value>(&ok(kept.read()))), state);
    }

    #[test]
    fn what_opens_a_repository_is_sealed_on_disk_and_comes_back() {
        let dir = ok(tempfile::tempdir());
        let kept = kept(&dir, "the node's key");
        let build = |id: &str, source: Value| json!({ "id": id, "kind": "build", "spec": { "source": source } });
        let state = json!({ "generation": 7, "instances": [
            build("a", json!({ "clone_url": "https://git.example.com/a.git", "username": "ayu", "token": "hunter2 ü" })),
            build("b", json!({ "clone_url": "ssh://git@git.example.com/b.git",
                               "ssh": { "private_key": "-----BEGIN\nhunter2\n", "host_keys": null } })),
            build("c", json!({ "clone_url": "https://git.example.com/c.git", "token": null })),
        ] });
        ok(kept.write(&ok(serde_json::to_vec(&state))));
        let disk = on_disk(&kept);
        assert!(!disk.contains("hunter2") && !disk.contains("BEGIN"), "{disk}");
        // Who it is stays readable, and what is not there too.
        assert!(disk.contains("ayu") && disk.contains("git.example.com/c.git"), "{disk}");
        assert_eq!(ok(serde_json::from_slice::<Value>(&ok(kept.read()))), state);
        // As an agent before this one has left it.
        ok(write_atomic(&kept.state.desired_path(), &ok(serde_json::to_vec(&state))));
        assert_eq!(ok(serde_json::from_slice::<Value>(&ok(kept.read()))), state);
    }

    #[test]
    fn another_key_opens_nothing() {
        let dir = ok(tempfile::tempdir());
        let content = BASE64.encode(b"hunter2-value");
        ok(kept(&dir, "one").write(&document(&json!([{ "path": "/a", "content": content }]))));
        let read = String::from_utf8_lossy(&ok(kept(&dir, "another").read())).into_owned();
        assert!(!read.contains(&content) && read.contains(SEALED), "{read}");
    }

    #[test]
    fn what_was_refused_stays_refused_and_is_not_on_disk() {
        let dir = ok(tempfile::tempdir());
        let kept = kept(&dir, "key");
        ok(kept.write(&document(&json!([{ "path": "/a", "content": "hunter2, not base64" }, 7, { "content": 7 }]))));
        assert!(!on_disk(&kept).contains("hunter2"));
        let read: Value = ok(serde_json::from_slice(&ok(kept.read())));
        assert_eq!(
            read["instances"][1]["spec"]["files"],
            json!([{ "path": "/a", "content": SEALED }, 7, { "content": 7 }])
        );
    }

    #[test]
    fn the_keys_to_backups_are_not_on_disk() {
        let dir = ok(tempfile::tempdir());
        let kept = kept(&dir, "key");
        let other = json!({ "id": "1", "kind": "image.prune", "params": { "keep": ["disks.backup"] } });
        let backup = json!({ "id": "2", "kind": "disks.backup", "params": { "encryption_key": "hunter2" } });
        let command = json!({ "id": "3", "kind": "instance.exec", "params": { "stdin": "aHVudGVyMg==", "env": { "WORD": "hunter2" } } });
        let question = json!({ "id": "4", "kind": "sandbox.command", "params": { "do": "look" } });
        let state = json!({ "generation": 7, "instances": [], "operations": [other, backup, command, question] });
        ok(kept.write(&ok(serde_json::to_vec(&state))));
        assert!(!on_disk(&kept).contains("hunter2") && !on_disk(&kept).contains("aHVudGVyMg"));
        let read: Value = ok(serde_json::from_slice(&ok(kept.read())));
        assert_eq!(read, json!({ "generation": 7, "instances": [], "operations": [other] }));
    }

    #[test]
    fn the_secrets_of_a_sandbox_are_not_on_disk() {
        let dir = ok(tempfile::tempdir());
        let kept = kept(&dir, "key");
        let app = json!({ "id": "a", "kind": "container", "spec": { "sandbox": "gvisor", "secret_env": { "WORD": "for an app" } } });
        let spec = json!({ "image": "alpine", "env": { "A": "b" }, "lifetime_s": 900 });
        let mut with_secrets = spec.clone();
        with_secrets["secret_env"] = json!({ "WORD": "hunter2" });
        with_secrets["image_pull"] = json!({ "registry": "registry.example.com", "token": "hunter3" });
        let state = |spec: &Value| {
            json!({ "generation": 7, "instances": [app, { "id": "b", "kind": "sandbox", "spec": spec }],
                    "sandboxes": { "memory_bytes": 399_507_456 } })
        };
        ok(kept.write(&ok(serde_json::to_vec(&state(&with_secrets)))));
        assert!(!on_disk(&kept).contains("hunter"), "{}", on_disk(&kept));
        // The apps go on from it, and what is left of a sandbox is one that ran already.
        assert_eq!(ok(serde_json::from_slice::<Value>(&ok(kept.read()))), state(&spec));
    }

    #[test]
    fn a_state_without_files_is_kept_as_it_came() {
        let dir = ok(tempfile::tempdir());
        let kept = kept(&dir, "key");
        let document = b"{ \"instances\": [ ],\n \"generation\": 3 }";
        ok(kept.write(document));
        assert_eq!(on_disk(&kept).as_bytes(), document);
        assert_eq!(ok(kept.read()), document);
        ok(write_atomic(&kept.state.desired_path(), b"\"files\" and no state"));
        assert!(kept.read().is_err());
    }
}
