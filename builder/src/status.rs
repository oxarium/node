//! `status.json`: the `build` block of the instance report, replaced
//! atomically (write to a temporary file in the same directory, rename).

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::choice::Choice;
use crate::git::Taken;
use crate::needs::Needs;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Fetching,
    Detecting,
    Building,
    Pushing,
    Done,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    ConfigInvalid,
    DetectionFailed,
    StartCommandRequired,
    SourceFetchFailed,
    BuildFailed,
    BuildOutOfMemory,
    BuildTimeout,
    /// The project's file lists variables for its builds that this one does not see. The control plane adds them and
    /// begins once more.
    BuildEnvMissed,
}

impl Failure {
    /// The builder's exit code for it (any non-zero value means failure).
    pub fn exit_code(self) -> i32 {
        match self {
            Self::ConfigInvalid => 2,
            Self::DetectionFailed => 3,
            Self::StartCommandRequired => 4,
            Self::SourceFetchFailed => 5,
            Self::BuildFailed => 6,
            Self::BuildOutOfMemory => 7,
            Self::BuildTimeout => 8,
            Self::BuildEnvMissed => 9,
        }
    }
}

/// A failure with the text for `failure_detail` (redacted when written).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fail {
    pub failure: Failure,
    pub detail: String,
    /// What a person can answer it with.
    pub choice: Option<Choice>,
}

impl Fail {
    pub fn new(failure: Failure, detail: impl Into<String>) -> Self {
        Self { failure, detail: detail.into(), choice: None }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    /// `pending`, `building`, `succeeded`, `failed`.
    pub state: &'static str,
    pub builder: Option<&'static str>,
    /// What it is made with, as people call it: `Laravel`.
    pub framework: Option<&'static str>,
    /// The folder that it was found in, when nobody has said one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// What it needs beside its code.
    pub needs: Needs,
    pub runtime: Option<&'static str>,
    pub digest: Option<String>,
    pub image_bytes: Option<u64>,
    /// The one port that the image says it listens on (`EXPOSE`).
    pub port: Option<u16>,
    pub start: Option<String>,
    /// Variables of the project that this build missed: the file lists them, or it failed and the code reads them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub build_env: Vec<String>,
    pub duration_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Status {
    pub phase: Phase,
    /// What was taken from a repository. An archive has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Taken>,
    pub current_service: Option<String>,
    pub services: Vec<ServiceStatus>,
    pub failure: Option<Failure>,
    pub failure_detail: Option<String>,
    /// Several apps, and which of them run, somebody has to say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choice: Option<Choice>,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            phase: Phase::Fetching,
            source: None,
            current_service: None,
            services: Vec::new(),
            failure: None,
            failure_detail: None,
            choice: None,
        }
    }
}

impl Status {
    pub fn to_json(&self) -> String {
        // The structure has only strings, numbers and lists: it always serialises.
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// Where the status is written.
#[derive(Clone, Debug)]
pub struct StatusFile {
    path: PathBuf,
    temporary: PathBuf,
}

impl StatusFile {
    pub fn new(dir: &Path) -> Self {
        Self { path: dir.join("status.json"), temporary: dir.join(".status.json.tmp") }
    }

    pub fn write(&self, status: &Status) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&self.temporary)?;
        file.write_all(status.to_json().as_bytes())?;
        file.sync_data().ok();
        drop(file);
        std::fs::rename(&self.temporary, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::choice::{App, Listed, Offer};

    #[test]
    fn written_atomically_with_the_fields_of_the_contract() {
        let dir = tempfile::tempdir().unwrap();
        let file = StatusFile::new(dir.path());
        let mut status = Status::default();
        file.write(&status).unwrap();
        let read = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(dir.path().join("status.json")).unwrap()).unwrap()
        };
        assert_eq!(
            read(),
            serde_json::json!({ "phase": "fetching", "current_service": null, "services": [], "failure": null, "failure_detail": null })
        );
        status.phase = Phase::Done;
        status.services.push(ServiceStatus {
            name: "web".into(),
            state: "succeeded",
            builder: Some("nextjs"),
            framework: Some("Next.js"),
            root: Some("apps/web".into()),
            needs: Needs {
                database: Some([("DB_HOST".into(), "host".into())].into()),
                release: Some("prisma migrate deploy".into()),
                ..Needs::default()
            },
            runtime: Some("container"),
            digest: Some(format!("sha256:{}", "ab".repeat(32))),
            image_bytes: Some(81234567),
            port: Some(8080),
            start: Some("next start -p $PORT".into()),
            build_env: Vec::new(),
            duration_ms: Some(84211),
        });
        file.write(&status).unwrap();
        assert_eq!(
            read(),
            serde_json::json!({ "phase": "done", "current_service": null, "failure": null, "failure_detail": null,
                "services": [ { "name": "web", "state": "succeeded", "builder": "nextjs", "framework": "Next.js", "root": "apps/web", "runtime": "container",
                    "needs": { "database": { "DB_HOST": "host" }, "release": "prisma migrate deploy" },
                    "digest": format!("sha256:{}", "ab".repeat(32)), "image_bytes": 81234567, "port": 8080, "start": "next start -p $PORT",
                    "duration_ms": 84211 } ] })
        );
        status.failure = Some(Failure::BuildOutOfMemory);
        status.failure_detail = Some("killed".into());
        let sha = "ab".repeat(20);
        status.source = Some(Taken { sha: sha.clone(), branch: Some("main".into()), ..Taken::default() });
        file.write(&status).unwrap();
        assert_eq!(read()["failure"], "build_out_of_memory");
        let app =
            App { name: "api".into(), kind: "web", root: "api".into(), builder: "go", framework: None, build: None };
        status.choice = Some(Choice { service: "web".into(), apps: vec![app], compose: None });
        file.write(&status).unwrap();
        assert_eq!(
            read()["choice"],
            serde_json::json!({
                "service": "web", "apps": [{ "name": "api", "kind": "web", "root": "api", "builder": "go" }]
            })
        );
        let listed = |name: &str, image: Option<&str>| Listed {
            name: name.into(),
            built: image.is_none(),
            image: image.map(str::to_owned),
            started: true,
        };
        let services = vec![listed("vote", None), listed("redis", Some("redis:alpine"))];
        let compose = Some(Box::new(Offer { file: "compose.yaml".into(), wanted: false, services }));
        status.choice = Some(Choice { service: "web".into(), apps: Vec::new(), compose });
        file.write(&status).unwrap();
        assert_eq!(
            read()["choice"],
            serde_json::json!({ "service": "web", "apps": [], "compose": { "file": "compose.yaml", "services": [
                { "name": "vote", "built": true, "started": true },
                { "name": "redis", "image": "redis:alpine", "started": true }
            ] } })
        );
        assert_eq!(
            read()["source"],
            serde_json::json!({ "sha": sha, "branch": "main", "message": "", "author": "", "host_key": null })
        );
        // No temporary file is left, and nothing else appears in the directory.
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["status.json"]);
        for (failure, name) in [
            (Failure::ConfigInvalid, "config_invalid"),
            (Failure::DetectionFailed, "detection_failed"),
            (Failure::StartCommandRequired, "start_command_required"),
            (Failure::SourceFetchFailed, "source_fetch_failed"),
            (Failure::BuildFailed, "build_failed"),
            (Failure::BuildTimeout, "build_timeout"),
            (Failure::BuildEnvMissed, "build_env_missed"),
        ] {
            assert_eq!(serde_json::to_value(failure).unwrap(), name);
            assert_ne!(failure.exit_code(), 0);
        }
    }
}
