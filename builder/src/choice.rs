//! A folder that holds several apps, or a compose file beside them: which of them run, a person says.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::detect::{Builder, Found};

/// What a person is asked, about one service of the project.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Choice {
    pub service: String,
    pub apps: Vec<App>,
    /// What can run in place of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose: Option<Box<Offer>>,
}

/// A compose file of the repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Offer {
    /// Its path from the top.
    pub file: String,
    /// The repository says itself that it runs on Oxarium: nobody has to be asked.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub wanted: bool,
    pub services: Vec<Listed>,
}

/// One of its services, for a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Listed {
    pub name: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub built: bool,
    /// The image of others that it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// It starts by itself.
    pub started: bool,
}

/// One of the apps, as a service of its own would be set up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct App {
    pub name: String,
    /// `worker`: it answers nobody.
    pub kind: &'static str,
    pub root: String,
    pub builder: &'static str,
    /// What it is made with, as people call it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub framework: Option<&'static str>,
    /// Its build command, where one folder holds several.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
}

/// Why a folder does not say by itself what is built from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unclear {
    pub detail: String,
    /// What it may be. Empty: it cannot run as it is.
    pub apps: Vec<App>,
}

impl From<String> for Unclear {
    fn from(detail: String) -> Self {
        Self { detail, apps: Vec::new() }
    }
}

const MAX_APPS: usize = 20;
/// Of a service's name.
const MAX_NAME: usize = 20;
/// Programs that work and answer nobody, by a word in their name.
const WORKERS: [&str; 7] = ["bot", "consumer", "cron", "queue", "scheduler", "worker", "workers"];

/// `apps/Web_Shop` as the name of a service: `apps-web-shop`.
fn fitting(text: &str) -> String {
    let words = text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty());
    let mut name = words.collect::<Vec<_>>().join("-").to_ascii_lowercase();
    if !name.starts_with(|c: char| c.is_ascii_lowercase()) {
        name.insert_str(0, "app-");
    }
    name.truncate(MAX_NAME);
    name.trim_end_matches('-').to_owned()
}

/// The names of the services so far.
#[derive(Default)]
struct Taken(BTreeSet<String>);

impl Taken {
    /// This one, or the next that is free: `web-2`.
    fn next(&mut self, wanted: &str) -> String {
        let mut name = wanted.to_owned();
        let mut n = 1;
        while !self.0.insert(name.clone()) {
            n += 1;
            let begin: String = wanted.chars().take(MAX_NAME - 3).collect();
            name = format!("{}-{n}", begin.trim_end_matches('-'));
        }
        name
    }
}

/// Whether it has visitors. What draws pages has, whatever it is called, and so has what names a port (not `silent`).
fn kind(name: &str, builder: Builder, silent: bool) -> &'static str {
    use Builder::{Bun, Go, Node, Python, Ruby, Rust};
    let is_server = matches!(builder, Node | Bun | Go | Rust | Python | Ruby);
    let works = name.split('-').any(|word| WORKERS.contains(&word));
    if (is_server || silent) && works { "worker" } else { "web" }
}

/// The apps in these folders, each with a name of its own: that of its folder, with the way there where another one is
/// called the same.
pub fn in_folders(folders: &[(String, Found)]) -> Vec<App> {
    let last = |path: &str| fitting(path.rsplit('/').next().unwrap_or(path));
    let mut taken = Taken::default();
    let apps = folders.iter().take(MAX_APPS).map(|(root, found)| {
        let alike = folders.iter().filter(|(other, _)| last(other) == last(root)).count();
        let name = taken.next(&if alike > 1 { fitting(root) } else { last(root) });
        App {
            kind: kind(&name, found.builder, found.silent),
            name,
            root: root.clone(),
            builder: found.builder.as_str(),
            framework: found.framework,
            build: None,
        }
    });
    apps.collect()
}

/// The programs of one folder, each with its framework. `build` says how one of them is built.
pub fn programs(
    builder: Builder,
    programs: &[(&str, Option<&'static str>)],
    build: impl Fn(&str) -> String,
) -> Vec<App> {
    let mut taken = Taken::default();
    let apps = programs.iter().take(MAX_APPS).map(|(program, framework)| {
        let name = taken.next(&fitting(program));
        App {
            kind: kind(&name, builder, false),
            name,
            root: ".".to_owned(),
            builder: builder.as_str(),
            framework: *framework,
            build: Some(build(program)),
        }
    });
    apps.collect()
}

/// All of them, each still with a name of its own.
pub fn together(mut apps: Vec<App>, more: impl IntoIterator<Item = App>) -> Vec<App> {
    let mut taken = Taken(apps.iter().map(|app| app.name.clone()).collect());
    let more = more.into_iter().take(MAX_APPS.saturating_sub(apps.len()));
    apps.extend(more.map(|app| App { name: taken.next(&app.name), ..app }));
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_has_a_name_that_a_service_can_have() {
        let named = |folders: &[&str]| {
            let found = |root: &&str| ((*root).to_owned(), Found::new(Builder::Nextjs));
            let folders: Vec<_> = folders.iter().map(found).collect();
            in_folders(&folders).into_iter().map(|app| app.name).collect::<Vec<_>>()
        };
        assert_eq!(named(&["apps/web", "apps/Docs_v2", "server"]), ["web", "docs-v2", "server"]);
        assert_eq!(named(&["apps/web", "packages/web", "api"]), ["apps-web", "packages-web", "api"]);
        assert_eq!(named(&["2024", "apps/2025!"]), ["app-2024", "app-2025"]);
        assert_eq!(named(&["apps/x_y", "apps/x-y"]), ["apps-x-y", "apps-x-y-2"]);
        let long = named(&["apps/the-shop-of-the-company-a", "apps/the-shop-of-the-company-b"]);
        assert_eq!(long, ["apps-the-shop-of-the", "apps-the-shop-of-2"]);
        assert!(long.iter().all(|name| name.len() <= MAX_NAME));
    }

    #[test]
    fn programs_of_one_folder_differ_in_how_they_are_built() {
        let build = |name: &str| format!("go build -o server ./cmd/{name}");
        let apps = programs(Builder::Go, &[("api", Some("Gin")), ("Mail_Worker", None)], build);
        let said: Vec<_> = apps.iter().map(|app| (app.name.as_str(), app.kind, app.build.as_deref())).collect();
        let api = ("api", "web", Some("go build -o server ./cmd/api"));
        assert_eq!(said, [api, ("mail-worker", "worker", Some("go build -o server ./cmd/Mail_Worker"))]);
    }

    #[test]
    fn folders_and_programs_stand_in_one_list() {
        let folders = [("apps/api".to_owned(), Found::new(Builder::Node))];
        let programs = programs(Builder::Go, &[("api", None), ("jobs", None)], |name| format!("go build ./cmd/{name}"));
        let all = together(in_folders(&folders), programs.clone());
        let names: Vec<&str> = all.iter().map(|app| app.name.as_str()).collect();
        assert_eq!(names, ["api", "api-2", "jobs"]);
        assert_eq!(together(vec![all[0].clone(); MAX_APPS], programs).len(), MAX_APPS);
    }

    #[test]
    fn a_page_about_workers_has_visitors() {
        assert_eq!(kind("queue", Builder::Nextjs, false), "web");
        assert_eq!(kind("queue", Builder::Node, false), "worker");
        assert_eq!(kind("robot", Builder::Node, false), "web");
        assert_eq!(kind("worker", Builder::Dockerfile, false), "web");
        assert_eq!(kind("worker", Builder::Dockerfile, true), "worker");
        assert_eq!(kind("vote", Builder::Dockerfile, true), "web");
    }
}
