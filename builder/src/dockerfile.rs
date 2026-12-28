//! From which folder a Dockerfile is built. One that lies beside an app is often written for the top of the
//! repository, `docker build -f apps/web/Dockerfile .`, because the app needs what lies beside it.

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use crate::javascript;
use crate::paths::Checkout;

const MAX_SOURCES: usize = 400;

/// With these a command names one package of a workspace.
const PICKS: [&str; 8] = ["--filter", "-F", "--scope", "--workspace", "-w", "workspace", "workspaces", "prune"];

/// What a Dockerfile says of the folder that it is built from.
#[derive(Debug, Default)]
struct Said {
    /// What it takes out of this folder, by the paths from there.
    sources: Vec<String>,
    /// The words of its commands, line by line.
    commands: Vec<Vec<String>>,
}

impl Said {
    fn of(dockerfile: &str) -> Self {
        let mut said = Self::default();
        for line in instructions(dockerfile) {
            let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((&line, ""));
            match word.to_ascii_uppercase().as_str() {
                "COPY" | "ADD" => said.sources.extend(copied(rest)),
                "RUN" | "CMD" | "ENTRYPOINT" | "WORKDIR" => {
                    said.sources.extend(rest.split_whitespace().filter_map(mounted));
                    let words = rest.split(|c: char| c.is_whitespace() || "\"'`,=;()[]".contains(c));
                    said.commands.push(words.filter(|word| !word.is_empty()).map(str::to_owned).collect());
                }
                _ => {}
            }
        }
        said.sources.truncate(MAX_SOURCES);
        said
    }

    fn words(&self) -> impl Iterator<Item = &str> {
        self.commands.iter().flatten().map(String::as_str)
    }

    /// Whether a command names the folder `below` as one sees it from above: `./cmd/api`, `apps/web/server.js`.
    /// One word alone may be anything.
    fn names(&self, below: &str) -> bool {
        self.words().map(|word| word.trim_start_matches("./").trim_end_matches("...")).any(|word| {
            word.strip_prefix(below)
                .is_some_and(|rest| if rest.is_empty() { below.contains('/') } else { rest.starts_with('/') })
        })
    }

    /// The same with the place in the image before it: `/app/apps/web`.
    fn places(&self, below: &str) -> bool {
        let inside = format!("/{below}");
        below.contains('/')
            && self.words().any(|word| {
                word.starts_with('/')
                    && word.match_indices(&inside).any(|(at, found)| {
                        let rest = word.get(at + found.len()..).unwrap_or_default();
                        rest.is_empty() || rest.starts_with('/')
                    })
            })
    }

    /// Whether a command picks this package out of a workspace: `turbo prune web`, `yarn workspace web build`.
    fn picks(&self, package: &str) -> bool {
        self.commands.iter().any(|words| {
            words.iter().any(|word| PICKS.contains(&word.as_str()))
                && words.iter().any(|word| word.trim_end_matches("...") == package)
        })
    }
}

/// Its instructions, each in one line.
pub fn instructions(dockerfile: &str) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut goes_on = false;
    // The words that end the texts which the last instruction has below it.
    let mut texts: VecDeque<String> = VecDeque::new();
    for line in dockerfile.lines().map(str::trim) {
        if let Some(end) = texts.front() {
            if line == end {
                texts.pop_front();
            } else if let Some(run) = all.last_mut().filter(|last| is_run(last)) {
                // They are its commands.
                run.extend([" ", line]);
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (part, open) = line.strip_suffix('\\').map_or((line, false), |part| (part, true));
        match all.last_mut().filter(|_| goes_on) {
            Some(last) => last.extend([" ", part]),
            None => all.push(part.to_owned()),
        }
        goes_on = open;
        if !open {
            texts = all.last().map(|last| below(last)).unwrap_or_default();
        }
    }
    all
}

fn is_run(instruction: &str) -> bool {
    instruction.get(..4).is_some_and(|word| word.eq_ignore_ascii_case("run "))
}

/// The words that end the texts below an instruction: `RUN <<EOF`, `COPY <<-"END" /etc/a.conf`.
fn below(instruction: &str) -> VecDeque<String> {
    let takes = ["run ", "copy ", "add "];
    if !takes.iter().any(|word| instruction.get(..word.len()).is_some_and(|start| start.eq_ignore_ascii_case(word))) {
        return VecDeque::new();
    }
    let end = |word: &str| {
        let end = word.strip_prefix("<<")?.trim_start_matches('-').trim_matches(['"', '\'']);
        let is_name = end.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        (is_name && end.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).then(|| end.to_owned())
    };
    instruction.split_whitespace().filter_map(end).collect()
}

/// What `COPY` and `ADD` take out of the folder.
fn copied(rest: &str) -> Vec<String> {
    let words = rest.split_whitespace();
    if words.clone().any(|word| word.starts_with("--from")) {
        return Vec::new();
    }
    let words: Vec<&str> = words.skip_while(|word| word.starts_with("--")).collect();
    let mut paths: Vec<String> = match words.first() {
        Some(first) if first.starts_with('[') => serde_json::from_str(&words.join(" ")).unwrap_or_default(),
        _ => words.iter().map(|word| (*word).to_owned()).collect(),
    };
    // The last one is where they go.
    paths.pop();
    paths.iter().filter_map(|path| plain(path)).collect()
}

/// What `RUN --mount=type=bind,source=uv.lock` shows of it.
fn mounted(word: &str) -> Option<String> {
    let mount = word.strip_prefix("--mount=")?;
    let of = |keys: &[&str]| {
        mount.split(',').filter_map(|field| field.split_once('=')).find(|(key, _)| keys.contains(key)).map(|(_, v)| v)
    };
    let is_bind = of(&["type"]).is_none_or(|kind| kind == "bind") && of(&["from"]).is_none();
    plain(of(&["source", "src"]).filter(|_| is_bind)?)
}

/// As a path from the folder. `None`: it says nothing of what has to be there. Of a pattern that may fit nothing
/// (`yarn.lock*`) only the folder before it has to.
fn plain(source: &str) -> Option<String> {
    if source.contains("://") || source.contains('$') || source.starts_with("git@") || source.starts_with("<<") {
        return None;
    }
    let parts = source.split('/').filter(|part| !matches!(*part, "" | "." | ".."));
    let path = parts.take_while(|part| !part.contains(['*', '?', '['])).collect::<Vec<_>>().join("/");
    (!path.is_empty()).then_some(path)
}

/// The folder that this Dockerfile of the folder `dir` is built from: the one where most of what it copies lies, and
/// where that does not tell, the one that its commands speak from.
pub fn context(checkout: &Checkout, dir: &Path, dockerfile: &str) -> PathBuf {
    let said = Said::of(dockerfile);
    let there = |base: &Path, path: &str| matches!(checkout.resolve(base, path), Ok(Some(_)));
    let missing = |base: &Path| said.sources.iter().filter(|source| !there(base, source)).count();
    let above: Vec<&Path> = dir.ancestors().skip(1).take_while(|above| above.starts_with(checkout.root())).collect();
    let Some((least, best)) = above.iter().map(|above| (missing(above), *above)).min_by_key(|(count, _)| *count) else {
        return dir.to_path_buf();
    };
    match missing(dir).cmp(&least) {
        Ordering::Greater => return best.to_path_buf(),
        Ordering::Less => return dir.to_path_buf(),
        Ordering::Equal => {}
    }
    let below = |above: &Path| dir.strip_prefix(above).ok().and_then(Path::to_str).unwrap_or_default().to_owned();
    let speaks = |above: &&&Path| {
        let below = below(above);
        said.names(&below) && !there(dir, &below)
    };
    if let Some(above) = above.iter().find(speaks) {
        return above.to_path_buf();
    }
    // An app of a JavaScript workspace is installed with the lockfile of all.
    let whole = javascript::workspace(checkout, dir).filter(|_| !javascript::is_locked(checkout, dir));
    let name = javascript::package(checkout, dir).and_then(|package| package.name);
    let picked = name.is_some_and(|name| said.picks(&name));
    whole.filter(|whole| picked || said.places(&below(whole))).unwrap_or_else(|| dir.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;

    /// The folder that the Dockerfile of `folder` is built from, beside these files.
    fn built_from(folder: &str, dockerfile: &str, files: &[(&str, &str)]) -> String {
        let own = format!("{folder}/Dockerfile");
        let mut all = vec![(own.as_str(), dockerfile)];
        all.extend(files);
        let (_tmp, checkout) = dir(&all);
        let context = context(&checkout, &checkout.root().join(folder), dockerfile);
        let below = context.strip_prefix(checkout.root()).unwrap().to_str().unwrap();
        if below.is_empty() { ".".to_owned() } else { below.to_owned() }
    }

    const WORKSPACE: [(&str, &str); 5] = [
        ("package.json", r#"{"workspaces":["apps/*","packages/*"]}"#),
        ("yarn.lock", ""),
        ("apps/web/package.json", r#"{"name":"@shop/web"}"#),
        ("apps/web/src/index.js", ""),
        ("packages/words/package.json", r#"{"name":"words"}"#),
    ];

    #[test]
    fn where_its_files_lie() {
        let web = |dockerfile: &str| built_from("apps/web", dockerfile, &WORKSPACE);
        // Written for the top, as in the examples of Turborepo, and for the folder.
        assert_eq!(
            web("FROM node\nCOPY package.json yarn.lock ./\nCOPY apps/web/package.json apps/web/\nCOPY . .\n"),
            "."
        );
        assert_eq!(web("FROM node\nCOPY package.json ./\nCOPY src ./src\nRUN npm install\n"), "apps/web");
        assert_eq!(web("FROM node\nCOPY [\"apps/web/package.json\", \"./\"]\n"), ".");
        assert_eq!(web("FROM node\nRUN --mount=type=bind,source=yarn.lock,target=yarn.lock yarn install\n"), ".");
        // What is no file of the repository says nothing.
        for line in [
            "COPY --from=build /app/apps/web/dist ./dist",
            "RUN --mount=type=bind,from=build,source=packages,target=/p ls /p",
            "RUN --mount=type=cache,target=/root/.cache npm install",
            "ADD https://example.com/apps/web/yarn.lock ./",
            "COPY $APP/yarn.lock ./",
            "COPY package.json yarn.lock* pnpm-lock.yaml* ./",
            "# COPY yarn.lock ./",
        ] {
            assert_eq!(web(&format!("FROM node\n{line}\n")), "apps/web", "{line}");
        }
        assert_eq!(
            web("FROM node\nCOPY --link --chown=node:node \\\n  # the packages\n  packages/*/package.json \\\n  ./\n"),
            "."
        );
        // Missing everywhere, as what another step makes.
        assert_eq!(web("FROM node\nCOPY dist ./dist\n"), "apps/web");
        assert_eq!(web("FROM node\nCOPY ../../yarn.lock ./\n"), ".");
    }

    #[test]
    fn the_nearest_folder_that_has_them() {
        let files = [("back/go.mod", "module shop"), ("back/cmd/api/main.go", ""), ("go.work", "")];
        let api = |dockerfile: &str| built_from("back/cmd/api", dockerfile, &files);
        assert_eq!(api("FROM golang\nCOPY go.mod ./\nCOPY . .\n"), "back");
        assert_eq!(api("FROM golang\nCOPY . .\nRUN go build -o /bin/api ./cmd/api\n"), "back");
        assert_eq!(api("FROM golang\nCOPY . .\nRUN go build -o /bin/api ./back/cmd/api\n"), ".");
        assert_eq!(api("FROM golang\nCOPY main.go .\nRUN go build -o /bin/api .\nCMD [\"api\"]\n"), "back/cmd/api");
        // The way that sources of Go had in an image once.
        let old =
            "FROM golang\nADD . /go/src/example.com/shop/back/cmd/api\nRUN go install example.com/shop/back/cmd/api\n";
        assert_eq!(api(old), "back/cmd/api");
    }

    #[test]
    fn an_app_that_is_picked_out_of_a_workspace() {
        let web =
            |lines: &str| built_from("apps/web", &format!("FROM node\nWORKDIR /app\nCOPY . .\n{lines}\n"), &WORKSPACE);
        for line in [
            "RUN npx turbo prune @shop/web --docker",
            "RUN npx turbo run build --filter=@shop/web...",
            "RUN yarn workspace @shop/web build",
            "RUN yarn install && yarn build --filter=./apps/web",
            "WORKDIR /app/apps/web",
            "CMD [\"node\", \"apps/web/src/index.js\"]",
            "CMD node /app/apps/web/src/index.js",
        ] {
            assert_eq!(web(line), ".", "{line}");
        }
        for line in
            ["RUN npm install && npm run build", "WORKDIR /apps/web-shop", "ENV NAME=@shop/web", "RUN echo @shop/web"]
        {
            assert_eq!(web(line), "apps/web", "{line}");
        }
        // With a lockfile of its own it stands for itself.
        let mut files = WORKSPACE.to_vec();
        files.push(("apps/web/package-lock.json", "{}"));
        assert_eq!(
            built_from("apps/web", "FROM node\nCOPY . /app/apps/web\nWORKDIR /app/apps/web\n", &files),
            "apps/web"
        );
    }

    #[test]
    fn at_the_top_there_is_no_other() {
        let (_tmp, checkout) = dir(&[("Dockerfile", "FROM node\nCOPY nothing ./\n")]);
        assert_eq!(context(&checkout, checkout.root(), "FROM node\nCOPY nothing ./\n"), checkout.root());
    }
}
