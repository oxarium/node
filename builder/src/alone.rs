//! How a service of a compose file runs here, where nobody's folder lies over its image: out of which stage of which
//! Dockerfile, with whose command, and without which of its mounts.

use oxa_compose::{Fault, FromDockerfile, Mounted, Wanted, is_for_data};

use crate::developing::{Purpose, purpose};
use crate::image::{Dockerfile, clean, is_for_developing, what_for};
use crate::javascript::{self, Package};
use crate::paths::Checkout;

const MAX_DOCKERFILE: u64 = 256 * 1024;
/// So many files of a folder tell whether an image has it.
const MAX_FILES: usize = 2000;
const MAX_DEPTH: usize = 8;

/// The endings of code, and of what is made together with it.
const CODE: [&str; 44] = [
    "astro", "cjs", "clj", "cs", "css", "cts", "dart", "ejs", "erb", "erl", "ex", "exs", "fs", "gleam", "go", "gradle",
    "haml", "hbs", "heex", "hs", "htm", "html", "java", "jinja", "js", "jsx", "kt", "less", "lua", "mjs", "mts", "php",
    "pl", "py", "rb", "rs", "sass", "scala", "scss", "svelte", "swift", "ts", "tsx", "vue",
];
/// Words of a file's name that say that it is for a server.
const FOR_SERVERS: [&str; 3] = ["prod", "production", "release"];
/// Words of a command that makes something of the code and starts nothing.
const MAKES: [&str; 5] = ["assets", "build", "bundle", "compile", "watch"];

/// A service as its file has it, with what is known beside that.
pub struct Subject<'a> {
    pub checkout: &'a Checkout,
    pub wanted: &'a Wanted,
    pub mounts: Vec<&'a Mounted>,
    /// The values for the `ARG`s of its Dockerfile.
    pub args: &'a [(String, String)],
    /// Another service is made of the same Dockerfile, and only its command tells this one from it.
    pub is_one_of_several: bool,
}

/// What is built for a service.
pub struct Made {
    /// From the top of the repository.
    pub dockerfile: String,
    pub target: Option<String>,
    pub says: FromDockerfile,
}

/// A folder of the repository that lies over something of the image.
struct Folder<'a> {
    /// From the top of the repository.
    path: &'a str,
    to: String,
    /// Its code, or all that it has where that is none, by the paths in it.
    files: Vec<String>,
    has_code: bool,
    /// A service can get it without an image that has it.
    fits: bool,
}

/// How much of a folder an image has by itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Has {
    Nothing,
    Elsewhere,
    /// In the same place.
    There,
}

/// A stage that a service could run.
struct Candidate<'d> {
    /// The path of its Dockerfile.
    path: &'d str,
    dockerfile: &'d Dockerfile,
    stage: usize,
}

/// `fits`: whether a service can get what lies at a path of the repository.
pub fn decide(subject: &Subject<'_>, fits: &mut dyn FnMut(&str) -> bool) -> Made {
    let wanted = subject.wanted;
    let mut made =
        Made { dockerfile: wanted.dockerfile.clone(), target: wanted.target.clone(), says: FromDockerfile::default() };
    let text = match &wanted.inline {
        Some(text) => subject.has_context().then(|| (wanted.dockerfile.clone(), text.clone())),
        None => subject.dockerfile(&wanted.dockerfile).filter(|_| subject.has_context()),
    };
    let Some((path, text)) = text else {
        made.says.fault = Some(Fault::NoDockerfile);
        return made;
    };
    made.dockerfile.clone_from(&path);
    let own = Dockerfile::read(&text, subject.args);
    let Some(named) = own.stage(wanted.target.as_deref()) else {
        // Without any stage it is no Dockerfile, and what is wrong with it the build says.
        made.says.fault = wanted.target.as_ref().map(|_| Fault::NoStage);
        return made;
    };
    let others = if wanted.inline.is_none() { subject.for_servers(&path) } else { Vec::new() };
    let mut candidates = vec![Candidate { path: &path, dockerfile: &own, stage: named }];
    candidates.extend(own.product(named).map(|stage| Candidate { path: &path, dockerfile: &own, stage }));
    for (path, dockerfile) in &others {
        let last = dockerfile.stage(None);
        let stage = last.filter(|last| !dockerfile.is_for_developing(*last));
        let stage = stage.or_else(|| dockerfile.product(last?));
        candidates.extend(stage.map(|stage| Candidate { path, dockerfile, stage }));
    }
    let folders = subject.folders(fits);
    subject.choose(&mut made, &candidates, &folders);
    made
}

impl Subject<'_> {
    /// Its folder, from which the image is built, is there.
    fn has_context(&self) -> bool {
        matches!(self.checkout.resolve(self.checkout.root(), or_top(&self.wanted.context)), Ok(Some(at)) if at.is_dir())
    }

    /// The Dockerfile at a path, with the path that it really has. BuildKit takes a small `d` too.
    fn dockerfile(&self, path: &str) -> Option<(String, String)> {
        let read = |path: &str| {
            let bytes = self.checkout.read(self.checkout.root(), path, MAX_DOCKERFILE).ok()??;
            Some((path.to_owned(), String::from_utf8_lossy(&bytes).into_owned()))
        };
        let small = || path.strip_suffix("Dockerfile").map(|before| format!("{before}dockerfile"));
        read(path).or_else(|| read(&small()?))
    }

    /// The Dockerfiles beside one for developing that make the same for a server: `Dockerfile.prod`, `Dockerfile`.
    fn for_servers(&self, path: &str) -> Vec<(String, Dockerfile)> {
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        if !is_for_developing(name) {
            return Vec::new();
        }
        let Ok(Some(at)) = self.checkout.resolve(self.checkout.root(), or_top(folder)) else { return Vec::new() };
        let is_for_a_server = |word: &String| FOR_SERVERS.contains(&word.as_str());
        let own = what_for(name);
        let mut names: Vec<(bool, String)> = Vec::new();
        for other in self.checkout.file_names(&at).into_iter().filter(|other| !is_for_developing(other)) {
            let mut words = what_for(&other);
            let is_plain = !words.iter().any(is_for_a_server);
            words.retain(|word| !is_for_a_server(word));
            if words == own {
                names.push((is_plain, other));
            }
        }
        names.sort();
        let read = |(_, name): (bool, String)| {
            let (path, text) = self.dockerfile(&joined(folder, &name))?;
            Some((path, Dockerfile::read(&text, self.args)))
        };
        names.into_iter().filter_map(read).collect()
    }

    /// Those of its mounts that are folders and have something in them.
    fn folders(&self, fits: &mut dyn FnMut(&str) -> bool) -> Vec<Folder<'_>> {
        let mut folders = Vec::new();
        for mount in &self.mounts {
            let Some(to) = &mount.target else { continue };
            let at = self.checkout.resolve(self.checkout.root(), or_top(&mount.path));
            let Some(at) = at.ok().flatten().filter(|at| at.is_dir()) else { continue };
            let mut files = files(self.checkout, &at);
            if files.is_empty() {
                continue;
            }
            let has_code = files.iter().any(|file| is_code(file));
            if has_code {
                files.retain(|file| is_code(file));
            }
            folders.push(Folder { path: &mount.path, to: clean(to), files, has_code, fits: fits(&mount.path) });
        }
        folders
    }

    /// Where the scripts lie that its commands name. `works_in`: the folder of its container where they start.
    fn packages(&self, folders: &[Folder<'_>], works_in: Option<&str>) -> Vec<Package> {
        let works_in = self.wanted.working_dir.as_deref().or(works_in).map(clean);
        let mounted = works_in
            .as_deref()
            .and_then(|place| folders.iter().find_map(|folder| Some(joined(folder.path, below(place, &folder.to)?))));
        let beside = self.wanted.dockerfile.rsplit_once('/').map_or("", |(folder, _)| folder);
        let paths = mounted.into_iter().chain([self.wanted.context.clone(), beside.to_owned()]);
        let package = |path: String| {
            let at = self.checkout.resolve(self.checkout.root(), or_top(&path)).ok()??;
            javascript::package(self.checkout, &at)
        };
        paths.filter_map(package).collect()
    }

    fn choose(&self, made: &mut Made, candidates: &[Candidate<'_>], folders: &[Folder<'_>]) {
        let wanted = self.wanted;
        let Some(named) = candidates.first() else { return };
        let packages = self.packages(folders, named.dockerfile.folder(named.stage));
        let is_told = wanted.command.is_some() || wanted.entrypoint.is_some();
        let does = named.does(wanted, &packages);
        let overlaps = |folder: &&Folder<'_>| {
            below(folder.path, &wanted.context).is_some() || below(&wanted.context, folder.path).is_some()
        };
        let writes_there = folders.iter().any(|folder| overlaps(&folder))
            && ((is_told && does.is_none())
                || (named.dockerfile.is_copied_from(named.stage) && makes_something(wanted.command.as_deref())));
        if !wanted.has_ports && (does == Some(Purpose::Writing) || writes_there) {
            made.says.not_started = true;
            return;
        }
        let develops =
            matches!(does, Some(Purpose::Developing | Purpose::Writing)) || (!is_told && named.is_for_developing());
        let has = |candidate: &Candidate<'_>, folder: &Folder<'_>| candidate.has(folder, &wanted.context);
        let as_built = |candidate: &&Candidate<'_>| {
            let has_all = || folders.iter().all(|folder| folder.fits || has(candidate, folder) != Has::Nothing);
            !candidate.is_for_developing() && candidate.runs_by_itself(wanted, &packages) && has_all()
        };
        // Its command and its folders are for whoever develops it.
        let taken = if develops && !self.is_one_of_several { candidates.iter().find(as_built) } else { None };
        made.says.as_built = taken.is_some() && is_told;
        let is_built = taken.is_some();
        let taken = taken.unwrap_or_else(|| {
            let there = |candidate: &Candidate<'_>| {
                let counts =
                    |folder: &&Folder<'_>| (folder.has_code || !folder.fits) && has(candidate, folder) == Has::There;
                folders.iter().filter(counts).count()
            };
            // What it is developed with is only where the file says.
            let stays = does == Some(Purpose::Developing)
                && folders.iter().all(|folder| folder.fits || has(named, folder) == Has::There);
            let better = |best, other| if there(other) > there(best) { other } else { best };
            if stays { named } else { candidates.iter().skip(1).fold(named, better) }
        });
        for folder in folders {
            let has = has(taken, folder);
            let is_there = has == Has::There || (is_built && folder.has_code && has == Has::Elsewhere);
            // An app that keeps its data there writes into it.
            if is_there && (folder.has_code || !is_for_data(folder.path)) {
                made.says.left_out.push(folder.to.clone());
            } else if folder.has_code && !folder.fits && overlaps(&folder) {
                made.says.fault = Some(Fault::NoCode);
                made.says.left_out.push(folder.to.clone());
            }
        }
        made.says.ports = taken.dockerfile.ports(taken.stage).to_vec();
        if taken.path != named.path {
            made.says.dockerfile = Some(taken.path.to_owned());
            made.dockerfile = taken.path.to_owned();
            made.target = taken.dockerfile.target(taken.stage);
        } else if taken.stage != named.stage {
            made.target = taken.dockerfile.target(taken.stage);
            made.says.stage = Some(made.target.clone().unwrap_or_default());
        }
    }
}

impl Candidate<'_> {
    /// By its name, or that of its Dockerfile.
    fn is_for_developing(&self) -> bool {
        let name = self.path.rsplit('/').next().unwrap_or(self.path);
        is_for_developing(name) || self.dockerfile.is_for_developing(self.stage)
    }

    /// What a service does that runs it with the words of its file.
    fn does(&self, wanted: &Wanted, packages: &[Package]) -> Option<Purpose> {
        let (before, command) = words(wanted, self.dockerfile, self.stage);
        does(before, command, packages)
    }

    /// Whether its image is enough without the words of the file.
    fn runs_by_itself(&self, wanted: &Wanted, packages: &[Package]) -> bool {
        let (before, command) = (self.dockerfile.entrypoint(self.stage), self.dockerfile.command(self.stage));
        // The file has the command for an entry point that has none.
        let is_open = self.dockerfile.is_open(self.stage) && wanted.command.is_some() && wanted.entrypoint.is_none();
        let is_silent = before.is_empty() && command.is_empty();
        self.dockerfile.runs(self.stage)
            && !is_open
            && (is_silent || does(before, command, packages) == Some(Purpose::Running))
    }

    fn has(&self, folder: &Folder<'_>, context: &str) -> Has {
        let takes = self.dockerfile.takes(self.stage);
        let (mut somewhere, mut there) = (0, 0);
        for file in &folder.files {
            let path = joined(folder.path, file);
            let Some(inside) = below(&path, context) else { continue };
            let places: Vec<Option<String>> = takes.iter().filter_map(|take| take.place_of(inside)).collect();
            somewhere += usize::from(!places.is_empty());
            let wanted = clean(&format!("{}/{file}", folder.to));
            // `COPY . $APP_HOME`: whoever mounts the same over it knows the place.
            let is_there = |place: &Option<String>| place.as_ref().is_none_or(|place| *place == wanted);
            there += usize::from(places.iter().any(is_there));
        }
        let is_most = |count: usize| count * 2 >= folder.files.len();
        if is_most(there) {
            Has::There
        } else if is_most(somewhere) {
            Has::Elsewhere
        } else {
            Has::Nothing
        }
    }
}

/// What a service starts with the words of its file: what stands before each command, and the command.
pub fn words<'w>(wanted: &'w Wanted, dockerfile: &'w Dockerfile, stage: usize) -> (&'w [String], &'w [String]) {
    match (&wanted.entrypoint, &wanted.command) {
        // Another entry point is there without the command of the image.
        (Some(before), command) => (before.as_slice(), command.as_deref().unwrap_or_default()),
        (None, Some(command)) => (dockerfile.entrypoint(stage), command.as_slice()),
        (None, None) => (dockerfile.entrypoint(stage), dockerfile.command(stage)),
    }
}

/// What a command does behind the words that stand before it.
fn does(before: &[String], command: &[String], packages: &[Package]) -> Option<Purpose> {
    let whole = purpose(&[before, command].concat(), packages);
    let is_program = command.first().is_some_and(|word| !word.starts_with('-'));
    if before.is_empty() || !is_program {
        return whole;
    }
    // `/entrypoint.sh npm run dev`: a script before it may only hand it on, and says nothing of it.
    let own = purpose(command, packages)?;
    Some(whole.map_or(own, |whole| whole.min(own)))
}

fn makes_something(command: Option<&[String]>) -> bool {
    let words = command.unwrap_or_default().iter().flat_map(|word| word.split(|c: char| !c.is_ascii_alphanumeric()));
    words.into_iter().any(|word| MAKES.contains(&word))
}

/// The files in a folder that people write, by the paths in it.
pub fn files(checkout: &Checkout, at: &std::path::Path) -> Vec<String> {
    let (mut all, mut level) = (Vec::new(), vec![String::new()]);
    for _ in 0..MAX_DEPTH {
        let mut next = Vec::new();
        for folder in &level {
            for (name, is_dir) in checkout.entries(&at.join(folder)) {
                if is_dir { &mut next } else { &mut all }.push(joined(folder, &name));
            }
            if all.len() > MAX_FILES {
                all.truncate(MAX_FILES);
                return all;
            }
        }
        level = next;
    }
    all
}

fn is_code(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, ending)| CODE.contains(&ending.to_ascii_lowercase().as_str()))
}

/// The top of the repository as a path that [`Checkout`] takes.
pub fn or_top(path: &str) -> &str {
    if path.is_empty() { "." } else { path }
}

pub fn joined(folder: &str, name: &str) -> String {
    if folder.is_empty() || name.is_empty() { format!("{folder}{name}") } else { format!("{folder}/{name}") }
}

/// The way to `path` from a folder that it lies in, or that it is.
pub fn below<'p>(path: &'p str, folder: &str) -> Option<&'p str> {
    if folder.is_empty() {
        return Some(path);
    }
    let rest = path.strip_prefix(folder)?;
    if rest.is_empty() || folder.ends_with('/') { Some(rest) } else { rest.strip_prefix('/') }
}
