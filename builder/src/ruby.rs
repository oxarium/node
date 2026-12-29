//! Ruby: Rails, and whatever else answers through Rack. Which Ruby a project runs with, its own files say; it gets the
//! newest of that line, which has its repairs (`templates/ruby`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::detect::{Builder, Found, text};
use crate::disk::Disk;
use crate::needs::{Known, speaks};
use crate::paths::Checkout;

/// Where a project lists its gems.
pub const FILES: [&str; 2] = ["Gemfile", "gems.rb"];

const MAX_FILES: usize = 300;

/// The lines of Ruby that there are, in the order in which one is taken where several do. The last is new: many a gem
/// has nothing finished for it.
const LINES: [(u32, u32); 6] = [(3, 4), (4, 0), (3, 3), (3, 2), (3, 1), (4, 1)];

/// What stands between quotes in a line.
fn quoted(line: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find(['"', '\'']) {
        let (quote, after) = rest[at..].split_at(1);
        let Some(end) = after.find(quote) else { break };
        found.push(&after[..end]);
        rest = &after[end + 1..];
    }
    found
}

/// A file of Ruby or YAML, without its comments.
fn code(checkout: &Checkout, dir: &Path, names: &[&str]) -> String {
    let text = text(checkout, dir, names).unwrap_or_default();
    text.lines().filter(|line| !line.trim_start().starts_with('#')).fold(String::new(), |all, line| all + line + "\n")
}

/// The gems of a project, those that others bring too, and the version of each as far as it is known.
fn gems(checkout: &Checkout, dir: &Path) -> BTreeMap<String, String> {
    let mut gems = BTreeMap::new();
    for line in code(checkout, dir, &FILES).lines() {
        let line = line.trim_start();
        if let Some(name) = line.strip_prefix("gem").filter(|rest| rest.starts_with([' ', '('])).map(quoted) {
            gems.extend(name.first().map(|name| ((*name).to_owned(), String::new())));
        }
    }
    // `    rails (8.1.4)`: with two spaces more it is what that one stands on.
    let lock = text(checkout, dir, &["Gemfile.lock", "gems.locked"]).unwrap_or_default();
    for line in lock.lines().filter_map(|line| line.strip_prefix("    ")) {
        if let Some((name, version)) = line.split_once(" (").filter(|_| !line.starts_with(' ')) {
            gems.insert(name.to_owned(), version.trim_end_matches(')').to_owned());
        }
    }
    gems
}

/// What a project says of its Ruby: `3.3.5`, `~> 3.2`, `>= 3.1`. Of several places the most exact one has the word.
fn asked(checkout: &Checkout, dir: &Path) -> Vec<String> {
    let is_one = |version: &&str| version.starts_with(|c: char| c.is_ascii_digit());
    let own = text(checkout, dir, &[".ruby-version"]).unwrap_or_default();
    let own = own.trim().trim_start_matches("ruby-");
    let tools = text(checkout, dir, &[".tool-versions"]).unwrap_or_default();
    let tools = tools.lines().find_map(|line| line.trim().strip_prefix("ruby ")?.split_whitespace().next());
    if let Some(version) = [Some(own), tools].into_iter().flatten().find(is_one) {
        return vec![version.to_owned()];
    }
    let gemfile = code(checkout, dir, &FILES);
    let line = gemfile.lines().map(str::trim).find(|line| line.starts_with("ruby ") || line.starts_with("ruby("));
    let is_asked = |text: &&str| text.starts_with(|c: char| c.is_ascii_digit() || "~<>=!".contains(c));
    let said: Vec<String> =
        line.map(quoted).unwrap_or_default().into_iter().filter(is_asked).map(str::to_owned).collect();
    if !said.is_empty() {
        return said;
    }
    let lock = text(checkout, dir, &["Gemfile.lock", "gems.locked"]).unwrap_or_default();
    let version = lock.split_once("RUBY VERSION").and_then(|(_, rest)| rest.trim_start().strip_prefix("ruby "));
    version.and_then(|rest| rest.split_whitespace().next()).map(str::to_owned).into_iter().collect()
}

/// Whether the newest Ruby of a line is one that is asked for. Of an exact version the line counts.
fn fits(line: (u32, u32), asked: &str) -> bool {
    let at = asked.find(|c: char| c.is_ascii_digit()).unwrap_or(asked.len());
    let (sign, version) = asked.split_at(at);
    let numbers: Vec<u32> =
        version.split('.').map_while(|n| n.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()).collect();
    let Some(&major) = numbers.first() else { return true };
    let than = (major, numbers.get(1).copied().unwrap_or(0));
    match sign.trim() {
        "~>" if numbers.len() < 3 => line.0 == major && line >= than,
        ">=" | ">" => line >= than,
        "<" | "<=" => line < than,
        "!=" => true,
        _ => line.0 == major && (numbers.len() < 2 || line == than),
    }
}

/// The line of Ruby that a project runs with. `Err`: why there is none.
pub fn line(checkout: &Checkout, dir: &Path) -> Result<String, String> {
    let asked = asked(checkout, dir);
    match LINES.iter().find(|line| asked.iter().all(|asked| fits(**line, asked))) {
        Some((major, minor)) => Ok(format!("{major}.{minor}")),
        None => {
            let mut there = LINES;
            there.sort_unstable();
            let there: Vec<String> = there.iter().map(|(major, minor)| format!("{major}.{minor}")).collect();
            let asked = asked.join(", ");
            Err(format!(
                "it asks for Ruby {asked}, and there is {}. Raise it in .ruby-version and in the Gemfile, or bring a \
                 Dockerfile",
                there.join(", ")
            ))
        }
    }
}

/// Whether it is an application of Rails.
pub fn is_rails(checkout: &Checkout, dir: &Path) -> bool {
    code(checkout, dir, &["config/application.rb"]).contains("Rails::Application")
}

/// Whether it answers visitors: a project of another language may have a Gemfile for its tools.
pub fn answers(checkout: &Checkout, dir: &Path) -> bool {
    let has = |name: &str| checkout.has_file(dir, name);
    FILES.iter().any(|name| has(name)) && (has("config.ru") || is_rails(checkout, dir))
}

/// What `rails new` writes into the Dockerfile of every project, from 7.1 on, command by command. Versions and packages,
/// which are not the same in each of them, are looked at by themselves.
const OF_RAILS: [&str; 53] = [
    "FROM registry.docker.com/library/ruby:$RUBY_VERSION-slim as base",
    "FROM docker.io/library/ruby:$RUBY_VERSION-slim AS base",
    "WORKDIR /rails",
    "ENV RAILS_ENV=\"production\" BUNDLE_DEPLOYMENT=\"1\" BUNDLE_PATH=\"/usr/local/bundle\" BUNDLE_WITHOUT=\"development\"",
    "ENV RAILS_ENV=\"production\" BUNDLE_DEPLOYMENT=\"1\" BUNDLE_PATH=\"/usr/local/bundle\" BUNDLE_WITHOUT=\"development\" \
     LD_PRELOAD=\"/usr/local/lib/libjemalloc.so\"",
    "FROM base as build",
    "FROM base AS build",
    "apt-get update -qq",
    "ln -s /usr/lib/$(uname -m)-linux-gnu/libjemalloc.so.2 /usr/local/lib/libjemalloc.so",
    "rm -rf /var/lib/apt/lists /var/cache/apt/archives",
    "ENV PATH=/usr/local/node/bin:$PATH",
    "curl -sL https://github.com/nodenv/node-build/archive/master.tar.gz | tar xz -C /tmp/",
    "/tmp/node-build-master/bin/node-build \"${NODE_VERSION}\" /usr/local/node",
    "npm install -g yarn@$YARN_VERSION",
    "rm -rf /tmp/node-build-master",
    "corepack enable",
    "yarn set version $YARN_VERSION",
    "ENV BUN_INSTALL=/usr/local/bun",
    "ENV PATH=/usr/local/bun/bin:$PATH",
    "curl -fsSL https://bun.sh/install | bash -s -- \"bun-v${BUN_VERSION}\"",
    "COPY Gemfile Gemfile.lock ./",
    "COPY Gemfile Gemfile.lock vendor ./",
    "COPY vendor/* ./vendor/",
    "bundle install",
    "rm -rf ~/.bundle/ \"${BUNDLE_PATH}\"/ruby/*/cache \"${BUNDLE_PATH}\"/ruby/*/bundler/gems/*/.git",
    "bundle exec bootsnap precompile --gemfile",
    "bundle exec bootsnap precompile -j 1 --gemfile",
    "COPY package.json yarn.lock ./",
    "yarn install --frozen-lockfile",
    "yarn install --immutable",
    "COPY package.json bun.lockb ./",
    "COPY package.json bun.lock* ./",
    "bun install --frozen-lockfile",
    "COPY . .",
    "bundle exec bootsnap precompile app/ lib/",
    "bundle exec bootsnap precompile -j 1 app/ lib/",
    "chmod +x bin/*",
    "SECRET_KEY_BASE_DUMMY=1 ./bin/rails assets:precompile",
    "rm -rf node_modules",
    "FROM base",
    "COPY --from=build /usr/local/bundle /usr/local/bundle",
    "COPY --from=build /rails /rails",
    "COPY --from=build \"${BUNDLE_PATH}\" \"${BUNDLE_PATH}\"",
    "COPY --chown=rails:rails --from=build \"${BUNDLE_PATH}\" \"${BUNDLE_PATH}\"",
    "COPY --chown=rails:rails --from=build /rails /rails",
    "groupadd --system --gid 1000 rails",
    "USER rails:rails",
    "USER 1000:1000",
    "ENTRYPOINT [\"/rails/bin/docker-entrypoint\"]",
    "EXPOSE 3000",
    "EXPOSE 80",
    "CMD [\"./bin/rails\", \"server\"]",
    "CMD [\"./bin/thrust\", \"./bin/rails\", \"server\"]",
];

/// Its packages of the system.
const PACKAGES_OF_RAILS: [&str; 15] = [
    "build-essential",
    "curl",
    "default-libmysqlclient-dev",
    "default-mysql-client",
    "git",
    "libjemalloc2",
    "libpq-dev",
    "libvips",
    "libyaml-dev",
    "node-gyp",
    "pkg-config",
    "postgresql-client",
    "python-is-python3",
    "sqlite3",
    "unzip",
];

/// The same of what that image begins with, `bin/docker-entrypoint`.
const START_OF_RAILS: [&str; 13] = [
    "if [ -z \"${LD_PRELOAD+x}\" ]",
    "[ -f /usr/lib/*/libjemalloc.so.2 ]; then",
    "export LD_PRELOAD=\"$(echo /usr/lib/*/libjemalloc.so.2)\"",
    "if [ -z \"${LD_PRELOAD+x}\" ]; then",
    "LD_PRELOAD=$(find /usr/lib -name libjemalloc.so.2 -print -quit)",
    "export LD_PRELOAD",
    "if [ \"${1}\" == \"./bin/rails\" ]",
    "[ \"${2}\" == \"server\" ]; then",
    "if [ \"${@: -2:1}\" == \"./bin/rails\" ]",
    "[ \"${@: -1:1}\" == \"server\" ]; then",
    "./bin/rails db:prepare",
    "fi",
    "exec \"${@}\"",
];

/// The commands of a Dockerfile or of a script, without comments and with single spaces.
fn commands(file: &str) -> Vec<String> {
    let lines = file.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'));
    let whole = lines.fold(String::new(), |all, line| match line.strip_suffix('\\') {
        Some(line) => all + line + " ",
        None => all + line + "\n",
    });
    let words = |command: &str| command.split_whitespace().collect::<Vec<_>>().join(" ");
    whole.lines().flat_map(|line| line.split("&& ")).map(words).filter(|command| !command.is_empty()).collect()
}

fn is_of_rails(command: &str) -> bool {
    let command = command.strip_prefix("RUN ").unwrap_or(command);
    let all_of = |rest: &str, known: &[&str]| rest.split(' ').all(|word| known.contains(&word));
    if let Some(packages) = command.strip_prefix("apt-get install --no-install-recommends -y ") {
        return all_of(packages, &PACKAGES_OF_RAILS);
    }
    if let Some(folders) = command.strip_prefix("chown -R rails:rails ") {
        return all_of(folders, &["db", "log", "storage", "tmp"]);
    }
    let version = command.strip_prefix("ARG ").and_then(|rest| rest.split_once("_VERSION="));
    version.is_some_and(|(of, _)| ["BUN", "NODE", "RUBY", "YARN"].contains(&of))
        || (command.starts_with("sed -i ") && command.ends_with(" bin/*"))
        || (command.starts_with("useradd rails ") && command.ends_with(" --create-home --shell /bin/bash"))
        || OF_RAILS.contains(&command)
}

/// Whether the project's Dockerfile is the one that Rails gives to every new project, and nobody has changed it: nothing
/// in it is not known here, and in its image the application takes several times the memory ([`JOBS_BESIDE`]).
pub fn has_the_usual_image(checkout: &Checkout, dir: &Path) -> bool {
    let is_all = |name: &str, is_usual: &dyn Fn(&str) -> bool| {
        let commands = text(checkout, dir, &[name]).map(|file| commands(&file)).unwrap_or_default();
        !commands.is_empty() && commands.iter().all(|command| is_usual(command))
    };
    is_rails(checkout, dir)
        && line(checkout, dir).is_ok()
        && is_all("Dockerfile", &is_of_rails)
        && is_all("bin/docker-entrypoint", &|command| START_OF_RAILS.contains(&command))
}

/// The settings of the template for Puma. Solid Queue starts four processes beside the server, each a copy of the whole
/// application, which share nearly nothing in gVisor. With this they are threads of the server.
const JOBS_BESIDE: &str = "/usr/local/share/oxarium/puma.rb";

/// The settings that Puma takes by itself, and what is in them.
fn puma(checkout: &Checkout, dir: &Path) -> (&'static str, String) {
    let files = ["config/puma/production.rb", "config/puma.rb"];
    let file = files.into_iter().find(|file| checkout.has_file(dir, file)).unwrap_or(files[1]);
    (file, code(checkout, dir, &[file]))
}

/// Packages of the system behind some of the gems: to build them, and to run them. The rest brings its own.
const SYSTEM: [(&str, &str, &str); 11] = [
    ("curb", "libcurl4-openssl-dev", "libcurl4"),
    ("idn-ruby", "libidn-dev", "libidn12"),
    ("image_processing", "", "libvips42"),
    ("mini_magick", "", "imagemagick"),
    ("mysql2", "default-libmysqlclient-dev", "libmariadb3"),
    ("pg", "libpq-dev", "libpq5"),
    ("rmagick", "libmagickwand-dev", "imagemagick"),
    ("rtesseract", "", "tesseract-ocr"),
    ("ruby-filemagic", "libmagic-dev", "libmagic1"),
    ("ruby-vips", "", "libvips42"),
    ("streamio-ffmpeg", "", "ffmpeg"),
];

/// Gems that run JavaScript while the pages are made.
const WITH_NODE: [&str; 7] =
    ["autoprefixer-rails", "coffee-script", "execjs", "hanami-assets", "shakapacker", "vite_rails", "webpacker"];

/// A Ruby project.
pub fn found(checkout: &Checkout, dir: &Path) -> Found {
    const FRAMEWORKS: [(&str, &str); 6] = [
        ("hanami", "Hanami"),
        ("sinatra", "Sinatra"),
        ("roda", "Roda"),
        ("grape", "Grape"),
        ("padrino", "Padrino"),
        ("cuba", "Cuba"),
    ];
    const USUAL: [&str; 8] =
        ["app.rb", "main.rb", "server.rb", "web.rb", "api.rb", "application.rb", "run.rb", "bot.rb"];
    let gems = gems(checkout, dir);
    let has = |name: &str| gems.contains_key(name);
    let rails = is_rails(checkout, dir);
    let framework = FRAMEWORKS.iter().find(|(gem, _)| has(gem)).map(|(_, name)| *name);
    let (settings, server_of_rails) = puma(checkout, dir);
    let start = if rails
        && has("solid_queue")
        && runs_jobs(&server_of_rails)
        && !server_of_rails.contains("solid_queue_mode")
    {
        Some(format!("bundle exec puma -C {settings} -C {JOBS_BESIDE} -b tcp://0.0.0.0:$PORT"))
    } else if rails {
        Some("bundle exec rails server -b 0.0.0.0 -p $PORT".to_owned())
    } else if checkout.has_file(dir, "config.ru") {
        Some(server(&has).to_owned())
    } else {
        let file = USUAL.iter().find(|name| checkout.has_file(dir, name));
        file.map(|file| format!("bundle exec ruby {file}"))
    };
    let mut build: BTreeSet<&str> = BTreeSet::new();
    let mut run: BTreeSet<&str> = BTreeSet::new();
    for (_, to_build, to_run) in SYSTEM.iter().filter(|(name, ..)| has(name)) {
        build.extend(to_build.split_whitespace());
        run.extend(to_run.split_whitespace());
    }
    if rails && checkout.has_file(dir, "db/structure.sql") {
        // Rails gives such a file to `psql`.
        run.insert("postgresql-client");
    }
    let node = checkout.has_file(dir, "package.json") || WITH_NODE.iter().any(|name| has(name));
    let instead = "its Dockerfile is the one that Rails gives to every project, unchanged: it is built without it, and \
                   takes less memory. With builder = \"dockerfile\" it is built with it";
    Found {
        framework: if rails { Some("Rails") } else { framework },
        instead: has_the_usual_image(checkout, dir).then_some(instead),
        guessed: start.as_deref().is_some_and(|start| start.starts_with("bundle exec ruby ")) && framework.is_none(),
        start,
        args: vec![
            ("SYSTEM_BUILD", build.into_iter().collect::<Vec<_>>().join(" ")),
            ("SYSTEM", run.into_iter().collect::<Vec<_>>().join(" ")),
            ("ASSETS", if node { "node" } else { "none" }.to_owned()),
        ],
        ..Found::new(Builder::Ruby)
    }
}

/// Whether the settings of Puma let it run the jobs that lie in the database, once they are told to.
fn runs_jobs(settings: &str) -> bool {
    settings.contains("SOLID_QUEUE_IN_PUMA")
}

/// What answers for a `config.ru`.
fn server(has: &dyn Fn(&str) -> bool) -> &'static str {
    if has("puma") {
        "bundle exec puma -b tcp://0.0.0.0:$PORT"
    } else if has("falcon") {
        "bundle exec falcon serve --bind http://0.0.0.0:$PORT"
    } else if has("unicorn") {
        "bundle exec unicorn -l 0.0.0.0:$PORT"
    } else {
        "bundle exec rackup -o 0.0.0.0 -p $PORT"
    }
}

/// What a project needs beside the code.
pub fn needs(checkout: &Checkout, dir: &Path) -> Known {
    let gems = gems(checkout, dir);
    let has = |name: &str| gems.contains_key(name);
    let drivers: [(&str, &[&str]); 4] = [
        ("postgres", &["pg"]),
        ("mysql", &["mysql2", "trilogy"]),
        ("mongodb", &["mongo", "mongoid"]),
        ("redis", &["redis", "redis-client"]),
    ];
    let mut known = Known { speaks: speaks(&drivers, has), ..Known::default() };
    if ["sidekiq", "resque"].iter().any(|name| has(name)) {
        // They read it by themselves.
        known.reads.push("REDIS_URL");
    }
    if is_rails(checkout, dir) {
        of_rails(checkout, dir, &gems, &mut known);
    } else if has("sinatra-activerecord") && checkout.has_file(dir, "Rakefile") {
        known.database = has("pg");
        known.release = Some("bundle exec rake db:migrate".to_owned());
    } else if has("hanami-db") {
        known.database = has("pg");
        known.release = Some("bundle exec hanami db migrate".to_owned());
    }
    known
}

/// What `config/database.yml` says of the databases that Rails has where visitors are.
#[derive(Debug, Default, PartialEq, Eq)]
struct Databases {
    adapter: String,
    /// The files of SQLite.
    files: BTreeSet<String>,
    /// Their names, where there are several.
    names: Vec<String>,
}

fn databases(settings: &str) -> Databases {
    let depth = |line: &str| line.len() - line.trim_start().len();
    let lines = || settings.lines().filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with("<%"));
    let value = |line: &str, key: &str| {
        let value = line.trim().strip_prefix(key)?.strip_prefix(':')?.trim();
        Some(value.trim_matches(['"', '\'']).to_owned())
    };
    let own: Vec<&str> = lines()
        .skip_while(|line| !line.starts_with("production:"))
        .skip(1)
        .take_while(|line| depth(line) > 0)
        .collect();
    let first = own.first().map_or(0, |line| depth(line));
    // `cache:`, `primary: &primary_production`: a name with more below it.
    let names = own.iter().enumerate().filter_map(|(at, line)| {
        let (name, rest) = line.trim().split_once(':')?;
        let has_more = own.get(at + 1).is_some_and(|next| depth(next) > first);
        let is_a_name = depth(line) == first && (rest.trim().is_empty() || rest.trim().starts_with('&')) && has_more;
        let is_plain = name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        let begins = name.starts_with(|c: char| c.is_ascii_lowercase());
        (is_a_name && is_plain && begins).then(|| name.to_owned())
    });
    let adapter = |lines: &[&str]| lines.iter().find_map(|line| value(line, "adapter"));
    Databases {
        // Most take it over from `default`, which stands first.
        adapter: adapter(&own).or_else(|| adapter(&lines().collect::<Vec<_>>())).unwrap_or_default(),
        files: own.iter().filter_map(|line| value(line, "database")).filter(|file| file.contains(".sqlite")).collect(),
        names: names.collect(),
    }
}

/// Schemas that are the platform's or Postgres' in every database.
const OUR_SCHEMAS: [&str; 7] =
    ["auth", "auth_private", "extensions", "information_schema", "public", "realtime", "storage"];

fn of_rails(checkout: &Checkout, dir: &Path, gems: &BTreeMap<String, String>, known: &mut Known) {
    let has = |name: &str| gems.contains_key(name);
    known.secrets.insert("SECRET_KEY_BASE".to_owned(), "hex:64");
    if reads_credentials(checkout, dir) {
        known.asks.push("RAILS_MASTER_KEY");
    }

    let (_, server) = puma(checkout, dir);
    if has("solid_queue") && runs_jobs(&server) {
        // Its jobs: nothing else runs them.
        known.values.insert("SOLID_QUEUE_IN_PUMA".to_owned(), "true".to_owned());
    }
    if server.contains("WEB_CONCURRENCY") || server.contains("processor_count") {
        // Else there is a process for each processor of the server, and each wants the memory of the whole. 0 says to
        // Puma that the one that starts is enough.
        known.values.insert("WEB_CONCURRENCY".to_owned(), "0".to_owned());
    }

    known.files = keeps_files(checkout, dir).then_some("storage");
    let there = ["config/database.yml", "config/database.yml.example", "config/database.yml.sample"];
    let settings = code(checkout, dir, &there);
    if settings.is_empty() || !has("rails") && !has("activerecord") {
        return;
    }
    let its = databases(&settings);
    let prepares = gems.get("rails").or(gems.get("activerecord")).and_then(|version| version.split('.').next());
    let prepares = prepares.and_then(|major| major.parse::<u32>().ok()).is_none_or(|major| major >= 6);
    known.release = Some(format!("bundle exec rails {}", if prepares { "db:prepare" } else { "db:migrate" }));
    if matches!(its.adapter.as_str(), "mysql2" | "trilogy") {
        return;
    }
    if has("pg") {
        // Rails takes `DATABASE_URL` by itself, whatever its settings say, and `CACHE_DATABASE_URL` for `cache`. The
        // tables of each want a place of their own: Rails makes them only where it finds nothing yet.
        known.database = true;
        let main = its.names.iter().find(|name| *name == "primary").or(its.names.first());
        for name in its.names.iter().filter(|name| *name != "primary") {
            let same = Some(name) == main || name.ends_with("_replica");
            let more = if OUR_SCHEMAS.contains(&name.as_str()) { "_db" } else { "" };
            let part = if same { "url".to_owned() } else { format!("schema:{name}{more}") };
            known.names.insert(format!("{}_DATABASE_URL", name.to_ascii_uppercase()), part);
        }
        return;
    }
    // The files that visitors have sent lie in the same folder.
    let in_storage = its.files.iter().all(|file| file.starts_with("storage/"));
    let links = if in_storage { BTreeSet::from(["storage/".to_owned()]) } else { its.files };
    known.disk = Some(Disk { links, ..Disk::default() });
}

/// Whether a file of these folders says so, without its comments.
fn says(checkout: &Checkout, dir: &Path, folders: &[&str], ends: &[&str], wanted: impl Fn(&str) -> bool) -> bool {
    folders.iter().map(|folder| dir.join(folder)).any(|folder| {
        let files = ends.iter().flat_map(|end| checkout.files(&folder, end, MAX_FILES));
        files.into_iter().any(|file| wanted(&code(checkout, &folder, &[&file])))
    })
}

/// Whether what visitors send lies in files beside the code: as every new application has it, once something is attached.
fn keeps_files(checkout: &Checkout, dir: &Path) -> bool {
    let settings = code(checkout, dir, &["config/environments/production.rb"]);
    let here = settings.lines().any(|line| line.contains("active_storage.service") && line.contains(":local"));
    let attaches =
        |code: &str| ["has_one_attached", "has_many_attached", "has_rich_text"].iter().any(|word| code.contains(word));
    here && says(checkout, dir, &["app/models"], &[".rb"], attaches)
}

/// Whether the code takes something out of the file of secrets that only `RAILS_MASTER_KEY` opens.
fn reads_credentials(checkout: &Checkout, dir: &Path) -> bool {
    let is_there = ["config/credentials.yml.enc", "config/credentials/production.yml.enc"]
        .iter()
        .any(|f| checkout.has_file(dir, f));
    if !is_there || checkout.has_file(dir, "config/master.key") {
        return false;
    }
    says(checkout, dir, &["config", "app", "lib"], &[".rb", ".yml", ".erb"], |code| {
        let wants = |line: &str| line.contains("require_master_key") && line.trim_end().ends_with("true");
        code.contains(".credentials.") || code.contains(".credentials[") || code.lines().any(wants)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::{dir, what};

    const RAILS: (&str, &str) = ("config/application.rb", "module Shop\n  class Application < Rails::Application\n");
    const LOCK: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    pg (1.6.3-x86_64-linux)\n    puma (8.0.1)\n      \
                        nio4r (~> 2.0)\n    rails (8.1.4.1)\n      activerecord (= 8.1.4.1)\n    solid_queue (1.7.2)\n\n\
                        PLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  pg (~> 1.1)\n\nRUBY VERSION\n   ruby 3.3.5p100\n";
    /// As `rails new -d postgresql` writes it.
    const SETTINGS: &str = "default: &default\n  adapter: postgresql\n  encoding: unicode\n  \
        max_connections: <%= ENV.fetch(\"RAILS_MAX_THREADS\") { 5 } %>\n\ndevelopment:\n  <<: *default\n  database: shop\n\n\
        # As with config/credentials.yml\nproduction:\n  primary: &primary_production\n    <<: *default\n    \
        database: shop_production\n    password: <%= ENV[\"SHOP_DATABASE_PASSWORD\"] %>\n  cache:\n    \
        <<: *primary_production\n    database: shop_production_cache\n    migrations_paths: db/cache_migrate\n  queue:\n    \
        <<: *primary_production\n    database: shop_production_queue\n    migrations_paths: db/queue_migrate\n";

    #[test]
    fn what_answers() {
        let app = "require 'sinatra'\nget('/') { 'hi' }\n";
        let page = r#"{"scripts": {"build": "esbuild app/javascript/*.js"}, "devDependencies": {"esbuild": "0.27"}}"#;
        let rails = "bundle exec rails server -b 0.0.0.0 -p $PORT";
        for (files, framework, start) in [
            (vec![("Gemfile", "gem \"rails\""), RAILS, ("config.ru", "")], Some("Rails"), Some(rails)),
            // Its styles are built with npm.
            (vec![("Gemfile", "gem \"rails\""), RAILS, ("package.json", page)], Some("Rails"), Some(rails)),
            (vec![("Gemfile", "gem 'sinatra'"), ("app.rb", app)], Some("Sinatra"), Some("bundle exec ruby app.rb")),
            (
                vec![("Gemfile", "gem 'sinatra'\ngem 'puma'"), ("config.ru", "run App"), ("app.rb", app)],
                Some("Sinatra"),
                Some("bundle exec puma -b tcp://0.0.0.0:$PORT"),
            ),
            (vec![("gems.rb", "gem('rack')"), ("config.ru", "")], None, Some("bundle exec rackup -o 0.0.0.0 -p $PORT")),
            (vec![("Gemfile", "gem 'jekyll'")], None, None),
        ] {
            let found = what(&files).unwrap().unwrap();
            assert_eq!((found.builder, found.framework, found.start.as_deref()), (Builder::Ruby, framework, start));
        }
        // Tools of a project that is something else.
        let node = r#"{"scripts": {"start": "node index.js"}}"#;
        let found = what(&[("Gemfile", "gem 'fastlane'"), ("package.json", node)]).unwrap().unwrap();
        assert_eq!(found.builder, Builder::Node);
        let found = what(&[("Gemfile", "gem 'jekyll'"), ("index.html", "")]).unwrap().unwrap();
        assert_eq!(found.builder, Builder::Static);
    }

    #[test]
    fn which_ruby() {
        for (files, want) in [
            (vec![("Gemfile", "")], "3.4"),
            (vec![("Gemfile", ""), (".ruby-version", "3.3.5\n")], "3.3"),
            (vec![("Gemfile", "ruby '>= 3.1'"), (".ruby-version", "ruby-3.2.2")], "3.2"),
            (vec![("Gemfile", ""), (".tool-versions", "nodejs 24.1.0\nruby 4.0.1\n")], "4.0"),
            (vec![("Gemfile", "source 'https://rubygems.org'\nruby \"3.2.8\"\n")], "3.2"),
            (vec![("Gemfile", "ruby '~> 3.3.0'")], "3.3"),
            (vec![("Gemfile", "ruby '~> 3.2'")], "3.4"),
            (vec![("Gemfile", "ruby '~> 4.0'")], "4.0"),
            (vec![("Gemfile", "ruby '>= 3.1.0', '< 3.4'")], "3.3"),
            (vec![("Gemfile", "ruby '4.1.0'")], "4.1"),
            (vec![("Gemfile", "ruby file: '.ruby-version'"), (".ruby-version", "4.0.10")], "4.0"),
            (vec![("Gemfile", ""), ("Gemfile.lock", LOCK)], "3.3"),
            (vec![("Gemfile", ""), (".ruby-version", "jruby-9.4")], "3.4"),
        ] {
            let (_tmp, checkout) = dir(&files);
            assert_eq!(line(&checkout, checkout.root()).as_deref(), Ok(want), "{files:?}");
        }
        let (_tmp, checkout) = dir(&[("Gemfile", "ruby '2.7.8'")]);
        let why = line(&checkout, checkout.root()).unwrap_err();
        assert!(why.starts_with("it asks for Ruby 2.7.8, and there is 3.1, 3.2, 3.3, 3.4, 4.0, 4.1."), "{why}");
    }

    #[test]
    fn packages_of_the_system() {
        let arg = |found: &Found, key: &str| found.args.iter().find(|(name, _)| *name == key).unwrap().1.clone();
        let (_tmp, checkout) = dir(&[("Gemfile", "gem 'image_processing'"), ("Gemfile.lock", LOCK)]);
        let of = found(&checkout, checkout.root());
        assert_eq!(
            (arg(&of, "SYSTEM_BUILD"), arg(&of, "SYSTEM")),
            ("libpq-dev".to_owned(), "libpq5 libvips42".to_owned())
        );
        assert_eq!(arg(&of, "ASSETS"), "none");
        let (_tmp, checkout) = dir(&[("Gemfile", "gem 'uglifier'\ngem 'execjs'"), ("db/structure.sql", ""), RAILS]);
        let of = found(&checkout, checkout.root());
        assert_eq!((arg(&of, "SYSTEM"), arg(&of, "ASSETS")), ("postgresql-client".to_owned(), "node".to_owned()));
    }

    /// As `rails new -d postgresql` of 8.1 writes it.
    const DOCKERFILE: &str = include_str!("ruby/Dockerfile.rails");
    const ENTRYPOINT: &str = "#!/bin/bash -e\n\n# If running the rails server then create or migrate existing database\n\
        if [ \"${@: -2:1}\" == \"./bin/rails\" ] && [ \"${@: -1:1}\" == \"server\" ]; then\n  ./bin/rails db:prepare\nfi\n\n\
        exec \"${@}\"\n";

    #[test]
    fn the_dockerfile_that_every_new_project_has() {
        let puma = "plugin :solid_queue if ENV[\"SOLID_QUEUE_IN_PUMA\"]\n";
        let of = |dockerfile: &str, entrypoint: &str, more: &[(&str, &str)]| {
            let mut files = vec![
                RAILS,
                ("Gemfile", "gem \"rails\""),
                ("Gemfile.lock", LOCK),
                ("config/puma.rb", puma),
                ("Dockerfile", dockerfile),
                ("bin/docker-entrypoint", entrypoint),
            ];
            files.extend(more);
            what(&files).unwrap().unwrap()
        };
        let found = of(DOCKERFILE, ENTRYPOINT, &[]);
        assert_eq!((found.builder, found.framework, found.instead.is_some()), (Builder::Ruby, Some("Rails"), true));
        // The jobs are threads of the server.
        let start = "bundle exec puma -C config/puma.rb -C /usr/local/share/oxarium/puma.rb -b tcp://0.0.0.0:$PORT";
        assert_eq!(found.start.as_deref(), Some(start));
        // The first Rails that had one, with Node.js.
        let first = "# syntax = docker/dockerfile:1\nARG RUBY_VERSION=3.2.2\nFROM registry.docker.com/library/ruby:$RUBY_VERSION-slim as base\n\
            WORKDIR /rails\nENV RAILS_ENV=\"production\" \\\n    BUNDLE_DEPLOYMENT=\"1\" \\\n    BUNDLE_PATH=\"/usr/local/bundle\" \\\n    \
            BUNDLE_WITHOUT=\"development\"\nFROM base as build\nRUN apt-get update -qq && \\\n    \
            apt-get install --no-install-recommends -y build-essential curl git libpq-dev libvips node-gyp pkg-config python-is-python3\n\
            ARG NODE_VERSION=20.9.0\nARG YARN_VERSION=1.22.19\nCOPY Gemfile Gemfile.lock ./\nRUN bundle install && \\\n    \
            bundle exec bootsnap precompile --gemfile\nCOPY package.json yarn.lock ./\nRUN yarn install --frozen-lockfile\n\
            COPY . .\nRUN chmod +x bin/* && \\\n    sed -i 's/ruby3.2$/ruby/' bin/*\nFROM base\n\
            RUN useradd rails --create-home --shell /bin/bash && \\\n    chown -R rails:rails db log storage tmp\n\
            USER rails:rails\nENTRYPOINT [\"/rails/bin/docker-entrypoint\"]\nEXPOSE 3000\nCMD [\"./bin/rails\", \"server\"]\n";
        assert_eq!(of(first, &ENTRYPOINT.replace("@: -2:1", "1").replace("@: -1:1", "2"), &[]).builder, Builder::Ruby);

        // Whoever has changed it means it.
        let package = DOCKERFILE.replace("libvips", "ffmpeg libvips");
        let step = format!("{DOCKERFILE}RUN ./bin/rails something\n");
        let begins = ENTRYPOINT.replace("db:prepare", "db:prepare db:seed");
        for (dockerfile, entrypoint) in [
            (package.as_str(), ENTRYPOINT),
            (step.as_str(), ENTRYPOINT),
            (DOCKERFILE, begins.as_str()),
            (DOCKERFILE, ""),
        ] {
            let found = of(dockerfile, entrypoint, &[]);
            assert_eq!((found.builder, found.instead), (Builder::Dockerfile, None), "{entrypoint}");
        }
        // It runs with a Ruby that is not here.
        assert_eq!(of(DOCKERFILE, ENTRYPOINT, &[(".ruby-version", "3.0.6")]).builder, Builder::Dockerfile);
        // Whoever says how the jobs run means that too.
        let forks = (
            "config/puma/production.rb",
            "plugin :solid_queue if ENV['SOLID_QUEUE_IN_PUMA']\nsolid_queue_mode :fork\n",
        );
        let start = of(DOCKERFILE, ENTRYPOINT, &[forks]).start;
        assert_eq!(start.as_deref(), Some("bundle exec rails server -b 0.0.0.0 -p $PORT"));
    }

    #[test]
    fn databases_of_rails() {
        let its = databases(SETTINGS);
        assert_eq!(
            (its.adapter.as_str(), its.names),
            ("postgresql", vec!["primary".to_owned(), "cache".into(), "queue".into()])
        );
        let one = "default: &default\n  adapter: sqlite3\n\nproduction:\n  <<: *default\n  database: storage/production.sqlite3\n";
        let its = databases(one);
        assert_eq!((its.adapter.as_str(), its.names.len()), ("sqlite3", 0));
        assert_eq!(its.files, BTreeSet::from(["storage/production.sqlite3".to_owned()]));
        let mysql =
            "development:\n  adapter: sqlite3\nproduction:\n  adapter: mysql2\n  url: <%= ENV['DATABASE_URL'] %>\n";
        assert_eq!(databases(mysql).adapter, "mysql2");
    }

    #[test]
    fn what_rails_needs() {
        let puma = "port ENV.fetch(\"PORT\", 3000)\nplugin :solid_queue if ENV[\"SOLID_QUEUE_IN_PUMA\"]\n";
        let secrets = ("config/credentials.yml.enc", "x");
        let mail = "  # user_name: Rails.application.credentials.dig(:smtp, :user_name),\n";
        let new = [
            RAILS,
            secrets,
            ("Gemfile", "gem \"rails\""),
            ("Gemfile.lock", LOCK),
            ("config/database.yml", SETTINGS),
            ("config/puma.rb", puma),
            ("config/environments/production.rb", mail),
        ];
        let of = |files: &[(&str, &str)]| {
            let (_tmp, checkout) = dir(files);
            needs(&checkout, checkout.root())
        };
        let known = of(&new);
        assert_eq!(known.secrets, BTreeMap::from([("SECRET_KEY_BASE".to_owned(), "hex:64")]));
        assert_eq!((known.database, known.release.as_deref()), (true, Some("bundle exec rails db:prepare")));
        let names: Vec<(&str, &str)> = known.names.iter().map(|(name, part)| (name.as_str(), part.as_str())).collect();
        assert_eq!(names, [("CACHE_DATABASE_URL", "schema:cache"), ("QUEUE_DATABASE_URL", "schema:queue")]);
        assert_eq!(known.values, BTreeMap::from([("SOLID_QUEUE_IN_PUMA".to_owned(), "true".to_owned())]));
        assert!(known.asks.is_empty(), "nothing takes anything out of its file of secrets");

        let storage = "amazon:\n  access_key_id: <%= Rails.application.credentials.dig(:aws, :access_key_id) %>\n";
        let known = of(&[RAILS, secrets, ("config/storage.yml", storage)]);
        assert_eq!((known.asks, known.release), (vec!["RAILS_MASTER_KEY"], None));
        let strict = "  config.require_master_key = true\n";
        assert_eq!(of(&[RAILS, secrets, ("config/environments/production.rb", strict)]).asks, ["RAILS_MASTER_KEY"]);

        let mut with_files = new.to_vec();
        with_files[6].1 = "  config.active_storage.service = :local\n";
        assert_eq!(of(&with_files).files, None, "nothing is attached to anything");
        with_files.push(("app/models/user.rb", "class User < ApplicationRecord\n  has_one_attached :avatar\nend\n"));
        with_files[5].1 = "workers Integer(ENV['WEB_CONCURRENCY'] || 2)\n";
        let known = of(&with_files);
        assert_eq!((known.files, known.disk), (Some("storage"), None));
        assert_eq!(known.values, BTreeMap::from([("WEB_CONCURRENCY".to_owned(), "0".to_owned())]));

        let old = "    rails (5.2.8)\n    sqlite3 (1.7.3)\n    sidekiq (7.3.0)\n    redis-client (0.26.1)\n";
        let settings = "production:\n  adapter: sqlite3\n  database: db/production.sqlite3\n";
        let known = of(&[RAILS, ("Gemfile.lock", old), ("config/database.yml", settings)]);
        assert_eq!((known.database, known.release.as_deref()), (false, Some("bundle exec rails db:migrate")));
        assert_eq!(known.disk.unwrap().links, BTreeSet::from(["db/production.sqlite3".to_owned()]));
        assert_eq!((known.reads, known.speaks), (vec!["REDIS_URL"], vec!["redis"]));
        // What others have: a replica of the same database, and a first one with a name of its own.
        let settings = "production:\n  app:\n    adapter: postgresql\n  app_replica:\n    replica: true\n  shard1:\n    url: x\n  storage:\n    url: x\n";
        let known = of(&[RAILS, ("Gemfile.lock", LOCK), ("config/database.yml", settings)]);
        let names: Vec<(&str, &str)> = known.names.iter().map(|(name, part)| (name.as_str(), part.as_str())).collect();
        let want = [
            ("APP_DATABASE_URL", "url"),
            ("APP_REPLICA_DATABASE_URL", "url"),
            ("SHARD1_DATABASE_URL", "schema:shard1"),
            ("STORAGE_DATABASE_URL", "schema:storage_db"),
        ];
        assert_eq!(names, want);
    }
}
