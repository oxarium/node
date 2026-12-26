//! The apps' databases in the backups of their disks (app-backups.md "A database in a list"), on the
//! server's side. `pg_dump` and `pg_restore` run beside Postgres in its container (`app::dumps`). Here
//! is what they are called with, and what the agent does in the server itself: it keeps a database in
//! mind as it was at one moment, reads what a dump does not say, and makes a new database ready for one.
//!
//! Neither of the programs is a superuser. `pg_dump` logs in as [`ROLE`], which reads everything and
//! writes nothing. `pg_restore` logs in as the new owner of the database, because code of the app runs
//! while its indexes and its views are made.
//!
//! What has to be known at the end of a restore lies in the database itself, in a schema of the agent's.
//! So the next agent can finish what this one began, and each step may be done twice.

use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::time::Instant;

use super::apps::{IDLE_IN_TRANSACTION, connect_to, create_missing, told};
use super::files::SOCKET_DIR;
use super::spec::Extension;
use super::sql::{ADMIN_DB, create_role_if_missing, ident, literal};
use super::wire::{PgConn, PgError, Row};
use crate::disks::dump::{About, Of, Setting};
use crate::secret::Secret;

/// Reads all databases for their dumps. From outside of the container nobody is let in as this one.
pub const ROLE: &str = "oxarium_dump";
const PROGRAMS: &str = "/usr/lib/postgresql/18/bin";
/// When memory is short the kernel ends whoever runs through this before anything of Postgres.
const FIRST_TO_GO: &str = "echo 1000 > /proc/self/oom_score_adj; exec \"$@\"";
/// The owner's `ALTER DATABASE … SET` does not replace these. A server that is told nothing notices with
/// the last one that whoever asked for something long is gone.
const OPTIONS: &str = "-c role=none -c search_path=pg_catalog -c statement_timeout=0 -c lock_timeout=5s \
    -c transaction_timeout=0 -c idle_in_transaction_session_timeout=0 -c idle_session_timeout=0 \
    -c client_connection_check_interval=5s";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SQL_TIMEOUT: Duration = Duration::from_secs(60);
/// The defaults of an owner take no more than this. An app has a handful of them.
const SETTINGS_ROOM: usize = 64 << 10;
/// How often the agent tries to let [`ROLE`] in, when a pass over the databases is at the same rows.
const TRIES: u32 = 3;
const NO_SESSION: &str = "the agent could not open a session in the new database";
/// How long a new database may take to be made.
const OPENS: Duration = Duration::from_secs(120);
const LOOK: Duration = Duration::from_millis(500);
/// How long Postgres may count what has come back. An app starts without that as well, only slower.
const COUNTS: Duration = Duration::from_secs(600);

fn program(name: &str, args: impl IntoIterator<Item = String>) -> Vec<String> {
    let begin = ["/bin/sh", "-c", FIRST_TO_GO, "sh"].map(str::to_owned);
    let own = [format!("{PROGRAMS}/{name}"), format!("--host={SOCKET_DIR}"), "--no-password".to_owned()];
    begin.into_iter().chain(own).chain(args).collect()
}

/// Writes a database to the standard output as it was at a moment that a [`Session`] keeps.
pub fn pg_dump(database: &str, snapshot: &str, leave_out: &[String]) -> Vec<String> {
    let mut args = vec![format!("--username={ROLE}"), format!("--dbname={database}"), format!("--snapshot={snapshot}")];
    // What is not packed can be compared with the dump before.
    args.extend(["--format=custom", "--compress=none"].map(str::to_owned));
    args.extend(["--no-owner", "--no-privileges", "--no-tablespaces", "--lock-wait-timeout=60s"].map(str::to_owned));
    args.extend(leave_out.iter().map(|name| format!("--exclude-extension={}", ident(name))));
    program("pg_dump", args)
}

/// Fills a database from the standard input.
pub fn pg_restore(database: &str) -> Vec<String> {
    let mut args = vec![format!("--username={database}"), format!("--dbname={database}")];
    args.extend(["--exit-on-error", "--no-owner", "--no-privileges"].map(str::to_owned));
    program("pg_restore", args)
}

/// The variables of both.
pub fn variables() -> Vec<(String, Secret)> {
    let options = format!("{OPTIONS} -c default_transaction_read_only=off");
    vec![("PGOPTIONS".to_owned(), Secret::new(options))]
}

/// What the agent could not do, as the control plane hears it: without the server's words, which may quote
/// what is in the database.
type Told<T> = Result<T, String>;

fn sorry(what: impl std::fmt::Display) -> impl FnOnce(PgError) -> String {
    move |e| {
        let said = told(&what, &e);
        tracing::warn!(error = %e.redacted(), "{what}");
        said.trim_end_matches('.').to_owned()
    }
}

/// The only cell of each row.
fn column(rows: Vec<Row>) -> impl Iterator<Item = String> {
    rows.into_iter().filter_map(|row| row.into_iter().next().flatten())
}

/// A session in an app's database that keeps in mind what it was like at one moment. It is a client like
/// any other: Postgres does not go to sleep as long as it is open.
pub struct Session {
    conn: PgConn,
    snapshot: String,
}

/// Whether [`ROLE`] may do what it is there for, and nothing else.
const ROLE_IS_SET: &str = "SELECT (r.rolcanlogin AND r.rolbypassrls AND pg_has_role(r.oid, 'pg_read_all_data', 'USAGE') \
    AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication) \
    AND EXISTS (SELECT 1 FROM pg_db_role_setting s WHERE s.setrole = r.oid AND s.setdatabase = 0 \
        AND 'lo_compat_privileges=on' = ANY (s.setconfig)))::text \
    FROM pg_roles r WHERE r.rolname = 'oxarium_dump'";

/// Large objects have owners, and `pg_read_all_data` does not mean them.
const SET_ROLE: &str = "ALTER ROLE oxarium_dump LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;\n\
    GRANT pg_read_all_data TO oxarium_dump;\n\
    ALTER ROLE oxarium_dump SET lo_compat_privileges = on";

/// Writes only what is missing: a night with nothing but dumps is no change for the server's own backups.
async fn let_in(socket: &Path, database: &str) -> Result<(), PgError> {
    let mut admin = PgConn::connect(socket, "postgres", ADMIN_DB, CONNECT_TIMEOUT).await?;
    if admin.query_one(ROLE_IS_SET, SQL_TIMEOUT).await?.as_deref() != Some("true") {
        let mut set = String::new();
        create_role_if_missing(&mut set, ROLE, false);
        admin.query(&format!("{set}{SET_ROLE}"), SQL_TIMEOUT).await?;
    }
    let may = format!("SELECT has_database_privilege('{ROLE}', {}, 'CONNECT')::text", literal(database));
    if admin.query_one(&may, SQL_TIMEOUT).await?.as_deref() != Some("true") {
        admin.query(&format!("GRANT CONNECT ON DATABASE {} TO {ROLE}", ident(database)), SQL_TIMEOUT).await?;
    }
    admin.close().await;
    Ok(())
}

/// What a dump does not say, but for the server's version and the database's size.
///
/// The agent has made the extensions that do not belong to the owner, and sets two of the defaults
/// itself ([`is_the_apps`]).
const EXTENSIONS: &str = "SELECT e.extname FROM pg_extension e JOIN pg_database d ON d.datname = current_database() \
    WHERE e.extowner <> d.datdba AND e.extname <> 'plpgsql' ORDER BY 1";
const SETTINGS: &str = "SELECT CASE WHEN s.setrole = 0 THEN 'database' WHEN s.setdatabase = 0 THEN 'role' \
        ELSE 'role in database' END, split_part(c.line, '=', 1), substr(c.line, strpos(c.line, '=') + 1) \
    FROM pg_database d JOIN pg_db_role_setting s \
        ON (s.setdatabase = d.oid AND s.setrole IN (0, d.datdba)) OR (s.setdatabase = 0 AND s.setrole = d.datdba) \
    CROSS JOIN LATERAL unnest(s.setconfig) WITH ORDINALITY c (line, n) \
    WHERE d.datname = current_database() ORDER BY 1, c.n";

impl Session {
    /// Opens one, as [`ROLE`]. What that lacks it gets.
    pub async fn open(socket: &Path, database: &str) -> Told<Self> {
        let mut tries = 1;
        while let Err(e) = let_in(socket, database).await {
            if e.code() == Some("3D000") {
                return Err("its server does not have it".to_owned());
            }
            // Somebody else has changed the same row in this moment.
            if e.code() != Some("XX000") || tries == TRIES {
                return Err(sorry("the agent's role for backups could not be let in")(e));
            }
            tries += 1;
            tokio::time::sleep(LOOK).await;
        }
        let options = format!("{OPTIONS} -c default_transaction_read_only=on");
        let conn = PgConn::connect_with(socket, ROLE, database, &options, CONNECT_TIMEOUT).await;
        Ok(Self { conn: conn.map_err(sorry("the agent could not open a session in it"))?, snapshot: String::new() })
    }

    /// Keeps the database in mind as it is now.
    pub async fn keep(&mut self) -> Told<()> {
        let begin = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SELECT pg_export_snapshot()";
        let name = self.conn.query_one(begin, SQL_TIMEOUT).await;
        let name = name.map_err(sorry("its state of this moment could not be kept"))?.unwrap_or_default();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("its state of this moment has no name".to_owned());
        }
        self.snapshot = name;
        Ok(())
    }

    /// The name of what it keeps, for [`pg_dump`].
    pub fn snapshot(&self) -> &str {
        &self.snapshot
    }

    pub async fn close(self) {
        self.conn.close().await;
    }

    /// What a dump does not say of that moment.
    pub async fn about(&mut self) -> Told<About> {
        let about = self.read_about().await.map_err(sorry("what its dump does not say could not be read"))?;
        let room = about.settings.iter().map(|s| s.name.len() + s.value.len()).sum::<usize>();
        if room > SETTINGS_ROOM {
            return Err(format!("the defaults of its sessions take more than {} KiB", SETTINGS_ROOM >> 10));
        }
        Ok(about)
    }

    async fn read_about(&mut self) -> Result<About, PgError> {
        let strange = || PgError::Protocol("an answer that is none".into());
        let numbers = "SELECT current_setting('server_version_num'), pg_database_size(current_database())::text";
        let numbers = self.conn.query(numbers, SQL_TIMEOUT).await?.into_iter().next().unwrap_or_default();
        let number = |n: usize| numbers.get(n).cloned().flatten().and_then(|n| n.parse::<u64>().ok());
        let server_version = number(0).and_then(|n| u32::try_from(n).ok()).ok_or_else(strange)?;
        let bytes = number(1).ok_or_else(strange)?;
        let extensions = column(self.conn.query(EXTENSIONS, SQL_TIMEOUT).await?).collect();
        let mut settings = Vec::new();
        for row in self.conn.query(SETTINGS, SQL_TIMEOUT).await? {
            settings.extend(Some(setting(row).ok_or_else(strange)?).filter(is_the_apps));
        }
        Ok(About { server_version, bytes, extensions, settings })
    }
}

fn setting(row: Row) -> Option<Setting> {
    let [of, name, value] = <[Option<String>; 3]>::try_from(row).ok()?;
    let of = match of?.as_str() {
        "role" => Of::Role,
        "database" => Of::Database,
        "role in database" => Of::RoleInDatabase,
        _ => return None,
    };
    Some(Setting { of, name: name?, value: value? })
}

/// Who somebody is can only name the owner, who has another name after a restore.
fn is_the_apps(setting: &Setting) -> bool {
    match (setting.of, setting.name.as_str()) {
        (_, "role" | "session_authorization") | (Of::Database, "default_transaction_read_only") => false,
        (Of::Role, "idle_in_transaction_session_timeout") => setting.value != IDLE_IN_TRANSACTION,
        _ => true,
    }
}

/// What [`finish`] has to know.
#[derive(Debug, Serialize, Deserialize)]
struct After {
    was: String,
    settings: Vec<Setting>,
    /// Those that the agent had made in the new database.
    extensions: Vec<String>,
}

/// Where the app's sessions looked for a name without a schema.
fn search_path(about: &About, was: &str) -> String {
    // Of several defaults the narrowest counts.
    let of = |of: Of| about.settings.iter().find(|s| s.of == of && s.name == "search_path");
    let path = of(Of::RoleInDatabase).or_else(|| of(Of::Role)).or_else(|| of(Of::Database));
    let path = path.map_or("\"$user\", public", |setting| &setting.value);
    let mut quoted = false;
    let names = path.split(|c| {
        quoted ^= c == '"';
        c == ',' && !quoted
    });
    let name = |name: &str| match name.trim() {
        "$user" | "\"$user\"" => ident(was),
        name => name.to_owned(),
    };
    names.map(name).collect::<Vec<_>>().join(", ")
}

/// A role that somebody else's name stands for in a dump, until nothing is called by it any more. No
/// app's role has a limit of 0, so the passes of [`super::apps`] know that it is none.
fn stand_in(was: &str) -> String {
    let until = (OffsetDateTime::now_utc() + time::Duration::days(7)).format(&Rfc3339).unwrap_or_default();
    format!("CREATE ROLE {} NOLOGIN CONNECTION LIMIT 0 VALID UNTIL {}", ident(was), literal(&until))
}

/// Stand-ins of restores that never came to their end.
const LEFT_OVER: &str = "SELECT r.rolname FROM pg_roles r \
    WHERE r.rolname ~ '^a_[a-z0-9]{8}$' AND NOT r.rolcanlogin AND r.rolconnlimit = 0 AND r.rolvaliduntil < now() \
    AND NOT EXISTS (SELECT 1 FROM pg_database d WHERE d.datname = r.rolname) \
    AND NOT EXISTS (SELECT 1 FROM pg_shdepend s WHERE s.refclassid = 'pg_authid'::regclass AND s.refobjid = r.oid)";

/// Of what everybody who opens a new database finds there, nothing. Tables and indexes that belong to an
/// extension came with it.
const HOLDS_SOMETHING: &str = "SELECT (EXISTS (SELECT 1 FROM pg_class c WHERE c.oid >= 16384 AND c.relkind IN ('r', 'v', 'm', 'S', 'f', 'p') \
        AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')) \
    OR EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid >= 16384 \
        AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')) \
    OR EXISTS (SELECT 1 FROM pg_namespace n WHERE n.oid >= 16384) \
    OR EXISTS (SELECT 1 FROM pg_largeobject_metadata))::text";

/// `pg_restore` has nobody look anywhere for a name without a schema, so a function that calls another one
/// does not find it, and an index over that function does not come back. In the app such a name is
/// found by the `search_path` of its sessions. So each function gets that one as its own as soon as it is
/// made, with every other schema after it, until [`finish`] takes it away again.
///
/// The function here runs as the superuser in a session of the app's role. All that it uses is Postgres's
/// own: nothing that the app has made is found under these names. What the app has chosen, its path, is
/// read from a table, and is no part of any statement.
const NAMES_AS_IN_THE_APP: &str = "CREATE SCHEMA oxarium_restore;
CREATE TABLE oxarium_restore.functions (id oid);
CREATE TABLE oxarium_restore.after (what text, path text);
CREATE FUNCTION oxarium_restore.names() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $names$
DECLARE
    f record;
    way text := (SELECT path FROM oxarium_restore.after);
    ways name[];
BEGIN
    PERFORM pg_catalog.set_config('search_path', way, true);
    ways := pg_catalog.current_schemas(false);
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);
    FOR f IN SELECT p.oid, p.oid::regprocedure AS name, n.nspname
             FROM pg_event_trigger_ddl_commands() c JOIN pg_proc p ON p.oid = c.objid
                 JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE c.classid = 'pg_proc'::regclass AND NOT c.in_extension AND p.prokind = 'f'
                 AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) s WHERE s LIKE 'search_path=%')
    LOOP
        INSERT INTO oxarium_restore.functions VALUES (f.oid);
        EXECUTE format('ALTER FUNCTION %s SET search_path = %s', f.name,
            (SELECT string_agg(quote_ident(nspname), ', '
                 ORDER BY nspname = f.nspname AND f.nspname <> ALL (ways) DESC, array_position(ways, nspname) NULLS LAST, nspname)
             FROM pg_namespace WHERE nspname !~ '^(pg_|information_schema$)' AND nspname <> 'oxarium_restore'));
    END LOOP;
END $names$;
CREATE EVENT TRIGGER oxarium_restore ON ddl_command_end WHEN TAG IN ('CREATE FUNCTION')
    EXECUTE FUNCTION oxarium_restore.names()";

/// Waits until a new database is there and its owner may log in, which comes last ([`super::apps`]).
async fn is_open(socket: &Path, database: &str) -> Told<()> {
    let open = format!(
        "SELECT count(*)::text FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba \
         WHERE d.datname = {} AND r.rolname = d.datname AND r.rolcanlogin AND d.datallowconn AND d.datconnlimit <> -2",
        literal(database)
    );
    let since = Instant::now();
    loop {
        let look = async {
            let mut admin = PgConn::connect(socket, "postgres", ADMIN_DB, CONNECT_TIMEOUT).await?;
            let there = admin.query_one(&open, SQL_TIMEOUT).await;
            admin.close().await;
            there
        };
        match look.await {
            Ok(Some(n)) if n == "1" => return Ok(()),
            Err(e) if since.elapsed() > OPENS => return Err(sorry("its server did not answer")(e)),
            _ if since.elapsed() > OPENS => return Err("the new database was not made in time".to_owned()),
            _ => tokio::time::sleep(LOOK).await,
        }
    }
}

/// Makes a new database ready for [`pg_restore`]. `was`: what it was called in the backup.
pub async fn prepare(socket: &Path, database: &str, was: &str, about: &About) -> Told<()> {
    is_open(socket, database).await?;
    let mut own = connect_to(socket, database).await.map_err(sorry(NO_SESSION))?;
    let ready = make_ready(&mut own, was, about).await;
    own.close().await;
    ready
}

async fn make_ready(own: &mut PgConn, was: &str, about: &About) -> Told<()> {
    let first = "the new database could not be made ready";
    if own.query_one(HOLDS_SOMETHING, SQL_TIMEOUT).await.map_err(sorry(first))?.as_deref() != Some("false") {
        return Err("the new database holds something already".to_owned());
    }
    let mut wanted = Vec::new();
    for name in &about.extensions {
        wanted.push(Extension::parse(name).ok_or_else(|| format!("its extension {name:?} is not known here"))?);
    }
    // One that the backup does not call the agent's comes with the dump, and belongs to the app then.
    let there = own.query("SELECT extname FROM pg_extension WHERE extname <> 'plpgsql'", SQL_TIMEOUT).await;
    let there: Vec<String> = column(there.map_err(sorry(first))?).collect();
    for name in there.iter().filter(|name| !about.extensions.contains(name)) {
        own.query(&format!("DROP EXTENSION {}", ident(name)), SQL_TIMEOUT).await.map_err(sorry(first))?;
    }
    for extension in wanted {
        create(own, extension).await?;
    }
    for old in column(own.query(LEFT_OVER, SQL_TIMEOUT).await.map_err(sorry(first))?) {
        own.query(&format!("DROP ROLE {}", ident(&old)), SQL_TIMEOUT).await.map_err(sorry(first))?;
    }
    let known = format!("SELECT count(*)::text FROM pg_roles WHERE rolname = {}", literal(was));
    if own.query_one(&known, SQL_TIMEOUT).await.map_err(sorry(first))?.as_deref() == Some("0") {
        own.query(&stand_in(was), SQL_TIMEOUT).await.map_err(sorry(first))?;
    }
    let after = After { was: was.to_owned(), settings: about.settings.clone(), extensions: there };
    let after = serde_json::to_string(&after).map_err(|e| format!("{first}: {e}"))?;
    own.query(NAMES_AS_IN_THE_APP, SQL_TIMEOUT).await.map_err(sorry(first))?;
    let (after, path) = (literal(&after), literal(&search_path(about, was)));
    let note = format!("INSERT INTO oxarium_restore.after VALUES ({after}, {path})");
    own.query(&note, SQL_TIMEOUT).await.map_err(sorry(first))?;
    Ok(())
}

async fn create(own: &mut PgConn, extension: Extension) -> Told<()> {
    let made = create_missing(own, extension).await;
    made.map_err(sorry(format!("its extension {} could not be created", extension.as_str())))
}

/// After `pg_restore` has come to a good end: the rest of what the database was, and nothing stays of what
/// [`prepare`] has made. Does nothing when that was done before.
pub async fn finish(socket: &Path, database: &str) -> Told<()> {
    let mut own = connect_to(socket, database).await.map_err(sorry(NO_SESSION))?;
    let done = make_whole(&mut own, database).await;
    own.close().await;
    done
}

async fn make_whole(own: &mut PgConn, database: &str) -> Told<()> {
    let last = "the new database could not be finished";
    // When an agent before this one is gone in the middle of it, its session ends first.
    let patient = "SET lock_timeout = '50s'; SET client_connection_check_interval = '5s'";
    own.query(patient, SQL_TIMEOUT).await.map_err(sorry(last))?;
    let there = own.query_one("SELECT to_regclass('oxarium_restore.after')::text", SQL_TIMEOUT).await;
    if there.map_err(sorry(last))?.is_none() {
        return Ok(());
    }
    let after = own.query_one("SELECT what FROM oxarium_restore.after", SQL_TIMEOUT).await.map_err(sorry(last))?;
    let after: After = serde_json::from_str(&after.unwrap_or_default()).map_err(|e| format!("{last}: {e}"))?;

    // As long as the functions find their names, which some of the indexes need.
    let limit = format!("SET statement_timeout = {}", COUNTS.as_millis());
    own.query(&limit, SQL_TIMEOUT).await.map_err(sorry(last))?;
    if let Err(e) = own.query("ANALYZE", COUNTS + SQL_TIMEOUT).await {
        if e.code().is_none() {
            // Nobody knows what this session does now.
            return Err(sorry(last)(e));
        }
        tracing::warn!(database, error = %e.redacted(), "not everything in a database was counted after its restore");
    }
    own.query("SET statement_timeout = 0", SQL_TIMEOUT).await.map_err(sorry(last))?;

    if after.was != database {
        let what = "what is called by the role that it had could not be changed";
        rename(own, &after.was, database).await.map_err(sorry(what))?;
    }
    for setting in after.settings.iter().filter(|setting| is_the_apps(setting)) {
        let what = format!("the default {:?} of its sessions could not be set", setting.name);
        own.query(&set_default(setting, database), SQL_TIMEOUT).await.map_err(sorry(what))?;
    }
    for extension in after.extensions.iter().filter_map(|name| Extension::parse(name)) {
        create(own, extension).await?;
    }
    own.query(AS_BEFORE, SQL_TIMEOUT).await.map_err(sorry(last))?;
    Ok(())
}

/// Policies that name the app's role, and a schema with its name, which its sessions look in first. Then
/// nothing needs the stand-in any more.
async fn rename(own: &mut PgConn, was: &str, database: &str) -> Result<(), PgError> {
    let (old, new) = (literal(was), literal(database));
    let policies = format!(
        "SELECT format('ALTER POLICY %I ON %s TO %s', p.polname, p.polrelid::regclass, \
            (SELECT string_agg(CASE WHEN r.id = 0 THEN 'PUBLIC' WHEN a.rolname = {old} THEN quote_ident({new}) \
                ELSE quote_ident(a.rolname) END, ', ') \
             FROM unnest(p.polroles) AS r (id) LEFT JOIN pg_roles a ON a.oid = r.id)) \
         FROM pg_policy p JOIN pg_roles o ON o.rolname = {old} WHERE o.oid = ANY (p.polroles)"
    );
    for change in column(own.query(&policies, SQL_TIMEOUT).await?) {
        own.query(&change, SQL_TIMEOUT).await?;
    }
    let schema = format!("SELECT count(*)::text FROM pg_namespace WHERE nspname = {old}");
    if own.query_one(&schema, SQL_TIMEOUT).await?.as_deref() == Some("1") {
        own.query(&format!("ALTER SCHEMA {} RENAME TO {}", ident(was), ident(database)), SQL_TIMEOUT).await?;
    }
    let stands_in = format!(
        "SELECT count(*)::text FROM pg_roles r WHERE r.rolname = {old} AND NOT r.rolcanlogin AND r.rolconnlimit = 0 \
         AND NOT EXISTS (SELECT 1 FROM pg_database d WHERE d.datname = r.rolname)"
    );
    if own.query_one(&stands_in, SQL_TIMEOUT).await?.as_deref() == Some("1") {
        match own.query(&format!("DROP ROLE {}", ident(was)), SQL_TIMEOUT).await {
            // Another restore of the same backup needs it still, and drops it.
            Err(e) if e.code() == Some("2BP01") => {}
            dropped => drop(dropped?),
        }
    }
    Ok(())
}

/// As the owner, who may do no more than it could itself.
fn set_default(Setting { of, name, value }: &Setting, database: &str) -> String {
    let (id, name) = (ident(database), (literal(name), ident(name)));
    let of = match of {
        Of::Role => format!("ROLE {id}"),
        Of::Database => format!("DATABASE {id}"),
        Of::RoleInDatabase => format!("ROLE {id} IN DATABASE {id}"),
    };
    format!(
        "BEGIN;\nSET LOCAL ROLE {id};\nSELECT set_config({}, {}, true);\nALTER {of} SET {} FROM CURRENT;\nCOMMIT",
        name.0,
        literal(value),
        name.1,
    )
}

/// All of it or nothing.
const AS_BEFORE: &str = "BEGIN;
DROP EVENT TRIGGER oxarium_restore;
DO $do$
DECLARE f regprocedure;
BEGIN
    FOR f IN SELECT p.oid FROM oxarium_restore.functions JOIN pg_proc p ON p.oid = id LOOP
        EXECUTE format('ALTER FUNCTION %s RESET search_path', f);
    END LOOP;
END $do$;
DROP SCHEMA oxarium_restore CASCADE;
COMMIT";

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use std::process::{Command, Output, Stdio};

    use super::*;
    use crate::postgres::apps::{self, READY};
    use crate::postgres::spec::AppDatabase;
    use crate::postgres::spec::tests::VERIFIER;
    use crate::postgres::testserver::Cluster;

    const ONE: &str = "a_aaaaaaa1";
    const TWO: &str = "a_bbbbbbb2";

    fn app(name: &str, extensions: &[Extension]) -> AppDatabase {
        AppDatabase {
            name: name.into(),
            verifier: Secret::new(VERIFIER.into()),
            connections: 30,
            extensions: extensions.to_vec(),
            locked: false,
            limit_bytes: None,
        }
    }

    struct Server(Cluster);

    impl Server {
        /// One with a database of an app that has everything.
        async fn start() -> Option<Self> {
            let server = Self(Cluster::start(&["max_connections=40"], None)?);
            server.0.agent(ADMIN_DB).await.close().await;
            assert_eq!(server.pass(&[app(ONE, &[Extension::Citext])]).await, [(ONE.to_owned(), READY.to_owned())]);
            let made = server.psql(ONE, include_str!("../../tests/fixtures/app-database.sql"));
            assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
            Some(server)
        }

        /// The names that a pass reports, and their states.
        async fn pass(&self, apps: &[AppDatabase]) -> Vec<(String, String)> {
            let pass = apps::converge(&self.0.socket(), apps, false, &mut BTreeMap::new()).await.unwrap();
            pass.apps.into_iter().map(|app| (app.name, app.state)).collect()
        }

        async fn ask(&self, database: &str, sql: &str) -> String {
            self.0.agent(database).await.query_one(sql, SQL_TIMEOUT).await.unwrap().unwrap_or_default()
        }

        /// What `psql` says to the app's own `sql`.
        fn psql(&self, app: &str, sql: &str) -> Output {
            let file = self.file("sql");
            std::fs::write(&file, sql).unwrap();
            let args = ["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", app, "-d", app, "-f"].map(str::to_owned);
            self.run(args.into_iter().chain([file.display().to_string()]).collect(), Stdio::null())
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.dir().join(name)
        }

        /// A program of the server's image, on this machine.
        fn run(&self, args: Vec<String>, stdin: Stdio) -> Output {
            let (bin, dir) = (std::env::var("OXA_TEST_PG_BIN").unwrap(), self.0.dir().display().to_string());
            let here = |arg: String| arg.replace(PROGRAMS, &bin).replace(SOCKET_DIR, &dir);
            let args: Vec<String> = args.into_iter().map(here).collect();
            let path = format!("{bin}:/usr/bin:/bin");
            let variables = variables().into_iter().map(|(name, value)| (name, value.expose().to_owned()));
            let mut command = Command::new(&args[0]);
            command.args(&args[1..]).env("PATH", path).env("PGHOST", dir);
            command.envs(variables.filter(|_| args[0] == "/bin/sh")).stdin(stdin).output().unwrap()
        }

        /// Saves [`ONE`] as it is at a moment, after which it goes on.
        async fn save(&self) -> About {
            let mut session = Session::open(&self.0.socket(), ONE).await.unwrap();
            session.keep().await.unwrap();
            self.psql(ONE, "INSERT INTO teams (name) VALUES ('Later'); CREATE TABLE later (x int)");
            let about = session.about().await.unwrap();
            let dumped = self.run(pg_dump(ONE, session.snapshot(), &about.extensions), Stdio::null());
            assert!(dumped.status.success(), "{}", String::from_utf8_lossy(&dumped.stderr));
            std::fs::write(self.file("dump"), dumped.stdout).unwrap();
            about
        }

        fn restore(&self, database: &str) {
            let dump = std::fs::File::open(self.file("dump")).unwrap();
            let restored = self.run(pg_restore(database), dump.into());
            assert!(restored.status.success(), "{}", String::from_utf8_lossy(&restored.stderr));
        }

        /// All that is in a database, as the lines of a script, with the name of its owner left out. A sequence is
        /// read when the dump comes to it, so that of `teams` is ahead of the rows.
        fn lines(&self, database: &str) -> BTreeSet<String> {
            let args = ["pg_dump", "--username=postgres", "--no-privileges", database].map(str::to_owned);
            let dump = self.run(args.to_vec(), Stdio::null());
            assert!(dump.status.success(), "{}", String::from_utf8_lossy(&dump.stderr));
            let text = String::from_utf8(dump.stdout).unwrap().replace(database, "the_app");
            let left_out = ["restrict ", "setval('public.teams_id_seq'"];
            text.lines().filter(|line| !left_out.iter().any(|w| line.contains(w))).map(str::to_owned).collect()
        }
    }

    #[tokio::test]
    async fn a_database_comes_back_as_it_was() {
        let Some(server) = Server::start().await else { return };
        let before = server.lines(ONE);
        let about = server.save().await;
        assert!(about.server_version / 10_000 == 18 && about.bytes > 5_000_000, "{about:?}");
        assert_eq!(about.extensions, ["citext"], "the app has made the others itself");
        let setting = |of, name: &str, value: &str| Setting { of, name: name.into(), value: value.into() };
        let settings = [
            setting(Of::Database, "search_path", "\"$user\", app, public, \"Odd name\""),
            setting(Of::Role, "TimeZone", "Asia/Jakarta"),
            setting(Of::RoleInDatabase, "work_mem", "8MB"),
        ];
        assert_eq!(about.settings, settings, "those of the agent are not among them");

        // One extension of the new database is the agent's, and came with the app's own dump before.
        let two = [app(ONE, &[Extension::Citext]), app(TWO, &[Extension::Citext, Extension::PgTrgm])];
        let ready = [ONE, TWO].map(|name| (name.to_owned(), READY.to_owned()));
        assert_eq!(server.pass(&two).await, ready);
        let socket = server.0.socket();
        prepare(&socket, TWO, ONE, &about).await.unwrap();
        server.restore(TWO);
        finish(&socket, TWO).await.unwrap();
        let after = server.lines(TWO);
        assert_eq!(before.difference(&after).collect::<Vec<_>>(), Vec::<&String>::new(), "is gone");
        assert_eq!(after.difference(&before).collect::<Vec<_>>(), Vec::<&String>::new(), "is new");
        let mut session = Session::open(&socket, TWO).await.unwrap();
        session.keep().await.unwrap();
        assert_eq!(session.about().await.unwrap().settings, settings);
        let owned = "SELECT string_agg(polroles::regrole[]::text, ' ' ORDER BY polname) FROM pg_policy";
        assert_eq!(server.ask(TWO, owned).await, format!("{{{TWO}}} {{-}}"));

        let next = "SELECT nextval('public.teams_id_seq')";
        assert_eq!(server.ask(TWO, next).await, "22", "no number is given out twice");

        // Nothing is left of what was made for that, and it can be done to its end again.
        let left = "SELECT (SELECT count(*) FROM pg_event_trigger) + (SELECT count(*) FROM pg_namespace WHERE nspname ~ 'oxarium')";
        assert_eq!(server.ask(TWO, left).await, "0");
        finish(&socket, TWO).await.unwrap();
        assert_eq!(server.pass(&two).await, ready);
        let works = server.psql(TWO, "INSERT INTO people (name) VALUES (' New ') RETURNING name; TABLE own");
        assert_eq!(String::from_utf8_lossy(&works.stdout), "New\n", "{}", String::from_utf8_lossy(&works.stderr));
        let again = prepare(&socket, TWO, ONE, &about).await;
        assert_eq!(again, Err("the new database holds something already".to_owned()));
    }

    #[tokio::test]
    async fn the_app_from_before_may_be_gone() {
        let Some(server) = Server::start().await else { return };
        let (socket, before) = (server.0.socket(), server.lines(ONE));
        let about = server.save().await;
        assert!(apps::delete(&socket, ONE).await.unwrap());
        // One of a restore that never ended, and one of a restore that may go on.
        let others = "CREATE ROLE a_old00000 NOLOGIN CONNECTION LIMIT 0 VALID UNTIL '2026-01-01'; \
                      CREATE ROLE a_new00000 NOLOGIN CONNECTION LIMIT 0 VALID UNTIL 'infinity'";
        server.ask(ADMIN_DB, others).await;
        let (two, ready) = ([app(TWO, &[])], [(TWO.to_owned(), READY.to_owned())]);
        server.pass(&two).await;
        prepare(&socket, TWO, ONE, &about).await.unwrap();
        let roles = "SELECT string_agg(rolname, ' ' ORDER BY rolname) FROM pg_roles WHERE rolname ~ '^a_'";
        assert_eq!(server.ask(ADMIN_DB, roles).await, format!("{ONE} {TWO} a_new00000"));
        assert_eq!(server.pass(&two).await, ready, "nobody is told of a role that only stands in for a name");
        server.restore(TWO);
        finish(&socket, TWO).await.unwrap();
        assert_eq!(server.lines(TWO), before);
        assert_eq!(server.ask(ADMIN_DB, roles).await, format!("{TWO} a_new00000"));
    }

    #[tokio::test]
    async fn what_cannot_be_given_back_is_said_before_anything_is_done() {
        let Some(server) = Server::start().await else { return };
        let two = [app(ONE, &[Extension::Citext]), app(TWO, &[])];
        server.pass(&two).await;
        let about = About { extensions: vec!["plperlu".into()], ..About::default() };
        let refused = prepare(&server.0.socket(), TWO, ONE, &about).await;
        assert_eq!(refused, Err("its extension \"plperlu\" is not known here".to_owned()));
        assert_eq!(server.ask(TWO, HOLDS_SOMETHING).await, "false");
        let setting = Setting { of: Of::Role, name: "log_statement".into(), value: "all".into() };
        let about = About { settings: vec![setting], ..About::default() };
        prepare(&server.0.socket(), TWO, ONE, &about).await.unwrap();
        let refused = finish(&server.0.socket(), TWO).await;
        let why = "the default \"log_statement\" of its sessions could not be set (SQLSTATE 42501)";
        assert_eq!(refused, Err(why.to_owned()), "the agent sets no more than the app could");
    }

    /// An app chooses the names of its schemas and the defaults of its sessions, and whoever brings it back
    /// is the superuser.
    #[tokio::test]
    async fn what_an_app_has_chosen_is_never_a_statement() {
        let Some(server) = Server::start().await else { return };
        let bad = "x$names$; CREATE ROLE got_in SUPERUSER; --', '\\";
        let odd = ident(bad);
        let made = format!(
            "CREATE SCHEMA {odd}; CREATE FUNCTION {odd}.{odd}(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1'; \
             CREATE TABLE {odd}.{odd} (x int); CREATE INDEX ON {odd}.{odd} ({odd}.{odd}(x)); \
             CREATE POLICY {odd} ON {odd}.{odd} TO CURRENT_USER USING (true); \
             ALTER ROLE CURRENT_USER SET search_path = {odd}, public; \
             ALTER ROLE CURRENT_USER SET application_name = {}",
            literal(bad)
        );
        let made = server.psql(ONE, &made);
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let (socket, before) = (server.0.socket(), server.lines(ONE));
        let about = server.save().await;
        server.pass(&[app(ONE, &[Extension::Citext]), app(TWO, &[])]).await;
        prepare(&socket, TWO, ONE, &about).await.unwrap();
        server.restore(TWO);
        finish(&socket, TWO).await.unwrap();
        assert_eq!(server.lines(TWO), before);
        let settings = "SELECT string_agg(setconfig::text, '' ORDER BY setdatabase) FROM pg_db_role_setting WHERE setrole = 'a_bbbbbbb2'::regrole";
        let one = settings.replace("bbbbbbb2", "aaaaaaa1");
        assert_eq!(server.ask(ADMIN_DB, settings).await, server.ask(ADMIN_DB, &one).await);
        assert_eq!(server.ask(ADMIN_DB, "SELECT count(*) FROM pg_roles WHERE rolname = 'got_in'").await, "0");
    }

    #[test]
    fn the_path_of_an_app_is_that_of_its_sessions() {
        let about = |settings: &[(Of, &str)]| About {
            settings: settings
                .iter()
                .map(|(of, value)| Setting { of: *of, name: "search_path".into(), value: (*value).into() })
                .collect(),
            ..About::default()
        };
        assert_eq!(search_path(&about(&[]), ONE), "\"a_aaaaaaa1\", public");
        assert_eq!(search_path(&about(&[(Of::Database, "a, $user")]), ONE), "a, \"a_aaaaaaa1\"");
        assert_eq!(search_path(&about(&[(Of::Database, "a"), (Of::Role, "b")]), ONE), "b");
        assert_eq!(search_path(&about(&[(Of::RoleInDatabase, "c"), (Of::Role, "b")]), ONE), "c");
        let odd = "\"$user, public\", \"x\"\"$user\", x$user, \"\"";
        assert_eq!(search_path(&about(&[(Of::Role, odd)]), ONE), odd, "names of schemas that only look like it");
    }

    #[test]
    fn programs_are_called_beside_the_server() {
        let args = pg_dump(ONE, "00000003-00000002-1", &["citext".to_owned()]);
        let begin = ["/bin/sh", "-c", FIRST_TO_GO, "sh", "/usr/lib/postgresql/18/bin/pg_dump"];
        assert_eq!(args[..5], begin);
        for arg in
            ["--host=/var/lib/postgresql/run", "--snapshot=00000003-00000002-1", "--exclude-extension=\"citext\""]
        {
            assert!(args.iter().any(|a| a == arg), "{arg} in {args:?}");
        }
        let args = pg_restore(TWO);
        assert_eq!(
            (args[4].as_str(), args.contains(&format!("--username={TWO}"))),
            ("/usr/lib/postgresql/18/bin/pg_restore", true)
        );
        assert!(!args.iter().any(|a| a.starts_with("--jobs")), "it reads from a pipe");
    }
}
