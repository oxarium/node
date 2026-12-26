//! One Postgres for all apps of a workspace (contract `apps.md` "Managed services"): a role and a
//! database for each app, both named `a_<8 characters>`.
//!
//! Every pass reads what the server has ([`STATE`]) and runs only what differs. So the same pass
//! makes a new app's database, finishes one that stopped half way (`CREATE DATABASE` is no part of a
//! transaction), sets right what a restore brought back, and undoes what an app did to itself: a role
//! may change its own password, and an owner may let everybody connect. It also says to each database
//! whether it takes writes.
//!
//! Nothing in a pass drops anything: what the spec does not list loses its login and stays. Only
//! [`delete`] drops, and it is given the name.
//!
//! An app's role is a stranger with a password, and the owner of its database. The agent is there as
//! the superuser, so it opens a session in such a database only for the extensions, with settings
//! that the owner's cannot replace ([`options`]), and makes nothing in a schema the owner can write
//! to ([`create_extension`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::spec::{AppDatabase, Extension};
use super::sql::{ADMIN_DB, ident, literal};
use super::wire::{AGENT_OPTIONS, PgConn, PgError, Row};
use crate::protocol::types::AppDatabaseReport;
use crate::secret::Secret;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// `CREATE DATABASE` copies `template0` (7.5 MB).
const SQL_TIMEOUT: Duration = Duration::from_secs(120);
/// `DROP DATABASE` waits for a checkpoint.
const DROP_TIMEOUT: Duration = Duration::from_secs(600);

/// An app may leave a transaction open for an hour between two statements (a role's setting, which
/// the app may change). `statement_timeout` and `transaction_timeout` are not set: an app that brings
/// its own Postgres does not expect them.
pub const IDLE_IN_TRANSACTION: &str = "1h";
/// No transaction of an app gets older, whatever its role's settings say: an open one keeps VACUUM
/// from cleaning up after everybody, in the other apps' databases too.
pub const OLDEST_TRANSACTION: &str = "24 hours";

const ATTRIBUTES: &str = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT";

/// Where an extension is made before it moves to `public`.
const STAGE: &str = "oxarium_extension";

/// The startup options of a session in an app's database: the owner's `ALTER DATABASE … SET` comes
/// after them and does not replace what a client asked for.
fn options() -> String {
    format!("{AGENT_OPTIONS} -c role=none -c lock_timeout=5s -c transaction_timeout=0 -c idle_session_timeout=0")
}

/// Every role and every database with the name of an app's, and what the agent keeps right about it.
/// The verifiers are secret. A role that only stands in for a name while a database is brought back
/// ([`super::dump`]) is not among them.
const STATE: &str = "SELECT n.name, \
    r.rolcanlogin::text, \
    r.rolconnlimit::text, \
    r.rolpassword, \
    (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls OR NOT r.rolinherit)::text, \
    (SELECT count(*) FROM pg_stat_activity a WHERE a.usesysid = r.oid)::text, \
    (d.datconnlimit = -2)::text, \
    (d.datdba = r.oid AND d.datallowconn AND NOT d.datistemplate AND d.datconnlimit = -1 \
        AND has_database_privilege(r.oid, d.oid, 'CONNECT') \
        AND NOT EXISTS (SELECT 1 FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) p \
            WHERE p.grantee = 0 AND p.grantor = d.datdba))::text, \
    EXISTS (SELECT 1 FROM pg_db_role_setting s WHERE s.setdatabase = d.oid AND s.setrole = 0 \
        AND 'default_transaction_read_only=on' = ANY (s.setconfig))::text, \
    pg_database_size(d.oid)::text \
    FROM (SELECT rolname AS name FROM pg_authid UNION SELECT datname FROM pg_database) n \
    LEFT JOIN pg_authid r ON r.rolname = n.name \
    LEFT JOIN pg_database d ON d.datname = n.name \
    WHERE n.name ~ '^a_[a-z0-9]{8}$' AND (d.oid IS NOT NULL OR r.rolcanlogin OR r.rolconnlimit <> 0) ORDER BY 1";

/// The server's side of one name.
#[derive(Debug, Default)]
struct Found {
    role: Option<FoundRole>,
    database: Option<FoundDatabase>,
}

#[derive(Debug)]
struct FoundRole {
    can_login: bool,
    connections: String,
    verifier: Option<Secret>,
    /// It has a right that no app has.
    powerful: bool,
    sessions: u32,
}

#[derive(Debug)]
struct FoundDatabase {
    /// A `DROP DATABASE` that did not end: nothing but another one can be done with it.
    half_dropped: bool,
    /// The app's own, open to it and to nobody else.
    in_order: bool,
    read_only: bool,
    bytes: Option<u64>,
}

fn parse_state(rows: Vec<Row>) -> BTreeMap<String, Found> {
    rows.into_iter()
        .filter_map(|row| {
            let mut cells = row.into_iter();
            let mut next = || cells.next().flatten();
            let name = next()?;
            let (login, connections, verifier) = (next(), next(), next());
            let (powerful, sessions) = (next(), next());
            let (half_dropped, in_order, read_only, bytes) = (next(), next(), next(), next());
            let yes = |cell: &Option<String>| cell.as_deref() == Some("true");
            let role = login.is_some().then(|| FoundRole {
                can_login: yes(&login),
                connections: connections.unwrap_or_default(),
                verifier: verifier.map(Secret::new),
                powerful: yes(&powerful),
                sessions: sessions.and_then(|n| n.parse().ok()).unwrap_or(0),
            });
            let database = half_dropped.is_some().then(|| FoundDatabase {
                half_dropped: yes(&half_dropped),
                in_order: yes(&in_order),
                read_only: yes(&read_only),
                bytes: bytes.and_then(|n| n.parse().ok()),
            });
            Some((name, Found { role, database }))
        })
        .collect()
}

impl FoundRole {
    fn is_as(&self, app: &AppDatabase) -> bool {
        !self.powerful
            && self.connections == app.connections.to_string()
            && self.verifier.as_ref().is_some_and(|v| v == &app.verifier)
    }
}

/// `NOLOGIN` until its database is there. Secret.
fn create_role(app: &AppDatabase) -> String {
    let role = ident(&app.name);
    format!(
        "CREATE ROLE {role} NOLOGIN {ATTRIBUTES} CONNECTION LIMIT {} PASSWORD {};\n\
         ALTER ROLE {role} SET idle_in_transaction_session_timeout = {}",
        app.connections,
        literal(app.verifier.expose()),
        literal(IDLE_IN_TRANSACTION),
    )
}

/// Secret.
fn alter_role(app: &AppDatabase) -> String {
    format!(
        "ALTER ROLE {} {ATTRIBUTES} CONNECTION LIMIT {} PASSWORD {}",
        ident(&app.name),
        app.connections,
        literal(app.verifier.expose()),
    )
}

/// A statement of its own: it does not run in a transaction. `template1` has the agent's session.
fn create_database(name: &str) -> String {
    let name = ident(name);
    format!("CREATE DATABASE {name} OWNER {name} TEMPLATE template0")
}

/// The app's own and nobody else's, open.
fn set_in_order(name: &str) -> String {
    let name = ident(name);
    format!(
        "ALTER DATABASE {name} OWNER TO {name};\n\
         ALTER DATABASE {name} ALLOW_CONNECTIONS true IS_TEMPLATE false CONNECTION LIMIT -1;\n\
         REVOKE ALL ON DATABASE {name} FROM PUBLIC;\n\
         GRANT ALL ON DATABASE {name} TO {name}"
    )
}

/// Whether the app's sessions write, from the next one on. It is a default like `main`'s when the
/// volume is full: a session may choose otherwise, which is how one makes room again.
fn set_read_only(name: &str, read_only: bool) -> String {
    let change =
        if read_only { "SET default_transaction_read_only = on" } else { "RESET default_transaction_read_only" };
    format!("ALTER DATABASE {} {change}", ident(name))
}

/// `extension` in `public`, where an app looks for it. Its script runs as the superuser, so not in a
/// schema where the owner may have put something in its way: it gets one of its own and moves then.
fn create_extension(extension: Extension) -> String {
    let name = ident(extension.as_str());
    format!(
        "CREATE SCHEMA {STAGE};\n\
         CREATE EXTENSION {name} WITH SCHEMA {STAGE};\n\
         ALTER EXTENSION {name} SET SCHEMA public;\n\
         DROP SCHEMA {STAGE}"
    )
}

fn end_sessions(name: &str) -> String {
    format!(
        "SELECT count(pg_terminate_backend(a.pid)) FROM pg_stat_activity a JOIN pg_roles r ON r.oid = a.usesysid \
         WHERE r.rolname = {}",
        literal(name)
    )
}

/// Ends the apps' transactions that are too old ([`OLDEST_TRANSACTION`]).
fn end_old_transactions(oldest: &str) -> String {
    format!(
        "SELECT count(pg_terminate_backend(pid))::text FROM pg_stat_activity \
         WHERE usename ~ '^a_[a-z0-9]{{8}}$' AND xact_start < clock_timestamp() - interval {}",
        literal(oldest)
    )
}

/// Another one with anything the spec says about the apps.
pub(super) fn hash(apps: &[AppDatabase]) -> String {
    let mut h = Sha256::new();
    h.update(b"apps-v2\0");
    for app in apps {
        let extensions: Vec<&str> = app.extensions.iter().map(|e| e.as_str()).collect();
        let (connections, locked, limit) = (app.connections, app.locked, app.limit_bytes.unwrap_or(0));
        let (extensions, verifier) = (extensions.join(","), app.verifier.expose());
        h.update(format!("{} {connections} {locked} {limit} {extensions} {verifier}\0", app.name));
    }
    data_encoding::HEXLOWER.encode(&h.finalize()[..16])
}

/// What one pass found and did.
#[derive(Debug, Default)]
pub(super) struct Pass {
    pub apps: Vec<AppDatabaseReport>,
    /// Databases made in this pass.
    pub created: u32,
    /// Transactions ended for their age.
    pub ended: u32,
}

impl Pass {
    /// Something is still to be done: another pass, soon.
    pub fn failed(&self) -> bool {
        self.apps.iter().any(|a| a.state == FAILED)
    }
}

pub const READY: &str = "ready";
pub const LOCKED: &str = "locked";
pub const FAILED: &str = "failed";

/// Why a step did not go through.
enum Trouble {
    /// This app's; the others go on.
    One(String),
    /// The server's: the pass ends here.
    All(PgError),
}

/// `what` with the server's code, never with its words: they quote the statement.
pub(super) fn told(what: impl std::fmt::Display, e: &PgError) -> String {
    match e.code() {
        Some(code) if code.len() == 5 && code.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            format!("{what} (SQLSTATE {code}).")
        }
        _ => format!("{what}."),
    }
}

/// A statement of the session that the whole pass needs did not go through.
fn trouble(what: &'static str) -> impl FnOnce(PgError) -> Trouble {
    move |e| match e.code() {
        // The connection, or a server that is going down.
        None => Trouble::All(e),
        Some(code) if code.starts_with("57P") => Trouble::All(e.redacted()),
        Some(_) => Trouble::One(told(what, &e)),
    }
}

/// One pass. With `full` the instance has no room, and no app writes. `extensions` is what earlier
/// passes made, by app (empty: look again), so that a pass with nothing to do opens no session in an
/// app's database.
pub(super) async fn converge(
    socket: &Path,
    apps: &[AppDatabase],
    full: bool,
    extensions: &mut BTreeMap<String, String>,
) -> Result<Pass, PgError> {
    let mut admin = PgConn::connect(socket, "postgres", ADMIN_DB, CONNECT_TIMEOUT).await?;
    let found = parse_state(admin.query(STATE, SQL_TIMEOUT).await.map_err(PgError::redacted)?);
    let mut pass = Pass::default();
    let names: BTreeSet<&str> = found.keys().map(String::as_str).chain(apps.iter().map(|a| a.name.as_str())).collect();
    let nothing = Found::default();
    for name in names {
        let is = found.get(name).unwrap_or(&nothing);
        let wanted = apps.iter().find(|a| a.name == name && !a.locked);
        let bytes_used = is.database.as_ref().and_then(|d| d.bytes);
        let over_limit = wanted.and_then(|a| a.limit_bytes).zip(bytes_used).is_some_and(|(limit, used)| used >= limit);
        let read_only = full || over_limit;
        let created = &mut pass.created;
        let result = match wanted {
            Some(app) => open(&mut admin, socket, app, is, read_only, extensions, created).await.map(|()| READY),
            None => lock(&mut admin, name, is).await.map(|()| LOCKED),
        };
        let (state, message) = match result {
            Ok(state) => (state, None),
            Err(Trouble::One(message)) => (FAILED, Some(message)),
            Err(Trouble::All(e)) => return Err(e),
        };
        let (name, state) = (name.to_owned(), state.to_owned());
        pass.apps.push(AppDatabaseReport { name, state, bytes_used, over_limit, message });
    }
    extensions.retain(|name, _| found.contains_key(name) || apps.iter().any(|a| &a.name == name));
    let ended = admin.query_one(&end_old_transactions(OLDEST_TRANSACTION), SQL_TIMEOUT).await?;
    pass.ended = ended.and_then(|n| n.parse().ok()).unwrap_or(0);
    admin.close().await;
    Ok(pass)
}

/// The role, its database, the extensions, and the login last: an app gets in when all is there.
async fn open(
    admin: &mut PgConn,
    socket: &Path,
    app: &AppDatabase,
    is: &Found,
    read_only: bool,
    extensions: &mut BTreeMap<String, String>,
    created: &mut u32,
) -> Result<(), Trouble> {
    if is.database.as_ref().is_some_and(|d| d.half_dropped) {
        return Err(Trouble::One("A deletion of this database did not end.".into()));
    }
    let role = match &is.role {
        None => Some(create_role(app)),
        Some(role) if !role.is_as(app) => Some(alter_role(app)),
        Some(_) => None,
    };
    if let Some(role) = role {
        admin.query(&role, SQL_TIMEOUT).await.map_err(trouble("The role of this database could not be set"))?;
    }
    if is.database.is_none() {
        extensions.remove(&app.name);
        let made = admin.query(&create_database(&app.name), SQL_TIMEOUT).await;
        made.map_err(trouble("The database could not be created"))?;
        *created += 1;
    }
    if is.database.as_ref().is_none_or(|d| !d.in_order) {
        let set = admin.query(&set_in_order(&app.name), SQL_TIMEOUT).await;
        set.map_err(trouble("The rights on this database could not be set"))?;
    }
    let wanted = app.extensions.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(",");
    if !wanted.is_empty() && extensions.get(&app.name) != Some(&wanted) {
        create_extensions(socket, app).await?;
        extensions.insert(app.name.clone(), wanted);
    }
    if is.database.as_ref().is_some_and(|d| d.read_only) != read_only {
        let what = "The writes of this database could not be stopped or allowed again";
        admin.query(&set_read_only(&app.name, read_only), SQL_TIMEOUT).await.map_err(trouble(what))?;
        // A session keeps the default it began with.
        admin.query(&end_sessions(&app.name), SQL_TIMEOUT).await.map_err(trouble(what))?;
    }
    if is.role.as_ref().is_none_or(|r| !r.can_login) {
        let login = format!("ALTER ROLE {} LOGIN", ident(&app.name));
        admin.query(&login, SQL_TIMEOUT).await.map_err(trouble("The role of this database could not log in"))?;
    }
    Ok(())
}

/// Whatever goes wrong here is this app's alone: its owner decides on much of what happens in there.
async fn create_extensions(socket: &Path, app: &AppDatabase) -> Result<(), Trouble> {
    let no_session = "The agent could not open a session in this database";
    let mut own = connect_to(socket, &app.name).await.map_err(|e| Trouble::One(told(no_session, &e)))?;
    let mut result = Ok(());
    for extension in &app.extensions {
        let name = extension.as_str();
        if let Err(e) = create_missing(&mut own, *extension).await {
            result = Err(Trouble::One(told(format_args!("The extension {name} could not be created"), &e)));
            break;
        }
    }
    own.close().await;
    result
}

pub(super) async fn create_missing(own: &mut PgConn, extension: Extension) -> Result<(), PgError> {
    let there = format!("SELECT count(*) FROM pg_extension WHERE extname = {}", literal(extension.as_str()));
    if own.query_one(&there, SQL_TIMEOUT).await?.as_deref() == Some("0") {
        own.query(&create_extension(extension), SQL_TIMEOUT).await?;
    }
    Ok(())
}

/// The agent's session in an app's database: its own, whatever the owner set for every session there.
pub(super) async fn connect_to(socket: &Path, database: &str) -> Result<PgConn, PgError> {
    let mut c = PgConn::connect_with(socket, "postgres", database, &options(), CONNECT_TIMEOUT).await?;
    let me = "SELECT (current_user = 'postgres' AND session_user = 'postgres')::text";
    if c.query_one(me, SQL_TIMEOUT).await?.as_deref() == Some("true") {
        return Ok(c);
    }
    c.close().await;
    Err(PgError::Protocol("the session is not the agent's".into()))
}

/// Nobody gets in, and who is in goes. The database and everything in it stay.
async fn lock(admin: &mut PgConn, name: &str, is: &Found) -> Result<(), Trouble> {
    let Some(role) = &is.role else { return Ok(()) };
    let what = "This database could not be locked";
    if role.can_login {
        let nologin = format!("ALTER ROLE {} NOLOGIN", ident(name));
        admin.query(&nologin, SQL_TIMEOUT).await.map_err(trouble(what))?;
    }
    if role.can_login || role.sessions > 0 {
        admin.query(&end_sessions(name), SQL_TIMEOUT).await.map_err(trouble(what))?;
    }
    Ok(())
}

/// Drops the database and the role `name`, with whatever an earlier try left of them; `false` when
/// neither was there. The caller has seen that the spec does not want it open.
pub(super) async fn delete(socket: &Path, name: &str) -> Result<bool, PgError> {
    let mut admin = PgConn::connect(socket, "postgres", ADMIN_DB, CONNECT_TIMEOUT).await?;
    let found = parse_state(admin.query(STATE, SQL_TIMEOUT).await.map_err(PgError::redacted)?);
    let Some(is) = found.get(name) else {
        admin.close().await;
        return Ok(false);
    };
    let id = ident(name);
    if is.role.is_some() {
        admin.query(&format!("ALTER ROLE {id} NOLOGIN"), SQL_TIMEOUT).await?;
        admin.query(&end_sessions(name), SQL_TIMEOUT).await?;
    }
    if let Some(database) = &is.database {
        if !database.half_dropped {
            // Its owner may have made a template of it, and those are not dropped.
            admin.query(&format!("ALTER DATABASE {id} IS_TEMPLATE false"), SQL_TIMEOUT).await?;
        }
        admin.query(&format!("DROP DATABASE {id} WITH (FORCE)"), DROP_TIMEOUT).await?;
    }
    if is.role.is_some() {
        let role = format!("DROP ROLE {id}");
        match admin.query(&role, SQL_TIMEOUT).await {
            Err(e) if e.code() == Some(STILL_NAMED) => {
                forget(&mut admin, socket, name).await?;
                admin.query(&role, SQL_TIMEOUT).await?;
            }
            dropped => drop(dropped?),
        }
    }
    admin.close().await;
    Ok(true)
}

/// `dependent_objects_still_exist`
const STILL_NAMED: &str = "2BP01";

/// Takes back what other apps granted to the role in their databases (they may name any role): it
/// would keep the role from being dropped. The role owns nothing there.
async fn forget(admin: &mut PgConn, socket: &Path, name: &str) -> Result<(), PgError> {
    let owned = format!("DROP OWNED BY {}", ident(name));
    // What is granted on a database itself is of no database.
    admin.query(&owned, SQL_TIMEOUT).await?;
    let places = format!(
        "SELECT DISTINCT d.datname FROM pg_shdepend s JOIN pg_database d ON d.oid = s.dbid \
         WHERE s.refclassid = 'pg_authid'::regclass AND s.refobjid = {}::regrole",
        literal(name)
    );
    for place in admin.query(&places, SQL_TIMEOUT).await? {
        let Some(database) = place.into_iter().next().flatten() else { continue };
        let mut there = connect_to(socket, &database).await?;
        let taken = there.query(&owned, SQL_TIMEOUT).await;
        there.close().await;
        taken?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::postgres::spec::parse_postgres_spec;
    use crate::postgres::spec::tests::{VERIFIER, apps_sample};

    fn app(name: &str, verifier: &str) -> AppDatabase {
        AppDatabase {
            name: name.into(),
            verifier: Secret::new(verifier.into()),
            connections: 30,
            extensions: Vec::new(),
            locked: false,
            limit_bytes: None,
        }
    }

    #[test]
    fn a_pass_reads_what_is_there() {
        let cell = |v: &str| (v != "-").then(|| v.to_owned());
        let row = |text: &str| text.split(' ').map(cell).collect::<Row>();
        let found = parse_state(vec![
            row("a_00000001 true 30 SCRAM false 2 false true true 7900000"),
            row("a_00000002 false -1 - true 0 - - false -"),
            row("a_00000003 - - - - 0 true - false -"),
        ]);
        let whole = &found["a_00000001"];
        let role = whole.role.as_ref().unwrap();
        assert!(role.can_login && role.sessions == 2);
        assert!(role.is_as(&app("a_00000001", "SCRAM")) && !role.is_as(&app("a_00000001", "SCRAM2")));
        assert!(!role.is_as(&AppDatabase { connections: 31, ..app("a_00000001", "SCRAM") }));
        let database = whole.database.as_ref().unwrap();
        assert!(database.in_order && database.read_only && !database.half_dropped);
        assert_eq!(database.bytes, Some(7_900_000));
        let role_only = &found["a_00000002"];
        assert!(role_only.database.is_none());
        assert!(!role_only.role.as_ref().unwrap().is_as(&app("a_00000002", "SCRAM")), "no password, and rights");
        let half = &found["a_00000003"];
        assert!(half.role.is_none() && half.database.as_ref().unwrap().half_dropped);
        assert!(!format!("{found:?}").contains("SCRAM"));
    }

    #[test]
    fn the_hash_follows_every_field() {
        let one = app("a_00000001", VERIFIER);
        let changed = [
            app("a_00000002", VERIFIER),
            app("a_00000001", "other"),
            AppDatabase { connections: 31, ..one.clone() },
            AppDatabase { extensions: vec![Extension::Vector], ..one.clone() },
            AppDatabase { locked: true, ..one.clone() },
            AppDatabase { limit_bytes: Some(1), ..one.clone() },
        ];
        let mut all: Vec<String> = changed.iter().map(|a| hash(std::slice::from_ref(a))).collect();
        all.extend([hash(&[]), hash(std::slice::from_ref(&one)), hash(&[one.clone(), changed[0].clone()])]);
        let count = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), count);
    }

    #[test]
    fn a_failure_is_told_by_its_code_alone() {
        let server = |code: &str| PgError::Server { code: code.into(), message: "near \"SCRAM-SHA-256$\"".into() };
        let said = |e: PgError| match trouble("It could not be")(e) {
            Trouble::One(message) => message,
            Trouble::All(e) => format!("all: {e}"),
        };
        assert_eq!(said(server("53100")), "It could not be (SQLSTATE 53100).");
        assert_eq!(said(server("x'; DROP")), "It could not be.");
        assert_eq!(said(server("57P01")), "all: postgres error 57P01: <redacted>", "the server goes: another pass");
        assert_eq!(said(PgError::Timeout), "all: postgres: timed out");
        assert_eq!(told("It could not be", &PgError::Timeout), "It could not be.", "in an app's own database");
    }

    /// Against a real server (see [`crate::postgres::testserver`]), with the access rules that the
    /// agent writes and passwords over TCP.
    mod server {
        use std::path::PathBuf;

        use super::*;
        use crate::postgres::files::pg_hba;
        use crate::postgres::testserver::Cluster;
        use crate::validate::Ipv4Net;

        const T: Duration = Duration::from_secs(60);
        const ONE: &str = "a_aaaaaaa1";
        const TWO: &str = "a_bbbbbbb2";

        struct Server(Cluster);

        impl Server {
            async fn start() -> Option<Self> {
                let here: Ipv4Net = "127.0.0.1/32".parse().unwrap();
                let mut spec = apps_sample(serde_json::json!([]));
                spec["extensions"] = serde_json::json!([]);
                let spec = parse_postgres_spec(&spec).unwrap();
                let hba = pg_hba(&spec, &[here], &[here], false);
                let server = Self(Cluster::start(&["max_connections=40", "temp_file_limit=10MB"], Some(&hba))?);
                server.0.bootstrap(&spec).await;
                Some(server)
            }

            fn socket(&self) -> PathBuf {
                self.0.socket()
            }

            async fn agent(&self) -> PgConn {
                self.0.agent(ADMIN_DB).await
            }

            async fn ask(&self, database: &str, sql: &str) -> String {
                self.0.agent(database).await.query_one(sql, T).await.unwrap().unwrap_or_default()
            }

            /// An app with this password: the server itself makes the verifier.
            async fn app(&self, name: &str, password: &str) -> AppDatabase {
                let mut agent = self.agent().await;
                let make = format!("CREATE ROLE {} PASSWORD {}", ident(password), literal(password));
                agent.query(&make, T).await.unwrap();
                let made = format!("SELECT rolpassword FROM pg_authid WHERE rolname = {}", literal(password));
                let verifier = agent.query_one(&made, T).await.unwrap().unwrap();
                agent.query(&format!("DROP ROLE {}", ident(password)), T).await.unwrap();
                app(name, &verifier)
            }

            async fn pass(&self, apps: &[AppDatabase]) -> Pass {
                converge(&self.socket(), apps, false, &mut BTreeMap::new()).await.unwrap()
            }

            /// A pass while the instance has no room.
            async fn full(&self, apps: &[AppDatabase]) -> Pass {
                converge(&self.socket(), apps, true, &mut BTreeMap::new()).await.unwrap()
            }

            /// Who and where one is with this login, or what `psql` says instead.
            fn enter(&self, user: &str, password: &str, database: &str) -> Result<String, String> {
                let who = "SELECT format('%s in %s', session_user, current_database())";
                let said = self.0.over_tcp(user, password, database, who);
                if said.status.success() {
                    Ok(String::from_utf8_lossy(&said.stdout).trim().to_owned())
                } else {
                    Err(String::from_utf8_lossy(&said.stderr).into_owned())
                }
            }

            /// A session of the app's, as a router would open it.
            async fn session(&self, name: &str) -> Result<PgConn, PgError> {
                PgConn::connect_with(&self.socket(), name, name, "-c search_path=public", T).await
            }
        }

        fn states(pass: &Pass) -> Vec<(&str, &str)> {
            pass.apps.iter().map(|a| (a.name.as_str(), a.state.as_str())).collect()
        }

        async fn ok(c: &mut PgConn, sql: &str) {
            if let Err(e) = c.query(sql, T).await {
                panic!("{sql}: {e}");
            }
        }

        async fn refused(c: &mut PgConn, sql: &str) -> String {
            match c.query(sql, T).await {
                Ok(_) => panic!("{sql}: went through"),
                Err(e) => e.code().unwrap_or_default().to_owned(),
            }
        }

        #[tokio::test]
        async fn five_apps_have_a_database_each_and_none_opens_anothers() {
            let Some(pg) = Server::start().await else { return };
            let names = [ONE, TWO, "a_ccccccc3", "a_ddddddd4", "a_eeeeeee5"];
            let password = |i: usize| format!("password-{i}");
            let mut apps = Vec::new();
            for (i, name) in names.iter().enumerate() {
                apps.push(pg.app(name, &password(i)).await);
            }
            let pass = pg.pass(&apps).await;
            assert_eq!(states(&pass), names.map(|n| (n, READY)));
            assert_eq!((pass.created, pass.failed()), (5, false));

            for (i, own) in names.iter().enumerate() {
                for database in names.iter().chain(&["main", "template1", "postgres"]) {
                    let entered = pg.enter(own, &password(i), database);
                    if database == own {
                        assert_eq!(entered, Ok(format!("{own} in {own}")));
                    } else {
                        assert!(entered.is_err(), "{own} opened {database}");
                    }
                }
                assert!(pg.enter(own, &password(i + 1), own).is_err(), "the next one's password");
            }

            // An owner may let everybody into its database. Nobody gets in, and the next pass takes
            // the right back.
            ok(&mut pg.session(ONE).await.unwrap(), &format!("GRANT ALL ON DATABASE {ONE} TO PUBLIC")).await;
            assert!(pg.enter(TWO, &password(1), ONE).is_err());
            let open = format!("SELECT has_database_privilege('{TWO}', '{ONE}', 'CONNECT')");
            assert_eq!(pg.ask(ADMIN_DB, &open).await, "t");
            let pass = pg.pass(&apps).await;
            assert_eq!(pg.ask(ADMIN_DB, &open).await, "f");
            assert_eq!((pass.created, pass.failed()), (0, false));
            assert!(pass.apps.iter().all(|a| a.bytes_used.is_some_and(|b| b > 1_000_000)), "{:?}", pass.apps);
        }

        #[tokio::test]
        async fn an_app_has_as_many_sessions_as_it_may() {
            let Some(pg) = Server::start().await else { return };
            let two = AppDatabase { connections: 2, ..pg.app(ONE, "one").await };
            pg.pass(std::slice::from_ref(&two)).await;
            let (_first, _second) = (pg.session(ONE).await.unwrap(), pg.session(ONE).await.unwrap());
            assert_eq!(pg.session(ONE).await.err().unwrap().code(), Some("53300"));
            pg.pass(&[AppDatabase { connections: 3, ..two }]).await;
            pg.session(ONE).await.unwrap();
        }

        /// An agent that was stopped between two statements, and the one that comes after it.
        #[tokio::test]
        async fn a_pass_finishes_what_another_began() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await, pg.app(TWO, "two").await];
            let mut agent = pg.agent().await;
            ok(&mut agent, &create_role(&apps[0])).await;
            ok(&mut agent, &create_role(&apps[1])).await;
            ok(&mut agent, &create_database(TWO)).await;
            assert!(pg.enter(TWO, "two", TWO).is_err(), "nobody gets in before all is there");
            let pass = pg.pass(&apps).await;
            assert_eq!((states(&pass), pass.created), (vec![(ONE, READY), (TWO, READY)], 1));
            assert_eq!(pg.enter(ONE, "one", ONE), Ok(format!("{ONE} in {ONE}")));
            assert_eq!(pg.enter(TWO, "two", TWO), Ok(format!("{TWO} in {TWO}")));
            assert_eq!(pg.pass(&apps).await.created, 0);
        }

        #[tokio::test]
        async fn what_an_app_does_to_itself_is_undone() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await];
            pg.pass(&apps).await;
            let mut own = pg.session(ONE).await.unwrap();
            ok(&mut own, &format!("ALTER ROLE {ONE} PASSWORD 'other'")).await;
            ok(&mut own, &format!("ALTER DATABASE {ONE} IS_TEMPLATE true CONNECTION LIMIT 0")).await;
            ok(&mut own, &format!("REVOKE ALL ON DATABASE {ONE} FROM {ONE}")).await;
            assert!(pg.enter(ONE, "one", ONE).is_err());
            assert_eq!(states(&pg.pass(&apps).await), [(ONE, READY)]);
            assert_eq!(pg.enter(ONE, "one", ONE), Ok(format!("{ONE} in {ONE}")));
            ok(&mut own, "SELECT 1").await;
        }

        #[tokio::test]
        async fn what_leaves_the_list_is_locked_and_kept() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await, pg.app(TWO, "two").await];
            pg.pass(&apps).await;
            let mut own = pg.session(ONE).await.unwrap();
            ok(&mut own, "CREATE TABLE kept AS SELECT 7 AS x").await;
            let mut other = pg.session(TWO).await.unwrap();

            let left = pg.pass(&apps[1..]).await;
            assert_eq!(states(&left), [(ONE, LOCKED), (TWO, READY)]);
            assert!(own.query("SELECT 1", T).await.is_err(), "its session goes on");
            ok(&mut other, "SELECT 1").await;
            assert!(pg.enter(ONE, "one", ONE).is_err());
            // Locked by the spec is the same, and nothing is made for an app that is locked.
            let asleep = AppDatabase { locked: true, ..apps[0].clone() };
            let new = AppDatabase { locked: true, ..app("a_ccccccc3", VERIFIER) };
            let pass = pg.pass(&[asleep, apps[1].clone(), new]).await;
            assert_eq!(states(&pass), [(ONE, LOCKED), (TWO, READY), ("a_ccccccc3", LOCKED)]);
            assert_eq!(pass.created, 0);

            assert_eq!(states(&pg.pass(&apps).await), [(ONE, READY), (TWO, READY)]);
            let kept = pg.session(ONE).await.unwrap().query_one("SELECT x FROM kept", T).await.unwrap();
            assert_eq!(kept.as_deref(), Some("7"));
        }

        /// Dropped by name, whatever its owner and its neighbours did to keep it.
        #[tokio::test]
        async fn a_deleted_app_leaves_nothing() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await, pg.app(TWO, "two").await];
            pg.pass(&apps).await;
            let mut own = pg.session(ONE).await.unwrap();
            ok(&mut own, &format!("CREATE TABLE t (x int); ALTER DATABASE {ONE} IS_TEMPLATE true")).await;
            let mut neighbour = pg.session(TWO).await.unwrap();
            let grants =
                format!("CREATE TABLE t (x int); GRANT SELECT ON t TO {ONE}; GRANT ALL ON DATABASE {TWO} TO {ONE}");
            ok(&mut neighbour, &grants).await;

            assert!(delete(&pg.socket(), ONE).await.unwrap());
            assert!(own.query("SELECT 1", T).await.is_err());
            assert!(!delete(&pg.socket(), ONE).await.unwrap(), "a second time there is nothing");
            ok(&mut neighbour, "SELECT x FROM t").await;
            assert_eq!(states(&pg.pass(&apps[1..]).await), [(TWO, READY)]);

            // A drop that the server did not end: nothing can be done with the rest but dropping it.
            let mut agent = pg.agent().await;
            ok(&mut agent, &format!("UPDATE pg_database SET datconnlimit = -2 WHERE datname = '{TWO}'")).await;
            let pass = pg.pass(&apps[1..]).await;
            assert_eq!((states(&pass), pass.failed()), (vec![(TWO, FAILED)], true));
            assert!(delete(&pg.socket(), TWO).await.unwrap());
            assert_eq!(states(&pg.pass(&apps[1..]).await), [(TWO, READY)], "made again, empty");
        }

        /// The extension's script runs as the superuser in a database that a stranger owns.
        #[tokio::test]
        async fn an_extension_is_made_out_of_the_owners_reach() {
            let Some(pg) = Server::start().await else { return };
            let plain = pg.app(ONE, "one").await;
            pg.pass(std::slice::from_ref(&plain)).await;
            let mut own = pg.session(ONE).await.unwrap();
            ok(&mut own, "CREATE SCHEMA mine; CREATE TABLE mine.pg_extension (extname text)").await;
            // Every session of the database begins with these.
            for setting in ["role = a_aaaaaaa1", "search_path = mine, public", "transaction_timeout = 1"] {
                ok(&mut own, &format!("ALTER DATABASE {ONE} SET {setting}")).await;
            }

            let with = AppDatabase { extensions: vec![Extension::Citext], ..plain };
            let mut known = BTreeMap::new();
            let pass = converge(&pg.socket(), std::slice::from_ref(&with), false, &mut known).await.unwrap();
            assert_eq!(pass.apps[0].message, None);
            assert_eq!(known, BTreeMap::from([(ONE.to_owned(), "citext".to_owned())]));
            let mut agent = connect_to(&pg.socket(), ONE).await.unwrap();
            let place = "SELECT format('%s %s', n.nspname, r.rolname) FROM pg_extension e \
                         JOIN pg_namespace n ON n.oid = e.extnamespace JOIN pg_roles r ON r.oid = e.extowner \
                         WHERE e.extname = 'citext'";
            assert_eq!(agent.query_one(place, T).await.unwrap().as_deref(), Some("public postgres"));
            let stage = format!("SELECT count(*) FROM pg_namespace WHERE nspname = '{STAGE}'");
            assert_eq!(agent.query_one(&stage, T).await.unwrap().as_deref(), Some("0"));
            // The app finds it where it looks, and may ask for it itself.
            ok(&mut own, "CREATE EXTENSION IF NOT EXISTS citext").await;
            let equal = own.query_one("SELECT ('A'::citext = 'a'::citext)::text", T).await.unwrap();
            assert_eq!(equal.as_deref(), Some("true"));

            // Something of the owner's is in the way: said, and nothing is left half made.
            let mut other = pg.app(TWO, "two").await;
            pg.pass(&[with.clone(), other.clone()]).await;
            ok(&mut pg.session(TWO).await.unwrap(), "CREATE TYPE citext AS ENUM ('mine')").await;
            other.extensions = vec![Extension::Citext];
            let pass = pg.pass(&[with, other]).await;
            assert_eq!(states(&pass), [(ONE, READY), (TWO, FAILED)]);
            let message = pass.apps[1].message.as_deref().unwrap_or_default();
            assert!(message.starts_with("The extension citext could not be created (SQLSTATE "), "{message}");
            assert_eq!(pg.ask(TWO, "SELECT count(*) FROM pg_extension WHERE extname = 'citext'").await, "0");
        }

        #[tokio::test]
        async fn an_apps_transaction_does_not_stay_open_for_days() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await];
            pg.pass(&apps).await;
            let mut own = pg.session(ONE).await.unwrap();
            let setting = own.query_one("SHOW idle_in_transaction_session_timeout", T).await.unwrap();
            assert_eq!(setting.as_deref(), Some(IDLE_IN_TRANSACTION));
            ok(&mut own, "SET idle_in_transaction_session_timeout = 0; BEGIN; CREATE TABLE t (x int)").await;
            // Not an app's: a project's roles have limits of their own.
            let mut other =
                PgConn::connect_with(&pg.socket(), "migration", "main", "-c search_path=public", T).await.unwrap();
            ok(&mut other, "BEGIN; SELECT 1").await;
            tokio::time::sleep(Duration::from_millis(300)).await;

            assert_eq!(pg.pass(&apps).await.ended, 0, "a day is not over");
            let mut agent = pg.agent().await;
            let ended = agent.query_one(&end_old_transactions("100 milliseconds"), T).await.unwrap();
            assert_eq!(ended.as_deref(), Some("1"));
            assert!(own.query("COMMIT", T).await.is_err());
            ok(&mut other, "COMMIT").await;
        }

        #[tokio::test]
        async fn without_room_no_app_writes() {
            let Some(pg) = Server::start().await else { return };
            let mut apps = vec![pg.app(ONE, "one").await];
            pg.pass(&apps).await;
            let mut before = pg.session(ONE).await.unwrap();
            ok(&mut before, "CREATE TABLE room (x int)").await;
            // Nothing to say, nobody disturbed.
            pg.pass(&apps).await;
            ok(&mut before, "INSERT INTO room VALUES (1)").await;

            pg.full(&apps).await;
            assert!(before.query("SELECT 1", T).await.is_err(), "it could still write");
            let mut during = pg.session(ONE).await.unwrap();
            assert_eq!(refused(&mut during, "INSERT INTO room VALUES (2)").await, "25006");
            // An app that comes now does not write either, and the others go on reading.
            apps.push(pg.app(TWO, "two").await);
            assert_eq!(states(&pg.full(&apps).await), [(ONE, READY), (TWO, READY)]);
            assert_eq!(refused(&mut pg.session(TWO).await.unwrap(), "CREATE TABLE room (x int)").await, "25006");
            ok(&mut during, "SELECT x FROM room").await;

            pg.pass(&apps).await;
            assert!(during.query("SELECT 1", T).await.is_err(), "it would never write again");
            ok(&mut pg.session(ONE).await.unwrap(), "INSERT INTO room VALUES (2)").await;
            ok(&mut pg.session(TWO).await.unwrap(), "CREATE TABLE room (x int)").await;
        }

        #[tokio::test]
        async fn an_app_over_its_share_stops_writing_alone() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await, pg.app(TWO, "two").await];
            let small = [AppDatabase { limit_bytes: Some(1_000_000), ..apps[0].clone() }, apps[1].clone()];
            let large = [AppDatabase { limit_bytes: Some(1 << 40), ..apps[0].clone() }, apps[1].clone()];
            let over = |pass: &Pass| pass.apps.iter().map(|a| a.over_limit).collect::<Vec<_>>();
            assert_eq!(over(&pg.pass(&large).await), [false, false]);
            let mut before = pg.session(ONE).await.unwrap();
            ok(&mut before, "CREATE TABLE room (x int)").await;
            let mut other = pg.session(TWO).await.unwrap();
            ok(&mut other, "CREATE TABLE room (x int)").await;

            let pass = pg.pass(&small).await;
            assert_eq!((states(&pass), over(&pass)), (vec![(ONE, READY), (TWO, READY)], vec![true, false]));
            assert!(before.query("SELECT 1", T).await.is_err(), "it could still write");
            let mut during = pg.session(ONE).await.unwrap();
            assert_eq!(refused(&mut during, "INSERT INTO room VALUES (1)").await, "25006");
            pg.pass(&small).await;
            ok(&mut during, "SELECT x FROM room").await;
            ok(&mut other, "INSERT INTO room VALUES (1)").await;
            // How one makes room again.
            ok(&mut during, "BEGIN READ WRITE; TRUNCATE room; COMMIT").await;

            assert_eq!(over(&pg.pass(&large).await), [false, false]);
            ok(&mut pg.session(ONE).await.unwrap(), "INSERT INTO room VALUES (1)").await;
            ok(&mut other, "INSERT INTO room VALUES (2)").await;
        }

        /// An app's role is a stranger with a password, and the owner of one database.
        #[tokio::test]
        async fn what_an_app_can_and_cannot_see() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await, pg.app(TWO, "two").await];
            pg.pass(&apps).await;
            let mut neighbour = pg.session(TWO).await.unwrap();
            ok(&mut neighbour, "SELECT 'a secret of the neighbour'").await;
            let mut own = pg.session(ONE).await.unwrap();
            for sql in [
                "SELECT rolpassword FROM pg_authid",
                "CREATE ROLE other",
                "CREATE DATABASE other",
                &format!("ALTER ROLE {ONE} CREATEDB"),
                &format!("ALTER ROLE {ONE} CONNECTION LIMIT 100"),
                &format!("ALTER ROLE {TWO} PASSWORD 'mine'"),
                &format!("ALTER DATABASE {TWO} CONNECTION LIMIT 0"),
                &format!("ALTER DATABASE {ONE} OWNER TO {TWO}"),
                &format!("SET ROLE {TWO}"),
                &format!("SET SESSION AUTHORIZATION {TWO}"),
                "SET ROLE postgres",
                "ALTER SYSTEM SET work_mem = '1GB'",
                "SELECT pg_read_file('/etc/hostname')",
                "SELECT pg_ls_dir('.')",
                "COPY (SELECT 1) TO PROGRAM 'id'",
                "COPY (SELECT 1) TO '/tmp/x'",
                "CREATE EXTENSION postgres_fdw",
                "CREATE EXTENSION dblink",
                "CREATE EXTENSION pg_stat_statements",
                &format!("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{TWO}'"),
                "SET temp_file_limit = -1",
                &format!("ALTER ROLE {ONE} SET temp_file_limit = -1"),
                &format!("ALTER DATABASE {ONE} SET temp_file_limit = -1"),
                // Everybody in the server can read a setting that is kept, and some tools keep a
                // secret in one. Postgres takes no name from an app that it does not know.
                &format!("ALTER DATABASE {ONE} SET \"app.jwt_secret\" = 'x'"),
                &format!("ALTER ROLE {ONE} SET \"app.jwt_secret\" = 'x'"),
                &format!("ALTER ROLE {ONE} IN DATABASE {ONE} SET \"app.jwt_secret\" = 'x'"),
                &format!("SET app.jwt_secret = 'x'; ALTER DATABASE {ONE} SET \"app.jwt_secret\" FROM CURRENT"),
            ] {
                assert_eq!(refused(&mut own, sql).await, "42501", "{sql}");
            }
            // The extensions that need no agent.
            ok(&mut own, "CREATE EXTENSION pgcrypto; CREATE EXTENSION \"uuid-ossp\"; CREATE EXTENSION hstore").await;

            // What is left: names (random for this reason), and that somebody is there. Not what they do.
            let names = "SELECT string_agg(datname, ' ' ORDER BY datname) FROM pg_database WHERE datname ~ '^a_'";
            assert_eq!(own.query_one(names, T).await.unwrap(), Some(format!("{ONE} {TWO}")));
            let activity =
                format!("SELECT query, state, client_port::text FROM pg_stat_activity WHERE usename = '{TWO}'");
            let rows = own.query(&activity, T).await.unwrap();
            assert_eq!(rows, [[Some("<insufficient privilege>".to_owned()), None, None]]);
            assert_eq!(refused(&mut own, &format!("SELECT pg_database_size('{TWO}')")).await, "42501");
        }

        /// Everything that a neighbour can read of the server's catalogues and views, looked through
        /// for what an app has left in as many places as it can.
        #[tokio::test]
        async fn what_a_neighbour_finds_of_an_app() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await, pg.app(TWO, "two").await];
            pg.pass(&apps).await;
            let mut own = pg.session(ONE).await.unwrap();
            for sql in [
                "CREATE TABLE zz_inside_table (zz_inside_column text DEFAULT 'zz_inside_default')",
                "INSERT INTO zz_inside_table VALUES ('zz_inside_row')",
                "COMMENT ON TABLE zz_inside_table IS 'zz_inside_comment'",
                "CREATE FUNCTION zz_inside_function() RETURNS text LANGUAGE sql AS $$ SELECT 'zz_inside_body' $$",
                "CREATE SCHEMA zz_inside_schema",
                "SELECT lo_from_bytea(0, 'zz_inside_object')",
                "LISTEN zz_inside_channel",
                "PREPARE zz_inside_statement AS SELECT 'zz_inside_prepared'",
                "SELECT set_config('zz.inside', 'zz_inside_value', false)",
                "SELECT 'zz_inside_query'",
                &format!("COMMENT ON DATABASE {ONE} IS 'zz_comment'"),
                &format!("ALTER ROLE {ONE} SET search_path = 'zz_kept_role'"),
                &format!("ALTER DATABASE {ONE} SET search_path = 'zz_kept_database'"),
                "SET application_name = 'zz_named'",
            ] {
                ok(&mut own, sql).await;
            }
            let mut other = pg.session(TWO).await.unwrap();
            // The word comes in two halves: this session's own statement is in the views as well.
            let look = "CREATE TEMP TABLE seen (word text, place text);
                DO $scan$
                DECLARE r regclass; list text; hit boolean; w text;
                BEGIN
                  FOR r IN SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname IN ('pg_catalog', 'information_schema') AND c.relkind IN ('r', 'v', 'm') LOOP
                    SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum) INTO list FROM pg_attribute
                      WHERE attrelid = r AND attnum > 0 AND NOT attisdropped
                        AND has_column_privilege(r, attnum, 'SELECT');
                    CONTINUE WHEN list IS NULL;
                    INSERT INTO seen VALUES ('read', r::text);
                    FOREACH w IN ARRAY ARRAY['inside', 'comment', 'kept', 'named'] LOOP
                      BEGIN
                        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %s WHERE ROW(%s)::text LIKE $1)', r, list)
                          INTO hit USING '%zz' || '_' || w || '%';
                        IF hit THEN INSERT INTO seen VALUES (w, r::text); END IF;
                      EXCEPTION WHEN insufficient_privilege THEN
                        INSERT INTO seen VALUES ('closed', r::text);
                      END;
                    END LOOP;
                  END LOOP;
                END $scan$";
            ok(&mut other, look).await;
            let mut found = async |word: &str| {
                let places = "SELECT coalesce(string_agg(DISTINCT place, ' ' ORDER BY place), '') FROM seen";
                other.query_one(&format!("{places} WHERE word = '{word}'"), T).await.unwrap().unwrap()
            };
            assert_eq!(found("inside").await, "", "what is in a database stays there");
            assert_eq!(found("comment").await, "pg_shdescription", "a comment on the database itself");
            assert_eq!(found("kept").await, "pg_db_role_setting pg_roles pg_user", "settings that Postgres knows");
            assert_eq!(found("named").await, "pg_stat_activity", "the name that a session gives itself");
            let read = found("read").await;
            for view in ["pg_database", "pg_stat_activity", "pg_stat_database", "pg_locks", "pg_shdepend"] {
                assert!(read.split(' ').any(|r| r == view), "{view} was not looked at: {read}");
            }
        }

        /// `temp_file_limit` of the instance (here 10 MB) holds for a statement of an app.
        #[tokio::test]
        async fn one_statement_writes_no_more_than_it_may() {
            let Some(pg) = Server::start().await else { return };
            let apps = [pg.app(ONE, "one").await];
            pg.pass(&apps).await;
            let mut own = pg.session(ONE).await.unwrap();
            ok(&mut own, "SELECT count(*) FROM generate_series(1, 200000)").await;
            assert_eq!(refused(&mut own, "SELECT count(*) FROM generate_series(1, 2000000)").await, "53400");
            ok(&mut own, "CREATE TABLE after AS SELECT 1").await;
        }
    }
}
