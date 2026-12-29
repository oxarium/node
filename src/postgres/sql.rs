//! SQL the agent runs as the container's local superuser (`database.md`
//! "Roles and schemas inside a database").
//!
//! Everything is idempotent: the same scripts bootstrap a new database,
//! converge one after a spec change and repair one restored from a backup.
//! Values come only from the validated spec (identifiers are checked by
//! grammar, verifiers by format) and are still quoted here. Scripts that
//! carry verifiers are "secret": their errors are redacted by the caller and
//! the session never logs statements (see [`super::wire::AGENT_OPTIONS`]).

use std::fmt::Write as _;

use super::spec::{DbKind, Extension, PostgresSpec, TableGrant, TenantRole};

/// `"name"` with embedded quotes doubled.
pub fn ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// `'text'` with embedded quotes doubled (`standard_conforming_strings` is
/// on for agent sessions, so backslashes are literal).
pub fn literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Creates the role unless it exists. Two sessions that do it at once both pass the check; the
/// later one then gets `duplicate_object`, or `unique_violation` on `pg_authid_rolname_index`
/// when both reach the catalog together. Either means the role is there.
pub(crate) fn create_role_if_missing(out: &mut String, role: &str, login: bool) {
    let _ = writeln!(
        out,
        "DO $do$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {lit}) THEN \
         BEGIN CREATE ROLE {id} {kind}; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END; \
         END IF; END $do$;",
        lit = literal(role),
        id = ident(role),
        kind = if login { "LOGIN" } else { "NOLOGIN" },
    );
}

/// An open transaction left idle this long is ended (it blocks DDL and
/// pins the vacuum horizon).
pub const IDLE_IN_TRANSACTION_MS: u32 = 60_000;
/// Longest transaction of the runtime roles (`app`, `readonly`,
/// `project_*`); never shorter than their `statement_timeout`.
pub const TRANSACTION_TIMEOUT_MS: u32 = 300_000;

/// Transaction timeouts of a runtime role. Role settings apply to new
/// sessions only: existing sessions keep theirs until they reconnect.
/// `migration` gets longer ones (bulk loads and DDL), and the platform's own
/// sessions (superuser over the socket, `platform`) none.
fn tenant_transaction_timeouts(out: &mut String, role: &str, statement_timeout_ms: u32) {
    let _ = writeln!(out, "ALTER ROLE {role} SET idle_in_transaction_session_timeout = {IDLE_IN_TRANSACTION_MS};");
    let _ = writeln!(
        out,
        "ALTER ROLE {role} SET transaction_timeout = {};",
        TRANSACTION_TIMEOUT_MS.max(statement_timeout_ms)
    );
}

const TENANT_ATTRIBUTES: &str = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT";
/// [`TENANT_ATTRIBUTES`] of `app` and `readonly` with `roles[].bypass_rls`.
const TENANT_ATTRIBUTES_BYPASS: &str = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS INHERIT";

/// The tenant roles that have `BYPASSRLS` now (before [`roles`] runs): those that lose it have
/// their sessions ended afterwards, because a prepared statement keeps the plan it was made with.
pub const BYPASSING: &str = "SELECT string_agg(rolname, ',' ORDER BY rolname) FROM pg_roles WHERE rolbypassrls AND rolname IN ('app', 'readonly')";

/// "1" while the app's login has the rights of the owner (before [`main`] runs): when it loses them its sessions end
/// too, for the same reason.
pub const APP_OWNS: &str = "SELECT count(*) FROM pg_auth_members m JOIN pg_roles o ON o.oid = m.roleid \
    JOIN pg_roles a ON a.oid = m.member WHERE o.rolname = 'migration' AND a.rolname = 'app'";

/// Ends the sessions of the tenant roles in `roles` (names from [`BYPASSING`] that the spec no
/// longer lets bypass RLS, or `app` after [`APP_OWNS`]).
pub fn end_sessions_of(roles: &[&str]) -> String {
    let names: Vec<String> = roles.iter().map(|r| literal(r)).collect();
    format!("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename IN ({})", names.join(", "))
}

/// Cluster-wide part, run on [`ADMIN_DB`]: platform and tenant roles
/// with their verifiers and settings. Secret.
pub fn roles(spec: &PostgresSpec) -> String {
    let mut out = String::with_capacity(2048);
    create_role_if_missing(&mut out, "oxarium_admin", false);
    if spec.kind == DbKind::Workspace {
        create_role_if_missing(&mut out, "oxarium_system", false);
    }
    for r in &spec.roles {
        let name = r.role.as_str();
        create_role_if_missing(&mut out, name, true);
        let attributes = if r.bypass_rls { TENANT_ATTRIBUTES_BYPASS } else { TENANT_ATTRIBUTES };
        let _ = writeln!(out, "ALTER ROLE {} {attributes} PASSWORD {};", ident(name), literal(r.verifier.expose()));
        match r.role {
            TenantRole::Migration => {
                let _ = writeln!(out, "ALTER ROLE migration SET lock_timeout = '10s';");
                let _ = writeln!(out, "ALTER ROLE migration SET statement_timeout = '15min';");
                let _ = writeln!(out, "ALTER ROLE migration SET idle_in_transaction_session_timeout = '10min';");
                let _ = writeln!(out, "ALTER ROLE migration SET transaction_timeout = 0;");
            }
            TenantRole::App | TenantRole::Readonly => {
                let _ = writeln!(out, "ALTER ROLE {name} SET statement_timeout = {};", spec.statement_timeout_ms);
                tenant_transaction_timeouts(&mut out, &ident(name), spec.statement_timeout_ms);
            }
        }
    }
    // A Workspace DB holds the end users' password hashes (Unified Auth):
    // its `readonly` reads what `migration` owns and the views it is
    // granted, never everything. Re-convergence takes a membership given
    // by mistake (or by an older agent) away again.
    match spec.kind {
        DbKind::Project => {
            let _ = writeln!(out, "GRANT pg_read_all_data TO readonly;");
        }
        // It would read every app's database as well.
        DbKind::Workspace | DbKind::Apps => {
            // Only when granted: a plain REVOKE warns on every convergence.
            let _ = writeln!(
                out,
                "DO $do$ BEGIN IF pg_has_role('readonly', 'pg_read_all_data', 'MEMBER') THEN REVOKE pg_read_all_data FROM readonly; END IF; END $do$;"
            );
        }
    }
    let _ = writeln!(out, "ALTER ROLE readonly SET default_transaction_read_only = on;");
    for p in spec.workspace.iter().flatten() {
        create_role_if_missing(&mut out, &p.role, true);
        let _ = writeln!(
            out,
            "ALTER ROLE {} {TENANT_ATTRIBUTES} PASSWORD {};",
            ident(&p.role),
            literal(p.verifier.expose())
        );
        let _ = writeln!(out, "ALTER ROLE {} SET statement_timeout = {};", ident(&p.role), spec.statement_timeout_ms);
        tenant_transaction_timeouts(&mut out, &ident(&p.role), spec.statement_timeout_ms);
        if let Some(verifier) = &p.preview {
            let preview = p.preview_role();
            create_role_if_missing(&mut out, &preview, true);
            let _ = writeln!(
                out,
                "ALTER ROLE {} {TENANT_ATTRIBUTES} PASSWORD {};",
                ident(&preview),
                literal(verifier.expose())
            );
            let _ =
                writeln!(out, "ALTER ROLE {} SET statement_timeout = {};", ident(&preview), spec.statement_timeout_ms);
            tenant_transaction_timeouts(&mut out, &ident(&preview), spec.statement_timeout_ms);
            // A write gets "read-only transaction" rather than a bare
            // permission error; the grants are what refuses it.
            let _ = writeln!(out, "ALTER ROLE {} SET default_transaction_read_only = on;", ident(&preview));
        }
    }
    // A cluster made since `main` is initdb's `postgres` renamed has no
    // `postgres`; this runs again after every restore, move and spec change.
    out.push_str(
        "DO $do$ BEGIN IF EXISTS (SELECT 1 FROM pg_database WHERE datname = 'postgres') THEN \
         REVOKE CONNECT ON DATABASE postgres FROM PUBLIC; END IF; END $do$;\n\
         REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;\n",
    );
    // The platform role's grant of `pg_use_reserved_connections` belongs to the
    // control plane's system migration that creates it: convergence never
    // touches `platform` (see convergence_leaves_the_platform_role_alone).
    out
}

/// The database the agent and WAL-G connect to: `template1` is in every
/// cluster from initdb on (`main` is not, before the first setup, and a new
/// cluster has no `postgres`: it becomes `main`). Tenants never reach it:
/// the router only opens `main`, and `pg_hba.conf` admits tenant roles only
/// there.
pub const ADMIN_DB: &str = "template1";

pub const MAIN_EXISTS: &str = "SELECT count(*) FROM pg_database WHERE datname = 'main'";
pub const POSTGRES_EXISTS: &str = "SELECT count(*) FROM pg_database WHERE datname = 'postgres'";

/// SQL that makes `main` on a cluster without one. initdb's empty `postgres`
/// database is renamed: `CREATE DATABASE` would copy template1 (7.5 MB),
/// writing it twice (WAL, then the next checkpoint), ≈15-20 MiB per new
/// database. Without `postgres`, a copy of template0 (template1 has the
/// agent's own session).
pub fn make_main(postgres_exists: bool) -> &'static str {
    if postgres_exists {
        "ALTER DATABASE postgres RENAME TO main; ALTER DATABASE main OWNER TO oxarium_admin; \
         COMMENT ON DATABASE main IS NULL"
    } else {
        "CREATE DATABASE main OWNER oxarium_admin TEMPLATE template0"
    }
}

/// Run on database `main`: privileges, schemas, the event trigger, the
/// platform schema, extensions, workspace schemas and project roles.
/// Secret when the database has project roles (none of their verifiers is
/// in here, but their names are tenant data all the same).
pub fn main(spec: &PostgresSpec) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str(
        r#"ALTER DATABASE main OWNER TO oxarium_admin;
REVOKE ALL ON DATABASE main FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE main TO app, migration, readonly;
GRANT CREATE ON DATABASE main TO migration;
ALTER SCHEMA public OWNER TO migration;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO app, readonly;
ALTER DEFAULT PRIVILEGES FOR ROLE migration GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app;
ALTER DEFAULT PRIVILEGES FOR ROLE migration GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO app;
ALTER DEFAULT PRIVILEGES FOR ROLE migration GRANT EXECUTE ON FUNCTIONS TO app;
CREATE SCHEMA IF NOT EXISTS _platform AUTHORIZATION oxarium_admin;
ALTER SCHEMA _platform OWNER TO oxarium_admin;
REVOKE ALL ON SCHEMA _platform FROM PUBLIC;
GRANT USAGE ON SCHEMA _platform TO migration;
CREATE TABLE IF NOT EXISTS _platform.migrations (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name       text NOT NULL UNIQUE CHECK (char_length(name) BETWEEN 1 AND 255),
    checksum   text,
    applied_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE _platform.migrations OWNER TO oxarium_admin;
REVOKE ALL ON _platform.migrations FROM PUBLIC;
GRANT SELECT, INSERT ON _platform.migrations TO migration;
CREATE TABLE IF NOT EXISTS _platform.system_migrations (
    name       text PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE _platform.system_migrations OWNER TO oxarium_admin;
REVOKE ALL ON _platform.system_migrations FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS extensions;
ALTER SCHEMA extensions OWNER TO postgres;
REVOKE ALL ON SCHEMA extensions FROM PUBLIC;
GRANT USAGE ON SCHEMA extensions TO PUBLIC;
ALTER DATABASE main SET search_path = "$user", public, extensions;
CREATE OR REPLACE FUNCTION _platform.grant_schema_usage() RETURNS event_trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $f$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT n.nspname FROM pg_event_trigger_ddl_commands() c
             JOIN pg_namespace n ON n.oid = c.objid
             WHERE c.object_type = 'schema' AND n.nspowner = 'migration'::regrole
    LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO app', r.nspname);
    END LOOP;
END
$f$;
ALTER FUNCTION _platform.grant_schema_usage() OWNER TO postgres;
REVOKE ALL ON FUNCTION _platform.grant_schema_usage() FROM PUBLIC;
DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_event_trigger WHERE evtname = 'oxarium_grant_schema_usage') THEN
        CREATE EVENT TRIGGER oxarium_grant_schema_usage ON ddl_command_end WHEN TAG IN ('CREATE SCHEMA')
            EXECUTE FUNCTION _platform.grant_schema_usage();
    END IF;
END $do$;
DO $do$ DECLARE r record; BEGIN
    FOR r IN SELECT nspname FROM pg_namespace WHERE nspowner = 'migration'::regrole LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO app', r.nspname);
    END LOOP;
END $do$;
"#,
    );
    match spec.kind {
        DbKind::Project => {
            app_as_owner(&mut out, spec);
            for name in &spec.schemas {
                let _ = writeln!(out, "CREATE SCHEMA IF NOT EXISTS {} AUTHORIZATION migration;", ident(name));
            }
        }
        DbKind::Workspace => out.push_str(WORKSPACE_READONLY),
        DbKind::Apps => {}
    }
    for ext in &spec.extensions {
        let _ = writeln!(out, "CREATE EXTENSION IF NOT EXISTS {} WITH SCHEMA extensions;", ident(ext.as_str()));
    }
    if spec.kind == DbKind::Workspace {
        out.push_str(
            r#"CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION oxarium_system;
CREATE SCHEMA IF NOT EXISTS billing AUTHORIZATION oxarium_system;
CREATE SCHEMA IF NOT EXISTS ledger AUTHORIZATION oxarium_system;
ALTER SCHEMA auth OWNER TO oxarium_system;
ALTER SCHEMA billing OWNER TO oxarium_system;
ALTER SCHEMA ledger OWNER TO oxarium_system;
REVOKE ALL ON SCHEMA auth, billing, ledger FROM PUBLIC;
DO $do$ BEGIN
    IF to_regclass('auth.users_view') IS NULL THEN
        CREATE VIEW auth.users_view AS
            SELECT NULL::uuid AS id, NULL::text AS email, NULL::text AS name, NULL::timestamptz AS created_at
            WHERE false;
        ALTER VIEW auth.users_view OWNER TO oxarium_system;
        REVOKE ALL ON auth.users_view FROM PUBLIC;
    END IF;
END $do$;
CREATE SCHEMA IF NOT EXISTS shared AUTHORIZATION migration;
"#,
        );
    }
    projects(&mut out, spec);
    out
}

/// The login of a project's app with the rights of `migration`, which owns everything (`roles[].as_owner`, `database.md`
/// "The app's own login"). Frameworks bring their tables up to date with the one address that they are given, and many
/// an app makes them at its start.
///
/// Everything keeps one owner. For the one command that creates something, two event triggers let `app` be `migration`:
/// so it belongs to `migration`, with its default privileges, and stays when the rights are taken away again.
///
/// Row level security does not bind an owner. Where a table has it and nobody has said that the app's server goes past
/// it (`bypass_rls`), the rights are not given: some projects keep their customers apart that way. The table of Realtime's
/// messages has it always, and says nothing about the project.
fn app_as_owner(out: &mut String, spec: &PostgresSpec) {
    let Some(app) = spec.roles.iter().find(|r| r.role == TenantRole::App && r.as_owner) else {
        out.push_str(
            r#"DROP EVENT TRIGGER IF EXISTS oxarium_app_creates;
DROP EVENT TRIGGER IF EXISTS oxarium_app_created;
DROP FUNCTION IF EXISTS _platform.app_creates(), _platform.app_created();
DO $do$ BEGIN
    IF pg_has_role('app', 'migration', 'MEMBER') THEN
        REVOKE migration FROM app;
    END IF;
END $do$;
"#,
        );
        return;
    };
    out.push_str(
        r#"CREATE OR REPLACE FUNCTION _platform.app_creates() RETURNS event_trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
    IF session_user = 'app' AND current_user = 'app' AND pg_has_role('app', 'migration', 'SET') THEN
        PERFORM set_config('role', 'migration', true);
        PERFORM set_config('oxarium.creates_for', 'app', true);
    END IF;
END
$f$;
CREATE OR REPLACE FUNCTION _platform.app_created() RETURNS event_trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
    IF current_user = 'migration' AND current_setting('oxarium.creates_for', true) = 'app' THEN
        PERFORM set_config('oxarium.creates_for', '', true);
        PERFORM set_config('role', 'none', true);
    END IF;
END
$f$;
ALTER FUNCTION _platform.app_creates() OWNER TO postgres;
ALTER FUNCTION _platform.app_created() OWNER TO postgres;
REVOKE ALL ON FUNCTION _platform.app_creates(), _platform.app_created() FROM PUBLIC;
"#,
    );
    // Everything that has an owner, and the default privileges, which are kept for the role that sets them.
    let creates = [
        "ALTER DEFAULT PRIVILEGES",
        "CREATE AGGREGATE",
        "CREATE COLLATION",
        "CREATE CONVERSION",
        "CREATE DOMAIN",
        "CREATE EXTENSION",
        "CREATE FOREIGN TABLE",
        "CREATE FUNCTION",
        "CREATE MATERIALIZED VIEW",
        "CREATE OPERATOR",
        "CREATE OPERATOR CLASS",
        "CREATE OPERATOR FAMILY",
        "CREATE PROCEDURE",
        "CREATE PUBLICATION",
        "CREATE SCHEMA",
        "CREATE SEQUENCE",
        "CREATE STATISTICS",
        "CREATE TABLE",
        "CREATE TABLE AS",
        "CREATE TEXT SEARCH CONFIGURATION",
        "CREATE TEXT SEARCH DICTIONARY",
        "CREATE TYPE",
        "CREATE VIEW",
        "SELECT INTO",
    ];
    let creates: Vec<String> = creates.iter().map(|tag| literal(tag)).collect();
    for (name, event, function) in [
        ("oxarium_app_creates", "ddl_command_start", "app_creates"),
        ("oxarium_app_created", "ddl_command_end", "app_created"),
    ] {
        let _ = writeln!(
            out,
            "DROP EVENT TRIGGER IF EXISTS {name};
CREATE EVENT TRIGGER {name} ON {event} WHEN TAG IN ({}) EXECUTE FUNCTION _platform.{function}();",
            creates.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "DO $do$ BEGIN
    IF NOT pg_has_role('app', 'migration', 'MEMBER') AND ({} OR NOT EXISTS (SELECT 1 FROM pg_class
        WHERE relrowsecurity AND relowner IN ('app'::regrole, 'migration'::regrole)
          AND oid IS DISTINCT FROM to_regclass('realtime.messages'))) THEN
        GRANT migration TO app;
    END IF;
END $do$;",
        app.bypass_rls
    );
}

/// `readonly` of a Workspace DB has no `pg_read_all_data` (see [`roles`]):
/// it reads every schema `migration` owns instead (`auth.md`, "Workspace DB
/// changes"). Usage of schemas created later comes from the event trigger
/// `oxarium_grant_schema_usage_readonly`, tables and sequences created later from the
/// default privileges; what exists is granted here, every convergence.
const WORKSPACE_READONLY: &str = r#"ALTER DEFAULT PRIVILEGES FOR ROLE migration GRANT SELECT ON TABLES TO readonly;
ALTER DEFAULT PRIVILEGES FOR ROLE migration GRANT SELECT ON SEQUENCES TO readonly;
CREATE OR REPLACE FUNCTION _platform.grant_schema_usage_readonly() RETURNS event_trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $f$
DECLARE
    r record;
BEGIN
    FOR r IN SELECT n.nspname FROM pg_event_trigger_ddl_commands() c
             JOIN pg_namespace n ON n.oid = c.objid
             WHERE c.object_type = 'schema' AND n.nspowner = 'migration'::regrole
    LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO readonly', r.nspname);
    END LOOP;
END
$f$;
ALTER FUNCTION _platform.grant_schema_usage_readonly() OWNER TO postgres;
REVOKE ALL ON FUNCTION _platform.grant_schema_usage_readonly() FROM PUBLIC;
DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_event_trigger WHERE evtname = 'oxarium_grant_schema_usage_readonly') THEN
        CREATE EVENT TRIGGER oxarium_grant_schema_usage_readonly ON ddl_command_end WHEN TAG IN ('CREATE SCHEMA')
            EXECUTE FUNCTION _platform.grant_schema_usage_readonly();
    END IF;
END $do$;
DO $do$ DECLARE r record; BEGIN
    FOR r IN SELECT nspname FROM pg_namespace WHERE nspowner = 'migration'::regrole LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO readonly', r.nspname);
        EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO readonly', r.nspname);
        EXECUTE format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO readonly', r.nspname);
    END LOOP;
END $do$;
"#;

/// Project roles of a Workspace DB: default access, listed table grants
/// (everything else revoked), and removal of roles no longer listed.
fn projects(out: &mut String, spec: &PostgresSpec) {
    let projects = spec.workspace.as_deref().unwrap_or_default();
    for p in projects {
        project_access(out, &p.role, &p.grants);
        if p.preview.is_some() {
            project_access(out, &p.preview_role(), &p.preview_grants());
        }
    }
    let listed: Vec<String> = projects.iter().map(|p| literal(&p.role)).collect();
    let previews: Vec<String> =
        projects.iter().filter(|p| p.preview.is_some()).map(|p| literal(&p.preview_role())).collect();
    for (pattern, listed) in [("^project_[a-z0-9]{1,54}$", listed), ("^project_[a-z0-9]{1,54}_preview$", previews)] {
        drop_unlisted(out, pattern, &listed);
    }
}

/// Drops the roles whose names match `pattern` and that are not `listed`.
fn drop_unlisted(out: &mut String, pattern: &str, listed: &[String]) {
    let _ = writeln!(
        out,
        "DO $do$ DECLARE r record; BEGIN
    FOR r IN SELECT rolname FROM pg_roles
             WHERE rolname ~ {pattern} AND rolname <> ALL (ARRAY[{listed}]::text[])
    LOOP
        PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = r.rolname;
        EXECUTE format('DROP OWNED BY %I', r.rolname);
        EXECUTE format('DROP ROLE %I', r.rolname);
    END LOOP;
END $do$;",
        pattern = literal(pattern),
        listed = listed.join(", ")
    );
}

/// One login's access to a Workspace DB: the default (the auth views,
/// `shared`), the listed table grants, and nothing else.
fn project_access(out: &mut String, role_name: &str, grants: &[TableGrant]) {
    let role = ident(role_name);
    let role_lit = literal(role_name);
    let _ = writeln!(out, "GRANT CONNECT ON DATABASE main TO {role};");
    let _ = writeln!(
            out,
            "DO $do$ BEGIN
    IF to_regnamespace('auth') IS NOT NULL THEN EXECUTE 'GRANT USAGE ON SCHEMA auth TO ' || quote_ident({role_lit}); END IF;
    IF to_regclass('auth.users_view') IS NOT NULL THEN EXECUTE 'GRANT SELECT ON auth.users_view TO ' || quote_ident({role_lit}); END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auth_reader') THEN EXECUTE 'GRANT auth_reader TO ' || quote_ident({role_lit}); END IF;
    IF to_regnamespace('shared') IS NOT NULL THEN EXECUTE 'GRANT USAGE ON SCHEMA shared TO ' || quote_ident({role_lit}); END IF;
END $do$;"
        );
    let mut keep_schemas: Vec<String> = vec![literal("auth"), literal("shared")];
    for g in grants {
        let schema = literal(&g.schema);
        if !keep_schemas.contains(&schema) {
            keep_schemas.push(schema);
        }
    }
    let _ = writeln!(
        out,
        "DO $do$ DECLARE r record; BEGIN
    FOR r IN SELECT DISTINCT n.nspname, c.relname FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(c.relacl) a
             WHERE a.grantee = {role_lit}::regrole AND NOT (n.nspname = 'auth' AND c.relname = 'users_view')
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE %I.%I FROM %I', r.nspname, r.relname, {role_lit});
    END LOOP;
    FOR r IN SELECT DISTINCT n.nspname FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
             WHERE a.grantee = {role_lit}::regrole AND n.nspname <> ALL (ARRAY[{keep}]::text[])
    LOOP
        EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', r.nspname, {role_lit});
    END LOOP;
END $do$;",
        keep = keep_schemas.join(", ")
    );
    for g in grants {
        let qualified = format!("{}.{}", ident(&g.schema), ident(&g.table));
        let privileges: Vec<&str> = g.privileges.iter().map(|p| p.as_sql()).collect();
        let _ = writeln!(
            out,
            "DO $do$ BEGIN IF to_regclass({reg}) IS NOT NULL THEN
    GRANT USAGE ON SCHEMA {schema} TO {role};
    GRANT {privs} ON TABLE {qualified} TO {role};
END IF; END $do$;",
            reg = literal(&qualified),
            schema = ident(&g.schema),
            privs = privileges.join(", "),
        );
    }
}

/// One row: client backends (tenant sessions), database size, archiver
/// state, the next transaction id (moves only when something was written)
/// and whether the server is still recovering.
/// The segment and offset the server has flushed WAL to, and the segment
/// size in bytes (fails during recovery: nothing to ship then).
pub const WAL_POSITION: &str = "SELECT w.file_name, w.file_offset::text, \
    (SELECT setting FROM pg_settings WHERE name = 'wal_segment_size'), \
    pg_current_wal_flush_lsn()::text \
    FROM pg_walfile_name_offset(pg_current_wal_flush_lsn()) w";

/// The server clock, then the newest commit's timestamp, then the WAL insert
/// position, in that order (a target list is evaluated left to right): a
/// commit's record is inserted before its timestamp is published, so once
/// the WAL up to that position is stored, so is every commit acknowledged
/// before the clock reading, the newest of them included. Microseconds since
/// the epoch, then the commit's transaction id (one call of
/// `pg_last_committed_xact()`, so time and xid are of the same commit; the
/// lateral reference keeps the clock reading first). Fails without
/// `track_commit_timestamp`; the commit is null until the server's first
/// commit since it started.
pub const WAL_TAIL_MARK: &str = "SELECT \
    floor(extract(epoch FROM c.now) * 1000000)::bigint::text, \
    floor(extract(epoch FROM c.timestamp) * 1000000)::bigint::text, \
    pg_current_wal_insert_lsn()::text, \
    c.xid::text \
    FROM (SELECT clock_timestamp() AS now) n, \
    LATERAL (SELECT n.now, x.xid, x.timestamp FROM pg_last_committed_xact() x) c";

pub const STATS: &str = "SELECT \
    (SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend' AND usename IS DISTINCT FROM 'postgres' AND pid <> pg_backend_pid())::text, \
    (SELECT pg_database_size(oid) FROM pg_database WHERE datname = 'main')::text, \
    a.last_archived_wal, \
    floor(extract(epoch FROM a.last_archived_time))::bigint::text, \
    floor(extract(epoch FROM a.last_failed_time))::bigint::text, \
    pg_snapshot_xmax(pg_current_snapshot())::text, \
    pg_is_in_recovery()::text, \
    (SELECT count(*) FROM pg_ls_archive_statusdir() WHERE name LIKE '%.ready')::text, \
    current_setting('max_connections') \
    FROM pg_stat_archiver a";

/// What runs now, for the report of a later OOM kill: query id, duration
/// and role of the longest-running client backends. Never query text.
pub const ACTIVITY: &str = "SELECT query_id::text, \
    floor(extract(epoch FROM (clock_timestamp() - query_start)) * 1000)::bigint::text, usename \
    FROM pg_stat_activity WHERE backend_type = 'client backend' AND state <> 'idle' \
    AND pid <> pg_backend_pid() AND query_start IS NOT NULL ORDER BY query_start LIMIT 10";

pub const IN_RECOVERY: &str = "SELECT pg_is_in_recovery()::text";
pub const SWITCH_WAL: &str = "SELECT pg_walfile_name(pg_switch_wal())";
pub const CHECKPOINT: &str = "CHECKPOINT";
pub const READY_SEGMENTS: &str = "SELECT count(*)::text FROM pg_ls_archive_statusdir() WHERE name LIKE '%.ready'";
pub const RELOAD: &str = "SELECT pg_reload_conf()";
/// Settings in the configuration files that wait for a server start
/// (comma-separated names; empty when none).
pub const PENDING_RESTART: &str =
    "SELECT coalesce(string_agg(name, ',' ORDER BY name), '') FROM pg_settings WHERE pending_restart";

/// Closes every tenant session (used before a move, and when the database becomes read-only or
/// writable again, so sessions pick up the new defaults).
pub const TERMINATE_TENANTS: &str = "SELECT count(pg_terminate_backend(pid))::text FROM pg_stat_activity \
    WHERE backend_type = 'client backend' AND usename IS DISTINCT FROM 'postgres' AND pid <> pg_backend_pid()";

pub const QUOTA_ON: &str = "ALTER DATABASE main SET default_transaction_read_only = on";
pub const QUOTA_OFF: &str = "ALTER DATABASE main RESET default_transaction_read_only";
/// Whether [`QUOTA_ON`] is in force. It is part of the database: a backup brings it back.
pub const QUOTA_STATE: &str = "SELECT EXISTS (SELECT 1 FROM pg_db_role_setting s \
    JOIN pg_database d ON d.oid = s.setdatabase WHERE d.datname = 'main' AND s.setrole = 0 \
    AND 'default_transaction_read_only=on' = ANY (s.setconfig))::text";

/// `postgres.system_migration`: one transaction, recorded by name.
/// Returns (check, apply) — the check runs first on the same session.
pub fn system_migration(name: &str, sql: &str) -> String {
    format!(
        "BEGIN;\nLOCK TABLE _platform.system_migrations IN EXCLUSIVE MODE;\n{sql}\n;\nINSERT INTO _platform.system_migrations (name) VALUES ({});\nCOMMIT;",
        literal(name)
    )
}

pub fn system_migration_applied(name: &str) -> String {
    format!("SELECT count(*)::text FROM _platform.system_migrations WHERE name = {}", literal(name))
}

/// `postgres.extension_drop`: never `CASCADE`.
pub fn drop_extension(ext: Extension) -> String {
    format!("DROP EXTENSION IF EXISTS {} RESTRICT", ident(ext.as_str()))
}

// ------------------------------------------------------------ verification

/// The databases with a customer's data: `main`, and the apps' own in an instance of the kind `apps`
/// (not one whose deletion did not end: nobody can open it).
pub const VERIFY_DATABASES: &str = "SELECT datname FROM pg_database \
     WHERE datname = 'main' OR (datname ~ '^a_[a-z0-9]{8}$' AND datconnlimit <> -2) ORDER BY datname <> 'main', datname";

/// Tables of a restored database (fleet-protocol "Restore verification").
pub const VERIFY_TABLES: &str = "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
       AND n.nspname NOT LIKE 'pg\\_toast%'";

/// The 5 largest tables of a database: schema and name quoted by the server, both as they are, the
/// quoted owner unless that is a superuser, and the size.
pub const VERIFY_LARGEST: &str = "SELECT quote_ident(n.nspname), quote_ident(c.relname), n.nspname || '.' || c.relname, \
     CASE WHEN NOT r.rolsuper THEN quote_ident(r.rolname) END, pg_relation_size(c.oid) \
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles r ON r.oid = c.relowner \
     WHERE c.relkind = 'r' AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
       AND n.nspname NOT LIKE 'pg\\_toast%' \
     ORDER BY pg_relation_size(c.oid) DESC, c.oid LIMIT 5";

pub const VERIFY_SIZE: &str = "SELECT pg_database_size(current_database())";

/// Pages whose checksum did not match, since the server started.
pub const VERIFY_CHECKSUMS: &str = "SELECT coalesce(sum(checksum_failures), 0) FROM pg_stat_database";

/// Each count reads every heap page (and so checks its checksum).
pub const VERIFY_STATEMENT_TIMEOUT: &str = "SET statement_timeout = '60s'";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgres::spec::parse_postgres_spec;
    use crate::postgres::spec::tests::{VERIFIER, sample};

    fn spec(v: serde_json::Value) -> PostgresSpec {
        parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn main_is_initdbs_postgres_renamed_not_a_copy() {
        let rename = make_main(true);
        assert!(rename.starts_with("ALTER DATABASE postgres RENAME TO main;"), "{rename}");
        assert!(rename.contains("ALTER DATABASE main OWNER TO oxarium_admin"));
        assert!(!rename.contains("CREATE DATABASE"), "no copy of template1");
        // The agent's own session is on template1: a copy can only come from template0.
        assert_eq!(make_main(false), "CREATE DATABASE main OWNER oxarium_admin TEMPLATE template0");
        assert_eq!(ADMIN_DB, "template1");
    }

    #[test]
    fn quoting() {
        assert_eq!(ident("a\"b"), "\"a\"\"b\"");
        assert_eq!(literal("it's"), "'it''s'");
        assert_eq!(literal("a\\b"), "'a\\b'");
    }

    #[test]
    fn roles_carry_verifiers_and_timeouts() {
        let s = spec(sample());
        let sql = roles(&s);
        assert!(sql.contains(&format!("ALTER ROLE \"app\" {TENANT_ATTRIBUTES} PASSWORD '{VERIFIER}';")));
        assert!(sql.contains("ALTER ROLE app SET statement_timeout = 30000;"));
        assert!(sql.contains("ALTER ROLE readonly SET statement_timeout = 30000;"));
        assert!(sql.contains("ALTER ROLE migration SET lock_timeout = '10s';"));
        assert!(sql.contains("ALTER ROLE \"app\" SET idle_in_transaction_session_timeout = 60000;"));
        assert!(sql.contains("ALTER ROLE \"app\" SET transaction_timeout = 300000;"));
        assert!(sql.contains("ALTER ROLE \"readonly\" SET transaction_timeout = 300000;"));
        assert!(sql.contains("ALTER ROLE migration SET idle_in_transaction_session_timeout = '10min';"));
        assert!(sql.contains("ALTER ROLE migration SET transaction_timeout = 0;"));
        assert!(sql.contains("GRANT pg_read_all_data TO readonly;"));
        assert!(!sql.contains("oxarium_system"), "project databases have no system role");
        assert!(!sql.to_ascii_uppercase().contains(" SUPERUSER "), "{sql}");
        // A cluster whose postgres database became main must converge again.
        assert!(sql.contains("IF EXISTS (SELECT 1 FROM pg_database WHERE datname = 'postgres') THEN REVOKE CONNECT ON DATABASE postgres FROM PUBLIC; END IF;"));
        assert!(!sql.contains("\nREVOKE CONNECT ON DATABASE postgres"), "{sql}");
    }

    #[test]
    fn transaction_timeout_never_undercuts_the_statement_timeout() {
        let mut v = sample();
        v["statement_timeout_ms"] = serde_json::json!(600_000);
        let sql = roles(&spec(v));
        assert!(sql.contains("ALTER ROLE \"app\" SET transaction_timeout = 600000;"), "{sql}");
        assert!(sql.contains("ALTER ROLE \"app\" SET idle_in_transaction_session_timeout = 60000;"));
    }

    #[test]
    fn main_script_privileges_and_extensions() {
        let s = spec(sample());
        let sql = main(&s);
        for needle in [
            "ALTER SCHEMA public OWNER TO migration;",
            "GRANT CREATE ON DATABASE main TO migration;",
            "ALTER DEFAULT PRIVILEGES FOR ROLE migration GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app;",
            "GRANT SELECT, INSERT ON _platform.migrations TO migration;",
            "CREATE EVENT TRIGGER oxarium_grant_schema_usage",
            "CREATE EXTENSION IF NOT EXISTS \"vector\" WITH SCHEMA extensions;",
            "CREATE EXTENSION IF NOT EXISTS \"pg_stat_statements\" WITH SCHEMA extensions;",
            "rolname <> ALL (ARRAY[]::text[])",
        ] {
            assert!(sql.contains(needle), "missing {needle}");
        }
        assert!(!sql.contains("CREATE SCHEMA IF NOT EXISTS auth"));
        assert!(!sql.contains("grant_schema_usage_readonly"), "project databases keep pg_read_all_data");
        assert!(!sql.contains(VERIFIER));
        // Not without `as_owner`, and taken away again.
        assert!(!sql.contains("GRANT migration TO app"), "{sql}");
        assert!(sql.contains("REVOKE migration FROM app"), "{sql}");
        let mut v = sample();
        v["roles"][0]["as_owner"] = serde_json::json!(true);
        let sql = main(&spec(v.clone()));
        assert!(sql.contains("AND (false OR NOT EXISTS (SELECT 1 FROM pg_class"), "{sql}");
        assert!(!sql.contains("REVOKE migration FROM app"), "{sql}");
        v["roles"][0]["bypass_rls"] = serde_json::json!(true);
        assert!(main(&spec(v)).contains("AND (true OR NOT EXISTS (SELECT 1 FROM pg_class"));
    }

    #[test]
    fn workspace_projects_and_grants() {
        let mut v = sample();
        v["kind"] = serde_json::json!("workspace");
        v["workspace"] = serde_json::json!({ "projects": [
            { "role": "project_ab12", "verifier": VERIFIER,
              "grants": [ { "schema": "shared", "table": "Orders", "privileges": ["select", "insert"] } ] } ] });
        let s = spec(v);
        let r = roles(&s);
        assert!(r.contains("CREATE ROLE \"oxarium_system\" NOLOGIN"));
        // A role created by another session at the same moment is not an error.
        assert!(
            r.contains("CREATE ROLE \"oxarium_system\" NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;"),
            "{r}"
        );
        assert!(r.contains("REVOKE pg_read_all_data FROM readonly;"));
        assert!(!r.contains("GRANT pg_read_all_data"), "a Workspace DB's readonly never gets it (back)");
        assert!(r.contains("ALTER ROLE \"project_ab12\" SET statement_timeout = 30000;"));
        assert!(r.contains("ALTER ROLE \"project_ab12\" SET idle_in_transaction_session_timeout = 60000;"));
        assert!(r.contains("ALTER ROLE \"project_ab12\" SET transaction_timeout = 300000;"));
        let m = main(&s);
        assert!(m.contains("CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION oxarium_system;"));
        assert!(m.contains("ALTER DEFAULT PRIVILEGES FOR ROLE migration GRANT SELECT ON TABLES TO readonly;"));
        assert!(m.contains("CREATE EVENT TRIGGER oxarium_grant_schema_usage_readonly"));
        assert!(m.contains("GRANT SELECT ON ALL TABLES IN SCHEMA %I TO readonly"));
        assert!(m.contains("CREATE SCHEMA IF NOT EXISTS shared AUTHORIZATION migration;"));
        assert!(m.contains("to_regclass('\"shared\".\"Orders\"')"));
        assert!(
            m.contains("GRANT INSERT, SELECT ON TABLE \"shared\".\"Orders\" TO \"project_ab12\";")
                || m.contains("GRANT SELECT, INSERT ON TABLE \"shared\".\"Orders\" TO \"project_ab12\";")
        );
        assert!(m.contains("ARRAY['project_ab12']::text[]"));
        // auth.md: every project role reads the auth views through the
        // `auth_reader` group, once the auth migration has created it.
        assert!(
            m.contains("rolname = 'auth_reader') THEN EXECUTE 'GRANT auth_reader TO ' || quote_ident('project_ab12')")
        );
    }

    #[test]
    fn a_preview_login_reads_and_sees_what_the_project_reads() {
        let mut v = sample();
        v["kind"] = serde_json::json!("workspace");
        v["workspace"] = serde_json::json!({ "projects": [
            { "role": "project_ab12", "verifier": VERIFIER, "preview_verifier": VERIFIER,
              "grants": [
                { "schema": "shared", "table": "Orders", "privileges": ["select", "insert"] },
                { "schema": "shared", "table": "Log", "privileges": ["insert"] } ] },
            { "role": "project_cd34", "verifier": VERIFIER, "grants": [] } ] });
        let s = spec(v.clone());
        let r = roles(&s);
        assert!(r.contains("CREATE ROLE \"project_ab12_preview\" LOGIN"), "{r}");
        assert!(r.contains("ALTER ROLE \"project_ab12_preview\" SET default_transaction_read_only = on;"));
        assert!(r.contains("ALTER ROLE \"project_ab12_preview\" SET statement_timeout = 30000;"));
        assert!(!r.contains("project_cd34_preview"));
        let m = main(&s);
        // Reads what the project reads; writes nothing.
        assert!(m.contains("GRANT SELECT ON TABLE \"shared\".\"Orders\" TO \"project_ab12_preview\";"), "{m}");
        assert!(!m.contains("INSERT ON TABLE \"shared\".\"Orders\" TO \"project_ab12_preview\""));
        assert!(!m.contains("\"shared\".\"Log\" TO \"project_ab12_preview\""));
        assert!(m.contains("quote_ident('project_ab12_preview')"), "auth views through auth_reader");
        // Everything else it holds is revoked on every convergence.
        assert!(m.contains("WHERE a.grantee = 'project_ab12_preview'::regrole"));
        // Unlisted preview roles go, and the name pattern is the derived one.
        assert!(m.contains("WHERE rolname ~ '^project_[a-z0-9]{1,54}_preview$' AND rolname <> ALL (ARRAY['project_ab12_preview']::text[])"));
        assert!(!m.contains("project_cd34_preview"));
        // The spec cannot name a preview role, and its verifier is a verifier.
        let mut bad = v.clone();
        bad["workspace"]["projects"][0]["preview_verifier"] = serde_json::json!("md5abc");
        assert!(parse_postgres_spec(&bad).is_err());
        let mut named = v;
        named["workspace"]["projects"][1]["role"] = serde_json::json!("project_ab12_preview");
        assert!(parse_postgres_spec(&named).is_err());
    }

    #[test]
    fn without_previews_every_preview_role_is_dropped() {
        let mut v = sample();
        v["kind"] = serde_json::json!("workspace");
        v["workspace"] =
            serde_json::json!({ "projects": [ { "role": "project_ab12", "verifier": VERIFIER, "grants": [] } ] });
        let m = main(&spec(v));
        assert!(m.contains("WHERE rolname ~ '^project_[a-z0-9]{1,54}_preview$' AND rolname <> ALL (ARRAY[]::text[])"));
        assert!(!m.contains("TO \"project_ab12_preview\""));
    }

    /// The role `platform` (Unified Auth) belongs to the control plane's
    /// system migration: convergence never creates, alters, grants to,
    /// revokes from or drops it, and the spec cannot name it.
    #[test]
    fn convergence_leaves_the_platform_role_alone() {
        let mut v = sample();
        v["kind"] = serde_json::json!("workspace");
        v["workspace"] =
            serde_json::json!({ "projects": [ { "role": "project_ab12", "verifier": VERIFIER, "grants": [] } ] });
        let s = spec(v.clone());
        for sql in [roles(&s), main(&s)] {
            let without_schema = sql.replace("_platform", "");
            assert!(!without_schema.contains("platform"), "{sql}");
        }
        // Project-role removal only ever matches `project_…` names.
        assert!(main(&s).contains("WHERE rolname ~ '^project_[a-z0-9]{1,54}$'"));

        let mut named = v.clone();
        named["roles"][0]["name"] = serde_json::json!("platform");
        assert!(parse_postgres_spec(&named).is_err());
        let mut project = v;
        project["workspace"]["projects"][0]["role"] = serde_json::json!("platform");
        assert!(parse_postgres_spec(&project).is_err());
    }

    #[test]
    fn operations() {
        assert_eq!(drop_extension(Extension::Vector), "DROP EXTENSION IF EXISTS \"vector\" RESTRICT");
        let m = system_migration("0001_platform", "SELECT 1");
        assert!(m.starts_with("BEGIN;") && m.ends_with("COMMIT;"));
        assert!(m.contains("VALUES ('0001_platform')"));
        assert!(system_migration_applied("x'y").contains("'x''y'"));
    }
}
