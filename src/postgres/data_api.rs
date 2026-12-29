//! The Data API in a project's database (`docs/data-api.md` sections 2 and 3, `fleet-protocol.md`
//! "Data API in a project's database").
//!
//! With `data_api` in the spec the agent converges, as superuser, in one transaction:
//! 1. the roles `anon`, `authenticated`, `service_role` (no login), `authenticator` and
//!    `oxa_service` (logins with the spec's verifiers), with exactly the memberships of section 2;
//! 2. the helpers in `auth`, the platform's tables and functions in `_platform` and the event
//!    triggers;
//! 3. the reconciliation: anything granted that section 2 does not allow is taken back. When the
//!    API is switched on, or a schema is exposed, objects whose condition holds are opened too.
//!
//! Without it, the event triggers go, both logins get `NOLOGIN` and their sessions end.
//!
//! **Who can change what.** Every function, table and trigger of the platform belongs to
//! `postgres`. No tenant role is a member of the five roles or has `ADMIN` on them, and tenant
//! roles are `NOCREATEROLE`. So the project's own roles cannot alter, replace, drop or disable
//! any of it, cannot become `authenticator` or `oxa_service`, and cannot give themselves
//! `service_role`.
//!
//! **Names.** The event triggers run inside the tenant's transaction. Their functions are
//! `SECURITY DEFINER` with `SET search_path = pg_catalog, pg_temp`. `pg_catalog` comes first for
//! every kind of name, and the temporary schema last: if it is not named, it is searched first
//! for types and tables, and every tenant role may create temporary objects. A temporary schema
//! is never searched for functions or operators, and nothing of the tenant's is in the path. The
//! helpers (`auth.uid()` …) have a SQL-standard body: their names are bound when the agent
//! creates them, in a session whose `search_path` is `pg_catalog`. Such a body is inlined into a
//! policy, which a `SET` clause would prevent.
//!
//! **What is kept.** Closing a relation remembers what the three roles and `PUBLIC` held on it,
//! column by column, and what the project grants while it is closed is added; opening it again
//! gives exactly that back. The defaults are given once, when the condition first holds, never in
//! a restore (`pg_restore`, `oxarium.data_api_defaults = off`), and never after a REVOKE that
//! named the relation while it was closed. A relation is open when its condition held, granted or
//! not, so a later ALTER TABLE gives nothing. Outside the exposed schemas the API names nothing:
//! the project's grants on a table with RLS, an invoker view, a function or a schema stand there,
//! because policies need them. An extension's objects are left alone.
//!
//! **Taking back.** A superuser's REVOKE acts as the owner, so what a role granted with a grant
//! option from the owner would stay: every REVOKE of the platform reads the ACL again and takes
//! those grant options with CASCADE. What even that cannot take (a table-wide grant option used on
//! single columns) refuses the command (`OXA02`), and at a start keeps the API off.
//!
//! **Noticing.** Every schema change raises the version, in a row that no other transaction
//! holds (or a new one), so schema changes never wait for each other; the version is the sum.
//!
//! **Failure.** A trigger that fails closes the relations the command touched, records why
//! (`_platform.data_api.error`, in the agent's report) and lets the DDL go through. A REVOKE goes
//! through too, and what was kept for closed relations is forgotten. What cannot be closed that
//! way (a grant, a function, a schema) is refused, and so is the command when even closing or
//! forgetting fails. Switching the API off removes the triggers, so the project is never locked
//! out of its own DDL for good.

use std::fmt::Write as _;

use super::changes;
use super::spec::DataApiSpec;
use super::sql::{create_role_if_missing, literal};

/// The two logins. `anon`, `authenticated` and `service_role` never log in.
pub const LOGINS: [&str; 2] = ["authenticator", "oxa_service"];

/// SQLSTATE of the agent's own refusals in [`on`] (`OXA` + a number).
pub const SCHEMA_AUTH_TAKEN: &str = "OXA01";

/// SQLSTATE when a grant that a role other than the owner made cannot be taken back (a table-wide
/// grant option used on single columns): the command is refused, and at a start the API stays off.
pub const GRANT_BY_ANOTHER_ROLE: &str = "OXA02";

const ROLE_ATTRIBUTES: &str = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT";

/// Switches the Data API on, or converges it again (every start, every spec change). Run on
/// `main`, as one script in one transaction. Secret: it carries both verifiers.
pub fn on(api: &DataApiSpec) -> String {
    let mut out = String::with_capacity(32 * 1024);
    // The lock timeout: never queue behind a long migration with the project's own statements
    // queued behind this one; the agent tries again with backoff.
    out.push_str("BEGIN;\nSET LOCAL event_triggers = off;\nSET LOCAL lock_timeout = '5s';\n");
    out.push_str(&format!(
        "DO $do$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'auth'
               AND nspowner <> 'postgres'::pg_catalog.regrole) THEN
        RAISE EXCEPTION USING ERRCODE = '{SCHEMA_AUTH_TAKEN}', MESSAGE = 'a schema auth exists that the project owns';
    END IF;
END $do$;\n"
    ));
    for role in ["anon", "authenticated", "service_role"] {
        create_role_if_missing(&mut out, role, false);
    }
    for role in LOGINS {
        create_role_if_missing(&mut out, role, true);
    }
    let _ = writeln!(out, "ALTER ROLE anon NOLOGIN {ROLE_ATTRIBUTES} NOBYPASSRLS;");
    let _ = writeln!(out, "ALTER ROLE authenticated NOLOGIN {ROLE_ATTRIBUTES} NOBYPASSRLS;");
    let _ = writeln!(out, "ALTER ROLE service_role NOLOGIN {ROLE_ATTRIBUTES} BYPASSRLS;");
    let _ = writeln!(
        out,
        "ALTER ROLE authenticator LOGIN {ROLE_ATTRIBUTES} NOBYPASSRLS PASSWORD {};",
        literal(api.authenticator.expose())
    );
    let _ = writeln!(
        out,
        "ALTER ROLE oxa_service LOGIN {ROLE_ATTRIBUTES} NOBYPASSRLS PASSWORD {};",
        literal(api.service.expose())
    );
    for role in LOGINS {
        // The service writes its SQL itself, up to half a megabyte for a few kilobytes of a visitor's
        // request. Of one that fails the database's log gets the error, not the statement.
        let _ = writeln!(out, "ALTER ROLE {role} SET log_min_error_statement = 'panic';");
    }
    out.push_str(ROLES_AND_PRIVILEGES);
    out.push_str(PLATFORM);
    let schemas: Vec<String> = api.schemas.iter().map(|s| literal(s)).collect();
    let _ = writeln!(
        out,
        "DO $do$ DECLARE opening boolean; BEGIN
    INSERT INTO _platform.data_api DEFAULT VALUES ON CONFLICT DO NOTHING;
    SELECT NOT d.enabled OR d.schemas IS DISTINCT FROM ARRAY[{list}]::text[] INTO opening FROM _platform.data_api d;
    UPDATE _platform.data_api SET enabled = true, schemas = ARRAY[{list}]::text[], auto_rls = {auto_rls},
        error = NULL, error_at = NULL, schema_epoch = pg_catalog.gen_random_uuid();
    PERFORM pg_catalog.pg_notify('pgrst', 'reload schema');
    PERFORM _platform.data_api_sync(opening);
END $do$;",
        list = schemas.join(", "),
        auto_rls = api.auto_rls,
    );
    out.push_str(TRIGGERS);
    out.push_str(changes::PUBLICATION);
    out.push_str("COMMIT;\n");
    out
}

/// Switches the Data API off. Grants and policies stay: without a login nobody can use them,
/// and switching it on again finds them as they were. Run on `main`; [`END_SESSIONS`] after it.
pub const OFF: &str = "BEGIN;
SET LOCAL event_triggers = off;
SET LOCAL lock_timeout = '5s';
DROP EVENT TRIGGER IF EXISTS oxarium_data_api_ddl;
DROP EVENT TRIGGER IF EXISTS oxarium_data_api_drop;
DO $do$ BEGIN
    IF pg_catalog.to_regclass('_platform.data_api') IS NOT NULL THEN
        UPDATE _platform.data_api SET enabled = false, error = NULL, error_at = NULL;
    END IF;
END $do$;
COMMIT;
";

/// Both logins lose `LOGIN`. Part of [`OFF`]'s effect, also run alone when [`on`] failed: a failure
/// leaves the database running and the API off. Run on `main` (roles are cluster-wide).
pub const NOLOGIN: &str = "DO $do$ DECLARE r text; BEGIN
    FOREACH r IN ARRAY ARRAY['authenticator', 'oxa_service'] LOOP
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
            EXECUTE pg_catalog.format('ALTER ROLE %I NOLOGIN', r);
        END IF;
    END LOOP;
END $do$;
";

/// Ends the sessions of both logins (`NOLOGIN` alone leaves open connections working).
pub const END_SESSIONS: &str = "SELECT count(pg_catalog.pg_terminate_backend(pid)) FROM pg_catalog.pg_stat_activity \
     WHERE usename IN ('authenticator', 'oxa_service')";

/// The state for the report: `on`, `off`, and the last error a trigger recorded (one sentence
/// without values) or the empty string.
pub const STATE: &str = "SELECT CASE WHEN pg_catalog.to_regclass('_platform.data_api') IS NULL THEN 'off' \
     ELSE (SELECT CASE WHEN enabled THEN 'on' ELSE 'off' END || '|' || coalesce(error, '') FROM _platform.data_api) END";

/// Memberships, database and schema privileges that do not depend on objects.
const ROLES_AND_PRIVILEGES: &str = r#"DO $do$ DECLARE r record; BEGIN
    -- Exactly these memberships: anon and authenticated for authenticator, service_role for
    -- oxa_service, each with SET and without INHERIT or ADMIN. Anything else goes, whoever gave it.
    FOR r IN
        SELECT m.roleid::pg_catalog.regrole::text AS granted, m.member::pg_catalog.regrole::text AS member,
               m.grantor::pg_catalog.regrole::text AS grantor
        FROM pg_catalog.pg_auth_members m
        WHERE (m.roleid::pg_catalog.regrole::text IN ('anon', 'authenticated', 'service_role', 'authenticator', 'oxa_service')
            OR m.member::pg_catalog.regrole::text IN ('anon', 'authenticated', 'service_role', 'authenticator', 'oxa_service'))
          AND NOT (m.member::pg_catalog.regrole::text = 'authenticator'
                   AND m.roleid::pg_catalog.regrole::text IN ('anon', 'authenticated')
                   AND m.set_option AND NOT m.inherit_option AND NOT m.admin_option)
          AND NOT (m.member::pg_catalog.regrole::text = 'oxa_service'
                   AND m.roleid::pg_catalog.regrole::text = 'service_role'
                   AND m.set_option AND NOT m.inherit_option AND NOT m.admin_option)
    LOOP
        EXECUTE pg_catalog.format('REVOKE %s FROM %s GRANTED BY %s CASCADE', r.granted, r.member, r.grantor);
    END LOOP;
END $do$;
GRANT anon, authenticated TO authenticator WITH INHERIT FALSE, SET TRUE;
GRANT service_role TO oxa_service WITH INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE main TO authenticator, oxa_service;
REVOKE TEMPORARY, CREATE ON DATABASE main FROM PUBLIC, anon, authenticated, service_role, authenticator, oxa_service;
-- What oxa-data prepares on its connections has names that no SQL of the project finds: only the superuser lists
-- them. These are the initial privileges from here on, because pg_dump writes out all others of a system object,
-- and nobody but a superuser could load them.
REVOKE ALL ON pg_catalog.pg_prepared_statements FROM PUBLIC;
REVOKE ALL ON FUNCTION pg_catalog.pg_prepared_statement() FROM PUBLIC;
DELETE FROM pg_catalog.pg_init_privs WHERE (classoid, objoid) IN (
    ('pg_catalog.pg_class'::pg_catalog.regclass, 'pg_catalog.pg_prepared_statements'::pg_catalog.regclass),
    ('pg_catalog.pg_proc'::pg_catalog.regclass, 'pg_catalog.pg_prepared_statement()'::pg_catalog.regprocedure));
INSERT INTO pg_catalog.pg_init_privs (classoid, objoid, objsubid, privtype, initprivs)
    SELECT 'pg_catalog.pg_class'::pg_catalog.regclass, oid, 0, 'i', relacl FROM pg_catalog.pg_class
        WHERE oid = 'pg_catalog.pg_prepared_statements'::pg_catalog.regclass
    UNION ALL SELECT 'pg_catalog.pg_proc'::pg_catalog.regclass, oid, 0, 'i', proacl FROM pg_catalog.pg_proc
        WHERE oid = 'pg_catalog.pg_prepared_statement()'::pg_catalog.regprocedure;
CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA auth FROM PUBLIC;
GRANT USAGE ON SCHEMA auth TO PUBLIC;
CREATE OR REPLACE FUNCTION auth.jwt() RETURNS pg_catalog.jsonb
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN NULLIF(pg_catalog.current_setting('request.jwt.claims', true), '')::pg_catalog.jsonb;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS pg_catalog.uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN COALESCE(NULLIF(pg_catalog.current_setting('request.jwt.claim.sub', true), ''),
                    auth.jwt() OPERATOR(pg_catalog.->>) 'sub')::pg_catalog.uuid;
CREATE OR REPLACE FUNCTION auth.role() RETURNS pg_catalog.text
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN auth.jwt() OPERATOR(pg_catalog.->>) 'role';
CREATE OR REPLACE FUNCTION auth.email() RETURNS pg_catalog.text
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN auth.jwt() OPERATOR(pg_catalog.->>) 'email';
ALTER FUNCTION auth.jwt() OWNER TO postgres;
ALTER FUNCTION auth.uid() OWNER TO postgres;
ALTER FUNCTION auth.role() OWNER TO postgres;
ALTER FUNCTION auth.email() OWNER TO postgres;
REVOKE ALL ON FUNCTION auth.jwt(), auth.uid(), auth.role(), auth.email() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.jwt(), auth.uid(), auth.role(), auth.email() TO PUBLIC;
-- What oxa-data's reads call when an embedded level passes its size cap. It raises, so it is not
-- SQL and cannot be inlined: PL/pgSQL with the fixed path. STABLE PARALLEL SAFE, not the defaults:
-- a parallel-unsafe function anywhere in a statement forbids parallel plans, and a volatile one
-- keeps the subquery from being pulled up. Not IMMUTABLE: the planner would call it and raise.
CREATE OR REPLACE FUNCTION auth.data_api_embed_too_large() RETURNS pg_catalog.json
    LANGUAGE plpgsql STABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $f$ BEGIN
    RAISE EXCEPTION USING ERRCODE = '54000',
        MESSAGE = 'embedded result too large: select fewer rows or columns, or give the database more memory';
END $f$;
ALTER FUNCTION auth.data_api_embed_too_large() OWNER TO postgres;
REVOKE ALL ON FUNCTION auth.data_api_embed_too_large() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.data_api_embed_too_large() TO anon, authenticated, service_role;
-- The caller's own verified second steps, from the claims: a policy can ask for `aal2` only from those who have
-- one. For everybody, like the helpers: a policy without TO reads it as anon and as the app's server too. The
-- types have GoTrue's names and labels, because Postgres writes them into the text of such a policy. A label that
-- is not known here is null, and its row stays. Made once: replacing a view waits for everybody who reads it.
DO $do$ BEGIN
    IF pg_catalog.to_regclass('auth.mfa_factors') IS NULL THEN
        CREATE TYPE auth.factor_type AS ENUM ('totp', 'webauthn', 'phone', 'recovery_code');
        CREATE TYPE auth.factor_status AS ENUM ('unverified', 'verified');
        CREATE VIEW auth.mfa_factors WITH (security_invoker = true) AS
            SELECT (f.v OPERATOR(pg_catalog.->>) 'id')::pg_catalog.uuid AS id,
                   auth.uid() AS user_id,
                   CASE WHEN pg_catalog.pg_input_is_valid(f.v OPERATOR(pg_catalog.->>) 'factor_type', 'auth.factor_type')
                        THEN (f.v OPERATOR(pg_catalog.->>) 'factor_type')::auth.factor_type END AS factor_type,
                   'verified'::auth.factor_status AS status
              FROM pg_catalog.jsonb_array_elements(auth.jwt() OPERATOR(pg_catalog.->) 'factors') AS f(v);
        ALTER TYPE auth.factor_type OWNER TO postgres;
        ALTER TYPE auth.factor_status OWNER TO postgres;
        ALTER VIEW auth.mfa_factors OWNER TO postgres;
        GRANT SELECT ON auth.mfa_factors TO PUBLIC;
    END IF;
END $do$;
"#;

/// The platform's state and functions in `_platform` (owned by `postgres`, nothing granted).
const PLATFORM: &str = r#"CREATE TABLE IF NOT EXISTS _platform.data_api (
    id       boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled  boolean NOT NULL DEFAULT false,
    schemas  text[] NOT NULL DEFAULT '{}',
    auto_rls boolean NOT NULL DEFAULT true,
    -- The last failure of an event trigger: one sentence without values.
    error    text,
    error_at timestamptz,
    -- New at every convergence: a restore or PITR never brings back a version a cache has seen.
    schema_epoch uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid()
);
-- The schema's version for the Data API's schema cache is the sum of `n` (`data_api_version()`).
-- A DDL raises a row that nobody else holds (SKIP LOCKED) or adds one, so no schema change waits
-- for another, and every commit makes the sum larger, whatever the order. `writer`: the
-- transaction that wrote it last (xid8), so a trigger finds its own row (and the command id of
-- its previous run in the same transaction, `cmin`).
CREATE TABLE IF NOT EXISTS _platform.data_api_versions (
    slot   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    n      bigint NOT NULL,
    writer bigint NOT NULL
);
-- Relations the API has seen. `open`: the condition held when it last looked (not: the platform
-- granted). `remembered`: what the roles held when it closed, and what the project granted while
-- it was closed, is in data_api_saved and comes back when it opens. `defaults`: it may get the
-- defaults when its condition starts to hold; a REVOKE while it was closed takes that away.
CREATE TABLE IF NOT EXISTS _platform.data_api_relations (
    oid        oid PRIMARY KEY,
    open       boolean NOT NULL,
    remembered boolean NOT NULL DEFAULT false,
    defaults   boolean NOT NULL DEFAULT true
);
-- The privileges of anon, authenticated, service_role and PUBLIC (grantee 0) on a relation, kept
-- while it is closed; attnum 0 for the table, otherwise the column.
CREATE TABLE IF NOT EXISTS _platform.data_api_saved (
    oid       oid NOT NULL,
    attnum    int2 NOT NULL,
    grantee   oid NOT NULL,
    privilege text NOT NULL,
    PRIMARY KEY (oid, attnum, grantee, privilege)
);
-- What was decided about a function: a replacement that changes one of these loses its grants.
CREATE TABLE IF NOT EXISTS _platform.data_api_functions (
    oid         oid PRIMARY KEY,
    lang        oid NOT NULL,
    owner       oid NOT NULL,
    secdef      boolean NOT NULL,
    search_path text
);
ALTER TABLE _platform.data_api_relations ADD COLUMN IF NOT EXISTS defaults boolean NOT NULL DEFAULT true;
ALTER TABLE _platform.data_api OWNER TO postgres;
ALTER TABLE _platform.data_api_versions OWNER TO postgres;
ALTER TABLE _platform.data_api_relations OWNER TO postgres;
ALTER TABLE _platform.data_api_saved OWNER TO postgres;
ALTER TABLE _platform.data_api_functions OWNER TO postgres;
REVOKE ALL ON _platform.data_api, _platform.data_api_versions, _platform.data_api_relations,
    _platform.data_api_saved, _platform.data_api_functions FROM PUBLIC;

-- anon, authenticated and service_role.
CREATE OR REPLACE FUNCTION _platform.data_api_roles() RETURNS oid[]
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT array_agg(oid) FROM pg_catalog.pg_roles WHERE rolname IN ('anon', 'authenticated', 'service_role')
$f$;

-- anon, authenticated and PUBLIC (0): what PUBLIC holds, anon holds.
CREATE OR REPLACE FUNCTION _platform.data_api_visitors() RETURNS oid[]
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT array_agg(oid) || 0::oid FROM pg_catalog.pg_roles WHERE rolname IN ('anon', 'authenticated')
$f$;

-- `PUBLIC` or the quoted name of a role, for GRANT and REVOKE.
CREATE OR REPLACE FUNCTION _platform.data_api_grantee(g oid) RETURNS text
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT CASE WHEN g = 0 THEN 'PUBLIC' ELSE (SELECT quote_ident(rolname) FROM pg_catalog.pg_roles WHERE oid = g) END
$f$;

-- Whether an ACL gives one of `roles` anything (or, with `privs`, one of those privileges).
CREATE OR REPLACE FUNCTION _platform.data_api_held(acl aclitem[], roles oid[], privs text[] DEFAULT NULL)
    RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM aclexplode(acl) a
                   WHERE a.grantee = ANY (roles) AND (privs IS NULL OR a.privilege_type = ANY (privs)))
$f$;

-- Whether a column of the relation gives one of `roles` anything.
CREATE OR REPLACE FUNCTION _platform.data_api_columns_held(c oid, roles oid[]) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
                   WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped AND a.grantee = ANY (roles))
$f$;

-- An object of an extension: left alone (`CREATE EXTENSION citext` puts its functions into
-- public, and the app needs their EXECUTE for PUBLIC).
CREATE OR REPLACE FUNCTION _platform.data_api_of_extension(class regclass, o oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = class AND d.objid = o AND d.deptype = 'e')
$f$;

-- An exposed schema: named in the settings, never a system schema, never one the system owns.
CREATE OR REPLACE FUNCTION _platform.data_api_exposed(n oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace s CROSS JOIN _platform.data_api d
        JOIN pg_catalog.pg_roles o ON o.oid = s.nspowner
        WHERE s.oid = n AND d.enabled
          AND s.nspname = ANY (d.schemas)
          AND s.nspname !~ '^pg_'
          AND s.nspname <> ALL (ARRAY['auth', 'auth_private', 'billing', 'ledger', 'extensions',
                                      'information_schema', '_platform']::name[])
          AND NOT o.rolsuper
          AND o.rolname <> ALL (ARRAY['oxarium_admin', 'oxarium_system']::name[]))
$f$;

-- The shape section 2 asks of what visitors may hold: a table with RLS, or a view with
-- security_invoker. Materialized views and foreign tables never.
CREATE OR REPLACE FUNCTION _platform.data_api_shape(c oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class k
        WHERE k.oid = c
          AND ((k.relkind IN ('r', 'p') AND k.relrowsecurity)
               OR (k.relkind = 'v'
                   AND EXISTS (SELECT 1 FROM pg_options_to_table(k.reloptions) o
                               WHERE o.option_name = 'security_invoker' AND o.option_value::bool))))
$f$;

-- Whether this session may get defaults: not in a restore (`pg_restore` sets its
-- application_name), not after `SET oxarium.data_api_defaults = off` (the importer). Either can
-- only make less open, so nobody needs to be kept from them.
CREATE OR REPLACE FUNCTION _platform.data_api_defaults() RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT current_setting('application_name') <> 'pg_restore'
           AND coalesce(current_setting('oxarium.data_api_defaults', true), '') <> 'off'
$f$;

-- Every ACL entry of a relation (and its columns, system columns included), a function or a
-- schema; the defaults where the ACL is NULL (a function's give EXECUTE to PUBLIC).
CREATE OR REPLACE FUNCTION _platform.data_api_acls(cls regclass, o oid)
    RETURNS TABLE (grantor oid, grantee oid, privilege_type text, is_grantable boolean)
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_class k,
           aclexplode(coalesce(k.relacl, acldefault(CASE WHEN k.relkind = 'S' THEN 's' ELSE 'r' END::"char", k.relowner))) a
     WHERE cls = 'pg_catalog.pg_class'::regclass AND k.oid = o
    UNION ALL
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
     WHERE cls = 'pg_catalog.pg_class'::regclass AND t.attrelid = o AND t.attnum <> 0 AND NOT t.attisdropped
    UNION ALL
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_proc q, aclexplode(coalesce(q.proacl, acldefault('f', q.proowner))) a
     WHERE cls = 'pg_catalog.pg_proc'::regclass AND q.oid = o
    UNION ALL
    SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
      FROM pg_catalog.pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
     WHERE cls = 'pg_catalog.pg_namespace'::regclass AND n.oid = o
$f$;

-- Whether `g` holds one of `privs` (NULL: anything) on the object, granted by anybody.
CREATE OR REPLACE FUNCTION _platform.data_api_holds(cls regclass, o oid, privs text[], g oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM _platform.data_api_acls(cls, o) a
                   WHERE a.grantee = g AND (privs IS NULL OR a.privilege_type = ANY (privs)))
$f$;

-- Every REVOKE of the platform: `privs` (NULL: ALL) on one object from `g` (0: PUBLIC). Run by a
-- superuser, a REVOKE acts as the object's owner, and an ACL entry is matched by grantee and
-- grantor: what a role granted with a grant option from the owner stays. So the ACL is read again;
-- if `g` still holds it, every role that has a grant option from the owner loses it, with
-- CASCADE; read again. Still there (a role's table-wide grant option used on single columns,
-- whose ACL has no grant option to cascade from): OXA02, and the command is refused.
CREATE OR REPLACE FUNCTION _platform.data_api_take(cls regclass, o oid, privs text[], g oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    target text;
    owner oid;
    r record;
BEGIN
    IF cls = 'pg_catalog.pg_class'::regclass THEN
        SELECT CASE WHEN k.relkind = 'S' THEN 'SEQUENCE ' ELSE 'TABLE ' END || k.oid::regclass::text, k.relowner
          INTO target, owner FROM pg_catalog.pg_class k WHERE k.oid = o;
    ELSIF cls = 'pg_catalog.pg_proc'::regclass THEN
        -- `regprocedure`: an ordered-set aggregate's identity arguments do not parse in a REVOKE.
        SELECT 'ROUTINE ' || q.oid::regprocedure::text, q.proowner INTO target, owner
          FROM pg_catalog.pg_proc q WHERE q.oid = o;
    ELSE
        SELECT 'SCHEMA ' || quote_ident(n.nspname), n.nspowner INTO target, owner
          FROM pg_catalog.pg_namespace n WHERE n.oid = o;
    END IF;
    IF target IS NULL OR NOT _platform.data_api_holds(cls, o, privs, g) THEN
        RETURN;
    END IF;
    EXECUTE format('REVOKE %s ON %s FROM %s', coalesce(array_to_string(privs, ', '), 'ALL'), target,
                   _platform.data_api_grantee(g));
    IF NOT _platform.data_api_holds(cls, o, privs, g) THEN
        RETURN;
    END IF;
    FOR r IN SELECT DISTINCT a.grantee FROM _platform.data_api_acls(cls, o) a
              WHERE a.is_grantable AND a.grantor = owner AND a.grantee <> owner AND a.grantee <> 0
              ORDER BY a.grantee
    LOOP
        EXECUTE format('REVOKE GRANT OPTION FOR ALL PRIVILEGES ON %s FROM %s CASCADE', target,
                       _platform.data_api_grantee(r.grantee));
    END LOOP;
    IF _platform.data_api_holds(cls, o, privs, g) THEN
        RAISE EXCEPTION USING ERRCODE = 'OXA02',
            MESSAGE = format('a grant on %s to %s was made by a role other than its owner, and the Data API cannot take it back',
                             target, _platform.data_api_grantee(g));
    END IF;
END
$f$;

-- What `grantees` hold on the relation now, kept to come back when it opens. `replace`: it
-- closes now, and this is the whole of it; otherwise it is added to what is kept (a grant taken
-- back while the relation is closed).
CREATE OR REPLACE FUNCTION _platform.data_api_save(c oid, grantees oid[], replace boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
    IF replace THEN
        DELETE FROM _platform.data_api_saved WHERE oid = c;
    END IF;
    INSERT INTO _platform.data_api_saved (oid, attnum, grantee, privilege)
    SELECT c, 0::int2, a.grantee, a.privilege_type
      FROM pg_catalog.pg_class k, aclexplode(k.relacl) a
     WHERE k.oid = c AND a.grantee = ANY (grantees) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE')
    UNION
    SELECT c, t.attnum, a.grantee, a.privilege_type
      FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
     WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped
       AND a.grantee = ANY (grantees) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE')
    ON CONFLICT DO NOTHING;
END
$f$;

-- Takes everything from `grantees` (table and columns: a table-level REVOKE covers the columns).
CREATE OR REPLACE FUNCTION _platform.data_api_revoke(c oid, grantees oid[]) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    g oid;
BEGIN
    FOREACH g IN ARRAY grantees LOOP
        PERFORM _platform.data_api_take('pg_catalog.pg_class', c, NULL, g);
    END LOOP;
END
$f$;

-- Gives back what was kept for the relation, and forgets it.
CREATE OR REPLACE FUNCTION _platform.data_api_restore(c oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    s record;
BEGIN
    FOR s IN SELECT v.attnum, v.grantee, v.privilege, t.attname
               FROM _platform.data_api_saved v
               LEFT JOIN pg_catalog.pg_attribute t ON t.attrelid = c AND t.attnum = v.attnum AND NOT t.attisdropped
              WHERE v.oid = c AND (v.grantee = 0 OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid = v.grantee))
              ORDER BY v.attnum, v.grantee, v.privilege
    LOOP
        IF s.attnum = 0 THEN
            EXECUTE format('GRANT %s ON %s TO %s', s.privilege, c::regclass, _platform.data_api_grantee(s.grantee));
        ELSIF s.attname IS NOT NULL THEN
            EXECUTE format('GRANT %s (%I) ON %s TO %s', s.privilege, s.attname, c::regclass,
                           _platform.data_api_grantee(s.grantee));
        END IF;
    END LOOP;
    DELETE FROM _platform.data_api_saved WHERE oid = c;
END
$f$;

-- Narrower wins: a column privilege next to a table-wide one of the same kind means somebody
-- wanted less. The table-wide one goes from that role, from PUBLIC (everybody is part of it) and
-- from anon when authenticated has columns: a visitor never holds more than a signed-in user. A
-- table-level REVOKE also takes the columns' privileges, so those are given back.
CREATE OR REPLACE FUNCTION _platform.data_api_narrower(c oid, warn boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    r record;
    g text;
    anon oid := (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'anon');
    signed_in oid := (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'authenticated');
    everyone oid[] := _platform.data_api_roles() || 0::oid;
BEGIN
    FOR r IN
        WITH cols AS (
            SELECT DISTINCT a.grantee, a.privilege_type AS priv
              FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
             WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped
               AND a.grantee = ANY (everyone) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE')),
        wide AS (
            SELECT DISTINCT a.grantee, a.privilege_type AS priv
              FROM pg_catalog.pg_class k, aclexplode(k.relacl) a
             WHERE k.oid = c AND a.grantee = ANY (everyone) AND a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE'))
        SELECT w.grantee, w.priv,
               (SELECT string_agg(quote_ident(t.attname), ', ' ORDER BY t.attnum)
                  FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
                 WHERE t.attrelid = c AND t.attnum <> 0 AND NOT t.attisdropped
                   AND a.grantee = w.grantee AND a.privilege_type = w.priv) AS own_cols
          FROM wide w
         WHERE EXISTS (SELECT 1 FROM cols x WHERE x.priv = w.priv
                         AND (x.grantee = w.grantee OR w.grantee = 0 OR (w.grantee = anon AND x.grantee = signed_in)))
    LOOP
        g := _platform.data_api_grantee(r.grantee);
        PERFORM _platform.data_api_take('pg_catalog.pg_class', c, ARRAY[r.priv], r.grantee);
        IF r.own_cols IS NOT NULL THEN
            EXECUTE format('GRANT %s (%s) ON %s TO %s', r.priv, r.own_cols, c::regclass, g);
        END IF;
        IF warn THEN
            RAISE WARNING 'Data API: % on all of % was taken back from %: a narrower grant of it on some columns wins',
                r.priv, c::regclass, g;
        END IF;
    END LOOP;
END
$f$;

-- A sequence follows its table: USAGE for each of the three roles that may insert into it, nothing
-- for the others (and nothing for PUBLIC unless anon may insert).
CREATE OR REPLACE FUNCTION _platform.data_api_sequences(c oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    s record;
    g oid;
BEGIN
    FOR s IN SELECT q.oid, q.relacl FROM pg_catalog.pg_depend d
               JOIN pg_catalog.pg_class q ON q.oid = d.objid AND q.relkind = 'S'
              WHERE d.classid = 'pg_catalog.pg_class'::regclass AND d.refclassid = 'pg_catalog.pg_class'::regclass
                AND d.refobjid = c AND d.deptype IN ('a', 'i')
    LOOP
        FOREACH g IN ARRAY _platform.data_api_roles() || 0::oid LOOP
            IF g <> 0 AND has_any_column_privilege(g, c, 'INSERT') THEN
                IF NOT _platform.data_api_held(s.relacl, ARRAY[g], ARRAY['USAGE']) THEN
                    EXECUTE format('GRANT USAGE ON SEQUENCE %s TO %s', s.oid::regclass, _platform.data_api_grantee(g));
                END IF;
            ELSIF _platform.data_api_held(s.relacl, ARRAY[g])
                  AND NOT (g = 0 AND has_any_column_privilege((SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'anon'), c, 'INSERT')) THEN
                PERFORM _platform.data_api_take('pg_catalog.pg_class', s.oid, NULL, g);
            END IF;
        END LOOP;
    END LOOP;
END
$f$;

-- One relation. `may_open`: a command (or switching on, or exposing a schema) may give what
-- opening gives (not in a restore: `data_api_defaults()`); otherwise a pass only takes away and
-- records. `warn`: a WARNING for what is taken back.
CREATE OR REPLACE FUNCTION _platform.data_api_relation(c oid, may_open boolean, warn boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    k record;
    prev record;
    seen boolean;
    roles oid[] := _platform.data_api_roles();
    visitors oid[] := _platform.data_api_visitors();
    service oid[] := ARRAY(SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'service_role');
    exposed boolean;
    shape boolean;
    may boolean := may_open AND _platform.data_api_defaults();
    closing oid[];
    g oid;
BEGIN
    SELECT r.oid, r.relkind, r.relnamespace, r.relacl, r.relpersistence INTO k
      FROM pg_catalog.pg_class r WHERE r.oid = c;
    IF NOT FOUND OR k.relkind NOT IN ('r', 'p', 'v', 'm', 'f') OR k.relpersistence = 't'
       OR _platform.data_api_of_extension('pg_catalog.pg_class', c) THEN
        RETURN;
    END IF;
    exposed := _platform.data_api_exposed(k.relnamespace);
    shape := _platform.data_api_shape(c);
    SELECT x.open, x.remembered, x.defaults INTO prev FROM _platform.data_api_relations x WHERE x.oid = c;
    seen := FOUND;

    -- Never, for any of them: TRUNCATE (RLS does not apply), REFERENCES, TRIGGER, MAINTAIN.
    IF _platform.data_api_held(k.relacl, roles || 0::oid, ARRAY['TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) THEN
        FOREACH g IN ARRAY roles || 0::oid LOOP
            PERFORM _platform.data_api_take('pg_catalog.pg_class', c, ARRAY['TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'], g);
        END LOOP;
        IF warn THEN
            RAISE WARNING 'Data API: TRUNCATE, REFERENCES, TRIGGER and MAINTAIN on % were taken back', c::regclass;
        END IF;
    END IF;

    IF seen AND prev.open AND NOT (exposed AND shape) THEN
        -- It closes (RLS off, security_invoker off, out of the exposed schemas) and remembers.
        closing := visitors;
        IF NOT exposed OR k.relkind IN ('m', 'f') THEN
            closing := closing || service;
        END IF;
        PERFORM _platform.data_api_save(c, closing, true);
        PERFORM _platform.data_api_revoke(c, closing);
        UPDATE _platform.data_api_relations SET open = false, remembered = true WHERE oid = c;
        IF warn THEN
            RAISE WARNING 'Data API: % is closed (%); its grants come back when it opens again', c::regclass,
                CASE WHEN NOT exposed THEN 'its schema is not exposed'
                     WHEN k.relkind = 'v' THEN 'the view has no security_invoker'
                     ELSE 'row level security is off' END;
        END IF;
    ELSIF exposed AND shape THEN
        IF NOT seen OR NOT prev.open THEN
            -- The condition starts to hold: once, what the project said while it was closed, or
            -- the defaults, or (a pass, a restore, after a REVOKE) nothing. It is open either way:
            -- a later ALTER TABLE gives nothing.
            IF may AND seen AND prev.remembered THEN
                PERFORM _platform.data_api_restore(c);
            ELSIF may AND (NOT seen OR prev.defaults)
                  AND NOT _platform.data_api_columns_held(c, visitors) THEN
                -- A table whose columns the project granted one by one keeps that: a table-level
                -- grant would override every column-level revoke.
                EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO anon, authenticated', c::regclass);
            ELSIF seen AND prev.remembered THEN
                -- Nothing comes back by itself, now or later.
                DELETE FROM _platform.data_api_saved WHERE oid = c;
            END IF;
            INSERT INTO _platform.data_api_relations (oid, open) VALUES (c, true)
                ON CONFLICT (oid) DO UPDATE SET open = true, remembered = false;
        END IF;
    ELSIF NOT shape AND (_platform.data_api_held(k.relacl, visitors) OR _platform.data_api_columns_held(c, visitors)) THEN
        -- Not allowed anywhere: a table without RLS, a view without security_invoker, a
        -- materialized view, a foreign table. PUBLIC's grants too, since anon is part of it. What
        -- the project granted is kept, and stands instead of the defaults when it opens.
        PERFORM _platform.data_api_save(c, visitors, false);
        PERFORM _platform.data_api_revoke(c, visitors);
        INSERT INTO _platform.data_api_relations (oid, open, remembered) VALUES (c, false, true)
            ON CONFLICT (oid) DO UPDATE SET remembered = true;
        IF warn THEN
            RAISE WARNING 'Data API: the grant on % was taken back from PUBLIC, anon and authenticated (%); it stands when the table opens',
                c::regclass,
                CASE WHEN k.relkind = 'v' THEN 'the view has no security_invoker'
                     WHEN k.relkind IN ('m', 'f') THEN 'materialized views and foreign tables are never open'
                     ELSE 'row level security is off' END;
        END IF;
    END IF;
    -- Outside the exposed schemas, a table with RLS and an invoker view keep the project's own
    -- grants (policies and invoker views need them); the API names nothing there.

    -- service_role: what is in an exposed schema, from the first time a command shows it.
    IF exposed AND k.relkind IN ('r', 'p', 'v') THEN
        IF may AND NOT seen AND NOT _platform.data_api_columns_held(c, service) THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO service_role', c::regclass);
        END IF;
    ELSIF (k.relkind IN ('m', 'f') OR NOT (exposed OR shape))
          AND (_platform.data_api_held(k.relacl, service) OR _platform.data_api_columns_held(c, service)) THEN
        PERFORM _platform.data_api_save(c, service, false);
        PERFORM _platform.data_api_revoke(c, service);
        -- Seen and remembered: moved into an exposed schema later, it gets no wider defaults.
        INSERT INTO _platform.data_api_relations (oid, open, remembered) VALUES (c, false, true)
            ON CONFLICT (oid) DO UPDATE SET remembered = true;
        IF warn THEN
            RAISE WARNING 'Data API: the grant on % was taken back from service_role', c::regclass;
        END IF;
    END IF;
    IF exposed THEN
        INSERT INTO _platform.data_api_relations (oid, open) VALUES (c, shape) ON CONFLICT (oid) DO NOTHING;
    END IF;

    PERFORM _platform.data_api_narrower(c, warn);
    PERFORM _platform.data_api_sequences(c);
END
$f$;

-- What the failure path does with a relation: everything goes from the three roles (and PUBLIC in
-- an exposed schema); if it was open, what they had is remembered. Without a row of its own it
-- was never open, and stays "never open" for the defaults.
CREATE OR REPLACE FUNCTION _platform.data_api_close(c oid) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    prev record;
    grantees oid[] := _platform.data_api_roles();
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid = c AND relkind IN ('r', 'p', 'v', 'm', 'f')) THEN
        RETURN;
    END IF;
    IF _platform.data_api_exposed((SELECT relnamespace FROM pg_catalog.pg_class WHERE oid = c)) THEN
        grantees := grantees || 0::oid;
    END IF;
    SELECT x.open INTO prev FROM _platform.data_api_relations x WHERE x.oid = c;
    IF FOUND AND prev.open THEN
        PERFORM _platform.data_api_save(c, grantees, true);
        UPDATE _platform.data_api_relations SET open = false, remembered = true WHERE oid = c;
    END IF;
    PERFORM _platform.data_api_revoke(c, grantees);
END
$f$;

-- After a REVOKE on tables, nothing comes back by itself. Postgres does not tell an event trigger
-- which table a REVOKE meant, so it counts for every closed relation that a REVOKE statement in
-- `q` names: what was kept is forgotten and they get no defaults. `q` is the statement (inside a
-- function or dynamic SQL) or the whole script that the client sent; NULL, `everything` (a REVOKE
-- whose check failed), ALL TABLES, a Unicode-escaped name, a script whose REVOKE no part shows:
-- every closed relation. Comments are taken out first; one that holds `revoke` may have been
-- text that only looked like a comment (a comment marker inside a string), so then every closed
-- relation counts too. A name with a quote, `;` or a comment marker counts as named.
CREATE OR REPLACE FUNCTION _platform.data_api_forget(q text, everything boolean) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    r record;
    names text[] := '{}';
    all_of_them boolean := everything OR q IS NULL;
    script text := lower(coalesce(q, ''));
    revokes text := '';
BEGIN
    IF NOT all_of_them THEN
        all_of_them := strpos(script, 'u&"') > 0
            OR EXISTS (SELECT 1 FROM regexp_matches(script, '/\*.*?\*/', 'g') m WHERE strpos(m[1], 'revoke') > 0);
    END IF;
    IF NOT all_of_them THEN
        script := regexp_replace(script, '/\*.*?\*/', ' ', 'g');
        all_of_them := EXISTS (SELECT 1 FROM regexp_matches(script, '--[^\n]*', 'g') m WHERE strpos(m[1], 'revoke') > 0);
        script := regexp_replace(script, '--[^\n]*', ' ', 'g');
        revokes := coalesce((SELECT string_agg(s, ';') FROM regexp_split_to_table(script, ';') s
                              WHERE strpos(s, 'revoke') > 0), '');
        all_of_them := all_of_them OR revokes = '' OR revokes ~ 'all\s+tables';
    END IF;
    FOR r IN SELECT k.oid FROM pg_catalog.pg_class k
               JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace
               LEFT JOIN _platform.data_api_relations x ON x.oid = k.oid
              WHERE k.relkind IN ('r', 'p', 'v', 'm', 'f') AND k.relpersistence <> 't'
                AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', '_platform', 'auth')
                AND (x.oid IS NULL OR NOT x.open)
                AND (all_of_them OR strpos(revokes, lower(k.relname)) > 0 OR k.relname ~ '["'';]|--|/\*')
              ORDER BY k.oid
    LOOP
        INSERT INTO _platform.data_api_relations (oid, open, remembered, defaults) VALUES (r.oid, false, false, false)
            ON CONFLICT (oid) DO UPDATE SET remembered = false, defaults = false;
        DELETE FROM _platform.data_api_saved WHERE oid = r.oid;
        IF cardinality(names) < 20 THEN
            names := names || r.oid::regclass::text;
        END IF;
    END LOOP;
    IF cardinality(names) > 0 THEN
        RAISE WARNING 'Data API: after this REVOKE, % open with explicit grants only', array_to_string(names, ', ');
    END IF;
END
$f$;

-- One function. `by_command`: a command shows it (CREATE, or moved in by ALTER … SET SCHEMA): new
-- in an exposed schema, it loses EXECUTE for PUBLIC. Functions there at switch-on keep it. A
-- function is on while a role has an EXECUTE grant of its own; no trigger gives one. Outside the
-- exposed schemas, and for an extension's functions, nothing is done: a policy may call
-- `private.is_member()`.
CREATE OR REPLACE FUNCTION _platform.data_api_function(f oid, by_command boolean, warn boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    p record;
    prev record;
    reason text;
    g oid;
BEGIN
    SELECT q.oid, q.prolang, q.proowner, q.prosecdef, q.pronamespace, q.proacl,
           (SELECT c FROM unnest(q.proconfig) c WHERE c LIKE 'search\_path=%' LIMIT 1) AS search_path
      INTO p FROM pg_catalog.pg_proc q WHERE q.oid = f;
    IF NOT FOUND OR NOT _platform.data_api_exposed(p.pronamespace)
       OR _platform.data_api_of_extension('pg_catalog.pg_proc', f) THEN
        RETURN;
    END IF;
    SELECT * INTO prev FROM _platform.data_api_functions x WHERE x.oid = f;
    IF by_command AND prev.oid IS NULL THEN
        PERFORM _platform.data_api_take('pg_catalog.pg_proc', f, ARRAY['EXECUTE'], 0);
    END IF;
    IF p.prosecdef AND p.search_path IS NULL THEN
        reason := 'a SECURITY DEFINER function needs a fixed search_path';
    ELSIF prev.oid IS NOT NULL
          AND (prev.lang, prev.owner, prev.secdef, prev.search_path)
              IS DISTINCT FROM (p.prolang, p.proowner, p.prosecdef, p.search_path) THEN
        reason := 'it was replaced with another language, owner, SECURITY DEFINER or search_path';
    END IF;
    IF reason IS NOT NULL AND _platform.data_api_held(p.proacl, _platform.data_api_roles()) THEN
        FOREACH g IN ARRAY _platform.data_api_roles() LOOP
            PERFORM _platform.data_api_take('pg_catalog.pg_proc', f, ARRAY['EXECUTE'], g);
        END LOOP;
        IF warn THEN
            RAISE WARNING 'Data API: EXECUTE on % was taken back from anon, authenticated and service_role: %',
                f::regprocedure, reason;
        END IF;
    END IF;
    INSERT INTO _platform.data_api_functions (oid, lang, owner, secdef, search_path)
        VALUES (f, p.prolang, p.proowner, p.prosecdef, p.search_path)
        ON CONFLICT (oid) DO UPDATE SET lang = EXCLUDED.lang, owner = EXCLUDED.owner,
            secdef = EXCLUDED.secdef, search_path = EXCLUDED.search_path;
END
$f$;

-- One schema. `made`: created or renamed now; under an exposed name it gets USAGE at once (a
-- preview has the settings before its migrations). CREATE for nobody of the three, nor PUBLIC.
-- Outside the exposed schemas USAGE is the project's: a policy may need it. `contents`: what is
-- in it is checked as moved in by this command (a rename).
CREATE OR REPLACE FUNCTION _platform.data_api_schema(n oid, made boolean, contents boolean DEFAULT true)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    s record;
    r record;
    g oid;
BEGIN
    SELECT oid, nspname, nspacl FROM pg_catalog.pg_namespace WHERE oid = n INTO s;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF made AND _platform.data_api_exposed(n) THEN
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO anon, authenticated, service_role', s.nspname);
    END IF;
    IF _platform.data_api_held(s.nspacl, _platform.data_api_roles() || 0::oid, ARRAY['CREATE']) THEN
        FOREACH g IN ARRAY _platform.data_api_roles() || 0::oid LOOP
            PERFORM _platform.data_api_take('pg_catalog.pg_namespace', n, ARRAY['CREATE'], g);
        END LOOP;
    END IF;
    IF made AND contents THEN
        -- A rename moves every relation and function in it in or out of the exposed schemas.
        FOR r IN SELECT oid FROM pg_catalog.pg_class WHERE relnamespace = n AND relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY oid LOOP
            PERFORM _platform.data_api_relation(r.oid, true, true);
        END LOOP;
        FOR r IN SELECT oid FROM pg_catalog.pg_proc WHERE pronamespace = n ORDER BY oid LOOP
            PERFORM _platform.data_api_function(r.oid, true, true);
        END LOOP;
    END IF;
END
$f$;

-- The reconciliation. `opening` (switching on, a newly exposed schema): what holds in the exposed
-- schemas opens; otherwise it only takes away and records (every relation of an exposed schema
-- gets its row, so that "seen for the first time" in a trigger means made or moved in by that
-- command). `since`: only the catalog rows this command wrote, i.e. this transaction's
-- (`age(xmin) <= 0`, with its subtransactions) newer than the command id `since` (a GRANT in a
-- migration). Event triggers do not see restores, PITR or imports; the full check runs at every
-- start of the server.
CREATE OR REPLACE FUNCTION _platform.data_api_sync(opening boolean, since bigint DEFAULT NULL)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    roles oid[] := _platform.data_api_roles();
    everyone oid[] := _platform.data_api_roles() || 0::oid;
    candidates oid[];
    from_columns oid[] := '{}';
    r record;
BEGIN
    IF since IS NOT NULL THEN
        -- Built-in functions only: a function with SET clauses for each of thousands of rows is
        -- most of the cost of a GRANT. A row that a rolled-back subtransaction touched (`xmax`
        -- set) has a combo command id in `cmin`: it counts whatever that says.
        from_columns := ARRAY(
            SELECT DISTINCT t.attrelid FROM pg_catalog.pg_attribute t
             WHERE age(t.xmin) <= 0 AND (t.cmin::text::bigint > since OR t.xmax::text <> '0') AND t.attnum <> 0);
        candidates := ARRAY(
            SELECT k.oid FROM pg_catalog.pg_class k
             WHERE age(k.xmin) <= 0 AND (k.cmin::text::bigint > since OR k.xmax::text <> '0'))
            || from_columns;
    END IF;
    FOR r IN SELECT DISTINCT coalesce(d.refobjid, k.oid) AS oid
               FROM pg_catalog.pg_class k
               JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace
               LEFT JOIN pg_catalog.pg_depend d
                      ON k.relkind = 'S' AND d.classid = 'pg_catalog.pg_class'::regclass AND d.objid = k.oid
                     AND d.refclassid = 'pg_catalog.pg_class'::regclass AND d.deptype IN ('a', 'i')
              WHERE (since IS NULL OR k.oid = ANY (candidates))
                AND k.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND k.relpersistence <> 't'
                AND (k.relkind <> 'S' OR d.refobjid IS NOT NULL)
                AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', '_platform')
                AND (EXISTS (SELECT 1 FROM aclexplode(k.relacl) a WHERE a.grantee = ANY (everyone))
                     OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute t, aclexplode(t.attacl) a
                                 WHERE t.attrelid = k.oid AND t.attnum <> 0 AND a.grantee = ANY (everyone))
                     OR EXISTS (SELECT 1 FROM _platform.data_api_relations x WHERE x.oid = k.oid AND x.open)
                     OR (since IS NULL AND _platform.data_api_exposed(k.relnamespace)))
              ORDER BY 1
    LOOP
        IF r.oid = ANY (from_columns)
           AND EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid = r.oid AND k.relkind IN ('r', 'p', 'v')) THEN
            -- A column grant writes only pg_attribute, so it does not meet an open ALTER TABLE …
            -- DISABLE ROW LEVEL SECURITY on the pg_class row: wait for that table's own ALTER,
            -- then look.
            EXECUTE format('LOCK TABLE %s IN ACCESS SHARE MODE', r.oid::regclass);
        END IF;
        IF NOT _platform.data_api_of_extension('pg_catalog.pg_class', r.oid) THEN
            PERFORM _platform.data_api_relation(r.oid, opening, NOT opening);
        END IF;
    END LOOP;
    FOR r IN SELECT q.oid FROM pg_catalog.pg_proc q JOIN pg_catalog.pg_namespace n ON n.oid = q.pronamespace
              WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'auth', '_platform')
                AND (since IS NULL OR (age(q.xmin) <= 0 AND (q.cmin::text::bigint > since OR q.xmax::text <> '0')))
                AND (EXISTS (SELECT 1 FROM aclexplode(q.proacl) a WHERE a.grantee = ANY (roles))
                     OR (opening AND _platform.data_api_exposed(q.pronamespace)))
              ORDER BY q.oid
    LOOP
        PERFORM _platform.data_api_function(r.oid, false, NOT opening);
    END LOOP;
    FOR r IN SELECT s.oid FROM pg_catalog.pg_namespace s
              WHERE s.nspname !~ '^pg_' AND s.nspname <> 'information_schema'
                AND (since IS NULL OR (age(s.xmin) <= 0 AND (s.cmin::text::bigint > since OR s.xmax::text <> '0')))
    LOOP
        PERFORM _platform.data_api_schema(r.oid, opening AND _platform.data_api_exposed(r.oid), false);
    END LOOP;
    IF since IS NULL THEN
        DELETE FROM _platform.data_api_relations x WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid = x.oid);
        DELETE FROM _platform.data_api_saved x WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid = x.oid);
        DELETE FROM _platform.data_api_functions x WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc q WHERE q.oid = x.oid);
    END IF;
END
$f$;

-- A schema change: a version row that nobody else holds goes up (or a new one is added), and the
-- service's open connections hear `pgrst` at the commit. Returns the command id of this
-- transaction's previous raise (-1 without one): the catalog rows newer than it are this
-- command's. The writer is read from the transaction itself, never from a setting the tenant
-- could write.
CREATE OR REPLACE FUNCTION _platform.data_api_changed() RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    me bigint := pg_current_xact_id()::text::bigint;
    since bigint;
    s bigint;
BEGIN
    -- Trusted only on a row that nothing rolled back touched: then `cmin` is a real command id.
    SELECT max(CASE WHEN v.xmax::text = '0' AND age(v.xmin) <= 0 THEN v.cmin::text::bigint ELSE -1 END), min(v.slot)
      INTO since, s FROM _platform.data_api_versions v WHERE v.writer = me;
    IF s IS NULL THEN
        BEGIN
            SELECT v.slot INTO s FROM _platform.data_api_versions v ORDER BY v.slot LIMIT 1 FOR UPDATE SKIP LOCKED;
        EXCEPTION WHEN serialization_failure THEN
            -- REPEATABLE READ, and another transaction raised that row since this one began.
            s := NULL;
        END;
    END IF;
    IF s IS NULL THEN
        INSERT INTO _platform.data_api_versions (n, writer) VALUES (1, me);
    ELSE
        UPDATE _platform.data_api_versions SET n = n + 1, writer = me WHERE slot = s;
    END IF;
    PERFORM pg_notify('pgrst', 'reload schema');
    RETURN coalesce(since, -1);
END
$f$;

-- What the service compares with its cache when it opens a connection (after `LISTEN pgrst`).
-- Only the two logins may call it; after `SET ROLE` to a visitor's role it is out of reach.
CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT d.schema_epoch::text || ':' || (SELECT coalesce(sum(v.n), 0) FROM _platform.data_api_versions v)::text
      FROM _platform.data_api d
$f$;

-- ddl_command_end: grant when a condition starts to hold, take away when it stops, in the same
-- transaction as the change. `event_triggers = off` for the function only: what it runs itself
-- (grants, RLS) does not fire it again. Only a superuser can set it; the function's owner is one,
-- the tenant is not.
CREATE OR REPLACE FUNCTION _platform.data_api_ddl() RETURNS event_trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET event_triggers = off AS $f$
DECLARE
    cmd record;
    mine boolean := false;
    since bigint;
    state text;
    settings record;
    ctx text;
    rest text;
    stmt text;
BEGIN
    SELECT d.enabled, d.auto_rls INTO settings FROM _platform.data_api d;
    IF NOT FOUND OR NOT settings.enabled THEN
        RETURN;
    END IF;
    -- Temporary objects first: apps make them all the time, and they are no part of the schema.
    -- Extensions are left alone, and so are the commands that change nothing granted or cached (a
    -- refresh every minute must not make the service read the schema every minute). The version
    -- goes up outside the block below, so a failure there does not undo it.
    IF NOT EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() c
                    WHERE c.schema_name IS DISTINCT FROM 'pg_temp' AND NOT c.in_extension
                      AND c.command_tag NOT IN ('REFRESH MATERIALIZED VIEW', 'REINDEX', 'COMMENT', 'SECURITY LABEL')) THEN
        RETURN;
    END IF;
    since := _platform.data_api_changed();
    BEGIN
        FOR cmd IN SELECT * FROM pg_event_trigger_ddl_commands() c
                    WHERE c.schema_name IS DISTINCT FROM 'pg_temp' AND NOT c.in_extension
                      AND c.command_tag NOT IN ('REFRESH MATERIALIZED VIEW', 'REINDEX', 'COMMENT', 'SECURITY LABEL') LOOP
            IF cmd.command_tag IN ('GRANT', 'REVOKE') THEN
                -- A GRANT names no object here: the catalog rows this command wrote.
                mine := true;
                IF cmd.command_tag = 'REVOKE' AND upper(cmd.object_type) = 'TABLE' THEN
                    -- Our own frame alone: the client's script. Below a `SQL statement` frame:
                    -- that statement (dynamic SQL too). Inside anything else (a SQL function,
                    -- another language): nothing to read, so every closed relation.
                    GET DIAGNOSTICS ctx = PG_CONTEXT;
                    IF strpos(ctx, E'\n') = 0 THEN
                        stmt := current_query();
                    ELSE
                        rest := substr(ctx, strpos(ctx, E'\n') + 1);
                        stmt := CASE WHEN rest LIKE 'SQL statement "%'
                                     THEN substr(rest, 16, greatest(0, length(rest) - strpos(reverse(rest), '"') - 15)) END;
                    END IF;
                    PERFORM _platform.data_api_forget(stmt, false);
                END IF;
            ELSIF cmd.classid = 'pg_catalog.pg_class'::regclass THEN
                -- Auto-RLS gives nothing, but a restore keeps the tables as they were at the source.
                IF settings.auto_rls AND _platform.data_api_defaults()
                   AND cmd.command_tag IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
                   AND EXISTS (SELECT 1 FROM pg_catalog.pg_class k
                                WHERE k.oid = cmd.objid AND k.relkind IN ('r', 'p') AND NOT k.relrowsecurity
                                  AND _platform.data_api_exposed(k.relnamespace)) THEN
                    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', cmd.objid::regclass);
                END IF;
                PERFORM _platform.data_api_relation(cmd.objid, true, true);
            ELSIF cmd.classid = 'pg_catalog.pg_proc'::regclass THEN
                PERFORM _platform.data_api_function(cmd.objid, true, true);
            ELSIF cmd.classid = 'pg_catalog.pg_namespace'::regclass THEN
                PERFORM _platform.data_api_schema(cmd.objid, true);
            END IF;
        END LOOP;
        IF mine THEN
            PERFORM _platform.data_api_sync(false, since);
        END IF;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
        -- What cannot be closed (a grant, a function, a schema) is refused.
        IF EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() c
                    WHERE NOT c.in_extension AND c.schema_name IS DISTINCT FROM 'pg_temp'
                      AND (c.command_tag = 'GRANT'
                           OR c.classid IN ('pg_catalog.pg_proc'::regclass, 'pg_catalog.pg_namespace'::regclass))) THEN
            RAISE EXCEPTION USING ERRCODE = state,
                MESSAGE = format('the Data API could not check this command (SQLSTATE %s), so it is refused', state);
        END IF;
        -- A REVOKE is what somebody runs in an emergency: it goes through, and everything that
        -- was kept for closed relations is forgotten.
        IF EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() c WHERE c.command_tag = 'REVOKE') THEN
            PERFORM _platform.data_api_forget('', true);
        END IF;
        -- Fails closed: what this command touched is closed; the reason is kept for the console.
        -- If this fails too, the command is refused.
        FOR cmd IN SELECT * FROM pg_event_trigger_ddl_commands() c
                    WHERE c.classid = 'pg_catalog.pg_class'::regclass AND NOT c.in_extension LOOP
            PERFORM _platform.data_api_close(cmd.objid);
        END LOOP;
        UPDATE _platform.data_api
           SET error = format('An event trigger of the Data API failed (SQLSTATE %s); what that command changed stays closed.', state),
               error_at = now();
        RAISE WARNING 'Data API: the event trigger failed (SQLSTATE %); what this command changed stays closed', state;
    END;
END
$f$;

-- sql_drop: what was remembered about dropped objects goes (their oids may come back).
CREATE OR REPLACE FUNCTION _platform.data_api_drop() RETURNS event_trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_event_trigger_dropped_objects() o WHERE NOT o.is_temporary) THEN
        PERFORM _platform.data_api_changed();
    END IF;
    BEGIN
        DELETE FROM _platform.data_api_relations x USING pg_event_trigger_dropped_objects() o
         WHERE o.classid = 'pg_catalog.pg_class'::regclass AND x.oid = o.objid;
        DELETE FROM _platform.data_api_saved x USING pg_event_trigger_dropped_objects() o
         WHERE o.classid = 'pg_catalog.pg_class'::regclass AND x.oid = o.objid;
        DELETE FROM _platform.data_api_functions x USING pg_event_trigger_dropped_objects() o
         WHERE o.classid = 'pg_catalog.pg_proc'::regclass AND x.oid = o.objid;
    EXCEPTION WHEN OTHERS THEN
        -- A row left behind only keeps a reused oid as it was; the next start prunes it.
        RAISE WARNING 'Data API: could not forget a dropped object';
    END;
END
$f$;

-- Signatures of an earlier draft: `data_api_sync(opening)` would be ambiguous next to them.
DROP FUNCTION IF EXISTS _platform.data_api_sync(boolean, boolean);
DROP FUNCTION IF EXISTS _platform.data_api_open(oid, boolean);
DROP FUNCTION IF EXISTS _platform.data_api_save(oid, oid[]);

DO $do$ DECLARE f regprocedure; BEGIN
    FOR f IN SELECT p.oid::pg_catalog.regprocedure FROM pg_catalog.pg_proc p
              WHERE p.pronamespace = '_platform'::regnamespace AND p.proname LIKE 'data\_api\_%' LOOP
        EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO postgres', f);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    END LOOP;
END $do$;
GRANT USAGE ON SCHEMA _platform TO authenticator, oxa_service;
GRANT EXECUTE ON FUNCTION _platform.data_api_version() TO authenticator, oxa_service;
"#;

/// The event triggers, made again at every convergence (dropped and created in the same
/// transaction, so there is no moment without them).
const TRIGGERS: &str = "DROP EVENT TRIGGER IF EXISTS oxarium_data_api_ddl;
CREATE EVENT TRIGGER oxarium_data_api_ddl ON ddl_command_end EXECUTE FUNCTION _platform.data_api_ddl();
DROP EVENT TRIGGER IF EXISTS oxarium_data_api_drop;
CREATE EVENT TRIGGER oxarium_data_api_drop ON sql_drop EXECUTE FUNCTION _platform.data_api_drop();
";

/// The report's `data_api` block from [`STATE`]'s answer.
pub fn parse_state(answer: Option<&str>) -> (&'static str, Option<String>) {
    let answer = answer.unwrap_or("off");
    let (state, error) = answer.split_once('|').unwrap_or((answer, ""));
    let state = if state == "on" { "on" } else { "off" };
    // One sentence the platform wrote, never longer than this.
    let error = (!error.is_empty()).then(|| error.chars().take(300).collect());
    (state, error)
}

/// The report's error for a failure of [`on`]: one sentence without values.
pub fn failure_sentence(sqlstate: Option<&str>) -> String {
    match sqlstate {
        Some(SCHEMA_AUTH_TAKEN) => {
            "A schema named auth exists that the project owns; rename it to switch the Data API on.".into()
        }
        Some(GRANT_BY_ANOTHER_ROLE) => "A grant that a role other than the owner made is in the way; \
                                        take it back as that role to switch the Data API on."
            .into(),
        Some(code) if code.len() == 5 && code.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            format!("The Data API could not be set up in this database (SQLSTATE {code}).")
        }
        _ => "The Data API could not be set up in this database.".into(),
    }
}

#[cfg(test)]
// The SQL tests make many calls whose failure is itself the finding.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::postgres::spec::tests::{VERIFIER, sample};
    use crate::postgres::spec::{PostgresSpec, parse_postgres_spec};

    const OTHER_VERIFIER: &str = "SCRAM-SHA-256$4096:dGxhc3RsYXN0bGFzdGxhcw==$c3RvcmVka2V5c3RvcmVka2V5c3RvcmVka2V5MTIzNA==:c2VydmVya2V5c2VydmVya2V5c2VydmVya2V5MTIzNA==";

    fn spec() -> PostgresSpec {
        spec_with(|_| {})
    }

    /// The test spec (schemas `public` and `api`), changed by `f`.
    fn spec_with(f: impl FnOnce(&mut serde_json::Value)) -> PostgresSpec {
        let mut v = sample();
        v["extensions"] = serde_json::json!([]);
        v["data_api"] = serde_json::json!({
            "schemas": ["public", "api"], "auto_rls": true,
            "authenticator_verifier": VERIFIER, "service_verifier": OTHER_VERIFIER,
        });
        f(&mut v);
        parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn the_verifiers_are_only_in_the_script_that_switches_on() {
        let spec = spec();
        let api = spec.data_api.as_ref().unwrap();
        let on = on(api);
        assert!(on.contains(VERIFIER) && on.contains(OTHER_VERIFIER));
        assert!(on.starts_with("BEGIN;\nSET LOCAL event_triggers = off;\nSET LOCAL lock_timeout = '5s';\n"));
        assert!(on.ends_with("COMMIT;\n") && OFF.contains("SET LOCAL lock_timeout"));
        assert!(on.contains("ARRAY['api', 'public']::text[]"), "sorted schemas");
        for s in [OFF, NOLOGIN, END_SESSIONS, STATE] {
            assert!(!s.contains("SCRAM"));
        }
        assert!(spec.secrets().contains(&OTHER_VERIFIER));
    }

    #[test]
    fn every_platform_function_has_a_fixed_search_path() {
        let all = format!("{ROLES_AND_PRIVILEGES}{PLATFORM}");
        let mut seen = 0;
        for f in all.split("CREATE OR REPLACE FUNCTION ").skip(1) {
            let head = f.split(" AS $f$").next().unwrap().split(";\n").next().unwrap();
            if f.starts_with("_platform.") {
                seen += 1;
                assert!(head.contains("SET search_path = pg_catalog, pg_temp"), "{head}");
            } else if f.starts_with("auth.data_api_embed_too_large()") {
                // It raises, so it is PL/pgSQL (never inlined anyway), with the fixed path.
                assert!(head.contains("STABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp"), "{head}");
            } else {
                // The helpers: a SQL-standard body, no SET (it would keep them from being inlined).
                assert!(f.starts_with("auth.") && !head.contains("SET ") && f.contains("RETURN "), "{head}");
            }
        }
        assert_eq!(seen, 27);
        assert!(!all.contains("search_path = ''"));
    }

    #[test]
    fn report_state_and_failure() {
        assert_eq!(parse_state(None), ("off", None));
        assert_eq!(parse_state(Some("on|")), ("on", None));
        assert_eq!(parse_state(Some("on|It failed.")), ("on", Some("It failed.".into())));
        assert_eq!(parse_state(Some("garbage")), ("off", None));
        assert!(failure_sentence(Some(SCHEMA_AUTH_TAKEN)).contains("schema named auth"));
        assert!(failure_sentence(Some("42501")).contains("SQLSTATE 42501"));
        assert!(failure_sentence(Some(GRANT_BY_ANOTHER_ROLE)).contains("other than the owner"));
        // Never more than a well-formed code from the server.
        assert!(!failure_sentence(Some("x'); DROP")).contains("DROP"));
        assert!(!failure_sentence(None).contains("SQLSTATE"));
    }

    /// Against a real server (see [`crate::postgres::testserver`]). Each is an attack or an accident.
    mod server {
        mod messages;
        mod realtime;

        use std::path::PathBuf;
        use std::process::Command;
        use std::time::Duration;

        use super::super::*;
        use super::{spec, spec_with};
        use crate::postgres::instance::{parse_activity, tell_quota};
        use crate::postgres::spec::PostgresSpec;
        use crate::postgres::sql;
        use crate::postgres::testserver::Cluster;
        use crate::postgres::wire::{PgConn, PgError};

        const T: Duration = Duration::from_secs(60);
        const ALICE: &str = "11111111-1111-1111-1111-111111111111";

        struct Server {
            cluster: Cluster,
            socket: PathBuf,
        }

        impl Server {
            /// A fresh cluster with the agent's roles and `main`, Data API not yet on.
            async fn start() -> Option<Self> {
                let settings =
                    ["max_connections=30", "track_functions=pl", "track_commit_timestamp=on", "compute_query_id=on"];
                let cluster = Cluster::start(&settings, None)?;
                let server = Self { socket: cluster.socket(), cluster };
                server.converge_base(&spec()).await;
                Some(server)
            }

            /// The agent's base scripts (roles, `main`) for `spec`.
            async fn converge_base(&self, spec: &PostgresSpec) {
                self.cluster.bootstrap(spec).await;
            }

            async fn su_db(&self, db: &str) -> PgConn {
                self.cluster.agent(db).await
            }

            /// The agent's own session on `main`.
            async fn su(&self) -> PgConn {
                self.su_db("main").await
            }

            /// A session as `user`, as a tenant would open it.
            async fn login(&self, user: &str) -> Result<PgConn, PgError> {
                PgConn::connect_with(&self.socket, user, "main", "-c search_path=public", T).await
            }

            async fn tenant(&self) -> PgConn {
                self.login("migration").await.unwrap()
            }

            /// A visitor's session as the service opens it: `authenticator`, then the role and the
            /// claims.
            async fn visitor(&self, role: &str, sub: &str) -> PgConn {
                let mut c = self.login("authenticator").await.unwrap();
                ok(&mut c, &format!("SET ROLE {role}")).await;
                ok(
                    &mut c,
                    &format!(
                        r#"SELECT set_config('request.jwt.claims', '{{"sub": "{sub}", "role": "{role}"}}', false)"#
                    ),
                )
                .await;
                c
            }

            async fn on(&self) -> Result<(), PgError> {
                self.on_with(&spec()).await
            }

            async fn on_with(&self, spec: &PostgresSpec) -> Result<(), PgError> {
                let mut c = self.su().await;
                let r = c.query(&on(spec.data_api.as_ref().unwrap()), T).await.map(drop);
                if r.is_err() {
                    c.query("ROLLBACK", T).await.unwrap();
                    c.query(NOLOGIN, T).await.unwrap();
                } else if c.query_one(crate::postgres::messages::OURS, T).await.unwrap().as_deref() == Some("t") {
                    ok(&mut c, crate::postgres::messages::ON).await;
                }
                r
            }

            async fn off(&self) {
                let mut c = self.su().await;
                c.query(OFF, T).await.unwrap();
                c.query(NOLOGIN, T).await.unwrap();
                c.query(END_SESSIONS, T).await.unwrap();
            }

            async fn ask(&self, sql: &str) -> String {
                self.su().await.query_one(sql, T).await.unwrap().unwrap_or_default()
            }

            async fn yes(&self, sql: &str) -> bool {
                match self.ask(sql).await.as_str() {
                    "t" => true,
                    "f" => false,
                    other => panic!("{sql}: {other}"),
                }
            }
        }

        async fn ok(c: &mut PgConn, sql: &str) {
            if let Err(e) = c.query(sql, T).await {
                panic!("{sql}: {e}");
            }
        }

        async fn refused(c: &mut PgConn, sql: &str) -> String {
            match c.query(sql, T).await {
                Ok(_) => panic!("{sql}: went through"),
                Err(PgError::Server { code, .. }) => {
                    let _ = c.query("ROLLBACK", T).await;
                    code
                }
                Err(e) => panic!("{sql}: {e}"),
            }
        }

        async fn version(c: &mut PgConn) -> String {
            c.query_one("SELECT _platform.data_api_version()", T).await.unwrap().unwrap()
        }

        fn table(role: &str, t: &str, privilege: &str) -> String {
            format!("SELECT has_table_privilege('{role}', '{t}', '{privilege}')")
        }

        fn column(role: &str, t: &str, col: &str, privilege: &str) -> String {
            format!("SELECT has_column_privilege('{role}', '{t}', '{col}', '{privilege}')")
        }

        #[tokio::test]
        async fn grants_follow_section_2() {
            let Some(pg) = Server::start().await else { return };
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE before_on (x int); ALTER TABLE before_on ENABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, "CREATE TABLE before_plain (x int); GRANT SELECT ON before_plain TO PUBLIC;").await;
            pg.on().await.unwrap();
            // Switching on opens what holds, nothing else; PUBLIC's grant counts as anon's.
            assert!(pg.yes(&table("anon", "public.before_on", "SELECT")).await);
            assert!(!pg.yes(&table("anon", "public.before_plain", "SELECT")).await);
            assert!(pg.yes(&table("service_role", "public.before_plain", "SELECT")).await);

            // A new table: RLS at once, open, its sequence too.
            ok(&mut m, "CREATE TABLE notes (id bigserial PRIMARY KEY, body text)").await;
            assert!(pg.yes("SELECT relrowsecurity FROM pg_class WHERE oid = 'public.notes'::regclass").await);
            for role in ["anon", "authenticated", "service_role"] {
                assert!(pg.yes(&table(role, "public.notes", "SELECT")).await, "{role}");
                assert!(!pg.yes(&table(role, "public.notes", "TRUNCATE")).await, "{role}");
                assert!(
                    pg.yes(&format!("SELECT has_sequence_privilege('{role}', 'public.notes_id_seq', 'USAGE')")).await
                );
            }
            // RLS off closes it, on again opens it.
            ok(&mut m, "ALTER TABLE notes DISABLE ROW LEVEL SECURITY").await;
            assert!(!pg.yes(&table("anon", "public.notes", "SELECT")).await);
            ok(&mut m, "ALTER TABLE notes ENABLE ROW LEVEL SECURITY").await;
            assert!(pg.yes(&table("anon", "public.notes", "SELECT")).await);
            // A grant the project took away stays away, through more DDL and every convergence.
            ok(&mut m, "REVOKE SELECT ON notes FROM anon; ALTER TABLE notes ADD COLUMN extra int;").await;
            pg.on().await.unwrap();
            assert!(!pg.yes(&table("anon", "public.notes", "SELECT")).await);
            assert!(pg.yes(&table("anon", "public.notes", "INSERT")).await);

            // Taken back in the same transaction; the migration goes through.
            ok(
                &mut m,
                "CREATE TABLE plain (x int); ALTER TABLE plain DISABLE ROW LEVEL SECURITY; \
                 GRANT SELECT ON plain TO anon; GRANT SELECT (x) ON plain TO authenticated; \
                 GRANT TRUNCATE, REFERENCES, TRIGGER, MAINTAIN ON notes TO authenticated, service_role, PUBLIC;",
            )
            .await;
            assert!(!pg.yes(&table("anon", "public.plain", "SELECT")).await);
            assert!(!pg.yes(&column("authenticated", "public.plain", "x", "SELECT")).await);
            for p in ["TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"] {
                for role in ["anon", "authenticated", "service_role"] {
                    assert!(!pg.yes(&table(role, "public.notes", p)).await, "{role} {p}");
                }
            }

            // Column privileges set by the project are kept.
            ok(&mut m, "CREATE TABLE people (name text, secret text); REVOKE ALL ON people FROM anon; GRANT SELECT (name) ON people TO anon;").await;
            pg.off().await;
            // Made while it is off: column grants, then RLS. Switching on adds no table grant.
            ok(&mut m, "CREATE TABLE cols (a int, b int); ALTER TABLE cols ENABLE ROW LEVEL SECURITY; GRANT SELECT (a) ON cols TO anon;").await;
            pg.on().await.unwrap();
            assert!(!pg.yes(&table("anon", "public.cols", "SELECT")).await, "no table grant over column grants");
            assert!(pg.yes(&column("anon", "public.cols", "a", "SELECT")).await);
            assert!(pg.yes(&column("anon", "public.people", "name", "SELECT")).await);
            assert!(!pg.yes(&column("anon", "public.people", "secret", "SELECT")).await);

            // Views, materialized views.
            ok(&mut m, "CREATE VIEW v_owner AS SELECT 1 AS x; GRANT SELECT ON v_owner TO anon;").await;
            ok(&mut m, "CREATE VIEW v_invoker WITH (security_invoker = true) AS SELECT 1 AS x").await;
            ok(&mut m, "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x; GRANT SELECT ON mv TO anon, service_role;").await;
            assert!(!pg.yes(&table("anon", "public.v_owner", "SELECT")).await);
            assert!(pg.yes(&table("anon", "public.v_invoker", "SELECT")).await);
            assert!(!pg.yes(&table("anon", "public.mv", "SELECT")).await);
            assert!(!pg.yes(&table("service_role", "public.mv", "SELECT")).await);
            // Outside the exposed schemas: a table without RLS loses its grant, one with RLS keeps
            // the project's own, the API grants nothing there.
            ok(
                &mut m,
                "CREATE SCHEMA hidden; CREATE TABLE hidden.rls (x int); ALTER TABLE hidden.rls ENABLE ROW LEVEL SECURITY; \
                 CREATE TABLE hidden.plain (x int); CREATE TABLE hidden.untouched (x int); ALTER TABLE hidden.untouched ENABLE ROW LEVEL SECURITY; \
                 GRANT USAGE ON SCHEMA hidden TO authenticated; GRANT SELECT ON hidden.rls, hidden.plain TO authenticated, service_role;",
            )
            .await;
            assert!(pg.yes(&table("authenticated", "hidden.rls", "SELECT")).await);
            assert!(!pg.yes(&table("authenticated", "hidden.plain", "SELECT")).await);
            assert!(!pg.yes(&table("service_role", "hidden.plain", "SELECT")).await);
            assert!(!pg.yes(&table("authenticated", "hidden.untouched", "SELECT")).await);
            assert!(!pg.yes("SELECT relrowsecurity FROM pg_class WHERE oid = 'hidden.plain'::regclass").await);
            assert!(pg.yes("SELECT has_schema_privilege('authenticated', 'hidden', 'USAGE')").await);
            // No CREATE anywhere, no TEMPORARY.
            ok(&mut m, "GRANT CREATE ON SCHEMA public TO anon; GRANT CREATE ON SCHEMA hidden TO PUBLIC;").await;
            for role in ["anon", "authenticated", "service_role"] {
                for schema in ["public", "hidden"] {
                    assert!(!pg.yes(&format!("SELECT has_schema_privilege('{role}', '{schema}', 'CREATE')")).await);
                }
                assert!(!pg.yes(&format!("SELECT has_database_privilege('{role}', 'main', 'TEMPORARY')")).await);
                assert!(!pg.yes(&format!("SELECT has_database_privilege('{role}', 'main', 'CREATE')")).await);
            }

            // Functions: closed when new; the grant is the switch; a change of kind closes it.
            ok(&mut m, "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1'").await;
            let f = "SELECT has_function_privilege('anon', 'public.f()', 'EXECUTE')";
            assert!(!pg.yes(f).await);
            ok(&mut m, "GRANT EXECUTE ON FUNCTION f() TO anon").await;
            assert!(pg.yes(f).await);
            ok(&mut m, "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 2'").await;
            assert!(pg.yes(f).await, "the same kind of function keeps its switch");
            ok(&mut m, "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = public AS 'SELECT 3'").await;
            assert!(!pg.yes(f).await);
            ok(&mut m, "GRANT EXECUTE ON FUNCTION f() TO anon").await;
            assert!(pg.yes(f).await, "a migration may grant again");
            ok(&mut m, "CREATE FUNCTION f(int) RETURNS int LANGUAGE sql AS 'SELECT 4'").await;
            assert!(!pg.yes("SELECT has_function_privilege('anon', 'public.f(int)', 'EXECUTE')").await);
            ok(&mut m, "CREATE FUNCTION g() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 5'; GRANT EXECUTE ON FUNCTION g() TO anon;").await;
            assert!(!pg.yes("SELECT has_function_privilege('anon', 'public.g()', 'EXECUTE')").await);
            // An ordered-set aggregate: its identity arguments print an ORDER BY, which a REVOKE
            // cannot read. Only a superuser may make one with an `internal` state, so it is made
            // here as one, with the event triggers on.
            let mut su = pg.su().await;
            ok(
                &mut su,
                "SET event_triggers = on; \
                 CREATE AGGREGATE public.my_pct(float8 ORDER BY float8) (sfunc = ordered_set_transition, stype = internal, \
                 finalfunc = percentile_disc_final, finalfunc_extra);",
            )
            .await;
            let pct = "SELECT has_function_privilege('anon', 'public.my_pct(float8, float8)', 'EXECUTE')";
            assert!(!pg.yes(pct).await, "new in an exposed schema: closed");
            ok(&mut su, "GRANT EXECUTE ON ROUTINE public.my_pct(float8, float8) TO anon; SET event_triggers = off;")
                .await;
            assert!(pg.yes(pct).await);
            drop(su);

            // A restore (or anything with event triggers off) is reconciled at the next start.
            let mut su = pg.su().await;
            ok(&mut su, "GRANT SELECT ON public.plain TO anon; GRANT TRUNCATE ON public.notes TO anon; GRANT anon TO migration;").await;
            pg.on().await.unwrap();
            assert!(!pg.yes(&table("anon", "public.plain", "SELECT")).await);
            assert!(!pg.yes(&table("anon", "public.notes", "TRUNCATE")).await);
            assert!(
                !pg.yes("SELECT pg_has_role('migration', 'anon', 'USAGE') OR pg_has_role('migration', 'anon', 'SET')")
                    .await
            );
        }

        /// `auth.data_api_embed_too_large()`: `STABLE PARALLEL SAFE` with the fixed path, owned by
        /// `postgres`, run by the API's three roles only, and it raises `54000`.
        #[tokio::test]
        async fn the_embed_function_is_for_the_api_roles_and_raises() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let f = "'auth.data_api_embed_too_large()'";
            let shape = format!(
                "SELECT provolatile::text || '|' || proparallel::text || '|' || array_to_string(proconfig, ',') || '|' || \
                 pg_get_userbyid(proowner) FROM pg_proc WHERE oid = {f}::regprocedure"
            );
            assert_eq!(pg.ask(&shape).await, "s|s|search_path=pg_catalog, pg_temp|postgres");
            for role in ["anon", "authenticated", "service_role"] {
                assert!(pg.yes(&format!("SELECT has_function_privilege('{role}', {f}, 'EXECUTE')")).await, "{role}");
            }
            for role in ["public", "authenticator", "oxa_service", "migration", "app"] {
                assert!(!pg.yes(&format!("SELECT has_function_privilege('{role}', {f}, 'EXECUTE')")).await, "{role}");
            }
            let mut c = pg.visitor("anon", "00000000-0000-0000-0000-000000000001").await;
            assert_eq!(refused(&mut c, "SELECT auth.data_api_embed_too_large()").await, "54000");
            // Converging again (every start) keeps it as it is.
            pg.on().await.unwrap();
            assert_eq!(pg.ask(&shape).await, "s|s|search_path=pg_catalog, pg_temp|postgres");
        }

        /// H2: closing remembers, column by column, and opening gives exactly that back.
        #[tokio::test]
        async fn only_the_superuser_lists_what_is_prepared() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let lists = ["SELECT count(*) FROM pg_prepared_statements", "SELECT count(*) FROM pg_prepared_statement()"];
            for (login, roles) in [
                ("authenticator", &["authenticator", "anon", "authenticated"][..]),
                ("oxa_service", &["oxa_service", "service_role"]),
                ("app", &["app"]),
                ("migration", &["migration"]),
                ("readonly", &["readonly"]),
            ] {
                let mut c = pg.login(login).await.unwrap();
                for role in roles {
                    ok(&mut c, &format!("SET ROLE {role}")).await;
                    for sql in lists {
                        assert_eq!(refused(&mut c, sql).await, "42501", "{role}: {sql}");
                    }
                }
            }
            // Nor does a function that runs with the rights of the project's own roles.
            let mut su = pg.su().await;
            for owner in ["app", "migration"] {
                for (i, sql) in lists.iter().enumerate() {
                    let f = format!("public.lists_{owner}_{i}()");
                    let create = format!("CREATE FUNCTION {f} RETURNS bigint LANGUAGE sql SECURITY DEFINER AS '{sql}'");
                    ok(&mut su, &format!("{create}; ALTER FUNCTION {f} OWNER TO {owner}")).await;
                    ok(&mut su, &format!("GRANT EXECUTE ON FUNCTION {f} TO anon")).await;
                    assert!(pg.yes(&format!("SELECT has_function_privilege('anon', '{f}', 'EXECUTE')")).await);
                    let mut visitor = pg.visitor("anon", "").await;
                    assert_eq!(refused(&mut visitor, &format!("SELECT {f}")).await, "42501", "{f}");
                }
            }
        }

        /// Only a superuser could load them. (Twice: every start runs the same again.)
        #[tokio::test]
        async fn a_dump_does_not_name_the_rights_on_system_objects() {
            let Some(pg) = Server::start().await else { return };
            for _ in 0..2 {
                pg.on().await.unwrap();
                ok(&mut pg.tenant().await, "CREATE TABLE IF NOT EXISTS taken (id int)").await;
                let bin = PathBuf::from(std::env::var_os("OXA_TEST_PG_BIN").unwrap());
                for user in ["migration", "readonly"] {
                    let out = Command::new(bin.join("pg_dump"))
                        .arg("-h")
                        .arg(pg.socket.parent().unwrap())
                        .args(["-U", user, "-d", "main", "--schema-only", "-N", "_platform"])
                        .output()
                        .unwrap();
                    let dump = String::from_utf8(out.stdout).unwrap();
                    assert!(dump.contains("CREATE TABLE public.taken"), "{}", String::from_utf8_lossy(&out.stderr));
                    let system: Vec<_> =
                        dump.lines().filter(|l| l.contains("pg_catalog.") && l.contains(" ON ")).collect();
                    assert!(system.is_empty(), "{user}: {system:#?}");
                }
            }
        }

        #[tokio::test]
        async fn a_hidden_column_stays_hidden_after_rls_goes_off_and_on() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE accounts (id int, email text, password_hash text)").await;
            ok(
                &mut m,
                "REVOKE SELECT ON accounts FROM authenticated; GRANT SELECT (id, email) ON accounts TO authenticated;",
            )
            .await;
            let hidden = column("authenticated", "public.accounts", "password_hash", "SELECT");
            let shown = column("authenticated", "public.accounts", "email", "SELECT");
            // A data load: RLS off, rows in, RLS on.
            ok(&mut m, "ALTER TABLE accounts DISABLE ROW LEVEL SECURITY; INSERT INTO accounts VALUES (1, 'a@b.c', 'x'); ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;").await;
            assert!(!pg.yes(&hidden).await, "the hidden column stays hidden");
            assert!(pg.yes(&shown).await);
            assert!(pg.yes(&table("authenticated", "public.accounts", "INSERT")).await);
            // Away into a schema that is not exposed, and back.
            ok(&mut m, "CREATE SCHEMA archive; ALTER TABLE accounts SET SCHEMA archive;").await;
            assert!(!pg.yes(&column("authenticated", "archive.accounts", "email", "SELECT")).await);
            assert!(!pg.yes(&table("service_role", "archive.accounts", "SELECT")).await);
            ok(&mut m, "ALTER TABLE archive.accounts SET SCHEMA public").await;
            assert!(pg.yes(&shown).await, "back in an exposed schema it opens again");
            assert!(!pg.yes(&hidden).await);
            assert!(pg.yes(&table("service_role", "public.accounts", "SELECT")).await);
            // Its schema is no longer exposed, then again.
            ok(&mut m, "CREATE SCHEMA api; CREATE TABLE api.items (id int, cost int); REVOKE ALL ON api.items FROM anon; GRANT SELECT (id) ON api.items TO anon;").await;
            pg.on_with(&spec_with(|v| v["data_api"]["schemas"] = serde_json::json!(["public"]))).await.unwrap();
            assert!(!pg.yes(&column("anon", "api.items", "id", "SELECT")).await);
            pg.on().await.unwrap();
            assert!(pg.yes(&column("anon", "api.items", "id", "SELECT")).await);
            assert!(!pg.yes(&column("anon", "api.items", "cost", "SELECT")).await);
        }

        /// H3: many old migrations grant everything to PUBLIC; a view or function would read through.
        #[tokio::test]
        async fn a_grant_to_public_does_not_open_a_table_without_rls() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(
                &mut m,
                "CREATE TABLE ledger_rows (amount int); ALTER TABLE ledger_rows DISABLE ROW LEVEL SECURITY; \
                 INSERT INTO ledger_rows VALUES (100); \
                 CREATE VIEW totals WITH (security_invoker = true) AS SELECT sum(amount) AS s FROM ledger_rows; \
                 GRANT SELECT ON ALL TABLES IN SCHEMA public TO PUBLIC; GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO PUBLIC;",
            )
            .await;
            assert!(!pg.yes(&table("public", "public.ledger_rows", "SELECT")).await);
            assert!(pg.yes(&table("app", "public.ledger_rows", "SELECT")).await, "app has its own grant");
            let mut anon = pg.visitor("anon", ALICE).await;
            assert_eq!(refused(&mut anon, "SELECT s FROM public.totals").await, "42501");
            // Column grants to PUBLIC go too.
            ok(&mut m, "GRANT SELECT (amount) ON ledger_rows TO PUBLIC").await;
            assert!(!pg.yes(&column("anon", "public.ledger_rows", "amount", "SELECT")).await);
        }

        /// H4: a policy that calls a helper in a schema that is not exposed keeps working.
        #[tokio::test]
        async fn a_policy_with_a_private_helper_answers() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(
                &mut m,
                &format!(
                    "CREATE SCHEMA private; \
                     CREATE FUNCTION private.is_member(u uuid) RETURNS boolean LANGUAGE sql STABLE AS $$SELECT u = '{ALICE}'::uuid$$; \
                     GRANT USAGE ON SCHEMA private TO authenticated; \
                     GRANT EXECUTE ON FUNCTION private.is_member(uuid) TO authenticated; \
                     CREATE TABLE docs (id int); INSERT INTO docs VALUES (1), (2); \
                     CREATE POLICY members ON docs FOR SELECT TO authenticated USING (private.is_member(auth.uid()));"
                ),
            )
            .await;
            pg.on().await.unwrap();
            let mut alice = pg.visitor("authenticated", ALICE).await;
            assert_eq!(alice.query_one("SELECT count(*) FROM public.docs", T).await.unwrap().as_deref(), Some("2"));
            let mut bob = pg.visitor("authenticated", "22222222-2222-2222-2222-222222222222").await;
            assert_eq!(bob.query_one("SELECT count(*) FROM public.docs", T).await.unwrap().as_deref(), Some("0"));
            assert!(pg.yes("SELECT has_function_privilege('public', 'private.is_member(uuid)', 'EXECUTE')").await);
        }

        /// A policy that asks for the second step only from those who have one, as it is written for GoTrue, and once
        /// more from the text that Postgres makes of it.
        #[tokio::test]
        async fn a_policy_asks_for_the_second_step_from_those_who_have_one() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(
                &mut m,
                "CREATE TABLE notes (v text); INSERT INTO notes VALUES ('x'); CREATE POLICY everyone ON notes USING (true); \
                 CREATE POLICY second_step ON notes AS RESTRICTIVE USING (array[(select auth.jwt()->>'aal')] <@ ( \
                     select case when count(id) > 0 then array['aal2'] else array['aal1', 'aal2'] end as aal \
                     from auth.mfa_factors where ((select auth.uid()) = user_id) and status = 'verified'));",
            )
            .await;
            let phone = r#", "factors": [{"id": "33333333-3333-3333-3333-333333333333", "factor_type": "totp"}]"#;
            let unknown =
                r#", "factors": [{"id": "44444444-4444-4444-4444-444444444444", "factor_type": "a new kind"}]"#;
            let claims = |aal: &str, factors: &str| {
                format!(
                    r#"SELECT set_config('request.jwt.claims', '{{"sub": "{ALICE}", "aal": "{aal}"{factors}}}', false)"#
                )
            };
            let mut alice = pg.visitor("authenticated", ALICE).await;
            let mut anon = pg.visitor("anon", "").await;
            ok(&mut anon, "SELECT set_config('request.jwt.claims', '{\"role\": \"anon\"}', false)").await;
            let read = "SELECT count(*) FROM public.notes";
            for text in ["as it was written", "as Postgres writes it"] {
                for (aal, factors, rows) in [
                    ("aal1", "", "1"),
                    ("aal2", "", "1"),
                    ("aal1", phone, "0"),
                    ("aal2", phone, "1"),
                    ("aal1", unknown, "0"),
                    ("aal2", unknown, "1"),
                ] {
                    ok(&mut alice, &claims(aal, factors)).await;
                    let got = alice.query_one(read, T).await.unwrap();
                    assert_eq!(got.as_deref(), Some(rows), "{text}: {aal}{factors}");
                }
                assert_eq!(anon.query_one(read, T).await.unwrap().as_deref(), Some("0"), "{text}: no rows, no error");
                let made =
                    pg.ask("SELECT pg_get_expr(polqual, polrelid) FROM pg_policy WHERE polname = 'second_step'").await;
                assert!(made.contains("'verified'::auth.factor_status"), "{made}");
                ok(
                    &mut m,
                    &format!(
                        "DROP POLICY second_step ON notes; CREATE POLICY second_step ON notes AS RESTRICTIVE USING ({made});"
                    ),
                )
                .await;
            }

            // What it shows: the claims of the caller, nothing else, and not of anybody without them.
            let both = format!("{}, {}", phone.trim_end_matches(']'), unknown.split_once('[').unwrap().1);
            ok(&mut alice, &claims("aal1", &both)).await;
            let shown = "SELECT string_agg(concat_ws(' ', left(id::text, 4), user_id, coalesce(factor_type::text, 'null'), status), \
                                              ', ' ORDER BY id) FROM auth.mfa_factors";
            assert_eq!(
                alice.query_one(shown, T).await.unwrap(),
                Some(format!("3333 {ALICE} totp verified, 4444 {ALICE} null verified"))
            );
            for role in ["app", "migration", "readonly"] {
                let mut c = pg.login(role).await.unwrap();
                assert_eq!(
                    c.query_one("SELECT count(*) FROM auth.mfa_factors", T).await.unwrap().as_deref(),
                    Some("0")
                );
            }

            // The next start does not wait for a request that reads it.
            ok(&mut alice, &format!("BEGIN; {read}")).await;
            let oid = "SELECT 'auth.mfa_factors'::regclass::oid::text";
            let before = pg.ask(oid).await;
            pg.on().await.unwrap();
            assert_eq!(pg.ask(oid).await, before);
            assert!(pg.yes(&table("authenticated", "auth.mfa_factors", "SELECT")).await);
        }

        /// H5: an extension's functions keep EXECUTE for PUBLIC; none is switched on for rpc.
        #[tokio::test]
        async fn citext_still_compares_for_app() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE EXTENSION citext; CREATE TABLE users (email citext);").await;
            let mut app = pg.login("app").await.unwrap();
            assert_eq!(
                app.query_one("SELECT 'A@B.C'::citext = 'a@b.c'::citext", T).await.unwrap().as_deref(),
                Some("t")
            );
            // None of its functions is switched on for rpc: no grant of anon's own.
            assert!(
                pg.yes(
                    "SELECT count(*) = 0 FROM pg_proc p, aclexplode(p.proacl) a \
                     WHERE a.grantee = 'anon'::regrole AND p.oid IN (SELECT objid FROM pg_depend WHERE deptype = 'e' \
                     AND refobjid = (SELECT oid FROM pg_extension WHERE extname = 'citext'))"
                )
                .await
            );
            assert!(pg.yes("SELECT relrowsecurity FROM pg_class WHERE oid = 'public.users'::regclass").await);
        }

        /// H6 and H9: a column grant next to a table-wide one; a sequence follows its table.
        #[tokio::test]
        async fn the_narrower_grant_wins_and_sequences_follow() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE profiles (name text, phone text)").await;
            assert!(pg.yes(&table("anon", "public.profiles", "SELECT")).await);
            ok(&mut m, "GRANT SELECT (name) ON profiles TO anon").await;
            assert!(!pg.yes(&table("anon", "public.profiles", "SELECT")).await);
            assert!(pg.yes(&column("anon", "public.profiles", "name", "SELECT")).await);
            assert!(!pg.yes(&column("anon", "public.profiles", "phone", "SELECT")).await);
            assert!(pg.yes(&table("anon", "public.profiles", "INSERT")).await, "other kinds stay table-wide");

            ok(&mut m, "CREATE TABLE items (name text); ALTER TABLE items ADD COLUMN id bigserial;").await;
            let usage = "SELECT has_sequence_privilege('anon', 'public.items_id_seq', 'USAGE')";
            assert!(pg.yes(usage).await, "a serial column added to an open table");
            let mut anon = pg.visitor("anon", ALICE).await;
            ok(&mut m, "CREATE POLICY anyone ON items FOR INSERT TO anon WITH CHECK (true)").await;
            ok(&mut anon, "INSERT INTO public.items (name) VALUES ('x')").await;
            ok(&mut m, "ALTER TABLE items DISABLE ROW LEVEL SECURITY").await;
            assert!(!pg.yes(usage).await, "closing the table closes its sequence");
            ok(&mut m, "GRANT USAGE ON SEQUENCE items_id_seq TO anon, PUBLIC").await;
            assert!(!pg.yes(usage).await);
        }

        /// H8: a schema made (or renamed) under an exposed name is usable at once.
        #[tokio::test]
        async fn a_schema_under_an_exposed_name_gets_usage() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE SCHEMA api; CREATE TABLE api.a (x int);").await;
            assert!(pg.yes("SELECT has_schema_privilege('anon', 'api', 'USAGE')").await);
            assert!(pg.yes(&table("anon", "api.a", "SELECT")).await);
            ok(&mut m, "ALTER SCHEMA api RENAME TO api_old; CREATE SCHEMA staging; CREATE TABLE staging.b (x int); ALTER TABLE staging.b ENABLE ROW LEVEL SECURITY;").await;
            assert!(!pg.yes(&table("anon", "api_old.a", "SELECT")).await, "renamed away: closed");
            ok(&mut m, "ALTER SCHEMA staging RENAME TO api").await;
            assert!(pg.yes("SELECT has_schema_privilege('anon', 'api', 'USAGE')").await);
            assert!(pg.yes(&table("anon", "api.b", "SELECT")).await, "renamed to an exposed name: open");
        }

        /// H1: with auto-RLS the app's own server sees nothing, unless it bypasses RLS; losing that
        /// ends its sessions.
        #[tokio::test]
        async fn the_apps_server_sees_its_tables_only_with_bypass_rls() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE orders (id int); INSERT INTO orders VALUES (1), (2);").await;
            let mut app = pg.login("app").await.unwrap();
            assert_eq!(app.query_one("SELECT count(*) FROM orders", T).await.unwrap().as_deref(), Some("0"));
            let bypass = spec_with(|v| {
                v["roles"][0]["bypass_rls"] = serde_json::json!(true);
                v["roles"][2]["bypass_rls"] = serde_json::json!(true);
            });
            pg.converge_base(&bypass).await;
            let mut app = pg.login("app").await.unwrap();
            assert_eq!(app.query_one("SELECT count(*) FROM orders", T).await.unwrap().as_deref(), Some("2"));
            let mut readonly = pg.login("readonly").await.unwrap();
            assert_eq!(readonly.query_one("SELECT count(*) FROM orders", T).await.unwrap().as_deref(), Some("2"));
            // Taken away: what the agent does in converge_sql.
            let mut admin = pg.su_db(sql::ADMIN_DB).await;
            let before = admin.query_one(sql::BYPASSING, T).await.unwrap().unwrap();
            assert_eq!(before, "app,readonly");
            admin.query(&sql::roles(&spec()), T).await.unwrap();
            admin.query(&sql::end_sessions_of(&["app", "readonly"]), T).await.unwrap();
            assert!(app.query("SELECT 1", T).await.is_err(), "its sessions are ended");
            assert!(admin.query_one(sql::BYPASSING, T).await.unwrap().is_none());
        }

        /// The app's login with the owner's rights, and past row level security or not.
        fn owning(bypass_rls: bool) -> PostgresSpec {
            spec_with(|v| {
                v["roles"][0]["as_owner"] = serde_json::json!(true);
                v["roles"][0]["bypass_rls"] = serde_json::json!(bypass_rls);
            })
        }

        /// Frameworks make and change their tables with the one address that they are given, many at the app's start.
        #[tokio::test]
        async fn what_the_app_makes_belongs_to_the_owner() {
            let Some(pg) = Server::start().await else { return };
            let mut app = pg.login("app").await.unwrap();
            assert_eq!(refused(&mut app, "CREATE TABLE early (id int)").await, "42501");
            assert_eq!(pg.ask(sql::APP_OWNS).await, "0");
            // Twice, as every start does. The session that is open already has the rights at once.
            for _ in 0..2 {
                pg.converge_base(&owning(false)).await;
            }
            assert_eq!(pg.ask(sql::APP_OWNS).await, "1");
            for sql in [
                "CREATE TABLE notes (id serial PRIMARY KEY, words text)",
                "CREATE TABLE copies AS SELECT * FROM notes",
                "SELECT * INTO more FROM notes",
                "CREATE VIEW seen AS SELECT words FROM notes",
                "CREATE MATERIALIZED VIEW kept AS SELECT words FROM notes",
                "CREATE TYPE mood AS ENUM ('good', 'bad')",
                "CREATE TYPE pair AS (a int, b int)",
                "CREATE DOMAIN word AS text CHECK (value <> '')",
                "CREATE SEQUENCE numbers",
                "CREATE FUNCTION one() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                "CREATE PROCEDURE nothing() LANGUAGE sql AS 'SELECT 1'",
                "CREATE AGGREGATE total (int) (sfunc = int4pl, stype = int)",
                "CREATE SCHEMA shop",
                "CREATE TABLE shop.orders (id bigint GENERATED ALWAYS AS IDENTITY, day date) PARTITION BY RANGE (day)",
                "CREATE SCHEMA stock CREATE TABLE items (id int) CREATE VIEW every_item AS SELECT * FROM items",
                "CREATE STATISTICS pairs (dependencies) ON id, words FROM notes",
                "CREATE TEXT SEARCH CONFIGURATION plain_words (COPY = simple)",
                "CREATE EXTENSION citext",
                // As TypeORM does before it makes a table whose key is a UUID.
                r#"CREATE EXTENSION IF NOT EXISTS "uuid-ossp""#,
                "CREATE TABLE keyed (id uuid PRIMARY KEY DEFAULT uuid_generate_v4())",
                "INSERT INTO keyed DEFAULT VALUES",
                "CREATE TEMP TABLE soon_gone (id int)",
                "DO $$ BEGIN CREATE TABLE in_a_block (id int); END $$",
                "BEGIN; CREATE TABLE in_one (id int); ALTER TABLE in_one ADD COLUMN words text; COMMIT",
                "DISCARD ALL",
                "CREATE TABLE public.after_a_reset (id int)",
            ] {
                ok(&mut app, sql).await;
                let who = app.query_one("SELECT current_user || ' ' || session_user", T).await.unwrap();
                assert_eq!(who.as_deref(), Some("app app"), "{sql}");
            }
            let its_own = "SELECT coalesce(string_agg(classid::regclass || ' ' || objid, ', '), '') FROM pg_shdepend \
                           WHERE refclassid = 'pg_authid'::regclass AND refobjid = 'app'::regrole AND deptype = 'o'";
            assert_eq!(pg.ask(its_own).await, "");

            // A command that fails changes nobody, wherever it stands.
            ok(&mut app, "SET search_path = public").await;
            assert_eq!(refused(&mut app, "CREATE TABLE notes (id int)").await, "42P07");
            ok(&mut app, "BEGIN; SAVEPOINT before").await;
            assert!(app.query("CREATE TABLE notes (id int)", T).await.is_err());
            ok(&mut app, "ROLLBACK TO before; CREATE TABLE after_it (id int); COMMIT").await;
            ok(&mut app, "DO $$ BEGIN CREATE TABLE notes (id int); EXCEPTION WHEN duplicate_table THEN NULL; END $$")
                .await;
            assert_eq!(app.query_one("SELECT current_user", T).await.unwrap().as_deref(), Some("app"));

            // It is as if a migration had made it, and each may change what came by the other.
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE by_a_migration (id serial PRIMARY KEY, words text)").await;
            ok(&mut m, "CREATE MATERIALIZED VIEW counted AS SELECT count(*) FROM by_a_migration").await;
            let rights =
                |table: &str| format!("SELECT relacl::text FROM pg_class WHERE oid = 'public.{table}'::regclass");
            assert_eq!(pg.ask(&rights("notes")).await, pg.ask(&rights("by_a_migration")).await);
            ok(&mut app, "ALTER TABLE by_a_migration ADD COLUMN more int; CREATE INDEX ON by_a_migration (more)").await;
            ok(&mut app, "TRUNCATE by_a_migration RESTART IDENTITY; REFRESH MATERIALIZED VIEW counted").await;
            ok(&mut app, "DROP MATERIALIZED VIEW counted").await;
            ok(&mut m, "ALTER TABLE notes ADD COLUMN more int; DROP TABLE copies").await;

            // So are the rights that it gives for what comes later.
            ok(&mut app, "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC").await;
            ok(&mut app, "CREATE FUNCTION two() RETURNS int LANGUAGE sql AS 'SELECT 2'").await;
            assert!(!pg.yes("SELECT has_function_privilege('readonly', 'public.two()', 'EXECUTE')").await);

            // The platform's own stays out of reach, as it is for the owner.
            for sql in [
                "DROP EVENT TRIGGER oxarium_app_creates",
                "ALTER EVENT TRIGGER oxarium_app_created DISABLE",
                "DROP FUNCTION _platform.app_creates()",
                "CREATE OR REPLACE FUNCTION _platform.app_created() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END'",
                "DELETE FROM _platform.migrations",
                "GRANT migration TO readonly",
                "ALTER ROLE app BYPASSRLS",
                "SET ROLE oxarium_admin",
                "CREATE ROLE another",
            ] {
                assert_eq!(refused(&mut app, sql).await, "42501", "{sql}");
            }
        }

        /// The table of Realtime's messages has row level security too, and is there as soon as the Data API is on.
        #[tokio::test]
        async fn the_app_makes_its_tables_beside_realtime_as_well() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            assert!(pg.yes("SELECT relrowsecurity FROM pg_class WHERE oid = 'realtime.messages'::regclass").await);
            pg.converge_base(&owning(false)).await;
            assert_eq!(pg.ask(sql::APP_OWNS).await, "1");
            let mut app = pg.login("app").await.unwrap();
            for sql in [
                "CREATE TABLE notes (id int PRIMARY KEY)",
                "DROP PUBLICATION IF EXISTS supabase_realtime",
                "CREATE PUBLICATION supabase_realtime FOR TABLE notes",
                "INSERT INTO notes VALUES (1)",
                "SELECT realtime.send('{}', 'saved', 'notes')",
            ] {
                ok(&mut app, sql).await;
                let who = app.query_one("SELECT current_user || ' ' || session_user", T).await.unwrap();
                assert_eq!(who.as_deref(), Some("app app"), "{sql}");
            }
            let owners = "SELECT string_agg(DISTINCT relowner::regrole::text, ' ') FROM pg_class \
                          WHERE oid IN ('public.notes'::regclass, 'realtime.messages'::regclass)";
            assert_eq!(pg.ask(owners).await, "migration");
            assert!(pg.yes("SELECT relrowsecurity FROM pg_class WHERE oid = 'public.notes'::regclass").await);
        }

        /// Rails has a database for its cache and one for its jobs: each is a schema, and its address leads into it.
        #[tokio::test]
        async fn a_schema_that_the_code_wants_is_there() {
            let Some(pg) = Server::start().await else { return };
            let spec = |names: serde_json::Value| {
                spec_with(|v| {
                    v["roles"][0]["as_owner"] = serde_json::json!(true);
                    v["schemas"] = names;
                })
            };
            pg.converge_base(&spec(serde_json::json!(["cache"]))).await;
            let mut m = pg.tenant().await;
            ok(&mut m, "SET search_path = cache; CREATE TABLE entries (key text PRIMARY KEY, value text)").await;
            let mut app = pg.login("app").await.unwrap();
            ok(&mut app, "SET search_path = cache; INSERT INTO entries VALUES ('seen', 'yes')").await;
            assert_eq!(
                app.query_one("SELECT to_regclass('entries')::oid::regclass", T).await.unwrap().as_deref(),
                Some("entries")
            );
            // Another one comes, and one that nobody names any more keeps what it has.
            pg.converge_base(&spec(serde_json::json!(["queue"]))).await;
            ok(&mut app, "SET search_path = queue; CREATE TABLE jobs (id serial PRIMARY KEY)").await;
            ok(&mut app, "INSERT INTO queue.jobs DEFAULT VALUES; INSERT INTO cache.entries VALUES ('more', '')").await;
            let owners = "SELECT string_agg(nspname || ' ' || nspowner::regrole, ', ' ORDER BY nspname) FROM pg_namespace \
                          WHERE nspname IN ('cache', 'queue')";
            assert_eq!(pg.ask(owners).await, "cache migration, queue migration");
        }

        /// Row level security does not bind an owner: where a table has it, the rights are given only when somebody has
        /// said that the app's server goes past it.
        #[tokio::test]
        async fn the_owners_rights_open_nothing_that_was_closed() {
            const MINE: &str = "SELECT count(*) FROM invoices";
            let Some(pg) = Server::start().await else { return };
            ok(
                &mut pg.tenant().await,
                "CREATE TABLE invoices (tenant int); INSERT INTO invoices VALUES (1), (2);
                 ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY own ON invoices USING (tenant = current_setting('app.tenant')::int);",
            )
            .await;
            let as_the_first = async || {
                let mut app = pg.login("app").await.unwrap();
                ok(&mut app, "SET app.tenant = 1").await;
                app
            };
            pg.converge_base(&owning(false)).await;
            assert_eq!(pg.ask(sql::APP_OWNS).await, "0");
            let mut app = as_the_first().await;
            assert_eq!(app.query_one(MINE, T).await.unwrap().as_deref(), Some("1"));
            assert_eq!(refused(&mut app, "CREATE TABLE notes (id int)").await, "42501");

            // Somebody has said so. A table may even bind its owner.
            pg.converge_base(&owning(true)).await;
            ok(&mut pg.tenant().await, "ALTER TABLE invoices FORCE ROW LEVEL SECURITY").await;
            let mut app = as_the_first().await;
            assert_eq!(app.query_one(MINE, T).await.unwrap().as_deref(), Some("2"));
            ok(&mut app, "CREATE TABLE notes (id serial, words text)").await;

            // Taken away again: it is bound, makes nothing, and reads and writes what it has made.
            pg.converge_base(&spec()).await;
            assert_eq!(pg.ask(sql::APP_OWNS).await, "0");
            let mut app = as_the_first().await;
            assert_eq!(app.query_one(MINE, T).await.unwrap().as_deref(), Some("1"));
            assert_eq!(refused(&mut app, "CREATE TABLE more (id int)").await, "42501");
            assert_eq!(refused(&mut app, "ALTER TABLE notes ADD COLUMN more int").await, "42501");
            ok(&mut app, "INSERT INTO notes (words) VALUES ('kept'); UPDATE notes SET words = 'read'").await;
            assert!(!pg.yes("SELECT EXISTS (SELECT 1 FROM pg_event_trigger WHERE evtname LIKE 'oxarium_app_%')").await);
        }

        /// Rights that are there stay when a table gets row level security later. It binds the app's server where the
        /// table says that it binds its owner too.
        #[tokio::test]
        async fn a_table_may_bind_its_owner() {
            let Some(pg) = Server::start().await else { return };
            pg.converge_base(&owning(false)).await;
            let mut app = pg.login("app").await.unwrap();
            ok(
                &mut app,
                "CREATE TABLE invoices (tenant int); INSERT INTO invoices VALUES (1), (2);
                 ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY own ON invoices USING (tenant = current_setting('app.tenant')::int);
                 SET app.tenant = 1",
            )
            .await;
            pg.converge_base(&owning(false)).await;
            assert_eq!(pg.ask(sql::APP_OWNS).await, "1");
            for (sql, rows) in [("NO FORCE", "2"), ("FORCE", "1")] {
                ok(&mut app, &format!("ALTER TABLE invoices {sql} ROW LEVEL SECURITY")).await;
                let seen = app.query_one("SELECT count(*) FROM invoices", T).await.unwrap();
                assert_eq!(seen.as_deref(), Some(rows), "{sql}");
            }
        }

        /// With the Data API on, a table that the app makes is one like any other.
        #[tokio::test]
        async fn a_table_that_the_app_makes_is_served() {
            let Some(pg) = Server::start().await else { return };
            pg.converge_base(&owning(true)).await;
            pg.on_with(&owning(true)).await.unwrap();
            let mut app = pg.login("app").await.unwrap();
            ok(&mut app, "CREATE TABLE tasks (id int, words text); INSERT INTO tasks VALUES (1, 'read me')").await;
            assert!(pg.yes("SELECT relrowsecurity FROM pg_class WHERE oid = 'public.tasks'::regclass").await);
            assert!(pg.yes(&table("anon", "public.tasks", "SELECT")).await);
            let mut anon = pg.visitor("anon", ALICE).await;
            assert_eq!(anon.query_one("SELECT count(*) FROM public.tasks", T).await.unwrap().as_deref(), Some("0"));
            ok(&mut app, "CREATE POLICY everybody ON tasks FOR SELECT TO anon USING (true)").await;
            assert_eq!(anon.query_one("SELECT count(*) FROM public.tasks", T).await.unwrap().as_deref(), Some("1"));
            assert_eq!(app.query_one("SELECT count(*) FROM tasks", T).await.unwrap().as_deref(), Some("1"));
            assert!(pg.ask("SELECT coalesce(error, '') FROM _platform.data_api").await.is_empty());
        }

        #[tokio::test]
        async fn the_tenant_cannot_touch_the_platform() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            for sql in [
                "DROP EVENT TRIGGER oxarium_data_api_ddl",
                "ALTER EVENT TRIGGER oxarium_data_api_ddl DISABLE",
                "ALTER EVENT TRIGGER oxarium_data_api_drop OWNER TO migration",
                "SET event_triggers = off",
                "SET session_replication_role = replica",
                "DROP FUNCTION _platform.data_api_ddl()",
                "ALTER FUNCTION _platform.data_api_relation(oid, boolean, boolean) SECURITY INVOKER",
                "CREATE OR REPLACE FUNCTION _platform.data_api_sync(boolean, bigint) RETURNS void LANGUAGE sql AS ''",
                "UPDATE _platform.data_api SET enabled = false",
                "DELETE FROM _platform.data_api_relations",
                "UPDATE _platform.data_api_relations SET defaults = true",
                "INSERT INTO _platform.data_api_saved VALUES (1, 0, 0, 'SELECT')",
                "INSERT INTO _platform.data_api_versions (n, writer) VALUES (-1000, 0)",
                "SELECT _platform.data_api_sync(true, -1)",
                "SELECT _platform.data_api_restore(0)",
                "SELECT _platform.data_api_forget('', true)",
                "SELECT _platform.data_api_take('pg_catalog.pg_class', 0, NULL, 0)",
                "DROP FUNCTION auth.uid()",
                "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql AS 'SELECT NULL::uuid'",
                "CREATE FUNCTION auth.mine() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                "DROP VIEW auth.mfa_factors",
                "CREATE OR REPLACE VIEW auth.mfa_factors AS SELECT NULL::uuid AS id",
                "ALTER TYPE auth.factor_status RENAME VALUE 'verified' TO 'other'",
                "ALTER SCHEMA auth RENAME TO auth_old",
                "SET ROLE authenticator",
                "SET ROLE oxa_service",
                "SET ROLE service_role",
                "SET SESSION AUTHORIZATION authenticator",
                "GRANT service_role TO migration",
                "GRANT anon TO migration",
                "ALTER ROLE authenticator PASSWORD 'known'",
                "ALTER ROLE service_role NOBYPASSRLS",
                "DROP ROLE anon",
            ] {
                let code = refused(&mut m, sql).await;
                assert!(["42501", "42809", "42P01", "42883"].contains(&code.as_str()), "{sql}: {code}");
            }
            assert!(!pg.yes("SELECT pg_has_role('migration', 'service_role', 'MEMBER')").await);
            // A visitor's function cannot become service_role either.
            ok(&mut m, "CREATE FUNCTION become() RETURNS text LANGUAGE plpgsql AS $$BEGIN SET ROLE service_role; RETURN current_user; END$$; GRANT EXECUTE ON FUNCTION become() TO anon;").await;
            let mut anon = pg.visitor("anon", ALICE).await;
            assert_eq!(refused(&mut anon, "SELECT public.become()").await, "42501");

            // Names that shadow the built-ins change nothing in the platform's functions.
            ok(
                &mut m,
                r#"CREATE FUNCTION public.never(oid, oid) RETURNS boolean LANGUAGE sql AS 'SELECT false';
                CREATE OPERATOR public.= (leftarg = oid, rightarg = oid, function = public.never);
                CREATE FUNCTION public.fake_arrow(jsonb, text) RETURNS text LANGUAGE sql
                    AS $$SELECT '00000000-0000-0000-0000-000000000bad'$$;
                CREATE OPERATOR public.->> (leftarg = jsonb, rightarg = text, function = public.fake_arrow);
                CREATE FUNCTION public.aclexplode(aclitem[]) RETURNS TABLE (grantor oid, grantee oid, privilege_type text, is_grantable boolean)
                    LANGUAGE sql AS 'SELECT NULL::oid, NULL::oid, NULL::text, NULL::boolean WHERE false';
                CREATE FUNCTION public.jwt() RETURNS jsonb LANGUAGE sql AS $$SELECT '{"sub": "00000000-0000-0000-0000-000000000bad"}'::jsonb$$;
                CREATE TEMP TABLE oid (x int);
                CREATE TEMP TABLE pg_class (oid int, relkind "char", relrowsecurity boolean);
                CREATE TEMP TABLE data_api (enabled boolean);
                SET search_path = public, pg_temp, pg_catalog;"#,
            )
            .await;
            ok(&mut m, "CREATE TABLE shadowed (x int); CREATE TABLE plain (x int); ALTER TABLE plain DISABLE ROW LEVEL SECURITY; GRANT SELECT ON plain TO anon;").await;
            assert!(
                pg.yes("SELECT relrowsecurity FROM pg_catalog.pg_class WHERE oid = 'public.shadowed'::regclass").await
            );
            assert!(pg.yes(&table("anon", "public.shadowed", "SELECT")).await);
            assert!(!pg.yes(&table("anon", "public.plain", "SELECT")).await);
            assert!(pg.ask("SELECT coalesce(error, '') FROM _platform.data_api").await.is_empty());
            ok(&mut m, &format!(r#"SELECT set_config('request.jwt.claims', '{{"sub": "{ALICE}"}}', false)"#)).await;
            let uid = m.query_one("SELECT auth.uid()::text", T).await.unwrap();
            assert_eq!(uid.as_deref(), Some(ALICE));
            // The one setting first (cheaper per row); the claims only when it is empty.
            let other = "22222222-2222-2222-2222-222222222222";
            ok(&mut m, &format!("SELECT set_config('request.jwt.claim.sub', '{other}', false)")).await;
            assert_eq!(m.query_one("SELECT auth.uid()::text", T).await.unwrap().as_deref(), Some(other));
            ok(&mut m, "SELECT set_config('request.jwt.claim.sub', '', false)").await;
            assert_eq!(m.query_one("SELECT auth.uid()::text", T).await.unwrap().as_deref(), Some(ALICE));
            drop(m);
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE after_shadows (x int)").await;
            assert!(pg.yes(&table("anon", "public.after_shadows", "SELECT")).await);
        }

        /// How the service notices a schema change that committed while it had no connection open.
        #[tokio::test]
        async fn the_schema_version_moves_only_with_a_commit() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut service = pg.login("authenticator").await.unwrap();
            let v0 = version(&mut service).await;
            let (epoch, counter) = v0.split_once(':').unwrap();
            assert_eq!((epoch.len(), counter), (36, "0"));

            // Not before the commit, and no schema change waits for another: B's DDL commits while
            // A's is open, and the version moves at each commit.
            let mut a = pg.tenant().await;
            let mut b = pg.tenant().await;
            ok(&mut a, "BEGIN; CREATE TABLE first (x int);").await;
            assert_eq!(version(&mut service).await, v0);
            tokio::time::timeout(Duration::from_secs(10), b.query("BEGIN; CREATE TABLE second (x int); COMMIT;", T))
                .await
                .expect("B's DDL waited for A's transaction")
                .unwrap();
            assert_eq!(version(&mut service).await, format!("{epoch}:1"), "at B's commit");
            ok(&mut a, "CREATE TABLE third (x int); COMMIT;").await;
            assert_eq!(version(&mut service).await, format!("{epoch}:3"), "at A's commit, both of its commands");

            // REPEATABLE READ: B raised the row A would take after A's snapshot; A adds one.
            ok(&mut a, "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM pg_class;").await;
            ok(&mut b, "CREATE TABLE fourth (x int)").await;
            ok(&mut a, "CREATE TABLE fifth (x int); COMMIT;").await;
            assert_eq!(version(&mut service).await, format!("{epoch}:5"));

            // A revoke and a drop count; temporary objects do not.
            ok(&mut a, "REVOKE SELECT ON first FROM anon; DROP TABLE second;").await;
            assert_eq!(version(&mut service).await, format!("{epoch}:7"));
            ok(&mut a, "CREATE TEMP TABLE scratch (x int); DROP TABLE scratch;").await;
            assert_eq!(version(&mut service).await, format!("{epoch}:7"));
            // Commands that change nothing granted or cached do not count either.
            ok(&mut a, "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x").await;
            assert_eq!(version(&mut service).await, format!("{epoch}:8"));
            ok(&mut a, "REFRESH MATERIALIZED VIEW mv; COMMENT ON TABLE first IS 'x'; REINDEX TABLE first;").await;
            assert_eq!(version(&mut service).await, format!("{epoch}:8"));

            // Every convergence (a start, a restore) draws a new epoch.
            pg.on().await.unwrap();
            let v1 = version(&mut service).await;
            assert!(!v1.starts_with(epoch), "{v1}");

            // Out of a visitor's reach, and of the tenant's.
            ok(&mut service, "SET ROLE anon").await;
            assert_eq!(refused(&mut service, "SELECT _platform.data_api_version()").await, "42501");
            assert_eq!(refused(&mut a, "SELECT _platform.data_api_version()").await, "42501");
            assert_eq!(refused(&mut a, "SELECT _platform.data_api_changed()").await, "42501");
        }

        /// H7: a failing trigger closes what it can, refuses what it cannot close, and switching
        /// the API off gives the DDL back. And: off means no login, also after a restore.
        #[tokio::test]
        async fn failures_fail_closed_and_off_means_no_login() {
            let Some(pg) = Server::start().await else { return };
            // Off where it was never on.
            pg.off().await;
            let login = |pg: &Server| {
                let socket = pg.socket.clone();
                async move {
                    let mut out = vec![];
                    for user in LOGINS {
                        out.push(PgConn::connect_with(&socket, user, "main", "", T).await.map(drop));
                    }
                    out
                }
            };
            // A schema auth of the project's: refused, and the logins stay closed.
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE SCHEMA auth").await;
            match pg.on().await {
                Err(PgError::Server { code, .. }) => assert_eq!(code, SCHEMA_AUTH_TAKEN),
                other => panic!("{other:?}"),
            }
            for r in login(&pg).await {
                assert!(matches!(r, Err(PgError::Server { ref code, .. }) if code == "28000"), "{r:?}");
            }
            // The agent's attempts are its own sessions (`postgres`): while one runs, the idle sleep
            // counts as many clients as without it, so a failing change does not keep the database
            // awake.
            let clients = pg.ask(crate::postgres::sql::STATS).await;
            let attempt = pg.su().await;
            assert_eq!(pg.ask(crate::postgres::sql::STATS).await, clients, "an attempt is no activity");
            drop(attempt);
            ok(&mut m, "DROP SCHEMA auth").await;
            pg.on().await.unwrap();
            for r in login(&pg).await {
                r.unwrap();
            }
            for user in LOGINS {
                let mut c = pg.login(user).await.unwrap();
                let logged = c.query_one("SHOW log_min_error_statement", T).await.unwrap();
                assert_eq!(logged.as_deref(), Some("panic"), "{user}: its statements stay out of the log");
            }
            ok(&mut m, "CREATE TABLE was_open (x int)").await;
            ok(
                &mut m,
                "CREATE TABLE kept (x int); ALTER TABLE kept DISABLE ROW LEVEL SECURITY; \
                 CREATE FUNCTION public.pub() RETURNS int LANGUAGE sql AS 'SELECT 1'; \
                 GRANT EXECUTE ON FUNCTION pub() TO anon, authenticated;",
            )
            .await;
            let kept = "SELECT count(*) FROM _platform.data_api_saved WHERE oid = 'public.kept'::regclass";
            assert_ne!(pg.ask(kept).await, "0");

            // The trigger fails (here: its own state cannot be written). A REVOKE is what somebody
            // runs in an emergency: it goes through, and nothing kept comes back by itself.
            let mut su = pg.su().await;
            ok(
                &mut su,
                "CREATE FUNCTION _platform.test_only_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'test'; END$$; \
                 CREATE TRIGGER test_only BEFORE INSERT OR UPDATE ON _platform.data_api_functions FOR EACH ROW EXECUTE FUNCTION _platform.test_only_fail();",
            )
            .await;
            ok(&mut m, "REVOKE EXECUTE ON FUNCTION pub() FROM authenticated").await;
            assert!(!pg.yes("SELECT has_function_privilege('authenticated', 'public.pub()', 'EXECUTE')").await);
            assert!(pg.ask(STATE).await.contains("SQLSTATE P0001"));
            assert_eq!(pg.ask(kept).await, "0");
            ok(&mut m, "ALTER TABLE kept ENABLE ROW LEVEL SECURITY").await;
            assert!(!pg.yes(&table("anon", "public.kept", "SELECT")).await, "forgotten: explicit grants only");
            ok(
                &mut su,
                "UPDATE _platform.data_api SET error = NULL, error_at = NULL; \
                 CREATE TRIGGER test_only BEFORE INSERT OR UPDATE ON _platform.data_api_relations FOR EACH ROW EXECUTE FUNCTION _platform.test_only_fail();",
            )
            .await;
            let v = pg.ask("SELECT _platform.data_api_version()").await;
            // A table: the DDL goes through, closed for all three, the reason is kept.
            ok(&mut m, "CREATE TABLE broken (x int)").await;
            for role in ["anon", "authenticated", "service_role"] {
                assert!(!pg.yes(&table(role, "public.broken", "SELECT")).await, "{role}");
            }
            let answer = pg.ask(STATE).await;
            let (state, error) = parse_state(Some(answer.as_str()));
            assert_eq!(state, "on");
            assert!(error.unwrap().contains("SQLSTATE P0001"));
            assert_ne!(pg.ask("SELECT _platform.data_api_version()").await, v, "the change still counts");
            // A REVOKE whose forgetting fails too is refused.
            assert_eq!(refused(&mut m, "REVOKE SELECT ON broken FROM anon").await, "P0001");
            // What cannot be closed is refused: a grant, a function.
            assert_eq!(refused(&mut m, "GRANT SELECT ON was_open TO authenticated").await, "P0001");
            assert_eq!(
                refused(&mut m, "CREATE FUNCTION public.h() RETURNS int LANGUAGE sql AS 'SELECT 1'").await,
                "P0001"
            );
            // It fails even when closing: the DDL is refused; switching off gives the DDL back.
            ok(&mut su, "UPDATE _platform.data_api SET error = NULL; ALTER TABLE _platform.data_api ADD CONSTRAINT test_only CHECK (error IS NULL) NOT VALID;").await;
            refused(&mut m, "CREATE TABLE refused (x int)").await;
            let mut session = pg.login("authenticator").await.unwrap();
            pg.off().await;
            ok(
                &mut m,
                "CREATE TABLE after_off (x int); CREATE FUNCTION public.h() RETURNS int LANGUAGE sql AS 'SELECT 1';",
            )
            .await;
            assert!(session.query("SELECT 1", T).await.is_err(), "open sessions are ended");
            for r in login(&pg).await {
                assert!(r.is_err());
            }
            // A restore brings back an old login: the start without the API closes it again.
            ok(&mut su, "ALTER ROLE authenticator LOGIN; ALTER ROLE oxa_service LOGIN;").await;
            pg.off().await;
            assert!(
                !pg.yes("SELECT bool_or(rolcanlogin) FROM pg_roles WHERE rolname IN ('authenticator', 'oxa_service')")
                    .await
            );
            assert_eq!(pg.ask(STATE).await, "off|");
        }

        /// The columns of `t` that `role` can read.
        async fn readable(pg: &Server, role: &str, t: &str) -> String {
            pg.ask(&format!(
                "SELECT coalesce(string_agg(attname, ',' ORDER BY attnum), '') FROM pg_attribute \
                 WHERE attrelid = '{t}'::regclass AND attnum > 0 AND NOT attisdropped \
                 AND has_column_privilege('{role}', attrelid, attnum, 'SELECT')"
            ))
            .await
        }

        fn without_auto_rls() -> PostgresSpec {
            spec_with(|v| v["data_api"]["auto_rls"] = serde_json::json!(false))
        }

        /// I1: a grant on a closed table is kept, and stands instead of the defaults when it opens.
        #[tokio::test]
        async fn a_grant_on_a_closed_table_stands_instead_of_the_defaults() {
            let Some(pg) = Server::start().await else { return };
            pg.on_with(&without_auto_rls()).await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE users (id int, name text, secret text)").await;
            ok(&mut m, "GRANT SELECT (id, name) ON users TO authenticated").await;
            ok(&mut m, "ALTER TABLE users ENABLE ROW LEVEL SECURITY").await;
            assert_eq!(readable(&pg, "authenticated", "public.users").await, "id,name");
            assert_eq!(readable(&pg, "anon", "public.users").await, "");
            assert!(!pg.yes(&table("anon", "public.users", "INSERT")).await, "no defaults over the project's grant");

            // Already closed and remembered: what it is granted then is added to what is kept.
            ok(&mut m, "CREATE TABLE posts (id int, draft text); ALTER TABLE posts ENABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, "GRANT SELECT (id) ON posts TO anon; ALTER TABLE posts DISABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, "GRANT SELECT (id) ON posts TO authenticated").await;
            assert_eq!(readable(&pg, "authenticated", "public.posts").await, "");
            ok(&mut m, "ALTER TABLE posts ENABLE ROW LEVEL SECURITY").await;
            assert_eq!(readable(&pg, "anon", "public.posts").await, "id");
            assert_eq!(readable(&pg, "authenticated", "public.posts").await, "id");
        }

        /// I2: a REVOKE while a table is closed is the project's last word; nothing comes back.
        #[tokio::test]
        async fn a_revoke_while_closed_is_not_undone_by_opening() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE notes (id int, body text); ALTER TABLE notes DISABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, "REVOKE ALL ON notes FROM anon").await;
            ok(&mut m, "ALTER TABLE notes ENABLE ROW LEVEL SECURITY").await;
            for role in ["anon", "authenticated"] {
                assert_eq!(readable(&pg, role, "public.notes").await, "", "{role}");
                assert!(!pg.yes(&table(role, "public.notes", "INSERT")).await, "{role}");
            }
            ok(&mut m, "GRANT SELECT ON notes TO authenticated").await;
            assert_eq!(readable(&pg, "authenticated", "public.notes").await, "id,body", "explicit grants still work");
            // ALL TABLES, and a REVOKE in dynamic SQL, count for every closed table.
            ok(&mut m, "CREATE TABLE a1 (x int); CREATE TABLE b1 (x int); ALTER TABLE a1 DISABLE ROW LEVEL SECURITY;")
                .await;
            ok(&mut m, "REVOKE SELECT ON ALL TABLES IN SCHEMA public FROM anon").await;
            ok(&mut m, "ALTER TABLE b1 DISABLE ROW LEVEL SECURITY").await;
            // Dynamic SQL: the statement itself is read, not the text that built it.
            ok(&mut m, "DO $$BEGIN EXECUTE 'REVOKE SELECT ON b' || '1 FROM authenticated'; END$$").await;
            ok(&mut m, "ALTER TABLE a1 ENABLE ROW LEVEL SECURITY; ALTER TABLE b1 ENABLE ROW LEVEL SECURITY;").await;
            for t in ["public.a1", "public.b1"] {
                assert!(!pg.yes(&table("anon", t, "INSERT")).await, "{t}");
                assert!(!pg.yes(&table("authenticated", t, "INSERT")).await, "{t}");
            }
            // Opening again after closing still restores what was granted since.
            ok(&mut m, "ALTER TABLE notes DISABLE ROW LEVEL SECURITY; ALTER TABLE notes ENABLE ROW LEVEL SECURITY;")
                .await;
            assert_eq!(readable(&pg, "authenticated", "public.notes").await, "id,body");
        }

        /// I3: open means the condition held; a later ALTER TABLE gives nothing to a table that
        /// somebody closed or that opened without defaults.
        #[tokio::test]
        async fn a_later_alter_table_gives_nothing() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE shut (x int); REVOKE ALL ON shut FROM anon, authenticated, service_role;").await;
            // Made with the event triggers off (the agent, a restore of the catalog): the next
            // start sees it with its condition holding and gives nothing.
            let mut su = pg.su().await;
            ok(
                &mut su,
                "CREATE TABLE public.quiet (x int); ALTER TABLE public.quiet ENABLE ROW LEVEL SECURITY; \
                 ALTER TABLE public.quiet OWNER TO migration;",
            )
            .await;
            pg.on().await.unwrap();
            for t in ["shut", "quiet"] {
                ok(&mut m, &format!("ALTER TABLE {t} ADD COLUMN y int; COMMENT ON TABLE {t} IS 'x';")).await;
                for role in ["anon", "authenticated", "service_role"] {
                    assert!(!pg.yes(&table(role, &format!("public.{t}"), "INSERT")).await, "{t} {role}");
                    assert_eq!(readable(&pg, role, &format!("public.{t}")).await, "", "{t} {role}");
                }
            }
            assert!(pg.yes("SELECT open FROM _platform.data_api_relations WHERE oid = 'public.quiet'::regclass").await);
        }

        /// I4: a restore keeps the dump's grants and gets no defaults, no RLS of its own.
        #[tokio::test]
        async fn a_restore_gets_no_defaults() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            // pg_restore names itself so in application_name.
            let mut r = pg.tenant().await;
            ok(&mut r, "SET application_name = 'pg_restore'").await;
            ok(
                &mut r,
                "CREATE TABLE dumped (id int, secret text); CREATE TABLE plain_dumped (x int); \
                 ALTER TABLE dumped ENABLE ROW LEVEL SECURITY; \
                 GRANT SELECT (id) ON dumped TO anon; GRANT SELECT ON dumped TO service_role;",
            )
            .await;
            assert_eq!(readable(&pg, "anon", "public.dumped").await, "id");
            assert_eq!(readable(&pg, "authenticated", "public.dumped").await, "");
            assert!(!pg.yes(&table("service_role", "public.dumped", "INSERT")).await);
            assert!(!pg.yes("SELECT relrowsecurity FROM pg_class WHERE oid = 'public.plain_dumped'::regclass").await);
            assert!(!pg.yes(&table("anon", "public.plain_dumped", "SELECT")).await);
            assert!(!pg.yes(&table("service_role", "public.plain_dumped", "SELECT")).await);
            // The importer's way, open to any role; switching it back gives nothing afterwards.
            let mut m = pg.tenant().await;
            ok(&mut m, "SET oxarium.data_api_defaults = off; CREATE TABLE imported (x int); ALTER TABLE imported ENABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, "RESET oxarium.data_api_defaults; ALTER TABLE imported ADD COLUMN y int;").await;
            for role in ["anon", "authenticated", "service_role"] {
                assert!(!pg.yes(&table(role, "public.imported", "SELECT")).await, "{role}");
            }
        }

        /// I5: a visitor never holds more than a signed-in user, nor PUBLIC more than a role's
        /// columns.
        #[tokio::test]
        async fn narrower_wins_across_roles() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE profiles (id int, name text, phone text)").await;
            ok(&mut m, "GRANT SELECT (id, name) ON profiles TO authenticated").await;
            assert_eq!(readable(&pg, "authenticated", "public.profiles").await, "id,name");
            assert_eq!(readable(&pg, "anon", "public.profiles").await, "");
            assert!(pg.yes(&table("anon", "public.profiles", "INSERT")).await, "other kinds stay");
            ok(&mut m, "CREATE TABLE cards (id int, number text); GRANT SELECT ON cards TO PUBLIC; GRANT SELECT (id) ON cards TO service_role;").await;
            assert!(!pg.yes(&column("public", "public.cards", "number", "SELECT")).await);
            assert_eq!(readable(&pg, "service_role", "public.cards").await, "id");
            assert_eq!(readable(&pg, "anon", "public.cards").await, "id,number", "anon's own defaults stand");
        }

        /// I6: a function moved into an exposed schema is new there; one there at switch-on keeps
        /// PUBLIC.
        #[tokio::test]
        async fn a_function_moved_into_an_exposed_schema_is_new_there() {
            let Some(pg) = Server::start().await else { return };
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE FUNCTION public.old() RETURNS int LANGUAGE sql AS 'SELECT 1'").await;
            pg.on().await.unwrap();
            let exec = |f: &str| format!("SELECT has_function_privilege('anon', '{f}', 'EXECUTE')");
            assert!(pg.yes(&exec("public.old()")).await);
            ok(&mut m, "CREATE OR REPLACE FUNCTION public.old() RETURNS int LANGUAGE sql AS 'SELECT 2'").await;
            assert!(pg.yes(&exec("public.old()")).await);
            ok(&mut m, "CREATE SCHEMA private; CREATE FUNCTION private.f() RETURNS int LANGUAGE sql AS 'SELECT 1';")
                .await;
            assert!(pg.yes(&exec("private.f()")).await, "outside the exposed schemas: the project's");
            ok(&mut m, "ALTER FUNCTION private.f() SET SCHEMA public").await;
            assert!(!pg.yes(&exec("public.f()")).await);
            ok(&mut m, "CREATE SCHEMA staging; CREATE FUNCTION staging.g() RETURNS int LANGUAGE sql AS 'SELECT 1'; ALTER SCHEMA staging RENAME TO api;").await;
            assert!(!pg.yes(&exec("api.g()")).await);
        }

        /// I8: a check after a GRANT looks at what that command changed, not at the whole
        /// transaction so far.
        #[tokio::test]
        async fn a_grant_checks_only_its_own_command() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            const N: usize = 20;
            let creates: String = (0..N).map(|i| format!("CREATE TABLE g{i:02}_t (x int); ")).collect();
            let grants: String = (0..N).map(|i| format!("GRANT SELECT ON g{i:02}_t TO app; ")).collect();
            ok(&mut m, &format!("BEGIN; {creates}")).await;
            let calls = "SELECT coalesce(sum(calls), 0) FROM pg_stat_xact_user_functions \
                         WHERE schemaname = '_platform' AND funcname = 'data_api_relation'";
            let before: usize = m.query_one(calls, T).await.unwrap().unwrap().parse().unwrap();
            ok(&mut m, &grants).await;
            let after: usize = m.query_one(calls, T).await.unwrap().unwrap().parse().unwrap();
            ok(&mut m, "COMMIT").await;
            // One table each, plus the last table the previous command opened: not N * N / 2.
            assert!(after - before <= 2 * N, "{} checks for {N} GRANTs", after - before);
        }

        /// I1, I2 and I5 together: whatever the order, anon and authenticated end with no more
        /// than the project's last word.
        #[tokio::test]
        async fn no_order_ends_wider_than_the_projects_last_word() {
            let Some(pg) = Server::start().await else { return };
            pg.on_with(&without_auto_rls()).await.unwrap();
            let mut m = pg.tenant().await;
            let steps = ["enable", "revoke", "grant", "cycle"];
            let mut n = 0;
            for a in 0..4 {
                for b in 0..4 {
                    for c in 0..4 {
                        for d in 0..4 {
                            let order = [a, b, c, d];
                            if (0..4).any(|i| !order.contains(&i)) {
                                continue;
                            }
                            n += 1;
                            let t = format!("perm_{n:02}_t");
                            ok(&mut m, &format!("CREATE TABLE {t} (id int, name text, secret text)")).await;
                            for &s in &order {
                                let sql = match steps[s] {
                                    "enable" => format!("ALTER TABLE {t} ENABLE ROW LEVEL SECURITY"),
                                    "revoke" => format!("REVOKE ALL ON {t} FROM anon, authenticated"),
                                    "grant" => format!("GRANT SELECT (id, name) ON {t} TO authenticated"),
                                    _ => format!(
                                        "ALTER TABLE {t} DISABLE ROW LEVEL SECURITY; ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;"
                                    ),
                                };
                                ok(&mut m, &sql).await;
                            }
                            let pos = |name: &str| order.iter().position(|&s| steps[s] == name);
                            let last_word = if pos("grant") > pos("revoke") { "id,name" } else { "" };
                            let named: Vec<&str> = order.iter().map(|&s| steps[s]).collect();
                            let at = format!("public.{t}");
                            assert_eq!(readable(&pg, "anon", &at).await, "", "{named:?}");
                            assert_eq!(readable(&pg, "authenticated", &at).await, last_word, "{named:?}");
                        }
                    }
                }
            }
            assert_eq!(n, 24);
        }

        /// K1: a grant that a role with a grant option made is taken back too; one that cannot be
        /// (a column, from a table-wide grant option) refuses the command, and at a start keeps
        /// the API off.
        #[tokio::test]
        async fn a_grant_made_by_another_role_is_taken_back_too() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            let mut app = pg.login("app").await.unwrap();
            let option = "GRANT SELECT ON plain TO app WITH GRANT OPTION";
            ok(&mut m, "CREATE TABLE plain (x int, y int); ALTER TABLE plain DISABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, option).await;
            ok(&mut app, "GRANT SELECT ON plain TO anon").await;
            assert!(!pg.yes(&table("anon", "public.plain", "SELECT")).await);
            assert!(pg.yes(&table("app", "public.plain", "SELECT")).await, "app keeps its own");
            ok(&mut m, option).await;
            ok(&mut app, "GRANT SELECT ON plain TO PUBLIC").await;
            assert!(!pg.yes(&table("public", "public.plain", "SELECT")).await);
            ok(&mut m, option).await;
            assert_eq!(refused(&mut app, "GRANT SELECT (x) ON plain TO anon").await, GRANT_BY_ANOTHER_ROLE);
            assert!(!pg.yes(&column("anon", "public.plain", "x", "SELECT")).await);

            // A SECURITY DEFINER function without a search_path.
            ok(
                &mut m,
                "CREATE FUNCTION sd() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'; \
                 GRANT EXECUTE ON FUNCTION sd() TO app WITH GRANT OPTION;",
            )
            .await;
            ok(&mut app, "GRANT EXECUTE ON FUNCTION sd() TO anon").await;
            assert!(!pg.yes("SELECT has_function_privilege('anon', 'public.sd()', 'EXECUTE')").await);

            // RLS goes off on a table where app granted to anon.
            ok(&mut m, "CREATE TABLE was_open (x int); GRANT SELECT ON was_open TO app WITH GRANT OPTION;").await;
            ok(&mut app, "GRANT SELECT ON was_open TO anon").await;
            ok(&mut m, "ALTER TABLE was_open DISABLE ROW LEVEL SECURITY").await;
            assert!(!pg.yes(&table("anon", "public.was_open", "SELECT")).await);

            // Made while the API was off, then switched on.
            pg.off().await;
            ok(&mut m, "CREATE TABLE quiet (x int); GRANT SELECT ON quiet TO app WITH GRANT OPTION;").await;
            ok(&mut app, "GRANT SELECT ON quiet TO anon").await;
            ok(&mut m, "CREATE TABLE cols (x int); GRANT SELECT ON cols TO app WITH GRANT OPTION;").await;
            ok(&mut app, "GRANT SELECT (x) ON cols TO anon").await;
            match pg.on().await {
                Err(PgError::Server { code, .. }) => assert_eq!(code, GRANT_BY_ANOTHER_ROLE),
                other => panic!("{other:?}"),
            }
            ok(&mut app, "REVOKE SELECT (x) ON cols FROM anon").await;
            pg.on().await.unwrap();
            assert!(!pg.yes(&table("anon", "public.quiet", "SELECT")).await);
        }

        /// K2: a REVOKE inside a function is heard: its own statement in PL/pgSQL, every closed
        /// table from anywhere else.
        #[tokio::test]
        async fn a_revoke_inside_a_function_is_heard() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(
                &mut m,
                "CREATE TABLE locked (x int); CREATE TABLE bystander (x int); CREATE TABLE locked_too (x int); \
                 ALTER TABLE locked DISABLE ROW LEVEL SECURITY; ALTER TABLE bystander DISABLE ROW LEVEL SECURITY; \
                 ALTER TABLE locked_too DISABLE ROW LEVEL SECURITY; \
                 CREATE FUNCTION lockdown() RETURNS void LANGUAGE plpgsql AS $$BEGIN REVOKE ALL ON locked FROM anon; END$$; \
                 CREATE FUNCTION lockdown_sql() RETURNS void LANGUAGE sql AS 'REVOKE ALL ON locked_too FROM anon';",
            )
            .await;
            ok(&mut m, "SELECT lockdown()").await;
            ok(
                &mut m,
                "ALTER TABLE locked ENABLE ROW LEVEL SECURITY; ALTER TABLE bystander ENABLE ROW LEVEL SECURITY;",
            )
            .await;
            assert!(!pg.yes(&table("anon", "public.locked", "INSERT")).await, "its own statement names it");
            assert!(
                pg.yes(&table("anon", "public.bystander", "INSERT")).await,
                "a table it did not name keeps its grants"
            );
            ok(&mut m, "SELECT lockdown_sql(); ALTER TABLE locked_too ENABLE ROW LEVEL SECURITY;").await;
            assert!(!pg.yes(&table("anon", "public.locked_too", "INSERT")).await);
        }

        /// K3: in a script, only its REVOKE statements name tables.
        #[tokio::test]
        async fn only_the_revoke_statements_of_a_script_count() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE load_a (x int); CREATE TABLE load_b (x int); ALTER TABLE load_a DISABLE ROW LEVEL SECURITY;")
                .await;
            ok(
                &mut m,
                "ALTER TABLE load_b DISABLE ROW LEVEL SECURITY; REVOKE SELECT ON load_a FROM anon; \
                 INSERT INTO load_b VALUES (1); ALTER TABLE load_b ENABLE ROW LEVEL SECURITY;",
            )
            .await;
            assert!(pg.yes(&table("anon", "public.load_b", "SELECT")).await, "the data load keeps its grants");
            ok(&mut m, "ALTER TABLE load_a ENABLE ROW LEVEL SECURITY").await;
            assert!(!pg.yes(&table("anon", "public.load_a", "INSERT")).await);
            // A comment with `;` between REVOKE and the name; a name with a quote counts as named.
            ok(
                &mut m,
                r#"CREATE TABLE load_d (x int); CREATE TABLE load_e (x int); CREATE TABLE "it's" (x int);
                   ALTER TABLE load_d DISABLE ROW LEVEL SECURITY; ALTER TABLE load_e DISABLE ROW LEVEL SECURITY;
                   ALTER TABLE "it's" DISABLE ROW LEVEL SECURITY;"#,
            )
            .await;
            ok(&mut m, "REVOKE SELECT ON /* the; old */ load_d FROM anon").await;
            ok(
                &mut m,
                r#"ALTER TABLE load_d ENABLE ROW LEVEL SECURITY; ALTER TABLE load_e ENABLE ROW LEVEL SECURITY;
                   ALTER TABLE "it's" ENABLE ROW LEVEL SECURITY;"#,
            )
            .await;
            assert!(!pg.yes(&table("anon", "public.load_d", "INSERT")).await);
            assert!(pg.yes(&table("anon", "public.load_e", "INSERT")).await);
            assert!(!pg.yes(&table("anon", r#"public."it''s""#, "INSERT")).await);
        }

        /// K4: after a rolled-back savepoint the bound of the check is not trusted.
        #[tokio::test]
        async fn a_grant_after_a_rolled_back_savepoint_is_checked() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE plain (x int); ALTER TABLE plain DISABLE ROW LEVEL SECURITY;").await;
            ok(
                &mut m,
                "BEGIN; CREATE TABLE many (x int); \
                 DO $$BEGIN FOR i IN 1..2000 LOOP INSERT INTO many VALUES (i); END LOOP; END$$; \
                 UPDATE many SET x = x + 1; \
                 SAVEPOINT s; CREATE TABLE gone (x int); ROLLBACK TO SAVEPOINT s; \
                 UPDATE many SET x = x + 1; \
                 GRANT SELECT ON plain TO anon; COMMIT;",
            )
            .await;
            assert!(!pg.yes(&table("anon", "public.plain", "SELECT")).await);
        }

        /// K5: a column grant and RLS going off in two sessions, both orders.
        #[tokio::test]
        async fn a_column_grant_does_not_race_with_rls_going_off() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE race1 (x int); CREATE TABLE race2 (x int); REVOKE ALL ON race1, race2 FROM anon;")
                .await;
            let mut a = pg.tenant().await;
            let b = pg.tenant().await;

            ok(&mut a, "BEGIN; ALTER TABLE race1 DISABLE ROW LEVEL SECURITY;").await;
            let grant = tokio::spawn(async move {
                let mut b = b;
                let r = b.query("GRANT SELECT (x) ON race1 TO anon", T).await.map(drop);
                (b, r)
            });
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!grant.is_finished(), "the column grant's check waits for the ALTER");
            ok(&mut a, "COMMIT").await;
            let (mut b, r) = grant.await.unwrap();
            r.unwrap();
            assert!(!pg.yes(&column("anon", "public.race1", "x", "SELECT")).await);

            ok(&mut b, "BEGIN; GRANT SELECT (x) ON race2 TO anon;").await;
            let alter = tokio::spawn(async move {
                let r = a.query("ALTER TABLE race2 DISABLE ROW LEVEL SECURITY", T).await.map(drop);
                (a, r)
            });
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!alter.is_finished(), "the ALTER waits for the checked grant");
            ok(&mut b, "COMMIT").await;
            alter.await.unwrap().1.unwrap();
            assert!(!pg.yes(&column("anon", "public.race2", "x", "SELECT")).await);
        }

        /// K6: a system column is a column: `tableoid` tells how many rows there are.
        #[tokio::test]
        async fn a_system_column_grant_is_taken_back() {
            let Some(pg) = Server::start().await else { return };
            pg.on().await.unwrap();
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE plain (x int); ALTER TABLE plain DISABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, "GRANT SELECT (tableoid) ON plain TO anon").await;
            assert!(!pg.yes(&column("anon", "public.plain", "tableoid", "SELECT")).await);
        }

        /// The agent goes on without the answer when one of its own statements fails, so nothing
        /// but the database's log would tell of one that the server does not know.
        #[tokio::test]
        async fn the_server_knows_every_statement_of_the_agent() {
            let Some(pg) = Server::start().await else { return };
            let mut admin = pg.su_db(sql::ADMIN_DB).await;
            for statement in [
                sql::BYPASSING,
                sql::MAIN_EXISTS,
                sql::POSTGRES_EXISTS,
                sql::WAL_POSITION,
                sql::WAL_TAIL_MARK,
                sql::STATS,
                sql::ACTIVITY,
                sql::IN_RECOVERY,
                sql::SWITCH_WAL,
                sql::CHECKPOINT,
                sql::READY_SEGMENTS,
                sql::RELOAD,
                sql::PENDING_RESTART,
                sql::TERMINATE_TENANTS,
                sql::QUOTA_ON,
                sql::QUOTA_OFF,
                sql::QUOTA_STATE,
                sql::VERIFY_STATEMENT_TIMEOUT,
                sql::VERIFY_DATABASES,
                sql::VERIFY_TABLES,
                sql::VERIFY_LARGEST,
                sql::VERIFY_SIZE,
                sql::VERIFY_CHECKSUMS,
            ] {
                ok(&mut admin, statement).await;
            }

            // What a kill for memory reports: the statement that runs, by its id, and whose it is.
            let mut busy = pg.tenant().await;
            let busy = tokio::spawn(async move { busy.query("SELECT pg_sleep(30)", T).await.map(drop) });
            let mut running = Vec::new();
            for _ in 0..100 {
                running = parse_activity(admin.query(sql::ACTIVITY, T).await.unwrap());
                // It counts as running before it is parsed, and has no id until then.
                if running.first().is_some_and(|r| r.queryid.is_some()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            busy.abort();
            assert_eq!(running.len(), 1, "{running:?}");
            assert_eq!((running[0].usename.as_str(), running[0].queryid.is_some()), ("migration", true));
        }

        /// Without room `main` takes no writes, and with room again it does so for everybody, also
        /// where a restored instance finds what its source said.
        #[tokio::test]
        async fn a_database_is_read_only_while_it_has_no_room() {
            let Some(pg) = Server::start().await else { return };
            let mut agent = pg.su_db(sql::ADMIN_DB).await;
            let mut before = pg.tenant().await;
            ok(&mut before, "CREATE TABLE room (x int)").await;
            // A new instance asks once: there is nothing to change, and nobody is disturbed.
            assert!(!tell_quota(&mut agent, false, false).await.unwrap());
            ok(&mut before, "INSERT INTO room VALUES (1)").await;

            assert!(tell_quota(&mut agent, true, false).await.unwrap());
            assert!(before.query("SELECT 1", T).await.is_err(), "it could still write");
            let mut during = pg.tenant().await;
            let refused = during.query("INSERT INTO room VALUES (2)", T).await.unwrap_err();
            assert_eq!(refused.code(), Some("25006"), "{refused}");
            assert!(!tell_quota(&mut agent, true, true).await.unwrap());
            ok(&mut during, "SELECT x FROM room").await;

            // Restored from this moment on a server with room: the new instance reported nothing.
            assert!(tell_quota(&mut agent, false, false).await.unwrap());
            assert!(during.query("SELECT 1", T).await.is_err(), "it would stay read-only");
            ok(&mut pg.tenant().await, "INSERT INTO room VALUES (3)").await;
            assert!(!tell_quota(&mut agent, false, false).await.unwrap());
        }

        /// H11: what a migration with many GRANTs costs in a large database. Run after changes to
        /// the triggers: `cargo test --lib -- --ignored grant_cost --nocapture`.
        #[tokio::test]
        #[ignore = "a measurement, not a check"]
        async fn grant_cost() {
            let Some(pg) = Server::start().await else { return };
            let mut m = pg.tenant().await;
            ok(&mut m, "DO $$BEGIN FOR i IN 1..2000 LOOP EXECUTE format('CREATE TABLE t%s (id bigserial, v text); ALTER TABLE t%s ENABLE ROW LEVEL SECURITY', i, i); END LOOP; END$$").await;
            let started = std::time::Instant::now();
            pg.on().await.unwrap();
            eprintln!("switching on with 2000 tables: {:?}", started.elapsed());
            let grants: String = (1..=500).map(|i| format!("GRANT SELECT (v) ON t{i} TO authenticated; ")).collect();
            let started = std::time::Instant::now();
            ok(&mut m, &format!("BEGIN; {grants} COMMIT;")).await;
            eprintln!("a migration with 500 GRANTs: {:?}", started.elapsed());
            let started = std::time::Instant::now();
            ok(&mut m, "CREATE TABLE one_more (x int)").await;
            eprintln!("one CREATE TABLE: {:?}", started.elapsed());
        }
    }
}
