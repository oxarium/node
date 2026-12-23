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
//! `SECURITY DEFINER` with `SET search_path = pg_catalog, pg_temp`: `pg_temp` last, because a
//! temporary schema that is not named is searched first for types and tables, and every tenant
//! role may create temporary objects. The names in them carry their schema, so nothing the
//! tenant names like a built-in runs with the owner's rights. The helpers
//! (`auth.uid()` …) have a SQL-standard body: their names are bound when the agent creates them,
//! in a session whose `search_path` is `pg_catalog`. Such a body is inlined into a policy, which
//! a `SET` clause would prevent.
//!
//! **Failure.** A trigger that fails takes everything the command touched away from the three
//! roles, records why (`_platform.data_api.error`, shown in the console through the agent's
//! report) and lets the DDL go through. If even that fails, the DDL is refused. Switching the
//! API off (no recent sign-in needed) removes the triggers, so the project is never locked out
//! of its own DDL for good.

use std::fmt::Write as _;

use super::spec::DataApiSpec;
use super::sql::{create_role_if_missing, literal};

/// The two logins. `anon`, `authenticated` and `service_role` never log in.
pub const LOGINS: [&str; 2] = ["authenticator", "oxa_service"];

/// SQLSTATE of the agent's own refusals in [`on`] (`OXA` + a number).
pub const SCHEMA_AUTH_TAKEN: &str = "OXA01";

const ROLE_ATTRIBUTES: &str = "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT";

/// Switches the Data API on, or converges it again (every start, every spec change). Run on
/// `main`, as one script in one transaction. Secret: it carries both verifiers.
pub fn on(api: &DataApiSpec) -> String {
    let mut out = String::with_capacity(32 * 1024);
    out.push_str("BEGIN;\nSET LOCAL event_triggers = off;\n");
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
    out.push_str(ROLES_AND_PRIVILEGES);
    out.push_str(PLATFORM);
    let schemas: Vec<String> = api.schemas.iter().map(|s| literal(s)).collect();
    let _ = writeln!(
        out,
        "DO $do$ DECLARE opening boolean; BEGIN
    INSERT INTO _platform.data_api DEFAULT VALUES ON CONFLICT DO NOTHING;
    SELECT NOT d.enabled OR d.schemas IS DISTINCT FROM ARRAY[{list}]::text[] INTO opening FROM _platform.data_api d;
    UPDATE _platform.data_api SET enabled = true, schemas = ARRAY[{list}]::text[], auto_rls = {auto_rls},
        error = NULL, error_at = NULL;
    PERFORM _platform.data_api_sync(opening);
END $do$;",
        list = schemas.join(", "),
        auto_rls = api.auto_rls,
    );
    out.push_str(TRIGGERS);
    out.push_str("COMMIT;\n");
    out
}

/// Switches the Data API off. Grants and policies stay: without a login nobody can use them,
/// and switching it on again finds them as they were. Run on `main`; [`END_SESSIONS`] after it.
pub const OFF: &str = "BEGIN;
SET LOCAL event_triggers = off;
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
CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA auth FROM PUBLIC;
GRANT USAGE ON SCHEMA auth TO PUBLIC;
CREATE OR REPLACE FUNCTION auth.jwt() RETURNS pg_catalog.jsonb
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN NULLIF(pg_catalog.current_setting('request.jwt.claims', true), '')::pg_catalog.jsonb;
CREATE OR REPLACE FUNCTION auth.uid() RETURNS pg_catalog.uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN (auth.jwt() OPERATOR(pg_catalog.->>) 'sub')::pg_catalog.uuid;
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
"#;

/// The platform's state and functions in `_platform` (owned by `postgres`, nothing granted).
const PLATFORM: &str = r#"CREATE TABLE IF NOT EXISTS _platform.data_api (
    id       boolean PRIMARY KEY DEFAULT true CHECK (id),
    enabled  boolean NOT NULL DEFAULT false,
    schemas  text[] NOT NULL DEFAULT '{}',
    auto_rls boolean NOT NULL DEFAULT true,
    -- The last failure of an event trigger: one sentence without values.
    error    text,
    error_at timestamptz
);
-- Relations seen in an exposed schema: whether their condition held (grants are given only
-- when it starts to hold, so a grant the project took away stays away).
CREATE TABLE IF NOT EXISTS _platform.data_api_relations (
    oid  oid PRIMARY KEY,
    open boolean NOT NULL
);
-- What was decided about a function: a replacement that changes one of these loses its grants.
CREATE TABLE IF NOT EXISTS _platform.data_api_functions (
    oid         oid PRIMARY KEY,
    lang        oid NOT NULL,
    owner       oid NOT NULL,
    secdef      boolean NOT NULL,
    search_path text
);
ALTER TABLE _platform.data_api OWNER TO postgres;
ALTER TABLE _platform.data_api_relations OWNER TO postgres;
ALTER TABLE _platform.data_api_functions OWNER TO postgres;
REVOKE ALL ON _platform.data_api, _platform.data_api_relations, _platform.data_api_functions FROM PUBLIC;

-- The three roles as an array of oids.
CREATE OR REPLACE FUNCTION _platform.data_api_roles() RETURNS oid[]
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT pg_catalog.array_agg(oid) FROM pg_catalog.pg_roles
    WHERE rolname OPERATOR(pg_catalog.=) ANY (ARRAY['anon', 'authenticated', 'service_role'])
$f$;

-- Whether an ACL gives one of `roles` anything (or, with `privs`, one of those privileges).
CREATE OR REPLACE FUNCTION _platform.data_api_held(acl aclitem[], roles oid[], privs text[] DEFAULT NULL)
    RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(acl) a
                   WHERE a.grantee OPERATOR(pg_catalog.=) ANY (roles)
                     AND (privs IS NULL OR a.privilege_type OPERATOR(pg_catalog.=) ANY (privs)))
$f$;

-- An exposed schema: named in the settings, never a system schema, never one the system owns.
CREATE OR REPLACE FUNCTION _platform.data_api_exposed(n oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace s CROSS JOIN _platform.data_api d
        JOIN pg_catalog.pg_roles o ON o.oid OPERATOR(pg_catalog.=) s.nspowner
        WHERE s.oid OPERATOR(pg_catalog.=) n
          AND s.nspname OPERATOR(pg_catalog.=) ANY (d.schemas)
          AND s.nspname OPERATOR(pg_catalog.!~) '^pg_'
          AND NOT (s.nspname OPERATOR(pg_catalog.=) ANY (ARRAY['auth', 'auth_private', 'billing', 'ledger', 'extensions',
                                                             'information_schema', '_platform']::pg_catalog.name[]))
          AND NOT o.rolsuper
          AND NOT (o.rolname OPERATOR(pg_catalog.=) ANY (ARRAY['oxarium_admin', 'oxarium_system']::pg_catalog.name[])))
$f$;

-- Section 2's condition for anon and authenticated: a table with RLS, or a view with
-- security_invoker, in an exposed schema. Materialized views and foreign tables never.
CREATE OR REPLACE FUNCTION _platform.data_api_condition(c oid) RETURNS boolean
    LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $f$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class k
        WHERE k.oid OPERATOR(pg_catalog.=) c AND _platform.data_api_exposed(k.relnamespace)
          AND ((k.relkind OPERATOR(pg_catalog.=) ANY (ARRAY['r', 'p']::"char"[]) AND k.relrowsecurity)
               OR (k.relkind OPERATOR(pg_catalog.=) 'v'::"char"
                   AND EXISTS (SELECT 1 FROM pg_catalog.pg_options_to_table(k.reloptions) o
                               WHERE o.option_name OPERATOR(pg_catalog.=) 'security_invoker'
                                 AND o.option_value::pg_catalog.bool))))
$f$;

-- One relation. `may_open`: grant when the condition starts to hold (an event trigger, or
-- switching on); otherwise only take away. `warn`: a WARNING for what is taken back.
CREATE OR REPLACE FUNCTION _platform.data_api_relation(c oid, may_open boolean, warn boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    k record;
    roles oid[] := _platform.data_api_roles();
    visitors oid[];
    service oid[];
    exposed boolean;
    cond boolean;
    prev boolean;
    col record;
    seq record;
BEGIN
    SELECT r.oid, r.relkind, r.relnamespace, r.relacl,
           pg_catalog.format('%I.%I', n.nspname, r.relname) AS name
      INTO k
      FROM pg_catalog.pg_class r JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) r.relnamespace
     WHERE r.oid OPERATOR(pg_catalog.=) c;
    IF NOT FOUND OR NOT (k.relkind OPERATOR(pg_catalog.=) ANY (ARRAY['r', 'p', 'v', 'm', 'f']::"char"[])) THEN
        RETURN;
    END IF;
    SELECT pg_catalog.array_agg(oid) INTO visitors FROM pg_catalog.pg_roles
     WHERE rolname OPERATOR(pg_catalog.=) ANY (ARRAY['anon', 'authenticated']);
    SELECT pg_catalog.array_agg(oid) INTO service FROM pg_catalog.pg_roles
     WHERE rolname OPERATOR(pg_catalog.=) 'service_role';
    exposed := _platform.data_api_exposed(k.relnamespace);
    cond := _platform.data_api_condition(c);
    -- In an exposed schema PUBLIC's grants reach anon and authenticated as well.
    IF exposed THEN
        visitors := visitors || 0::oid;
    END IF;
    SELECT r.open INTO prev FROM _platform.data_api_relations r WHERE r.oid OPERATOR(pg_catalog.=) c;

    -- Never, for any of the three: TRUNCATE (RLS does not apply), REFERENCES, TRIGGER, MAINTAIN.
    IF _platform.data_api_held(k.relacl, roles, ARRAY['TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN']) THEN
        EXECUTE pg_catalog.format('REVOKE TRUNCATE, REFERENCES, TRIGGER, MAINTAIN ON %s FROM anon, authenticated, service_role', k.name);
        IF warn THEN
            RAISE WARNING 'Data API: TRUNCATE, REFERENCES, TRIGGER and MAINTAIN on % were taken back from anon, authenticated and service_role', k.name;
        END IF;
    END IF;

    -- service_role: what is in an exposed schema, nothing elsewhere.
    IF exposed AND k.relkind OPERATOR(pg_catalog.=) ANY (ARRAY['r', 'p', 'v']::"char"[]) THEN
        IF may_open AND prev IS NULL THEN
            EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO service_role', k.name);
        END IF;
    ELSIF _platform.data_api_held(k.relacl, service)
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
                      WHERE a.attrelid OPERATOR(pg_catalog.=) c AND a.attnum OPERATOR(pg_catalog.>) 0
                        AND _platform.data_api_held(a.attacl, service)) THEN
        EXECUTE pg_catalog.format('REVOKE ALL ON %s FROM service_role', k.name);
        IF warn THEN
            RAISE WARNING 'Data API: the grant on % was taken back from service_role: it is not in an exposed schema', k.name;
        END IF;
    END IF;

    IF NOT cond THEN
        -- Closed: nothing for anon and authenticated, also column by column.
        IF _platform.data_api_held(k.relacl, visitors) THEN
            EXECUTE pg_catalog.format('REVOKE ALL ON %s FROM PUBLIC, anon, authenticated', k.name);
            IF warn THEN
                RAISE WARNING 'Data API: the grant on % was taken back from PUBLIC, anon and authenticated: %', k.name,
                    CASE WHEN NOT exposed THEN 'its schema is not exposed'
                         WHEN k.relkind OPERATOR(pg_catalog.=) 'v'::"char" THEN 'the view has no security_invoker'
                         WHEN k.relkind OPERATOR(pg_catalog.=) ANY (ARRAY['m', 'f']::"char"[]) THEN 'materialized views and foreign tables are never open'
                         ELSE 'row level security is off' END;
            END IF;
        END IF;
        FOR col IN SELECT a.attname FROM pg_catalog.pg_attribute a
                    WHERE a.attrelid OPERATOR(pg_catalog.=) c AND a.attnum OPERATOR(pg_catalog.>) 0 AND NOT a.attisdropped
                      AND _platform.data_api_held(a.attacl, visitors)
        LOOP
            EXECUTE pg_catalog.format('REVOKE ALL (%I) ON %s FROM PUBLIC, anon, authenticated', col.attname, k.name);
        END LOOP;
        IF exposed THEN
            INSERT INTO _platform.data_api_relations (oid, open) VALUES (c, false)
                ON CONFLICT (oid) DO UPDATE SET open = false;
        END IF;
    ELSIF may_open AND prev IS NOT TRUE THEN
        -- The condition starts to hold. A table whose columns the project granted one by one
        -- keeps that: a table-level grant would override every column-level revoke.
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
                        WHERE a.attrelid OPERATOR(pg_catalog.=) c AND a.attnum OPERATOR(pg_catalog.>) 0
                          AND _platform.data_api_held(a.attacl, visitors)) THEN
            EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO anon, authenticated', k.name);
        END IF;
        -- The sequences of its columns (serial, identity).
        FOR seq IN SELECT pg_catalog.format('%I.%I', n.nspname, s.relname) AS name
                     FROM pg_catalog.pg_depend d
                     JOIN pg_catalog.pg_class s ON s.oid OPERATOR(pg_catalog.=) d.objid AND s.relkind OPERATOR(pg_catalog.=) 'S'::"char"
                     JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) s.relnamespace
                    WHERE d.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass
                      AND d.refclassid OPERATOR(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass
                      AND d.refobjid OPERATOR(pg_catalog.=) c
                      AND d.deptype OPERATOR(pg_catalog.=) ANY (ARRAY['a', 'i']::"char"[])
        LOOP
            EXECUTE pg_catalog.format('GRANT USAGE ON SEQUENCE %s TO anon, authenticated, service_role', seq.name);
        END LOOP;
        INSERT INTO _platform.data_api_relations (oid, open) VALUES (c, true)
            ON CONFLICT (oid) DO UPDATE SET open = true;
    END IF;
END
$f$;

-- One function. `created`: a CREATE (EXECUTE for PUBLIC goes, when it is new in an exposed
-- schema). A function is on while a role has an EXECUTE grant of its own; no trigger gives one.
CREATE OR REPLACE FUNCTION _platform.data_api_function(f oid, created boolean, warn boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    p record;
    prev record;
    roles oid[] := _platform.data_api_roles();
    exposed boolean;
    reason text;
BEGIN
    SELECT q.oid, q.prolang, q.proowner, q.prosecdef, q.pronamespace, q.proacl,
           pg_catalog.format('%I.%I(%s)', n.nspname, q.proname, pg_catalog.pg_get_function_identity_arguments(q.oid)) AS name,
           (SELECT c FROM pg_catalog.unnest(q.proconfig) c WHERE c OPERATOR(pg_catalog.~~) 'search\_path=%' LIMIT 1) AS search_path
      INTO p
      FROM pg_catalog.pg_proc q JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) q.pronamespace
     WHERE q.oid OPERATOR(pg_catalog.=) f;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    exposed := _platform.data_api_exposed(p.pronamespace);
    SELECT * INTO prev FROM _platform.data_api_functions x WHERE x.oid OPERATOR(pg_catalog.=) f;
    IF created AND prev.oid IS NULL AND exposed THEN
        EXECUTE pg_catalog.format('REVOKE EXECUTE ON ROUTINE %s FROM PUBLIC', p.name);
    END IF;
    IF NOT exposed THEN
        reason := 'its schema is not exposed';
    ELSIF p.prosecdef AND p.search_path IS NULL THEN
        reason := 'a SECURITY DEFINER function needs a fixed search_path';
    ELSIF prev.oid IS NOT NULL
          AND (prev.lang, prev.owner, prev.secdef, prev.search_path)
              IS DISTINCT FROM (p.prolang, p.proowner, p.prosecdef, p.search_path) THEN
        reason := 'it was replaced with another language, owner, SECURITY DEFINER or search_path';
    END IF;
    IF reason IS NOT NULL AND _platform.data_api_held(p.proacl, roles) THEN
        EXECUTE pg_catalog.format('REVOKE EXECUTE ON ROUTINE %s FROM anon, authenticated, service_role', p.name);
        IF warn THEN
            RAISE WARNING 'Data API: EXECUTE on % was taken back from anon, authenticated and service_role: %', p.name, reason;
        END IF;
    END IF;
    IF exposed THEN
        INSERT INTO _platform.data_api_functions (oid, lang, owner, secdef, search_path)
            VALUES (f, p.prolang, p.proowner, p.prosecdef, p.search_path)
            ON CONFLICT (oid) DO UPDATE SET lang = EXCLUDED.lang, owner = EXCLUDED.owner,
                secdef = EXCLUDED.secdef, search_path = EXCLUDED.search_path;
    END IF;
END
$f$;

-- The reconciliation: everything with a grant for the three roles is checked and what section 2
-- does not allow is taken back; with `opening`, objects of the exposed schemas whose condition
-- holds are opened (switching on, a newly exposed schema). Event triggers do not see restores,
-- PITR, pg_restore or imports; this runs at every start of the server.
CREATE OR REPLACE FUNCTION _platform.data_api_sync(opening boolean)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    roles oid[] := _platform.data_api_roles();
    r record;
BEGIN
    FOR r IN SELECT k.oid FROM pg_catalog.pg_class k JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) k.relnamespace
              WHERE k.relkind OPERATOR(pg_catalog.=) ANY (ARRAY['r', 'p', 'v', 'm', 'f']::"char"[])
                AND n.nspname OPERATOR(pg_catalog.<>) ALL (ARRAY['pg_catalog', 'information_schema']::pg_catalog.name[])
                AND (((opening OR _platform.data_api_held(k.relacl, ARRAY[0::oid]))
                      AND _platform.data_api_exposed(k.relnamespace))
                     OR _platform.data_api_held(k.relacl, roles)
                     OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid OPERATOR(pg_catalog.=) k.oid
                                AND a.attnum OPERATOR(pg_catalog.>) 0 AND _platform.data_api_held(a.attacl, roles)))
              ORDER BY k.oid
    LOOP
        PERFORM _platform.data_api_relation(r.oid, opening, NOT opening);
    END LOOP;
    -- Sequences outside the exposed schemas.
    FOR r IN SELECT pg_catalog.format('%I.%I', n.nspname, k.relname) AS name
               FROM pg_catalog.pg_class k JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) k.relnamespace
              WHERE k.relkind OPERATOR(pg_catalog.=) 'S'::"char" AND _platform.data_api_held(k.relacl, roles)
                AND NOT _platform.data_api_exposed(k.relnamespace)
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON SEQUENCE %s FROM anon, authenticated, service_role', r.name);
    END LOOP;
    -- Functions with a grant for the three roles; when opening, every function of the exposed
    -- schemas is remembered as it is (its EXECUTE for PUBLIC is left alone).
    FOR r IN SELECT q.oid FROM pg_catalog.pg_proc q JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) q.pronamespace
              WHERE n.nspname OPERATOR(pg_catalog.<>) ALL (ARRAY['pg_catalog', 'information_schema', 'auth', '_platform']::pg_catalog.name[])
                AND (_platform.data_api_held(q.proacl, roles) OR (opening AND _platform.data_api_exposed(q.pronamespace)))
              ORDER BY q.oid
    LOOP
        PERFORM _platform.data_api_function(r.oid, false, NOT opening);
    END LOOP;
    -- Schemas: USAGE on the exposed ones (when opening), on no other but auth and extensions;
    -- CREATE on none, for PUBLIC neither.
    FOR r IN SELECT s.oid, pg_catalog.format('%I', s.nspname) AS name, s.nspacl, _platform.data_api_exposed(s.oid) AS exposed
               FROM pg_catalog.pg_namespace s
              WHERE s.nspname OPERATOR(pg_catalog.!~) '^pg_' AND s.nspname OPERATOR(pg_catalog.<>) 'information_schema'
    LOOP
        IF r.exposed AND opening THEN
            EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA %s TO anon, authenticated, service_role', r.name);
        ELSIF NOT r.exposed AND r.name OPERATOR(pg_catalog.<>) ALL (ARRAY['auth', 'extensions'])
              AND _platform.data_api_held(r.nspacl, roles, ARRAY['USAGE']) THEN
            EXECUTE pg_catalog.format('REVOKE USAGE ON SCHEMA %s FROM anon, authenticated, service_role', r.name);
        END IF;
        IF _platform.data_api_held(r.nspacl, roles || 0::oid, ARRAY['CREATE']) THEN
            EXECUTE pg_catalog.format('REVOKE CREATE ON SCHEMA %s FROM PUBLIC, anon, authenticated, service_role', r.name);
        END IF;
    END LOOP;
    -- What was remembered about objects that are gone.
    DELETE FROM _platform.data_api_relations x
     WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid OPERATOR(pg_catalog.=) x.oid);
    DELETE FROM _platform.data_api_functions x
     WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc q WHERE q.oid OPERATOR(pg_catalog.=) x.oid);
END
$f$;

-- ddl_command_end: grant when a condition starts to hold, take away when it stops, in the same
-- transaction as the change. Fails closed (see the module's documentation).
-- `event_triggers = off` for the function only: what it runs itself (grants, RLS) does not fire
-- it again. Only a superuser can set it; the function's owner is one, the tenant is not.
CREATE OR REPLACE FUNCTION _platform.data_api_ddl() RETURNS event_trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET event_triggers = off AS $f$
DECLARE
    cmd record;
    whole boolean := false;
    state text;
    settings record;
BEGIN
    SELECT d.enabled, d.auto_rls INTO settings FROM _platform.data_api d;
    IF NOT FOUND OR NOT settings.enabled THEN
        RETURN;
    END IF;
    BEGIN
        FOR cmd IN SELECT * FROM pg_catalog.pg_event_trigger_ddl_commands() LOOP
            IF cmd.command_tag OPERATOR(pg_catalog.=) 'GRANT' THEN
                -- A GRANT names no object here: the whole check, which only takes away.
                whole := true;
            ELSIF cmd.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass THEN
                IF settings.auto_rls
                   AND cmd.command_tag OPERATOR(pg_catalog.=) ANY (ARRAY['CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO'])
                   AND EXISTS (SELECT 1 FROM pg_catalog.pg_class k
                                WHERE k.oid OPERATOR(pg_catalog.=) cmd.objid
                                  AND k.relkind OPERATOR(pg_catalog.=) ANY (ARRAY['r', 'p']::"char"[])
                                  AND NOT k.relrowsecurity AND _platform.data_api_exposed(k.relnamespace)) THEN
                    EXECUTE pg_catalog.format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', cmd.object_identity);
                END IF;
                PERFORM _platform.data_api_relation(cmd.objid, true, true);
            ELSIF cmd.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass THEN
                PERFORM _platform.data_api_function(cmd.objid, cmd.command_tag OPERATOR(pg_catalog.~~) 'CREATE %', true);
            ELSIF cmd.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_namespace'::pg_catalog.regclass THEN
                -- A schema made or renamed: what is exposed may have changed.
                whole := true;
            END IF;
        END LOOP;
        IF whole THEN
            PERFORM _platform.data_api_sync(false);
        END IF;
    EXCEPTION WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
        -- Fails closed: what this command touched is taken away from the three roles, and the
        -- reason is kept for the console. If this fails too, the command is refused.
        FOR cmd IN SELECT * FROM pg_catalog.pg_event_trigger_ddl_commands()
                    WHERE classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass LOOP
            IF EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.oid OPERATOR(pg_catalog.=) cmd.objid
                       AND k.relkind OPERATOR(pg_catalog.=) ANY (ARRAY['r', 'p', 'v', 'm', 'f']::"char"[])) THEN
                EXECUTE pg_catalog.format('REVOKE ALL ON %s FROM anon, authenticated, service_role', cmd.object_identity);
                INSERT INTO _platform.data_api_relations (oid, open) VALUES (cmd.objid, false)
                    ON CONFLICT (oid) DO UPDATE SET open = false;
            END IF;
        END LOOP;
        UPDATE _platform.data_api
           SET error = pg_catalog.format('An event trigger of the Data API failed (SQLSTATE %s); what that command changed stays closed.', state),
               error_at = pg_catalog.now();
        RAISE WARNING 'Data API: the event trigger failed (SQLSTATE %); what this command changed stays closed', state;
    END;
END
$f$;

-- sql_drop: what was remembered about dropped objects goes (their oids may come back).
CREATE OR REPLACE FUNCTION _platform.data_api_drop() RETURNS event_trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
    DELETE FROM _platform.data_api_relations x USING pg_catalog.pg_event_trigger_dropped_objects() o
     WHERE o.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass AND x.oid OPERATOR(pg_catalog.=) o.objid;
    DELETE FROM _platform.data_api_functions x USING pg_catalog.pg_event_trigger_dropped_objects() o
     WHERE o.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass AND x.oid OPERATOR(pg_catalog.=) o.objid;
EXCEPTION WHEN OTHERS THEN
    -- A row left behind only keeps a reused oid closed.
    RAISE WARNING 'Data API: could not forget a dropped object';
END
$f$;

DO $do$ DECLARE f text; BEGIN
    FOREACH f IN ARRAY ARRAY['_platform.data_api_roles()', '_platform.data_api_held(aclitem[], oid[], text[])',
                             '_platform.data_api_exposed(oid)', '_platform.data_api_condition(oid)',
                             '_platform.data_api_relation(oid, boolean, boolean)',
                             '_platform.data_api_function(oid, boolean, boolean)', '_platform.data_api_sync(boolean)',
                             '_platform.data_api_ddl()', '_platform.data_api_drop()'] LOOP
        EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO postgres', f);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    END LOOP;
END $do$;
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
        Some(code) if code.len() == 5 && code.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            format!("The Data API could not be set up in this database (SQLSTATE {code}).")
        }
        _ => "The Data API could not be set up in this database.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgres::spec::tests::{VERIFIER, sample};
    use crate::postgres::spec::{PostgresSpec, parse_postgres_spec};

    const OTHER_VERIFIER: &str = "SCRAM-SHA-256$4096:dGxhc3RsYXN0bGFzdGxhcw==$c3RvcmVka2V5c3RvcmVka2V5c3RvcmVka2V5MTIzNA==:c2VydmVya2V5c2VydmVya2V5c2VydmVya2V5MTIzNA==";

    fn spec() -> PostgresSpec {
        let mut v = sample();
        v["extensions"] = serde_json::json!([]);
        v["data_api"] = serde_json::json!({
            "schemas": ["public", "api"], "auto_rls": true,
            "authenticator_verifier": VERIFIER, "service_verifier": OTHER_VERIFIER,
        });
        parse_postgres_spec(&v).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn the_verifiers_are_only_in_the_script_that_switches_on() {
        let spec = spec();
        let api = spec.data_api.as_ref().unwrap();
        let on = on(api);
        assert!(on.contains(VERIFIER) && on.contains(OTHER_VERIFIER));
        assert!(on.starts_with("BEGIN;\nSET LOCAL event_triggers = off;\n") && on.ends_with("COMMIT;\n"));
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
            } else {
                // The helpers: a SQL-standard body, no SET (it would keep them from being inlined).
                assert!(f.starts_with("auth.") && !head.contains("SET ") && f.contains("RETURN "), "{head}");
            }
        }
        assert_eq!(seen, 9);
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
        // Never more than a well-formed code from the server.
        assert!(!failure_sentence(Some("x'); DROP")).contains("DROP"));
        assert!(!failure_sentence(None).contains("SQLSTATE"));
    }

    /// Against a real server: `OXA_TEST_PG_BIN` names the directory of PostgreSQL 18's `initdb`
    /// and `postgres` (CI's `test` job installs it). Without it these tests pass without running,
    /// unless `OXA_TEST_PG_REQUIRED` is set.
    mod server {
        use std::path::PathBuf;
        use std::process::{Child, Command, Stdio};
        use std::time::Duration;

        use super::super::*;
        use super::spec;
        use crate::postgres::sql;
        use crate::postgres::wire::{PgConn, PgError};

        const T: Duration = Duration::from_secs(60);

        struct Server {
            child: Child,
            socket: PathBuf,
            _dir: tempfile::TempDir,
        }

        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }

        impl Server {
            /// A fresh cluster with the agent's roles and `main`, Data API not yet on.
            async fn start() -> Option<Self> {
                let Some(bin) = std::env::var_os("OXA_TEST_PG_BIN") else {
                    assert!(std::env::var_os("OXA_TEST_PG_REQUIRED").is_none(), "OXA_TEST_PG_BIN is not set");
                    eprintln!("OXA_TEST_PG_BIN is not set: skipped");
                    return None;
                };
                let bin = PathBuf::from(bin);
                let dir = tempfile::tempdir().unwrap();
                let data = dir.path().join("data");
                let status = Command::new(bin.join("initdb"))
                    .args(["-U", "postgres", "--auth=trust", "--no-sync", "-E", "UTF8", "--locale=C", "-D"])
                    .arg(&data)
                    .stdout(Stdio::null())
                    .status()
                    .unwrap();
                assert!(status.success());
                let child = Command::new(bin.join("postgres"))
                    .arg("-D")
                    .arg(&data)
                    .arg("-k")
                    .arg(dir.path())
                    .args(["-c", "listen_addresses=", "-c", "fsync=off", "-c", "max_connections=20"])
                    .stdout(Stdio::null())
                    .stderr(std::fs::File::create(dir.path().join("server.log")).unwrap())
                    .spawn()
                    .unwrap();
                let server = Self { child, socket: dir.path().join(".s.PGSQL.5432"), _dir: dir };
                let mut admin = server.su_db(sql::ADMIN_DB).await;
                let spec = spec();
                admin.query(&sql::roles(&spec), T).await.unwrap();
                let postgres = admin.query_one(sql::POSTGRES_EXISTS, T).await.unwrap();
                admin.query(sql::make_main(postgres.as_deref() == Some("1")), T).await.unwrap();
                admin.close().await;
                server.su().await.query(&sql::main(&spec), T).await.unwrap();
                Some(server)
            }

            async fn su_db(&self, db: &str) -> PgConn {
                for _ in 0..300 {
                    match PgConn::connect(&self.socket, "postgres", db, T).await {
                        Ok(c) => return c,
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
                panic!("the test server did not start");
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

            async fn on(&self) -> Result<(), PgError> {
                let mut c = self.su().await;
                let r = c.query(&on(spec().data_api.as_ref().unwrap()), T).await.map(drop);
                if r.is_err() {
                    c.query("ROLLBACK", T).await.unwrap();
                    c.query(NOLOGIN, T).await.unwrap();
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

        fn table(role: &str, t: &str, privilege: &str) -> String {
            format!("SELECT has_table_privilege('{role}', '{t}', '{privilege}')")
        }

        #[tokio::test]
        async fn grants_follow_section_2() {
            let Some(pg) = Server::start().await else { return };
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE before_on (x int); ALTER TABLE before_on ENABLE ROW LEVEL SECURITY;").await;
            ok(&mut m, "CREATE TABLE before_plain (x int); GRANT SELECT ON before_plain TO PUBLIC;").await;
            pg.on().await.unwrap();
            // Switching on opens what holds, nothing else.
            assert!(pg.yes(&table("anon", "public.before_on", "SELECT")).await);
            assert!(!pg.yes(&table("anon", "public.before_plain", "SELECT")).await, "PUBLIC's grant goes too");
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
                 GRANT TRUNCATE, REFERENCES, TRIGGER, MAINTAIN ON notes TO authenticated, service_role;",
            )
            .await;
            assert!(!pg.yes(&table("anon", "public.plain", "SELECT")).await);
            assert!(!pg.yes("SELECT has_column_privilege('authenticated', 'public.plain', 'x', 'SELECT')").await);
            for p in ["TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"] {
                assert!(!pg.yes(&table("authenticated", "public.notes", p)).await, "{p}");
                assert!(!pg.yes(&table("service_role", "public.notes", p)).await, "{p}");
            }

            // Column privileges set by the project are kept.
            ok(&mut m, "CREATE TABLE people (name text, secret text); REVOKE ALL ON people FROM anon; GRANT SELECT (name) ON people TO anon;").await;
            pg.off().await;
            // Made while it is off: column grants, then RLS. Switching on adds no table grant.
            ok(&mut m, "CREATE TABLE cols (a int, b int); ALTER TABLE cols ENABLE ROW LEVEL SECURITY; GRANT SELECT (a) ON cols TO anon;").await;
            pg.on().await.unwrap();
            assert!(!pg.yes(&table("anon", "public.cols", "SELECT")).await, "no table grant over column grants");
            assert!(pg.yes("SELECT has_column_privilege('anon', 'public.cols', 'a', 'SELECT')").await);
            assert!(pg.yes("SELECT has_column_privilege('anon', 'public.people', 'name', 'SELECT')").await);
            assert!(!pg.yes("SELECT has_column_privilege('anon', 'public.people', 'secret', 'SELECT')").await);

            // Views, materialized views, a schema that is not exposed.
            ok(&mut m, "CREATE VIEW v_owner AS SELECT 1 AS x; GRANT SELECT ON v_owner TO anon;").await;
            ok(&mut m, "CREATE VIEW v_invoker WITH (security_invoker = true) AS SELECT 1 AS x").await;
            ok(&mut m, "CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x; GRANT SELECT ON mv TO anon, service_role;").await;
            assert!(!pg.yes(&table("anon", "public.v_owner", "SELECT")).await);
            assert!(pg.yes(&table("anon", "public.v_invoker", "SELECT")).await);
            assert!(!pg.yes(&table("anon", "public.mv", "SELECT")).await);
            ok(
                &mut m,
                "CREATE SCHEMA hidden; CREATE TABLE hidden.t (x int); ALTER TABLE hidden.t ENABLE ROW LEVEL SECURITY; \
                 GRANT USAGE ON SCHEMA hidden TO anon; GRANT SELECT ON hidden.t TO anon, service_role;",
            )
            .await;
            assert!(!pg.yes(&table("anon", "hidden.t", "SELECT")).await);
            assert!(!pg.yes(&table("service_role", "hidden.t", "SELECT")).await);
            assert!(!pg.yes("SELECT has_schema_privilege('anon', 'hidden', 'USAGE')").await);
            // No CREATE anywhere, no TEMPORARY.
            ok(&mut m, "GRANT CREATE ON SCHEMA public TO anon").await;
            for role in ["anon", "authenticated", "service_role"] {
                assert!(!pg.yes(&format!("SELECT has_schema_privilege('{role}', 'public', 'CREATE')")).await);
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
                "CREATE OR REPLACE FUNCTION _platform.data_api_sync(boolean) RETURNS void LANGUAGE sql AS ''",
                "UPDATE _platform.data_api SET enabled = false",
                "DELETE FROM _platform.data_api_relations",
                "DROP FUNCTION auth.uid()",
                "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql AS 'SELECT NULL::uuid'",
                "CREATE FUNCTION auth.mine() RETURNS int LANGUAGE sql AS 'SELECT 1'",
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
                assert!(code == "42501" || code == "42809", "{sql}: {code}");
            }
            assert!(!pg.yes("SELECT pg_has_role('migration', 'service_role', 'MEMBER')").await);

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
            ok(
                &mut m,
                r#"SELECT set_config('request.jwt.claims', '{"sub": "11111111-1111-1111-1111-111111111111"}', false)"#,
            )
            .await;
            let uid = m.query_one("SELECT auth.uid()::text", T).await.unwrap();
            assert_eq!(uid.as_deref(), Some("11111111-1111-1111-1111-111111111111"));
            // A tenant's TEMPORARY objects and session are gone once it ends; the shadows stay in
            // the tenant's own schema and still change nothing for a new table.
            drop(m);
            let mut m = pg.tenant().await;
            ok(&mut m, "CREATE TABLE after_shadows (x int)").await;
            assert!(pg.yes(&table("anon", "public.after_shadows", "SELECT")).await);
        }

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
            ok(&mut m, "DROP SCHEMA auth").await;
            pg.on().await.unwrap();
            for r in login(&pg).await {
                r.unwrap();
            }

            // The trigger fails: the DDL goes through, what it touched stays closed, the reason is kept.
            let mut su = pg.su().await;
            ok(&mut su, "ALTER TABLE _platform.data_api_relations ADD CONSTRAINT test_only CHECK (NOT open) NOT VALID")
                .await;
            ok(&mut m, "CREATE TABLE broken (x int)").await;
            assert!(!pg.yes(&table("anon", "public.broken", "SELECT")).await);
            assert!(!pg.yes(&table("service_role", "public.broken", "SELECT")).await);
            let answer = pg.ask(STATE).await;
            let (state, error) = parse_state(Some(answer.as_str()));
            assert_eq!(state, "on");
            assert!(error.unwrap().contains("SQLSTATE 23514"));
            // It fails even when closing: the DDL is refused; switching off gives the DDL back.
            ok(&mut su, "ALTER TABLE _platform.data_api_relations DROP CONSTRAINT test_only; ALTER TABLE _platform.data_api_relations ADD CONSTRAINT test_only CHECK (false) NOT VALID;").await;
            refused(&mut m, "CREATE TABLE refused (x int)").await;
            let mut session = pg.login("authenticator").await.unwrap();
            pg.off().await;
            ok(&mut m, "CREATE TABLE after_off (x int)").await;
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
    }
}
