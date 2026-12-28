-- Realtime: what changes in a table is noted for whoever listens to it (`docs/data-api.md` section 10).
--
-- The tables are those of the publication `supabase_realtime`. Nothing is replicated: each of them has a trigger that
-- notes the keys of changed rows while somebody listens. The service takes the notes, and reads the rows as those who
-- listen.
--
-- A trigger that fails would make the project's own write fail. So its function does one thing, is written anew with
-- the table's key, calls nothing of the project's (not even a cast of a type of its own), and belongs to a role that
-- may do nothing else.
--
-- The backend's tests of the service have a copy of this file (`data/tests/changes.sql`).

-- What has changed, for a moment. Unlogged: after a crash nobody listens any more.
CREATE UNLOGGED TABLE IF NOT EXISTS _platform.changes (
    rel  oid NOT NULL,
    kind "char" NOT NULL,
    key  text[] NOT NULL,
    -- The key before an UPDATE.
    was  text[],
    at   timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp()
) WITH (autovacuum_vacuum_threshold = 2000, autovacuum_vacuum_scale_factor = 0);

DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'oxa_changes') THEN
        CREATE ROLE oxa_changes;
    END IF;
END $do$;
ALTER ROLE oxa_changes NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT NOBYPASSRLS;
GRANT USAGE ON SCHEMA _platform TO oxa_changes;
GRANT INSERT ON _platform.changes TO oxa_changes;

-- The tables of the publication, and what the function of their triggers says (`src`). `why`: what keeps a table from
-- being told of. `leaves`: where its rows are, itself or its partitions.
CREATE OR REPLACE FUNCTION _platform.changes_published()
    RETURNS TABLE (rel oid, leaves oid[], src text, dated boolean, why text)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT c.oid,
           CASE c.relkind
               WHEN 'p' THEN ARRAY(SELECT t.relid::oid FROM pg_partition_tree(c.oid) t JOIN pg_class l ON l.oid = t.relid
                                    WHERE t.isleaf AND l.relkind = 'r' ORDER BY 1)
               ELSE ARRAY[c.oid] END,
           format($src$ BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO _platform.changes (rel, kind, key) VALUES (%1$s, 'I', ARRAY[%2$s]);
    ELSIF TG_OP = 'UPDATE' THEN
        INSERT INTO _platform.changes (rel, kind, key, was) VALUES (%1$s, 'U', ARRAY[%2$s], ARRAY[%3$s]);
    ELSE
        INSERT INTO _platform.changes (rel, kind, key) VALUES (%1$s, 'D', ARRAY[%3$s]);
    END IF;
    RETURN NULL;
END -- key %4$s, types %5$s
$src$, c.oid, k.new, k.old, k.attnums, k.types),
           coalesce(k.dated, false),
           CASE WHEN NOT _platform.data_api_exposed(c.relnamespace) THEN 'not_exposed'
                WHEN k.types IS NULL THEN 'no_key'
                WHEN NOT k.known THEN 'key_type' END
      FROM pg_publication p
      JOIN pg_publication_rel r ON r.prpubid = p.oid
      JOIN pg_class c ON c.oid = r.prrelid
      -- Text of these types reads back as the same value, whatever the session's settings. The first column's equality
      -- has to be leakproof, or Postgres would look through the whole table for a key as soon as RLS is on.
      LEFT JOIN LATERAL (
           SELECT string_agg(format(s.say, 'NEW', a.attname), ', ' ORDER BY o.n) AS new,
                  string_agg(format(s.say, 'OLD', a.attname), ', ' ORDER BY o.n) AS old,
                  string_agg(a.attnum::text, ' ' ORDER BY o.n) AS attnums,
                  string_agg(b.oid::text, ' ' ORDER BY o.n) AS types,
                  bool_or(b.typname IN ('date', 'timestamp', 'timestamptz')) AS dated,
                  bool_and((a.atttypid = b.oid AND b.typtype = 'e' OR (b.typnamespace = 'pg_catalog'::regnamespace AND b.typname IN (
                               'int2', 'int4', 'int8', 'oid', 'numeric', 'text', 'varchar', 'bpchar', 'char', 'name', 'uuid',
                               'bool', 'date', 'timestamp', 'timestamptz', 'time', 'bytea', 'inet', 'cidr', 'macaddr', 'macaddr8')))
                           AND (o.n > 1 OR EXISTS (
                               SELECT 1 FROM pg_opclass f
                                 JOIN pg_amop m ON m.amopfamily = f.opcfamily AND m.amopstrategy = 3
                                                AND m.amoplefttype = f.opcintype AND m.amoprighttype = f.opcintype
                                 JOIN pg_operator e ON e.oid = m.amopopr JOIN pg_proc q ON q.oid = e.oprcode
                                WHERE f.oid = i.indclass[0] AND q.proleakproof))) AS known
             FROM pg_index i
             CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY o(attnum, n)
             JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = o.attnum
             JOIN pg_type b ON b.oid = pg_basetype(a.atttypid::regtype)::oid
             CROSS JOIN LATERAL (SELECT CASE b.typtype WHEN 'e' THEN 'pg_catalog.textin(pg_catalog.enum_out(%s.%I))'
                                                       ELSE '%s.%I::pg_catalog.text' END AS say) s
            WHERE i.indrelid = c.oid AND i.indisprimary AND o.n <= i.indnkeyatts) k ON true
     WHERE p.pubname = 'supabase_realtime' AND c.relkind IN ('r', 'p')
       -- A partition whose whole table is there too: that one speaks for it.
       AND NOT EXISTS (SELECT 1 FROM pg_partition_ancestors(c.oid) u JOIN pg_publication_rel x ON x.prrelid = u.relid
                        WHERE u.relid <> c.oid AND x.prpubid = p.oid)
     ORDER BY c.oid
$f$;

-- Every such table has its trigger, with a function that knows its key, and no other table has one (`wanted` false:
-- none has). Returns whether that was not so.
CREATE OR REPLACE FUNCTION _platform.changes_sync(wanted boolean) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET event_triggers = off AS $f$
DECLARE
    rels oid[] := '{}';
    pairs text[] := '{}';
    moved boolean := false;
    before text;
    t record;
    l oid;
BEGIN
    FOR t IN SELECT p.* FROM _platform.changes_published() p WHERE wanted AND p.why IS NULL LOOP
        rels := rels || t.rel;
        SELECT f.prosrc INTO before FROM pg_proc f
         WHERE f.pronamespace = '_platform'::regnamespace AND f.proname = 'changed_' || t.rel;
        IF before IS DISTINCT FROM t.src THEN
            -- Until when somebody listens, in seconds, and how many rows were noted. A sequence says it at once to
            -- everybody, also to a transaction that has begun before, and no writer waits for it.
            EXECUTE format('CREATE UNLOGGED SEQUENCE IF NOT EXISTS _platform.listened_%s', t.rel);
            EXECUTE format('CREATE UNLOGGED SEQUENCE IF NOT EXISTS _platform.counted_%s', t.rel);
            EXECUTE format('GRANT SELECT ON SEQUENCE _platform.listened_%s TO PUBLIC', t.rel);
            EXECUTE format('GRANT USAGE ON SEQUENCE _platform.counted_%s TO PUBLIC', t.rel);
            EXECUTE format('CREATE OR REPLACE FUNCTION _platform.changed_%s() RETURNS trigger LANGUAGE plpgsql '
                           'SECURITY DEFINER SET search_path = pg_catalog, pg_temp %s AS %L',
                           t.rel, CASE WHEN t.dated THEN 'SET datestyle = ''ISO, YMD''' ELSE '' END, t.src);
            EXECUTE format('ALTER FUNCTION _platform.changed_%s() OWNER TO oxa_changes', t.rel);
            EXECUTE format('REVOKE ALL ON FUNCTION _platform.changed_%s() FROM PUBLIC', t.rel);
            IF before IS NOT NULL AND substring(before, 'END -- key ([0-9 ]+), types [0-9 ]+\s*$')
                                      IS DISTINCT FROM substring(t.src, 'END -- key ([0-9 ]+), types [0-9 ]+\s*$') THEN
                -- Its notes are of another key, or there were none for a while: whoever listens is told that some
                -- were left out.
                DELETE FROM _platform.changes c WHERE c.rel = t.rel;
                PERFORM setval(format('_platform.counted_%s', t.rel), 10001);
            END IF;
            moved := true;
        END IF;
        FOREACH l IN ARRAY t.leaves LOOP
            pairs := pairs || (l || ' ' || t.rel);
            IF NOT EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid = l AND g.tgname = 'oxarium_changes_' || t.rel) THEN
                -- The condition is looked at for each row before it is kept for the function: at most so many rows of
                -- one statement take memory, and nothing is called while nobody listens.
                EXECUTE format('CREATE TRIGGER oxarium_changes_%1$s AFTER INSERT OR UPDATE OR DELETE ON %2$s FOR EACH ROW '
                               'WHEN (to_timestamp(pg_sequence_last_value(''_platform.listened_%1$s''::regclass)::float8) > now() '
                               'AND nextval(''_platform.counted_%1$s''::regclass) <= 10000) '
                               'EXECUTE FUNCTION _platform.changed_%1$s()', t.rel, l::regclass);
                -- Like the triggers of a foreign key: it is part of no dump, and no tool takes it for the project's.
                UPDATE pg_trigger SET tgisinternal = true WHERE tgrelid = l AND tgname = 'oxarium_changes_' || t.rel;
                moved := true;
            END IF;
        END LOOP;
    END LOOP;
    FOR t IN SELECT g.tgrelid, g.tgname FROM pg_trigger g JOIN pg_proc f ON f.oid = g.tgfoid
              WHERE f.pronamespace = '_platform'::regnamespace AND f.proname LIKE 'changed\_%'
                AND NOT (g.tgrelid || ' ' || substr(f.proname, 9)) = ANY (pairs) LOOP
        EXECUTE format('DROP TRIGGER %I ON %s', t.tgname, t.tgrelid::regclass);
        moved := true;
    END LOOP;
    FOR t IN SELECT substr(f.proname, 9)::oid AS rel FROM pg_proc f
              WHERE f.pronamespace = '_platform'::regnamespace AND f.proname LIKE 'changed\_%'
                AND NOT substr(f.proname, 9)::oid = ANY (rels) LOOP
        EXECUTE format('DROP FUNCTION _platform.changed_%s()', t.rel);
        EXECUTE format('DROP SEQUENCE IF EXISTS _platform.listened_%1$s, _platform.counted_%1$s', t.rel);
        DELETE FROM _platform.changes c WHERE c.rel = t.rel;
        moved := true;
    END LOOP;
    RETURN moved;
END
$f$;

-- After every command: it may have changed a key or the publication.
CREATE OR REPLACE FUNCTION _platform.changes_ddl() RETURNS event_trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET event_triggers = off AS $f$
DECLARE
    state text;
    t record;
BEGIN
    IF _platform.changes_sync(true) THEN
        PERFORM _platform.data_api_changed();
        UPDATE _platform.data_api SET error = NULL, error_at = NULL WHERE error LIKE 'Realtime %';
    END IF;
    FOR t IN SELECT p.rel::regclass AS name, p.why FROM pg_event_trigger_ddl_commands() c
               JOIN pg_publication_rel r ON c.classid = 'pg_publication_rel'::regclass AND r.oid = c.objid
               JOIN _platform.changes_published() p ON p.rel = r.prrelid WHERE p.why IS NOT NULL LOOP
        RAISE WARNING 'Realtime does not send the changes of %: %', t.name,
            CASE t.why WHEN 'no_key' THEN 'it has no primary key'
                       WHEN 'not_exposed' THEN 'its schema is not exposed by the Data API'
                       ELSE 'its primary key has a type that it cannot follow' END;
    END LOOP;
EXCEPTION
    -- The command waits for others as every command does.
    WHEN lock_not_available OR deadlock_detected THEN RAISE;
    WHEN OTHERS THEN
        GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
        -- A function that names a column which is gone would make every write to its table fail. So all of them say
        -- nothing until a later command or the agent's next start is followed.
        FOR t IN SELECT f.proname FROM pg_proc f
                  WHERE f.pronamespace = '_platform'::regnamespace AND f.proname LIKE 'changed\_%' LOOP
            EXECUTE format('CREATE OR REPLACE FUNCTION _platform.%I() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER '
                           'SET search_path = pg_catalog, pg_temp AS ''BEGIN RETURN NULL; END''', t.proname);
        END LOOP;
        UPDATE _platform.data_api
           SET error = format('Realtime could not follow a change of the schema (SQLSTATE %s); it sends no changes of tables.', state),
               error_at = now();
        RAISE WARNING 'Realtime could not follow this command (SQLSTATE %); it sends no changes of tables', state;
END
$f$;

-- Whether everybody with the role `r` reads the same rows of `rel`: no policy looks at who asks. Only what is known to
-- be blind counts: columns, constants, and functions of Postgres that say the same to everybody.
CREATE OR REPLACE FUNCTION _platform.changes_alike(rel oid, r oid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT NOT EXISTS (
        SELECT 1 FROM pg_policy p
         WHERE p.polrelid = rel AND p.polcmd IN ('r', '*') AND p.polqual IS NOT NULL
           AND EXISTS (SELECT 1 FROM unnest(p.polroles) q WHERE CASE WHEN q = 0 THEN true ELSE pg_has_role(r, q, 'MEMBER') END)
           AND (EXISTS (SELECT 1 FROM regexp_matches(p.polqual::text, '\{([^ }]+)', 'g') m
                         WHERE m[1] NOT IN ('VAR', 'CONST', 'OPEXPR', 'DISTINCTEXPR', 'SCALARARRAYOPEXPR', 'FUNCEXPR', 'BOOLEXPR',
                                            'NULLTEST', 'BOOLEANTEST', 'RELABELTYPE', 'COERCEVIAIO', 'COALESCEEXPR', 'ARRAYEXPR',
                                            'CASEEXPR', 'CASEWHEN', 'CASETESTEXPR'))
                OR EXISTS (SELECT 1 FROM regexp_matches(p.polqual::text, ':(?:funcid|opfuncid) (\d+)', 'g') m
                             LEFT JOIN pg_proc f ON f.oid = m[1]::oid AND f.pronamespace = 'pg_catalog'::regnamespace
                                                AND (f.provolatile = 'i' OR f.proname = 'now')
                            WHERE f.oid IS NULL)
                -- Reading text as a type of the project's may run its own checks.
                OR EXISTS (SELECT 1 FROM regexp_matches(p.polqual::text, ':resulttype (\d+)', 'g') m
                             LEFT JOIN pg_type y ON y.oid = m[1]::oid AND y.typnamespace = 'pg_catalog'::regnamespace
                            WHERE y.oid IS NULL)))
$f$;

-- For the service: the tables, with what it needs to read a row by its key and to say what its columns are. A column of
-- the key: its name, and the type of a list of its values. One of all columns: its name, its type's name, the type of a
-- list of its values (0: there is none), the schema of the operators that may compare them (null: none may, for they are
-- the project's own), and who may read it (1 anon, 2 authenticated, 4 service_role). `whole`: who may read all of them,
-- and the row's version. `alike`: whose rows are the same for everybody with that role.
CREATE OR REPLACE FUNCTION _platform.changes_tables() RETURNS json
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    WITH who AS (SELECT r.oid, CASE r.rolname WHEN 'anon' THEN 1 WHEN 'authenticated' THEN 2 ELSE 4 END AS bit
                   FROM pg_roles r WHERE r.rolname IN ('anon', 'authenticated', 'service_role'))
    SELECT coalesce(json_agg(json_build_object(
               'rel', p.rel::bigint, 'schema', n.nspname, 'table', c.relname, 'partitioned', c.relkind = 'p', 'why', p.why,
               'key', (SELECT coalesce(json_agg(json_build_array(a.attname, b.typarray::bigint) ORDER BY o.n), '[]')
                         FROM pg_index i
                         CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY o(attnum, n)
                         JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = o.attnum
                         JOIN pg_type b ON b.oid = pg_basetype(a.atttypid::regtype)::oid
                        WHERE i.indrelid = c.oid AND i.indisprimary AND o.n <= i.indnkeyatts),
               'columns', (SELECT coalesce(json_agg(json_build_array(a.attname, y.typname, b.typarray::bigint,
                                                        CASE WHEN b.typarray = 0 THEN NULL
                                                             WHEN b.typtype = 'e' THEN 'pg_catalog'
                                                             WHEN n2.nspname IN ('pg_catalog', 'extensions') THEN n2.nspname END,
                                                        (SELECT coalesce(sum(w.bit), 0) FROM who w
                                                          WHERE has_column_privilege(w.oid, c.oid, a.attnum, 'SELECT')))
                                                    ORDER BY a.attnum), '[]')
                             FROM pg_attribute a JOIN pg_type y ON y.oid = a.atttypid
                             JOIN pg_type b ON b.oid = pg_basetype(a.atttypid::regtype)::oid
                             JOIN pg_namespace n2 ON n2.oid = b.typnamespace
                            WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped),
               'whole', (SELECT coalesce(sum(w.bit), 0) FROM who w WHERE has_table_privilege(w.oid, c.oid, 'SELECT')),
               'alike', (SELECT coalesce(sum(w.bit), 0) FROM who w WHERE w.bit = 4 OR _platform.changes_alike(c.oid, w.oid)))
             ORDER BY p.rel), '[]')
      FROM _platform.changes_published() p JOIN pg_class c ON c.oid = p.rel JOIN pg_namespace n ON n.oid = c.relnamespace
$f$;

-- The transactions that are writing to a table or to a partition of it, and since when they are there.
CREATE OR REPLACE FUNCTION _platform.changes_writing(rel oid) RETURNS TABLE (xact text, since timestamptz)
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT DISTINCT k.virtualtransaction, coalesce(a.xact_start, '-infinity')
      FROM pg_locks k LEFT JOIN pg_stat_activity a ON a.pid = k.pid
     WHERE k.locktype = 'relation' AND k.granted AND k.pid IS DISTINCT FROM pg_backend_pid()
       AND k.database = (SELECT d.oid FROM pg_database d WHERE d.datname = current_database())
       AND k.mode IN ('RowExclusiveLock', 'ShareRowExclusiveLock', 'ExclusiveLock', 'AccessExclusiveLock')
       AND k.relation IN (SELECT $1 UNION ALL SELECT l.relid FROM pg_partition_tree($1) l)
$f$;

-- For the service: these tables are listened to for so many seconds more (0: no longer). `listened`: those that are now.
-- A table is not when a command that has not ended yet takes it away. `fresh`: those to which nobody has listened until
-- now. What a transaction has written to them before is not noted. So each comes with the transactions that are writing
-- to it: when they are gone (`changes_writers`), whoever looks at the table sees all that is not told.
CREATE OR REPLACE FUNCTION _platform.changes_listen(rels bigint[], seconds integer) RETURNS json
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1ms' AS $f$
DECLARE
    here bigint := extract(epoch FROM clock_timestamp());
    listened bigint[] := '{}';
    fresh bigint[] := '{}';
    until bigint;
    t record;
BEGIN
    FOR t IN SELECT r.rel, to_regclass('_platform.listened_' || r.rel) AS flag,
                    to_regclass('_platform.counted_' || r.rel) AS counter FROM unnest(rels) r(rel) LOOP
        CONTINUE WHEN t.flag IS NULL OR t.counter IS NULL;
        BEGIN
            until := coalesce(pg_sequence_last_value(t.flag), 0);
            IF until <= here THEN
                PERFORM setval(t.counter, 1, false);
            END IF;
            PERFORM setval(t.flag, here + seconds);
        EXCEPTION WHEN lock_not_available THEN
            CONTINUE;
        END;
        listened := listened || t.rel;
        IF until <= here OR seconds = 0 THEN
            fresh := fresh || t.rel;
        END IF;
    END LOOP;
    IF fresh <> '{}' THEN
        -- Notes that nobody took.
        DELETE FROM _platform.changes c
         WHERE c.ctid = ANY (ARRAY(SELECT x.ctid FROM _platform.changes x WHERE x.rel::bigint = ANY (fresh)
                                   FOR UPDATE SKIP LOCKED));
    END IF;
    IF seconds = 0 THEN
        RETURN '{"listened": [], "fresh": []}';
    END IF;
    RETURN json_build_object('listened', listened, 'fresh', (
        SELECT coalesce(json_agg(json_build_array(f.rel, (SELECT coalesce(json_agg(w.xact), '[]')
                                                            FROM _platform.changes_writing(f.rel::oid) w))), '[]')
          FROM unnest(fresh) f(rel)));
END
$f$;

-- For the service: which of these transactions are still there.
CREATE OR REPLACE FUNCTION _platform.changes_writers(these text[]) RETURNS json
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    SELECT coalesce(json_agg(DISTINCT k.virtualtransaction), '[]') FROM pg_locks k
     WHERE k.locktype = 'relation' AND k.virtualtransaction = ANY (these)
$f$;

-- For the service: the notes, in the order of the changes, `most` of them at once.
--
-- Ten thousand of a table may wait, so that a large load stays about as fast as it is when nobody listens, and what
-- waits stays small. The others are left out, and `over` names the table, with the transactions that are writing to it:
-- when they are gone, whoever looks at the table sees what was left out.
CREATE OR REPLACE FUNCTION _platform.changes_take(rels bigint[], most integer) RETURNS json
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '1ms' AS $f$
DECLARE
    notes json;
    came oid[];
    over json[] := '{}';
    counted bigint;
    gone bigint;
    writing text[];
    oldest timestamptz;
    t record;
BEGIN
    WITH taken AS (
        DELETE FROM _platform.changes c
         WHERE c.ctid = ANY (ARRAY(SELECT x.ctid FROM _platform.changes x ORDER BY x.at LIMIT most FOR UPDATE SKIP LOCKED))
        RETURNING c.rel, c.kind, c.key, c.was, c.at)
    SELECT json_agg(json_build_array(n.rel::bigint, n.kind, n.key, n.was, (extract(epoch FROM n.at) * 1000)::bigint) ORDER BY n.at),
           coalesce(array_agg(n.rel), '{}')
      INTO notes, came FROM taken n;
    FOR t IN SELECT r.rel, to_regclass('_platform.counted_' || r.rel) AS counter,
                    (SELECT count(*) FROM unnest(came) c(rel) WHERE c.rel = r.rel::oid) AS came
               FROM unnest(rels) r(rel) LOOP
        BEGIN
            counted := pg_sequence_last_value(t.counter);
            CONTINUE WHEN counted IS NULL;
            gone := t.came;
            IF counted > 10000 OR counted > gone THEN
                SELECT array_agg(w.xact), min(w.since) INTO writing, oldest FROM _platform.changes_writing(t.rel::oid) w;
                -- What was counted, did not come and is not to come any more was rolled back: all of it when nobody is
                -- writing. Else a hundred with each call count as that, unless somebody has been writing for long: no
                -- transaction can fill the table.
                IF cardinality(came) < most THEN
                    gone := CASE WHEN writing IS NULL THEN counted
                                 WHEN oldest > clock_timestamp() - interval '10 seconds' THEN gone + 100
                                 ELSE gone END;
                END IF;
            END IF;
            PERFORM setval(t.counter, greatest(1, least(counted, 10000) - gone), least(counted, 10000) > gone);
        EXCEPTION WHEN lock_not_available THEN
            -- A command that has not ended yet takes the table away.
            CONTINUE;
        END;
        IF counted > 10000 THEN
            over := over || json_build_array(t.rel, coalesce(writing, '{}'));
        END IF;
    END LOOP;
    IF notes IS NULL AND cardinality(over) = 0 THEN
        RETURN NULL;
    END IF;
    RETURN json_build_object('changes', coalesce(notes, '[]'), 'over', over);
END
$f$;

DO $do$ DECLARE f regprocedure; BEGIN
    FOR f IN SELECT p.oid::pg_catalog.regprocedure FROM pg_catalog.pg_proc p
              WHERE p.pronamespace = '_platform'::regnamespace AND p.proname LIKE 'changes\_%' LOOP
        EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO postgres', f);
        EXECUTE pg_catalog.format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    END LOOP;
END $do$;
GRANT EXECUTE ON FUNCTION _platform.changes_tables(), _platform.changes_listen(bigint[], integer),
    _platform.changes_writers(text[]), _platform.changes_take(bigint[], integer) TO oxa_service;

SELECT _platform.changes_sync(true);
DROP EVENT TRIGGER IF EXISTS oxarium_data_api_realtime;
CREATE EVENT TRIGGER oxarium_data_api_realtime ON ddl_command_end EXECUTE FUNCTION _platform.changes_ddl();
