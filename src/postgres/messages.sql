-- Realtime: messages from the database, and who may be in a private channel (`docs/data-api.md` section 10).
--
-- The names are those that migrations, policies and triggers use at Supabase. They are there as soon as the Data API is
-- on, also where Realtime is off: what a trigger of the project calls must not be missing.
--
-- `realtime.messages` belongs to the project: only a table's owner can make policies, and its policies say who reads and
-- who writes in a private channel. So its triggers and the types of its columns are the project's to change, too. What
-- the platform itself does with the table is done as `oxa_messages`, a role that may do nothing else. A superuser would
-- run what the project has put there.
--
-- The table is an outbox. A message is in it until the service has taken it, and none is kept while nobody is connected.
--
-- The backend's tests of the service have a copy of this file (`data/tests/messages.sql`).

DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'oxa_messages') THEN
        CREATE ROLE oxa_messages;
    END IF;
END $do$;
-- Without USAGE on `_platform` it finds none of the functions there, not even those that belong to it.
ALTER ROLE oxa_messages NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT BYPASSRLS;

-- Until when somebody is connected, in seconds, and what was put into the outbox: a message counts one, and one more for
-- each kilobyte. A sequence says it at once to everybody, also to a transaction that has begun before.
CREATE UNLOGGED SEQUENCE IF NOT EXISTS _platform.messages_until;
CREATE UNLOGGED SEQUENCE IF NOT EXISTS _platform.messages_counted;
GRANT SELECT ON SEQUENCE _platform.messages_until TO PUBLIC;
GRANT USAGE ON SEQUENCE _platform.messages_counted TO PUBLIC;

CREATE SCHEMA IF NOT EXISTS realtime AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA realtime FROM PUBLIC;
GRANT USAGE ON SCHEMA realtime TO PUBLIC;

-- The topic of the channel that is asked about, for the policies.
CREATE OR REPLACE FUNCTION realtime.topic() RETURNS text
    LANGUAGE sql STABLE PARALLEL SAFE
    RETURN NULLIF(current_setting('realtime.topic', true), '');

-- Whether somebody is connected, who may be waiting for a message.
CREATE OR REPLACE FUNCTION realtime.connected() RETURNS boolean
    LANGUAGE sql VOLATILE
    RETURN to_timestamp(coalesce(pg_sequence_last_value('_platform.messages_until'::regclass), 0)::float8) > clock_timestamp();

-- What keeps a message or leaves it out, for whoever inserts one: sixteen thousand of them or sixteen megabytes wait at
-- most, so that no statement fills the disk with them. It runs with the rights of who inserts, who does not see
-- `_platform`: hence the number instead of the sequence's name.
DO $do$ BEGIN
    EXECUTE format($sql$CREATE OR REPLACE FUNCTION _platform.messages_kept() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    size integer;
    units integer;
    counted bigint;
BEGIN
    IF NEW.skip_broadcast OR NEW.private IS NULL OR (NEW.payload IS NULL AND NEW.binary_payload IS NULL)
       OR NOT realtime.connected() THEN
        RETURN NULL;
    END IF;
    size := octet_length(json_build_array(NEW.topic, NEW.event, NEW.private, NEW.id, NEW.payload,
                                          translate(encode(NEW.binary_payload, 'base64'), E'\n', ''))::text);
    IF size > 262144 THEN
        RAISE WARNING 'Realtime sends no message larger than 256 kB: one of %% kB was left out', size / 1024;
        RETURN NULL;
    END IF;
    units := 1 + size / 1024;
    SELECT max(nextval(%1$s::oid)) INTO counted FROM generate_series(1, units);
    IF counted > 16384 THEN
        IF counted - units <= 16384 THEN
            RAISE WARNING 'Realtime: too many messages wait to be sent; the next ones are left out';
        END IF;
        RETURN NULL;
    END IF;
    RETURN NEW;
END
$f$$sql$, '_platform.messages_counted'::regclass::oid);
END $do$;

-- With the columns that it has at Supabase. Unlogged: after a crash nobody waits for these messages any more. The
-- grants and row level security are given once. What the project changes of them stays.
DO $do$ BEGIN
    IF to_regclass('realtime.messages') IS NULL THEN
        CREATE UNLOGGED TABLE realtime.messages (
            topic          text NOT NULL,
            extension      text NOT NULL,
            payload        jsonb,
            event          text,
            private        boolean DEFAULT false,
            updated_at     timestamp NOT NULL DEFAULT timezone('utc', clock_timestamp()),
            inserted_at    timestamp NOT NULL DEFAULT timezone('utc', clock_timestamp()),
            id             uuid NOT NULL DEFAULT gen_random_uuid(),
            binary_payload bytea,
            skip_broadcast boolean NOT NULL DEFAULT false,
            expires_at     timestamp,
            CONSTRAINT messages_payload_exclusive CHECK (payload IS NULL OR binary_payload IS NULL)
        ) WITH (autovacuum_vacuum_threshold = 2000, autovacuum_vacuum_scale_factor = 0,
                toast.autovacuum_vacuum_threshold = 2000, toast.autovacuum_vacuum_scale_factor = 0);
        ALTER TABLE realtime.messages ENABLE ROW LEVEL SECURITY;
        ALTER TABLE realtime.messages OWNER TO migration;
        GRANT SELECT, INSERT, UPDATE ON realtime.messages TO anon, authenticated, service_role;
        GRANT SELECT, INSERT, UPDATE, DELETE ON realtime.messages TO app;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'realtime.messages'::regclass AND tgname = 'oxarium_messages') THEN
        CREATE TRIGGER oxarium_messages BEFORE INSERT ON realtime.messages FOR EACH ROW
            WHEN (NEW.event IS NOT NULL) EXECUTE FUNCTION _platform.messages_kept();
        -- Like the triggers of a foreign key: it is part of no dump, and no tool takes it for the project's.
        UPDATE pg_trigger SET tgisinternal = true WHERE tgrelid = 'realtime.messages'::regclass AND tgname = 'oxarium_messages';
    END IF;
END $do$;
GRANT SELECT, INSERT, UPDATE, DELETE ON realtime.messages TO oxa_messages;

-- A message to everybody in the channel `topic`. It never makes the statement fail that has sent it.
CREATE OR REPLACE FUNCTION realtime.send(payload jsonb, event text, topic text, private boolean DEFAULT true) RETURNS void
    LANGUAGE plpgsql AS $f$
DECLARE
    generated_id uuid;
BEGIN
    IF NOT realtime.connected() THEN
        RETURN;
    END IF;
    generated_id := gen_random_uuid();
    IF jsonb_typeof(payload) = 'object' AND NOT payload ? 'id' THEN
        payload := jsonb_set(payload, '{id}', to_jsonb(generated_id));
    END IF;
    PERFORM set_config('realtime.topic', topic, true);
    INSERT INTO realtime.messages (id, payload, event, topic, private, extension)
        VALUES (generated_id, payload, event, topic, private, 'broadcast');
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'WarnSendingBroadcastMessage: %', SQLERRM;
END
$f$;

CREATE OR REPLACE FUNCTION realtime.send_binary(payload bytea, event text, topic text, private boolean DEFAULT true) RETURNS void
    LANGUAGE plpgsql AS $f$
BEGIN
    IF NOT realtime.connected() THEN
        RETURN;
    END IF;
    PERFORM set_config('realtime.topic', topic, true);
    INSERT INTO realtime.messages (binary_payload, event, topic, private, extension)
        VALUES (payload, event, topic, private, 'broadcast');
EXCEPTION WHEN OTHERS THEN
    RAISE WARNING 'WarnSendingBroadcastMessage: %', SQLERRM;
END
$f$;

-- For a trigger: the row as it was and as it is now.
CREATE OR REPLACE FUNCTION realtime.broadcast_changes(topic_name text, event_name text, operation text, table_name text,
                                                      table_schema text, NEW record, OLD record, level text DEFAULT 'ROW')
    RETURNS void LANGUAGE plpgsql AS $f$
BEGIN
    IF level = 'STATEMENT' THEN
        RAISE EXCEPTION 'function can only be triggered for each row, not for each statement';
    END IF;
    IF operation NOT IN ('INSERT', 'UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'Unexpected operation type: %', operation;
    END IF;
    IF realtime.connected() THEN
        PERFORM realtime.send(jsonb_build_object('old_record', OLD, 'record', NEW, 'operation', operation,
                                                 'table', table_name, 'schema', table_schema), event_name, topic_name);
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION 'Failed to process the row: %', SQLERRM;
END
$f$;

-- For the service, as a visitor: which of these extensions the policies let them read and write in the private channel
-- `topic_name`. They are asked as they always are, with rows: one that is there and may be seen or not, and one that the
-- visitor may insert or not. Nothing of it stays.
CREATE OR REPLACE FUNCTION realtime.authorize(topic_name text, read_extensions text[], write_extensions text[]) RETURNS json
    LANGUAGE plpgsql VOLATILE AS $f$
DECLARE
    may_read text[] := '{}';
    may_write text[] := '{}';
    places tid[];
    one text;
BEGIN
    -- Nobody waits until nothing is on the disk.
    PERFORM set_config('synchronous_commit', 'off', true);
    BEGIN
        PERFORM set_config('realtime.topic', topic_name, true);
        IF cardinality(read_extensions) > 0 THEN
            places := realtime.probe(topic_name, read_extensions);
            may_read := ARRAY(SELECT m.extension FROM realtime.messages m WHERE m.ctid = ANY (places));
        END IF;
        FOREACH one IN ARRAY write_extensions LOOP
            BEGIN
                INSERT INTO realtime.messages (topic, extension) VALUES (topic_name, one);
                may_write := may_write || one;
            EXCEPTION WHEN insufficient_privilege THEN
                NULL;
            END;
        END LOOP;
        RAISE SQLSTATE 'RTA01';
    EXCEPTION WHEN SQLSTATE 'RTA01' THEN
        NULL;
    END;
    RETURN json_build_object('read', may_read, 'write', may_write);
END
$f$;

CREATE OR REPLACE FUNCTION realtime.probe(topic_name text, extensions text[]) RETURNS tid[]
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
    WITH put AS (INSERT INTO realtime.messages (topic, extension) SELECT topic_name, e FROM unnest(extensions) e RETURNING ctid)
    SELECT array_agg(p.ctid) FROM put p
$f$;

-- For the service: somebody is connected for so many seconds more (0: nobody is any longer). `took` is what it has taken
-- since the last call, `more` whether it left some there.
CREATE OR REPLACE FUNCTION _platform.messages_listen(seconds integer, took bigint, more boolean) RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
    counted bigint := least(pg_sequence_last_value('_platform.messages_counted'), 16384);
    rest bigint := counted - took;
    writing bigint;
    oldest timestamptz;
BEGIN
    IF NOT realtime.connected() THEN
        rest := 0;
    ELSIF rest > 0 AND NOT more THEN
        -- What was counted and did not come: it is not committed yet, or it was rolled back. All of it was when nobody is
        -- writing. Else a hundred with each call count as that, unless somebody has been writing for long: no transaction
        -- can fill the table.
        SELECT count(*), min(coalesce(a.xact_start, '-infinity')) INTO writing, oldest
          FROM pg_locks k LEFT JOIN pg_stat_activity a ON a.pid = k.pid
         WHERE k.locktype = 'relation' AND k.granted AND k.relation = to_regclass('realtime.messages')
           AND k.database = (SELECT d.oid FROM pg_database d WHERE d.datname = current_database())
           AND k.pid IS DISTINCT FROM pg_backend_pid()
           AND k.mode IN ('RowExclusiveLock', 'ShareRowExclusiveLock', 'ExclusiveLock', 'AccessExclusiveLock');
        rest := CASE WHEN writing = 0 THEN 0
                     WHEN oldest > clock_timestamp() - interval '10 seconds' THEN rest - 100
                     ELSE rest END;
    END IF;
    IF counted IS NOT NULL THEN
        PERFORM setval('_platform.messages_counted', greatest(rest, 1), rest > 0);
    END IF;
    PERFORM setval('_platform.messages_until', floor(extract(epoch FROM clock_timestamp()))::bigint + seconds);
END
$f$;

-- For the service: the messages in the order in which they were sent, `most` of them and about `room` bytes at once.
-- `units`: what they counted. Each is its topic, its event, whether it is private, its id, and its payload or its bytes.
CREATE OR REPLACE FUNCTION _platform.messages_take(most integer, room integer) RETURNS text
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '50ms' AS $f$
DECLARE
    places tid[] := '{}';
    said text[] := '{}';
    size bigint := 0;
    units bigint := 0;
    more boolean := false;
    one text;
    m record;
BEGIN
    FOR m IN SELECT x.ctid AS place, x.topic, x.event, x.private, x.id, x.payload, x.binary_payload FROM realtime.messages x
              ORDER BY x.inserted_at LIMIT most FOR UPDATE SKIP LOCKED LOOP
        IF m.event IS NOT NULL THEN
            one := json_build_array(m.topic, m.event, m.private, m.id, m.payload,
                                    translate(encode(m.binary_payload, 'base64'), E'\n', ''))::text;
            IF size > 0 AND size + octet_length(one) > room THEN
                more := true;
                EXIT;
            END IF;
            size := size + octet_length(one);
            units := units + 1 + octet_length(one) / 1024;
            said := said || one;
        END IF;
        places := places || m.place;
    END LOOP;
    IF cardinality(places) = 0 THEN
        RETURN NULL;
    END IF;
    DELETE FROM realtime.messages x WHERE x.ctid = ANY (places);
    RETURN format('{"units":%s,"more":%s,"messages":[%s]}', units, (more OR cardinality(places) >= most)::text,
                  array_to_string(said, ','));
END
$f$;

-- For the service, before it says that somebody is connected: what nobody has taken is for nobody.
CREATE OR REPLACE FUNCTION _platform.messages_clear() RETURNS void
    LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '50ms' AS $f$
    DELETE FROM realtime.messages
$f$;

DO $do$ DECLARE f regprocedure; BEGIN
    FOR f IN SELECT p.oid::regprocedure FROM pg_proc p
              WHERE p.pronamespace = 'realtime'::regnamespace
                 OR (p.pronamespace = '_platform'::regnamespace AND p.proname LIKE 'messages\_%') LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', f,
                       CASE WHEN f IN ('realtime.probe(text, text[])'::regprocedure,
                                       '_platform.messages_take(integer, integer)'::regprocedure,
                                       '_platform.messages_clear()'::regprocedure) THEN 'oxa_messages' ELSE 'postgres' END);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    END LOOP;
END $do$;
GRANT EXECUTE ON FUNCTION realtime.topic(), realtime.connected(), realtime.send(jsonb, text, text, boolean),
    realtime.send_binary(bytea, text, text, boolean),
    realtime.broadcast_changes(text, text, text, text, text, record, record, text) TO PUBLIC;
GRANT EXECUTE ON FUNCTION realtime.authorize(text, text[], text[]), realtime.probe(text, text[]) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION _platform.messages_listen(integer, bigint, boolean), _platform.messages_take(integer, integer),
    _platform.messages_clear() TO oxa_service;
