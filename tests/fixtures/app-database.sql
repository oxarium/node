-- What apps have in their databases, written by the app's own role. The extension citext is there already.
CREATE EXTENSION unaccent;
CREATE EXTENSION hstore;
CREATE EXTENSION "uuid-ossp";
CREATE EXTENSION pg_trgm;
CREATE EXTENSION pgcrypto;
COMMENT ON EXTENSION hstore IS 'the app''s own words';
CREATE SCHEMA app;
CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');
CREATE TYPE span AS RANGE (subtype = float8);
CREATE DOMAIN email AS text CHECK (VALUE ~ '^[^@]+@[^@]+$');
CREATE COLLATION app.digits (provider = icu, locale = 'en-u-kn-true');
-- Functions that call others without their schema.
CREATE FUNCTION plain(t text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT lower(unaccent($1)) $$;
CREATE FUNCTION key_of(t text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN RETURN plain(t); END $$;
CREATE FUNCTION inside(t text) RETURNS text LANGUAGE sql IMMUTABLE BEGIN ATOMIC SELECT upper(t); END;
CREATE TABLE people (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    sort text GENERATED ALWAYS AS (key_of(name)) STORED,
    loud text GENERATED ALWAYS AS (upper(name)) VIRTUAL,
    mail email,
    how mood DEFAULT 'ok',
    more hstore,
    born uuid DEFAULT uuid_generate_v4(),
    team bigint,
    CONSTRAINT has_a_name CHECK (plain(name) <> '')
);
CREATE TABLE teams (id bigserial PRIMARY KEY, name text UNIQUE, lead bigint REFERENCES people (id) DEFERRABLE INITIALLY DEFERRED);
ALTER TABLE people ADD CONSTRAINT people_team FOREIGN KEY (team) REFERENCES teams (id) DEFERRABLE INITIALLY DEFERRED;
CREATE INDEX people_key ON people (key_of(name));
CREATE INDEX people_like ON people USING gin (name gin_trgm_ops) WHERE key_of(name) > '';
INSERT INTO people (name, mail, more) SELECT 'Zoë ' || n, 'p' || n || '@example.com', hstore('n', n::text) FROM generate_series(1, 2000) n;
INSERT INTO teams (name, lead) SELECT 'Team ' || n, n FROM generate_series(1, 20) n;
UPDATE people SET team = 1 + id % 20;
CREATE STATISTICS people_both (dependencies, ndistinct) ON name, team FROM people;
CREATE MATERIALIZED VIEW known AS SELECT id, inside(name) AS name FROM people WITH DATA;
CREATE MATERIALIZED VIEW unknown AS SELECT id, plain(name) AS name FROM people WITH NO DATA;
CREATE UNIQUE INDEX known_id ON known (id);
CREATE VIEW recent WITH (security_invoker = true) AS SELECT * FROM people ORDER BY id DESC LIMIT 10;
CREATE RULE people_kept AS ON DELETE TO teams WHERE old.id = 1 DO INSTEAD NOTHING;
CREATE TABLE app.events (at timestamptz NOT NULL, what jsonb NOT NULL) PARTITION BY RANGE (at);
CREATE TABLE app.events_1 PARTITION OF app.events FOR VALUES FROM ('2026-01-01') TO ('2026-07-01');
CREATE TABLE app.events_2 PARTITION OF app.events FOR VALUES FROM ('2026-07-01') TO ('2027-01-01');
CREATE INDEX ON app.events (at);
CREATE FUNCTION app.newest() RETURNS timestamptz LANGUAGE sql STABLE SECURITY DEFINER SET search_path = app AS $$ SELECT max(at) FROM events $$;
INSERT INTO app.events SELECT '2026-01-02'::timestamptz + n * interval '1 hour', jsonb_build_object('n', n) FROM generate_series(1, 8000) n;
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN new.name := trim(new.name); PERFORM plain(new.name); RETURN new; END $$;
CREATE TRIGGER touch BEFORE INSERT OR UPDATE ON people FOR EACH ROW EXECUTE FUNCTION touch();
CREATE TABLE notes (owner text, body text, seal bytea DEFAULT gen_random_bytes(16));
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notes FORCE ROW LEVEL SECURITY;
CREATE POLICY everybody ON notes USING (owner = current_setting('role'));
CREATE POLICY by_name ON notes AS PERMISSIVE FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);
INSERT INTO notes SELECT 'somebody', 'note ' || n FROM generate_series(1, 300) n;
DROP POLICY by_name ON notes;
CREATE POLICY by_name ON notes FOR SELECT TO CURRENT_USER USING (owner <> 'somebody');
CREATE TABLE sealed (x int);
INSERT INTO sealed VALUES (1), (2);
REVOKE ALL ON sealed FROM CURRENT_USER;
CREATE UNLOGGED TABLE cache (k text PRIMARY KEY, v text);
INSERT INTO cache VALUES ('a', 'b');
CREATE TABLE items (id int, name citext UNIQUE);
INSERT INTO items SELECT n, 'Item ' || n FROM generate_series(1, 500) n;
CREATE SEQUENCE app.numbers INCREMENT 5 START 100;
SELECT nextval('app.numbers'), nextval('app.numbers');
SELECT lo_from_bytea(0, decode(repeat('ab', 5000), 'hex'));
CREATE TABLE files (id int, content oid);
INSERT INTO files VALUES (1, lo_from_bytea(0, 'a large object'));
CREATE AGGREGATE app.joined (text) (sfunc = textcat, stype = text, initcond = '');
CREATE OPERATOR app.=~= (leftarg = text, rightarg = text, function = texteq);
CREATE FUNCTION app.to_mood(int) RETURNS mood LANGUAGE sql IMMUTABLE AS $$ SELECT 'ok'::mood $$;
CREATE CAST (int AS mood) WITH FUNCTION app.to_mood(int) AS ASSIGNMENT;
-- A schema that sessions find by the name of their role.
DO $$ BEGIN
    EXECUTE format('CREATE SCHEMA %I', current_user);
    EXECUTE format('CREATE TABLE %I.own (x int)', current_user);
END $$;
-- One of many schemas of the same kind: who works in it says so when it connects.
CREATE SCHEMA tenant;
SET search_path = tenant;
CREATE FUNCTION clean(t text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT btrim(t) $$;
CREATE FUNCTION label(t text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN RETURN '#' || clean(t); END $$;
CREATE TABLE things (id int, name text, label text GENERATED ALWAYS AS (label(name)) STORED);
CREATE INDEX ON things (label(name));
INSERT INTO things SELECT n, ' thing ' || n FROM generate_series(1, 100) n;
RESET search_path;
CREATE TEXT SEARCH CONFIGURATION app.simple (COPY = pg_catalog.simple);
CREATE PUBLICATION changes FOR TABLE people;
ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT ON TABLES TO PUBLIC;
GRANT SELECT ON people TO PUBLIC;
COMMENT ON SCHEMA public IS NULL;
COMMENT ON TABLE people IS 'everybody';
ALTER ROLE CURRENT_USER SET timezone = 'Asia/Jakarta';
DO $$ BEGIN
    EXECUTE format('ALTER DATABASE %I SET search_path = "$user", app, public, "Odd name"', current_database());
    EXECUTE format('ALTER ROLE %I IN DATABASE %I SET work_mem = ''8MB''', current_user, current_database());
END $$;
