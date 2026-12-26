-- An app of 500 MB, and what one day does to it.
CREATE TABLE words (n int PRIMARY KEY, w text);
INSERT INTO words SELECT n, substr(md5(n::text), 1, 2 + n % 8) FROM generate_series(0, 4095) n;
CREATE FUNCTION some_text(n int) RETURNS text LANGUAGE sql VOLATILE AS
$$ SELECT string_agg(w, ' ') FROM (SELECT (random() * random() * 4095)::int AS k FROM generate_series(1, n)) r JOIN words ON words.n = r.k $$;
CREATE TABLE users (id int PRIMARY KEY, mail text, bio text, seen_at timestamptz, settings jsonb);
CREATE TABLE posts (id bigint PRIMARY KEY, user_id int, title text, body text, views int DEFAULT 0, updated_at timestamptz);
CREATE TABLE events (id bigserial PRIMARY KEY, at timestamptz, user_id int, kind text, data jsonb);
CREATE TABLE sessions (id uuid PRIMARY KEY, user_id int, data text, expires_at timestamptz);
INSERT INTO users SELECT n, 'u' || n || '@example.com', some_text(20 + n % 30), now(), jsonb_build_object('theme', n % 3, 'lang', 'id')
    FROM generate_series(1, 20000) n;
INSERT INTO posts SELECT n, n % 20000, some_text(6 + n % 5), some_text(100 + (n * 37) % 400), 0, now() FROM generate_series(1, 100000) n;
INSERT INTO events (at, user_id, kind, data)
    SELECT now() - (2000000 - n) * interval '4 seconds', (random() * 20000)::int, 'view',
           jsonb_build_object('path', '/posts/' || (random() * 100000)::int, 'ms', (random() * 500)::int)
    FROM generate_series(1, 2000000) n;
INSERT INTO sessions SELECT gen_random_uuid(), n % 20000, md5(random()::text) || md5(random()::text), now() FROM generate_series(1, 20000) n;
CREATE INDEX ON events (at);
CREATE INDEX ON posts (user_id);
CREATE PROCEDURE one_day() LANGUAGE plpgsql AS $$
DECLARE last bigint := (SELECT max(id) FROM posts);
BEGIN
    INSERT INTO posts SELECT last + n, n % 20000, some_text(6 + n % 5), some_text(100 + (n * 37) % 400), 0, now() FROM generate_series(1, 300) n;
    UPDATE posts SET views = views + 1 WHERE id IN (SELECT last - (random() * random() * 20000)::int FROM generate_series(1, 3000));
    UPDATE posts SET body = some_text(200), updated_at = now() WHERE id IN (SELECT (random() * last)::int FROM generate_series(1, 100));
    INSERT INTO events (at, user_id, kind, data)
        SELECT now(), (random() * 20000)::int, 'view', jsonb_build_object('path', '/posts/' || (random() * 100000)::int, 'ms', (random() * 500)::int)
        FROM generate_series(1, 20000) n;
    DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT 20000);
    UPDATE users SET seen_at = now() WHERE id IN (SELECT (random() * 20000)::int FROM generate_series(1, 2000));
    UPDATE sessions SET expires_at = now() WHERE random() < 0.25;
    DELETE FROM sessions WHERE random() < 0.05;
    INSERT INTO sessions SELECT gen_random_uuid(), n, md5(random()::text) || md5(random()::text), now() FROM generate_series(1, 1000) n;
END $$;
