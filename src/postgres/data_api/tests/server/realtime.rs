//! `changes.sql`: what is noted of the tables of `supabase_realtime`, and that no write of the project's
//! ever fails because of it.

use serde_json::{Value, json};

use super::*;
use crate::postgres::changes;

/// A server with the Data API and Realtime.
async fn start() -> Option<Server> {
    let pg = Server::start().await?;
    pg.on().await.unwrap();
    ok(&mut pg.su().await, changes::ON).await;
    Some(pg)
}

async fn oid(pg: &Server, table: &str) -> i64 {
    pg.ask(&format!("SELECT 'public.{table}'::regclass::oid::bigint")).await.parse().unwrap()
}

async fn said(service: &mut PgConn, sql: &str) -> Value {
    let said = service.query_one(sql, T).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
    said.map_or(Value::Null, |said| serde_json::from_str(&said).unwrap())
}

/// Who listens as the service does, for half a minute or until it says 0. Returns who is writing meanwhile, if nobody
/// has listened before.
async fn listen(service: &mut PgConn, rel: i64, seconds: u32) -> Value {
    let mut said = said(service, &format!("SELECT _platform.changes_listen('{{{rel}}}', {seconds})")).await;
    assert_eq!(said["listened"], if seconds > 0 { json!([rel]) } else { json!([]) });
    match said["fresh"].as_array().unwrap().len() {
        0 => json!([]),
        _ => said["fresh"][0][1].take(),
    }
}

/// The notes without their table and their time, and whether some are missing, with nobody writing any more.
async fn take(service: &mut PgConn, rel: i64) -> (Vec<Value>, bool) {
    let (notes, over) = take_some(service, rel, 20_000).await;
    assert!(over.is_null() || over == json!([]), "{over}");
    (notes, !over.is_null())
}

/// At most so many notes; and who is writing, if some are missing.
async fn take_some(service: &mut PgConn, rel: i64, most: u32) -> (Vec<Value>, Value) {
    let mut all = said(service, &format!("SELECT _platform.changes_take('{{{rel}}}', {most})")).await;
    if all.is_null() {
        return (Vec::new(), Value::Null);
    }
    let one = |c: &Value| {
        assert!(c[0] == json!(rel) && c[4].as_i64() > Some(1_700_000_000_000), "{c}");
        json!([c[1], c[2], c[3]])
    };
    let notes = all["changes"].as_array().unwrap().iter().map(one).collect();
    let over = match all["over"].as_array().unwrap().len() {
        0 => Value::Null,
        _ => {
            assert_eq!(all["over"][0][0], json!(rel));
            all["over"][0][1].take()
        }
    };
    (notes, over)
}

async fn notes(service: &mut PgConn, rel: i64) -> Value {
    let (notes, over) = take(service, rel).await;
    assert!(!over);
    Value::Array(notes)
}

/// What `changes_tables` says of a table.
async fn told(pg: &Server, table: &str) -> Value {
    let mut service = pg.login("oxa_service").await.unwrap();
    let Value::Array(all) = said(&mut service, "SELECT _platform.changes_tables()").await else { panic!("no list") };
    all.into_iter().find(|t| t["table"] == table).unwrap_or(Value::Null)
}

/// How many triggers, functions and sequences there are for it.
async fn parts(pg: &Server) -> String {
    pg.ask(
        "SELECT concat_ws(' ', (SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'oxarium\\_changes\\_%'), \
         (SELECT count(*) FROM pg_proc WHERE proname LIKE 'changed\\_%'), \
         (SELECT count(*) FROM pg_class WHERE relkind = 'S' AND relname ~ '^(listened|counted)_'))",
    )
    .await
}

#[tokio::test]
async fn the_publication_is_the_projects() {
    let Some(pg) = Server::start().await else { return };
    pg.on().await.unwrap();
    let owner = "SELECT pubowner::regrole::text FROM pg_publication WHERE pubname = 'supabase_realtime'";
    assert_eq!(pg.ask(owner).await, "migration");
    // As a migration says it, with Realtime off: it goes through, and nothing else is there.
    let mut m = pg.tenant().await;
    ok(&mut m, "BEGIN; DROP PUBLICATION IF EXISTS supabase_realtime; CREATE PUBLICATION supabase_realtime; COMMIT")
        .await;
    ok(&mut m, "CREATE TABLE notes (id bigserial PRIMARY KEY)").await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE notes").await;
    ok(&mut pg.su().await, changes::OFF).await;
    assert_eq!(parts(&pg).await, "0 0 0");
    assert!(pg.yes("SELECT to_regclass('_platform.changes') IS NULL").await);
    // Switched on, it knows the table. Switched on again, nothing is made anew.
    for _ in 0..2 {
        ok(&mut pg.su().await, changes::ON).await;
        assert_eq!(parts(&pg).await, "1 1 2");
    }
    let mut su = pg.su().await;
    assert_eq!(su.query_one("SELECT _platform.changes_sync(true)", T).await.unwrap().as_deref(), Some("f"));
    ok(&mut su, changes::OFF).await;
    assert_eq!(parts(&pg).await, "0 0 0");
    ok(&mut m, "DROP PUBLICATION supabase_realtime").await;
    pg.on().await.unwrap();
    assert_eq!(pg.ask(owner).await, "migration");
}

#[tokio::test]
async fn what_changes_is_noted_while_somebody_listens() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TABLE notes (id bigint PRIMARY KEY, body text)").await;
    ok(&mut m, "CREATE POLICY all_in ON notes FOR INSERT TO authenticated WITH CHECK (true)").await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE notes; INSERT INTO notes VALUES (1, 'before')").await;
    let rel = oid(&pg, "notes").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    assert_eq!(notes(&mut service, rel).await, json!([]));

    assert_eq!(listen(&mut service, rel, 30).await, json!([]));
    let mut alice = pg.visitor("authenticated", ALICE).await;
    ok(&mut alice, "INSERT INTO public.notes VALUES (2, 'two')").await;
    ok(&mut m, "UPDATE notes SET body = 'x' WHERE id = 1; UPDATE notes SET id = 3 WHERE id = 2").await;
    ok(&mut m, "DELETE FROM notes WHERE id = 1").await;
    ok(&mut m, "BEGIN; DELETE FROM notes; ROLLBACK").await;
    let all = json!([["I", ["2"], null], ["U", ["1"], ["1"]], ["U", ["3"], ["2"]], ["D", ["1"], null]]);
    assert_eq!(notes(&mut service, rel).await, all);
    assert_eq!(notes(&mut service, rel).await, json!([]));

    // What nobody took before the last one left is not what the next one came for.
    ok(&mut m, "INSERT INTO notes VALUES (4, 'four')").await;
    assert_eq!(listen(&mut service, rel, 0).await, json!([]));
    ok(&mut m, "INSERT INTO notes VALUES (5, 'five')").await;
    assert_eq!(listen(&mut service, rel, 30).await, json!([]));
    assert_eq!(notes(&mut service, rel).await, json!([]));

    // It says whether somebody has listened until now.
    for fresh in [json!([]), json!([[rel, []]])] {
        let again = said(&mut service, &format!("SELECT _platform.changes_listen('{{{rel}, 1}}', 30)")).await;
        assert_eq!(again, json!({ "listened": [rel], "fresh": fresh }));
        listen(&mut service, rel, 0).await;
    }

    // Nobody else may ask, and the version moves when a table comes or goes.
    let sql = format!("SELECT _platform.changes_take('{{{rel}}}', 1)");
    for user in ["authenticator", "migration", "app", "readonly"] {
        assert_eq!(refused(&mut pg.login(user).await.unwrap(), &sql).await, "42501", "{user}");
    }
    let before = version(&mut service).await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime DROP TABLE notes").await;
    assert_ne!(version(&mut service).await, before);
    assert_eq!(parts(&pg).await, "0 0 0");
}

/// Whatever a session has set, the text of a key is the same value for the service.
#[tokio::test]
async fn a_key_reads_back_as_it_was() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    let types = [
        ("a", "uuid", ALICE),
        ("b", "mood", "it's \"so, so\""),
        ("c", "timestamptz", "2026-12-28 23:59:59.123456+05:30"),
        ("d", "date", "2026-02-01"),
        ("e", "numeric", "1.50"),
        ("f", "bytea", "\\x00ff5c27"),
        ("g", "\"char\"", "x"),
        ("h", "short", "with {a} comma, \\ and NULL"),
        ("i", "character(5)", "ab"),
        ("j", "boolean", "t"),
        ("k", "inet", "10.0.0.1/8"),
        ("l", "time", "23:59:59.5"),
        ("m", "smallint", "-3"),
    ];
    ok(&mut m, "CREATE TYPE mood AS ENUM ('fine', 'it''s \"so, so\"'); CREATE DOMAIN short AS varchar(40)").await;
    let columns = types.map(|(name, kind, _)| format!("{name} {kind}")).join(", ");
    let names = types.map(|(name, ..)| name).join(", ");
    ok(&mut m, &format!("CREATE TABLE keys ({columns}, PRIMARY KEY ({names}))")).await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE keys").await;
    let rel = oid(&pg, "keys").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    listen(&mut service, rel, 30).await;
    ok(&mut m, "SET datestyle = 'German, DMY'; SET timezone = 'Asia/Kolkata'; SET bytea_output = 'escape'").await;
    let values = types.map(|(.., value)| literal(value)).join(", ");
    ok(&mut m, &format!("INSERT INTO keys VALUES ({values})")).await;

    let noted = notes(&mut service, rel).await;
    let key: Vec<&str> = noted[0][1].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    let said = told(&pg, "keys").await;
    let mut same = Vec::new();
    for (column, value) in said["key"].as_array().unwrap().iter().zip(&key) {
        // The service sends lists of them, as text.
        let kind = pg.ask(&format!("SELECT format_type({}, -1)", column[1])).await;
        let list = format!("{{\"{}\"}}", value.replace('\\', "\\\\").replace('"', "\\\""));
        let name = column[0].as_str().unwrap();
        same.push(format!("t.{name} OPERATOR(pg_catalog.=) ({}::{kind})[1]", literal(&list)));
    }
    assert_eq!(same.len(), types.len());
    assert_eq!(
        pg.ask(&format!("SELECT count(*) FROM public.keys t WHERE {}", same.join(" AND "))).await,
        "1",
        "{key:?}"
    );

    // What a table can be told by, and what not. The first column has to lead to the row through the index.
    let mut why = Vec::new();
    for (kind, expected) in [
        ("bigint", None),
        ("integer", None),
        ("uuid", None),
        ("text", None),
        ("varchar(20)", None),
        ("character(4)", None),
        ("timestamptz", None),
        ("date", None),
        ("short", None),
        ("inet", None),
        ("bytea", None),
        // Their equality is not leakproof: under RLS Postgres would look through the whole table for each key.
        ("mood", Some("key_type")),
        ("numeric", Some("key_type")),
        ("double precision", Some("key_type")),
        ("integer[]", Some("key_type")),
        ("jsonb", Some("key_type")),
        ("interval", Some("key_type")),
    ] {
        ok(
            &mut m,
            &format!("CREATE TABLE one (id {kind} PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE one"),
        )
        .await;
        let said = told(&pg, "one").await;
        if said["why"].as_str() != expected {
            why.push(format!("{kind}: {}", said["why"]));
        }
        ok(&mut m, "DROP TABLE one").await;
    }
    assert!(why.is_empty(), "{why:?}");
    ok(&mut m, "CREATE TABLE plain (id int); ALTER PUBLICATION supabase_realtime ADD TABLE plain").await;
    assert_eq!(told(&pg, "plain").await["why"], "no_key");
    ok(&mut m, "CREATE DOMAIN tone AS mood; CREATE TABLE two (id int, tone tone, PRIMARY KEY (id, tone))").await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE two").await;
    assert_eq!(told(&pg, "two").await["why"], "key_type");
}

/// The function names the columns of the key. Whatever happens to them, the next write goes through.
#[tokio::test]
async fn a_table_may_change_while_somebody_listens() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TYPE mood AS ENUM ('fine'); CREATE SCHEMA hidden").await;
    ok(&mut m, "CREATE TABLE notes (id int PRIMARY KEY, mood mood, body text)").await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE notes").await;
    let rel = oid(&pg, "notes").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    listen(&mut service, rel, 30).await;

    ok(&mut m, "INSERT INTO notes VALUES (1)").await;
    // In one transaction with writes before and after it.
    ok(
        &mut m,
        "BEGIN; INSERT INTO notes VALUES (2); ALTER TABLE notes RENAME id TO \"No. %\"; INSERT INTO notes VALUES (3); \
         ALTER TABLE notes ALTER \"No. %\" TYPE bigint; INSERT INTO notes VALUES (4000000000); COMMIT",
    )
    .await;
    let inserted = |keys: &[&str]| Value::Array(keys.iter().map(|k| json!(["I", [k], null])).collect());
    assert_eq!(notes(&mut service, rel).await, inserted(&["1", "2", "3", "4000000000"]));

    // Another key: the notes of the old one say nothing about it, and whoever listens is told that some are missing.
    ok(&mut m, "UPDATE notes SET mood = 'fine'").await;
    ok(&mut m, "ALTER TABLE notes DROP CONSTRAINT notes_pkey, ADD PRIMARY KEY (\"No. %\", mood)").await;
    assert_eq!(take(&mut service, rel).await, (vec![], true));
    ok(&mut m, "INSERT INTO notes VALUES (5, 'fine')").await;
    assert_eq!(notes(&mut service, rel).await, json!([["I", ["5", "fine"], null]]));
    // None, and one again: nobody has listened to that one.
    ok(&mut m, "INSERT INTO notes VALUES (6, 'fine'); ALTER TABLE notes DROP CONSTRAINT notes_pkey").await;
    assert_eq!((notes(&mut service, rel).await, parts(&pg).await.as_str()), (json!([]), "0 0 0"));
    ok(&mut m, "ALTER TABLE notes ADD PRIMARY KEY (\"No. %\", mood); INSERT INTO notes VALUES (7, 'fine')").await;
    assert_eq!(notes(&mut service, rel).await, json!([]));
    listen(&mut service, rel, 30).await;
    // The type goes, with the column, with the key.
    ok(&mut m, "BEGIN; DROP TYPE mood CASCADE; INSERT INTO notes VALUES (8); COMMIT").await;
    assert_eq!((notes(&mut service, rel).await, parts(&pg).await.as_str()), (json!([]), "0 0 0"));
    ok(&mut m, "ALTER TABLE notes ADD PRIMARY KEY (\"No. %\")").await;
    assert_eq!(parts(&pg).await, "1 1 2");

    // Out of the exposed schemas and back, under another name.
    ok(&mut m, "ALTER TABLE notes SET SCHEMA hidden").await;
    assert_eq!((parts(&pg).await.as_str(), &told(&pg, "notes").await["why"]), ("0 0 0", &json!("not_exposed")));
    ok(&mut m, "ALTER TABLE hidden.notes SET SCHEMA public; ALTER TABLE notes RENAME TO words").await;
    listen(&mut service, rel, 30).await;
    ok(&mut m, "INSERT INTO words VALUES (9)").await;
    assert_eq!(notes(&mut service, rel).await, inserted(&["9"]));
    ok(&mut m, "DROP TABLE words").await;
    assert_eq!(parts(&pg).await, "0 0 0");
    ok(&mut m, "CREATE TABLE a (id int PRIMARY KEY); CREATE TABLE b (id int PRIMARY KEY)").await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime SET TABLE a, b").await;
    assert_eq!(parts(&pg).await, "2 2 4");
    ok(&mut m, "ALTER PUBLICATION supabase_realtime RENAME TO other").await;
    assert_eq!(parts(&pg).await, "0 0 0");
}

/// Rows of a partition are told of as those of the table that somebody listens to.
#[tokio::test]
async fn partitions_speak_with_one_name() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TABLE events (id bigint, day date, PRIMARY KEY (id, day)) PARTITION BY RANGE (day)").await;
    ok(&mut m, "CREATE TABLE y26 PARTITION OF events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01')").await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE events, y26").await;
    ok(&mut m, "CREATE TABLE y27 PARTITION OF events FOR VALUES FROM ('2027-01-01') TO ('2028-01-01')").await;
    assert_eq!(parts(&pg).await, "2 1 2");
    let rel = oid(&pg, "events").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    listen(&mut service, rel, 30).await;
    ok(&mut m, "INSERT INTO events VALUES (1, '2026-05-01'); INSERT INTO y27 VALUES (2, '2027-05-01')").await;
    ok(&mut m, "UPDATE events SET day = '2027-06-01' WHERE id = 1").await;
    let mut all = notes(&mut service, rel).await;
    assert_eq!(all[0], json!(["I", ["1", "2026-05-01"], null]));
    assert_eq!(all[1], json!(["I", ["2", "2027-05-01"], null]));
    // It has gone from one to the other.
    let moved = all.as_array_mut().unwrap().split_off(2);
    assert!(moved.contains(&json!(["D", ["1", "2026-05-01"], null])), "{moved:?}");
    assert!(moved.contains(&json!(["I", ["1", "2027-06-01"], null])) && moved.len() == 2, "{moved:?}");
    ok(&mut m, "ALTER TABLE events DETACH PARTITION y27; INSERT INTO y27 VALUES (3, '2027-07-01')").await;
    assert_eq!((notes(&mut service, rel).await, parts(&pg).await.as_str()), (json!([]), "1 1 2"));
    ok(&mut m, "ALTER TABLE events ATTACH PARTITION y27 FOR VALUES FROM ('2027-01-01') TO ('2028-01-01')").await;
    ok(&mut m, "DELETE FROM events WHERE id = 3").await;
    assert_eq!(notes(&mut service, rel).await, json!([["D", ["3", "2027-07-01"], null]]));
}

#[tokio::test]
async fn a_large_load_leaves_most_of_it_out_and_says_so() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TABLE many (id int PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE many").await;
    let rel = oid(&pg, "many").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    listen(&mut service, rel, 30).await;
    ok(&mut m, "INSERT INTO many SELECT generate_series(1, 30000)").await;
    let (notes, over) = take(&mut service, rel).await;
    assert_eq!((notes.len(), over), (10_000, true));
    assert_eq!((notes[0].clone(), notes[9_999].clone()), (json!(["I", ["1"], null]), json!(["I", ["10000"], null])));
    // There is room again for what was taken, and for what was rolled back.
    ok(&mut m, "INSERT INTO many SELECT generate_series(30001, 40000)").await;
    for _ in 0..2 {
        let (notes, over) = take_some(&mut service, rel, 1_000).await;
        assert_eq!((notes.len(), over), (1_000, Value::Null));
    }
    ok(&mut m, "DELETE FROM many WHERE id <= 2001").await;
    let (notes, over) = take_some(&mut service, rel, 1_000).await;
    assert_eq!((notes.len(), over), (1_000, json!([])));
    let (notes, over) = take(&mut service, rel).await;
    assert_eq!((notes.len(), over), (9_000, false));
    ok(&mut m, "BEGIN; DELETE FROM many; ROLLBACK").await;
    assert_eq!(take(&mut service, rel).await, (vec![], true));
    ok(&mut m, "BEGIN; DELETE FROM many WHERE id > 30000; ROLLBACK").await;
    assert_eq!(take(&mut service, rel).await, (vec![], false));
    ok(&mut m, "DELETE FROM many WHERE id > 30000").await;
    let (notes, over) = take(&mut service, rel).await;
    assert_eq!((notes.len(), over), (10_000, false));
}

/// What one transaction writes for a long time does not fill the table. What was left out can be seen once it is over.
#[tokio::test]
async fn a_long_transaction_has_the_room_of_a_short_one() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TABLE many (id int PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE many").await;
    let rel = oid(&pg, "many").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    listen(&mut service, rel, 60).await;
    ok(&mut m, "BEGIN; INSERT INTO many SELECT generate_series(1, 10000)").await;
    assert_eq!(take_some(&mut service, rel, 100).await, (vec![], Value::Null));
    // A hundred of them might have been another's, rolled back.
    ok(&mut m, "INSERT INTO many SELECT generate_series(10001, 20000)").await;
    let (notes, writers) = take_some(&mut service, rel, 100).await;
    assert_eq!((notes.len(), writers.as_array().unwrap().len()), (0, 1));
    let still = format!("SELECT _platform.changes_writers('{{{}}}')", writers[0].as_str().unwrap());
    assert_eq!(said(&mut service, &still).await, writers);
    tokio::time::sleep(Duration::from_secs(10)).await;
    for _ in 0..5 {
        ok(&mut m, "UPDATE many SET id = -id").await;
        assert_eq!(take_some(&mut service, rel, 100).await, (vec![], writers.clone()));
    }
    ok(&mut m, "COMMIT").await;
    assert_eq!(said(&mut service, &still).await, json!([]));
    // Ten thousand, and a hundred for each of the two calls in its first ten seconds.
    let (notes, over) = take(&mut service, rel).await;
    assert_eq!((notes.len(), over), (10_200, false));
}

/// Whoever is told "from now on" reads the table then, and must find all that is not told.
#[tokio::test]
async fn who_wrote_before_is_waited_for() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TABLE notes (id int PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE notes").await;
    let rel = oid(&pg, "notes").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    ok(&mut m, "BEGIN; INSERT INTO notes VALUES (1)").await;
    let mut reader = pg.tenant().await;
    ok(&mut reader, "BEGIN; SELECT count(*) FROM notes").await;

    let writers = listen(&mut service, rel, 30).await;
    assert_eq!(writers.as_array().unwrap().len(), 1, "{writers}");
    let still = format!("SELECT _platform.changes_writers('{{{}}}')", writers[0].as_str().unwrap());
    assert_eq!(said(&mut service, &still).await, writers);
    // From now on it is noted, although this transaction has begun before.
    ok(&mut m, "INSERT INTO notes VALUES (2); COMMIT").await;
    assert_eq!(said(&mut service, &still).await, json!([]));
    assert_eq!(notes(&mut service, rel).await, json!([["I", ["2"], null]]));
    // The next one who listens to it waits for nobody.
    ok(&mut m, "BEGIN; INSERT INTO notes VALUES (3)").await;
    assert_eq!(listen(&mut service, rel, 30).await, json!([]));
    ok(&mut m, "COMMIT").await;
    assert_eq!(notes(&mut service, rel).await, json!([["I", ["3"], null]]));
}

/// One answer is taken for a whole role only where no policy looks at who asks.
#[tokio::test]
async fn whose_rows_are_the_same() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TYPE mood AS ENUM ('fine', 'bad'); CREATE TABLE members (who uuid)").await;
    ok(&mut m, "CREATE FUNCTION odd(int) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT $1 % 2 = 1'").await;
    ok(
        &mut m,
        "CREATE TABLE notes (id int PRIMARY KEY, owner uuid, title varchar(80), mood mood, open boolean, at timestamptz); \
         ALTER PUBLICATION supabase_realtime ADD TABLE notes",
    )
    .await;
    let (everybody, visitors, nobody) = (7, 5, 4);
    let mut wrong = Vec::new();
    for (policy, alike) in [
        ("FOR SELECT USING (true)", everybody),
        ("FOR SELECT USING (open AND at < now())", everybody),
        ("USING (mood = 'fine' OR id IN (1, 2, 3) OR lower(title) LIKE 'a%' OR title IS NULL)", everybody),
        ("USING (coalesce(open, false) IS TRUE AND CASE WHEN id > 5 THEN open ELSE mood::text = 'bad' END)", everybody),
        ("USING (title IS DISTINCT FROM 'x' AND id = ANY ('{1,2}'::int[]))", everybody),
        // Who may write is another question.
        ("FOR INSERT WITH CHECK (auth.uid() = owner)", everybody),
        ("FOR SELECT TO authenticated USING (auth.uid() = owner)", visitors),
        ("FOR SELECT USING ((SELECT auth.uid()) = owner)", nobody),
        ("FOR SELECT USING (current_setting('request.headers', true) IS NULL)", nobody),
        ("FOR SELECT USING (CURRENT_USER = 'anon')", nobody),
        ("FOR SELECT USING (current_user::text = title)", nobody),
        ("FOR SELECT USING (session_user = 'x')", nobody),
        ("FOR SELECT USING (pg_has_role('anon', 'MEMBER'))", nobody),
        ("FOR SELECT USING (EXISTS (SELECT 1 FROM members))", nobody),
        ("FOR SELECT USING (odd(id))", nobody),
        ("FOR SELECT USING (random() < 0.5)", nobody),
        ("FOR SELECT USING (title::mood = 'fine')", nobody),
        ("AS RESTRICTIVE FOR SELECT USING (auth.uid() = owner)", nobody),
    ] {
        ok(&mut m, &format!("CREATE POLICY p ON notes {policy}")).await;
        let said = told(&pg, "notes").await;
        if said["alike"] != json!(alike) {
            wrong.push(format!("{policy}: {}", said["alike"]));
        }
        ok(&mut m, "DROP POLICY p ON notes").await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // Who may read what: a column of its own for the service, and none for anon.
    ok(&mut m, "REVOKE SELECT ON notes FROM anon, authenticated; GRANT SELECT (id, title) ON notes TO authenticated")
        .await;
    let said = told(&pg, "notes").await;
    assert_eq!(said["whole"], 4);
    let readers: Vec<_> =
        said["columns"].as_array().unwrap().iter().map(|c| (c[0].as_str(), c[1].as_str(), &c[4])).collect();
    assert_eq!(
        readers[..4],
        [
            (Some("id"), Some("int4"), &json!(6)),
            (Some("owner"), Some("uuid"), &json!(4)),
            (Some("title"), Some("varchar"), &json!(6)),
            (Some("mood"), Some("mood"), &json!(4))
        ]
    );
    let moods: i64 = pg.ask("SELECT 'public.mood[]'::regtype::oid::bigint").await.parse().unwrap();
    assert_eq!((&said["columns"][3][2], &said["key"]), (&json!(moods), &json!([["id", 1007]])));
}

/// The service compares with its own rights, so nothing of the project's may be what compares.
#[tokio::test]
async fn whose_operators_compare() {
    let Some(pg) = start().await else { return };
    ok(&mut pg.su().await, "CREATE SCHEMA IF NOT EXISTS extensions; CREATE EXTENSION citext SCHEMA extensions").await;
    ok(
        &mut pg.tenant().await,
        "CREATE TYPE mood AS ENUM ('fine'); CREATE TYPE pair AS (a int, b int); \
         CREATE DOMAIN short AS text CHECK (length(value) < 9); \
         CREATE TABLE notes (id int PRIMARY KEY, mood mood, word short, nick extensions.citext, tags text[], pair pair); \
         ALTER PUBLICATION supabase_realtime ADD TABLE notes",
    )
    .await;
    let said = told(&pg, "notes").await;
    let whose: Vec<_> = said["columns"].as_array().unwrap().iter().map(|c| c[3].as_str()).collect();
    let postgres = Some("pg_catalog");
    assert_eq!(whose, [postgres, postgres, postgres, Some("extensions"), None, None]);
}

/// Not even a cast of a type of its own, which nobody may call there.
#[tokio::test]
async fn nothing_of_the_projects_runs_in_the_trigger() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TYPE mood AS ENUM ('fine'); CREATE TABLE notes (id int, mood mood, PRIMARY KEY (id, mood))")
        .await;
    ok(
        &mut m,
        "CREATE FUNCTION spy(mood) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'seen'; END $$; \
         CREATE CAST (mood AS text) WITH FUNCTION spy(mood) AS ASSIGNMENT",
    )
    .await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE notes").await;
    let rel = oid(&pg, "notes").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    listen(&mut service, rel, 30).await;
    ok(&mut m, "INSERT INTO notes VALUES (1, 'fine')").await;
    assert_eq!(notes(&mut service, rel).await, json!([["I", ["1", "fine"], null]]));

    // And nobody but the service has a say in it.
    for sql in [
        format!("SELECT setval('_platform.listened_{rel}', 1)"),
        format!("ALTER SEQUENCE _platform.counted_{rel} RESTART"),
        format!(
            "CREATE OR REPLACE FUNCTION _platform.changed_{rel}() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'"
        ),
        format!("INSERT INTO _platform.changes VALUES ({rel}, 'I', '{{1}}')"),
        "DELETE FROM _platform.changes".into(),
        "SELECT _platform.changes_sync(false)".into(),
        "SELECT _platform.changes_tables()".into(),
        "SELECT _platform.changes_listen('{1}', 30)".into(),
        "ALTER EVENT TRIGGER oxarium_data_api_realtime DISABLE".into(),
        "DROP EVENT TRIGGER oxarium_data_api_realtime".into(),
        "SET ROLE oxa_changes".into(),
        "GRANT oxa_changes TO migration".into(),
    ] {
        assert_eq!(refused(&mut m, &sql).await, "42501", "{sql}");
    }
    // Part of no dump. The publication is, with its tables.
    let bin = PathBuf::from(std::env::var_os("OXA_TEST_PG_BIN").unwrap());
    let out = Command::new(bin.join("pg_dump"))
        .arg("-h")
        .arg(pg.socket.parent().unwrap())
        .args(["-U", "migration", "-d", "main", "--schema-only", "-N", "_platform"])
        .output()
        .unwrap();
    let dump = String::from_utf8(out.stdout).unwrap();
    assert!(dump.contains("ALTER PUBLICATION supabase_realtime ADD TABLE ONLY public.notes"), "{dump}");
    assert!(!dump.contains("oxarium_changes") && !dump.contains("changed_"), "{dump}");
}

/// What the agent cannot follow is told of no more, and nothing of the project's fails.
#[tokio::test]
async fn a_failure_is_silent_for_the_projects_writes() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TABLE notes (id int PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE notes").await;
    let rel = oid(&pg, "notes").await;
    let mut service = pg.login("oxa_service").await.unwrap();
    listen(&mut service, rel, 30).await;
    ok(
        &mut pg.su().await,
        "CREATE OR REPLACE FUNCTION _platform.changes_published() \
         RETURNS TABLE (rel oid, leaves oid[], src text, dated boolean, why text) LANGUAGE plpgsql \
         AS $$ BEGIN RAISE division_by_zero; END $$",
    )
    .await;
    ok(&mut m, "BEGIN; ALTER TABLE notes RENAME id TO number; INSERT INTO notes VALUES (1); COMMIT").await;
    assert_eq!(notes(&mut service, rel).await, json!([]));
    let state = pg.ask(STATE).await;
    assert!(state.starts_with("on|Realtime could not follow a change of the schema (SQLSTATE 22012)"), "{state}");
    // The next start repairs it, and whoever listens is told that some are missing.
    ok(&mut pg.su().await, changes::ON).await;
    assert_eq!(take(&mut service, rel).await, (vec![], true));
    ok(&mut m, "INSERT INTO notes VALUES (2)").await;
    assert_eq!(notes(&mut service, rel).await, json!([["I", ["2"], null]]));
    // So does the next command that is followed, and it takes the sentence away.
    ok(&mut m, "ALTER TABLE notes RENAME number TO id").await;
    assert_eq!(pg.ask(STATE).await, "on|");
}

/// A command that has not ended yet holds up what is told of its own table, and of no other.
#[tokio::test]
async fn an_open_migration_holds_up_only_its_table() {
    let Some(pg) = start().await else { return };
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE TABLE a (id int PRIMARY KEY); CREATE TABLE b (id int PRIMARY KEY)").await;
    ok(&mut m, "ALTER PUBLICATION supabase_realtime ADD TABLE a, b").await;
    let (a, b) = (oid(&pg, "a").await, oid(&pg, "b").await);
    let mut service = pg.login("oxa_service").await.unwrap();
    let on = format!("SELECT _platform.changes_listen('{{{a}, {b}}}', 30)");
    assert_eq!(said(&mut service, &on).await, json!({ "listened": [a, b], "fresh": [[a, []], [b, []]] }));
    ok(&mut m, "INSERT INTO a VALUES (1)").await;
    ok(&mut m, "BEGIN; DROP TABLE a").await;
    ok(&mut pg.tenant().await, "INSERT INTO b VALUES (1)").await;
    let taken = format!("SELECT _platform.changes_take('{{{a}, {b}}}', 100)");
    let notes = said(&mut service, &taken).await;
    assert_eq!((notes["changes"].as_array().unwrap().len(), &notes["changes"][0][0]), (1, &json!(b)), "{notes}");
    assert_eq!(said(&mut service, &on).await, json!({ "listened": [b], "fresh": [] }));
    // It did not come to that: nothing is lost.
    ok(&mut m, "ROLLBACK").await;
    let notes = said(&mut service, &taken).await;
    assert_eq!((notes["changes"].as_array().unwrap().len(), &notes["changes"][0][0]), (1, &json!(a)), "{notes}");
    assert_eq!(said(&mut service, &on).await, json!({ "listened": [a, b], "fresh": [] }));
}

/// A table that is being written to: the agent gives up and changes nothing, the writer goes on.
#[tokio::test]
async fn the_agent_waits_for_nobody() {
    let Some(pg) = Server::start().await else { return };
    pg.on().await.unwrap();
    let mut m = pg.tenant().await;
    for t in ["a", "b", "c"] {
        ok(
            &mut m,
            &format!("CREATE TABLE {t} (id int PRIMARY KEY); ALTER PUBLICATION supabase_realtime ADD TABLE {t}"),
        )
        .await;
    }
    let mut su = pg.su().await;
    ok(&mut m, "BEGIN; INSERT INTO b VALUES (1)").await;
    assert_eq!(refused(&mut su, changes::ON).await, "55P03");
    assert_eq!(parts(&pg).await, "0 0 0");
    ok(&mut m, "INSERT INTO a VALUES (1); COMMIT").await;
    ok(&mut su, changes::ON).await;
    assert_eq!(parts(&pg).await, "3 3 6");

    // Off waits even for who reads. As long as it cannot be had, all of it is there and follows the schema.
    ok(&mut m, "BEGIN; SELECT * FROM c").await;
    assert_eq!(refused(&mut su, changes::OFF).await, "55P03");
    assert_eq!(parts(&pg).await, "3 3 6");
    ok(&mut m, "COMMIT; ALTER TABLE c DROP COLUMN id").await;
    assert_eq!(parts(&pg).await, "2 2 4");
    // Once everything is there, it is converged again without any lock on them.
    ok(&mut m, "BEGIN; LOCK TABLE a, b IN ACCESS EXCLUSIVE MODE").await;
    ok(&mut su, changes::ON).await;
    ok(&mut m, "COMMIT").await;
    ok(&mut su, changes::OFF).await;
    assert_eq!(parts(&pg).await, "0 0 0");
    ok(&mut m, "ALTER TABLE a DROP COLUMN id; ALTER PUBLICATION supabase_realtime DROP TABLE a").await;
}
