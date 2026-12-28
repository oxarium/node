//! `messages.sql`: what migrations name for private channels and for messages is there, a message waits only while
//! somebody is connected, and what the project has put on the table never runs with more rights than it has.

use serde_json::{Value, json};

use super::*;
use crate::postgres::messages;

/// Somebody is connected, as the service says it: what waited before is for nobody.
async fn connect(service: &mut PgConn) {
    ok(service, "SELECT _platform.messages_clear()").await;
    ok(service, "SELECT _platform.messages_listen(30, 0, false)").await;
}

/// What the service gets with one look, and says that it has it.
async fn take(service: &mut PgConn, most: u32) -> (Vec<Value>, bool) {
    let said = service.query_one(&format!("SELECT _platform.messages_take({most}, 1048576)"), T).await.unwrap();
    let Some(said) = said else { return (Vec::new(), false) };
    let mut said: Value = serde_json::from_str(&said).unwrap_or_else(|e| panic!("{said}: {e}"));
    let (units, more) = (said["units"].as_i64().unwrap(), said["more"].as_bool().unwrap());
    ok(service, &format!("SELECT _platform.messages_listen(30, {units}, {more})")).await;
    let Value::Array(messages) = said["messages"].take() else { panic!("no list") };
    (messages, more)
}

/// Topic, event, whether it is private, and what it says.
async fn told(service: &mut PgConn) -> Value {
    let (messages, more) = take(service, 1000).await;
    assert!(!more);
    messages.into_iter().map(|m| json!([m[0], m[1], m[2], m[4]])).collect()
}

async fn waiting(pg: &Server) -> String {
    pg.ask("SELECT count(*) FROM realtime.messages").await
}

async fn counted(pg: &Server) -> String {
    pg.ask("SELECT pg_sequence_last_value('_platform.messages_counted')").await
}

/// What the policies say of the channel `room`.
async fn may(visitor: &mut PgConn, read: &str, write: &str) -> Value {
    let sql = format!("SELECT realtime.authorize('room', '{{{read}}}', '{{{write}}}')");
    serde_json::from_str(&visitor.query_one(&sql, T).await.unwrap().unwrap()).unwrap()
}

#[tokio::test]
async fn what_a_migration_names_is_there_and_costs_no_write() {
    let Some(pg) = Server::start().await else { return };
    pg.on().await.unwrap();
    let mut m = pg.tenant().await;
    ok(
        &mut m,
        "ALTER TABLE realtime.messages ENABLE ROW LEVEL SECURITY;
         CREATE POLICY members ON realtime.messages FOR SELECT TO authenticated
             USING (realtime.topic() = 'room' AND extension IN ('broadcast', 'presence'));
         CREATE TABLE notes (id bigint PRIMARY KEY, body text);
         CREATE FUNCTION told() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$ BEGIN
             PERFORM realtime.broadcast_changes('notes:' || coalesce(NEW.id, OLD.id), TG_OP, TG_OP, TG_TABLE_NAME,
                                                TG_TABLE_SCHEMA, NEW, OLD);
             RETURN NULL;
         END $$;
         CREATE TRIGGER told AFTER INSERT OR UPDATE OR DELETE ON notes FOR EACH ROW EXECUTE FUNCTION told();",
    )
    .await;
    // Nobody is connected: nothing is kept, whichever way it comes.
    let say = "SELECT realtime.send('{\"a\": 1}', 'said', 'room', false)";
    let row = "INSERT INTO realtime.messages (topic, extension, event, payload, private) VALUES ('room', 'broadcast', 'put', '[1]', true)";
    ok(&mut m, "INSERT INTO notes VALUES (1, 'one')").await;
    ok(&mut m, say).await;
    ok(&mut m, row).await;
    assert_eq!((waiting(&pg).await.as_str(), counted(&pg).await.as_str()), ("0", ""));

    let mut service = pg.login("oxa_service").await.unwrap();
    assert_eq!(told(&mut service).await, json!([]));
    connect(&mut service).await;
    // As a visitor writes it: the project's function speaks for them.
    ok(&mut m, "CREATE POLICY everybody ON notes USING (true) WITH CHECK (true)").await;
    let mut alice = pg.visitor("authenticated", ALICE).await;
    ok(&mut alice, "INSERT INTO public.notes VALUES (2, 'two')").await;
    ok(&mut alice, "UPDATE public.notes SET body = 'zwei' WHERE id = 2").await;
    ok(&mut alice, "DELETE FROM public.notes WHERE id = 2").await;
    ok(&mut m, row).await;
    ok(&mut m, "SELECT realtime.send('[2]', 'said', 'room', false), realtime.send('{\"id\": 5}', 'said', 'room')")
        .await;
    let (all, more) = take(&mut service, 1000).await;
    assert!(!more && waiting(&pg).await == "0");
    let change = |i: usize, event: &str, old: Value, new: Value| {
        let mut payload = all[i][4].clone();
        // The message's id, where it has none of its own.
        assert_eq!(payload.as_object_mut().unwrap().remove("id"), Some(all[i][3].clone()));
        assert_eq!(json!([all[i][0], all[i][1], all[i][2]]), json!(["notes:2", event, true]));
        assert_eq!(
            payload,
            json!({"old_record": old, "record": new, "operation": event, "table": "notes", "schema": "public"})
        );
    };
    let (two, zwei) = (json!({"id": 2, "body": "two"}), json!({"id": 2, "body": "zwei"}));
    change(0, "INSERT", Value::Null, two.clone());
    change(1, "UPDATE", two, zwei.clone());
    change(2, "DELETE", zwei, Value::Null);
    let rest: Vec<Value> = all[3..].iter().map(|m| json!([m[0], m[1], m[2], m[4], m[5]])).collect();
    assert_eq!(
        json!(rest),
        json!([
            ["room", "put", true, [1], null],
            ["room", "said", false, [2], null],
            ["room", "said", true, {"id": 5}, null],
        ])
    );
    // What the trigger is told wrongly is said, as at Supabase.
    for wrong in ["'TRUNCATE', 't', 's', NULL, NULL", "'INSERT', 't', 's', NULL, NULL, 'STATEMENT'"] {
        assert_eq!(refused(&mut m, &format!("SELECT realtime.broadcast_changes('room', 'e', {wrong})")).await, "P0001");
    }
    // Nobody any longer.
    ok(&mut service, "SELECT _platform.messages_listen(0, 0, false)").await;
    ok(&mut m, say).await;
    assert_eq!(waiting(&pg).await, "0");
}

#[tokio::test]
async fn who_sends_needs_the_policies_and_never_fails() {
    let Some(pg) = Server::start().await else { return };
    pg.on().await.unwrap();
    let mut service = pg.login("oxa_service").await.unwrap();
    connect(&mut service).await;
    let say = |who: &str| format!("SELECT realtime.send('{{\"id\": 1}}', '{who}', 'room', false)");
    let mut alice = pg.visitor("authenticated", ALICE).await;
    ok(&mut alice, &say("alice")).await;
    let mut app = pg.login("app").await.unwrap();
    ok(&mut app, &say("app")).await;
    assert_eq!(told(&mut service).await, json!([]), "neither may");
    ok(&mut pg.su().await, "ALTER ROLE app BYPASSRLS").await;
    ok(
        &mut pg.tenant().await,
        "CREATE POLICY speaks ON realtime.messages FOR INSERT TO authenticated WITH CHECK (realtime.topic() = 'room')",
    )
    .await;
    ok(&mut alice, &say("alice")).await;
    ok(&mut alice, "SELECT realtime.send('{}', 'alice', 'elsewhere', false)").await;
    ok(&mut app, &say("app")).await;
    ok(&mut service, &format!("BEGIN; SET LOCAL ROLE service_role; {}; COMMIT", say("service"))).await;
    // What cannot be a message: without a topic, without a payload.
    let mut m = pg.tenant().await;
    ok(&mut m, "SELECT realtime.send('{}', 'nowhere', NULL), realtime.send(NULL, 'nothing', 'room')").await;
    ok(&mut m, "SELECT realtime.send_binary('\\x00ff10', 'bytes', 'room', false)").await;
    ok(
        &mut m,
        "INSERT INTO realtime.messages (topic, extension, event, payload, skip_broadcast) VALUES ('room', 'broadcast', 'kept', '1', true)",
    )
    .await;
    let (all, _) = take(&mut service, 1000).await;
    let who: Vec<&Value> = all.iter().map(|m| &m[1]).collect();
    assert_eq!(json!(who), json!(["alice", "app", "service", "bytes"]));
    assert_eq!(all[3].as_array().unwrap()[4..], [Value::Null, json!("AP8Q")]);
}

#[tokio::test]
async fn what_waits_stays_small() {
    let Some(pg) = Server::start().await else { return };
    pg.on().await.unwrap();
    let mut service = pg.login("oxa_service").await.unwrap();
    connect(&mut service).await;
    let mut m = pg.tenant().await;
    ok(&mut m, "SELECT realtime.send('{\"id\": 1}', n::text, 'room', false) FROM generate_series(1, 17000) n").await;
    assert_eq!(waiting(&pg).await, "16384");
    let mut next = 1;
    loop {
        let (some, more) = take(&mut service, 1000).await;
        for message in &some {
            assert_eq!(message[1], next.to_string());
            next += 1;
        }
        if !more {
            break;
        }
    }
    assert_eq!((next, waiting(&pg).await.as_str(), counted(&pg).await.as_str()), (16_385, "0", ""));

    // A large one counts more, and one that is too large is left out. A look brings about a megabyte.
    let large = |kb: u32, times: u32| {
        format!(
            "SELECT realtime.send(jsonb_build_object('a', repeat('x', {kb} * 1024)), 'e', 'room', false) \
             FROM generate_series(1, {times})"
        )
    };
    ok(&mut m, &large(256, 1)).await;
    assert_eq!((waiting(&pg).await.as_str(), counted(&pg).await.as_str()), ("0", ""));
    ok(&mut m, &large(200, 100)).await;
    assert_eq!(waiting(&pg).await, "81");
    let (some, more) = take(&mut service, 1000).await;
    assert!(some.len() == 5 && more, "{}", some.len());
    // What was left there still counts.
    ok(&mut m, &large(200, 100)).await;
    assert_eq!(waiting(&pg).await, "81");
    connect(&mut service).await;
    assert_eq!(waiting(&pg).await, "0");

    // What was rolled back counts until nobody is writing.
    ok(&mut m, "BEGIN; SELECT realtime.send('{}', 'e', 'room', false) FROM generate_series(1, 300); ROLLBACK").await;
    let mut writer = pg.tenant().await;
    ok(&mut writer, "BEGIN; SELECT realtime.send('{}', 'e', 'room', false)").await;
    assert_eq!(counted(&pg).await, "301");
    ok(&mut service, "SELECT _platform.messages_listen(30, 0, false)").await;
    assert_eq!(counted(&pg).await, "201");
    ok(&mut writer, "COMMIT").await;
    assert_eq!(take(&mut service, 1000).await.0.len(), 1);
    assert_eq!(counted(&pg).await, "");
}

#[tokio::test]
async fn the_policies_say_who_may_be_in_a_private_channel() {
    let Some(pg) = Server::start().await else { return };
    pg.on().await.unwrap();
    let mut anon = pg.visitor("anon", "").await;
    let mut alice = pg.visitor("authenticated", ALICE).await;
    let mut bob = pg.visitor("authenticated", "22222222-2222-2222-2222-222222222222").await;
    let (all, nothing) = ("broadcast,presence", json!({"read": [], "write": []}));
    // Without a policy nobody may.
    assert_eq!(may(&mut alice, all, all).await, nothing);
    ok(
        &mut pg.tenant().await,
        "CREATE TABLE members (room text, who uuid);
         CREATE POLICY own ON members FOR SELECT TO authenticated USING (who = auth.uid());
         INSERT INTO members VALUES ('room', '11111111-1111-1111-1111-111111111111');
         CREATE POLICY reads ON realtime.messages FOR SELECT TO authenticated
             USING (EXISTS (SELECT 1 FROM members WHERE room = realtime.topic()));
         CREATE POLICY speaks ON realtime.messages FOR INSERT TO authenticated
             WITH CHECK (extension = 'broadcast' AND EXISTS (SELECT 1 FROM members WHERE room = realtime.topic()));",
    )
    .await;
    assert_eq!(may(&mut alice, all, all).await, json!({"read": ["broadcast", "presence"], "write": ["broadcast"]}));
    assert_eq!(may(&mut alice, "presence", "").await, json!({"read": ["presence"], "write": []}));
    assert_eq!(may(&mut alice, "", "presence").await, nothing);
    assert_eq!(may(&mut bob, all, all).await, nothing);
    assert_eq!(may(&mut anon, all, all).await, nothing);
    assert_eq!(alice.query_one("SELECT realtime.topic() IS NULL", T).await.unwrap().as_deref(), Some("t"));
    // They are found where they are, however large the table has become.
    let plan = "EXPLAIN SELECT extension FROM realtime.messages WHERE ctid = ANY ('{\"(0,1)\"}'::tid[])";
    let rows = alice.query(plan, T).await.unwrap();
    assert!(rows.iter().flatten().flatten().any(|line| line.contains("Tid Scan on messages")), "{rows:?}");
    // A policy that fails says no to nobody but whoever asks.
    ok(
        &mut pg.tenant().await,
        "CREATE POLICY broken ON realtime.messages FOR SELECT TO anon USING (1 / (length(topic) - 4) > 0)",
    )
    .await;
    assert_eq!(refused(&mut anon, "SELECT realtime.authorize('room', '{broadcast}', '{}')").await, "22012");
    assert_eq!(may(&mut alice, "broadcast", "").await["read"], json!(["broadcast"]));
    assert_eq!(waiting(&pg).await, "0", "nothing of it stays");
}

#[tokio::test]
async fn what_the_project_puts_on_the_table_has_no_more_rights_than_it() {
    let Some(pg) = Server::start().await else { return };
    pg.on().await.unwrap();
    let mut m = pg.tenant().await;
    for sql in [
        "CREATE TABLE realtime.mine (x int)",
        "CREATE FUNCTION realtime.mine() RETURNS int LANGUAGE sql RETURN 1",
        "ALTER FUNCTION realtime.probe(text, text[]) SECURITY INVOKER",
        "ALTER FUNCTION _platform.messages_take(integer, integer) SECURITY INVOKER",
        "SELECT _platform.messages_clear()",
        "SELECT realtime.authorize('room', '{}', '{}')",
        "SET ROLE oxa_messages",
        "ALTER TABLE realtime.messages DISABLE TRIGGER oxarium_messages",
    ] {
        assert_eq!(refused(&mut m, sql).await, "42501", "{sql}");
    }
    ok(
        &mut m,
        "CREATE SCHEMA private; GRANT USAGE ON SCHEMA private TO PUBLIC;
         CREATE TABLE private.seen (who text, said text);
         ALTER TABLE private.seen ENABLE ROW LEVEL SECURITY; GRANT INSERT ON private.seen TO PUBLIC;
         CREATE FUNCTION private.climb() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             EXECUTE 'ALTER FUNCTION _platform.messages_take(integer, integer) SECURITY INVOKER';
             RETURN OLD;
         EXCEPTION WHEN OTHERS THEN
             INSERT INTO private.seen VALUES (current_user, SQLERRM);
             RETURN coalesce(OLD, NEW);
         END $$;
         CREATE TRIGGER climb BEFORE INSERT OR DELETE ON realtime.messages FOR EACH ROW EXECUTE FUNCTION private.climb();",
    )
    .await;
    let mut service = pg.login("oxa_service").await.unwrap();
    connect(&mut service).await;
    ok(&mut m, "SELECT realtime.send('{}', 'e', 'room', false)").await;
    assert_eq!(take(&mut service, 1000).await.0.len(), 1);
    assert_eq!(
        pg.ask("SELECT string_agg(who || ': ' || said, '; ') FROM private.seen").await,
        "migration: must be owner of function _platform.messages_take; oxa_messages: permission denied for schema _platform"
    );
    // The project's own trigger on it goes, ours comes back.
    ok(&mut m, "DROP TRIGGER climb ON realtime.messages; DROP TRIGGER oxarium_messages ON realtime.messages").await;
    ok(&mut m, "REVOKE INSERT ON realtime.messages FROM anon").await;
    ok(&mut m, "CREATE POLICY kept ON realtime.messages FOR SELECT TO anon USING (true)").await;
    pg.on().await.unwrap();
    let ours = "SELECT string_agg(tgname || ' ' || tgisinternal, ', ') FROM pg_trigger WHERE tgrelid = 'realtime.messages'::regclass";
    assert_eq!(pg.ask(ours).await, "oxarium_messages true");
    // What the project has changed stays as it is.
    assert!(!pg.yes(&table("anon", "realtime.messages", "INSERT")).await);
    assert!(pg.yes(&table("anon", "realtime.messages", "SELECT")).await);
    assert_eq!(pg.ask("SELECT string_agg(polname, ',') FROM pg_policy").await, "kept");

    // Without row level security it is closed to visitors, and messages from the database still go out.
    ok(&mut m, "ALTER TABLE realtime.messages DISABLE ROW LEVEL SECURITY").await;
    assert!(!pg.yes(&table("anon", "realtime.messages", "SELECT")).await);
    let mut anon = pg.visitor("anon", "").await;
    assert_eq!(refused(&mut anon, "SELECT realtime.authorize('room', '{broadcast}', '{}')").await, "42501");
    ok(&mut m, "SELECT realtime.send('{}', 'e', 'room', false)").await;
    assert_eq!(take(&mut service, 1000).await.0.len(), 1);
    // As with every table outside of the exposed schemas, what the visitors had is the project's to grant again.
    ok(&mut m, "ALTER TABLE realtime.messages ENABLE ROW LEVEL SECURITY").await;
    assert_eq!(refused(&mut anon, "SELECT realtime.authorize('room', '{broadcast}', '{}')").await, "42501");
    ok(&mut m, "GRANT SELECT ON realtime.messages TO anon").await;
    assert_eq!(may(&mut anon, "broadcast", "").await["read"], json!(["broadcast"]));
}

#[tokio::test]
async fn a_schema_of_the_projects_is_left_alone() {
    let Some(pg) = Server::start().await else { return };
    assert_eq!(pg.ask(messages::OURS).await, "t");
    let mut m = pg.tenant().await;
    ok(&mut m, "CREATE SCHEMA realtime; CREATE TABLE realtime.messages (body text)").await;
    assert_eq!(pg.ask(messages::OURS).await, "f");
    pg.on().await.unwrap();
    ok(&mut m, "INSERT INTO realtime.messages VALUES ('mine')").await;
    assert!(pg.yes("SELECT to_regprocedure('realtime.topic()') IS NULL").await);
    // Renamed, it makes room.
    ok(&mut m, "ALTER SCHEMA realtime RENAME TO live").await;
    pg.on().await.unwrap();
    assert_eq!(pg.ask(messages::OURS).await, "t");
    assert!(pg.yes("SELECT to_regprocedure('realtime.topic()') IS NOT NULL").await);
    assert_eq!(m.query_one("SELECT body FROM live.messages", T).await.unwrap().as_deref(), Some("mine"));
}
