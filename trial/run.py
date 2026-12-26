"""An app's database, dumped by a role that is no superuser and brought back by its new owner: run.py everything | days"""
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
BIN = "/usr/lib/postgresql/18/bin/"
AT = ["-h", "/tmp/run"]
OLD, NEW = "a_old00001", "a_new00001"
SESSION = "-c role=none -c lock_timeout=5s -c statement_timeout=0 -c default_transaction_read_only=off -c search_path=pg_catalog"
CONF = """
listen_addresses = ''
unix_socket_directories = '/tmp/run'
extension_control_path = '$system:/usr/local/share/oxarium/apps'
max_connections = 50
max_wal_size = 8GB
autovacuum = off
"""
HBA = r"""
local all postgres peer map=oxarium
local all oxarium_dump peer map=oxarium
local sameuser "/^a_[a-z0-9]{8}$" peer map=oxarium
local all all reject
"""
IDENT = r"""
oxarium postgres postgres
oxarium postgres oxarium_dump
oxarium postgres "/^a_[a-z0-9]{8}$"
"""


class Failed(Exception):
    pass


def inside(*cmd, stdin=b"", env=None):
    names = [part for name, value in (env or {}).items() for part in ("-e", f"{name}={value}")]
    done = subprocess.run(["docker", "exec", "-i", *names, "pg", *cmd], input=stdin, capture_output=True)
    if done.returncode:
        raise Failed(f"{cmd[0].rsplit('/', 1)[-1]} ended with {done.returncode}: {done.stderr.decode(errors='replace').strip()[-1500:]}")
    return done


def sql(role, database, text):
    out = inside(BIN + "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", *AT, "-U", role, "-d", database, "-f", "-", stdin=text.encode())
    return out.stdout.decode().strip()


def start():
    subprocess.run(["docker", "rm", "-f", "pg"], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", "pg", "--shm-size", "512m", "--entrypoint", "sleep", "pg", "infinity"], check=True, capture_output=True)
    inside(BIN + "initdb", "-D", "/tmp/data", "-U", "postgres", "--encoding=UTF8", "--locale-provider=builtin", "--locale=C.UTF-8")
    for name, text in (("postgresql.auto.conf", CONF), ("pg_hba.conf", HBA), ("pg_ident.conf", IDENT)):
        inside("sh", "-c", f"cat > /tmp/data/{name}", stdin=text.encode())
    inside("mkdir", "-p", "/tmp/run")
    inside(BIN + "pg_ctl", "-D", "/tmp/data", "-l", "/tmp/log", "-w", "start")
    sql("postgres", "postgres", """
        CREATE ROLE oxarium_dump LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;
        GRANT pg_read_all_data TO oxarium_dump;
        ALTER ROLE oxarium_dump SET lo_compat_privileges = on;""")


def make(name):
    sql("postgres", "postgres", f"""
        CREATE ROLE {name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 100;
        ALTER ROLE {name} SET idle_in_transaction_session_timeout = '1h';
        CREATE DATABASE {name} OWNER {name} TEMPLATE template0;
        REVOKE ALL ON DATABASE {name} FROM PUBLIC;
        GRANT ALL ON DATABASE {name} TO {name};""")
    sql("postgres", name, """
        CREATE SCHEMA oxarium_extension;
        CREATE EXTENSION vector WITH SCHEMA oxarium_extension;
        ALTER EXTENSION vector SET SCHEMA public;
        DROP SCHEMA oxarium_extension;""")


def drop(name):
    sql("postgres", "postgres", f"DROP DATABASE IF EXISTS {name} WITH (FORCE);\nDROP ROLE IF EXISTS {name};")


def pg_dump(role, database, *more):
    args = [BIN + "pg_dump", *AT, "-U", role, "-d", database, "--format=custom", "--compress=none", "--no-owner", "--no-privileges",
            "--no-tablespaces", "--lock-wait-timeout=60s", "--exclude-extension=vector", *more]
    began = time.monotonic()
    done = inside(*args, env={"PGOPTIONS": SESSION})
    said = done.stderr.decode().strip()
    print(f"pg_dump as {role}: {len(done.stdout)} bytes in {time.monotonic() - began:.1f} s{', it says: ' + said if said else ''}")
    return done.stdout


def as_text(dump):
    text = inside(BIN + "pg_restore", "--file=-", "--no-owner", "--no-privileges", stdin=dump).stdout.decode()
    return [line for line in text.splitlines() if not re.match(r"\\(un)?restrict |-- (Started|Completed|Dumped)", line)]


def differences(one, other, most=12):
    a, b = set(one), set(other)
    print(f"  {len(one)} and {len(other)} lines; only in the first: {len(a - b)}, only in the second: {len(b - a)}")
    for sign, lines in (("-", [x for x in one if x not in b]), ("+", [x for x in other if x not in a])):
        for line in lines[:most]:
            print(f"  {sign} {line[:200]}")


# The path that a function sees, as the app's own sessions have it, only while everything comes back.
PATH = """
    CREATE SCHEMA oxarium_restore;
    CREATE TABLE oxarium_restore.functions (id oid);
    CREATE FUNCTION oxarium_restore.names() RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $f$
    DECLARE
        f record;
        ways text[] := ARRAY['app', 'public'];
    BEGIN
        FOR f IN SELECT p.oid, p.oid::regprocedure AS name, n.nspname
                 FROM pg_event_trigger_ddl_commands() c JOIN pg_proc p ON p.oid = c.objid JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE c.classid = 'pg_proc'::regclass AND NOT c.in_extension AND p.prokind = 'f'
                   AND NOT EXISTS (SELECT FROM unnest(p.proconfig) s WHERE s LIKE 'search_path=%')
        LOOP
            INSERT INTO oxarium_restore.functions VALUES (f.oid);
            EXECUTE format('ALTER FUNCTION %s SET search_path = %s', f.name,
                (SELECT string_agg(quote_ident(nspname), ', ' ORDER BY nspname = f.nspname AND f.nspname <> ALL (ways) DESC,
                                   array_position(ways, nspname::text) NULLS LAST, nspname)
                 FROM pg_namespace WHERE nspname !~ '^(pg_|information_schema$|oxarium_)'));
        END LOOP;
    END $f$;
    CREATE EVENT TRIGGER oxarium_restore ON ddl_command_end WHEN TAG IN ('CREATE FUNCTION') EXECUTE FUNCTION oxarium_restore.names();"""
AS_BEFORE = """
    DROP EVENT TRIGGER oxarium_restore;
    DO $d$
    DECLARE f regprocedure;
    BEGIN
        FOR f IN SELECT id FROM oxarium_restore.functions JOIN pg_catalog.pg_proc ON oid = id LOOP
            RAISE NOTICE '%', (SELECT f::text || ' had ' || proconfig::text FROM pg_catalog.pg_proc WHERE oid = f);
            EXECUTE pg_catalog.format('ALTER FUNCTION %s RESET search_path', f);
        END LOOP;
    END $d$;
    DROP SCHEMA oxarium_restore CASCADE;"""


def bring_back(dump, name, prepare="", after="", stop=("--exit-on-error",)):
    drop(name)
    make(name)
    if prepare:
        sql("postgres", name, prepare)
    began = time.monotonic()
    done = inside(BIN + "pg_restore", *AT, "-U", name, "-d", name, *stop, "--no-owner", "--no-privileges", stdin=dump)
    said = done.stderr.decode().strip()
    print(f"  it is back in {time.monotonic() - began:.1f} s{', and says: ' + said if said else ''}")
    if after:
        sql("postgres", name, after)


def step(title, work):
    print(f"\n== {title}", flush=True)
    try:
        work()
        print("  ok", flush=True)
        return True
    except Failed as error:
        print(f"  NOT: {error}", flush=True)
        return False


def everything():
    start()
    make(OLD)
    sql(OLD, OLD, (HERE / "app.sql").read_text())
    sql("postgres", "postgres", f"GRANT CONNECT ON DATABASE {OLD} TO oxarium_dump")
    dumps = {}

    def compare():
        dumps["super"] = pg_dump("postgres", OLD)
        dumps["own"] = pg_dump("oxarium_dump", OLD)
        differences(as_text(dumps["super"]), as_text(dumps["own"]))

    def a_moment():
        holds = subprocess.Popen(["docker", "exec", "-i", "pg", BIN + "psql", "-XqAt", *AT, "-U", "oxarium_dump", "-d", OLD],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        began = time.monotonic()
        holds.stdin.write("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\nSELECT pg_export_snapshot();\n")
        holds.stdin.flush()
        snapshot = holds.stdout.readline().strip()
        print(f"  snapshot {snapshot} after {(time.monotonic() - began) * 1000:.0f} ms, the client's start among them")
        sql(OLD, OLD, "INSERT INTO teams (name, lead) VALUES ('Later', 1)")
        moment = "\n".join(as_text(pg_dump("oxarium_dump", OLD, f"--snapshot={snapshot}")))
        holds.stdin.close()
        holds.wait()
        later = "\n".join(as_text(pg_dump("oxarium_dump", OLD)))
        print(f"  what was written after the moment is in it: {'Later' in moment}; in a dump from later: {'Later' in later}")
        sql(OLD, OLD, "DELETE FROM teams WHERE name = 'Later'")
        dumps["own"] = pg_dump("oxarium_dump", OLD)

    def numbers():
        newest = lambda: int(sql("postgres", "postgres", "SELECT pg_snapshot_xmax(pg_current_snapshot())"))  # noqa: E731
        before = newest()
        pg_dump("oxarium_dump", OLD)
        print(f"  transaction ids that a dump takes: {newest() - before}")
        print("  the role may connect:", sql("postgres", "postgres", f"SELECT has_database_privilege('oxarium_dump', '{OLD}', 'CONNECT')"))

    def memory():
        for step_ in ("cat /proc/self/oom_score_adj", "echo 1000 > /proc/self/oom_score_adj && cat /proc/self/oom_score_adj"):
            print("  oom_score_adj:", inside("sh", "-c", step_).stdout.decode().strip())

    def same():
        sql("postgres", "postgres", f"GRANT CONNECT ON DATABASE {NEW} TO oxarium_dump")
        differences(as_text(dumps["own"]), as_text(pg_dump("oxarium_dump", NEW)))

    def policies():
        names = "SELECT polname, polroles::regrole[] FROM pg_policy ORDER BY 1"
        print("  before:", sql("postgres", NEW, names).replace("\n", "; "))
        change = sql("postgres", NEW, f"""SELECT format('ALTER POLICY %I ON %s TO %s', p.polname, p.polrelid::regclass,
            (SELECT string_agg(CASE r.oid WHEN 0 THEN 'PUBLIC' ELSE quote_ident(CASE rolname WHEN '{OLD}' THEN '{NEW}' ELSE rolname END) END, ', ')
             FROM unnest(p.polroles) AS r(oid) LEFT JOIN pg_roles USING (oid)))
            FROM pg_policy p WHERE '{OLD}'::regrole = ANY (p.polroles)""")
        print("  change:", change)
        sql(NEW, NEW, change)
        print("  after:", sql("postgres", NEW, names).replace("\n", "; "))

    def settings():
        print(sql("postgres", "postgres", "SELECT setrole::regrole, d.datname, setconfig FROM pg_db_role_setting LEFT JOIN pg_database d ON d.oid = setdatabase ORDER BY 1, 2"))
        value = 'app, public, "Odd name"'
        sql(NEW, NEW, f"SELECT set_config('search_path', '{value}', false);\nALTER DATABASE {NEW} SET search_path FROM CURRENT;")
        print("  given again:", sql("postgres", "postgres", f"SELECT setconfig FROM pg_db_role_setting JOIN pg_database d ON d.oid = setdatabase WHERE d.datname = '{NEW}' AND setrole = 0"))
        print("  a new session:", sql(NEW, NEW, "SHOW search_path"))

    def with_a_stand_in():
        sql("postgres", "postgres", f"ALTER ROLE {OLD} RENAME TO a_gone0001; CREATE ROLE {OLD} NOLOGIN")
        try:
            bring_back(dumps["own"], NEW, PATH, AS_BEFORE)
            policies()
            sql("postgres", "postgres", f"DROP ROLE {OLD}")
            print("  the stand-in is gone")
        finally:
            sql("postgres", "postgres", f"DROP ROLE IF EXISTS {OLD}")
            sql("postgres", "postgres", f"ALTER ROLE a_gone0001 RENAME TO {OLD}")

    def works():
        sql(NEW, NEW, "INSERT INTO people (name) VALUES (' New '); REINDEX TABLE people; ANALYZE items;")
        print("  a new row:", sql(NEW, NEW, "SELECT id, name, sort, loud FROM people ORDER BY id DESC LIMIT 1"))
        print("  its things:", sql("postgres", NEW, "SELECT id, label FROM tenant.things ORDER BY id LIMIT 2").replace("\n", "; "))

    def without_the_old_role():
        sql("postgres", "postgres", f"ALTER ROLE {OLD} RENAME TO a_gone0001")
        try:
            bring_back(dumps["own"], NEW, PATH, AS_BEFORE)
        finally:
            sql("postgres", "postgres", f"ALTER ROLE a_gone0001 RENAME TO {OLD}")

    step("A role that is no superuser reads the same", compare)
    step("The database of a moment", a_moment)
    step("What a dump leaves behind", numbers)
    step("Who goes first when memory is short", memory)
    step("Back by its new owner, as pg_restore does it: everything that fails", lambda: bring_back(dumps["own"], NEW, stop=()))
    if step("Back by its new owner, the names found as in the app", lambda: bring_back(dumps["own"], NEW, PATH, AS_BEFORE)):
        step("Is it the same", same)
        step("Policies", policies)
        step("Settings", settings)
    step("It works", works)
    step("Back when the role from before is gone", without_the_old_role)
    step("And with one that stands in for it", with_a_stand_in)
    step("A dump that was cut off", lambda: bring_back(dumps["own"][: len(dumps["own"]) * 2 // 3], NEW, PATH))


def days():
    start()
    make(OLD)
    began = time.monotonic()
    sql(OLD, OLD, (HERE / "days.sql").read_text())
    sql("postgres", "postgres", f"GRANT CONNECT ON DATABASE {OLD} TO oxarium_dump")
    print(f"made in {time.monotonic() - began:.0f} s:", sql("postgres", "postgres", f"SELECT pg_size_pretty(pg_database_size('{OLD}'))"))
    for day in range(4):
        sql(OLD, OLD, "CALL one_day()")
        sql("postgres", OLD, "VACUUM ANALYZE")
        if day >= 2:
            Path(f"day{day}").write_bytes(pg_dump("oxarium_dump", OLD))
    print(subprocess.run(["./cut", "day2", "day3"], capture_output=True, text=True, check=True).stdout)


{"everything": everything, "days": days}[sys.argv[1]]()
