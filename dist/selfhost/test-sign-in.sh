#!/bin/bash
# What the installer says about the sign-in of end users (oxarium-install, sign_in_*): its sentences, how long 'restore'
# waits, and as root the query, on tables like the control plane's in a database that is made for it and dropped.
set -euo pipefail
cd "$(dirname "$0")"
fail() { echo "FAILED: $*" >&2; exit 1; }

# --- the installer's own functions ---
db=oxarium_test_sign_in_$$
for f in platform_db sign_in_rows sign_in_said sign_in_status sign_in_restored; do
  code=$(sed -n "/^$f() {.*}/p" oxarium-install)
  [ -n "$code" ] || code=$(sed -n "/^$f() {/,/^}/p" oxarium-install)
  [ -n "$code" ] || fail "$f is not in oxarium-install"
  [ "$f" != platform_db ] || code=${code/-d oxarium /-d $db }
  eval "$code"
done

is() { # what it is about, what it says, what it should
  [ "$2" = "$3" ] || fail "$1. It says:"$'\n'"$2"$'\n'"and should say:"$'\n'"$3"
  echo "ok: $1"
}

# --- the query ---
if [ "$(id -u)" = 0 ]; then
  (cd / && runuser -u postgres -- createdb -T template0 -E UTF8 --locale=C.UTF-8 "$db")
  trap '(cd / && runuser -u postgres -- dropdb "$db")' EXIT
  is "no answer from a control plane that does not know" "$(sign_in_rows 2>/dev/null || echo none)" none
  # Every way a workspace's database can be: its name says how it is, in what is said about it.
  platform_db "
    CREATE TABLE workspaces (id serial PRIMARY KEY, name text);
    CREATE TABLE workspace_auth (workspace_id int, enabled boolean);
    CREATE TABLE instances (id int PRIMARY KEY, state text);
    CREATE TABLE databases (id int PRIMARY KEY, workspace_id int, kind text, status text, status_message text, op text,
                            maintenance jsonb, instance_id int);
    CREATE TABLE database_reach (database_id int PRIMARY KEY, answers boolean, since timestamptz, reason text);
    CREATE FUNCTION make(name text, status text, asleep boolean = false, enabled boolean = true, message text = NULL,
                         op text = NULL, maintenance jsonb = NULL, answers boolean = NULL, reason text = NULL,
                         since timestamptz = date_trunc('day', now(), 'UTC')) RETURNS void LANGUAGE sql AS \$\$
      INSERT INTO workspaces (name) VALUES (name);
      INSERT INTO workspace_auth VALUES (lastval(), enabled);
      INSERT INTO instances VALUES (lastval(), CASE WHEN asleep THEN 'sleeping' ELSE 'running' END);
      INSERT INTO databases SELECT lastval(), lastval(), 'workspace', status, message, op, maintenance, lastval()
                             WHERE status IS NOT NULL;
      INSERT INTO database_reach SELECT lastval(), answers, since, reason WHERE answers IS NOT NULL
    \$\$;"
  is "nothing where no workspace is" "$(sign_in_rows)" ""
  platform_db "
    SELECT FROM make('works: answers', 'ready', answers => true);
    SELECT FROM make('works: asleep', 'ready', asleep => true);
    SELECT FROM make('works: archived', 'archived');
    SELECT FROM make('no sign-in', 'failed', enabled => false);
    SELECT FROM make('goes', 'deleting');
    SELECT FROM make('soon: not made yet', NULL);
    SELECT FROM make('soon: is made', 'provisioning');
    SELECT FROM make('soon: is restored', 'restoring', op => 'restore', answers => false, reason => 'database');
    SELECT FROM make('soon: waits for its turn', 'failed', message => 'node_down',
                     maintenance => '{\"kind\": \"move\", \"reason\": \"node_lost\"}');
    SELECT FROM make('unknown', 'ready', maintenance => '{\"kind\": \"restart\", \"reason\": \"resize\"}');
    SELECT FROM make('lost', 'failed', message => 'no_backup');
    SELECT FROM make('database: failed', 'failed', answers => false, reason => 'refused');
    SELECT FROM make('database: long ago', 'ready', answers => false, reason => 'database', since => '2026-01-02 03:04Z');
    SELECT FROM make('router', 'ready', asleep => true, answers => false, reason => 'router');
    SELECT FROM make(E'refused | \\u202eof \\u001b[31ma\\u009b2J person\\n', 'ready', answers => false, reason => 'refused');" >/dev/null
  is "how each stands, the worst first" "$(sign_in_rows)" "router|00:00|router
refused|00:00|refused | of [31ma2J person
database|2026-01-02 03:04|database: long ago
database|00:00|database: failed
lost||lost
unknown||unknown
soon|00:00|soon: is restored
soon||soon: is made
soon||soon: not made yet
soon||soon: waits for its turn
works|00:00|works: answers
works||works: archived
works||works: asleep"
fi

# --- the sentences ---
is "nothing to say when all can sign in" "$(sign_in_said <<<$'works||Kopi\nworks||Teh')" ""
is "who cannot sign in, since when and why, and what to do" "$(sign_in_said <<<'router|14:02|Kopi
refused|14:03|Teh | Susu
database|2026-01-02 03:04|Roti
database||Nasi
works||Bakso')" "End users of Kopi cannot sign in since 14:02 UTC: the part of Oxarium that leads to the databases is not running.
End users of Teh | Susu cannot sign in since 14:03 UTC: its database refuses the connection.
End users of Roti cannot sign in since 2026-01-02 03:04 UTC: its database does not answer.
End users of Nasi cannot sign in: its database does not answer.
Start it with: sudo systemctl restart oxarium-node
More about it: sudo journalctl -u oxarium-backend
More about it: sudo journalctl -u oxarium-node"
is "at most five by name" "$(sign_in_said <<<$'lost||A\nunknown||B\nsoon||C\nsoon||D\nsoon||E\nsoon||F\nsoon||G')" \
  "End users of A cannot sign in: its database was never backed up, so it did not come back.
Whether end users of B can sign in is not known yet.
End users of C can sign in once its database is ready.
End users of D can sign in once its database is ready.
End users of E can sign in once its database is ready.
Not named here: 2 more."

# --- status, and the end of a restore: time passes only while it sleeps ---
unset SECONDS # bash's own runs on with the clock, and a second of the test counted as one of the wait
sleep() { SECONDS=$((SECONDS + $1)); }
sign_in_rows() { if [ $SECONDS -lt "$READY" ]; then echo "$BEFORE"; else echo "$AFTER"; fi; }
SECONDS=0 READY=0 BEFORE="" AFTER='works||Kopi'
is "status: all can" "$(sign_in_status ok)" "  sign-in                  works"
is "status: nobody can without the control plane" "$(sign_in_status unreachable)" \
  "  sign-in                  End users cannot sign in: the main part of Oxarium does not answer.
                           Start it again with: sudo systemctl restart oxarium-backend"
is "restore: nothing to wait for" "$(sign_in_restored)" "  End users can sign in."
AFTER='database|14:02|Kopi'
is "status: one cannot" "$(sign_in_status ok)" \
  "  sign-in                  End users of Kopi cannot sign in since 14:02 UTC: its database does not answer.
                           More about it: sudo journalctl -u oxarium-node"
AFTER=""
is "status: no workspace has sign-in" "$(sign_in_status ok)" ""
is "restore: no workspace has sign-in" "$(sign_in_restored)" ""
READY=30 BEFORE='soon||Kopi' AFTER='works||Kopi'
is "restore: it waits until all can" "$(sign_in_restored)" "  Waiting until end users can sign in, a minute at most ...
  End users can sign in."
READY=3600
is "restore: a minute at most, and where to look later" "$(sign_in_restored && echo "$SECONDS s")" \
  "  Waiting until end users can sign in, a minute at most ...
  End users of Kopi can sign in once its database is ready.
  How it is later: sudo oxarium-install status
60 s"
BEFORE='lost||Kopi'
is "restore: it does not wait for what does not come" "$(sign_in_restored && echo "$SECONDS s")" \
  "  End users of Kopi cannot sign in: its database was never backed up, so it did not come back.
  How it is later: sudo oxarium-install status
0 s"
