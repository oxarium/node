# Managed-database scenarios of dev/integration.sh (sourced; iteration 3).
# Real backend, real oxarium-router on the edge node, real agents, the
# oxarium-postgres image from the stack's registry, WAL-G to the stack's S3 store.
#
# Nodes: edge (pool edge, router), db (db-free), dbp (db-paid) and one compute
# node as the client on the overlay. Clients log in through the router with
# temporary logins (`POST /v1/databases/{id}/sessions`): the API never returns
# the passwords of the `app` / `migration` roles.

SLEEPERS="${SLEEPERS:-50}"
# D6 creates them at most CREATE_PARALLEL (2) at a time, while host IO avg10 < CREATE_IO_MAX (20) %.
WAKE_TARGET_MS=1500
# SKIP="D3 D4 D5": leave sections out (D1 and D2 always run; for reruns with REUSE=1).
skip() { case " ${SKIP:-} " in *" $1 "*) echo "skipped: $1"; return 0 ;; esac; return 1; }

db() { ok GET "/v1/databases/$1"; }
adb() { ok GET "/v1/admin/databases/$1"; }
db_is() { [ "$(db "$1" | jq -r .status)" = "$2" ]; }
db_failed() { [ "$(db "$1" | jq -r .status)" = failed ]; }
# wait_db ID STATUS[|STATUS] SECONDS: fails early when the database fails.
wait_db() {
  local end=$((SECONDS + $3)) st
  while :; do
    st=$(db "$1" | jq -r '.status + " " + (.status_message // "")')
    case "|$2|" in *"|${st%% *}|"*) return 0 ;; esac
    [ "${st%% *}" = failed ] && fail "database $1 failed (${st#* }) while waiting for $2"
    [ "$SECONDS" -ge "$end" ] && fail "timed out ($3 s) waiting for database $1 to be $2 (it is $st)"
    sleep 1
  done
}
# query ID SQL [write] -> QueryResult
query() {
  CALL_TIMEOUT=90 ok POST "/v1/databases/$1/query" \
    "$(jq -cn --arg s "$2" --argjson ro "$([ "${3:-}" = write ] && echo false || echo true)" '{sql: $s, read_only: $ro, timeout_ms: 60000}')"
}
scalar() { query "$@" | jq -r '.rows[0][0]'; }
# login ID ROLE -> "username password" of a temporary login (8 h)
login() { ok POST "/v1/databases/$1/sessions" "{\"role\":\"$2\",\"ttl_s\":28800}" | jq -r '"\(.username) \(.password)"'; }
# rpsql USER PASSWORD SQL: psql from the client node through the router
rpsql() {
  docker exec -e PGPASSWORD="$2" "$(cname "$CLIENT")" \
    psql "host=$ROUTER port=5432 dbname=main user=$1 sslmode=disable connect_timeout=30" -XAtq -v ON_ERROR_STOP=1 -c "$3"
}
must_fail() { # description command... (the command must fail)
  local what=$1 out
  shift
  if out=$("$@" 2>&1); then fail "$what succeeded: $out"; fi
  echo "  refused as expected ($what): $(grep -m1 -E 'ERROR|FATAL|error|refused|denied|timed out|timeout' <<<"$out" | cut -c1-160 || tail -n1 <<<"$out")"
}
pctl() { # percentile list... (nearest rank)
  local p=$1
  shift
  printf '%s\n' "$@" | sort -n | awk -v p="$p" '{ a[NR] = $1 } END { i = int((p / 100) * NR + 0.999999); if (i < 1) i = 1; print a[i] }'
}
tcp_open() { # node address port: a TCP connect from inside a node container
  nx "$1" timeout 3 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null
}
new_project() { ok POST "/v1/workspaces/$WS/projects" "{\"name\":\"$1\"}" | jq -r .id; }
new_env() { ok POST "/v1/projects/$1/environments" "{\"name\":\"$2\"}" | jq -r .id; }
new_db() { ok POST "/v1/environments/$1/database" | jq -r .id; }
# admin_dbs QUERY -> {"data": [...]} over every page of /v1/admin/databases
admin_dbs() {
  local cursor="" page all='[]'
  while :; do
    page=$(ok GET "/v1/admin/databases?limit=100&$1${cursor:+&cursor=$cursor}")
    all=$(jq -c --argjson a "$all" '$a + .data' <<<"$page")
    cursor=$(jq -r '.next_cursor // "" | @uri' <<<"$page")
    [ -n "$cursor" ] || break
  done
  jq -c '{data: .}' <<<"$all"
}
rss_kb() { nx "$1" awk '/^VmRSS/ {print $2}' "/proc/$2/status"; }

# ---------------------------------------------------------------------------
say "D1. database fleet: edge (router), db (db-free), dbp (db-paid), a compute client"
FAIL_LOGS="backend edge db dbp"
jq -e '.features | index("databases")' <<<"$(curl -fsS "$API/v1/meta")" >/dev/null || fail "the backend does not offer databases"
t=$(now)
for pair in edge:edge db:db-free dbp:db-paid; do
  [ -n "$(node_id_of "${pair%%:*}")" ] && { NODE_ID[${pair%%:*}]=$(node_id_of "${pair%%:*}"); continue; }
  join_node "${pair%%:*}" "${pair##*:}"
done
CLIENT=""
for n in 1 2 3; do
  id=$(node_id_of "node$n")
  [ -n "$id" ] && [ "$(node_field "$id" health)" = healthy ] && { CLIENT=$n; NODE_ID[$n]=$id; break; }
done
if [ -z "$CLIENT" ]; then CLIENT=1; join_node 1 compute; fi
wait_for "edge, db, dbp and node$CLIENT ready and healthy" 90 nodes_healthy edge db dbp "$CLIENT"
router_wl() { ok GET /v1/admin/workloads | jq -c '.data[] | select(.name == "db-router")'; }
router_running() { [ "$(router_wl | jq '.status.running')" -ge 1 ]; }
wait_for "the db-router workload running on edge" 300 router_running
t_router=$(since "$t")
RWID=$(router_wl | jq -r .id)
RINST=$(ok GET "/v1/admin/workloads/$RWID" | jq -r '.instances[0].id')
[ "$(ok GET "/v1/admin/workloads/$RWID" | jq -r '.instances[0].node_id')" = "${NODE_ID[edge]}" ] || fail "the router is not on edge"
ROUTER=$(node_field "${NODE_ID[edge]}" overlay_address)
EDGE_IP=$(node_ip edge); DB_IP=$(node_ip db); DBP_IP=$(node_ip dbp)
health_json() { nx edge curl -fsS -m 3 http://127.0.0.1:9432/healthz; }
routes_loaded() { [ "$(health_json | jq -r .routes_loaded)" = true ]; }
wait_for "the router loaded its routes from the control plane" 60 routes_loaded
rpid=$(nx edge pgrep -x oxarium-router) || fail "no oxarium-router process on edge"
listeners=$(nx edge ss -Hltnp | awk '/oxarium-router/ { print $4 }' | sort | tr '\n' ' ')
echo "router $(health_json | jq -c '{status, version, routes_generation, databases}'); listeners: $listeners"
[ "$listeners" = "$(printf '%s\n' "$EDGE_IP:7432" "$ROUTER:5432" 127.0.0.1:9432 | sort | tr '\n' ' ')" ] || fail "unexpected router listeners: $listeners"
pass "D1: edge/db/dbp/node$CLIENT joined; db-router (real oxarium-router, pulled from the registry) running ${t_router} s after the joins, routes loaded; listeners: pg $ROUTER:5432 (overlay), control $EDGE_IP:7432, health on loopback"

# ---------------------------------------------------------------------------
say "D2. create a database; connect through the router; console, schema, extension"
P=$(new_project "int-db-$(rand_hex 3)")
E1=$(new_env "$P" main)
t=$(now)
call POST "/v1/environments/$E1/database"
[ "$STATUS" = 201 ] || fail "create database: HTTP $STATUS $BODY"
D1=$(jq -r .id <<<"$BODY")
REF1=$(jq -r .ref <<<"$BODY")
[ "$(jq -r '.status + "/" + .tier + "/" + .backup.mode' <<<"$BODY")" = provisioning/free/daily ] || fail "new database: $(jq -c '{status, tier, backup}' <<<"$BODY")"
expect 409 database_exists POST "/v1/environments/$E1/database"
wait_db "$D1" ready 300
t_create=$(since "$t")
a=$(adb "$D1")
[ "$(jq -r .node_hostname <<<"$a")" = db ] || fail "a free database was placed on $(jq -r .node_hostname <<<"$a")"
I1=$(jq -r .instance_id <<<"$a")
A1=$(node_json "${NODE_ID[db]}" | jq -r --arg i "$I1" '.instances[] | select(.id == $i) | .address')
[ -n "$A1" ] && [ "$A1" != null ] || fail "no address for instance $I1"
echo "database $D1 ref $REF1 on db: instance $I1 at $A1; $(db "$D1" | jq -c '{connection: (.connection | {host, port, database, users}), quota_bytes, sleep_after_s}')"
vars=$(ok GET "/v1/environments/$E1/variables")
for k in DATABASE_URL DATABASE_MIGRATION_URL; do
  jq -e --arg k "$k" '.data[] | select(.key == $k) | .managed == true' <<<"$vars" >/dev/null || fail "managed variable $k missing"
done
expect 409 variable_managed PUT "/v1/environments/$E1/variables/DATABASE_URL" '{"value":"postgres://nope"}'
read -r APP_U APP_PW < <(login "$D1" app)
read -r MIG_U MIG_PW < <(login "$D1" migration)
read -r RO_U RO_PW < <(login "$D1" readonly)
[[ "$APP_U" == s_*".$REF1" ]] || fail "unexpected temporary login name $APP_U"
t=$(now)
rpsql "$MIG_U" "$MIG_PW" "CREATE TABLE items (id int PRIMARY KEY, name text NOT NULL)" || fail "migration login through the router"
rpsql "$APP_U" "$APP_PW" "INSERT INTO items VALUES (1, 'one'), (2, 'two')" || fail "app login through the router"
[ "$(rpsql "$RO_U" "$RO_PW" "SELECT count(*) FROM items")" = 2 ] || fail "readonly login through the router"
must_fail "readonly login writes" rpsql "$RO_U" "$RO_PW" "INSERT INTO items VALUES (3, 'three')"
must_fail "app login runs DDL" rpsql "$APP_U" "$APP_PW" "CREATE TABLE nope (id int)"
must_fail "wrong password" rpsql "$APP_U" "not-the-password" "SELECT 1"
must_fail "unknown ref" rpsql "app.aaaaaaaaaaaaaa" "$APP_PW" "SELECT 1"
must_fail "superuser name" rpsql "postgres.$REF1" "$APP_PW" "SELECT 1"
[ "$(rpsql "$APP_U" "$APP_PW" "SELECT current_user || '/' || current_database() || '/' || (current_setting('server_version_num')::int / 10000)")" = "app/main/18" ] \
  || fail "session identity through the router"
# Console (control listener, mutual TLS, trusted mode) and schema.
[ "$(scalar "$D1" "SELECT count(*)::int FROM items")" = 2 ] || fail "console read"
call POST "/v1/databases/$D1/query" '{"sql":"INSERT INTO items VALUES (9, $$console$$)"}'
[ "$STATUS" != 200 ] && [ "$(jq -r .sqlstate <<<"$BODY")" = 25006 ] || fail "a read-only console query wrote: $STATUS $BODY"
query "$D1" "INSERT INTO items VALUES (3, 'console')" write | jq -e '.command_tag == "INSERT 0 1"' >/dev/null || fail "console write"
ok GET "/v1/databases/$D1/schema" | jq -e '.schemas[] | select(.name == "public") | .tables[] | select(.name == "items")' >/dev/null || fail "schema lacks items"
ok PUT "/v1/databases/$D1/extensions/pg_trgm" >/dev/null
ext_there() { [ "$(scalar "$D1" "SELECT count(*)::int FROM pg_extension WHERE extname = 'pg_trgm'")" = 1 ]; }
wait_for "pg_trgm installed by the agent" 60 ext_there
pass "D2: database ready ${t_create} s after POST (free, on db); managed variables locked; temporary app/migration/readonly logins work through the router with their privileges; wrong password, unknown ref and postgres.<ref> refused; console read/write (25006 when read-only), schema, extension"

# ---------------------------------------------------------------------------
if ! skip D3; then
say "D3. no public database endpoint: only routers reach Postgres, nothing answers outside the overlay"
# Inside the fleet: the instance accepts the router's node only.
tcp_open edge "$A1" 5432 || fail "the router's node cannot reach the instance $A1:5432"
tcp_open "$CLIENT" "$A1" 5432 && fail "a compute node reaches the instance $A1:5432 directly"
tcp_open dbp "$A1" 5432 && fail "another database node reaches the instance $A1:5432 directly"
tcp_open "$CLIENT" "$ROUTER" 5432 || fail "the overlay cannot reach the router's pg listener"
# Outside the overlay = the stack's Docker network (the nodes' advertise
# addresses) seen from this host: full TCP scan of the three nodes.
for n in edge db dbp; do
  [ -z "$(docker port "$(cname "$n")")" ] || fail "$n publishes host ports: $(docker port "$(cname "$n")")"
done
scan=$(python3 -I - "$EDGE_IP" "$DB_IP" "$DBP_IP" <<'PY'
import socket, sys
from concurrent.futures import ThreadPoolExecutor
def probe(t):
    s = socket.socket(); s.settimeout(1.0)
    try:
        return t if s.connect_ex(t) == 0 else None
    except OSError:
        return None
    finally:
        s.close()
for host in sys.argv[1:]:
    with ThreadPoolExecutor(256) as ex:
        ports = sorted(p for _, p in filter(None, ex.map(probe, ((host, p) for p in range(1, 65536)))))
    print(host, ",".join(map(str, ports)) or "-")
PY
)
echo "open TCP ports from outside the overlay (65535 probed per node):"
sed 's/^/  /' <<<"$scan"
# With INT_APPS=1 the edge also serves apps (the HTTP router on 80 and 443); no database port either way.
edge_expected=7432
[ "${INT_APPS:-0}" = 1 ] && edge_expected=80,443,7432
[ "$(awk -v h="$EDGE_IP" '$1 == h { print $2 }' <<<"$scan")" = "$edge_expected" ] || fail "edge: expected only $edge_expected (control listener; HTTP router with INT_APPS=1) to be open"
[ "$(awk -v h="$DB_IP" '$1 == h { print $2 }' <<<"$scan")" = "-" ] || fail "db has open ports outside the overlay"
[ "$(awk -v h="$DBP_IP" '$1 == h { print $2 }' <<<"$scan")" = "-" ] || fail "dbp has open ports outside the overlay"
# Addresses that only exist inside the fleet do not answer from outside.
for target in "$ROUTER:5432" "$A1:5432" "$(node_field "${NODE_ID[db]}" overlay_address):8491"; do
  timeout 3 bash -c "exec 3<>/dev/tcp/${target%:*}/${target##*:}" 2>/dev/null && fail "$target answers from outside the overlay"
done
# The one open port is the control listener: mutual TLS with the control plane's certificate.
hs=$(echo | timeout 10 openssl s_client -connect "$EDGE_IP:7432" -tls1_3 2>&1 || true)
grep -qE 'alert (certificate required|bad certificate|handshake failure)|sslv3 alert|tlsv13 alert' <<<"$hs" || {
  # No alert seen: the listener must at least not speak Postgres to us.
  printf '\0\0\0\x08\x04\xd2\x16\x2f' | timeout 5 openssl s_client -quiet -connect "$EDGE_IP:7432" -tls1_3 2>/dev/null | head -c1 | grep -q . \
    && fail "the control listener answered a client without a certificate"
}
echo "  control listener without a client certificate: $(grep -m1 -oE 'alert [a-z ]+|tlsv13 alert [a-z ]+' <<<"$hs" || echo 'no data')"
pass "D3: instance 5432 reachable from the router's node only (compute and db-paid nodes refused); from outside the overlay the nodes expose nothing but edge:7432 (control, client certificate required); overlay and instance addresses do not answer; no published host ports"
fi # D3

# ---------------------------------------------------------------------------
if ! skip D4; then
say "D4. sleep after idle; the first connection through the router wakes it; console wakes it too"
# A database goes to sleep only once its first base backup is stored, and that
# backup took 330 s on a loaded host (claude2-17 B3): wait for the backup (it is
# listed once finished), then time the sleep from there.
t=$(now)
first_backup() { [ "$(ok GET "/v1/databases/$D1/backups" | jq '.data | length')" -ge 1 ]; }
wait_for "the first base backup of $D1" "${D4_BACKUP_WAIT_S:-900}" first_backup
t_backup=$(since "$t")
t=$(now)
wait_db "$D1" sleeping 240
t_sleep=$(since "$t")
[ -z "$(nx db ctr -n oxarium tasks ls | awk -v i="$I1" 'index($1, i) && $3 == "RUNNING"')" ] || fail "the sleeping database still has a running task"
tcp_open edge "$A1" 5432 && fail "the sleeping database accepts connections"
t=$(now)
[ "$(rpsql "$APP_U" "$APP_PW" "SELECT count(*) FROM items")" = 3 ] || fail "connection to a sleeping database through the router"
first_wake_ms=$(ms_since "$t")
wait_db "$D1" ready 30
wait_db "$D1" sleeping 240
t=$(now)
[ "$(scalar "$D1" "SELECT count(*)::int FROM items")" = 3 ] || fail "console query on a sleeping database"
console_wake_ms=$(ms_since "$t")
pass "D4: first base backup stored ${t_backup} s into D4; idle database slept ${t_sleep} s after that (sleep_after_s $(db "$D1" | jq .sleep_after_s)): no task, port closed; a client connection through the router woke it (${first_wake_ms} ms incl. docker exec + psql), status ready again; a console query woke it too (${console_wake_ms} ms)"
fi # D4

# ---------------------------------------------------------------------------
if ! skip D5; then
say "D5. PITR drill (project database, Workspace DB): free -> paid moves to db-paid, restore to T in place"
# drill ID LABEL: tier change, base backup, rows before/after T, restore to T.
drill() {
  local id=$1 label=$2 ref inst0 t t_move t_backup t_window t_restore T rows u pw before after
  ref=$(db "$id" | jq -r .ref)
  read -r u pw < <(login "$id" migration)
  query "$id" "CREATE TABLE public.drill (id int PRIMARY KEY, phase text NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp())" write >/dev/null
  query "$id" "INSERT INTO public.drill (id, phase) SELECT g, 'free' FROM generate_series(1, 100) g" write >/dev/null
  # A daily (free) database has no point-in-time restore.
  expect 422 restore_target_out_of_range POST "/v1/databases/$id/restore/in-place" \
    "$(jq -cn --arg t "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg r "$ref" '{target: {time: $t}, confirm_name: $r}')"
  t=$(now)
  ok PATCH "/v1/admin/databases/$id" '{"tier":"paid"}' | jq -e '.tier == "paid"' >/dev/null || fail "$label: tier change"
  wait_db "$id" moving 30
  expect 409 database_busy POST "/v1/admin/databases/$id/move" '{}'
  wait_db "$id" ready 600
  t_move=$(since "$t")
  [ "$(adb "$id" | jq -r .node_hostname)" = dbp ] || fail "$label: a paid database is on $(adb "$id" | jq -r .node_hostname)"
  [ "$(db "$id" | jq -r '.backup.mode + "/" + (.sleep_after_s | tostring)')" = pitr/null ] || fail "$label: $(db "$id" | jq -c '{backup, sleep_after_s}')"
  [ "$(scalar "$id" "SELECT count(*)::int FROM public.drill")" = 100 ] || fail "$label: rows lost by the move"
  [ "$(rpsql "$u" "$pw" "SELECT count(*) FROM public.drill")" = 100 ] || fail "$label: the login from before the move does not work after it"
  inst0=$(adb "$id" | jq -r .instance_id)
  # A full backup on the new node, then rows before T, T, rows after T.
  t=$(now)
  ok POST "/v1/databases/$id/backups" >/dev/null
  has_backup() { [ "$(ok GET "/v1/databases/$id/backups" | jq --arg s "$1" '[.data[] | select(.started_at >= $s)] | length')" -ge 1 ]; }
  wait_for "$label: a full backup taken after the move" 300 has_backup "$(date -u -d "@${t%.*}" +%Y-%m-%dT%H:%M:%S)"
  t_backup=$(since "$t")
  query "$id" "INSERT INTO public.drill (id, phase) SELECT g, 'before' FROM generate_series(101, 150) g" write >/dev/null
  sleep 2
  T=$(scalar "$id" "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
  sleep 2
  query "$id" "INSERT INTO public.drill (id, phase) SELECT g, 'after' FROM generate_series(151, 175) g" write >/dev/null
  before=$(scalar "$id" "SELECT count(*)::int FROM public.drill WHERE at < '$T'")
  after=$(scalar "$id" "SELECT count(*)::int FROM public.drill WHERE at >= '$T'")
  [ "$before/$after" = 150/25 ] || fail "$label: $before rows before T, $after after"
  # The restore window must cover T (WAL archived: archive_timeout 60 s).
  t=$(now)
  # Whole seconds: "…:04Z" must not count as later than "…:04.5Z".
  covers() { local l; l=$(db "$id" | jq -r '.backup.latest_restore_at // ""'); [[ "${l:0:19}" > "${T:0:19}" ]]; }
  wait_for "$label: latest_restore_at past T" 240 covers
  t_window=$(since "$t")
  expect 422 confirmation_mismatch POST "/v1/databases/$id/restore/in-place" "$(jq -cn --arg t "$T" '{target: {time: $t}, confirm_name: "not-the-ref"}')"
  expect 422 restore_target_out_of_range POST "/v1/databases/$id/restore/in-place" \
    "$(jq -cn --arg t "$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)" --arg r "$ref" '{target: {time: $t}, confirm_name: $r}')"
  t=$(now)
  ok POST "/v1/databases/$id/restore/in-place" "$(jq -cn --arg t "$T" --arg r "$ref" '{target: {time: $t}, confirm_name: $r}')" \
    | jq -e '.status == "restoring"' >/dev/null || fail "$label: restore not accepted"
  expect 409 database_busy POST "/v1/databases/$id/restore/in-place" "$(jq -cn --arg t "$T" --arg r "$ref" '{target: {time: $t}, confirm_name: $r}')"
  wait_db "$id" ready 900
  t_restore=$(since "$t")
  [ "$(adb "$id" | jq -r .instance_id)" != "$inst0" ] || fail "$label: the restore did not create a new instance"
  [ "$(db "$id" | jq -r .ref)" = "$ref" ] || fail "$label: the ref changed"
  rows=$(scalar "$id" "SELECT count(*) FILTER (WHERE phase = 'free') || '/' || count(*) FILTER (WHERE phase = 'before') || '/' || count(*) FILTER (WHERE phase = 'after') || '/' || count(*) FILTER (WHERE at >= '$T') FROM public.drill")
  [ "$rows" = 100/50/0/0 ] || fail "$label: after the restore to $T the rows are $rows (free/before/after/at>=T), expected 100/50/0/0"
  # Same ref, same logins, now on the restored instance, through the router.
  [ "$(rpsql "$u" "$pw" "SELECT count(*) FROM public.drill")" = 150 ] || fail "$label: the router does not serve the restored instance"
  rpsql "$u" "$pw" "INSERT INTO public.drill (id, phase) VALUES (1000, 'post-restore')" || fail "$label: the restored database is not writable"
  ok GET "/v1/workspaces/$WS/audit?limit=100" |
    jq -e --arg id "$id" '[.data[] | select(.resource.id == $id) | .action] | (index("database.moved") and index("database.restore_started") and index("database.restored"))' >/dev/null \
    || fail "$label: the workspace audit log lacks database.moved / restore_started / restored"
  DRILL_RESULT="$label: free->paid move to dbp ${t_move} s; full backup ${t_backup} s; window covered T after ${t_window} s; restore to T=$T took ${t_restore} s (new instance, same ref and logins): 150 rows from before T, 0 of the 25 after T"
  echo "$DRILL_RESULT"
}
E2=$(new_env "$P" drill)
D2=$(new_db "$E2")
call GET "/v1/workspaces/$WS/database"
if [ "$STATUS" = 404 ]; then ok POST "/v1/workspaces/$WS/database" >/dev/null; fi
DW=$(ok GET "/v1/workspaces/$WS/database" | jq -r .id)
wait_db "$D2" "ready|sleeping" 300
wait_db "$DW" "ready|sleeping" 300
[ "$(db "$DW" | jq -r .kind)" = workspace ] || fail "the Workspace DB has kind $(db "$DW" | jq -r .kind)"
drill "$D2" "project DB"
pass "D5a: $DRILL_RESULT"
# The Workspace DB keeps its locked schemas through move and restore.
ws_schemas() { scalar "$DW" "SELECT string_agg(nspname, ',' ORDER BY nspname) FROM pg_namespace WHERE nspname IN ('auth', 'billing', 'ledger')"; }
[ "$(ws_schemas)" = auth,billing,ledger ] || fail "the Workspace DB lacks its schemas: $(ws_schemas)"
drill "$DW" "Workspace DB"
[ "$(ws_schemas)" = auth,billing,ledger ] || fail "the restored Workspace DB lacks its schemas: $(ws_schemas)"
pass "D5b: $DRILL_RESULT; schemas auth, billing, ledger intact"
fi # D5

# ---------------------------------------------------------------------------
if ! skip D6; then
say "D6. $SLEEPERS sleeping databases on one node: wake through the router, one by one"
declare -a SID=()
t=$(now)
CREDS_FILE=$(mktemp)
chmod 600 "$CREDS_FILE"
# Creation is paced: at most CREATE_PARALLEL databases initialise at once, and the next one
# starts only while host IO pressure (avg10) is under CREATE_IO_MAX %. 50 at once on a shared
# disk drove host IO pressure to ~80 % (initdb, first base backups) and skewed every wake after.
CREATE_PARALLEL=${CREATE_PARALLEL:-2}
CREATE_IO_MAX=${CREATE_IO_MAX:-20}
io_avg10() { awk -F'[= ]' '/^some/ { print int($3) }' /proc/pressure/io; }
# A login is created while its database is ready (before it falls asleep).
declare -A HAVE=()
pending=0
collect() { # logins for the databases that became ready; sets pending
  local page st i
  page=$(admin_dbs "node_id=${NODE_ID[db]}")
  [ "$(jq '[.data[] | select(.status == "failed")] | length' <<<"$page")" = 0 ] || fail "databases failed: $(jq -c '[.data[] | select(.status == "failed") | {ref, status_message}]' <<<"$page")"
  pending=0
  for i in "${!SID[@]}"; do
    [ -z "${HAVE[$i]:-}" ] || continue
    st=$(jq -r --arg id "${SID[$i]}" '.data[] | select(.id == $id) | .status' <<<"$page")
    case "$st" in
      ready | sleeping) login "${SID[$i]}" app >>"$CREDS_FILE"; HAVE[$i]=1 ;;
      *) pending=$((pending + 1)) ;;
    esac
  done
}
end=$((SECONDS + 5400))
# A project has at most 10 preview environments (PREVIEW_LIMIT): one project per ten sleepers.
for i in $(seq 1 "$SLEEPERS"); do
  while collect; [ "$pending" -ge "$CREATE_PARALLEL" ] || [ "$(io_avg10)" -ge "$CREATE_IO_MAX" ]; do
    [ "$SECONDS" -lt "$end" ] || fail "only ${#HAVE[@]} of $SLEEPERS databases ready in 5400 s"
    sleep 3
  done
  [ $(((i - 1) % 10)) = 0 ] && PS=$(new_project "int-sleepers-$(rand_hex 3)")
  SID[$i]=$(new_db "$(new_env "$PS" "$(printf 's%03d' "$i")")")
done
t_posted=$(since "$t")
while collect; [ "${#HAVE[@]}" -lt "$SLEEPERS" ]; do
  [ "$SECONDS" -lt "$end" ] || fail "only ${#HAVE[@]} of $SLEEPERS databases ready in 5400 s"
  sleep 3
done
t_ready=$(since "$t")
[ "$(wc -l <"$CREDS_FILE")" = "$SLEEPERS" ] || fail "expected $SLEEPERS logins"
on_db=$(admin_dbs "node_id=${NODE_ID[db]}" | jq '.data | length')
echo "$SLEEPERS databases created at most $CREATE_PARALLEL at a time (io avg10 < $CREATE_IO_MAX %), last requested at ${t_posted} s, all ready after ${t_ready} s; db node now hosts $on_db databases"
asleep() { [ "$(admin_dbs "node_id=${NODE_ID[db]}&status=sleeping" | jq '.data | length')" -ge "$1" ]; }
wait_for "$SLEEPERS databases asleep" 600 asleep "$SLEEPERS"
t_asleep=$(since "$t")
running_pg=$(nx db ctr -n oxarium tasks ls | awk '$3 == "RUNNING"' | wc -l)
# Initialising them loads a dev host; measure wakes, not that backlog. The
# host is shared: wait (bounded) for a calmer moment and record the pressure.
psi() { awk -v k="$1" '$1 == "some" { split($2, a, "="); print k " " a[2] "%" }' "/proc/pressure/$1"; }
calm() { awk '{ split($2, a, "="); exit !(a[2] < 10) }' /proc/pressure/io && awk '{ split($2, a, "="); exit !(a[2] < 15) }' /proc/pressure/cpu; }
t0=$SECONDS
until calm || [ $((SECONDS - t0)) -ge "${CALM_WAIT_S:-300}" ]; do sleep 5; done
PSI_BEFORE="$(psi cpu), $(psi io) (10 s averages, share of time tasks waited)"
echo "all asleep after ${t_asleep} s ($running_pg running tasks left on db); host pressure before the wakes: $PSI_BEFORE"
apid=$(agent_pid db)
rss_agent_sleep=$(rss_kb db "$apid")
rss_router0=$(rss_kb edge "$(nx edge pgrep -x oxarium-router)")
nxi "$CLIENT" sh -c 'umask 077; cat > /tmp/wake.creds' <"$CREDS_FILE"
rm -f "$CREDS_FILE"
# Runs inside the client node: one psql per database (connect, SCRAM, SELECT 1),
# timed around the process. Prints "<ms> ok|fail:<error>" per database.
measure() {
  nxi "$CLIENT" bash -s "$ROUTER" <<'SH'
router=$1
while read -r user pw; do
  t0=$(date +%s%N)
  if PGPASSWORD=$pw psql "host=$router port=5432 dbname=main user=$user sslmode=disable connect_timeout=40" -XAtq -c 'select 1' >/dev/null 2>/tmp/wake.err; then
    r=ok
  else
    r="fail:$(head -c 160 /tmp/wake.err | tr '\n' ' ')"
  fi
  t1=$(date +%s%N)
  echo "$(((t1 - t0) / 1000000)) $r"
done </tmp/wake.creds
SH
}
wake_t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
wake_out=$(measure)
failed=$(grep -vc ' ok$' <<<"$wake_out" || true)
[ "$failed" = 0 ] || fail "$failed of $SLEEPERS connections to sleeping databases failed: $(grep -v ' ok$' <<<"$wake_out" | head -3)"
mapfile -t wake_ms < <(awk '{ print $1 }' <<<"$wake_out")
awake_out=$(measure) # the same connections again: every database is awake now
[ "$(grep -vc ' ok$' <<<"$awake_out" || true)" = 0 ] || fail "connections to awake databases failed"
mapfile -t awake_ms < <(awk '{ print $1 }' <<<"$awake_out")
nx "$CLIENT" rm -f /tmp/wake.creds /tmp/wake.err
WAKE_P50=$(pctl 50 "${wake_ms[@]}"); WAKE_P95=$(pctl 95 "${wake_ms[@]}"); WAKE_MAX=$(pctl 100 "${wake_ms[@]}")
AWAKE_P50=$(pctl 50 "${awake_ms[@]}"); AWAKE_P95=$(pctl 95 "${awake_ms[@]}")
# The agent's own measure of each start, from its log.
# "postgres running" with woke=true: ready_ms (task started to accepting connections, cumulative)
# and the memory/IO stalls the node saw meanwhile.
agent_log=$(docker logs --since "$wake_t0" "$(cname db)" 2>&1 | grep '"postgres running"' | grep '"woke":true' || true)
mapfile -t agent_ms < <(jq -r '.ready_ms' <<<"$agent_log" 2>/dev/null)
mapfile -t agent_io < <(jq -r '.io_stall_ms // empty' <<<"$agent_log" 2>/dev/null)
rss_agent_awake=$(rss_kb db "$apid")
rss_router1=$(rss_kb edge "$(nx edge pgrep -x oxarium-router)")
echo "wake through the router (client: connect + SCRAM + SELECT 1, ms): p50 $WAKE_P50 p95 $WAKE_P95 max $WAKE_MAX; the same when awake: p50 $AWAKE_P50 p95 $AWAKE_P95"
AGENT_WAKE="n/a"
[ "${#agent_ms[@]}" -gt 0 ] && AGENT_WAKE="ready p50 $(pctl 50 "${agent_ms[@]}") ms, p95 $(pctl 95 "${agent_ms[@]}") ms (n=${#agent_ms[@]})"
[ "${#agent_io[@]}" -gt 0 ] && AGENT_WAKE="$AGENT_WAKE, node IO stall during a start p95 $(pctl 95 "${agent_io[@]}") ms"
echo "agent wake duration from its log: $AGENT_WAKE"
echo "agent RSS on db: $rss_agent_sleep kB with $on_db databases asleep, $rss_agent_awake kB after waking $SLEEPERS; router RSS $rss_router0 -> $rss_router1 kB"
PSI_AFTER="$(psi cpu), $(psi io)"
echo "host pressure after the wakes: $PSI_AFTER"
wake_line="$SLEEPERS sleeping databases on db woken one by one through the router (psql: connect, SCRAM, SELECT 1): p50 ${WAKE_P50} ms, p95 ${WAKE_P95} ms, max ${WAKE_MAX} ms; agent alone $AGENT_WAKE; the same connection to an awake database p50 ${AWAKE_P50} ms; host pressure before: $PSI_BEFORE, after: $PSI_AFTER; created+ready in ${t_ready} s; agent RSS ${rss_agent_sleep}/${rss_agent_awake} kB, router RSS ${rss_router1} kB"
# WAKE_ENFORCE=0 reports the numbers without failing (a busy shared host).
if [ "$WAKE_P95" -le "$WAKE_TARGET_MS" ]; then
  pass "D6: $wake_line (target p95 <= ${WAKE_TARGET_MS} ms: met)"
elif [ "${WAKE_ENFORCE:-1}" = 0 ]; then
  note "D6: TARGET MISSED (p95 ${WAKE_P95} ms > ${WAKE_TARGET_MS} ms): $wake_line"
else
  fail "D6: wake p95 ${WAKE_P95} ms is above the ${WAKE_TARGET_MS} ms target: $wake_line"
fi
fi # D6

# ---------------------------------------------------------------------------
if ! skip D7; then
say "D7. no secrets in logs or API answers"
leaks=""
for secret in "$APP_PW" "$MIG_PW" "$RO_PW"; do
  for c in backend edge db dbp; do
    docker logs "$(cname "$c")" 2>&1 | grep -qF -- "$secret" && leaks="$leaks $c-log"
  done
  nx edge sh -c 'cat /var/log/oxarium-node/* 2>/dev/null' | grep -qF -- "$secret" && leaks="$leaks edge-instance-logs"
  ok GET "/v1/databases/$D1/sessions" | grep -qF -- "$secret" && leaks="$leaks sessions-list"
done
node_json "${NODE_ID[db]}" | grep -qiE 'SCRAM-SHA-256\$|secret_access_key|"password"' && leaks="$leaks admin-instances"
[ -z "$leaks" ] || fail "secret material found in:$leaks"
pass "D7: temporary login passwords appear in no container log and no list answer; instance listings carry no verifiers or S3 secrets"
fi # D7

# ---------------------------------------------------------------------------
# Passed on oxarium-int with router 690df97 (2026-12-15: 0 of 583 new connections failed, 139
# during the rollout). Leave it out with SKIP="D8".
if ! skip D8; then
say "D8. db-router rollout under psql load: new generation beside the old one, no connection lost"
# The outage of 2026-12-14 (demo.10): without SO_REUSEPORT the new router could not bind while the
# old one drained, and database routing was down ~50 s on every rollout (fleet-protocol.md,
# "Replacing a host-network instance on the same node").
D8_LOAD_S=${D8_LOAD_S:-60}      # length of the load; the rollout starts 10 s in
# A free database's pool is 5 and session clients may hold 3 of them (router session_cap):
# one held session leaves the load room on the old router while it drains.
D8_HELD=${D8_HELD:-1}           # sessions held open across the rollout
D8_GRACE_S=6                    # OXARIUM_ROUTER_SHUTDOWN_GRACE_MS default (inside the agent's 10 s stop timeout)
cl=$(cname "$CLIENT")
docker exec "$cl" sh -c 'rm -f /tmp/d8-new.log /tmp/d8-new.err /tmp/d8-held.*' 
# New connections every 100 ms, each one login + SELECT 1; one line per attempt: epoch_ms rc.
docker exec -d -e PGPASSWORD="$APP_PW" "$cl" bash -c "
  end=\$((SECONDS + $D8_LOAD_S))
  while [ \$SECONDS -lt \$end ]; do
    ( psql 'host=$ROUTER port=5432 dbname=main user=$APP_U sslmode=disable connect_timeout=10' -XAtq -c 'SELECT 1' >/dev/null 2>>/tmp/d8-new.err
      rc=\$?; echo \"\$(date +%s%3N) \$rc\" >> /tmp/d8-new.log ) &
    sleep 0.1
  done; wait"
# Held sessions: one connection each, a query every second for the whole load.
for i in $(seq "$D8_HELD"); do
  docker exec -d -e PGPASSWORD="$APP_PW" "$cl" bash -c "
    { echo 'SELECT pg_backend_pid();'; for s in \$(seq $D8_LOAD_S); do echo \"SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint;\"; echo '\\! sleep 1'; done; } |
      psql 'host=$ROUTER port=5432 dbname=main user=$APP_U sslmode=disable connect_timeout=10' -XAtq -v ON_ERROR_STOP=1 >/tmp/d8-held.$i.out 2>/tmp/d8-held.$i.err
    rc=\$?; echo \"\$(date +%s%3N) \$rc\" > /tmp/d8-held.$i.log"
done
sleep 10
gen_before=$(ok GET "/v1/admin/workloads/$RWID" | jq -r '.generation // .spec_generation // empty')
old_pid=$(nx edge pgrep -x oxarium-router) || fail "no oxarium-router on edge before the rollout"
t_roll=$(date +%s%3N)
spec=$(ok GET "/v1/admin/workloads/$RWID" | jq -c --arg m "$t_roll" '{spec: (.spec | .env = ((.env // {}) + {OXARIUM_ROLLOUT_MARK: $m}))}')
ok PATCH "/v1/admin/workloads/$RWID" "$spec" >/dev/null
two_routers() { [ "$(nx edge pgrep -x oxarium-router | wc -l)" -ge 2 ]; }
old_gone() { ! nx edge kill -0 "$old_pid" 2>/dev/null; }
wait_for "a second router beside the old one" 60 two_routers
t_two=$(( $(date +%s%3N) - t_roll ))
wait_for "the old router retired" 120 old_gone
t_gone=$(( $(date +%s%3N) - t_roll ))
new_pid=$(nx edge pgrep -x oxarium-router) || fail "no oxarium-router on edge after the rollout"
wait_for "the new router answers health" 60 routes_loaded
sleep $(( D8_LOAD_S - 10 > t_gone / 1000 ? D8_LOAD_S - 10 - t_gone / 1000 + 3 : 3 ))
wait_held() { [ "$(docker exec "$cl" sh -c 'ls /tmp/d8-held.*.log 2>/dev/null | wc -l')" -ge "$D8_HELD" ]; }
wait_for "the held sessions to end" 120 wait_held
attempts=$(docker exec "$cl" sh -c 'wc -l < /tmp/d8-new.log')
lost=$(docker exec "$cl" sh -c "awk '\$2 != 0' /tmp/d8-new.log | wc -l")
lost_before=$(docker exec "$cl" sh -c "awk -v a=$t_roll '\$2 != 0 && \$1 < a' /tmp/d8-new.log | wc -l")
echo "  new-connection errors by kind: $(docker exec "$cl" sh -c "grep -oE '(FATAL|error):.*' /tmp/d8-new.err | cut -c1-90 | sort | uniq -c | sort -rn | head -4" | tr '\n' ';')"
during=$(docker exec "$cl" sh -c "awk -v a=$t_roll -v b=$((t_roll + t_gone + 5000)) '\$1 >= a && \$1 <= b' /tmp/d8-new.log | wc -l")
held_bad=""
for i in $(seq "$D8_HELD"); do
  read -r at rc < <(docker exec "$cl" cat "/tmp/d8-held.$i.log")
  if [ "$rc" != 0 ]; then
    # A held session may end with an error only once the old router's drain ran out.
    [ $((at - t_roll)) -ge $((D8_GRACE_S * 1000)) ] || held_bad="$held_bad #$i(rc $rc at +$((at - t_roll)) ms: $(docker exec "$cl" head -c 160 "/tmp/d8-held.$i.err"))"
  fi
done
held_ok=$(for i in $(seq "$D8_HELD"); do docker exec "$cl" cat "/tmp/d8-held.$i.log"; done | awk '$2 == 0' | wc -l)
for i in $(seq "$D8_HELD"); do
  # rc, queries answered, last answer relative to the rollout, first error line.
  read -r at rc < <(docker exec "$cl" cat "/tmp/d8-held.$i.log")
  echo "  held #$i: rc $rc, $(docker exec "$cl" sh -c "tail -n +2 /tmp/d8-held.$i.out | wc -l") answers, backend pid $(docker exec "$cl" head -1 "/tmp/d8-held.$i.out"), last answer at +$(( $(docker exec "$cl" tail -1 "/tmp/d8-held.$i.out") - t_roll )) ms, ended at +$((at - t_roll)) ms; $(docker exec "$cl" head -c 200 "/tmp/d8-held.$i.err" | tr '\n' ' ')"
done
line="rollout (pid $old_pid -> $new_pid${gen_before:+, generation $gen_before}): second router after ${t_two} ms, old retired after ${t_gone} ms; new connections every 100 ms: $attempts attempts ($during during the rollout), $lost failed ($lost_before before the rollout); held sessions: $held_ok of $D8_HELD finished cleanly"
if [ "$lost" != 0 ]; then
  docker exec "$cl" sh -c 'sort /tmp/d8-new.err | uniq -c | sort -rn | head -5'
  fail "D8: $line"
fi
[ -z "$held_bad" ] || fail "D8: a held session failed before the drain timeout:$held_bad; $line"
pass "D8: $line"
fi # D8
