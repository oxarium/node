#!/usr/bin/env bash
# PITR restore drill (database.md exit criterion, release gap #15): a Project DB
# restored to a point in time into a new database, and the Workspace DB restored
# in place, while a writer commits a row every 200 ms. Reports per database:
#   RTO        restore request -> database ready
#   RPO(T)     T - newest recovered row (how close to the target the restore lands)
#   window lag now - latest_restore_at at the moment of the damage (what a disaster
#              at that moment would lose: the WAL not yet in storage)
#
# Runs against a running integration stack, e.g. with R2 storage:
#   set -a; . <(grep '^BACKUP_S3_' ../backend/.env); set +a
#   INT_S3=external INT_S3_PREFIX=dev/<session>/int/ REQUIRE_MFA=false dev/int-stack.sh up --fresh
#   INT_S3=external INT_S3_PREFIX=dev/<session>/int/ dev/int-pitr.sh
#   INT_S3=external INT_S3_PREFIX=dev/<session>/int/ dev/int-stack.sh down   # deletes the prefix
# MAX_LOAD (default 8): waits until the 1-minute load average is below it first.
# TRACE=FILE: while a restore into a new database runs, sample the db node's
# WAL-G / Postgres startup processes and the instances' cpu.max every second.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=dev/int-lib.sh
. "$here/int-lib.sh"

MAX_LOAD="${MAX_LOAD:-8}"
WRITE_STEP_S=0.2
WRITE_FOR_S=75   # the writer runs this long; T is marked at 30 s, the damage at 50 s

db() { ok GET "/v1/databases/$1"; }
adb() { ok GET "/v1/admin/databases/$1"; }
wait_db() { # ID STATUS[|STATUS] SECONDS
  local end=$((SECONDS + $3)) st
  while :; do
    st=$(db "$1" | jq -r '.status + " " + (.status_message // "")')
    case "|$2|" in *"|${st%% *}|"*) return 0 ;; esac
    [ "${st%% *}" = failed ] && fail "database $1 failed (${st#* }) while waiting for $2"
    [ "$SECONDS" -ge "$end" ] && fail "timed out ($3 s) waiting for database $1 to be $2 (it is $st)"
    sleep 0.5
  done
}
query() { # ID SQL [write]
  CALL_TIMEOUT=90 ok POST "/v1/databases/$1/query" \
    "$(jq -cn --arg s "$2" --argjson ro "$([ "${3:-}" = write ] && echo false || echo true)" '{sql: $s, read_only: $ro, timeout_ms: 60000}')"
}
scalar() { query "$@" | jq -r '.rows[0][0]'; }
login() { ok POST "/v1/databases/$1/sessions" "{\"role\":\"$2\",\"ttl_s\":28800}" | jq -r '"\(.username) \(.password)"'; }
rpsql() { # USER PASSWORD SQL: through the DB router, from the client node
  docker exec -e PGPASSWORD="$2" "$(cname "$CLIENT")" \
    psql "host=$ROUTER port=5432 dbname=main user=$1 sslmode=disable connect_timeout=30" -XAtq -v ON_ERROR_STOP=1 -c "$3"
}
iso() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%S.%3NZ; }
secs() { date -u -d "$1" +%s.%N; }
low_load() { awk -v m="$MAX_LOAD" '{ exit !($1 < m) }' /proc/loadavg; }
# trace_start NODE: samples into $TRACE (sets TRACE_PID); trace_stop.
trace_start() {
  TRACE_PID=""
  [ -n "${TRACE:-}" ] || return 0
  (
    while :; do
      printf '== %s\n' "$(date -u +%H:%M:%S.%N | cut -c1-12)"
      nx "$1" sh -c "ps -eo etimes,pcpu,rss,args | grep -E 'wal-g|startup|oxarium-pg-entry|postgres -D' | grep -v grep | cut -c1-160; \
        for f in \$(find /sys/fs/cgroup -name cpu.max -path '*i-*' 2>/dev/null); do echo \"cpu.max \$(cat \$f) \$f\" | cut -c1-120; done; \
        for p in \$(ps -eo pid,args | awk '/wal-g .*(backup-fetch|wal-fetch)/ && !/awk/ { print \$1 }'); do \
          echo \"io \$p \$(tr '\\n' ' ' </proc/\$p/io 2>/dev/null) state=\$(cut -d' ' -f3 /proc/\$p/stat 2>/dev/null) wchan=\$(cat /proc/\$p/wchan 2>/dev/null)\"; done" 2>/dev/null
      sleep 1
    done
  ) >>"$TRACE" 2>&1 &
  TRACE_PID=$!
}
trace_stop() { [ -n "${TRACE_PID:-}" ] && kill "$TRACE_PID" 2>/dev/null; TRACE_PID=""; }
trap trace_stop EXIT

say "P0. stack, operator session, load below $MAX_LOAD"
stack_running || fail "no running integration stack ($PROJECT); bring it up first (see the header)"
wait_for "1-minute load below $MAX_LOAD" 3600 low_load
operator_session
CLIENT=""
for n in 1 2 3; do
  id=$(node_id_of "node$n")
  [ -n "$id" ] && [ "$(node_field "$id" health)" = healthy ] && { CLIENT=$n; NODE_ID[$n]=$id; break; }
done
[ -n "$CLIENT" ] || fail "no healthy compute node to act as the client"
NODE_ID[edge]=$(node_id_of edge)
ROUTER=$(node_field "${NODE_ID[edge]}" overlay_address)
echo "client node$CLIENT, DB router $ROUTER:5432, load $(cut -d' ' -f1 /proc/loadavg)"

# drill ID LABEL MODE (new | in-place): sets RESULT.
drill() {
  local id=$1 label=$2 mode=$3 ref u pw t writer T t_damage lag expected_lo expected_hi target rows newest rto rpo src_after
  ref=$(db "$id" | jq -r .ref)
  say "$label ($ref): paid tier, base backup, writer, T, damage, restore ($mode)"
  if [ "$(db "$id" | jq -r .tier)" != paid ]; then
    ok PATCH "/v1/admin/databases/$id" '{"tier":"paid"}' >/dev/null
    wait_db "$id" moving 30
    wait_db "$id" ready 900
  fi
  [ "$(db "$id" | jq -r .backup.mode)" = pitr ] || fail "$label: backup mode $(db "$id" | jq -c .backup)"
  read -r u pw < <(login "$id" migration)
  rpsql "$u" "$pw" "CREATE TABLE public.pitr (seq bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT clock_timestamp(), note text NOT NULL DEFAULT 'w')"
  rpsql "$u" "$pw" "CREATE TABLE public.pitr_aux (id int PRIMARY KEY); INSERT INTO public.pitr_aux SELECT generate_series(1, 10)"
  rpsql "$u" "$pw" "CREATE PROCEDURE public.pitr_writer(step float8, seconds int) LANGUAGE plpgsql AS \$\$
    DECLARE stop timestamptz := clock_timestamp() + make_interval(secs => seconds);
    BEGIN WHILE clock_timestamp() < stop LOOP INSERT INTO public.pitr DEFAULT VALUES; COMMIT; PERFORM pg_sleep(step); END LOOP; END \$\$"
  t=$(now)
  ok POST "/v1/databases/$id/backups" >/dev/null
  has_backup() { [ "$(ok GET "/v1/databases/$id/backups" | jq --arg s "$1" '[.data[] | select(.started_at >= $s)] | length')" -ge 1 ]; }
  wait_for "$label: a fresh base backup" 600 has_backup "$(date -u -d "@${t%.*}" +%Y-%m-%dT%H:%M:%S)"
  echo "base backup in $(since "$t") s"

  rpsql "$u" "$pw" "CALL public.pitr_writer($WRITE_STEP_S, $WRITE_FOR_S)" &
  writer=$!
  sleep 30
  T=$(rpsql "$u" "$pw" "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')")
  sleep 20
  # Rows committed by T are expected back; a row stamped within 100 ms of T may have committed after it.
  expected_lo=$(rpsql "$u" "$pw" "SELECT count(*) FROM public.pitr WHERE at <= '$T'::timestamptz - interval '100 ms'")
  expected_hi=$(rpsql "$u" "$pw" "SELECT count(*) FROM public.pitr WHERE at <= '$T'::timestamptz + interval '100 ms'")
  rpsql "$u" "$pw" "DELETE FROM public.pitr WHERE seq % 2 = 0; DROP TABLE public.pitr_aux"
  t_damage=$(now)
  lag=$(awk -v n="$t_damage" -v l="$(secs "$(db "$id" | jq -r .backup.latest_restore_at)")" 'BEGIN { printf "%.1f", n - l }')
  echo "T=$T; $expected_lo..$expected_hi rows by T; damage at $(iso "$t_damage"); restore window lag ${lag} s"
  wait "$writer" || fail "$label: the writer failed"
  src_after=$(scalar "$id" "SELECT count(*) FROM public.pitr")

  # Compared as numbers: "…:04Z" and "…:04.123Z" do not order as strings.
  covers() {
    local l
    l=$(db "$id" | jq -r '.backup.latest_restore_at // ""')
    [ -n "$l" ] && awk -v l="$(secs "$l")" -v t="$(secs "$T")" 'BEGIN { exit !(l > t) }'
  }
  wait_for "$label: latest_restore_at past T" 300 covers
  t=$(now)
  if [ "$mode" = new ]; then
    trace_start db
    target=$(ok POST "/v1/databases/$id/restore" "$(jq -cn --arg t "$T" '{target: {time: $t}, environment_name: "pitr-drill"}')" | jq -r .id)
    wait_db "$target" ready 1800
    trace_stop
  else
    ok POST "/v1/databases/$id/restore/in-place" "$(jq -cn --arg t "$T" --arg r "$ref" '{target: {time: $t}, confirm_name: $r}')" \
      | jq -e '.status == "restoring"' >/dev/null || fail "$label: in-place restore not accepted"
    target=$id
    wait_db "$target" ready 1800
  fi
  rto=$(since "$t")

  rows=$(scalar "$target" "SELECT count(*) FROM public.pitr")
  newest=$(scalar "$target" "SELECT to_char(max(at) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') FROM public.pitr")
  [ "$rows" -ge "$expected_lo" ] && [ "$rows" -le "$expected_hi" ] || fail "$label: $rows rows restored, expected $expected_lo..$expected_hi"
  [ "$(scalar "$target" "SELECT count(*) FROM public.pitr WHERE at > '$T'::timestamptz + interval '100 ms'")" = 0 ] || fail "$label: rows from after T came back"
  [ "$(scalar "$target" "SELECT count(*) FROM public.pitr WHERE seq % 2 = 0")" -gt 0 ] || fail "$label: the deletion after T came back"
  [ "$(scalar "$target" "SELECT count(*) FROM public.pitr_aux")" = 10 ] || fail "$label: the dropped table did not come back"
  rpo=$(awk -v t="$(secs "$T")" -v n="$(secs "$newest")" 'BEGIN { printf "%.2f", t - n }')
  if [ "$mode" = new ]; then
    [ "$(scalar "$id" "SELECT count(*) FROM public.pitr")" = "$src_after" ] || fail "$label: the source changed"
    [ "$(db "$target" | jq -r .ref)" != "$ref" ] || fail "$label: the new database has the source's ref"
  else
    [ "$(db "$id" | jq -r .ref)" = "$ref" ] || fail "$label: the ref changed"
    read -r u pw < <(login "$id" migration)
    rpsql "$u" "$pw" "INSERT INTO public.pitr DEFAULT VALUES" || fail "$label: the restored database is not writable through the router"
  fi
  RESULT="$label: RTO ${rto} s (restore request -> ready, $mode); RPO(T) ${rpo} s ($rows rows back, newest $newest, T $T); window lag at the damage ${lag} s; damage after T undone"
  echo "$RESULT"
}

say "P1. a Project DB, and the Workspace DB"
P=$(ok POST "/v1/workspaces/$WS/projects" '{"name":"PITR drill"}' | jq -r .id)
E=$(ok POST "/v1/projects/$P/environments" '{"name":"drill"}' | jq -r .id)
DP=$(ok POST "/v1/environments/$E/database" | jq -r .id)
call GET "/v1/workspaces/$WS/database"
if [ "$STATUS" = 404 ]; then ok POST "/v1/workspaces/$WS/database" >/dev/null; fi
DW=$(ok GET "/v1/workspaces/$WS/database" | jq -r .id)
wait_db "$DP" "ready|sleeping" 600
wait_db "$DW" "ready|sleeping" 600

drill "$DP" "Project DB" new
pass "P2 $RESULT"

say "P2b. a target in the last minute, after the last commit (window end = WAL tail time)"
read -r u pw < <(login "$DP" migration)
rpsql "$u" "$pw" "INSERT INTO public.pitr (note) VALUES ('last')"
want=$(scalar "$DP" "SELECT count(*) FROM public.pitr")
sleep 8
T=$(date -u -d "@$(( $(date +%s) - 2 ))" +%Y-%m-%dT%H:%M:%S.000Z)
t=$(now)
covers_t() {
  local l
  l=$(db "$DP" | jq -r '.backup.latest_restore_at // ""')
  [ -n "$l" ] && awk -v l="$(secs "$l")" -v t="$(secs "$T")" 'BEGIN { exit !(l > t) }'
}
wait_for "Project DB: latest_restore_at past T (seconds, not the 60 s archive_timeout)" 120 covers_t
t_window=$(since "$t")
t=$(now)
NEW=$(ok POST "/v1/databases/$DP/restore" "$(jq -cn --arg t "$T" '{target: {time: $t}, environment_name: "pitr-late"}')")
effective=$(jq -r '.restored_from.effective_time // ""' <<<"$NEW")
[ -n "$effective" ] || fail "a target after the last commit has no effective_time: $(jq -c .restored_from <<<"$NEW")"
wait_db "$(jq -r .id <<<"$NEW")" ready 1800
rto_late=$(since "$t")
got=$(scalar "$(jq -r .id <<<"$NEW")" "SELECT count(*) FROM public.pitr")
[ "$got" = "$want" ] || fail "restore to $T (effective $effective): $got rows, expected $want"
pass "P2b target $T, 10 s after the last commit: window covered it after ${t_window} s; replayed to the last commit $effective; RTO ${rto_late} s; $got/$want rows"
ws_schemas() { scalar "$DW" "SELECT string_agg(nspname, ',' ORDER BY nspname) FROM pg_namespace WHERE nspname IN ('auth', 'billing', 'ledger')"; }
before=$(ws_schemas)
drill "$DW" "Workspace DB" in-place
[ "$(ws_schemas)" = "$before" ] || fail "the restored Workspace DB lost schemas: $(ws_schemas) (was $before)"
pass "P3 $RESULT; schemas $before intact"
summary
