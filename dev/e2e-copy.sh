#!/usr/bin/env bash
# A restored copy that is checked or downloaded, and the addresses of instances, on a real node
# (the dev fleet of e2e-postgres.sh with three nodes).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
export COMPOSE_PROJECT_NAME=oxarium-nodes
export FAKECP_SERVICE_CERT_TTL=90
ADMIN="http://127.0.0.1:${FAKECP_ADMIN_PORT:-8491}"
SERVER="https://fakecp:8443"
SLEEPERS="${SLEEPERS:-50}"
RUN="$(date +%s)"
BUCKET="oxarium-e2e-$RUN"
S3_KEY="oxarium-dev"
S3_SECRET="oxarium-dev-secret-key"
S3_ENDPOINT="http://oxarium-s3:8333"
WHOAMI="docker.io/traefik/whoami:v1.11.0"
RESULTS=()
STARTED_DATAPLANE=0

# Ids: P1 main database (db), P2 neighbour (db), P3/P4 restores (node2),
# P5 quota (db), R router stand-in (edge), C plain container (node1).
uuid() { printf '0193e3e3-%04x-7000-8000-%012x' "$1" "$2"; }
P1=$(uuid 1 1); P1_DB=$(uuid 1 2); P1_VOL=$(uuid 1 3)
P2=$(uuid 2 1); P2_DB=$(uuid 2 2); P2_VOL=$(uuid 2 3)
P3=$(uuid 3 1); P3_DB=$(uuid 3 2); P3_VOL=$(uuid 3 3)
P4=$(uuid 4 1); P4_DB=$(uuid 4 2); P4_VOL=$(uuid 4 3)
P5=$(uuid 5 1); P5_DB=$(uuid 5 2); P5_VOL=$(uuid 5 3)
P6=$(uuid 6 1); P6_VOL=$(uuid 6 3)
R=$(uuid 7 1); C=$(uuid 8 1)

compose() { docker compose -f "$here/compose.yaml" -f "$here/compose.postgres.yaml" -f "$here/compose.copy.yaml" "$@"; }
dataplane() { docker compose -f "$here/compose.dataplane.yaml" "$@"; }
# Removes the fleet with its volumes; retried because `down` can time out
# on a loaded host. Fails if anything of the project is left.
teardown() {
  for _ in 1 2 3; do
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    [ -z "$(docker ps -aq --filter label=com.docker.compose.project=oxarium-nodes)$(docker volume ls -q --filter label=com.docker.compose.project=oxarium-nodes)" ] && return 0
  done
  return 1
}
cleanup() {
  local code=$?
  if [ "${KEEP:-0}" = "1" ] || { [ "$code" != 0 ] && [ "${KEEP_ON_FAIL:-0}" = "1" ]; }; then
    echo "KEEP=1: left running (dev/e2e-postgres.sh cleanup: compose -p oxarium-nodes down -v; bucket $BUCKET)"
  else
    teardown || echo "WARN: compose project oxarium-nodes not fully removed" >&2
    if [ "$STARTED_DATAPLANE" = 1 ]; then
      dataplane down -v >/dev/null 2>&1 || true
    else
      docker exec oxarium-s3 sh -c "echo 's3.bucket.delete -name $BUCKET' | weed shell" >/dev/null 2>&1 || true
    fi
  fi
  exit "$code"
}
trap cleanup EXIT

say() { printf '\n=== %s\n' "$*"; }
pass() { echo "PASS: $*"; RESULTS+=("PASS  $*"); }
summary() { printf '\n=== summary\n'; printf '%s\n' "${RESULTS[@]}"; }
fail() {
  echo "FAIL: $*" >&2
  RESULTS+=("FAIL  $*")
  summary
  for n in db node2; do echo "--- $n agent log (tail)"; docker logs --tail 60 "oxarium-nodes-$n-1" 2>&1 || true; done
  exit 1
}
wait_for() { # description seconds command...
  local what=$1 timeout=$2
  shift 2
  local end=$((SECONDS + timeout))
  until "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -ge "$end" ] && fail "timed out ($timeout s) waiting for: $what"
    sleep 1
  done
}
api() { curl -fsS "$@"; }
nx() { local n=$1; shift; docker exec "oxarium-nodes-$n-1" "$@"; }
node_id() { api "$ADMIN/admin/nodes" | jq -r --arg h "$1" '.[] | select(.hostname == $h) | .id'; }
node_json() { api "$ADMIN/admin/nodes/$1"; }
inst() { node_json "$1" | jq -c --arg id "$2" '.last_report.instances[]? | select(.id == $id)'; }
inst_field() { inst "$1" "$2" | jq -r ".$3"; }
state_is() { [ "$(inst_field "$1" "$2" state)" = "$3" ]; }
gen_state_is() { [ "$(inst "$1" "$2" | jq -r '"\(.generation) \(.state)"')" = "$3 $4" ]; }
op() { node_json "$1" | jq -c --arg id "$2" '.operation_results[$id] // (.last_report.operations[]? | select(.id == $id))'; }
op_final() { local s; s=$(op "$1" "$2" | jq -r .state); [ "$s" = succeeded ] || [ "$s" = failed ]; }
volume() { node_json "$1" | jq -c --arg id "$2" '.last_report.volumes[]? | select(.id == $id)'; }
put() { api -X PUT -H 'content-type: application/json' -d "$3" "$ADMIN/admin/nodes/$1/$2" >/dev/null; }
new_token() { api -X POST -H 'content-type: application/json' -d "{\"pool\":\"$1\"}" "$ADMIN/admin/tokens" | jq -r .token; }
fleet_ip() { docker inspect -f '{{(index .NetworkSettings.Networks "oxarium-fleet").IPAddress}}' "oxarium-nodes-$1-1"; }
secret() { head -c "$1" /dev/urandom | base64 | tr -d '/+=\n' | head -c "$2"; }
scram() { # password -> SCRAM-SHA-256 verifier (4096 iterations, 16-byte salt)
  python3 -I -c '
import base64, hashlib, hmac, os, sys
pw, salt, it = sys.argv[1].encode(), os.urandom(16), 4096
salted = hashlib.pbkdf2_hmac("sha256", pw, salt, it)
ck = hmac.new(salted, b"Client Key", "sha256").digest()
sk = hmac.new(salted, b"Server Key", "sha256").digest()
b = lambda x: base64.b64encode(x).decode()
print(f"SCRAM-SHA-256${it}:{b(salt)}${b(hashlib.sha256(ck).digest())}:{b(sk)}")' "$1"
}
# psql as a tenant role over the network, from a node: node role address sql
psql_as() {
  local node=$1 role=$2 addr=$3 sql=$4 pw
  case "$role" in app) pw=$APP_PW ;; migration) pw=$MIG_PW ;; readonly) pw=$RO_PW ;; *) pw=x ;; esac
  docker exec -e PGPASSWORD="$pw" "oxarium-nodes-$node-1" \
    psql "host=$addr port=5432 dbname=main user=$role sslmode=disable connect_timeout=5" -XAtq -v ON_ERROR_STOP=1 -c "$sql"
}
# psql as the superuser over the instance's socket on its node: node volume sql
psql_root() {
  docker exec "oxarium-nodes-$1-1" psql -h "/var/lib/oxarium-node/volumes/$2/pg/run" -U postgres -d main -XAtq \
    -v ON_ERROR_STOP=1 -c "$3"
}
must_fail() { # description command... (the command must fail)
  local what=$1 out
  shift
  if out=$("$@" 2>&1); then fail "$what succeeded: $out"; fi
  echo "  refused as expected ($what): $(grep -m1 -E 'ERROR|FATAL|error|refused|denied' <<<"$out" || tail -n1 <<<"$out")"
}
pctl() { # percentile list... (nearest rank)
  local p=$1
  shift
  printf '%s\n' "$@" | sort -n | awk -v p="$p" '{ a[NR] = $1 } END { i = int((p / 100) * NR + 0.999999); if (i < 1) i = 1; print a[i] }'
}

APP_PW=$(secret 48 43); MIG_PW=$(secret 48 43); RO_PW=$(secret 48 43)
APP_V=$(scram "$APP_PW"); MIG_V=$(scram "$MIG_PW"); RO_V=$(scram "$RO_PW")
ENC_KEY=$(head -c 32 /dev/urandom | base64)

pg_json() { # id generation database_id volume_id [jq filter]
  jq -cn --arg id "$1" --argjson gen "$2" --arg db "$3" --arg vol "$4" --arg image "$PG_IMAGE" \
    --arg app "$APP_V" --arg mig "$MIG_V" --arg ro "$RO_V" --arg s3 "$S3_ENDPOINT" --arg bucket "$BUCKET" \
    --arg ak "$S3_KEY" --arg sk "$S3_SECRET" --arg enc "$ENC_KEY" --argjson ingress "$INGRESS" '{
    id: $id, workload_id: $db, generation: $gen, kind: "postgres", desired_state: "running",
    spec: {
      database_id: $db, ref: "e2etest0000000", kind: "project", image: $image,
      resources: { cpu_millis: 500, memory_bytes: 268435456 },
      volume: { id: $vol, quota_bytes: 1073741824 },
      sleep_after_s: null, settings: {}, statement_timeout_ms: 30000,
      roles: [ { name: "app", verifier: $app }, { name: "migration", verifier: $mig },
               { name: "readonly", verifier: $ro } ],
      extensions: ["pg_stat_statements", "vector"], workspace: null, ingress_from: $ingress,
      backup: { mode: "pitr", base_backup_interval_h: 24, retain_full: 2,
        storage: { endpoint: $s3, region: "us-east-1", bucket: $bucket, prefix: ("databases/" + $db + "/"),
                   access_key_id: $ak, secret_access_key: $sk, force_path_style: true },
        encryption_key: $enc },
      init: { mode: "new" } } }' | jq -c "${5:-.}"
}
# Desired instance lists per node (name -> JSON), pushed whole.
declare -A ON_DB=() ON_NODE2=() ON_EDGE=() ON_NODE1=()
push() { # node-id assoc-name
  local -n set=$2
  put "$1" instances "$(printf '%s\n' "${set[@]}" | jq -cs '.')"
}

# ---------------------------------------------------------------------------
say "setup: data plane, images, fleet"
# Before the data plane: when this script starts it, its volumes carry the
# same project label and would count as leftovers.
NODES="node2 node3 db"
teardown || fail "cannot remove the previous oxarium-nodes project"
docker network inspect oxarium_default >/dev/null 2>&1 || docker network create oxarium_default >/dev/null
if ! docker inspect -f '{{.State.Running}}' oxarium-registry oxarium-s3 2>/dev/null | grep -qv false; then
  STARTED_DATAPLANE=1
  dataplane up -d
fi
wait_for "dev registry" 60 curl -fsS http://127.0.0.1:5490/v2/
wait_for "S3 store" 90 docker exec oxarium-s3 sh -c "echo 's3.bucket.list' | weed shell"
docker exec oxarium-s3 sh -c "echo 's3.bucket.create -name $BUCKET' | weed shell" >/dev/null
OXARIUM_S3_ADDRESS=$(docker inspect -f '{{(index .NetworkSettings.Networks "oxarium_default").IPAddress}}' oxarium-s3)
export OXARIUM_S3_ADDRESS
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  "$here/build.sh"
  "$root/images/postgres/build.sh" | tail -n1 >"$here/.bin/postgres-image"
fi
PG_IMAGE="oxarium-registry:5000/$(cat "$here/.bin/postgres-image")"
echo "postgres image: $PG_IMAGE; S3 at $OXARIUM_S3_ADDRESS, bucket $BUCKET"
compose up -d fakecp $NODES
wait_for "fake control plane" 60 api "$ADMIN/admin/ca"
PIN=$(api "$ADMIN/admin/ca" | jq -r .pin)
for n in $NODES; do wait_for "containerd on $n" 60 nx "$n" ctr version; done
for n in $NODES; do
  case $n in db) pool=db-free ;; edge) pool=edge ;; *) pool=compute ;; esac
  docker exec -e OXARIUM_NODE_JOIN_TOKEN="$(new_token "$pool")" "oxarium-nodes-$n-1" \
    oxarium-node join --server "$SERVER" --ca-pin "$PIN" --advertise-address "$(fleet_ip "$n")" >/dev/null \
    || fail "$n join"
done
wait_for "3 nodes ready" 90 bash -c "[ \$(curl -fsS $ADMIN/admin/nodes | jq '[.[] | select(.status == \"ready\")] | length') -eq 3 ]"
N2=$(node_id node2); N3=$(node_id node3); NDB=$(node_id db)
for n in $NODES; do
  wait_for "$n WireGuard peers" 90 bash -c "[ \$(docker exec oxarium-nodes-$n-1 wg show oxarium0 peers | wc -l) -eq 2 ]"
done
ov() { node_json "$1" | jq -r .overlay_address; }
OV3=$(ov "$N3")
INGRESS=$(jq -cn --arg a "$OV3/32" '[$a]')
echo "overlay: node3=$OV3; ingress_from=$INGRESS"
pass "setup: 3 nodes joined, mesh up, registry and S3 bucket ready"

# ---------------------------------------------------------------------------
V1=$(uuid 21 1); V1_VOL=$(uuid 21 3)
V2=$(uuid 22 1); V2_VOL=$(uuid 22 3)
V3=$(uuid 23 1); V3_VOL=$(uuid 23 3)
D1=$(uuid 24 1); D1_VOL=$(uuid 24 3)

say "1. a database with a base backup and rows after it"
ON_DB[P1]=$(pg_json "$P1" 1 "$P1_DB" "$P1_VOL")
push "$NDB" ON_DB
wait_for "P1 running" 600 state_is "$NDB" "$P1" running
A1=$(inst_field "$NDB" "$P1" address)
backups() { [ "$(inst "$NDB" "$P1" | jq '.postgres.backups | length')" -ge 1 ]; }
wait_for "first base backup of P1" 240 backups
psql_as node3 migration "$A1" "CREATE TABLE rows_after AS SELECT generate_series(1, 5000) AS x; CREATE INDEX ON rows_after (x)" || fail "rows"
BOP=$(uuid 12 1)
put "$NDB" operations "$(jq -cn --arg o "$BOP" --arg i "$P1" '[{ id: $o, kind: "postgres.backup", params: { instance_id: $i } }]')"
wait_for "postgres.backup" 300 op_final "$NDB" "$BOP"
[ "$(op "$NDB" "$BOP" | jq -r .state)" = succeeded ] || fail "postgres.backup: $(op "$NDB" "$BOP")"
pass "1: P1 on db, base backup after 5000 rows"

# ---------------------------------------------------------------------------
say "2. a copy to check beside a normal restore: rows counted, no network left"
from() { pg_json "$1" 1 "$1" "$2" ".spec.init = { mode: \"$3\", from_prefix: \"databases/$P1_DB/\", target: \"latest\" ${4:-} }${5:-}"; }
ON_NODE2[P4]=$(from "$P4" "$P4_VOL" restore)
ON_NODE2[V1]=$(from "$V1" "$V1_VOL" verify "" ' | .spec.ingress_from = []')
push "$N2" ON_NODE2
checked() { [ -n "$(inst "$N2" "$1" | jq -r '.postgres.verification.result // empty')" ]; }
wait_for "P4 (a normal restore) running" 600 state_is "$N2" "$P4" running
wait_for "V1 checked" 600 checked "$V1"
report=$(inst "$N2" "$V1" | jq -c .postgres.verification); echo "V1: $report"
[ "$(jq -r .result <<<"$report")" = passed ] || fail "the check of V1"
[ "$(jq -r '.rows[] | select(.table == "public.rows_after") | .rows' <<<"$report")" = 5000 ] || fail "rows of V1"
task() { nx "$1" ctr -n oxarium tasks ls | awk -v c="i-$2-g1" '$1 == c { print $2 }'; }
links() { nx "$1" nsenter --target "$(task "$1" "$2")" --net cat /proc/net/dev | awk -F: 'NR > 2 { gsub(/ /, "", $1); print $1 }' | sort | xargs; }
reaches() { nx "$1" nsenter --target "$(task "$1" "$2")" --net timeout 4 bash -c "exec 3<>/dev/tcp/$3/$4" 2>/dev/null; }
echo "interfaces: P4 '$(links node2 "$P4")', V1 '$(links node2 "$V1")'"
grep -qw eth0 <<<"$(links node2 "$P4")" || fail "the normal restore has no network"
if grep -qw eth0 <<<"$(links node2 "$V1")"; then fail "the checked copy still has eth0"; fi
for target in "$OXARIUM_S3_ADDRESS 8333" "1.1.1.1 443"; do
  read -r host port <<<"$target"
  reaches node2 "$P4" "$host" "$port" && p=yes || p=no
  reaches node2 "$V1" "$host" "$port" && v=yes || v=no
  echo "reaches $host:$port: P4 $p, V1 $v"
  [ "$v" = no ] || fail "the checked copy reaches $host:$port"
  [ "$p" = yes ] || [ "$host" = 1.1.1.1 ] || fail "the normal restore does not reach its storage"
done
state_is "$N2" "$V1" running || fail "V1 is $(inst_field "$N2" "$V1" state)"
pass "2: V1 checked (5000 rows) and without eth0; P4, a normal restore, has its network"

# ---------------------------------------------------------------------------
say "3. a copy to download: packed and uploaded, no network left"
python3 -I -c '
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        open(sys.argv[1], "wb").write(body)
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
http.server.HTTPServer(("0.0.0.0", 18080), H).serve_forever()' "$here/.bin/uploaded" 2>/dev/null &
UPLOADS=$!
ON_NODE2[D1]=$(from "$D1" "$D1_VOL" dump ', dump: { upload_url: "http://host.docker.internal:18080/dump?sig=x", max_bytes: 1000000000 }' ' | .spec.ingress_from = []')
push "$N2" ON_NODE2
packed() { [ -n "$(inst "$N2" "$D1" | jq -r '.postgres.dump.result // empty')" ]; }
wait_for "D1 packed" 600 packed
kill "$UPLOADS" || true
report=$(inst "$N2" "$D1" | jq -c .postgres.dump); echo "D1: $report; uploaded $(stat -c %s "$here/.bin/uploaded" 2>/dev/null) bytes, '$(head -c 5 "$here/.bin/uploaded")'"
[ "$(jq -r .result <<<"$report")" = passed ] || fail "the dump of D1"
[ "$(head -c 5 "$here/.bin/uploaded")" = PGDMP ] || fail "what D1 uploaded is no dump"
if grep -qw eth0 <<<"$(links node2 "$D1")"; then fail "the copy to download still has eth0"; fi
pass "3: D1 packed and uploaded, without eth0"

# ---------------------------------------------------------------------------
say "4. addresses: a left one rests, over a restart of the agent too; an instance gets its own back"
at() { inst "$N2" "$1" | jq -r '.address // empty'; }
has() { [ -n "$(at "$1")" ]; }
gone() { [ -z "$(inst "$N2" "$1")" ] && [ "$(nx node2 ctr -n oxarium containers ls -q | grep -c "$1")" = 0 ]; }
AV=$(at "$V1"); AD=$(at "$D1"); A4=$(at "$P4"); T4=$(task node2 "$P4")
echo "V1 $AV, D1 $AD, P4 $A4"
unset "ON_NODE2[V1]" "ON_NODE2[D1]"
push "$N2" ON_NODE2
wait_for "V1 gone" 120 gone "$V1"; wait_for "D1 gone" 120 gone "$D1"; left=$SECONDS
agent_before=$(nx node2 pgrep -x oxarium-node)
nx node2 pkill -TERM -x oxarium-node
wait_for "agent restarted" 60 bash -c "p=\$(docker exec oxarium-nodes-node2-1 pgrep -x oxarium-node) && [ -n \"\$p\" ] && [ \"\$p\" != $agent_before ]"
echo "addresses.json: $(nx node2 cat /var/lib/oxarium-node/addresses.json | jq -c .)"
ON_NODE2[V2]=$(from "$V2" "$V2_VOL" verify "" ' | .spec.ingress_from = []')
push "$N2" ON_NODE2
wait_for "V2 has an address" 60 has "$V2"
B2=$(at "$V2"); echo "V2 $B2, $((SECONDS - left)) s after V1 and D1 were gone"
[ $((SECONDS - left)) -lt 55 ] || fail "too late to show anything"
[ "$B2" != "$AV" ] && [ "$B2" != "$AD" ] || fail "V2 has the address of a copy that has just gone"
[ "$(at "$P4")" = "$A4" ] && [ "$(task node2 "$P4")" = "$T4" ] || fail "P4 changed over the restart of the agent"
wait_for "V2 checked" 600 checked "$V2"
unset "ON_NODE2[V2]"; push "$N2" ON_NODE2; wait_for "V2 gone" 120 gone "$V2"
ON_NODE2[V2]=$(from "$V2" "$V2_VOL" verify "" ' | .spec.ingress_from = []'); push "$N2" ON_NODE2
wait_for "V2 has an address again" 60 has "$V2"
[ "$(at "$V2")" = "$B2" ] || fail "V2 came back at $(at "$V2"), it had $B2"
sleep $((left + 75 > SECONDS ? left + 75 - SECONDS : 0))
ON_NODE2[V3]=$(from "$V3" "$V3_VOL" verify "" ' | .spec.ingress_from = []'); push "$N2" ON_NODE2
wait_for "V3 has an address" 60 has "$V3"
B3=$(at "$V3"); echo "V3 $B3, $((SECONDS - left)) s after V1 and D1 were gone"
[ "$B3" = "$AV" ] || [ "$B3" = "$AD" ] || fail "V3 has $B3: the address that rested is not free again"
pass "4: V2 did not get $AV or $AD, kept its own $B2, and after the minute V3 got $B3"

# ---------------------------------------------------------------------------
say "5. an upgrade in the middle of a check: the agent of v0.1.0-rc.4.2 begins, the new one reports"
V4=$(uuid 25 1); V4_VOL=$(uuid 25 3)
OLD="$here/.bin/oxarium-node-rc42"
curl -fsSLo "$OLD" https://github.com/oxarium/node/releases/download/v0.1.0-rc.4.2/oxarium-node-0.1.0-rc.4.2-linux-amd64
echo "3a108cd1d06c3ecb6eaef164d6f8aacf0f2da08ac27a6878c33d1be6dc1647ec  $OLD" | sha256sum -c -
# Its rows take 15 s to count, and only the owner or the reader of a copy may.
psql_as node3 migration "$A1" "CREATE FUNCTION slow() RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS 'BEGIN RETURN true; END'; CREATE INDEX ON rows_after (x) WHERE slow(); CREATE OR REPLACE FUNCTION slow() RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS 'BEGIN PERFORM pg_sleep(15); IF current_user NOT IN (''migration'', ''oxarium_reader'') THEN RAISE EXCEPTION ''read by %'', current_user; END IF; RETURN true; END'" || fail "a table that is slow to count"
BOP=$(uuid 12 2)
put "$NDB" operations "$(jq -cn --arg o "$BOP" --arg i "$P1" '[{ id: $o, kind: "postgres.backup", params: { instance_id: $i } }]')"
wait_for "postgres.backup" 300 op_final "$NDB" "$BOP"
[ "$(op "$NDB" "$BOP" | jq -r .state)" = succeeded ] || fail "postgres.backup: $(op "$NDB" "$BOP")"
use_agent() {
  docker cp "$1" oxarium-nodes-node2-1:/usr/local/bin/oxarium-node.next
  nx node2 sh -c 'chmod 0755 /usr/local/bin/oxarium-node.next && mv /usr/local/bin/oxarium-node.next /usr/local/bin/oxarium-node'
  local before; before=$(nx node2 pgrep -x oxarium-node)
  nx node2 pkill -TERM -x oxarium-node
  wait_for "the other agent runs" 60 bash -c "p=\$(docker exec oxarium-nodes-node2-1 pgrep -x oxarium-node) && [ -n \"\$p\" ] && [ \"\$p\" != $before ]"
  echo "agent: $(nx node2 oxarium-node --version)"
}
use_agent "$OLD"
ON_NODE2[V4]=$(from "$V4" "$V4_VOL" verify "" ' | .spec.ingress_from = []'); push "$N2" ON_NODE2
restored() { [ "$(nx node2 cat "/var/lib/oxarium-node/postgres/$V4.json" 2>/dev/null | jq -r .restore_done)" = true ]; }
wait_for "V4 restored by the old agent" 300 restored
sleep 3
T_OLD=$(task node2 "$V4"); echo "V4 under the old agent: server $T_OLD, interfaces '$(links node2 "$V4")', report $(inst "$N2" "$V4" | jq -c .postgres.verification)"
if checked "$V4"; then fail "the old agent has reported already"; fi
use_agent "$here/.bin/oxarium-node"
wait_for "V4 checked by the new agent" 300 checked "$V4"
report=$(inst "$N2" "$V4" | jq -c .postgres.verification); echo "V4: $report"
[ "$(jq -r .result <<<"$report")" = passed ] || fail "the check of V4"
[ "$(jq -r '.rows[] | select(.table == "public.rows_after") | .rows' <<<"$report")" = 5000 ] || fail "rows of V4"
T_NEW=$(task node2 "$V4")
[ "$T_NEW" != "$T_OLD" ] || fail "the server of V4 did not start again"
if grep -qw eth0 <<<"$(links node2 "$V4")"; then fail "V4 still has eth0"; fi
[ "$(at "$P4")" = "$A4" ] && [ "$(task node2 "$P4")" = "$T4" ] || fail "P4 changed over the change of agents"
use_agent "$here/.bin/oxarium-node"
sleep 30
[ "$(inst "$N2" "$V4" | jq -c .postgres.verification)" = "$report" ] || fail "V4 has another report: $(inst "$N2" "$V4" | jq -c .postgres.verification)"
[ "$(task node2 "$V4")" = "$T_NEW" ] || fail "V4 started again after its report"
if grep -qw eth0 <<<"$(links node2 "$V4")"; then fail "V4 has a network again"; fi
pass "5: the old agent began, the new one started the copy again, checked it without eth0 and with the rights of the owner; a third one left it alone; P4 kept its process through all of it"
summary
