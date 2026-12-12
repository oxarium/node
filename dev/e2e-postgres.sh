#!/usr/bin/env bash
# End-to-end test of managed Postgres (iteration 3) on the dev fleet: fake
# control plane, five privileged "server" containers (node1-3, db, edge),
# the dev registry and S3 store of compose.dataplane.yaml.
#
#   dev/e2e-postgres.sh             build, run every scenario, tear down
#   KEEP=1 dev/e2e-postgres.sh      leave everything running afterwards
#   KEEP_ON_FAIL=1 ...              leave everything running if a step fails
#   SKIP_BUILD=1 ...                reuse dev/.bin, the node images and the pushed Postgres image
#   SLEEPERS=50 ...                 number of sleeping databases for the wake benchmark
#
# Touches only: compose projects `oxarium-nodes` and (if it was not running
# already) `oxarium-dataplane`, their volumes, network `oxarium-fleet`, images
# oxarium-nodes/* and oxarium-postgres, and bucket `oxarium-e2e-<run>` in
# oxarium-s3. `oxarium_default` is created only if it is missing.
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

compose() { docker compose -f "$here/compose.yaml" -f "$here/compose.postgres.yaml" "$@"; }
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
  for n in db node2 edge; do echo "--- $n agent log (tail)"; docker logs --tail 40 "oxarium-nodes-$n-1" 2>&1 || true; done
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
compose up -d
wait_for "fake control plane" 60 api "$ADMIN/admin/ca"
PIN=$(api "$ADMIN/admin/ca" | jq -r .pin)
NODES="node1 node2 node3 db edge"
for n in $NODES; do wait_for "containerd on $n" 60 nx "$n" ctr version; done
for n in $NODES; do
  case $n in db) pool=db-free ;; edge) pool=edge ;; *) pool=compute ;; esac
  docker exec -e OXARIUM_NODE_JOIN_TOKEN="$(new_token "$pool")" "oxarium-nodes-$n-1" \
    oxarium-node join --server "$SERVER" --ca-pin "$PIN" --advertise-address "$(fleet_ip "$n")" >/dev/null \
    || fail "$n join"
done
wait_for "5 nodes ready" 90 bash -c "[ \$(curl -fsS $ADMIN/admin/nodes | jq '[.[] | select(.status == \"ready\")] | length') -eq 5 ]"
N1=$(node_id node1); N2=$(node_id node2); N3=$(node_id node3); NDB=$(node_id db); NEDGE=$(node_id edge)
for n in $NODES; do
  wait_for "$n WireGuard peers" 90 bash -c "[ \$(docker exec oxarium-nodes-$n-1 wg show oxarium0 peers | wc -l) -eq 4 ]"
done
ov() { node_json "$1" | jq -r .overlay_address; }
OV3=$(ov "$N3"); OVDB=$(ov "$NDB"); OVEDGE=$(ov "$NEDGE"); OV1=$(ov "$N1")
INGRESS=$(jq -cn --arg a "$OV3/32" --arg b "$OVEDGE/32" '[$a, $b]')
echo "overlay: node3=$OV3 db=$OVDB edge=$OVEDGE node1=$OV1; ingress_from=$INGRESS"
pass "setup: 5 nodes joined (db pool db-free, edge pool edge), mesh up, registry and S3 bucket ready"

# ---------------------------------------------------------------------------
say "1. create -> running; SCRAM connect over the overlay from node3; role privileges"
t0=$SECONDS
ON_DB[P1]=$(pg_json "$P1" 1 "$P1_DB" "$P1_VOL")
push "$NDB" ON_DB
wait_for "P1 running" 600 state_is "$NDB" "$P1" running
create_s=$((SECONDS - t0))
A1=$(inst_field "$NDB" "$P1" address)
echo "P1 running at $A1 after ${create_s}s (includes the first image pull)"
psql_as node3 migration "$A1" "CREATE TABLE items (id bigserial PRIMARY KEY, v text NOT NULL)" || fail "migration DDL"
psql_as node3 app "$A1" "INSERT INTO items (v) VALUES ('a'), ('b')" || fail "app DML"
[ "$(psql_as node3 readonly "$A1" "SELECT count(*) FROM items")" = 2 ] || fail "readonly select"
must_fail "app DDL in public" psql_as node3 app "$A1" "CREATE TABLE app_table (x int)"
must_fail "readonly write" psql_as node3 readonly "$A1" "INSERT INTO items (v) VALUES ('c')"
must_fail "app reads _platform" psql_as node3 app "$A1" "SELECT * FROM _platform.migrations"
must_fail "migration DDL in _platform" psql_as node3 migration "$A1" "CREATE TABLE _platform.x (x int)"
must_fail "wrong password" docker exec -e PGPASSWORD=wrong oxarium-nodes-node3-1 psql "host=$A1 dbname=main user=app sslmode=disable connect_timeout=5" -Atc "SELECT 1"
must_fail "superuser over the network" \
  docker exec -e PGPASSWORD=x oxarium-nodes-node3-1 psql "host=$A1 dbname=postgres user=postgres sslmode=disable connect_timeout=5" -Atc "SELECT 1"
psql_as node3 migration "$A1" "INSERT INTO _platform.migrations (name, checksum) VALUES ('0001_items', 'x')" || fail "migration records"
pass "1: P1 running at $A1 in ${create_s}s; SCRAM from node3; app DML only, migration DDL, readonly read-only, _platform locked, superuser socket-only"

# ---------------------------------------------------------------------------
say "2. ingress isolation: only ingress_from and the node reach 5432"
ON_DB[P2]=$(pg_json "$P2" 1 "$P2_DB" "$P2_VOL" '.spec.backup = null')
t0=$SECONDS
push "$NDB" ON_DB
ON_NODE1[C]=$(jq -cn --arg id "$C" --arg image "$WHOAMI" '{ id: $id, generation: 1, kind: "container", desired_state: "running",
  spec: { image: $image, command: null, args: ["--port", "8080"], env: {}, resources: { cpu_millis: 100, memory_bytes: 33554432 },
          ports: [], sandbox: "runc", health: null } }')
push "$N1" ON_NODE1
wait_for "P2 running" 600 state_is "$NDB" "$P2" running
cold_s=$((SECONDS - t0))
echo "P2 (image present: initdb + bootstrap) running after ${cold_s}s"
wait_for "container on node1 running" 300 state_is "$N1" "$C" running
CNS="/run/oxarium-node/netns/i-$C-g1"
P2NS="/run/oxarium-node/netns/i-$P2-g1"
probe() { # node netns address -> exit 0 if TCP 5432 connects
  docker exec "oxarium-nodes-$1-1" nsenter --net="$2" timeout 4 bash -c "exec 3<>/dev/tcp/$3/5432"
}
must_fail "container instance on node1 -> P1" probe node1 "$CNS" "$A1"
must_fail "P2 (same node, other database) -> P1" probe db "$P2NS" "$A1"
must_fail "node1 overlay address -> P1" docker exec oxarium-nodes-node1-1 timeout 4 bash -c "exec 3<>/dev/tcp/$A1/5432"
docker exec oxarium-nodes-node3-1 timeout 4 bash -c "exec 3<>/dev/tcp/$A1/5432" || fail "node3 (ingress_from) -> P1"
docker exec oxarium-nodes-db-1 timeout 4 bash -c "exec 3<>/dev/tcp/$A1/5432" || fail "db node itself -> P1"
pass "2: P2 cold start ${cold_s}s; P1:5432 reachable from node3 (ingress_from) and its own node; refused for a container on node1, the neighbour database P2 and node1"

# ---------------------------------------------------------------------------
say "3. extensions: installed from the spec, converged without restart, dropped without CASCADE"
ext() { psql_as node3 readonly "$A1" "SELECT string_agg(extname || '@' || extnamespace::regnamespace, ',' ORDER BY extname) FROM pg_extension WHERE extname <> 'plpgsql'"; }
echo "extensions: $(ext)"
[ "$(ext)" = "pg_stat_statements@extensions,vector@extensions" ] || fail "extensions of generation 1"
psql_as node3 migration "$A1" "CREATE TABLE emb (id int, e vector(3)); INSERT INTO emb VALUES (1, '[1,2,3]')" || fail "vector type"
started=$(inst_field "$NDB" "$P1" started_at)
ON_DB[P1]=$(pg_json "$P1" 2 "$P1_DB" "$P1_VOL" '.spec.extensions += ["pgcrypto"]')
push "$NDB" ON_DB
wait_for "pgcrypto installed" 60 bash -c "[ \"\$(docker exec -e PGPASSWORD='$RO_PW' oxarium-nodes-node3-1 psql 'host=$A1 dbname=main user=readonly sslmode=disable' -XAtc \"SELECT count(*) FROM pg_extension WHERE extname = 'pgcrypto'\")\" = 1 ]"
wait_for "generation 2 reported" 30 gen_state_is "$NDB" "$P1" 2 running
[ "$(inst_field "$NDB" "$P1" started_at)" = "$started" ] || fail "adding an extension restarted Postgres"
must_fail "tenant creates an extension outside the allowlist" psql_as node3 migration "$A1" "CREATE EXTENSION hstore"
put "$NDB" operations "$(jq -cn --arg a "$(uuid 9 1)" --arg b "$(uuid 9 2)" --arg i "$P1" '[
  { id: $a, kind: "postgres.extension_drop", params: { instance_id: $i, name: "pgcrypto" } },
  { id: $b, kind: "postgres.extension_drop", params: { instance_id: $i, name: "vector" } }]')"
wait_for "extension_drop results" 60 bash -c "$(declare -f api node_json op op_final); ADMIN=$ADMIN; op_final $NDB $(uuid 9 1) && op_final $NDB $(uuid 9 2)"
echo "drop pgcrypto: $(op "$NDB" "$(uuid 9 1)"); drop vector: $(op "$NDB" "$(uuid 9 2)")"
[ "$(op "$NDB" "$(uuid 9 1)" | jq -r .state)" = succeeded ] || fail "dropping pgcrypto"
[ "$(op "$NDB" "$(uuid 9 2)" | jq -r .state)" = failed ] || fail "dropping vector with a dependent column must fail"
[ "$(psql_as node3 readonly "$A1" "SELECT count(*) FROM emb")" = 1 ] || fail "dependent table lost"
pass "3: pg_stat_statements+vector in schema extensions; pgcrypto added without restart; hstore refused; drop pgcrypto ok, drop vector refused (dependent column kept)"

# ---------------------------------------------------------------------------
say "4. sleep and wake: idle -> sleeping, wake API (router certificate only), coalescing, $SLEEPERS sleepers"
ON_DB[P1]=$(pg_json "$P1" 3 "$P1_DB" "$P1_VOL" '.spec.extensions += ["pgcrypto"] | .spec.sleep_after_s = 10')
push "$NDB" ON_DB
wait_for "P1 sleeping" 120 state_is "$NDB" "$P1" sleeping
[ -z "$(nx db ctr -n oxarium tasks ls | awk -v c="i-$P1-g1" '$1 == c && $3 == "RUNNING"')" ] || fail "sleeping P1 still has a running task"
nx db timeout 3 bash -c "exec 3<>/dev/tcp/$A1/5432" 2>/dev/null && fail "sleeping P1 accepts connections"
mint() { api -X POST -H 'content-type: application/json' -d "{\"identity\":\"$1\",\"instance_id\":\"$2\"}" "$ADMIN/admin/service-certificates"; }
install_cert() { # dir json
  local j=$2
  nx node3 mkdir -p "$1"
  jq -r .certificate_pem <<<"$j" | docker exec -i oxarium-nodes-node3-1 sh -c "cat > $1/cert.pem"
  jq -r .key_pem <<<"$j" | docker exec -i oxarium-nodes-node3-1 sh -c "umask 077; cat > $1/key.pem"
  jq -r .ca_pem <<<"$j" | docker exec -i oxarium-nodes-node3-1 sh -c "cat > $1/ca.pem"
}
install_cert /tmp/router "$(mint db-router "$(uuid 10 1)")"
install_cert /tmp/other "$(mint http-router "$(uuid 10 2)")"
WAKE_URL="https://$OVDB:8491/node/v1/instances"
wake() { # cert-dir id -> "<http code> <curl seconds> <body>"
  nx node3 curl -sk -m 20 --tlsv1.3 --cert "$1/cert.pem" --key "$1/key.pem" -X POST -H 'content-type: application/json' \
    -d '{}' -w ' %{http_code} %{time_total}' "$WAKE_URL/$2/wake" | awk '{ code = $(NF-1); t = $NF; $NF = ""; $(NF-1) = ""; print code, t, $0 }'
}
# The node certificate verifies against the fleet CA and names the node.
tlsinfo=$(nx node3 sh -c "openssl s_client -connect $OVDB:8491 -tls1_3 -CAfile /tmp/router/ca.pem -cert /tmp/router/cert.pem -key /tmp/router/key.pem -verify_return_error </dev/null 2>/dev/null")
grep -q "Verify return code: 0 (ok)" <<<"$tlsinfo" || fail "wake API certificate does not verify against the fleet CA"
san=$(openssl x509 -noout -ext subjectAltName <<<"$tlsinfo" 2>/dev/null | tail -n1 | tr -d ' ')
[ "$san" = "URI:urn:oxarium:node:$NDB" ] || fail "wake API certificate SAN $san"
r=$(wake /tmp/other "$P1"); echo "http-router certificate: $r"
[ "${r%% *}" = 403 ] || fail "a non-router certificate was not refused"
if nx node3 curl -sk -m 5 -X POST "$WAKE_URL/$P1/wake" >/dev/null 2>&1; then fail "a client without a certificate was served"; fi
nx node1 timeout 4 bash -c "exec 3<>/dev/tcp/$(fleet_ip db)/8491" 2>/dev/null && fail "wake port open outside the overlay"
r=$(wake /tmp/router "$(uuid 11 1)"); echo "unknown instance: $r"
[ "${r%% *}" = 404 ] || fail "unknown instance must be 404"
state_is "$NDB" "$P1" sleeping || fail "P1 woke up from refused requests"
# Five concurrent wakes coalesce into one start.
starts() { docker logs oxarium-nodes-db-1 2>&1 | grep "postgres running" | grep -c "$1" || true; }
starts_before=$(starts "$P1")
wakes=$(mktemp -d)
for i in 1 2 3 4 5; do wake /tmp/router "$P1" >"$wakes/$i" & done
wait
stalled=0
for i in 1 2 3 4 5; do
  r=$(cat "$wakes/$i")
  echo "  concurrent wake $i: $r"
  case "${r%% *}" in
    200) jq -e --arg a "$A1" '.address == $a and .port == 5432' <<<"${r#* * }" >/dev/null || fail "wake response $r" ;;
    # A start slower than 15 s (host stall): the router retries.
    503) grep -q wake_timeout <<<"$r" || fail "concurrent wake $i"; stalled=$((stalled + 1)) ;;
    *) fail "concurrent wake $i" ;;
  esac
done
rm -rf "$wakes"
[ "$stalled" = 0 ] || wait_for "P1 running after a stalled wake" 120 state_is "$NDB" "$P1" running
psql_as node3 app "$A1" "SELECT 1" >/dev/null || fail "connect right after wake"
starts_after=$(starts "$P1")
[ $((starts_after - starts_before)) = 1 ] || fail "concurrent wakes started Postgres $((starts_after - starts_before)) times"
r=$(wake /tmp/router "$P1"); echo "already running: $r"
[ "${r%% *}" = 200 ] || fail "wake of a running instance: $r"
jq -e --arg a "$A1" '.woke == false and .address == $a and .port == 5432' <<<"${r#* * }" >/dev/null \
  || fail "wake of a running instance must say woke=false"
pass "4a: idle P1 slept (no task, port closed); 403 for http-router cert, no cert refused, 404 unknown; 5 concurrent wakes -> one start, 200 {address, port 5432}; then woke=false"

# $SLEEPERS more databases on db, all asleep; wake each and measure.
for i in $(seq 1 "$SLEEPERS"); do
  ON_DB[S$i]=$(pg_json "$(uuid 100 "$i")" 1 "$(uuid 101 "$i")" "$(uuid 102 "$i")" \
    '.spec.backup = null | .spec.extensions = [] | .spec.sleep_after_s = 10 | .spec.volume.quota_bytes = 268435456')
done
t0=$SECONDS
push "$NDB" ON_DB
sleeping_count() { node_json "$NDB" | jq '[.last_report.instances[]? | select(.state == "sleeping")] | length'; }
wait_for "$SLEEPERS databases created and asleep" 2700 bash -c "[ \$($(declare -f api node_json sleeping_count); ADMIN=$ADMIN NDB=$NDB sleeping_count) -ge $((SLEEPERS + 1)) ]"
echo "$SLEEPERS databases created and asleep after $((SECONDS - t0))s"
# Initialising them saturates a dev disk; measure wakes, not that backlog
# (bounded: on a host that stays busy the numbers are reported as they are).
t0=$SECONDS
until awk '{ split($2, a, "="); exit !(a[2] < 40) }' /proc/pressure/io || [ $((SECONDS - t0)) -ge 300 ]; do sleep 5; done
echo "host I/O pressure before the wakes (after $((SECONDS - t0))s): $(head -n1 /proc/pressure/io)"
apid=$(nx db pgrep -x oxarium-node)
rss_sleep=$(nx db awk '/^VmRSS/ {print $2}' "/proc/$apid/status")
agent_ms=(); client_ms=(); timeouts=0
for i in $(seq 1 "$SLEEPERS"); do
  id=$(uuid 100 "$i")
  r=$(wake /tmp/router "$id")
  t_ms=$(awk -v t="$(cut -d' ' -f2 <<<"$r")" 'BEGIN { printf "%d", t * 1000 }')
  if [ "${r%% *}" = 503 ] && grep -q wake_timeout <<<"$r"; then
    # Counted at its full length; the router retries, and so do we.
    timeouts=$((timeouts + 1)); agent_ms+=("$t_ms"); client_ms+=("$t_ms")
    echo "  sleeper $i: wake_timeout after $t_ms ms, retrying"
    for _ in $(seq 1 20); do # about 5 minutes
      r=$(wake /tmp/router "$id")
      [ "${r%% *}" = 503 ] && grep -q wake_timeout <<<"$r" || break
    done
    [ "${r%% *}" = 200 ] || fail "wake of sleeper $i after a timeout: $r"
    echo "  sleeper $i: $r"
    continue
  fi
  [ "${r%% *}" = 200 ] || fail "wake of sleeper $i: $r"
  body=${r#* * }
  jq -e '.woke == true' <<<"$body" >/dev/null || fail "sleeper $i was not asleep: $body"
  agent_ms+=("$(jq -r .duration_ms <<<"$body")")
  client_ms+=("$t_ms")
done
# Every database must wake (retried like a router); the latency target is
# for production disks, so on a saturated dev host it is reported, not enforced.
[ "$timeouts" = 0 ] || echo "WARN: $timeouts of $SLEEPERS wakes took over 15 s (host I/O: $(head -n1 /proc/pressure/io))"
rss_awake=$(nx db awk '/^VmRSS/ {print $2}' "/proc/$apid/status")
WAKE_P50=$(pctl 50 "${agent_ms[@]}"); WAKE_P95=$(pctl 95 "${agent_ms[@]}"); WAKE_MAX=$(pctl 100 "${agent_ms[@]}")
CLI_P50=$(pctl 50 "${client_ms[@]}"); CLI_P95=$(pctl 95 "${client_ms[@]}")
echo "wake (agent duration_ms): p50 $WAKE_P50 p95 $WAKE_P95 max $WAKE_MAX; client round trip: p50 $CLI_P50 p95 $CLI_P95 ms; $timeouts timed out"
echo "agent RSS: $rss_sleep kB with $((SLEEPERS + 2)) databases ($SLEEPERS asleep), $rss_awake kB after waking all"
echo "host I/O pressure (PSI) during the run: $(head -n1 /proc/pressure/io)"
[ "$WAKE_P95" -le 1500 ] || echo "WARN: wake p95 ${WAKE_P95} ms is above the 1.5 s target on this host"
pass "4b: $SLEEPERS sleeping databases woken one by one: agent p50 ${WAKE_P50} ms, p95 ${WAKE_P95} ms (client p50 ${CLI_P50}, p95 ${CLI_P95} ms, $timeouts timeouts); agent RSS ${rss_sleep}/${rss_awake} kB"

say "footprint with $((SLEEPERS + 2)) postgres instances on db"
t0c=$(nx db awk '{print $14 + $15}' "/proc/$apid/stat")
sleep 60
t1c=$(nx db awk '{print $14 + $15}' "/proc/$apid/stat")
hz=$(nx db getconf CLK_TCK)
AGENT_CPU=$(awk -v a="$t0c" -v b="$t1c" -v hz="$hz" 'BEGIN { printf "%.2f", (b - a) / hz / 60 * 100 }')
AGENT_RSS=$(nx db awk '/^VmRSS/ {print $2}' "/proc/$apid/status")
cg=$(nx db sh -c "find /sys/fs/cgroup -maxdepth 4 -type d -name '*i-$P2-g1*' | head -n1")
PG_MEM_KB=$(( $(nx db cat "$cg/memory.current") / 1024 ))
echo "agent: RSS $AGENT_RSS kB, CPU $AGENT_CPU% over 60 s; active free-tier instance (P2) memory.current $PG_MEM_KB kB"
[ "$AGENT_RSS" -le 30720 ] || fail "agent RSS $AGENT_RSS kB above 30 MB"
pass "footprint: agent RSS $AGENT_RSS kB (<= 30 MB), CPU $AGENT_CPU% with $((SLEEPERS + 2)) databases; active instance $PG_MEM_KB kB"

# ---------------------------------------------------------------------------
say "11. agent restart with running and sleeping databases: nothing restarts, state preserved"
wait_for "sleepers asleep again" 300 bash -c "[ \$($(declare -f api node_json sleeping_count); ADMIN=$ADMIN NDB=$NDB sleeping_count) -ge $SLEEPERS ]"
snapshot() { node_json "$NDB" | jq -c '[.last_report.instances[] | {id, state, started_at, restarts}] | sort_by(.id)'; }
tasks() { nx db ctr -n oxarium tasks ls | awk 'NR > 1 && $3 == "RUNNING" { print $1, $2 }' | sort; }
before=$(snapshot); tasks_before=$(tasks)
agent_before=$(nx db pgrep -x oxarium-node)
nx db pkill -TERM -x oxarium-node
wait_for "agent restarted" 60 bash -c "p=\$(docker exec oxarium-nodes-db-1 pgrep -x oxarium-node) && [ -n \"\$p\" ] && [ \"\$p\" != $agent_before ]"
sleep 25
after=$(snapshot); tasks_after=$(tasks)
running_now=$(wc -l <<<"$tasks_after")
echo "running tasks before/after: $(wc -l <<<"$tasks_before")/$running_now"
[ "$tasks_before" = "$tasks_after" ] || fail "tasks changed across the agent restart: $(diff <(echo "$tasks_before") <(echo "$tasks_after") | head -5)"
[ "$before" = "$after" ] || fail "reported states changed: $(diff <(jq . <<<"$before") <(jq . <<<"$after") | head -10)"
pass "11: agent restarted on db; same task pids, same states (running/sleeping), started_at and restarts for $((SLEEPERS + 2)) databases"

# Drop the sleepers (volumes deleted below with volume.delete).
for i in $(seq 1 "$SLEEPERS"); do unset "ON_DB[S$i]"; done
push "$NDB" ON_DB

# ---------------------------------------------------------------------------
say "5. PITR drill: restore to T into a new database; restore latest"
r=$(wake /tmp/router "$P1"); [ "${r%% *}" = 200 ] || fail "wake P1: $r"
ON_DB[P1]=$(pg_json "$P1" 4 "$P1_DB" "$P1_VOL" '.spec.extensions += ["pgcrypto"]')
push "$NDB" ON_DB
wait_for "P1 awake with sleep disabled" 60 gen_state_is "$NDB" "$P1" 4 running
wait_for "first base backup of P1" 240 bash -c "[ \$($(declare -f api node_json inst); ADMIN=$ADMIN inst $NDB $P1 | jq '.postgres.backups | length') -ge 1 ]"
psql_as node3 migration "$A1" "CREATE TABLE pitr (id int PRIMARY KEY, at timestamptz NOT NULL DEFAULT clock_timestamp()); INSERT INTO pitr (id) SELECT g FROM generate_series(1, 100) g" || fail "rows before T"
sleep 2
T=$(psql_as node3 app "$A1" "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
sleep 2
psql_as node3 app "$A1" "INSERT INTO pitr (id) SELECT g FROM generate_series(101, 150) g" || fail "rows after T"
BOP=$(uuid 12 1)
put "$NDB" operations "$(jq -cn --arg o "$BOP" --arg i "$P1" '[{ id: $o, kind: "postgres.backup", params: { instance_id: $i } }]')"
wait_for "postgres.backup" 300 bash -c "$(declare -f api node_json op op_final); ADMIN=$ADMIN; op_final $NDB $BOP"
bres=$(op "$NDB" "$BOP"); echo "backup operation: $bres"
[ "$(jq -r .state <<<"$bres")" = succeeded ] || fail "postgres.backup"
BACKUP=$(jq -r .result.backup <<<"$bres")
restore_json() { # id db vol target-json
  pg_json "$1" 1 "$2" "$3" ".spec.init = { mode: \"restore\", from_prefix: \"databases/$P1_DB/\", target: $4 }"
}
ON_NODE2[P3]=$(restore_json "$P3" "$P3_DB" "$P3_VOL" "{ time: \"$T\" }")
ON_NODE2[P4]=$(restore_json "$P4" "$P4_DB" "$P4_VOL" '"latest"')
t0=$SECONDS
push "$N2" ON_NODE2
wait_for "P3 (to T) running" 600 state_is "$N2" "$P3" running
wait_for "P4 (latest) running" 600 state_is "$N2" "$P4" running
restore_s=$((SECONDS - t0))
A3=$(inst_field "$N2" "$P3" address); A4=$(inst_field "$N2" "$P4" address)
c3=$(psql_as node3 app "$A3" "SELECT count(*) || ' ' || max(id) || ' ' || bool_and(at <= '$T') FROM pitr")
c4=$(psql_as node3 app "$A4" "SELECT count(*) FROM pitr")
echo "restore to $T: $c3 (expected '100 100 true'); latest: $c4 (expected 150); both in ${restore_s}s"
[ "$c3" = "100 100 true" ] || fail "PITR to T restored '$c3'"
[ "$c4" = 150 ] || fail "restore latest restored $c4 rows"
psql_as node3 app "$A3" "INSERT INTO pitr (id) VALUES (1000)" || fail "restored database is not writable"
pass "5: backup $BACKUP; restore to T -> exactly the 100 rows before T; restore latest -> 150 rows; restored database promoted and writable (${restore_s}s)"

# ---------------------------------------------------------------------------
say "6. move: stop with final archive, restore latest on another node, no committed row lost"
psql_as node3 app "$A1" "INSERT INTO pitr (id) SELECT g FROM generate_series(151, 175) g" || fail "rows before the stop"
ON_DB[P1]=$(pg_json "$P1" 5 "$P1_DB" "$P1_VOL" '.spec.extensions += ["pgcrypto"] | .desired_state = "stopped"')
push "$NDB" ON_DB
wait_for "P1 stopped" 120 gen_state_is "$NDB" "$P1" 5 stopped
last_wal=$(inst "$NDB" "$P1" | jq -r .postgres.last_archived_wal)
echo "P1 stopped, last archived WAL $last_wal"
[ "$last_wal" != null ] && [ -n "$last_wal" ] || fail "stopped P1 does not report last_archived_wal"
r=$(wake /tmp/router "$P1"); echo "wake of a stopped database: $r"
[ "${r%% *}" = 409 ] || fail "wake of a stopped database must be 409"
ON_NODE2[P6]=$(pg_json "$P6" 1 "$P1_DB" "$P6_VOL" ".spec.init = { mode: \"restore\", from_prefix: \"databases/$P1_DB/\", target: \"latest\" }")
push "$N2" ON_NODE2
wait_for "P6 (moved P1) running on node2" 600 state_is "$N2" "$P6" running
A6=$(inst_field "$N2" "$P6" address)
c6=$(psql_as node3 app "$A6" "SELECT count(*) || ' ' || max(id) FROM pitr")
echo "moved database: $c6 (expected '175 175')"
[ "$c6" = "175 175" ] || fail "move lost rows: $c6"
pass "6: P1 stopped with last WAL $last_wal archived (wake -> 409); restored on node2 as P6 with all 175 committed rows"

# ---------------------------------------------------------------------------
say "7. volumes: kept on removal, volume.delete deletes, refused while attached"
unset "ON_DB[P1]"
push "$NDB" ON_DB
wait_for "P1 removed" 120 bash -c "[ -z \"\$($(declare -f api node_json inst); ADMIN=$ADMIN inst $NDB $P1)\" ]"
wait_for "P1 volume reported unattached" 120 bash -c "[ \"\$($(declare -f api node_json volume); ADMIN=$ADMIN volume $NDB $P1_VOL | jq -r .instance_id)\" = null ]"
nx db test -s "/var/lib/oxarium-node/volumes/$P1_VOL/pg/data/PG_VERSION" || fail "P1 data removed with the instance"
[ -z "$(nx db ctr -n oxarium containers ls -q | grep "$P1" || true)" ] || fail "P1 container left behind"
ops=$(jq -cn --arg a "$(uuid 13 1)" --arg b "$(uuid 13 2)" --arg v1 "$P1_VOL" --arg v2 "$P2_VOL" '[
  { id: $a, kind: "volume.delete", params: { volume_id: $v1 } }, { id: $b, kind: "volume.delete", params: { volume_id: $v2 } }]')
for i in $(seq 1 "$SLEEPERS"); do
  ops=$(jq -c --arg o "$(uuid 14 "$i")" --arg v "$(uuid 102 "$i")" '. + [{ id: $o, kind: "volume.delete", params: { volume_id: $v } }]' <<<"$ops")
done
put "$NDB" operations "$ops"
wait_for "volume.delete results" 300 bash -c "$(declare -f api node_json op op_final); ADMIN=$ADMIN; op_final $NDB $(uuid 13 1) && op_final $NDB $(uuid 13 2) && op_final $NDB $(uuid 14 "$SLEEPERS")"
echo "delete P1 volume: $(op "$NDB" "$(uuid 13 1)"); delete attached P2 volume: $(op "$NDB" "$(uuid 13 2)")"
[ "$(op "$NDB" "$(uuid 13 1)" | jq -r .state)" = succeeded ] || fail "volume.delete of a detached volume"
[ "$(op "$NDB" "$(uuid 13 2)" | jq -c '[.state, .message]')" = '["failed","volume_attached"]' ] || fail "volume.delete of an attached volume"
nx db test ! -e "/var/lib/oxarium-node/volumes/$P1_VOL" || fail "P1 volume still on disk"
wait_for "P1 volume gone from the report" 120 bash -c "[ -z \"\$($(declare -f api node_json volume); ADMIN=$ADMIN volume $NDB $P1_VOL)\" ]"
pass "7: removal kept P1's volume (data on disk, reported unattached); volume.delete removed it; refused (volume_attached) for P2"

# ---------------------------------------------------------------------------
say "8. dir quota: over quota -> read-only + over_quota; raised quota -> recovery"
ON_DB[P5]=$(pg_json "$P5" 1 "$P5_DB" "$P5_VOL" '.spec.backup = null | .spec.volume.quota_bytes = 134217728')
push "$NDB" ON_DB
wait_for "P5 running" 300 state_is "$NDB" "$P5" running
A5=$(inst_field "$NDB" "$P5" address)
psql_as node3 migration "$A5" "CREATE TABLE fill (b text); ALTER TABLE fill ALTER COLUMN b SET STORAGE EXTERNAL" || fail "fill table"
psql_as node3 app "$A5" "INSERT INTO fill SELECT repeat(md5(g::text), 2048) FROM generate_series(1, 1200) g" || fail "fill data"
wait_for "P5 over quota" 240 bash -c "[ \"\$($(declare -f api node_json inst); ADMIN=$ADMIN inst $NDB $P5 | jq -r .postgres.over_quota)\" = true ]"
used=$(volume "$NDB" "$P5_VOL" | jq -c '{bytes_used, quota_bytes}')
must_fail "write while over quota" psql_as node3 app "$A5" "INSERT INTO fill VALUES ('x')"
[ "$(psql_as node3 app "$A5" "SELECT count(*) FROM fill")" = 1200 ] || fail "reads while over quota"
ON_DB[P5]=$(pg_json "$P5" 2 "$P5_DB" "$P5_VOL" '.spec.backup = null | .spec.volume.quota_bytes = 536870912')
push "$NDB" ON_DB
wait_for "P5 back under quota" 240 bash -c "[ \"\$($(declare -f api node_json inst); ADMIN=$ADMIN inst $NDB $P5 | jq -r .postgres.over_quota)\" = false ]"
psql_as node3 app "$A5" "INSERT INTO fill VALUES ('x')" || fail "write after recovery"
pass "8: P5 at $used -> over_quota, writes refused, reads served; quota raised -> over_quota false, writes accepted"

# ---------------------------------------------------------------------------
say "9. system workload: service identity, renewal, host network, host_ports"
ON_EDGE[R]=$(jq -cn --arg id "$R" --arg image "$WHOAMI" --arg ov3 "$OV3/32" '{ id: $id, generation: 1, kind: "container", desired_state: "running",
  spec: { image: $image, command: null, args: ["--port", "7432"], env: {}, resources: { cpu_millis: 100, memory_bytes: 33554432 },
          ports: [], sandbox: "runc", health: null, identity: "db-router", network: "host",
          host_ports: [ { port: 7432, interface: "overlay", allow_from: [$ov3] } ] } }')
push "$NEDGE" ON_EDGE
wait_for "router stand-in running" 300 state_is "$NEDGE" "$R" running
[ "$(inst_field "$NEDGE" "$R" address)" = null ] || fail "a host-network instance got an address"
IDDIR="/run/oxarium-node/identity/$R"
modes=$(nx edge stat -c '%n %a' "$IDDIR" "$IDDIR/key.pem" "$IDDIR/cert.pem" "$IDDIR/ca.pem" | sed "s|$IDDIR|.|g" | tr '\n' ' ')
echo "identity files: $modes"
[ "$(nx edge stat -c %a "$IDDIR/key.pem")" = 600 ] || fail "key.pem mode"
cert1=$(nx edge cat "$IDDIR/cert.pem")
san=$(openssl x509 -noout -ext subjectAltName <<<"$cert1" | tail -n1 | tr -d ' ')
[ "$san" = "URI:urn:oxarium:service:db-router:$R" ] || fail "service certificate SAN $san"
spec=$(nx edge ctr -n oxarium containers info "i-$R-g1")
for v in OXARIUM_NODE_ID=$NEDGE OXARIUM_INSTANCE_ID=$R OXARIUM_OVERLAY_ADDRESS=$OVEDGE OXARIUM_IDENTITY_DIR=/run/oxarium/identity OXARIUM_CONTROL_PLANE_URL=$SERVER; do
  jq -e --arg v "$v" '.Spec.process.env | index($v)' <<<"$spec" >/dev/null || fail "environment lacks $v"
done
jq -e '.Spec.mounts[] | select(.destination == "/run/oxarium/identity" and (.options | index("ro")))' <<<"$spec" >/dev/null || fail "identity not mounted read-only"
jq -e '[.Spec.linux.namespaces[] | select(.type == "network")] | length == 0' <<<"$spec" >/dev/null || fail "not in the host network"
nx node3 curl -fsS -m 5 "http://$OVEDGE:7432/" | grep -qx "IP: $OVEDGE" || fail "host port from node3 (allowed; the workload sees the node's interfaces)"
must_fail "host port from node1 (not allowed)" nx node1 curl -fsS -m 4 "http://$OVEDGE:7432/"
must_fail "host port on the advertise interface" nx node3 curl -fsS -m 4 "http://$(fleet_ip edge):7432/"
wait_for "service certificate renewed (2/3 of 90 s)" 120 bash -c "[ \"\$(docker exec oxarium-nodes-edge-1 cat $IDDIR/cert.pem)\" != \"$cert1\" ]"
issued=$(node_json "$NEDGE" | jq -r --arg id "$R" '.service_certificates[$id]')
pass "9: db-router identity at /run/oxarium/identity (ro; $modes), env injected, host network; renewed (issued $issued); 7432 open on the overlay to node3 only"

# ---------------------------------------------------------------------------
say "10. system migrations are applied once"
SQL='CREATE TABLE _platform.e2e_marker (id int)'
m1=$(uuid 15 1); m2=$(uuid 15 2)
put "$NDB" operations "$(jq -cn --arg o "$m1" --arg i "$P2" --arg s "$SQL" '[{ id: $o, kind: "postgres.system_migration", params: { instance_id: $i, name: "9001_e2e_marker", sql: $s } }]')"
wait_for "first system migration" 120 bash -c "$(declare -f api node_json op op_final); ADMIN=$ADMIN; op_final $NDB $m1"
put "$NDB" operations "$(jq -cn --arg o "$m2" --arg i "$P2" --arg s "$SQL" '[{ id: $o, kind: "postgres.system_migration", params: { instance_id: $i, name: "9001_e2e_marker", sql: $s } }]')"
wait_for "second system migration" 120 bash -c "$(declare -f api node_json op op_final); ADMIN=$ADMIN; op_final $NDB $m2"
r1=$(op "$NDB" "$m1" | jq -c '[.state, .result]'); r2=$(op "$NDB" "$m2" | jq -c '[.state, .result]')
echo "first: $r1; second: $r2"
[ "$r1" = '["succeeded",{"applied":true}]' ] && [ "$r2" = '["succeeded",{"applied":false}]' ] || fail "system migration idempotency"
[ "$(psql_root db "$P2_VOL" "SELECT count(*) FROM pg_tables WHERE schemaname = '_platform' AND tablename = 'e2e_marker'")" = 1 ] || fail "marker table"
pass "10: postgres.system_migration applied=true, then applied=false for the same name"

# ---------------------------------------------------------------------------
say "12. no secrets in logs, reports or status"
secrets=("$APP_PW" "$MIG_PW" "$RO_PW" "$S3_SECRET" "$ENC_KEY")
for v in "$APP_V" "$MIG_V" "$RO_V"; do secrets+=("${v##*:}"); done
leaks=0
dump=$(mktemp -d)
for n in $NODES; do
  docker logs "oxarium-nodes-$n-1" >"$dump/$n.agent.log" 2>&1 || true
  docker exec "oxarium-nodes-$n-1" sh -c 'cat /var/log/oxarium-node/* /var/lib/oxarium-node/status.json 2>/dev/null' >"$dump/$n.files" 2>/dev/null || true
  node_json "$(node_id "$n")" | jq '.last_report' >"$dump/$n.report.json"
  [ "$(nx "$n" stat -c %a /var/lib/oxarium-node/desired.json)" = 600 ] || fail "$n desired.json is not 0600"
done
for s in "${secrets[@]}"; do
  if grep -rlF -- "$s" "$dump" >/dev/null; then
    echo "LEAK of a secret in: $(grep -rlF -- "$s" "$dump" | tr '\n' ' ')"
    leaks=$((leaks + 1))
  fi
done
size=$(du -sh "$dump" | cut -f1)
rm -rf "$dump"
[ "$leaks" = 0 ] || fail "$leaks secrets found in logs/reports"
pass "12: no password, verifier, S3 secret or encryption key in agent logs, Postgres logs, status.json or reports ($size scanned); desired caches 0600"

summary
echo
echo "numbers: create ${create_s}s (first pull), cold start ${cold_s}s; wake agent p50/p95 ${WAKE_P50}/${WAKE_P95} ms (client ${CLI_P50}/${CLI_P95} ms);"
echo "         agent RSS ${AGENT_RSS} kB, CPU ${AGENT_CPU}% with $((SLEEPERS + 2)) databases; active instance ${PG_MEM_KB} kB; restore ${restore_s}s"
