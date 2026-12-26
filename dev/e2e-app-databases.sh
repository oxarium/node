#!/usr/bin/env bash
# One Postgres for all apps of a workspace (contract apps.md, "Managed services" and "Database
# router") on real nodes: the agent, the real database router, and apps that say the user, the
# password and the database of their compose files, two of them the same ones.
#
#   ROUTER_DIR=../router dev/e2e-app-databases.sh
#   SKIP_BUILD=1 ...   reuse dev/.bin and the images
#   KEEP=1 ...         leave the fleet running
#
# Node `db` is an installation with one server: the router, the apps' Postgres and some apps. Node
# `node2` has other apps, so their connections cross the overlay. Every client runs inside an app's
# container. Touches what dev/e2e-postgres.sh touches, no more.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
ROUTER_DIR="$(cd "${ROUTER_DIR:-$root/../router}" && pwd)"
export COMPOSE_PROJECT_NAME=oxarium-nodes
ADMIN="http://127.0.0.1:${FAKECP_ADMIN_PORT:-8491}"
SERVER="https://fakecp:8443"
BUCKET="oxarium-e2e-apps-$(date +%s)"
S3_ENDPOINT="http://oxarium-s3:8333"
REGISTRY="127.0.0.1:5490"
RESULTS=()
STARTED_DATAPLANE=0
work="$(mktemp -d)"

uuid() { printf '0193e5e5-%04x-7000-8000-%012x' "$1" "$2"; }
PG=$(uuid 1 1); PG_DB=$(uuid 1 2); PG_VOL=$(uuid 1 3)
PG2=$(uuid 2 1); PG2_DB=$(uuid 2 2); PG2_VOL=$(uuid 2 3)
CHECK=$(uuid 3 1); CHECK_VOL=$(uuid 3 3)
ROUTER=$(uuid 4 1)

compose() { docker compose -f "$here/compose.yaml" -f "$here/compose.postgres.yaml" "$@"; }
dataplane() { docker compose -f "$here/compose.dataplane.yaml" "$@"; }
teardown() {
  for _ in 1 2 3; do
    compose down -v --remove-orphans >/dev/null 2>&1 || true
    [ -z "$(docker ps -aq --filter label=com.docker.compose.project=oxarium-nodes)$(docker volume ls -q --filter label=com.docker.compose.project=oxarium-nodes)" ] && return 0
  done
  return 1
}
cleanup() {
  local code=$?
  if [ "${KEEP:-0}" = 1 ]; then
    echo "KEEP=1: left running (docker compose -p oxarium-nodes down -v; bucket $BUCKET)"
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
  for n in db node2; do echo "--- $n agent log (tail)"; docker logs --tail 60 "oxarium-nodes-$n-1" 2>&1 | cut -c1-400 || true; done
  echo "--- router log (tail)"; router_log | tail -n 40 || true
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
now_ms() { date +%s%3N; }
api() { curl -fsS "$@"; }
nx() { local n=$1; shift; docker exec "oxarium-nodes-$n-1" "$@"; }
node_json() { api "$ADMIN/admin/nodes/$1"; }
node_id() { api "$ADMIN/admin/nodes" | jq -r --arg h "$1" '.[] | select(.hostname == $h) | .id'; }
fleet_ip() { docker inspect -f '{{(index .NetworkSettings.Networks "oxarium-fleet").IPAddress}}' "oxarium-nodes-$1-1"; }
put() { api -X PUT -H 'content-type: application/json' -d "$2" "$ADMIN/admin/$1" >/dev/null; }
declare -A NODE=() OVERLAY=()
inst() { node_json "${NODE[$1]}" | jq -c --arg id "$2" '.last_report.instances[]? | select(.id == $id)'; }
state_is() { [ "$(inst "$1" "$2" | jq -r .state)" = "$3" ]; }
gone() { [ -z "$(inst "$1" "$2")" ] && [ -z "$(cid "$1" "$2")" ]; }
cid() { nx "$1" ctr -n oxarium containers ls -q | grep "^i-$2-g" | tail -n1 || true; }
pid() { nx "$1" ctr -n oxarium tasks ls | awk -v c="i-$2-g" 'index($1, c) == 1 && $3 == "RUNNING" { print $2 }'; }
# What the router wrote: the agent collects it, so it is with the control plane or in the agent's spool.
router_log() {
  { api "$ADMIN/admin/logs/lines/$ROUTER" | jq -c '.[]'; nx db cat "/var/lib/oxarium-node/logs/spool/$ROUTER.ndjson" 2>/dev/null || true; } | jq -r .line
}

# The keys of a password, as Postgres and the routes want them.
keys() {
  python3 -I -c '
import base64, hashlib, hmac, json, os, sys
password, salt, n = sys.argv[1].encode(), os.urandom(16), 4096
salted = hashlib.pbkdf2_hmac("sha256", password, salt, n)
client, server = (hmac.new(salted, k, "sha256").digest() for k in (b"Client Key", b"Server Key"))
b = lambda x: base64.b64encode(x).decode()
stored = b(hashlib.sha256(client).digest())
print(json.dumps({"verifier": f"SCRAM-SHA-256${n}:{b(salt)}${stored}:{b(server)}", "client_key": b(client),
    "scram": {"iterations": n, "salt": b(salt), "stored_key": stored, "server_key": b(server)}}))' "$1"
}
random() { head -c 64 /dev/urandom | base64 -w0 | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9' | head -c "$1"; }

# ---------------------------------------------------------------------------
# The apps: what their compose files say. `one` and `two` say the same.
APPS="one two umami vectors docs many"
declare -A SAYS=([one]=postgres [two]=postgres [umami]=umami [vectors]=directus [docs]=docmost [many]=mmuser)
REF="e2e$(random 11)"
declare -A NAME=() ROLE_KEYS=() CLIENT_KEYS=()
for a in $APPS; do
  NAME[$a]="a_$(random 8)"
  # The role's password in Postgres is one that nobody is told, not the compose file's.
  ROLE_KEYS[$a]=$(keys "$(random 32)")
  CLIENT_KEYS[$a]=$(keys "${SAYS[$a]}")
done

# Their instances: name -> app, node, id. The routes say who has which address.
declare -A OF=() AT=() ID=()
declare -A ON_DB=() ON_NODE2=()
push() { # node
  if [ "$1" = db ]; then put "nodes/${NODE[db]}/instances" "$(printf '%s\n' "${ON_DB[@]}" | jq -cs .)"
  else put "nodes/${NODE[node2]}/instances" "$(printf '%s\n' "${ON_NODE2[@]}" | jq -cs .)"; fi
}
app_json() { # id group sandbox
  jq -cn --arg id "$1" --arg group "$2" --arg sandbox "$3" --arg image "$PG_IMAGE" --arg router "${OVERLAY[db]}" \
    '{ id: $id, workload_id: $id, generation: 1, kind: "container", desired_state: "running",
       spec: { image: $image, sandbox: $sandbox, command: ["sleep", "infinity"], args: null, env: {},
               resources: { cpu_millis: 1000, memory_bytes: 1073741824 }, ports: [], health: null,
               restart: "always", stop_grace_s: 1, sleep_after_s: null,
               service: { id: $id, environment_id: $id, deployment_id: $id, kind: "worker" },
               isolation: { group: $group, ingress_from: [], egress_routers: [$router] },
               hosts: { "db.oxarium.internal": $router }, schedule: null } }'
}
start() { # instance app node number [sandbox]
  OF[$1]=$2; AT[$1]=$3; ID[$1]=$(uuid 5 "$4")
  local json; json=$(app_json "${ID[$1]}" "app-$2" "${5:-runc}")
  if [ "$3" = db ]; then ON_DB[$1]=$json; else ON_NODE2[$1]=$json; fi
}
stop() { # instance: the node is told, the routes are not
  unset "ON_DB[$1]" "ON_NODE2[$1]"
  push "${AT[$1]}"
}
address() { inst "${AT[$1]}" "${ID[$1]}" | jq -r '.address // empty'; }
runs() { [ -n "$(address "$1")" ] && state_is "${AT[$1]}" "${ID[$1]}" running && [ -n "$(pid "${AT[$1]}" "${ID[$1]}")" ]; }

# A command inside an app's container, as the app would run it.
inside() { # instance command...
  local i=$1; shift
  nx "${AT[$i]}" ctr -n oxarium tasks exec --exec-id "e$RANDOM$RANDOM" "i-${ID[$i]}-g1" "$@"
}
psql_as() { # instance user password database sql
  inside "$1" env "PGPASSWORD=$3" PGCONNECT_TIMEOUT=40 psql -XAtq -v ON_ERROR_STOP=1 \
    "host=db.oxarium.internal user=$2 dbname=$4 sslmode=disable" -c "$5"
}
# What the app says by itself.
as_app() { psql_as "$1" "${SAYS[${OF[$1]}]}" "${SAYS[${OF[$1]}]}" "${SAYS[${OF[$1]}]}" "$2"; }
own() { # instance: it reads its own table and nobody else's
  local who
  who=$(as_app "$1" "SELECT current_database() || ' ' || string_agg(who, ',') FROM mine") || return 1
  [ "$who" = "${NAME[${OF[$1]}]} ${OF[$1]}" ] || { echo "$1 read '$who'" >&2; return 1; }
}
refused() { # description pattern command...
  local what=$1 pattern=$2 out
  shift 2
  if out=$("$@" 2>&1); then fail "$what was let in: $out"; fi
  grep -qE "$pattern" <<<"$out" || fail "$what: $out"
  echo "  refused: $what ($(grep -m1 -E "$pattern" <<<"$out" | cut -c1-150))"
}
root_sql() { # volume database sql: the superuser over the socket on the node
  nx db psql -h "/var/lib/oxarium-node/volumes/$1/pg/run" -U postgres -d "$2" -XAtq -v ON_ERROR_STOP=1 -c "$3"
}

declare -A LIMIT=()
apps_spec() { # the apps that are listed: names as in APPS, or fewer
  for a in $1; do
    jq -cn --arg name "${NAME[$a]}" --argjson keys "${ROLE_KEYS[$a]}" --arg app "$a" --argjson limit "${LIMIT[$a]:-null}" \
      '{ name: $name, verifier: $keys.verifier, connections: 100, extensions: (if $app == "vectors" then ["vector"] else [] end) }
        + (if $limit then { limit_bytes: $limit } else {} end)'
  done | jq -cs .
}
V_UNUSED=$(keys "$(random 32)" | jq -r .verifier)
ENC_KEY=$(head -c 32 /dev/urandom | base64)
pg_json() { # id database volume generation apps [jq filter]
  jq -cn --arg id "$1" --arg db "$2" --arg vol "$3" --argjson gen "$4" --argjson apps "$(apps_spec "$5")" --arg ref "$REF" \
    --arg image "$PG_IMAGE" --arg v "$V_UNUSED" --arg s3 "$S3_ENDPOINT" --arg bucket "$BUCKET" --arg enc "$ENC_KEY" \
    --arg router "${OVERLAY[db]}/32" '{
    id: $id, workload_id: $db, generation: $gen, kind: "postgres", desired_state: "running",
    spec: { database_id: $db, ref: $ref, kind: "apps", image: $image, apps: $apps,
      resources: { cpu_millis: 1000, memory_bytes: 2147483648 }, volume: { id: $vol, quota_bytes: 2147483648 },
      sleep_after_s: null, settings: { max_connections: 300 }, statement_timeout_ms: 30000,
      roles: [ { name: "app", verifier: $v }, { name: "migration", verifier: $v }, { name: "readonly", verifier: $v } ],
      extensions: [], workspace: null, ingress_from: [$router],
      backup: { mode: "pitr", base_backup_interval_h: 24, retain_full: 2,
        storage: { endpoint: $s3, region: "us-east-1", bucket: $bucket, prefix: ("databases/" + $db + "/"),
                   access_key_id: "oxarium-dev", secret_access_key: "oxarium-dev-secret-key", force_path_style: true },
        encryption_key: $enc },
      init: { mode: "new" } } }' | jq -c "${6:-.}"
}
app_state() { inst db "$1" | jq -r --arg n "${NAME[$2]}" '.postgres.apps[]? | select(.name == $n) | .state'; }
all_ready() { [ "$(inst db "$1" | jq '[.postgres.apps[]? | select(.state == "ready")] | length')" = "$(wc -w <<<"$APPS")" ]; }

# What the control plane tells the router now: the instances that are given, at their addresses.
SERVED=$PG
routes() { # instance...
  local a i list databases='[]' apps='[]'
  databases=$(for a in $APPS; do
    jq -cn --arg n "${NAME[$a]}" --argjson c "${CLIENT_KEYS[$a]}" --argjson r "${ROLE_KEYS[$a]}" \
      '{ login: { user: $n, role: $n, database: $n, mode: "session", scram: $c.scram }, role: { ($n): { client_key: $r.client_key } } }'
  done | jq -cs --arg ref "$REF" --arg id "$SERVED" --arg node "${NODE[db]}" --arg address "$(inst db "$SERVED" | jq -r .address)" \
    --arg wake "https://${OVERLAY[db]}:8491/node/v1/instances/$SERVED/wake" \
    '[{ ref: $ref, database_id: $id, status: "ready",
        upstream: { instance_id: $id, node_id: $node, address: $address, port: 5432, wake_url: $wake },
        pool: { size: 290, max_clients: 1000 }, roles: (map(.role) | add), logins: map(.login) }]')
  apps=$(for a in $APPS; do
    list=$(for i in "$@"; do
      [ "${OF[$i]}" = "$a" ] || continue
      jq -cn --arg address "${ADDRESS[$i]:-$(address "$i")}" --arg node "${NODE[${AT[$i]}]}" \
        --arg url "https://${OVERLAY[${AT[$i]}]}:8491/node/v1/instances/${ID[$i]}" '{ address: $address, node_id: $node, url: $url }'
    done | jq -cs .)
    jq -cn --argjson instances "$list" --arg says "${SAYS[$a]}" --arg ref "$REF" --arg login "${NAME[$a]}" \
      '{ instances: $instances, databases: [{ user: $says, database: $says, ref: $ref, login: $login }] }'
  done | jq -cs .)
  put router/routes "$(jq -cn --argjson d "$databases" --argjson a "$apps" '{ databases: $d, apps: $a }')"
}
# Addresses that the routes still name after their instance has gone.
declare -A ADDRESS=()

# ---------------------------------------------------------------------------
say "setup: images, two nodes, the router"
teardown || fail "cannot remove the previous oxarium-nodes project"
docker network inspect oxarium_default >/dev/null 2>&1 || docker network create oxarium_default >/dev/null
if [ "$(docker inspect -f '{{.State.Running}}' oxarium-registry oxarium-s3 2>/dev/null | xargs)" != "true true" ]; then
  STARTED_DATAPLANE=1
  dataplane up -d
fi
wait_for "dev registry" 60 curl -fsS "http://$REGISTRY/v2/"
wait_for "S3 store" 90 docker exec oxarium-s3 sh -c "echo 's3.bucket.list' | weed shell"
docker exec oxarium-s3 sh -c "echo 's3.bucket.create -name $BUCKET' | weed shell" >/dev/null
OXARIUM_S3_ADDRESS=$(docker inspect -f '{{(index .NetworkSettings.Networks "oxarium_default").IPAddress}}' oxarium-s3)
export OXARIUM_S3_ADDRESS
if [ "${SKIP_BUILD:-0}" != 1 ]; then
  "$root/images/postgres/build.sh" >"$work/postgres" 2>"$work/postgres.log" &
  "$here/build.sh"
  target=x86_64-unknown-linux-musl
  (cd "$ROUTER_DIR" && cargo build --locked --release --target "$target" -p oxarium-router --bin oxarium-router)
  mkdir -p "$here/.bin/router"
  cp "$ROUTER_DIR/target/$target/release/oxarium-router" "$here/.bin/router/"
  wait "$!" || { cat "$work/postgres.log" >&2; fail "the Postgres image"; }
  tail -n1 "$work/postgres" >"$here/.bin/postgres-image"
  # The router's own Dockerfile without its build stage.
  printf 'FROM scratch\nCOPY oxarium-router /oxarium-router\nUSER 65532:65532\nENV OXARIUM_ROUTER_LOG_FORMAT=json\nENTRYPOINT ["/oxarium-router"]\nCMD ["serve"]\n' |
    docker build -q -t "$REGISTRY/oxarium/router:e2e" -f - "$here/.bin/router" >/dev/null
  docker push -q "$REGISTRY/oxarium/router:e2e" >/dev/null
fi
PG_IMAGE="oxarium-registry:5000/$(cat "$here/.bin/postgres-image")"
ROUTER_IMAGE=$(docker inspect -f '{{index .RepoDigests 0}}' "$REGISTRY/oxarium/router:e2e")
ROUTER_IMAGE="oxarium-registry:5000/oxarium/router@${ROUTER_IMAGE#*@}"
echo "images: $PG_IMAGE, $ROUTER_IMAGE"
compose up -d fakecp db node2
wait_for "fake control plane" 60 api "$ADMIN/admin/ca"
PIN=$(api "$ADMIN/admin/ca" | jq -r .pin)
for n in db node2; do wait_for "containerd on $n" 60 nx "$n" ctr version; done
for n in db node2; do
  token=$(api -X POST -H 'content-type: application/json' -d '{"pool":"compute"}' "$ADMIN/admin/tokens" | jq -r .token)
  docker exec -e OXARIUM_NODE_JOIN_TOKEN="$token" "oxarium-nodes-$n-1" \
    oxarium-node join --server "$SERVER" --ca-pin "$PIN" --advertise-address "$(fleet_ip "$n")" >/dev/null || fail "$n join"
done
wait_for "2 nodes ready" 90 bash -c "[ \$(curl -fsS $ADMIN/admin/nodes | jq '[.[] | select(.status == \"ready\")] | length') -eq 2 ]"
for n in db node2; do NODE[$n]=$(node_id "$n"); OVERLAY[$n]=$(node_json "${NODE[$n]}" | jq -r .overlay_address); done
wait_for "overlay between the nodes" 90 nx node2 ping -c1 -W2 "${OVERLAY[db]}"
ON_DB[router]=$(jq -cn --arg id "$ROUTER" --arg image "$ROUTER_IMAGE" '["10.96.0.0/12", "10.90.0.0/16"] as $fleet |
  { id: $id, generation: 1, kind: "container", desired_state: "running",
    spec: { image: $image, command: null, args: null, sandbox: "runc", identity: "db-router", network: "host", ports: [],
            env: { OXARIUM_ROUTER_PG_ALLOW: ($fleet | join(",")), OXARIUM_ROUTER_MEMORY_BYTES: "268435456", OXARIUM_ROUTER_LOG: "debug" },
            resources: { cpu_millis: 500, memory_bytes: 268435456 },
            health: { http_path: "/healthz", port: 9432, interval_s: 10, timeout_s: 2, failure_threshold: 3 },
            host_ports: [ { port: 5432, interface: "overlay", allow_from: $fleet }, { port: 7432, interface: "advertise", allow_from: [] },
                          { port: 9432, interface: "loopback", allow_from: [] } ] } }')
ON_DB[pg]=$(pg_json "$PG" "$PG_DB" "$PG_VOL" 1 "$APPS")
push db
pass "setup: node db (router, Postgres, apps) and node2 (apps)"

# ---------------------------------------------------------------------------
say "1. six apps on one Postgres: each says its compose file's words"
wait_for "the apps' Postgres running" 600 state_is db "$PG" running
running=$(now_ms)
wait_for "six databases ready" 60 all_ready "$PG"
echo "databases ready $(($(now_ms) - running)) ms after the report of the running instance: $(inst db "$PG" | jq -c .postgres.apps)"
start one one db 1
start two two node2 2
start two-b two db 3
start umami umami node2 4
sandbox=runc; nx db test -x /usr/local/bin/containerd-shim-runsc-v1 && sandbox=gvisor
start vectors vectors db 5 "$sandbox"
start many many node2 6
start docs docs node2 9
push db; push node2
FIRST="one two two-b umami vectors docs many"
for i in $FIRST; do wait_for "$i running" 300 runs "$i"; done
echo "addresses:$(for i in $FIRST; do printf ' %s=%s' "$i" "$(address "$i")"; done); vectors in $sandbox"
wait_for "the router running" 300 state_is db "$ROUTER" running
# shellcheck disable=SC2086
routes $FIRST
wait_for "the router has the routes" 30 bash -c "docker exec oxarium-nodes-db-1 curl -fsS http://127.0.0.1:9432/healthz | grep -q '\"routes_loaded\":true'"
for i in one two umami vectors docs many; do
  [ "$(as_app "$i" "SELECT current_database() || ' ' || current_user")" = "${NAME[$i]} ${NAME[$i]}" ] || fail "$i is not in its database"
  as_app "$i" "CREATE TABLE mine (who text); INSERT INTO mine VALUES ('$i')" || fail "$i cannot write"
done
[ "$(as_app vectors "SELECT '[1,2]'::vector <-> '[1,3]'")" = 1 ] || fail "vectors has no vector"
for i in $FIRST; do own "$i" || fail "$i does not read its own"; done
pass "1: six apps, each in its own database by the user, password and database of its compose file"

# ---------------------------------------------------------------------------
say "2. the two apps that say postgres / postgres never meet: 45 clients at once"
for n in $(seq 1 15); do for i in one two two-b; do (own "$i" && echo ok >"$work/meet-$i-$n") & done; done
wait
met=$(find "$work" -name 'meet-*' | wc -l)
[ "$met" = 45 ] || fail "only $met of 45 clients read their own"
for a in one umami; do for b in $APPS; do
  [ "$a" = "$b" ] && continue
  refused "$a opens the database of $b" 'does not exist' psql_as "$a" "${SAYS[$a]}" "${SAYS[$a]}" "${NAME[$b]}" "SELECT 1"
  refused "$a says the login of $b" 'password authentication failed' psql_as "$a" "${NAME[$b]}.$REF" "${SAYS[$b]}" "${NAME[$b]}" "SELECT 1"
done; done
refused "umami says postgres / postgres" 'password authentication failed' psql_as umami postgres postgres postgres "SELECT 1"
PG_ADDRESS=$(inst db "$PG" | jq -r .address)
for i in one umami; do
  if inside "$i" timeout 4 bash -c "exec 3<>/dev/tcp/$PG_ADDRESS/5432" 2>/dev/null; then fail "$i reaches Postgres without the router"; fi
done
from=$SECONDS
refused "a client that is no app" 'password authentication failed' nx node2 env PGPASSWORD=postgres PGCONNECT_TIMEOUT=30 \
  psql -XAtq "host=${OVERLAY[db]} user=postgres dbname=postgres sslmode=disable" -c "SELECT 1"
echo "  that client waited $((SECONDS - from)) s"
pass "2: 45 of 45 read their own; no app opens another's database, by its name, its login or past the router"

# ---------------------------------------------------------------------------
say "3. six apps open at once what they open in real life; what that weighs, and what it does when they rest"
# The most that each opens, from its source: n8n 2, Umami 10, NocoDB 10 and its worker 10, Directus 10,
# Docmost 10, Mattermost 100. None of them closes one that it has.
declare -A OPENS=([one]=2 [umami]=10 [two]=10 [two-b]=10 [vectors]=10 [docs]=10 [many]=100)
all=0; for i in "${!OPENS[@]}"; do all=$((all + OPENS[$i])); done
for i in one two umami vectors docs many; do
  # shellcheck disable=SC2016
  as_app "$i" 'DO $$ BEGIN FOR i IN 1..40 LOOP
      EXECUTE format($t$CREATE TABLE t%s (id bigserial PRIMARY KEY, a text, b timestamptz DEFAULT now(), c jsonb, d int)$t$, i);
      EXECUTE format($t$CREATE INDEX ON t%s (a)$t$, i);
      EXECUTE format($t$CREATE INDEX ON t%s (d, b)$t$, i);
      EXECUTE format($t$INSERT INTO t%s (a, d) SELECT md5(n::text), n FROM generate_series(1, 200) n$t$, i);
    END LOOP; END $$' || fail "the tables of $i"
done
# What the router asks at each rest is about the app's code: umami gets more of it than most apps have.
# shellcheck disable=SC2016
as_app umami 'CREATE SCHEMA big; DO $$ BEGIN FOR i IN 1..300 LOOP
    EXECUTE format($t$CREATE TABLE big.t%s (id bigserial PRIMARY KEY, a text NOT NULL DEFAULT gen_random_uuid()::text, b timestamptz DEFAULT now(),
      c jsonb DEFAULT jsonb_build_object($j$a$j$, 1), d int DEFAULT 7 CHECK (d > 0), e numeric(10, 2) DEFAULT 0)$t$, i);
    CONTINUE WHEN i > 100;
    EXECUTE format($t$CREATE VIEW big.v%s AS SELECT x.id, x.a, coalesce(y.e, 0) AS e, lower(z.a) AS z
      FROM big.t%1$s x LEFT JOIN big.t%1$s y ON y.d = x.d LEFT JOIN mine m ON m.who = x.a LEFT JOIN big.t%1$s z ON z.id = x.id$t$, i);
    EXECUTE format($t$CREATE FUNCTION big.f%s(a int) RETURNS int LANGUAGE plpgsql AS $f$
      DECLARE n int; BEGIN SELECT count(*) INTO n FROM big.t%1$s WHERE d = a; IF n > 5 THEN RETURN n; END IF; RETURN a + n; END $f$ $t$, i);
  END LOOP; END $$' || fail "the large schema"
# What a session does as an app uses it: statements that its driver prepares, a join and an insert on 20 tables.
work() {
  local i
  for i in $(seq 20); do
    echo "SELECT * FROM t$i WHERE id = \$1 \\parse p$i"
    echo "\\bind_named p$i 5 \\g"
    echo "SELECT count(*) FROM t$i JOIN t$((i + 20)) USING (d) WHERE t$i.a > 'a';"
    echo "INSERT INTO t$i (a, d) VALUES ('x', 1);"
  done
  echo "SELECT 'worked';"
}
AGAIN="\\timing on
\\bind_named p7 5 \\g
\\timing off
SELECT 'again ' || count(*) FROM pg_prepared_statements WHERE NOT from_sql;"
# So many sessions of an instance. Each says the first text at once, and the next ones as the files /tmp/<name>-1, -2 … appear.
sessions() { # instance count name text...
  local i=$1 n=$2 name=$3
  shift 3
  # shellcheck disable=SC2016
  inside "$i" env "WHO=${SAYS[${OF[$i]}]}" bash -c '
    n=$1 name=$2; shift 2
    export PGPASSWORD=$WHO
    say() {
      local k=0 text
      for text in "$@"; do
        [ "$k" = 0 ] || until [ -e "/tmp/$name-$k" ]; do sleep 1; done
        printf "%s\n" "$text"; k=$((k + 1))
      done
    }
    for _ in $(seq "$n"); do
      say "$@" | stdbuf -oL psql -XAtq "host=db.oxarium.internal user=$WHO dbname=$WHO sslmode=disable" &
    done; wait' sessions "$n" "$name" "$@"
}
go() { local i; for i in "${@:2}"; do inside "$i" touch "/tmp/$1" || fail "$i"; done; }
all_said() { [ "$(cat "$work"/open-* | grep -cx "$1")" = "$all" ]; }
said() { [ "$(grep -cx "$2" "$work/$1")" = "$3" ]; }
connected() { root_sql "$PG_VOL" main "SELECT count(*) FROM pg_stat_activity WHERE usename ~ '^a_'"; }
none() { [ "$(connected)" = 0 ]; }
# The cgroup of Postgres in MiB: the processes' own memory, what they share, the kernel's (page tables).
weigh() {
  nx db cat "/sys/fs/cgroup/oxarium/$(cid db "$PG")/memory.stat" |
    awk '{ v[$1] = $2 / 1048576 } END { printf "%d %d %d", v["anon"], v["shmem"], v["kernel"] }'
}
# The router keeps a connection that nobody uses for a minute.
wait_for "no session left" 100 none
read -r own0 shared0 kernel0 <<<"$(weigh)"
for i in "${!OPENS[@]}"; do
  sessions "$i" "${OPENS[$i]}" all "SELECT 'opened';" "$(work)" "$AGAIN" "SELECT 4711;" >"$work/open-$i" 2>&1 &
done
wait_for "$all sessions" 60 all_said opened
n1=$(connected); read -r own1 shared1 kernel1 <<<"$(weigh)"
go all-1 "${!OPENS[@]}"
wait_for "their work" 90 all_said worked
n2=$(connected); read -r own2 shared2 kernel2 <<<"$(weigh)"
# And three of each of two apps that go on one after the other, with 0, 20 and 100 statements of a driver's: umami's database
# has the large schema.
prepare() { for i in $(seq "$1"); do echo "SELECT * FROM t$((i % 40 + 1)) WHERE id = \$1 AND $i > 0 \\parse s$i"; done; echo "SELECT 'opened';"; }
ONCE="\\timing on
SELECT 1;
SELECT 1;
\\timing off
SELECT 'went on';"
ALONE="docs umami"
for a in $ALONE; do for n in 0 20 100; do
  sessions "$a" 1 "rest-$a-$n" "$(prepare "$n")" "$ONCE" "$ONCE" "SELECT 4711;" >"$work/rest-$a-$n" 2>&1 &
done; done
from=$SECONDS
wait_for "no connection left under the open sessions" 150 none
rested=$((SECONDS - from))
read -r own3 shared3 kernel3 <<<"$(weigh)"
line() { # what connections own shared kernel
  local more=$(($3 + $4 + $5 - own0 - shared0 - kernel0))
  echo "  $1: $2 connections, own $3, shared $4, kernel $5 MiB$([ "$2" = 0 ] || echo "; $((more * 1024 / $2)) KiB more for each")"
}
echo "Postgres with 40 tables in each of six databases, max_connections 300, and $all sessions of apps:"
line "before" 0 "$own0" "$shared0" "$kernel0"
line "open and idle" "$n1" "$own1" "$shared1" "$kernel1"
line "after work on 40 tables" "$n2" "$own2" "$shared2" "$kernel2"
line "$rested s later, all of them open" 0 "$own3" "$shared3" "$kernel3"
[ $(((own3 - own0) * 5)) -le $((own2 - own0)) ] || fail "the sessions rest, and their memory is not back"
refused "a connection above the 100, while those rest" 'too many connections for role' as_app many "SELECT 1"
own one && own umami || fail "the others are held up"
took() { awk '$1 == "Time:" { print $2 }' "$@"; }
once() { # number of the time, what it finds
  local a n
  for a in $ALONE; do
    for n in 0 20 100; do
      go "rest-$a-$n-$1" "$a"
      wait_for "the session of $a with $n statements" 20 said "rest-$a-$n" 'went on' "$1"
    done
    echo "  a session of $a goes on, $2 (ms, its first statement and the next one):$(for n in 0 20 100; do
      printf ' with %s statements %s;' "$n" "$(took "$work/rest-$a-$n" | tail -n2 | xargs)"; done)"
  done
}
once 1 "on a new connection"
sleep 14
once 2 "on one that somebody gave back"
go all-2 "${!OPENS[@]}"
wait_for "all $all with their 20 statements" 60 all_said 'again 20'
echo "  all $all go on at once (ms): $(took "$work"/open-* | sort -n | awk '{ v[NR] = $1 } END { print "half within " v[int((NR + 1) / 2)] ", the last " v[NR] }')"
go all-3 "${!OPENS[@]}"
for a in $ALONE; do for n in 0 20 100; do go "rest-$a-$n-3" "$a"; done; done
for i in "${!OPENS[@]}"; do wait_for "the sessions of $i ended" 60 said "open-$i" 4711 "${OPENS[$i]}"; done
wait
[ "$(nx db cat "/sys/fs/cgroup/oxarium/$(cid db "$PG")/memory.events" | awk '$1 == "oom_kill" { print $2 }')" = 0 ] || fail "Postgres ran out of memory"
# How long the router's question took, from the app's last word to the answer of what it leaves.
sleep 12
router_log >"$work/router"
[ "$(grep -c 'a session rests' "$work/router")" -ge "$all" ] || fail "the log of the router is not whole"
for a in $APPS; do for n in 0 20 100; do
  jq -Rr --arg r "${NAME[$a]}" --argjson n "$n" 'fromjson? | .fields // . | select(.message == "a session rests" and .role == $r and .statements == $n) | .took_us' "$work/router" |
    sort -n | awk -v a="$a" -v n="$n" '{ v[NR] = $1 } END { if (NR) printf "  %s, %d statements: %d rests, the look took %.1f ms at least, %.1f in the middle, %.1f at most\n", a, n, NR, v[1] / 1000, v[int((NR + 1) / 2)] / 1000, v[NR] / 1000 }'
done; done
as_app umami "DROP SCHEMA big CASCADE" >/dev/null 2>&1 || fail "the large schema stays"
pass "3: $all sessions of six apps at once; quiet for a while they hold no connection and no memory, and each goes on with its 20 statements; session 101 of an app is refused"

# ---------------------------------------------------------------------------
say "4. the instance sleeps, and all apps come at once"
ON_DB[pg]=$(pg_json "$PG" "$PG_DB" "$PG_VOL" 2 "$APPS" '.spec.sleep_after_s = 10'); push db
# One session stays open under it, with a setting and a statement.
sessions vectors 1 sleeper "SET work_mem = '5MB';
SELECT 40 + \$1::int \\parse answer
SELECT 'opened';" "\\bind_named answer 2 \\g
SHOW work_mem;" >"$work/sleeper" 2>&1 & sleeper=$!
wait_for "the open session" 20 said sleeper opened 1
wait_for "Postgres sleeping" 180 state_is db "$PG" sleeping
from=$(now_ms)
woken=(); for i in $FIRST; do (own "$i" && echo $(($(now_ms) - from)) >"$work/woke-$i") & woken+=("$!"); done
go sleeper-1 vectors
wait "${woken[@]}" "$sleeper" || true
[ "$(xargs <"$work/sleeper")" = "opened 42 5MB" ] || fail "the open session after the sleep: $(cat "$work/sleeper")"
for i in $FIRST; do [ -s "$work/woke-$i" ] || fail "$i did not get in after the sleep"; done
echo "answered after (ms, psql in the container included):$(for i in $FIRST; do printf ' %s=%s' "$i" "$(cat "$work/woke-$i")"; done)"
ON_DB[pg]=$(pg_json "$PG" "$PG_DB" "$PG_VOL" 3 "$APPS"); push db
wait_for "Postgres awake" 60 state_is db "$PG" running
pass "4: seven instances of six apps woke it together, each read its own; a session that was open all the time went on with its setting and its statement"

# ---------------------------------------------------------------------------
say "5. the agents of both nodes are replaced while the apps work"
PG_PID=$(pid db "$PG"); ROUTER_PID=$(pid db "$ROUTER")
for i in one umami; do (as_app "$i" "SELECT pg_sleep(25); SELECT who FROM mine" >"$work/long-$i" 2>&1) & done
# Settings of an app's own, which Postgres shows nowhere: by a text, and by a function that no text tells of.
# shellcheck disable=SC2016
as_app docs 'CREATE FUNCTION enter(t text) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RETURN set_config($a$app.tenant$a$, t, false); END $$' || fail "a function"
sessions umami 1 tenant "SET app.tenant = '5'; SELECT 'opened ' || count(*) FROM pg_settings WHERE name = 'app.tenant';" "SHOW app.tenant;" >"$work/tenant" 2>&1 &
sessions docs 1 tenant "SELECT 'opened ' || enter('6');" "SHOW app.tenant;" >"$work/entered" 2>&1 &
sleep 3
(end=$((SECONDS + 20)); while [ "$SECONDS" -lt "$end" ]; do for i in $FIRST; do if own "$i"; then echo ok; else echo no; fi; done; done >"$work/steady" 2>&1) &
for n in db node2; do nx "$n" pkill -TERM -x oxarium-node; done
sleep 22
go tenant-1 umami docs
wait
[ "$(xargs <"$work/tenant")" = "opened 0 5" ] && [ "$(xargs <"$work/entered")" = "opened 6 6" ] ||
  fail "an app's own setting after 22 quiet seconds: $(cat "$work/tenant" "$work/entered")"
ok=$(grep -cx ok "$work/steady" || true); no=$(grep -cvx ok "$work/steady" || true)
echo "short sessions during the change: $ok served, $no lines that are not ok"
[ "$no" = 0 ] && [ "$ok" -ge 12 ] || { sort "$work/steady" | uniq -c | head -10; fail "an app was not served during the change"; }
for i in one umami; do [ "$(tail -n1 "$work/long-$i")" = "$i" ] || fail "the open session of $i ended: $(cat "$work/long-$i")"; done
wait_for "the databases reported again" 60 all_ready "$PG"
[ "$(pid db "$PG")" = "$PG_PID" ] && [ "$(pid db "$ROUTER")" = "$ROUTER_PID" ] || fail "Postgres or the router started again"
pass "5: $ok of $ok short sessions served and two open ones kept over the change; Postgres and the router kept their processes; settings of an app's own were still there after 22 quiet seconds"

# ---------------------------------------------------------------------------
say "6. a deployment: the new instance is faster than its route"
start one-b one node2 7; push node2
wait_for "one-b running" 120 runs one-b
from=$(now_ms)
(own one-b && echo $(($(now_ms) - from)) >"$work/fast") &
sleep 4
# shellcheck disable=SC2086
routes $FIRST one-b
wait "$!" || fail "one-b was not let in"
echo "one-b was served after $(cat "$work/fast") ms; its route came after 4 s"
[ "$(cat "$work/fast")" -ge 3500 ] || fail "one-b did not wait for its route"
pass "6: a client that came 4 s before its route waited and read its own"

# ---------------------------------------------------------------------------
say "7. an address changes hands while the routes are old"
ADDRESS[one]=$(address one)
stop one
wait_for "one gone" 60 gone db "${ID[one]}"
left=$SECONDS
sleep 66
start umami-b umami db 8; push db
wait_for "umami-b running" 120 runs umami-b
[ "$(address umami-b)" = "${ADDRESS[one]}" ] || fail "umami-b has $(address umami-b), not ${ADDRESS[one]}: nothing to show"
echo "umami-b has ${ADDRESS[one]} $((SECONDS - left)) s after one left it; the routes still say one"
refused "an app that says the words of the one before it" 'starting or unavailable' psql_as umami-b postgres postgres postgres "SELECT who FROM mine"
from=$(now_ms)
(own umami-b && echo $(($(now_ms) - from)) >"$work/hands") &
sleep 3
unset "ADDRESS[one]"
routes two two-b umami vectors docs many one-b umami-b
wait "$!" || fail "umami-b was not let in"
echo "umami-b was served after $(cat "$work/hands") ms; its route came after 3 s"
refused "it says them again, with the new routes" 'password authentication failed' psql_as umami-b postgres postgres postgres "SELECT who FROM mine"
NOW="two two-b umami vectors docs many one-b umami-b"
for i in $NOW; do own "$i" || fail "$i does not read its own"; done
pass "7: at the address of an app that has gone, its words open nothing; the new owner waits for its route and reads its own"

# ---------------------------------------------------------------------------
say "8. extensions, settings and temporary files: what an app does itself, and what it may not"
# shellcheck disable=SC2016
created=$(as_app vectors 'CREATE EXTENSION btree_gin; CREATE EXTENSION btree_gist; CREATE EXTENSION cube;
  CREATE EXTENSION dict_int; CREATE EXTENSION fuzzystrmatch; CREATE EXTENSION hstore; CREATE EXTENSION intarray; CREATE EXTENSION isn;
  CREATE EXTENSION lo; CREATE EXTENSION ltree; CREATE EXTENSION seg; CREATE EXTENSION tablefunc; CREATE EXTENSION tcn;
  CREATE EXTENSION tsm_system_rows; CREATE EXTENSION tsm_system_time; CREATE EXTENSION unaccent; CREATE EXTENSION "uuid-ossp";
  CREATE EXTENSION citext; CREATE EXTENSION pg_trgm; CREATE EXTENSION pgcrypto;
  SELECT count(*) FROM pg_extension; SELECT uuid_generate_v4() IS NOT NULL AND unaccent($$é$$) = $$e$$ AND $$a=>1$$::hstore ? $$a$$' 2>&1) || fail "extensions: $created"
[ "$(tail -n2 <<<"$created" | xargs)" = "22 t" ] || fail "extensions: $created"
echo "vector by an app that has it not in its spec: $(as_app umami "CREATE EXTENSION vector; SELECT 'created'" 2>&1 | head -n1 || true)"
refused "pg_stat_statements" 'permission denied' as_app umami "CREATE EXTENSION pg_stat_statements"
refused "an extension that is not in the image" 'not available' as_app umami "CREATE EXTENSION plpython3u"
# A kept setting can be read by every app in the server; Postgres takes none from an app that it does not know.
refused "a secret as a setting" 'permission denied to set parameter' as_app umami "ALTER DATABASE ${NAME[umami]} SET \"app.jwt_secret\" = 'x'"
[ "$(as_app umami "SHOW temp_file_limit")" = 128MB ] || fail "temp_file_limit: $(as_app umami "SHOW temp_file_limit")"
# A row of it is 14 bytes there, so this is 160 MiB.
refused "more temporary files than that" 'temporary file size exceeds' as_app umami "SELECT count(*) FROM generate_series(1, 12000000)"
refused "a higher limit of its own" 'permission denied to set parameter' as_app umami "SET temp_file_limit = -1"
pass "8: 20 extensions by the app itself, vector by the agent, pg_stat_statements by nobody; no secret among the settings; 128 MiB of temporary files for a statement"

# ---------------------------------------------------------------------------
say "9. an app over its share of the disk stops writing, alone"
as_app many "CREATE TABLE much AS SELECT repeat(md5(i::text), 32) AS t FROM generate_series(1, 72000) i" || fail "72 MB of many"
LIMIT[many]=67108864
ON_DB[pg]=$(pg_json "$PG" "$PG_DB" "$PG_VOL" 4 "$APPS"); push db
over() { [ "$(inst db "$PG" | jq -r --arg n "${NAME[many]}" '.postgres.apps[]? | select(.name == $n) | .over_limit // false')" = "$1" ]; }
wait_for "many over its share" 60 over true
echo "many: $(inst db "$PG" | jq -c --arg n "${NAME[many]}" '.postgres.apps[] | select(.name == $n)')"
refused "a write of many" 'read-only transaction' as_app many "CREATE TABLE more AS SELECT 1"
own many || fail "many does not read any more"
for i in two umami vectors docs one-b; do as_app "$i" "CREATE TABLE more AS SELECT 1; DROP TABLE more" || fail "$i cannot write any more"; done
as_app many "BEGIN READ WRITE; DROP TABLE much; COMMIT" || fail "many cannot make room"
from=$SECONDS
wait_for "many under its share" 90 over false
as_app many "CREATE TABLE more AS SELECT 1; DROP TABLE more" || fail "many has room and cannot write"
echo "many writes again $((SECONDS - from)) s after it made room"
unset "LIMIT[many]"
ON_DB[pg]=$(pg_json "$PG" "$PG_DB" "$PG_VOL" 5 "$APPS"); push db
pass "9: with a share of 64 MiB one app read on and wrote no more, the others wrote; it made room itself and wrote again"

# ---------------------------------------------------------------------------
say "10. a restore of the instance brings all six back; a copy of it is checked"
op() { node_json "${NODE[db]}" | jq -c --arg id "$1" '.operation_results[$id] // (.last_report.operations[]? | select(.id == $id))'; }
finished() { [[ "$(op "$1" | jq -r .state)" =~ ^(succeeded|failed)$ ]]; }
run_op() { # number kind params
  put "nodes/${NODE[db]}/operations" "$(jq -cn --arg id "$(uuid 9 "$1")" --arg kind "$2" --argjson params "$3" '[{ id: $id, kind: $kind, params: $params }]')"
  wait_for "$2" 300 finished "$(uuid 9 "$1")"
  [ "$(op "$(uuid 9 "$1")" | jq -r .state)" = succeeded ] || fail "$2: $(op "$(uuid 9 "$1")")"
}
# The largest table of all, so that the checked copy counts it.
as_app umami "INSERT INTO mine SELECT 'umami' FROM generate_series(1, 99999)" || fail "rows"
run_op 1 postgres.backup "{\"instance_id\":\"$PG\"}"
as_app two "CREATE TABLE after_the_backup AS SELECT 7 AS n" || fail "a table after the backup"
wal=$(root_sql "$PG_VOL" main "SELECT pg_walfile_name(pg_switch_wal())")
archived() { [[ ! "$(root_sql "$PG_VOL" main "SELECT last_archived_wal FROM pg_stat_archiver")" < "$wal" ]]; }
wait_for "the WAL of it archived" 60 archived
from_backup=".spec.init = { mode: \"restore\", from_prefix: \"databases/$PG_DB/\", target: \"latest\" }"
ON_DB[pg2]=$(pg_json "$PG2" "$PG2_DB" "$PG2_VOL" 1 "$APPS" "$from_backup")
ON_NODE2[check]=$(pg_json "$CHECK" "$CHECK" "$CHECK_VOL" 1 "$APPS" "$from_backup | .spec.init.mode = \"verify\" | .spec.ingress_from = []")
push db; push node2
wait_for "the restored instance running" 300 state_is db "$PG2" running
wait_for "six databases ready in it" 60 all_ready "$PG2"
SERVED=$PG2
# shellcheck disable=SC2086
routes $NOW
unset "ON_DB[pg]"; push db
wait_for "the first instance gone" 60 gone db "$PG"
for i in two vectors docs many one-b; do own "$i" || fail "$i does not read its own after the restore"; done
[ "$(as_app umami "SELECT count(*) FROM mine")" = 100000 ] || fail "rows of umami"
[ "$(as_app two "SELECT n FROM after_the_backup")" = 7 ] || fail "what came after the backup"
checked() { [ -n "$(inst node2 "$CHECK" | jq -r '.postgres.verification.result // empty')" ]; }
wait_for "the copy checked" 300 checked
report=$(inst node2 "$CHECK" | jq -c .postgres.verification); echo "the copy: $report"
[ "$(jq -r .result <<<"$report")" = passed ] || fail "the check of the copy"
[ "$(jq -r --arg t "${NAME[umami]}.public.mine" '.rows[] | select(.table == $t) | .rows' <<<"$report")" = 100000 ] || fail "the copy's rows of umami"
pass "10: all six read their own in the restored instance, with what came after the backup; the checked copy counted the apps' tables"

# ---------------------------------------------------------------------------
say "11. an app leaves: locked and kept, then dropped by its name"
ON_DB[pg2]=$(pg_json "$PG2" "$PG2_DB" "$PG2_VOL" 2 "one two umami vectors docs" "$from_backup"); push db
locked() { [ "$(app_state "$PG2" many)" = locked ]; }
wait_for "many locked" 60 locked
refused "many" 'not permitted to log in|FATAL' as_app many "SELECT 1"
[ "$(root_sql "$PG2_VOL" "${NAME[many]}" "SELECT who FROM mine")" = many ] || fail "the data of many"
run_op 2 postgres.app_database.delete "{\"instance_id\":\"$PG2\",\"name\":\"${NAME[many]}\"}"
echo "deleted: $(op "$(uuid 9 2)" | jq -c .)"
[ "$(root_sql "$PG2_VOL" main "SELECT count(*) FROM pg_database WHERE datname = '${NAME[many]}'")" = 0 ] || fail "the database of many is still there"
dropped() { [ -z "$(app_state "$PG2" many)" ]; }
wait_for "many out of the report" 90 dropped
for i in two umami vectors docs one-b; do as_app "$i" "SELECT 1" >/dev/null || fail "$i after the deletion of many"; done
pass "11: many was locked with its data kept, then dropped by name; the others stayed"

# ---------------------------------------------------------------------------
say "12. no secret in a log or a report"
for n in db node2; do docker logs "oxarium-nodes-$n-1" >>"$work/logs" 2>&1; node_json "${NODE[$n]}" | jq -c .last_report >>"$work/logs"; done
router_log >"$work/router"
[ "$(grep -c 'a session rests' "$work/router")" -ge "$all" ] || fail "the log of the router is not whole"
cat "$work/router" >>"$work/logs"
for a in $APPS; do
  for secret in $(jq -r '.verifier, .client_key, .scram.stored_key, .scram.server_key' <<<"${ROLE_KEYS[$a]}") $(jq -r '.client_key, .scram.stored_key' <<<"${CLIENT_KEYS[$a]}"); do
    if grep -qF -- "$secret" "$work/logs"; then fail "a secret of $a is in a log or a report"; fi
  done
done
echo "router: $(jq -Rr 'fromjson? | [.level, .fields.message // .message] | join(" ")' "$work/router" | sort | uniq -c | sort -rn | head -12)"
pass "12: no verifier and no key in $(wc -c <"$work/logs") bytes of logs and reports, $(wc -l <"$work/router") lines of the router with them"
summary
