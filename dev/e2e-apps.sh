#!/usr/bin/env bash
# End-to-end test of app instances (iteration 4, "compute") on real
# containerd: two compute "servers", an edge "server" with a router
# stand-in, a fake control plane and a token-protected registry.
#
#   dev/e2e-apps.sh            build, run all steps, tear everything down
#   KEEP=1 dev/e2e-apps.sh     leave the fleet running afterwards
#   SKIP_BUILD=1 ...           reuse dev/.bin and the node/fakecp images
#   SLEEPERS=5 ROUNDS=4 ...    wake benchmark: SLEEPERS+1 instances x ROUNDS wakes
#
# Touches only: compose project and network `oxarium-apps-e2e`, its volumes,
# images `oxarium-apps-e2e/*` and `127.0.0.1:15790/*`, the container
# `oxarium-apps-e2e-static`, the directory dev/.apps-e2e. Host ports:
# 127.0.0.1:18791 (fake control plane admin) and 127.0.0.1:15790 (registry).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
P=oxarium-apps-e2e
export COMPOSE_PROJECT_NAME=$P
export APPS_IMAGE_PREFIX="${APPS_IMAGE_PREFIX:-$P}"
ADMIN="http://127.0.0.1:${APPS_FAKECP_ADMIN_PORT:-18791}"
PUSH="127.0.0.1:${APPS_REGISTRY_PORT:-15790}"
SERVER="https://fakecp:8443"
SLEEPERS="${SLEEPERS:-5}"
ROUNDS="${ROUNDS:-4}"
work="$here/.apps-e2e"
RESULTS=()

compose() { docker compose -f "$here/compose.apps.yaml" "$@"; }
teardown() {
  docker rm -f "$P-static" >/dev/null 2>&1 || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  for image in apps/demo:dev apps/router:dev apps/site:dev apps/builder:dev oxarium/static:1; do
    docker image rm "$PUSH/$image" >/dev/null 2>&1 || true
  done
  rm -rf "$work"
}
cleanup() {
  local code=$?
  if [ "${KEEP:-0}" = "1" ]; then
    echo "KEEP=1: fleet left running (docker compose -p $P -f dev/compose.apps.yaml down -v to remove)"
  else
    teardown
  fi
  exit "$code"
}
trap cleanup EXIT

say() { printf '\n=== %s\n' "$*"; }
pass() { echo "PASS: $*"; RESULTS+=("PASS  $*"); }
skip() { echo "SKIP: $*"; RESULTS+=("SKIP  $*"); }
summary() { printf '\n=== summary\n'; printf '%s\n' "${RESULTS[@]}"; }
fail() {
  echo "FAIL: $*" >&2
  RESULTS+=("FAIL  $*")
  summary
  for n in node1 node2 edge; do
    echo "--- $n agent log (tail)"
    docker logs --tail 25 "$P-$n-1" 2>&1 | cut -c1-600 || true
  done
  exit 1
}
# wait_for DESCRIPTION SECONDS COMMAND...
wait_for() {
  local what=$1 timeout=$2
  shift 2
  local end=$((SECONDS + timeout))
  until "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -ge "$end" ] && fail "timed out ($timeout s) waiting for: $what"
    sleep 1
  done
}
must_fail() { # description command... (the command must fail)
  local what=$1
  shift
  if "$@" >/dev/null 2>&1; then fail "$what: succeeded, must be refused"; fi
  echo "  refused as expected: $what"
}
pctl() { # percentile list... (nearest rank)
  local p=$1
  shift
  printf '%s\n' "$@" | sort -n | awk -v p="$p" '{ a[NR] = $1 } END { i = int((p / 100) * NR + 0.999999); if (i < 1) i = 1; print a[i] }'
}
api() { curl -fsS "$@"; }
nx() { local n=$1; shift; docker exec "$P-$n-1" "$@"; }
uuid() { printf '0193e4e4-%04x-7000-8000-%012x' "$1" "$2"; }
fleet_ip() { docker inspect -f "{{(index .NetworkSettings.Networks \"$P\").IPAddress}}" "$P-$1-1"; }
node_id() { api "$ADMIN/admin/nodes" | jq -r --arg h "$1" '.[] | select(.hostname == $h) | .id'; }
node_json() { api "$ADMIN/admin/nodes/$1"; }
inst() { node_json "$1" | jq -c --arg id "$2" '.last_report.instances[]? | select(.id == $id)'; }
field() { inst "$1" "$2" | jq -r "$3"; }
state_is() { [ "$(field "$1" "$2" .state)" = "$3" ]; }
gen_state_is() { [ "$(field "$1" "$2" '"\(.generation) \(.state)"')" = "$3 $4" ]; }
op_json() { node_json "$1" | jq -c --arg id "$2" '.operation_results[$id] // (.last_report.operations[]? | select(.id == $id))'; }
op_done() { [ "$(op_json "$1" "$2" | jq -r .state)" = "$3" ]; }
put_instances() { api -X PUT -H 'content-type: application/json' -d "$2" "$ADMIN/admin/nodes/$1/instances" >/dev/null; }
put_operations() { api -X PUT -H 'content-type: application/json' -d "$2" "$ADMIN/admin/nodes/$1/operations" >/dev/null; }
new_token() { api -X POST -H 'content-type: application/json' -d "{\"pool\":\"$1\"}" "$ADMIN/admin/tokens" | jq -r .token; }
push() { # node-id name-of-an-associative-array (id -> instance JSON)
  local -n set=$2
  if [ "${#set[@]}" -eq 0 ]; then put_instances "$1" '[]'; else put_instances "$1" "$(printf '%s\n' "${set[@]}" | jq -cs .)"; fi
}
# The container of an instance (its id carries the generation that created it).
cid_of() { nx "$1" ctr -n oxarium containers ls -q 2>/dev/null | grep "^i-$2-g" | tail -n1; }
# PID of the instance's running task (empty if none).
pid_of() {
  local cid
  cid=$(cid_of "$1" "$2") || return 0
  [ -n "$cid" ] || return 0
  nx "$1" ctr -n oxarium tasks ls 2>/dev/null | awk -v c="$cid" '$1 == c && $3 == "RUNNING" { print $2 }'
}
has_pid() { [ -n "$(pid_of "$1" "$2")" ]; }
no_pid() { [ -z "$(pid_of "$1" "$2")" ]; }
# In the instance's network namespace, with the node's tools.
in_net() { local n=$1 pid=$2; shift 2; nx "$n" nsenter -t "$pid" -n "$@"; }
# In all of the instance's namespaces: the container's own files and tools.
in_ct() { local n=$1 pid=$2; shift 2; nx "$n" nsenter -t "$pid" -a "$@"; }
tcp_from_instance() { in_net "$1" "$2" timeout 3 bash -c "exec 3<>/dev/tcp/$3/$4"; }
tcp_from_node() { nx "$1" timeout 3 bash -c "exec 3<>/dev/tcp/$2/$3"; }
http_code() { nx "$1" curl -s -m 5 -o /dev/null -w '%{http_code}' "${@:2}"; }
# Log lines of an instance that reached storage (decoded chunks), and the live tail.
log_lines() { api "$ADMIN/admin/logs/lines/$1"; }
has_line() { log_lines "$1" | jq -e --arg s "$2" --arg l "$3" 'any(.[]; .stream == $s and (.line | startswith($l)))' >/dev/null; }
tail_lines() { api "$ADMIN/admin/logs/tail" | jq -c --arg id "$1" '[.[] | select(.instance_id == $id)]'; }
put_tails() { api -X PUT -H 'content-type: application/json' -d "$2" "$ADMIN/admin/nodes/$1/log-tails" >/dev/null; }
storage() { api -X POST -H 'content-type: application/json' -d "{\"available\":$1}" "$ADMIN/admin/logs/storage"; }
log_count() { docker logs "$P-$1-1" 2>&1 | grep -F "$2" | grep -cF "$3" || true; }
b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
# A pull token for one repository, as the platform registry accepts it.
pull_token() { # repository [ttl seconds]
  local now hdr claims sig
  now=$(date +%s)
  hdr=$(printf '{"alg":"RS256","typ":"JWT","kid":"apps-e2e"}' | b64url)
  claims=$(jq -cn --arg repo "$1" --argjson now "$now" --argjson ttl "${2:-3600}" \
    '{ iss: "oxarium-apps-e2e", sub: "node", aud: "oxarium-registry", iat: $now, nbf: ($now - 30), exp: ($now + $ttl),
       jti: "e2e-\($now)-\($repo)", access: [ { type: "repository", name: $repo, actions: ["pull"] } ] }' | b64url)
  sig=$(printf '%s.%s' "$hdr" "$claims" | openssl dgst -sha256 -sign "$work/issuer.key" -binary | b64url)
  printf '%s.%s.%s' "$hdr" "$claims" "$sig"
}
digest_of() { # repository tag
  curl -fsSI -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    "http://$PUSH/v2/$1/manifests/$2" | tr -d '\r' | awk 'tolower($1) == "docker-content-digest:" { print $2 }'
}

SECRET="postgres://app:$(head -c 32 /dev/urandom | base64 | tr -d '/+=\n' | head -c 24)@db.oxarium.internal/app"
A=$(uuid 1 1); B=$(uuid 1 2); C=$(uuid 1 3); W=$(uuid 1 4); R=$(uuid 1 5); T=$(uuid 1 6)
K1=$(uuid 2 1); K2=$(uuid 2 2); K3=$(uuid 2 3)
O1=$(uuid 3 1); O2=$(uuid 3 2); X1=$(uuid 3 3); X2=$(uuid 3 4)
L1=$(uuid 6 1); L2=$(uuid 6 2); G1=$(uuid 7 1); G2=$(uuid 7 2)
BOK=$(uuid 9 1); BFAIL=$(uuid 9 2); BOOM=$(uuid 9 3); BTIME=$(uuid 9 4); BDISK=$(uuid 9 5)
M1=$(uuid 4 1); M2=$(uuid 4 2)
declare -A ON1=() ON2=() ONEDGE=()

# An app instance of the test image; $5 is a jq filter applied to it.
app_json() { # id generation image token [filter]
  jq -cn --arg id "$1" --argjson gen "$2" --arg image "$3" --arg token "$4" --arg secret "$SECRET" --arg router "$OVEDGE" \
    '{ id: $id, workload_id: "0193e4e4-ffff-7000-8000-000000000001", generation: $gen, kind: "container",
       desired_state: "running",
       spec: { image: $image, image_pull: { registry: "regauth:5000", token: $token }, sandbox: "runc",
               command: null, args: null, env: { PORT: "8080", OXARIUM_SERVICE: "web" },
               secret_env: { DATABASE_URL: $secret },
               resources: { cpu_millis: 100, memory_bytes: 33554432 },
               ports: [ { name: "http", container_port: 8080, protocol: "tcp" } ],
               health: { http_path: "/healthz", port: 8080, interval_s: 5, timeout_s: 2, failure_threshold: 3,
                         start_timeout_s: 30 },
               restart: "always", stop_grace_s: 5, sleep_after_s: null,
               service: { id: "0193e4e4-ffff-7000-8000-000000000002",
                          environment_id: "0193e4e4-ffff-7000-8000-000000000003",
                          deployment_id: "0193e4e4-ffff-7000-8000-000000000004", kind: "web" },
               isolation: { group: "env-a", ingress_from: [($router + "/32")], egress_routers: [$router] },
               hosts: { "api.internal": $router, "db.oxarium.internal": $router },
               schedule: null } } | '"${5:-.}"
}
# A `build` instance of the stand-in builder image: mode [jq filter].
BUILD_PUSH_TOKEN="push-$(head -c 18 /dev/urandom | base64 | tr -d '/+=\n')"
BUILD_SOURCE_SIG="src-$(head -c 18 /dev/urandom | base64 | tr -d '/+=\n')"
build_json() { # id mode [filter]
  jq -cn --arg id "$1" --arg mode "$2" --arg image "$BUILDER" --arg token "$BUILD_PUSH_TOKEN" --arg sig "$BUILD_SOURCE_SIG" \
    '{ id: $id, generation: 1, kind: "build", desired_state: "running",
       spec: { image: $image, deployment_id: "0193e4e4-ffff-7000-8000-000000000004",
               source: { type: "archive", url: ("http://fakecp:8491/source.tar.zst?sig=" + $sig), sha256: ("0" * 64) },
               services: [ { name: "web", root: ".", builder: "auto", dockerfile: null, build: null, start: null,
                             output: null, port: 8080, repository: "regauth:5000/apps/built" } ],
               build_env: { E2E_MODE: $mode },
               push: { registry: "regauth:5000", repository_prefix: "regauth:5000/apps", username: "oxa-build", token: $token },
               cache: true, static_base: null, artifacts_url: ("http://fakecp:8491/artifacts?sig=" + $sig),
               max_image_bytes: 1073741824,
               resources: { cpu_millis: 500, memory_bytes: 100663296, disk_bytes: 67108864, pids: 128 },
               weights: { cpu: 10, io: 10 }, timeout_s: 600 } } | '"${3:-.}"
}
build_of() { inst "$1" "$2" | jq -c .build; }
build_failed_with() { [ "$(inst "$1" "$2" | jq -r '"\(.state) \(.build.failure)"')" = "stopped $3" ]; }
# No port, no health check, a shell command: workers, one-offs, cron jobs.
job() { printf '.spec.ports = [] | .spec.health = null | .spec.service.kind = "worker" | .spec.command = ["sh", "-c", %s]' "$(jq -cn --arg s "$1" '$s')"; }

# ---------------------------------------------------------------------------
say "build, start, join"
if [ "${SKIP_BUILD:-0}" != "1" ]; then IMAGE_PREFIX="$APPS_IMAGE_PREFIX" "$here/build.sh"; fi
teardown
mkdir -p "$work"
openssl genrsa -out "$work/issuer.key" 2048 2>/dev/null
modulus=$(openssl rsa -in "$work/issuer.key" -noout -modulus | cut -d= -f2)
jq -cn --arg n "$(printf '%b' "$(sed 's/../\\x&/g' <<<"$modulus")" | b64url)" \
  '{ keys: [ { kty: "RSA", alg: "RS256", use: "sig", kid: "apps-e2e", n: $n, e: "AQAB" } ] }' >"$work/jwks.json"
chmod 644 "$work/jwks.json"
compose up -d
wait_for "fake control plane" 60 api "$ADMIN/admin/ca"
wait_for "registry" 60 curl -fsS "http://$PUSH/v2/"
PIN=$(api "$ADMIN/admin/ca" | jq -r .pin)
NODES="node1 node2 edge"
for n in $NODES; do wait_for "containerd on $n" 90 nx "$n" ctr version; done
for n in $NODES; do
  case $n in edge) pool=edge ;; *) pool=compute ;; esac
  docker exec -e OXARIUM_NODE_JOIN_TOKEN="$(new_token "$pool")" "$P-$n-1" \
    oxarium-node join --server "$SERVER" --ca-pin "$PIN" --advertise-address "$(fleet_ip "$n")" >/dev/null \
    || fail "$n join"
done
wait_for "3 nodes ready" 90 bash -c "[ \$(curl -fsS $ADMIN/admin/nodes | jq '[.[] | select(.status == \"ready\")] | length') -eq 3 ]"
N1=$(node_id node1); N2=$(node_id node2); NEDGE=$(node_id edge)
for n in $NODES; do
  wait_for "$n WireGuard peers" 90 bash -c "[ \$(docker exec $P-$n-1 wg show oxarium0 peers | wc -l) -eq 2 ]"
done
ov() { node_json "$1" | jq -r .overlay_address; }
OV1=$(ov "$N1"); OV2=$(ov "$N2"); OVEDGE=$(ov "$NEDGE")
wait_for "overlay ping edge -> node1" 60 nx edge ping -c1 -W2 "$OV1"
echo "overlay: node1=$OV1 node2=$OV2 edge=$OVEDGE"

# Images: the static base, the test app on busybox, the router stand-in
# (the same server as root, for port 80), a static site on the base.
"$root/images/static/build.sh" "$PUSH" >/dev/null
ctx=$(mktemp -d)
cp "$here/.bin/oxarium-static" "$ctx/" && cp -r "$here/apps/app/srv" "$here/apps/app/Dockerfile" "$ctx/"
docker build -q --pull=false -t "$PUSH/apps/demo:dev" "$ctx" >/dev/null
docker build -q --pull=false --build-arg USER_ID=0 -t "$PUSH/apps/router:dev" "$ctx" >/dev/null
rm -rf "$ctx"
docker build -q --pull=false --build-arg STATIC_BASE="$PUSH/oxarium/static:1" -t "$PUSH/apps/site:dev" "$here/apps/site" >/dev/null
docker build -q --pull=false -t "$PUSH/apps/builder:dev" "$here/apps/builder-standin" >/dev/null
for image in apps/demo:dev apps/router:dev apps/site:dev apps/builder:dev; do docker push -q "$PUSH/$image" >/dev/null; done
DEMO_DIGEST=$(digest_of apps/demo dev); SITE_DIGEST=$(digest_of apps/site dev); ROUTER_DIGEST=$(digest_of apps/router dev)
BUILDER_DIGEST=$(digest_of apps/builder dev)
[ -n "$DEMO_DIGEST" ] && [ -n "$SITE_DIGEST" ] && [ -n "$ROUTER_DIGEST" ] && [ -n "$BUILDER_DIGEST" ] || fail "image digests"
BUILDER="registry:5000/apps/builder@$BUILDER_DIGEST"
DEMO="regauth:5000/apps/demo@$DEMO_DIGEST"
SITE="regauth:5000/apps/site@$SITE_DIGEST"
ROUTER="registry:5000/apps/router@$ROUTER_DIGEST"
DEMO_TOKEN=$(pull_token apps/demo); SITE_TOKEN=$(pull_token apps/site)
size_of() { docker image inspect -f '{{.Size}}' "$1"; }
STATIC_IMAGE_BYTES=$(size_of "$PUSH/oxarium/static:1"); STATIC_BIN_BYTES=$(stat -c %s "$here/.bin/oxarium-static")
echo "images: demo $DEMO_DIGEST, site $SITE_DIGEST; oxarium-static image $STATIC_IMAGE_BYTES bytes (binary $STATIC_BIN_BYTES)"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://$(fleet_ip regauth):5000/v2/apps/demo/manifests/dev")" = 401 ] \
  || fail "the node-facing registry serves a manifest without a token"
pass "setup: 3 nodes joined (2 compute, 1 edge), mesh up; images pushed; node-facing registry answers 401 without a token"

# Cron instances start now; the control plane keeps the runs they report
# while the other steps run.
ON2[$K1]=$(app_json "$K1" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'echo cron run; exit 0') | .spec.schedule = { cron: \"* * * * *\", timeout_s: 30 } | .spec.service.kind = \"cron\"")
ON2[$K2]=$(app_json "$K2" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'sleep 75') | .spec.schedule = { cron: \"* * * * *\", timeout_s: 300 } | .spec.service.kind = \"cron\"")
ON2[$K3]=$(app_json "$K3" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'sleep 600') | .spec.schedule = { cron: \"* * * * *\", timeout_s: 5 } | .spec.service.kind = \"cron\"")
push "$N2" ON2
CRON_FROM=$SECONDS

# ---------------------------------------------------------------------------
say "1. an app starts: token pull, health, secret_env, hosts; a wrong token fails without leaking"
ONEDGE[$R]=$(jq -cn --arg id "$R" --arg image "$ROUTER" '{ id: $id, generation: 1, kind: "container", desired_state: "running",
  spec: { image: $image, command: null, args: null, env: { PORT: "80" }, resources: { cpu_millis: 100, memory_bytes: 33554432 },
          ports: [], sandbox: "runc", health: null, identity: "http-router", network: "host",
          host_ports: [ { port: 80, interface: "overlay" } ] } }')
push "$NEDGE" ONEDGE
t0=$(date +%s.%N)
ON1[$A]=$(app_json "$A" 1 "$DEMO" "$DEMO_TOKEN")
# A token for another repository, for an image that is not on the node yet.
WRONG_TOKEN=$(pull_token apps/other)
ON1[$W]=$(app_json "$W" 1 "$SITE" "$WRONG_TOKEN" '.spec.env.OXARIUM_SERVICE = "wrong-token"')
push "$N1" ON1
wait_for "router stand-in running on edge" 240 state_is "$NEDGE" "$R" running
wait_for "app A running" 240 state_is "$N1" "$A" running
wait_for "app A healthy" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq -r --arg id $A '.last_report.instances[] | select(.id == \$id) | .healthy')\" = true ]"
create_s=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')
AADDR=$(field "$N1" "$A" .address); APID=$(pid_of node1 "$A"); ACID=$(cid_of node1 "$A")
echo "A: $AADDR, task pid $APID, container $ACID, running and healthy ${create_s}s after it was listed (first pull)"
[ -n "$APID" ] || fail "A has no running task"
environ=$(nx node1 sh -c "tr '\\0' '\\n' < /proc/$APID/environ")
grep -qxF "DATABASE_URL=$SECRET" <<<"$environ" || fail "secret_env did not reach the process"
grep -qx "PORT=8080" <<<"$environ" || fail "env did not reach the process"
[ "$(nx node1 awk '/^Uid:/ {print $2}' "/proc/$APID/status")" = 65532 ] || fail "the app does not run as the image's user"
echo "A capabilities (uid 65532): $(nx node1 awk '/^Cap(Eff|Prm|Bnd):/ {printf "%s %s  ", $1, $2}' "/proc/$APID/status")"
hosts=$(in_ct node1 "$APID" cat /etc/hosts)
grep -q "^$OVEDGE[[:space:]]api.internal" <<<"$hosts" || fail "hosts file lacks api.internal: $hosts"
# The name resolves in the instance and the router behind it answers on 80.
in_ct node1 "$APID" wget -q -T 5 -O - http://api.internal/healthz | grep -qx ok || fail "http://api.internal/ from the instance"
[ "$(http_code node1 "http://$AADDR:8080/healthz")" = 200 ] || fail "the node cannot reach its instance"
wait_for "usage numbers of A" 40 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq -r --arg id $A '.last_report.instances[] | select(.id == \$id) | .app.memory_bytes')\" -gt 0 ]"
jq -e '.app | (.memory_bytes > 0) and (.connections >= 0) and (.last_exit == null) and (.last_active_at != null) and (has("runs") | not)' <<<"$(inst "$N1" "$A")" >/dev/null \
  || fail "app block of A: $(inst "$N1" "$A")"
wait_for "wrong-token instance failed" 120 state_is "$N1" "$W" failed
wmsg=$(field "$N1" "$W" .message)
echo "wrong token: $(cut -c1-160 <<<"$wmsg")"
grep -q "^image_pull_failed" <<<"$wmsg" || fail "wrong token: unexpected message"
grep -qF "$WRONG_TOKEN" <<<"$wmsg" && fail "the pull token is in the error message"
[ -z "$(cid_of node1 "$W")" ] || fail "an instance without its image has a container"
unset "ON1[$W]"
push "$N1" ON1
SAN=$(nx edge cat "/run/oxarium-node/identity/$R/cert.pem" | openssl x509 -noout -ext subjectAltName | tail -n1 | tr -d ' ')
[ "$SAN" = "URI:urn:oxarium:service:http-router:$R" ] || fail "router certificate SAN $SAN"
pass "1: A pulled with its token, healthy after ${create_s}s; secret_env and env in the process (uid 65532); api.internal resolves and answers; app block reported; wrong token -> image_pull_failed (no token in the message)"

# ---------------------------------------------------------------------------
say "2. isolation: who reaches the instance, what the instance reaches"
ON1[$B]=$(app_json "$B" 1 "$DEMO" "$DEMO_TOKEN" '.spec.isolation.group = "env-b"')
ON2[$C]=$(app_json "$C" 1 "$DEMO" "$DEMO_TOKEN")
push "$N1" ON1
push "$N2" ON2
wait_for "app B running" 120 state_is "$N1" "$B" running
wait_for "app C running on node2" 240 state_is "$N2" "$C" running
BADDR=$(field "$N1" "$B" .address); BPID=$(pid_of node1 "$B")
CADDR=$(field "$N2" "$C" .address); CPID=$(pid_of node2 "$C")
echo "B (env-b, node1) $BADDR; C (env-a, node2) $CADDR"
# Inbound.
[ "$(http_code edge "http://$AADDR:8080/healthz")" = 200 ] || fail "the router (ingress_from) cannot reach A"
[ "$(http_code node1 "http://$AADDR:8080/healthz")" = 200 ] || fail "the node itself cannot reach A"
must_fail "B (other group, same node) -> A" tcp_from_instance node1 "$BPID" "$AADDR" 8080
must_fail "A -> B (other group, same node)" tcp_from_instance node1 "$APID" "$BADDR" 8080
must_fail "C (same group, other node) -> A directly" tcp_from_instance node2 "$CPID" "$AADDR" 8080
must_fail "node2 (not a router) -> A" tcp_from_node node2 "$AADDR" 8080
must_fail "edge -> A on a port it does not publish" tcp_from_node edge "$AADDR" 9090
# Outbound.
in_net node1 "$APID" curl -fsS -m 5 "http://$OVEDGE:80/healthz" | grep -qx ok || fail "A -> router on 80"
must_fail "A -> router on another port (wake API)" tcp_from_instance node1 "$APID" "$OVEDGE" 8491
must_fail "A -> another node's overlay address" tcp_from_instance node1 "$APID" "$OV2" 8491
must_fail "A -> its own node's overlay address" tcp_from_instance node1 "$APID" "$OV1" 8491
must_fail "A -> an instance on another node" tcp_from_instance node1 "$APID" "$CADDR" 8080
# A metadata service stand-in on the node: reachable from the node, not from the instance.
docker cp -q "$here/.bin/oxarium-static" "$P-node1-1:/usr/local/bin/oxarium-static"
nx node1 ip addr add 169.254.169.254/32 dev lo
docker exec -d -e PORT=80 -e OXARIUM_STATIC_ROOT=/etc/oxarium-node "$P-node1-1" /usr/local/bin/oxarium-static
wait_for "metadata stand-in" 20 tcp_from_node node1 169.254.169.254 80
must_fail "A -> 169.254.169.254" tcp_from_instance node1 "$APID" 169.254.169.254 80
must_fail "A -> 169.254.1.1" tcp_from_instance node1 "$APID" 169.254.1.1 80
# Addresses outside the fleet are reached through masquerade (here: another container of the network).
tcp_from_instance node1 "$APID" "$(fleet_ip fakecp)" 8443 || fail "A -> an address outside the fleet"
if nx node1 getent hosts example.com >/dev/null 2>&1; then
  in_ct node1 "$APID" nslookup example.com >/dev/null 2>&1 || fail "A cannot resolve a public name"
  dns="public DNS resolves"
else
  dns="DNS not checked (this host resolves no public names)"
fi
ll=$(nx node1 ip -6 -o addr show dev oxarium-br0 scope link 2>/dev/null | awk '{ sub("/.*", "", $4); print $4 }' | head -n1)
if [ -n "$ll" ]; then
  must_fail "A -> fe80::/10 (the bridge's link-local address)" in_net node1 "$APID" ping -6 -c1 -W2 "$ll%eth0"
  ipv6="fe80::/10 dropped"
else
  ipv6="no IPv6 link-local address on the bridge"
fi
pass "2: A reached from the router and its node only (not from B, C, node2); A reaches the router on 80 and outside addresses, not overlay/instance ranges, other router ports or 169.254.0.0/16; $dns; $ipv6"

# ---------------------------------------------------------------------------
say "3. sleep after idle, wake API (http-router certificate), coalescing, $(( (SLEEPERS + 1) * ROUNDS )) timed wakes"
unset "ON1[$B]"
SLEEPER_IDS=("$A")
ON1[$A]=$(app_json "$A" 2 "$DEMO" "$DEMO_TOKEN" '.spec.sleep_after_s = 10')
for i in $(seq 1 "$SLEEPERS"); do
  id=$(uuid 5 "$i"); SLEEPER_IDS+=("$id")
  ON1[$id]=$(app_json "$id" 1 "$DEMO" "$DEMO_TOKEN" '.spec.sleep_after_s = 10')
done
# A client holds a connection (A has been idle for longer than the
# sleep_after_s it is about to get): A stays awake and reports it.
nx edge bash -c "exec 3<>/dev/tcp/$AADDR/8080; for i in 1 2 3 4 5 6 7; do printf 'GET /healthz HTTP/1.1\r\nHost: a\r\n\r\n' >&3; sleep 9; done" &
HOLD=$!
wait_for "A reports an open connection" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq -r --arg id $A '.last_report.instances[] | select(.id == \$id) | .app.connections')\" -ge 1 ]"
push "$N1" ON1
# sleep_after_s converges in place: generation 2, the same task.
wait_for "A at generation 2" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq -r --arg id $A '.last_report.instances[] | select(.id == \$id) | .generation')\" = 2 ]"
[ "$(pid_of node1 "$A")" = "$APID" ] || fail "A was restarted for a sleep_after_s change"
nx node1 grep -F "$ACID/rootfs" /proc/mounts | grep -q volatile || fail "the writable layer of A is not mounted volatile"
sleep 12
state_is "$N1" "$A" running || fail "A slept while a client was connected"
all_sleeping() { for id in "${SLEEPER_IDS[@]}"; do state_is "$N1" "$id" sleeping || return 1; done; }
wait_for "the idle sleepers asleep (their health probes do not count as clients)" 180 state_is "$N1" "$(uuid 5 1)" sleeping
wait "$HOLD" || true
wait_for "all $((SLEEPERS + 1)) instances asleep" 180 all_sleeping
no_pid node1 "$A" || fail "sleeping A still has a running task"
[ "$(cid_of node1 "$A")" = "$ACID" ] || fail "sleeping A lost its container"
[ "$(field "$N1" "$A" .address)" = "$AADDR" ] || fail "sleeping A lost its address"
nx node1 ctr -n oxarium images ls -q | grep -qF "$DEMO" || fail "the image of a sleeping instance is gone"
must_fail "sleeping A accepts connections" tcp_from_node edge "$AADDR" 8080
jq -e '.healthy == null and .started_at == null and .app.connections == 0 and .app.last_active_at != null' <<<"$(inst "$N1" "$A")" >/dev/null \
  || fail "report of sleeping A: $(inst "$N1" "$A")"

ROUTER_CERT="/run/oxarium-node/identity/$R"
mint() { api -X POST -H 'content-type: application/json' -d "{\"identity\":\"$1\",\"instance_id\":\"$2\"}" "$ADMIN/admin/service-certificates"; }
install_cert() { # dir json
  nx edge mkdir -p "$1"
  jq -r .certificate_pem <<<"$2" | docker exec -i "$P-edge-1" sh -c "cat > $1/cert.pem"
  jq -r .key_pem <<<"$2" | docker exec -i "$P-edge-1" sh -c "umask 077; cat > $1/key.pem"
}
install_cert /tmp/dbrouter "$(mint db-router "$(uuid 9 1)")"
install_cert /tmp/registry "$(mint registry "$(uuid 9 2)")"
wake() { # cert-dir overlay-address id -> "<http code> <curl seconds> <body>"
  nx edge curl -sk -m 20 --tlsv1.3 --cert "$1/cert.pem" --key "$1/key.pem" -X POST -H 'content-type: application/json' \
    -d '{}' -w ' %{http_code} %{time_total}' "https://$2:8491/node/v1/instances/$3/wake" \
    | awk '{ code = $(NF-1); t = $NF; $NF = ""; $(NF-1) = ""; print code, t, $0 }'
}
r=$(wake /tmp/dbrouter "$OV1" "$A"); echo "db-router certificate: $r"
[ "${r%% *}" = 403 ] || fail "a db-router certificate must not wake a container"
r=$(wake /tmp/registry "$OV1" "$A"); echo "registry certificate: $r"
[ "${r%% *}" = 403 ] || fail "another service certificate must not wake a container"
if nx edge curl -sk -m 5 -X POST "https://$OV1:8491/node/v1/instances/$A/wake" >/dev/null 2>&1; then fail "a client without a certificate was served"; fi
state_is "$N1" "$A" sleeping || fail "A woke for a refused request"
r=$(wake "$ROUTER_CERT" "$OV1" "$(uuid 9 3)"); echo "unknown instance: $r"
[ "${r%% *}" = 404 ] || fail "unknown instance must be 404"

# Five concurrent wakes: one start, five answers; the instance serves at once.
starts_before=$(log_count node1 '"app instance started"' "$A")
wakes=$(mktemp -d)
for i in 1 2 3 4 5; do wake "$ROUTER_CERT" "$OV1" "$A" >"$wakes/$i" & done
for i in 1 2 3 4 5; do wait -n || true; done
for i in 1 2 3 4 5; do
  r=$(cat "$wakes/$i"); echo "  concurrent wake $i: $r"
  [ "${r%% *}" = 200 ] || fail "concurrent wake $i: $r"
  jq -e --arg a "$AADDR" '.address == $a and .port == 8080' <<<"${r#* * }" >/dev/null || fail "wake response $r"
done
rm -rf "$wakes"
[ "$(http_code edge "http://$AADDR:8080/healthz")" = 200 ] || fail "A does not serve right after the wake"
starts_after=$(log_count node1 '"app instance started"' "$A")
[ $((starts_after - starts_before)) = 1 ] || fail "concurrent wakes started A $((starts_after - starts_before)) times"
r=$(wake "$ROUTER_CERT" "$OV1" "$A"); echo "already running: $r"
jq -e '.woke == false' <<<"${r#* * }" >/dev/null || fail "wake of a running instance must say woke=false"
[ "$(field "$N1" "$A" .restarts)" = 0 ] || fail "a wake was counted as a restart"
pass "3a: idle instances slept (task gone, container, address and image kept, port closed); a held connection kept A awake; 403 for db-router and registry certificates, no certificate refused, 404 unknown; 5 concurrent wakes -> one start, 200 {address, port 8080}; then woke=false"

agent_ms=(); client_ms=()
for round in $(seq 1 "$ROUNDS"); do
  wait_for "round $round: all asleep" 240 all_sleeping
  for id in "${SLEEPER_IDS[@]}"; do
    r=$(wake "$ROUTER_CERT" "$OV1" "$id")
    [ "${r%% *}" = 200 ] || fail "wake of $id in round $round: $r"
    body=${r#* * }
    jq -e '.woke == true' <<<"$body" >/dev/null || fail "round $round: $id was not asleep: $r"
    agent_ms+=("$(jq -r .duration_ms <<<"$body")")
    client_ms+=("$(awk '{ printf "%d", $2 * 1000 }' <<<"$r")")
  done
  echo "  round $round: agent ms ${agent_ms[*]: -$((SLEEPERS + 1))}"
done
WAKES=${#agent_ms[@]}
WAKE_P50=$(pctl 50 "${agent_ms[@]}"); WAKE_P95=$(pctl 95 "${agent_ms[@]}"); WAKE_MAX=$(pctl 100 "${agent_ms[@]}")
CLI_P50=$(pctl 50 "${client_ms[@]}"); CLI_P95=$(pctl 95 "${client_ms[@]}"); CLI_MAX=$(pctl 100 "${client_ms[@]}")
echo "wake over $WAKES wakes: agent duration_ms p50 $WAKE_P50 p95 $WAKE_P95 max $WAKE_MAX; at the wake API (TLS handshake included) p50 $CLI_P50 p95 $CLI_P95 max $CLI_MAX ms"
echo "host pressure: cpu $(head -n1 /proc/pressure/cpu), io $(head -n1 /proc/pressure/io)"
[ "$WAKES" -ge 20 ] || fail "only $WAKES wakes measured"
[ "$CLI_P95" -le 3000 ] || fail "wake p95 ${CLI_P95} ms at the wake API is above the 3 s target"
pass "3b: $WAKES wakes of sleeping apps: p50 ${CLI_P50} ms, p95 ${CLI_P95} ms at the wake API (agent duration_ms p50 ${WAKE_P50}, p95 ${WAKE_P95}, max ${WAKE_MAX})"
STOP_MS=$(docker logs "$P-node1-1" 2>&1 | grep -F '"app instance is asleep"' | jq -r .stop_ms | sort -n | tr '\n' ' ')
echo "time to stop an instance for sleep, ms: $STOP_MS"
STOP_MAX=$(pctl 100 $STOP_MS)
for id in "${SLEEPER_IDS[@]:1}"; do unset "ON1[$id]"; done
push "$N1" ON1

# A node that went down with A's writable layer mounted: the kernel's mark
# is left in the work directory. A wakes on an empty layer.
wait_for "A asleep again" 120 state_is "$N1" "$A" sleeping
layer_work=$(nx node1 ctr -n oxarium snapshots mounts /mnt "$ACID" | tr ', ' '\n\n' | sed -n 's/^workdir=//p' | head -n1)
[ -n "$layer_work" ] || fail "cannot find the work directory of A's layer"
nx node1 mkdir -p "$layer_work/work/incompat/volatile"
# Replacing the layer is disk work (a snapshot removed and prepared): on a
# busy disk the first call may time out, and the next one finds A started.
for try in 1 2 3 4 5 6; do
  r=$(wake "$ROUTER_CERT" "$OV1" "$A"); echo "wake on a layer left mounted at a crash (call $try): $r"
  [ "${r%% *}" = 503 ] || break
done
[ "${r%% *}" = 200 ] || fail "A does not wake after an unclean shutdown: $r"
[ "$(log_count node1 'writable layer was not unmounted cleanly' "$ACID")" = 1 ] || fail "the stale layer of A was not replaced"
[ "$(http_code edge "http://$AADDR:8080/healthz")" = 200 ] || fail "A does not serve on its new layer"
pass "3c: writable layers are mounted volatile (slowest stop for sleep ${STOP_MAX} ms); a layer left mounted at a crash is replaced and the instance wakes"

# ---------------------------------------------------------------------------
say "4. memory pressure: a wake puts the instance idle longest to sleep first"
ON2[$M1]=$(app_json "$M1" 1 "$DEMO" "$DEMO_TOKEN" '.spec.sleep_after_s = 3600')
ON2[$M2]=$(app_json "$M2" 1 "$DEMO" "$DEMO_TOKEN" '.spec.sleep_after_s = 10')
push "$N2" ON2
wait_for "M1 running" 120 state_is "$N2" "$M1" running
wait_for "M2 asleep" 180 state_is "$N2" "$M2" sleeping
state_is "$N2" "$M1" running || fail "M1 (sleep_after_s 3600) is not running"
state_is "$N2" "$C" running || fail "C is not running"
r=$(wake "$ROUTER_CERT" "$OV2" "$M2"); echo "wake of M2 with memory short: $r"
[ "${r%% *}" = 200 ] || fail "wake under memory pressure: $r"
wait_for "idle M1 put to sleep" 30 state_is "$N2" "$M1" sleeping
state_is "$N2" "$C" running || fail "an instance that never sleeps was stopped"
docker logs "$P-node2-1" 2>&1 | grep -F "putting the longest-idle instance to sleep" | grep -qF "$M1" || fail "no memory-pressure decision in the log"
pass "4: memory short during the wake of M2 -> idle M1 (sleep_after_s 3600) slept at once, C (never sleeps) kept running; the wake answered 200"
unset "ON2[$M1]" "ON2[$M2]"

# ---------------------------------------------------------------------------
say "5. restart: never reports the exit code; crash loop -> failed; OOM -> last_exit oom"
ON2[$O1]=$(app_json "$O1" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'sleep 2; exit 7') | .spec.restart = \"never\"")
ON2[$O2]=$(app_json "$O2" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'exit 0') | .spec.restart = \"never\"")
ON2[$X1]=$(app_json "$X1" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'exit 1')")
ON2[$X2]=$(app_json "$X2" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'exec tail /dev/zero') | .spec.resources.memory_bytes = 16777216")
push "$N2" ON2
wait_for "one-off O1 stopped" 120 state_is "$N2" "$O1" stopped
wait_for "one-off O2 stopped" 120 state_is "$N2" "$O2" stopped
jq -e '.app.exit_code == 7 and .app.last_exit == "error"' <<<"$(inst "$N2" "$O1")" >/dev/null || fail "O1: $(inst "$N2" "$O1")"
jq -e '.app.exit_code == 0 and .app.last_exit == null' <<<"$(inst "$N2" "$O2")" >/dev/null || fail "O2: $(inst "$N2" "$O2")"
wait_for "OOM reported" 120 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N2 | jq -r --arg id $X2 '.last_report.instances[] | select(.id == \$id) | .app.last_exit')\" = oom ]"
oom=$(inst "$N2" "$X2"); echo "OOM: $(jq -c '{state, message, restarts, app: {last_exit: .app.last_exit, exit_code: .app.exit_code}}' <<<"$oom")"
wait_for "the OOM kill is in the instance's log" 60 has_line "$X2" system "oom_killed"
wait_for "the OOM-killed instance restarted" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N2 | jq -r --arg id $X2 '.last_report.instances[] | select(.id == \$id) | .restarts')\" -ge 1 ]"
wait_for "crash loop reported" 120 state_is "$N2" "$X1" failed
loop=$(inst "$N2" "$X1"); echo "crash loop: $(jq -c '{state, message, restarts}' <<<"$loop")"
jq -e '(.message | startswith("crash_loop")) and .restarts >= 4 and .app.exit_code == 1 and .app.last_exit == "error"' <<<"$loop" >/dev/null || fail "crash loop report"
[ "$(log_count node2 '"app instance started"' "$O1")" = 1 ] || fail "the one-off O1 was started more than once"
[ "$(log_count node2 '"app instance started"' "$O2")" = 1 ] || fail "the one-off O2 was started more than once"
state_is "$N2" "$O1" stopped || fail "O1 left stopped"
pass "5: one-offs stopped with exit_code 7 / 0 and started once; 5 failures in 10 min -> failed (crash_loop, restarts $(jq -r .restarts <<<"$loop")); OOM kill -> last_exit oom, restarted"
unset "ON2[$O1]" "ON2[$O2]" "ON2[$X1]" "ON2[$X2]"
push "$N2" ON2

# ---------------------------------------------------------------------------
say "6. the static image serves a site"
ON1[$T]=$(app_json "$T" 1 "$SITE" "$SITE_TOKEN" '.spec.resources = { cpu_millis: 50, memory_bytes: 33554432 } | .spec.health.http_path = "/" | .spec.secret_env = {}')
push "$N1" ON1
wait_for "static site running" 180 state_is "$N1" "$T" running
TADDR=$(field "$N1" "$T" .address); TPID=$(pid_of node1 "$T")
head_of() { nx node1 curl -s -m 5 --path-as-is -o /dev/null -w '%{http_code} %{content_type}' "http://$TADDR:8080$1"; }
expect() { local got; got=$(head_of "$1"); [ "$got" = "$2" ] || fail "static $1: got '$got', want '$2'"; echo "  $1 -> $got"; }
expect / "200 text/html; charset=utf-8"
expect /index.html "200 text/html; charset=utf-8"
expect /assets/app.js "200 text/javascript; charset=utf-8"
expect /assets/site.css "200 text/css; charset=utf-8"
expect /assets/logo.svg "200 image/svg+xml"
expect /data.json "200 application/json"
expect /docs/ "200 text/html; charset=utf-8"
expect /docs "301 "
expect /assets/ "404 text/plain; charset=utf-8"
expect /missing "404 text/plain; charset=utf-8"
expect /../etc/passwd "400 text/plain; charset=utf-8"
expect /assets/%2e%2e/%2e%2e/etc/passwd "400 text/plain; charset=utf-8"
nx node1 curl -fsS -m 5 "http://$TADDR:8080/" | grep -q "static e2e" || fail "static index content"
[ "$(nx node1 curl -s -m 5 -o /dev/null -w '%{http_code}' -X POST "http://$TADDR:8080/")" = 405 ] || fail "static POST must be 405"
[ "$(nx node1 awk '/^Uid:/ {print $2}' "/proc/$TPID/status")" = 65532 ] || fail "the static server runs as root"
for _ in $(seq 1 200); do nx node1 curl -s -m 5 -o /dev/null "http://$TADDR:8080/assets/app.js" "http://$TADDR:8080/" "http://$TADDR:8080/docs/" "http://$TADDR:8080/assets/logo.svg" "http://$TADDR:8080/data.json"; done
STATIC_RSS_KB=$(nx node1 awk '/^VmRSS/ {print $2}' "/proc/$TPID/status")
STATIC_CGROUP_BYTES=$(field "$N1" "$T" .app.memory_bytes)
# The same image on a read-only root filesystem, without capabilities.
docker run -d --name "$P-static" --network "$P" --read-only --cap-drop ALL --security-opt no-new-privileges "$PUSH/apps/site:dev" >/dev/null
sip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$P\").IPAddress}}" "$P-static")
wait_for "static server on a read-only root" 20 curl -fsS -m 2 "http://$sip:8080/"
[ "$(docker inspect -f '{{.Config.User}}' "$P-static")" = "65532:65532" ] || fail "the static image does not name an unprivileged user"
spid=$(docker inspect -f '{{.State.Pid}}' "$P-static")
STATIC_IDLE_RSS_KB=$(awk '/^VmRSS/ {print $2}' "/proc/$spid/status")
# The exit code tells whether SIGTERM ended it (137 = docker had to send
# SIGKILL after 10 s); the duration of `docker stop` itself depends on how
# busy the docker daemon of this shared machine is.
t1=$(date +%s%N); docker stop -t 10 "$P-static" >/dev/null; stop_ms=$(( ($(date +%s%N) - t1) / 1000000 ))
static_exit=$(docker inspect -f '{{.State.ExitCode}}' "$P-static")
docker rm -f "$P-static" >/dev/null
echo "static server RSS: $STATIC_IDLE_RSS_KB kB idle (docker, read-only root), $STATIC_RSS_KB kB after 1000 requests on the node (cgroup: $STATIC_CGROUP_BYTES bytes); docker stop took ${stop_ms} ms, exit code $static_exit"
[ "$STATIC_IDLE_RSS_KB" -le 8192 ] && [ "$STATIC_RSS_KB" -le 8192 ] || fail "static server RSS above 8 MiB"
[ "$static_exit" != 137 ] || fail "the static server does not end on SIGTERM (exit code $static_exit after ${stop_ms} ms)"
pass "6: static site served (types, index.html for directories, 301 for /docs, no listing, traversal 400, POST 405) as uid 65532; works on a read-only root; RSS ${STATIC_IDLE_RSS_KB} kB idle, ${STATIC_RSS_KB} kB after 1000 requests; image ${STATIC_IMAGE_BYTES} bytes"

# ---------------------------------------------------------------------------
say "7. cron: one run per due minute, overlap skipped, timeout, instance.run"
left=$((150 - (SECONDS - CRON_FROM)))
[ "$left" -le 0 ] || { echo "waiting ${left}s for the third cron minute"; sleep "$left"; }
runs_of() { node_json "$N2" | jq -c --arg id "$1" '.cron_runs[$id] // [] | sort_by(.scheduled_for)'; }
k1=$(runs_of "$K1"); k2=$(runs_of "$K2"); k3=$(runs_of "$K3")
echo "K1 (quick): $(jq -c '[.[] | "\(.scheduled_for) \(.state)"]' <<<"$k1")"
echo "K2 (75 s):  $(jq -c '[.[] | "\(.scheduled_for) \(.state)"]' <<<"$k2")"
echo "K3 (timeout 5 s): $(jq -c '[.[] | "\(.scheduled_for) \(.state)"]' <<<"$k3")"
minutes=$(jq '[.[] | select(.state == "succeeded") | .scheduled_for] | unique | length' <<<"$k1")
[ "$minutes" -ge 2 ] || fail "K1 ran for $minutes minutes"
jq -e '[.[] | select(.state == "succeeded")] | all(.exit_code == 0 and (.scheduled_for | endswith(":00Z")) and .started_at != null and .finished_at != null)' <<<"$k1" >/dev/null || fail "K1 runs"
jq -e '[.[] | select(.state == "succeeded") | .scheduled_for] | (length == (unique | length))' <<<"$k1" >/dev/null || fail "K1 ran twice for one minute"
started=$(log_count node2 '"starting cron run"' "$K1")
finished=$(jq '[.[] | select(.state != "skipped_overlap")] | length' <<<"$k1")
# Every started run is a reported run (one may be in progress right now).
[ "$started" = "$finished" ] || [ "$started" = "$((finished + 1))" ] || fail "K1: $started runs started, $finished reported"
jq -e 'any(.state == "skipped_overlap")' <<<"$k2" >/dev/null || fail "K2: no skipped_overlap run"
jq -e '[.[] | .scheduled_for] as $all | [.[] | select(.state == "skipped_overlap") | .scheduled_for] | all(. as $m | [$all[] | select(. == $m)] | length == 1)' <<<"$k2" >/dev/null \
  || fail "K2: a skipped minute also ran"
jq -e 'any(.state == "timeout")' <<<"$k3" >/dev/null || fail "K3: no timeout run"
[ "$(field "$N2" "$K1" .state)" = running ] || fail "a cron instance between runs must report running"
# instance.run: a run now; while one runs, started=false.
OP1=$(uuid 8 1); OP2=$(uuid 8 2)
ON2[$K3]=$(app_json "$K3" 2 "$DEMO" "$DEMO_TOKEN" "$(job 'sleep 600') | .spec.schedule = { cron: \"0 0 1 1 *\", timeout_s: 120 } | .spec.service.kind = \"cron\"")
ON2[$K1]=$(app_json "$K1" 2 "$DEMO" "$DEMO_TOKEN" "$(job 'echo cron run; exit 0') | .spec.schedule = { cron: \"0 0 1 1 *\", timeout_s: 30 } | .spec.service.kind = \"cron\"")
unset "ON2[$K2]"
push "$N2" ON2
wait_for "K3 at generation 2 between runs" 60 gen_state_is "$N2" "$K3" 2 running
wait_for "K3 has no run in progress" 30 no_pid node2 "$K3"
before=$(log_count node2 '"starting cron run"' "$K3")
put_operations "$N2" "$(jq -cn --arg a "$OP1" --arg k "$K3" '[ { id: $a, kind: "instance.run", params: { instance_id: $k } } ]')"
wait_for "instance.run succeeded" 60 op_done "$N2" "$OP1" succeeded
[ "$(op_json "$N2" "$OP1" | jq -c .result)" = '{"started":true}' ] || fail "instance.run result: $(op_json "$N2" "$OP1")"
wait_for "the manual run is running" 30 has_pid node2 "$K3"
put_operations "$N2" "$(jq -cn --arg a "$OP1" --arg b "$OP2" --arg k "$K3" '[ { id: $a, kind: "instance.run", params: { instance_id: $k } }, { id: $b, kind: "instance.run", params: { instance_id: $k } } ]')"
wait_for "second instance.run answered" 60 op_done "$N2" "$OP2" succeeded
[ "$(op_json "$N2" "$OP2" | jq -c .result)" = '{"started":false}' ] || fail "instance.run during a run: $(op_json "$N2" "$OP2")"
[ $(( $(log_count node2 '"starting cron run"' "$K3") - before )) = 1 ] || fail "instance.run started more than one run"
pass "7: K1 ran once in each of $minutes due minutes ($started starts); the 75 s job skipped the minute it overlapped; the 5 s timeout stopped its run; instance.run -> started true, then false while it runs"
unset "ON2[$K1]" "ON2[$K3]"
push "$N2" ON2
put_operations "$N2" '[]'

# ---------------------------------------------------------------------------
say "8. agent restart adopts running and sleeping apps; image.prune"
wait_for "A asleep again" 120 state_is "$N1" "$A" sleeping
tpid=$(pid_of node1 "$T"); agent_before=$(nx node1 pgrep -x oxarium-node)
nx node1 pkill -TERM -x oxarium-node
wait_for "agent restarted" 30 bash -c "p=\$(docker exec $P-node1-1 pgrep -x oxarium-node) && [ -n \"\$p\" ] && [ \"\$p\" != $agent_before ]"
before=$(node_json "$N1" | jq .reports)
wait_for "reports after the restart" 60 bash -c "[ \$(curl -fsS $ADMIN/admin/nodes/$N1 | jq .reports) -ge $((before + 2)) ]"
[ "$(pid_of node1 "$T")" = "$tpid" ] || fail "the running static site was restarted with the agent"
state_is "$N1" "$T" running || fail "T after the agent restart: $(inst "$N1" "$T")"
state_is "$N1" "$A" sleeping || fail "sleeping A after the agent restart: $(inst "$N1" "$A")"
no_pid node1 "$A" || fail "the agent restart woke A"
r=$(wake "$ROUTER_CERT" "$OV1" "$A"); echo "wake after the agent restart: $r"
[ "${r%% *}" = 200 ] || fail "wake after the agent restart: $r"
unset "ON1[$T]"
push "$N1" ON1
wait_for "static site removed" 60 bash -c "[ -z \"\$(docker exec $P-node1-1 ctr -n oxarium containers ls -q | grep $T)\" ]"
has_image() { nx node1 ctr -n oxarium images ls -q | grep -qF "$1"; }
has_image "$SITE" || fail "the site image is gone before image.prune"
PR1=$(uuid 8 3); PR2=$(uuid 8 4)
put_operations "$N1" "$(jq -cn --arg a "$PR1" --arg d "$SITE_DIGEST" '[ { id: $a, kind: "image.prune", params: { keep: [$d] } } ]')"
wait_for "image.prune (keep) done" 60 op_done "$N1" "$PR1" succeeded
[ "$(op_json "$N1" "$PR1" | jq .result.bytes_freed)" = 0 ] || fail "image.prune freed a kept image: $(op_json "$N1" "$PR1")"
has_image "$SITE" || fail "image.prune removed a digest it was told to keep"
put_operations "$N1" "$(jq -cn --arg a "$PR2" '[ { id: $a, kind: "image.prune", params: { keep: [] } } ]')"
wait_for "image.prune done" 60 op_done "$N1" "$PR2" succeeded
FREED=$(op_json "$N1" "$PR2" | jq .result.bytes_freed)
echo "image.prune: $(op_json "$N1" "$PR2" | jq -c .result)"
[ "$FREED" -gt 0 ] || fail "image.prune freed nothing"
has_image "$SITE" && fail "the unused site image is still there"
has_image "$DEMO" || fail "image.prune removed an image in use"
[ "$(http_code edge "http://$AADDR:8080/healthz")" = 200 ] || fail "A does not serve after image.prune"
pass "8: agent restart kept the running task (pid $tpid) and left A asleep, then woke it; image.prune kept a listed digest (0 bytes), then freed $FREED bytes and kept the image in use"
put_operations "$N1" '[]'

# ---------------------------------------------------------------------------
say "9. logs: chunks to storage, limits, storage outage, live tail"
LOG_MARK="e2e-app-output-$RANDOM$RANDOM"
ON1[$L1]=$(app_json "$L1" 1 "$DEMO" "$DEMO_TOKEN" "$(job "echo $LOG_MARK; echo to-stderr >&2; i=0; while true; do i=\$((i+1)); echo tick \$i; sleep 1; done")")
# 3 MB at once, then a file that shows the writer was never held up.
ON1[$L2]=$(app_json "$L2" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'yes 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789 | head -c 3000000; touch /tmp/flood-done; echo after-the-flood; sleep 3600')")
push "$N1" ON1
wait_for "L1 running" 120 state_is "$N1" "$L1" running
wait_for "stdout of L1 in storage" 60 has_line "$L1" stdout "$LOG_MARK"
wait_for "stderr of L1 in storage" 30 has_line "$L1" stderr "to-stderr"
wait_for "the start of L1 in its log" 30 has_line "$L1" system "started"
has_line "$A" system "slept" && has_line "$A" system "woke" || fail "A's log lacks its sleeps and wakes: $(log_lines "$A" | jq -c '[.[] | select(.stream == "system") | .line]')"
log_lines "$L1" | jq -e 'all(.[]; (.ts | test("^[0-9-]{10}T[0-9:]{8}\\.[0-9]{9}Z$")) and (keys == ["line", "stream", "ts"]))' >/dev/null || fail "line objects of L1"
wait_for "the first chunk of L1 confirmed by a report" 30 bash -c "curl -fsS $ADMIN/admin/logs/chunks | jq -e --arg id $L1 '[.chunks[] | select(.instance_id == \$id)][0].state == \"confirmed\"'"
chunk=$(api "$ADMIN/admin/logs/chunks" | jq -c --arg id "$L1" '[.chunks[] | select(.instance_id == $id)][0]')
echo "first chunk of L1: $chunk"
jq -e '.state == "confirmed" and .bytes == .stored_bytes and .lines >= 3' <<<"$chunk" >/dev/null || fail "chunk of L1: $chunk"
# The flood: the writer finished at once, 1 MiB of it was kept, the rest counted.
wait_for "L2 running" 120 state_is "$N1" "$L2" running
L2PID=$(pid_of node1 "$L2")
wait_for "the flood was written without waiting for the agent" 20 in_ct node1 "$L2PID" test -e /tmp/flood-done
wait_for "the flood's chunk" 60 bash -c "curl -fsS $ADMIN/admin/logs/chunks | jq -e --arg id $L2 'any(.chunks[]; .instance_id == \$id and .dropped_lines > 0)'"
flood=$(api "$ADMIN/admin/logs/chunks" | jq -c --arg id "$L2" '[.chunks[] | select(.instance_id == $id)] | { lines: (map(.lines) | add), dropped: (map(.dropped_lines) | add), bytes: (map(.bytes) | add) }')
echo "flood of 3 000 000 bytes (29 703 lines): $flood"
jq -e '.lines >= 10000 and .lines <= 10500 and .dropped >= 19000' <<<"$flood" >/dev/null || fail "flood limits: $flood"
LOG_DISK=$(nx node1 sh -c "du -k /var/log/oxarium-node | tail -n1 | cut -f1")
[ "$LOG_DISK" -lt 1024 ] || fail "consumed log files still hold $LOG_DISK kB"
# Storage down: chunks wait on the node, then go.
storage false
wait_for "chunks waiting on node1" 60 bash -c "[ \$(docker exec $P-node1-1 sh -c 'ls /var/lib/oxarium-node/logs/chunks | grep -c zst') -ge 2 ]"
before=$(log_lines "$L1" | jq length)
storage true
wait_for "waiting chunks uploaded" 120 bash -c "[ \$(docker exec $P-node1-1 sh -c 'ls /var/lib/oxarium-node/logs/chunks | grep -c zst || true') -le 1 ] && [ \$(curl -fsS $ADMIN/admin/logs/lines/$L1 | jq length) -gt $before ]"
ticks=$(log_lines "$L1" | jq -r '[.[] | select(.line | startswith("tick ")) | .line[5:] | tonumber] | "\(length) \(max) \(unique | length)"')
echo "ticks of L1 in storage: count, highest, distinct = $ticks"
read -r tick_n tick_max tick_distinct <<<"$ticks"
[ "$tick_n" = "$tick_distinct" ] || fail "lines were stored twice"
[ "$((tick_max - tick_n))" -le 6 ] || fail "lines are missing: $ticks"
# Live tail: lines arrive about once a second, inside one request.
put_tails "$N1" "$(jq -cn --arg id "$L1" --arg until "$(date -u -d '+90 seconds' +%Y-%m-%dT%H:%M:%SZ)" '[ { instance_id: $id, until: $until } ]')"
wait_for "tailed lines" 30 bash -c "[ \$(curl -fsS $ADMIN/admin/logs/tail | jq --arg id $L1 '[.[] | select(.instance_id == \$id)] | length') -ge 8 ]"
tail_stats=$(tail_lines "$L1" | jq -c '{ lines: length, requests: (map(.request) | unique | length), span_ms: ((map(.received_ms) | max) - (map(.received_ms) | min)), arrivals: (map(.received_ms) | unique | length) }')
echo "live tail of L1: $tail_stats"
jq -e '.requests == 1 and .arrivals >= 5 and .span_ms >= 4000' <<<"$tail_stats" >/dev/null || fail "the tail is not streamed: $tail_stats"
[ "$(api "$ADMIN/admin/logs/tail" | jq --arg id "$L1" '[.[] | select(.instance_id != $id)] | length')" = 0 ] || fail "an instance that is not tailed is in the tail"
put_tails "$N1" '[]'
sleep 3; tailed=$(tail_lines "$L1" | jq length); sleep 4
[ "$(tail_lines "$L1" | jq length)" = "$tailed" ] || fail "lines are still posted after the tail ended"
docker logs "$P-node1-1" 2>&1 | grep -qF "$LOG_MARK" && fail "the agent's own log quotes instance output"
docker logs "$P-node1-1" 2>&1 | grep -qF "X-Fake-Signature" && fail "the agent's own log holds an upload URL"
pass "9: stdout, stderr and system lines (started, slept, woke, oom_killed) reached storage as confirmed chunks; a 3 MB burst did not hold the writer, $(jq -r '"\(.lines) lines kept, \(.dropped) dropped"' <<<"$flood"), log files on the node $LOG_DISK kB; chunks waited while storage was down and arrived once; live tail $(jq -r '"\(.lines) lines in \(.arrivals) arrivals over \(.span_ms) ms, one request"' <<<"$tail_stats")"
unset "ON1[$L2]"
push "$N1" ON1

# ---------------------------------------------------------------------------
say "10. gVisor: an app under the runsc shim"
if nx node1 test -x /usr/local/bin/containerd-shim-runsc-v1; then
  ON1[$G1]=$(app_json "$G1" 1 "$DEMO" "$DEMO_TOKEN" '.spec.sandbox = "gvisor" | .spec.sleep_after_s = 10')
  ON1[$G2]=$(app_json "$G2" 1 "$DEMO" "$DEMO_TOKEN" "$(job 'echo kernel: $(cat /proc/version); echo to-stderr >&2; sleep 3600') | .spec.sandbox = \"gvisor\"")
  t0=$(date +%s.%N)
  push "$N1" ON1
  wait_for "gVisor app running" 120 state_is "$N1" "$G1" running
  wait_for "gVisor app healthy" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq -r --arg id $G1 '.last_report.instances[] | select(.id == \$id) | .healthy')\" = true ]"
  gv_start=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')
  G1CID=$(cid_of node1 "$G1"); G1ADDR=$(field "$N1" "$G1" .address)
  [ "$(nx node1 ctr -n oxarium containers info "$G1CID" | jq -r .Runtime.Name)" = io.containerd.runsc.v1 ] || fail "G1 does not use the runsc shim"
  nx node1 pgrep -f "runsc-sandbox.*$G1CID" >/dev/null || fail "no gVisor sandbox process for G1"
  [ "$(http_code edge "http://$G1ADDR:8080/healthz")" = 200 ] || fail "the gVisor app does not answer the router"
  must_fail "node2 -> the gVisor app (isolation)" tcp_from_node node2 "$G1ADDR" 8080
  # stdout and stderr of a sandboxed workload reach the log (the shim bug
  # this guards against killed the workload at its first write).
  wait_for "stdout of the gVisor job in storage" 60 has_line "$G2" stdout "kernel: "
  wait_for "stderr of the gVisor job in storage" 30 has_line "$G2" stderr "to-stderr"
  gv_kernel=$(log_lines "$G2" | jq -r '[.[] | select(.line | startswith("kernel: "))][0].line')
  echo "inside the sandbox: $gv_kernel; host: $(nx node1 cat /proc/version | cut -c1-40)"
  grep -qF "$(nx node1 uname -r)" <<<"$gv_kernel" && fail "the workload sees the host kernel: it is not sandboxed"
  state_is "$N1" "$G2" running || fail "the gVisor job is not running: $(inst "$N1" "$G2")"
  [ "$(field "$N1" "$G2" .restarts)" = 0 ] || fail "the gVisor job was restarted: $(inst "$N1" "$G2")"
  # Sleep and wake work the same under the sandbox.
  wait_for "gVisor app asleep" 120 state_is "$N1" "$G1" sleeping
  r=$(wake "$ROUTER_CERT" "$OV1" "$G1"); echo "wake of the gVisor app: $r"
  [ "${r%% *}" = 200 ] || fail "wake of the gVisor app: $r"
  gv_wake=$(awk '{ printf "%d", $2 * 1000 }' <<<"$r")
  [ "$(http_code edge "http://$G1ADDR:8080/healthz")" = 200 ] || fail "the woken gVisor app does not answer"
  gv_mem=$(nx node1 sh -c "cat /sys/fs/cgroup/oxarium/$G1CID/memory.current 2>/dev/null || echo 0")
  pass "10: sandbox gvisor: app healthy ${gv_start}s after it was listed, answers through the bridge, isolated; workload kernel is gVisor's ($(cut -c9-40 <<<"$gv_kernel")); stdout and stderr in storage; slept and woke in ${gv_wake} ms; cgroup memory $((gv_mem / 1024)) kB"
  unset "ON1[$G1]" "ON1[$G2]"
  push "$N1" ON1
else
  skip "10: gVisor is not installed in the node image (WITH_GVISOR=0)"
fi

# ---------------------------------------------------------------------------
say "11. build instances (stand-in builder image): profile, limits, report"
unset "ON2[$K2]"
ON2[$BOK]=$(build_json "$BOK" ok)
ON2[$BFAIL]=$(build_json "$BFAIL" fail)
push "$N2" ON2
wait_for "the build runs" 180 state_is "$N2" "$BOK" running
BPID=$(pid_of node2 "$BOK"); BCID=$(cid_of node2 "$BOK")
[ -n "$BPID" ] || fail "the build has no task"
wait_for "the builder's phase is reported" 30 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N2 | jq -r --arg id $BOK '.last_report.instances[] | select(.id == \$id) | .build.phase')\" = building ]"
[ "$(nx node2 awk '/^Uid:/ {print $2}' "/proc/$BPID/status")" = 1000 ] || fail "the builder does not run as uid 1000"
[ "$(nx node2 ctr -n oxarium containers info "$BCID" | jq -r .Runtime.Name)" = io.containerd.runc.v2 ] || fail "the build does not run under runc"
bcg="/sys/fs/cgroup/oxarium/$BCID"
# 32 MiB above its limit it waits, and another 32 MiB above that the kernel ends it.
[ "$(nx node2 cat "$bcg/memory.high" "$bcg/memory.max" | xargs)" = "134217728 167772160" ] || fail "build memory.high and memory.max"
[ "$(nx node2 cat "$bcg/memory.swap.max")" = 0 ] || fail "build memory.swap.max"
[ "$(nx node2 cat "$bcg/memory.oom.group")" = 1 ] || fail "build memory.oom.group"
[ "$(nx node2 cat "$bcg/pids.max")" = 128 ] || fail "build pids.max"
[ "$(nx node2 cat "$bcg/cpu.max")" = "50000 100000" ] || fail "build cpu.max: $(nx node2 cat "$bcg/cpu.max")"
[ "$(nx node2 cat "$bcg/cpu.weight")" = 10 ] || fail "build cpu.weight"
io_weight=$(nx node2 sh -c "cat $bcg/io.weight 2>/dev/null | tr '\n' ' '" || true)
echo "build cgroup: memory.high 134217728, memory.max 167772160, swap 0, oom.group 1, pids.max 128, cpu.max 50000/100000, cpu.weight 10, io.weight '${io_weight:-not available}'"
# Network: outside addresses yes; overlay, instances, nodes, metadata no; nothing inbound.
tcp_from_instance node2 "$BPID" "$(fleet_ip registry)" 5000 || fail "build -> the registry"
tcp_from_instance node2 "$BPID" "$(fleet_ip fakecp)" 8491 || fail "build -> the source host"
must_fail "build -> an overlay address" tcp_from_instance node2 "$BPID" "$OV1" 8491
must_fail "build -> its node's overlay address" tcp_from_instance node2 "$BPID" "$OV2" 8491
must_fail "build -> an app instance" tcp_from_instance node2 "$BPID" "$AADDR" 8080
must_fail "build -> 169.254.169.254" tcp_from_instance node2 "$BPID" 169.254.169.254 80
# The files the builder gets.
spec_file="/run/oxarium-node/build/$BCID/spec.json"
[ "$(nx node2 stat -c '%a %u' "$spec_file")" = "400 1000" ] || fail "spec.json: $(nx node2 stat -c '%a %u' "$spec_file")"
run_fs=$(nx node2 stat -f -c %T /run/oxarium-node)
nx node2 cat "$spec_file" | jq -e --arg t "$BUILD_PUSH_TOKEN" '.push.token == $t and .build_env.E2E_MODE == "ok"' >/dev/null || fail "spec.json content"
nx node2 test -e "/var/lib/oxarium-node/builds/$BOK/probe" || fail "the workspace is not the build directory"
# The stand-in waits for this file before it finishes.
nx node2 touch "/var/lib/oxarium-node/builds/$BOK/go"
wait_for "the build ended" 60 state_is "$N2" "$BOK" stopped
ok=$(inst "$N2" "$BOK"); echo "build ok: $(jq -c '{state, exit_code: .app.exit_code, build}' <<<"$ok")"
jq -e '.app.exit_code == 0 and .build.phase == "done" and .build.failure == null and (.build.services[0].digest | startswith("sha256:")) and .build.services[0].image_bytes == 4242' <<<"$ok" >/dev/null || fail "report of the build"
wait_for "the failed build ended" 60 build_failed_with "$N2" "$BFAIL" detection_failed
jq -e '.app.exit_code == 2 and .build.failure_detail == "no known framework in the service root"' <<<"$(inst "$N2" "$BFAIL")" >/dev/null || fail "report of the failed build: $(inst "$N2" "$BFAIL")"
# The builder's view of its confinement, from its log.
wait_for "the build log in storage" 60 has_line "$BOK" stdout "builder: done"
blog() { log_lines "$BOK" | jq -r --arg p "$1" '[.[] | select(.line | startswith($p))][0].line'; }
echo "  $(blog 'builder: mode'); $(blog 'spec:'); $(blog 'caps:'); $(blog 'userns:'); $(blog 'workspace:')"
echo "  $(blog 'cgroup:')"
[ "$(blog 'builder: mode')" = "builder: mode ok uid 1000 gid 1000" ] || fail "builder identity"
[ "$(blog 'spec:')" = "spec: mode 400 owner 1000 token 1" ] || fail "spec.json as the builder sees it"
grep -q '^caps: 0000000000000000 bounding 0*[1-9a-f][0-9a-f]* seccomp 0$' <<<"$(blog 'caps:')" || fail "builder capabilities and seccomp: $(blog 'caps:')"
[ "$(blog 'userns:')" = "userns: allowed" ] || fail "the builder cannot create a user namespace: $(blog 'userns:')"
[ "$(blog 'workspace:')" = "workspace: writable exec allowed" ] || fail "workspace: $(blog 'workspace:')"
has_line "$BFAIL" stderr "builder: detection failed" || fail "stderr of the failed build is not in its log"
# Limits: memory, wall time, workspace size. The node's other instances stay.
unset "ON2[$BOK]" "ON2[$BFAIL]"
ON2[$BOOM]=$(build_json "$BOOM" oom)
ON2[$BTIME]=$(build_json "$BTIME" timeout '.spec.timeout_s = 20')
push "$N2" ON2
wait_for "the finished builds removed" 60 bash -c "! docker exec $P-node2-1 test -e /var/lib/oxarium-node/builds/$BOK && ! docker exec $P-node2-1 test -e /run/oxarium-node/build/$BCID"
t0=$SECONDS
wait_for "build_out_of_memory" 180 build_failed_with "$N2" "$BOOM" build_out_of_memory
echo "oom: $(inst "$N2" "$BOOM" | jq -c '{state, message, exit_code: .app.exit_code, last_exit: .app.last_exit, build}')"
has_line "$BOOM" stdout "builder: survived" && fail "the OOM killed one process, not the build"
[ -z "$(nx node2 sh -c "cat /sys/fs/cgroup/oxarium/$(cid_of node2 "$BOOM")/cgroup.procs 2>/dev/null")" ] || fail "processes of the OOM-killed build are left"
wait_for "build_timeout" 120 build_failed_with "$N2" "$BTIME" build_timeout
timeout_after=$((SECONDS - t0))
echo "timeout: $(inst "$N2" "$BTIME" | jq -c '{state, message, build: {failure: .build.failure, phase: .build.phase}}') (about ${timeout_after}s after it was listed, limit 20 s)"
ON2[$BDISK]=$(build_json "$BDISK" disk)
push "$N2" ON2
wait_for "the workspace limit" 180 build_failed_with "$N2" "$BDISK" build_failed
disk=$(inst "$N2" "$BDISK"); echo "disk: $(jq -c '{state, message}' <<<"$disk")"
jq -e '.build.failure_detail | startswith("no space left")' <<<"$disk" >/dev/null || fail "workspace limit: $disk"
for n in node1 node2 edge; do
  docker logs "$P-$n-1" 2>&1 | grep -qF -e "$BUILD_PUSH_TOKEN" -e "$BUILD_SOURCE_SIG" && fail "a build secret is in the log of $n"
done
grep -qF -e "$BUILD_PUSH_TOKEN" -e "$BUILD_SOURCE_SIG" <<<"$(node_json "$N2" | jq -c .last_report)" && fail "a build secret is in a report"
pass "11: build instances run under runc as uid 1000 without capabilities or seccomp filter (user namespaces allowed), memory.max/swap 0/oom.group/pids.max/cpu.max/cpu.weight from the spec (io.weight '${io_weight:-not available}'); reach the registry and the source host, not overlay, instances or 169.254.0.0/16; spec.json 0400 for uid 1000 (run directory on $run_fs); status.json reported (done with digest; detection_failed); build_out_of_memory, build_timeout (${timeout_after}s, limit 20) and the workspace limit end the build; workspace and spec removed with the instance; no build secret in logs or reports"
unset "ON2[$BOOM]" "ON2[$BTIME]" "ON2[$BDISK]"
push "$N2" ON2

# ---------------------------------------------------------------------------
say "12. agent memory, secrets"
# Peak load of this test for the agent: bring the sleepers back.
for i in $(seq 1 "$SLEEPERS"); do id=$(uuid 5 "$i"); ON1[$id]=$(app_json "$id" 1 "$DEMO" "$DEMO_TOKEN" '.spec.sleep_after_s = 10'); done
push "$N1" ON1
wait_for "sleepers running again" 120 state_is "$N1" "$(uuid 5 "$SLEEPERS")" running
sleep 20
rss() { nx "$1" awk '/^VmRSS/ {print $2}' "/proc/$(nx "$1" pgrep -x oxarium-node)/status"; }
hwm() { nx "$1" awk '/^VmHWM/ {print $2}' "/proc/$(nx "$1" pgrep -x oxarium-node)/status"; }
RSS1=$(rss node1); RSS2=$(rss node2); HWM2=$(hwm node2); RSSE=$(rss edge)
n1=$(node_json "$N1" | jq '.last_report.instances | length'); n2=$(node_json "$N2" | jq '.last_report.instances | length')
echo "agent RSS: node1 $RSS1 kB ($n1 app instances), node2 $RSS2 kB (peak $HWM2 kB, since its start; $n2 instances now), edge $RSSE kB"
[ "$RSS1" -lt 10240 ] && [ "$RSS2" -lt 10240 ] && [ "$HWM2" -lt 10240 ] || fail "agent RSS is not below 10 MB"
secret_pw=${SECRET#postgres://app:}; secret_pw=${secret_pw%%@*}
for n in $NODES; do
  logs=$(docker logs "$P-$n-1" 2>&1)
  for s in "$secret_pw" "$DEMO_TOKEN" "$SITE_TOKEN" "$WRONG_TOKEN"; do
    grep -qF "$s" <<<"$logs" && fail "a secret is in the log of $n"
  done
done
[ "$(docker logs "$P-node1-1" 2>&1 | grep -c "$A")" -gt 0 ] || fail "the agent log was not read"
# grep ends with 2 on the network namespace files under /run; the list is what counts.
leaks=$({ nx node1 grep -rlF "$secret_pw" /var/lib/oxarium-node /run/oxarium-node /var/log/oxarium-node /etc/oxarium-node 2>/dev/null || true; } | sort | tr '\n' ' ')
echo "files of the agent holding the secret: ${leaks:-none}"
[ "$leaks" = "/var/lib/oxarium-node/desired.json " ] || fail "secret_env is written outside the cached desired state: $leaks"
[ "$(nx node1 stat -c %a /var/lib/oxarium-node/desired.json)" = 600 ] || fail "desired.json mode"
report=$(node_json "$N1" | jq -c .last_report)
grep -qF "$secret_pw" <<<"$report" && fail "the secret is in a report"
pass "12: agent RSS node1 ${RSS1} kB ($n1 instances), node2 ${RSS2} kB (peak ${HWM2} kB), edge ${RSSE} kB; secret_env and pull tokens in no log, report or agent file but the 0600 desired-state cache"

summary
echo
echo "numbers: first start ${create_s}s (pull included); wake p50/p95 ${CLI_P50}/${CLI_P95} ms at the wake API over $WAKES wakes (agent ${WAKE_P50}/${WAKE_P95} ms);"
echo "         agent RSS ${RSS1}/${RSS2} kB (peak ${HWM2} kB); static server ${STATIC_IDLE_RSS_KB} kB idle, ${STATIC_RSS_KB} kB after 1000 requests;"
echo "         oxarium-static image ${STATIC_IMAGE_BYTES} bytes (binary ${STATIC_BIN_BYTES}); image.prune freed ${FREED} bytes"
