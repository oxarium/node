#!/usr/bin/env bash
# Integration test of oxarium-node against the REAL control plane (../backend,
# compose project `oxarium`): the three dev "server" containers join with
# tokens created through the admin API, run a system workload, survive a
# node failure, and are cordoned, drained and removed (fenced).
#
#   dev/integration.sh                   build, run every scenario, tear down
#   RESET_BACKEND=1 dev/integration.sh   first recreate the backend stack with an
#                                        empty database (docker compose down -v)
#   KEEP=1 ...                           leave the nodes running (and joined)
#   SKIP_BUILD=1 ...                     reuse dev/.bin and the images
#
# Needs the backend stack (`cd ../backend && scripts/dev-env.sh`). On a fresh
# database the script runs first-run setup with SETUP_TOKEN from ../backend/.env
# and enrols TOTP (codes computed here, RFC 6238); the generated operator
# credentials are kept in dev/.integration/admin.json (0600, git-ignored) so a
# later run against the same database can sign in again. Secrets are never
# printed.
#
# Touches only: compose project `oxarium-nodes` (node1-3, network
# `oxarium-fleet`, their volumes), images oxarium-nodes/*, the backend stack
# when RESET_BACKEND=1, and the fleet objects it creates through the admin API
# (join tokens, nodes, the workload `int-whoami`), which it removes again.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
export COMPOSE_PROJECT_NAME=oxarium-nodes
API="${OXARIUM_API:-http://127.0.0.1:8480}"
ORIGIN="${OXARIUM_ORIGIN:-http://localhost:5180}"
BACKEND_DIR="${OXARIUM_BACKEND_DIR:-$here/../../backend}"
export OXARIUM_NODE_SERVER="${OXARIUM_NODE_SERVER:-https://oxarium-backend-1:8443}"
SERVER="$OXARIUM_NODE_SERVER"
# whoami v1.11.0, pinned by its multi-arch index digest.
IMAGE="docker.io/traefik/whoami:v1.11.0@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
WORKLOAD=int-whoami
STATE="$here/.integration"
CREDS="$STATE/admin.json"
TMP="$(mktemp -d)"
JAR="$TMP/cookies"
RESULTS=()
declare -A NID IP PUB   # by node number: node id, advertise address, WireGuard key
WID=""

compose() { docker compose -f "$here/compose.yaml" -f "$here/compose.backend.yaml" "$@"; }
say() { printf '\n=== %s\n' "$*"; }
pass() { echo "PASS: $*"; RESULTS+=("PASS  $*"); }
summary() { printf '\n=== summary\n'; printf '%s\n' "${RESULTS[@]}"; }
fail() {
  echo "FAIL: $*" >&2
  RESULTS+=("FAIL  $*")
  summary >&2
  for n in 1 2 3; do echo "--- node$n log (tail)" >&2; docker logs --tail 25 "oxarium-nodes-node$n-1" >&2 2>&1 || true; done
  exit 1
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
diff_s() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b - a }'; }
# wait_for DESCRIPTION SECONDS COMMAND...
wait_for() {
  local what=$1 timeout=$2
  shift 2
  local end=$((SECONDS + timeout))
  until "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -ge "$end" ] && fail "timed out ($timeout s) waiting for: $what"
    sleep 0.5
  done
}
nx() { local n=$1; shift; docker exec "oxarium-nodes-node$n-1" "$@"; }

# RFC 6238 (SHA-1, 6 digits, 30 s), the backend's profile.
totp() {
  python3 -I -c '
import base64, hashlib, hmac, struct, sys, time
s = sys.stdin.read().strip().upper()
key = base64.b32decode(s + "=" * (-len(s) % 8))
h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000))' <<<"$1"
}

# call METHOD PATH [JSON] -> STATUS, BODY. The body goes through stdin (no
# secrets in argv); cookie session + allowed Origin (CSRF).
call() {
  local out
  out=$(printf '%s' "${3:-}" | curl -sS -m 30 -b "$JAR" -c "$JAR" -H "Origin: $ORIGIN" -H 'Accept: application/json' \
    ${3:+-H 'Content-Type: application/json' --data-binary @-} -X "$1" -w '\n%{http_code}' "$API$2") || {
    if [ "$IN_TEARDOWN" = 1 ]; then STATUS=000 BODY=""; return 0; fi
    fail "curl $1 $2"
  }
  STATUS=${out##*$'\n'}
  BODY=${out%$'\n'*}
}
# ok METHOD PATH [JSON]: prints the body, fails unless 2xx.
ok() {
  call "$@"
  [[ $STATUS == 2* ]] || fail "$1 $2 -> HTTP $STATUS $(jq -c '{code, detail, errors}' <<<"$BODY" 2>/dev/null || true)"
  printf '%s' "$BODY"
}
expect() { # STATUS CODE METHOD PATH [JSON]
  local want=$1 code=$2
  shift 2
  call "$@"
  [ "$STATUS" = "$want" ] || fail "$1 $2: expected HTTP $want, got $STATUS ($BODY)"
  [ "$(jq -r .code <<<"$BODY")" = "$code" ] || fail "$1 $2: expected code $code, got $BODY"
}

node_json() { ok GET "/v1/admin/nodes/$1"; }
node_field() { node_json "$1" | jq -r ".$2"; }
workload() { ok GET "/v1/admin/workloads/$WID"; }
# instances of the workload as "id node_id state address" lines
instances() { workload | jq -r '.instances[] | "\(.id) \(.node_id) \(.state) \(.address // "-")"'; }
running_on() { workload | jq -r --arg n "$1" '[.instances[] | select(.node_id == $n and .state == "running")] | length'; }
num_of() { local n; for n in 1 2 3; do [ "${NID[$n]:-}" = "$1" ] && { echo "$n"; return; }; done; echo "?"; }
containers() { nx "$1" ctr -n oxarium containers ls -q 2>/dev/null | sort | tr '\n' ' '; }
task_pid() { nx "$1" ctr -n oxarium tasks ls 2>/dev/null | awk -v c="$2" '$1 == c && $3 == "RUNNING" { print $2 }'; }
cid() { workload | jq -r --arg i "$1" '.instances[] | select(.id == $i) | "i-\(.id)-g\(.generation)"'; }
agent_pid() { nx "$1" pgrep -x oxarium-node; }
wg_peers() { nx "$1" wg show oxarium0 peers | sort; }
# audit_has ACTION NODE_ID [jq condition on the event]: instance-level audit log
audit_has() {
  ok GET "/v1/admin/audit?action=$1&limit=100" |
    jq -e --arg id "$2" "[.data[] | select(.resource.id == \$id) | select(${3:-true})] | length > 0" >/dev/null
}
desired_peers() { nx "$1" cat /var/lib/oxarium-node/desired.json | jq -r '.network.peers[].public_key' | sort; }

IN_TEARDOWN=0
teardown() {
  local code=$?
  set +e
  IN_TEARDOWN=1
  if [ "${KEEP:-0}" = "1" ]; then
    echo "KEEP=1: nodes left running (docker compose -p oxarium-nodes -f dev/compose.yaml -f dev/compose.backend.yaml down -v)"
  else
    say "teardown"
    if [ -s "$JAR" ]; then
      if [ -n "$WID" ]; then call DELETE "/v1/admin/workloads/$WID" "{\"confirm_name\":\"$WORKLOAD\"}"; echo "workload delete: $STATUS"; fi
      # Drain and remove every node this run joined (they fence themselves).
      local n id host st
      for n in 1 2 3; do
        id=${NID[$n]:-}
        [ -n "$id" ] || continue
        call GET "/v1/admin/nodes/$id"
        st=$(jq -r .status <<<"$BODY" 2>/dev/null)
        [ "$STATUS" = 200 ] && [ "$st" != removed ] || continue
        host=$(jq -r .hostname <<<"$BODY")
        call POST "/v1/admin/nodes/$id/drain"
        for _ in $(seq 1 60); do
          call GET "/v1/admin/nodes/$id"
          [ "$(jq -r '.drained or .health == "down"' <<<"$BODY")" = true ] && break
          sleep 1
        done
        call DELETE "/v1/admin/nodes/$id" "{\"confirm_name\":\"$host\"}"
        echo "remove node$n ($id): $STATUS"
      done
      call GET /v1/admin/join-tokens
      for t in $(jq -r '.data[]?.id' <<<"$BODY" 2>/dev/null); do call DELETE "/v1/admin/join-tokens/$t"; done
    fi
    compose down -v --remove-orphans >/dev/null 2>&1
  fi
  rm -rf "$TMP"
  exit "$code"
}
trap teardown EXIT

# ---------------------------------------------------------------------------
say "backend and operator session"
compose down -v --remove-orphans >/dev/null 2>&1 || true # nodes of an earlier run (KEEP=1)
if [ "${RESET_BACKEND:-0}" = "1" ]; then
  echo "RESET_BACKEND=1: recreating the backend stack with an empty database"
  (cd "$BACKEND_DIR" && docker compose -p oxarium down -v >/dev/null 2>&1 && docker compose -p oxarium up -d --wait >/dev/null) \
    || fail "could not recreate the backend stack"
  rm -f "$CREDS"
fi
docker network inspect "${OXARIUM_BACKEND_NETWORK:-oxarium_default}" >/dev/null 2>&1 \
  || fail "backend network ${OXARIUM_BACKEND_NETWORK:-oxarium_default} missing: start the backend (cd ../backend && scripts/dev-env.sh)"
meta=$(curl -fsS -m 5 "$API/v1/meta") || fail "backend API $API not reachable"
jq -e '.features | index("fleet")' <<<"$meta" >/dev/null || fail "backend does not offer fleet: $meta"
mkdir -p "$STATE" && chmod 0700 "$STATE"
if [ "$(jq -r .setup_required <<<"$meta")" = true ]; then
  setup_token="${SETUP_TOKEN:-$(grep -E '^SETUP_TOKEN=' "$BACKEND_DIR/.env" 2>/dev/null | cut -d= -f2- || true)}"
  [ -n "$setup_token" ] || fail "SETUP_TOKEN not set and not found in $BACKEND_DIR/.env"
  email="int-operator-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')@example.com"
  password=$(head -c 24 /dev/urandom | base64 | tr -d '/+=\n')
  ok POST /v1/auth/setup "$(jq -cn --arg t "$setup_token" --arg e "$email" --arg p "$password" \
    '{setup_token: $t, email: $e, name: "Integration Operator", password: $p, workspace_name: "Integration"}')" >/dev/null
  secret=$(ok POST /v1/me/mfa/totp | jq -r .secret)
  ok POST /v1/me/mfa/totp/enable "{\"code\":\"$(totp "$secret")\"}" >/dev/null
  (umask 077 && jq -n --arg e "$email" --arg p "$password" --arg s "$secret" '{email: $e, password: $p, totp_secret: $s}' >"$CREDS")
  echo "first-run setup done, TOTP enrolled; operator credentials saved to dev/.integration/admin.json"
else
  [ -f "$CREDS" ] || fail "backend already set up and no saved credentials ($CREDS): rerun with RESET_BACKEND=1"
  call POST /v1/auth/login "$(jq -c '{email, password}' "$CREDS")"
  [ "$STATUS" != 401 ] || fail "the saved operator credentials do not match this backend (its database was reset elsewhere?): rerun with RESET_BACKEND=1"
  [ "${STATUS:0:1}" = 2 ] || fail "POST /v1/auth/login: HTTP $STATUS $BODY"
  login=$BODY
  if [ "$(jq -r .status <<<"$login")" = mfa_required ]; then
    ticket=$(jq -r .mfa_ticket <<<"$login")
    secret=$(jq -r .totp_secret "$CREDS")
    call POST /v1/auth/login/mfa "{\"mfa_ticket\":\"$ticket\",\"code\":\"$(totp "$secret")\"}"
    if [ "$STATUS" = 401 ]; then # code of this step already used: wait for the next one
      sleep $((31 - $(date +%s) % 30))
      ok POST /v1/auth/login "$(jq -c '{email, password}' "$CREDS")" >/dev/null
      ticket=$(jq -r .mfa_ticket <<<"$BODY")
      ok POST /v1/auth/login/mfa "{\"mfa_ticket\":\"$ticket\",\"code\":\"$(totp "$secret")\"}" >/dev/null
    fi
  fi
  echo "signed in with the saved operator credentials"
fi
me=$(ok GET /v1/me)
[ "$(jq -r '.account.operator' <<<"$me")" = true ] && [ "$(jq -r '.account.mfa_required' <<<"$me")" = false ] \
  || fail "the session is not an operator with MFA: $(jq -c '.account | {operator, mfa_enabled, mfa_required}' <<<"$me")"
leftover=$(ok GET /v1/admin/nodes | jq '[.data[] | select(.hostname | test("^node[123]$"))] | length')
[ "$leftover" = 0 ] || fail "the backend still has $leftover node(s) named node1-3 from an earlier run; remove them or use RESET_BACKEND=1"
call GET /v1/admin/workloads
[ "$(jq --arg w "$WORKLOAD" '[.data[] | select(.name == $w)] | length' <<<"$BODY")" = 0 ] || fail "workload $WORKLOAD already exists"
T0=$(date -u +%Y-%m-%dT%H:%M:%SZ) # backend log window checked at the end
pass "0: operator session (setup or login with TOTP), fleet feature on, backend clean"

# ---------------------------------------------------------------------------
say "build and start the nodes (no token yet: the entrypoint waits)"
if [ "${SKIP_BUILD:-0}" != "1" ]; then "$here/build.sh"; fi
compose down -v --remove-orphans >/dev/null 2>&1 || true
NODE1_TOKEN="" NODE2_TOKEN="" NODE3_TOKEN="" OXARIUM_NODE_CA_PIN="" compose up -d node1 node2 node3 >/dev/null 2>&1 \
  || fail "docker compose up (dev/compose.yaml + dev/compose.backend.yaml)"
for n in 1 2 3; do
  wait_for "containerd on node$n" 60 nx "$n" ctr version
  IP[$n]=$(docker inspect -f '{{(index .NetworkSettings.Networks "oxarium-fleet").IPAddress}}' "oxarium-nodes-node$n-1")
done
echo "advertise addresses (oxarium-fleet): node1=${IP[1]} node2=${IP[2]} node3=${IP[3]}"

# ---------------------------------------------------------------------------
say "1. join with admin-API tokens; reused token and wrong CA pin rejected; ready/healthy; mesh"
new_token() { ok POST /v1/admin/join-tokens '{"pool":"compute"}'; }
join() { # node token pin [extra args]
  local n=$1 token=$2 pin=$3
  shift 3
  docker exec -e OXARIUM_NODE_JOIN_TOKEN="$token" "oxarium-nodes-node$n-1" \
    oxarium-node join --server "$SERVER" --ca-pin "$pin" "$@" 2>&1
}
created=$(new_token)
cmd=$(jq -r .command <<<"$created")
PIN=$(grep -oE 'sha256:[0-9a-f]{64}' <<<"$cmd")
[[ "$cmd" == "oxarium-node join --server https://"*" --token oxj_"*" --ca-pin $PIN" ]] || fail "unexpected join command shape"
echo "join command: oxarium-node join --server ${cmd#*--server } " | sed -E 's/oxj_[A-Za-z0-9_]+/oxj_<redacted>/'
echo "fleet CA pin: $PIN"
declare -A TOKEN
TOKEN[1]=$(jq -r .token <<<"$created")
TOKEN[2]=$(new_token | jq -r .token)
TOKEN[3]=$(new_token | jq -r .token)
t_join=$(now)
for n in 1 2 3; do
  t=$(now)
  out=$(join "$n" "${TOKEN[$n]}" "$PIN" --advertise-address "${IP[$n]}" --label "dev=true" --label "integration=true") \
    || fail "node$n join: $out"
  echo "node$n joined in $(since "$t") s: $(tail -1 <<<"$out")"
done
if out=$(join 3 "${TOKEN[1]}" "$PIN" --state-dir /tmp/reused --advertise-address 10.0.0.9); then
  fail "a reused token was accepted"
fi
grep -q "invalid, expired or already used" <<<"$out" || fail "reused token: unexpected error: $out"
echo "reused token: $(tail -1 <<<"$out")"
spare=$(new_token)
wrong_pin="sha256:$(printf '0%.0s' $(seq 1 64))"
if out=$(join 3 "$(jq -r .token <<<"$spare")" "$wrong_pin" --state-dir /tmp/pin --advertise-address 10.0.0.9); then
  fail "a wrong CA pin was accepted"
fi
echo "wrong pin: $(tail -1 <<<"$out")"
# The agent must not have sent the token: it is still unused on the server.
ok GET /v1/admin/join-tokens | jq -e --arg id "$(jq -r .id <<<"$spare")" '.data | any(.id == $id)' >/dev/null \
  || fail "the token sent with a wrong pin was consumed"
ok DELETE "/v1/admin/join-tokens/$(jq -r .id <<<"$spare")" >/dev/null
for n in 1 2 3; do
  NID[$n]=$(ok GET /v1/admin/nodes | jq -r --arg h "node$n" '.data[] | select(.hostname == $h and .status != "removed") | .id')
  [ -n "${NID[$n]}" ] || fail "node$n not listed"
done
echo "nodes: node1=${NID[1]} node2=${NID[2]} node3=${NID[3]}"
ready_healthy() { [ "$(ok GET /v1/admin/nodes | jq '[.data[] | select(.hostname | test("^node[123]$")) | select(.status == "ready" and .health == "healthy")] | length')" = 3 ]; }
wait_for "3 nodes ready/healthy" 60 ready_healthy
t_ready=$(since "$t_join")
for n in 1 2 3; do
  d=$(node_json "${NID[$n]}")
  [ "$(jq -r .advertise_address <<<"$d")" = "${IP[$n]}" ] || fail "node$n advertise_address $(jq -r .advertise_address <<<"$d")"
  [ "$(jq -r .labels.integration <<<"$d")" = true ] || fail "node$n labels $(jq -c .labels <<<"$d")"
  PUB[$n]=$(nx "$n" wg show oxarium0 public-key)
  echo "node$n: $(jq -c '{status, health, pool, overlay_address, instance_subnet, agent_version}' <<<"$d")"
done
mesh_up() { # every node: WireGuard peers == the other two keys == desired-state peers
  local n m want
  for n in 1 2 3; do
    want=$(for m in 1 2 3; do [ "$m" = "$n" ] || echo "${PUB[$m]}"; done | sort)
    [ "$(wg_peers "$n")" = "$want" ] && [ "$(desired_peers "$n")" = "$want" ] || return 1
  done
}
wait_for "WireGuard peers from the desired state" 60 mesh_up
for n in 1 2 3; do
  for m in 1 2 3; do
    [ "$m" = "$n" ] && continue
    ov=$(node_field "${NID[$m]}" overlay_address)
    nx "$n" ping -c1 -W2 "$ov" >/dev/null || fail "overlay ping node$n -> node$m ($ov)"
    ep=$(nx "$n" wg show oxarium0 endpoints | awk -v k="${PUB[$m]}" '$1 == k { print $2 }')
    [ "$ep" = "${IP[$m]}:51820" ] || fail "node$n: endpoint of node$m is $ep"
  done
done
for n in 1 2 3; do
  hs=$(nx "$n" wg show oxarium0 latest-handshakes | awk '$2 > 0' | wc -l)
  [ "$hs" = 2 ] || fail "node$n: $hs peers with a handshake"
done
pass "1: 3 nodes joined via admin-API tokens; reused token and wrong pin rejected (token not sent); ready/healthy after ${t_ready} s; mesh: 2 peers each = desired state, endpoints ip:51820, overlay ping 6/6"

# ---------------------------------------------------------------------------
say "2. system workload ($IMAGE), 2 replicas, spread, reachable over the overlay"
spec=$(jq -cn --arg image "$IMAGE" '{
  image: $image, args: ["--port", "8080"], env: { WHOAMI_NAME: "integration" },
  resources: { cpu_millis: 100, memory_bytes: 33554432 },
  ports: [ { name: "http", container_port: 8080, protocol: "tcp" } ], sandbox: "runc",
  health: { http_path: "/health", port: 8080, interval_s: 5, timeout_s: 2, failure_threshold: 3 } }')
t_wl=$(now)
created=$(ok POST /v1/admin/workloads "$(jq -cn --arg n "$WORKLOAD" --argjson s "$spec" '{name: $n, pool: "compute", replicas: 2, spec: $s}')")
WID=$(jq -r .id <<<"$created")
echo "workload $WID: $(jq -c '{generation, status}' <<<"$created")"
placed2() { [ "$(workload | jq '.status.placed')" = 2 ]; }
wait_for "2 instances placed" 30 placed2
t_placed=$(since "$t_wl")
running2() { [ "$(workload | jq '[.instances[] | select(.state == "running" and .healthy == true)] | length')" = 2 ]; }
wait_for "2 instances running and healthy" 300 running2
t_running=$(since "$t_wl")
instances
mapfile -t HOSTS < <(workload | jq -r '.instances[].node_id' | sort -u)
[ "${#HOSTS[@]}" = 2 ] || fail "replicas not spread over 2 nodes: ${HOSTS[*]}"
for n in 1 2 3; do [[ " ${HOSTS[*]} " == *" ${NID[$n]} "* ]] || FREE=$n; done
echo "replicas on node$(num_of "${HOSTS[0]}") and node$(num_of "${HOSTS[1]}"); node$FREE has none"
[ "$(workload | jq -r .status.unschedulable_reason)" = null ] || fail "unschedulable_reason set"
while read -r iid node _ addr; do
  n=$(num_of "$node")
  subnet=$(node_field "$node" instance_subnet)
  [ "${addr%.*}" = "$(cut -d/ -f1 <<<"${subnet%.*}")" ] || fail "address $addr not in node$n's $subnet"
  out=$(nx "$FREE" curl -fsS -m 5 "http://$addr:8080/") || fail "curl from node$FREE to $addr (node$n)"
  grep -q "Hostname: $(cid "$iid")" <<<"$out" || fail "unexpected whoami answer from $addr: $out"
  echo "node$FREE -> $addr (node$n, $subnet): $(grep Hostname <<<"$out")"
done < <(instances)
pass "2: placed on 2 distinct nodes in ${t_placed} s, both running+healthy after ${t_running} s (incl. pull), each reachable from node$FREE over WireGuard"

# ---------------------------------------------------------------------------
say "5. instance.restart through the admin API runs exactly once"
read -r RIID RNODE _ _ < <(instances | head -1)
RN=$(num_of "$RNODE")
RCID=$(cid "$RIID")
pid0=$(task_pid "$RN" "$RCID")
restarts0=$(workload | jq --arg i "$RIID" '.instances[] | select(.id == $i) | .restarts')
call POST "/v1/admin/instances/$RIID/restart"
[ "$STATUS" = 202 ] || fail "restart answered $STATUS: $BODY"
op=$BODY
OPID=$(jq -r .id <<<"$op")
echo "operation: $(jq -c '{id, kind, state, node_id}' <<<"$op")"
expect 409 conflict POST "/v1/admin/instances/$RIID/restart"
op_state() { nx "$RN" cat /var/lib/oxarium-node/operations.json | jq -r --arg id "$OPID" '.[$id].state // empty'; }
op_done() { [ "$(op_state)" = succeeded ]; }
t=$(now)
wait_for "operation succeeded on node$RN" 60 op_done
t_op=$(since "$t")
pid1=$(task_pid "$RN" "$RCID")
[ -n "$pid1" ] && [ "$pid1" != "$pid0" ] || fail "the task was not restarted ($pid0 -> $pid1)"
# The server stops listing it once the final result is reported; another
# restart is accepted again only then.
op_unlisted() { [ "$(nx "$RN" cat /var/lib/oxarium-node/desired.json | jq --arg id "$OPID" '[.operations[]? | select(.id == $id)] | length')" = 0 ]; }
wait_for "operation no longer in the desired state" 60 op_unlisted
sleep 25 # more than two report intervals: nothing may run it again
pid2=$(task_pid "$RN" "$RCID")
restarts1=$(workload | jq --arg i "$RIID" '.instances[] | select(.id == $i) | .restarts')
echo "task pid $pid0 -> $pid1 -> (25 s later) $pid2; restarts $restarts0 -> $restarts1"
[ "$pid1" = "$pid2" ] || fail "the task was restarted again"
[ "$restarts1" = $((restarts0 + 1)) ] || fail "restarts went $restarts0 -> $restarts1"
pass "5: instance.restart (202, a second request 409 conflict) succeeded once in ${t_op} s: pid $pid0 -> $pid1, restarts $restarts0 -> $restarts1, not re-run"

# ---------------------------------------------------------------------------
say "6. certificate renewal against the real backend; an agent restart keeps workloads"
# Pull the renewal forward: renew_after (the server's hint in node.json) set to
# 10 s after the join, then restart the agent: its renewer is due at once.
nodejson=$(nx "$RN" cat /var/lib/oxarium-node/node.json)
jq -c '.renew_after = (.joined_at | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601 + 10 | todateiso8601)' <<<"$nodejson" |
  docker exec -i "oxarium-nodes-node$RN-1" sh -c 'cat > /var/lib/oxarium-node/node.json'
serial0=$(nx "$RN" openssl x509 -in /var/lib/oxarium-node/node.crt -noout -serial)
apid0=$(agent_pid "$RN")
last0=$(node_field "$RNODE" last_report_at)
nx "$RN" pkill -TERM -x oxarium-node
renewed() { [ "$(nx "$RN" openssl x509 -in /var/lib/oxarium-node/node.crt -noout -serial)" != "$serial0" ]; }
t=$(now)
wait_for "node$RN renews its certificate" 30 renewed
t_renew=$(since "$t")
apid1=$(agent_pid "$RN")
[ -n "$apid1" ] && [ "$apid1" != "$apid0" ] || fail "the agent on node$RN was not restarted"
new_report() { [ "$(node_field "$RNODE" last_report_at)" != "$last0" ] && [ "$(node_field "$RNODE" health)" = healthy ]; }
wait_for "node$RN reports with the renewed certificate" 30 new_report
renew_after=$(nx "$RN" cat /var/lib/oxarium-node/node.json | jq -r .renew_after)
[[ "$renew_after" > "$(date -u -d '+15 hours' +%Y-%m-%dT%H:%M:%S)" ]] || fail "renew_after not moved forward: $renew_after"
pid3=$(task_pid "$RN" "$RCID")
[ "$pid3" = "$pid2" ] || fail "the agent restart restarted the instance ($pid2 -> $pid3)"
pass "6: agent on node$RN restarted and renewed its certificate in ${t_renew} s ($serial0 -> new, renew_after $renew_after); reports continue; instance pid $pid3 unchanged"

# ---------------------------------------------------------------------------
say "3. node failure: agent stopped -> suspect -> down -> rescheduled; back -> stale instance stopped"
read -r DIID DNODE _ _ < <(instances | grep -v "$RNODE" | head -1 || true)
[ -n "${DIID:-}" ] || read -r DIID DNODE _ _ < <(instances | head -1)
DN=$(num_of "$DNODE")
DCID=$(cid "$DIID")
apid=$(agent_pid "$DN")
nx "$DN" kill -STOP "$apid"
t_stop=$(now)
echo "SIGSTOP oxarium-node (pid $apid) on node$DN; its instance $DCID keeps running"
health_is() { [ "$(node_field "$1" health)" = "$2" ]; }
wait_for "node$DN suspect" 60 health_is "$DNODE" suspect
t_suspect=$(since "$t_stop")
wait_for "node$DN down" 180 health_is "$DNODE" down
t_down=$(since "$t_stop")
moved() { [ "$(running_on "${NID[$FREE]}")" = 1 ] && [ "$(workload | jq '[.instances[] | select(.state == "running")] | length')" = 2 ]; }
wait_for "replica rescheduled to node$FREE and running" 120 moved
t_resched=$(since "$t_stop")
[ "$(workload | jq --arg n "$DNODE" '[.instances[] | select(.node_id == $n)] | length')" = 0 ] || fail "node$DN still has instances in the desired state"
[ -n "$(task_pid "$DN" "$DCID")" ] || fail "the stale instance on node$DN died while the agent was stopped"
NEWIID=$(workload | jq -r --arg n "${NID[$FREE]}" '.instances[] | select(.node_id == $n) | .id')
NEWADDR=$(workload | jq -r --arg n "${NID[$FREE]}" '.instances[] | select(.node_id == $n) | .address')
nx "$DN" curl -fsS -m 5 "http://$NEWADDR:8080/" | grep -q "Hostname: $(cid "$NEWIID")" || fail "replacement not reachable from node$DN"
echo "suspect after ${t_suspect} s, down after ${t_down} s, replacement running on node$FREE after ${t_resched} s; stale $DCID still running on node$DN (agent frozen)"
nx "$DN" kill -CONT "$apid"
t_cont=$(now)
stale_gone() { [ -z "$(containers "$DN" | tr -d ' ')" ]; }
wait_for "node$DN stops the stale instance" 60 stale_gone
t_stale=$(since "$t_cont")
wait_for "node$DN healthy again" 60 health_is "$DNODE" healthy
t_healthy=$(since "$t_cont")
[ "$(workload | jq '.status.placed')" = 2 ] || fail "placement changed after node$DN came back"
audit_has node.health_changed "$DNODE" '.metadata.to == "down"' || fail "no audit event for node$DN going down"
audit_has node.health_changed "$DNODE" '.metadata.from == "down" and .metadata.to == "healthy"' || fail "no audit event for node$DN recovering"
pass "3: suspect ${t_suspect} s, down ${t_down} s, rescheduled+running on node$FREE ${t_resched} s after the stop; on return node$DN removed the stale instance in ${t_stale} s, healthy in ${t_healthy} s"

# ---------------------------------------------------------------------------
say "4. cordon/uncordon, drain (make-before-break), remove (fence)"
# Now: replicas on node$FREE and one other node; node$DN is empty.
C=$DN
ok POST "/v1/admin/nodes/${NID[$C]}/cordon" | jq -e '.status == "cordoned"' >/dev/null || fail "cordon"
ok POST "/v1/admin/nodes/${NID[$C]}/cordon" | jq -e '.status == "cordoned"' >/dev/null || fail "cordon again is not a no-op"
cordoned_seen() { [ "$(nx "$C" cat /var/lib/oxarium-node/desired.json | jq -r .node.status)" = cordoned ]; }
wait_for "node$C agent sees cordoned" 10 cordoned_seen
ok PATCH "/v1/admin/workloads/$WID" '{"replicas":3}' >/dev/null
placed3() { [ "$(workload | jq '[.instances[] | select(.state == "running")] | length')" = 3 ]; }
wait_for "3 replicas running" 120 placed3
[ "$(workload | jq --arg n "${NID[$C]}" '[.instances[] | select(.node_id == $n)] | length')" = 0 ] || fail "a replica was placed on cordoned node$C"
echo "replicas=3 with node$C cordoned: $(workload | jq -c '[.instances[].node_hostname]')"
ok PATCH "/v1/admin/workloads/$WID" '{"replicas":2}' >/dev/null
back2() { [ "$(workload | jq '.instances | length')" = 2 ]; }
wait_for "back to 2 replicas" 60 back2
ok POST "/v1/admin/nodes/${NID[$C]}/uncordon" | jq -e '.status == "ready"' >/dev/null || fail "uncordon"
ready_seen() { [ "$(nx "$C" cat /var/lib/oxarium-node/desired.json | jq -r .node.status)" = ready ]; }
wait_for "node$C agent sees ready" 10 ready_seen
pass "4a: cordon (idempotent) kept the 3rd replica off node$C; uncordon -> ready; the agent saw both"

# Drain a node that hosts a replica; node$C (empty, ready) takes the replacement.
D=$(num_of "$(workload | jq -r '.instances[0].node_id')")
host_d=$(node_field "${NID[$D]}" hostname)
expect 409 node_not_drained DELETE "/v1/admin/nodes/${NID[$D]}" "{\"confirm_name\":\"$host_d\"}"
OLD=$(workload | jq -r --arg n "${NID[$D]}" '.instances[] | select(.node_id == $n) | .id')
OLDCID=$(cid "$OLD")
ok POST "/v1/admin/nodes/${NID[$D]}/drain" | jq -e '.status == "draining"' >/dev/null || fail "drain"
t_drain=$(now)
min_running=99 t_new_run="" t_old_gone="" t_drained=""
while :; do
  w=$(workload)
  r=$(jq '[.instances[] | select(.state == "running")] | length' <<<"$w")
  [ "$r" -lt "$min_running" ] && min_running=$r
  if [ -z "$t_new_run" ] && [ "$(jq --arg n "${NID[$D]}" '[.instances[] | select(.node_id != $n and .state == "running")] | length' <<<"$w")" = 2 ]; then
    t_new_run=$(since "$t_drain")
  fi
  if [ -z "$t_old_gone" ] && [ "$(jq --arg i "$OLD" '[.instances[] | select(.id == $i)] | length' <<<"$w")" = 0 ]; then
    t_old_gone=$(since "$t_drain")
    [ -n "$t_new_run" ] || fail "the old instance was removed before its replacement ran"
  fi
  if [ -n "$t_old_gone" ] && [ "$(node_field "${NID[$D]}" drained)" = true ]; then t_drained=$(since "$t_drain"); break; fi
  [ "$(since "$t_drain" | cut -d. -f1)" -ge 180 ] && fail "drain did not finish in 180 s"
  sleep 0.3
done
[ "$min_running" -ge 2 ] || fail "running replicas dropped to $min_running during the drain"
gone_on_d() { [[ " $(containers "$D") " != *" $OLDCID "* ]]; }
wait_for "old container removed on node$D" 30 gone_on_d
echo "drain: replacement running ${t_new_run} s, old removed ${t_old_gone} s, drained=true ${t_drained} s; running never below $min_running"
pass "4b: drain make-before-break (replacement running at ${t_new_run} s, old removed at ${t_old_gone} s, min running $min_running), drained: true after ${t_drained} s"

expect 422 confirmation_mismatch DELETE "/v1/admin/nodes/${NID[$D]}" '{"confirm_name":"not-the-hostname"}'
ok DELETE "/v1/admin/nodes/${NID[$D]}" "{\"confirm_name\":\"$host_d\"}" >/dev/null
t_rm=$(now)
fenced() { docker logs "oxarium-nodes-node$D-1" 2>&1 | grep -q "exited with code 3"; }
wait_for "node$D fenced (exit code 3)" 60 fenced
t_fence=$(since "$t_rm")
[ -z "$(containers "$D" | tr -d ' ')" ] || fail "node$D still has containers"
for f in node.json node.key node.crt ca.crt wireguard.key desired.json; do
  nx "$D" test ! -e "/var/lib/oxarium-node/$f" || fail "node$D still has $f"
done
nx "$D" ip link show oxarium0 >/dev/null 2>&1 && fail "node$D still has oxarium0"
nx "$D" nft list table inet oxarium_node >/dev/null 2>&1 && fail "node$D still has its firewall table"
docker logs "oxarium-nodes-node$D-1" 2>&1 | grep -E "node_revoked|fenc" | tail -2 | cut -c1-240
dropped() { local n; for n in 1 2 3; do [ "$n" = "$D" ] && continue; wg_peers "$n" | grep -q "${PUB[$D]}" && return 1; [ "$(wg_peers "$n" | wc -l)" = 1 ] || return 1; done; }
wait_for "peers drop node$D" 30 dropped
t_peers=$(since "$t_rm")
[ "$(node_field "${NID[$D]}" status)" = removed ] || fail "node$D not removed"
[ "$(ok GET /v1/admin/nodes | jq --arg i "${NID[$D]}" '[.data[] | select(.id == $i)] | length')" = 0 ] || fail "removed node still listed"
for a in node.cordoned node.uncordoned; do audit_has "$a" "${NID[$C]}" || fail "no $a audit event for node$C"; done
for a in node.draining node.removed; do audit_has "$a" "${NID[$D]}" || fail "no $a audit event for node$D"; done
# The two remaining nodes still serve both replicas over the mesh.
for n in 1 2 3; do
  [ "$n" = "$D" ] && continue
  while read -r iid _ st addr; do
    [ "$st" = running ] || fail "instance $iid is $st after the removal"
    nx "$n" curl -fsS -m 5 "http://$addr:8080/" | grep -q "Hostname: $(cid "$iid")" || fail "node$n cannot reach $addr after the removal"
  done < <(instances)
done
pass "4c: remove -> node$D fenced (exit 3, containers/credentials/oxarium0/nft gone) ${t_fence} s after the DELETE; peers dropped it within ${t_peers} s; audit has cordoned/uncordoned/draining/removed; both replicas still reachable"
NID[$D]=""

# ---------------------------------------------------------------------------
say "backend log: no internal errors (e.g. deadlocks) or failed scheduler passes"
BACKEND_CONTAINER="${OXARIUM_BACKEND_CONTAINER:-oxarium-backend-1}"
errors=$(docker logs --since "$T0" "$BACKEND_CONTAINER" 2>&1 | grep -E 'ERROR|scheduler pass failed|deadlock' || true)
[ -z "$errors" ] || fail "backend logged errors during the run:
$errors"
pass "backend: no ERROR, deadlock or failed scheduler pass in its log since the run started"

summary
