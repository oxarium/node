#!/usr/bin/env bash
# End-to-end test of the dev fleet: fake control plane + 3 privileged
# "server" containers running containerd and oxarium-node.
#
#   dev/e2e.sh            build, run all steps, tear everything down
#   KEEP=1 dev/e2e.sh     leave the cluster running afterwards
#   SKIP_BUILD=1 ...      reuse dev/.bin and the images
#
# Touches only: compose project `oxarium-nodes`, network `oxarium-fleet`, its
# volumes, images oxarium-nodes/*, the probe container `oxarium-nodes-probe`.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
export COMPOSE_PROJECT_NAME=oxarium-nodes
ADMIN="http://127.0.0.1:${FAKECP_ADMIN_PORT:-8491}"
SERVER="https://fakecp:8443"
IMAGE="docker.io/traefik/whoami:v1.11.0"
IID="0193e2e0-0000-7000-8000-000000000001"   # instance on node1
IID2="0193e2e0-0000-7000-8000-000000000002"  # instance on node2
OPID="0193e2e0-0000-7000-8000-0000000000a1"
RESULTS=()

compose() { docker compose -f "$here/compose.yaml" "$@"; }
cleanup() {
  local code=$?
  if [ "${KEEP:-0}" = "1" ]; then
    echo "KEEP=1: cluster left running (docker compose -p oxarium-nodes -f dev/compose.yaml down -v to remove)"
  else
    docker rm -f oxarium-nodes-probe >/dev/null 2>&1 || true
    compose down -v --remove-orphans >/dev/null 2>&1 || true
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
  for n in 1 2 3; do echo "--- node$n agent log (tail)"; docker logs --tail 30 "oxarium-nodes-node$n-1" 2>&1 || true; done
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
api() { curl -fsS "$@"; }
nx() { local n=$1; shift; docker exec "oxarium-nodes-node$n-1" "$@"; }
node_id() { api "$ADMIN/admin/nodes" | jq -r --arg h "node$1" '.[] | select(.hostname == $h) | .id'; }
node_json() { api "$ADMIN/admin/nodes/$1"; }
reports() { node_json "$1" | jq -r '.reports'; }
inst() { node_json "$1" | jq -c --arg id "$2" '.last_report.instances[]? | select(.id == $id)'; }
inst_field() { inst "$1" "$2" | jq -r ".$3"; }
op_state() { node_json "$1" | jq -r --arg id "$2" '.last_report.operations[]? | select(.id == $id) | .state'; }
# PID of a running containerd task (empty if none).
task_pid() { nx "$1" ctr -n oxarium tasks ls 2>/dev/null | awk -v c="$2" '$1 == c && $3 == "RUNNING" { print $2 }'; }
containers() { nx "$1" ctr -n oxarium containers ls -q 2>/dev/null | sort | tr '\n' ' '; }
instance_json() { # id generation
  jq -cn --arg id "$1" --argjson gen "$2" --arg image "$IMAGE" '[{
    id: $id, workload_id: "0193e2e0-0000-7000-8000-0000000000ff", generation: $gen, kind: "container",
    desired_state: "running",
    spec: { image: $image, command: null, args: ["--port", "8080"], env: { WHOAMI_NAME: "e2e" },
            resources: { cpu_millis: 100, memory_bytes: 33554432 },
            ports: [ { name: "http", container_port: 8080, protocol: "tcp" } ], sandbox: "runc",
            health: { http_path: "/health", port: 8080, interval_s: 5, timeout_s: 2, failure_threshold: 3 } } }]'
}
put_instances() { api -X PUT -H 'content-type: application/json' -d "$2" "$ADMIN/admin/nodes/$1/instances" >/dev/null; }
put_operations() { api -X PUT -H 'content-type: application/json' -d "$2" "$ADMIN/admin/nodes/$1/operations" >/dev/null; }
new_token() { api -X POST -H 'content-type: application/json' -d "${1:-{\}}" "$ADMIN/admin/tokens" | jq -r .token; }
wait_reports() { # node count
  local start; start=$(reports "$1")
  wait_for "$2 new reports from $1" $((10 * $2 + 20)) bash -c "[ \$(curl -fsS $ADMIN/admin/nodes/$1 | jq .reports) -ge $((start + $2)) ]"
}
running_gen() { [ "$(inst_field "$1" "$2" state)" = running ] && [ "$(inst_field "$1" "$2" generation)" = "$3" ]; }

# ---------------------------------------------------------------------------
say "build and start"
if [ "${SKIP_BUILD:-0}" != "1" ]; then "$here/build.sh"; fi
compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d
wait_for "fake control plane admin API" 60 api "$ADMIN/admin/ca"
PIN=$(api "$ADMIN/admin/ca" | jq -r .pin)
echo "fleet CA pin: $PIN"
for n in 1 2 3; do wait_for "containerd on node$n" 60 nx "$n" ctr version; done

# ---------------------------------------------------------------------------
say "1. join with single-use tokens; reused and expired tokens are rejected"
declare -A TOKEN
for n in 1 2 3; do
  TOKEN[$n]=$(new_token '{"pool":"compute"}')
  ip=$(nx "$n" hostname -i | awk '{print $1}')
  docker exec -e OXARIUM_NODE_JOIN_TOKEN="${TOKEN[$n]}" "oxarium-nodes-node$n-1" \
    oxarium-node join --server "$SERVER" --ca-pin "$PIN" --advertise-address "$ip" --label "e2e=true" \
    || fail "node$n join"
done
if out=$(docker exec -e OXARIUM_NODE_JOIN_TOKEN="${TOKEN[1]}" oxarium-nodes-node3-1 \
  oxarium-node join --server "$SERVER" --ca-pin "$PIN" --state-dir /tmp/reused --advertise-address 10.0.0.9 2>&1); then
  fail "a reused token was accepted"
fi
echo "reused token: $out"
grep -q "invalid, expired or already used" <<<"$out" || fail "reused token: unexpected error"
expired=$(new_token '{"pool":"compute","ttl_seconds":-1}')
if out=$(docker exec -e OXARIUM_NODE_JOIN_TOKEN="$expired" oxarium-nodes-node3-1 \
  oxarium-node join --server "$SERVER" --ca-pin "$PIN" --state-dir /tmp/expired --advertise-address 10.0.0.9 2>&1); then
  fail "an expired token was accepted"
fi
echo "expired token: $out"
grep -q "invalid, expired or already used" <<<"$out" || fail "expired token: unexpected error"
wrong_pin="sha256:$(printf '0%.0s' $(seq 1 64))"
if out=$(docker exec -e OXARIUM_NODE_JOIN_TOKEN="$(new_token)" oxarium-nodes-node3-1 \
  oxarium-node join --server "$SERVER" --ca-pin "$wrong_pin" --state-dir /tmp/pin --advertise-address 10.0.0.9 2>&1); then
  fail "a wrong CA pin was accepted"
fi
echo "wrong pin: $out"
wait_for "3 nodes ready" 60 bash -c "[ \$(curl -fsS $ADMIN/admin/nodes | jq '[.[] | select(.status == \"ready\")] | length') -eq 3 ]"
N1=$(node_id 1); N2=$(node_id 2); N3=$(node_id 3)
echo "nodes: node1=$N1 node2=$N2 node3=$N3"
[ "$(api "$ADMIN/admin/nodes" | jq length)" = 3 ] || fail "expected exactly 3 nodes"
for n in 1 2 3; do
  wait_for "node$n WireGuard peers" 60 bash -c "[ \$(docker exec oxarium-nodes-node$n-1 wg show oxarium0 peers | wc -l) -eq 2 ]"
done
OV1=$(node_json "$N1" | jq -r .overlay_address)
wait_for "overlay ping node3 -> node1" 60 nx 3 ping -c1 -W2 "$OV1"
pass "1: 3 nodes joined with single-use tokens; reused, expired and wrong-pin joins rejected; mesh up"

# ---------------------------------------------------------------------------
say "2. container instance on node1, reachable over WireGuard from node3"
put_instances "$N1" "$(instance_json "$IID" 1)"
wait_for "instance running on node1" 240 running_gen "$N1" "$IID" 1
ADDR=$(inst_field "$N1" "$IID" address)
SUBNET1=$(node_json "$N1" | jq -r .instance_subnet)
echo "instance address $ADDR (node1 subnet $SUBNET1)"
[ "${ADDR%.*}" = "${SUBNET1%.*}" ] || fail "address $ADDR is not in $SUBNET1"
out=$(nx 3 curl -fsS -m 5 "http://$ADDR:8080/") || fail "curl from node3 to $ADDR"
echo "$out" | head -3
grep -q "Hostname: i-$IID-g1" <<<"$out" || fail "unexpected whoami response"
wait_for "instance healthy" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq -r --arg id $IID '.last_report.instances[] | select(.id == \$id) | .healthy')\" = true ]"
pass "2: instance runs at $ADDR in node1's subnet $SUBNET1, healthy, curl from node3 over WireGuard OK"

# ---------------------------------------------------------------------------
say "3. restarting oxarium-node on node1 does not restart the container"
CID1="i-$IID-g1"
pid_before=$(task_pid 1 "$CID1")
started_before=$(inst_field "$N1" "$IID" started_at)
agent_before=$(nx 1 pgrep -x oxarium-node)
nx 1 pkill -TERM -x oxarium-node
wait_for "agent restarted" 30 bash -c "p=\$(docker exec oxarium-nodes-node1-1 pgrep -x oxarium-node) && [ -n \"\$p\" ] && [ \"\$p\" != $agent_before ]"
wait_reports "$N1" 2
pid_after=$(task_pid 1 "$CID1")
started_after=$(inst_field "$N1" "$IID" started_at)
echo "task pid $pid_before -> $pid_after, started_at $started_before -> $started_after"
[ -n "$pid_before" ] && [ "$pid_before" = "$pid_after" ] || fail "task pid changed"
[ "$started_before" = "$started_after" ] || fail "started_at changed"
pass "3: agent restarted (pid $agent_before -> new); task pid $pid_after and started_at $started_after unchanged"

# ---------------------------------------------------------------------------
say "4. control plane stopped: instance keeps running; agent converges on reconnect"
compose stop fakecp >/dev/null
sleep 15
[ "$(task_pid 1 "$CID1")" = "$pid_after" ] || fail "instance changed while the control plane was down"
nx 3 curl -fsS -m 5 "http://$ADDR:8080/" >/dev/null || fail "instance unreachable while the control plane was down"
nx 1 ctr -n oxarium tasks kill -s SIGKILL "$CID1"
wait_for "crashed instance restarted offline" 60 bash -c "p=\$(docker exec oxarium-nodes-node1-1 ctr -n oxarium tasks ls | awk '\$1 == \"$CID1\" && \$3 == \"RUNNING\" {print \$2}') && [ -n \"\$p\" ] && [ \"\$p\" != $pid_after ]"
compose start fakecp >/dev/null
wait_for "fake control plane back" 60 api "$ADMIN/admin/ca"
wait_reports "$N1" 2
restarts=$(inst_field "$N1" "$IID" restarts)
[ "$restarts" -ge 1 ] || fail "restart after the offline crash not reported"
pass "4: instance kept running with the control plane down, crash restarted offline (restarts=$restarts), reports resumed"

# ---------------------------------------------------------------------------
say "5. generation change replaces; removal stops and removes"
put_instances "$N1" "$(instance_json "$IID" 2)"
wait_for "generation 2 running" 120 running_gen "$N1" "$IID" 2
wait_for "generation 1 removed" 60 bash -c "[ \"\$(docker exec oxarium-nodes-node1-1 ctr -n oxarium containers ls -q | tr -d '\n')\" = i-$IID-g2 ]"
ADDR2=$(inst_field "$N1" "$IID" address)
nx 3 curl -fsS -m 5 "http://$ADDR2:8080/" | grep -q "Hostname: i-$IID-g2" || fail "generation 2 not reachable"
echo "containers after replacement: $(containers 1)"
put_instances "$N1" "[]"
wait_for "instance removed" 60 bash -c "[ -z \"\$(docker exec oxarium-nodes-node1-1 ctr -n oxarium containers ls -q)\" ]"
wait_for "removal reported" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq '.last_report.instances | length')\" = 0 ]"
[ -z "$(nx 1 ls /run/oxarium-node/netns)" ] || fail "network namespace left behind"
[ -z "$(nx 1 ls /run/oxarium-node/instances)" ] || fail "instance files left behind"
[ -z "$(nx 1 ls /var/log/oxarium-node)" ] || fail "instance logs left behind"
[ -z "$(nx 1 ctr -n oxarium snapshots ls | tail -n +2 | awk '$1 ~ /^i-/')" ] || fail "snapshot left behind"
pass "5: generation 1 -> 2 replaced (now at $ADDR2), removal deleted the container, snapshot, netns, files and logs"

# ---------------------------------------------------------------------------
say "6. instance.restart runs exactly once, even when listed again"
put_instances "$N1" "$(instance_json "$IID" 3)"
wait_for "generation 3 running" 120 running_gen "$N1" "$IID" 3
CID3="i-$IID-g3"
pid0=$(task_pid 1 "$CID3")
op="[{\"id\":\"$OPID\",\"kind\":\"instance.restart\",\"params\":{\"instance_id\":\"$IID\"}}]"
put_operations "$N1" "$op"
wait_for "operation succeeded" 60 bash -c "[ \"\$(curl -fsS $ADMIN/admin/nodes/$N1 | jq -r '.last_report.operations[]? | select(.id == \"$OPID\") | .state')\" = succeeded ]"
pid1=$(task_pid 1 "$CID3")
[ -n "$pid1" ] && [ "$pid1" != "$pid0" ] || fail "the operation did not restart the task"
restarts1=$(inst_field "$N1" "$IID" restarts)
put_operations "$N1" "$op"
wait_reports "$N1" 3
pid2=$(task_pid 1 "$CID3")
restarts2=$(inst_field "$N1" "$IID" restarts)
echo "task pid $pid0 -> $pid1 (operation) -> $pid2 (listed again); restarts $restarts1 -> $restarts2"
[ "$pid1" = "$pid2" ] && [ "$restarts1" = "$restarts2" ] || fail "the operation ran twice"
nx 1 grep -q "$OPID" /var/lib/oxarium-node/operations.json || fail "operation id not persisted"
pass "6: instance.restart ran once (pid $pid0 -> $pid1), re-listing did not run it again (pid $pid2, restarts $restarts2)"

# ---------------------------------------------------------------------------
say "idle footprint of oxarium-node on node1 (1 instance, health checks every 5 s, reports every 5 s)"
apid=$(nx 1 pgrep -x oxarium-node)
sleep 20
rss_kb=$(nx 1 awk '/^VmRSS/ {print $2}' "/proc/$apid/status")
t0=$(nx 1 awk '{print $14 + $15}' "/proc/$apid/stat")
sleep 60
t1=$(nx 1 awk '{print $14 + $15}' "/proc/$apid/stat")
hz=$(nx 1 getconf CLK_TCK)
cpu=$(awk -v a="$t0" -v b="$t1" -v hz="$hz" 'BEGIN { printf "%.3f", (b - a) / hz / 60 * 100 }')
echo "oxarium-node RSS: ${rss_kb} kB; CPU over 60 s: ${cpu}%"
[ "$rss_kb" -lt 20480 ] || fail "idle RSS ${rss_kb} kB is not below 20 MB"
pass "idle: RSS ${rss_kb} kB (< 20 MB), CPU ${cpu}% over 60 s"

# ---------------------------------------------------------------------------
say "7. revoking node2 stops its instances and wipes its credentials"
put_instances "$N2" "$(instance_json "$IID2" 1)"
wait_for "instance running on node2" 240 running_gen "$N2" "$IID2" 1
api -X POST "$ADMIN/admin/nodes/$N2/revoke" >/dev/null
wait_for "node2 agent fenced (exit 3)" 90 bash -c "docker logs oxarium-nodes-node2-1 2>&1 | grep -q 'exited with code 3'"
[ -z "$(nx 2 ctr -n oxarium containers ls -q)" ] || fail "node2 still has containers"
for f in node.json node.key node.crt ca.crt wireguard.key desired.json; do
  nx 2 test ! -e "/var/lib/oxarium-node/$f" || fail "node2 still has $f"
done
nx 2 ip link show oxarium0 >/dev/null 2>&1 && fail "node2 still has oxarium0"
nx 2 nft list table inet oxarium_node >/dev/null 2>&1 && fail "node2 still has the firewall table"
for n in 1 3; do
  wait_for "node$n dropped node2 as a peer" 60 bash -c "[ \$(docker exec oxarium-nodes-node$n-1 wg show oxarium0 peers | wc -l) -eq 1 ]"
done
docker logs oxarium-nodes-node2-1 2>&1 | grep -E "node_revoked|exited with code 3" | tail -3
pass "7: node2 fenced: instances removed, credentials/state wiped, mesh torn down, peers removed on node1/node3"

# ---------------------------------------------------------------------------
say "8. traffic from the docker network (outside the overlay) to an instance is dropped"
N1_IP=$(nx 1 hostname -i | awk '{print $1}')
ADDR3=$(inst_field "$N1" "$IID" address)
drops() {
  nx 1 nft -j list chain inet oxarium_node forward |
    jq '[.nftables[] | .rule? | select(. != null) | select(.comment == "default deny into instances") | .expr[] | .counter? | select(. != null) | .packets] | add'
}
before=$(drops)
set +e
docker run --rm --name oxarium-nodes-probe --network oxarium-fleet --cap-add NET_ADMIN --entrypoint sh oxarium-nodes/node:dev -c \
  "ping -c1 -W2 $N1_IP >/dev/null && echo 'node1 reachable from the probe' && ip route add 10.96.0.0/12 via $N1_IP && curl -sS -m 5 http://$ADDR3:8080/"
probe=$?
set -e
after=$(drops)
echo "probe exit code $probe; default-deny drop counter $before -> $after"
[ "$probe" -ne 0 ] || fail "the instance was reachable from outside the overlay"
[ "$after" -gt "$before" ] || fail "the drop was not done by the agent's firewall"
nx 3 curl -fsS -m 5 "http://$ADDR3:8080/" >/dev/null || fail "the instance is no longer reachable over the overlay"
pass "8: probe on oxarium-fleet (routed via node1) timed out; nftables default-deny counter $before -> $after; overlay access still works"

summary
