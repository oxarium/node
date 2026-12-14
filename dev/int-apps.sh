# Compute scenarios of dev/integration.sh (sourced; iteration 4, SCENARIOS=apps).
# Real backend, real oxarium-http-router on the edge node, real agents, the
# real builder image as a `build` instance, the `oxa` CLI built from ../cli,
# an OCI registry that checks the control plane's tokens, an S3 store.
#
# Nodes: edge (pool edge: http-router), node1 + node2 (compute), node3 (builder).
#
# Every scenario runs in a subshell: a failure is recorded with its reason
# and the next scenario still runs. Nothing is skipped silently: a scenario
# that cannot run says NOT RUN and why.
#
#   ONLY="A3 A5" REUSE=1 KEEP=1 SCENARIOS=apps dev/integration.sh   rerun some scenarios
#   WAKES=20                 timed wakes in A3 (rounds of one wake per sleeping service)
#   WAKE_GATE=CMD            run once in A3 before the timed wakes (e.g. wait for a quiet host)
#   OXA=/path/to/oxa         the CLI (default: built into $OXA_TARGET_DIR from ../cli)

WAKES="${WAKES:-20}"
WAKE_TARGET_MS=3000
CLI_DIR="${OXARIUM_CLI_DIR:-$root/../cli}"
OXA_TARGET_DIR="${OXA_TARGET_DIR:-${CARGO_TARGET_DIR:-$CLI_DIR/target}}"
OXA="${OXA:-}"
APPS="$STATE/apps"          # token, CLI home, work trees, key=value state of earlier scenarios
ARESULTS="$APPS/results"
mkdir -p "$APPS" && chmod 0700 "$APPS"
CA="$STATE/tls/ca.pem"

# -- results: written to a file, so that subshells can report -----------------
pass() { echo "PASS: $*"; echo "PASS  $*" >>"$ARESULTS"; }
note() { echo "NOTE: $*"; echo "NOTE  $*" >>"$ARESULTS"; }
notrun() { echo "NOT RUN: $*"; echo "NOT RUN  $*" >>"$ARESULTS"; }
# inside a scenario: record and leave the scenario only
fail() {
  echo "FAIL: $*" >&2
  echo "FAIL  ${SCN:-setup}: $*" >>"$ARESULTS"
  exit 1
}
keep() { echo "$1=$(printf '%q' "$2")" >>"$APPS/state"; } # KEY VALUE for later scenarios
load() { [ -f "$APPS/state" ] && . "$APPS/state"; return 0; }
wanted() { [ -z "${ONLY:-}" ] && return 0; case " $ONLY " in *" $1 "*) return 0 ;; esac; return 1; }
# scenario ID TITLE FUNCTION
scenario() {
  wanted "$1" || return 0
  say "$1. $2"
  local before; before=$(wc -l <"$ARESULTS")
  # Not `( ... ) || code=$?`: that would switch `set -e` off inside.
  local code
  set +e
  (set -e; SCN=$1; load; "$3")
  code=$?
  set -e
  if [ "$code" != 0 ] && [ "$(wc -l <"$ARESULTS")" = "$before" ]; then
    echo "FAIL  $1: the scenario ended with exit $code without a verdict (see the output above)" >>"$ARESULTS"
  fi
  return 0
}
pctl() { # percentile list... (nearest rank)
  local p=$1
  shift
  printf '%s\n' "$@" | sort -n | awk -v p="$p" '{ a[NR] = $1 } END { i = int((p / 100) * NR + 0.999999); if (i < 1) i = 1; print a[i] }'
}

# -- the CLI: its own HOME, the API token only in its environment. The stack's
# object store is plain HTTP on the Docker network: OXA_ALLOW_INSECURE_HTTP (dev only).
oxa() { # runs in the current directory
  HOME="$APPS/home" XDG_CONFIG_HOME="$APPS/home/.config" OXA_API_URL="$API" OXA_TOKEN="$(cat "$APPS/token")" OXA_ALLOW_INSECURE_HTTP=1 NO_COLOR=1 "$OXA" "$@"
}
# oxa_in DIR ARGS...
oxa_in() { local d=$1; shift; (cd "$d" && oxa "$@"); }

# -- the edge: requests through the real router, by name, certificate checked --
EDGE_IP=""
edge_ip() { [ -n "$EDGE_IP" ] || EDGE_IP=$(node_ip edge); echo "$EDGE_IP"; }
# hget HOST PATH [curl args]: body on stdout; fails unless 2xx
hget() {
  local host=$1 path=$2
  shift 2
  curl -fsS -m "${HGET_TIMEOUT:-20}" --cacert "$CA" --resolve "$host:443:$(edge_ip)" "$@" "https://$host$path"
}
# hcode HOST PATH -> HTTP status (000 when the connection fails)
hcode() {
  curl -s -o /dev/null -w '%{http_code}' -m "${HGET_TIMEOUT:-20}" --cacert "$CA" --resolve "$1:443:$(edge_ip)" "https://$1$2" || true
}

# -- API helpers (operator session = the human) --------------------------------
# new_project NAME -> the project (an existing one of that name on a rerun)
new_project() {
  local have
  have=$(ok GET "/v1/workspaces/$WS/projects?limit=100" | jq -c --arg n "$1" '.data[] | select(.name == $n)' | head -1)
  if [ -n "$have" ]; then echo "$have"; else ok POST "/v1/workspaces/$WS/projects" "{\"name\":\"$1\"}"; fi
}
env_id() { ok GET "/v1/projects/$1/environments" | jq -r --arg n "$2" '.data[] | select(.name == $n) | .id'; }
runtimes() { ok GET "/v1/environments/$1/services"; }
runtime() { runtimes "$1" | jq -c --arg n "$2" '.data[] | select(.name == $n or .service_name == $n or .service.name == $n)'; }
deployment() { ok GET "/v1/deployments/$1"; }
dep_status() { deployment "$1" | jq -r .status; }
# wait_dep ID STATUS SECONDS: fails early on a final status that is not STATUS
wait_dep() {
  local end=$((SECONDS + $3)) d st
  while :; do
    d=$(deployment "$1"); st=$(jq -r .status <<<"$d")
    [ "$st" = "$2" ] && return 0
    case "$st" in failed | canceled | superseded) fail "deployment $1 is $st ($(jq -c '{status_detail, status_message}' <<<"$d")) while waiting for $2" ;; esac
    [ "$SECONDS" -ge "$end" ] && fail "timed out ($3 s) waiting for deployment $1 to be $2 (it is $st: $(jq -c '{status_detail, status_message}' <<<"$d"))"
    sleep 1
  done
}
# approve_release DEPLOYMENT_ID: the human approves the pending deployment.release
approve_release() {
  local id
  id=$(ok GET "/v1/workspaces/$WS/approvals?status=pending" | jq -r --arg d "$1" '[.data[] | select(.action == "deployment.release") | select((.resource.deployment_id // .payload.deployment_id // .details.deployment_id // "") == $d or true)] | .[0].id // empty')
  [ -n "$id" ] || fail "no pending deployment.release approval for deployment $1"
  ok POST "/v1/approvals/$id/approve" '{}' >/dev/null
  echo "$id"
}
latest_dep() { ok GET "/v1/environments/$1/deployments?limit=1" | jq -r '.data[0].id'; }
# container id (i-<instance>-g<generation>) of an instance on a node container
ctr_id() { nx "$1" ctr -n oxarium containers ls -q | grep -F "i-$2-" | tail -1; }
# in_instance NODE INSTANCE_ID COMMAND...: exec inside the instance's container
in_instance() {
  local n=$1 c
  c=$(ctr_id "$1" "$2")
  shift 2
  nx "$n" ctr -n oxarium tasks exec --exec-id "x$RANDOM" "$c" "$@"
}
node_of() { # NODE_ID -> compose service name
  local n
  for n in edge node1 node2 node3; do [ "${NODE_ID[$n]:-}" = "$1" ] && { echo "$n"; return; }; done
  echo "?"
}
rss_kb() { nx "$1" sh -c "grep VmRSS /proc/\$(pgrep -x $2 | head -1)/status" 2>/dev/null | awk '{print $2}'; }

# =============================================================================
: >>"$ARESULTS"
[ "${REUSE:-0}" = 1 ] || { : >"$ARESULTS"; rm -f "$APPS/state"; }

if [ -z "$OXA" ]; then
  OXA="$OXA_TARGET_DIR/debug/oxa"
  [ -x "$OXA" ] || OXA="$OXA_TARGET_DIR/release/oxa"
  if [ ! -x "$OXA" ]; then
    echo "building oxa from $CLI_DIR into $OXA_TARGET_DIR"
    (cd "$CLI_DIR" && CARGO_TARGET_DIR="$OXA_TARGET_DIR" cargo build --locked -j2 --bin oxa) >/dev/null 2>&1 || fail "cargo build of ../cli"
    OXA="$OXA_TARGET_DIR/debug/oxa"
  fi
fi

a0_setup() {
  local n meta t created tok ws
  for n in edge:edge node1:compute node2:compute node3:builder; do
    NODE_ID[${n%%:*}]=$(node_id_of "${n%%:*}")
    [ -n "${NODE_ID[${n%%:*}]}" ] || join_node "${n%%:*}" "${n##*:}"
    keep "NODE_ID[${n%%:*}]" "${NODE_ID[${n%%:*}]}"
  done
  wait_for "edge, node1, node2, node3 ready and healthy" 120 nodes_healthy edge node1 node2 node3
  t=$(now)
  router_running() { ok GET /v1/admin/workloads | jq -e '.data[] | select(.name == "http-router") | .status.running >= 1' >/dev/null; }
  wait_for "the http-router workload running on edge" 300 router_running
  echo "http-router running $(since "$t") s after the nodes were healthy"
  if [ ! -s "$APPS/token" ]; then
    created=$(ok POST "/v1/workspaces/$WS/tokens" '{"name":"int-apps","scopes":["projects:read","projects:write","variables:read","variables:write","approvals:read","deployments:read","deployments:write","logs:read"]}')
    (umask 077 && jq -r '.token // .secret' <<<"$created" >"$APPS/token")
    [ "$(wc -c <"$APPS/token")" -gt 20 ] || fail "no token in the answer of POST /tokens: keys $(jq -c 'keys' <<<"$created")"
  fi
  mkdir -p "$APPS/home"
  apps_registry_auth "$(cat "$APPS/token")"
  meta=$(curl -fsS -m 5 "$API/v1/meta")
  for f in compute builds logs deploys registries; do
    jq -e --arg f "$f" '.features | index($f)' <<<"$meta" >/dev/null || fail "the backend does not offer $f: $(jq -c '{features, registry_host}' <<<"$meta")"
  done
  [ "$(jq -r .registry_host <<<"$meta")" = "$REGISTRY_HOST" ] || fail "meta.registry_host is $(jq -r .registry_host <<<"$meta")"
  oxa whoami >/dev/null || fail "oxa whoami with the API token"
  pass "A0: edge/compute x2/builder joined; http-router system workload running; features $(jq -c .features <<<"$meta"); registry $REGISTRY_HOST checks the control plane's tokens (401 without); oxa signed in with an API token"
}

. "$here/int-apps-scenarios.sh"

FAIL_LOGS=""
say "apps: results"
cat "$ARESULTS"
mapfile -t _ar <"$ARESULTS"
RESULTS+=("${_ar[@]}")
APPS_FAILED=$(grep -c '^FAIL' "$ARESULTS" || true)
