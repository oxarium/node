# Shared by dev/integration.sh and dev/int-stack.sh (sourced, bash): the
# integration stack of dev/compose.int.yaml and an operator session against
# its real control plane.
#
# Everything lives in compose project $PROJECT (default `oxarium-int`) and in
# dev/.integration/ (git-ignored: generated secrets, operator credentials,
# cookie jar). The development stack (project `oxarium`) is never touched.

here="${here:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
root="$(cd "$here/.." && pwd)"
BACKEND_DIR="${OXARIUM_BACKEND_DIR:-$root/../backend}"
ROUTER_DIR="${OXARIUM_ROUTER_DIR:-$root/../router}"
PROJECT="${OXARIUM_INT_PROJECT:-oxarium-int}"
API_PORT="${INT_API_PORT:-8580}"
REGISTRY_PORT="${INT_REGISTRY_PORT:-5590}"
API="http://127.0.0.1:$API_PORT"
ORIGIN="http://127.0.0.1:$API_PORT"
SERVER="https://backend:8443"
STATE="$here/.integration"
ENVFILE="$STATE/stack.env"
CREDS="$STATE/admin.json"
JAR="$STATE/cookies"
BUCKET="${INT_BUCKET:-oxarium-int}"
RESULTS=()
IN_TEARDOWN=0

# INT_COMPOSE_EXTRA: more compose files (colon-separated), e.g. the dashboard's
# self-host overlay.
compose() {
  local extra=() f
  IFS=: read -ra files <<<"${INT_COMPOSE_EXTRA:-}"
  for f in "${files[@]}"; do [ -n "$f" ] && extra+=(-f "$f"); done
  docker compose -p "$PROJECT" --project-directory "$BACKEND_DIR" --env-file "$ENVFILE" \
    -f "$BACKEND_DIR/compose.yaml" -f "$here/compose.int.yaml" "${extra[@]}" "$@"
}
# Container of a compose service; a bare number N means nodeN.
cname() {
  case "$1" in
    [0-9]*) echo "$PROJECT-node$1-1" ;;
    *) echo "$PROJECT-$1-1" ;;
  esac
}
# nx NODE COMMAND...: run inside a node container (1, 2, 3, db, dbp, edge).
nx() { local n=$1; shift; docker exec "$(cname "$n")" "$@"; }
nxi() { local n=$1; shift; docker exec -i "$(cname "$n")" "$@"; }

say() { printf '\n=== %s\n' "$*"; }
pass() { echo "PASS: $*"; RESULTS+=("PASS  $*"); }
note() { echo "NOTE: $*"; RESULTS+=("NOTE  $*"); }
summary() { printf '\n=== summary\n'; printf '%s\n' "${RESULTS[@]}"; }
fail() {
  echo "FAIL: $*" >&2
  RESULTS+=("FAIL  $*")
  summary >&2
  local c
  for c in ${FAIL_LOGS:-}; do
    echo "--- $c log (tail)" >&2
    docker logs --tail 25 "$(cname "$c")" 2>&1 | cut -c1-400 >&2 || true
  done
  exit 1
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
ms_since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%d", (b - a) * 1000 }'; }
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
rand_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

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
  out=$(printf '%s' "${3:-}" | curl -sS -m "${CALL_TIMEOUT:-30}" -b "$JAR" -c "$JAR" -H "Origin: $ORIGIN" -H 'Accept: application/json' \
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

# ---------------------------------------------------------------- stack

# stack_env: fresh secrets and settings for this stack (0600, git-ignored).
stack_env() {
  mkdir -p "$STATE" && chmod 0700 "$STATE"
  rm -f "$CREDS" "$JAR"
  (umask 077 && cat >"$ENVFILE" <<ENV
POSTGRES_PASSWORD=$(rand_hex 24)
POSTGRES_OWNER_PASSWORD=$(rand_hex 24)
POSTGRES_APP_PASSWORD=$(rand_hex 24)
ENCRYPTION_KEY=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
ENCRYPTION_KEY_ID=k1
SETUP_TOKEN=$(rand_hex 24)
REQUIRE_MFA=${REQUIRE_MFA:-true}
LOG_LEVEL=${INT_BACKEND_LOG_LEVEL:-info}
INT_BUCKET=$BUCKET
ENV
  )
}
env_value() { grep -E "^$1=" "$ENVFILE" | cut -d= -f2-; }
env_set() { # KEY VALUE
  grep -vE "^$1=" "$ENVFILE" >"$ENVFILE.tmp" || true
  echo "$1=$2" >>"$ENVFILE.tmp"
  mv "$ENVFILE.tmp" "$ENVFILE"
}

# pushed_ref LOCAL_IMAGE REPOSITORY:TAG -> prints REPOSITORY:TAG@sha256:... after pushing
# to the stack's registry (reached as 127.0.0.1:$REGISTRY_PORT from the host).
push_image() {
  local remote="127.0.0.1:$REGISTRY_PORT/$2" digest
  docker tag "$1" "$remote"
  docker push -q "$remote" >/dev/null || return 1
  digest=$(curl -fsSI -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    "http://127.0.0.1:$REGISTRY_PORT/v2/${2%%:*}/manifests/${2##*:}" | tr -d '\r' | awk 'tolower($1) == "docker-content-digest:" { print $2 }')
  docker rmi "$remote" >/dev/null 2>&1 || true
  [ -n "$digest" ] || return 1
  echo "$2@$digest"
}

# stack_up: build what is missing, start the data plane, push the images,
# start the control plane and the node containers (not joined yet).
stack_up() {
  local t ref
  stack_env
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  if [ "${SKIP_BUILD:-0}" != "1" ]; then
    t=$(now)
    "$here/build.sh" >/dev/null || fail "dev/build.sh"
    docker build -q -t oxarium-postgres:int "$root/images/postgres" >/dev/null || fail "build of images/postgres"
    docker build -q -t oxarium-router:int "$ROUTER_DIR" >/dev/null || fail "build of ../router"
    compose build -q backend >/dev/null 2>&1 || fail "build of ../backend"
    echo "images built in $(since "$t") s"
  fi
  for image in oxarium-nodes/node:dev oxarium-postgres:int oxarium-router:int oxarium-backend:int; do
    docker image inspect "$image" >/dev/null 2>&1 || fail "image $image is missing (run without SKIP_BUILD=1)"
  done
  compose up -d registry s3 >/dev/null 2>&1 || fail "docker compose up registry s3"
  wait_for "registry" 60 curl -fsS "http://127.0.0.1:$REGISTRY_PORT/v2/"
  wait_for "S3 store" 120 docker exec "$(cname s3)" sh -c "echo 's3.bucket.list' | weed shell"
  docker exec "$(cname s3)" sh -c "echo 's3.bucket.create -name $BUCKET' | weed shell" >/dev/null || fail "bucket $BUCKET"
  ref=$(push_image oxarium-postgres:int oxarium/postgres:18.7-1) || fail "push of the Postgres image"
  env_set INT_POSTGRES_IMAGE "registry:5000/$ref"
  ref=$(push_image oxarium-router:int oxarium/router:int) || fail "push of the router image"
  env_set INT_ROUTER_IMAGE "registry:5000/$ref"
  env_set INT_S3_ADDRESS "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(cname s3)")"
  compose up -d --wait postgres backend >/dev/null 2>&1 || { docker logs --tail 20 "$(cname backend)" >&2; fail "control plane did not start"; }
  compose up -d node1 node2 node3 db dbp edge >/dev/null 2>&1 || fail "docker compose up (nodes)"
  local n
  for n in node1 node2 node3 db dbp edge; do wait_for "containerd on $n" 60 nx "$n" ctr version; done
  echo "stack $PROJECT up: API $API, images $(env_value INT_POSTGRES_IMAGE | cut -c1-60)… and $(env_value INT_ROUTER_IMAGE | cut -c1-55)…"
}

stack_down() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  docker image rm oxarium-postgres:int oxarium-router:int >/dev/null 2>&1 || true
  rm -f "$ENVFILE" "$CREDS" "$JAR"
}

node_ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(cname "$1")"; }

# ---------------------------------------------------------------- operator

# operator_session: first-run setup (and TOTP unless REQUIRE_MFA=false), or
# sign-in with the credentials saved by an earlier call.
operator_session() {
  local meta email password secret login ticket
  meta=$(curl -fsS -m 5 "$API/v1/meta") || fail "backend API $API not reachable"
  if [ "$(jq -r .setup_required <<<"$meta")" = true ]; then
    email="${INT_EMAIL:-int-operator-$(rand_hex 4)@example.com}"
    password="${INT_PASSWORD:-$(head -c 24 /dev/urandom | base64 | tr -d '/+=\n')}"
    ok POST /v1/auth/setup "$(jq -cn --arg t "$(env_value SETUP_TOKEN)" --arg e "$email" --arg p "$password" \
      '{setup_token: $t, email: $e, name: "Integration Operator", password: $p, workspace_name: "Integration"}')" >/dev/null
    secret=""
    if [ "$(env_value REQUIRE_MFA)" != false ]; then
      secret=$(ok POST /v1/me/mfa/totp | jq -r .secret)
      ok POST /v1/me/mfa/totp/enable "{\"code\":\"$(totp "$secret")\"}" >/dev/null
    fi
    (umask 077 && jq -n --arg e "$email" --arg p "$password" --arg s "$secret" '{email: $e, password: $p, totp_secret: $s}' >"$CREDS")
    echo "first-run setup done$([ -n "$secret" ] && echo ', TOTP enrolled'); operator credentials in dev/.integration/admin.json"
  else
    [ -f "$CREDS" ] || fail "the backend is already set up and dev/.integration/admin.json is missing"
    call GET /v1/me
    if [ "$STATUS" != 200 ]; then
      ok POST /v1/auth/login "$(jq -c '{email, password}' "$CREDS")" >/dev/null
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
    fi
  fi
  ME=$(ok GET /v1/me)
  [ "$(jq -r '.account.operator' <<<"$ME")" = true ] || fail "the session is not an operator: $(jq -c '.account | {operator, mfa_enabled, mfa_required}' <<<"$ME")"
  WS=$(jq -r '.workspaces[0].id' <<<"$ME")
}

declare -A NODE_ID
# new_join POOL -> sets JOIN_TOKEN and PIN
new_join() {
  local created
  created=$(ok POST /v1/admin/join-tokens "{\"pool\":\"$1\"}")
  JOIN_TOKEN=$(jq -r .token <<<"$created")
  JOIN_COMMAND=$(jq -r .command <<<"$created")
  PIN=$(grep -oE 'sha256:[0-9a-f]{64}' <<<"$JOIN_COMMAND")
}
# join_exec NODE TOKEN PIN [extra args]: the join command inside the container.
join_exec() {
  local n=$1 token=$2 pin=$3
  shift 3
  docker exec -e OXARIUM_NODE_JOIN_TOKEN="$token" "$(cname "$n")" \
    oxarium-node join --server "$SERVER" --ca-pin "$pin" "$@" 2>&1
}
node_id_of() { ok GET /v1/admin/nodes | jq -r --arg h "$1" '.data[] | select(.hostname == $h and .status != "removed") | .id'; }
# join_node NODE POOL: join and remember NODE_ID[NODE].
join_node() {
  local out
  new_join "$2"
  out=$(join_exec "$1" "$JOIN_TOKEN" "$PIN" --advertise-address "$(node_ip "$1")" --label "dev=true") || fail "$1 join: $out"
  NODE_ID[$1]=$(node_id_of "$(case "$1" in [0-9]*) echo "node$1" ;; *) echo "$1" ;; esac)")
  [ -n "${NODE_ID[$1]}" ] || fail "$1 not listed after joining"
}
node_json() { ok GET "/v1/admin/nodes/$1"; }
node_field() { node_json "$1" | jq -r ".$2"; }
nodes_healthy() { # NODE...
  local n
  for n in "$@"; do
    [ "$(node_json "${NODE_ID[$n]}" | jq -r '.status + "/" + .health')" = ready/healthy ] || return 1
  done
}
containers() { nx "$1" ctr -n oxarium containers ls -q 2>/dev/null | sort | tr '\n' ' '; }
task_pid() { nx "$1" ctr -n oxarium tasks ls 2>/dev/null | awk -v c="$2" '$1 == c && $3 == "RUNNING" { print $2 }'; }
agent_pid() { nx "$1" pgrep -x oxarium-node; }
wg_peers() { nx "$1" wg show oxarium0 peers | sort; }
# audit_has ACTION RESOURCE_ID [jq condition on the event]: instance-level audit log
audit_has() {
  ok GET "/v1/admin/audit?action=$1&limit=100" |
    jq -e --arg id "$2" "[.data[] | select(.resource.id == \$id) | select(${3:-true})] | length > 0" >/dev/null
}
