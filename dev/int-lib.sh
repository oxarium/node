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
# A router image built elsewhere (CI's release artifact) instead of ../router; with SKIP_BUILD=1.
ROUTER_IMAGE="${INT_ROUTER_IMAGE_LOCAL:-oxarium-router:int}"
PROJECT="${OXARIUM_INT_PROJECT:-oxarium-int}"
API_PORT="${INT_API_PORT:-8580}"
REGISTRY_PORT="${INT_REGISTRY_PORT:-5590}"
HTTP_ROUTER_DIR="${OXARIUM_HTTP_ROUTER_DIR:-$root/../http-router}"
# Compute (SCENARIOS=apps): see apps_prepare.
REGAUTH_PORT="${INT_REGAUTH_PORT:-5591}"
REGISTRY_HOST="registry.localhost:$REGAUTH_PORT"
NET_PREFIX="${INT_NET_PREFIX:-172.30.158}"
APPS_DOMAIN="${INT_APPS_DOMAIN:-apps.oxarium.test}"
# End-user sign-in (INT_SIGNIN=1): see signin_prepare.
AUTH_DOMAIN="${INT_AUTH_DOMAIN:-auth.int.test}"
# Checkout (INT_BILLING=1): see billing_prepare.
XENDIT_PORT="${INT_XENDIT_PORT:-5593}"
API="http://127.0.0.1:$API_PORT"
ORIGIN="http://127.0.0.1:$API_PORT"
SERVER="https://backend:8443"
STATE="$here/.integration"
ENVFILE="$STATE/stack.env"
CREDS="$STATE/admin.json"
JAR="$STATE/cookies"
BUCKET="${INT_BUCKET:-oxarium-int}"
# INT_S3=external: no SeaweedFS; the stack keeps its files in the caller's bucket under
# INT_S3_PREFIX (e.g. dev/<session>/int/), from BACKUP_S3_ENDPOINT, BACKUP_S3_REGION,
# BACKUP_S3_BUCKET, BACKUP_S3_ACCESS_KEY_ID and BACKUP_S3_SECRET_ACCESS_KEY in the environment
# (only those: `set -a; . <(grep '^BACKUP_S3_' ../backend/.env); set +a`, since any other
# variable in the environment overrides the stack's env file). Pass them to every `up`: the keys
# reach compose through the environment only, never the env file. `down` deletes the prefix.
s3_external() { [ "${INT_S3:-}" = external ]; }
if s3_external; then
  for v in BACKUP_S3_ENDPOINT BACKUP_S3_BUCKET BACKUP_S3_ACCESS_KEY_ID BACKUP_S3_SECRET_ACCESS_KEY INT_S3_PREFIX; do
    [ -n "${!v:-}" ] || { echo "INT_S3=external needs $v in the environment" >&2; exit 1; }
  done
  [[ "$INT_S3_PREFIX" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*/$ ]] || { echo "INT_S3_PREFIX must be segments of [A-Za-z0-9._-] ending in /" >&2; exit 1; }
  BUCKET="$BACKUP_S3_BUCKET"
  export INT_S3_ACCESS_KEY_ID="$BACKUP_S3_ACCESS_KEY_ID" INT_S3_SECRET_ACCESS_KEY="$BACKUP_S3_SECRET_ACCESS_KEY"
fi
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
  (umask 077 && : >"$JAR")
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
INT_DEV_DIR=$here
INT_STATE_DIR=$STATE
INT_NET_PREFIX=$NET_PREFIX
INT_REGAUTH_PORT=$REGAUTH_PORT
INT_REGISTRY_HOST=$REGISTRY_HOST
ENV
  )
}
env_value() { grep -E "^$1=" "$ENVFILE" | cut -d= -f2-; }
env_set() { # KEY VALUE
  (umask 077 && { grep -vE "^$1=" "$ENVFILE" || true; echo "$1=$2"; } >"$ENVFILE.tmp")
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
# stack_running: a stack of this project is up (env file, operator, control plane).
stack_running() {
  [ -f "$ENVFILE" ] && [ -f "$CREDS" ] &&
    [ -n "$(docker ps -q --filter "label=com.docker.compose.project=$PROJECT" --filter label=com.docker.compose.service=backend)" ]
}

# stack_up [fresh]: with `fresh`, or when no stack is running, remove whatever is
# left and start from nothing (new secrets, database, CA). Otherwise update the
# running stack in place: same env file, operator, volumes and certificates;
# images are pushed again and compose recreates what changed (e.g. a new
# INT_COMPOSE_EXTRA setting or image). The settings stack_env writes
# (REQUIRE_MFA, INT_BACKEND_LOG_LEVEL) keep their first values: change them
# with a fresh start. Sets STACK_FRESH=1 for a clean start.
stack_up() {
  local t ref
  STACK_FRESH=0
  if [ "${1:-}" = fresh ] || ! stack_running; then
    STACK_FRESH=1
    stack_env
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  else
    echo "stack $PROJECT is running: updating it in place (--fresh starts over)"
  fi
  if [ "${SKIP_BUILD:-0}" != "1" ]; then
    t=$(now)
    "$here/build.sh" >/dev/null || fail "dev/build.sh"
    docker build -q -t oxarium-postgres:int "$root/images/postgres" >/dev/null || fail "build of images/postgres"
    docker build -q -t oxarium-router:int "$ROUTER_DIR" >/dev/null || fail "build of ../router"
    compose build -q backend >/dev/null 2>&1 || fail "build of ../backend"
    echo "images built in $(since "$t") s"
  fi
  for image in oxarium-nodes/node:dev oxarium-postgres:int "$ROUTER_IMAGE" oxarium-backend:int; do
    docker image inspect "$image" >/dev/null 2>&1 || fail "image $image is missing (run without SKIP_BUILD=1)"
  done
  if s3_external; then
    env_set INT_S3_ENDPOINT "$BACKUP_S3_ENDPOINT"
    env_set INT_S3_REGION "${BACKUP_S3_REGION:-auto}"
    env_set INT_BUCKET "$BUCKET"
    env_set INT_S3_PREFIX "$INT_S3_PREFIX"
    compose up -d registry >/dev/null 2>&1 || fail "docker compose up registry"
    wait_for "registry" 60 curl -fsS "http://127.0.0.1:$REGISTRY_PORT/v2/"
  else
    compose up -d registry s3 >/dev/null 2>&1 || fail "docker compose up registry s3"
    wait_for "registry" 60 curl -fsS "http://127.0.0.1:$REGISTRY_PORT/v2/"
    wait_for "S3 store" 120 docker exec "$(cname s3)" sh -c "echo 's3.bucket.list' | weed shell"
    docker exec "$(cname s3)" sh -c "echo 's3.bucket.list' | weed shell" 2>/dev/null | grep -qw "$BUCKET" ||
      docker exec "$(cname s3)" sh -c "echo 's3.bucket.create -name $BUCKET' | weed shell" >/dev/null || fail "bucket $BUCKET"
  fi
  ref=$(push_image oxarium-postgres:int oxarium/postgres:18.7-1) || fail "push of the Postgres image"
  env_set INT_POSTGRES_IMAGE "registry:5000/$ref"
  ref=$(push_image "$ROUTER_IMAGE" oxarium/router:int) || fail "push of the router image"
  env_set INT_ROUTER_IMAGE "registry:5000/$ref"
  s3_external || env_set INT_S3_ADDRESS "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(cname s3)")"
  if [ "${INT_APPS:-0}" = 1 ]; then apps_prepare; fi
  if [ "${INT_SIGNIN:-0}" = 1 ]; then signin_prepare; fi
  if [ "${INT_BILLING:-0}" = 1 ]; then billing_prepare; fi
  compose up -d --wait postgres backend >/dev/null 2>&1 || { docker logs --tail 20 "$(cname backend)" >&2; fail "control plane did not start"; }
  compose up -d node1 node2 node3 db dbp edge >/dev/null 2>&1 || fail "docker compose up (nodes)"
  local n
  for n in node1 node2 node3 db dbp edge; do wait_for "containerd on $n" 60 nx "$n" ctr version; done
  echo "stack $PROJECT up: API $API, images $(env_value INT_POSTGRES_IMAGE | cut -c1-60)… and $(env_value INT_ROUTER_IMAGE | cut -c1-55)…"
}

stack_down() {
  [ -f "$ENVFILE" ] || { mkdir -p "$STATE"; : >"$ENVFILE"; }
  compose --profile apps --profile signin --profile billing down -v --remove-orphans >/dev/null 2>&1 || true
  # Whatever compose could not remove (e.g. without the env file): by label.
  docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" | xargs -r docker rm -fv >/dev/null 2>&1 || true
  docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" | xargs -r docker volume rm >/dev/null 2>&1 || true
  docker network rm "${PROJECT}_default" >/dev/null 2>&1 || true
  # KEEP_IMAGES=1: leave the two images for the next SKIP_BUILD=1 run.
  [ "${KEEP_IMAGES:-0}" = 1 ] || docker image rm oxarium-postgres:int oxarium-router:int >/dev/null 2>&1 || true
  # Images the apps scenarios built and tagged for the stack's registry.
  if [ -f "$STATE/apps/local-images" ]; then sort -u "$STATE/apps/local-images" | xargs -r docker image rm >/dev/null 2>&1 || true; fi
  rm -rf "$ENVFILE" "$CREDS" "$JAR" "$STATE/tls" "$STATE/regauth" "$STATE/apps"
  if s3_external; then node "$here/s3-prefix.mjs" delete "$INT_S3_PREFIX" || echo "objects under $INT_S3_PREFIX were not all deleted: node dev/s3-prefix.mjs delete $INT_S3_PREFIX" >&2; fi
}

# ---------------------------------------------------------------- compute (SCENARIOS=apps)

# apps_prepare (inside stack_up, before the control plane starts): the images
# compute needs, a self-signed wildcard certificate, and the settings that
# switch compute on (compose.int.yaml reads them from the env file).
#
# Addresses. Build instances and the host have no Docker DNS, so three
# containers have fixed addresses: the control plane (.10, realm of the
# registry's token service), the S3 store (.11, host of presigned URLs) and
# `regauth` (.13). REGISTRY_HOST is `registry.localhost:5591`: loopback on the
# host (the host's Docker pushes there over plain HTTP), a network alias for
# the nodes, a hosts entry for build instances.
apps_prepare() {
  local t ref tls="$STATE/tls" vol="${PROJECT}_apps-tls"
  if [ "${SKIP_BUILD:-0}" != "1" ]; then
    t=$(now)
    docker build -q -t oxarium-int-http-router:int "$HTTP_ROUTER_DIR" >/dev/null || fail "build of ../http-router"
    HTTP_REGISTRIES="$REGISTRY_HOST" BUILDER_LOCAL_IMAGE=oxarium-int-builder:int "$root/images/builder/build.sh" >/dev/null || fail "images/builder/build.sh"
    docker image inspect oxarium-static:1 >/dev/null 2>&1 || "$root/images/static/build.sh" >/dev/null || fail "images/static/build.sh"
    echo "compute images built in $(since "$t") s"
  fi
  for image in oxarium-int-http-router:int oxarium-int-builder:int oxarium-static:1; do
    docker image inspect "$image" >/dev/null 2>&1 || fail "image $image is missing (run without SKIP_BUILD=1)"
  done
  ref=$(push_image oxarium-int-http-router:int oxarium/http-router:int) || fail "push of the HTTP router image"
  env_set INT_HTTP_ROUTER_IMAGE "registry:5000/$ref"
  ref=$(push_image oxarium-int-builder:int oxarium/builder:1) || fail "push of the builder image"
  env_set INT_BUILDER_IMAGE "registry:5000/$ref"
  ref=$(push_image oxarium-static:1 oxarium/static:1) || fail "push of the static base image"
  env_set INT_STATIC_BASE_IMAGE "$REGISTRY_HOST/$ref"
  # CA and a certificate for *.<APPS_DOMAIN>; the keys stay in dev/.integration/tls (0600).
  # An update in place keeps them: certificates signed by this CA stay valid.
  if [ "${STACK_FRESH:-1}" = 0 ] && [ -s "$tls/cert.pem" ] && docker volume inspect "$vol" >/dev/null 2>&1; then
    echo "certificate for *.$APPS_DOMAIN kept"
  else
  rm -rf "$tls" && mkdir -p "$tls" && chmod 0700 "$tls"
  (
    umask 077 && cd "$tls" &&
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7 -subj "/CN=oxarium-int CA"         -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -keyout ca.key -out ca.pem 2>/dev/null &&
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=*.$APPS_DOMAIN" -keyout key.pem -out req.pem 2>/dev/null &&
      printf 'subjectAltName=DNS:*.%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$APPS_DOMAIN" >ext.cnf &&
      openssl x509 -req -in req.pem -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile ext.cnf -out cert.pem 2>/dev/null
  ) || fail "openssl: certificate for *.$APPS_DOMAIN"
  # The control plane runs as uid 65532 and cannot read a 0600 file of this
  # user: it gets copies in a volume of its own (removed with the stack).
  docker volume rm "$vol" >/dev/null 2>&1 || true
  docker volume create --label "com.docker.compose.project=$PROJECT" --label com.docker.compose.volume=apps-tls "$vol" >/dev/null || fail "volume $vol"
  tar -C "$tls" -cf - cert.pem key.pem | docker run --rm -i --name "$PROJECT-tlsinit" --entrypoint sh -v "$vol:/tls" oxarium-nodes/node:dev \
    -c 'tar -C /tls -xf - && chown 65532:65532 /tls/cert.pem /tls/key.pem && chmod 0400 /tls/key.pem' || fail "copy of the certificate into $vol"
  fi
  env_set INT_APPS_DOMAIN "$APPS_DOMAIN"
  env_set INT_APPS_TLS_CERT_FILE /tls/cert.pem
  env_set INT_APPS_TLS_KEY_FILE /tls/key.pem
  env_set INT_REGISTRY_HOST_SET "$REGISTRY_HOST"
  s3_external || env_set INT_S3_ENDPOINT "http://$NET_PREFIX.11:8333"
}

# signin_prepare (INT_SIGNIN=1, inside stack_up after apps_prepare): end-user
# sign-in on <workspace>.$AUTH_DOMAIN, served by the edge's HTTP router with a
# certificate from the stack's CA (beside the apps certificate, in the same
# volume). Mail is written to files (MAIL_DIR=/mail, the stack's `mail` volume,
# owned by the control plane's uid): read it with dev/int-mail.sh. No SMTP.
signin_prepare() {
  local tls="$STATE/tls" vol="${PROJECT}_apps-tls" digest
  [ "${INT_APPS:-0}" = 1 ] || fail "INT_SIGNIN=1 needs INT_APPS=1: the edge's HTTP router serves the sign-in hosts"
  if [ "${STACK_FRESH:-1}" = 1 ] || [ ! -s "$tls/auth-cert.pem" ]; then
    (
      umask 077 && cd "$tls" &&
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=*.$AUTH_DOMAIN" -keyout auth-key.pem -out auth-req.pem 2>/dev/null &&
        printf 'subjectAltName=DNS:*.%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$AUTH_DOMAIN" >auth-ext.cnf &&
        openssl x509 -req -in auth-req.pem -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile auth-ext.cnf -out auth-cert.pem 2>/dev/null
    ) || fail "openssl: certificate for *.$AUTH_DOMAIN"
    tar -C "$tls" -cf - auth-cert.pem auth-key.pem | docker run --rm -i --name "$PROJECT-tlsinit" --entrypoint sh -v "$vol:/tls" oxarium-nodes/node:dev \
      -c 'tar -C /tls -xf - && chown 65532:65532 /tls/auth-cert.pem /tls/auth-key.pem && chmod 0400 /tls/auth-key.pem' || fail "copy of the sign-in certificate into $vol"
  fi
  docker image inspect node:22-alpine >/dev/null 2>&1 || docker pull -q node:22-alpine >/dev/null || fail "docker pull node:22-alpine"
  digest=$(docker image inspect node:22-alpine --format '{{range .RepoDigests}}{{println .}}{{end}}' | sed -n 's/^node@//p' | head -1)
  [ -n "$digest" ] || fail "node:22-alpine has no repository digest"
  env_set INT_NODE_IMAGE_DIGEST "$digest"
  env_set INT_AUTH_DOMAIN "$AUTH_DOMAIN"
  # The setup's workspace "Integration": its sign-in host, for the apps' /etc/hosts.
  env_set INT_SIGNIN_HOST "integration.$AUTH_DOMAIN"
  env_set INT_AUTH_TLS_CERT_FILE /tls/auth-cert.pem
  env_set INT_AUTH_TLS_KEY_FILE /tls/auth-key.pem
  env_set INT_MAIL_DIR /mail
  env_set INT_MAIL_FROM "Oxarium <no-reply@$AUTH_DOMAIN>"
  local mail="${PROJECT}_mail"
  docker volume create --label "com.docker.compose.project=$PROJECT" --label com.docker.compose.volume=mail "$mail" >/dev/null || fail "volume $mail"
  docker run --rm --name "$PROJECT-mailinit" --entrypoint sh -v "$mail:/mail" oxarium-nodes/node:dev \
    -c 'chown 65532:65532 /mail && chmod 0700 /mail' || fail "ownership of $mail"
}

# billing_prepare (INT_BILLING=1, inside stack_up before the control plane starts): the Xendit
# stand-in (dev/int-xendit.mjs), and the backend sends Xendit test connections to it. Connect
# with secret_key xnd_development_int0001 and callback_token xendit-callback-token-int.
billing_prepare() {
  local digest
  docker image inspect node:22-alpine >/dev/null 2>&1 || docker pull -q node:22-alpine >/dev/null || fail "docker pull node:22-alpine"
  digest=$(docker image inspect node:22-alpine --format '{{range .RepoDigests}}{{println .}}{{end}}' | sed -n 's/^node@//p' | head -1)
  [ -n "$digest" ] || fail "node:22-alpine has no repository digest"
  env_set INT_NODE_IMAGE_DIGEST "$digest"
  env_set INT_BILLING_XENDIT_URL "http://xendit:9101"
  env_set INT_OUTBOUND_ALLOW_HOSTS "xendit:9101"
  env_set INT_XENDIT_PORT "$XENDIT_PORT"
  compose --profile billing up -d xendit >/dev/null 2>&1 || fail "docker compose up xendit"
  wait_for "the Xendit stand-in" 30 curl -fsS -o /dev/null -w '' "http://127.0.0.1:$XENDIT_PORT/_int/requests"
}

# apps_registry_auth API_TOKEN: start `regauth`, the registry front that
# checks the control plane's tokens. The registry needs the public key of the
# token signer as a JWKS, and the control plane has no way to hand it out
# (it only exists as `compute::registry::Signer::jwks()`), so the key is
# recovered from the signatures of two tokens (dev/int-jwks.py) and checked
# against the `kid` of their header (the key's RFC 7638 thumbprint).
apps_registry_auth() {
  local dir="$STATE/regauth" a b
  mkdir -p "$dir"
  reg_token() { curl -fsS -m 10 -u "oxa:$1" "$API/v1/registry/token?service=$REGISTRY_HOST" | jq -r .token; }
  a=$(reg_token "$1") && b=$(reg_token "$1") || fail "GET /v1/registry/token"
  printf '%s\n%s\n' "$a" "$b" | python3 -I "$here/int-jwks.py" >"$dir/jwks.json" || fail "the registry signing key could not be recovered from two tokens"
  apps_registry_config "http://$NET_PREFIX.10:8080/v1/registry/token"
}
# apps_registry_config REALM: (re)start `regauth` with this token realm.
apps_registry_config() {
  local dir="$STATE/regauth"
  cat >"$dir/config.yml" <<YML
version: 0.1
log:
  level: warn
storage:
  delete:
    enabled: true
  filesystem:
    rootdirectory: /var/lib/registry
http:
  addr: ":$REGAUTH_PORT"
auth:
  token:
    realm: $1
    service: $REGISTRY_HOST
    issuer: oxarium
    jwks: /etc/distribution/jwks.json
    signingalgorithms: [ES256]
YML
  chmod 0644 "$dir/config.yml" "$dir/jwks.json"
  compose --profile apps up -d --force-recreate regauth >/dev/null 2>&1 || fail "docker compose up regauth"
  reg_up() { [ "$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:$REGAUTH_PORT/v2/")" = 401 ]; }
  wait_for "the token-checking registry (401 without a token)" 30 reg_up
}
# apps_token_shim: put dev/int-token-shim.js in front of the token endpoint
# (the registry's realm then names the shim). node:22-alpine by the digest of
# the local image, pulled when missing.
apps_token_shim() {
  local digest
  docker image inspect node:22-alpine >/dev/null 2>&1 || docker pull -q node:22-alpine >/dev/null || fail "docker pull node:22-alpine"
  digest=$(docker image inspect node:22-alpine --format '{{range .RepoDigests}}{{println .}}{{end}}' | sed -n 's/^node@//p' | head -1)
  [ -n "$digest" ] || fail "node:22-alpine has no repository digest"
  env_set INT_NODE_IMAGE_DIGEST "$digest"
  compose --profile apps up -d tokenshim >/dev/null 2>&1 || fail "docker compose up tokenshim"
  shim_up() { [ "$(curl -s -o /dev/null -w '%{http_code}' -m 3 -X POST "http://$NET_PREFIX.14:8080/v1/registry/token")" = 404 ]; }
  wait_for "the token shim" 30 shim_up
  apps_registry_config "http://$NET_PREFIX.14:8080/v1/registry/token"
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
