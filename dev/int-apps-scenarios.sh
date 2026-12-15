# The scenarios of dev/int-apps.sh (sourced by it).
#
# Projects: `shop` (vite-hono, built on this host with docker, deployed by `oxa deploy --image`),
# `built` (vite-hono, source uploaded and built by a `build` instance on the
# builder node), `hog` (a build that allocates until its memory limit).

ALPINE="alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc"

# new_app NAME: project + template in $APPS/work/NAME, linked to production.
# Sets and keeps <NAME>_PID, <NAME>_REF, <NAME>_ENV, <NAME>_DIR.
new_app() {
  local name=$1 p dir="$APPS/work/$1" pid ref env
  rm -rf "$dir" && mkdir -p "$dir"
  oxa init --template vite-hono "$dir" >/dev/null || fail "oxa init --template vite-hono"
  p=$(new_project "$name")
  pid=$(jq -r .id <<<"$p"); ref=$(jq -r .ref <<<"$p")
  [ -n "$ref" ] && [ "$ref" != null ] || fail "the project has no ref: $(jq -c 'keys' <<<"$p")"
  env=$(env_id "$pid" production)
  [ -n "$env" ] || fail "project $name has no production environment"
  oxa_in "$dir" link "$name" --env production >/dev/null || fail "oxa link $name"
  keep "${name}_PID" "$pid"; keep "${name}_REF" "$ref"; keep "${name}_ENV" "$env"; keep "${name}_DIR" "$dir"
  eval "${name}_PID=\$pid ${name}_REF=\$ref ${name}_ENV=\$env ${name}_DIR=\$dir"
}
host_of() { echo "$1-$2.$APPS_DOMAIN"; } # SERVICE REF
# The template mounts api under /api of web's hostnames with public = false
# (iteration 5): it has no hostname of its own, its paths start with /api.
API_PATH=/api
api_host() { host_of web "$1"; } # REF
# The CLI path. `oxa deploy --build local` cannot run in this stack: the
# host's Docker daemon speaks plain HTTP only to loopback registries (its
# configuration is root's), and the registry name nodes and builders use
# ($REGISTRY_HOST) is not loopback for it. So the images are built here with
# the template's own Dockerfiles (what --build local does), pushed with
# `docker login` as user oxa + the API token through the registry's loopback
# port (same registry, same token service), and deployed by digest with
# `oxa deploy --image`.
# build_push DIR REF TAG -> sets IMAGES=(--image web=… --image api=…)
#
# The push with the token fails with Docker engines that fetch tokens the
# OAuth2 way first (containerd image store, BuildKit): the control plane
# answers that POST with 403 csrf_rejected, and those clients fall back to GET
# only after 404/405/401. That is recorded once as a failure (A1c); the image
# is then pushed through the stack's open registry front (same storage), so
# that everything after the push is still tested. Nodes pull through the
# token-checking front either way.
build_push() {
  local dir=$1 ref=$2 tag=$3 svc local_ref open_ref out digest cfg="$APPS/docker-config" code tok
  IMAGES=()
  mkdir -p "$cfg" && chmod 0700 "$cfg"
  DOCKER_CONFIG="$cfg" docker login --username oxa --password-stdin "127.0.0.1:$REGAUTH_PORT" <"$APPS/token" >/dev/null 2>&1 \
    || fail "docker login 127.0.0.1:$REGAUTH_PORT as oxa with the API token (token service $API/v1/registry/token)"
  (umask 077 && printf 'VITE_API_URL=https://%s\n' "$(api_host "$ref")" >"$APPS/build.env")
  for svc in web api; do
    local_ref="127.0.0.1:$REGAUTH_PORT/$ref/$svc:$tag"
    open_ref="127.0.0.1:$REGISTRY_PORT/$ref/$svc:$tag"
    docker build -q --secret "id=oxarium_build_env,src=$APPS/build.env" -t "$local_ref" "$dir/$svc" >/dev/null 2>"$APPS/docker-build.err" \
      || { tail -5 "$APPS/docker-build.err"; fail "docker build of the template's $svc"; }
    echo "$local_ref" >>"$APPS/local-images"
    if [ ! -f "$APPS/token-push-broken" ] && out=$(DOCKER_CONFIG="$cfg" docker push "$local_ref" 2>&1); then
      if [ -f "$APPS/shim-on" ] && [ ! -f "$APPS/shim-push-noted" ]; then
        touch "$APPS/shim-push-noted"
        note "A1d: with dev/int-token-shim.js (POST of the token endpoint answered 404) 'docker push' with the API token works: $ref/$svc:$tag pushed through the token-checking registry"
      fi
    else
      if [ ! -f "$APPS/token-push-broken" ]; then
        touch "$APPS/token-push-broken"
        # Is it the registry and its tokens, or only how this client asks for one?
        tok=$(curl -fsS -m 10 -u "oxa:$(cat "$APPS/token")" "$API/v1/registry/token?service=$REGISTRY_HOST&scope=repository:$ref/$svc:pull,push" | jq -r .token)
        code=$(curl -s -o /dev/null -w '%{http_code}' -m 10 -X POST -H "Authorization: Bearer $tok" "http://127.0.0.1:$REGAUTH_PORT/v2/$ref/$svc/blobs/uploads/")
        echo "FAIL  A1c: 'docker push' to the instance's registry with the API token: $(grep -m1 -oE 'unexpected status from POST request to [^ ]+: [0-9]+ [A-Za-z ]+' <<<"$out" || tail -1 <<<"$out" | cut -c1-200) (the control plane answers the OAuth2 POST of the token endpoint with 403 csrf_rejected; a token fetched with GET is accepted by the registry: upload start -> HTTP $code). Images were pushed through the open registry front instead." >>"$ARESULTS"
        echo "  token push failed, falling back to the open registry front: $(tail -1 <<<"$out" | cut -c1-200)"
      fi
      docker tag "$local_ref" "$open_ref" && echo "$open_ref" >>"$APPS/local-images"
      out=$(docker push "$open_ref" 2>&1) || { echo "$out" | tail -3; fail "docker push $ref/$svc:$tag through the open registry front"; }
    fi
    digest=$(grep -oE 'digest: sha256:[0-9a-f]{64}' <<<"$out" | tail -1 | cut -d' ' -f2)
    [ -n "$digest" ] || fail "no digest in the output of docker push $ref/$svc:$tag"
    IMAGES+=(--image "$svc=$REGISTRY_HOST/$ref/$svc@$digest")
  done
  DOCKER_CONFIG="$cfg" docker logout "127.0.0.1:$REGAUTH_PORT" >/dev/null 2>&1 || true
}
# set_version DIR TEXT: what GET /hello of the API answers
set_version() { sed -i -E "s/message: '[^']*'/message: '$2'/" "$1/api/src/app.js"; grep -q "message: '$2'" "$1/api/src/app.js" || fail "template changed: no message line in api/src/app.js"; }
hello() { hget "$(api_host "$1")" "$API_PATH/hello" | jq -r .message; }
# held_deploy DIR ENV ARGS...: `oxa deploy ARGS` by the token on production must
# be held (exit 10); sets DEP (id) and DEP_N (number), prints the CLI's output tail.
held_deploy() {
  local dir=$1 env=$2 code out
  shift 2
  set +e
  out=$(cd "$dir" && VITE_API_URL="${VITE_API_URL:-}" oxa deploy "$@" --wait 2>&1)
  code=$?
  set -e
  DEP=$(latest_dep "$env")
  if [ "$code" != 10 ]; then
    echo "$out" | tail -25
    fail "oxa deploy $* by a token on production: exit $code, expected 10 (held); deployment $(deployment "$DEP" 2>/dev/null | jq -c '{status, status_message, status_detail}' 2>/dev/null)"
  fi
  echo "$out" | tail -8 | sed 's/^/  oxa> /'
  DEP_N=$(deployment "$DEP" | jq -r .number)
  [ "$(dep_status "$DEP")" = awaiting_approval ] || fail "deployment $DEP_N is $(dep_status "$DEP") after exit 10"
}
approve_dep() { # DEPLOYMENT_ID: the human (operator session) approves
  local a
  a=$(deployment "$1" | jq -r .approval_id)
  [ -n "$a" ] && [ "$a" != null ] || fail "deployment $1 has no approval_id"
  ok POST "/v1/approvals/$a/approve" '{}' >/dev/null
}
# instance_where INSTANCE_ID -> "node address" from the agents' status files
instance_where() {
  local n a
  for n in node1 node2; do
    a=$(nx "$n" cat /var/lib/oxarium-node/status.json | jq -r --arg i "$1" '.instances[]? | select(.id == $i) | .address // empty' | head -1)
    [ -n "$a" ] && { echo "$n ${a%%/*}"; return 0; }
  done
  return 1
}
# running_instance ENV REF SERVICE -> id of its running instance (woken by a
# request; the control plane learns the state from the node's next report)
running_instance() {
  local end=$((SECONDS + 40)) id
  while [ "$SECONDS" -lt "$end" ]; do
    if [ "$3" = api ]; then hget "$(api_host "$2")" "$API_PATH/hello" >/dev/null; else hget "$(host_of "$3" "$2")" /healthz >/dev/null; fi
    id=$(runtimes "$1" | jq -r --arg s "$3" '.data[] | select(.service_name == $s) | [.instances[] | select(.state == "running")][0].id // empty')
    [ -n "$id" ] && { echo "$id"; return 0; }
    sleep 2
  done
  return 1
}
inst_states() { runtimes "$1" | jq -r '[.data[] | .service_name + "=" + ([.instances[].state] | join(","))] | join(" ")'; }

# -----------------------------------------------------------------------------
a1_cli_deploy() {
  local t t_build t_push code web api before out
  new_app shop
  web=$(host_of web "$shop_REF"); api=$(api_host "$shop_REF")
  set_version "$shop_DIR" "shop v1"
  # What --build local answers here (recorded, not hidden).
  set +e
  out=$(cd "$shop_DIR" && oxa deploy --build local --no-wait 2>&1)
  code=$?
  set -e
  # The CLI leaves the images it tagged for the push.
  docker images --format '{{.Repository}}:{{.Tag}}' | grep -F "$REGISTRY_HOST/$shop_REF/" | xargs -r docker image rm >/dev/null 2>&1 || true
  if [ "$code" = 0 ] || [ "$code" = 10 ]; then
    note "A1b: 'oxa deploy --build local' unexpectedly worked against $REGISTRY_HOST (exit $code)"
  else
    notrun "A1b: 'oxa deploy --build local' (the CLI running docker itself): the host's Docker daemon refuses plain HTTP to the non-loopback registry name $REGISTRY_HOST and cannot be reconfigured without root; oxa exit $code: $(tail -1 <<<"$out" | cut -c1-200)"
  fi
  t=$(now)
  build_push "$shop_DIR" "$shop_REF" v1
  t_push=$(since "$t")
  held_deploy "$shop_DIR" "$shop_ENV" "${IMAGES[@]}"
  t_build=$(since "$t")
  before=$(hcode "$web" /)
  [ "$before" != 200 ] || fail "the held deployment is already served ($web answered 200 before the approval)"
  [ "$(runtimes "$shop_ENV" | jq '[.data[].instances[]] | length')" = 0 ] || fail "instances exist before the approval: $(inst_states "$shop_ENV")"
  pass "A8: production deploy by an API token is held: oxa exit 10, deployment $DEP_N awaiting_approval, no instance, https://$web answers $before until a human approves"
  t=$(now)
  approve_dep "$DEP"
  set +e
  (cd "$shop_DIR" && oxa deployments wait "$DEP_N" >/dev/null 2>&1)
  code=$?
  set -e
  [ "$code" = 0 ] || fail "oxa deployments wait $DEP_N: exit $code; $(deployment "$DEP" | jq -c '{status, status_message, status_detail}')"
  keep shop_T_RELEASE "$(since "$t")"; keep shop_T_BUILD "$t_build"; keep shop_DEP1 "$DEP_N"
  hget "$web" / | grep -qi '<!doctype html' || fail "https://$web/ is not the Vite page"
  [ "$(hget "$web" /healthz | head -c 2)" = ok ] || fail "https://$web/healthz"
  [ "$(hello "$shop_REF")" = "shop v1" ] || fail "https://$api$API_PATH/hello answered $(hget "$api" "$API_PATH/hello")"
  [ "$(hget "$api" "$API_PATH/hello" | jq -r .environment)" = production ] || fail "OXARIUM_ENVIRONMENT is not production"
  [ "$(hcode "$(host_of api "$shop_REF")" "$API_PATH/hello")" != 200 ] || fail "api (public = false) answers on a hostname of its own"
  pass "A1: vite-hono deployed end to end by the CLI: docker build of both template Dockerfiles and push ($t_push s; see A1c for the push with the token), 'oxa deploy --image web=…@sha256 --image api=…@sha256' held and planned ($t_build s in all), release after the approval $(since "$t") s ('oxa deployments wait' exit 0); https://$web/ and https://$api$API_PATH/hello (api mounted at /api, no hostname of its own) answer through the router; nodes pulled with minted pull tokens ($(deployment "$DEP" | jq -r '[.builds[].image // empty | sub("@sha256:(?<d>.{8}).*"; "@\(.d)…")] | join(", ")'))"
}

# -----------------------------------------------------------------------------
a2_build_deploy() { build_deploy A2 ""; }
# After A2 failed on the token endpoint only: the same again with
# dev/int-token-shim.js in front of it (see apps_token_shim), to learn whether
# anything else stands between a source upload and a release.
a2s_build_deploy_shim() {
  local d
  if [ -n "${built_DEP1:-}" ]; then echo "A2 passed: the token shim is not needed"; return 0; fi
  [ -n "${built_ENV:-}" ] || { notrun "A2s: build path with the token shim: A2 did not get as far as a deployment"; return 0; }
  d=$(deployment "$(latest_dep "$built_ENV")" | jq -r '.status_detail // ""')
  grep -q 'registry/token: 403' <<<"$d" || { notrun "A2s: build path with the token shim: A2 failed for another reason than the token endpoint ($(cut -c1-160 <<<"$d"))"; return 0; }
  apps_token_shim
  rm -f "$APPS/token-push-broken"; touch "$APPS/shim-on"
  build_deploy A2s " [WITH dev/int-token-shim.js answering the token endpoint's POST with 404; GET and the tokens are the control plane's]"
}
build_deploy() {
  local label=$1 remark=$2 t t_build code web api peak b
  new_app built
  web=$(host_of web "$built_REF"); api=$(api_host "$built_REF")
  set_version "$built_DIR" "built v1"
  # Highest memory.peak of any cgroup of the builder node while the build runs.
  nx node3 rm -f /tmp/int-stop-sampler
  trap 'docker exec "$(cname node3)" touch /tmp/int-stop-sampler >/dev/null 2>&1 || true' EXIT
  docker exec "$(cname node3)" sh -c 'while [ ! -f /tmp/int-stop-sampler ]; do for d in /sys/fs/cgroup/oxarium/*/; do [ -f "$d/memory.peak" ] && echo "$d $(cat "$d/memory.peak" 2>/dev/null) $(awk "\$1 == \"anon\" || \$1 == \"shmem\" { s += \$2 } END { print s + 0 }" "$d/memory.stat" 2>/dev/null)"; done; sleep 1; done' >"$APPS/build-mem.txt" 2>/dev/null &
  t=$(now)
  VITE_API_URL="https://$api" held_deploy "$built_DIR" "$built_ENV"
  t_build=$(since "$t")
  nx node3 touch /tmp/int-stop-sampler
  wait || true
  b=$(deployment "$DEP" | jq -c '[.builds[] | {service: (.service_name // .service), state: (.state // .status), location, builder, duration_ms, image_bytes}]')
  echo "  builds: $b"
  peak=$(awk '$2 > m { m = $2 } $3 > a { a = $3 } END { printf "%d MiB with page cache, highest anon+shmem sampled %d", m / 1048576, a / 1048576 }' "$APPS/build-mem.txt")
  t=$(now)
  approve_dep "$DEP"
  set +e
  (cd "$built_DIR" && oxa deployments wait "$DEP_N" >/dev/null 2>&1)
  code=$?
  set -e
  [ "$code" = 0 ] || fail "oxa deployments wait $DEP_N: exit $code; $(deployment "$DEP" | jq -c '{status, status_message, status_detail}')"
  keep built_DEP1 "$DEP_N"; keep built_DEP1_ID "$DEP"; keep built_T_BUILD "$t_build"; keep built_PEAK_MIB "$peak"
  hget "$web" / | grep -qi '<!doctype html' || fail "https://$web/ is not the Vite page"
  [ "$(hello "$built_REF")" = "built v1" ] || fail "https://$api$API_PATH/hello answered $(hget "$api" "$API_PATH/hello")"
  pass "$label: vite-hono deployed by the on-platform build$remark: source upload -> build instance (real builder image under the agent's build profile) on the builder node -> registry -> release. Upload + build + plan $t_build s (both services), release after the approval $(since "$t") s; cgroup memory.peak of the build $peak MiB (limit ${INT_BUILD_MEMORY_MB:-512} MiB); builds $b"
}

# -----------------------------------------------------------------------------
# One timed wake per sleeping public service and round, one after the other.
a3_wake() {
  # Targets are "HOST PATH": web's health check and api's under its mount.
  local targets=() envs=() h p tg e round=0 n=0 ms code out all=() web=() api=() t deadline after=0 after_bad=0 after_codes=""
  [ -n "${shop_REF:-}" ] && { targets+=("$(host_of web "$shop_REF") /healthz" "$(api_host "$shop_REF") $API_PATH/hello"); envs+=("$shop_ENV"); }
  [ -n "${built_REF:-}" ] && [ -n "${built_DEP1:-}" ] && { targets+=("$(host_of web "$built_REF") /healthz" "$(api_host "$built_REF") $API_PATH/hello"); envs+=("$built_ENV"); }
  [ "${#targets[@]}" -gt 0 ] || { notrun "A3: wake through the router: no app was deployed (A1 and A2 failed)"; return 0; }
  for tg in "${targets[@]}"; do [ "$(hcode "${tg% *}" "${tg#* }")" = 200 ] || fail "https://${tg% *}${tg#* } does not answer 200 before the benchmark"; done
  all_asleep() { for e in "${envs[@]}"; do runtimes "$e" | jq -e '[.data[].instances[].state] | length > 0 and all(. == "sleeping")' >/dev/null || return 1; done; }
  while [ "$n" -lt "$WAKES" ]; do
    round=$((round + 1))
    t=$(now)
    deadline=$((SECONDS + 240))
    until all_asleep; do
      [ "$SECONDS" -lt "$deadline" ] || fail "the services did not all sleep within 240 s of their last request (sleep_after_s is 60): $(for e in "${envs[@]}"; do inst_states "$e"; done)"
      sleep 2
    done
    [ "$round" = 1 ] && echo "  all ${#targets[@]} services asleep $(since "$t") s after their last request"
    # WAKE_GATE: a command run once before the timed wakes (e.g. one that waits for a quiet host).
    if [ "$round" = 1 ] && [ -n "${WAKE_GATE:-}" ]; then $WAKE_GATE; fi
    for tg in "${targets[@]}"; do
      h=${tg% *}; p=${tg#* }
      out=$(curl -s -o /dev/null -w '%{http_code} %{time_total}' -m 30 --cacert "$CA" --resolve "$h:443:$(edge_ip)" "https://$h$p" || true)
      code=${out%% *}; ms=$(awk -v s="${out##* }" 'BEGIN { printf "%d", s * 1000 }')
      [ "$code" = 200 ] || fail "wake of $h$p: HTTP $code after $ms ms (round $round, sample $((n + 1)))"
      all+=("$ms"); case "$p" in "$API_PATH"/*) api+=("$ms") ;; *) web+=("$ms") ;; esac
      n=$((n + 1))
      # The requests right behind the one that woke it (a page's assets).
      for _ in 1 2 3 4 5 6 7 8; do
        code=$(hcode "$h" "$p"); after=$((after + 1))
        [ "$code" = 200 ] || { after_bad=$((after_bad + 1)); after_codes="$after_codes $code"; }
        sleep 0.1
      done
    done
    echo "  round $round: ${all[*]: -${#targets[@]}} ms"
  done
  local p50 p95 max verdict
  p50=$(pctl 50 "${all[@]}"); p95=$(pctl 95 "${all[@]}"); max=$(pctl 100 "${all[@]}")
  keep WAKE_SUMMARY "n=$n p50=$p50 p95=$p95 max=$max"
  verdict="A3: sleeping apps wake through the HTTP router: $n wakes (first HTTPS request to a sleeping service until its 200; $round rounds), p50 $p50 ms, p95 $p95 ms, max $max ms (target p95 <= $WAKE_TARGET_MS ms); static web (busybox httpd) p95 $(pctl 95 "${web[@]}") ms, Hono API (node) p95 $(pctl 95 "${api[@]}") ms; host $(cut -d' ' -f1-3 /proc/loadavg), io pressure $(awk 'NR == 1 { print $2 }' /proc/pressure/io 2>/dev/null)"
  if [ "$p95" -le "$WAKE_TARGET_MS" ]; then pass "$verdict"; else echo "FAIL  $verdict" >>"$ARESULTS"; fi
  if [ "$after_bad" = 0 ]; then
    pass "A3b: the $after requests sent in the 1.5 s behind a waking request (8 per wake, 100 ms apart) all answered 200"
  else
    fail "A3b: $after_bad of $after requests sent in the 1.5 s behind a waking request failed (statuses:$(tr ' ' '\n' <<<"$after_codes" | sort | uniq -c | awk '{ printf " %s x%s", $2, $1 }')): the woken instance is no upstream for a moment"
  fi
}

# -----------------------------------------------------------------------------
# probe HOST PATH FILE: one request every 100 ms until FILE.stop exists
probe_start() {
  rm -f "$3" "$3.stop"
  (
    while [ ! -f "$3.stop" ]; do
      printf '%s %s\n' "$(date +%s.%N)" "$(curl -s -o /dev/null -w '%{http_code}' -m 10 --cacert "$CA" --resolve "$1:443:$(edge_ip)" "https://$1$2" || true)" >>"$3"
      sleep 0.1
    done
  ) &
}
probe_stop() { touch "$1.stop"; wait || true; }
probe_count() { awk -v c="$2" '$2 == c { n++ } END { print n + 0 }' "$1"; }
probe_bad() { awk '$2 != 200 { n++ } END { print n + 0 }' "$1"; }

a4_rollback_and_zero_downtime() {
  local web api code t bad total v2 t_roll badr totalr
  [ -n "${shop_DEP1:-}" ] || { notrun "A4/A5: rollback and zero-downtime release: project shop was not deployed (A1 failed)"; return 0; }
  web=$(host_of web "$shop_REF"); api=$(api_host "$shop_REF")
  [ "$(hello "$shop_REF")" = "shop v1" ] || fail "shop does not serve v1 before the release"
  set_version "$shop_DIR" "shop v2"
  build_push "$shop_DIR" "$shop_REF" v2
  held_deploy "$shop_DIR" "$shop_ENV" "${IMAGES[@]}"
  v2=$DEP_N
  EDGE_IP=$(edge_ip)
  # Awake and known as running before the probes start: this measures the release, not a wake.
  running_instance "$shop_ENV" "$shop_REF" api >/dev/null && running_instance "$shop_ENV" "$shop_REF" web >/dev/null || fail "shop is not running before the release: $(inst_states "$shop_ENV")"
  probe_start "$api" "$API_PATH/hello" "$APPS/probe-api.txt"
  probe_start "$web" /healthz "$APPS/probe-web.txt"
  sleep 3
  t=$(now)
  approve_dep "$DEP"
  wait_dep "$DEP" ready 300
  echo "  release of deployment $v2 took $(since "$t") s; probing through the drain"
  sleep "$(( ${INT_COMPUTE_DRAIN_S:-10} + 8 ))" # until the old instances are stopped and gone
  touch "$APPS/probe-api.txt.stop" "$APPS/probe-web.txt.stop"; wait || true
  total=$(( $(wc -l <"$APPS/probe-api.txt") + $(wc -l <"$APPS/probe-web.txt") ))
  bad=$(( $(probe_bad "$APPS/probe-api.txt") + $(probe_bad "$APPS/probe-web.txt") ))
  [ "$(hello "$shop_REF")" = "shop v2" ] || fail "after the release /hello answers $(hello "$shop_REF"), not v2"
  keep ZD_RELEASE "$bad of $total"
  if [ "$bad" = 0 ]; then
    pass "A5: zero-downtime release: $total requests (api /hello and web /healthz, every 100 ms, from before the approval until after the drain), 0 failed; v1 -> v2 switched"
  else
    echo "FAIL  A5: zero-downtime release: $bad of $total requests failed during the release of deployment $v2 (statuses: api $(awk '{ c[$2]++ } END { for (k in c) printf "%s x%d ", k, c[k] }' "$APPS/probe-api.txt"); web $(awk '{ c[$2]++ } END { for (k in c) printf "%s x%d ", k, c[k] }' "$APPS/probe-web.txt"))" >>"$ARESULTS"
  fi
  # Rollback: one command, by the token, not held.
  probe_start "$api" "$API_PATH/hello" "$APPS/probe-rb.txt"
  t=$(now)
  set +e
  (cd "$shop_DIR" && oxa rollback --wait >"$APPS/rollback.out" 2>&1)
  code=$?
  set -e
  t_roll=$(since "$t")
  sleep 12
  touch "$APPS/probe-rb.txt.stop"; wait || true
  sed 's/^/  oxa> /' "$APPS/rollback.out" | tail -5
  [ "$code" = 0 ] || fail "oxa rollback: exit $code"
  [ "$(hello "$shop_REF")" = "shop v1" ] || fail "after oxa rollback /hello answers $(hello "$shop_REF"), not v1"
  totalr=$(wc -l <"$APPS/probe-rb.txt"); badr=$(probe_bad "$APPS/probe-rb.txt")
  pass "A4: rollback with one command: 'oxa rollback' (token, no approval) put v1 back in $t_roll s (deployment $(deployment "$(latest_dep "$shop_ENV")" | jq -r '"\(.number), source \(.source.type)/\(.source.kind // "-")"')); $badr of $totalr requests failed during it"
}

# -----------------------------------------------------------------------------
a6_preview() {
  local code out penv url host t prod
  [ -n "${shop_DEP1:-}" ] || { notrun "A6: preview environment: project shop was not deployed (A1 failed)"; return 0; }
  prod=$(hello "$shop_REF")
  set_version "$shop_DIR" "shop preview"
  t=$(now)
  build_push "$shop_DIR" "$shop_REF" preview
  set +e
  out=$(cd "$shop_DIR" && oxa deploy --preview feature-x "${IMAGES[@]}" --wait 2>&1)
  code=$?
  set -e
  set_version "$shop_DIR" "$prod"
  [ "$code" = 0 ] || { echo "$out" | tail -15; fail "oxa deploy --preview feature-x: exit $code"; }
  penv=$(ok GET "/v1/projects/$shop_PID/environments" | jq -r '.data[] | select(.kind == "preview" and .git_branch == "feature-x") | .id')
  [ -n "$penv" ] || fail "no preview environment for branch feature-x: $(ok GET "/v1/projects/$shop_PID/environments" | jq -c '[.data[] | {name, kind, git_branch}]')"
  keep shop_PREVIEW_ENV "$penv"
  url=$(runtimes "$penv" | jq -r '.data[] | select(.service_name == "api") | .url')
  host=${url#https://}
  [ "$(hget "$host" /hello | jq -r .message)" = "shop preview" ] || fail "$url/hello answered $(hget "$host" /hello)"
  [ "$(hget "$host" /hello | jq -r .environment)" != production ] || fail "the preview says it is production"
  [ "$(hello "$shop_REF")" = "$prod" ] || fail "production changed with the preview deployment"
  pass "A6: preview environment: 'oxa deploy --preview feature-x' (token, not held) created environment $(ok GET "/v1/projects/$shop_PID/environments" | jq -r --arg e "$penv" '.data[] | select(.id == $e) | "\(.name) (kind \(.kind), auto_created \(.auto_created))"') and released it in $(since "$t") s; $url/hello answers the preview's code, production still answers '$prod'"
}

# -----------------------------------------------------------------------------
a7_logs() {
  local out pid n lines
  [ -n "${shop_DEP1:-}" ] || { notrun "A7: logs: project shop was not deployed (A1 failed)"; return 0; }
  hget "$(api_host "$shop_REF")" "$API_PATH/hello" >/dev/null
  # Query: the API's start line, shipped by the agent as a chunk.
  have_line() { out=$(cd "$shop_DIR" && oxa logs --service api --since 60m -n 500 2>&1) && grep -q "api listening on :8080" <<<"$out"; }
  local end=$((SECONDS + 90))
  until have_line; do
    [ "$SECONDS" -lt "$end" ] || { echo "$out" | tail -5; fail "oxa logs --service api: no 'api listening on :8080' line within 90 s"; }
    sleep 3
  done
  lines=$(grep -c . <<<"$out")
  # Tail: follow, then make the service print (a restart starts a new instance).
  (cd "$shop_DIR" && exec env HOME="$APPS/home" XDG_CONFIG_HOME="$APPS/home/.config" OXA_API_URL="$API" OXA_TOKEN="$(cat "$APPS/token")" OXA_ALLOW_INSECURE_HTTP=1 NO_COLOR=1 "$OXA" logs --follow --service api >"$APPS/tail.out" 2>&1) &
  pid=$!
  sleep 4
  (cd "$shop_DIR" && oxa services restart api >/dev/null 2>&1) || { kill "$pid" 2>/dev/null; fail "oxa services restart api"; }
  end=$((SECONDS + 120))
  until grep -q "api listening on :8080" "$APPS/tail.out"; do
    [ "$SECONDS" -lt "$end" ] || { kill "$pid" 2>/dev/null; tail -5 "$APPS/tail.out"; fail "oxa logs --follow: the restarted API's start line did not arrive within 120 s"; }
    sleep 1
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pass "A7: logs: 'oxa logs --service api' finds the instance's start line ($lines lines in the last hour); 'oxa logs --follow' received the start line of a restarted instance live (SSE)"
  # Build output of the newest deployment of `built` that was built on the platform.
  [ -n "${built_ENV:-}" ] || { notrun "A7b: build output in 'oxa deployments logs': no build ran (A2 failed before a deployment existed)"; return 0; }
  n=$(deployment "$(latest_dep "$built_ENV")" | jq -r .number)
  out=$(cd "$built_DIR" && oxa deployments logs "$n" 2>&1) || fail "oxa deployments logs $n"
  if grep -qiE 'npm|vite|#[0-9]+ ' <<<"$out"; then
    pass "A7b: 'oxa deployments logs $n' holds the build output ($(grep -c . <<<"$out") lines)"
  else
    echo "FAIL  A7b: 'oxa deployments logs $n' of a built deployment is empty ($(grep -c . <<<"$out" || true) lines); GET /v1/deployments/{id}/logs answers $(ok GET "/v1/deployments/$(latest_dep "$built_ENV")/logs" | jq -c '{lines: (.data | length), next_cursor}'); builder node log: $(docker logs "$(cname node3)" 2>&1 | grep 'does not take this log chunk' | tail -1 | jq -r '.message + " (" + .reason + ")"' 2>/dev/null || true)" >>"$ARESULTS"
  fi
}

# -----------------------------------------------------------------------------
a9_isolation() {
  local a b wa wb ia ib
  [ -n "${shop_DEP1:-}" ] && [ -n "${built_DEP1:-}" ] || { notrun "A9: isolation between two projects: it needs both shop (A1) and built (A2) deployed"; return 0; }
  ia=$(running_instance "$shop_ENV" "$shop_REF" api) || fail "shop/api does not report a running instance after a request: $(inst_states "$shop_ENV")"
  ib=$(running_instance "$built_ENV" "$built_REF" api) || fail "built/api does not report a running instance after a request: $(inst_states "$built_ENV")"
  wa=$(instance_where "$ia") || fail "instance $ia (shop/api) is in no node's status file"
  wb=$(instance_where "$ib") || fail "instance $ib (built/api) is in no node's status file"
  a=${wa#* }; b=${wb#* }
  # Control: the probe works (the instance reaches itself), and the router reaches both.
  in_instance "${wa% *}" "$ia" wget -q -T 3 -O - "http://127.0.0.1:8080/healthz" >/dev/null || fail "control: wget inside shop/api cannot reach its own port"
  in_instance "${wb% *}" "$ib" wget -q -T 3 -O - "http://127.0.0.1:8080/healthz" >/dev/null || fail "control: wget inside built/api cannot reach its own port"
  nx "${wb% *}" curl -fsS -m 3 "http://$b:8080/healthz" >/dev/null || fail "control: the node of built/api cannot reach it at $b:8080 (so a refusal below would prove nothing)"
  if in_instance "${wa% *}" "$ia" wget -q -T 3 -O - "http://$b:8080/healthz" >/dev/null 2>&1; then
    fail "shop/api ($a on ${wa% *}) reached built/api at $b:8080: projects are not isolated"
  fi
  if in_instance "${wb% *}" "$ib" wget -q -T 3 -O - "http://$a:8080/healthz" >/dev/null 2>&1; then
    fail "built/api ($b on ${wb% *}) reached shop/api at $a:8080: projects are not isolated"
  fi
  pass "A9: isolation: shop/api ($a on ${wa% *}) and built/api ($b on ${wb% *}) cannot reach each other's instance address on :8080 (both directions time out), while each answers itself, its node reaches it and the router serves both"
}

# -----------------------------------------------------------------------------
a10_https() {
  local host cert code80 loc noca
  [ -n "${shop_REF:-}" ] || { notrun "A10: HTTPS through the router: project shop was not deployed (A1 failed)"; return 0; }
  host=$(host_of web "$shop_REF")
  [ "$(hcode "$host" /healthz)" = 200 ] || fail "https://$host/healthz with the generated CA: $(hcode "$host" /healthz)"
  set +e
  curl -s -o /dev/null -m 10 --resolve "$host:443:$(edge_ip)" "https://$host/healthz"; noca=$?
  set -e
  [ "$noca" = 60 ] || fail "without the CA curl ended with $noca, not 60 (certificate not trusted)"
  cert=$(echo | openssl s_client -connect "$(edge_ip):443" -servername "$host" -CAfile "$CA" 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName 2>/dev/null | tr -s '\n ' ' ')
  grep -q "DNS:\*\.$APPS_DOMAIN" <<<"$cert" || fail "the router's certificate for $host is not the wildcard: $cert"
  code80=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -m 10 --resolve "$host:80:$(edge_ip)" "http://$host/healthz" || true)
  loc=$(hcode "nothing-here.$APPS_DOMAIN" /)
  pass "A10: HTTPS through the router with the self-signed wildcard certificate: verified against the generated CA (curl exit 60 without it), SAN *.$APPS_DOMAIN served by SNI; :80 answers $code80; an unknown host under the domain answers $loc"
}

# -----------------------------------------------------------------------------
a11_build_oom() {
  local dir="$APPS/work/hog" p pid env code out d wid wl agent ctrd t st sys_pid sys_cid
  agent=$(agent_pid node3); ctrd=$(nx node3 pgrep -x containerd)
  # Another instance on the builder node: a system workload in pool builder.
  wl=$(jq -cn --arg image "docker.io/traefik/whoami:v1.11.0@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab" '{name: "int-neighbour", pool: "builder", replicas: 1, spec: {
    image: $image, args: ["--port", "8080"], resources: { cpu_millis: 100, memory_bytes: 33554432 },
    ports: [ { name: "http", container_port: 8080, protocol: "tcp" } ], sandbox: "runc",
    health: { http_path: "/health", port: 8080, interval_s: 5, timeout_s: 2, failure_threshold: 3 } } }')
  call POST /v1/admin/workloads "$wl"
  sys_pid=""
  if [[ $STATUS == 2* ]]; then
    wid=$(jq -r .id <<<"$BODY")
    neighbour_up() { ok GET "/v1/admin/workloads/$wid" | jq -e '[.instances[] | select(.state == "running" and .healthy == true)] | length == 1' >/dev/null; }
    wait_for "a neighbour instance running on the builder node" 180 neighbour_up
    sys_cid=$(ok GET "/v1/admin/workloads/$wid" | jq -r '.instances[0] | "i-\(.id)-g\(.generation)"')
    sys_pid=$(task_pid node3 "$sys_cid")
    [ -n "$sys_pid" ] || fail "the neighbour instance $sys_cid has no running task on node3"
  else
    echo "  no neighbour instance: POST /v1/admin/workloads (pool builder) -> HTTP $STATUS $(jq -c '{code, detail}' <<<"$BODY" 2>/dev/null)"
  fi
  rm -rf "$dir" && mkdir -p "$dir"
  printf 'FROM %s\n# busybox tail keeps the whole stream of a file without newlines: it grows until the limit\nRUN tail /dev/zero\nCMD ["sleep", "3600"]\n' "$ALPINE" >"$dir/Dockerfile"
  printf '[services.web]\nkind = "web"\nbuilder = "dockerfile"\ndockerfile = "Dockerfile"\nport = 8080\n' >"$dir/oxarium.toml"
  p=$(new_project hog); pid=$(jq -r .id <<<"$p"); env=$(env_id "$pid" production)
  oxa_in "$dir" link hog --env production >/dev/null || fail "oxa link hog"
  t=$(now)
  set +e
  out=$(cd "$dir" && oxa deploy --wait 2>&1)
  code=$?
  set -e
  d=$(deployment "$(latest_dep "$env")")
  st=$(jq -r '.status + "/" + (.status_message // "-")' <<<"$d")
  echo "$out" | tail -4 | sed 's/^/  oxa> /'
  [ "$st" = failed/build_out_of_memory ] || fail "the build over its memory limit ended as $st (oxa exit $code, $(jq -c '{status_detail, builds}' <<<"$d")), expected failed/build_out_of_memory"
  [ "$code" != 0 ] || fail "oxa deploy exited 0 for a failed build"
  # The node and everything else on it.
  [ "$(node_json "${NODE_ID[node3]}" | jq -r '.status + "/" + .health')" = ready/healthy ] || fail "the builder node is $(node_json "${NODE_ID[node3]}" | jq -r '.status + "/" + .health') after the build"
  [ "$(agent_pid node3)" = "$agent" ] || fail "the agent on the builder node was restarted (pid $agent -> $(agent_pid node3))"
  [ "$(nx node3 pgrep -x containerd)" = "$ctrd" ] || fail "containerd on the builder node was restarted"
  if [ -n "$sys_pid" ]; then
    [ "$(task_pid node3 "$sys_cid")" = "$sys_pid" ] || fail "the neighbour instance on the builder node was restarted or killed (pid $sys_pid -> $(task_pid node3 "$sys_cid"))"
    nx node3 curl -fsS -m 5 "http://$(ok GET "/v1/admin/workloads/$wid" | jq -r '.instances[0].address | sub("/.*"; "")'):8080/health" >/dev/null || fail "the neighbour instance no longer answers"
    ok DELETE "/v1/admin/workloads/$wid" '{"confirm_name":"int-neighbour"}' >/dev/null
  fi
  [ "$(curl -s -o /dev/null -w '%{http_code}' -m 5 "http://127.0.0.1:$REGAUTH_PORT/v2/")" = 401 ] || fail "the registry no longer answers"
  curl -fsS -m 5 "http://127.0.0.1:$REGISTRY_PORT/v2/_catalog" >/dev/null || fail "the registry no longer lists its repositories"
  if [ -n "${shop_REF:-}" ]; then [ "$(hcode "$(api_host "$shop_REF")" "$API_PATH/hello")" = 200 ] || fail "shop/api no longer answers after the build"; fi
  local oomk
  oomk=$(nx node3 sh -c 'dmesg 2>/dev/null | grep -c "Memory cgroup out of memory" || true' | tail -1)
  pass "A11: a build over its memory limit (${INT_BUILD_MEMORY_MB:-512} MiB) failed as build_out_of_memory $(since "$t") s after 'oxa deploy' (exit $code); the builder node stayed ready/healthy, agent and containerd kept their pids${sys_pid:+, the neighbour instance on the same node kept its pid and answers}, both registry fronts answer, shop/api still serves"
}

# -----------------------------------------------------------------------------
# Optional (NEXTJS=1): the nextjs template through the on-platform build. Its
# build needs more memory than vite-hono (measured 413 MiB anon in
# dev/e2e-builder.sh); the stack's build limit is INT_BUILD_MEMORY_MB (512).
a13_nextjs() {
  local dir="$APPS/work/nextapp" p pid ref env code out host t d
  [ "${NEXTJS:-0}" = 1 ] || { notrun "A13: nextjs template through the build path: not asked for (NEXTJS=1 runs it; several minutes)"; return 0; }
  rm -rf "$dir" && mkdir -p "$dir"
  oxa init --template nextjs "$dir" >/dev/null || fail "oxa init --template nextjs"
  p=$(new_project nextapp); pid=$(jq -r .id <<<"$p"); ref=$(jq -r .ref <<<"$p"); env=$(env_id "$pid" production)
  oxa_in "$dir" link nextapp --env production >/dev/null || fail "oxa link nextapp"
  t=$(now)
  set +e
  out=$(cd "$dir" && oxa deploy --wait 2>&1)
  code=$?
  set -e
  d=$(deployment "$(latest_dep "$env")")
  [ "$code" = 10 ] || { echo "$out" | tail -6; fail "nextjs: 'oxa deploy' ended with exit $code after $(since "$t") s: $(jq -c '{status, status_message, status_detail: (.status_detail // "" | .[0:300])}' <<<"$d")"; }
  out="$(since "$t")"
  approve_dep "$(jq -r .id <<<"$d")"
  wait_dep "$(jq -r .id <<<"$d")" ready 300
  host=$(host_of web "$ref")
  [ "$(hcode "$host" /api/health)" = 200 ] || fail "https://$host/api/health answers $(hcode "$host" /api/health)"
  hget "$host" / | grep -qi '<html' || fail "https://$host/ is not a page"
  pass "A13: nextjs template deployed by the on-platform build (limit ${INT_BUILD_MEMORY_MB:-512} MiB): upload + build + plan $out s, builds $(deployment "$(jq -r .id <<<"$d")" | jq -c '[.builds[] | {service: .service_name, builder, duration_ms, image_bytes}]'); https://$host/ and /api/health answer through the router"
}

# -----------------------------------------------------------------------------
# T1: from `oxa init` to a deployed app whose users sign up and pay, timed per step (order 18
# #18: target 15 min). What a person does in the dashboard is done here with the API calls the
# dashboard makes; the end user is Chromium (dev/int-template-browser.mjs, Playwright from
# ../dashboard). Needs INT_SIGNIN=1 and INT_BILLING=1 on the stack. T1_TEMPLATE=vite-hono for
# the other template.
# t1_wsdb: one line on the Workspace DBs (status, instance state, system migrations), from the
# control plane's own Postgres: why a sign-in page answers 503 shows here.
t1_wsdb() {
  docker exec "$(cname postgres)" psql -U oxarium -d oxarium -XAtq -c "SELECT string_agg(d.ref || ' ' || d.status || '/' || coalesce(i.state, '-') \
      || ' migrations ' || (SELECT count(*) FROM database_system_migrations m WHERE m.database_id = d.id) \
      || ' auth_on ' || EXISTS (SELECT 1 FROM workspace_auth a WHERE a.workspace_id = d.workspace_id AND a.enabled) \
      || ' age ' || extract(epoch FROM now() - d.created_at)::int || 's', '; ') \
    FROM databases d LEFT JOIN instances i ON i.id = d.instance_id WHERE d.kind = 'workspace'" 2>&1 | head -3
}

t1_template_checkout() {
  local tpl="${T1_TEMPLATE:-nextjs}" dir="$APPS/work/t1" p pid ref env slug t t0 code out d conn host url email browser
  local -a times=()
  [ "${TEMPLATE_TIME:-0}" = 1 ] || { notrun "T1: template to production with sign-in and checkout: not asked for (TEMPLATE_TIME=1)"; return 0; }
  [ -n "$(env_value INT_AUTH_DOMAIN)" ] && [ -n "$(env_value INT_BILLING_XENDIT_URL)" ] || { notrun "T1: the stack has no sign-in or no Xendit stand-in (INT_SIGNIN=1 INT_BILLING=1)"; return 0; }
  step() { times+=("$1=$(since "$t")"); echo "  $1: $(since "$t") s"; t=$(now); }
  # The fleet, not the person's work: a free-tier node for the workspace's database (A0 joins
  # edge, compute and builder nodes only). Before the clock starts.
  NODE_ID[db]=$(node_id_of db)
  [ -n "${NODE_ID[db]}" ] || join_node db db-free
  wait_for "the db node ready and healthy" 120 nodes_healthy db
  t0=$(now); t=$t0
  rm -rf "$dir" && mkdir -p "$dir"
  oxa init --template "$tpl" "$dir" >/dev/null || fail "oxa init --template $tpl"
  # The int stack's stand-in for a public CA: the app's server must trust the sign-in host's
  # certificate (the stack's own CA). Copied into the image; NODE_EXTRA_CA_CERTS set below.
  case "$tpl" in
    nextjs) cp "$STATE/tls/ca.pem" "$dir/public/int-ca.pem" ;;
    *) fail "T1: no CA placement for template $tpl yet" ;;
  esac
  step init
  p=$(new_project "t1-$tpl"); pid=$(jq -r .id <<<"$p"); ref=$(jq -r .ref <<<"$p"); env=$(env_id "$pid" production)
  oxa_in "$dir" link "t1-$tpl" --env production >/dev/null || fail "oxa link t1-$tpl"
  ok PUT "/v1/environments/$env/variables/NODE_EXTRA_CA_CERTS" '{"value":"/app/public/int-ca.pem"}' >/dev/null
  step project_link
  # Dashboard: Auth -> turn sign-in on (password and email code, open sign-up).
  ok PUT "/v1/workspaces/$WS/auth" '{"enabled":true,"signup":"open","methods":{"password":true,"email_code":true}}' >/dev/null
  slug=$(ok GET "/v1/workspaces/$WS" | jq -r .slug)
  step sign_in_on
  # Dashboard: Billing -> test payments in production, a Xendit test connection, the product the
  # template sells. Billing answers 409 until the workspace's database is ready.
  local until=$((SECONDS + 300))
  until call PATCH "/v1/projects/$pid/billing/settings" '{"allow_test_in_production":true}' && [[ $STATUS == 2* ]]; do
    [ "$STATUS" = 409 ] && [ "$SECONDS" -lt "$until" ] || fail "billing settings: HTTP $STATUS $(jq -c '{code, detail}' <<<"$BODY" 2>/dev/null)"
    sleep 2
  done
  step billing_ready
  conn=$(ok PUT "/v1/projects/$pid/billing/connections/xendit/test" '{"methods":["qris","virtual_account"],"credentials":{"secret_key":"xnd_development_int0001","callback_token":"xendit-callback-token-int"}}' | jq -r .id)
  ok POST "/v1/projects/$pid/products" '{"key":"pro_monthly","name":"Pro","kind":"subscription","amount":49000,"interval":"month","entitlement":"pro"}' >/dev/null
  step billing_setup
  # oxa deploy: source upload, build on the builder node; the token's production deploy is held
  # for the human's approval (exit 10), as in A13.
  local tb; tb=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  set +e
  out=$(cd "$dir" && oxa deploy --wait 2>&1)
  code=$?
  set -e
  d=$(latest_dep "$env")
  [ "$code" = 10 ] || { echo "$out" | tail -6; fail "T1: 'oxa deploy' ended with exit $code: $(deployment "$d" | jq -c '{status, status_message, status_detail: (.status_detail // "" | .[0:300])}')"; }
  step build
  approve_dep "$d"
  wait_dep "$d" ready 600
  host=$(host_of web "$ref")
  until [ "$(hcode "$host" /)" = 200 ]; do [ "$(since "$t" | cut -d. -f1)" -lt 120 ] || fail "https://$host/ answers $(hcode "$host" /) after the release"; sleep 1; done
  step release
  # Where the build's minutes go, kept for the report: the build output (fetched now: its last
  # chunks reach the control plane after the build's state does), the builds' durations, and
  # what the builder node's agent and the control plane logged meanwhile.
  local keep=${T1_KEEP_DIR:-$APPS}
  call GET "/v1/deployments/$d/logs?limit=1000" && echo "$BODY" >"$keep/t1-build-log.json"
  deployment "$d" >"$keep/t1-deployment.json" || true
  docker logs --since "$tb" "$(cname node3)" >"$keep/t1-builder-node.log" 2>&1 || true
  docker logs --since "$tb" "$(cname backend)" 2>&1 | grep -F -e "$d" -e build >"$keep/t1-backend-build.log" || true
  echo "  workspace db: $(t1_wsdb)"
  # Dashboard: Auth shows sign-in's state (auth.md "Readiness"); the person waits for "ready",
  # as the API reports it, before sending users to the app.
  local st until=$((SECONDS + 300))
  while :; do
    st=$(ok GET "/v1/workspaces/$WS/auth" | jq -r '"\(.state) \(.state_reason)"')
    case "$st" in
      "ready "*) break ;;
      "failed "*) fail "T1: sign-in state is $st" ;;
    esac
    [ "$SECONDS" -lt "$until" ] || fail "T1: sign-in still '$st' 300 s after the release"
    sleep 2
  done
  step sign_in_ready
  email="t1.$(rand_hex 3)@example.com"
  browser=$(APP_URL="https://$host/" EDGE_IP="$(edge_ip)" CA="$CA" EMAIL="$email" PASSWORD="Kopi-Tubruk-Pagi-77" CONNECTION_ID="$conn" \
    XENDIT_URL="127.0.0.1:$XENDIT_PORT" MAIL_CMD="${T1_MAIL_CMD:-\"$here/int-mail.sh\" \"\$EMAIL\"}" \
    PLAYWRIGHT="${PLAYWRIGHT:-$root/../dashboard/node_modules/playwright}" SHOT="$APPS/t1-failure.png" \
    node "$here/int-template-browser.mjs" 2>&1 | tail -1) || true
  echo "  browser: $browser"
  jq -e .ok <<<"$browser" >/dev/null 2>&1 || {
    echo "  workspace db now: $(t1_wsdb)"
    cp "$APPS/t1-failure.png" "${T1_KEEP_DIR:-/tmp}/t1-failure.png" 2>/dev/null || true
  }
  jq -e .ok <<<"$browser" >/dev/null 2>&1 || fail "T1 ($tpl): the end user's part failed: $(jq -r '.failed // .' <<<"$browser" 2>/dev/null || echo "$browser") (screenshot $APPS/t1-failure.png)"
  times+=("end_user=$(jq -c .steps <<<"$browser")")
  local total; total=$(since "$t0")
  keep T1_TIMES "${times[*]}"
  if [ "${total%.*}" -lt 900 ]; then
    pass "T1 ($tpl): oxa init to a deployed app where a new user signed up, paid by checkout and used the paid feature in $total s (target 900 s; the dashboard steps as API calls): ${times[*]}"
  else
    echo "FAIL  T1 ($tpl): template to sign-up and paid feature took $total s (target 900 s): ${times[*]}" >>"$ARESULTS"
  fi
}

# -----------------------------------------------------------------------------
a12_idle_rss() {
  local r a c
  r=$(nx edge sh -c 'grep VmRSS /proc/$(pgrep -f "^/oxarium-http-router" | head -1)/status' | awk '{print $2}')
  a=$(for n in edge node1 node2 node3; do printf '%s %s kB, ' "$n" "$(rss_kb "$n" oxarium-node)"; done)
  c=$(docker stats --no-stream --format '{{.MemUsage}}' "$(cname backend)" | cut -d/ -f1)
  note "A12: memory at rest: http-router RSS ${r:-?} kB; agents ${a%, }; control plane container $c"
}

# -----------------------------------------------------------------------------
# A cold request while the control plane and the agents restart (demo.11: an app
# scaled to zero answered 503 after 10 s). The router holds it (30 s) and asks the
# agent again until it is back.
a14_wake_restart() {
  [ -n "${shop_REF:-}" ] || { notrun "A14: wake during a restart: A1 did not deploy the shop app"; return 0; }
  local h p out code ms deadline n pids=()
  h=$(api_host "$shop_REF"); p="$API_PATH/hello"
  asleep() { runtimes "$shop_ENV" | jq -e '[.data[].instances[].state] | length > 0 and all(. == "sleeping")' >/dev/null; }
  cold() { curl -s -o /dev/null -w '%{http_code} %{time_total}' -m 60 --cacert "$CA" --resolve "$h:443:$(edge_ip)" "https://$h$p" >"$APPS/a14-$1.out" || true; }
  result() { out=$(cat "$APPS/a14-$1.out"); code=${out%% *}; ms=$(awk -v s="${out##* }" 'BEGIN { printf "%d", s * 1000 }'); }
  wait_asleep() {
    deadline=$((SECONDS + 240))
    until asleep; do
      [ "$SECONDS" -lt "$deadline" ] || fail "the shop app did not sleep within 240 s: $(inst_states "$shop_ENV")"
      sleep 2
    done
  }

  # (a) As on demo.11: the request arrives with the control plane stopped and
  # the agents restarting (wake API down); the control plane is back after 15 s.
  wait_asleep
  compose stop -t 10 backend >/dev/null 2>&1 || fail "docker compose stop backend"
  for n in node1 node2; do nx "$n" kill -TERM "$(agent_pid "$n")"; done
  cold a & pids+=($!)
  sleep 15
  compose start backend >/dev/null 2>&1 || fail "docker compose start backend"
  wait "${pids[@]}"; pids=()
  result a
  [ "$code" = 200 ] || fail "A14a: the cold request during a control-plane stop and agent restart answered HTTP $code after $ms ms"
  local a_ms=$ms
  wait_for "the control plane" 120 curl -fsS -m 5 -o /dev/null "$API/v1/meta"

  # (b) The agents unreachable for 15 s (frozen: the wake call hangs), longer
  # than the old 10 s hold.
  wait_asleep
  local frozen=()
  for n in node1 node2; do frozen+=("$n:$(agent_pid "$n")"); done
  for f in "${frozen[@]}"; do nx "${f%%:*}" kill -STOP "${f#*:}"; done
  cold b & pids+=($!)
  sleep 15
  for f in "${frozen[@]}"; do nx "${f%%:*}" kill -CONT "${f#*:}"; done
  wait "${pids[@]}"
  result b
  [ "$code" = 200 ] || fail "A14b: the cold request while the agents were unreachable for 15 s answered HTTP $code after $ms ms"
  pass "A14: a cold request is held through restarts, not answered 503: (a) sent with the control plane stopped (back after 15 s) and the agents of node1/node2 restarting: 200 after $a_ms ms; (b) the agents unreachable (frozen) for 15 s: 200 after $ms ms"
}

if wanted A0 || [ ! -s "$APPS/token" ]; then
  say "A0. compute stack: nodes, http-router, token registry, CLI"
  set +e
  (set -e; SCN=A0; load; a0_setup)
  a0=$?
  set -e
else
  a0=0
fi
if [ "$a0" != 0 ]; then
  for s in A1 A2 A3 A4 A5 A6 A7 A8 A9 A10 A11; do notrun "$s: the compute stack did not come up (A0 failed, see above)"; done
else
  scenario A1 "CLI path: docker build + push with a registry token, oxa deploy --image (held, approved, served)" a1_cli_deploy
  scenario A2 "build path: oxa deploy (source upload, build instance, registry, release)" a2_build_deploy
  scenario A2s "build path again behind the token shim, if A2 failed on the token endpoint" a2s_build_deploy_shim
  scenario A10 "HTTPS through the router with the wildcard certificate" a10_https
  scenario A9 "isolation between two projects" a9_isolation
  scenario A4 "zero-downtime release (A5) and rollback with one command (A4)" a4_rollback_and_zero_downtime
  scenario A6 "preview environment" a6_preview
  scenario A7 "logs: query, live tail, build output" a7_logs
  scenario A11 "a build over its memory limit cannot take down its node" a11_build_oom
  scenario A13 "nextjs template through the build path (optional)" a13_nextjs
  scenario T1 "template to production with sign-in and checkout, timed (optional)" t1_template_checkout
  scenario A3 "wake through the HTTP router: $WAKES timed wakes" a3_wake
  scenario A14 "a cold request during a control-plane and agent restart" a14_wake_restart
  scenario A12 "memory at rest" a12_idle_rss
fi
