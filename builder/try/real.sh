#!/usr/bin/env bash
# Public repositories, as somebody pastes their address: planned, built and run as a server does it, with what the plan
# asks for and nothing else. It judges nothing and says how far each one comes.
#   builder/try/real.sh NAME…, from the top of the repository, where made/ holds the two programs
# MEMORY: what a build gets. TYPED=1: with a value for each variable that is asked for, from the first build on.
set -uo pipefail
top=$PWD
NODE=node:24.24.0-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6

if [ "${1:-}" != one ]; then
  chmod 755 made/*; mkdir -p static-image out source
  cp made/oxarium-static LICENSE THIRD-PARTY-NOTICES.md images/static/Dockerfile static-image/; cp -R images/static/srv static-image/
  docker run -d --name registry -p 127.0.0.1:5000:5000 registry:3 >/dev/null
  docker build -q -t localhost:5000/static:1 static-image >/dev/null; for _ in 1 2 3 4 5; do docker push -q localhost:5000/static:1 && break; sleep 1; done
  docker buildx create --name like-the-builder --driver docker-container --driver-opt "image=moby/buildkit:v0.35.2,network=host,memory=${MEMORY:-3g},memory-swap=${MEMORY:-3g}" >/dev/null
  docker pull -q postgres:18-alpine >/dev/null & docker pull -q "$NODE" >/dev/null & wait
  for name in "$@"; do
    echo "::group::$name"
    timeout -k 15 "${SECONDS_EACH:-1100}" "$0" one "$name" || echo "REAL $name | ENDED: too long, or the trial itself failed ($?)"
    echo "::endgroup::"
    docker ps -aq --filter label=tried | xargs -r docker rm -f -v >/dev/null 2>&1; docker volume prune -af >/dev/null 2>&1
    docker image ls -q --filter reference='tried*' | xargs -r docker image rm -f >/dev/null 2>&1
    # Each begins with nothing, so that what its build takes on the disk can be seen.
    docker buildx prune --builder like-the-builder -af >/dev/null 2>&1
    rm -rf "source/$name"
  done
  exit 0
fi

name=$2 address=$(awk -v n="$2" '$1 == n { print $2 }' builder/try/repositories) src=$top/source/$2 out=$top/out/$2
mkdir -p "$out"; cd "$out" || exit 1
say() { echo "REAL $name | $*"; }
since() { echo "($(date +%s.%N) - $1) / 1" | bc; }
GIT_TERMINAL_PROMPT=0 git clone -q --depth 1 --no-tags "$address" "$src" || { say "cannot be fetched"; exit 0; }
if ! OXARIUM_BUILD_TEMPLATES="$top/images/builder/templates" "$top/made/oxarium-build" plan "$src" > plans 2> why; then say "REFUSED: $(sed 's/^oxarium-build: //' why)"; exit 0; fi
[ "$(wc -l < plans)" = 1 ] || say "$(wc -l < plans) services, the first is tried"
head -n 1 plans > plan; jq . plan
at() { jq -r "$1" plan; }
say "PLAN $(at '[.builder, (.framework // "-"), (.target // "-"), "start: " + ((.start // "-") | tostring), (.needs // {} | tojson | .[0:900])] | join(" | ")')"

mapfile -d '' -t args < <(jq --raw-output0 '.args | to_entries[] | "--build-arg", "\(.key)=\(.value | sub("registry.invalid/"; "localhost:5000/"))"' plan)
[ "$(at '.target // ""')" = "" ] || args+=(--target "$(at .target)")

# What a person types for the variables that are asked for: the example, or something that looks like it.
typed=()
while IFS=$'\t' read -r key example; do
  case $key in
    *URL|*URI|*ORIGIN|*DOMAIN|*ENDPOINT) value=${example:-https://example.com} ;;
    *PORT) value=${example:-587} ;;
    *EMAIL*|*FROM) value=${example:-a@example.com} ;;
    *HOST) value=${example:-example.com} ;;
    *) value=${example:-0123456789abcdef0123456789abcdef} ;;
  esac
  typed+=("$key=$value")
done < <(at '.needs.variables // [] | .[] | [.name, .example] | @tsv')

variables=()
sees() { # the build sees these
  printf "%s\n" "$@" | sed "s/'/'\\\\''/g; s/=\(.*\)/='\1'/" > build.env
  variables=(--secret "id=oxarium_build_env,src=build.env" --build-arg "BUILD_ENV_MARK=$(sha256sum build.env | head -c 16)")
  if [ "$(at .builder)" = dockerfile ]; then
    for one in "$@"; do ! grep -qE "^[[:space:]]*ARG[[:space:]].*\b${one%%=*}\b" "$(at .dockerfile)" || variables+=(--build-arg "$one"); done
  fi
}
build() { docker buildx build --builder like-the-builder --load --progress=plain -t tried -f "$(at .dockerfile)" "${args[@]}" "${variables[@]}" "$(at .context)" > "$1" 2>&1; }

env=() folder="" host=""
prepare() {
  port=$(docker image inspect tried | jq --argjson exposed "$(at .exposed)" '{config: .[0].Config, $exposed}' | "$top/made/oxarium-build" port); port=${port:-$(at '.port // 8080')}
  env=(-e PORT="$port" -e OXARIUM_ENVIRONMENT=production -e OXARIUM_ENVIRONMENT_KIND=production -e OXARIUM_SERVICE=web -e OXARIUM_URL=https://app.example.com -e OXARIUM_SERVICE_URL=https://app.example.com)
  while read -r key kind; do
    case $kind in base64:*) value="base64:$(head -c "${kind#*:}" /dev/urandom | base64 -w 0)" ;; *) value=$(head -c "${kind#*:}" /dev/urandom | od -An -v -tx1 | tr -d ' \n') ;; esac
    env+=(-e "$key=$value")
  done < <(at '.needs.secrets // {} | to_entries[] | "\(.key) \(.value)"')
  if [ "$(at '.needs.database != null')" = true ]; then
    service db 5432 -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=app postgres:18-alpine
    until docker exec db pg_isready -q -h 127.0.0.1 -U postgres; do sleep 0.5; done
    env+=(-e DATABASE_URL="postgres://postgres:pw@$host:5432/app")
    parts postgres postgres pw app "postgres://postgres:pw@$host:5432/app" '.needs.database'
  fi
  for kind in $(at '.needs.addons // {} | keys[]'); do
    case $kind in
      redis) service redis 6379 redis:8-alpine; parts redis default "" 0 "redis://$host:6379" .needs.addons.redis ;;
      mysql) service mysql 3306 -e MYSQL_ROOT_PASSWORD=pw -e MYSQL_DATABASE=app -e MYSQL_USER=app -e MYSQL_PASSWORD=pw mysql:8.4
        for _ in $(seq 60); do docker exec mysql mysql -h127.0.0.1 -uapp -ppw app -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done
        parts mysql app pw app "mysql://app:pw@$host:3306/app" .needs.addons.mysql ;;
      mongodb) service mongodb 27017 mongo:8; sleep 4; parts mongodb "" "" app "mongodb://$host:27017/app" .needs.addons.mongodb ;;
    esac
  done
  while read -r key part; do
    case $part in url) value=https://app.example.com ;; url:*) value=https://app.example.com${part#url:} ;; *) value=app.example.com ;; esac
    env+=(-e "$key=$value")
  done < <(at '.needs.address // {} | to_entries[] | "\(.key) \(.value)"')
  while read -r pair; do [ -z "$pair" ] || env+=(-e "$pair"); done < <(at '.needs.values // {} | to_entries[] | "\(.key)=\(.value)"')
  folder=$(at '.needs.disk.path // ""')
  while read -r pair; do [ -z "$pair" ] || env+=(-e "$pair"); done < <(at '.needs.disk.variables // {} | to_entries[] | "\(.key)=\(.value)"')
}
service() { # NAME PORT and what `docker run` takes: its address is `host` then
  local called=$1; shift 2
  docker rm -f -v "$called" >/dev/null 2>&1; docker run -d --label tried --name "$called" "$@" >/dev/null
  host=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$called")
}
parts() { # KIND USER PASSWORD NAME URL WHERE
  local kind=$1 port_of; case $kind in postgres) port_of=5432 ;; redis) port_of=6379 ;; mysql) port_of=3306 ;; *) port_of=27017 ;; esac
  while read -r key part; do
    case $part in host) value=$host ;; port) value=$port_of ;; user) value=$2 ;; password) value=$3 ;; name) value=$4 ;; type:*) value=${part#type:} ;; schema:*) docker exec db psql -q -U postgres -d app -c "create schema if not exists ${part#schema:}"; value="$5?schema_search_path=${part#schema:}" ;; *) value=$5 ;; esac
    env+=(-e "$key=$value")
  done < <(at "$6 // {} | to_entries[] | \"\\(.key) \\(.value)\"")
}
# Its cookies are kept by hand: from an address without TLS curl takes none that are for https only.
ask() {
  local ended one
  curl -sS -m 20 -D heads -H "Cookie: $(paste -sd ';' cookies 2>/dev/null)" -H 'Host: app.example.com' -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-Host: app.example.com' -H 'X-Forwarded-For: 203.0.113.9' "$@"; ended=$?
  while IFS= read -r one; do
    { grep -v -F -- "${one%%=*}=" cookies 2>/dev/null; [ -z "${one#*=}" ] || echo "$one"; } > cookies.new; mv cookies.new cookies
  done < <(tr -d '\r' < heads 2>/dev/null | sed -n 's/^set-cookie: *\([^;]*\).*/\1/Ip')
  return $ended
}
# As a browser goes where it is sent. An address of this app is asked for in the container: nothing else answers for it.
visit() { # PATH: the page into `first`, its status on standard output
  local at=$1 to status
  for _ in 1 2 3 4 5 6; do
    read -r status to < <(ask -o first -w '%{http_code} %{redirect_url}\n' "http://$ip:$port$at") || return 1
    [ -n "$status" ] && [ "$status" != 000 ] || return 1
    case $status in 30?) ;; *) echo "$status"; return 0 ;; esac
    echo "$at sends to $to" >> visited
    to=$(sed -E "s#^https?://(app\.example\.com|$ip)(:[0-9]+)?##" <<< "$to"); case $to in /*) at=$to ;; '') at=/ ;; *) echo "$status"; return 0 ;; esac
  done
  echo "$status"
}

run() { # ROUND: its release command, then the app; 0 when its first page is one
  local most=${more:-512m}; [ "$(at .builder)" != dockerfile ] || most=2g
  local sandbox=(--label tried --runtime runsc --memory "$most" --memory-swap "$most" --cpus 1 --security-opt no-new-privileges) release from ip code bytes title state
  [ "$(at .builder)" = dockerfile ] || sandbox+=(--cap-drop ALL)
  docker rm -f -v web >/dev/null 2>&1; docker volume rm data >/dev/null 2>&1
  if [ -n "$folder" ]; then docker volume create data >/dev/null; docker run --rm -u 0 -v data:/new "$NODE" chown 10001:10001 /new; sandbox+=(-v "data:$folder"); fi
  release=$(at '.needs.release // ""')
  if [ -n "$release" ]; then
    from=$(date +%s.%N)
    if ! timeout 300 docker run --rm "${sandbox[@]}" "${env[@]}" tried /bin/sh -c "$release" > "release$1.log" 2>&1; then
      say "$1 RELEASE FAILED: $(grep -v '^[[:space:]]*$' "release$1.log" | tail -n 6 | tr '\n' ' ' | cut -c1-900)"; tail -n 40 "release$1.log"
    else say "$1 release ok in $(since "$from") s"; fi
  fi
  from=$(date +%s.%N)
  docker run -d --name web "${sandbox[@]}" "${env[@]}" tried >/dev/null 2>run.err || { say "$1 DOES NOT START: $(tail -n 2 run.err)"; return 1; }
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' web); state=none; rm -f cookies visited
  for _ in $(seq 240); do
    code=$(visit / 2>/dev/null) && [[ $code != 50[24] ]] && { state=answers; break; }
    [ "$(docker inspect -f '{{.State.Running}}' web)" = true ] || { state=ended; break; }
    sleep 0.5
  done
  docker logs web > "log$1" 2>&1
  # A new version that runs out of memory gets twice as much, as on a server.
  if [ "$state $most" != "ended 2g" ] && [ "$state" = ended ] && [ "$(docker inspect -f '{{.State.ExitCode}}' web)" = 137 ]; then
    [ "$most" = 1g ] && more=2g || more=1g
    say "$1 ran out of $most, once more with $more"; run "$1"; return
  fi
  if [ "$state" != answers ]; then
    local open=""; [ "$state" = ended ] || for p in 80 3000 3001 4000 4173 5000 5173 8000 8080 8081 8888 9000 1337; do timeout 1 bash -c "</dev/tcp/$ip/$p" 2>/dev/null && open+=" $p"; done
    say "$1 NO PAGE on $port: $state, exit $(docker inspect -f '{{.State.ExitCode}}' web), listens on:${open:- nothing known}; $(grep -v '^[[:space:]]*$' "log$1" | tail -n 7 | tr '\n' ' ' | cut -c1-1100)"
    tail -n 60 "log$1"; return 1
  fi
  bytes=$(wc -c < first); title=$(tr '\n\0' '  ' < first | grep -oiP '<title[^>]*>\K[^<]*' | head -n 1 | tr -s ' ')
  # Its styles and scripts: a page without them is none.
  local all=0 good=0 bad="" part status
  while read -r part; do
    all=$((all + 1)); status=$(ask -L -o /dev/null -w '%{http_code}' "http://$ip:$port$part" 2>/dev/null)
    if [ "$status" = 200 ]; then good=$((good + 1)); else bad+=" $part=$status"; fi
  done < <(grep -aoE "(src|href)=[\"']?[^\"' >]+" first | sed -E "s#^(src|href)=[\"']?##; s#^https?://app.example.com/#/#" | grep -E '^/[^/].*\.(css|js|mjs)(\?.*)?$' | sort -u | head -n 14)
  say "$1 $code after $(since "$from") s$([ ! -s visited ] || echo " at $(tail -n 1 visited | sed 's/.* sends to //')"), $bytes bytes, \"${title:-$(head -c 160 first | tr '\n\0' '  ')}\", styles and scripts $good of $all${bad:+, not:$bad}, http:// to itself $(grep -o 'http://app.example.com' first | wc -l), $(docker stats --no-stream --format '{{.MemUsage}}' web)"
  tail -n 25 "log$1"
  [ "$code" -lt 400 ]
}

round() { # NUMBER: built, and run
  local from why size; from=$(date +%s.%N)
  if ! build "build$1.log"; then
    why=$("$top/made/oxarium-build" why < "build$1.log"); say "$1 NOT BUILT in $(since "$from") s: $why"; tail -n 45 "build$1.log"; return 1
  fi
  size=$(docker image inspect -f '{{.Size}}' tried | awk '{print int($1/1048576)}')
  say "$1 built in $(since "$from") s, $size MiB, the builder holds $(docker exec buildx_buildkit_like-the-builder0 du -sm /var/lib/buildkit 2>/dev/null | cut -f1) MiB, the project itself $(du -sm "$src" | cut -f1)"
  prepare; [ "$1" = 1 ] || for one in "${typed[@]}"; do env+=(-e "$one"); done
  run "$1"
}
if [ "${TYPED:-}" != 1 ] && round 1; then exit 0; fi
# Once more with a value for all that is asked for, as somebody types it who reads the list.
[ ${#typed[@]} != 0 ] || exit 0
sees "${typed[@]}"; round 2
exit 0
