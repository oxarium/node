#!/usr/bin/env bash
# One project, from its own create command to its first answer: planned, built with the template, run in gVisor.
#   builder/try/app.sh NAME, from the top of the repository, where made/ holds the two programs
set -euo pipefail
name=$1 made=$PWD/work src=$PWD/source/$1
mkdir -p "$made/$name" "$PWD/source" out
NODE=node:24.24.0-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6
BUN=oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d
me="$(id -u):$(id -g)"
printf 'root:x:0:0::/root:/bin/sh\nme:x:%s::/tmp:/bin/sh\n' "$me" > passwd
# In the folder above the project, which its create command makes; `in=NAME` goes into it.
node() { [ -n "${in:-}" ] || rmdir "$made/$name" 2>/dev/null || true; docker run --rm -u "$me" -v "$PWD/passwd:/etc/passwd:ro" -e HOME=/tmp -e npm_config_yes=true -e npm_config_fund=false -e npm_config_audit=false -e CI=true -e COREPACK_ENABLE_DOWNLOAD_PROMPT=0 -v "$made:/w" -w "/w/${in:-.}" "$NODE" sh -c "$1"; }
bun() { docker run --rm -u "$me" -e HOME=/tmp -v "$made:/w" -w "/w/${in:-.}" "$BUN" sh -c "$1"; }
go() { docker run --rm -u "$me" -e HOME=/tmp -v "$made/$name:/w" -w /w golang:1.27-alpine go "$@"; }
# With what compiles gems. `with=3.2.11`: another Ruby.
ruby() { docker run --rm -u "$me" -v "$PWD/passwd:/etc/passwd:ro" -e HOME=/tmp -v "$made:/w" -w "/w/${in:-.}" "ruby:${with:-3.4.13}-trixie" sh -c "$1"; }
composer() { docker run --rm -u "$me" -e COMPOSER_HOME=/tmp/composer -e COMPOSER_NO_SECURITY_BLOCKING=1 -v "$made:/app" -w "/app/${in:-.}" composer:2 "$@"; }
put() { mkdir -p "$(dirname "$made/$name/$1")"; cat > "$made/$name/$1"; }
lock() { in=$name node "npm install --package-lock-only --ignore-scripts"; }
# seen: what its builds see of its variables, NAME=value. seen_then: the same for a second build, of which nothing else is new.
# adds: an address that adds to its data. kept: what its page says after that, from the next container too.
path=/ text="" needs="" fails="" says="" env=() memory=512m also=() seen=() seen_then=() adds="" kept=""
# shellcheck source=/dev/null
. "builder/try/projects.d/${name%%--*}.sh"

# As a clone of its repository has it: without what .gitignore keeps out.
rm -rf "$made/$name/.git"
git -C "$made/$name" init -q; git -C "$made/$name" add -A; git -C "$made/$name" -c user.name=a -c user.email=a@example.com commit -qm first
git clone -q "$made/$name" "$src"; ls -la "$src"; for file in package.json requirements.txt pyproject.toml; do [ ! -f "$src/$file" ] || head -c 2500 "$src/$file"; done

chmod 755 made/*; mkdir -p static-image; cp made/oxarium-static LICENSE THIRD-PARTY-NOTICES.md images/static/Dockerfile static-image/; cp -R images/static/srv static-image/
docker run -d --name registry -p 127.0.0.1:5000:5000 registry:3 >/dev/null
docker build -q -t localhost:5000/static:1 static-image >/dev/null; for _ in 1 2 3 4 5; do docker push -q localhost:5000/static:1 && break; sleep 1; done
docker buildx create --name like-the-builder --driver docker-container --driver-opt image=moby/buildkit:v0.35.2,network=host >/dev/null

echo "== the plan"
if ! OXARIUM_BUILD_TEMPLATES="$PWD/images/builder/templates" made/oxarium-build plan "$src" > plans 2> why; then
  cat why
  if [ -n "$fails" ] && grep -qF "$fails" why; then echo "RESULT $name: refused, and says why"; exit 0; fi
  echo "RESULT $name: FAILS to be planned"; exit 1
fi
head -n 1 plans > plan; jq . plan
at() { jq -r "$1" plan; }
mapfile -d '' -t args < <(jq --raw-output0 '.args | to_entries[] | "--build-arg", "\(.key)=\(.value | sub("registry.invalid/"; "localhost:5000/"))"' plan)
[ "$(at '.target // ""')" = "" ] || args+=(--target "$(at .target)")
sees() {
  printf "%s\n" "$@" | sed "s/'/'\\\\''/g; s/=\(.*\)/='\1'/" > build.env
  variables=(--secret id=oxarium_build_env,src=build.env --build-arg BUILD_ENV_MARK="$(sha256sum build.env | head -c 16)")
}
variables=(); [ ${#seen[@]} = 0 ] || sees "${seen[@]}"
build() { docker buildx build --builder like-the-builder --load --progress=plain -t "tried" -f "$(at .dockerfile)" "${args[@]}" "${variables[@]}" "$(at .context)"; }
started=$(date +%s.%N)
if [ -n "$fails" ]; then
  if build > out/build.log 2>&1; then echo "it was built"; exit 1; fi
  tail -n 25 out/build.log; grep -qF "$fails" out/build.log; echo "RESULT $name: refused, and says why"; exit 0
fi
build 2>&1 | tee out/build.log | grep -v "^#[0-9]* [0-9.]* \(Get:\|Selecting\|Preparing\|Unpacking\|Setting up\)\|^#[0-9]* \(sha256\|extracting\|resolve\)" | tail -n 260 || { echo "RESULT $name: FAILS to be built"; exit 1; }
built=$(date +%s.%N)
if [ ${#seen_then[@]} = 0 ]; then echo a small change >> "$src/README.md"; else sees "${seen_then[@]}"; fi
build > out/again.log 2>&1; again=$(date +%s.%N)
size=$(docker image inspect -f '{{.Size}}' tried | awk '{print int($1/1048576)}')
# As the platform does it: the port that the image tells, else the one that the code names, else 8080, and $PORT says it.
port=$(docker image inspect tried | jq --argjson exposed "$(at .exposed)" '{config: .[0].Config, $exposed}' | made/oxarium-build port)
port=${port:-$(at '.port // 8080')}
echo "== port $port"; env+=(-e PORT="$port")

# On Docker's usual network: gVisor asks for names there as it does on a server.
# With TLS, as the platform's router has it on a port of its own, only for code that is seen to want it.
keys=(); tls=()
if [ "$(at '.needs.tls // false')" = true ]; then
  echo "== the database with TLS"; mkdir -p tls
  openssl req -new -x509 -days 2 -nodes -subj /CN=db -out tls/db.crt -keyout tls/db.key 2>/dev/null
  sudo chown 70:70 tls/db.key; sudo chmod 600 tls/db.key
  keys=(-v "$PWD/tls:/tls:ro"); tls=(-c ssl=on -c ssl_cert_file=/tls/db.crt -c ssl_key_file=/tls/db.key)
fi
docker run -d --name db -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=app "${keys[@]}" postgres:18-alpine "${tls[@]}" >/dev/null
# What the control plane does with what the plan says: keys that are made once, and the command before the release.
while read -r key kind; do
  case $kind in base64:*) value="base64:$(head -c "${kind#*:}" /dev/urandom | base64 -w 0)" ;; *) value=$(head -c "${kind#*:}" /dev/urandom | od -An -v -tx1 | tr -d ' \n') ;; esac
  env+=(-e "$key=$value"); echo "== made: $key"
done < <(at '.needs.secrets // {} | to_entries[] | "\(.key) \(.value)"')
release=$(at '.needs.release // ""'); [ -z "$release" ] || echo "== before the release: $release"
got=$(at '[(.needs.secrets // {} | keys[]), (if .needs.database then "database" else empty end), (if .needs.disk then "disk" else empty end), (.needs.addons // {} | keys[]), (.needs.variables // [] | .[].name)] | join(" ")')
[ "$got" = "$needs" ] || { echo "RESULT $name: FAILS: it needs \"$got\", expected \"$needs\""; exit 1; }
# By its address: gVisor does not reach the names that Docker gives.
host=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' db)
env+=(-e GREETING=hi); [ "$(at '.needs.disk != null and .needs.database == null')" = true ] || env+=(-e DATABASE_URL="postgres://postgres:pw@$host:5432/app")
schemas=()
while read -r key part; do
  case $part in schema:*) value="postgres://postgres:pw@$host:5432/app?schema_search_path=${part#schema:}"; schemas+=("${part#schema:}") ;; host) value=$host ;; port) value=5432 ;; user) value=postgres ;; password) value=pw ;; name) value=app ;; type:*) value=${part#type:} ;; *) value="postgres://postgres:pw@$host:5432/app" ;; esac
  env+=(-e "$key=$value"); echo "== for the database: $key = $part"
done < <(at '.needs.database // {} | to_entries[] | "\(.key) \(.value)"')
# Its own address, under the names that it reads it by.
while read -r key part; do
  case $part in url) value=https://app.example.com ;; url:*) value=https://app.example.com${part#url:} ;; *) value=app.example.com ;; esac
  env+=(-e "$key=$value"); echo "== its own address: $key=$value"
done < <(at '.needs.address // {} | to_entries[] | "\(.key) \(.value)"')
# What it is told for good, unless somebody has said something else.
while read -r key value; do [[ " ${env[*]} " != *" $key="* ]] || continue; env+=(-e "$key=$value"); echo "== it is told: $key=$value"; done < <(at '.needs.values // {} | to_entries[] | "\(.key) \(.value)"')
until docker exec db pg_isready -q -h 127.0.0.1 -U postgres; do sleep 0.5; done
for schema in "${schemas[@]}"; do docker exec db psql -q -U postgres -d app -c "create schema \"$schema\""; done
sandbox=(--memory "$memory" --memory-swap "$memory" --cpus 1 --security-opt no-new-privileges)
# Ours need none of the rights that a container has by default. An image of the project's own may.
[ "$(at .builder)" = dockerfile ] || sandbox+=(--cap-drop ALL)
if [ -n "$release" ]; then docker run --rm --runtime runsc "${sandbox[@]}" "${env[@]}" tried /bin/sh -c "$release" || { echo "RESULT $name: FAILS in its release command"; exit 1; }; fi
# A new disk takes over what the image has in its folder, as a volume of Docker does. Else it belongs to the app.
folder=$(at '.needs.disk.path // ""')
if [ -n "$folder" ]; then
  mapfile -t names < <(at '.needs.disk.variables // {} | to_entries[] | "\(.key)=\(.value)"')
  echo "== a disk at $folder, ${names[*]:-no variables}, links: $(at '.args.KEPT // "none"')"
  for name_and_value in "${names[@]}"; do env+=(-e "$name_and_value"); done
fi
disk_of() { [ -z "$folder" ] || { docker volume inspect "$1" >/dev/null 2>&1 || { docker volume create "$1" && docker run --rm -u 0 -v "$1:/new" "$NODE" chown 10001:10001 /new; } >/dev/null; echo "-v $1:$folder"; }; }
ask() { curl -sS -m 20 -H 'Host: app.example.com' -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-Host: app.example.com' -H 'X-Forwarded-For: 203.0.113.9' "$@"; }
# start <name> <runtime> [<volume>]: a new container, until it has answered
start() {
  : > out/first; from=$(date +%s.%N)
  # shellcheck disable=SC2046
  docker run -d --name "$1" --runtime "$2" "${sandbox[@]}" "${env[@]}" $([ -z "${3:-}" ] || disk_of "$3") tried >/dev/null
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1")
  # A web server in front of it in the same container is there before it, and says 502 until then.
  until ask -m 10 -L -o out/first -w '%{http_code}' "http://$ip:$port$path" > out/code 2>/dev/null && ! grep -q '^50[24]$' out/code; do
    [ "$(($(date +%s) - ${from%.*}))" -lt 90 ] || { echo "no answer"; break; }; sleep 0.1
  done
  to=$(date +%s.%N)
}
for runtime in runc runsc; do
  start "web-$runtime" "$runtime" "data-$runtime"
  echo "== $runtime: first answer $(cat out/code) after $(echo "($to - $from) * 1000 / 1" | bc) ms"
  if ! grep -qF "$text" out/first; then
    head -c 3000 out/first 2>/dev/null; echo; docker logs "web-$runtime" 2>&1 | tail -n 60; docker exec "web-$runtime" sh -c 'ls -la /app | head -40; cat /proc/net/tcp /proc/net/tcp6' || true
    echo "RESULT $name: FAILS in $runtime"; exit 1
  fi
  for _ in $(seq 20); do ask -o /dev/null -w '%{time_total} ' "http://$ip:$port$path"; done; echo
  for _ in $(seq 60); do ask -o /dev/null "http://$ip:$port$path" & done; wait
  docker stats --no-stream --format "$runtime: {{.MemUsage}}, {{.PIDs}} processes" "web-$runtime"
  from=$(date +%s%N); docker stop -t 10 "web-$runtime" >/dev/null; echo "$runtime: stops in $((($(date +%s%N) - from) / 1000000)) ms"; docker start "web-$runtime" >/dev/null
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "web-$runtime")
  for _ in $(seq 200); do case $(ask -o /dev/null -w '%{http_code}' "http://$ip:$port$path" 2>/dev/null || true) in 000 | 502 | 504) sleep 0.1 ;; *) break ;; esac; done
done
head -c 500 out/first | tr -d '\0'; echo
# More of its addresses: "<path> <status>[ <words in it, or in its headers>]". With POST: before the path, a form of its own.
bad=0
for line in "${also[@]}"; do
  read -r where want words <<< "$line"
  form=(); [ "${where#POST:}" = "$where" ] || form=(-H 'Origin: https://app.example.com' --data name=Ada)
  got=$(ask "${form[@]}" -D out/heads -o out/more -w '%{http_code}' "http://$ip:$port${where#POST:}")
  if [ "$got" = "$want" ] && { [ -z "$words" ] || grep -qiF -- "$words" out/heads out/more; }; then echo "ok   $where $got"; else echo "BAD  $where $got, expected $line"; head -c 400 out/more; echo; cat out/heads; bad=1; fi
done
# What it keeps lies on its disk, and nothing of that beside its code.
if [ -n "$folder" ] && docker diff web-runc | grep -E '^A .*\.(db3?|sqlite3?)$'; then echo "BAD  that lies beside its disk, and is gone with the next version"; bad=1; fi
if [ -n "$adds" ]; then
  ask -o /dev/null "http://$ip:$port$adds"; docker stop -t 10 "web-$runtime" >/dev/null
  start next runsc "data-$runtime"
  if grep -qF -- "$kept" out/first; then echo "ok   the next container has its data: $(head -c 200 out/first)"; else echo "BAD  the next container says: $(head -c 400 out/first)"; docker logs next 2>&1 | tail -n 30; bad=1; fi
  # As it is until somebody gives it a disk.
  if [ "$(at '.args.KEPT // ""')" != "" ]; then
    start bare runsc
    if grep -qF -- "$text" out/first; then echo "ok   without a disk it runs too"; else echo "BAD  without a disk: $(head -c 400 out/first)"; docker logs bare 2>&1 | tail -n 30; bad=1; fi
  fi
  docker exec next sh -c "ls -la $folder; ls -la" || true
fi
echo "--- its log"; docker logs "web-$runtime" 2>&1 | tail -n 25
if [ -n "$says" ] && ! docker logs "web-$runtime" 2>&1 | grep -F "$says" >/dev/null; then echo "BAD  its log does not say: $says"; bad=1; fi
docker exec "web-$runtime" sh -c 'id; ps -ef 2>/dev/null | head; du -xsh /app /app/node_modules /app/.venv /python 2>/dev/null; find /app -maxdepth 2 ! -user app 2>/dev/null | head -5' || true
[ "$bad" = 0 ] || { echo "RESULT $name: RUNS, but not all of it"; exit 1; }
echo "RESULT $name: works; $(at '.framework // .builder'); built in $(echo "($built - $started) / 1" | bc) s, after a small change $(echo "($again - $built) / 1" | bc) s, image $size MiB"
