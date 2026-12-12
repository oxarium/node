#!/usr/bin/env bash
# End-to-end check of the oxarium-builder image with real containers: a
# local registry, a file server for the source archives and the artefact
# upload, and the image run the way a node agent runs a `build` instance
# (uid 1000, no capability held, no seccomp filter, no AppArmor profile,
# memory limit without swap).
#
#   dev/e2e-builder.sh        build the images, run every case, remove everything
#   SKIP_BUILD=1              use the oxarium-builder:1 image that is there
#   ONLY="1 4"                run only these steps
#   TEMPLATES="go python"     also build these framework templates and run their
#                             images (go rust python bun node vite nextjs; slow:
#                             each pulls its toolchain image)
#   KEEP=1                    leave the containers and the work directory
#
# Everything it creates is named oxarium-builder-test-*; the registry is the
# only published port (127.0.0.1:$REGISTRY_PORT, for docker push and pull).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
P=oxarium-builder-test
NET="$P-net"
REGISTRY_PORT="${REGISTRY_PORT:-55190}"
REG="$P-registry:5000"            # as the builder sees it
PUSH="127.0.0.1:$REGISTRY_PORT"   # as the host sees it
REGISTRY_IMAGE="${REGISTRY_IMAGE:-registry:3.1.4}"
NODE_IMAGE="${NODE_IMAGE:-node:22-alpine}"
BUILDER="oxarium-builder:1"
work="${WORK:-$(mktemp -d)}"
mkdir -p "$work"
TOKEN="e2e-push-token-41d7c2"
ENV_VALUE="e2e-build-env-value-93ab"
results="$work/results.txt"

say() { printf '\n== %s\n' "$*"; }
# ONLY="2 4": run only these steps (the set-up always runs).
want() { [ -z "${ONLY:-}" ] || case " $ONLY " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
cleanup() {
  [ "${KEEP:-0}" = 1 ] && { echo "kept: containers $P-*, $work"; return; }
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker volume ls -q --filter "name=^$P-" | xargs -r docker volume rm -f >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker rmi -f "$P-git:1" >/dev/null 2>&1 || true
  docker images --format '{{.Repository}} {{.ID}}' | awk -v p="$PUSH/" 'index($1, p) == 1 { print $2 }' | sort -u | xargs -r docker rmi -f >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$work/files/put" "$work/src"

say "images"
if [ "${SKIP_BUILD:-0}" != 1 ]; then HTTP_REGISTRIES="$REG" "$root/images/builder/build.sh" >/dev/null; fi
docker image inspect "$BUILDER" >/dev/null || fail "no $BUILDER image"
[ "$(docker image inspect -f '{{.Config.User}}' "$BUILDER")" = "1000:1000" ] || fail "the image does not run as uid 1000"
docker image inspect -f '{{.Config.Env}}' "$BUILDER" | grep -q "OXARIUM_BUILD_HTTP_REGISTRIES=$REG" \
  || fail "the image was not built with HTTP_REGISTRIES=$REG (plain-HTTP test registry)"

say "network, registry, file server"
docker network create "$NET" >/dev/null
docker run -d --name "$P-registry" --network "$NET" -p "127.0.0.1:$REGISTRY_PORT:5000" "$REGISTRY_IMAGE" >/dev/null
# GET serves $work/files, PUT stores under put/ (the presigned artefact URL of the test).
cat >"$work/server.js" <<'JS'
const http = require('http'), fs = require('fs'), path = require('path');
const dir = '/data';
http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  fs.appendFileSync(dir + '/requests.log', req.method + ' ' + url.pathname + '\n');
  const file = path.join(dir, path.normalize(url.pathname));
  if (!file.startsWith(dir + '/')) { res.writeHead(400).end(); return; }
  if (req.method === 'PUT' && url.pathname.startsWith('/put/')) {
    const out = fs.createWriteStream(file);
    req.pipe(out).on('finish', () => {
      fs.writeFileSync(file + '.headers', JSON.stringify({ type: req.headers['content-type'], query: url.search }));
      res.writeHead(200).end();
    });
  } else if (req.method === 'GET' && fs.existsSync(file) && fs.statSync(file).isFile()) {
    res.writeHead(200, { 'content-length': fs.statSync(file).size });
    fs.createReadStream(file).pipe(res);
  } else { res.writeHead(404).end(); }
}).listen(8000);
JS
docker run -d --name "$P-files" --network "$NET" --user "$(id -u):$(id -g)" -v "$work/server.js:/server.js:ro" -v "$work/files:/data" \
  "$NODE_IMAGE" node /server.js >/dev/null
for _ in $(seq 1 50); do curl -fsS "http://$PUSH/v2/" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "http://$PUSH/v2/" >/dev/null || fail "the registry does not answer"

say "static base image"
ctx="$work/static"; mkdir -p "$ctx"
(cd "$root" && CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-gcc}" \
  cargo build -j2 --locked --release --target x86_64-unknown-linux-musl -p oxarium-static >&2)
cp "${CARGO_TARGET_DIR:-$root/target}/x86_64-unknown-linux-musl/release/oxarium-static" "$ctx/"
cp -r "$root/images/static/srv" "$root/images/static/Dockerfile" "$ctx/"
docker build -q --pull=false -t "$PUSH/oxarium/static:1" "$ctx" >/dev/null
docker push -q "$PUSH/oxarium/static:1" >/dev/null
static_digest="$(curl -fsSI -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
  "http://$PUSH/v2/oxarium/static/manifests/1" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p')"
STATIC_BASE="$REG/oxarium/static:1@$static_digest"
echo "static base: $STATIC_BASE"

say "sources"
# 1. A static site without oxarium.toml.
mkdir -p "$work/src/site/assets"
echo '<!doctype html><title>e2e</title><h1>oxarium builder e2e</h1>' >"$work/src/site/index.html"
echo 'body { color: #123 }' >"$work/src/site/assets/site.css"
# 2. A Node service that exists only in oxarium.toml, with migrations, a seed and a build variable.
mkdir -p "$work/src/app/services/api/src" "$work/src/app/db/migrations"
cat >"$work/src/app/oxarium.toml" <<'TOML'
[services.api]
kind = "api"
root = "services/api"
# A comma and quotes: the command must arrive as one build argument.
start = "node src/index.js --greeting 'hello, builder'"
port = 9000
build_env = ["PUBLIC_MARKER"]

[database]
migrations = "db/migrations"
seed = "db/seed.sql"
TOML
cat >"$work/src/app/services/api/package.json" <<'JSON'
{ "name": "e2e-api", "version": "1.0.0", "private": true,
  "scripts": { "build": "node build.js", "start": "node src/index.js" } }
JSON
cat >"$work/src/app/services/api/build.js" <<'JS'
// The build variable is visible to the build (and only there).
require('fs').writeFileSync('built.json', JSON.stringify({ marker_length: (process.env.PUBLIC_MARKER || '').length, other: process.env.OTHER_VARIABLE || null }));
console.log('build variable present:', Boolean(process.env.PUBLIC_MARKER));
JS
cat >"$work/src/app/services/api/src/index.js" <<'JS'
const http = require('http');
const built = require('../built.json');
http.createServer((req, res) => res.end(JSON.stringify({ argv: process.argv.slice(2), built, uid: process.getuid() }))).listen(process.env.PORT);
JS
echo 'create table a (id int primary key);' >"$work/src/app/db/migrations/0001_a.sql"
echo 'alter table a add column b text;' >"$work/src/app/db/migrations/0002_b.sql"
echo "insert into a values (1, 'x');" >"$work/src/app/db/seed.sql"
# 3. A build that allocates until the memory limit.
mkdir -p "$work/src/oom"
cat >"$work/src/oom/package.json" <<'JSON'
{ "name": "e2e-oom", "version": "1.0.0", "private": true,
  "scripts": { "build": "node -e \"const a=[];for(;;)a.push(Buffer.alloc(1<<20,1))\"", "start": "node -v" } }
JSON
# 4. A build that never ends.
mkdir -p "$work/src/slow"
printf 'FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc\nRUN sleep 600\n' >"$work/src/slow/Dockerfile"
# 5. Nothing a builder knows.
mkdir -p "$work/src/unknown"; echo hello >"$work/src/unknown/README.md"
# 6. A link out of the source (to the spec's directory) that oxarium.toml uses as a service root.
mkdir -p "$work/src/escape"
ln -s /run/oxarium/build "$work/src/escape/leak"
printf '[services.web]\nroot = "leak"\nbuilder = "dockerfile"\ndockerfile = "spec.json"\n' >"$work/src/escape/oxarium.toml"
for name in site app oom slow unknown escape; do
  tar -C "$work/src/$name" -cf - . | zstd -q -3 -o "$work/files/$name.tar.zst"
done
# 8. A build step that looks for the spec and the credentials through /proc
# (BuildKit rootless runs steps without a process sandbox).
mkdir -p "$work/src/probe"
cat >"$work/src/probe/Dockerfile" <<'DOCKER'
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN echo "probe: $(ls /proc | grep -c '^[0-9]') processes visible, ptrace_scope $(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)"; \
    for p in /proc/[0-9]*; do \
      who="$(tr '\0' ' ' <"$p/cmdline" 2>/dev/null | cut -c1-40)"; \
      for f in run/oxarium/build/spec.json run/oxarium/build/.secrets/docker/config.json run/oxarium/build/.secrets/build.env; do \
        if [ -e "$p/root/$f" ]; then echo "probe: SEES $f through the root of [$who]"; fi; \
        if head -c 1 "$p/root/$f" >/dev/null 2>&1; then echo "probe: READS $f through the root of [$who]"; fi; \
      done; \
      if grep -qa . "$p/environ" 2>/dev/null; then echo "probe: READS the environment of [$who]"; fi; \
      if readlink "$p/cwd" >/dev/null 2>&1; then echo "probe: FOLLOWS the links of [$who]"; fi; \
      if head -c 1 "$p/mem" >/dev/null 2>&1 || [ -r "$p/mem" ] && dd if="$p/mem" bs=1 count=0 2>/dev/null; then echo "probe: OPENS the memory of [$who]"; fi; \
    done; echo "probe: done"
DOCKER
tar -C "$work/src/probe" -cf - . | zstd -q -3 -o "$work/files/probe.tar.zst"
# 7. An archive that writes outside its root.
python3 - "$work/files/traversal.tar" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as tar:
    for name in ("index.html", "../../run/oxarium/build/status.json", "../escaped.txt"):
        info = tarfile.TarInfo(name); data = b"owned"; info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
PY
zstd -q --rm "$work/files/traversal.tar" -o "$work/files/traversal.tar.zst"

# spec <case> <source> <services json> <memory MiB> <timeout s> [cache]
spec() {
  local dir="$work/run-$1"; mkdir -p "$dir"; chmod 700 "$dir"
  jq -n --arg id "e2e-$1" --arg url "http://$P-files:8000/$2.tar.zst?X-Amz-Signature=e2e-source-signature-5f1e" \
    --arg sha "$(sha256sum "$work/files/$2.tar.zst" | cut -d' ' -f1)" --argjson services "$3" \
    --arg reg "$REG" --arg token "$TOKEN" --arg env "$ENV_VALUE" --arg base "$STATIC_BASE" \
    --arg put "http://$P-files:8000/put/$1.tar.zst?X-Amz-Signature=e2e-artefact-signature-77c0" \
    --argjson memory "$(($4 * 1024 * 1024))" --argjson timeout "$5" --argjson cache "${6:-true}" \
    '{ image: "oxarium-builder:1", deployment_id: $id,
       source: { type: "archive", url: $url, sha256: $sha }, services: $services,
       build_env: { PUBLIC_MARKER: $env, OTHER_VARIABLE: "not-for-this-service-1b2c" },
       push: { registry: $reg, repository_prefix: ($reg + "/p4k9x2m7qa"), username: "oxa-build", token: $token },
       cache: $cache, static_base: $base, artifacts_url: $put, max_image_bytes: 1073741824,
       resources: { cpu_millis: 1000, memory_bytes: $memory, disk_bytes: 2147483648, pids: 512 },
       weights: { cpu: 10, io: 10 }, timeout_s: $timeout }' >"$dir/spec.json"
  chmod 400 "$dir/spec.json"
}

# run_build <case> <memory MiB>: the agent's `build` profile with docker's
# flags. Leaves exit code, wall time and the cgroup's memory peak in $work.
run_build() {
  local name="$P-build-$1" dir="$work/run-$1" cid pid cg peak=0 anon=0 now start end code
  docker volume create "$P-ws-$1" >/dev/null
  start=$(date +%s.%N)
  cid=$(docker run -d --name "$name" --network "$NET" --user 1000:1000 \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --memory "${2}m" --memory-swap "${2}m" --cpus 1 --pids-limit 512 \
    -v "$dir:/run/oxarium/build" -v "$P-ws-$1:/workspace" "$BUILDER")
  pid=$(docker inspect -f '{{.State.Pid}}' "$cid")
  cg="/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$pid/cgroup" 2>/dev/null || true)"
  while [ "$(docker inspect -f '{{.State.Running}}' "$cid")" = true ]; do
    peak=$(cat "$cg/memory.peak" 2>/dev/null || echo "$peak")
    now=$(awk '$1 == "anon" || $1 == "shmem" { sum += $2 } END { print sum + 0 }' "$cg/memory.stat" 2>/dev/null || echo 0)
    [ "$now" -gt "$anon" ] && anon=$now
    [ -n "${WHILE_RUNNING:-}" ] && "$WHILE_RUNNING" "$name" "$1"
    sleep 0.3
  done
  end=$(date +%s.%N)
  code=$(docker inspect -f '{{.State.ExitCode}}' "$cid")
  docker logs "$name" >"$work/log-$1.txt" 2>&1
  echo "$code" >"$work/code-$1"
  printf '%s: started %s, exit %s, wall %.1f s, cgroup memory.peak %s MiB with page cache (limit %s MiB), highest anon+shmem sampled %s MiB, oom-killed %s\n' "$1" "$(date -u -d "@${start%.*}" +%H:%M:%S)" "$code" \
    "$(echo "$end - $start" | bc)" "$((peak / 1024 / 1024))" "$2" "$((anon / 1024 / 1024))" "$(docker inspect -f '{{.State.OOMKilled}}' "$cid")" | tee -a "$results"
  # The builder's own account of its time (the rest of the wall time is the container's start and end).
  grep -E '^oxarium-build: (source unpacked|service .*: pushed|artefact archive uploaded|finished in)' "$work/log-$1.txt" | sed 's/^oxarium-build: /    /; s/pushed .* in /pushed in /' | tee -a "$results" || true
  grep -E '^buildkitd: .*running server' "$work/log-$1.txt" | sed -E 's/^buildkitd: time="([^"]*)".*/    buildkitd ready at \1/' | tee -a "$results" || true
  docker rm -f "$name" >/dev/null; docker volume rm -f "$P-ws-$1" >/dev/null
}
status() { jq -c . "$work/run-$1/status.json"; }
expect_failure() { # case exit-code failure
  [ "$(cat "$work/code-$1")" = "$2" ] || { cat "$work/log-$1.txt"; fail "$1: exit code $(cat "$work/code-$1"), want $2"; }
  [ "$(jq -r .failure "$work/run-$1/status.json")" = "$3" ] || fail "$1: status $(status "$1")"
  echo "  $1: $(jq -c '{failure, failure_detail}' "$work/run-$1/status.json")"
}
no_secrets() { # file...
  for secret in "$TOKEN" "$ENV_VALUE" "not-for-this-service-1b2c" "e2e-source-signature-5f1e" "e2e-artefact-signature-77c0" \
      "$(printf 'oxa-build:%s' "$TOKEN" | base64 -w0)"; do
    if grep -rqF -- "$secret" "$@"; then fail "a secret ($secret) is in $*"; fi
  done
}
manifest_digest() { # repository reference
  curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json' \
    "http://$PUSH/v2/$1/manifests/$2" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p'
}
artefact() { # case: lists the archive
  zstd -dc "$work/files/put/$1.tar.zst" | tar -tf - | sort | tr '\n' ' '
}
# Readings of a running build: the status once it is building, and what the processes hold.
watch_build() {
  local phase; phase=$(jq -r .phase "$work/run-$2/status.json" 2>/dev/null || true)
  if [ "$phase" = building ] && [ ! -e "$work/seen-$2" ]; then
    : >"$work/seen-$2"
    {
      echo "--- $2 (status: $(jq -c '{phase, current_service}' "$work/run-$2/status.json"))"
      docker exec "$1" sh -c 'ls -la /run/oxarium/build /run/oxarium/build/.secrets 2>&1; for p in /proc/[0-9]*; do n=$(tr "\0" " " <$p/cmdline 2>/dev/null | cut -c1-200); r=$(sed -n "s/^VmRSS:[[:space:]]*//p" $p/status 2>/dev/null); [ -n "$r" ] && echo "rss $r | $n"; done' 2>&1 || true
    } >>"$work/processes.txt"
  fi
}

if want 1; then
say "1. static site (no oxarium.toml), 384 MiB"
spec site site '[{"name":"web","root":".","builder":"auto","dockerfile":null,"build":null,"start":null,"output":null,"port":8080,"repository":"'"$REG"'/p4k9x2m7qa/web"}]' 384 300
WHILE_RUNNING=watch_build run_build site 384
[ "$(cat "$work/code-site")" = 0 ] || { cat "$work/log-site.txt"; fail "the static build failed: $(status site)"; }
status site
jq -e '.phase == "done" and .failure == null and .current_service == null and (.services | length) == 1
       and .services[0].name == "web" and .services[0].state == "succeeded" and .services[0].builder == "static"
       and .services[0].runtime == "static" and .services[0].start == null and .services[0].image_bytes > 0' "$work/run-site/status.json" >/dev/null || fail "status of the static build"
web_digest=$(jq -r '.services[0].digest' "$work/run-site/status.json")
[ "$(manifest_digest p4k9x2m7qa/web d-e2e-site)" = "$web_digest" ] || fail "the registry's digest for web:d-e2e-site is not the reported $web_digest"
[ -n "$(manifest_digest p4k9x2m7qa/web buildcache)" ] || fail "no build cache was exported for web"
[ "$(artefact site)" = "result.json " ] || fail "artefact of the static build: $(artefact site)"
[ "$(zstd -dc "$work/files/put/site.tar.zst" | tar -xOf - result.json | jq -c .)" = "$(status site)" ] || fail "result.json is not the final status"
[ "$(jq -r .type "$work/files/put/site.tar.zst.headers")" = application/zstd ] || fail "artefact content type"
docker run -d --name "$P-run-web" --network "$NET" --read-only "$PUSH/p4k9x2m7qa/web@$web_digest" >/dev/null
for _ in $(seq 1 30); do docker exec "$P-files" wget -qO- "http://$P-run-web:8080/" 2>/dev/null | grep -q 'oxarium builder e2e' && break; sleep 0.2; done
docker exec "$P-files" wget -qO- "http://$P-run-web:8080/assets/site.css" | grep -q 'color: #123' || fail "the pushed static image does not serve the site"
[ "$(docker inspect -f '{{.Config.User}}' "$P-run-web")" = "65532:65532" ] || fail "the static image does not run as 65532"
echo "  the pushed image serves the site as $(docker inspect -f '{{.Config.User}}' "$P-run-web")"
fi

if want 2; then
say "2. Node service from oxarium.toml (file-only service, migrations, build variable), 384 MiB"
spec app app '[]' 384 600
WHILE_RUNNING=watch_build run_build app 384
[ "$(cat "$work/code-app")" = 0 ] || { cat "$work/log-app.txt"; fail "the Node build failed: $(status app)"; }
status app
jq -e '.phase == "done" and .failure == null and (.services | length) == 1 and .services[0].name == "api"
       and .services[0].state == "succeeded" and .services[0].builder == "node" and .services[0].runtime == "container"
       and .services[0].start == "node src/index.js --greeting '"'"'hello, builder'"'"'"' "$work/run-app/status.json" >/dev/null || fail "status of the Node build"
api_digest=$(jq -r '.services[0].digest' "$work/run-app/status.json")
# A service that exists only in the file is pushed to <repository_prefix>/<name>.
[ "$(manifest_digest p4k9x2m7qa/api d-e2e-app)" = "$api_digest" ] || fail "the registry's digest for api:d-e2e-app is not the reported $api_digest"
size=$(curl -fsS -H 'Accept: application/vnd.oci.image.manifest.v1+json' "http://$PUSH/v2/p4k9x2m7qa/api/manifests/$api_digest" | jq '[.config.size, .layers[].size] | add')
[ "$size" = "$(jq '.services[0].image_bytes' "$work/run-app/status.json")" ] || fail "image_bytes is not the manifest's compressed size ($size)"
[ "$(artefact app)" = "migrations/0001_a.sql migrations/0002_b.sql oxarium.toml result.json seed.sql " ] || fail "artefact of the Node build: $(artefact app)"
mkdir -p "$work/art"; zstd -dc "$work/files/put/app.tar.zst" | tar -C "$work/art" -xf -
cmp -s "$work/art/oxarium.toml" "$work/src/app/oxarium.toml" && cmp -s "$work/art/migrations/0002_b.sql" "$work/src/app/db/migrations/0002_b.sql" \
  && cmp -s "$work/art/seed.sql" "$work/src/app/db/seed.sql" || fail "artefact files differ from the source"
[ "$(stat -c %s "$work/files/put/app.tar.zst")" -le 2097152 ] || fail "artefact larger than 2 MiB"
docker run -d --name "$P-run-api" --network "$NET" --read-only "$PUSH/p4k9x2m7qa/api@$api_digest" >/dev/null
for _ in $(seq 1 50); do answer=$(docker exec "$P-files" wget -qO- "http://$P-run-api:9000/" 2>/dev/null) && break; sleep 0.2; done
echo "  the pushed image answers: $answer"
# The start command arrived whole; the build saw its variable and not the other one; it runs as 10001.
[ "$(jq -c . <<<"$answer")" = '{"argv":["--greeting","hello, builder"],"built":{"marker_length":'"${#ENV_VALUE}"',"other":null},"uid":10001}' ] || fail "the pushed Node image: $answer"
# No secret in the image (history, configuration, files), the logs, the status or the artefacts.
docker history --no-trunc "$PUSH/p4k9x2m7qa/api@$api_digest" >"$work/history.txt"
docker inspect "$PUSH/p4k9x2m7qa/api@$api_digest" >"$work/inspect.txt"
docker export "$P-run-api" >"$work/api-rootfs.tar"
no_secrets "$work/history.txt" "$work/inspect.txt" "$work/api-rootfs.tar" "$work"/log-*.txt "$work"/run-*/status.json "$work/art" "$work/processes.txt"
grep -q 'build variable present: true' "$work/log-app.txt" || fail "the build did not see its build variable"
rm -f "$work/api-rootfs.tar"
echo "  no secret in the image history, configuration, root filesystem, logs, status or artefacts"
fi

if want 3; then
say "3. a build that exceeds its memory limit, 160 MiB"
spec oom oom '[{"name":"web","root":".","builder":"node","dockerfile":null,"build":null,"start":null,"output":null,"port":8080,"repository":null}]' 160 600 false
run_build oom 160
code=$(cat "$work/code-oom"); failure=$(jq -r .failure "$work/run-oom/status.json")
echo "  oom: exit $code, $(jq -c '{phase, failure, failure_detail}' "$work/run-oom/status.json")"
[ "$code" != 0 ] || fail "the build over its memory limit succeeded"
case "$failure" in build_out_of_memory | build_failed) ;; *) fail "the build over its memory limit ended as $failure" ;; esac
# Nothing else was harmed: the other containers run, the earlier images are served and pullable.
for c in "$P-registry" "$P-files" $(docker ps --format '{{.Names}}' --filter "name=^$P-run-"); do
  [ "$(docker inspect -f '{{.State.Running}} {{.State.OOMKilled}}' "$c")" = "true false" ] || fail "$c did not survive the out-of-memory build"
done
if want 1 && want 2; then
  [ "$(manifest_digest p4k9x2m7qa/web "$web_digest")" = "$web_digest" ] || fail "the registry lost an image"
  docker exec "$P-files" wget -qO- "http://$P-run-api:9000/" >/dev/null || fail "the running service stopped answering"
fi
[ -z "$(manifest_digest p4k9x2m7qa/web d-e2e-oom 2>/dev/null || true)" ] || fail "the failed build pushed an image"
fi

if want 4; then
say "4. timeout, detection, hostile sources"
spec slow slow '[]' 384 20 false
run_build slow 384
expect_failure slow 8 build_timeout
spec unknown unknown '[]' 128 60
run_build unknown 128
expect_failure unknown 3 detection_failed
spec escape escape '[]' 128 60
run_build escape 128
# An archive is refused for the link alone; the same tree from git is refused at the root (step 5).
expect_failure escape 5 source_fetch_failed
jq -r .failure_detail "$work/run-escape/status.json" | grep -q 'points outside the source' || fail "the link out of the source was not the reason"
spec traversal traversal '[]' 128 60
run_build traversal 128
expect_failure traversal 5 source_fetch_failed
jq -e '.phase == "fetching"' "$work/run-traversal/status.json" >/dev/null || fail "status.json was replaced by the archive"
# A hostile build step: what it can reach of the spec and the credentials.
spec probe probe '[]' 384 300 false
run_build probe 384
grep -E '^#[0-9]+ [0-9.]+ probe:' "$work/log-probe.txt" | sed 's/^#[0-9]* [0-9.]* /  /' | sort -u | tee -a "$results"
grep -q 'probe: done' "$work/log-probe.txt" || { cat "$work/log-probe.txt"; fail "the probe step did not run"; }
# It sees the other processes (no process sandbox) but reaches nothing of them: only its own shell.
if grep -E '^#[0-9]+ [0-9.]+ probe: (SEES|READS|FOLLOWS|OPENS)' "$work/log-probe.txt" | grep -v '\[/bin/sh -c echo' | grep -q .; then
  fail "a build step reached the spec, the credentials or another process"
fi
# A wrong checksum.
spec badsum site '[]' 128 60
chmod 600 "$work/run-badsum/spec.json"; jq '.source.sha256 = ("0" * 64)' "$work/run-badsum/spec.json" >"$work/s.json"; mv "$work/s.json" "$work/run-badsum/spec.json"
run_build badsum 128
expect_failure badsum 5 source_fetch_failed
no_secrets "$work"/log-*.txt "$work"/run-*/status.json
fi

if want 5; then
say "5. git source (smart HTTP with a token, a submodule that must not be fetched)"
# A throwaway git server: busybox httpd (basic authentication) in front of git http-backend.
GIT_TOKEN="e2e-clone-token-8a31f0"
mkdir -p "$work/git"
cat >"$work/git/Dockerfile" <<'DOCKER'
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache git git-daemon busybox-extras
DOCKER
cat >"$work/git/serve.sh" <<'SH'
#!/bin/sh
set -eu
export HOME=/tmp/home; mkdir -p "$HOME" /tmp/srv/cgi-bin /tmp/repos /tmp/work
git config --global user.email e2e@example.com; git config --global user.name e2e; git config --global init.defaultBranch main
cd /tmp/work && git init -q .
echo '<!doctype html><h1>from git</h1>' >index.html
# A hook and a submodule on another host: neither may be used by the builder.
printf '[submodule "sub"]\n\tpath = sub\n\turl = http://oxarium-builder-test-files:8000/sub.git\n' >.gitmodules
git add index.html .gitmodules
git update-index --add --cacheinfo 160000,0123456789abcdef0123456789abcdef01234567,sub
git commit -q -m site
git clone -q --bare /tmp/work /tmp/repos/app.git
# A second repository: a link to the spec's directory, used as a service root with spec.json as its Dockerfile.
mkdir /tmp/escape && cd /tmp/escape && git init -q .
ln -s /run/oxarium/build leak
printf '[services.web]\nroot = "leak"\nbuilder = "dockerfile"\ndockerfile = "spec.json"\n' >oxarium.toml
git add leak oxarium.toml && git commit -q -m escape
git clone -q --bare /tmp/escape /tmp/repos/escape.git
git -C /tmp/escape rev-parse HEAD >/out/escape-sha
for r in app escape; do
  git -C /tmp/repos/$r.git config uploadpack.allowReachableSHA1InWant true
  git -C /tmp/repos/$r.git config http.receivepack false
done
printf '#!/bin/sh\necho "$PATH_INFO" >>/out/requests.log\nexport GIT_PROJECT_ROOT=/tmp/repos GIT_HTTP_EXPORT_ALL=1\nexec git http-backend\n' >/tmp/srv/cgi-bin/git
chmod +x /tmp/srv/cgi-bin/git
printf '/cgi-bin:x-access-token:%s\n' "$GIT_TOKEN" >/tmp/httpd.conf
git -C /tmp/work rev-parse HEAD >/out/sha
exec busybox-extras httpd -f -p 8000 -h /tmp/srv -c /tmp/httpd.conf
SH
docker build -q -t "$P-git:1" "$work/git" >/dev/null
docker run -d --name "$P-git" --network "$NET" --user "$(id -u):$(id -g)" -e GIT_TOKEN="$GIT_TOKEN" \
  -v "$work/git:/out" "$P-git:1" sh /out/serve.sh >/dev/null
for _ in $(seq 1 50); do [ -s "$work/git/sha" ] && break; sleep 0.2; done
GIT_SHA=$(cat "$work/git/sha")
git_spec() { # case token [repository sha]
  spec "$1" site '[]' 384 300 false
  chmod 600 "$work/run-$1/spec.json"
  jq --arg url "http://$P-git:8000/cgi-bin/git/${3:-app}.git" --arg sha "${4:-$GIT_SHA}" --arg token "$2" \
    '.source = { type: "git", clone_url: $url, sha: $sha, token: $token }' "$work/run-$1/spec.json" >"$work/s.json"
  mv "$work/s.json" "$work/run-$1/spec.json"; chmod 400 "$work/run-$1/spec.json"
}
git_spec gitbad "not-the-token-55aa"
run_build gitbad 128
expect_failure gitbad 5 source_fetch_failed
# The link out of the checkout arrives with git; the service root behind it is refused.
git_spec gitescape "$GIT_TOKEN" escape "$(cat "$work/git/escape-sha")"
run_build gitescape 128
expect_failure gitescape 2 config_invalid
jq -r .failure_detail "$work/run-gitescape/status.json" | grep -q 'outside the repository' || fail "the link out of the checkout was not the reason"
git_spec git "$GIT_TOKEN"
run_build git 384
[ "$(cat "$work/code-git")" = 0 ] || { cat "$work/log-git.txt"; fail "the git build failed: $(status git)"; }
git_digest=$(jq -r '.services[0].digest' "$work/run-git/status.json")
[ "$(manifest_digest p4k9x2m7qa/web d-e2e-git)" = "$git_digest" ] || fail "the registry's digest for the git build"
docker run -d --name "$P-run-git" --network "$NET" --read-only "$PUSH/p4k9x2m7qa/web@$git_digest" >/dev/null
for _ in $(seq 1 30); do docker exec "$P-files" wget -qO- "http://$P-run-git:8080/" 2>/dev/null | grep -q 'from git' && break; sleep 0.2; done
docker exec "$P-files" wget -qO- "http://$P-run-git:8080/" | grep -q 'from git' || fail "the image built from git does not serve the commit"
# The repository data is not in the image, and the submodule's host was never asked.
docker export "$P-run-git" | tar -tf - >"$work/git-files.txt"
if grep -q '^srv/\.git/' "$work/git-files.txt"; then fail ".git is in the image"; fi
if grep -q 'sub.git' "$work/files/requests.log"; then fail "the submodule was fetched"; fi
grep -q 'app.git' "$work/git/requests.log" || fail "the git server saw no request"
for secret in "$GIT_TOKEN" "$(printf 'x-access-token:%s' "$GIT_TOKEN" | base64 -w0)" "not-the-token-55aa"; do
  if grep -qF -- "$secret" "$work"/log-git*.txt "$work"/run-git*/status.json; then fail "the clone token is in a log or status"; fi
done
[ -z "$(ls -A "$work/run-git/" | grep -v -x -e spec.json -e status.json || true)" ] || fail "files left next to spec.json: $(ls -A "$work/run-git")"
echo "  git: $(jq -c '{phase, services: [.services[] | {name, builder, digest}]}' "$work/run-git/status.json")"
fi

if want 6; then
say "6. BuildKit idle"
# The daemon alone, as the builder starts it, after 10 s without a build.
docker volume create "$P-ws-idle" >/dev/null
docker run -d --name "$P-idle" --user 1000:1000 --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --memory 384m --memory-swap 384m -v "$P-ws-idle:/workspace" --entrypoint rootlesskit "$BUILDER" \
  buildkitd --oci-worker-no-process-sandbox --root /workspace/buildkit --addr unix:///workspace/buildkitd.sock >/dev/null
sleep 10
docker exec "$P-idle" sh -c 'echo "idle buildkitd (rootlesskit + buildkitd): cgroup memory.current $(($(cat /sys/fs/cgroup/memory.current) / 1048576)) MiB, anon $(($(sed -n "s/^anon //p" /sys/fs/cgroup/memory.stat) / 1048576)) MiB"
  for p in /proc/[0-9]*; do n=$(tr "\0" " " <$p/cmdline 2>/dev/null | cut -c1-40); r=$(sed -n "s/^VmRSS:[[:space:]]*//p" $p/status 2>/dev/null); case "$n" in *buildkitd*) echo "  rss $r | $n";; esac; done' | tee -a "$results"
docker rm -f "$P-idle" >/dev/null; docker volume rm -f "$P-ws-idle" >/dev/null
fi

if [ -n "${TEMPLATES:-}" ]; then
say "7. framework templates: $TEMPLATES"
# One source, one service per template, built in one instance with the
# limits of a `builder` pool node. go, rust, python and bun are written
# here; node, vite and nextjs are the CLI's templates without their
# Dockerfile (CLI_TEMPLATES, default ../cli/templates next to this repository).
CLI_TEMPLATES="${CLI_TEMPLATES:-$root/../cli/templates}"
t="$work/src/templates"; mkdir -p "$t"; : >"$t/oxarium.toml"
service() { printf '[services.%s]\nkind = "api"\nroot = "%s"\n%s\n' "$1" "$1" "${2:-}" >>"$t/oxarium.toml"; }
for name in $TEMPLATES; do
  mkdir -p "$t/$name"
  case "$name" in
    go)
      printf 'module e2e\n\ngo 1.24\n' >"$t/go/go.mod"
      cat >"$t/go/main.go" <<'GO'
package main

import (
	"fmt"
	"net/http"
	"os"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "template go uid %d", os.Getuid()) })
	http.ListenAndServe(":"+os.Getenv("PORT"), nil)
}
GO
      service go ;;
    rust)
      mkdir -p "$t/rust/src"
      printf '[package]\nname = "e2e-rust"\nversion = "0.1.0"\nedition = "2021"\n' >"$t/rust/Cargo.toml"
      cat >"$t/rust/src/main.rs" <<'RS'
use std::io::{Read, Write};
fn main() {
    let port = std::env::var("PORT").unwrap();
    let listener = std::net::TcpListener::bind(format!("0.0.0.0:{port}")).unwrap();
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let _ = stream.read(&mut [0u8; 1024]);
        let body = "template rust";
        let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    }
}
RS
      service rust ;;
    python)
      : >"$t/python/requirements.txt"
      cat >"$t/python/app.py" <<'PY'
import http.server, os
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"template python uid %d" % os.getuid()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
http.server.HTTPServer(("0.0.0.0", int(os.environ["PORT"])), H).serve_forever()
PY
      service python 'start = "python app.py"' ;;
    bun)
      printf '{ "name": "e2e-bun", "version": "1.0.0", "private": true, "scripts": { "start": "bun run index.ts" } }\n' >"$t/bun/package.json"
      echo 'Bun.serve({ port: Number(process.env.PORT), fetch: () => new Response("template bun") });' >"$t/bun/index.ts"
      # bun keeps no lockfile for a package without dependencies: the builder is named.
      service bun 'builder = "bun"' ;;
    node) cp -r "$CLI_TEMPLATES/vite-hono/api/." "$t/node/"; rm -f "$t/node/Dockerfile" "$t/node/.dockerignore"; service node ;;
    vite) cp -r "$CLI_TEMPLATES/vite-hono/web/." "$t/vite/"; rm -f "$t/vite/Dockerfile" "$t/vite/.dockerignore"; service vite ;;
    nextjs) cp -r "$CLI_TEMPLATES/nextjs/." "$t/nextjs/"; rm -f "$t/nextjs/Dockerfile" "$t/nextjs/.dockerignore" "$t/nextjs/oxarium.toml"; service nextjs ;;
    *) fail "unknown template $name" ;;
  esac
done
tar -C "$t" -cf - . | zstd -q -3 -o "$work/files/templates.tar.zst"
spec templates templates '[]' "${TEMPLATES_MEMORY_MB:-2048}" 900
run_build templates "${TEMPLATES_MEMORY_MB:-2048}"
jq -c '.services[] | {name, state, builder, runtime, start, image_bytes, duration_ms}' "$work/run-templates/status.json" | tee -a "$results"
[ "$(cat "$work/code-templates")" = 0 ] || { grep -v '^buildkitd' "$work/log-templates.txt" | tail -40; fail "the template build failed: $(jq -c '{failure, failure_detail}' "$work/run-templates/status.json")"; }
for name in $TEMPLATES; do
  jq -e --arg n "$name" '.services[] | select(.name == $n) | .state == "succeeded" and .builder == $n' "$work/run-templates/status.json" >/dev/null || fail "template $name: not built with its builder"
  digest=$(jq -r --arg n "$name" '.services[] | select(.name == $n) | .digest' "$work/run-templates/status.json")
  [ "$(manifest_digest "p4k9x2m7qa/$name" d-e2e-templates)" = "$digest" ] || fail "template $name: digest"
  docker run -d --name "$P-run-t-$name" --network "$NET" "$PUSH/p4k9x2m7qa/$name@$digest" >/dev/null 2>&1
  path=/; [ "$name" = node ] && path=/healthz
  answer=""
  for _ in $(seq 1 100); do answer=$(docker exec "$P-files" wget -qO- "http://$P-run-t-$name:8080$path" 2>/dev/null) && break; sleep 0.2; done
  [ -n "$answer" ] || { docker logs "$P-run-t-$name" 2>&1 | tail -5; fail "template $name: the image does not answer on \$PORT"; }
  user=$(docker inspect -f '{{.Config.User}}' "$P-run-t-$name")
  case "$user" in 0 | 0:* | root | "") fail "template $name runs as root ($user)" ;; esac
  echo "  template $name: answers on \$PORT as user $user: $(printf '%s' "$answer" | head -c 60 | tr '\n' ' ')" | tee -a "$results"
  docker rm -f "$P-run-t-$name" >/dev/null
done
fi

say "readings"
cat "$results"
echo "processes at the start of a build (RSS):"; grep -E '^(---|rss)' "$work/processes.txt" 2>/dev/null | grep -v 'sh -c' || true
echo "binary: $(docker run --rm --name "$P-size" --entrypoint stat "$BUILDER" -c %s /usr/local/bin/oxarium-build) bytes (oxarium-build, static)"
echo "image: $(docker image inspect -f '{{.Size}}' "$BUILDER" | awk '{printf "%.1f MiB", $1/1048576}') ($BUILDER)"
echo
echo "PASS"
