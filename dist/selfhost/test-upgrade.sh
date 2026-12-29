#!/bin/bash
# What an upgrade leaves behind (oxarium-install, upgrade): the links, the releases that stay, the two environment
# files and what is restarted, with the machine's own commands played by functions here. The real machine is in the
# front repository's tests.
set -euo pipefail
cd "$(dirname "$0")"
ALL=$(mktemp -d)   # a folder for each case; they stay in the system's temporary folder
T=$ALL
fail() { echo "FAILED: $*" >&2; exit 1; }
# `sed -i` cannot write the file HELD, as on a disk without room.
HELD=; sed() { [ "$1 ${!#}" != "-i $HELD" ] || return 1; command sed "$@"; }

# --- the installer's own functions and constants ---
# shellcheck disable=SC2034   # the functions below use them
PREFIX=$T/opt ETC=$T/etc UNITS=$T/units PLATFORM_KEY=$T/etc/recovery.key RELEASE_DIR="" BASE_URL_DEFAULT="" YES=false
eval "$(grep -E '^(DATA_ADDR|HTTP_ROUTER_WHOLE_FROM|HTTP_ROUTER_GREW)=' oxarium-install)"
for f in env_value version_of point release_env write_release_env unfinished newer_words_out not_older switch_to \
  small_server upgrade_data_addr http_router_held_back memory_left http_router_fits upgrade_http_router small_sizes \
  upgrade_small_sizes cmd_upgrade cmd_rollback; do
  code=$(sed -n "/^$f() {.*}/p" oxarium-install)
  [ -n "$code" ] || code=$(sed -n "/^$f() {/,/^}/p" oxarium-install)
  [ -n "$code" ] || fail "$f is not in oxarium-install"
  code=${code//\/var\/lib\/oxarium-node/\"\$T\"\/node}
  eval "${code//\/sys\/fs\/cgroup\/oxarium/\"\$T\"\/cgroup}"
done

# --- the machine ---
die() { echo "die: $*" >> "$T/said"; exit 1; }
log() { echo "$*" >> "$T/said"; }
note() { echo "$*" >> "$T/done"; }
systemctl() { case "$*" in restart* | "stop oxarium-node" | "stop oxarium-backend" | "start oxarium-node") note "$*" ;; esac; }
install() { case "${!#}" in /usr/local/*) note "its installer" ;; *) command install "$@" ;; esac; }
# Whether the backend comes up: with the Data API's image, and without it.
healthy() { if grep -q '^DATA_IMAGE=' "$ETC/release.env"; then "$WITH"; else "$WITHOUT"; fi; }
stage_release() { echo "$1"; }   # --from names the release: each is there already
mem_mb() { echo "$MEM"; }
platform_db() { # what is left of the memory; nothing: the database does not answer
  case "$1" in *"FOR NO KEY UPDATE"*) note "out: $(grep -oE 'realtime|sandboxes|until_ready|schemas|instance_settings|api_tokens|joins|as_owner|approvals' <<< "$1" | awk '!seen[$0]++' | tr '\n' ' ')"; esac
  [ -n "$LEFT" ] && echo "$LEFT"
}
platform_backup_before_upgrade() { note "backup before"; }
platform_backup_install() { touch "$PLATFORM_KEY"; }
platform_first_backup() { note "first backup"; }
platform_key_notice() { note "the key"; }
own_storage_by_default() { note "own storage"; }
for f in need_root tmp_room tmpdir protect_platform apply_containerd ensure_pg_hba huge_pages upgrade_registry \
  apply_postgres_conf upgrade_units; do
  eval "$f() { :; }"
done

release() { # version image of the Data API's service, or nothing; the same for the two of builds, and for sandboxes
  mkdir -p "$PREFIX/releases/$1/selfhost"
  cp oxarium-backend.service oxarium-api.socket oxarium-agent.socket oxarium-auth.socket oxarium-install "$PREFIX/releases/$1/selfhost/"
  printf '{"images": {"router": "r%s", "http_router": "h%s", "postgres": "p%s"%s%s%s}}\n' "$1" "$1" "$1" "${2:+, \"data\": \"$2\"}" \
    "${3:+, \"builder\": \"$3\", \"static\": \"$4\"}" "${5:+, \"sandbox\": \"$5\"}" > "$PREFIX/releases/$1/manifest.json"
}
# A server with release 2 and 1 before it; 3 is the first one with the Data API.
fresh() {
  T=$(mktemp -d "$ALL/case.XXXXXX")
  PREFIX=$T/opt ETC=$T/etc UNITS=$T/units PLATFORM_KEY=$T/etc/recovery.key WITH=true WITHOUT=true MEM=3900 LEFT=3000
  mkdir -p "$PREFIX" "$ETC" "$UNITS"
  release 1; release 2; release 3 d3
  point current 2; point previous 1
  echo "DATABASE_URL=postgres://here" > "$ETC/backend.env"
  write_release_env 2
  touch "$PLATFORM_KEY"
  : > "$T/said"; : > "$T/done"
}
# The same after the installer of release 2 has put release 3 in place: it knows nothing of the Data API.
by_older() {
  fresh
  grep -v '^DATA_IMAGE=' <(release_env 3) > "$ETC/release.env"
  point current 3; point previous 2; rm -r "$PREFIX/releases/1"
}
run() { (set -e; "$@") >> "$T/said" 2>&1; }
is() { # what got wanted
  [ "$2" = "$3" ] || { cat "$T/said" >&2; fail "$1: '$2', not '$3'"; }
}
did() { tr '\n' ';' < "$T/done"; }
runs() { # the release that runs, the one before it, and all that are there
  local there=("$PREFIX"/releases/*)
  echo "$(version_of current) after $(version_of previous) of ${there[*]##*/}"
}
data() { grep -h '^DATA_' "$ETC/release.env" "$ETC/backend.env" | xargs || true; }
both="restart oxarium-backend;restart oxarium-node;"
all="DATA_IMAGE=d3 DATA_ADDR=$DATA_ADDR"

# --- a new release ---
fresh
run cmd_upgrade --from 3 || fail "an upgrade"
is "an upgrade" "$(runs)" "3 after 2 of 2 3"
is "what it does" "$(did)" "backup before;${both}its installer;own storage;"
is "what it brings" "$(data)" "$all"
echo "ok: a new release has what it brings, and the one before it stays"

# --- one that builds projects from Git, and has an image for sandboxes ---
builds() { grep -hE '^(BUILDER|STATIC_BASE|SANDBOX)_IMAGE=' "$ETC/release.env" "$ETC/backend.env" | xargs || true; }
is "a release that builds nothing" "$(builds)" ""
echo "BUILDER_IMAGE=somebody-s-own" >> "$ETC/backend.env"
release 4 d4 b4 s4 x4
run cmd_upgrade --from 4 || fail "an upgrade to one that builds"
# The unit reads release.env after backend.env: the release's own win.
is "what builds" "$(builds)" "BUILDER_IMAGE=b4 STATIC_BASE_IMAGE=s4 SANDBOX_IMAGE=x4 BUILDER_IMAGE=somebody-s-own"
write_release_env 3
is "what builds on the way back" "$(builds)" "BUILDER_IMAGE=somebody-s-own"
fresh
run cmd_upgrade --from 3 || fail "an upgrade, once more"
echo "ok: a release brings what builds projects from Git, and the image of sandboxes"

# --- the same again ---
cat "$ETC/release.env" "$ETC/backend.env" > "$T/before"; : > "$T/done"
! run cmd_upgrade --from 3 || fail "the same release again"
grep -qx "die: release 3 is already running" "$T/said" || fail "it does not say why"
is "the same again" "$(runs) $(did)" "3 after 2 of 2 3 "
cat "$ETC/release.env" "$ETC/backend.env" | cmp -s - "$T/before" || fail "the same again changes a file"
echo "ok: the same release again is refused, and nothing is touched"

# --- put in place by the installer of the release before ---
by_older
run cmd_upgrade --from 3 || fail "an unfinished one"
is "an unfinished one" "$(runs)" "3 after 2 of 2 3"
is "what it does then" "$(did)" "${both}its installer;own storage;"
is "what it brings then" "$(data)" "$all"
is "the file's mode" "$(stat -c %a "$ETC/release.env")" 600
! run cmd_upgrade --from 3 || fail "an unfinished one, twice"
by_older; echo "DATA_ADDR=:9999" >> "$ETC/backend.env"
run cmd_upgrade --from 3 || fail "an unfinished one with an address of its own"
is "an address of its own" "$(data)" "DATA_IMAGE=d3 DATA_ADDR=:9999"
by_older; rm "$PLATFORM_KEY"
run cmd_upgrade --from 3 || fail "an unfinished one without a recovery key"
is "without a recovery key" "$(did)" "${both}its installer;first backup;own storage;the key;"
echo "ok: one that an older installer put in place gets the rest, and keeps its way back"

# --- the HTTP router of a server sold as 2 GB ---
# As the installers before this one left it: 128 MiB for both routers on every server below 2048.
small() { # its MiB, what is left of them
  fresh; MEM=$1 LEFT=$2
  small_server 1024 >> "$ETC/backend.env"
  chmod 0600 "$ETC/backend.env"
}
sizes() { grep -h 'MEMORY_MB=' "$ETC/backend.env"; }
about() { grep -c 'the HTTP router' "$T/said" || true; }
grown() { [ -z "$(env_value "$ETC/backend.env" HTTP_ROUTER_MEMORY_MB)" ]; }
small 1974 128; WITH=grown   # the backend comes up with it: it is written before the restart
run cmd_upgrade --from 3 || fail "an upgrade of a server sold as 2 GB"
is "what it does there" "$(did)" "backup before;${both}its installer;own storage;"
is "its sizes" "$(sizes)" "$(small_server 1974)"
grep -q "the HTTP router gets 256 MiB instead of 128" "$T/said" || fail "it does not say so"
is "the file's mode then" "$(stat -c %a "$ETC/backend.env")" 600
! run cmd_upgrade --from 3 || fail "the same again there"
release 4 d4; WITH=true; echo "HTTP_ROUTER_MEMORY_MB=128" >> "$ETC/backend.env"
run cmd_upgrade --from 4 || fail "the next one"
is "a 128 that somebody wrote then" "$(env_value "$ETC/backend.env" HTTP_ROUTER_MEMORY_MB) $(about)" "128 1"
echo "ok: a server with memory for it gets the larger HTTP router, once"
for left in 127 -40 ""; do
  small 1974 "$left"
  run cmd_upgrade --from 3 || fail "an upgrade of a full one"
  is "what a full one does" "$(did)" "backup before;${both}its installer;own storage;"
  is "the sizes of a full one" "$(sizes)" "$(small_server 1024)"
  grep -q "the HTTP router stays at 128 MiB" "$T/said" || fail "a full one does not say so"
  ! run cmd_upgrade --from 3 || fail "a full one, the same again"
done
LEFT=128; : > "$T/done"
run cmd_upgrade --from 3 || fail "one that has room by now"
is "one that has room by now" "$(did) $(sizes)" "${both}its installer;own storage; $(small_server 1974)"
echo "ok: a full one keeps the small one and says so, and the upgrade goes on"
small 1799 1500
run cmd_upgrade --from 3 || fail "an upgrade of a server with 1 GB"
is "the sizes of one with 1 GB" "$(sizes) $(about)" "$(small_server 1024) 0"
small 3900 3000; sed -i 's/^HTTP_ROUTER_MEMORY_MB=.*/HTTP_ROUTER_MEMORY_MB=192/' "$ETC/backend.env"
run cmd_upgrade --from 3 || fail "an upgrade of one with a size of its own"
is "a size of its own" "$(env_value "$ETC/backend.env" HTTP_ROUTER_MEMORY_MB) $(about)" "192 0"
echo "ok: less memory, or a size that somebody chose, stays as it is"

# --- a server that has got more memory since its install ---
new_ones() { grep -E '^(DB|APP)_[A-Z]*_MEMORY_MB=' "$ETC/backend.env" | xargs || true; }
usual() { [ -z "$(new_ones)" ]; }
about_new() { grep -c 'new databases and services begin with the usual sizes' "$T/said" || true; }
were="DB_FREE_MEMORY_MB=128 DB_PAID_MEMORY_MB=256 APP_FREE_MEMORY_MB=128 APP_PAID_MEMORY_MB=256"
small 3908 3000; WITH=usual   # the backend comes up with them: they are written before the restart
is "what is new there, before" "$(new_ones)" "$were"
run cmd_upgrade --from 3 || fail "an upgrade of a server that has got larger"
is "what is new there" "$(new_ones) $(about_new)" " 1"
is "what it does then" "$(did)" "backup before;${both}its installer;own storage;"
is "the Postgres router's size" "$(env_value "$ETC/backend.env" ROUTER_MEMORY_MB)" 128
is "the file's mode with the usual sizes" "$(stat -c %a "$ETC/backend.env")" 600
! run cmd_upgrade --from 3 || fail "the same again on a larger one"
release 4 d4; WITH=true; echo "DB_FREE_MEMORY_MB=128" >> "$ETC/backend.env"
run cmd_upgrade --from 4 || fail "the next one on a larger one"
is "a size that somebody wrote then" "$(new_ones) $(about_new)" "DB_FREE_MEMORY_MB=128 1"
small 3908 3000; sed -i 's/^APP_PAID_MEMORY_MB=.*/APP_PAID_MEMORY_MB=384/' "$ETC/backend.env"
run cmd_upgrade --from 3 || fail "an upgrade of a larger one with a size of its own"
is "a size that somebody chose before" "$(new_ones)" "APP_PAID_MEMORY_MB=384"
echo "ok: a server with more memory than at its install begins with the usual sizes, once"
small 2047 1500
run cmd_upgrade --from 3 || fail "an upgrade of one that stays small"
is "what is new on one that stays small" "$(new_ones) $(about_new)" "$were 0"
! run cmd_upgrade --from 3 || fail "the same again on one that stays small"
MEM=2048; : > "$T/done"
run cmd_upgrade --from 3 || fail "the release that runs, with more memory"
is "what is new with more memory" "$(did) $(new_ones)" "${both}its installer;own storage; "
echo "ok: also with the release that it runs already"
small 3908 3000; HELD=$ETC/backend.env
run cmd_upgrade --from 3 || fail "an upgrade whose file cannot be written"
HELD=
is "what is new when the file cannot be written" "$(new_ones) $(about_new)" "$were 0"
grep -q "go on beginning with the sizes of a small server" "$T/said" || fail "it does not say that they stay"
echo "ok: an upgrade does not fail for it"

# --- one that does not come up ---
by_older; WITH=false; cp "$ETC/release.env" "$T/before"
! run cmd_upgrade --from 3 || fail "an unfinished one that does not come up"
is "it runs as before" "$(runs) $(did)" "3 after 2 of 2 3 restart oxarium-backend;restart oxarium-backend;"
cmp -s "$ETC/release.env" "$T/before" || fail "release.env is not as it was"
fresh; WITH=false
! run cmd_upgrade --from 3 || fail "a new one that does not come up"
is "back to the one before" "$(runs) $(did)" "2 after 1 of 1 2 3 backup before;restart oxarium-backend;$both"
is "without what it brings" "$(grep -c '^DATA_IMAGE=' "$ETC/release.env" || true)" 0
echo "ok: what does not come up leaves the release that ran"

# --- the way back, with apps on the server ---
# What a control plane asks its database for stands in its program.
fresh; echo "FROM project_apps a" > "$PREFIX/releases/3/oxarium-backend"; echo "FROM projects p" > "$PREFIX/releases/2/oxarium-backend"
point current 3; point previous 2; LEFT=5
run cmd_rollback || fail "a way back"
is "a way back" "$(runs) $(did)" "2 after 3 of 1 2 3 ${both}own storage;"
grep -q "release 2 has no app store: apps from it (5 here) cannot be opened until the next upgrade" "$T/said" ||
  fail "it does not say what becomes of the apps"
: > "$T/said"
run cmd_rollback || fail "forward again"
is "forward again" "$(runs) $(grep -c 'app store' "$T/said" || true)" "3 after 2 of 1 2 3 0"
for left in 0 ""; do
  : > "$T/said"; point current 3; point previous 2; LEFT=$left
  run cmd_rollback || fail "a way back without apps"
  is "a way back without apps" "$(runs) $(grep -c 'app store' "$T/said" || true)" "2 after 3 of 1 2 3 0"
done
echo "ok: a release without the app store says before it runs what becomes of the apps"
fresh; echo "FROM project_apps a; addon_of" > "$PREFIX/releases/3/oxarium-backend"; echo "FROM project_apps a" > "$PREFIX/releases/2/oxarium-backend"
point current 3; point previous 2; LEFT=5
run cmd_rollback || fail "a way back with add-ons"
grep -q "release 2 has no add-ons: the code that uses one (5 here) does not reach it until the next upgrade" "$T/said" ||
  fail "it does not say what becomes of the add-ons"
: > "$T/said"; run cmd_rollback || fail "forward again with add-ons"
is "forward again with add-ons" "$(runs) $(grep -c 'add-ons\|app store' "$T/said" || true)" "3 after 2 of 1 2 3 0"
echo "ok: a release without add-ons says so, too"
fresh; echo "project_apps addon_of project_compose database_tls sandbox_names" > "$PREFIX/releases/3/oxarium-backend"
echo "project_apps addon_of" > "$PREFIX/releases/2/oxarium-backend"
point current 3; point previous 2; LEFT=5
run cmd_rollback || fail "a way back with a repository's compose file"
grep -q "release 2 does not know compose files in a repository (5 here): a service with a folder" "$T/said" ||
  fail "it does not say what becomes of a compose file's services"
grep -q "release 2 has databases without TLS only: code that insists on it (5 here)" "$T/said" ||
  fail "it does not say what becomes of code that wants TLS"
grep -q "release 2 has no sandboxes: those that run (5) end now" "$T/said" || fail "it does not say what becomes of sandboxes"
is "nothing about what it knows" "$(grep -c 'has no add-ons\|no app store' "$T/said" || true)" "0"
echo "ok: a release that knows less of an app says that"

# --- the way back to an agent that does not know all words ---
agent() { # release, its agent's version
  printf '#!/bin/sh\necho "oxarium-node %s"\n' "$2" > "$PREFIX/releases/$1/oxarium-node"
  chmod +x "$PREFIX/releases/$1/oxarium-node"
}
back() { # the older agent's version, whether that release comes up
  fresh; point current 3; point previous 2; agent 3 0.11.0; agent 2 "$1"; WITHOUT=$2
  mkdir -p "$T/node" "$T/cgroup/sandboxes"; touch "$T/node/desired.json" "$T/cgroup/sandboxes/cgroup.kill"
}
none="stop oxarium-node;stop oxarium-backend;"
back 0.7.0 true; run cmd_rollback || fail "a way back to an older agent"
is "what the older agent does not know is out before it starts" "$(did) $(ls "$T/node")" \
  "${none}out: realtime sandboxes until_ready schemas instance_settings api_tokens joins as_owner approvals ;${both}own storage; "
is "no sandbox runs on" "$(cat "$T/cgroup/sandboxes/cgroup.kill")" 1
back 0.10.0 true; run cmd_rollback || fail "a way back by one release"
is "only what it does not know" "$(did)" "${none}out: realtime ;${both}own storage;"
is "it knows sandboxes" "$(cat "$T/cgroup/sandboxes/cgroup.kill")" ""
back 0.11.0 true; run cmd_rollback || fail "a way back to the same agent"
is "nothing for one that knows all" "$(did) $(ls "$T/node")" "${both}own storage; desired.json"
is "its sandboxes run on" "$(cat "$T/cgroup/sandboxes/cgroup.kill")" ""
back 0.7.0 false
! run cmd_rollback || fail "a way back to a release that does not come up"
is "the agent runs all the same" "$(did)" \
  "${none}out: realtime sandboxes until_ready schemas instance_settings api_tokens joins as_owner approvals ;restart oxarium-backend;start oxarium-node;"
echo "ok: on the way back the settings hold no word that the older agent does not know"

# --- containerd ---
code=$(sed -n "/^apply_containerd() {/,/^}/p" oxarium-install)
eval "${code//\/etc\/containerd/\"\$T\"\/containerd}"
fresh; RELEASE_DIR=$PREFIX/releases/3
mkdir "$T/containerd"
cp containerd.service containerd.toml "$RELEASE_DIR/selfhost/"
cp containerd.toml "$T/containerd/config.toml"
grep -v XDG_RUNTIME_DIR containerd.service > "$UNITS/containerd.service"
apply_containerd
is "a server that runs its own containerd" "$(did)" ""
touch "$ETC/.installed-containerd"
apply_containerd
is "a unit of the release before" "$(did)" "restart containerd;"
cmp -s containerd.service "$UNITS/containerd.service" || fail "the new unit is not there"
apply_containerd
is "the same unit" "$(did)" "restart containerd;"
echo "ok: containerd starts anew for a new unit, once"
