#!/bin/bash
# A server keeps its backups itself (oxarium-install, own-storage): what each case changes in the two
# environment files and restarts, with the machine's own commands played by functions here. The real
# machine is in the front repository's tests. Without root it only skips the file owners.
set -euo pipefail
cd "$(dirname "$0")"
ALL=$(mktemp -d)   # a folder for each case; they stay in the system's temporary folder
T=$ALL
fail() { echo "FAILED: $*" >&2; exit 1; }

# --- the installer's own functions and constants ---
# shellcheck disable=SC2034   # the functions below use them
PREFIX=$T/opt ETC=$T/etc UNITS=$T/units RELEASE_DIR="" GARAGE_BUCKET=oxarium-backups
eval "$(grep -E '^(STORAGE_PORT|STORAGE_OFF)=' oxarium-install)"
for f in env_value env_set version_of bridge_gateway storage_root install_storage storage_units storage_answers \
  own_storage_on cmd_own_storage room_for_backups own_storage_by_default storage_off has_bucket stored_bucket \
  bucket_elsewhere garage_here superseded cmd_rollback point; do
  code=$(sed -n "/^$f() {.*}/p" oxarium-install)
  [ -n "$code" ] || code=$(sed -n "/^$f() {/,/^}/p" oxarium-install)
  [ -n "$code" ] || fail "$f is not in oxarium-install"
  eval "$code"
done

# --- the machine ---
die() { echo "die: $*" >> "$T/said"; exit 1; }
log() { echo "$*" >> "$T/said"; }
need_root() { :; }
[ "$(id -u)" = 0 ] || chown() { :; }
getent() { :; }   # the storage's user is there
sleep() { :; }
ip() { echo "9: oxarium-br0    inet $GATEWAY/16 scope global oxarium-br0"; }
df() { printf 'Size Avail\n%sM %sM\n' "$SIZE" "$FREE"; }
curl() { printf '%s' "$ANSWER"; }
systemctl() { case "$*" in *restart* | *enable* | *disable*) echo "$*" >> "$T/done" ;; esac; }
switch_to() { echo "switch to $1" >> "$T/done"; point current "$1"; }
# Whether the backend comes up: with the storage, and without it.
healthy() { if [ -n "$(env_value "$ETC/backend.env" STORAGE_LOCAL_ENDPOINT)" ]; then "$WITH"; else "$WITHOUT"; fi; }
platform_db() { case "$1" in *instance_settings*) echo "$STORED" ;; *superseded_at*) echo "$SUPERSEDED" ;; esac; }

fresh() { # a line of backend.env ...
  T=$(mktemp -d "$ALL/case.XXXXXX")
  PREFIX=$T/opt ETC=$T/etc UNITS=$T/units
  mkdir -p "$T/opt/releases/2/selfhost" "$T/etc" "$T/units"
  ln -s releases/2 "$T/opt/current"
  cp oxarium-storage.socket oxarium-storage.service "$T/opt/releases/2/selfhost/"
  printf '%s\n' "DATABASE_URL=postgres://here" "FLEET_INSTANCE_CIDR=10.96.0.0/12" "$@" > "$ETC/backend.env"
  echo "OXARIUM_NODE_ADVERTISE_ADDRESS=203.0.113.5" > "$ETC/node.env"
  chmod 0600 "$ETC/backend.env"; chmod 0640 "$ETC/node.env"
  : > "$T/said"; : > "$T/done"
  RELEASE_DIR=$PREFIX/releases/2 GATEWAY=10.96.0.1 SIZE=40000 FREE=20000 ANSWER=403 WITH=true WITHOUT=true STORED="" SUPERSEDED=""
}
run() { (set -e; "$@") >> "$T/said" 2>&1; }
did() { tr '\n' ';' < "$T/done"; }
is() { # what got wanted
  [ "$2" = "$3" ] || { cat "$T/said" >&2; fail "$1: '$2', not '$3'"; }
}
endpoint() { env_value "$ETC/backend.env" STORAGE_LOCAL_ENDPOINT; }
on="enable -q --now oxarium-storage.socket" off="disable -q --now oxarium-storage.socket"

# --- a server without any ---
fresh "$STORAGE_OFF (on purpose)"
run cmd_own_storage || fail "own-storage"
is "the address" "$(endpoint)" http://10.96.0.1:3900
is "the port" "$(env_value "$ETC/node.env" OXARIUM_NODE_LOCAL_STORAGE_PORT)" 3900
[[ "$(env_value "$ETC/backend.env" STORAGE_ROOT_SECRET)" =~ ^[0-9a-f]{64}$ ]] || fail "no root secret"
is "the root's file" "$(cat "$ETC/storage.root")" "$(env_value "$ETC/backend.env" STORAGE_ROOT_SECRET)"
is "in this order" "$(did)" "restart oxarium-node;$on;restart oxarium-backend;"
is "the files' modes" "$(stat -c %a "$ETC/backend.env" "$ETC/node.env" | xargs)" "600 640"
! storage_off || fail "still off on purpose"
grep -q "^Backups are now kept on this server, for 3 days" "$T/said" || fail "it does not say so"
grep -qx "DATABASE_URL=postgres://here" "$ETC/backend.env" || fail "a line of backend.env is gone"
echo "ok: a server without any gets it"

# --- asked again ---
cat "$ETC/backend.env" "$ETC/node.env" > "$T/before"; : > "$T/done"
run cmd_own_storage || fail "own-storage again"
cat "$ETC/backend.env" "$ETC/node.env" | cmp -s - "$T/before" || fail "asked again it changes a file"
is "asked again" "$(did)" "$on;"
GATEWAY=10.40.0.1; : > "$T/done"
run cmd_own_storage || fail "own-storage at another address"
is "another address" "$(endpoint) $(did)" "http://10.40.0.1:3900 $on;restart oxarium-backend;"
echo "ok: asked again it changes only what is not right"

# --- what goes wrong leaves the server as it was ---
fresh; ANSWER=000
! run cmd_own_storage || fail "a storage that does not answer"
is "no answer" "$(endpoint)|$(did)" "|restart oxarium-node;$on;$off;"
fresh; WITH=false
! run cmd_own_storage || fail "a backend that does not start with it"
is "the backend without it" "$(endpoint)|$(did)" "|restart oxarium-node;$on;restart oxarium-backend;$off;restart oxarium-backend;"
echo "ok: what goes wrong leaves the server as it was"

# --- servers that get none ---
none() { # what
  local before
  before=$(cat "$ETC/backend.env" "$ETC/node.env")
  ! run cmd_own_storage || fail "$1: own-storage by hand"
  is "$1" "$(cat "$ETC/backend.env" "$ETC/node.env")|$(did)" "$before|"
}
fresh "BACKUP_S3_BUCKET=mine"; none "a bucket in backend.env"
fresh; STORED=1; none "a stored bucket"
fresh; SUPERSEDED=1; none "recovered elsewhere"
fresh; FREE=5999; none "no room"
fresh; rm "$RELEASE_DIR/selfhost/oxarium-storage.socket"; none "a release without it"
echo "ok: a server with a bucket, recovered elsewhere or without room gets none"

# --- after an upgrade ---
after() { # what wanted(asked or nothing)
  printf '#!/bin/bash\necho "asked $*" >> "%s"\nexit "${ENDS:-0}"\n' "$T/done" > "$RELEASE_DIR/selfhost/oxarium-install"
  run own_storage_by_default || fail "$1: the upgrade ends with an error"
  is "$1" "$(did)" "$2"
}
fresh; after "an upgrade of a server without any" "asked own-storage;"
fresh "STORAGE_LOCAL_ENDPOINT=http://10.96.0.1:3900"; after "an upgrade of one that has it" "asked own-storage;"
fresh "STORAGE_LOCAL_ENDPOINT=http://10.96.0.1:3900"; STORED=1; after "and a bucket, too" "asked own-storage;"
fresh "$STORAGE_OFF"; after "off on purpose" ""
fresh "BACKUP_S3_BUCKET=mine"; after "a bucket in backend.env" ""
fresh; STORED=1; after "a stored bucket" ""
fresh; SUPERSEDED=1; after "recovered elsewhere" ""
fresh; rm "$RELEASE_DIR/selfhost/oxarium-storage.socket"; after "a release without it" ""
fresh; export ENDS=1; after "one that fails" "asked own-storage;"; unset ENDS
grep -q "^WARNING: backups are not kept on this server" "$T/said" || fail "a failure without a warning"
echo "ok: an upgrade gives it to servers without any, and works without"

# --- one installer at a time ---
# The storage's step is a process of its own while the upgrade that has called it still runs.
fresh
{
  echo "LOCK=$T/lock"
  sed -n '/^alone() {/,/^}/p' oxarium-install
  # shellcheck disable=SC2016   # for the script
  echo 'die() { echo "$*"; exit 1; }; id() { echo 0; }; alone; eval "$1"'
} > "$T/one"
grep -q "^alone() {" "$T/one" || fail "alone is not in oxarium-install"
busy="another oxarium-install works on this server right now: try again when it has ended"
is "what it calls itself" "$(bash "$T/one" "bash $T/one 'echo inside'")" inside
is "one from outside meanwhile" "$(bash "$T/one" "exec 8>&9 9>&-; bash $T/one 'echo inside' || true")" "$busy"
is "one from outside, after the inner one has ended" \
  "$(bash "$T/one" "bash $T/one true; exec 8>&9 9>&-; bash $T/one 'echo inside' || true")" "$busy"
is "afterwards" "$(bash "$T/one" "echo free")" free
echo "ok: a second installer is refused, and what the first one calls itself is not"

# --- back to a release that does not know it, and forward again ---
fresh "STORAGE_LOCAL_ENDPOINT=http://10.96.0.1:3900"
after "before the rollback" "asked own-storage;"; : > "$T/done"
mkdir -p "$PREFIX/releases/1/selfhost"; ln -s releases/1 "$PREFIX/previous"; touch "$UNITS/oxarium-storage.socket"
run cmd_rollback || fail "a rollback"
is "back" "$(did)" "$off;switch to 1;"
is "the line stays" "$(endpoint)" http://10.96.0.1:3900
: > "$T/done"
run cmd_rollback || fail "forward again"
is "forward" "$(did)" "switch to 2;asked own-storage;"
echo "ok: a rollback turns it off, and forward again it is back"

# --- which backups outlive the server ---
elsewhere() { if bucket_elsewhere; then echo yes; else echo no; fi; }
fresh "STORAGE_LOCAL_ENDPOINT=http://10.96.0.1:3900"; is "its own storage" "$(elsewhere)" no
fresh "BACKUP_S3_REGION=garage" "BACKUP_S3_BUCKET=oxarium-backups"; is "somebody's own Garage" "$(elsewhere)" yes
touch "$UNITS/oxarium-garage.service"; is "the installer's Garage" "$(elsewhere)" no
STORED=1; is "a bucket after it" "$(elsewhere)" yes
fresh "BACKUP_S3_BUCKET=mine"; is "a bucket" "$(elsewhere)" yes
fresh; is "none" "$(elsewhere)" no
echo "ok: which backups outlive the server"
