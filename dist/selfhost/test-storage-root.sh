#!/bin/bash
# The file that hands the server's own storage its root secret (oxarium-install, storage_root): the
# line of backend.env and nothing else, 0600 root:root, written again whenever the line changes and
# by a restore. Run as root (CI does); it works in a directory of its own.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run it as root" >&2; exit 2; }
ETC=$(mktemp -d)
trap 'rm -rf "$ETC"' EXIT
die() { echo "die: $*" >&2; exit 1; }
fail() { echo "FAILED: $*" >&2; exit 1; }
# The installer's own functions, as they are in it.
for f in storage_root restore_env; do
  code=$(sed -n "/^$f() {/,/^}/p" oxarium-install)
  [ -n "$code" ] || fail "$f is not in oxarium-install"
  eval "$code"
done

same() { # secret what
  [ "$(cat "$ETC/storage.root")" = "$1" ] || fail "$2: the file is not the line"
  [ "$(wc -l < "$ETC/storage.root")" = 1 ] || fail "$2: not one line"
  [ "$(stat -c '%a %U:%G' "$ETC/storage.root")" = "600 root:root" ] || fail "$2: $(stat -c '%a %U:%G' "$ETC/storage.root")"
  [ ! -e "$ETC/storage.root.new" ] || fail "$2: the temporary file is still there"
  echo "ok: $2"
}
secret() { openssl rand -hex 32; }
settings() { # secret
  printf 'DATABASE_URL=postgres://here\nFLEET_INSTANCE_CIDR=10.96.0.0/16\nSTORAGE_ROOT_SECRET=%s\nSTORAGE_LOCAL_ENDPOINT=http://10.96.0.1:3900\n' "$1"
}

one=$(secret) two=$(secret) old=$(secret)
settings "$one" > "$ETC/backend.env"
(umask 000; storage_root); same "$one" "an install writes the line"
settings "$two" > "$ETC/backend.env"
chmod 0644 "$ETC/storage.root"
storage_root; same "$two" "a changed line changes the file, and its mode"

# A restore: this server's own line gives way to the backup's, the address stays this server's.
RESTORE_DIR="$ETC/restore"
export RESTORE_CREATED_AT=2026-12-24T00:00:00Z   # restore_env writes it down
mkdir -p "$RESTORE_DIR/content"
settings "$old" | sed 's/10\.96\.0\.1/10.40.0.1/; s/here/there/' > "$RESTORE_DIR/content/backend.env"
restore_env
storage_root; same "$old" "after a restore it is the backup's line"
grep -qx 'STORAGE_LOCAL_ENDPOINT=http://10.96.0.1:3900' "$ETC/backend.env" || fail "the storage's address is not this server's"
grep -qx 'DATABASE_URL=postgres://here' "$ETC/backend.env" || fail "the database is not this server's"
[ "$(grep -c '^STORAGE_ROOT_SECRET=' "$ETC/backend.env")" = 1 ] || fail "two root secrets after a restore"

# Never one of its own making, and the file that is there stays.
for bad in "" "STORAGE_ROOT_SECRET=" "STORAGE_ROOT_SECRET=${one:1}" "STORAGE_ROOT_SECRET=$one$one"; do
  printf '%s\n' "$bad" > "$ETC/backend.env"
  if (storage_root) 2>/dev/null; then fail "a file was written from: ${bad:0:24}"; fi
done
same "$old" "without a good line nothing changes"
