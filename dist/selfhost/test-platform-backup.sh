#!/bin/bash
# The installer waits for a platform backup that is under way (oxarium-install, platform_wait_idle), the timer's and one by
# hand. With the machine's own systemd and units that only sleep, gone when they end; without root with the user's. And an
# upgrade that gets no backup says why.
set -euo pipefail
cd "$(dirname "$0")"
fail() { echo "FAILED: $*" >&2; exit 1; }

# --- the installer's own functions ---
for f in platform_backup_runs platform_wait_idle platform_told; do
  code=$(sed -n "/^$f() {/,/^}/p" oxarium-install)
  [ -n "$code" ] || fail "$f is not in oxarium-install"
  eval "$code"
done
eval "$(grep '^no_upgrade() {' oxarium-install)"
die() { fail "$*"; }
log() { said="$*"; }

# --- why there is none ---
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
full() {
  echo "platform-backup: the bucket is slow" >&2
  echo "platform-backup: not enough room on the disk for the dump: 900 MiB free" >&2
  return 1
}
last_line() { (die() { echo "$*"; exit 1; }; platform_told "$@" > "$TMP/shown" || no_upgrade); }
[ "$(last_line full)" = "no upgrade without a platform backup, and there is none: not enough room on the disk for the dump: 900 MiB free (--no-backup upgrades without one)" ] ||
  fail "a full disk: $(last_line full)"
grep -q "the bucket is slow" "$TMP/shown" || fail "it keeps for itself what the backup said"
[ "$(last_line false)" = "no upgrade without a platform backup, and there is none: journalctl says why (--no-backup upgrades without one)" ] ||
  fail "without a word: $(last_line false)"
[ -z "$(last_line echo "platform backup written")" ] || fail "it stops an upgrade that has its backup"
grep -qx "platform backup written" "$TMP/shown" || fail "where the backup lies is not said"
echo "ok: an upgrade that gets no backup says why"

manager=()
[ "$(id -u)" -eq 0 ] || manager=(--user)
systemctl() { command systemctl "${manager[@]}" "$@"; }
state() { systemctl show -p ActiveState --value "$1.service"; }
[ "$(systemctl show -p LoadState --value oxarium-platform-backup.service)" = not-found ] || fail "a server of Oxarium: not here"

# A unit of that name and type which runs for three seconds, and the wait for it.
waits() { # name type state while it runs
  command systemd-run "${manager[@]}" --quiet --no-block --collect --service-type="$2" --unit="$1" sleep 3
  for _ in $(seq 1 50); do [ "$(state "$1")" = "$3" ] && break; sleep 0.1; done
  [ "$(state "$1")" = "$3" ] || fail "$1 is $(state "$1"), not $3"
  said=""
  platform_wait_idle
  [ "$(state "$1")" = inactive ] || fail "it did not wait for $1"
  [ -n "$said" ] || fail "it does not say that it waits"
  echo "ok: it waits for $1 ($2)"
}

said=""
platform_wait_idle
[ -z "$said" ] || fail "it waits where no backup runs"
echo "ok: it goes on at once where no backup runs"
waits oxarium-platform-backup oneshot activating
waits "oxarium-platform-backup-run-$$" exec active
