#!/bin/bash
# An upgrade that the console asks for (oxarium-install, upgrade-asked): what root takes from the console's file, and what
# it says of it. The new release's installer is a script here; the real machine is in the front repository's tests.
set -euo pipefail
cd "$(dirname "$0")"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail() { echo "FAILED: $*" >&2; cat "$T/out" >&2; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; }
mkdir -p "$T/bin" "$T/run" "$T/tmp" "$T/opt/releases/0.1.1"
: > "$T/out"

# The installer as it is, with the server's folders below $T.
sed -e "s|^PREFIX=.*|PREFIX=$T/opt|; s|^TMP_ROOT=.*|TMP_ROOT=$T/tmp|; s|^BASE_URL_DEFAULT=.*|BASE_URL_DEFAULT=https://releases.test|" \
  -e "s|^UPGRADE_ASKED=.*|UPGRADE_ASKED=$T/run/upgrade|; s|^UPGRADE_SAID=.*|UPGRADE_SAID=$T/said|" \
  -e 's|^need_root() .*|need_root() { :; }|' oxarium-install > "$T/oxarium-install"
is "the folders that this test knows" "$(grep -c "$T" "$T/oxarium-install")" 4
runs() { ln -sfn "releases/$1" "$T/opt/current"; }
runs 0.1.1

# The download, and what comes of it: an install.sh that notes what it was asked, and what the console sees meanwhile.
cat > "$T/bin/curl" <<EOF
#!/bin/sh
for a; do [ "\$was" != -o ] || to=\$a; was=\$a; done
echo "\$was" >> "$T/fetched"
[ -e "$T/new.sh" ] && cp "$T/new.sh" "\$to"
EOF
chmod +x "$T/bin/curl"
new_release() { # what it says, how it ends
  printf '%s\n' "$1" > "$T/words"
  cat > "$T/new.sh" <<EOF
echo "\$*" >> "$T/ran"
cat "$T/said/state" > "$T/meanwhile"
[ ! -e "$T/run/upgrade" ] || echo "the file is still there" >> "$T/meanwhile"
cat "$T/words" >&2
exit $2
EOF
}
asked() { # runs it for what lies in the file; whether it went well
  rm -rf "$T/said" "$T/fetched" "$T/ran" "$T/meanwhile"
  PATH="$T/bin:$PATH" bash "$T/oxarium-install" upgrade-asked > "$T/out" 2>&1
}
says() { sed -n "s/^$1=//p" "$T/said/state"; }

# --- the newest release ---
new_release "==> release 0.1.2 is running" 0
echo 0.1.2 > "$T/run/upgrade"
asked || fail "an upgrade"
is "where it comes from" "$(cat "$T/fetched")" "https://releases.test/v0.1.2/install.sh"
is "what it is asked" "$(cat "$T/ran")" "upgrade --version 0.1.2 --yes"
is "what the console sees meanwhile" "$(grep -v ^started_at= "$T/meanwhile" | tr '\n' ' ')" "version=0.1.2 state=running error= "
grep -Eqx 'started_at=20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z' "$T/meanwhile" || fail "when it began"
grep -qx "==> release 0.1.2 is running" "$T/out" || fail "the journal does not get what the installer says"
[ ! -e "$T/said/state" ] || fail "it goes on saying that it runs"
is "what it leaves behind" "$(ls "$T/tmp")" ""
echo "ok: what the console asked for is installed, and the file is gone before that"

# --- what root does not do ---
refused() { # what
  ! asked || fail "$1: it went on"
  [ ! -e "$T/fetched" ] && [ ! -e "$T/ran" ] && [ ! -e "$T/said/state" ] || fail "$1: something was done"
  [ ! -e "$T/run/upgrade" ] && [ ! -L "$T/run/upgrade" ] || fail "$1: the file stays, and with it the next try"
}
for version in 0.1.1 0.1.0 0.0.9 0.1.1-rc.1; do
  echo "$version" > "$T/run/upgrade"
  refused "$version over 0.1.1"
done
for text in "" 0.1 0.1.2.3 v0.1.2 0.1.2-rc.1 01.1.2 0.1.1234567 "0.1.2 --from /tmp" "../0.1.2" $'0.1.2\n0.1.3' "$(printf '9%.0s' {1..200})"; do
  echo "$text" > "$T/run/upgrade"
  refused "'$text'"
  is "what it says to '$text'" "$(cat "$T/out")" "oxarium-install: what the console asked for is no release"
done
echo 0.1.2 > "$T/secret"
ln -s "$T/secret" "$T/run/upgrade"
refused "a link"
[ -e "$T/secret" ] || fail "what the link leads to is gone"
mkfifo "$T/run/upgrade"
refused "a pipe that nobody writes to"
mkdir -p "$T/run/upgrade/deep"
refused "a folder"
refused "nothing"
echo "ok: no older release, nothing that is no release, and never what a link leads to"
runs 0.1.2-rc.3
echo 0.1.2 > "$T/run/upgrade"
asked || fail "a release after its candidate"
runs 0.1.1
echo "ok: a candidate is older than its release"

# --- one that does not work ---
new_release $'==> release 0.1.2 is not healthy: back to 0.1.1\noxarium-install: upgrade to 0.1.2 failed; 0.1.1 runs again' 1
echo 0.1.2 > "$T/run/upgrade"
! asked || fail "an upgrade that does not work"
is "what the console gets" "$(says version) $(says state): $(says error)" "0.1.2 failed: upgrade to 0.1.2 failed; 0.1.1 runs again"
is "since when" "$(says started_at)" "$(sed -n 's/^started_at=//p' "$T/meanwhile")"
is "who may read it" "$(stat -c %a "$T/said" "$T/said/state" | tr '\n' ' ')" "755 644 "
mv "$T/new.sh" "$T/gone.sh"
echo 0.1.2 > "$T/run/upgrade"
! asked || fail "a release that cannot be downloaded"
is "without a connection" "$(says state): $(says error)" "failed: download failed: https://releases.test/v0.1.2/install.sh"
echo "ok: the console hears why it did not work"

# --- one that was cut short ---
ended() { bash "$T/oxarium-install" upgrade-ended > "$T/out" 2>&1 || fail "upgrade-ended"; }
ended
is "one that has said its word" "$(says error)" "download failed: https://releases.test/v0.1.2/install.sh"
printf 'version=0.1.2\nstarted_at=2026-12-27T04:10:00Z\nstate=running\nerror=\n' > "$T/said/state"
ended
is "one that was stopped" "$(says version) $(says started_at) $(says state)" "0.1.2 2026-12-27T04:10:00Z failed"
rm -r "$T/said"
ended
[ ! -e "$T/said" ] || fail "nothing ran, and it says something"
echo "ok: one that was stopped is not running any more"

# --- a release that lies on the server ---
mkdir -p "$T/here/selfhost"
mv "$T/gone.sh" "$T/here/selfhost/oxarium-install"
sed -i 's/^exit .*/exit 0/' "$T/here/selfhost/oxarium-install"
echo '{"version": "0.1.2"}' > "$T/here/manifest.json"
export UPGRADE_FROM=$T/here
echo 0.1.2 > "$T/run/upgrade"
asked || fail "a release that lies here"
is "its installer" "$(cat "$T/ran")" "upgrade --from $T/here --yes"
echo 0.1.3 > "$T/run/upgrade"
! asked || fail "another release than the one that lies here"
is "another one" "$(says error)" "$T/here holds another release than 0.1.3"
[ ! -e "$T/fetched" ] || fail "it asks GitHub all the same"
echo "ok: a server that does not see GitHub takes the release that lies there"
