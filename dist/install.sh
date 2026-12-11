#!/bin/sh
# Installs the oxarium-node agent and its systemd unit.
#
#   install.sh --url https://.../oxarium-node-x86_64 --sha256 <64 hex>
#   install.sh --binary ./oxarium-node --sha256 <64 hex>
#
# The binary is installed only if its SHA-256 matches the given checksum
# (taken from the release notes / dashboard, not from the same server as
# the binary). Then join and start:
#
#   OXARIUM_NODE_JOIN_TOKEN=oxj_... oxarium-node join --server https://cp:8443 --ca-pin sha256:...
#   systemctl enable --now oxarium-node
set -eu

url=""
binary=""
sha=""
prefix="/usr/local"
unit_src="$(dirname "$0")/oxarium-node.service"

die() { echo "install.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --url) url="${2:-}"; shift 2 ;;
    --binary) binary="${2:-}"; shift 2 ;;
    --sha256) sha="${2:-}"; shift 2 ;;
    --prefix) prefix="${2:-}"; shift 2 ;;
    --unit) unit_src="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "must run as root"
printf '%s' "$sha" | grep -Eq '^[0-9a-fA-F]{64}$' || die "--sha256 must be 64 hex digits"
[ -n "$url" ] || [ -n "$binary" ] || die "give --url or --binary"
[ -f "$unit_src" ] || die "systemd unit not found at $unit_src (use --unit)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if [ -n "$url" ]; then
  case "$url" in https://*) ;; *) die "--url must use https://" ;; esac
  command -v curl >/dev/null || die "curl is required for --url"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/oxarium-node" "$url"
else
  cp "$binary" "$tmp/oxarium-node"
fi

actual="$(sha256sum "$tmp/oxarium-node" | awk '{print $1}')"
expected="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
[ "$actual" = "$expected" ] || die "checksum mismatch: expected $expected, got $actual (not installed)"
chmod 0755 "$tmp/oxarium-node"
"$tmp/oxarium-node" version >/dev/null || die "the binary does not run on this machine"

install -d -m 0755 "$prefix/bin"
install -m 0755 "$tmp/oxarium-node" "$prefix/bin/oxarium-node"
install -d -m 0755 /etc/oxarium-node
install -d -m 0700 /var/lib/oxarium-node /var/log/oxarium-node
sed "s#/usr/local/bin/oxarium-node#$prefix/bin/oxarium-node#" "$unit_src" > "$tmp/oxarium-node.service"
install -m 0644 "$tmp/oxarium-node.service" /etc/systemd/system/oxarium-node.service
command -v systemctl >/dev/null && systemctl daemon-reload

# Prerequisites (reported, never installed by this script).
missing=""
for tool in containerd runc nft; do command -v "$tool" >/dev/null || missing="$missing $tool"; done
for plugin in bridge static; do [ -x "/opt/cni/bin/$plugin" ] || missing="$missing cni:$plugin"; done
[ -d /sys/module/wireguard ] || modprobe -n wireguard 2>/dev/null || missing="$missing wireguard-module"
[ -n "$missing" ] && echo "warning: missing prerequisites:$missing"

echo "installed $prefix/bin/oxarium-node ($("$prefix/bin/oxarium-node" version))"
echo "next: OXARIUM_NODE_JOIN_TOKEN=oxj_... oxarium-node join --server https://<control-plane>:8443 --ca-pin sha256:<hex>"
echo "      systemctl enable --now oxarium-node"
