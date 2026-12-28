#!/usr/bin/env bash
# Assembles a self-host release directory (contract/self-host.md) from built parts. CI runs it
# with release binaries and publishes oxarium-<version>-linux-amd64.tar.gz plus SHA256SUMS;
# locally it takes debug binaries for tests.
#
#   make-release.sh --version 0.1.0 --out DIR --backend BIN --node BIN --dashboard DIR \
#       --router-image REF@sha256:… --http-router-image REF@sha256:… --postgres-image REF@sha256:… \
#       [--data-image REF@sha256:…] [--builder-image REF@sha256:… --static-image REF@sha256:…] \
#       [--sandbox-image REF@sha256:…] [--containerd BIN] [--analytics BIN] [--tar]
#   --data-image: oxa-data (backend release workflow, job data), the service behind the projects'
#   /rest/v1. Without it a server of this release has no Data API to switch on.
#   --builder-image, --static-image: what builds projects from Git, and what serves the pages of
#   those that are files only (images/builder and images/static). Without the two a server of this
#   release builds nothing itself.
#   --sandbox-image: what a sandbox is made of when nobody names an image (images/sandbox). Without
#   it each of them has to name one.
#   --containerd: the daemon from dist/containerd/build.sh (the release workflow's containerd
#   artifact; containerd.LICENSE and containerd.NOTICE next to it). oxarium-install puts it over
#   the upstream one.
#   --analytics: oxa-analytics (backend release workflow, job analytics; its
#   THIRD-PARTY-NOTICES-oxa-analytics.md next to it), for oxarium-install --analytics full.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
version="" out="" backend="" node="" dashboard="" router="" http_router="" postgres="" data="" builder="" static="" sandbox="" containerd="" analytics="" tar=false
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version="$2" ;;
    --out) out="$2" ;;
    --backend) backend="$2" ;;
    --node) node="$2" ;;
    --dashboard) dashboard="$2" ;;
    --router-image) router="$2" ;;
    --http-router-image) http_router="$2" ;;
    --postgres-image) postgres="$2" ;;
    --data-image) data="$2" ;;
    --builder-image) builder="$2" ;;
    --static-image) static="$2" ;;
    --sandbox-image) sandbox="$2" ;;
    --containerd) containerd="$2" ;;
    --analytics) analytics="$2" ;;
    --tar) tar=true; shift; continue ;;
    *) echo "make-release.sh: unknown argument $1" >&2; exit 2 ;;
  esac
  shift 2
done
for v in version out backend node dashboard router http_router postgres; do
  [ -n "${!v}" ] || { echo "make-release.sh: --${v//_/-} is required" >&2; exit 2; }
done
[ -n "$builder" ] && [ -n "$static" ] || [ -z "$builder$static" ] ||
  { echo "make-release.sh: --builder-image and --static-image go together" >&2; exit 2; }
for ref in "$router" "$http_router" "$postgres" ${data:+"$data"} ${builder:+"$builder" "$static"} \
  ${sandbox:+"$sandbox"}; do
  [[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]] || { echo "make-release.sh: images are pinned by digest: $ref" >&2; exit 2; }
done
[ -f "$dashboard/index.html" ] || { echo "make-release.sh: $dashboard has no index.html" >&2; exit 2; }

rm -rf "$out" && mkdir -p "$out/selfhost"
install -m 0755 "$backend" "$out/oxarium-backend"
install -m 0755 "$node" "$out/oxarium-node"
if [ -n "$containerd" ]; then
  install -m 0755 "$containerd" "$out/containerd"
  for f in LICENSE NOTICE; do install -m 0644 "$(dirname "$containerd")/containerd.$f" "$out/containerd.$f"; done
fi
if [ -n "$analytics" ]; then
  install -m 0755 "$analytics" "$out/oxa-analytics"
  notices="$(dirname "$analytics")/THIRD-PARTY-NOTICES-oxa-analytics.md"
  [ -f "$notices" ] || { echo "make-release.sh: $notices is missing (it ships with the binary)" >&2; exit 2; }
  install -m 0644 "$notices" "$out/THIRD-PARTY-NOTICES-oxa-analytics.md"
fi
cp -a "$dashboard" "$out/dashboard"
install -m 0644 "$root/backend/scripts/db-roles.sql" "$out/db-roles.sql"
install -m 0755 "$here/oxarium-install" "$out/selfhost/oxarium-install"
install -m 0755 "$here/oxarium-garage-wait" "$out/selfhost/oxarium-garage-wait"
for f in oxarium-backend.service oxarium-api.socket oxarium-agent.socket oxarium-auth.socket \
  containerd.service containerd.toml postgresql.conf oxarium-analytics.service oxarium-garage.service \
  oxarium-storage.socket oxarium-storage.service \
  oxarium-registry.socket oxarium-registry-proxy.service oxarium-registry.service oxarium-registry-gc.service \
  oxarium-registry-gc.timer oxarium-platform-backup.service oxarium-platform-backup.timer \
  oxarium-upgrade.path oxarium-upgrade.service; do
  install -m 0644 "$here/$f" "$out/selfhost/$f"
done
install -m 0644 "$here/../oxarium-node.service" "$out/selfhost/oxarium-node.service"
jq -n --arg v "$version" --arg r "$router" --arg h "$http_router" --arg p "$postgres" --arg d "$data" \
  --arg b "$builder" --arg s "$static" --arg x "$sandbox" \
  '{version: $v, images: ({router: $r, http_router: $h, postgres: $p, data: $d, builder: $b, static: $s, sandbox: $x}
    | del(.[] | select(. == "")))}' \
  > "$out/manifest.json"
if $tar; then
  name="oxarium-$version-linux-amd64"
  # Owned by root in the archive: a root that unpacks it keeps no build user as owner.
  tar -C "$(dirname "$out")" --owner=0 --group=0 --numeric-owner --transform "s,^$(basename "$out"),$name," -czf "$(dirname "$out")/$name.tar.gz" "$(basename "$out")"
  (cd "$(dirname "$out")" && sha256sum "$name.tar.gz" >> SHA256SUMS)
fi
echo "release $version in $out"
