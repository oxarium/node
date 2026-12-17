#!/usr/bin/env bash
# Builds the containerd daemon that Oxarium servers run: upstream containerd at a pinned commit,
# without the plugins the agent never uses compiled in (CRI, btrfs, devmapper, zfs). Its file
# pages are most of containerd's memory: this binary is 32.6 MB against 41.1 MB for the
# upstream static release, and about 6 MiB less resident on an idle server. Everything else
# (ctr, the runc v2 shim) still comes from the upstream static release.
#
#   dist/containerd/build.sh OUT_DIR      needs git and Go $GO_VERSION in PATH
#
# Writes OUT_DIR/containerd plus containerd's LICENSE and NOTICE (Apache-2.0).
# Used by .github/workflows/release.yml and the node images' build stage.
set -euo pipefail
CONTAINERD_VERSION=2.3.8
CONTAINERD_COMMIT=016b29729935b9c36a2c20a88ec3a648f8550e2f
GO_VERSION=go1.26.11    # what upstream built v2.3.8 with
TAGS="urfave_cli_no_docs osusergo netgo no_cri no_btrfs no_devmapper no_zfs"

out=${1:?usage: build.sh OUT_DIR}
[ "$(go env GOVERSION)" = "$GO_VERSION" ] || { echo "build.sh: needs $GO_VERSION, found $(go env GOVERSION)" >&2; exit 1; }
src=$(mktemp -d); trap 'rm -rf "$src"' EXIT
git -c advice.detachedHead=false clone -q --depth 1 -b "v$CONTAINERD_VERSION" https://github.com/containerd/containerd "$src"
[ "$(git -C "$src" rev-parse HEAD)" = "$CONTAINERD_COMMIT" ] || { echo "build.sh: v$CONTAINERD_VERSION is not $CONTAINERD_COMMIT" >&2; exit 1; }
pkg=github.com/containerd/containerd/v2
mkdir -p "$out"
out=$(cd "$out" && pwd)   # the build runs in the source tree
(cd "$src" && CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -tags "$TAGS" \
  -ldflags "-s -w -X $pkg/version.Version=v$CONTAINERD_VERSION -X $pkg/version.Revision=$CONTAINERD_COMMIT -X $pkg/version.Package=$pkg" \
  -o "$out/containerd" ./cmd/containerd)
cp "$src/LICENSE" "$out/containerd.LICENSE"
cp "$src/NOTICE" "$out/containerd.NOTICE"
"$out/containerd" --version
