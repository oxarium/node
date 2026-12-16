#!/usr/bin/env bash
# Builds the oxarium-static image: a static (musl) build of the server in
# images/static/ on an empty root filesystem.
#   images/static/build.sh [registry]
# Without a registry the image is only built (oxarium-static:<tag>); with
# one it is pushed as <registry>/oxarium/static:<tag> and the pushed
# reference with its digest is printed (what `static_base` carries).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
REGISTRY="${1:-}"
TAG="1"
LOCAL="oxarium-static:$TAG"
target=x86_64-unknown-linux-musl
context="$(mktemp -d)"
trap 'rm -rf "$context"' EXIT

if rustup target list --installed 2>/dev/null | grep -qx "$target"; then
  (cd "$root" && cargo build --locked --release --target "$target" -p oxarium-static >&2)
  cp "${CARGO_TARGET_DIR:-$root/target}/$target/release/oxarium-static" "$context/"
else
  docker run --rm -v "$root:/src:ro" -v oxarium-nodes-build-target:/target -v oxarium-nodes-build-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target -w /src rust:1.100.1-alpine \
    sh -c "apk add --no-cache musl-dev >/dev/null && cargo build --locked --release -p oxarium-static" >&2
  docker run --rm -v oxarium-nodes-build-target:/target -v "$context:/out" rust:1.100.1-alpine \
    sh -c "cp /target/release/oxarium-static /out/ && chown $(id -u):$(id -g) /out/oxarium-static"
fi
cp -r "$here/srv" "$here/Dockerfile" "$context/"
cp "$root/LICENSE" "$root/THIRD-PARTY-NOTICES.md" "$context/"
docker build -q --pull=false -t "$LOCAL" "$context" >/dev/null

if [ -z "$REGISTRY" ]; then
  echo "$LOCAL"
  exit 0
fi
docker tag "$LOCAL" "$REGISTRY/oxarium/static:$TAG"
docker push -q "$REGISTRY/oxarium/static:$TAG" >/dev/null
digest="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REGISTRY/oxarium/static:$TAG" | grep -F "$REGISTRY/oxarium/static@" | sed -n 's/.*@//p' | head -n1)"
echo "oxarium/static:$TAG@$digest"
