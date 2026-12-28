#!/usr/bin/env bash
# Builds the oxarium-builder image: a static (musl) build of the entry point
# in builder/ and the templates of images/builder/templates, on BuildKit.
#   images/builder/build.sh [registry]
# Without a registry the image is only built (oxarium-builder:<tag>); with
# one it is pushed as <registry>/oxarium-builder:<tag> and the pushed
# reference with its digest is printed (what `image` of a build spec carries).
#   BUILDER_LOCAL_IMAGE=name:tag   local name of the image (default oxarium-builder:1)
#   HTTP_REGISTRIES=regauth:5000  registries the builder reaches over plain
#                                 HTTP (development only; empty by default)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
REGISTRY="${1:-}"
TAG="1"
LOCAL="${BUILDER_LOCAL_IMAGE:-oxarium-builder:$TAG}"
target=x86_64-unknown-linux-musl
context="$(mktemp -d)"
trap 'rm -rf "$context"' EXIT

if rustup target list --installed 2>/dev/null | grep -qx "$target"; then
  # ring's C/asm only needs a C compiler; musl-gcc is used when present.
  if ! command -v musl-gcc >/dev/null && ! command -v x86_64-linux-musl-gcc >/dev/null; then
    export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-gcc}"
  fi
  (cd "$root" && cargo build --locked --release --target "$target" -p oxarium-build >&2)
  cp "${CARGO_TARGET_DIR:-$root/target}/$target/release/oxarium-build" "$context/"
else
  docker run --rm -v "$root:/src:ro" -v oxarium-nodes-build-target:/target -v oxarium-nodes-build-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target -w /src rust:1.100.1-alpine \
    sh -c "apk add --no-cache musl-dev >/dev/null && cargo build --locked --release -p oxarium-build" >&2
  docker run --rm -v oxarium-nodes-build-target:/target -v "$context:/out" rust:1.100.1-alpine \
    sh -c "cp /target/release/oxarium-build /out/ && chown $(id -u):$(id -g) /out/oxarium-build"
fi
cp -r "$here/templates" "$here/Dockerfile" "$here/oxarium-runc" "$context/"
cp "$root/LICENSE" "$root/THIRD-PARTY-NOTICES.md" "$context/"
docker build -q --pull=false --build-arg HTTP_REGISTRIES="${HTTP_REGISTRIES:-}" -t "$LOCAL" "$context" >/dev/null

if [ -z "$REGISTRY" ]; then
  echo "$LOCAL"
  exit 0
fi
docker tag "$LOCAL" "$REGISTRY/oxarium-builder:$TAG"
docker push -q "$REGISTRY/oxarium-builder:$TAG" >/dev/null
digest="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REGISTRY/oxarium-builder:$TAG" | grep -F "$REGISTRY/oxarium-builder@" | sed -n 's/.*@//p' | head -n1)"
echo "oxarium-builder:$TAG@$digest"
