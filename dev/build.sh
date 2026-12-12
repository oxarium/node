#!/usr/bin/env bash
# Builds static (musl) binaries of oxarium-node, oxarium-fakecp and
# oxarium-static into dev/.bin and the two dev images. Uses the host
# toolchain when the musl target is installed, otherwise builds inside
# rust:1.100.1-alpine.
#   IMAGE_PREFIX=<name>   tag the images <name>/node:dev and <name>/fakecp:dev
#                         (default oxarium-nodes)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
target=x86_64-unknown-linux-musl
prefix="${IMAGE_PREFIX:-oxarium-nodes}"
mkdir -p "$here/.bin"

if rustup target list --installed 2>/dev/null | grep -qx "$target"; then
  # ring's C/asm only needs a C compiler; musl-gcc is used when present.
  if ! command -v musl-gcc >/dev/null && ! command -v x86_64-linux-musl-gcc >/dev/null; then
    export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-gcc}"
  fi
  (cd "$root" && cargo build --locked --release --target "$target" -p oxarium-node -p oxarium-fakecp -p oxarium-static --bins)
  for bin in oxarium-node oxarium-fakecp oxarium-static; do cp "${CARGO_TARGET_DIR:-$root/target}/$target/release/$bin" "$here/.bin/"; done
else
  docker run --rm -v "$root:/src:ro" -v oxarium-nodes-build-target:/target -v oxarium-nodes-build-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target -w /src rust:1.100.1-alpine \
    sh -c "apk add --no-cache musl-dev >/dev/null && cargo build --locked --release -p oxarium-node -p oxarium-fakecp -p oxarium-static --bins"
  docker run --rm -v oxarium-nodes-build-target:/target -v "$here/.bin:/out" rust:1.100.1-alpine \
    sh -c "cp /target/release/oxarium-node /target/release/oxarium-fakecp /target/release/oxarium-static /out/ && chown $(id -u):$(id -g) /out/*"
fi

docker build -q -f "$here/node/Dockerfile" -t "$prefix/node:dev" "$root" >/dev/null
docker build -q -f "$here/fakecp/Dockerfile" -t "$prefix/fakecp:dev" "$root" >/dev/null
ls -l "$here/.bin"
