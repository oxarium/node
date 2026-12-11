#!/usr/bin/env bash
# Builds static (musl) binaries of paas-node and paas-fakecp into dev/.bin
# and the two dev images. Uses the host toolchain when the musl target is
# installed, otherwise builds inside rust:1.100.1-alpine.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
target=x86_64-unknown-linux-musl
mkdir -p "$here/.bin"

if rustup target list --installed 2>/dev/null | grep -qx "$target"; then
  # ring's C/asm only needs a C compiler; musl-gcc is used when present.
  if ! command -v musl-gcc >/dev/null && ! command -v x86_64-linux-musl-gcc >/dev/null; then
    export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-gcc}"
  fi
  (cd "$root" && cargo build --locked --release --target "$target" -p paas-node -p paas-fakecp --bins)
  cp "$root/target/$target/release/paas-node" "$root/target/$target/release/paas-fakecp" "$here/.bin/"
else
  docker run --rm -v "$root:/src:ro" -v paas-nodes-build-target:/target -v paas-nodes-build-cargo:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target -w /src rust:1.100.1-alpine \
    sh -c "apk add --no-cache musl-dev >/dev/null && cargo build --locked --release -p paas-node -p paas-fakecp --bins"
  docker run --rm -v paas-nodes-build-target:/target -v "$here/.bin:/out" rust:1.100.1-alpine \
    sh -c "cp /target/release/paas-node /target/release/paas-fakecp /out/ && chown $(id -u):$(id -g) /out/*"
fi

docker build -q -f "$here/node/Dockerfile" -t paas-nodes/node:dev "$root" >/dev/null
docker build -q -f "$here/fakecp/Dockerfile" -t paas-nodes/fakecp:dev "$root" >/dev/null
ls -l "$here/.bin"
