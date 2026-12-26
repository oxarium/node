#!/usr/bin/env bash
# For the CI job "gVisor on a real kernel": containerd, runc, gVisor and the CNI plugins in the versions
# the self-host installer pins (read from it, checked by its sums), in DIR, and a containerd of
# their own with its own root, state and socket (DIR/containerd.sock), so the runner's Docker is
# not touched.
#
#   sudo dev/ci-gvisor-runtime.sh DIR
set -euo pipefail
dir=${1:?usage: ci-gvisor-runtime.sh DIR}
here=$(cd "$(dirname "$0")" && pwd)
installer="$here/../dist/selfhost/oxarium-install"
pin() { sed -n "s/^$1=//p" "$installer"; }
containerd_version=$(pin CONTAINERD_VERSION)
containerd_sha256=$(pin CONTAINERD_SHA256)
runc_version=$(pin RUNC_VERSION)
runc_sha256=$(pin RUNC_SHA256)
gvisor_release=$(pin GVISOR_RELEASE)
gvisor_sha512=$(pin GVISOR_SHA512)
cni_version=$(pin CNI_VERSION)
cni_sha256=$(pin CNI_SHA256)
[ -n "$containerd_version" ] && [ -n "$runc_version" ] && [ -n "$gvisor_release" ] && [ -n "$cni_version" ] ||
  { echo "no pins in $installer" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
install -d -m 0755 "$dir/bin" "$dir/cni"
curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/cni.tgz" \
  "https://github.com/containernetworking/plugins/releases/download/v$cni_version/cni-plugins-linux-amd64-v$cni_version.tgz"
echo "$cni_sha256  $tmp/cni.tgz" | sha256sum -c -
tar -C "$dir/cni" -xzf "$tmp/cni.tgz" ./bridge ./static ./loopback
curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/containerd.tgz" \
  "https://github.com/containerd/containerd/releases/download/v$containerd_version/containerd-static-$containerd_version-linux-amd64.tar.gz"
echo "$containerd_sha256  $tmp/containerd.tgz" | sha256sum -c -
tar -C "$tmp" -xzf "$tmp/containerd.tgz"
install -m 0755 "$tmp"/bin/* "$dir/bin/"
curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/runc" \
  "https://github.com/opencontainers/runc/releases/download/v$runc_version/runc.amd64"
echo "$runc_sha256  $tmp/runc" | sha256sum -c -
install -m 0755 "$tmp/runc" "$dir/bin/runc"
curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/gvisor.tar.zst" "https://storage.googleapis.com/gvisor/releases/release/$gvisor_release/x86_64/gvisor.tar.zstd"
echo "$gvisor_sha512  $tmp/gvisor.tar.zst" | sha512sum -c -
mkdir -p "$tmp/gvisor" && tar -C "$tmp/gvisor" --zstd -xf "$tmp/gvisor.tar.zst"
install -m 0755 "$tmp/gvisor/runsc" "$tmp/gvisor/containerd-shim-runsc-v1" "$dir/bin/"
# runsc starts its sentry and gofers from gvisor-bin/ next to itself.
cp -a "$tmp/gvisor/gvisor-bin" "$dir/bin/gvisor-bin"

cat > "$dir/config.toml" <<EOF
version = 3
root = "$dir/root"
state = "$dir/state"
[grpc]
  address = "$dir/containerd.sock"
EOF
# Its PATH finds the shims and runsc. The folder for what they hand over is that of the installer's unit.
install -d -m 0711 /run/containerd
XDG_RUNTIME_DIR=$(sed -n 's/^Environment=XDG_RUNTIME_DIR=//p' "$here/../dist/selfhost/containerd.service")
export XDG_RUNTIME_DIR
PATH="$dir/bin:$PATH" nohup "$dir/bin/containerd" --config "$dir/config.toml" >"$dir/containerd.log" 2>&1 &
for _ in $(seq 1 50); do
  [ -S "$dir/containerd.sock" ] && "$dir/bin/ctr" --address "$dir/containerd.sock" version >/dev/null 2>&1 && break
  sleep 0.2
done
"$dir/bin/ctr" --address "$dir/containerd.sock" version
"$dir/bin/runsc" --version | head -1
