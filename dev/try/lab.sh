#!/usr/bin/env bash
# Measurements of tests/gvisor.rs on a server with 4 GB and another kernel: lab.sh <system> <test program> <rounds> <test>...
# Wants the public repository oxarium/oxarium in ./front.
set -euo pipefail
work=$RUNNER_TEMP/vm again="" system=$1 program=$2 rounds=$3
shift 3
there() {
  ssh -i "$work/key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR debian@127.0.0.1 "$@"
}
boot() {
  env OS="$system" MEMORY_MB="$1" CPUS=2 DISK_GB=20 DISK_CACHE=none ${again:+AGAIN=1} front/tests/one-server/vm.sh "$work"
  again=yes
}
off() {
  there 'sudo poweroff' || true
  local pid
  pid=$(cat "$work/qemu.pid")
  timeout 60 bash -c "while sudo kill -0 $pid 2>/dev/null; do sleep 1; done"
}
if [ "$system" = ubuntu2404-hwe ]; then
  system=ubuntu2404
  boot 2048
  there 'sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq linux-virtual-hwe-24.04 >/dev/null'
  off
fi
boot 4096
there 'sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl zstd >/dev/null'
tar -cf - dev/ci-gvisor-runtime.sh dist/selfhost -C "$(dirname "$program")" "$(basename "$program")" | there 'mkdir lab && tar -xf - -C lab'
there 'sudo lab/dev/ci-gvisor-runtime.sh /opt/lab' </dev/null
there "uname -r; lscpu | grep 'Model name'; free -m; sudo cat /sys/kernel/mm/lru_gen/enabled; cat /proc/pressure/memory" </dev/null || true
for what in "$@"; do
  # Not in /tmp, which some of them have in memory.
  there "sudo env TMPDIR=/var/tmp OXA_TEST_CONTAINERD_SOCKET=/opt/lab/containerd.sock OXA_TEST_SHIM_DIR=/opt/lab/bin ROUNDS=$rounds" \
    "lab/$(basename "$program") --ignored --test-threads=1 --nocapture --exact $what" </dev/null
done
there "sudo dmesg | grep -i 'oom\|killed process\|out of memory' | tail -n 40" </dev/null || true
off
