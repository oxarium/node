#!/usr/bin/env bash
# writes.py on a server of each size: writes.sh <system>. Wants the public repository oxarium/oxarium in ./front.
set -euo pipefail
work=$RUNNER_TEMP/vm again=""
there() {
  ssh -i "$work/key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR debian@127.0.0.1 "$@"
}
for memory in 1024 2048 4096 8192; do
  env OS="$1" MEMORY_MB=$memory CPUS=2 DISK_GB=20 DISK_CACHE=none ${again:+AGAIN=1} front/tests/one-server/vm.sh "$work"
  again=yes
  there 'sysctl vm.dirty_ratio vm.dirty_background_ratio; cat /sys/kernel/mm/lru_gen/enabled' || true
  there 'sudo python3 - 5' < dev/try/writes.py
  there 'sudo poweroff' || true
  pid=$(cat "$work/qemu.pid")
  timeout 60 bash -c "while sudo kill -0 $pid 2>/dev/null; do sleep 1; done"
done
