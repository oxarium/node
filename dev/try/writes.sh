#!/usr/bin/env bash
# writes.py on a server of each size: writes.sh <system>. Wants the public repository oxarium/oxarium in ./front.
set -euo pipefail
work=$RUNNER_TEMP/vm again="" system=$1
vm=front/tests/one-server/vm.sh
there() {
  ssh -i "$work/key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR debian@127.0.0.1 "$@"
}
boot() {
  env OS="$system" MEMORY_MB="$1" CPUS=2 DISK_GB=20 DISK_CACHE=none ${again:+AGAIN=1} "$vm" "$work"
  again=yes
}
off() {
  there 'sudo poweroff' || true
  local pid
  pid=$(cat "$work/qemu.pid")
  timeout 60 bash -c "while sudo kill -0 $pid 2>/dev/null; do sleep 1; done"
}
# An image that the script does not know takes the place of one that it knows.
image() { # <its place> <name> <address> <checksum>
  python3 - "$vm" "$@" <<'PY'
import re, sys
path, place, name, address, checksum = sys.argv[1:]
text = open(path).read()
part = re.search(rf"^  {place}\)\n.*?^    ;;\n", text, re.M | re.S).group(0)
new = re.sub(r"IMAGE=\S+", f"IMAGE={name}", part, count=1)
new = re.sub(r"URL=\S+", f"URL={address}/{name}", new, count=1)
new = re.sub(r"CHECKSUM=\S+", f"CHECKSUM={checksum}", new, count=1)
open(path, "w").write(text.replace(part, new))
PY
  system=$1
}
case $1 in
  ubuntu2604)
    image ubuntu2404 ubuntu-26.04-server-cloudimg-amd64.img https://cloud-images.ubuntu.com/releases/resolute/release-20261212 \
      3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0 ;;
  debian13-backports)
    image debian13 debian-13-backports-genericcloud-amd64-20261217-2695.qcow2 \
      https://cloud.debian.org/images/cloud/trixie-backports/20261217-2695 \
      e94b3f3811c0486dd1506c7b8e779b8fe05e25c4df17076e74a4c42337856cb29502bc0f0541d7bcbb06c6c85a153512252ed81cd086609b83a1110f634af8ac ;;
  ubuntu2404-hwe)
    system=ubuntu2404
    boot 2048
    there 'sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq linux-virtual-hwe-24.04 >/dev/null'
    off ;;
esac
for memory in 1024 2048 4096 8192; do
  boot $memory
  there 'uname -r; sudo sysctl vm.dirty_ratio vm.dirty_background_ratio; sudo cat /sys/kernel/mm/lru_gen/enabled' || true
  there 'sudo python3 - 5' < dev/try/writes.py
  # The same with the kernel's older page lists.
  if there 'echo n | sudo tee /sys/kernel/mm/lru_gen/enabled'; then
    there 'sudo python3 - 5 today' < dev/try/writes.py
  fi
  off
done
