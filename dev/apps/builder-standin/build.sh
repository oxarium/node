#!/bin/sh
# What it does is chosen by build_env.E2E_MODE of the spec:
#   ok       reports a pushed service and exits 0
#   fail     reports detection_failed and exits 2
#   oom      allocates memory until the cgroup limit
#   timeout  never finishes
#   disk     fills the workspace
# It prints facts about its own confinement (never a secret field).
set -u
dir=/run/oxarium/build
spec="$dir/spec.json"
status() { printf '%s' "$1" >"$dir/.status.tmp" && mv "$dir/.status.tmp" "$dir/status.json"; }
mode=$(sed -n 's/.*"E2E_MODE":"\([a-z]*\)".*/\1/p' "$spec")
echo "builder: mode ${mode:-none} uid $(id -u) gid $(id -g)"
echo "spec: mode $(stat -c %a "$spec") owner $(stat -c %u "$spec") token $(grep -c '"token"' "$spec")"
echo "caps: $(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status) bounding $(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status) seccomp $(sed -n 's/^Seccomp:[[:space:]]*//p' /proc/self/status)"
echo "userns: $(unshare -U sh -c 'echo allowed' 2>&1 | head -n1)"
cg=/sys/fs/cgroup
echo "cgroup: memory.max $(cat $cg/memory.max) swap.max $(cat $cg/memory.swap.max) oom.group $(cat $cg/memory.oom.group) pids.max $(cat $cg/pids.max) cpu.max $(cat $cg/cpu.max) cpu.weight $(cat $cg/cpu.weight) io.weight $(cat $cg/io.weight 2>/dev/null | tr '\n' ' ')"
echo "workspace: $(touch /workspace/probe 2>&1 && echo writable) exec $(cp /bin/busybox /workspace/bb && /workspace/bb true && echo allowed)"
status '{"phase":"fetching","current_service":null,"services":[],"failure":null,"failure_detail":null}'
sleep 1
status '{"phase":"building","current_service":"web","services":[],"failure":null,"failure_detail":null}'
case "$mode" in
  ok)
    # The test looks at the running build, then lets it finish.
    i=0
    while [ ! -e /workspace/go ] && [ "$i" -lt 120 ]; do sleep 1; i=$((i + 1)); done
    digest=$(sha256sum "$spec" | cut -d' ' -f1)
    status "{\"phase\":\"done\",\"current_service\":null,\"failure\":null,\"failure_detail\":null,\"services\":[{\"name\":\"web\",\"state\":\"succeeded\",\"builder\":\"static\",\"runtime\":\"static\",\"digest\":\"sha256:$digest\",\"image_bytes\":4242,\"start\":null,\"duration_ms\":6000}]}"
    echo "builder: done"
    exit 0
    ;;
  fail)
    status '{"phase":"detecting","current_service":"web","services":[],"failure":"detection_failed","failure_detail":"no known framework in the service root"}'
    echo "builder: detection failed" >&2
    exit 2
    ;;
  oom)
    echo "builder: allocating"
    sleep 600 &
    tail /dev/zero
    echo "builder: survived the allocation"
    exit 3
    ;;
  timeout)
    sleep 3600
    ;;
  disk)
    dd if=/dev/zero of=/workspace/big bs=1M count=80 2>/dev/null
    echo "builder: wrote 80 MiB"
    sleep 3600
    ;;
  *)
    status '{"phase":"detecting","current_service":null,"services":[],"failure":"config_invalid","failure_detail":"E2E_MODE is missing"}'
    exit 1
    ;;
esac
