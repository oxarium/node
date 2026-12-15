#!/bin/sh
# Oxarium node in docker compose: this container runs its own containerd (runc + gVisor) and the
# node agent. The agent binary is not in this image: the `agent` service puts it into the shared
# volume /opt/oxarium-agent (atomic rename). When it changes, only the agent process restarts:
# containerd and every workload keep running (as `systemctl restart oxarium-node` does).
#   - cgroup v2 nesting, containerd, then the agent, restarted after a crash or a new binary
#     (not after exit code 3: the node was revoked and fenced itself)
set -eu
log() { echo "[node] $*"; }
mkdir -p /run/containerd /var/log/oxarium-node /var/lib/oxarium-node


# cgroup v2 nesting (as kind and dind do): every process leaves the namespace's root cgroup so
# the controllers can be delegated to the workloads' cgroups.
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  mkdir -p /sys/fs/cgroup/init
  for pid in $(cat /sys/fs/cgroup/cgroup.procs); do echo "$pid" > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true; done
  sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control || true
fi
# Workloads ask for huge pages only where they madvise it (as the systemd install sets it).
[ -w /sys/kernel/mm/transparent_hugepage/enabled ] && echo madvise > /sys/kernel/mm/transparent_hugepage/enabled || true

containerd > /var/log/oxarium-node/containerd.log 2>&1 &
for _ in $(seq 1 100); do [ -S /run/containerd/containerd.sock ] && break; sleep 0.1; done
log "containerd started"

AGENT=/opt/oxarium-agent/oxarium-node
until [ -f /var/lib/oxarium-node/node.json ] && [ -x "$AGENT" ]; do log "waiting for the agent binary and the join (./oxarium setup)"; sleep 5; done
trap 'kill -TERM "$agent" 2>/dev/null; wait "$agent"; exit 0' TERM INT
while :; do
  binary=$(stat -c %i "$AGENT")
  "$AGENT" run & agent=$!
  log "agent started (inode $binary)"
  # Restart the agent alone when the agent service delivered a new binary.
  while kill -0 "$agent" 2>/dev/null; do
    if [ "$(stat -c %i "$AGENT" 2>/dev/null)" != "$binary" ]; then
      log "new agent binary: restarting the agent (workloads keep running)"
      kill -TERM "$agent"; break
    fi
    sleep 2
  done
  set +e; wait "$agent"; code=$?; set -e
  [ "$(stat -c %i "$AGENT" 2>/dev/null)" != "$binary" ] && continue
  [ "$code" -eq 3 ] && { log "node revoked (exit 3); not restarting"; exec sleep infinity; }
  log "agent exited with $code; restarting in 1 s"; sleep 1
done
