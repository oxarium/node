#!/bin/sh
# Entry point of a dev "server" container: prepares cgroup v2 nesting,
# starts containerd, joins the control plane when a token is given and
# supervises `oxarium-node run` (restarted after a crash or a kill, but not
# after exit code 3: the node was revoked and fenced itself).
set -eu

log() { echo "[entrypoint] $*"; }

# cgroup v2 nesting (as kind/dind do): move every process out of the root
# cgroup of the namespace so controllers can be delegated to children.
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  mkdir -p /sys/fs/cgroup/init
  for pid in $(cat /sys/fs/cgroup/cgroup.procs); do
    echo "$pid" > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
  done
  sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control || true
fi

mkdir -p /run/containerd /var/log/oxarium-node /var/lib/oxarium-node
containerd > /var/log/containerd.log 2>&1 &
for _ in $(seq 1 50); do
  [ -S /run/containerd/containerd.sock ] && break
  sleep 0.2
done
log "containerd started"

if [ ! -f /var/lib/oxarium-node/node.json ] && [ -n "${OXARIUM_NODE_JOIN_TOKEN:-}" ]; then
  log "joining ${OXARIUM_NODE_SERVER}"
  oxarium-node join --server "${OXARIUM_NODE_SERVER}" --ca-pin "${OXARIUM_NODE_CA_PIN}" \
    --advertise-address "$(hostname -i | awk '{print $1}')" --label "dev=true" || log "join failed"
fi

while [ ! -f /var/lib/oxarium-node/node.json ]; do
  sleep 1
done

while true; do
  set +e
  oxarium-node run
  code=$?
  set -e
  if [ "$code" -eq 3 ]; then
    log "oxarium-node exited with code 3 (node revoked, fenced); not restarting"
    break
  fi
  log "oxarium-node exited with code $code; restarting in 1s"
  sleep 1
done
exec sleep infinity
