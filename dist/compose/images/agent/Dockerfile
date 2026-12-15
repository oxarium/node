# The node agent for docker compose: delivers its binary into the volume the node container runs
# it from (atomic rename), then idles. A new image = a new agent; the node's workloads stay.
FROM busybox:1.37-musl
# Context: a directory holding the CI-built static oxarium-node (release.yml).
COPY oxarium-node /oxarium-node
CMD ["sh", "-c", "cp /oxarium-node /opt/oxarium-agent/.oxarium-node.new && mv -f /opt/oxarium-agent/.oxarium-node.new /opt/oxarium-agent/oxarium-node && echo 'agent binary delivered' && exec sleep 2147483647"]
