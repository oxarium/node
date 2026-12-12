# Stand-in for the oxarium-builder image in dev/e2e-apps.sh: it follows the
# contract between the agent and the builder (spec.json in, status.json out,
# /workspace, exit code) without building anything, so the agent's side of a
# `build` instance (profile, limits, report) is tested on real containerd.
FROM busybox:1.37.0-musl
COPY build.sh /usr/local/bin/build.sh
USER 1000:1000
ENTRYPOINT ["/bin/sh", "/usr/local/bin/build.sh"]
