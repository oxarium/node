# oxarium-builder: what a node agent runs as an instance of kind `build`
# (fleet-protocol.md, "Build instances"). BuildKit rootless (buildkitd,
# buildctl, rootlesskit, git) plus the entry point `oxarium-build` and the
# framework Dockerfile templates.
#
# It runs as uid 1000 without any capability and needs what BuildKit
# rootless needs: no seccomp filter, no AppArmor profile,
# `noNewPrivileges` off (setuid newuidmap). The agent's `build` profile
# gives exactly that. Everything it writes is under /workspace and
# /run/oxarium/build.
# Build with images/builder/build.sh (it compiles the binary first).
ARG BUILDKIT_IMAGE=moby/buildkit:v0.35.2-rootless@sha256:0d706fe3ed5604c894881c3c2b15a15f786f90520c3e40d3954b93c03db52585

FROM ${BUILDKIT_IMAGE}
COPY oxarium-build /usr/local/bin/oxarium-build
COPY templates/ /usr/share/oxarium-builder/templates/
COPY LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/oxarium-build/
# Registries spoken to over plain HTTP (comma separated `host[:port]`).
# Empty in a release image; a development stack names its local registry.
ARG HTTP_REGISTRIES=""
ENV OXARIUM_BUILD_HTTP_REGISTRIES=${HTTP_REGISTRIES}
# The agent mounts both; they exist so that the image also runs with plain
# volumes (tests).
USER 0:0
RUN mkdir -p /workspace /run/oxarium/build && chown 1000:1000 /workspace /run/oxarium/build && chmod 0700 /run/oxarium/build
USER 1000:1000
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/oxarium-build"]
