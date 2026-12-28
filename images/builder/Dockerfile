# oxarium-builder: what a node agent runs as an instance of kind `build`
# (fleet-protocol.md, "Build instances"). BuildKit (buildkitd, buildctl and
# their runc, which `oxarium-runc` calls), git and an SSH client, plus the entry
# point `oxarium-build` and the framework Dockerfile templates.
#
# It is the root of a gVisor sandbox of its own, and its workspace is a file
# system of that sandbox: the agent's `build` profile gives exactly that. It is
# not made for a container without a sandbox. Everything it writes is under
# /workspace and /run/oxarium/build.
# Build with images/builder/build.sh (it compiles the binary first).
ARG BUILDKIT_IMAGE=moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c

# Without what no build uses here, which is a third of it: emulators of other
# processors, networks for steps, a server for SSH.
FROM ${BUILDKIT_IMAGE} AS buildkit
RUN rm -rf /usr/bin/buildkit-qemu-* /usr/bin/buildkit-cni-* /usr/bin/buildctl-daemonless.sh \
      /usr/sbin/sshd /usr/lib/ssh/sshd-* /usr/lib/ssh/sftp-server /etc/ssh/moduli \
  && mkdir -p -m 0700 /workspace /run/oxarium/build

FROM scratch
COPY --from=buildkit / /
COPY oxarium-build oxarium-runc /usr/local/bin/
COPY templates/ /usr/share/oxarium-builder/templates/
COPY LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/oxarium-build/
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Registries spoken to over plain HTTP (comma separated `host[:port]`).
# Empty in a release image; a development stack names its local registry.
ARG HTTP_REGISTRIES=""
ENV OXARIUM_BUILD_HTTP_REGISTRIES=${HTTP_REGISTRIES}
USER 0:0
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/oxarium-build"]
