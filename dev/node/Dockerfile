# Dev "server" image: Debian trixie + containerd 2.x + runc + CNI plugins +
# WireGuard tools + nftables (+ gVisor), running oxarium-node. Every download
# is pinned to a version with all known CVEs fixed and verified by checksum
# (see SECURITY.md for the CVE table).
# containerd daemon without the plugins the agent never uses (dist/containerd/build.sh).
FROM golang:1.26.11-trixie@sha256:9d04cecbc3a5e9781700b86e19d52cb120f13a4bd201f5efb35de29e4c25ba1d AS containerd
COPY dist/containerd/build.sh /build.sh
RUN /build.sh /out

FROM debian:trixie-slim

ARG NFTABLES_VERSION=1.1.3-1
ARG IPROUTE2_VERSION=6.15.0-1
ARG WIREGUARD_TOOLS_VERSION=1.0.20210914-3
# psql and openssl are test tooling for dev/e2e-postgres.sh.
ARG PSQL_VERSION=17.12-0+deb13u1
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl zstd procps kmod iputils-ping openssl \
      nftables=${NFTABLES_VERSION} iproute2=${IPROUTE2_VERSION} wireguard-tools=${WIREGUARD_TOOLS_VERSION} \
      postgresql-client-17=${PSQL_VERSION} \
 && rm -rf /var/lib/apt/lists/*

# containerd 2.3 LTS, static build (includes ctr and the runc v2 shim).
ARG CONTAINERD_VERSION=2.3.8
ARG CONTAINERD_SHA256=d48f59cc73527a4f3f212e24004ff31e6819515ee0e96f289a3fbd7201c4fda6
RUN curl -fsSL -o /tmp/containerd.tgz \
      "https://github.com/containerd/containerd/releases/download/v${CONTAINERD_VERSION}/containerd-static-${CONTAINERD_VERSION}-linux-amd64.tar.gz" \
 && echo "${CONTAINERD_SHA256}  /tmp/containerd.tgz" | sha256sum -c - \
 && tar -C /usr/local -xzf /tmp/containerd.tgz \
 && rm /tmp/containerd.tgz

# The daemon built above replaces upstream's (ctr and the runc shim stay upstream's).
COPY --from=containerd /out/containerd /usr/local/bin/containerd
COPY --from=containerd /out/containerd.LICENSE /out/containerd.NOTICE /usr/local/share/doc/containerd/

ARG RUNC_VERSION=1.6.0
ARG RUNC_SHA256=84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4
RUN curl -fsSL -o /usr/local/sbin/runc \
      "https://github.com/opencontainers/runc/releases/download/v${RUNC_VERSION}/runc.amd64" \
 && echo "${RUNC_SHA256}  /usr/local/sbin/runc" | sha256sum -c - \
 && chmod 0755 /usr/local/sbin/runc

# Only the plugins the agent uses.
ARG CNI_VERSION=1.10.0
ARG CNI_SHA256=ce8603d6a1bd448efba5bd6dc44f38dce349f821aa57e1bb354b52628ebf1853
RUN mkdir -p /opt/cni/bin \
 && curl -fsSL -o /tmp/cni.tgz \
      "https://github.com/containernetworking/plugins/releases/download/v${CNI_VERSION}/cni-plugins-linux-amd64-v${CNI_VERSION}.tgz" \
 && echo "${CNI_SHA256}  /tmp/cni.tgz" | sha256sum -c - \
 && tar -C /opt/cni/bin -xzf /tmp/cni.tgz ./bridge ./static ./loopback \
 && rm /tmp/cni.tgz

# gVisor (optional): runsc + containerd-shim-runsc-v1.
ARG WITH_GVISOR=1
ARG GVISOR_RELEASE=20261207.3
ARG GVISOR_SHA512=0cc9a088a613570655f801da5c6ca259d3c9581fa58bc2c52d50e058e5f50807e00a3ba3e5bdd9337e988363e569c8fe042256f220160c3d5a6bb81fd50a6f93
RUN if [ "${WITH_GVISOR}" = "1" ]; then \
      curl -fsSL -o /tmp/gvisor.tar.zst \
        "https://storage.googleapis.com/gvisor/releases/release/${GVISOR_RELEASE}/x86_64/gvisor.tar.zstd" \
   && echo "${GVISOR_SHA512}  /tmp/gvisor.tar.zst" | sha512sum -c - \
   && mkdir -p /tmp/gvisor && tar -C /tmp/gvisor --zstd -xf /tmp/gvisor.tar.zst \
   && cp -a /tmp/gvisor/. /usr/local/bin/ \
   && rm -rf /tmp/gvisor /tmp/gvisor.tar.zst; \
    fi

COPY dev/node/containerd.toml /etc/containerd/config.toml
COPY dev/node/entrypoint.sh /usr/local/bin/oxarium-dev-entrypoint
COPY dev/.bin/oxarium-node /usr/local/bin/oxarium-node
RUN chmod 0755 /usr/local/bin/oxarium-dev-entrypoint /usr/local/bin/oxarium-node \
 && mkdir -p /etc/oxarium-node

ENTRYPOINT ["/usr/local/bin/oxarium-dev-entrypoint"]
