# syntax=docker/dockerfile:1.7
# oxarium-postgres:18 - the image of `postgres` instances run by oxarium-node.
#
# Everything is pinned: the base image by digest, Debian packages by
# version, WAL-G by sha256. Rebuild to pick up security fixes (see
# SECURITY.md); bump the tag suffix (-N) on every rebuild.
FROM postgres:18-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328

ARG PGVECTOR_VERSION=1.0.0-1.pgdg13+1
ARG JQ_VERSION=1.7.1-6+deb13u4
# WAL-G verifies HTTPS storage (Cloudflare R2) against the system roots.
ARG CA_CERTIFICATES_VERSION=20250419+deb13u1
# Debian security updates the base digest predates (DSA-6693-1 glibc,
# DSA-6682-1 openssl, DSA-6657-1 libzstd, DSA-6661-1 shadow): upgraded in
# place until upstream rebuilds postgres:18-trixie (SECURITY.md).
ARG GLIBC_VERSION=2.41-12+deb13u6
ARG OPENSSL_VERSION=3.5.10-1~deb13u1
ARG ZSTD_VERSION=1.5.7+dfsg-1+deb13u1
ARG SHADOW_VERSION=1:4.17.5-0+deb13u1
ARG WALG_VERSION=v3.0.10
ARG WALG_SHA256=481204eec9ca4418be345eea39da8dc6ff9cbcb16c7c259294b50477dc62f377

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        "postgresql-18-pgvector=${PGVECTOR_VERSION}" \
        "jq=${JQ_VERSION}" \
        "ca-certificates=${CA_CERTIFICATES_VERSION}" \
        "libc6=${GLIBC_VERSION}" "libc-bin=${GLIBC_VERSION}" "libc-l10n=${GLIBC_VERSION}" "locales=${GLIBC_VERSION}" \
        "libssl3t64=${OPENSSL_VERSION}" "openssl=${OPENSSL_VERSION}" "openssl-provider-legacy=${OPENSSL_VERSION}" \
        "libzstd1=${ZSTD_VERSION}" "zstd=${ZSTD_VERSION}" \
        "login.defs=${SHADOW_VERSION}" "passwd=${SHADOW_VERSION}"; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*; \
    # Root-to-postgres switching is not needed (the container starts as
    # postgres): drop gosu, a static Go binary that is only attack surface.
    rm -f /usr/local/bin/gosu; \
    install -d -m 0755 /usr/local/share/oxarium /usr/local/share/oxarium/apps/extension; \
    # Only the extensions of the contract can be created: tenants with
    # CREATE on their database could otherwise add other trusted ones.
    # The others that Postgres trusts a database's owner with are put aside:
    # apps written for any Postgres create them, and only an instance for
    # apps looks there (extension_control_path, set by the agent).
    cd /usr/share/postgresql/18/extension; \
    for f in *.control; do \
        name="${f%.control}"; \
        case "$name" in \
            plpgsql|vector|pg_stat_statements|pgcrypto|citext|pg_trgm) ;; \
            btree_gin|btree_gist|cube|dict_int|fuzzystrmatch|hstore|intarray|isn|lo|ltree|seg|tablefunc|tcn|tsm_system_rows|tsm_system_time|unaccent|uuid-ossp) \
                grep -qx 'trusted = true' "$f"; \
                mv "$f" /usr/local/share/oxarium/apps/extension/; \
                ln -s "$PWD/$name"--*.sql /usr/local/share/oxarium/apps/extension/ ;; \
            *) rm -f "$f" ;; \
        esac; \
    done; \
    [ "$(ls /usr/local/share/oxarium/apps/extension/*.control | wc -l)" = 17 ]

ADD --checksum=sha256:${WALG_SHA256} --chmod=0755 \
    https://github.com/wal-g/wal-g/releases/download/${WALG_VERSION}/wal-g-pg-24.04-amd64 /usr/local/bin/wal-g
COPY --chmod=0755 oxarium-pg-entry /usr/local/bin/oxarium-pg-entry
COPY --chmod=0644 postgresql.base.conf /usr/local/share/oxarium/postgresql.base.conf

LABEL org.opencontainers.image.title="oxarium-postgres" \
      org.opencontainers.image.description="PostgreSQL 18 with WAL-G and pgvector for oxarium managed databases" \
      org.opencontainers.image.licenses="PostgreSQL AND Apache-2.0"

USER postgres
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/oxarium-pg-entry"]
