# Test app of dev/e2e-apps.sh: the static server (a small HTTP server that
# ends at once on SIGTERM) on busybox, whose shell and tools the crash,
# one-off and cron instances use. USER_ID=0 builds the router stand-in,
# which binds port 80 in the edge node's network.
FROM busybox:1.37.0-musl
ARG USER_ID=65532
COPY oxarium-static /usr/local/bin/oxarium-static
COPY srv/ /srv/
USER ${USER_ID}:${USER_ID}
ENV PORT=8080
ENTRYPOINT ["/usr/local/bin/oxarium-static"]
