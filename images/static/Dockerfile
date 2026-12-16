# oxarium-static: the base image of static services. One static binary on
# an empty root filesystem; a service image adds its files under /srv:
#
#   FROM <static_base>
#   COPY dist/ /srv/
#
# The server runs as an unprivileged user (65532), writes nothing (the root
# filesystem can be read-only) and listens on $PORT (default 8080).
# Build with images/static/build.sh (it compiles the binary first).
FROM scratch
COPY oxarium-static /oxarium-static
COPY LICENSE THIRD-PARTY-NOTICES.md /
# The directory exists (and holds a placeholder page) also in the base.
COPY srv/ /srv/
USER 65532:65532
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/oxarium-static"]
