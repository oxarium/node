# Go service: a static binary of the project's program on Alpine, with the files that lie beside its code.
# Base images are pinned by digest.
ARG GO_IMAGE=golang:1.27-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa
ARG RUNTIME_IMAGE=alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

FROM ${GO_IMAGE} AS build
# `1`: a module is partly written in C.
ARG CGO=0
RUN apk add --no-cache git $([ "$CGO" = 0 ] || echo gcc musl-dev)
WORKDIR /src
# A newer Go than this one is fetched when go.mod asks for it.
ENV CGO_ENABLED=${CGO} GOFLAGS=-buildvcs=false GOTOOLCHAIN=auto
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
# The program (`./cmd/server`), and the build command (`build` of oxarium.toml) that takes its place:
# it leaves a file `server` in the project's folder, or `start` names what it leaves.
ARG PACKAGE=.
ARG BUILD=""
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
# Another value with every change of them: the cache does not look into a secret.
ARG BUILD_ENV_MARK=""
# A server with 2 GB gives a build 784 MiB. The compiler takes half of that for one large package, and cleans up late.
# Gin brings one that needs more than there is, unless the compiler leaves out what only makes MessagePack faster.
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/build-program
#!/bin/sh
if [ -f /run/oxarium/build.env ]; then set -a; . /run/oxarium/build.env; set +a; fi
mkdir /out
compile() {
    if [ -n "$BUILD" ]; then sh -c "$BUILD" && { [ ! -f server ] || mv server /out/server; }
    elif [ "$CGO" = 0 ]; then go build -trimpath -ldflags="-s -w" -o /out/server "$PACKAGE"
    else go build -trimpath -ldflags='-s -w -linkmode external -extldflags "-static"' -o /out/server "$PACKAGE"; fi
}
one_by_one() {
    export GOGC="${GOGC:-30}"
    case $GOFLAGS in *-tags*) ;; *) GOFLAGS="$GOFLAGS -tags=codec.notmono,codec.notfastpath" ;; esac
    export GOFLAGS="$GOFLAGS -p=1"
}
memory=$(awk '/^MemTotal/ {print int($2 / 1024)}' /proc/meminfo)
if [ "$memory" -le 1400 ]; then
    echo "$memory MiB of memory for this build: packages are compiled one by one"
    one_by_one
    compile
    exit
fi
{ compile 2>&1; echo $? >/tmp/ended; } | tee /tmp/said
if [ "$(cat /tmp/ended)" != 0 ] && grep -q 'signal: killed' /tmp/said; then
    echo "The compiler needed more memory than this build has: once more, packages one by one."
    one_by_one
    compile
    exit
fi
exit "$(cat /tmp/ended)"
SCRIPT
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env build-program

FROM ${RUNTIME_IMAGE} AS runtime
RUN apk add --no-cache tzdata && addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app
WORKDIR /app
COPY --from=build --chown=10001:10001 --exclude=**/*.go --exclude=vendor /src ./
COPY --from=build /out/ /usr/local/bin/
# What the code keeps in files beside itself (`KEPT`) lies in /data instead, where a disk can be: `ROOM` is the command
# that puts a link in the place of each.
ARG KEPT=""
ARG ROOM=""
RUN chown 10001:10001 /app && { [ -z "$ROOM" ] || sh -ec "$ROOM" room .; }
# The port the service listens on and its start command (`start` of
# oxarium.toml, else what detection found). It must listen on $PORT. The
# command is read by the shell at start, so quotes and $PORT in it work.
ARG PORT=8080
ARG START
ENV PORT=${PORT} GIN_MODE=release OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"$OXARIUM_START\""]
