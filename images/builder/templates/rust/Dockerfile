# Rust service: `cargo build --release` (musl, static), the one binary on Alpine.
# Base images are pinned by digest.
ARG RUST_IMAGE=rust:1.100.1-alpine3.25@sha256:f587195ee282d37eb3c3e28484e447e299e2ff1d397b88c97aa9aa69b2f79910
ARG RUNTIME_IMAGE=alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

FROM ${RUST_IMAGE} AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if [ -f Cargo.lock ]; then cargo build --release --locked; else cargo build --release; fi && \
    set -- $(find target/release -maxdepth 1 -type f -perm -100 ! -name '*.so' ! -name '*.d') && \
    if [ "$#" -ne 1 ]; then echo "oxarium: expected one binary in target/release, found $#" >&2; exit 1; fi && \
    install -D "$1" /out/server

FROM ${RUNTIME_IMAGE} AS runtime
RUN addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app
WORKDIR /app
COPY --from=build /out/server /app/server
# The port the service listens on and its start command (`start` of
# oxarium.toml, else what detection found). It must listen on $PORT. The
# command is read by the shell at start, so quotes and $PORT in it work.
ARG PORT=8080
ARG START
ENV PORT=${PORT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"exec $OXARIUM_START\""]
