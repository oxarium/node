# Rust service: `cargo build --release` (musl, static), the one binary on Alpine, with the files that lie beside its code.
# Base images are pinned by digest.
ARG RUST_IMAGE=rust:1.100.1-alpine3.25@sha256:f587195ee282d37eb3c3e28484e447e299e2ff1d397b88c97aa9aa69b2f79910
ARG RUNTIME_IMAGE=alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

FROM ${RUST_IMAGE} AS build
# Libraries of the system that a crate links with, such as `libpq-dev`.
ARG SYSTEM_BUILD=""
RUN apk add --no-cache musl-dev gcc g++ make cmake perl pkgconf git protoc openssl-dev openssl-libs-static $SYSTEM_BUILD
ENV OPENSSL_STATIC=1 CARGO_NET_RETRY=5
# Crates from before the middle of 2023 call what reads and writes large files by names that musl has given up. They lead
# to the same functions, which have long been for large files too; a program that needs none of them gets none.
RUN mkdir /tmp/old && cd /tmp/old && \
    for name in creat fallocate fgetpos fopen freopen fseeko fsetpos fstat fstatat fstatfs fstatvfs ftello ftruncate getrlimit \
        lseek lstat mmap open openat posix_fadvise posix_fallocate pread preadv prlimit pwrite pwritev readdir readdir_r \
        sendfile setrlimit stat statfs statvfs tmpfile truncate; do \
        old=${name}64; [ $name != readdir_r ] || old=readdir64_r; \
        printf '.section .text.%s,"ax",@progbits\n.globl %s\n.type %s,@function\n%s: jmp %s@PLT\n' $old $old $old $old $name | \
            as -o $old.o - || exit 1; \
    done && \
    ar rcs /usr/local/lib/libold-names.a ./*.o && \
    find "$(rustc --print sysroot)" /usr/lib -name libc.a -exec ar r {} ./*.o \; && rm -rf /tmp/old
WORKDIR /src
COPY . .
# The binary, and the build command (`build` of oxarium.toml) that takes the place of cargo's.
ARG BIN=""
ARG BUILD=""
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
# Another value with every change of them: the cache does not look into a secret.
ARG BUILD_ENV_MARK=""
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if [ -n "$SYSTEM_BUILD" ]; then \
        export RUSTFLAGS="-C target-feature=-crt-static -C link-arg=/usr/local/lib/libold-names.a $RUSTFLAGS"; fi; \
    if [ -n "$BUILD" ]; then sh -c "$BUILD" || exit 1; \
    else set -- --release ${BIN:+--bin "$BIN"}; [ ! -f Cargo.lock ] || set -- "$@" --locked; cargo build "$@" || exit 1; fi; \
    made=target/release/$BIN; \
    if [ -z "$BIN" ] || [ ! -f "$made" ]; then \
        made=$(find target/release -maxdepth 1 -type f -perm -100 ! -name '*.so' ! -name '*.d'); \
        if [ "$(echo "$made" | grep -c .)" -ne 1 ]; then echo "Error: expected one binary in target/release, found: $(echo $made)"; exit 1; fi; \
    fi; \
    install -D "$made" /out/server && rm -rf target

FROM ${RUNTIME_IMAGE} AS runtime
# The same libraries, as the program needs them when it runs: it is then not one file for everything.
ARG SYSTEM=""
RUN apk add --no-cache ca-certificates tzdata ${SYSTEM:+libgcc $SYSTEM} && addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app
WORKDIR /app
COPY --from=build --chown=10001:10001 --exclude=**/*.rs /src ./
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
# Rocket listens where it is told by these two.
ENV PORT=${PORT} ROCKET_ADDRESS=0.0.0.0 ROCKET_PORT=${PORT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"$OXARIUM_START\""]
