# Bun service: install by bun.lock, run on the same Alpine-based bun image.
# Base images are pinned by digest.
ARG BUN_IMAGE=oven/bun:1.3-alpine@sha256:5acc90a93e91ff07bf72aa90a7c9f0fa189765aec90b47bdbf2152d2196383c0

FROM ${BUN_IMAGE} AS build
WORKDIR /app
COPY package.json bun.lock* bun.lockb* bunfig.toml* ./
RUN bun install --frozen-lockfile
COPY . .
# Build command (`build` of oxarium.toml); default: the package's build script, if any.
ARG BUILD=""
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if [ -n "$BUILD" ]; then sh -c "$BUILD"; else bun run --if-present build; fi

FROM ${BUN_IMAGE} AS runtime
WORKDIR /app
ENV NODE_ENV=production PATH=/app/node_modules/.bin:$PATH
COPY --from=build /app ./
# The port the service listens on and its start command (`start` of
# oxarium.toml, else what detection found). It must listen on $PORT. The
# command is read by the shell at start, so quotes and $PORT in it work.
ARG PORT=8080
ARG START
ENV PORT=${PORT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"exec $OXARIUM_START\""]
