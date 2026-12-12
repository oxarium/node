# Vite (static output): build with Node, serve the files with the platform's
# static server (`static_base` of the build spec). Base images are pinned by digest.
ARG NODE_IMAGE=node:24.24.0-alpine3.25@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
ARG STATIC_BASE

FROM ${NODE_IMAGE} AS build
WORKDIR /app
# The package manager follows the lockfile.
COPY package.json package-lock.json* npm-shrinkwrap.json* pnpm-lock.yaml* pnpm-workspace.yaml* yarn.lock* .npmrc* .yarnrc* ./
RUN if [ -f pnpm-lock.yaml ]; then corepack enable pnpm && pnpm install --frozen-lockfile; \
    elif [ -f yarn.lock ]; then corepack enable yarn && yarn install --frozen-lockfile; \
    elif [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then npm ci --no-audit --no-fund; \
    else npm install --no-audit --no-fund; fi
COPY . .
# Build command and the directory it writes (`build`, `output` of oxarium.toml).
ARG BUILD=""
ARG OUTPUT=dist
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if [ -n "$BUILD" ]; then sh -c "$BUILD"; else npm run build; fi && cp -R "./${OUTPUT}" /out

FROM ${STATIC_BASE} AS runtime
COPY --from=build /out/ /srv/
ARG PORT=8080
ENV PORT=${PORT}
EXPOSE ${PORT}
