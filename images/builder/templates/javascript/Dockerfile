# Everything with a package.json. One file for all of it, so that installing is written once.
#   MANAGER   the stage that installs: npm, pnpm, yarn or bun
#   target    what runs the result: `server` (Node.js), `bun-server`, `next` (the standalone
#             server of Next.js), `next-release` (the same, and beside it all that a command
#             before the release may need) or `files` (the platform's static server)
#   DIR       in a workspace: the directory of the app, from the top of it
# Debian and not Alpine: many packages come with finished binaries for it only.
# Base images are pinned by digest.
ARG BUN_IMAGE=oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d
ARG STATIC_BASE=scratch
ARG NODE=24
ARG MANAGER=npm

FROM node:22.24.0-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298 AS node22
FROM node:24.24.0-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS node24
FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS node26
FROM ${BUN_IMAGE} AS bun-image

FROM node${NODE} AS npm
ARG SYSTEM=""
RUN if [ -n "$SYSTEM" ]; then apt-get update -qq && apt-get install -y -qq --no-install-recommends $SYSTEM >/dev/null && rm -rf /var/lib/apt/lists/*; fi
# Nobody answers questions here. Packages run their own scripts with every
# manager, as they always did with npm: many fetch or build a binary there.
ENV CI=true DO_NOT_TRACK=1 \
    NPM_CONFIG_FUND=false NPM_CONFIG_AUDIT=false NPM_CONFIG_UPDATE_NOTIFIER=false \
    PNPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true \
    YARN_NODE_LINKER=node-modules YARN_ENABLE_TELEMETRY=0 \
    NEXT_TELEMETRY_DISABLED=1 NEXT_PRIVATE_STANDALONE=true ASTRO_TELEMETRY_DISABLED=1 \
    NUXT_TELEMETRY_DISABLED=1 GATSBY_TELEMETRY_DISABLED=1 NG_CLI_ANALYTICS=false
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/install-packages
#!/bin/sh
# Installs by the lockfile, so that what was tried is what runs.
by_lockfile() {
    # Up to pnpm 10 it reads npm's names, and npm itself warns of those that it does not know.
    if [ -f pnpm-lock.yaml ] && command -v pnpm; then NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true pnpm install --frozen-lockfile
    elif [ -f yarn.lock ] && grep -q '^__metadata:' yarn.lock; then yarn install --immutable
    elif [ -f yarn.lock ]; then yarn install --frozen-lockfile --ignore-engines --non-interactive
    elif [ -f bun.lock ] || [ -f bun.lockb ]; then bun install --frozen-lockfile
    elif [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then npm ci
    else npm install; fi
}
# What it says is shown and kept: the reason of a failure is in it.
try() {
    { "$@" 2>&1; echo $? >/tmp/ended; } | tee /tmp/said
    return "$(cat /tmp/ended)"
}
try by_lockfile && exit 0
by_package() {
    if [ -f pnpm-lock.yaml ] && command -v pnpm; then NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true pnpm install --no-frozen-lockfile
    elif [ -f yarn.lock ] && grep -q '^__metadata:' yarn.lock; then yarn install --no-immutable
    elif [ -f yarn.lock ]; then yarn install --ignore-engines --non-interactive
    elif [ -f bun.lock ] || [ -f bun.lockb ]; then bun install
    else npm install; fi
}
if grep -qE 'code EUSAGE|lockfile needs to be updated|YN0028|ERR_PNPM_(OUTDATED_LOCKFILE|LOCKFILE_CONFIG_MISMATCH)|lockfile is frozen' /tmp/said; then
    echo "The lockfile does not fit package.json: installing by package.json."
    try by_package && exit 0
fi
if grep -q ERR_PNPM_BROKEN_LOCKFILE /tmp/said; then
    echo "pnpm-lock.yaml cannot be read: installing by package.json."
    rm -f pnpm-lock.yaml
    NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true try pnpm install --no-frozen-lockfile && exit 0
fi
if grep -q EBADDEVENGINES /tmp/said; then
    echo "package.json asks for another npm than the one of this Node.js: installing with this one."
    npm_config_force=true try npm ci && exit 0
fi
if ! command -v make >/dev/null && grep -qiE 'gyp|not found: make|spawn git|git: not found' /tmp/said; then
    echo "A package is built here or comes from Git: fetching a compiler and git, then once more."
    apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 make g++ git ca-certificates >/dev/null
    try by_lockfile && exit 0
fi
exit 1
SCRIPT

FROM npm AS pnpm
ARG MANAGER_PACKAGE=pnpm@10
RUN npm install -g --silent "$MANAGER_PACKAGE"

FROM npm AS yarn
ARG MANAGER_PACKAGE=yarn@1.22.22
RUN rm -f /usr/local/bin/yarn /usr/local/bin/yarnpkg && npm install -g --silent "$MANAGER_PACKAGE"

FROM npm AS bun
COPY --from=bun-image /usr/local/bin/bun /usr/local/bin/bun
RUN ln -s bun /usr/local/bin/bunx

FROM ${MANAGER} AS build
ARG DIR=""
WORKDIR /app
# First only what installing reads, so that a change of the code keeps this layer.
COPY --parents package.json package-lock.json* npm-shrinkwrap.json* pnpm-lock.yaml* pnpm-workspace.yaml* .pnpmfile.cjs* \
    yarn.lock* .yarnrc* .yarn* bun.lock* bunfig.toml* .npmrc* patches* **/package.json **/schema.prisma ./
# The script of a package may want more of the project than that: then once more, with all of it.
RUN install-packages || { echo "Installing needs more than the lists of packages: once more, with the whole project."; touch /install-again; }
COPY . .
RUN if [ -f /install-again ]; then install-packages || { echo "Error: the packages could not be installed"; exit 1; }; fi
WORKDIR /app/${DIR}
# `node --env-file=.env` and others do not start without the file that a computer keeps its variables in. Here they are
# there without it, and an empty one is enough.
RUN for file in .env $(grep -ohE -e '--env-file[= ][^ "\\]+' package.json | sed 's/^--env-file.//'); do [ -e "$file" ] || : >"$file" || :; done
# The build command (`build` of oxarium.toml, else what detection found). Empty:
# the package's own build script, if there is one.
ARG BUILD=""
# Variables that some code looks for as soon as it is read, and that no build has: something stands in for them,
# what is written here behind the name, if anything is.
ARG STAND_INS=""
# The same for the addresses of its databases, where a build fails without them.
ARG ADDRESSES=""
# A framework whose project is set up for another host, and the version of the adapter that it gets for a server.
ARG ADAPTER=""
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/take-adapter
#!/bin/sh
# take-adapter FRAMEWORK [VERSION]: what the project takes for another host gives way to what its framework has for a server.
add() {
    echo "This project is set up for another host. Here it is built with $1."
    if [ -f /app/pnpm-lock.yaml ]; then pnpm add --ignore-workspace-root-check --ignore-scripts "$1"
    elif [ -f /app/yarn.lock ] && grep -q '^__metadata:' /app/yarn.lock; then yarn add "$1"
    elif [ -f /app/yarn.lock ]; then yarn add --ignore-workspace-root-check --ignore-engines --non-interactive "$1"
    elif [ -f /app/bun.lock ] || [ -f /app/bun.lockb ]; then bun add "$1"
    else npm install --legacy-peer-deps "$1"; fi
}
instead() {
    theirs=$1 ours=$2; shift 2
    for file in "$@"; do
        [ ! -f "$file" ] || sed -i -E "s#(['\"])$theirs(/[^'\"]*)?['\"]#\\1$ours\\1#g" "$file"
    done
}
version_of() {
    for folder in node_modules /app/node_modules; do
        [ ! -f "$folder/$1/package.json" ] || { node -p 'JSON.parse(fs.readFileSync(process.argv[1])).version' "$folder/$1/package.json"; return; }
    done
}
framework=$1 version=${2:+@$2}
case $framework in
    svelte)
        add "@sveltejs/adapter-node$version" || exit 1
        instead '@sveltejs/adapter-(vercel|netlify|cloudflare-workers|cloudflare)' @sveltejs/adapter-node svelte.config.* vite.config.* ;;
    astro)
        if [ "$2" = files ]; then
            # All of its pages are made while it is built: files need no adapter.
            echo 'export default () => undefined;' >oxarium-adapter.mjs
        else
            add "@astrojs/node$version" || exit 1
            printf '%s\n' "import node from '@astrojs/node';" "export default () => node({ mode: 'standalone' });" >oxarium-adapter.mjs
        fi
        instead '@astrojs/(vercel|netlify|cloudflare)' ./oxarium-adapter.mjs astro.config.* ;;
    react-router) add "@react-router/serve@$(version_of react-router)" ;;
    remix) add "@remix-run/serve@$(version_of @remix-run/react)" ;;
esac
SCRIPT
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/build-project
#!/bin/sh
if [ -f /run/oxarium/build.env ]; then set -a; . /run/oxarium/build.env; set +a; fi
export PATH="$PWD/node_modules/.bin:/app/node_modules/.bin:$PATH" SKIP_ENV_VALIDATION=1
stand_in() {
    for stand_in in $1; do
        name=${stand_in%%=*}
        printenv "$name" >/dev/null && continue
        case $stand_in in
            *=*) value=${stand_in#*=} ;;
            DATABASE_URL) value=postgresql://build:build@127.0.0.1:5432/build ;;
            *) value=stands-in-while-it-is-built-only-0123456789 ;;
        esac
        export "$name=$value"
    done
}
stand_in "$STAND_INS"
# npm runs no script of a project that names another manager in `devEngines`, or another version of it.
if grep -q '"devEngines"' package.json /app/package.json 2>/dev/null; then export npm_config_force=true npm_config_loglevel=error; fi
[ -z "$ADAPTER" ] || take-adapter $ADAPTER || { echo "Error: the adapter for a server could not be installed"; exit 1; }
build() { if [ -n "$BUILD" ]; then sh -c "$BUILD"; else npm run build --if-present; fi; }
{ build 2>&1; echo $? >/tmp/ended; } | tee /tmp/said
code=$(cat /tmp/ended)
if [ "$code" != 0 ] && [ -n "$ADDRESSES" ] &&
    grep -qiE "$(echo "$ADDRESSES" | sed 's/=[^ ]*//g; s/ /|/g')|environment variable|connection string|not (set|defined|provided)|(is|are) (missing|required|undefined)|missing|invalid url" /tmp/said; then
    echo "The code asks for the address of its database while it is built: once more, with one that leads nowhere."
    stand_in "$ADDRESSES"
    { build 2>&1; echo $? >/tmp/ended; } | tee /tmp/said
    code=$(cat /tmp/ended)
fi
# A package-lock.json written on another system lacks the binaries of this one (npm/cli#4828).
if [ "$code" != 0 ] && [ -f /app/package-lock.json ] && grep -qE 'npm/cli/issues/4828|Cannot find (native binding|module .*linux-x64)' /tmp/said; then
    echo "package-lock.json lacks the binaries for this system: installing without it, then once more."
    (cd /app && rm -rf node_modules package-lock.json && npm install) && build
    code=$?
fi
exit "$code"
SCRIPT
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
# Another value with every change of them: the cache does not look into a secret.
ARG BUILD_ENV_MARK=""
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env build-project
# Under which address somebody came, the router says, and nothing else gets here. Next.js takes it from where it listens
# instead: a redirect of the code, `new URL("/", request.url)`, would lead to https://0.0.0.0:8080. Astro believes no
# header while the project names no hosts of its own, and refuses each form then.
COPY <<'SCRIPT' /usr/local/lib/hear-the-router.cjs
"use strict";
const { execFileSync } = require("node:child_process");
const { existsSync, readFileSync, writeFileSync } = require("node:fs");
const lines = (command, ...asked) => {
  let said;
  try { said = execFileSync(command, asked, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }); } catch (error) { said = error.stdout ?? ""; }
  return said.split("\n").filter(Boolean);
};

const NEXT = [
  ["next-server.js", /\$\{this\.fetchHostname\}:\$\{this\.port\}(?=\$\{req\.url\})/, "req"],
  ["next-server.js", /\$\{this\.fetchHostname \|\| (['"])localhost\1\}:\$\{this\.port\}(?=\$\{locale)/, "params.request"],
  ["lib/router-utils/resolve-routes.js", /\$\{\(0, _formathostname\.formatHostname\)\(opts\.hostname \|\| (['"])localhost\1\)\}:\$\{opts\.port\}(?=\$\{req\.url\})/, "req"],
];
const servers = ["node_modules", "/app/node_modules"].map((folder) => `${folder}/next/dist/server`);
for (const file of lines("find", ".next/standalone", "-path", "*/next/dist/server/next-server.js")) servers.push(file.slice(0, -"/next-server.js".length));
for (const server of new Set(servers)) {
  const texts = {};
  // All three or none: Next compares what they make.
  const all = existsSync(server) && NEXT.every(([file, listens, request]) => {
    if (!existsSync(`${server}/${file}`)) return false;
    const text = texts[file] ?? readFileSync(`${server}/${file}`, "utf8");
    texts[file] = text.replace(listens, (where) => `\${${request}.headers.host || \`${where}\`}`);
    return texts[file] !== text;
  });
  if (all) for (const [file, text] of Object.entries(texts)) writeFileSync(`${server}/${file}`, text);
}

if (["node_modules", "/app/node_modules"].some((folder) => existsSync(`${folder}/astro`))) {
  const none = '"allowedDomains":[]';
  for (const file of lines("grep", "-rlF", none, "dist")) writeFileSync(file, readFileSync(file, "utf8").replaceAll(none, '"allowedDomains":[{}]'));
}
SCRIPT
RUN node /usr/local/lib/hear-the-router.cjs

# Without what is only for development.
FROM build AS pruned
# All that the server needs of the app; empty: it needs the rest too.
ARG KEEP=""
# `all`: the start command is itself a package for development.
ARG PACKAGES=production
RUN if [ -n "$KEEP" ]; then \
        mv "$KEEP" /keep && find /app -mindepth 1 -maxdepth 1 -exec rm -rf {} + && mkdir -p "/app/$DIR" && mv /keep "/app/$DIR/$KEEP"; \
    elif [ "$PACKAGES" = all ]; then :; \
    elif [ -f /app/pnpm-lock.yaml ]; then cd /app && pnpm prune --prod --ignore-scripts || :; \
    elif [ -f /app/yarn.lock ] && ! grep -q '^__metadata:' /app/yarn.lock; then cd /app && yarn install --frozen-lockfile --ignore-engines --non-interactive --production --ignore-scripts --prefer-offline || :; \
    elif [ -f /app/package-lock.json ]; then cd /app && npm prune --omit=dev --ignore-scripts || :; fi

FROM npm AS runtime
RUN groupadd -g 10001 app && useradd -u 10001 -g app -M -s /usr/sbin/nologin app
# Servers that the start command would else fetch each time it starts.
ARG ADD=""
RUN [ -z "$ADD" ] || npm install -g --silent $ADD
ARG DIR=""
WORKDIR /app/${DIR}
# Whoever visits comes from outside of the container, where a server on localhost is out of reach. Fastify and others
# take localhost when nobody names an address: here $PORT is open to everybody then.
COPY <<'SCRIPT' /usr/local/lib/listen-for-visitors.cjs
"use strict";
const { Server } = require("node:net");
const listen = Server.prototype.listen;
const inside = ["localhost", "127.0.0.1", "::1"];
let open = false;
Server.prototype.listen = function (...asked) {
  const [first, host] = asked;
  const by = first !== null && typeof first === "object" ? first : { port: first, host };
  if (!open && String(by.port) === process.env.PORT && inside.includes(by.host)) {
    open = true;
    if (by === first) asked[0] = { ...first, host: "0.0.0.0" };
    else asked[1] = "0.0.0.0";
  }
  return listen.apply(this, asked);
};
SCRIPT
# Every interface: some servers listen only to the machine itself otherwise. Angular answers only hosts
# that it is told, and nothing comes here but requests for this app's own addresses.
ENV NODE_ENV=production HOST=0.0.0.0 FASTIFY_ADDRESS=0.0.0.0 NG_ALLOWED_HOSTS=* AUTH_TRUST_HOST=true \
    NODE_OPTIONS=--require=/usr/local/lib/listen-for-visitors.cjs \
    CHECKPOINT_DISABLE=1 PRISMA_HIDE_UPDATE_MESSAGE=1 PATH=/app/${DIR}/node_modules/.bin:/app/node_modules/.bin:$PATH
# What the code keeps in files beside itself (`KEPT`) lies in /data instead, where a disk can be: `ROOM` is the command
# that puts a link in the place of each.
ARG KEPT=""
ARG ROOM=""

FROM build AS standalone
ARG KEPT=""
# Next takes along what its code reads. What the code keeps it does not know.
RUN mkdir -p public; for kept in $KEPT; do [ ! -e "$kept" ] || cp -R --parents "$kept" ".next/standalone/$DIR/"; done
FROM runtime AS next
ARG PORT=8080
ENV HOSTNAME=0.0.0.0 PORT=${PORT}
COPY --from=standalone /app/${DIR}/.next/standalone /app/
COPY --from=standalone /app/${DIR}/.next/static ./.next/static
COPY --from=standalone /app/${DIR}/public ./public
# The code stays read-only; only Next's cache is writable.
RUN mkdir -p .next/cache && chown 10001:10001 .next/cache && { [ -z "$ROOM" ] || sh -ec "$ROOM" room .; }
USER 10001:10001
EXPOSE ${PORT}
CMD ["node", "server.js"]

FROM standalone AS standalone-inside
RUN cp -R .next/static ".next/standalone/$DIR/.next/" && cp -R public ".next/standalone/$DIR/"
FROM runtime AS next-release
COPY --from=standalone-inside /app/node_modules* /app/node_modules/
COPY --from=standalone-inside --chown=10001:10001 --exclude=node_modules --exclude=**/.next/cache /app /app/
RUN chown 10001:10001 /app && { [ -z "$ROOM" ] || sh -ec "$ROOM" room . ".next/standalone/$DIR"; }
ARG PORT=8080
# What has to be done each time before it starts: the tables of a database that is a file.
ARG BEFORE=""
ENV HOSTNAME=0.0.0.0 PORT=${PORT} OXARIUM_START=".next/standalone/${DIR}/server.js" OXARIUM_BEFORE=${BEFORE}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"${OXARIUM_BEFORE:-:}\" && exec node \"$OXARIUM_START\""]

FROM runtime AS server
# The packages are a layer of their own: they stay when only the code changes.
COPY --from=pruned /app/node_modules* /app/node_modules/
COPY --from=pruned --chown=10001:10001 --exclude=node_modules --exclude=**/.next/cache /app /app/
RUN chown 10001:10001 /app && { [ -z "$ROOM" ] || sh -ec "$ROOM" room .; }
# Astro keeps the sessions of visitors beside its packages.
RUN for config in astro.config.*; do [ ! -f "$config" ] || install -d -o 10001 -g 10001 node_modules/.astro/sessions; done
# The port the service listens on and its start command (`start` of
# oxarium.toml, else what detection found). It must listen on $PORT. The
# command is read by the shell at start, so quotes and $PORT in it work.
ARG PORT=8080
ARG START
ENV PORT=${PORT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"$OXARIUM_START\""]

FROM runtime AS bun-server
COPY --from=bun-image /usr/local/bin/bun /usr/local/bin/bun
COPY --from=pruned /app/node_modules* /app/node_modules/
COPY --from=pruned --chown=10001:10001 --exclude=node_modules --exclude=**/.next/cache /app /app/
RUN chown 10001:10001 /app && ln -s bun /usr/local/bin/bunx && { [ -z "$ROOM" ] || sh -ec "$ROOM" room .; }
ARG PORT=8080
ARG START
ENV PORT=${PORT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"$OXARIUM_START\""]

FROM build AS out
# The folder with the pages (`output` of oxarium.toml, else what detection found).
ARG OUTPUT=""
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/take-pages
#!/bin/sh
for folder in "$OUTPUT" dist build out public _site www .output/public; do
    [ -n "$folder" ] && [ -f "$folder/index.html" ] && break
    folder=""
done
# A single page without a build is served as it lies there.
[ -n "$folder" ] || { [ -n "$OUTPUT" ] && [ -d "$OUTPUT" ] && folder=$OUTPUT; }
if [ -z "$folder" ]; then
    echo "Error: the build left no index.html${OUTPUT:+ in $OUTPUT}, and package.json has no start script. Name the folder with the pages as output in oxarium.toml, or add a start script."
    exit 1
fi
cp -R "$folder" /out
# Each text also in small, for browsers that take it so: nothing is compressed while somebody waits.
find /out -type f -size +1k \( -name '*.html' -o -name '*.js' -o -name '*.mjs' -o -name '*.css' -o -name '*.svg' \
    -o -name '*.json' -o -name '*.xml' -o -name '*.txt' -o -name '*.wasm' \) -exec gzip -9 -k {} +
SCRIPT
RUN take-pages

FROM ${STATIC_BASE} AS files
COPY --from=out /out/ /srv/
ARG PORT=8080
# 1: the routes are in the browser, so a path that names no file gets the start page.
ARG SPA=""
ENV PORT=${PORT} OXARIUM_STATIC_SPA=${SPA}
EXPOSE ${PORT}
