# Ruby: the newest of the line that the project asks for, its gems by Bundler, and Node.js beside them where something of
# it runs JavaScript while its pages are made. Base images are pinned by digest.
ARG NODE_IMAGE=node:24.24.0-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6
# The line of Ruby.
ARG RUBY=3.4
# `node`: Node.js is there while it is built.
ARG ASSETS=none

FROM ruby:3.1.7-slim-bookworm@sha256:2704d8eede6d399b07e5475cae41f7e7077edd9e970753f543ddb445f7f0424f AS ruby3.1
FROM ruby:3.2.11-slim-trixie@sha256:84184c9e2c368885a1d0c93ad1953c33d81081058d274b87b4aa6f3e209e5d16 AS ruby3.2
FROM ruby:3.3.14-slim-trixie@sha256:235852a5d3529a82660db16a96a8fb0360674bda461c2a031ade70a390da2039 AS ruby3.3
FROM ruby:3.4.13-slim-trixie@sha256:99bc83f8c9df265e93b92afda71c3a01af9e826b51208383c48619c1e57ef109 AS ruby3.4
FROM ruby:4.0.10-slim-trixie@sha256:a8dbaa17068941812c9eeee3cfccf8ee4e46ca862eb70edf12659bc261b49f57 AS ruby4.0
FROM ruby:4.1.0-slim-trixie@sha256:3f3a5326879d9881702b780805a42d9b2865ba103564f66a60c7eb8adcfeac6a AS ruby4.1

FROM ruby${RUBY} AS base
# Packages of the system that some of the gems stand on.
ARG SYSTEM=""
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libjemalloc2 $SYSTEM >/dev/null && rm -rf /var/lib/apt/lists/* && \
    ln -s /usr/lib/*/libjemalloc.so.2 /usr/local/lib/libjemalloc.so && \
    groupadd -g 10001 app && useradd -u 10001 -g app -M -d /app -s /usr/sbin/nologin app
ENV RAILS_ENV=production RACK_ENV=production APP_ENV=production HANAMI_ENV=production \
    BUNDLE_PATH=/usr/local/bundle BUNDLE_WITHOUT=development:test
WORKDIR /app

FROM base AS tools-none
# What compiles them, where there is nothing finished to fetch.
ARG SYSTEM_BUILD=""
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends build-essential git libffi-dev libssl-dev libyaml-dev pkg-config zlib1g-dev $SYSTEM_BUILD >/dev/null

FROM ${NODE_IMAGE} AS node

FROM tools-none AS tools-node
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN cd /usr/local/lib/node_modules; \
    ln -s $PWD/npm/bin/npm-cli.js /usr/local/bin/npm; ln -s $PWD/npm/bin/npx-cli.js /usr/local/bin/npx; \
    ln -s $PWD/corepack/dist/corepack.js /usr/local/bin/corepack

FROM tools-${ASSETS} AS made
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/install-gems
#!/bin/sh
# The Ruby of here is the newest of its line, with its repairs. Bundler wants the very one that the project writes down, so
# this one is written down.
have=$(ruby -e 'print RUBY_VERSION')
line=$(echo "${have%.*}" | sed 's/\./\\./')
for file in Gemfile gems.rb; do
    [ ! -f $file ] || sed -i -E "s/^([[:space:]]*ruby[[:space:](]+[\"'])$line(\.[0-9]+)?([\"'])/\1$have\3/" $file
done
for file in .ruby-version .tool-versions; do
    [ ! -f $file ] || sed -i -E "s/^((ruby[- ]+)?)$line(\.[0-9]+)?[[:space:]]*\$/\1$have/" $file
done
for file in Gemfile.lock gems.locked; do
    [ ! -f $file ] || sed -i -E "s/^([[:space:]]+ruby )$line(\.[0-9]+)?(p[0-9]+)?\$/\1$have/" $file
done
if [ -f Gemfile.lock ] || [ -f gems.locked ]; then export BUNDLE_DEPLOYMENT=1; fi
install() {
    { bundle install --jobs 4 --retry 3 2>&1; echo $? >/tmp/ended; } | tee /tmp/said
    return "$(cat /tmp/ended)"
}
if ! install; then
    grep -q 'add-platform' /tmp/said || exit 1
    echo "The list of gems was written on another system: Linux is added to it, then once more."
    env -u BUNDLE_DEPLOYMENT bundle lock --add-platform "$(ruby -e 'print Gem::Platform.local.then { "#{_1.cpu}-#{_1.os}" }')" && install || exit 1
fi
rm -rf /root/.bundle /usr/local/bundle/cache /usr/local/bundle/ruby/*/cache /usr/local/bundle/ruby/*/bundler/gems/*/.git
SCRIPT
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/install-packages
#!/bin/sh
# What the pages take from npm. The package manager follows the lockfile.
export CI=true COREPACK_ENABLE_DOWNLOAD_PROMPT=0
if [ -f pnpm-lock.yaml ]; then npm install -g --silent pnpm@10 && NPM_CONFIG_DANGEROUSLY_ALLOW_ALL_BUILDS=true pnpm install --frozen-lockfile
elif [ -f yarn.lock ] && grep -q '^__metadata:' yarn.lock; then corepack enable yarn && yarn install --immutable
elif [ -f yarn.lock ]; then npm install -g --silent yarn@1.22.22 && yarn install --frozen-lockfile --ignore-engines --non-interactive
elif [ -f bun.lock ] || [ -f bun.lockb ]; then npm install -g --silent bun && bun install --frozen-lockfile
elif [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then npm ci --no-audit --no-fund
else npm install --no-audit --no-fund; fi
SCRIPT
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/make-pages
#!/bin/sh
# What browsers are sent, made before anybody asks for it. The keys and addresses that the code wants to see are not there
# while it is built: it gets one that opens nothing, or leads nowhere.
set -e
lists() { cat Gemfile.lock gems.locked 2>/dev/null | grep -qE "^    ($1) \("; }
try() {
    left=30
    while :; do
        { "$@" 2>&1 && echo 0 >/tmp/ended || echo 1 >/tmp/ended; } | tee /tmp/said
        [ "$(cat /tmp/ended)" != 0 ] || return 0
        name=$(sed -nE 's/.*key not found: "([A-Za-z_][A-Za-z0-9_]*)".*/\1/p' /tmp/said | head -n 1)
        left=$((left - 1))
        if [ -z "$name" ] || [ "$left" = 0 ] || printenv "$name" >/dev/null; then return 1; fi
        case $name in
            *REDIS*) value=redis://127.0.0.1:6379/0 ;;
            *_URL | *_URI | *_ORIGIN) value=https://localhost ;;
            *) value=0 ;;
        esac
        echo "$name is not there while it is built: $value takes its place, then once more."
        export "$name=$value"
    done
}
# What config/credentials.yml.enc holds is there for whoever has its key, and a build sees that only when somebody has said so.
# The line of the project that was the last one to run asks for it, whether Ruby shows that line or only names it.
is_sealed() {
    [ -z "$RAILS_MASTER_KEY" ] && [ ! -f config/master.key ] && ls config | grep -q credentials || return 1
    if grep -qE 'credentials[].![]' /tmp/said; then return 0; fi
    at=$(sed -nE 's#^[[:space:]]*(from )?(/app/)?([^/[:space:]:][^[:space:]:]*\.(rb|rake|ru|erb)):([0-9]+):.*#\5 \3#p' /tmp/said | head -n 1)
    [ -n "$at" ] && [ -f "${at#* }" ] && sed -n "${at%% *}p" "${at#* }" | grep -q credentials
}
export SECRET_KEY_BASE_DUMMY=1 SECRET_KEY_BASE="${SECRET_KEY_BASE:-only-while-it-is-built}"
# Folders that a project has at home and does not keep in Git: its code writes there from the first moment on.
mkdir -p tmp log
# Everybody has their own settings for the database, and Git an example of them. An address says it all, files need theirs.
for its in config/database.yml.sample config/database.yml.example; do
    if [ ! -e config/database.yml ] && grep -qs 'adapter: *sqlite3' "$its" && ! lists pg; then cp "$its" config/database.yml; fi
done
if lists pg; then export DATABASE_URL="${DATABASE_URL:-postgresql://build:build@127.0.0.1:5432/build}"
elif lists mysql2; then export DATABASE_URL="${DATABASE_URL:-mysql2://build:build@127.0.0.1:3306/build}"; fi
# Its Webpack is older than the OpenSSL of Node.js.
if lists webpacker; then export NODE_OPTIONS=--openssl-legacy-provider; fi
if [ -n "$BUILD" ]; then try sh -c "$BUILD"; fi
case $BUILD in *assets*) ;; *)
    if [ -f config/application.rb ] && lists 'sprockets-rails|propshaft|shakapacker|webpacker|vite_rails'; then
        try bundle exec rails assets:precompile || {
            ! is_sealed || echo "Error: the code reads its credentials while its pages are made: builds have to see RAILS_MASTER_KEY"
            exit 1
        }
    elif lists hanami-assets; then try bundle exec hanami assets compile; fi ;;
esac
if [ -f config/application.rb ] && lists bootsnap; then bundle exec bootsnap precompile --gemfile app/ lib/ config/; fi
rm -rf node_modules tmp/cache/assets tmp/local_secret.txt log/*.log
mkdir -p tmp/pids log
SCRIPT
# First only what installing reads, so that a change of the code keeps these layers.
COPY --parents Gemfile* gems.* .ruby-version* .tool-versions* vendor/cache* ./
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
# Another value with every change of them: the cache does not look into a secret.
ARG BUILD_ENV_MARK=""
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    install-gems || echo "The gems want more than their list: the whole project comes, then once more."
COPY --parents package.json* package-lock.json* npm-shrinkwrap.json* pnpm-lock.yaml* pnpm-workspace.yaml* yarn.lock* .yarnrc* .yarn* \
    bun.lock* .npmrc* ./
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    if [ ! -f package.json ]; then exit 0; fi; \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    install-packages || { rm -rf node_modules; echo "The packages want more than their list: the whole project comes, then once more."; }
COPY . .
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    install-gems || { echo "Error: the gems could not be installed"; exit 1; }; \
    if [ -f package.json ] && [ ! -d node_modules ]; then install-packages; fi
# Extra build command (`build` of oxarium.toml), before the pages are made.
ARG BUILD=""
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; make-pages

FROM base AS runtime
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so HOME=/app HOST=0.0.0.0 BUNDLE_DEPLOYMENT=1 \
    RAILS_LOG_TO_STDOUT=1 RAILS_SERVE_STATIC_FILES=1
# The gems are a layer of their own: they stay when only the code changes.
COPY --from=made /usr/local/bundle /usr/local/bundle
COPY --from=made --chown=10001:10001 /app ./
# Solid Queue starts four processes beside the server, and each takes the memory of the whole application again. Its jobs
# run in threads of the server instead, where the start command names these settings. A project's own may name a folder of
# the machine that it runs on elsewhere.
COPY <<'RUBY' /usr/local/share/oxarium/puma.rb
solid_queue_mode :async if respond_to?(:solid_queue_mode)
pidfile "/tmp/puma.pid"
RUBY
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
ENV PORT=${PORT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
# A server that was ended leaves the file that says it still runs.
CMD ["sh", "-c", "rm -f tmp/pids/*.pid; eval \"$OXARIUM_START\""]
