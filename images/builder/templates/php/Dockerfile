# PHP service: Apache with PHP in it, so a `.htaccess` works, with Composer's packages and the assets of a package.json.
# PHP is the newest one that the project and each of its packages allow. PHP and its extensions are Alpine's packages:
# nothing is compiled. Base images are pinned by digest.
ARG NODE_IMAGE=node:24.24.0-alpine3.25@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
ARG RUNTIME_IMAGE=alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# `npm` when a package.json has something to build.
ARG ASSETS=none

FROM ${RUNTIME_IMAGE} AS asked
RUN apk add --no-cache composer && apk search --no-cache -q 'php8*' | sort -u > /available
COPY <<"EOF" /asked.php
<?php
// Prints the packages of Alpine that this project needs: its PHP, and the extensions that it and its packages name.
require 'phar:///usr/bin/composer.phar/vendor/autoload.php';

const VERSIONS = ['8.5', '8.4', '8.3'];
const USUAL = ['bcmath', 'ctype', 'curl', 'dom', 'exif', 'fileinfo', 'gd', 'gettext', 'gmp', 'iconv', 'intl', 'mbstring', 'mysqli',
    'mysqlnd', 'opcache', 'openssl', 'pcntl', 'pdo', 'pdo_mysql', 'pdo_pgsql', 'pdo_sqlite', 'pgsql', 'phar', 'posix', 'session',
    'simplexml', 'soap', 'sockets', 'sodium', 'sqlite3', 'tokenizer', 'xml', 'xmlreader', 'xmlwriter', 'xsl', 'zip', 'apcu', 'igbinary', 'redis'];
const BUILT_IN = ['core', 'date', 'filter', 'hash', 'json', 'libxml', 'pcre', 'random', 'readline', 'reflection', 'spl', 'standard', 'zlib',
    'opcache', 'uri', 'lexbor'];

function said(string $text): void
{
    fwrite(STDERR, $text . "\n");
}

function read(string $file): array
{
    $read = is_file($file) ? json_decode(file_get_contents($file), true) : [];
    if (!is_array($read)) {
        said("$file is not JSON: " . json_last_error_msg());
        exit(1);
    }
    return $read;
}

$project = read('composer.json');
$asks = ['this project' => $project['require'] ?? []];
foreach (read('composer.lock')['packages'] ?? [] as $package) {
    $asks[$package['name']] = $package['require'] ?? [];
}

$named = $project['config']['platform']['php'] ?? (is_file('.php-version') ? trim(file_get_contents('.php-version')) : '');
$named = preg_match('/^(\d+\.\d+)/', (string) $named, $m) ? $m[1] : '';
$candidates = VERSIONS;
if (in_array($named, VERSIONS, true)) {
    $candidates = [$named];
} elseif ($named !== '') {
    said("PHP $named is not available: the newest that the project allows is taken");
}
$found = null;
foreach ($candidates as $version) {
    $against = [];
    foreach ($asks as $who => $require) {
        foreach (['php', 'php-64bit'] as $name) {
            try {
                if (isset($require[$name]) && !Composer\Semver\Semver::satisfies("$version.99", $require[$name])) {
                    $against[] = "$who asks for PHP {$require[$name]}";
                }
            } catch (UnexpectedValueException) {
                // Not a constraint: Composer itself says so later.
            }
        }
    }
    if (!$against) {
        $found = $version;
        break;
    }
    said("PHP $version does not do: " . implode(', ', array_slice($against, 0, 3)) . (count($against) > 3 ? ', …' : ''));
}
if ($found === null) {
    said('There is PHP ' . implode(', ', VERSIONS) . '. Raise what composer.json and composer.lock ask for (composer update), or bring a Dockerfile.');
    exit(1);
}

$available = array_flip(file('/available', FILE_IGNORE_NEW_LINES));
$php = 'php' . str_replace('.', '', $found);
$packages = [$php => true, "$php-apache2" => true, 'icu-data-full' => true];
$extensions = USUAL;
foreach ($asks as $require) {
    foreach (array_keys($require) as $name) {
        if (str_starts_with($name, 'ext-')) {
            $extensions[] = strtolower(substr($name, 4));
        }
    }
}
foreach (array_unique($extensions) as $extension) {
    $extension = $extension === 'zend-opcache' ? 'opcache' : $extension;
    foreach (["$php-$extension", "$php-pecl-$extension"] as $package) {
        if (isset($available[$package])) {
            $packages[$package] = true;
            continue 2;
        }
    }
    if (!in_array($extension, BUILT_IN, true)) {
        said("the extension $extension has no package: the project has to do without it");
    }
}
ksort($packages);
said("PHP $found");
echo implode(' ', array_keys($packages)), "\n";
EOF
WORKDIR /app
COPY composer.json* composer.lock* .php-version* ./
RUN php /asked.php > /packages

# PHP and Apache, set up. The packages are a file of their own, so that this is made again only when they change.
FROM ${RUNTIME_IMAGE} AS php
COPY --from=asked /packages /etc/oxarium/packages
RUN apk add --no-cache apache2 $(cat /etc/oxarium/packages) && \
    php=$(sed 's/ /\n/g' /etc/oxarium/packages | grep -x 'php8[0-9]') && ln -sf "/usr/bin/$php" /usr/local/bin/php && \
    ln -s "/usr/lib/apache2/mod_$php.so" /usr/lib/apache2/mod_php.so && \
    ln -s /etc/oxarium/php.ini "/etc/$php/conf.d/99-oxarium.ini" && \
    addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app
COPY <<"EOF" /etc/oxarium/php.ini
expose_php = Off
display_errors = Off
log_errors = On
error_log = /dev/stderr
error_reporting = E_ALL & ~E_DEPRECATED
variables_order = EGPCS
date.timezone = UTC
memory_limit = 128M
max_execution_time = 60
post_max_size = 100M
upload_max_filesize = 100M
max_file_uploads = 50
session.save_path = /tmp
session.cookie_httponly = On
session.use_strict_mode = On
opcache.enable = On
opcache.memory_consumption = 96
opcache.interned_strings_buffer = 12
opcache.max_accelerated_files = 20000
opcache.revalidate_freq = 60
realpath_cache_size = 4M
realpath_cache_ttl = 600
auto_prepend_file = /etc/oxarium/before.php
EOF
COPY <<"EOF" /etc/oxarium/before.php
<?php
// What the platform gives, under the names that the framework reads. A variable of your own always wins.
(static function (): void {
    $given = [];
    $set = static function (string $name, string $value): void {
        putenv("$name=$value");
        $_ENV[$name] = $_SERVER[$name] = $value;
    };
    if (is_file('/app/artisan')) {
        $given['LOG_CHANNEL'] = 'stderr';
        if ($address = getenv('OXARIUM_SERVICE_URL') ?: getenv('OXARIUM_URL')) {
            $given['APP_URL'] = $address;
        }
        $url = getenv('DATABASE_URL');
        if ($url && getenv('DB_CONNECTION') === false && getenv('DB_URL') === false && getenv('DB_HOST') === false) {
            $given += ['DB_CONNECTION' => 'pgsql', 'DB_URL' => $url];
        }
    } elseif (is_file('/app/bin/console')) {
        $given = ['APP_ENV' => 'prod', 'APP_DEBUG' => '0'];
        // Doctrine takes from the address which PostgreSQL it speaks with, and does not begin without it.
        $url = (string) getenv('DATABASE_URL');
        if (preg_match('/^(postgres|postgresql|pgsql):/', $url) && !str_contains($url, 'serverVersion=')) {
            $set('DATABASE_URL', $url . (str_contains($url, '?') ? '&' : '?') . 'serverVersion=16&charset=utf8');
        }
    } elseif (is_file('/app/yii')) {
        define('YII_DEBUG', getenv('YII_DEBUG') === 'true');
        define('YII_ENV', getenv('YII_ENV') ?: 'prod');
    } elseif (is_file('/app/bin/cake')) {
        $given = ['DEBUG' => 'false'];
    }
    foreach ($given as $name => $value) {
        if (getenv($name) === false) {
            $set($name, $value);
        }
    }
})();
EOF
COPY <<"EOF" /etc/oxarium/httpd.conf
ServerRoot /etc/apache2
LoadModule mpm_prefork_module /usr/lib/apache2/mod_mpm_prefork.so
LoadModule unixd_module /usr/lib/apache2/mod_unixd.so
LoadModule authn_core_module /usr/lib/apache2/mod_authn_core.so
LoadModule authn_file_module /usr/lib/apache2/mod_authn_file.so
LoadModule authz_core_module /usr/lib/apache2/mod_authz_core.so
LoadModule authz_host_module /usr/lib/apache2/mod_authz_host.so
LoadModule authz_user_module /usr/lib/apache2/mod_authz_user.so
LoadModule auth_basic_module /usr/lib/apache2/mod_auth_basic.so
LoadModule access_compat_module /usr/lib/apache2/mod_access_compat.so
LoadModule alias_module /usr/lib/apache2/mod_alias.so
LoadModule deflate_module /usr/lib/apache2/mod_deflate.so
LoadModule dir_module /usr/lib/apache2/mod_dir.so
LoadModule env_module /usr/lib/apache2/mod_env.so
LoadModule expires_module /usr/lib/apache2/mod_expires.so
LoadModule filter_module /usr/lib/apache2/mod_filter.so
LoadModule headers_module /usr/lib/apache2/mod_headers.so
LoadModule mime_module /usr/lib/apache2/mod_mime.so
LoadModule negotiation_module /usr/lib/apache2/mod_negotiation.so
LoadModule remoteip_module /usr/lib/apache2/mod_remoteip.so
LoadModule rewrite_module /usr/lib/apache2/mod_rewrite.so
LoadModule setenvif_module /usr/lib/apache2/mod_setenvif.so
LoadModule php_module /usr/lib/apache2/mod_php.so

Listen 0.0.0.0:${PORT}
ServerName localhost
ServerTokens Prod
ServerSignature Off
TraceEnable Off
DefaultRuntimeDir /tmp
PidFile /tmp/httpd.pid
ErrorLog "||/bin/cat"
ErrorLogFormat "%M"
LogLevel warn

# A process answers one visitor at a time. The router in front keeps the visitors' connections.
KeepAlive Off
Timeout 120
StartServers 1
MinSpareServers 1
MaxSpareServers 2
ServerLimit ${SERVE_AT_ONCE}
MaxRequestWorkers ${SERVE_AT_ONCE}
MaxConnectionsPerChild 2000

# The router speaks HTTPS with the visitor, and says who it is.
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 172.16.0.0/12 192.168.0.0/16
SetEnvIf X-Forwarded-Proto ^https$ HTTPS=on
SetEnvIfNoCase ^Authorization$ "(.+)" HTTP_AUTHORIZATION=$1

TypesConfig /etc/apache2/mime.types
AddType text/javascript .js .mjs
AddType application/manifest+json .webmanifest
AddType image/avif .avif
AddType image/webp .webp
AddType font/woff2 .woff2
AddOutputFilterByType DEFLATE text/html text/plain text/css text/xml text/javascript application/javascript application/json application/manifest+json application/xml application/rss+xml image/svg+xml
DirectoryIndex index.php index.html index.htm
<FilesMatch "\.php$">
  SetHandler application/x-httpd-php
</FilesMatch>

<Directory />
  AllowOverride None
  Require all denied
</Directory>
DocumentRoot "/app/${SERVE_ROOT}"
<Directory "/app/${SERVE_ROOT}">
  Options -Indexes +FollowSymLinks
  AllowOverride All
  Require all granted
  # A front controller answers for what is no file. The rules of a .htaccess take the place of these.
  <IfDefine FrontController>
    RewriteEngine On
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
  </IfDefine>
</Directory>
<Directory /app/storage/app/public>
  Options -Indexes
  AllowOverride None
  Require all granted
  SetHandler none
</Directory>
# Not for visitors: hidden files, what describes the project, and PHP inside of packages.
RedirectMatch 404 "/\.(?!well-known(/|$))"
<FilesMatch "(?i)^(artisan|composer\.(json|lock)|package(-lock)?\.json|oxarium\.toml|.*\.(sql|sqlite3?|log|bak|sh|toml|ya?ml))$">
  Require all denied
</FilesMatch>
RedirectMatch 404 "^/vendor/.*\.php$"
<LocationMatch "^/build/assets/">
  Header set Cache-Control "public, max-age=31536000, immutable"
</LocationMatch>
EOF
COPY --chmod=0755 <<"EOF" /usr/local/bin/serve
#!/bin/sh
# Apache with PHP, with as many processes at once as the memory holds (SERVE_AT_ONCE takes another number).
mib=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)
limit=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo max)
case "$limit" in max | "") ;; *) [ $((limit / 1048576)) -ge "$mib" ] || mib=$((limit / 1048576)) ;; esac
at_once=$((mib / 40)); [ "$at_once" -ge 4 ] || at_once=4; [ "$at_once" -le 100 ] || at_once=100
export SERVE_AT_ONCE="${SERVE_AT_ONCE:-$at_once}"
set --
case "$SERVE_ROOT" in . | "") ;; *) set -- -D FrontController ;; esac
exec httpd -f /etc/oxarium/httpd.conf -D FOREGROUND "$@"
EOF

FROM php AS code
RUN apk add --no-cache git 7zip
COPY --from=asked /usr/bin/composer.phar /usr/local/lib/composer.phar
RUN printf '#!/bin/sh\nexec php -d memory_limit=-1 /usr/local/lib/composer.phar "$@"\n' > /usr/local/bin/composer && chmod 0755 /usr/local/bin/composer
ENV COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_NO_INTERACTION=1 COMPOSER_HOME=/composer COMPOSER_CACHE_DIR=/composer/cache
WORKDIR /app
# The packages are loaded first, so that a change of the code alone does not load them again.
COPY composer.json* composer.lock* ./
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if [ -f composer.lock ]; then composer install --no-dev --no-scripts --no-progress --prefer-dist --download-only || true; fi
COPY . .
# Only Symfony's .env belongs to the code: it holds the defaults of a project.
RUN if [ ! -f symfony.lock ]; then rm -f .env; fi
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
# Another value with every change of them: the cache does not look into a secret.
ARG BUILD_ENV_MARK=""
COPY --chmod=0755 <<"EOF" /usr/local/bin/install-packages
#!/bin/sh
# Composer's packages. A script of the project may want a database or an address that is not there while it is built.
install() {
    { composer install --no-dev --no-progress --prefer-dist --optimize-autoloader "$@" 2>&1; echo $? >/tmp/ended; } | tee /tmp/said
    return "$(cat /tmp/ended)"
}
install && exit 0
grep -qE '^Script .* handling the .* event returned with error code' /tmp/said || exit 1
echo "A script of composer.json wants something that is not there while it is built: installing without its scripts."
install --no-scripts || exit 1
[ ! -f artisan ] || php artisan package:discover || :
EOF
# Laravel does not begin without a key. This one is for the build alone, and what it wrote into a configuration goes:
# the app reads its own variables when it starts.
ENV KEY_OF_THE_BUILD=base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if [ -f artisan ]; then \
      export APP_KEY="${APP_KEY:-$KEY_OF_THE_BUILD}"; \
      mkdir -p bootstrap/cache storage/app/public storage/framework/cache/data storage/framework/sessions storage/framework/views storage/logs; fi && \
    if [ -f composer.json ]; then install-packages; fi && \
    if [ -f importmap.php ] && [ -f bin/console ]; then php bin/console importmap:install && php bin/console asset-map:compile; fi && \
    rm -f bootstrap/cache/config.php

FROM ${NODE_IMAGE} AS node

FROM code AS assets-npm
RUN apk add --no-cache libstdc++
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
# The package manager follows the lockfile.
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    cd /usr/local/lib/node_modules; \
    ln -s $PWD/npm/bin/npm-cli.js /usr/local/bin/npm; ln -s $PWD/npm/bin/npx-cli.js /usr/local/bin/npx; \
    ln -s $PWD/corepack/dist/corepack.js /usr/local/bin/corepack; cd /app; \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if grep -q '"devEngines"' package.json; then export npm_config_force=true npm_config_loglevel=error; fi; \
    if [ -f pnpm-lock.yaml ]; then corepack enable pnpm && pnpm install --frozen-lockfile; \
    elif [ -f yarn.lock ]; then corepack enable yarn && yarn install --frozen-lockfile; \
    elif [ -f bun.lock ] || [ -f bun.lockb ]; then npm install --global --no-audit --no-fund bun && bun install --frozen-lockfile; \
    elif [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then npm ci --no-audit --no-fund; \
    else npm install --no-audit --no-fund; fi

FROM code AS assets-none

FROM assets-${ASSETS} AS build
# Build command (`build` of oxarium.toml); default: the build script of the package.json, if any.
ARG BUILD=""
ARG ASSETS=none
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    if [ -f artisan ]; then export APP_KEY="${APP_KEY:-$KEY_OF_THE_BUILD}"; fi; \
    if grep -qs '"devEngines"' package.json; then export npm_config_force=true npm_config_loglevel=error; fi; \
    if [ -n "$BUILD" ]; then sh -c "$BUILD"; elif [ "$ASSETS" = npm ]; then npm run build; fi && \
    rm -rf node_modules bootstrap/cache/config.php && \
    if [ -f artisan ] && [ -d public ] && [ ! -e public/storage ]; then ln -s ../storage/app/public public/storage; fi && \
    for dir in storage bootstrap/cache var writable runtime tmp logs cache web/assets web/sites/default/files; do \
      if [ -d "$dir" ] && [ ! -L "$dir" ]; then chown -R 10001:10001 "$dir"; fi; done

FROM php AS runtime
WORKDIR /app
COPY --from=build /app ./
# What the code keeps in files beside itself (`KEPT`) lies in /data instead, where a disk can be: `ROOM` is the command
# that puts a link in the place of each.
ARG KEPT=""
ARG ROOM=""
RUN [ -z "$ROOM" ] || sh -ec "$ROOM" room .
# The directory that is served, the port the service listens on and its start command (`start` of
# oxarium.toml, else what detection found). It must listen on $PORT. The
# command is read by the shell at start, so quotes and $PORT in it work.
ARG ROOT=.
ARG PORT=8080
ARG START="exec serve"
ENV PORT=${PORT} SERVE_ROOT=${ROOT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "eval \"$OXARIUM_START\""]
