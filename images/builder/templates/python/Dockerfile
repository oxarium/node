# Python: the newest one that everything the project needs has finished packages for, or the one it asks for.
# uv installs, whichever file the project keeps its list in. Base images are pinned by digest.
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f
ARG BASE_IMAGE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

FROM ${UV_IMAGE} AS uv

FROM ${BASE_IMAGE} AS base
# Packages of the system that some of Python's stand on.
ARG SYSTEM=""
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates $SYSTEM >/dev/null && rm -rf /var/lib/apt/lists/* && \
    groupadd -g 10001 app && useradd -u 10001 -g app -M -d /app -s /usr/sbin/nologin app

FROM base AS build
COPY --from=uv /uv /uvx /usr/local/bin/
ENV UV_PYTHON_INSTALL_DIR=/python UV_PYTHON_PREFERENCE=only-managed UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 \
    UV_NO_PROGRESS=1 UV_TORCH_BACKEND=cpu PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
# What compiles them, where there is nothing finished to fetch.
ARG SYSTEM_BUILD=""
RUN if [ -n "$SYSTEM_BUILD" ]; then apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev $SYSTEM_BUILD >/dev/null; fi
# The Python that the project asks for, as `>=3.10,<3.13` or `3.12`.
ARG PYTHON=""
# Packages that it does not name itself, such as the server that answers for it.
ARG ADD=""
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/install-packages
#!/bin/sh
fail() { echo "Error: $1"; exit 1; }
try() {
    { "$@" 2>&1; echo $? >/tmp/ended; } | tee /tmp/said
    return "$(cat /tmp/ended)"
}
# The shell of Windows writes UTF-16: `pip freeze > requirements.txt`.
for file in requirements.txt requirements/*.txt; do
    [ "$(head -c 2 "$file" 2>/dev/null | od -An -tx1 | tr -d ' ')" = fffe ] || continue
    iconv -f UTF-16 -t UTF-8 "$file" | tr -d '\r' >/tmp/text && cat /tmp/text >"$file"
done
# One list, whichever file the project keeps it in.
if [ -f uv.lock ]; then
    needed=/tmp/needed.txt
    uv export --quiet --frozen --no-dev --no-emit-workspace --no-hashes -o $needed || exit 1
elif [ -f poetry.lock ]; then
    needed=/tmp/needed.txt
    uvx --quiet --from 'poetry>=2,<3' --with poetry-plugin-export poetry export --quiet --without-hashes --only main -o $needed || exit 1
elif [ -f Pipfile.lock ]; then
    needed=/tmp/needed.txt
    uvx --quiet pipenv requirements > $needed || exit 1
elif [ -f requirements.txt ]; then needed=requirements.txt
elif [ -f pyproject.toml ]; then needed=pyproject.toml
elif [ -f setup.py ]; then needed=setup.py
else : > /tmp/needed.txt; needed=/tmp/needed.txt; fi
: > /tmp/add.txt
set -f
for package in $ADD; do echo "$package" >> /tmp/add.txt; done

# These are written in C or Rust: compiling them takes tools and minutes, so a Python counts that they are finished for.
set --
for package in aiohttp argon2-cffi-bindings asyncpg bcrypt blis cffi cryptography faiss-cpu gevent greenlet grpcio httptools \
    lightgbm llvmlite lxml markupsafe matplotlib msgpack numba numpy onnxruntime opencv-python opencv-python-headless orjson pandas \
    pillow psycopg-binary psycopg2-binary pyarrow pydantic-core pyyaml regex rpds-py safetensors scikit-learn scipy sentencepiece \
    shapely spacy sqlalchemy tensorflow thinc tiktoken tokenizers torch torchvision uvloop xgboost; do
    set -- "$@" --only-binary "$package"
done
lock() {
    version=$1
    shift
    uv pip compile --quiet --no-header --no-annotate --python "$version" "$@" -o /tmp/locked.txt "$needed" /tmp/add.txt
}
fits() { [ -z "$PYTHON" ] || uv python list --only-downloads "$PYTHON" 2>/dev/null | grep -q "cpython-$1\."; }
# Django starts only with a Python that its version knows: later ones have lost modules that it stands on.
knows() {
    case $(sed -nE 's/^django==([0-9]+\.[0-9]+).*/\1/p' /tmp/locked.txt) in
        1.*) newest=8 ;;
        2.* | 3.0 | 3.1) newest=9 ;;
        3.2 | 4.0) newest=10 ;;
        4.1) newest=11 ;;
        4.2 | 5.0) newest=12 ;;
        5.1) newest=13 ;;
        *) return 0 ;;
    esac
    [ "${1#3.}" -le "$newest" ]
}
chosen="" first=""
# 3.15 is new: only who asks for it gets it.
for version in 3.14 3.13 3.12 3.11 3.10 3.9 3.8 3.15; do
    fits $version || continue
    [ $version != 3.15 ] || [ -z "$first" ] || break
    first=${first:-$version}
    lock $version "$@" 2>/tmp/why || continue
    chosen=$version
    ! knows $version || break
done
[ -n "$first" ] || fail "there is no Python $PYTHON"
if [ -z "$chosen" ]; then
    echo "Not everything it needs is finished for any Python: fetching a compiler."
    apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc g++ make libc6-dev pkg-config git >/dev/null
    chosen=$first
    try lock "$chosen" || exit 1
fi
# SQLAlchemy 2.1 looks for psycopg where the versions before it took psycopg2.
if grep -q '^sqlalchemy==2\.[1-9]' /tmp/locked.txt && grep -q '^psycopg2' /tmp/locked.txt && ! grep -q '^psycopg==' /tmp/locked.txt; then
    echo 'psycopg[binary]' >> /tmp/add.txt
    lock "$chosen" "$@" 2>/dev/null
fi
# Django before 4.2 speaks with psycopg2 alone.
if grep -qE '^django==([123]\.|4\.[01]\.)' /tmp/locked.txt && grep -qxF 'psycopg[binary]' /tmp/add.txt; then
    sed -i 's/^psycopg\[binary\]$/psycopg2-binary/' /tmp/add.txt
    lock "$chosen" "$@" 2>/dev/null
fi
echo "Python $chosen"
uv venv --quiet --allow-existing --python "$chosen" /app/.venv || exit 1
# The others that were looked at.
find /python -mindepth 1 -maxdepth 1 ! -name '.*' ! -name "cpython-$chosen.*" ! -name "cpython-$chosen-*" -exec rm -rf {} +
install() { uv pip install --python /app/.venv/bin/python -r /tmp/locked.txt; }
try install && exit 0
if ! command -v gcc >/dev/null || ! command -v git >/dev/null; then
    echo "A package is built here or comes from Git: fetching a compiler and git, then once more."
    apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc g++ make libc6-dev pkg-config git >/dev/null
    try install && exit 0
fi
exit 1
SCRIPT
# First only what installing reads, so that a change of the code keeps this layer.
COPY --parents requirement*.txt* requirements* pyproject.toml* uv.lock* poetry.lock* Pipfile* setup.py* setup.cfg* .python-version* ./
RUN install-packages || { echo "Installing needs more than the lists of packages: once more, with the whole project."; touch /install-again; }
COPY . .
RUN if [ -f /install-again ]; then install-packages || { echo "Error: the packages could not be installed"; exit 1; }; fi
# A project that is a package itself is installed too; its own folder is still the first place it is looked for in.
RUN if [ -f pyproject.toml ] && grep -q '^\[build-system\]' pyproject.toml; then \
        uv pip install --quiet --python /app/.venv/bin/python --no-deps . || echo "The project itself is not installed as a package: it runs from its folder."; fi
# The settings of a Django project, behind what a server has to add to them.
ARG DJANGO=""
COPY <<'SETTINGS' /etc/oxarium/python/oxarium_settings.py
"""The settings of the project, and where they say nothing what a server needs.

Set DJANGO_SETTINGS_MODULE to the project's own settings to do without.
"""

import importlib
import os
from urllib.parse import parse_qsl, unquote, urlsplit

_own = importlib.import_module(os.environ["OXARIUM_DJANGO_SETTINGS"])
globals().update({name: value for name, value in vars(_own).items() if name.isupper()})
_given = globals()

# A project that names no host answers only the computer it is written on, and one that names some may not know the
# address that it has here. Nothing comes here but requests for this app's own addresses.
_hosts = _given.get("ALLOWED_HOSTS") or ["*"]
_own_hosts = {urlsplit(os.environ.get(name, "")).hostname for name in ("OXARIUM_URL", "OXARIUM_SERVICE_URL")}
ALLOWED_HOSTS = [*([_hosts] if isinstance(_hosts, str) else _hosts), *sorted(_own_hosts - {None})]
if os.environ.get("OXARIUM_BUILDING") and not _given.get("SECRET_KEY"):
    SECRET_KEY = "only while it is built"

# The files of the admin and of the project: gunicorn answers none of them.
STATIC_URL = _given.get("STATIC_URL") or "static/"
STATIC_ROOT = os.path.abspath(_given.get("STATIC_ROOT") or "/app/staticfiles")
if not STATIC_ROOT.startswith("/app/"):
    # A folder of the machine that it once ran on.
    STATIC_ROOT = "/app/staticfiles"
_middleware = list(_given.get("MIDDLEWARE") or [])
if not any("whitenoise" in name for name in _middleware):
    _after = "django.middleware.security.SecurityMiddleware"
    _at = _middleware.index(_after) + 1 if _after in _middleware else 0
    MIDDLEWARE = _middleware[:_at] + ["whitenoise.middleware.WhiteNoiseMiddleware"] + _middleware[_at:]

# The file of SQLite would be gone with the next deployment.
_url = os.environ.get("DATABASE_URL", "")
_default = (_given.get("DATABASES") or {}).get("default") or {}
_engine = _default.get("ENGINE", "").rsplit(".", 1)[-1]
if _url.startswith(("postgres://", "postgresql://")) and _engine in ("", "dummy", "sqlite3"):
    _at = urlsplit(_url)
    DATABASES = {
        **(_given.get("DATABASES") or {}),
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": unquote(_at.path.lstrip("/")),
            "USER": unquote(_at.username or ""),
            "PASSWORD": unquote(_at.password or ""),
            "HOST": _at.hostname or "",
            "PORT": _at.port or "",
            "OPTIONS": dict(parse_qsl(_at.query)),
        },
    }
SETTINGS
COPY --chmod=0755 <<'SCRIPT' /usr/local/bin/collect-static
#!/bin/sh
# Django's static files in one folder. Settings that want a variable which is not there yet get something in its place.
export PYTHONPATH=/etc/oxarium/python OXARIUM_DJANGO_SETTINGS=$DJANGO DJANGO_SETTINGS_MODULE=oxarium_settings OXARIUM_BUILDING=1
left=30
until python manage.py collectstatic --noinput >/tmp/said 2>&1; do
    name=$(sed -nE "s/^KeyError: '([A-Za-z_][A-Za-z0-9_]*)'\$/\1/p; s/.*Set the ([A-Za-z_][A-Za-z0-9_]*) environment variable.*/\1/p; s/.*UndefinedValueError: ([A-Za-z_][A-Za-z0-9_]*) not found.*/\1/p" /tmp/said | tail -n 1)
    left=$((left - 1))
    if [ -z "$name" ] || [ "$left" = 0 ] || printenv "$name" >/dev/null; then
        tail -n 3 /tmp/said
        echo "Django's static files are collected at each start: the settings need something that is not there while it is built."
        touch /etc/oxarium/python/collect-at-start
        exit 0
    fi
    case $name in
        DATABASE_URL | *POSTGRES*URL*) value=postgres://build@127.0.0.1/build ;;
        *REDIS* | *CACHE_URL | *BROKER*) value=redis://127.0.0.1/0 ;;
        *_URL | *_URI | *_ORIGIN) value=https://localhost ;;
        *) value=0 ;;
    esac
    export "$name=$value"
done
tail -n 1 /tmp/said
SCRIPT
# Extra build command (`build` of oxarium.toml), after the dependencies.
ARG BUILD=""
# Build-time variables (`build_env`) arrive as an optional secret file of
# KEY=VALUE lines, so they are not stored in an image layer.
# Another value with every change of them: the cache does not look into a secret.
ARG BUILD_ENV_MARK=""
RUN --mount=type=secret,id=oxarium_build_env,target=/run/oxarium/build.env \
    set -a; if [ -f /run/oxarium/build.env ]; then . /run/oxarium/build.env; fi; set +a; \
    export PATH="/app/.venv/bin:$PATH"; \
    if [ -n "$BUILD" ]; then sh -c "$BUILD" || exit 1; fi; \
    if [ -n "$DJANGO" ]; then \
        DJANGO=$DJANGO collect-static; \
        if grep -qE '^DEBUG *= *True' "$(echo "$DJANGO" | tr . /).py" 2>/dev/null; then \
            echo "DEBUG is True in $DJANGO: a visitor who meets an error sees your code and settings. Set it to False for a site that others use."; fi; \
    fi

FROM base AS runtime
WORKDIR /app
ARG DJANGO=""
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH=/app/.venv/bin:$PATH HOME=/app HOST=0.0.0.0 \
    FORWARDED_ALLOW_IPS=* GUNICORN_CMD_ARGS="--threads 8" GRADIO_SERVER_NAME=0.0.0.0 UVICORN_HOST=0.0.0.0 FLASK_RUN_HOST=0.0.0.0 \
    PYTHONPATH=${DJANGO:+/etc/oxarium/python} OXARIUM_DJANGO_SETTINGS=${DJANGO} DJANGO_SETTINGS_MODULE=${DJANGO:+oxarium_settings}
COPY --from=build /etc/oxarium/python /etc/oxarium/python
COPY --from=build /python /python
# The packages are a layer of their own: they stay when only the code changes.
COPY --from=build /app/.venv /app/.venv
COPY --from=build --chown=10001:10001 --exclude=.venv /app ./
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
ENV PORT=${PORT} GRADIO_SERVER_PORT=${PORT} UVICORN_PORT=${PORT} FLASK_RUN_PORT=${PORT} OXARIUM_START=${START}
USER 10001:10001
EXPOSE ${PORT}
CMD ["sh", "-c", "[ ! -f /etc/oxarium/python/collect-at-start ] || python manage.py collectstatic --noinput; eval \"$OXARIUM_START\""]
