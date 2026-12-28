# oxarium-sandbox: what a sandbox has when nobody names an image for it (contract sandboxes.md). Debian with Python, Node,
# git, curl and ripgrep, and the small tools that people and agents reach for without thinking.
#
# It has no program of its own to start: a sandbox starts the agent's, and what runs in it is asked for. The base is pinned
# by digest; Debian's packages are those of the day of the release, which pins the digest of all of it.
FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6

RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends \
        ca-certificates curl file git jq less make openssh-client patch procps python3 python3-pip python3-venv ripgrep \
        sqlite3 unzip xz-utils zip; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/log/*; \
    ln -s python3 /usr/bin/python

# Nobody has another Python in here that `pip install` could break, and what a cache would be good for is over with the
# sandbox.
ENV PIP_BREAK_SYSTEM_PACKAGES=1 PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1 NPM_CONFIG_UPDATE_NOTIFIER=false NPM_CONFIG_FUND=false NPM_CONFIG_AUDIT=false
WORKDIR /work
CMD ["bash"]
