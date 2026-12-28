#!/usr/bin/env bash
# Builds oxarium-sandbox:1 here and looks at what it has, without a network: images/sandbox/build.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
LOCAL="oxarium-sandbox:1"
docker build -q --pull=false -t "$LOCAL" "$here" >/dev/null
docker run --rm --network none "$LOCAL" sh -euc '
  python --version; pip --version; node --version; npm --version; git --version; rg --version | head -1
  curl --version | head -1
  python -c "import sqlite3, ssl, venv; print(\"python has what most programs import\")"
  python -m venv /tmp/venv && /tmp/venv/bin/pip --version
  test "$(pwd)" = /work && test -s /etc/ssl/certs/ca-certificates.crt
' >&2
docker image inspect --format '{{.Size}}' "$LOCAL" | awk '{ printf "%.0f MB unpacked\n", $1 / 1e6 }' >&2
echo "$LOCAL"
