#!/usr/bin/env bash
# Builds the docker compose self-host bundle: compose.yaml with every image pinned by digest,
# .env.example, the setup command, the roles script, the README. Run from anywhere in a checkout
# that has node/ and backend/ side by side (as the release workflow does).
#   IMAGE_CONSOLE=ghcr.io/oxarium/console@sha256:… IMAGE_NODE=… IMAGE_AGENT=… IMAGE_ROUTER=…
#   IMAGE_HTTP_ROUTER=… IMAGE_POSTGRES=… IMAGE_ANALYTICS=… [IMAGE_CONTROL_POSTGRES=…]
#   dist/compose/make-bundle.sh <out-dir>
# Every image must be given by digest (name@sha256:…); a tag is refused.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${1:?usage: make-bundle.sh <out-dir>}

pin() { # name env-var: the image by digest, or exit
  local ref=${!2:-}
  [[ $ref == *@sha256:* ]] || { echo "make-bundle: $2 must be an image by digest (got '${ref}')" >&2; exit 1; }
  printf '%s' "$ref"
}
control=${IMAGE_CONTROL_POSTGRES:-}
if [[ -z $control ]]; then
  control=$(sed -n 's/^  control-postgres: &control-postgres-image //p' "$here/compose.yaml")
  echo "make-bundle: IMAGE_CONTROL_POSTGRES not given, resolving $control" >&2
  control=$(docker buildx imagetools inspect "$control" --format '{{.Name}}@{{.Manifest.Digest}}')
fi
[[ $control == *@sha256:* ]] || { echo "make-bundle: control Postgres image not by digest" >&2; exit 1; }

pins=()
for pair in console:IMAGE_CONSOLE node:IMAGE_NODE agent:IMAGE_AGENT router:IMAGE_ROUTER \
  http-router:IMAGE_HTTP_ROUTER postgres:IMAGE_POSTGRES analytics:IMAGE_ANALYTICS; do
  ref=$(pin "${pair%%:*}" "${pair#*:}")
  pins+=("${pair%%:*}=$ref")
done
pins+=("control-postgres=$control")
mkdir -p "$out"

python3 -I - "$here/compose.yaml" "$out/compose.yaml" "${pins[@]}" <<'EOF'
import re, sys
src, dst, *pins = sys.argv[1:]
text = open(src).read()
for pin in pins:
    name, ref = pin.split("=", 1)
    text, n = re.subn(rf"^(  {re.escape(name)}: &{re.escape(name)}-image ).*$", lambda m: m.group(1) + ref, text, flags=re.M)
    if n != 1:
        sys.exit(f"make-bundle: no x-images line for {name}")
open(dst, "w").write(text)
EOF

install -m 0644 "$here/.env.example" "$out/.env.example"
install -m 0755 "$here/oxarium" "$out/oxarium"
install -m 0644 "$here/README.md" "$out/README.md"
install -m 0644 "$root/backend/scripts/db-roles.sql" "$out/db-roles.sql"
(cd "$out" && sha256sum compose.yaml .env.example oxarium README.md db-roles.sql > SHA256SUMS)
echo "bundle in $out"
