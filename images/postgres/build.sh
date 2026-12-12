#!/bin/sh
# Builds oxarium-postgres and pushes it to the dev registry
# (dev/compose.dataplane.yaml, 127.0.0.1:5490).
#   images/postgres/build.sh [registry]
# Prints the pushed reference with its digest (what desired states use).
set -eu
cd "$(dirname "$0")"
REGISTRY="${1:-127.0.0.1:5490}"
TAG="18.7-1"
LOCAL="oxarium-postgres:$TAG"

docker build --pull=false -t "$LOCAL" .
docker tag "$LOCAL" "$REGISTRY/oxarium/postgres:$TAG"
docker push -q "$REGISTRY/oxarium/postgres:$TAG" >/dev/null
digest="$(docker buildx imagetools inspect "$REGISTRY/oxarium/postgres:$TAG" --format '{{json .Manifest.Digest}}' 2>/dev/null | tr -d '"')" || digest=""
if [ -z "$digest" ]; then
  digest="$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$REGISTRY/oxarium/postgres:$TAG" | sed -n 's/.*@//p' | head -n1)"
fi
echo "oxarium/postgres:$TAG@$digest"
