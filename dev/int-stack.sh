#!/usr/bin/env bash
# The integration stack on its own: real control plane, registry, S3 store and
# the dev nodes with managed databases enabled, for test suites of other
# repositories (../cli, ../dashboard) and for manual work.
#
#   dev/int-stack.sh up      build, start, first-run setup, join edge/db/dbp/node1,
#                            wait for the DB router; prints how to reach it.
#                            On a running stack: update it in place (images,
#                            compose settings) and keep its data, operator and
#                            certificates
#   dev/int-stack.sh up --fresh   remove the running stack first, then as above
#   dev/int-stack.sh info    the same summary for a running stack
#   dev/int-stack.sh down    remove everything (containers, volumes, secrets)
#
# Environment for `up`:
#   REQUIRE_MFA=false        the operator account gets no TOTP (CLI e2e)
#   INT_EMAIL, INT_PASSWORD  operator account (default: random, saved in
#                            dev/.integration/admin.json)
#   NO_SETUP=1               start and stop before first-run setup: the caller
#                            does setup itself and then runs `dev/int-stack.sh join`
#   SKIP_BUILD=1             reuse the images of the last run
#   INT_APPS=1               compute: the edge's HTTP router, builds, apps
#   INT_SIGNIN=1             end-user sign-in on <workspace>.auth.int.test
#                            (needs INT_APPS=1); mail in files: dev/int-mail.sh
#   INT_BILLING=1            checkout: Xendit test connections go to a stand-in
#                            (dev/int-xendit.mjs) on 127.0.0.1:5593
#   INT_S3=external          no SeaweedFS: R2 (or any S3) from BACKUP_S3_* in the
#                            environment, under INT_S3_PREFIX; see dev/int-lib.sh
#
#   dev/int-stack.sh join    (after NO_SETUP=1) sign in with INT_EMAIL /
#                            INT_PASSWORD [/ INT_TOTP_SECRET] and join the nodes
#
# Compose project `oxarium-int`; host ports 8580 (API), 8590 (agents), 5580
# (Postgres), 5590 (registry). The development stack is not touched.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=dev/int-lib.sh
. "$here/int-lib.sh"
FAIL_LOGS="backend edge db"

join_all() {
  local n
  for n in edge:edge db:db-free dbp:db-paid node1:compute; do join_node "${n%%:*}" "${n##*:}"; done
  wait_for "edge, db, dbp and node1 ready and healthy" 90 nodes_healthy edge db dbp node1
  router_running() { ok GET /v1/admin/workloads | jq -e '.data[] | select(.name == "db-router") | .status.running >= 1' >/dev/null; }
  wait_for "the db-router workload running on edge" 300 router_running
  curl -fsS "$API/v1/meta" | jq -e '.features | index("databases")' >/dev/null || fail "the backend does not offer databases"
}
# joined: the control plane already has four ready, healthy nodes (a stack
# updated in place keeps its nodes; their state volumes keep the identities).
joined() {
  ok GET /v1/admin/nodes | jq -e '[.data[] | select(.status == "ready" and .health == "healthy")] | length >= 4' >/dev/null
}
info() {
  cat <<TXT
stack:        compose project $PROJECT
API:          $API   (Origin $ORIGIN)
setup token:  SETUP_TOKEN in $ENVFILE
operator:     $CREDS (email, password, totp_secret)
edge node:    $(cname edge) ($(node_ip edge)); DB router pg listener on its overlay address :5432
$(if [ -n "$(env_value INT_AUTH_DOMAIN)" ]; then
    echo "sign-in:      https://<workspace slug>.$(env_value INT_AUTH_DOMAIN) on the edge ($(node_ip edge):443), certificate from $STATE/tls/ca.pem"
    echo "mail:         dev/int-mail.sh [ADDRESS] (newest message the backend wrote, to ADDRESS)"
  fi)
remove:       dev/int-stack.sh down
TXT
}

case "${1:-}" in
  up)
    case "${2:-}" in
      --fresh) stack_up fresh ;;
      '') stack_up ;;
      *) fail "unknown option ${2}: dev/int-stack.sh up [--fresh]" ;;
    esac
    if [ "${NO_SETUP:-0}" = 1 ]; then info; exit 0; fi
    operator_session
    if [ "$STACK_FRESH" = 1 ] || ! joined; then join_all; fi
    info
    ;;
  join)
    if [ ! -f "$CREDS" ]; then
      [ -n "${INT_EMAIL:-}" ] && [ -n "${INT_PASSWORD:-}" ] || fail "INT_EMAIL and INT_PASSWORD are required"
      (umask 077 && jq -n --arg e "$INT_EMAIL" --arg p "$INT_PASSWORD" --arg s "${INT_TOTP_SECRET:-}" \
        '{email: $e, password: $p, totp_secret: $s}' >"$CREDS")
    fi
    operator_session
    join_all
    info
    ;;
  info) info ;;
  down) stack_down; echo "stack $PROJECT removed" ;;
  *) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
