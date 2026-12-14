#!/usr/bin/env bash
# Control-plane API latency under load (claude4 order 07 #19, order 11) against a running
# integration stack (dev/int-stack.sh up). oha goes straight to the backend container (no
# proxy) with the operator's session cookie, so this measures the API and its control
# Postgres only.
#
#   dev/int-api-load.sh each       # each call alone, 20 clients, 30 s
#   dev/int-api-load.sh mix        # the dashboard's read calls at once: 7 calls x 10 clients
#                                  # = 70 in flight, 20 s (the #19 "70 in flight" mix)
#   dev/int-api-load.sh idle-burst # pairs of (idle IDLE_S, then the mix) and (the mix again,
#                                  # warm): what the first burst after an idle pool costs
#
# Calls: me projects project environments services alerts status (GET) and patch_project
# (PATCH of the project's own name; only in `each`: in the mix all clients would queue on
# the one project row). MIX="me services" overrides the mix, CC its clients per call,
# SECONDS_EACH / SECONDS_MIX the durations, PAIRS (3) and IDLE_S (90) the idle-burst runs,
# BURST_S (3) the length of each burst. Needs oha and jq. OUT (default $TMPDIR/int-api-load)
# keeps oha's JSON per run.
#
# Timed passes wait for a quiet host first: 1-minute load < MAX_LOAD (8), cpu PSI avg10 < 15 %,
# io < 10 %, and, when CHANNEL_LOG names the shared Rust channel's log, no job running there
# and none finished in the last 60 s. QUIET_WAIT_S (900) bounds the wait; the run goes on
# after it with a note, so read the printed PSI before trusting absolute numbers.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=dev/int-lib.sh
. "$here/int-lib.sh"

MODE="${1:-mix}"
OUT="${OUT:-${TMPDIR:-/tmp}/int-api-load}"
mkdir -p "$OUT"
CC="${CC:-10}"
MIX="${MIX:-me projects project environments services alerts status}"
CHANNEL_LOG="${CHANNEL_LOG:-$root/../briefs/rust-channel.log}"
command -v oha >/dev/null || fail "oha is not installed"

psi() { awk -v k="$1" '$1 == "some" { split($2, a, "="); print k " " a[2] "%" }' "/proc/pressure/$1"; }
quiet() {
  local t0=$SECONDS
  busy() { [ -f "$CHANNEL_LOG" ] && [ "$(grep -E ' (start|done) ' "$CHANNEL_LOG" | tail -1 | awk '{ print $2 }')" = start ]; }
  recent() { [ -f "$CHANNEL_LOG" ] && [ $(($(date +%s) - $(stat -c %Y "$CHANNEL_LOG"))) -lt 60 ]; }
  calm() {
    awk '{ split($2, a, "="); exit !(a[2] < 10) }' /proc/pressure/io \
      && awk '{ split($2, a, "="); exit !(a[2] < 15) }' /proc/pressure/cpu \
      && awk -v m="${MAX_LOAD:-8}" '{ exit !($1 < m) }' /proc/loadavg
  }
  until ! busy && ! recent && calm; do
    if [ $((SECONDS - t0)) -ge "${QUIET_WAIT_S:-900}" ]; then
      echo "  quiet: none in ${QUIET_WAIT_S:-900} s, going on: $(psi cpu), $(psi io), load $(cut -d' ' -f1 /proc/loadavg)"
      return 0
    fi
    sleep 10
  done
  echo "  quiet after $((SECONDS - t0)) s: $(psi cpu), $(psi io), load $(cut -d' ' -f1 /proc/loadavg)"
}

operator_session
P=$(ok GET "/v1/workspaces/$WS/projects" | jq -r '.data[0].id // empty')
# A fresh stack has no project: one, with its default environments.
[ -n "$P" ] || P=$(ok POST "/v1/workspaces/$WS/projects" "{\"name\":\"load-$(rand_hex 2)\"}" | jq -r .id)
EN=$(ok GET "/v1/projects/$P/environments" | jq -r '.data[] | select(.name == "production") | .id')
PNAME=$(ok GET "/v1/projects/$P" | jq -r .name)
COOKIE=$(sed 's/^#HttpOnly_//' "$JAR" | awk '!/^#/ && NF >= 7 { printf "%s%s=%s", sep, $6, $7; sep="; " }')
H=(-H "Cookie: $COOKIE" -H "Origin: $ORIGIN")
T="http://$(node_ip backend):8080"
curl -fsS -o /dev/null "${H[@]}" "$T/v1/me" || fail "the session cookie does not authenticate"
declare -A PATHS=([me]="/v1/me" [projects]="/v1/workspaces/$WS/projects" [project]="/v1/projects/$P"
  [environments]="/v1/projects/$P/environments" [services]="/v1/environments/$EN/services"
  [alerts]="/v1/workspaces/$WS/alerts" [status]="/v1/status" [patch_project]="/v1/projects/$P")

run() { # NAME CLIENTS SECONDS TAG
  local m=GET args=(--no-tui --output-format json -z "$3s" -c "$2" "${H[@]}")
  if [ "$1" = patch_project ]; then
    m=PATCH
    args+=(-H 'Content-Type: application/json' -d "{\"name\":\"$PNAME\"}")
  fi
  oha "${args[@]}" -m "$m" "$T${PATHS[$1]}" >"$OUT/$4-$1.json" 2>/dev/null
  jq -r --arg n "$1" --arg c "$2" '"  \($n) c\($c): \(.summary.requestsPerSec|floor) req/s, p50 \((.latencyPercentiles.p50*1000)|floor) ms, p95 \((.latencyPercentiles.p95*1000)|floor) ms, p99 \((.latencyPercentiles.p99*1000)|floor) ms, codes \(.statusCodeDistribution|tojson)"' "$OUT/$4-$1.json"
}
# p95 over every request of a mix run (all calls pooled), from oha's per-run percentiles
# weighted by request count: an approximation, the per-call lines are exact.
pooled() { # TAG
  local f
  for f in "$OUT/$1"-*.json; do jq -c '{r: (.summary.requestsPerSec * .summary.total), p95: .latencyPercentiles.p95}' "$f"; done \
    | jq -rs 'def w: (map(.r) | add) as $t | (map(.r * .p95) | add) / $t; "  all calls: \((map(.r) | add) | floor) requests, request-weighted p95 \((w * 1000) | floor) ms"'
}
# Server connections the backend holds on its control database right now.
pool() {
  nx postgres psql -U oxarium -d oxarium -tAc \
    "SELECT count(*) FILTER (WHERE state = 'idle') || ' idle, ' || count(*) FILTER (WHERE state <> 'idle') || ' busy'
       FROM pg_stat_activity WHERE usename = 'oxarium_app' AND backend_type = 'client backend'"
}
mix() { # SECONDS TAG
  local n
  rm -f "$OUT/$2"-*.json
  echo "-- $2: mix of $(wc -w <<<"$MIX") calls x $CC clients, $1 s; pool before: $(pool)"
  for n in $MIX; do run "$n" "$CC" "$1" "$2" & done
  wait
  pooled "$2"
}

echo "== $(date -u +%T) backend image $(docker inspect -f '{{.Config.Image}} {{.Image}}' "$(cname backend)" | cut -c1-40), mode $MODE"
case "$MODE" in
  each)
    quiet
    for n in me projects project environments services alerts status patch_project; do run "$n" 20 "${SECONDS_EACH:-30}" "each"; done
    ;;
  mix)
    quiet
    mix "${SECONDS_MIX:-20}" mix
    ;;
  idle-burst)
    for i in $(seq 1 "${PAIRS:-3}"); do
      quiet
      echo "-- pair $i: idle ${IDLE_S:-90} s"
      sleep "${IDLE_S:-90}"
      mix "${BURST_S:-3}" "cold$i"
      mix "${BURST_S:-3}" "warm$i"
    done
    ;;
  *) fail "unknown mode $MODE (each, mix, idle-burst)" ;;
esac
docker stats --no-stream --format '{{.Name}} CPU {{.CPUPerc}} mem {{.MemUsage}}' "$(cname backend)" "$(cname postgres)"
