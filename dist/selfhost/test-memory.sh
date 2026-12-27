#!/bin/bash
# How much memory the HTTP router gets (oxarium-install): what an install writes for the server's memory, and how an
# upgrade counts what is left of it, in a real Postgres with the backend's columns. What the upgrade does then is in
# test-upgrade.sh. It wants a Postgres that runs, root, and no database "oxarium".
set -euo pipefail
cd "$(dirname "$0")"
fail() { echo "FAILED: $*" >&2; exit 1; }
is() { # what got wanted
  [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"
}

# --- the installer's own functions and constants ---
eval "$(grep '^HTTP_ROUTER_WHOLE_FROM=' oxarium-install)"
for f in mem_mb small_server platform_db memory_left; do
  code=$(sed -n "/^$f() {.*}/p" oxarium-install)
  [ -n "$code" ] || code=$(sed -n "/^$f() {/,/^}/p" oxarium-install)
  [ -n "$code" ] || fail "$f is not in oxarium-install"
  eval "$code"
done

# --- an install ---
is "the memory of this machine" "$(mem_mb)" $(($(getconf _PHYS_PAGES) * $(getconf PAGESIZE) / 1048576))
is "both routers of a server with 1 GB" "$(small_server 1799 | tail -2 | xargs)" "ROUTER_MEMORY_MB=128 HTTP_ROUTER_MEMORY_MB=128"
is "one sold as 2 GB" "$(small_server 1800)" "$(small_server 1799 | grep -v '^HTTP_ROUTER_')"
is "one that shows a little less than 2048" "$(small_server 2047)" "$(small_server 1800)"
is "one with more" "$(small_server 2048)" ""
is "where an install writes it" "$(sed -n '/^cmd_install() {/,/^}/p' oxarium-install | grep -cxF '    small_server "$MEM_MB"')" 1
echo "ok: from $HTTP_ROUTER_WHOLE_FROM MiB on an install leaves the HTTP router its default"

# --- what is left of a server's memory ---
(cd / && runuser -u postgres -- createdb oxarium) || fail "no Postgres, or a server of Oxarium: not here"
trap 'cd / && runuser -u postgres -- dropdb oxarium' EXIT
# It joined with 1 GB and has 2 now. What it joined with counts no more.
mem_mb() { echo 1974; }
platform_db "
  CREATE TABLE nodes (id int PRIMARY KEY, pool text, status text, memory_bytes bigint);
  CREATE TABLE system_workloads (id int, name text);
  CREATE TABLE instances (node_id int, workload_id int, kind text, spec jsonb, memory_bytes bigint);
  INSERT INTO nodes VALUES (1, 'system', 'ready', 964::bigint << 20), (2, 'system', 'removed', 512::bigint << 20);
  INSERT INTO system_workloads VALUES (1, 'db-router'), (2, 'http-router'), (3, 'data')"
left() { # what, its workload, kind, spec and MiB, what is left then
  platform_db "INSERT INTO instances VALUES (1, $2, '$3', '$4', $5::bigint << 20)"
  is "what is left beside $1" "$(memory_left)" "$6"
}
is "what is left of an empty one" "$(memory_left)" 1718
left "the Postgres router" 1 container '{}' 128 1718
left "the HTTP router" 2 container '{}' 128 1718
left "a database that may sleep" NULL postgres '{"sleep_after_s": 300}' 128 1686
left "a database that never sleeps" NULL postgres '{"sleep_after_s": null}' 256 1430
left "an app that never sleeps" NULL container '{"service": {}}' 256 1302
left "an app that may sleep" NULL container '{"service": {}, "sleep_after_s": 300}' 128 1270
left "a build" NULL build '{"sleep_after_s": 300}' 1024 246
left "the Data API's service" 3 container '{}' 64 182
left "one more than there is room for" NULL postgres '{}' 512 -330
echo "ok: what is left is counted as the scheduler counts it"
mem_mb() { echo 3908; }
is "what is left once it has 4 GB" "$(memory_left)" 1604
mem_mb() { echo 964; }
is "what is left with 1 GB again" "$(memory_left)" -1340
echo "ok: with the memory that the server has now"
mem_mb() { echo 1974; }
platform_db "ALTER TABLE nodes ADD COLUMN workload_memory_bytes bigint"
is "what is left where the agent says nothing of it" "$(memory_left)" -330
platform_db "UPDATE nodes SET workload_memory_bytes = 1530::bigint << 20"
is "what is left of what all containers may hold" "$(memory_left)" -518
echo "ok: with what all containers may hold together, where the agent says so"
