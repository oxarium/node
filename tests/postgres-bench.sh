#!/usr/bin/env bash
# What the settings of a managed Postgres are worth: pgbench against the image's base with the
# configuration the agent writes. The variants run in turns, each on a fresh copy of the same data.
#
#   tests/postgres-bench.sh settings|pool OUT_DIR
#   env: ROUNDS (3), CPUS (the server's, "0-1"), CLIENT_CPUS ("2-3"), MEMORY (512m), SCALE (20)
#
# settings: today's settings with 5 and 15 connections against candidates with 15; reads, writes,
#   bulk inserts, sorts, an index. pool: 5 to 45 connections with one set of settings.
# Writes OUT_DIR/runs.jsonl and OUT_DIR/report.md.
set -euo pipefail
mode=${1:?settings or pool} out=${2:?OUT_DIR}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ROUNDS=${ROUNDS:-3} CPUS=${CPUS:-0-1} CLIENT_CPUS=${CLIENT_CPUS:-2-3} MEMORY=${MEMORY:-512m} SCALE=${SCALE:-20}
mkdir -p "$out"; out=$(cd "$out" && pwd)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/pgbench.XXXXXX"); mkdir -p "$work/conf" "$work/log"; chmod 777 "$work/log"
image=$(sed -n 's/^FROM \(postgres:[^ ]*\).*/\1/p' "$root/images/postgres/Dockerfile" | head -1)
bin=/usr/lib/postgresql/18/bin
name=pg-bench-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; sudo rm -rf -- "$work"' EXIT

cp "$root/images/postgres/postgresql.base.conf" "$work/conf/base.conf"
echo 'local all all trust
host all all 127.0.0.1/32 trust' > "$work/conf/pg_hba.conf"
: > "$work/conf/pg_ident.conf"
platform=$(awk '/^pub const PLATFORM_CONF/{f=1;next} /^";/{f=0} f' "$root/src/postgres/files.rs")
prewarm=$(awk '/^pub const PREWARM_CONF/{f=1;next} /^";/{f=0} f' "$root/src/postgres/files.rs")
[ -n "$platform" ] && [ -n "$prewarm" ]

conf() { # settings, ';' between them
  {
    echo "include '/conf/base.conf'"; echo "$platform"; echo "$prewarm"
    echo "superuser_reserved_connections = 2
reserved_connections = 1
listen_addresses = '127.0.0.1'
unix_socket_directories = '/tmp'
hba_file = '/conf/pg_hba.conf'
ident_file = '/conf/pg_ident.conf'
archive_mode = on
archive_timeout = 300
archive_command = '/bin/true'"
    tr ';' '\n' <<<"$1"
  } > "$work/conf/postgresql.conf"
}
start() { # data-dir
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --user 999:999 --cpuset-cpus "$CPUS" --memory "$MEMORY" --memory-swap "$MEMORY" \
    --shm-size 256m -v "$1:/data" -v "$work/conf:/conf:ro" --entrypoint "$bin/postgres" "$image" \
    -D /data -c config_file=/conf/postgresql.conf >/dev/null
  for _ in $(seq 120); do docker exec "$name" "$bin/pg_isready" -q -h /tmp && return; sleep 0.25; done
  docker logs "$name" >&2; exit 1
}
sql() { docker exec "$name" "$bin/psql" -h /tmp -U postgres -d bench -XAtqc "$1"; }
stop() { docker stop -s SIGINT -t 60 "$name" >/dev/null; }
bench() { # label clients seconds pgbench-args… → "tps p50 p95 p99" (ms)
  local label=$1 clients=$2 seconds=$3; shift 3
  rm -f "$work/log/"*
  docker run --rm --network "container:$name" --cpuset-cpus "$CLIENT_CPUS" --user 999:999 -v "$work/log:/log" \
    -v "$work/scripts:/scripts:ro" --entrypoint "$bin/pgbench" "$image" -h 127.0.0.1 -U postgres -n -M prepared \
    -c "$clients" -j 2 -T "$seconds" --log --log-prefix=/log/t --sampling-rate="${RATE:-1}" "$@" bench > "$work/log.txt" 2>&1 ||
    { cat "$work/log.txt" >&2; return 1; }
  python3 -I - "$work" <<'PY'
import glob, re, sys
text = open(sys.argv[1] + "/log.txt").read()
tps = float(re.search(r"tps = ([\d.]+)", text).group(1))
times = sorted(int(line.split()[2]) for f in glob.glob(sys.argv[1] + "/log/t*") for line in open(f))
at = lambda q: times[min(len(times) - 1, int(len(times) * q))] / 1000 if times else 0
print(f"{tps:.1f} {at(.5):.3f} {at(.95):.3f} {at(.99):.3f}")
PY
}
record() { # json fields as jq args
  jq -cn "$@" '$ARGS.named' | tee -a "$out/runs.jsonl"
}
fresh() { # a copy of the data, the page cache of the last run gone, the table read once
  sudo rm -rf "$work/data"; sudo cp -a "$work/base" "$work/data"; sync
  echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
  start "$work/data"
  sql "select pg_prewarm('pgbench_accounts', 'read'), pg_prewarm('pgbench_accounts_pkey', 'read')" >/dev/null
}

mkdir -p "$work/scripts"
cat > "$work/scripts/insert.sql" <<'S'
insert into items (owner, title, body, price) select (random() * 1000)::int, 'item ' || g, repeat(md5(g::text), 6), g from generate_series(1, 500) g;
S
cat > "$work/scripts/sort.sql" <<'S'
\set from random(1, 100000 * :scale - 25000)
select count(*) from (select aid, abalance, md5(aid::text) h from pgbench_accounts where aid between :from and :from + 25000 order by h) s;
S

# The data, once.
sudo install -d -o 999 -g 999 -m 0700 "$work/base"
docker run --rm --user 999:999 -v "$work/base:/data" --entrypoint "$bin/initdb" "$image" -D /data -U postgres --locale=C.UTF-8 --data-checksums >/dev/null
conf "shared_buffers = 128MB;max_connections = 30;max_wal_size = 2GB;maintenance_work_mem = 128MB"
start "$work/base"
docker exec "$name" "$bin/createdb" -h /tmp -U postgres bench
docker exec "$name" "$bin/pgbench" -h /tmp -U postgres -i -q -s "$SCALE" bench 2>&1 | tail -1
sql "create table items (id bigint generated always as identity primary key, owner int not null, title text not null, body text not null, price bigint not null, created_at timestamptz not null default now()); create index on items (owner)"
sql "create extension pg_prewarm"
sql "vacuum analyze" ; stop
: > "$out/runs.jsonl"

today="shared_buffers = 32MB;work_mem = 2MB;max_connections = 20"
next="shared_buffers = 64MB;work_mem = 4MB;max_connections = 60;effective_cache_size = 384MB;maintenance_work_mem = 64MB;max_wal_size = 1GB;autovacuum_max_workers = 3;autovacuum_naptime = 30s"
if [ "$mode" = settings ]; then
  variants=("today, 5|5|$today" "today, 15|15|$today" "next, 15|15|$next" "next, wal_buffers 16MB|15|$next;wal_buffers = 16MB"
    "next, io workers|15|$next;io_method = worker" "next, shared_buffers 128MB|15|$next;shared_buffers = 128MB")
else
  variants=(); for c in 5 10 15 20 30 45; do variants+=("$c|$c|$next"); done
fi
for round in $(seq "$ROUNDS"); do
  for v in "${variants[@]}"; do
    IFS='|' read -r label clients settings <<<"$v"
    conf "$settings"; fresh
    read -r r_tps r50 r95 r99 < <(RATE=0.2 bench read "$clients" "$([ "$mode" = settings ] && echo 20 || echo 10)" -S)
    sql "checkpoint; select pg_stat_reset_shared('wal'); select pg_stat_reset_shared('checkpointer')" >/dev/null
    read -r w_tps w50 w95 w99 < <(bench write "$clients" "$([ "$mode" = settings ] && echo 60 || echo 25)" -N)
    read -r checkpoints wal_full wal_mb < <(sql "select c.num_timed + c.num_requested, w.wal_buffers_full, (w.wal_bytes / 1048576)::int from pg_stat_checkpointer c, pg_stat_wal w" | tr '|' ' ')
    extra=()
    if [ "$mode" = settings ]; then
      read -r i_tps i50 i95 i99 < <(bench insert 4 15 -f /scripts/insert.sql)
      read -r s_tps s50 s95 s99 < <(bench sort 4 8 -s "$SCALE" -f /scripts/sort.sql)
      t0=$(date +%s%N); sql "create index bench_i on pgbench_accounts (abalance, aid)" >/dev/null; index_ms=$(( ($(date +%s%N) - t0) / 1000000 ))
      extra=(--argjson insert_rows_s "$(python3 -c "print(round($i_tps * 500))")" --argjson insert_p99 "$i99" --argjson sort_tps "$s_tps" --argjson sort_p99 "$s99" --argjson index_ms "$index_ms")
    fi
    id=$(docker inspect -f '{{.Id}}' "$name")
    stat=$(cat "/sys/fs/cgroup/system.slice/docker-$id.scope/memory.stat")
    anon=$(awk '$1=="anon"{print int($2/1048576)}' <<<"$stat") shmem=$(awk '$1=="shmem"{print int($2/1048576)}' <<<"$stat")
    record --arg label "$label" --argjson round "$round" --argjson clients "$clients" \
      --argjson read_tps "$r_tps" --argjson read_p50 "$r50" --argjson read_p95 "$r95" --argjson read_p99 "$r99" \
      --argjson write_tps "$w_tps" --argjson write_p50 "$w50" --argjson write_p95 "$w95" --argjson write_p99 "$w99" \
      --argjson checkpoints "$checkpoints" --argjson wal_buffers_full "$wal_full" --argjson wal_mb "$wal_mb" \
      --argjson anon_mb "$anon" --argjson shmem_mb "$shmem" "${extra[@]}"
    stop
  done
done

python3 -I - "$out/runs.jsonl" "$mode" "$CPUS" "$MEMORY" "$SCALE" > "$out/report.md" <<'PY'
import json, statistics, sys
runs = [json.loads(l) for l in open(sys.argv[1])]
mode, cpus, memory, scale = sys.argv[2:6]
labels = list(dict.fromkeys(r["label"] for r in runs))
med = lambda label, key: statistics.median(r[key] for r in runs if r["label"] == label)
cols = [("read_tps", "reads/s"), ("read_p50", "p50 ms"), ("read_p95", "p95"), ("read_p99", "p99"), ("write_tps", "writes/s"),
        ("write_p50", "p50 ms"), ("write_p95", "p95"), ("write_p99", "p99"), ("checkpoints", "checkpoints"), ("wal_buffers_full", "WAL buffers full")]
if mode == "settings":
    cols += [("insert_rows_s", "inserted rows/s"), ("sort_tps", "sorts/s"), ("index_ms", "index ms")]
cols += [("anon_mb", "anon MiB"), ("shmem_mb", "shmem MiB")]
print(f"## Postgres {mode}: CPUs {cpus}, memory {memory}, scale {scale}, medians of {max(r['round'] for r in runs)} rounds\n")
print("| " + ("variant" if mode == "settings" else "connections") + " | " + " | ".join(c[1] for c in cols) + " |")
print("|---" * (len(cols) + 1) + "|")
base = labels[0]
for l in labels:
    cells = []
    for key, _ in cols:
        v, b = med(l, key), med(base, key)
        text = f"{v:,.0f}" if v >= 100 else f"{v:.2f}".rstrip("0").rstrip(".")
        if l != base and b and key in ("read_tps", "write_tps", "insert_rows_s", "sort_tps", "index_ms"):
            text += f" ({(v / b - 1) * 100:+.0f} %)"
        cells.append(text)
    print(f"| {l} | " + " | ".join(cells) + " |")
PY
cat "$out/report.md"
