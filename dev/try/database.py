"""Whether the kernel ends a process of a database that writes a lot: database.py <order> <rounds>, as root, with Docker."""
import json, pathlib, subprocess, sys, time

IMAGE = "postgres:18-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
BASE = [line.split(" = ", 1) for line in pathlib.Path("images/postgres/postgresql.base.conf").read_text().splitlines()
        if " = " in line and not line.startswith("#")]
BY_SIZE = {
    128: dict(shared_buffers="32MB", max_connections="17", work_mem="2MB"),
    256: dict(shared_buffers="64MB", max_connections="30", work_mem="4MB", maintenance_work_mem="16MB"),
    512: dict(shared_buffers="128MB", max_connections="50", work_mem="4MB", maintenance_work_mem="32MB"),
}
STEPS = [
    ("a table from a query", "CREATE TABLE t AS SELECT g AS id, md5(g::text) AS a, repeat(md5((g * 7)::text), 4) AS b FROM generate_series(1, 3000000) g"),
    ("a table without a log", "CREATE UNLOGGED TABLE u AS SELECT * FROM t"),
    ("an index", "CREATE INDEX ON t (a)"),
    ("a large sort", "SELECT count(*) FROM (SELECT * FROM t ORDER BY b OFFSET 0) x"),
    ("vacuum full", "VACUUM FULL t"),
    ("a copy of the database", "CREATE DATABASE again TEMPLATE load STRATEGY file_copy"),
]


def run(*args, **more):
    return subprocess.run(args, text=True, capture_output=True, **more)


def psql(database, statement):
    return run("docker", "exec", "-u", "postgres", "clients", "psql", "-h", "/sockets", "-U", "postgres", "-X", "-q", "-d", database, "-c", statement)


def until_ready():
    for _ in range(240):
        if run("docker", "exec", "clients", "pg_isready", "-q", "-h", "/sockets").returncode == 0:
            return
        time.sleep(0.5)
    raise SystemExit("it does not come up")


def measure(limit, high):
    settings = dict((name.strip(), value.strip().strip("'")) for name, value in BASE) | BY_SIZE[limit]
    settings.pop("ssl", None)
    options = [part for name, value in settings.items() for part in ("-c", f"{name}={value}")]
    room = limit + (limit // 16 if high else 0)
    run("docker", "rm", "-f", "-v", "db", "clients")
    run("docker", "volume", "rm", "sockets")
    # The programs that ask are in a container of their own: their memory is not the database's.
    made = run("docker", "run", "-d", "--name", "db", "--memory", f"{room}m", "--memory-swap", f"{room}m", "--shm-size", "128m",
               "-v", "sockets:/var/run/postgresql", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", IMAGE, *options)
    if made.returncode:
        raise SystemExit(made.stderr)
    run("docker", "run", "-d", "--name", "clients", "-v", "sockets:/sockets", IMAGE, "sleep", "infinity", check=True)
    container = json.loads(run("docker", "inspect", "db").stdout)[0]
    cgroup = pathlib.Path("/sys/fs/cgroup" + pathlib.Path(f"/proc/{container['State']['Pid']}/cgroup").read_text().strip().split("::")[1])
    if high:
        (cgroup / "memory.high").write_text(str(limit << 20))
    until_ready()
    time.sleep(3)  # the image's own first start and restart
    until_ready()
    events = lambda: dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
    print(psql("postgres", "CREATE DATABASE load").stderr, end="")
    for name, statement in STEPS:
        before, began = events(), time.monotonic()
        done = psql("postgres" if "TEMPLATE" in statement else "load", statement)
        took, after = time.monotonic() - began, events()
        killed = int(after["oom_kill"]) - int(before["oom_kill"])
        ended = "well" if done.returncode == 0 else done.stderr.strip().splitlines()[-1][:120]
        print(f"database: {limit} | {'high' if high else '-'} | {name} | killed {killed} | {ended} | {took:.1f} s | "
              f"high {int(after['high']) - int(before['high'])} max {int(after['max']) - int(before['max'])}", flush=True)
        until_ready()
    said = run("docker", "logs", "db")
    for line in (said.stdout + said.stderr).splitlines():
        if "signal" in line:
            print("log:", line[:200], flush=True)


order, rounds = int(sys.argv[1]), int(sys.argv[2])
for n in range(rounds):
    for limit in BY_SIZE:
        for high in (False, True) if (n + order) % 2 else (True, False):
            measure(limit, high)
