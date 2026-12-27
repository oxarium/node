"""Whether an app that lives at its memory limit answers more slowly when it waits there, or a little above it, instead of
at the end of its memory; and how soon one that takes more and more ends when somebody looks once a second whether its own
memory is above its limit: lives.py <rounds>, as root."""
import os, random, shutil, subprocess, sys, time

ROOT, DIR = "/sys/fs/cgroup", "/var/tmp/lives"
LIMIT, MANY, SECONDS = 256, 4, 8
# MiB above the limit where it waits (None: nowhere) and where it ends.
WAYS = {"today": (None, 0), "+0": (0, 11.5), "+2": (2, 32), "+4": (4, 32)}
LEAK = r'''
import os, sys, time
part, rate, kept, began = os.urandom(1 << 20), float(sys.argv[1]), [], time.monotonic()
while True:
    kept.append(bytearray(part))
    if rate:
        time.sleep(max(0, began + len(kept) / rate - time.monotonic()))
'''
APP = r'''
import os, random, time
how, hoard, seconds, many, at = os.environ["HOW"], int(os.environ["HOARD"]), float(os.environ["SECONDS"]), int(os.environ["MANY"]), os.environ["AT"]
kept = [bytearray(b"k" * (1 << 20)) for _ in range(hoard)]
for n in range(1, many):
    if os.fork() == 0:
        break
else:
    n = 0
big = os.open(f"{at}/large", os.O_RDONLY)
places = os.fstat(big).st_size >> 17
log = os.open(f"{at}/volume/log-{n}", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
rng = random.Random(n)
def request(number):
    if how == "reads":
        os.pread(big, 128 << 10, (number + n * places // many) % places << 17)
        return
    body = bytearray(b"b" * (512 << 10))
    for _ in range(64):
        kept[rng.randrange(hoard)][rng.randrange(256) << 12]
    os.pread(big, 128 << 10, rng.randrange(64 if rng.random() < 0.9 else places) << 17)
    if number % 8 == 0:
        os.write(log, body[:16 << 10])
number, end = 0, time.monotonic() + 3
while time.monotonic() < end:
    request(number)
    number += 1
took, end = [], time.monotonic() + seconds
while True:
    began = time.monotonic()
    if began >= end:
        break
    request(number)
    number += 1
    took.append(time.monotonic() - began)
with open(f"{at}/said/{n}", "w") as f:
    f.write("\n".join(str(int(t * 1e6)) for t in took))
if n:
    os._exit(0)
while True:
    try:
        os.wait()
    except ChildProcessError:
        break
'''


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def cgroup_of(limit, way):
    """A new one with this limit in MiB: (its folder, writes a file of it)."""
    cgroup = f"{ROOT}/lives-{time.monotonic_ns()}"
    os.mkdir(cgroup)

    def put(name, value):
        with open(f"{cgroup}/{name}", "w") as f:
            f.write(str(value))

    waits, ends = WAYS[way]
    put("memory.max", int((limit + ends) * (1 << 20)))
    if waits is not None:
        put("memory.high", (limit + waits) << 20)
    if os.path.exists(f"{cgroup}/memory.swap.max"):
        put("memory.swap.max", 0)
    put("memory.oom.group", 1)
    return cgroup, put


def gone(cgroup):
    for _ in range(100):
        try:
            os.rmdir(cgroup)
            break
        except OSError:
            time.sleep(0.1)


def own_memory(cgroup):
    """What nobody can take from it, in bytes."""
    stat = dict(line.split() for line in read(f"{cgroup}/memory.stat").splitlines())
    names = ("anon", "shmem", "slab_unreclaimable", "kernel_stack", "pagetables", "percpu", "sock")
    return sum(int(stat.get(name, 0)) for name in names)


def leak(limit, rate, way):
    """(who ended it, seconds from 95 % of its limit to its end, MiB at most)"""
    cgroup, put = cgroup_of(limit, way)
    child = subprocess.Popen([sys.executable, "-c", LEAK, str(rate)], preexec_fn=lambda: put("cgroup.procs", os.getpid()))
    near, most, by, look = None, 0, "kernel", time.monotonic() + random.random()
    while child.poll() is None:
        now, current = time.monotonic(), int(read(f"{cgroup}/memory.current") or 0)
        most = max(most, current)
        if near is None and current >= limit * 0.95 * (1 << 20):
            near = now
        if now >= look:
            look = now + 1
            if way != "today" and own_memory(cgroup) > limit << 20:
                by = "own"
                put("cgroup.kill", 1)
        time.sleep(0.005)
    took = time.monotonic() - near if near else 0
    gone(cgroup)
    return by, took, most / (1 << 20)


def run(how, limit, hoard, way, seconds):
    """(how it ended, what its requests took, its own MiB at most, MiB of files at most, ms that it waited)"""
    for name in ("said", "volume"):
        shutil.rmtree(f"{DIR}/{name}", ignore_errors=True)
        os.mkdir(f"{DIR}/{name}")
    # Nobody has read it yet: what the app reads of it counts as memory of the app.
    with open(f"{DIR}/large") as f:
        os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    cgroup, put = cgroup_of(limit, way)
    env = os.environ | {"HOW": how, "HOARD": str(hoard), "SECONDS": str(seconds), "MANY": str(MANY), "AT": DIR}
    child = subprocess.Popen([sys.executable, "-c", APP], env=env, preexec_fn=lambda: put("cgroup.procs", os.getpid()))
    own = files = 0
    while child.poll() is None:
        stat = dict(line.split() for line in read(f"{cgroup}/memory.stat").splitlines())
        own, files = max(own, int(stat.get("anon", 0)) >> 20), max(files, int(stat.get("file", 0)) >> 20)
        time.sleep(0.2)
    waited = next((int(line.rsplit("=", 1)[1]) // 1000 for line in read(f"{cgroup}/memory.pressure").splitlines() if line.startswith("full")), 0)
    # A child of it may have been ended alone.
    killed = dict(line.split() for line in read(f"{cgroup}/memory.events").splitlines()).get("oom_kill", "0")
    took = sorted(int(line) for name in os.listdir(f"{DIR}/said") for line in read(f"{DIR}/said/{name}").splitlines())
    gone(cgroup)
    return "well" if child.returncode == 0 and killed == "0" else f"KILLED {child.returncode} {killed}", took, own, files, waited


controllers = f"{ROOT}/cgroup.subtree_control"
if "memory" not in read(controllers):
    with open(controllers, "w") as f:
        f.write("+memory")
shutil.rmtree(DIR, ignore_errors=True)
os.mkdir(DIR)
subprocess.run(["sh", "-c", f"head -c 500M /dev/urandom > {DIR}/large && sync {DIR}/large"], check=True)
kernel = os.uname().release
_, took, needs, *_ = run("lives", 1024, 1, "today", 4)
print(f"needs: {kernel} {needs} MiB, {len(took)} requests", flush=True)
print("lives: what | sandbox | percent | way | ended | requests/s | p50 us | p99 us | max us | own MiB | cache MiB | waited ms", flush=True)
for number in range(int(sys.argv[1])):
    for how, percent in (("lives", 95), ("lives", 98)):
        for turn in range(len(WAYS)):
            way = list(WAYS)[(number + turn) % len(WAYS)]
            ended, took, own, files, waited = run(how, LIMIT, max(1, LIMIT * percent // 100 - needs), way, SECONDS)
            at = lambda part: took[len(took) * part // 1000] if took else 0
            print(f"lives: {how} | {kernel} | {percent} | {way} | {ended} | {len(took) // SECONDS} | {at(500)} | "
                  f"{at(990)} | {took[-1] if took else 0} | {own} | {files} | {waited}", flush=True)
print("leaks: kernel | limit | MiB/s | way | ended by | s from 95 % | MiB above the limit", flush=True)
for _ in range(int(sys.argv[1])):
    for limit, rate in ((64, 0), (192, 0), (512, 0), (192, 20)):
        for way in ("today", "+0", "+4"):
            by, took, most = leak(limit, rate, way)
            print(f"leaks: {kernel} | {limit} | {rate} | {way} | {by} | {took:.2f} | {most - limit:.1f}", flush=True)
shutil.rmtree(DIR)
