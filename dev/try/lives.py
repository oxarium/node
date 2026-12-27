"""Whether an app that lives at its memory limit answers more slowly when it waits there instead of at the end of its
memory: lives.py <rounds>, as root. Its own memory is so much of the limit, and what it reads and writes takes the rest."""
import os, shutil, subprocess, sys, time

ROOT, DIR = "/sys/fs/cgroup", "/var/tmp/lives"
LIMIT, MANY, SECONDS = 256, 4, 8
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


def room(limit):
    """As the agent has it, in MiB."""
    return min(min(limit, 160) / 16 + max(0, limit - 160) / 64, 128)


def run(how, limit, hoard, held, seconds):
    """(how it ended, what its requests took, its own MiB at most, MiB of files at most, ms that it waited)"""
    for name in ("said", "volume"):
        shutil.rmtree(f"{DIR}/{name}", ignore_errors=True)
        os.mkdir(f"{DIR}/{name}")
    # Nobody has read it yet: what the app reads of it counts as memory of the app.
    with open(f"{DIR}/large") as f:
        os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    cgroup = f"{ROOT}/lives-{time.monotonic_ns()}"
    os.mkdir(cgroup)

    def put(name, value):
        with open(f"{cgroup}/{name}", "w") as f:
            f.write(str(value))

    put("memory.max", int((limit + (room(limit) if held else 0)) * (1 << 20)))
    if held:
        put("memory.high", limit << 20)
    if os.path.exists(f"{cgroup}/memory.swap.max"):
        put("memory.swap.max", 0)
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
    for _ in range(100):
        try:
            os.rmdir(cgroup)
            break
        except OSError:
            time.sleep(0.1)
    return "well" if child.returncode == 0 and killed == "0" else f"KILLED {child.returncode} {killed}", took, own, files, waited


controllers = f"{ROOT}/cgroup.subtree_control"
if "memory" not in read(controllers):
    with open(controllers, "w") as f:
        f.write("+memory")
shutil.rmtree(DIR, ignore_errors=True)
os.mkdir(DIR)
subprocess.run(["sh", "-c", f"head -c 500M /dev/urandom > {DIR}/large && sync {DIR}/large"], check=True)
kernel = os.uname().release
_, took, needs, *_ = run("lives", 1024, 1, False, 4)
print(f"needs: {kernel} {needs} MiB, {len(took)} requests", flush=True)
print("lives: what | sandbox | percent | way | ended | requests/s | p50 us | p99 us | max us | own MiB | cache MiB | waited ms", flush=True)
for number in range(int(sys.argv[1])):
    for how, percent in (("reads", 20), ("lives", 50), ("lives", 90), ("lives", 95), ("lives", 98)):
        for turn in range(2):
            held = (number + turn) % 2 == 1
            ended, took, own, files, waited = run(how, LIMIT, max(1, LIMIT * percent // 100 - needs), held, SECONDS)
            at = lambda part: took[len(took) * part // 1000] if took else 0
            print(f"lives: {how} | {kernel} | {percent} | {'now' if held else 'before'} | {ended} | {len(took) // SECONDS} | {at(500)} | "
                  f"{at(990)} | {took[-1] if took else 0} | {own} | {files} | {waited}", flush=True)
shutil.rmtree(DIR)
