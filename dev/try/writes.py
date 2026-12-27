"""When the kernel ends a program that writes a file, in a cgroup with a memory limit: writes.py <rounds> [today], as
root. `today`: only without memory.high."""
import collections, os, subprocess, sys, time

ROOT = "/sys/fs/cgroup"
FILE = "/var/tmp/written"
WRITER = """
import sys, time
path, mib, rate = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
part, began = b"x" * (1 << 16), time.monotonic()
with open(path, "wb", buffering=0) as f:
    for n in range(mib * 16):
        f.write(part)
        if rate:
            time.sleep(max(0, n / 16 / rate - (time.monotonic() - began)))
"""


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def write(limit, high, mib, rate):
    """(ended, seconds, MiB at most, memory.events)"""
    cgroup = f"{ROOT}/writes-{time.monotonic_ns()}"
    os.mkdir(cgroup)

    def put(name, value):
        with open(f"{cgroup}/{name}", "w") as f:
            f.write(str(value))

    put("memory.max", (limit + (limit // 16 if high else 0)) << 20)
    if high:
        put("memory.high", limit << 20)
    if os.path.exists(f"{cgroup}/memory.swap.max"):
        put("memory.swap.max", 0)
    began = time.monotonic()
    child = subprocess.Popen([sys.executable, "-c", WRITER, FILE, str(mib), str(rate)],
                             preexec_fn=lambda: put("cgroup.procs", os.getpid()))
    code = child.wait()
    took = time.monotonic() - began
    events = dict(line.split() for line in read(f"{cgroup}/memory.events").splitlines())
    peak = int(read(f"{cgroup}/memory.peak") or 0) >> 20
    os.remove(FILE)
    os.sync()
    os.rmdir(cgroup)
    return "well" if code == 0 else f"KILLED {code}", took, peak, {k: events.get(k) for k in ("high", "max", "oom_kill")}


controllers = f"{ROOT}/cgroup.subtree_control"
if "memory" not in read(controllers):
    with open(controllers, "w") as f:
        f.write("+memory")
memory = int(read("/proc/meminfo").split()[1]) >> 10
lists = read("/sys/kernel/mm/lru_gen/enabled").strip()
about = f"{os.uname().release} {lists} | {memory}"
cases = [(limit, high, limit * 5 // 2, 0) for limit in (128, 256, 512) for high in (False, True)]
cases += [(256, False, 640, rate) for rate in (50, 100, 200, 400)]
if sys.argv[2:] == ["today"]:
    cases = [(limit, high, mib, rate) for limit, high, mib, rate in cases if not high and not rate]
all_of_them = collections.defaultdict(list)
for _ in range(int(sys.argv[1])):
    for case in cases:
        found = write(*case)
        all_of_them[case].append(found)
        limit, high, mib, rate = case
        print(f"writes: {about} | {limit} | {'high' if high else '-'} | {mib} | {rate or 'all'} | {found[0]} | "
              f"{found[1]:.1f} s | {found[2]} | {found[3]}", flush=True)
for (limit, high, mib, rate), found in all_of_them.items():
    killed = sum(ended != "well" for ended, *_ in found)
    speed = sorted(mib / took for ended, took, *_ in found if ended == "well")
    print(f"sum: {about} | {limit} | {'high' if high else '-'} | {mib} | {rate or 'all'} | {killed} of {len(found)} | "
          f"{speed[len(speed) // 2]:.0f} MiB/s" if speed else
          f"sum: {about} | {limit} | {'high' if high else '-'} | {mib} | {rate or 'all'} | {killed} of {len(found)} | -", flush=True)
