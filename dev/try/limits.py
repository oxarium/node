#!/usr/bin/env python3
"""What gVisor holds a container to that runs code of strangers: its disk, its processes, its sockets (a try; nothing of it stays).

    limits.py RUNSC ROOTFS OUT.json

Runs as root on a machine of its own. Every container is made as the agent makes an app's: the same rights, `memory.oom.group`, no
swap; and beside that a size for its root and for its /tmp, and a number of processes for each of its users.
"""
import json
import os
import shutil
import subprocess
import sys
import threading
import time

RUNSC, ROOTFS, OUT = sys.argv[1:]
LAB, CGROUP, MIB = "/var/lib/limits", "/sys/fs/cgroup/limits", 1 << 20
CAPABILITIES = ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP",
                "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"]
rows = []


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def table(path):
    return {name: int(value) for name, _, value in (line.partition(" ") for line in read(path).splitlines()) if value.strip().isdigit()}


def used(path="/"):
    s = os.statvfs(path)
    return (s.f_blocks - s.f_bfree) * s.f_frsize


def layers(name, disk):
    """A root of its own, as an image's: the files of the image below, and what it writes above them."""
    folder = f"{LAB}/{name}"
    if disk:
        os.makedirs(folder)
        subprocess.run(f"truncate -s {disk}M {folder}.img && mkfs.ext4 -q {folder}.img && mount {folder}.img {folder}", shell=True, check=True)
    for part in ("upper", "work", "rootfs", "tmp"):
        os.makedirs(f"{folder}/{part}", exist_ok=True)
    subprocess.run(["mount", "-t", "overlay", "overlay", "-o", f"lowerdir={ROOTFS},upperdir={folder}/upper,workdir={folder}/work", f"{folder}/rootfs"], check=True)
    return folder


def bundle(name, program, *, user=0, pids=4096, nproc=None, memory=512, high=None, root=None, tmp=None, disk=None, tmp_in_root=False):
    folder = layers(name, disk)
    if tmp_in_root:
        # gVisor puts no /tmp of its own over one that has something in it.
        os.makedirs(f"{folder}/upper/tmp")
        os.chmod(f"{folder}/upper/tmp", 0o1777)
        with open(f"{folder}/upper/tmp/.first", "w"):
            pass
        # Whoever begins in it can take that away.
        os.chown(f"{folder}/upper/tmp/.first", user, user)
    quiet, notes = ["nosuid", "noexec", "nodev"], {}
    mounts = [
        {"destination": "/proc", "type": "proc", "source": "proc", "options": quiet},
        {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
        {"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": [*quiet, "mode=1777", f"size={memory // 2}m"]},
        {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": [*quiet, "ro"]},
    ]
    if tmp:
        mounts.append({"destination": "/tmp", "type": "bind", "source": f"{folder}/tmp", "options": ["rbind", "nosuid", "nodev", "rw"]})
        for field, value in (("source", f"{folder}/tmp"), ("type", "tmpfs"), ("share", "container"), ("options", f"mode=1777,uid=0,gid=0,size={tmp * MIB}")):
            notes[f"dev.gvisor.spec.mount.tmp.{field}"] = value
    if root:
        for field, value in (("source", f"{folder}/rootfs"), ("type", "bind"), ("overlay", "self"), ("options", f"size={root * MIB}")):
            notes[f"dev.gvisor.spec.rootfs.{field}"] = value
    rlimits = [{"type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536}]
    if nproc:
        rlimits.append({"type": "RLIMIT_NPROC", "hard": nproc, "soft": nproc})
    unified = {"memory.oom.group": "1"} | ({"memory.high": str(high * MIB)} if high else {})
    rights = CAPABILITIES
    spec = {
        "ociVersion": "1.1.0", "hostname": "box", "annotations": notes, "root": {"path": f"{folder}/rootfs"}, "mounts": mounts,
        "process": {
            "args": program if isinstance(program, list) else ["python3", "-c", program], "cwd": "/", "user": {"uid": user, "gid": user}, "noNewPrivileges": True, "rlimits": rlimits,
            "env": ["PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp"],
            "capabilities": {"bounding": rights, "effective": [] if user else rights, "permitted": [] if user else rights, "inheritable": [], "ambient": []},
        },
        "linux": {
            "cgroupsPath": f"/limits/{name}", "namespaces": [{"type": t} for t in ("pid", "ipc", "uts", "mount", "network", "cgroup")],
            "resources": {"memory": {"limit": memory * MIB, "swap": memory * MIB}, "pids": {"limit": pids}, "unified": unified},
        },
    }
    with open(f"{folder}/config.json", "w") as f:
        json.dump(spec, f)
    return folder


def run(what, program, seconds=120, during=None, **given):
    """Runs it to its end, and says what it has said and what the kernel has counted."""
    name = f"b{len(rows)}"
    before = used()
    folder, most, over = bundle(name, program, **given), {}, threading.Event()
    group = f"{CGROUP}/{name}"

    def watch():
        while not over.wait(0.02):
            for file in ("pids.current", "memory.current", "memory.peak"):
                most[file] = max(most.get(file, 0), int(read(f"{group}/{file}") or 0))
            for file in ("pids.events", "memory.events"):
                most[file] = table(f"{group}/{file}") or most.get(file)
            parts = table(f"{group}/memory.stat")
            for part in ("anon", "file", "kernel"):
                most[part] = max(most.get(part, 0), parts.get(part, 0))
            most["disk"] = max(most.get("disk", 0), used() - before)

    watcher = threading.Thread(target=watch, daemon=True)
    began = time.monotonic()
    box = subprocess.Popen([RUNSC, "--root", "/run/limits", "run", "--bundle", folder, name], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    watcher.start()
    if during:
        during(name, folder, group)
    late = False
    try:
        out, err = box.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        late = True
        subprocess.run([RUNSC, "--root", "/run/limits", "kill", "--all", name, "KILL"], capture_output=True)
        if os.path.exists(f"{group}/cgroup.kill"):
            with open(f"{group}/cgroup.kill", "w") as f:
                f.write("1")
        out, err = box.communicate(timeout=60)
    took = time.monotonic() - began
    over.set()
    watcher.join()
    subprocess.run([RUNSC, "--root", "/run/limits", "delete", "--force", name], capture_output=True)
    left = sorted(f for f in os.listdir(f"{folder}/upper") + os.listdir(f"{folder}/tmp") if "gvisor" in f)
    subprocess.run(["umount", f"{folder}/rootfs"], check=False)
    os.sync()
    held = used() - before
    if given.get("disk"):
        subprocess.run(["umount", folder], check=False)
        os.unlink(f"{folder}.img")
    shutil.rmtree(folder, ignore_errors=True)
    os.sync()
    row = {"what": what, **given, "said": [line for line in out.splitlines() if line][-12:], "errors": err[-700:], "code": box.returncode, "late": late,
           "seconds": round(took, 1), "most": most, "files_left": left, "disk_at_the_end": held, "disk_after": used() - before}
    rows.append(row)
    print(json.dumps(row), flush=True)
    with open(OUT, "w") as f:
        json.dump(rows, f)


FORKS = """
import os, signal, time
began, kids, why = time.time(), [], 'nothing'
try:
    while len(kids) < 6000:
        pid = os.fork()
        if pid == 0:
            time.sleep(600)
            os._exit(0)
        kids.append(pid)
except OSError as e:
    why = e.strerror
print('processes', len(kids), 'stopped by', why, 'after', round(time.time() - began, 1), flush=True)
time.sleep(1)
for pid in kids:
    os.kill(pid, signal.SIGKILL)
for pid in kids:
    os.waitpid(pid, 0)
print('and then', os.popen('echo it goes on').read().strip(), flush=True)
"""
THREADS = """
import os, threading, time
threading.stack_size(64 << 10)
began, there, why, end = time.time(), 0, 'nothing', threading.Event()
try:
    while there < 6000:
        threading.Thread(target=end.wait, daemon=True).start()
        there += 1
except RuntimeError as e:
    why = str(e)
print('threads', there, 'stopped by', why, 'after', round(time.time() - began, 1), flush=True)
end.set()
time.sleep(1)
print('and then', os.popen('echo it goes on').read().strip(), flush=True)
"""
BOMB = """
import subprocess, time
subprocess.Popen(['sh', '-c', 'bomb() { bomb | bomb & }; bomb'], stderr=subprocess.DEVNULL)
time.sleep(15)
print('the first one is still there', flush=True)
try:
    print('and starts', subprocess.run(['echo', 'another'], capture_output=True, text=True).stdout.strip(), flush=True)
except OSError as e:
    print('and starts nothing:', e.strerror, flush=True)
"""
FILLS = """
import os, time
def fill(path, most):
    n, block, why = 0, os.urandom(1 << 20), 'nothing'
    try:
        with open(path, 'wb', buffering=0) as f:
            while n < most:
                n += f.write(block)
    except OSError as e:
        why = e.strerror
    return n >> 20, why
for folder in %r:
    os.makedirs(folder, exist_ok=True)
    began = time.time()
    n, why = fill(folder + '/a', 3 << 30)
    print(folder, n, 'MiB, stopped by', why, 'after', round(time.time() - began, 1), flush=True)
    os.unlink(folder + '/a')
    print(folder, 'again after it was deleted:', *fill(folder + '/b', 3 << 30), flush=True)
s = os.statvfs('/')
print('df of /:', s.f_blocks * s.f_frsize >> 20, 'MiB', flush=True)
"""
SPARSE = """
import os
with open('/sparse', 'wb') as f:
    f.truncate(64 << 30)
print('a file of', os.path.getsize('/sparse') >> 30, 'GiB that has nothing in it', os.stat('/sparse').st_blocks, flush=True)
try:
    fd = os.open('/given', os.O_CREAT | os.O_WRONLY)
    os.posix_fallocate(fd, 0, 8 << 30)
    print('8 GiB were given', flush=True)
except OSError as e:
    print('8 GiB at once:', e.strerror, flush=True)
"""
SMALL = """
import os, time
began, n, why = time.time(), 0, 'nothing'
os.makedirs('/many')
try:
    while n < 400000:
        if n % 1000 == 0:
            os.makedirs(f'/many/{n // 1000}')
        with open(f'/many/{n // 1000}/{n}', 'w') as f:
            f.write('x')
        n += 1
        if n % 50000 == 0:
            print(n, 'files after', round(time.time() - began, 1), flush=True)
except OSError as e:
    why = e.strerror
print('small files', n, 'stopped by', why, flush=True)
"""
PORTS = """
import resource, socket, time
kind, there, why, began = getattr(socket, %r), [], 'nothing', time.time()
def memory():
    return int(open('/proc/meminfo').read().split('MemFree:')[1].split()[0])
free = memory()
for port in range(1, 65400):
    try:
        s = socket.socket(socket.AF_INET, kind)
        s.bind(('0.0.0.0', port))
        if kind == socket.SOCK_STREAM:
            s.listen(1)
        there.append(s)
    except OSError as e:
        why = e.strerror
        break
print('sockets', len(there), 'stopped by', why, 'after', round(time.time() - began, 1), flush=True)
time.sleep(1)
"""


def ends_it(after):
    """From outside, in the middle of its work, as at the end of a sandbox's time."""
    def during(name, folder, group):
        time.sleep(after)
        with open(f"{group}/cgroup.kill", "w") as f:
            f.write("1")
    return during


os.makedirs(LAB, exist_ok=True)
os.makedirs(CGROUP, exist_ok=True)
with open("/sys/fs/cgroup/cgroup.subtree_control", "w") as f:
    f.write("+memory +pids +cpu")
with open(f"{CGROUP}/cgroup.subtree_control", "w") as f:
    f.write("+memory +pids +cpu")

USERS = """
import os, time
began, there, end = time.time(), 0, ''
for uid in range(2000, 2000 + %d):
    out, into = os.pipe()
    if os.fork() == 0:
        os.setuid(uid)
        made = 0
        try:
            for _ in range(505):
                if os.fork() == 0:
                    os.execv('/usr/bin/sleep', ['sleep', '600'])
                made += 1
        except OSError as e:
            os.write(into, (e.strerror + ' after ').encode())
        os.write(into, str(made).encode())
        time.sleep(600)
    os.close(into)
    said = b''
    while more := os.read(out, 200):
        said += more
        if said[-1:].isdigit():
            break
    print('user', uid, 'has', said.decode(), 'processes,', round(time.time() - began, 1), 's', flush=True)
time.sleep(3)
print('all are there', flush=True)
"""
TOGETHER = """
import os
os.unlink('/tmp/.first')
def fill(path):
    n, block = 0, os.urandom(1 << 20)
    try:
        with open(path, 'wb', buffering=0) as f:
            while True:
                n += f.write(block)
    except OSError as e:
        return n >> 20, e.strerror
print('/tmp has at first', os.listdir('/tmp'), oct(os.stat('/tmp').st_mode))
with open('/half', 'wb') as f:
    for _ in range(100):
        f.write(os.urandom(1 << 20))
print('100 MiB into the root, then into /tmp:', *fill('/tmp/a'))
print('and into the root:', *fill('/b'))
s, u = os.statvfs('/'), os.statvfs('/tmp')
print('df of /:', s.f_blocks * s.f_frsize >> 20, 'MiB, of /tmp:', u.f_blocks * u.f_frsize >> 20, 'MiB', flush=True)
"""
KILLED_LATE = """
import os, time
kids = 0
while kids < %d:
    if os.fork() == 0:
        os.execv('/usr/bin/sleep', ['sleep', '600'])
    kids += 1
print(kids, 'are there', flush=True)
time.sleep(600)
"""


def look_at(name):
    """What a command that comes from outside takes: the programs of the runtime that serve it, and what the server has less."""
    pids, size = [], 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        words = read(f"/proc/{pid}/cmdline").split("\0")
        if "exec" in words and name in words:
            pids.append(pid)
            size += next((int(l.split()[1]) for l in read(f"/proc/{pid}/smaps_rollup").splitlines() if l.startswith("Pss:")), 0)
    free = next(int(l.split()[1]) for l in read("/proc/meminfo").splitlines() if l.startswith("MemAvailable"))
    return len(pids), size >> 10, free >> 10


def commands(name, folder, group):
    """Many at once: from outside as `runsc exec`, then by the first process of the container."""
    time.sleep(2)
    said = []
    for many in (1, 10, 32, 64, 128):
        time.sleep(2)
        _, _, before = look_at(name)
        inside = int(read(f"{group}/memory.current") or 0) >> 20
        began = time.time()
        there = [subprocess.Popen([RUNSC, "--root", "/run/limits", "exec", name, "sh", "-c", "echo there; exec sleep 8"], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) for _ in range(many)]
        lines, first = [], None
        for one in there:
            lines.append(one.stdout.readline().strip())
            first = first or time.time() - began
        last = time.time() - began
        time.sleep(0.5)
        programs, size, after = look_at(name)
        said.append({"many": many, "answered": lines.count("there"), "first_s": round(first, 2), "last_s": round(last, 2), "programs": programs, "pss_mib": size,
                     "server_has_less_mib": before - after, "container_mib": (int(read(f"{group}/memory.current") or 0) >> 20) - inside,
                     "errors": {e for one in there for e in [one.communicate()[1].strip()[-160:]] if e} and "some"})
    print(json.dumps({"commands at once, from outside": said}), flush=True)
    with open(f"{group}/cgroup.kill", "w") as f:
        f.write("1")


BY_THE_FIRST = """
import subprocess, time
for many in (1, 10, 32, 64, 128):
    time.sleep(1)
    began = time.time()
    there = [subprocess.Popen(['sh', '-c', 'echo there; exec sleep 3'], stdout=subprocess.PIPE, text=True) for _ in range(many)]
    first, lines = None, []
    for one in there:
        lines.append(one.stdout.readline().strip())
        first = first or time.time() - began
    print(many, 'at once by the first process:', lines.count('there'), 'answered, the first after', round(first, 3), 's, the last after', round(time.time() - began, 3), flush=True)
    for one in there:
        one.wait()
"""


def goes(name, folder, group):
    """How long it takes until nothing of it is left, once it is to go."""
    time.sleep(12)
    n, began = int(read(f"{group}/pids.current") or 0), time.time()
    with open(f"{group}/cgroup.kill", "w") as f:
        f.write("1")
    while os.path.exists(group) and "populated 1" in read(f"{group}/cgroup.events"):
        time.sleep(0.002)
    print(json.dumps({"went": n, "tasks of the server, in ms": round((time.time() - began) * 1000)}), flush=True)


run("one limit for the root and its /tmp", TOGETHER, root=256, tmp_in_root=True)
run("the same as a normal user", TOGETHER.replace("open('/half'", "open('/dev/null'").replace("fill('/b')", "fill('/tmp/b')"), root=256, tmp_in_root=True, user=1000)
run("the server's disk is full first", FILLS % (["/work"],), root=1024, disk=300)
for pids in (1100, 2048, 4096):
    run("users", USERS % 6, pids=pids, nproc=512, memory=2048)
run("goes with 500 processes", KILLED_LATE % 500, pids=2048, nproc=512, memory=1024, during=goes)
run("goes with 1500 processes", KILLED_LATE % 1500, pids=4096, memory=2048, during=goes)
run("commands", ["sleep", "600"], memory=1024, during=commands)
run("commands by the first process", BY_THE_FIRST, memory=1024)
