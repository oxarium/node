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


def layers(name):
    """A root of its own, as an image's: the files of the image below, and what it writes above them."""
    folder = f"{LAB}/{name}"
    for part in ("upper", "work", "rootfs", "tmp"):
        os.makedirs(f"{folder}/{part}", exist_ok=True)
    subprocess.run(["mount", "-t", "overlay", "overlay", "-o", f"lowerdir={ROOTFS},upperdir={folder}/upper,workdir={folder}/work", f"{folder}/rootfs"], check=True)
    return folder


def bundle(name, program, *, user=0, pids=4096, nproc=None, memory=512, high=None, root=None, tmp=None):
    folder = layers(name)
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
            "args": ["python3", "-c", program], "cwd": "/", "user": {"uid": user, "gid": user}, "noNewPrivileges": True, "rlimits": rlimits,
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

# Processes. First what the kernel's number does alone, as for apps today, then a number of the sandbox's own.
for memory in (512, 2048):
    for pids in (256, 512, 1024, 4096):
        run("forks", FORKS, pids=pids, memory=memory)
run("threads", THREADS, pids=512, memory=1024)
run("threads", THREADS, pids=4096, memory=1024)
for user in (0, 1000):
    for nproc in (64, 512):
        run("forks", FORKS, pids=4096, nproc=nproc, user=user, memory=1024)
    run("threads", THREADS, pids=4096, nproc=512, user=user, memory=1024)
for memory in (128, 256):
    run("forks", FORKS, pids=4096, nproc=512, user=1000, memory=memory)
for pids, nproc in ((512, None), (4096, None), (4096, 512), (4096, 256)):
    run("a fork bomb", BOMB, pids=pids, nproc=nproc, user=1000, memory=512, seconds=60)
# The disk.
run("fills", FILLS % (["/work"],), root=256)
run("fills", FILLS % (["/work", "/tmp"],), root=256, tmp=128)
run("fills", FILLS % (["/work"],), root=1024, memory=128, high=96)
run("a file with nothing in it", SPARSE, root=256)
run("small files", SMALL, root=1024, memory=512)
run("small files", SMALL, root=1024, memory=128)
run("ended in the middle", FILLS % (["/work", "/tmp"],), root=2048, tmp=1024, during=ends_it(2))
# Sockets.
for memory in (128, 512):
    for kind in ("SOCK_STREAM", "SOCK_DGRAM"):
        run(f"every port ({kind})", PORTS % kind, memory=memory)
