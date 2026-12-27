#!/usr/bin/env python3
"""How quickly bytes go into a container in gVisor and out of it, through the pipes of its first process (a try).

    pipes.py CTR SOCKET IMAGE

As the server agent would talk to a program of its own in there: containerd's shim lies between the two.
"""
import json
import os
import subprocess
import sys
import time

MIB = 200
CTR, SOCKET, IMAGE = sys.argv[1:4]
IN = """
import os, sys, time
os.write(1, b'ready\\n')
left, out = %d << 20, open(sys.argv[1], 'wb', buffering=0)
while left:
    piece = os.read(0, min(left, 1 << 16))
    left -= len(piece)
    out.write(piece)
os.write(1, b'all\\n')
os.read(0, 1)
""" % MIB
OUT = """
import os, sys
if sys.argv[1] != '/dev/zero':
    with open(sys.argv[1], 'wb') as f:
        for _ in range(%d):
            f.write(os.urandom(1 << 20))
os.write(1, b'ready\\n')
os.read(0, 1)
left, f = %d << 20, open(sys.argv[1], 'rb', buffering=0)
while left:
    left -= os.write(1, f.read(min(left, 1 << 16)))
os.read(0, 1)
""" % (MIB, MIB)
BACK = """
import os
os.write(1, b'ready\\n')
while piece := os.read(0, 1 << 16):
    os.write(1, piece)
"""
SHM = """
import os
os.write(1, b'ready\\n')
n = 0
try:
    with open('/dev/shm/x', 'wb', buffering=0) as f:
        while n < 200:
            f.write(bytes(1 << 20))
            n += 1
except OSError as e:
    os.write(1, f'{n} MiB, then {e.strerror}\\n'.encode())
"""


def busy():
    """Processor seconds of the whole machine that were not idle."""
    words = [int(w) for w in open("/proc/stat").readline().split()[1:9]]
    return (sum(words) - words[3] - words[4]) / os.sysconf("SC_CLK_TCK")


def container(name, runtime, program, *args):
    line = [CTR, "--address", SOCKET, "-n", "pipes", "run", "--rm", "--runtime", runtime, IMAGE, name, "python3", "-I", "-c", program, *args]
    one = subprocess.Popen(line, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    if (said := line_of(one)) != "ready":
        raise SystemExit(f"{name}: {said!r}")
    return one


def line_of(one):
    said = b""
    while not said.endswith(b"\n") and (byte := one.stdout.read(1)):
        said += byte
    return said.decode().strip()


def ends(one):
    one.stdin.close()
    one.wait(30)


for runtime in ("io.containerd.runsc.v1", "io.containerd.runc.v2"):
    row = {"runtime": runtime.split(".")[2]}
    for n, (what, where) in enumerate((("in, thrown away", "/dev/null"), ("in, into a file", "/root/x"))):
        one = container(f"in{n}", runtime, IN, where)
        piece, before, began = os.urandom(1 << 16), busy(), time.time()
        for _ in range(MIB << 4):
            os.write(one.stdin.fileno(), piece)
        line_of(one)
        took = time.time() - began
        row[what] = {"mb_per_s": round(MIB * 1.048576 / took), "processor_s_per_100_mb": round((busy() - before) / (MIB * 0.01048576), 2)}
        ends(one)
    for n, (what, where) in enumerate((("out, of nothing", "/dev/zero"), ("out, from a file", "/root/x"))):
        one = container(f"out{n}", runtime, OUT, where)
        before, began, left = busy(), time.time(), MIB << 20
        os.write(one.stdin.fileno(), b"x")
        while left:
            left -= len(os.read(one.stdout.fileno(), min(left, 1 << 16)))
        took = time.time() - began
        row[what] = {"mb_per_s": round(MIB * 1.048576 / took), "processor_s_per_100_mb": round((busy() - before) / (MIB * 0.01048576), 2)}
        ends(one)
    one = container("back", runtime, BACK)
    times = []
    for _ in range(2000):
        began = time.time()
        os.write(one.stdin.fileno(), b"x" * 100)
        got = 0
        while got < 100:
            got += len(os.read(one.stdout.fileno(), 100))
        times.append((time.time() - began) * 1000)
        time.sleep(0.001)
    times.sort()
    row["there and back, ms"] = {"median": round(times[1000], 2), "p99": round(times[1980], 2), "slowest": round(times[-1], 2)}
    ends(one)
    one = container("shm", runtime, SHM)
    row["/dev/shm"] = line_of(one)
    ends(one)
    print(json.dumps(row), flush=True)
