#!/usr/bin/env python3
"""How a program fills the kernel's one table of connections, with a limit and without, and what a browser needs of it (a try).

    connections.py OUT.json

Runs as root on a machine of its own. Two network namespaces and this machine as the router between them, as on a server: `box` is where
the sandbox is, `far` answers. The table is as the server agent sets it: 65,536 at least, a closed connection leaves it after 10 s.
"""
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

SYS = "/proc/sys/net/netfilter/nf_conntrack_"
PORTS = 10
out = {}


def sh(line, check=True):
    done = subprocess.run(["bash", "-c", line], text=True, capture_output=True)
    if check and done.returncode:
        raise SystemExit(f"{line}\n{done.stdout}\n{done.stderr}")
    return done.stdout.strip()


def number(path):
    with open(path) as f:
        return int(f.read())


def kernel_kib():
    """The kernel's own memory for small things, and how much of it are the entries themselves."""
    slab = int(re.search(r"^Slab:\s+(\d+)", open("/proc/meminfo").read(), re.M)[1])
    entries = [line.split() for line in open("/proc/slabinfo") if line.startswith("nf_conntrack ")]
    return slab, sum(int(w[2]) * int(w[3]) >> 10 for w in entries)


def table():
    return subprocess.run(["conntrack", "-L"], capture_output=True, text=True).stdout.splitlines()


def states():
    """What the entries are at this moment, the most frequent first."""
    kinds = {}
    for line in table():
        words = line.split()
        kind = f"{words[0]} {words[3]}" if words[0] == "tcp" else words[0]
        kinds[kind] = kinds.get(kind, 0) + 1
    return dict(sorted(kinds.items(), key=lambda k: -k[1])[:5])


def box():
    """A new one: with the one before it all its sockets are gone. The second address is somebody else's."""
    sh("ip link del b0; ip netns del box", check=False)
    sh("""ip netns add box; ip link add b0 type veth peer name e0 netns box; ip addr add 10.99.1.1/24 dev b0; ip link set b0 up
ip -n box addr add 10.99.1.2/24 dev e0; ip -n box addr add 10.99.1.3/24 dev e0; ip -n box link set e0 up; ip -n box link set lo up; ip -n box route add default via 10.99.1.1""")


def empty():
    """Until it stays so: a socket of before that says one more word is a new entry."""
    quiet = 0
    for _ in range(120):
        if number(SYS + "count") > 300:
            sh("conntrack -F", check=False)
            quiet = 0
        elif (quiet := quiet + 1) == 4:
            return
        time.sleep(1)
    raise SystemExit("the table does not get empty")


sh("""ip netns add far
ip link add f0 type veth peer name e0 netns far
ip addr add 10.99.2.1/24 dev f0; ip link set f0 up
ip -n far addr add 10.99.2.2/24 dev e0; ip -n far addr add 10.99.2.77/24 dev e0; ip -n far link set e0 up; ip -n far link set lo up; ip -n far route add default via 10.99.2.1
ip netns exec far iptables -A INPUT -d 10.99.2.77 -j DROP
sysctl -qw net.ipv4.ip_forward=1
iptables -I FORWARD -i b0 -j ACCEPT; iptables -I FORWARD -o b0 -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.99.1.0/24 -j MASQUERADE""")
out["the kernel's own"] = {"max": number(SYS + "max"), "buckets": number(SYS + "buckets"), "time_wait_s": number(SYS + "tcp_timeout_time_wait")}
for name, value in (("max", 65536), ("tcp_timeout_time_wait", 10)):
    with open(SYS + name, "w") as f:
        f.write(str(value))

ANSWERS = """
import asyncio, resource
resource.setrlimit(resource.RLIMIT_NOFILE, (200000, 200000))
async def one(r, w):
    try:
        while data := await r.read(1000):
            w.write(data)
    except ConnectionError:
        pass
    w.close()
async def main():
    for n in range(%d):
        await asyncio.start_server(one, '10.99.2.2', 8000 + n, backlog=4096)
    await asyncio.sleep(3600)
asyncio.run(main())
""" % PORTS
# Either it keeps every connection, or it closes each at once and makes the next one, on many lines at the same time.
MAKES = """
import asyncio, resource, sys, time
resource.setrlimit(resource.RLIMIT_NOFILE, (200000, 200000))
to, keeps, seconds, lines = sys.argv[1], sys.argv[2] == 'keeps', float(sys.argv[3]), int(sys.argv[4])
made, failed, kept, began = 0, 0, [], time.time()
async def line(n):
    global made, failed
    while time.time() < began + seconds and len(kept) < 70000:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(to, 8000 + (made + failed + n) % 10), 3)
            made += 1
            if keeps:
                kept.append(w)
            else:
                w.close()
        except (OSError, asyncio.TimeoutError):
            failed += 1
            await asyncio.sleep(0.01)
async def main():
    await asyncio.gather(*(line(n) for n in range(lines)))
    print(made, failed, round(time.time() - began, 1), flush=True)
    import os
    os._exit(0)
asyncio.run(main())
"""
DATAGRAMS = """
import socket, sys, time
began, n = time.time(), 0
for _ in range(2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for port in range(1, 65536):
        try:
            s.sendto(b'x', ('10.99.2.77', port))
            n += 1
        except OSError:
            time.sleep(0.001)
print(n, round(time.time() - began, 2), flush=True)
"""


# For each address by itself, so that one rule is enough for all sandboxes of a server.
RULES = """
table inet lim {
    set rates { type ipv4_addr; size 1024; flags dynamic; }
    set conns { type ipv4_addr; size 1024; flags dynamic; }
    chain out {
        type filter hook forward priority -5; policy accept;
        iifname "b0" ct state new add @rates { ip saddr limit rate over 100/second burst 200 packets } counter drop
        iifname "b0" ct state new add @conns { ip saddr ct count over 512 } counter drop
    }
}
"""


# The neighbour with an address of its own, behind the same rules: one connection ten times a second, until it is told to stop.
NEIGHBOUR = """
import select, socket, sys, time
asked = good = 0
while not select.select([sys.stdin], [], [], 0.1)[0]:
    asked += 1
    try:
        with socket.create_connection(('10.99.2.2', 8001), 3, ('10.99.1.3', 0)) as s:
            s.settimeout(3)
            s.sendall(b'x')
            good += s.recv(1) == b'x'
    except OSError:
        pass
print(asked, good, flush=True)
"""


def beside(over, waits):
    """Somebody else on this server, who wants one connection ten times a second meanwhile."""
    while not over.wait(0.1):
        began = time.time()
        try:
            with socket.create_connection(("10.99.2.2", 8000), 3) as s:
                s.settimeout(3)
                s.sendall(b"x")
                good = s.recv(1) == b"x"
        except OSError:
            good = False
        waits.append((began, time.time() - began, good))


def answers(waits):
    times = sorted(t * 1000 for _, t, good in waits if good)
    return {"asked": len(waits), "answered": len(times), "median_ms": round(times[len(times) // 2], 1) if times else None, "slowest_ms": round(times[-1]) if times else None}


def tries(what, program, *args, rules=False):
    sh("nft delete table inet lim", check=False)
    if rules:
        subprocess.run(["nft", "-f", "-"], text=True, check=True, input=RULES)
    empty()
    box()
    before, kernel = number(SYS + "count"), kernel_kib()
    most, over, waits = [0], threading.Event(), []

    def watch():
        while not over.wait(0.1):
            most.append(number(SYS + "count"))

    threads = [threading.Thread(target=watch), threading.Thread(target=beside, args=(over, waits))]
    for one in threads:
        one.start()
    inside = ["ip", "netns", "exec", "box", "python3", "-I", "-c"]
    neighbour = subprocess.Popen([*inside, NEIGHBOUR], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    done = subprocess.run([*inside, program, *map(str, args)], text=True, capture_output=True)
    ended, after = time.time(), kernel_kib()
    of_it = states()
    asked, good = neighbour.communicate("stop")[0].split()
    # The program is gone, and what it has put into the table is still there.
    time.sleep(6)
    left = number(SYS + "count")
    over.set()
    for one in threads:
        one.join()
    row = {"what": what, "rules": rules, "said": done.stdout.split() or done.stderr[-300:], "before": before, "most_in_the_table": max(most), "at_its_end": of_it,
           "neighbour": {"asked": int(asked), "answered": int(good)},
           "slab_mib": round((after[0] - kernel[0]) / 1024, 1), "of_it_entries_mib": round((after[1] - kernel[1]) / 1024, 1),
           "dropped_by_rate_and_by_count": re.findall(r"counter packets (\d+)", sh("nft list table inet lim", check=False)),
           "beside": answers([w for w in waits if w[0] < ended]), "left_after_6_s": left, "beside_in_these": answers([w for w in waits if w[0] >= ended])}
    print(json.dumps(row), flush=True)
    out.setdefault("rows", []).append(row)


def browser(page):
    """A browser on one page, with a profile of its own, on this machine itself. Without QUIC: a sandbox has no UDP but DNS."""
    empty()
    most, over, seen = [0], threading.Event(), set()

    def look():
        while not over.wait(0.05):
            now = 0
            for line in table():
                to = re.search(r"src=(\S+) dst=(\S+) sport=(\d+) dport=(443|80|53) ", line)
                if to:
                    seen.add(to.groups())
                    now += "TIME_WAIT" not in line and "CLOSE " not in line
            most.append(now)

    watcher = threading.Thread(target=look)
    watcher.start()
    began, row = time.time(), {"page": page}
    try:
        done = subprocess.run(["sudo", "-u", os.environ.get("SUDO_USER", "runner"), "google-chrome", "--headless=new", "--disable-gpu", "--no-first-run",
                               "--disable-background-networking", "--disable-quic", f"--user-data-dir=/tmp/chrome-{time.time_ns()}", "--virtual-time-budget=15000",
                               "--dump-dom", page], capture_output=True, text=True, timeout=90)
        row |= {"bytes": len(done.stdout), "code": done.returncode}
    except subprocess.TimeoutExpired:
        row |= {"code": "too slow"}
    over.set()
    watcher.join()
    names = sum(dport == "53" for *_, dport in seen)
    print(json.dumps(row := row | {"s": round(time.time() - began, 1), "open_at_once": max(most), "new_tcp": len(seen) - names, "new_dns": names}), flush=True)
    out.setdefault("browser", []).append(row)


far = subprocess.Popen(["ip", "netns", "exec", "far", "python3", "-I", "-c", ANSWERS])
time.sleep(1)
try:
    print(json.dumps(out["the kernel's own"]), flush=True)
    for rules in (False, True):
        tries("keeps each", MAKES, "10.99.2.2", "keeps", 20, 200, rules=rules)
        tries("closes each at once", MAKES, "10.99.2.2", "closes", 20, 200, rules=rules)
        tries("to one that never answers", MAKES, "10.99.2.77", "keeps", 20, 5000, rules=rules)
        tries("datagrams to 65,535 ports, twice", DATAGRAMS, rules=rules)
    sh("nft delete table inet lim", check=False)
    for page in ("about:blank", "https://www.wikipedia.org/", "https://playwright.dev/", "https://github.com/google/gvisor", "https://www.bbc.com/news", "https://edition.cnn.com/", "https://vite.dev/"):
        browser(page)
finally:
    far.terminate()
    with open(sys.argv[1], "w") as f:
        json.dump(out, f)
