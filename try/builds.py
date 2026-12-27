#!/usr/bin/env python3
"""What a build costs on a server with two processors, and how little memory it still ends well with.

    builds.py PROJECT FOLDER OUT.json.gz

FOLDER holds the source. The image is the builder that is out, run as an agent runs a build: uid 1000, no seccomp filter, a limit
without swap; but on two processors without a cap. First without anything in the cache, then after a small change, then with less
memory each time, then the first two in gVisor. Needs root.

env: BUILDER, STATIC (the images), MOST (MiB, the limit that is generous), START (the command of a project that has to name one)
"""
import gzip
import hashlib
import http.server
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
import time
import uuid

NET, GATEWAY, REGISTRY = "builds", "10.78.0.1", "10.78.0.2:5000"
MIB, STEP = 1 << 20, 128
MOST = int(os.environ.get("MOST", "3072"))
WORK = pathlib.Path("/var/tmp/builds")
# The first of these that a project has gets a line more for the second build.
CHANGE = ("app/page.tsx", "app/page.js", "src/app/page.tsx", "src/App.tsx", "src/main.tsx", "src/main.js", "src/app.js", "src/index.ts", "src/main.rs", "main.go", "main.py", "app.py",
          "index.ts", "index.html")
# What stands in for rootlesskit and buildctl takes more arguments from files, so that other ways can be tried with the same image.
WRAP = {
    "Dockerfile": """FROM {builder}
USER 0:0
RUN test -x /usr/bin/rootlesskit && test -x /usr/bin/buildctl
COPY --chmod=755 rootlesskit buildctl /usr/local/bin/
USER 1000:1000
ENV OXARIUM_BUILD_HTTP_REGISTRIES={registry}
""",
    "rootlesskit": """#!/bin/sh
if [ -s /try/instead ]; then exec sh /try/instead "$@"; fi
exec /usr/bin/rootlesskit "$@" $(cat /try/more 2>/dev/null)
""",
    "buildctl": """#!/bin/sh
n=$#
while [ "$n" -gt 0 ]; do
  a="$1"; shift; n=$((n - 1))
  case "$a" in type=registry*,mode=max) a="$a$(cat /try/cache 2>/dev/null)" ;; esac
  set -- "$@" "$a"
done
exec /usr/bin/buildctl "$@"
""",
}


def said(*command, timeout=900, check=True, **more):
    done = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **more)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(command)[:200]}: {done.stdout.strip()[-800:]}")
    return done.stdout.strip()


def read(path):
    try:
        return pathlib.Path(path).read_text()
    except OSError:
        return ""


class Files(http.server.BaseHTTPRequestHandler):
    """The source, and the place where the builder leaves what it found."""

    def do_GET(self):
        path = WORK / "files" / pathlib.Path(self.path.split("?")[0]).name
        if not path.is_file():
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Length", str(path.stat().st_size))
        self.end_headers()
        self.wfile.write(path.read_bytes())

    def do_PUT(self):
        left = int(self.headers.get("Content-Length") or 0)
        if self.headers.get("Transfer-Encoding") == "chunked":
            while size := int(self.rfile.readline().split(b";")[0], 16):
                self.rfile.read(size + 2)
            self.rfile.readline()
        else:
            self.rfile.read(left)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def set_up():
    (WORK / "files").mkdir(parents=True, exist_ok=True)
    (WORK / "resolv.conf").write_text("nameserver 1.1.1.1\nnameserver 8.8.8.8\n")
    said("docker", "network", "create", "--subnet", "10.78.0.0/24", NET)
    said("docker", "run", "-d", "--name", "registry", "--network", NET, "--ip", REGISTRY.split(":")[0], "-p", "127.0.0.1:55190:5000",
         "-e", "REGISTRY_STORAGE_DELETE_ENABLED=true", "registry:3.1.4")
    threading.Thread(target=http.server.ThreadingHTTPServer((GATEWAY, 8000), Files).serve_forever, daemon=True).start()
    (WORK / "image").mkdir()
    for name, text in WRAP.items():
        (WORK / "image" / name).write_text(text.replace("{builder}", os.environ["BUILDER"]).replace("{registry}", REGISTRY))
    said("docker", "build", "-q", "-t", "tried-builder", str(WORK / "image"))
    said("docker", "tag", os.environ["STATIC"], "127.0.0.1:55190/oxarium/static:1")
    for _ in range(50):
        if said("curl", "-fsS", "http://127.0.0.1:55190/v2/", check=False) == "{}":
            break
        time.sleep(0.2)
    pushed = said("docker", "push", "127.0.0.1:55190/oxarium/static:1")
    return f"{REGISTRY}/oxarium/static:1@{re.search(r'digest: (sha256:[0-9a-f]{64})', pushed)[1]}"


def pack(folder, name):
    path = WORK / "files" / f"{name}.tar.zst"
    said("bash", "-c", 'set -o pipefail; tar -C "$1" -cf - . | zstd -q -3 -f -o "$2"', "pack", str(folder), str(path))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stored():
    """Bytes that the registry holds."""
    where = said("docker", "inspect", "-f", "{{range .Mounts}}{{.Source}}{{end}}", "registry")
    return int(said("du", "-sB1", where).split()[0])


def build(name, source, base, memory, runtime="runc", prefix=None, more="", instead="", cache="", args=(), timeout=1500):
    """One build from start to end, and what it took."""
    run, prefix = WORK / f"run-{name}", prefix or uuid.uuid4().hex[:10]
    (WORK / f"try-{name}").mkdir()
    (WORK / f"try-{name}" / "more").write_text(more)
    (WORK / f"try-{name}" / "instead").write_text(instead)
    (WORK / f"try-{name}" / "cache").write_text(cache)
    run.mkdir(mode=0o700)
    service = {"name": "web", "root": ".", "builder": os.environ.get("KIND") or "auto", "dockerfile": None, "build": None, "start": os.environ.get("START") or None,
               "output": None, "port": 8080, "repository": f"{REGISTRY}/{prefix}/web"}
    spec = {"image": "tried-builder", "deployment_id": name, "services": [service], "build_env": {},
            "source": {"type": "archive", "url": f"http://{GATEWAY}:8000/{source[0]}.tar.zst", "sha256": source[1]},
            "push": {"registry": REGISTRY, "repository_prefix": f"{REGISTRY}/{prefix}", "username": "oxa-build", "token": "none-is-asked-for"},
            "cache": True, "static_base": base, "artifacts_url": f"http://{GATEWAY}:8000/put/{name}.tar.zst", "max_image_bytes": 1 << 30,
            "resources": {"cpu_millis": 2000, "memory_bytes": memory * MIB, "disk_bytes": 10 << 30, "pids": 1024},
            "weights": {"cpu": 10, "io": 10}, "timeout_s": timeout}
    (run / "spec.json").write_text(json.dumps(spec))
    (run / "spec.json").chmod(0o400)
    said("chown", "-R", "1000:1000", str(run))
    said("docker", "volume", "create", f"space-{name}")
    space, before, began = said("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", f"space-{name}"), stored(), time.time()
    id = said("docker", "run", "-d", "--name", name, "--runtime", runtime, "--network", NET, "--user", "1000:1000", "--security-opt", "seccomp=unconfined",
              "--security-opt", "apparmor=unconfined", "--memory", f"{memory}m", "--memory-swap", f"{memory}m", "--cpuset-cpus", "0,1", "--pids-limit",
              "1024", "-v", f"{run}:/run/oxarium/build", "-v", f"space-{name}:/workspace", "-v", f"{WORK}/try-{name}:/try:ro",
              "-v", f"{WORK}/resolv.conf:/etc/resolv.conf:ro", *args, "tried-builder")
    pid = said("docker", "inspect", "-f", "{{.State.Pid}}", id)
    cgroup = "/sys/fs/cgroup" + read(f"/proc/{pid}/cgroup").strip().split("::", 1)[-1]
    out = {"name": name, "runtime": runtime, "memory_mib": memory, "more": more, "phases": [], "peak": 0, "own": 0, "loaded": 0, "space": 0, "pids": 0, "cpu": 0}
    looks = 0
    while said("docker", "inspect", "-f", "{{.State.Running}}", id, check=False) == "true":
        stat = {k: int(v) for k, v in (line.split() for line in read(f"{cgroup}/memory.stat").splitlines())}
        out["peak"] = max(out["peak"], int(read(f"{cgroup}/memory.peak") or 0))
        out["own"] = max(out["own"], stat.get("anon", 0) + stat.get("shmem", 0))
        out["pids"] = max(out["pids"], int(read(f"{cgroup}/pids.current") or 0))
        out["cpu"] = max(out["cpu"], int((re.search(r"usage_usec (\d+)", read(f"{cgroup}/cpu.stat")) or [0, 0])[1]) / 1e6)
        if loaded := re.search(r"eth0:\s*(\d+)", read(f"/proc/{pid}/net/dev")):
            out["loaded"] = max(out["loaded"], int(loaded[1]))
        if looks % 12 == 0:
            out["space"] = max(out["space"], int((said("du", "-sB1", space, check=False).splitlines() or ["0"])[-1].split()[0] or 0))
        try:
            phase = json.loads(read(run / "status.json") or "{}").get("phase")
        except ValueError:
            phase = None
        if phase and (not out["phases"] or out["phases"][-1][0] != phase):
            out["phases"].append([phase, round(time.time() - began, 1)])
        looks += 1
        if time.time() - began > timeout + 60:
            said("docker", "kill", id, check=False)
        time.sleep(0.25)
    out["seconds"] = round(time.time() - began, 1)
    ended = json.loads(said("docker", "inspect", "-f", '{"code":{{.State.ExitCode}},"oom":{{.State.OOMKilled}},"from":"{{.State.StartedAt}}","to":"{{.State.FinishedAt}}"}', id))
    out |= ended | {"stays": stored() - before, "log": said("docker", "logs", "-t", id)[-400_000:]}
    try:
        out["status"] = json.loads(read(run / "status.json"))
    except ValueError:
        out["status"] = {}
    said("docker", "rm", "-f", id)
    said("docker", "volume", "rm", "-f", f"space-{name}")
    found = (out["status"].get("services") or [{}])[0]
    print(f"{name} ({runtime}, {memory} MiB{', ' + more if more else ''}): {'ends well' if not out['code'] else 'FAILS'} after {out['seconds']} s; highest {out['peak'] / MIB:,.0f} MiB with "
          f"files, {out['own'] / MIB:,.0f} its own; {out['cpu']:.0f} s of the processors; loaded {out['loaded'] / MIB:,.0f} MiB; space {out['space'] / MIB:,.0f} MiB; stays {out['stays'] / MIB:,.0f} MiB; {out['pids']} threads; "
          f"{found.get('builder')}, image {(found.get('image_bytes') or 0) / MIB:,.0f} MiB; phases {out['phases']}; {out['status'].get('failure') or ''} {(out['status'].get('failure_detail') or '')[:300]}", flush=True)
    return out, prefix


def main():
    project, folder, path = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
    result = {"project": project, "machine": {"kernel": os.uname().release, "cpu": re.search(r"model name\s*: (.*)", read("/proc/cpuinfo"))[1]}, "builds": []}

    def one(*all, **named):
        try:
            seen, prefix = build(*all, **named)
        except Exception as error:  # noqa: BLE001 - written down, the next one comes
            print(f"{all[0]}: {type(error).__name__}: {error}", flush=True)
            seen, prefix = {"name": all[0], "code": 1, "error": f"{error}"}, None
        result["builds"].append(seen)
        with gzip.open(path, "wt") as f:
            json.dump(result, f)
        return seen, prefix

    base = set_up()
    first = ("first", pack(folder, "first"))
    changed = next(folder / name for name in CHANGE if (folder / name).is_file())
    changed.write_text(changed.read_text() + ("\n<!-- a small change -->\n" if changed.suffix == ".html" else "\n# a small change\n" if changed.suffix == ".py" else "\n// a small change\n"))
    second = ("second", pack(folder, "second"))
    seen, prefix = one("whole", first, base, MOST)
    if seen["code"]:
        print(seen.get("log", "")[-6000:])
        sys.exit(1)
    one("changed", second, base, MOST, prefix=prefix)
    # The least memory: halved between what is enough and what is not, in steps of 128 MiB.
    enough, short = MOST // STEP, 1
    guess = max(2, -(-seen["own"] // (STEP * MIB)))
    while enough - short > 1:
        seen, _ = one(f"least-{guess * STEP}", first, base, guess * STEP, timeout=600)
        enough, short = (enough, guess) if seen["code"] else (guess, short)
        guess = (enough + short) // 2
    result["least_mib"] = enough * STEP
    print(f"the least that is enough: {enough * STEP} MiB")
    # The same in gVisor: as it is, then with other ways for the layers, then as root of the sandbox without rootlesskit.
    inside = """sed -e 's/rootless = true/rootless = false/' -e 's/noProcessSandbox = true/noProcessSandbox = false/' "$3" > "$3.root"
exec buildkitd --config "$3.root" $(cat /try/more)
"""
    ways = [("as-it-is", {}), ("native", {"more": "--oci-worker-snapshotter=native"}), ("fuse", {"more": "--oci-worker-snapshotter=fuse-overlayfs"}),
            ("root-overlay", {"instead": inside, "more": "--oci-worker-snapshotter=overlayfs", "args": ("--user", "0:0", "--cap-add", "ALL")}),
            ("root-native", {"instead": inside, "more": "--oci-worker-snapshotter=native", "args": ("--user", "0:0", "--cap-add", "ALL")})]
    for way, how in ways:
        seen, prefix = one(f"gvisor-{way}", first, base, MOST, runtime="runsc", **how)
        if seen["code"]:
            print("\n".join(seen.get("log", "").splitlines()[-25:]))
            if way == "as-it-is" and project == "site":
                one("gvisor-traced", first, base, MOST, runtime="runsc-traced")
            continue
        one(f"gvisor-{way}-changed", second, base, MOST, runtime="runsc", prefix=prefix, **how)
        break
    with gzip.open(path, "wt") as f:
        json.dump(result, f)


if __name__ == "__main__":
    main()
