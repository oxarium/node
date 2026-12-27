#!/usr/bin/env python3
"""Where the layers of a build lie in gVisor's sandbox, what that costs in time, and whether the image is the same.

    ways.py PROJECT FOLDER OUT.json.gz

`gofer` is as it is today: the workspace is a folder of the host, and BuildKit runs without root in a user namespace. `inside`: the
same folder holds one file, and the sandbox keeps a file system of its own in it. `root`: that too, and BuildKit is root of the
sandbox, so that it needs no user namespace and its steps do not see its processes (`calm`: without the limits that it sets for a
step). `one`: a template that does not copy the
packages from one stage into the next. `zstd`: the layers' cache is packed that way. Needs root.
"""
import gzip
import json
import os
import pathlib
import re
import sys

import builds

MIB = builds.MIB
ROOT = """sed -e 's/rootless = true/rootless = false/' -e 's/noProcessSandbox = true/noProcessSandbox = false/' "$3" > "$3.root"
exec buildkitd --config "$3.root" $(cat /try/more)
"""
ZSTD = ",compression=zstd"


def way(name, *what):
    how, args = {}, []
    if "runc" not in what:
        how["runtime"] = "runsc"
    if "inside" in what:
        source = f"/var/lib/docker/volumes/space-{name}/_data"
        owner = "0" if "root" in what else "1000"
        for key, value in (("source", source), ("type", "tmpfs"), ("share", "container"), ("options", f"mode=0700,uid={owner},gid={owner},size={10 << 30}")):
            args += ["--annotation", f"dev.gvisor.spec.mount.workspace.{key}={value}"]
    if "root" in what:
        how["instead"] = ROOT.replace("-e 's/rootless = true/rootless = false/' ", "") if "calm" in what else ROOT
        args += ["--user", "0:0", "--cap-add", "ALL"]
    if "zstd" in what:
        how["cache"] = ZSTD
    return how | {"args": tuple(args)}


def content(prefix, name):
    """Everything that the image holds: names, kinds, modes, owners, sizes, sums, capabilities."""
    image = f"127.0.0.1:55190/{prefix}/web:d-{name}"
    look = """cd /; find d e f g h i app -exec stat -c '%n %F %a %u:%g %s %h' {} + 2>/dev/null | grep -v ' directory .* [0-9]* [0-9]*$' | sort
find d e f g h i app -type d -exec stat -c '%n %F %a %u:%g' {} + 2>/dev/null | sort
find d e f g h i app -type l -exec readlink -n {} \\; 2>/dev/null; echo
find d e f g h i app -type f -exec sha256sum {} + 2>/dev/null | sort -k2; getcap -r e 2>/dev/null
find d e f g h i app -exec stat -c '%n %y' {} + 2>/dev/null | grep 2001"""
    return builds.said("docker", "run", "--rm", "--user", "0:0", "--entrypoint", "sh", image, "-c", look, check=False)


def main():
    project, folder, path = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
    result = {"project": project, "machine": {"cpu": re.search(r"model name\s*: (.*)", builds.read("/proc/cpuinfo"))[1]}, "builds": [], "content": {}}
    base = builds.set_up()
    source = {}

    def pack(kind):
        source[kind, "first"] = (f"{kind}-first", builds.pack(folder, f"{kind}-first"))
        changed = next((folder / name for name in builds.CHANGE if (folder / name).is_file()), None)
        if changed:
            before = changed.read_text()
            changed.write_text(before + ("\n# a small change\n" if changed.suffix == ".py" else "\n// a small change\n"))
            source[kind, "second"] = (f"{kind}-second", builds.pack(folder, f"{kind}-second"))
            changed.write_text(before)

    pack("as")
    one = pathlib.Path("try") / f"{project}.Dockerfile"
    if one.is_file():
        (folder / "Dockerfile").write_text(one.read_text())
        (folder / "Dockerfile.dockerignore").write_text(".git\n.env*\nnode_modules\n.next\n")
        pack("one")
    ways = [way.split("+") for way in os.environ["WAYS"].split()]
    for what in ways:
        prefix = None
        for turn in ("first", "second"):
            kind = "one" if "one" in what else "as"
            if (kind, turn) not in source or (turn == "second" and not prefix):
                continue
            name = "-".join([*what, turn])
            try:
                seen, prefix = builds.build(name, source[kind, turn], base, builds.MOST, prefix=prefix, **way(name, *what))
            except Exception as error:  # noqa: BLE001 - written down, the next one comes
                print(f"{name}: {type(error).__name__}: {error}", flush=True)
                seen = {"name": name, "code": 1, "error": f"{error}"}
            result["builds"].append(seen)
            if seen["code"]:
                print("\n".join(seen.get("log", "").splitlines()[-40:]), flush=True)
                prefix = None
            elif turn == "first" and project == "layers":
                result["content"][name] = held = content(prefix, name)
                same = held == next(iter(result["content"].values()))
                print(f"{name}: the image holds {'the same' if same else 'SOMETHING ELSE:'}{'' if same and len(result['content']) > 1 else chr(10) + held}", flush=True)
            slow = [line[31:] for line in seen.get("log", "").splitlines() if "overlay differ" in line]
            print(f"{name}: the quick way for the layers failed {len(slow)} times", flush=True)
            with gzip.open(path, "wt") as f:
                json.dump(result, f)


if __name__ == "__main__":
    main()
