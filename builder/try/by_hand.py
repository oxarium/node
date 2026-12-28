"""What the builder finds in public repositories that people have to run by hand in a service of the compose file.

by_hand.py BUILDER REPOSITORIES: for each line `kind owner/name` the repository is fetched, and one block is printed:
its compose file, what would run before which service, what its documents say of it, and what starts do by themselves.
"""

import concurrent.futures
import json
import pathlib
import re
import subprocess
import sys
import tempfile

NAMES = [f"{name}.{end}" for name in (
    "compose.prod", "compose.production", "docker-compose.prod", "docker-compose.production", "compose", "docker-compose",
) for end in ("yaml", "yml")]
SAYS = re.compile(r"(docker|podman|compose|make)\b.*\b(exec|run)\b.*(migrat|upgrade|prestart|db:|ecto|collectstatic|prisma|goose|dbmate|schema)", re.I)
SHELL = re.compile(r"(docker|podman|compose)\b.*\b(exec|run)\b.*\b(bash|sh|ash)\b *[`'\"]*$", re.I)
DOES = re.compile(r"(migrat\w*|upgrade head|db upgrade|db push|db:\w+|collectstatic|prestart)", re.I)


def plan(builder, *words):
    done = subprocess.run([builder, "plan", *words], capture_output=True, text=True, timeout=120, check=False)
    all_ = []
    for line in done.stdout.splitlines():
        try:
            all_.append(json.loads(line))
        except ValueError:
            pass
    return done.returncode, all_, done.stderr.strip()


def grep(root, files, pattern, most):
    out = []
    for file in files:
        if file.is_symlink() or not file.is_file() or file.stat().st_size > 1 << 19:
            continue
        for line in file.read_text(errors="replace").splitlines():
            if pattern.search(line) and len(out) < most:
                out.append(f"{file.relative_to(root)}: {line.strip()[:170]}")
    return out


def one(builder, line):
    kind, name = line.split()
    out = [f"== {name} ({kind})"]
    with tempfile.TemporaryDirectory() as folder:
        got = subprocess.run(["git", "clone", "-q", "--depth", "1", f"https://github.com/{name}", folder], capture_output=True, timeout=600, check=False)
        if got.returncode:
            return out + ["  cannot be fetched"]
        root = pathlib.Path(folder)
        code, all_, said = plan(builder, folder)
        choice = next((part["choice"] for part in all_ if "choice" in part), None)
        offer = choice and choice.get("compose")
        top = {path.name for path in root.iterdir()}
        file = offer["file"] if offer else next((n for n in NAMES if n in top), None)
        if not file:
            return out + ["  no compose file"]
        code, all_, said = plan(builder, folder, file)
        app = next((part for part in all_ if "compose" in part), None)
        if app is None:
            return out + [f"  {file}: {said[-200:]}"]
        services = ", ".join(f"{s['name']}{'*' if s.get('built') else ''}{'' if s['started'] else ' (off)'}" for s in app["compose"]["services"])
        out.append(f"  {file}{'' if offer else ' (not offered)'}: {services}{'' if code == 0 else ' | NOT YET: ' + said[-160:]}")
        for service, command in sorted((app.get("release") or {}).items()):
            out.append(f"  RUNS {service}: {command}")
        documents = [*sorted(root.glob("*.md")), *sorted(root.glob("docs/**/*.md"))[:100], *sorted(root.glob("Makefile")), *sorted(root.glob("justfile"))]
        out += [f"    said {line}" for line in grep(root, documents, SAYS, 7)]
        out += [f"    shell {line}" for line in grep(root, documents, SHELL, 2)]
        starts = [root / file, *sorted(root.glob("**/*ockerfile*"))[:12], *sorted(root.glob("**/*.sh"))[:30], *sorted(root.glob("**/entrypoint"))[:5]]
        out += [f"    does {line}" for line in grep(root, starts, DOES, 5)]
    return out


def main():
    builder, repositories = sys.argv[1:3]
    wanted = [line.strip() for line in pathlib.Path(repositories).read_text().splitlines() if line.strip()]

    def guarded(line):
        try:
            return one(builder, line)
        except Exception as error:  # noqa: BLE001: one repository must not end the others
            return [f"== {line}", f"  FAILED {type(error).__name__}: {error}"]

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for block in pool.map(guarded, wanted):
            print("\n".join(block), flush=True)


main()
