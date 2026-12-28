"""What public repositories with a compose file tell people to run by hand in its services.

by_hand.py REPOSITORIES: for each line `owner/name [file]` the repository is fetched, and what its documents say after
`docker compose run` and `docker compose exec` is printed, once each.
"""

import concurrent.futures
import pathlib
import re
import subprocess
import sys
import tempfile

SAYS = re.compile(r"docker[ -]compose\b([^\n`|;&]*?)\s(run|exec)\s([^\n`]*)")
TAKES = {"-e", "--env", "-u", "--user", "-w", "--workdir", "-p", "--publish", "--name", "--entrypoint", "-v", "--volume", "-l", "--label", "--index", "--env-file"}


def spoken(text):
    text = re.sub(r"\\\r?\n\s*", " ", text)
    for found in SAYS.finditer(text):
        words = found[3].strip().strip("`'\"").split()
        while words and words[0].startswith("-"):
            flag = words.pop(0)
            if flag in TAKES and words:
                words.pop(0)
        if len(words) > 1:
            yield found[2], words[0], " ".join(words[1:])[:160]


def one(line):
    name = line.partition(" ")[0]
    out = [f"== {name}"]
    with tempfile.TemporaryDirectory() as folder:
        got = subprocess.run(["git", "clone", "-q", "--depth", "1", f"https://github.com/{name}", folder], capture_output=True, timeout=600, check=False)
        if got.returncode:
            return out + ["  cannot be fetched"]
        root = pathlib.Path(folder)
        files = [*sorted(root.glob("*.md")), *sorted(root.glob("*.rst")), *sorted(root.glob("docs/**/*.md"))[:200], *sorted(root.glob("Makefile")), *sorted(root.glob("justfile"))]
        seen = set()
        for file in files:
            if file.is_symlink() or not file.is_file() or file.stat().st_size > 1 << 19:
                continue
            for how, service, command in spoken(file.read_text(errors="replace")):
                if (service, command) not in seen:
                    seen.add((service, command))
                    out.append(f"  {file.relative_to(root)}: {how} {service}: {command}")
    return out[:40]


def main():
    wanted = [line.strip() for line in pathlib.Path(sys.argv[1]).read_text().splitlines() if line.strip()]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for block in pool.map(one, wanted):
            if len(block) > 1:
                print("\n".join(block), flush=True)


main()
