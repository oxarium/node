#!/usr/bin/env python3
"""Writes the stored backups in `set/`, and in `expected.tsv` what a restore of them has to bring back.

It was written from app-backups.md alone, not from the agent's code, with other implementations of everything: the
`cryptography` package and the `zstd` program. What is stored here has to be restored by every later release, so
neither the files nor this script change any more. A new format gets a folder of its own.

    python3 make.py    # writes the same files again
"""

import hashlib
import json
import shutil
import struct
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = Path(__file__).resolve().parent
SET = HERE / "set"
KEY = bytes(range(32))
PACK, LIST, SUMMARY = 1, 2, 3
FILE, DIRECTORY, SYMLINK, FIFO = 1, 2, 3, 4
# Access rules as the kernel hands them out: version 2; the owner, user 4321, the group, the mask and everybody may do
# everything (tag, rights, id; little-endian).
RULES = struct.pack("<I", 2) + b"".join(
    struct.pack("<HHI", tag, 7, who)
    for tag, who in ((0x01, 0xFFFFFFFF), (0x02, 4321), (0x04, 0xFFFFFFFF), (0x10, 0xFFFFFFFF), (0x20, 0xFFFFFFFF))
)


def noise(seed, length):
    """Bytes that no encoder makes smaller, the same ones each time."""
    out = b""
    count = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed} {count}".encode()).digest()
        count += 1
    return out[:length]


def zstd(content, level):
    """One frame, with the content's size in its header."""
    options = [f"-{level}", "--no-check", f"--stream-size={len(content)}", "-c"]
    return subprocess.run(["zstd", *options], input=content, capture_output=True, check=True).stdout


class Object:
    """48 bytes in the clear, then sealed parts."""

    def __init__(self, kind, name):
        self.name = name
        self.salt = noise(name, 32)
        key_id = hashlib.sha256(b"oxarium app backup key v1\0" + KEY).digest()[:8]
        self.header = b"OXAB" + bytes([1, kind, 0, 0]) + key_id + self.salt
        info = b"oxarium app backup v1\0" + name.encode()
        self.cipher = ChaCha20Poly1305(HKDF(SHA256(), 32, self.salt, info).derive(KEY))
        self.bytes = bytearray(self.header)

    def seal(self, content, place, last, level):
        frame = None if level is None else zstd(content, level)
        plain = b"\0" + content if frame is None else b"\1" + frame
        nonce = bytes([1 if last else 0, 0, 0, 0]) + struct.pack(">Q", place)
        return self.cipher.encrypt(nonce, plain, self.header)

    def block(self, content, level):
        """Into a pack. Returns the place and the length of the sealed part."""
        place = len(self.bytes)
        sealed = self.seal(content, place, False, level)
        self.bytes += sealed
        return place, len(sealed)

    def part(self, content, last, level):
        """Into a list or a summary."""
        sealed = self.seal(content, len(self.bytes) + 4, last, level)
        self.bytes += struct.pack(">I", len(sealed) | (1 << 31 if last else 0)) + sealed

    def store(self):
        path = SET / self.name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.bytes)
        return {"name": self.name, "bytes": len(self.bytes)}


# Protobuf, by hand.


def varint(n):
    out = b""
    while n > 0x7F:
        out += bytes([n & 0x7F | 0x80])
        n >>= 7
    return out + bytes([n])


def number(field, n):
    return varint(field << 3) + varint(n) if n else b""


def signed(field, n):
    return number(field, n * 2 if n >= 0 else -n * 2 - 1)


def text(field, content, always=False):
    content = content.encode() if isinstance(content, str) else content
    return varint(field << 3 | 2) + varint(len(content)) + content if content or always else b""


def shown(name):
    """A name as it stands in expected.tsv."""
    name = name.encode() if isinstance(name, str) else name
    return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in name)


def entry(field, message):
    message = text(field, message, always=True)
    return varint(len(message)) + message


class Tree:
    """Collects the entries of a list, and what a restore has to bring back."""

    def __init__(self, backup, packs):
        self.backup, self.packs, self.numbers, self.names = backup, packs, {}, []
        self.parts, self.expected = [b""], []
        self.files = self.directories = self.others = self.bytes = 0
        self.inode = 1000

    def add(self, field, message):
        self.parts[-1] += entry(field, message)

    def cut(self):
        """The next entry begins another part."""
        self.parts.append(b"")

    def expect(self, kind, name, mode, mtime, size="-", what="-", attributes=None):
        path = "/".join([shown(name) for name in self.names + ([name] if name else [])])
        attributes = ",".join(f"{name}={value.hex()}" for name, value in sorted((attributes or {}).items())) or "-"
        self.expected.append("\t".join([kind, path, f"{mode:o}", f"{mtime[0]}.{mtime[1]:09}", str(size), what, attributes]))

    def common(self, name, kind, mode, mtime, extra=b"", attributes=None):
        self.inode += 1
        for attribute in sorted((attributes or {}).items()):
            extra += text(10, text(1, attribute[0]) + text(2, attribute[1]))
        message = text(1, name) + number(2, kind) + number(3, mode) + number(4, 1234) + number(5, 5678)
        message += signed(6, mtime[0]) + number(7, mtime[1]) + extra
        return message + number(20, self.inode) + signed(21, 1798336800) + number(22, 5)

    def tree(self, kind, name, mode=0o755, mtime=(1798336800, 0), show=True):
        root = self.common("", DIRECTORY, mode, mtime)
        self.add(1, text(1, kind) + text(2, name) + text(3, "0193f5a0-1c2d-7e3f-8a4b-000000000001") + text(4, root))
        self.names = [name]
        if show:
            self.expect("directory", "", mode, mtime)

    def directory(self, name, mode=0o755, mtime=(1798336800, 0), attributes=None):
        self.add(2, self.common(name, DIRECTORY, mode, mtime, attributes=attributes))
        self.directories += 1
        self.expect("directory", name, mode, mtime, attributes=attributes)
        self.names.append(name)

    def up(self):
        self.add(3, b"")
        self.names.pop()

    def symlink(self, name, target, mtime=(1798336800, 0)):
        self.add(2, self.common(name, SYMLINK, 0o777, mtime, text(9, target)))
        self.others += 1
        self.expect("symlink", name, 0o777, mtime, "-", target)

    def fifo(self, name, mode, mtime=(1798336800, 0)):
        self.add(2, self.common(name, FIFO, mode, mtime))
        self.others += 1
        self.expect("fifo", name, mode, mtime)

    def number(self, pack):
        """Gives a pack its number before it is used for the first time."""
        if pack not in self.numbers:
            self.numbers[pack] = len(self.numbers) + 1
            self.add(5, number(1, self.numbers[pack]) + text(2, pack) + text(3, self.packs[pack]["object"].salt))
        return self.numbers[pack]

    def blocks(self, field, blocks):
        out = b""
        for skipped, stored in blocks:
            pack, place, sealed, content = stored
            self.packs[pack].setdefault("used", {}).setdefault(self.backup, 0)
            self.packs[pack]["used"][self.backup] += sealed
            message = number(1, skipped) + number(2, self.numbers[pack]) + number(3, place) + number(4, sealed)
            message += number(5, len(content)) + text(6, hashlib.sha256(content).digest())
            out += text(field, message)
        return out

    def file(self, name, size, groups, mode=0o644, mtime=(1798336800, 0), extra=b"", link=0, attributes=None, show=True):
        """`groups`: lists of (bytes skipped before it, stored block); the first group stands in the file's own entry."""
        for stored in groups[0]:
            self.number(stored[1][0])
        extra = number(8, size) + extra + self.blocks(11, groups[0]) + number(12, link)
        self.add(2, self.common(name, FILE, mode, mtime, extra, attributes))
        for group in groups[1:]:
            for stored in group:
                self.number(stored[1][0])
            self.add(4, self.blocks(1, group))
        content = b""
        for skipped, stored in sum(groups, []):
            content += bytes(skipped) + stored[3]
        content += bytes(size - len(content))
        self.files += 1
        self.bytes += size
        if show:
            self.expect("file", name, mode, mtime, size, hashlib.sha256(content).hexdigest(), attributes)

    def same(self, name, first, size, link, mode=0o644, mtime=(1798336800, 0)):
        """One more name for a file."""
        self.add(2, self.common(name, FILE, mode, mtime, number(8, size) + number(12, link)))
        self.files += 1
        self.expect("same", name, mode, mtime, size, first)

    def end(self):
        self.add(15, number(1, self.files) + number(2, self.directories) + number(3, self.others) + number(4, self.bytes))
        listed = Object(LIST, f"lists/{self.backup}")
        for n, part in enumerate(self.parts):
            listed.part(part, n == len(self.parts) - 1, 3)
        return listed.store()


def main():
    shutil.rmtree(SET, ignore_errors=True)
    packs = {}

    def pack(name):
        packs[name] = {"object": Object(PACK, name)}

    def put(name, content, level):
        return (name, *packs[name]["object"].block(content, level), content)

    # The first backup: one file, one pack.
    first, second = "0193f5a0-1c2d-7e3f-8a4b-5c6d7e8f9a0b", "0193fac6-782d-7abc-9def-0123456789ab"
    one = f"packs/{first}/000001"
    pack(one)
    words = b"".join(f"line {n}: the disks as they were\n".encode() for n in range(4000))
    a = put(one, words[:65536], 1)
    b = put(one, words[65536:], 19)
    old = Tree(first, packs)
    old.tree("disk", "data", mtime=(1798336700, 0))
    old.file("words.txt", len(words), [[(0, a), (0, b)]])
    old.up()
    listed = old.end()
    summary(first, "night", listed, old, packs, [("data", 1, 0, 0, len(words))])

    # The second one: everything that a list can say.
    two, three = f"packs/{second}/000001", f"packs/{second}/000002"
    pack(two)
    pack(three)
    rough = put(two, noise("rough", 3000), None)
    zeros = put(two, bytes(1 << 20), 1)
    large = [put(three, noise(f"large {n}", 700) * 3, 5) for n in range(5)]
    single = put(three, b"x", None)
    new = Tree(second, packs)
    new.tree("disk", "data", mode=0o2750, mtime=(1798336801, 1))
    new.fifo("a pipe", 0o600)
    new.directory("cache", mode=0o700)
    new.up()
    new.file("empty", 0, [[]], mode=0o600, mtime=(-86400, 250_000_000))
    # Its second block lies in a pack that gets its number between the two.
    new.file("hole", 5_000_000, [[(1_000_000, rough)], [(500_000, large[0])]], mtime=(4102444800, 999_999_999))
    new.cut()
    new.file("large", 5 * 2100 + 70_000, [[(0, large[0])], [(0, large[1]), (70_000, large[2])], [(0, large[3]), (0, large[4])]])
    new.directory("nested", mtime=(1700000000, 7))
    new.directory("deeper", mode=0o1777, attributes={"system.posix_acl_access": RULES, "system.posix_acl_default": RULES})
    new.file("set-uid", 1, [[(0, single)]], mode=0o4755, attributes={"user.note": b"kept\0as it is", "user.empty": b""})
    new.up()
    # The same block in two files.
    new.file("single", 1, [[(0, single)]], link=1)
    new.up()
    new.symlink("nowhere", "../../does/not/exist")
    new.same("single again", "data/nested/single", 1, 1)
    # `young`, and a field from a later release.
    new.file("words.txt", len(words) + 1, [[(0, a), (0, b)], [(0, single)]], extra=number(23, 1) + text(200, "later"))
    # A name that is no text.
    new.file(b"\xff\n\xfe", 1, [[(0, single)]])
    new.up()
    new.cut()
    new.tree("disk", "uploads", mtime=(1798336802, 0))
    new.file("zeros", 1 << 20, [[(0, zeros)]])
    new.up()
    # Something of a kind that this release does not know: whoever asks for disks passes over it.
    new.tree("postgres", "data", show=False)
    new.file("table", 1, [[(0, single)]], show=False)
    new.up()
    listed = new.end()
    for name in packs:
        packs[name]["object"].store()
    counts = [("data", 8, 3, 2, 5_000_000 + 5 * 2100 + 70_000 + 3 + len(words) + 1), ("uploads", 1, 0, 0, 1 << 20)]
    summary(second, "asked", listed, new, packs, counts)
    lines = [f"{backup}\t{line}" for backup, tree in ((first, old), (second, new)) for line in tree.expected]
    (HERE / "expected.tsv").write_text("\n".join(lines) + "\n")


def summary(backup, why, listed, tree, packs, counts):
    trees = [
        {"kind": "disk", "name": name, "volume_id": "0193f5a0-1c2d-7e3f-8a4b-000000000001", "files": files,
         "directories": directories, "others": others, "bytes": size, "left_out": 0}
        for name, files, directories, others, size in counts
    ]
    used = [
        {"name": name, "bytes": len(packs[name]["object"].bytes), "used": packs[name]["used"][backup]}
        for name in sorted(packs) if backup in packs[name].get("used", {})
    ]
    content = json.dumps({
        "id": backup, "why": why, "agent": "0.7.0", "started_at": "2026-12-27T02:00:00Z",
        "finished_at": "2026-12-27T02:00:09Z", "moment": "2026-12-27T02:00:01.2Z", "whole": True,
        "stood_still_ms": 640, "list": listed, "trees": trees, "bytes": tree.bytes, "new_bytes": 1,
        "packs": used, "of_a_later_release": {"any": ["thing"]},
    }, indent=1).encode()
    stored = Object(SUMMARY, f"backups/{backup}")
    # Cut anywhere.
    stored.part(content[:100], False, None)
    stored.part(content[100:], True, 3)
    stored.store()


if __name__ == "__main__":
    main()
