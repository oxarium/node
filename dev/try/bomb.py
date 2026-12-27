#!/usr/bin/env python3
"""What becomes of a server's disk when an image unpacks to far more than its layers say, and is given up on the way (a try).

    bomb.py make FOLDER zeros|files COUNT   an image as an OCI layout: one file with so many GiB of nothing, or so many empty files
    bomb.py pull CTR SOCKET IMAGE BYTES INODES   loads it as the agent does, and goes away once the disk has so much less room
"""
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import threading
import time


class Zeros(io.RawIOBase):
    def __init__(self, size):
        self.left, self.block = size, bytes(1 << 20)

    def read(self, n=-1):
        n = min(self.left, len(self.block) if n < 0 else n)
        self.left -= n
        return self.block[:n]


class Both:
    """Writes into the compressed layer, and keeps the sum of what goes in."""

    def __init__(self, out):
        self.out, self.sum, self.size = out, hashlib.sha256(), 0

    def write(self, data):
        self.sum.update(data)
        self.size += len(data)
        return self.out.write(data)


def blob(folder, data):
    name = hashlib.sha256(data).hexdigest()
    with open(f"{folder}/blobs/sha256/{name}", "wb") as f:
        f.write(data)
    return {"digest": f"sha256:{name}", "size": len(data)}


def make(folder, kind, count):
    os.makedirs(f"{folder}/blobs/sha256")
    began, path = time.time(), f"{folder}/layer"
    with gzip.open(path, "wb", compresslevel=1) as packed:
        both = Both(packed)
        with tarfile.open(fileobj=both, mode="w|", bufsize=1 << 20, copybufsize=1 << 20) as tar:
            if kind == "zeros":
                info = tarfile.TarInfo("zeros")
                info.size = count << 30
                tar.addfile(info, Zeros(info.size))
            else:
                for n in range(count):
                    if n % 5000 == 0:
                        info = tarfile.TarInfo(f"many/{n // 5000}")
                        info.type, info.mode = tarfile.DIRTYPE, 0o755
                        tar.addfile(info)
                    tar.addfile(tarfile.TarInfo(f"many/{n // 5000}/{n}"))
    with open(path, "rb") as f:
        name = hashlib.file_digest(f, "sha256").hexdigest()
    size = os.path.getsize(path)
    os.rename(path, f"{folder}/blobs/sha256/{name}")
    config = blob(folder, json.dumps({"architecture": "amd64", "os": "linux", "config": {}, "rootfs": {"type": "layers", "diff_ids": [f"sha256:{both.sum.hexdigest()}"]}}).encode())
    manifest = blob(folder, json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"mediaType": "application/vnd.oci.image.config.v1+json", **config},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": f"sha256:{name}", "size": size}]}).encode())
    with open(f"{folder}/index.json", "w") as f:
        json.dump({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", **manifest, "annotations": {"org.opencontainers.image.ref.name": "x"}}]}, f)
    with open(f"{folder}/oci-layout", "w") as f:
        f.write('{"imageLayoutVersion": "1.0.0"}')
    print(f"{kind} {count}: the layer has {size / 1e6:.1f} MB and unpacks to {both.size / 1e6:.0f} MB, made in {time.time() - began:.0f} s", flush=True)


def used():
    s = os.statvfs("/")
    return (s.f_blocks - s.f_bfree) * s.f_frsize, s.f_files - s.f_ffree


def pull(ctr, socket, image, bytes_, inodes):
    line = [ctr, "--address", socket, "-n", "bomb"]
    start, most, over = used(), [0, 0], threading.Event()
    seen = []

    def watch():
        while not over.wait(0.02):
            now = used()
            seen.append((time.time(), now[0] - start[0], now[1] - start[1]))
            most[:] = [max(a, b - c) for a, b, c in zip(most, now, start)]

    threading.Thread(target=watch, daemon=True).start()
    began = time.time()
    loads = subprocess.Popen([*line, "images", "pull", "--plain-http", "--snapshotter", "overlayfs", image], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    given_up = None
    while loads.poll() is None:
        if given_up is None and (most[0] > bytes_ or most[1] > inodes):
            loads.kill()
            given_up = time.time()
            at = list(most)
        time.sleep(0.05)
    said = loads.stdout.read()[-300:]
    if given_up is None:
        first = next((t for t, b, i in seen if b > (50 << 20) or i > 5000), began)
        print(f"{image}: it was there after {time.time() - began:.1f} s ({loads.returncode}), {time.time() - first:.1f} s of it unpacking; "
              f"{most[0] >> 20} MiB and {most[1]} inodes at the most; {said!r}")
        began = time.time()
        subprocess.run([*line, "images", "rm", "--sync", image], check=True, stdout=subprocess.DEVNULL)
        print(f"  removed in {time.time() - began:.1f} s")
    else:
        time.sleep(20)
        last = max((t for t, b, i in seen if b > (100 << 20) or i > 20000), default=given_up)
        print(f"{image}: given up after {given_up - began:.1f} s with {at[0] >> 20} MiB and {at[1]} inodes; at the most {most[0] >> 20} MiB and {most[1]}; "
              f"the disk was as before {last - given_up:.1f} s later")
    time.sleep(10)
    now = used()
    print(f"  after that: {now[0] - start[0] >> 20} MiB and {now[1] - start[1]} inodes more than before")
    for what in (("snapshots", "--snapshotter", "overlayfs", "ls"), ("content", "ls", "-q"), ("leases", "ls"), ("images", "ls", "-q")):
        out = subprocess.run([*line, *what], capture_output=True, text=True).stdout.strip().splitlines()
        print(f"  {' '.join(what)}: {out[:4]}")
    over.set()
    sys.stdout.flush()


if sys.argv[1] == "make":
    make(sys.argv[2], sys.argv[3], int(sys.argv[4]))
else:
    pull(*sys.argv[2:5], int(sys.argv[5]), int(sys.argv[6]))
