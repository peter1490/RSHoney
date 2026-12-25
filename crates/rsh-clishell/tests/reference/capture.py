#!/usr/bin/env python3
"""Runs the corpus (tests/corpus/*.yaml) in the reference containers and writes what they
answered, and the files they answered on, under tests/fixtures/captured-*.

    docker build -t rsh-clishell-reference:trixie tests/reference/debian
    docker pull busybox:1.37.0
    python3 tests/reference/capture.py            # both references
    python3 tests/reference/capture.py busybox    # one of them

Needs Docker (a privileged container of its own, on an internal network without internet)
and PyYAML. It writes nothing outside the fixtures directory and a temporary directory, and
removes the container and the network it created.
"""

import argparse
import base64
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "..", "corpus")
FIXTURES = os.path.join(HERE, "..", "fixtures")

# What replaces the kernel of the machine the capture ran on: the containers have no kernel
# of their own, and the name of this one says where the capture was made.
RELEASE = "6.12.57+deb13-amd64"
VERSION = "#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)"

NETWORK = "rsh-clishell-capture"
CONTAINER = "rsh-clishell-capture"

TARGETS = {
    "debian": {
        "image": "rsh-clishell-reference:trixie",
        "shells": ["bash", "dash"],
        "out": "captured-debian-13",
    },
    "busybox": {
        "image": "busybox:1.37.0@sha256:"
        "5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028",
        "shells": ["ash"],
        "out": "captured-busybox-1.37.0",
    },
}


def cases():
    """Every command line of the corpus, once, in file order."""
    seen = {}
    for path in sorted(glob.glob(os.path.join(CORPUS, "*.yaml"))):
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        for cmd in doc["cases"]:
            seen.setdefault(cmd, doc["group"])
    return list(seen.items())


def docker(*args, **kw):
    return subprocess.run(["docker", *args], check=True, capture_output=True, **kw).stdout


def text(data):
    """A string when the bytes are UTF-8, else base64."""
    try:
        return {"text": data.decode("utf-8")}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode("ascii")}


def substitute(data, host_release, host_version):
    return data.replace(host_release.encode(), RELEASE.encode()).replace(
        host_version.encode(), VERSION.encode()
    )


# The files the sandbox mounts over (runner.sh) are its own doing, not the reference's: their
# lines are taken out of mount tables (`mount`, `df`, /proc/mounts).
SUBSTITUTED = r"/(?:proc/(?:cpuinfo|meminfo|uptime|loadavg|version|partitions)|sys/class/dmi/id)"
MOUNT_LINE = re.compile(
    (r"^(?:\S+ (?:on )?" + SUBSTITUTED + r" .*|.*% " + SUBSTITUTED + r")\n").encode(), re.M
)


def unmounted(data):
    return MOUNT_LINE.sub(b"", data)


def parse_snapshot(raw, sub):
    """The snapshot as an FsSpec (see `rsh_clishell::shell::FsSpec`) and the facts text."""
    body, _, facts = raw.partition(b"==facts==\n")
    entries, contents, heads = [], {}, {}
    for line in body.split(b"\n"):
        fields = line.split(b"\t")
        if fields[0] == b"E" and len(fields) >= 12:
            entries.append([f.decode("utf-8", "replace") for f in fields[1:]])
        elif fields[0] == b"F" and len(fields) == 3:
            contents[fields[1].decode()] = unmounted(sub(base64.b64decode(fields[2])))
        elif fields[0] == b"H" and len(fields) == 3:
            heads[fields[1].decode()] = base64.b64decode(fields[2])
    kinds = {0x8000: "file", 0x4000: "dir", 0xA000: "symlink", 0x2000: "char_device",
             0x6000: "block_device", 0x1000: "fifo", 0xC000: "socket"}
    out, inodes, seen = [], {}, set()
    for e in sorted(entries, key=lambda e: e[10]):
        raw_mode, mode, uid, gid, size, mtime, nlink, major, minor, inode, path, target = e[:12]
        if path in seen or path.startswith(("/work", "/proc", "/sys", "/capture", "/cases",
                                           "/out", "/fixed")):
            continue
        seen.add(path)
        kind = kinds.get(int(raw_mode, 16) & 0xF000, "file")
        spec = {"path": path, "kind": kind, "mode": mode.zfill(4), "uid": int(uid),
                "gid": int(gid), "mtime": int(mtime)}
        if kind == "file" and int(nlink) > 1:
            if inode in inodes:
                out.append({"path": path, "link": inodes[inode]})
                continue
            inodes[inode] = path
        if kind == "symlink":
            spec["target"] = target
        elif kind == "file":
            data = contents.get(path)
            if data is None:
                data = heads.get(path, b"")
                spec["size"] = int(size)
            try:
                if b"\0" in data:
                    raise UnicodeDecodeError("utf-8", data, 0, 1, "nul")
                spec["content"] = data.decode("utf-8")
            except UnicodeDecodeError:
                spec["content_b64"] = base64.b64encode(data).decode("ascii")
        elif kind == "dir":
            # The corpus runs on an overlay filesystem, whose directories report one link
            # and the size of the upper directory: recorded as they are, so that both sides
            # list the same files.
            spec["nlink"] = int(nlink)
            spec["size"] = int(size)
        elif kind in ("char_device", "block_device"):
            spec["rdev"] = [int(major, 16), int(minor, 16)]
        out.append(spec)
    # /proc and /sys: what was read of them.
    for path, data in sorted(contents.items()):
        if not path.startswith(("/proc/", "/sys/")):
            continue
        spec = {"path": path, "kind": "file", "mode": "0444"}
        try:
            if b"\0" in data:
                raise UnicodeDecodeError("utf-8", data, 0, 1, "nul")
            spec["content"] = data.decode("utf-8")
        except UnicodeDecodeError:
            spec["content_b64"] = base64.b64encode(data).decode("ascii")
        out.append(spec)
    return out, unmounted(sub(facts))


def run_target(name, target, stamp):
    listed = cases()
    host_release = docker("run", "--rm", target["image"], "uname", "-r").decode().strip()
    host_version = docker("run", "--rm", target["image"], "uname", "-v").decode().strip()

    def sub(data):
        return substitute(data, host_release, host_version)

    work = tempfile.mkdtemp(prefix="rsh-clishell-capture-")
    try:
        case_dir = os.path.join(work, "cases")
        out_dir = os.path.join(work, "out")
        os.makedirs(case_dir)
        os.makedirs(out_dir)
        ids = []
        for i, (cmd, _) in enumerate(listed):
            cid = f"{i:04d}"
            ids.append(cid)
            with open(os.path.join(case_dir, cid), "w", encoding="utf-8") as f:
                f.write(cmd)
        with open(os.path.join(case_dir, "list"), "w", encoding="utf-8") as f:
            f.write("".join(f"{c}\n" for c in ids))
        print(f"{name}: {len(listed)} lines, shells {target['shells']}", flush=True)
        log = subprocess.run(
            ["docker", "run", "--rm", "--name", CONTAINER, "--privileged", "--network", NETWORK,
             "--ip", "10.66.0.2", "--hostname", "web01",
             "-v", f"{HERE}:/capture:ro", "-v", f"{case_dir}:/cases:ro", "-v", f"{out_dir}:/out",
             target["image"], "sh", "/capture/runner.sh", *target["shells"]],
            capture_output=True,
        )
        if log.returncode != 0 or not log.stdout.rstrip().endswith(b"done"):
            sys.stderr.write(log.stdout.decode(errors="replace")[-400:])
            sys.stderr.write(log.stderr.decode(errors="replace"))
            raise SystemExit(f"{name}: the capture container failed ({log.returncode})")
        dest = os.path.join(FIXTURES, target["out"])
        os.makedirs(dest, exist_ok=True)

        with open(os.path.join(out_dir, "snapshot.txt"), "rb") as f:
            entries, facts = parse_snapshot(f.read(), sub)
        fs = {"default_mtime": stamp, "entries": entries}
        with open(os.path.join(dest, "fs.json"), "w", encoding="utf-8") as f:
            f.write("{\n" + f'"default_mtime": {stamp},\n"entries": [\n')
            f.write(",\n".join(json.dumps(e, sort_keys=True) for e in fs["entries"]))
            f.write("\n]\n}\n")
        with open(os.path.join(dest, "facts.txt"), "wb") as f:
            f.write(facts)

        for shell in target["shells"]:
            rows = []
            for cid, (cmd, group) in zip(ids, listed):
                base = os.path.join(out_dir, shell, cid)
                row = {"group": group, "cmd": cmd}
                with open(base + ".t", encoding="ascii") as f:
                    row["at"] = int(f.read().strip())
                with open(base + ".st", encoding="ascii") as f:
                    row["status"] = int(f.read().strip())
                for key, ext in (("stdout", ".out"), ("stderr", ".err")):
                    with open(base + ext, "rb") as f:
                        data = unmounted(sub(f.read(1 << 16)))
                    if data:
                        row[key] = text(data)
                rows.append(row)
            with open(os.path.join(dest, f"cases-{shell}.json"), "w", encoding="utf-8") as f:
                f.write("[\n")
                f.write(",\n".join(json.dumps(r, sort_keys=True) for r in rows))
                f.write("\n]\n")
            print(f"{name}: wrote {shell}", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="debian, busybox (default: both)")
    args = ap.parse_args()
    args.targets = args.targets or list(TARGETS)
    if unknown := [t for t in args.targets if t not in TARGETS]:
        ap.error(f"unknown target {unknown}")
    stamp = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    subprocess.run(["docker", "network", "rm", NETWORK], capture_output=True)
    docker("network", "create", "--internal", "--subnet", "10.66.0.0/24", NETWORK)
    try:
        for name in args.targets:
            run_target(name, TARGETS[name], stamp)
    finally:
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        subprocess.run(["docker", "network", "rm", NETWORK], capture_output=True)


if __name__ == "__main__":
    main()
