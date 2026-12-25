#!/usr/bin/env python3
"""Version history of the installed packages, from the Debian snapshot archive.

For each snapshot in SNAPSHOTS (the day after each point release, then the capture
snapshot) reads the trixie Release file and the Packages indexes of trixie and
trixie-security, and writes for every package of PACKAGES_TSV the versions it had.

usage: python3 -I history.py PACKAGES_TSV OUTDIR

Uses http_proxy from the environment when set. Writes OUTDIR/releases.tsv (point release,
date) and OUTDIR/history.tsv (package, version, first snapshot that holds it).
"""

import email.utils
import lzma
import os
import sys
import urllib.request

SNAPSHOTS = [
    "20250810T000000Z",
    "20250907T000000Z",
    "20251116T000000Z",
    "20260111T000000Z",
    "20260315T000000Z",
    "20260517T000000Z",
    "20260712T000000Z",
    "20260913T000000Z",
    "20261123T000000Z",
]
BASE = "http://snapshot.debian.org/archive"
# Largest index accepted, compressed and uncompressed.
MAX_COMPRESSED = 64 << 20
MAX_INDEX = 512 << 20


def fetch(url):
    with urllib.request.urlopen(url, timeout=600) as r:
        data = r.read(MAX_COMPRESSED + 1)
    if len(data) > MAX_COMPRESSED:
        raise SystemExit(f"{url}: too large")
    return data


def order(c):
    """Sort weight of one character, as dpkg compares versions."""
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def compare_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        first = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x = order(a[i]) if i < len(a) else 0
            y = order(b[j]) if j < len(b) else 0
            if x != y:
                return x - y
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and j < len(b) and a[i].isdigit() and b[j].isdigit():
            first = first or ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first:
            return first
    return 0


def split_version(v):
    epoch, _, rest = v.rpartition(":")
    upstream, dash, revision = rest.rpartition("-")
    if not dash:
        upstream, revision = rest, ""
    return int(epoch or 0), upstream, revision


def compare(a, b):
    """dpkg's version order: negative, zero or positive."""
    x, y = split_version(a), split_version(b)
    if x[0] != y[0]:
        return x[0] - y[0]
    return compare_part(x[1], y[1]) or compare_part(x[2], y[2])


def versions_in(index, wanted):
    out = {}
    name = None
    for line in index.splitlines():
        if line.startswith("Package: "):
            name = line[9:]
        elif line.startswith("Version: ") and name in wanted:
            version = line[9:]
            if name not in out or compare(version, out[name]) > 0:
                out[name] = version
    return out


def main():
    packages_tsv, outdir = sys.argv[1], sys.argv[2]
    # The kernel's package is named after its version, which the metapackage follows.
    wanted = {"linux-image-amd64"}
    with open(packages_tsv, encoding="utf-8") as f:
        for line in f:
            wanted.add(line.rstrip("\n").split("\t", 1)[0].split(":", 1)[0])
    os.makedirs(outdir, exist_ok=True)
    releases = {}
    history = {}  # package -> list of (version, snapshot)
    for ts in SNAPSHOTS:
        head = fetch(f"{BASE}/debian/{ts}/dists/trixie/Release").decode()
        fields = dict(
            line.split(": ", 1) for line in head.splitlines() if not line.startswith(" ") and ": " in line
        )
        date = email.utils.parsedate_to_datetime(fields["Date"]).date().isoformat()
        releases.setdefault(fields["Version"], date)
        here = {}
        for url in (
            f"{BASE}/debian/{ts}/dists/trixie/main/binary-amd64/Packages.xz",
            f"{BASE}/debian-security/{ts}/dists/trixie-security/main/binary-amd64/Packages.xz",
        ):
            raw = lzma.LZMADecompressor().decompress(fetch(url), max_length=MAX_INDEX)
            for name, version in versions_in(raw.decode("utf-8", "replace"), wanted).items():
                if name not in here or compare(version, here[name]) > 0:
                    here[name] = version
        for name, version in here.items():
            seen = history.setdefault(name, [])
            if not seen or compare(version, seen[-1][0]) > 0:
                seen.append((version, ts))
        print(ts, fields["Version"], len(here), file=sys.stderr)
    with open(os.path.join(outdir, "releases.tsv"), "w", encoding="utf-8") as f:
        for version, date in sorted(releases.items(), key=lambda x: x[1]):
            f.write(f"{version}\t{date}\n")
    with open(os.path.join(outdir, "history.tsv"), "w", encoding="utf-8") as f:
        for name in sorted(history):
            for version, ts in history[name]:
                f.write(f"{name}\t{version}\t{ts}\n")


if __name__ == "__main__":
    main()
