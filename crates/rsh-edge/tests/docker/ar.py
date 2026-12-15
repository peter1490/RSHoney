#!/usr/bin/env python3
"""Minimal GNU-format `ar` for cross-compiling the Linux test binary on macOS.

Apple's `ar` silently writes an empty archive when given ELF objects (it only indexes
Mach-O), so ring's C objects never reach the linker. cc-rs calls `ar cq <archive> <objs...>`
and then `ar s <archive>`; that is all this script implements. rust-lld reads member symbol
tables itself, so no symbol index is written.
"""
import os
import sys


def write_archive(path, members):
    names = [os.path.basename(m) for m in members]
    table = b""
    offsets = {}
    for n in names:
        if len(n) > 15:
            offsets[n] = len(table)
            table += n.encode() + b"/\n"
    with open(path, "wb") as out:
        out.write(b"!<arch>\n")
        if table:
            hdr = b"//".ljust(16) + b"".ljust(32) + str(len(table)).encode().ljust(10) + b"`\n"
            out.write(hdr + table + (b"\n" if len(table) % 2 else b""))
        for m, n in zip(members, names):
            data = open(m, "rb").read()
            ident = ("/%d" % offsets[n]) if n in offsets else (n + "/")
            hdr = (
                ident.encode().ljust(16)
                + b"0".ljust(12)
                + b"0".ljust(6)
                + b"0".ljust(6)
                + b"644".ljust(8)
                + str(len(data)).encode().ljust(10)
                + b"`\n"
            )
            out.write(hdr + data + (b"\n" if len(data) % 2 else b""))


def read_members(path):
    """Returns (name, bytes) of an archive written by this script."""
    if not os.path.exists(path):
        return []
    blob = open(path, "rb").read()
    pos, table, out = 8, b"", []
    while pos + 60 <= len(blob):
        ident = blob[pos : pos + 16].rstrip()
        size = int(blob[pos + 48 : pos + 58])
        data = blob[pos + 60 : pos + 60 + size]
        pos += 60 + size + (size % 2)
        if ident == b"//":
            table = data
            continue
        if ident.startswith(b"/") and ident[1:].isdigit():
            off = int(ident[1:])
            name = table[off : table.index(b"/\n", off)].decode()
        else:
            name = ident.rstrip(b"/").decode()
        out.append((name, data))
    return out


def main(argv):
    if len(argv) >= 2 and argv[1] == "--version":
        print("rsh-edge minimal ar (GNU format)")
        return 0
    if len(argv) >= 3 and argv[1].lstrip("-") == "s":
        return 0
    if len(argv) >= 3 and argv[1].lstrip("-") in ("cq", "crs", "rcs", "qc"):
        dst, objs = argv[2], argv[3:]
        tmpdir = dst + ".members"
        os.makedirs(tmpdir, exist_ok=True)
        existing = []
        for name, data in read_members(dst):
            p = os.path.join(tmpdir, name)
            with open(p, "wb") as f:
                f.write(data)
            existing.append(p)
        write_archive(dst, existing + objs)
        return 0
    sys.stderr.write("ar.py: unsupported invocation %r\n" % argv[1:])
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
