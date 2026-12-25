#!/usr/bin/env python3
"""Builds the portal application and the accounts of one persona, deterministically.

    python3 -I build-app.py <persona.env> <shared personas directory> <output directory>

Writes <output>/portal.war (the files of app/ with the persona's values, and the persona's
stylesheet, script, logo and icon; every entry carries the persona's content time, so that
ETag and Last-Modified of a file do not depend on when it was built) and
<output>/tomcat-users.xml.
"""

from __future__ import annotations

import calendar
import io
import os
import struct
import sys
import time
import zipfile
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "app")
#: Files of the shared persona site used by the portal: path in the site, path in the WAR.
ASSETS = [
    ("assets/css/site.css", "css/site.css"),
    ("assets/js/site.js", "js/site.js"),
    ("assets/img/logo.svg", "img/logo.svg"),
    ("favicon.ico", "favicon.ico"),
]


def read_persona(path: str) -> dict:
    values = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            key, _, value = line.partition("=")
            values[key] = value
    return values


def rendered(path: str, persona: dict) -> bytes:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    for key, value in persona.items():
        text = text.replace(f"@@{key}@@", value)
    if "@@" in text:
        raise SystemExit(f"{path}: a placeholder has no value")
    return text.encode("utf-8")


def entry(name: str, mtime: int, directory: bool) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=time.gmtime(mtime - mtime % 2)[:6])
    # Info-ZIP extended timestamp: the exact second, which Java reads.
    info.extra = struct.pack("<HHBl", 0x5455, 5, 1, mtime)
    info.create_system = 3
    info.external_attr = ((0o40755 << 16) | 0x10) if directory else (0o100644 << 16)
    info.compress_type = zipfile.ZIP_STORED
    return info


def war(persona: dict, shared: str, mtime: int) -> bytes:
    files = {}
    for root, _, names in os.walk(APP):
        for name in names:
            path = os.path.join(root, name)
            files[os.path.relpath(path, APP).replace(os.sep, "/")] = rendered(path, persona)
    site = os.path.join(shared, persona["SITE"], "site")
    for source, target in ASSETS:
        with open(os.path.join(site, source), "rb") as f:
            files[target] = f.read()
    directories = sorted({"/".join(n.split("/")[:i]) + "/" for n in files for i in range(1, len(n.split("/")))})
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for d in directories:
            z.writestr(entry(d, mtime, True), b"")
        for name in sorted(files):
            z.writestr(entry(name, mtime, False), files[name])
    return out.getvalue()


def users(persona: dict) -> bytes:
    accounts = [u.split(":") for u in persona["USERS"].split(" ")]
    roles = sorted({r for _, _, rs in accounts for r in rs.split(",")})
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<tomcat-users xmlns="http://tomcat.apache.org/xml"',
        '              xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
        '              xsi:schemaLocation="http://tomcat.apache.org/xml tomcat-users.xsd"',
        '              version="1.0">',
    ]
    lines += [f"  <role rolename={quoteattr(r)}/>" for r in roles]
    lines += [f"  <user username={quoteattr(n)} password={quoteattr(p)} roles={quoteattr(r)}/>" for n, p, r in accounts]
    lines.append("</tomcat-users>")
    return ("\n".join(lines) + "\n").encode("utf-8")


def write(path: str, data: bytes) -> None:
    """Writes only when the content differs: a mounted file is not replaced under a container."""
    try:
        with open(path, "rb") as f:
            if f.read() == data:
                return
    except FileNotFoundError:
        pass
    with open(path + ".part", "wb") as f:
        f.write(data)
    os.replace(path + ".part", path)


def main(argv: list) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    persona = read_persona(argv[0])
    mtime = calendar.timegm(time.strptime(persona["CONTENT_MTIME"], "%Y-%m-%dT%H:%M:%SZ"))
    os.makedirs(argv[2], exist_ok=True)
    write(os.path.join(argv[2], "portal.war"), war(persona, argv[1], mtime))
    write(os.path.join(argv[2], "tomcat-users.xml"), users(persona))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
