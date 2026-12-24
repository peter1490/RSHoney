#!/usr/bin/env python3
"""Reduces a Debian capture to the catalogue `catalogs/debian-13/catalog.yaml`.

    python3 -I reduce.py CAPTURE_DIR HISTORY_DIR CRON_DIR OUTPUT_DIR

CAPTURE_DIR is what `debian-13/capture.sh` wrote, HISTORY_DIR what `debian-13/history.py`
wrote, CRON_DIR what `debian-13/cron.sh` wrote. Run with `-I`: the capture is untrusted data.

The output is deterministic for the same inputs. What it keeps, and what it leaves out, is
listed in the PROVENANCE.md it writes.
"""

import io
import json
import os
import re
import sys
import tarfile
import zlib

HOST = "debsrv"
MAX_CONTENT_FILE = 32 * 1024
# Larger than MAX_CONTENT_FILE, carried without their comment lines.
STRIP_COMMENTS = ("/etc/redis/redis.conf", "/etc/exim4/exim4.conf.template")

STAGES = [
    "10-base",
    "20-postfix",
    "21-vsftpd",
    "22-samba",
    "23-mariadb",
    "24-postgresql",
    "25-redis",
    "26-apache2",
    "27-nginx",
    "28-slapd",
]
APPS = {
    "postfix": ("20-postfix", ["postfix"]),
    "vsftpd": ("21-vsftpd", ["vsftpd"]),
    "samba": ("22-samba", ["samba"]),
    "mariadb": ("23-mariadb", ["mariadb-server"]),
    "postgresql": ("24-postgresql", ["postgresql"]),
    "redis": ("25-redis", ["redis-server"]),
    "apache2": ("26-apache2", ["apache2"]),
    "nginx": ("27-nginx", ["nginx"]),
    "slapd": ("28-slapd", ["slapd"]),
}
# Accounts and groups created by a package of an earlier stage that later applications need.
OWNER_OF_NAME = {
    "ssl-cert": "ssl-cert",
    "postfix": "postfix",
    "postdrop": "postfix",
    "ftp": "vsftpd",
    "sambashare": "samba-common-bin",
    "winbindd_priv": "winbind",
    "mysql": "mariadb-server",
    "postgres": "postgresql-common",
    "redis": "redis-server",
    "openldap": "slapd",
}
RELEASED = {
    "13.0": "2025-08-09",
    "13.1": "2025-09-06",
    "13.2": "2025-11-15",
    "13.3": "2026-01-10",
    "13.4": "2026-03-14",
    "13.5": "2026-05-16",
    "13.6": "2026-07-11",
    "13.7": "2026-09-12",
    "13.8": "2026-11-21",
}


def die(message):
    sys.exit("reduce.py: " + message)


def read(path):
    with open(path, encoding="utf-8", errors="strict") as f:
        return f.read()


def rows(path, sep="\t"):
    for line in read(path).split("\n"):
        if line:
            yield line.split(sep)


def bare(name):
    return name.split(":", 1)[0]


def load_stage(cap, stage):
    base = os.path.join(cap, "stages", stage)
    packages = {}
    for f in rows(os.path.join(base, "packages.tsv")):
        if len(f) < 12:
            die(f"{stage}: short package row {f[:1]}")
        name = bare(f[0])
        packages[name] = {
            # dpkg qualifies the name of a `Multi-Arch: same` package with the architecture.
            "multi_arch": "same" if ":" in f[0] else "",
            "name": name,
            "version": f[1],
            "arch": f[2],
            "size": int(f[3] or 0),
            "priority": f[4],
            "section": f[5],
            "status": f[6].strip(),
            "depends": f[7],
            "predepends": f[8],
            "provides": f[9],
            "summary": f[10],
            "maintainer": f[11],
        }
    files = {}
    for f in rows(os.path.join(base, "files.tsv")):
        if len(f) < 7:
            continue
        kind, mode, uid, gid, size, mtime, path = f[:7]
        target = f[7] if len(f) > 7 else ""
        if any(ord(c) < 32 or ord(c) == 127 for c in path + target):
            continue
        files[path] = {
            "kind": {"f": "f", "d": "d", "l": "l"}.get(kind),
            "mode": mode,
            "uid": int(uid),
            "gid": int(gid),
            "size": int(size),
            "mtime": int(float(mtime)),
            "target": target if kind == "l" else "",
        }
    files = {p: v for p, v in files.items() if v["kind"] and (v["kind"] != "l" or v["target"])}
    passwd = {l.split(":")[0]: l for l in read(os.path.join(base, "passwd")).split("\n") if l}
    group = {l.split(":")[0]: l for l in read(os.path.join(base, "group")).split("\n") if l}
    shadow = {l.split(":")[0]: l for l in read(os.path.join(base, "shadow.shape")).split("\n") if l}
    owners = {}
    for f in rows(os.path.join(base, "owners.tsv")):
        if len(f) < 2 or f[1] == "/.":
            continue
        path = f[1]
        for top in ("/bin/", "/sbin/", "/lib/", "/lib64/"):
            if path.startswith(top):
                path = "/usr" + path
        owners.setdefault(path, set()).add(bare(f[0]))
    return {
        "packages": packages,
        "files": files,
        "passwd": passwd,
        "group": group,
        "shadow": shadow,
        "owners": owners,
    }


def file_lists(owners, names, files):
    """The paths each package of `names` owns among `files`. A directory with something of
    the package below it is left out: the package database lists it anyway."""
    owned = {}
    for path, by in owners.items():
        if path not in files:
            continue
        for name in by:
            owned.setdefault(name, set()).add(path)
    out = {}
    for name in sorted(names):
        paths = owned.get(name, set())
        implied = set()
        for path in paths:
            parent = os.path.dirname(path)
            while parent != "/" and parent not in implied:
                implied.add(parent)
                parent = os.path.dirname(parent)
        kept = sorted(p for p in paths if files[p]["kind"] != "d" or p not in implied)
        if kept:
            out[name] = kept
    return out


# Logs a daemon makes itself when it starts, whose owner the catalogue carries.
STARTED_LOGS = {
    "samba": ("/var/log/samba/log.smbd", "/var/log/samba/log.nmbd"),
}

# Where the daemons of an application make directories when they first run.
STARTED = {
    "postfix": "/var/spool/postfix/",
    "samba": "/var/log/samba/",
    "nginx": "/var/lib/nginx/",
}


def first_start(cap, final):
    """The directories that did not exist after installation and do once the daemons have
    run (capture/debian-13/started.sh), by application, with this capture's account numbers."""
    out = {}
    for mode, user, group, path in rows(os.path.join(cap, "started", "started.tsv")):
        apps = [a for a, prefix in STARTED.items() if path.startswith(prefix)]
        if len(apps) != 1:
            die(f"no application for {path}")
        if user not in final["passwd"] or group not in final["group"]:
            die(f"{path}: unknown owner {user}:{group}")
        parent = path
        while parent not in final["files"]:
            parent = os.path.dirname(parent)
        out.setdefault(apps[0], {})[path] = {
            "kind": "d",
            "mode": mode,
            "uid": int(final["passwd"][user].split(":")[2]),
            "gid": int(final["group"][group].split(":")[2]),
            "size": 4096,
            "mtime": final["files"][parent]["mtime"],
            "target": "",
        }
    logs = {f[3]: f for f in rows(os.path.join(cap, "started", "logfiles.tsv"))}
    for app, paths in STARTED_LOGS.items():
        for path in paths:
            if path not in logs:
                die(f"started.sh made no {path}")
            mode, user, group, _ = logs[path]
            if user not in final["passwd"] or group not in final["group"]:
                die(f"{path}: unknown owner {user}:{group}")
            out.setdefault(app, {})[path] = {
                "kind": "f",
                "mode": mode,
                "uid": int(final["passwd"][user].split(":")[2]),
                "gid": int(final["group"][group].split(":")[2]),
                "size": 0,
                "mtime": final["files"][os.path.dirname(path)]["mtime"],
                "target": "",
            }
    return out


# Log files a daemon writes itself and keeps the owner of, by application.
DAEMON_LOGS = {"redis": "/var/log/redis/redis-server.log"}


def daemon_logs(cap, app, final):
    """The entry of the application's log file, as the booted system of the capture had it."""
    path = DAEMON_LOGS.get(app)
    if path is None:
        return {}
    for row in rows(os.path.join(cap, "logs", "var-log.ls")):
        if row[0] == path:
            _path, _kind, mode, _uid, _gid, user, group = row[:7]
            return {path: {
                "kind": "f",
                "mode": mode,
                "uid": int(final["passwd"][user].split(":")[2]),
                "gid": int(final["group"][group].split(":")[2]),
                "size": 0,
                "mtime": final["files"][os.path.dirname(path)]["mtime"],
                "target": "",
            }}
    die(f"no entry for {path} in the capture")


def keep(path):
    """Whether an entry of the captured filesystem belongs in the catalogue."""
    if path == "/":
        return True
    parts = path.split("/")[1:]
    n = len(parts)
    top = parts[0]
    if top in ("capture", "capture-boot", ".dockerenv"):
        return False
    if top in ("run", "tmp", "mnt", "media", "opt", "srv", "home"):
        return n == 1
    if path in ("/usr/sbin/policy-rc.d", "/etc/fstab"):
        return False
    if path.startswith(("/etc/apt/apt.conf.d/docker-", "/etc/dpkg/dpkg.cfg.d/docker")):
        return False
    if top in ("etc", "boot", "bin", "sbin", "lib", "lib64"):
        return True
    if top == "root":
        return n <= 1 or (n == 2 and parts[1] in (".bashrc", ".profile"))
    if top == "usr":
        if n <= 2:
            return True
        sub = parts[1]
        if sub in ("bin", "sbin", "libexec", "games", "local"):
            return True
        if sub in ("include", "src"):
            return n <= 3
        if sub == "lib":
            third = parts[2]
            if n <= 3:
                return True
            if third == "x86_64-linux-gnu":
                return n == 4
            if third in ("systemd", "apache2"):
                return n <= 5
            if third in ("postfix", "postgresql"):
                return n <= 6
            return third == "modules" and n <= 4
        if sub == "share":
            if n <= 3:
                return True
            third = parts[2]
            if third == "zoneinfo":
                return parts[3] not in ("posix", "right")
            return third == "doc" and n == 4 and parts[3] != "copyright" or (
                third == "doc" and n == 5 and parts[4] == "copyright"
            )
        return False
    if top == "var":
        if n <= 2:
            return True
        sub = parts[1]
        if sub == "log":
            if n >= 4 and parts[2] == "journal":
                return False
            return not path.endswith((".xz", ".gz"))
        if sub == "lib":
            third = parts[2]
            if third == "apt":
                return n <= 3 or (n == 4 and parts[3] == "extended_states")
            if third == "dpkg":
                if n <= 3:
                    return True
                if parts[3] == "info":
                    return n == 4 or (n == 5 and parts[4].endswith(".list"))
                return n == 4
            if third == "postgresql":
                return n <= 7
            if third in ("mysql", "samba"):
                return n <= 5
            return n <= 4
        if sub in ("cache", "spool"):
            return n <= 4 and not path.endswith((".deb", ".bin"))
        if sub == "www":
            return True
        if sub in ("mail", "tmp", "local", "opt"):
            return n <= 2
        if sub == "backups":
            return n <= 3
        return n <= 3
    return False


NO_CONTENT = re.compile(
    r"^/etc/(shadow|gshadow|passwd|group|subuid|subgid)-?$"
    r"|^/etc/(hostname|hosts|resolv\.conf|machine-id|mime\.types|ld\.so\.cache)$"
    r"|^/etc/apache2/magic$"
    r"|^/etc/ssl/(certs|private)/"
    r"|^/etc/ssh/(moduli|ssh_host_)"
    r"|^/etc/ldap/schema/"
)
SECRET = re.compile(r"PRIVATE KEY|\{SSHA\}|\{CRYPT\}|\$(1|5|6|y)\$[./A-Za-z0-9$]{8,}")


def without_passwords(text):
    """An LDIF file of `slapd.d` without its password values. The second line of such a file
    is the CRC-32 of what follows it, which `slapd` checks."""
    kept, dropping = [], False
    for line in text.split("\n")[:-1]:
        # A value can be folded over lines that start with a space.
        dropping = line.startswith(("olcRootPW", "userPassword")) or (
            dropping and line.startswith(" ")
        )
        if not dropping:
            kept.append(line)
    if len(kept) > 2 and kept[1].startswith("# CRC32 "):
        body = "".join(line + "\n" for line in kept[2:])
        kept[1] = "# CRC32 %08x" % (zlib.crc32(body.encode()) & 0xFFFFFFFF)
    return "".join(line + "\n" for line in kept)


def scrub(path, text):
    """Removes anything secret or specific to the capture container from a file's text."""
    if "/slapd.d/" in path:
        text = without_passwords(text)
    if SECRET.search(text):
        return None
    return text


def strip_comments(text):
    out = []
    for line in text.split("\n"):
        s = line.strip()
        if not s.startswith(("#", ";")) and s:
            out.append(line)
    return "\n".join(out) + "\n"


def decode(data):
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def tar_members(path):
    """Regular files of a tar, by absolute path (nothing is extracted to disk)."""
    out = {}
    with tarfile.open(path, "r") as tar:
        for member in tar:
            if not member.isfile() or member.size > 2 << 20:
                continue
            name = "/" + member.name.lstrip("./").lstrip("/")
            f = tar.extractfile(member)
            if f is not None:
                out[name] = f.read()
    return out


def closure(requested, universe, recommends, installed):
    """Names of the packages that installing `requested` brings, itself included: what it
    depends on and, as `apt` installs them by default, recommends. A package already
    `installed` brings nothing further."""
    provides = {}
    for p in universe.values():
        for item in p["provides"].split(","):
            item = bare(item.strip().split(" ", 1)[0])
            if item:
                provides.setdefault(item, p["name"])
    seen = set()
    queue = [n for n in requested if n in universe]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        if name in installed:
            continue
        p = universe[name]
        for field in (p["depends"], p["predepends"], recommends.get(name, "")):
            for clause in field.split(","):
                for alternative in clause.split("|"):
                    dep = bare(alternative.strip().split(" ", 1)[0])
                    if not dep:
                        continue
                    target = dep if dep in universe else provides.get(dep)
                    if target:
                        queue.append(target)
                        break
    return seen


def package_row(p):
    return [
        p["name"],
        p["version"],
        p["arch"],
        p["size"],
        p["priority"],
        p["section"],
        p["maintainer"],
        p["depends"],
        p["summary"],
        p["multi_arch"],
        p["provides"],
        p["predepends"],
    ]


def file_row(path, f, size=None):
    kind = f["kind"]
    if size is None:
        size = f["size"]
    if kind == "d":
        size = 4096
    if kind == "l":
        size = len(f["target"].encode())
    return [path, kind, f["mode"], f["uid"], f["gid"], size, f["mtime"], f["target"]]


class Builder:
    """Collects the files and contents of one layer."""

    def __init__(self, texts, sources):
        self.texts = texts
        self.sources = sources

    def layer_files(self, chosen):
        """`chosen` maps path to its metadata; returns (rows, contents)."""
        rows_out = []
        contents = {}
        for path in sorted(chosen):
            f = chosen[path]
            size = None
            if f["kind"] == "f":
                text = self.content(path)
                if text is not None:
                    contents[path] = text
                    size = len(text.encode())
                elif path.startswith("/var/log/"):
                    size = 0
            rows_out.append(file_row(path, f, size))
        return rows_out, contents

    def content(self, path):
        if path == "/etc/apt/sources.list.d/debian.sources":
            # The image build's comment names the snapshot it was made from, with its date.
            return "".join(
                line for line in self.sources.splitlines(True)
                if not (line.startswith("#") and "snapshot.debian.org" in line)
            )
        if not (path.startswith("/etc/") or path in ("/root/.bashrc", "/root/.profile")):
            return None
        if NO_CONTENT.search(path):
            return None
        data = self.texts.get(path)
        if data is None:
            return None
        text = decode(data)
        if text is None:
            return None
        if path in STRIP_COMMENTS:
            text = strip_comments(text)
        elif len(data) > MAX_CONTENT_FILE:
            return None
        text = scrub(path, text)
        if text is None:
            return None
        return re.sub(r"(?<![\w.-])debsrv(?![\w.-])", "@HOST@", text)


def kernel(cap):
    """The kernel package of a real server (a container has none): its files from the
    package itself, its record from its control file."""
    control = {}
    key = None
    for line in read(os.path.join(cap, "kernel.control")).split("\n"):
        if line.startswith(" ") and key:
            continue
        if ":" in line:
            key, value = line.split(":", 1)
            control[key] = value.strip()
    release = control["Package"].replace("linux-image-", "", 1)
    files = {}
    line_re = re.compile(r"^([-dl])(\S{9})\s+root/root\s+(\d+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d)\s+(.*)$")
    import calendar
    import time

    for line in read(os.path.join(cap, "kernel.files")).split("\n"):
        m = line_re.match(line)
        if not m:
            continue
        kind, _perm, size, when, name = m.groups()
        target = ""
        if kind == "l" and " -> " in name:
            name, target = name.split(" -> ", 1)
        path = "/" + name.lstrip("./").rstrip("/")
        if path == "/" or not (path.startswith("/boot") or path.startswith("/usr/lib/modules")):
            continue
        parts = path.split("/")[1:]
        if parts[0] == "usr" and len(parts) > 5:
            continue
        mtime = calendar.timegm(time.strptime(when, "%Y-%m-%d %H:%M"))
        files[path] = {
            "kind": "d" if kind == "d" else ("l" if kind == "l" else "f"),
            "mode": "755" if kind == "d" else ("777" if kind == "l" else "644"),
            "uid": 0,
            "gid": 0,
            "size": int(size),
            "mtime": mtime,
            "target": target,
        }
    package = {
        "name": control["Package"],
        "version": control["Version"],
        "arch": control["Architecture"],
        "size": int(control.get("Installed-Size", "0")),
        "priority": control.get("Priority", "optional"),
        "section": control.get("Section", "kernel"),
        "status": "ii",
        "depends": control.get("Depends", ""),
        "predepends": "",
        "provides": "",
        "summary": control["Description"],
        "maintainer": control["Maintainer"],
        "multi_arch": control.get("Multi-Arch", ""),
    }
    return release, package, files


def history_rows(histdir, names, kernel_name):
    """Rows `[package, version, date]`. The kernel's package is named after its version:
    the versions of the `linux-image-amd64` metapackage are its history."""
    snapshot_date = {f[0]: f[1] for f in rows(os.path.join(histdir, "releases.tsv"))}
    if snapshot_date != RELEASED:
        die("releases.tsv does not match the release dates of this script")
    by_snapshot = {
        "20250810T000000Z": "13.0",
        "20250907T000000Z": "13.1",
        "20251116T000000Z": "13.2",
        "20260111T000000Z": "13.3",
        "20260315T000000Z": "13.4",
        "20260517T000000Z": "13.5",
        "20260712T000000Z": "13.6",
        "20260913T000000Z": "13.7",
        "20261123T000000Z": "13.8",
    }
    out = []
    for f in rows(os.path.join(histdir, "history.tsv")):
        name, version, snapshot = f[0], f[1], f[2]
        if name == "linux-image-amd64":
            name = kernel_name
        if name not in names:
            continue
        out.append([name, version, snapshot_date[by_snapshot[snapshot]]])
    return out


def upstream(version):
    v = version.split(":", 1)[-1]
    v = v.rsplit("-", 1)[0] if "-" in v else v
    for mark in ("+dfsg", "+really", "~deb", "+deb", "+nmu"):
        if mark in v:
            v = v.split(mark, 1)[0]
    return v


# The package whose version an application goes by, when it is not the one asked for.
VERSION_PACKAGE = {"postgresql": "postgresql-17"}


def app_releases(history, package):
    out = []
    for name, version, date in history:
        if name == package:
            out.append({"version": upstream(version), "build": version, "released": date})
    return sorted(out, key=lambda r: (r["released"], r["build"]))


def q(value):
    """A value as a YAML flow scalar or collection (JSON is YAML)."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def emit_layer(out, indent, layer):
    pad = " " * indent
    for key in ("packages", "files"):
        if layer.get(key):
            out.write(f"{pad}{key}:\n")
            for row in layer[key]:
                out.write(f"{pad}- {q(row)}\n")
    if layer.get("lists"):
        out.write(f"{pad}lists:\n")
        for name in sorted(layer["lists"]):
            out.write(f"{pad}  {q(name)}: {q(layer['lists'][name])}\n")
    if layer.get("contents"):
        out.write(f"{pad}contents:\n")
        for path in sorted(layer["contents"]):
            out.write(f"{pad}  {q(path)}: {q(layer['contents'][path])}\n")
    for key in ("users", "groups", "removed", "removed_packages", "requested",
                "version_package", "shadow"):
        if layer.get(key):
            out.write(f"{pad}{key}: {q(layer[key])}\n")


def emit_products(out, products):
    out.write("products:\n")
    for p in products:
        out.write(f"- id: {q(p['id'])}\n")
        for key, value in p.items():
            if key == "id":
                continue
            if key == "image":
                out.write("  image:\n")
                for ik, iv in value.items():
                    if ik == "base":
                        out.write("    base:\n")
                        emit_layer(out, 6, iv)
                    elif ik in ("history", "banners"):
                        out.write(f"    {ik}:\n")
                        for row in iv:
                            out.write(f"    - {q(row)}\n")
                    else:
                        out.write(f"    {ik}: {q(iv)}\n")
            elif key == "overlay":
                out.write("  overlay:\n")
                emit_layer(out, 4, value)
            elif key in ("releases", "logs"):
                out.write(f"  {key}:\n")
                for row in value:
                    out.write(f"  - {q(row)}\n")
            else:
                out.write(f"  {key}: {q(value)}\n")


def main():
    if len(sys.argv) != 5:
        die("usage: reduce.py CAPTURE_DIR HISTORY_DIR CRON_DIR OUTPUT_DIR")
    cap, histdir, crondir, outdir = sys.argv[1:5]
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from debian_profile import LOGS, SHELLS, PROCESSES, SERVICES, ROLE_DEFAULTS, ROLE_APPS

    meta = dict(f.split("=", 1) for f in read(os.path.join(cap, "meta")).split("\n") if "=" in f)
    captured = meta["captured"][:10]
    stages = {s: load_stage(cap, s) for s in ["00-image"] + STAGES}
    final = stages[STAGES[-1]]
    base = stages["10-base"]
    recommends = {bare(f[0]): f[1] for f in rows(os.path.join(cap, "recommends.tsv")) if len(f) > 1}
    etc = tar_members(os.path.join(cap, "etc.tar"))
    sources = read(os.path.join(cap, "debian.sources"))
    builder = Builder(etc, sources)

    release, kpkg, kfiles = kernel(cap)

    # The base layer.
    chosen = {p: f for p, f in base["files"].items() if keep(p)}
    chosen.update(kfiles)
    for d in ("/boot", "/usr/lib/modules"):
        chosen.setdefault(
            d, {"kind": "d", "mode": "755", "uid": 0, "gid": 0, "size": 4096,
                "mtime": kfiles.get(d, {}).get("mtime", base["files"]["/"]["mtime"]), "target": ""}
        )
    base_files, base_contents = builder.layer_files(chosen)
    base_packages = [p for p in base["packages"].values() if p["status"] == "ii"]
    base_packages.append(kpkg)
    base_packages.sort(key=lambda p: p["name"])
    base_layer = {
        "packages": [package_row(p) for p in base_packages],
        "lists": {
            **file_lists(base["owners"], [p["name"] for p in base_packages], chosen),
            **file_lists(
                {p: {kpkg["name"]} for p in kfiles}, [kpkg["name"]], chosen
            ),
        },
        "files": base_files,
        "contents": base_contents,
        "users": list(base["passwd"].values()),
        "groups": list(base["group"].values()),
        "shadow": list(base["shadow"].values()),
    }

    # One overlay per application.
    overlays = {}
    started = first_start(cap, final)
    for app, (stage, requested) in APPS.items():
        index = STAGES.index(stage)
        previous = stages[STAGES[index - 1]]
        this = stages[stage]
        new = {
            n for n, p in this["packages"].items()
            if p["status"] == "ii" and previous["packages"].get(n, {}).get("status") != "ii"
        }
        in_base = {n for n, p in base["packages"].items() if p["status"] == "ii"}
        wanted = closure(
            requested,
            {n: p for n, p in final["packages"].items() if p["status"] == "ii"},
            recommends,
            in_base,
        )
        names = sorted(
            (new | (wanted - in_base))
            & {n for n, p in final["packages"].items() if p["status"] == "ii"}
        )
        removed_packages = sorted(
            n for n, p in this["packages"].items()
            if p["status"] == "rc" and previous["packages"].get(n, {}).get("status") == "ii"
        )
        chosen = {}
        for path, f in final["files"].items():
            owners = final["owners"].get(path, set())
            if owners & set(names) and keep(path):
                chosen[path] = f
        for path, f in this["files"].items():
            if not keep(path):
                continue
            before = previous["files"].get(path)
            if before is None:
                if not final["owners"].get(path):
                    chosen.setdefault(path, f)
            elif (before["mode"], before["uid"], before["gid"]) != (
                f["mode"], f["uid"], f["gid"]
            ) or (
                # The times and sizes of directories move with their content.
                f["kind"] != "d" and (before["size"], before["mtime"]) != (f["size"], f["mtime"])
            ):
                chosen.setdefault(path, f)
        chosen.update(started.get(app, {}))
        chosen.update(daemon_logs(cap, app, final))
        removed = sorted(
            p for p in previous["files"] if p not in this["files"] and keep(p)
        )
        # Directories the files need, as the final system has them.
        for path in list(chosen):
            parent = os.path.dirname(path)
            while parent != "/" and parent not in chosen and parent not in base["files"]:
                if parent in final["files"]:
                    chosen[parent] = final["files"][parent]
                parent = os.path.dirname(parent)
        files, contents = builder.layer_files(chosen)

        def introduced(table):
            """Lines new or changed at this stage, and those of earlier stages whose
            package this application needs."""
            out = {}
            for j in range(1, index + 1):
                now, before = stages[STAGES[j]][table], stages[STAGES[j - 1]][table]
                for name, line in now.items():
                    if before.get(name) != line and (
                        j == index or OWNER_OF_NAME.get(name) in names
                    ):
                        out[name] = line
            return list(out.values())

        held = {p: f for p, f in final["files"].items() if p in base["files"] or p in chosen}
        users = introduced("passwd")
        # A group of the capture names accounts that other applications added to it: a layer
        # keeps only the members it has. Layers are merged, so none is lost.
        accounts = set(base["passwd"]) | {line.split(":")[0] for line in users}

        def own_members(line):
            fields = line.split(":")
            fields[3] = ",".join(m for m in fields[3].split(",") if m in accounts)
            return ":".join(fields)

        overlays[app] = {
            "packages": [package_row(final["packages"][n]) for n in names],
            "lists": file_lists(final["owners"], names, held),
            "files": files,
            "contents": contents,
            "users": users,
            "groups": [own_members(line) for line in introduced("group")],
            "shadow": introduced("shadow"),
            "removed": removed,
            "removed_packages": removed_packages,
            "requested": requested,
            "version_package": VERSION_PACKAGE.get(app),
        }

    used = {kpkg["name"]} | {p["name"] for p in base_packages}
    for layer in overlays.values():
        used |= {r[0] for r in layer["packages"]}
    history = history_rows(histdir, used, kpkg["name"])
    have = {h[0] for h in history}
    missing = sorted(used - have)
    if missing:
        die(f"no history for {missing[:10]}")
    # `version_at` takes the last row of a package published by then: order by date.
    history.sort(key=lambda h: (h[0], h[2]))

    banners = []
    logs_dir = os.path.join(cap, "logs")
    for service, file, package in (
        ("ssh", "ssh.banner", "openssh-server"),
        ("smtp", "smtp.banner", "postfix"),
        ("ftp", "ftp.banner", "vsftpd"),
    ):
        text = read(os.path.join(logs_dir, file)).replace("\r", "").split("\n")[0]
        banners.append(
            {
                "service": service,
                "text": text.replace("debsrv", "@HOST@"),
                "package": package,
                "version": final["packages"][package]["version"],
            }
        )

    os_releases = [
        {
            "version": "13",
            "build": "trixie",
            "released": RELEASED["13.0"],
            "patches": [{"level": k, "released": v} for k, v in RELEASED.items() if k != "13.0"],
        }
    ]
    debian = {
        "id": "debian-13",
        "kind": "os",
        "family": "debian",
        "name": "Debian GNU/Linux",
        "edition": "13 (trixie)",
        "releases": os_releases,
        "local_admin": "root",
        "interface_names": ["ens18"],
        "services": SERVICES["debian-13"],
        "shell": {**SHELLS["debian-13"], "processes": PROCESSES["debian-13"]},
        "logs": LOGS["debian-13"],
        "facts": {"kernel_release": release, "kernel_package_version": kpkg["version"]},
        "image": {
            "reference": f"{meta['image']} with packages from snapshot.debian.org {meta['snapshot']}",
            "captured": captured,
            "package_manager": "dpkg",
            "architecture": "amd64",
            "history": history,
            "banners": banners,
            "base": base_layer,
        },
    }
    products = [debian]
    for app, (_stage, requested) in APPS.items():
        main_package = VERSION_PACKAGE.get(app, requested[0])
        releases = app_releases(history, main_package)
        if not releases:
            die(f"no release of {main_package}")
        product = {
            "id": app,
            "kind": "application",
            "family": app,
            "name": app,
            "runs_on": ["debian-13"],
            "releases": releases,
            "services": SERVICES.get(app, []),
            "shell": {**SHELLS[app], "history_length": [0, 0], "processes": PROCESSES[app]},
            "logs": LOGS.get(app, []),
            "overlay": overlays[app],
        }
        products.append(product)

    # The application's own name, as the package writes it.
    titles = {
        "postfix": "Postfix", "vsftpd": "vsftpd", "samba": "Samba", "mariadb": "MariaDB Server",
        "postgresql": "PostgreSQL", "redis": "Redis", "apache2": "Apache HTTP Server",
        "nginx": "nginx", "slapd": "OpenLDAP",
    }
    for p in products[1:]:
        p["name"] = titles[p["id"]]

    out = io.StringIO()
    out.write(
        "# Debian 13 (trixie) servers, captured from real installations; see PROVENANCE.md.\n"
        "# Written by capture/reduce.py from the captures of capture/debian-13/: do not edit.\n"
    )
    out.write(f"default_mac_ouis: {q(['52:54:00'])}\n")
    out.write("role_defaults:\n")
    for role, ids in ROLE_DEFAULTS.items():
        out.write(f"  {role}: {q(ids)}\n")
    out.write("role_applications:\n")
    for role, ids in ROLE_APPS.items():
        out.write(f"  {role}: {q(ids)}\n")
    emit_products(out, products)
    text = out.getvalue()
    if len(text.encode()) >= 4 * 1024 * 1024:
        die(f"catalogue is {len(text.encode())} bytes, over the 4 MiB limit")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "catalog.yaml"), "w", encoding="utf-8") as f:
        f.write(text)

    with open(os.path.join(outdir, "PROVENANCE.md"), "w", encoding="utf-8") as f:
        f.write(provenance(meta, cap, crondir, base_layer, overlays, kpkg))
    with open(os.path.join(outdir, "NOTICE.md"), "w", encoding="utf-8") as f:
        f.write(notice(cap, used, kpkg))
    print(f"catalogue: {len(text.encode())} bytes")
    print(f"base: {len(base_layer['packages'])} packages, {len(base_layer['files'])} files, "
          f"{len(base_layer['contents'])} contents")
    for app, layer in overlays.items():
        print(f"{app}: {len(layer['packages'])} packages, {len(layer['files'])} files, "
              f"{len(layer['contents'])} contents, users {len(layer['users'])}, "
              f"removed {len(layer['removed'])}")


def provenance(meta, cap, crondir, base_layer, overlays, kpkg):
    started = dict(
        f.split("=", 1) for f in read(os.path.join(cap, "started", "meta")).split("\n") if "=" in f
    )
    cron = dict(f.split("=", 1) for f in read(os.path.join(crondir, "meta")).split("\n") if "=" in f)
    versions = read(os.path.join(crondir, "versions")).strip().replace("\t", " ").replace("\n", ", ")
    counts = [f"| base | {len(base_layer['packages'])} | {len(base_layer['files'])} | "
              f"{len(base_layer['contents'])} |"]
    for app, layer in overlays.items():
        counts.append(
            f"| {app} | {len(layer['packages'])} | {len(layer['files'])} | {len(layer['contents'])} |"
        )
    table = "\n".join(counts)
    return f"""# Provenance of `catalog.yaml`

Everything in the catalogue is derived by `../../capture/reduce.py` from captures taken for
this crate. The scripts are in `../../capture/debian-13/`.

## Captures

| Capture | Script | What it ran |
|---|---|---|
| system, packages, files, logs | `capture.sh` | image `{meta['image']}`, packages from snapshot.debian.org `{meta['snapshot']}`, on {meta['captured']} (UTC), x86_64 |
| version history | `history.py` | the trixie and trixie-security package indexes of snapshot.debian.org at 9 dates, one after each point release |
| cron lines | `cron.sh` | image `{cron['image']}`, on {cron['captured']} (UTC); {versions} |
| directories made at first run | `started.sh` | image `{started['image']}`, packages from snapshot.debian.org `{started['snapshot']}`, on {started['captured']} (UTC) |

The `Recommends` fields and the control fields of the kernel package of this catalogue were
read from the same snapshot later the same day (`apt-cache show` for the captured versions,
`dpkg-deb -f` on the package); `capture.sh` now records both itself.

`capture.sh` installed the applications one after another in one container booted with systemd
and ran real client conversations against them (ssh, sudo, su, smtp, ftp, smb, mysql,
postgresql, redis, http, ldap); the logs those produced are the evidence for the line layouts.

## Where each part comes from

| Part | Source |
|---|---|
| packages, sizes, versions, maintainers | `dpkg-query` after each installation step |
| packages an application brings | what installing it on the base system pulls in: `Depends`, `Pre-Depends` and `Recommends` |
| file lists per package (`dpkg -L`) | `dpkg-query -L` after each step, restricted to the files the catalogue carries |
| files, modes, owners, sizes, times, links | `find` after each step (times are those of the files) |
| mail queues, nginx's temporary directories, samba's core directories | `find` before and after `started.sh` starts the daemons |
| owners and modes of `log.smbd` and `log.nmbd` | `find` after `started.sh` starts the daemons |
| samba, mariadb and slapd start lines | the files and journal of `capture.sh`; lines that describe the capture machine (CPU, io_uring, open file limit, no IPv6) and values that are one build's or one database's (source revision, server uid, log sequence numbers) are left out |
| contents of `/etc` | the files of the captured system, packages' conffiles keep their own licence notes |
| users, groups, shadow line shapes | `/etc/passwd`, `group`, `shadow` (hashes replaced) |
| `/boot`, kernel modules (top levels) | the files of the package `{kpkg['name']}` {kpkg['version']} (a container has no kernel; the initrd it would build is absent) |
| history (versions by date) | the snapshot indexes, one after each point release; a version is dated with the point release of the first index that holds it, so security uploads between two point releases show from the later one. The kernel's versions are those of `linux-image-amd64` (read again on 2026-12-24 with `history.py`); the files of an older kernel are those of the captured one under its name, so their sizes are not its own |
| banners | the first line each service sent |
| log line layouts and events | `logs/var-log/*` of `capture.sh` and the output of `cron.sh`. Adapted by the crate: the mail logs are written from the messages of each host (SMTP deliveries as from localhost); the `sudo` lines are those of a session with a terminal (`TTY=`, the user name padded to 8, checked on 2026-12-24 in the same image with sudo 1.9.16p2); the slapd line has the time format of syslog |
| owner and mode of the redis log | the file of the booted system (`logs/var-log.ls`) |
| access log sizes | Apache's captured answer for `/` and each server's for a missing page; nginx's for `/` is the size of its `index.nginx-debian.html` |
| processes | `ps` in the booted system; the exim daemon, which postfix had replaced there, is the command of `EXIMSERVICE` in the captured `/etc/default/exim4` |

## Left out or changed

- Private keys, SSH host keys, certificates, the CA bundle, SSH moduli, LDAP schemas,
  `mime.types` and Apache's `magic` have their entry and size but no contents.
- `/etc/redis/redis.conf` and `exim4.conf.template` are carried without their comment lines.
- `/proc`, `/sys`, `/dev` and the contents of `/run`, `/tmp`, `/home` are not captured.
- What a container adds to the image (`/.dockerenv`, `policy-rc.d`, the docker apt and dpkg
  settings) is left out, as is `/etc/fstab`, which the image leaves unconfigured.
- `/var/lib/apt/lists` is left out: it names the snapshot the packages came from. For the
  same reason the comment lines of `debian.sources` that name it are removed.
- The name of the capture host is written `@HOST@`.

## Not carried

- `systemd-logind` session lines: a container numbers sessions `c1`, `c2`, an installed
  system does not.
- `pam_winbind` lines, which the capture shows because samba was installed with the others.
- `wtmp`, `btmp`, `lastlog` and the systemd journal.
- What a running daemon writes besides directories: pid files, sockets, the copies postfix
  keeps in its chroot (`/var/spool/postfix/etc`, `lib`, `usr`).

## Checked against the real programs

`verify.sh` lays the files of a generated host of each application over the same image with
that application's package and runs `pwck`, `grpck`, `dpkg`, `sshd -t`, `ifup --no-act` and
the daemon's own configuration check. The README of the crate records the last run.

## Authored, not captured

- The administrators' home files (an SSH private key, which is a honeytoken slot, its client
  configuration and a `.vimrc`).
- The traffic mix (how often each log event happens), the shell histories and which role gets
  which application are written by the crate (`capture/debian_profile.py`).
- Uids of application accounts are those of installing all applications one after another; a
  host with only some of them keeps those numbers.

## Size

| Layer | Packages | Files | With contents |
|---|---|---|---|
{table}
"""


def notice(cap, used, kpkg):
    licences = {}
    with tarfile.open(os.path.join(cap, "copyright.tar"), "r") as tar:
        for member in tar:
            m = re.match(r"(?:\./)?usr/share/doc/([^/]+)/copyright$", member.name)
            if not m or not member.isfile():
                continue
            data = tar.extractfile(member).read().decode("utf-8", errors="replace")
            names = []
            for line in data.split("\n"):
                if line.startswith("License:"):
                    name = line.split(":", 1)[1].strip()
                    if name and name not in names:
                        names.append(name)
            licences[m.group(1)] = names[:6]
    lines = []
    for name in sorted(used):
        found = licences.get(name)
        if name == kpkg["name"]:
            found = ["GPL-2 (Linux kernel)"]
        lines.append(f"- `{name}`: {', '.join(found) if found else 'see /usr/share/doc/' + name + '/copyright'}")
    return (
        "# Notices\n\n"
        "`catalog.yaml` holds metadata of Debian packages (names, versions, sizes,\n"
        "maintainers, descriptions), file listings, and the text of configuration files of the\n"
        "installed system. Those configuration files are part of the packages below and keep\n"
        "their licences; the licence notes inside the files are kept. Licences as the packages'\n"
        "machine-readable copyright files name them (a package without one says where to\n"
        "read it):\n\n" + "\n".join(lines) + "\n"
    )


if __name__ == "__main__":
    main()
