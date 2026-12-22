"""Records how the reference serves SFTP and legacy SCP, byte for byte.

    lab/up.sh openssh-10.0p1
    python3 -I capture_files.py <this directory>

Needs the reference on 127.0.0.1:18120 and the `ssh` client. Writes `sftp-exchanges.json` and
`scp-transcripts.json`; `captured_files.rs` replays both against the engine. Everything is
sent as the account `jsmith` of the lab (lab/refs/openssh-10.0p1), in its own home directory.
"""

import json
import os
import pathlib
import select
import struct
import subprocess
import sys
import tempfile
import time

OUT = pathlib.Path(sys.argv[1])
DEST = "jsmith@127.0.0.1"
PASSWORD = "Northwind2026!"  # lab-only, listed in the reference's Dockerfile

tmp = pathlib.Path(tempfile.mkdtemp())
askpass = tmp / "askpass"
askpass.write_text("#!/bin/sh\necho '%s'\n" % PASSWORD)
askpass.chmod(0o700)
ENV = dict(os.environ, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE="force")
SSH = ["ssh", "-F", "/dev/null", "-p", "18120"]
for option in (
    "StrictHostKeyChecking=no",
    "UserKnownHostsFile=/dev/null",
    "GlobalKnownHostsFile=/dev/null",
    "LogLevel=ERROR",
    "IdentityAgent=none",
    "PubkeyAuthentication=no",
):
    SSH += ["-o", option]

# The files the exchanges are about. Times are fixed where the listing shows them.
SETUP = r"""
set -e
umask 022
rm -rf cap cap2 many age
mkdir -p cap/docs cap2 many age
printf 'first line\nsecond line\n' > cap/notes.txt
printf A > cap/docs/a.txt
ln -s notes.txt cap/link
touch -h -d '2026-01-01 00:00:00 UTC' cap/notes.txt cap/docs/a.txt cap/link
touch -d '2026-01-01 00:00:00 UTC' cap/docs cap
touch -d '2020-02-03 04:05:06 UTC' cap2/old
touch -d '-1 hour' cap2/recent
touch -d '+2 days' cap2/future
ln -s /nonexistent cap2/dangling
(cd many && for i in $(seq -w 1 120); do : > f$i; done)
touch -d '-182 days' age/d182
touch -d '-183 days' age/d183
touch -d '-15767400 seconds' age/inside
touch -d '-15768600 seconds' age/outside
date +%s
"""


def remote(command):
    return subprocess.run(
        SSH + [DEST, command], env=ENV, stdin=subprocess.DEVNULL, capture_output=True, check=True
    ).stdout.decode()


# ------------------------------------------------------------------------------------------
# SFTP
# ------------------------------------------------------------------------------------------

INIT, OPEN, CLOSE, READ, WRITE, LSTAT, FSTAT, SETSTAT, FSETSTAT = 1, 3, 4, 5, 6, 7, 8, 9, 10
OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, RENAME, READLINK, SYMLINK = range(11, 21)
HANDLE, EXTENDED = 102, 200
READF, WRITEF, CREAT, TRUNC, EXCL = 1, 2, 8, 16, 32


def u32(n):
    return struct.pack(">I", n)


def u64(n):
    return struct.pack(">Q", n)


def s(x):
    x = x.encode() if isinstance(x, str) else x
    return u32(len(x)) + x


NO_ATTRS = u32(0)


def mode(perm):
    return u32(4) + u32(perm)


class Session:
    def __init__(self):
        self.p = subprocess.Popen(
            SSH + ["-s", DEST, "sftp"],
            env=ENV,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            bufsize=0,
        )
        self.log = []
        self.n = 0

    def take(self, n):
        out = b""
        while len(out) < n:
            if not select.select([self.p.stdout], [], [], 10)[0]:
                raise SystemExit("no reply within 10 s")
            got = self.p.stdout.read(n - len(out))
            if not got:
                break
            out += got
        return out

    def raw(self, label, kind, body, reply=True):
        packet = bytes([kind]) + body
        self.p.stdin.write(u32(len(packet)) + packet)
        got = b""
        if reply:
            head = self.take(4)
            got = self.take(struct.unpack(">I", head)[0]) if len(head) == 4 else b""
        self.log.append({"label": label, "request": packet.hex(), "reply": got.hex()})
        return got

    def request(self, label, kind, *parts):
        self.n += 1
        return self.raw(label, kind, u32(self.n) + b"".join(parts))

    def handle(self, label, kind, *parts):
        r = self.request(label, kind, *parts)
        if r[:1] != bytes([HANDLE]):
            raise SystemExit("%s: no handle: %r" % (label, r))
        return r[9 : 9 + struct.unpack(">I", r[5:9])[0]]

    def end(self):
        self.p.stdin.close()
        rest = self.p.stdout.read()
        assert not rest, rest
        return {"exchanges": self.log, "exit": self.p.wait(timeout=20)}


def files_session():
    x = Session()
    q = x.request
    x.raw("init", INIT, u32(3))
    q("realpath dot", REALPATH, s("."))
    q("realpath empty", REALPATH, s(""))
    q("realpath dir", REALPATH, s("cap"))
    q("realpath missing", REALPATH, s("cap/nope"))
    q("realpath missing parent", REALPATH, s("nope/nope"))
    q("realpath through a file", REALPATH, s("cap/notes.txt/x"))
    q("realpath link", REALPATH, s("cap/link"))
    q("stat missing", STAT, s("nope"))
    q("stat through a file", STAT, s("cap/notes.txt/x"))
    q("stat name too long", STAT, s("n" * 300))
    q("lstat link", LSTAT, s("cap/link"))
    q("stat link", STAT, s("cap/link"))
    q("stat file", STAT, s("cap/notes.txt"))
    q("stat dir", STAT, s("cap/docs"))
    h = x.handle("opendir", OPENDIR, s("cap/docs"))
    q("readdir", READDIR, s(h))
    q("readdir end", READDIR, s(h))
    q("close dir", CLOSE, s(h))
    q("readdir closed", READDIR, s(h))
    q("opendir file", OPENDIR, s("cap/notes.txt"))
    q("opendir missing", OPENDIR, s("nope"))
    for name in ("cap2", "age", "many"):
        h = x.handle("opendir " + name, OPENDIR, s(name))
        q("readdir " + name, READDIR, s(h))
        if name == "many":
            q("readdir many second", READDIR, s(h))
            q("readdir many end", READDIR, s(h))
        q("close " + name, CLOSE, s(h))
    q("open missing", OPEN, s("nope"), u32(READF), NO_ATTRS)
    q("open forbidden", OPEN, s("/etc/shadow"), u32(READF), NO_ATTRS)
    h = x.handle("open", OPEN, s("cap/notes.txt"), u32(READF), NO_ATTRS)
    q("read", READ, s(h), u64(0), u32(100))
    q("read end", READ, s(h), u64(100), u32(100))
    q("read nothing", READ, s(h), u64(0), u32(0))
    q("fstat", FSTAT, s(h))
    q("write a handle opened for reading", WRITE, s(h), u64(0), s("x"))
    q("readdir a file handle", READDIR, s(h))
    q("fsync", EXTENDED, s("fsync@openssh.com"), s(h))
    q("close", CLOSE, s(h))
    q("close again", CLOSE, s(h))
    q("close garbage handle", CLOSE, s("zz"))
    q("read closed handle", READ, s(h), u64(0), u32(10))
    q("write closed handle", WRITE, s(h), u64(0), s("x"))
    q("fstat closed handle", FSTAT, s(h))
    q("fsetstat closed handle", FSETSTAT, s(h), mode(0o600))
    q("fsync closed handle", EXTENDED, s("fsync@openssh.com"), s(h))
    d = x.handle("opendir for misuse", OPENDIR, s("cap/docs"))
    q("read a directory handle", READ, s(d), u64(0), u32(10))
    q("write a directory handle", WRITE, s(d), u64(0), s("x"))
    q("fstat a directory handle", FSTAT, s(d))
    q("fsetstat a directory handle", FSETSTAT, s(d), mode(0o755))
    q("close after misuse", CLOSE, s(d))
    q("mkdir existing", MKDIR, s("cap/docs"), NO_ATTRS)
    q("mkdir", MKDIR, s("cap/new"), mode(0o750))
    q("stat new dir", STAT, s("cap/new"))
    q("rmdir", RMDIR, s("cap/new"))
    q("mkdir forbidden", MKDIR, s("/etc/nope"), NO_ATTRS)
    q("rmdir non-empty", RMDIR, s("cap/docs"))
    q("rmdir file", RMDIR, s("cap/notes.txt"))
    q("remove dir", REMOVE, s("cap/docs"))
    q("remove missing", REMOVE, s("nope"))
    q("remove forbidden", REMOVE, s("/etc/hostname"))
    q("rename missing", RENAME, s("nope"), s("other"))
    q("rename onto existing", RENAME, s("cap/notes.txt"), s("cap/docs/a.txt"))
    q("rename dir into itself", RENAME, s("cap"), s("cap/docs/cap"))
    q("posix-rename missing", EXTENDED, s("posix-rename@openssh.com"), s("nope"), s("x"))
    q("hardlink existing", EXTENDED, s("hardlink@openssh.com"), s("cap/notes.txt"), s("cap/docs/a.txt"))
    q("readlink", READLINK, s("cap/link"))
    q("readlink file", READLINK, s("cap/notes.txt"))
    # OpenSSH sends the target first, then the link (its PROTOCOL document).
    q("symlink", SYMLINK, s("notes.txt"), s("cap/link2"))
    q("readlink new link", READLINK, s("cap/link2"))
    q("symlink existing", SYMLINK, s("notes.txt"), s("cap/link2"))
    q("remove link", REMOVE, s("cap/link2"))
    q("setstat missing", SETSTAT, s("nope"), mode(0o600))
    q("setstat forbidden", SETSTAT, s("/etc/hostname"), mode(0o600))
    # A message of unknown type is not answered. The pause keeps the next request from
    # arriving in the same read, which sftp-server would then sit on.
    x.raw("unknown type", 99, u32(1000), reply=False)
    time.sleep(0.5)
    q("unknown extension", EXTENDED, s("nope@example.com"))
    q("limits", EXTENDED, s("limits@openssh.com"))
    q("expand-path", EXTENDED, s("expand-path@openssh.com"), s("~/cap"))
    q("home-directory", EXTENDED, s("home-directory"), s("jsmith"))
    h = x.handle("open for writing", OPEN, s("cap/up.bin"), u32(WRITEF | CREAT | TRUNC), mode(0o600))
    q("write", WRITE, s(h), u64(0), s("uploaded\n"))
    q("fstat while writing", FSTAT, s(h))
    q("read a handle opened for writing", READ, s(h), u64(0), u32(10))
    q("close written", CLOSE, s(h))
    q("stat written", STAT, s("cap/up.bin"))
    q("open exclusive existing", OPEN, s("cap/up.bin"), u32(WRITEF | CREAT | EXCL), NO_ATTRS)
    q("open missing without create", OPEN, s("nope"), u32(WRITEF), NO_ATTRS)
    q("open forbidden for writing", OPEN, s("/etc/hostname"), u32(WRITEF | CREAT), NO_ATTRS)
    q("open a directory for writing", OPEN, s("cap/docs"), u32(WRITEF | CREAT), NO_ATTRS)
    q("remove written", REMOVE, s("cap/up.bin"))
    # Which number a new handle gets.
    a = x.handle("open a", OPEN, s("cap/notes.txt"), u32(READF), NO_ATTRS)
    b = x.handle("open b", OPEN, s("cap/notes.txt"), u32(READF), NO_ATTRS)
    c = x.handle("open c", OPEN, s("cap/notes.txt"), u32(READF), NO_ATTRS)
    q("close a", CLOSE, s(a))
    q("close b", CLOSE, s(b))
    d = x.handle("open d", OPEN, s("cap/notes.txt"), u32(READF), NO_ATTRS)
    e = x.handle("open e", OPEN, s("cap/notes.txt"), u32(READF), NO_ATTRS)
    f = x.handle("open f", OPEN, s("cap/notes.txt"), u32(READF), NO_ATTRS)
    for label, handle in (("close c", c), ("close d", d), ("close e", e), ("close f", f)):
        q(label, CLOSE, s(handle))
    # A request cut short ends the subsystem.
    q("truncated request", STAT, u32(50))
    return x.end()


def older_client():
    x = Session()
    x.raw("init 2", INIT, u32(2))
    return x.end()


# ------------------------------------------------------------------------------------------
# SCP
# ------------------------------------------------------------------------------------------


def scp(label, command, steps):
    """`steps`: bytes to send, or None to read what arrives until it stalls."""
    p = subprocess.Popen(
        SSH + [DEST, command],
        env=ENV,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )

    def read(wait):
        out = b""
        while select.select([p.stdout], [], [], wait)[0]:
            got = os.read(p.stdout.fileno(), 65536)
            if not got:
                break
            out += got
            wait = 0.4
        return out

    log = []
    for step in steps:
        if step is None:
            log.append({"recv": read(5).hex()})
        else:
            try:
                p.stdin.write(step)
            except BrokenPipeError:
                pass
            log.append({"send": step.hex()})
    try:
        p.stdin.close()
    except BrokenPipeError:
        pass
    rest = read(5)
    if rest:
        log.append({"recv": rest.hex()})
    status = p.wait(timeout=20)
    stderr = p.stderr.read().replace(b"\r\n", b"\n").decode()
    return {"label": label, "command": command, "steps": log, "exit": status, "stderr": stderr}


R = None
OK = b"\0"


def sink(label, *lines, command="scp -t cap"):
    """A sink command fed `lines`, each after the answer to the one before."""
    steps = [R]
    for line in lines:
        steps += [line, R]
    return scp(label, command, steps)


def source(label, command, acks):
    return scp(label, command, [OK, R] * acks)


def scp_cases():
    t = b"T1000000000 0 1000000001 0\n"
    return [
        source("source a file", "scp -f cap/notes.txt", 3),
        source("source with times", "scp -p -f cap/notes.txt", 4),
        source("source a tree", "scp -r -f cap/docs", 5),
        source("source missing", "scp -f nope", 1),
        source("source forbidden", "scp -f /etc/shadow", 1),
        source("source a directory without -r", "scp -f cap/docs", 1),
        source("source a device", "scp -f /dev/null", 1),
        source("source two, one missing", "scp -f nope cap/docs/a.txt", 3),
        source("source a quoted wildcard", "scp -f 'cap/*.none'", 1),
        scp("source refused by the client", "scp -f cap/notes.txt", [OK, R, b"\x01no thanks\n", R]),
        scp("sink a file", "scp -t cap/put", [R, b"C0600 3 put\n", R, b"hi\n", OK, R]),
        sink("sink into forbidden", b"C0644 1 nope\n", command="scp -t /etc/nope"),
        sink("sink below missing", b"C0644 1 nope\n", command="scp -t nope/nope"),
        sink("sink needs a directory", command="scp -d -t cap/notes.txt"),
        sink("sink needs a directory that is missing", command="scp -d -t nope"),
        sink("sink two targets", command="scp -t cap other"),
        sink("sink a directory without -r", b"D0755 0 d\n"),
        sink("sink a directory below missing", b"D0755 0 d\n", command="scp -r -t nope/dir"),
        sink("sink a directory onto a file", b"D0755 0 notes.txt\n", command="scp -r -t cap"),
        sink("sink onto a directory", b"C0644 1 docs\n"),
        scp(
            "sink a tree",
            "scp -r -t cap",
            [R, b"D0755 0 tree\n", R, b"C0644 1 f\n", R, b"z", OK, R, b"E\n", R],
        ),
        sink("sink end without a directory", b"E\n", command="scp -r -t cap"),
        scp("sink with times", "scp -p -t cap", [R, t, R, b"C0644 1 timed\n", R, b"t", OK, R]),
        sink("sink a warning from the client", b"\x01scp: something\n"),
        sink("sink a fatal error from the client", b"\x02scp: fatal\n"),
        sink("sink nothing"),
        sink("unrecognised first record", b"X\n"),
        sink("garbage after a record", t, b"X\n"),
        sink("empty line", b"\n"),
        sink("bad mode", b"C9999 1 x\n"),
        sink("mode not delimited", b"C06440 1 x\n"),
        sink("size not present", b"C0644 x x\n"),
        sink("size not delimited", b"C0644 1x\n"),
        sink("size out of range", b"C0644 999999999999999999999 x\n"),
        sink("name with a slash", b"C0644 1 ../x\n"),
        sink("name dot-dot", b"C0644 1 ..\n"),
        sink("name dot", b"C0644 1 .\n"),
        sink("name empty", b"C0644 1 \n"),
        sink("time: no mtime", b"Tx\n"),
        sink("time: mtime not delimited", b"T1x\n"),
        sink("time: no mtime microseconds", b"T1 x\n"),
        sink("time: no atime", b"T1 0 x\n"),
        sink("time: atime not delimited", b"T1 0 1x\n"),
        sink("time: atime microseconds", b"T1 0 1 x\n"),
        scp("no mode", "scp cap/notes.txt", [R]),
    ]


def main():
    now = int(remote(SETUP).split()[-1])
    session = files_session()
    old = older_client()
    sftp = {"captured_at": now, "session": session, "older_client": old}
    (OUT / "sftp-exchanges.json").write_text(json.dumps(sftp, indent=1) + "\n")
    remote(SETUP)
    cases = []
    for case in scp_cases():
        cases.append(case)
        print(case["label"], case["exit"])
        remote("rm -rf cap/put cap/tree cap/timed cap/nope cap/x")
    transcripts = {"captured_at": now, "cases": cases}
    (OUT / "scp-transcripts.json").write_text(json.dumps(transcripts, indent=1) + "\n")
    remote("rm -rf cap cap2 many age")
    print("sftp:", len(session["exchanges"]), "exchanges, exit", session["exit"])


main()
