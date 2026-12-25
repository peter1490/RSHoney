#!/usr/bin/env python3
"""Scene recorder shared by the S16 and later surveys (exec'd by each of them).

A scene is a list of steps on one server started with no keys (`FLUSHALL`, scripts flushed,
`CONFIG RESETSTAT`); the replay gives each scene a fresh decoy. A step is

    [conn, [args...], reply]      send on connection `conn` and read one reply
    [conn, "send", [args...]]     send without reading (a blocked command)
    [conn, "read", reply]         read the reply of an earlier "send"
    ["sleep", milliseconds]

Replies are kept escaped byte for byte; arguments that are not ASCII are written as Python's
repr of the byte string. A connection that did `HELLO 3` is named with a trailing `3`."""
import json
import socket
import sys
import time

with open(os.path.join(HERE, "surveys_s11.py")) as f:
    SOURCE = f.read()
exec(SOURCE[SOURCE.index("def enc("):SOURCE.index("def save(")])


def show(a):
    if isinstance(a, bytes):
        # Every byte in hexadecimal: the replay reads one form of byte-string literal.
        return "b'" + "".join("\\x%02x" % c for c in a) + "'"
    return a


class Scenes:
    def __init__(self):
        self.scenes = {}
        self.steps = None
        self.conns = {}

    def scene(self, name):
        """Starts a scene on a clean server with new connections."""
        for c in self.conns.values():
            c.s.close()
        self.conns = {}
        admin = Conn()
        for reset in (["FLUSHALL"], ["SCRIPT", "FLUSH"], ["FUNCTION", "FLUSH"], ["CONFIG", "RESETSTAT"]):
            admin.cmd(*reset)
        admin.s.close()
        self.steps = []
        self.scenes[name] = self.steps

    def conn(self, name):
        if name not in self.conns:
            c = Conn()
            self.conns[name] = c
            if name.endswith("3"):
                self.steps.append([name, ["HELLO", "3"], None])
                c.cmd("HELLO", "3")
        return self.conns[name]

    def step(self, *args, on="a"):
        c = self.conn(on)
        self.steps.append([on, [show(a) for a in args], esc(c.cmd(*args))])
        return self.steps[-1][2]

    def send(self, *args, on="b"):
        c = self.conn(on)
        c.s.sendall(enc(args))
        time.sleep(0.05)
        self.steps.append([on, "send", [show(a) for a in args]])

    def read(self, on="b", timeout=10.0):
        self.steps.append([on, "read", esc(self.conn(on).read(timeout))])
        return self.steps[-1][2]

    def sleep(self, ms):
        time.sleep(ms / 1000)
        self.steps.append(["sleep", ms])

    def save(self, path):
        for c in self.conns.values():
            c.s.close()
        with open(path, "w") as f:
            json.dump(self.scenes, f, indent=0)
            f.write("\n")
