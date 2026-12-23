#!/usr/bin/env python3
"""Records scripted Telnet conversations against a lab reference.

Run it from inside the reference's lab network (a client container attached to it), because the
socat gateway drops TCP urgent data and hides how the server closes:

    python3 -I capture.py --target 10.231.20.10:23 --scenarios scenarios_inetutils.py --out out.json

A scenarios file defines `SCENARIOS`, a list of dicts `{"id": ..., "note": ..., "steps": [...]}`
(see the helpers below). The output is one JSON object per scenario with every chunk received
and sent, the time of each in milliseconds since connect, and how each side closed.
"""

import argparse
import json
import os
import select
import socket
import struct
import sys
import time

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


# ---------------------------------------------------------------------------- step helpers

def send(data):
    return ("send", data)


def oob(data):
    """Sends `data` with MSG_OOB: the urgent pointer is on its last byte."""
    return ("oob", data)


def until(pattern, max_ms=8000):
    """Reads until `pattern` has arrived among the bytes of this step."""
    return ("until", pattern, max_ms)


def idle(quiet_ms=500, max_ms=8000):
    """Reads until the server is quiet for `quiet_ms` (after at least `quiet_ms`)."""
    return ("idle", quiet_ms, max_ms)


def eof(max_ms=10000):
    """Reads until the server closes."""
    return ("eof", max_ms)


def pause(ms):
    return ("pause", ms)


def half_close():
    return ("shutdown",)


def close():
    return ("close",)


def reset():
    return ("rst",)


def negotiate(policy, quiet_ms=600, max_ms=10000, stop=None):
    """Answers the server's negotiation per `policy` until quiet (or `stop` arrives)."""
    return ("negotiate", policy, quiet_ms, max_ms, stop)


def policy(will=(), do=(), sb=None, refuse_others=True, mute=(), repeat=False):
    """`will`: options the client agrees to (server DO -> WILL). `do`: options the client accepts
    (server WILL -> DO). `sb`: option -> payload sent for the server's `SB option SEND ...`; a
    list value is used in turn (for terminal type cycling). `mute`: options whose requests are
    never answered."""
    return {"will": set(will), "do": set(do), "sb": dict(sb or {}), "refuse": refuse_others,
            "mute": set(mute), "repeat": repeat}


# ---------------------------------------------------------------------------- telnet parser

class Parser:
    """Splits the server stream into commands; data is ignored."""

    def __init__(self):
        self.buf = b""

    def feed(self, data):
        self.buf += data
        out = []
        i = 0
        b = self.buf
        while i < len(b):
            if b[i] != IAC:
                i += 1
                continue
            if i + 1 >= len(b):
                break
            c = b[i + 1]
            if c in (DO, DONT, WILL, WONT):
                if i + 2 >= len(b):
                    break
                out.append((c, b[i + 2], b""))
                i += 3
            elif c == SB:
                j = b.find(bytes([IAC, SE]), i + 2)
                if j < 0:
                    break
                body = b[i + 2:j]
                out.append((SB, body[0] if body else 0, body[1:]))
                i = j + 2
            else:
                out.append((c, 0, b""))
                i += 2
        self.buf = b[i:]
        return out


def answers(pol, state, commands):
    reply = bytearray()
    for verb, opt, body in commands:
        if verb in (DO, DONT, WILL, WONT):
            if (verb, opt) in state["seen"] and not pol["repeat"]:
                continue
            state["seen"].add((verb, opt))
        if verb != SB and opt in pol["mute"]:
            continue
        if verb == DO:
            if opt in pol["will"]:
                if opt not in state["offered"]:
                    reply += bytes([IAC, WILL, opt])
            elif pol["refuse"]:
                reply += bytes([IAC, WONT, opt])
        elif verb == WILL:
            if opt in pol["do"]:
                reply += bytes([IAC, DO, opt])
            elif pol["refuse"]:
                reply += bytes([IAC, DONT, opt])
        elif verb == SB and body[:1] == b"\x01" and opt in pol["sb"]:
            value = pol["sb"][opt]
            if isinstance(value, list):
                n = state["sb"].get(opt, 0)
                state["sb"][opt] = n + 1
                value = value[min(n, len(value) - 1)]
            reply += bytes([IAC, SB, opt]) + value.replace(b"\xff", b"\xff\xff") + bytes([IAC, SE])
    return bytes(reply)


# ---------------------------------------------------------------------------- runner

class Conn:
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port), timeout=20)
        self.s.setblocking(True)
        # The urgent byte stays in the stream, so that nothing the server sends is lost
        # (telnet(1) sets the same option). An event read while urgent data is pending says so.
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_OOBINLINE, 1)
        self.t0 = time.monotonic()
        self.events = []
        self.closed = False

    def now(self):
        return round((time.monotonic() - self.t0) * 1000, 1)

    def record(self, direction, data=None, ctl=None):
        ev = {"t": self.now(), "d": direction}
        if data is not None:
            ev["hex"] = data.hex()
        if ctl is not None:
            ev["ctl"] = ctl
        self.events.append(ev)

    def read(self, wait_s):
        """One read, or None when nothing arrived within `wait_s` or the peer closed."""
        if self.closed:
            time.sleep(wait_s)
            return None
        r, _, x = select.select([self.s], [], [self.s], wait_s)
        if not r and not x:
            return None
        urgent = bool(x)
        try:
            data = self.s.recv(65536)
        except ConnectionResetError:
            self.closed = True
            self.record("s", ctl="rst")
            return None
        except OSError as err:
            self.closed = True
            self.record("s", ctl=f"error:{err.errno}")
            return None
        if not data:
            self.closed = True
            self.record("s", ctl="fin")
            return None
        self.record("s", data)
        if urgent:
            self.events[-1]["urgent"] = True
        return data

    def send(self, data, flags=0):
        try:
            self.s.sendall(data, flags)
        except OSError as err:
            self.record("c", ctl=f"send_error:{err.errno}")
            return
        self.record("c", data, "oob" if flags else None)


def run(host, port, scenario):
    conn = Conn(host, port)
    state = {"seen": set(), "offered": set(), "sb": {}}
    parser = Parser()
    for step in scenario["steps"]:
        kind = step[0]
        if kind == "send":
            data = step[1]
            for verb, opt, _ in Parser().feed(data):
                if verb == WILL:
                    state["offered"].add(opt)
            conn.send(data)
        elif kind == "oob":
            conn.send(step[1], socket.MSG_OOB)
        elif kind == "until":
            _, pattern, max_ms = step
            end = time.monotonic() + max_ms / 1000
            got = b""
            while pattern not in got and not conn.closed and time.monotonic() < end:
                d = conn.read(0.05)
                if d:
                    got += d
                    parser.feed(d)
            if pattern not in got:
                conn.record("x", ctl=f"missed:{pattern!r}")
        elif kind == "idle":
            _, quiet_ms, max_ms = step
            end = time.monotonic() + max_ms / 1000
            last = time.monotonic()
            while not conn.closed and time.monotonic() < end and time.monotonic() - last < quiet_ms / 1000:
                d = conn.read(0.05)
                if d:
                    last = time.monotonic()
                    parser.feed(d)
        elif kind == "negotiate":
            _, pol, quiet_ms, max_ms, stop = step
            end = time.monotonic() + max_ms / 1000
            last = time.monotonic()
            got = b""
            while not conn.closed and time.monotonic() < end:
                if stop is not None and stop in got:
                    break
                if time.monotonic() - last >= quiet_ms / 1000 and stop is None:
                    break
                d = conn.read(0.02)
                if d:
                    last = time.monotonic()
                    got += d
                    reply = answers(pol, state, parser.feed(d))
                    if reply:
                        conn.send(reply)
        elif kind == "eof":
            _, max_ms = step
            end = time.monotonic() + max_ms / 1000
            while not conn.closed and time.monotonic() < end:
                conn.read(0.05)
            if not conn.closed:
                conn.record("x", ctl="still_open")
        elif kind == "pause":
            end = time.monotonic() + step[1] / 1000
            while time.monotonic() < end:
                conn.read(min(0.05, max(0.0, end - time.monotonic())))
        elif kind == "shutdown":
            conn.s.shutdown(socket.SHUT_WR)
            conn.record("c", ctl="shutdown")
        elif kind == "close":
            conn.record("c", ctl="close")
            break
        elif kind == "rst":
            conn.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.record("c", ctl="rst")
            break
        else:
            raise ValueError(kind)
    conn.s.close()
    return conn.events


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", required=True, help="host:port")
    ap.add_argument("--scenarios", required=True, help="Python file that defines SCENARIOS")
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", help="comma-separated scenario ids")
    ap.add_argument("--gap-ms", type=int, default=300, help="wait between scenarios")
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    scope = {"__name__": "scenarios", "send": send, "oob": oob, "until": until, "idle": idle,
             "eof": eof, "pause": pause, "half_close": half_close, "close": close, "reset": reset,
             "negotiate": negotiate, "policy": policy, "IAC": IAC, "DONT": DONT, "DO": DO,
             "WONT": WONT, "WILL": WILL, "SB": SB, "SE": SE}
    with open(args.scenarios, encoding="utf-8") as f:
        exec(compile(f.read(), args.scenarios, "exec"), scope)  # a file of this repository
    only = set(args.only.split(",")) if args.only else None
    results = []
    for sc in scope["SCENARIOS"]:
        if only and sc["id"] not in only:
            continue
        print(sc["id"], file=sys.stderr, flush=True)
        events = run(host, int(port), sc)
        results.append({"id": sc["id"], "note": sc.get("note", ""), "events": events})
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1)
        time.sleep(args.gap_ms / 1000)


def show(path, ids=None):
    """Prints a capture readably (`--show FILE [ID...]`)."""
    for r in json.load(open(path, encoding="utf-8")):
        if ids and r["id"] not in ids:
            continue
        print(f"=== {r['id']}  {r['note']}")
        for e in r["events"]:
            text = ""
            if "hex" in e:
                b = bytes.fromhex(e["hex"])
                text = f"{b!r}"
            if "ctl" in e:
                text = f"[{e['ctl']}] {text}"
            print(f"  {e['t']:>9} {e['d']} {text}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--show":
        show(sys.argv[2], sys.argv[3:] or None)
    else:
        main()
