#!/usr/bin/env python3
"""Records what the GNU `telnet` client and a server say to each other.

The client runs on a pseudo-terminal and connects to a recording relay on 127.0.0.1. Run it from
a container on the reference's lab network that has inetutils-telnet:

    python3 -I realclient.py --target 10.231.20.10:23 --out out.json --id gnu-port-23 -- telnet 127.0.0.1

The words after `--` are the client command; with no port named, the client treats the port as
the Telnet port and speaks first. The relay listens on --listen (default 127.0.0.1:23). The
keys typed are a wrong password, a login and `exit`, each half a second after its prompt. The
output has the format of capture.py, one conversation appended under --id.
"""

import argparse
import fcntl
import json
import os
import pty
import select
import signal
import socket
import struct
import termios
import threading
import time

KEYS = [(b"login: ", b"jsmith\r"), (b"Password: ", b"wrong-pass\r"), (b"login: ", b"jsmith\r"),
        (b"Password: ", b"Northwind2026!\r"), (b"$ ", b"exit\r")]


def relay(listener, host, port, events, t0, done):
    client, _ = listener.accept()
    server = socket.create_connection((host, port))
    for s in (client, server):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_OOBINLINE, 1)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    ends = {client: (server, "c"), server: (client, "s")}
    open_from = {client, server}
    while open_from:
        ready, _, _ = select.select(list(open_from), [], [], 30)
        if not ready:
            break
        for s in ready:
            other, direction = ends[s]
            try:
                data = s.recv(65536)
            except OSError:
                data = b""
            t = round((time.monotonic() - t0) * 1000, 1)
            if not data:
                events.append({"t": t, "d": direction, "ctl": "fin" if direction == "s" else "shutdown"})
                open_from.discard(s)
                try:
                    other.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            events.append({"t": t, "d": direction, "hex": data.hex()})
            try:
                other.sendall(data)
            except OSError:
                open_from.discard(other)
    client.close()
    server.close()
    done.set()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", required=True)
    ap.add_argument("--listen", default="127.0.0.1:23")
    ap.add_argument("--out", required=True)
    ap.add_argument("--id", required=True)
    ap.add_argument("--note", default="")
    ap.add_argument("command", nargs="+")
    args = ap.parse_args()
    host, port = args.target.rsplit(":", 1)
    lhost, lport = args.listen.rsplit(":", 1)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((lhost, int(lport)))
    listener.listen(1)
    events, done = [], threading.Event()
    t0 = time.monotonic()
    threading.Thread(target=relay, args=(listener, host, int(port), events, t0, done), daemon=True).start()

    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm"
        os.environ.pop("DISPLAY", None)
        os.execvp(args.command[0], args.command)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    seen = b""

    def read_until(pattern, seconds):
        nonlocal seen
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if pattern in seen:
                seen = seen.split(pattern, 1)[1]
                return True
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    seen += os.read(fd, 4096)
                except OSError:
                    return pattern in seen
        return False

    for prompt, keys in KEYS:
        if not read_until(prompt, 15):
            raise SystemExit(f"missed {prompt!r}")
        time.sleep(0.5)
        os.write(fd, keys)
    done.wait(15)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        with open(args.out, encoding="utf-8") as f:
            results = json.load(f)
    except FileNotFoundError:
        results = []
    results = [r for r in results if r["id"] != args.id]
    results.append({"id": args.id, "note": args.note, "events": events})
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1)


if __name__ == "__main__":
    main()
