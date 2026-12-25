#!/usr/bin/env python3
"""A web server that records each request byte for byte and answers with a fixed page.

Usage: python3 -I listen.py <ip> <port> <out.jsonl>

One JSON line per request, in the record format of extract.py. `run` is the content of
`<out.jsonl>.label` when the connection opens (`x` without that file). Bytes that never end
in an empty line are recorded as a head when the client stops sending.
"""
import json
import socket
import sys
import threading

MAX = 1 << 20
ip, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
count = 0


def label():
    try:
        with open(out + ".label", encoding="utf-8") as fh:
            return fh.read().strip() or "x"
    except OSError:
        return "x"


def record(run, head, body):
    global count
    with lock:
        count += 1
        rec = {"run": run, "kind": "http", "t_ms": count,
               "head": head.decode("latin-1"), "body": body.hex()}
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")


def more(c, buf):
    """`buf` with what the client sends next, or None when it has stopped."""
    if len(buf) > MAX:
        return None
    try:
        data = c.recv(65536)
    except OSError:
        return None
    return buf + data if data else None


def serve(c, run):
    c.settimeout(2)
    buf = b""
    try:
        while True:
            while b"\r\n\r\n" not in buf:
                got = more(c, buf)
                if got is None:
                    if buf:
                        record(run, buf, b"")
                        reply(c, False)
                    return
                buf = got
            end = buf.index(b"\r\n\r\n") + 4
            head, buf = buf[:end], buf[end:]
            headers = {}
            for line in head.split(b"\r\n")[1:]:
                name, colon, value = line.partition(b":")
                if colon:
                    headers[name.strip().lower()] = value.strip()
            body = b""
            if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
                while True:
                    while b"\r\n" not in buf:
                        buf = more(c, buf) or sys.exit()
                    line, _, buf = buf.partition(b"\r\n")
                    size = int(line.split(b";")[0], 16)
                    while len(buf) < size + 2:
                        buf = more(c, buf) or sys.exit()
                    body, buf = body + buf[:size], buf[size + 2:]
                    if size == 0:
                        break
            else:
                size = min(int(headers.get(b"content-length", b"0") or 0), MAX)
                while len(buf) < size:
                    got = more(c, buf)
                    if got is None:
                        break
                    buf = got
                body, buf = buf[:size], buf[size:]
            record(run, head, body)
            first = head.split(b"\r\n")[0]
            keep = (headers.get(b"connection", b"").lower() != b"close"
                    and b"HTTP/1.0" not in first)
            reply(c, keep)
            if not keep:
                return
    except (OSError, ValueError):
        return
    finally:
        c.close()


def reply(c, keep):
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 7\r\n"
    head += b"Connection: keep-alive\r\n\r\n" if keep else b"Connection: close\r\n\r\n"
    try:
        c.sendall(head + b"Invalid")
    except OSError:
        pass


server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((ip, port))
server.listen(64)
while True:
    conn, _ = server.accept()
    threading.Thread(target=serve, args=(conn, label()), daemon=True).start()
