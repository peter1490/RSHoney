#!/usr/bin/env python3
"""A TLS relay that records each request a client sends, byte for byte.

Usage: python3 -I tls_record.py <cert> <key> <listen port> <upstream ip> <upstream port> \
       <server name> <out.jsonl>

It listens on the loopback interface, ends TLS with the client (HTTP/1.1 only) and opens a
TLS connection to the upstream for each client connection; bytes are passed on unchanged in
both directions. One JSON line per request, in the record format of extract.py; `run` is the
content of `<out.jsonl>.label` when the head of the request has arrived.
"""
import json
import socket
import ssl
import sys
import threading

MAX = 1 << 24
cert, key, port, up_ip, up_port, name, out = sys.argv[1:8]
lock = threading.Lock()
count = 0

server_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_side.load_cert_chain(cert, key)
server_side.set_alpn_protocols(["http/1.1"])
# The upstream is a lab server with a certificate of the lab.
client_side = ssl.create_default_context()
client_side.check_hostname = False
client_side.verify_mode = ssl.CERT_NONE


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


class Requests:
    """Cuts the client's bytes into requests."""

    def __init__(self):
        self.buf = b""
        self.head = None
        self.run = ""

    def feed(self, data):
        self.buf += data
        while len(self.buf) <= MAX and self.step():
            pass

    def step(self):
        if self.head is None:
            end = self.buf.find(b"\r\n\r\n")
            if end < 0:
                return False
            self.head, self.buf = self.buf[:end + 4], self.buf[end + 4:]
            self.run = label()
        headers = {}
        for line in self.head.split(b"\r\n")[1:]:
            field, colon, value = line.partition(b":")
            if colon:
                headers[field.strip().lower()] = value.strip()
        if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
            rest, body = self.buf, b""
            while True:
                line, sep, rest = rest.partition(b"\r\n")
                if not sep:
                    return False
                size = int(line.split(b";")[0], 16)
                if len(rest) < size + 2:
                    return False
                body, rest = body + rest[:size], rest[size + 2:]
                if size == 0:
                    break
        else:
            size = int(headers.get(b"content-length", b"0") or 0)
            if len(self.buf) < size:
                return False
            body, rest = self.buf[:size], self.buf[size:]
        record(self.run, self.head, body)
        self.head, self.buf = None, rest
        return True


def pump(src, dst, seen):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if seen is not None:
                seen.feed(data)
            dst.sendall(data)
    except (OSError, ValueError):
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve(raw):
    try:
        client = server_side.wrap_socket(raw, server_side=True)
        upstream = client_side.wrap_socket(
            socket.create_connection((up_ip, int(up_port)), timeout=60), server_hostname=name)
    except OSError:
        raw.close()
        return
    threading.Thread(target=pump, args=(upstream, client, None), daemon=True).start()
    pump(client, upstream, Requests())


listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", int(port)))
listener.listen(128)
while True:
    conn, _ = listener.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
