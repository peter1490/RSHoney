#!/usr/bin/env python3
"""A JetStream probe for the backup test (standard library only).

    jetstream.py HOST PORT seed    create a stream and a consumer, publish, ack some
    jetstream.py HOST PORT more    publish a few more messages to that stream
    jetstream.py HOST PORT state   print the stream's and consumer's state as JSON

The user and password come from NATS_PLATFORM_USER and NATS_PLATFORM_PASSWORD.
"""

import json
import os
import socket
import sys

STREAM = "RSH_BACKUP_PROBE"
CONSUMER = "probe"


class Nats:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.buf = b""
        self.sid = 0
        assert self.line().startswith(b"INFO")
        connect = {
            "user": os.environ["NATS_PLATFORM_USER"],
            "pass": os.environ["NATS_PLATFORM_PASSWORD"],
            "verbose": False,
            "pedantic": False,
        }
        self.send(b"CONNECT " + json.dumps(connect).encode() + b"\r\nPING\r\n")
        while True:
            line = self.line()
            if line.startswith(b"-ERR"):
                raise SystemExit(f"nats: {line!r}")
            if line == b"PONG":
                break

    def send(self, data):
        self.sock.sendall(data)

    def read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise SystemExit("nats: connection closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def line(self):
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise SystemExit("nats: connection closed")
            self.buf += chunk
        out, self.buf = self.buf.split(b"\r\n", 1)
        return out

    def request(self, subject, payload=b"", reply_needed=True):
        """Publishes and returns the reply's (reply subject, payload)."""
        self.sid += 1
        inbox = f"_INBOX.backup.{os.getpid()}.{self.sid}"
        self.send(
            f"SUB {inbox} {self.sid}\r\nUNSUB {self.sid} 1\r\n".encode()
            + f"PUB {subject} {inbox} {len(payload)}\r\n".encode()
            + payload
            + b"\r\n"
        )
        while True:
            line = self.line()
            if line == b"PING":
                self.send(b"PONG\r\n")
            elif line.startswith(b"-ERR"):
                raise SystemExit(f"nats: {line!r}")
            elif line.startswith((b"MSG ", b"HMSG ")):
                fields = line.split()
                size = int(fields[-1])
                body = self.read(size + 2)[:-2]
                reply = fields[3].decode() if len(fields) == (5 if fields[0] == b"MSG" else 6) else None
                if fields[0] == b"HMSG":
                    body = body[int(fields[-2]) :]
                return reply, body

    def api(self, subject, payload=None):
        _, body = self.request("$JS.API." + subject, json.dumps(payload).encode() if payload else b"")
        out = json.loads(body)
        if "error" in out:
            raise SystemExit(f"{subject}: {out['error']}")
        return out


def main():
    host, port, action = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    nc = Nats(host, port)
    if action == "seed":
        nc.api(f"STREAM.CREATE.{STREAM}", {"name": STREAM, "subjects": ["rsh_backup_probe.>"], "storage": "file"})
        nc.api(
            f"CONSUMER.DURABLE.CREATE.{STREAM}.{CONSUMER}",
            {"stream_name": STREAM, "config": {"durable_name": CONSUMER, "ack_policy": "explicit"}},
        )
        for i in range(100):
            _, body = nc.request(f"rsh_backup_probe.{i % 3}", f"message {i}".encode())
            assert "stream" in json.loads(body), body
        # Pull and acknowledge 40: the consumer's position is state to restore.
        for _ in range(40):
            reply, _body = nc.request(f"$JS.API.CONSUMER.MSG.NEXT.{STREAM}.{CONSUMER}", b"1")
            status = nc.request(reply, b"+ACK")[1]  # ack with a reply: confirmed
            del status
    elif action == "more":
        for i in range(7):
            _, body = nc.request("rsh_backup_probe.later", f"later {i}".encode())
            assert "stream" in json.loads(body), body
    info = nc.api(f"STREAM.INFO.{STREAM}")["state"]
    consumer = nc.api(f"CONSUMER.INFO.{STREAM}.{CONSUMER}")
    print(
        json.dumps(
            {
                "messages": info["messages"],
                "bytes": info["bytes"],
                "first_seq": info["first_seq"],
                "last_seq": info["last_seq"],
                "ack_floor": consumer["ack_floor"]["stream_seq"],
                "pending": consumer["num_pending"],
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
