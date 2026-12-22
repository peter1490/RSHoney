"""A minimal NATS client (core protocol and headers), for the permission tests.

Standard library only. It does what a hostile holder of a credential can do:
any subject, any reply subject, any header. Not for anything else.
"""

import json
import secrets
import socket
import time


class Message:
    def __init__(self, subject: str, reply: str, headers: dict, payload: bytes, status: str = ""):
        self.subject, self.reply, self.headers, self.payload, self.status = subject, reply, headers, payload, status

    def json(self):
        return json.loads(self.payload)

    def __repr__(self):
        return f"Message({self.subject!r}, status={self.status!r}, payload={self.payload[:80]!r})"


class Nats:
    def __init__(self, port: int, user: str, password: str, inbox_prefix: str = "_INBOX"):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buffer = b""
        self.errors: list[str] = []
        self.inbox_prefix = inbox_prefix
        self.queue: list[Message] = []
        self.sid = 0
        assert self._line().startswith(b"INFO ")
        connect = {"user": user, "pass": password, "headers": True, "no_responders": True, "verbose": False,
                   "pedantic": False, "lang": "python", "version": "0", "protocol": 1}
        self._send(b"CONNECT " + json.dumps(connect).encode() + b"\r\n")
        self.flush()
        if self.errors:
            raise PermissionError(self.errors[-1])

    def close(self) -> None:
        self.sock.close()

    def _send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def _line(self, deadline: float | None = None) -> bytes:
        while b"\r\n" not in self.buffer:
            self._fill(deadline)
        line, self.buffer = self.buffer.split(b"\r\n", 1)
        return line

    def _fill(self, deadline: float | None) -> None:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self.sock.settimeout(left)
        else:
            self.sock.settimeout(5)
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("the server closed the connection")
        self.buffer += chunk

    def _read(self, size: int, deadline: float | None) -> bytes:
        while len(self.buffer) < size + 2:
            self._fill(deadline)
        data, self.buffer = self.buffer[:size], self.buffer[size + 2 :]
        return data

    def _operation(self, deadline: float | None) -> str:
        """Reads one protocol operation; messages are queued."""
        line = self._line(deadline)
        word = line.split(b" ", 1)[0].upper()
        if word == b"PING":
            self._send(b"PONG\r\n")
        elif word == b"-ERR":
            self.errors.append(line.decode(errors="replace"))
        elif word == b"MSG":
            parts = line.split()
            subject, size = parts[1].decode(), int(parts[-1])
            reply = parts[3].decode() if len(parts) == 5 else ""
            self.queue.append(Message(subject, reply, {}, self._read(size, deadline)))
        elif word == b"HMSG":
            parts = line.split()
            subject, header_size, size = parts[1].decode(), int(parts[-2]), int(parts[-1])
            reply = parts[3].decode() if len(parts) == 6 else ""
            data = self._read(size, deadline)
            lines = data[:header_size].decode(errors="replace").split("\r\n")
            status = lines[0].removeprefix("NATS/1.0").strip()
            headers = dict(h.split(":", 1) for h in lines[1:] if ":" in h)
            headers = {k: v.strip() for k, v in headers.items()}
            self.queue.append(Message(subject, reply, headers, data[header_size:], status))
        return word.decode()

    def flush(self) -> None:
        self._send(b"PING\r\n")
        deadline = time.monotonic() + 5
        while self._operation(deadline) != "PONG":
            pass

    def subscribe(self, subject: str) -> str:
        self.sid += 1
        self._send(f"SUB {subject} {self.sid}\r\n".encode())
        self.flush()
        return str(self.sid)

    def publish(self, subject: str, payload: bytes = b"", reply: str = "", headers: dict | None = None) -> None:
        target = f"{subject} {reply}" if reply else subject
        if headers:
            block = ("NATS/1.0\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode()
            head = f"HPUB {target} {len(block)} {len(block) + len(payload)}\r\n".encode()
            self._send(head + block + payload + b"\r\n")
        else:
            self._send(f"PUB {target} {len(payload)}\r\n".encode() + payload + b"\r\n")
        self.flush()

    def next(self, timeout: float = 1.0) -> Message | None:
        deadline = time.monotonic() + timeout
        while not self.queue:
            try:
                self._operation(deadline)
            except TimeoutError:
                return None
        return self.queue.pop(0)

    def request(self, subject: str, payload: bytes = b"", headers: dict | None = None,
                timeout: float = 2.0) -> Message | None:
        """A request on an inbox of this client's own prefix; None without an answer."""
        inbox = f"{self.inbox_prefix}.{secrets.token_hex(8)}"
        self.subscribe(inbox)
        self.publish(subject, payload, reply=inbox, headers=headers)
        deadline = time.monotonic() + timeout
        while True:
            for i, m in enumerate(self.queue):
                if m.subject == inbox:
                    del self.queue[i]
                    return None if m.status == "503" else m
            try:
                self._operation(deadline)
            except TimeoutError:
                return None

    def api(self, subject: str, body: dict | None = None, timeout: float = 2.0) -> dict | None:
        """A JetStream API (or publish-with-acknowledgement) request, decoded."""
        answer = self.request(subject, b"" if body is None else json.dumps(body).encode(), timeout=timeout)
        return None if answer is None else answer.json()
