"""Raw UDP and TCP exchanges with a KDC, and the recording relay the real client tools are
pointed at. Every byte sent and received is kept, with the time it was sent."""

import socket
import struct
import threading
import time

UDP_WAIT = 1.5
TCP_WAIT = 4.0


def now_ms():
    return int(time.time() * 1000)


def udp(host, port, data, wait=UDP_WAIT):
    """One datagram and at most one reply."""
    step = {"sent": data.hex(), "t_ms": now_ms()}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(wait)
        s.connect((host, port))
        start = time.monotonic()
        s.send(data)
        try:
            reply = s.recv(65535)
            step["received"] = reply.hex()
            step["reply_ms"] = round((time.monotonic() - start) * 1000, 3)
        except (socket.timeout, ConnectionRefusedError):
            step["received"] = None
    return step


def frame(data):
    return struct.pack(">I", len(data)) + data


def _drain(sock, wait, want=None):
    """Reads until the peer closes, `want` records have arrived (then a short grace for a
    close) or `wait` seconds pass. Returns (bytes, closed, how)."""
    got = b""
    deadline = time.monotonic() + wait
    grace = None
    while True:
        limit = min(deadline, grace) if grace else deadline
        left = limit - time.monotonic()
        if left <= 0:
            return got, False, "open"
        sock.settimeout(left)
        try:
            chunk = sock.recv(65535)
        except socket.timeout:
            continue
        except ConnectionResetError:
            return got, True, "reset"
        if not chunk:
            return got, True, "fin"
        got += chunk
        if want is not None and grace is None and records(got) >= want:
            grace = time.monotonic() + 0.4


def records(buf):
    n, off = 0, 0
    while off + 4 <= len(buf):
        size = struct.unpack(">I", buf[off : off + 4])[0]
        if off + 4 + size > len(buf):
            break
        off += 4 + size
        n += 1
    return n


def first_record(buf):
    if buf is None or len(buf) < 4:
        return None
    size = struct.unpack(">I", buf[:4])[0]
    return buf[4 : 4 + size] if len(buf) >= 4 + size else None


def tcp(host, port, chunks, wait=TCP_WAIT, want=1, half_close=False, pause=0.0):
    """One connection: each chunk is written as is (framing included)."""
    step = {"sent": b"".join(chunks).hex(), "t_ms": now_ms()}
    with socket.create_connection((host, port), 5) as s:
        start = time.monotonic()
        try:
            for i, c in enumerate(chunks):
                if i:
                    time.sleep(pause)
                s.sendall(c)
            if half_close:
                s.shutdown(socket.SHUT_WR)
        except OSError as e:
            step["write_error"] = str(e)
        got, closed, how = _drain(s, wait, want)
        step["received"] = got.hex()
        step["closed"] = closed
        step["end"] = how
        step["reply_ms"] = round((time.monotonic() - start) * 1000, 3)
    return step


class Relay:
    """Relays 127.0.0.1:<port> (UDP and TCP) to the KDC and records what passes."""

    def __init__(self, ports=(88, 464)):
        self.upstream = {88: ("kdc", 88), 464: ("kdc", 464)}
        self.log = []
        self.lock = threading.Lock()
        for port in ports:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.bind(("127.0.0.1", port))
            threading.Thread(target=self._udp, args=(u, port), daemon=True).start()
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind(("127.0.0.1", port))
            t.listen(64)
            threading.Thread(target=self._tcp, args=(t, port), daemon=True).start()

    def point_at(self, host):
        self.upstream = {88: (host, 88), 464: (host, 464)}

    def take(self):
        time.sleep(0.2)
        with self.lock:
            out, self.log = self.log, []
        return out

    def _add(self, entry):
        with self.lock:
            self.log.append(entry)

    def _udp(self, sock, port):
        while True:
            data, peer = sock.recvfrom(65535)
            threading.Thread(target=self._udp_one, args=(sock, port, data, peer), daemon=True).start()

    def _udp_one(self, sock, port, data, peer):
        host, up = self.upstream[port]
        entry = {"proto": "udp", "port": port, "sent": data.hex(), "t_ms": now_ms(), "received": None}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3.0)
            s.connect((host, up))
            s.send(data)
            try:
                reply = s.recv(65535)
                entry["received"] = reply.hex()
                sock.sendto(reply, peer)
            except (socket.timeout, ConnectionRefusedError):
                pass
        self._add(entry)

    def _tcp(self, lsock, port):
        while True:
            c, _ = lsock.accept()
            threading.Thread(target=self._tcp_one, args=(c, port), daemon=True).start()

    def _tcp_one(self, client, port):
        host, up = self.upstream[port]
        entry = {"proto": "tcp", "port": port, "t_ms": now_ms()}
        sent, received = bytearray(), bytearray()
        with socket.create_connection((host, up), 5) as server:
            def pump(a, b, keep):
                try:
                    while True:
                        data = a.recv(65535)
                        if not data:
                            break
                        keep.extend(data)
                        b.sendall(data)
                except OSError:
                    pass
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            back = threading.Thread(target=pump, args=(server, client, received), daemon=True)
            back.start()
            client.settimeout(20)
            pump(client, server, sent)
            back.join(10)
        client.close()
        entry["sent"] = bytes(sent).hex()
        entry["received"] = bytes(received).hex()
        self._add(entry)
