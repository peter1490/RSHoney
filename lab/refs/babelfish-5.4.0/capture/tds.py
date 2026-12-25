"""A small raw TDS client for captures: it builds every byte itself, records both directions
of each conversation exactly as they crossed the socket, and never interprets more than it
needs to know where an answer ends. Used by probe.py and relay.py."""

import json
import socket
import ssl
import struct
import time

# Packet types ([MS-TDS] 2.2.3.1.1).
BATCH, RPC, RESULT, ATTENTION, BULK, FEDAUTH, TM, LOGIN7, SSPI, PRELOGIN = (
    0x01, 0x03, 0x04, 0x06, 0x07, 0x08, 0x0E, 0x10, 0x11, 0x12)
EOM, IGNORE, RESET = 0x01, 0x02, 0x08

V71, V72, V73B, V74 = 0x71000001, 0x72090002, 0x730B0003, 0x74000004


def packet(ptype, payload, status=EOM, spid=0, pid=1, window=0, length=None):
    if length is None:
        length = 8 + len(payload)
    return struct.pack(">BBHHBB", ptype, status, length & 0xFFFF, spid, pid, window) + payload


def packets(ptype, payload, size=4096, spid=0, status_extra=0):
    """One message split into packets of `size` bytes, ids counting from 1."""
    out, room, pid = [], size - 8, 1
    chunks = [payload[i:i + room] for i in range(0, len(payload), room)] or [b""]
    for i, c in enumerate(chunks):
        status = (EOM if i == len(chunks) - 1 else 0) | (status_extra if i == 0 else 0)
        out.append(packet(ptype, c, status=status, spid=spid, pid=pid % 256))
        pid += 1
    return b"".join(out)


def prelogin(options):
    """options: list of (token, bytes)."""
    head_len = len(options) * 5 + 1
    head, data = b"", b""
    for token, value in options:
        head += struct.pack(">BHH", token, head_len + len(data), len(value))
        data += value
    return head + b"\xff" + data


def std_prelogin(encrypt=0x00, mars=0x00, instance=b"\x00", extra=()):
    opts = [
        (0, bytes([15, 0, 0x07, 0xD0, 0, 0])),  # VERSION 15.0.2000 subbuild 0
        (1, bytes([encrypt])),
        (2, instance),
        (3, struct.pack("<I", 4242)),
        (4, bytes([mars])),
    ]
    opts.extend(extra)
    return prelogin(opts)


def ucs2(text):
    return text.encode("utf-16-le")


def obfuscate(password):
    out = bytearray()
    for b in ucs2(password):
        b = ((b << 4) & 0xF0) | (b >> 4)
        out.append(b ^ 0xA5)
    return bytes(out)


def login7(user="", password="", database="", version=V74, packet_size=4096, app="labprobe",
           host="probe", server="sql01", language="", library="labprobe", flags1=0xE0,
           flags2=0x03, type_flags=0x00, flags3=0x00, sspi=b"", new_password=None,
           features=None, client_id=b"\x00\x11\x22\x33\x44\x55", pid=1234):
    """A LOGIN7 record. `features`: list of (id, data) sent as a FeatureExt block."""
    fields = [("host", host), ("user", user), ("password", password), ("app", app),
              ("server", server), ("ext", None), ("lib", library), ("language", language),
              ("database", database)]
    base = 94
    data = b""
    offsets = []
    ext_offset_index = None
    for name, value in fields:
        if name == "ext":
            if features is not None:
                flags3 |= 0x10
                ext_offset_index = len(offsets)
                offsets.append((base + len(data), 4))
                data += b"\x00\x00\x00\x00"  # patched below with the absolute offset
            else:
                offsets.append((base + len(data), 0))
            continue
        raw = obfuscate(value) if name == "password" else ucs2(value)
        offsets.append((base + len(data), len(value)))
        data += raw
    sspi_off = base + len(data)
    data += sspi
    atch = (base + len(data), 0)
    change = (base + len(data), 0)
    if new_password is not None:
        change = (base + len(data), len(new_password))
        data += obfuscate(new_password)
        flags3 |= 0x01
    feature_block = b""
    if features is not None:
        for fid, fdata in features:
            feature_block += bytes([fid]) + struct.pack("<I", len(fdata)) + fdata
        feature_block += b"\xff"
        at = base + len(data)
        pos = offsets[ext_offset_index][0] - base
        data = data[:pos] + struct.pack("<I", at) + data[pos + 4:]
        data += feature_block
    total = base + len(data)
    head = struct.pack("<IIIIII", total, version, packet_size, 0x07000000, pid, 0)
    head += bytes([flags1, flags2, type_flags, flags3])
    head += struct.pack("<iI", 0, 0x0409)
    for i, (off, n) in enumerate(offsets):
        head += struct.pack("<HH", off, n)
    head += client_id
    head += struct.pack("<HH", sspi_off, len(sspi))
    head += struct.pack("<HH", *atch)
    head += struct.pack("<HH", *change)
    head += struct.pack("<I", 0)
    assert len(head) == base, len(head)
    return head + data


def all_headers(transaction=0, outstanding=1):
    return struct.pack("<IIHQI", 22, 18, 2, transaction, outstanding)


def batch(sql, version=V74, transaction=0):
    body = ucs2(sql)
    return (all_headers(transaction) + body) if version >= V72 else body


def collation():
    return bytes([0x09, 0x04, 0xD0, 0x00, 0x34])


def p_nvarchar(name, value, status=0):
    """An NVARCHAR(4000) RPC parameter; value None is NULL."""
    head = bytes([len(name)]) + ucs2(name) + bytes([status, 0xE7]) + struct.pack("<H", 8000) + collation()
    if value is None:
        return head + struct.pack("<H", 0xFFFF)
    raw = ucs2(value)
    return head + struct.pack("<H", len(raw)) + raw


def p_ntext(name, value, status=0):
    """An NTEXT parameter, the form some drivers use for long statements."""
    head = bytes([len(name)]) + ucs2(name) + bytes([status, 0x63]) + struct.pack("<I", 0x7FFFFFFE) + collation()
    raw = ucs2(value)
    return head + struct.pack("<I", len(raw)) + raw


def p_int(name, value, status=0):
    head = bytes([len(name)]) + ucs2(name) + bytes([status, 0x26, 4])
    if value is None:
        return head + bytes([0])
    return head + bytes([4]) + struct.pack("<i", value)


def rpc(proc, params, version=V74, flags=0, transaction=0):
    """proc: an int is sent as a ProcID, a str as a name."""
    out = all_headers(transaction) if version >= V72 else b""
    if isinstance(proc, int):
        out += struct.pack("<HH", 0xFFFF, proc)
    else:
        out += struct.pack("<H", len(proc)) + ucs2(proc)
    out += struct.pack("<H", flags)
    for p in params:
        out += p
    return out


def tm_request(kind, payload=b"", version=V74, transaction=0):
    return (all_headers(transaction) if version >= V72 else b"") + struct.pack("<H", kind) + payload


class Conversation:
    """One TCP connection, with every byte and event written to a transcript."""

    def __init__(self, name, host, port=1433, note="", timeout=8.0):
        self.name = name
        self.events = []
        self.note = note
        self.host = host
        self.closed = False
        self.t0 = time.monotonic()
        self.tls = None
        self.tls_mode = None
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buffer = b""
        self.event("connect")

    def ms(self):
        return int((time.monotonic() - self.t0) * 1000)

    def event(self, kind, **kv):
        e = {"e": kind, "t": self.ms()}
        e.update(kv)
        self.events.append(e)

    # -- raw socket ----------------------------------------------------------------------
    def send_raw(self, data, label=None):
        if self.tls_mode in ("login_only", "full"):
            raise RuntimeError("use send() on an encrypted conversation")
        self.event("send", hex=data.hex(), **({"label": label} if label else {}))
        try:
            self.sock.sendall(data)
        except OSError as err:
            self.event("send_error", error=type(err).__name__)

    def send(self, ptype, payload, label=None, **kw):
        """Sends one message as packets (split at `size`)."""
        size = kw.pop("size", 4096)
        data = packets(ptype, payload, size=size, **kw)
        if self.tls_mode in ("login_only", "full"):
            self.event("send_clear", hex=data.hex(), **({"label": label} if label else {}))
            self.tls.write(data)
            wire = self.tls_out.read()
            self.sock.sendall(wire)
            if self.tls_mode == "login_only" and ptype == LOGIN7:
                self.tls_mode = "clear_again"
            return
        self.send_raw(data, label=label)

    def recv_some(self, timeout):
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            return None
        except ConnectionResetError:
            self.event("reset")
            self.closed = True
            return b""
        except OSError as err:
            self.event("recv_error", error=type(err).__name__)
            self.closed = True
            return b""
        if data == b"":
            self.event("eof")
            self.closed = True
        return data

    def read_message(self, timeout=8.0, label=None):
        """Reads packets until one with EOM, the end of the connection or the timeout.
        Returns (payload, raw bytes). Everything read is recorded."""
        raw = b""
        payload = b""
        deadline = time.monotonic() + timeout
        while True:
            # Complete packets already buffered.
            while len(self.buffer) >= 8:
                length = struct.unpack(">H", self.buffer[2:4])[0]
                if length < 8:
                    break
                if len(self.buffer) < length:
                    break
                one, self.buffer = self.buffer[:length], self.buffer[length:]
                raw += one
                payload += one[8:]
                if one[1] & EOM:
                    self.record_recv(raw, label)
                    return payload, raw
            left = deadline - time.monotonic()
            if left <= 0 or self.closed:
                break
            data = self.recv_some(left)
            if data is None:
                self.event("timeout", waited_ms=int(timeout * 1000))
                break
            if self.tls_mode in ("full",):
                if data:
                    self.tls_in.write(data)
                    try:
                        while True:
                            more = self.tls.read(65536)
                            if not more:
                                break
                            self.buffer += more
                    except ssl.SSLWantReadError:
                        pass
            else:
                self.buffer += data
        if raw or self.buffer:
            self.record_recv(raw + self.buffer, label)
            self.buffer = b""
        return payload, raw

    def record_recv(self, raw, label):
        kind = "recv_clear" if self.tls_mode == "full" else "recv"
        self.event(kind, hex=raw.hex(), **({"label": label} if label else {}))

    def drain(self, timeout=1.0, label=None):
        """Reads whatever still arrives until the server closes or `timeout` passes."""
        data_all = b""
        deadline = time.monotonic() + timeout
        while not self.closed:
            left = deadline - time.monotonic()
            if left <= 0:
                self.event("still_open", waited_ms=int(timeout * 1000))
                break
            data = self.recv_some(left)
            if data is None:
                self.event("still_open", waited_ms=int(timeout * 1000))
                break
            data_all += data
        data_all = self.buffer + data_all
        self.buffer = b""
        if data_all:
            self.record_recv(data_all, label or "drain")
        return data_all

    def request(self, ptype, payload, label=None, timeout=8.0, **kw):
        self.send(ptype, payload, label=label, **kw)
        return self.read_message(timeout=timeout, label=label)

    # -- TLS inside pre-login packets ----------------------------------------------------
    def start_tls(self, mode, server_hostname="db.northwind-trading.example", minimum=None,
                  maximum=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if minimum:
            ctx.minimum_version = minimum
        if maximum:
            ctx.maximum_version = maximum
        self.tls_in, self.tls_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(self.tls_in, self.tls_out, server_hostname=server_hostname)
        handshake = []
        while True:
            try:
                obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                out = self.tls_out.read()
                if out:
                    self.sock.sendall(packets(PRELOGIN, out))
                    handshake.append({"dir": "c", "len": len(out), "packet_type": PRELOGIN})
                data = self.recv_packet(8.0)
                if data is None:
                    self.event("tls_failed", stage="handshake", handshake=handshake)
                    return False
                handshake.append({"dir": "s", "len": len(data[8:]), "packet_type": data[0],
                                  "status": data[1], "spid": struct.unpack(">H", data[4:6])[0],
                                  "packet_id": data[6]})
                self.tls_in.write(data[8:])
            except ssl.SSLError as err:
                self.event("tls_failed", stage="handshake", error=str(err), handshake=handshake)
                return False
        out = self.tls_out.read()
        if out:
            self.sock.sendall(packets(PRELOGIN, out))
            handshake.append({"dir": "c", "len": len(out), "packet_type": PRELOGIN})
        self.tls = obj
        cipher = obj.cipher()
        cert = obj.getpeercert(binary_form=True)
        import hashlib
        self.event("tls", mode=mode, version=obj.version(), cipher=cipher[0],
                   alpn=obj.selected_alpn_protocol(), handshake=handshake,
                   cert_sha256=hashlib.sha256(cert).hexdigest() if cert else None)
        self.tls_mode = mode
        return True

    def recv_packet(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if len(self.buffer) >= 8:
                length = struct.unpack(">H", self.buffer[2:4])[0]
                if length >= 8 and len(self.buffer) >= length:
                    one, self.buffer = self.buffer[:length], self.buffer[length:]
                    return one
            left = deadline - time.monotonic()
            if left <= 0 or self.closed:
                return None
            data = self.recv_some(left)
            if not data:
                return None
            self.buffer += data

    def close(self, how="fin"):
        if how == "rst":
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.event("close", how=how)
        try:
            self.sock.close()
        except OSError:
            pass

    def transcript(self):
        return {"name": self.name, "server": self.host, "note": self.note, "events": self.events}


def save(path, conversations, meta):
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "conversations": [c.transcript() for c in conversations]}, f,
                  indent=1, sort_keys=False)
        f.write("\n")
