#!/usr/bin/env python3
"""Captures the behaviour of the xrdp lab reference from a container on its lab network.

  capture.py --out FILE [--only GROUP,...]   scripted conversations and real clients
  capture.py --out FILE --target H:P         only the real clients (nmap, FreeRDP), against
                                             another server (the engine under test), for the
                                             verdict comparison

Every scripted request is built by rdp.py; FreeRDP's conversations are recorded by a relay that
ends TLS on both sides. Every reply is recorded as received."""

import argparse
import hashlib
import json
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

import rdp

PORT = 3389
MAIN = "xrdp"
VARIANTS = ["xrdp-tls", "xrdp-tls-nokey", "xrdp-rdp", "xrdp-sysv"]
OUT = []
OUT_LOCK = threading.Lock()
USER, PASSWORD, WRONG = "jsmith", "Northwind2026!", "Summer2026!"
DPUM = rdp.disconnect_provider_ultimatum(3)


class Wire:
    """One connection and everything that crossed it."""

    def __init__(self, host, port=PORT):
        self.log = []
        self.sock = socket.create_connection((host, port), timeout=10)
        self.raw = self.sock
        self.buffer = b""
        self.closed = False
        self.started = time.monotonic()

    def elapsed(self):
        return int((time.monotonic() - self.started) * 1000)

    def note(self, **kw):
        self.log.append(kw)

    def send(self, data):
        self.log.append({"c": data.hex()})
        try:
            self.sock.sendall(data)
        except OSError as e:
            self.log.append({"send_error": type(e).__name__, "ms": self.elapsed()})

    def _fill(self, timeout):
        """Reads once. False on timeout, None at the end of the stream."""
        if self.closed:
            return None
        pending = getattr(self.sock, "pending", lambda: 0)()
        if not pending:
            ready, _, _ = select.select([self.sock], [], [], max(0, timeout))
            if not ready:
                return False
        try:
            self.sock.settimeout(max(0.5, timeout))
            data = self.sock.recv(65536)
        except (socket.timeout, ssl.SSLWantReadError):
            return False
        except OSError as e:
            self.closed = True
            self.note(eof=True, ms=self.elapsed(), error=type(e).__name__)
            return None
        if not data:
            self.closed = True
            self.note(eof=True, ms=self.elapsed())
            return None
        self.buffer += data
        return True

    def _take(self):
        """One complete record off the buffer: a TPKT, a fast-path PDU, or None."""
        b = self.buffer
        if len(b) < 2:
            return None
        if b[0] == 3:
            if len(b) < 4:
                return None
            n = struct.unpack(">H", b[2:4])[0]
        elif b[0] & 3 == 0:
            n = b[1]
            if n & 0x80:
                if len(b) < 3:
                    return None
                n = ((n & 0x7F) << 8) | b[2]
        else:
            n = len(b)
        if n < 2:
            n = len(b)
        if len(b) < n:
            return None
        self.buffer = b[n:]
        return b[:n]

    def recv(self, timeout=5.0, record=True):
        """The next record, or None (timeout or end of stream)."""
        end = time.monotonic() + timeout
        while True:
            pdu = self._take()
            if pdu is not None:
                if record:
                    self.log.append({"s": pdu.hex()})
                return pdu
            state = self._fill(end - time.monotonic())
            if state is None:
                if self.buffer:
                    pdu, self.buffer = self.buffer, b""
                    if record:
                        self.log.append({"s": pdu.hex(), "partial": True})
                    return pdu
                return None
            if state is False and time.monotonic() >= end:
                return None

    def drain(self, quiet=1.0, overall=6.0, keep=24):
        """Everything until the server is quiet for `quiet` s or closes. Records the first
        `keep` PDUs and a Disconnect Provider Ultimatum behind them, and counts the rest."""
        end = time.monotonic() + overall
        got, extra, extra_bytes = [], 0, 0
        while time.monotonic() < end:
            pdu = self.recv(min(quiet, max(0.05, end - time.monotonic())), record=False)
            if pdu is None:
                break
            got.append(pdu)
            if len(got) <= keep or pdu == DPUM:
                self.log.append({"s": pdu.hex()})
            else:
                extra += 1
                extra_bytes += len(pdu)
        if extra:
            self.note(more_pdus=extra, more_bytes=extra_bytes)
        return got

    def tls(self, maximum=None, minimum=None, ciphers=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if minimum is not None:
            ctx.minimum_version = minimum
        if maximum is not None:
            ctx.maximum_version = maximum
        if ciphers:
            ctx.set_ciphers(ciphers)
        try:
            self.sock.settimeout(10)
            self.sock = ctx.wrap_socket(self.sock)
        except (OSError, ssl.SSLError) as e:
            self.closed = True
            self.note(tls_error=str(e), ms=self.elapsed())
            return False
        cert = self.sock.getpeercert(binary_form=True)
        self.note(tls={"version": self.sock.version(), "cipher": self.sock.cipher()[0],
                       "cert_sha256": hashlib.sha256(cert).hexdigest()})
        return True

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def add(sid, group, target, log, **facts):
    entry = {"id": sid, "group": group, "target": target, "log": log}
    if facts:
        entry["facts"] = facts
    with OUT_LOCK:
        OUT.append(entry)
    return entry


def scenario(sid, group, target, fn, **facts):
    w = Wire(target)
    result = None
    try:
        result = fn(w)
    except Exception as e:  # a capture never stops the run: the failure is part of the record
        w.note(script_error=f"{type(e).__name__}: {e}")
        print(f"{sid}: {type(e).__name__}: {e}", file=sys.stderr)
    finally:
        w.close()
    if isinstance(result, dict):
        facts.update(result)
    return add(sid, group, target, w.log, **facts)


# ------------------------------------------------------------------------------ negotiation


def negotiation_requests():
    r = rdp.neg_req
    plain = [("no-neg-req", b"")]
    for value, name in [(0, "rdp"), (1, "ssl"), (2, "hybrid"), (3, "ssl-hybrid"), (4, "rdstls"),
                        (5, "ssl-rdstls"), (8, "hybrid-ex"), (0xA, "hybrid-hybridex"),
                        (0xB, "ssl-hybrid-hybridex"), (0xC, "rdstls-hybridex"), (0x10, "rdsaad"),
                        (0x1B, "0x1b"), (0x1F, "0x1f"), (0x80000001, "0x80000001"),
                        (0xFFFFFFFF, "0xffffffff")]:
        plain.append((f"req-{name}", r(value)))
    extra = [
        ("flags-restricted-admin", r(1, flags=1)),
        ("flags-redirected-auth", r(1, flags=2)),
        ("flags-correlation-absent", r(1, flags=8)),
        ("flags-correlation", r(1, flags=8) + rdp.correlation_info()),
        ("flags-3", r(1, flags=3)),
        ("flags-0x10", r(1, flags=0x10)),
        ("flags-0xff", r(1, flags=0xFF)),
        ("cookie", rdp.cookie("jsmith") + r(1)),
        ("cookie-no-neg", rdp.cookie("jsmith")),
        ("cookie-rdp", rdp.cookie("jsmith") + r(0)),
        ("cookie-empty", b"Cookie: mstshash=\r\n" + r(1)),
        ("cookie-long", rdp.cookie("u" * 200) + r(1)),
        ("routing-token", b"Cookie: msts=3640205228.15629.0000\r\n" + r(1)),
        ("routing-token-binary", b"\x03\x00\x00\x2a\x25\xe0\x00\x00" + r(1)),
        ("cookie-no-crlf", b"Cookie: mstshash=jsmith" + r(1)),
        ("cookie-lf-only", b"Cookie: mstshash=jsmith\n" + r(1)),
        ("text-not-cookie", b"Hello\r\n" + r(1)),
        ("unknown-bytes", b"\x7f\x7f\x7f" + r(1)),
        ("unknown-bytes-only", b"\x7f\x7f\x7f"),
        ("trailing-bytes", r(1) + b"\x00\x00\x00"),
        ("neg-length-7", r(1, length=7)),
        ("neg-length-9", r(1, length=9)),
        ("neg-type-2", r(1, typ=2)),
        ("neg-truncated", r(1)[:4]),
        ("neg-twice", r(0) + r(1)),
        ("neg-twice-reverse", r(1) + r(0)),
        ("correlation-only", rdp.correlation_info()),
        ("correlation-truncated", rdp.correlation_info()[:20]),
    ]
    return plain + extra


def negotiate(w, variable, **kw):
    w.send(rdp.connection_request(variable, **kw))
    cc = w.recv(5)
    w.drain(quiet=1.0, overall=2.5)
    if cc and len(cc) >= 11:
        return {"cc": rdp.parse_cc(cc)}
    return None


def capture_negotiation():
    for name, variable in negotiation_requests():
        scenario(f"neg-{name}", "negotiation", MAIN, lambda w: negotiate(w, variable))
    subset = [n for n in negotiation_requests()
              if n[0] in ("no-neg-req", "req-rdp", "req-ssl", "req-hybrid", "req-ssl-hybrid",
                          "req-ssl-hybrid-hybridex", "cookie", "cookie-no-neg", "req-0xffffffff")]
    for target in VARIANTS:
        for name, variable in subset:
            scenario(f"neg-{target}-{name}", "negotiation", target, lambda w: negotiate(w, variable))


# ------------------------------------------------------------------------------ malformed


def client_hello(only=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if only is not None:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = only
        ctx.maximum_version = only
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def malformed_cases():
    good = rdp.connection_request(rdp.neg_req(1))
    body = good[4:]
    cases = [
        ("tpkt-version-0", rdp.tpkt(body, version=0)),
        ("tpkt-version-2", rdp.tpkt(body, version=2)),
        ("tpkt-version-4", rdp.tpkt(body, version=4)),
        ("tpkt-reserved", good[:1] + b"\x55" + good[2:]),
        ("tpkt-length-0", rdp.tpkt(body, length=0)),
        ("tpkt-length-3", rdp.tpkt(body, length=3)),
        ("tpkt-length-4", rdp.tpkt(b"", length=4)),
        ("tpkt-length-5", rdp.tpkt(body[:1], length=5)),
        ("tpkt-length-6", rdp.tpkt(body[:2], length=6)),
        ("tpkt-length-7", rdp.tpkt(body[:3], length=7)),
        ("tpkt-length-10", rdp.tpkt(body[:6], length=10)),
        ("tpkt-length-11", rdp.tpkt(body[:7], length=11)),
        ("tpkt-length-short-of-data", rdp.tpkt(body, length=len(body))),
        ("tpkt-length-beyond-data", rdp.tpkt(body, length=len(body) + 40)),
        ("tpkt-length-32768", rdp.tpkt(body, length=32768)),
        ("tpkt-length-32769", rdp.tpkt(body, length=32769)),
        ("tpkt-length-65535", rdp.tpkt(body, length=65535)),
        ("http-get", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        ("crlf", b"\r\n\r\n"),
        ("tls-client-hello", client_hello()),
        ("zeros", bytes(64)),
        ("ff", b"\xff" * 64),
        ("x224-dt-first", rdp.tpkt(b"\x02\xf0\x80\x00")),
        ("x224-dr", rdp.tpkt(b"\x06\x80\x00\x00\x00\x00\x00")),
        ("x224-code-0x20", rdp.connection_request(code=0x20)),
        ("x224-code-e1", rdp.connection_request(rdp.neg_req(1), code=0xE1)),
        ("x224-li-small", rdp.connection_request(rdp.neg_req(1), li=6)),
        ("x224-li-large", rdp.connection_request(rdp.neg_req(1), li=40)),
        ("x224-li-255", rdp.connection_request(rdp.neg_req(1), li=255)),
        ("x224-li-0", rdp.connection_request(li=0)),
        ("x224-refs", rdp.connection_request(rdp.neg_req(1), dst=0x1111, src=0x2222)),
        ("x224-class", rdp.connection_request(rdp.neg_req(1), klass=0x42)),
        ("mcs-first", rdp.connect_initial(rdp.Client())),
        ("cr-huge", rdp.connection_request(b"Cookie: mstshash=" + b"A" * 210 + b"\r\n" + rdp.neg_req(1))),
        ("cr-and-hello", good + client_hello()),
    ]
    return cases


def capture_malformed():
    for name, data in malformed_cases():
        def go(w):
            w.send(data)
            w.drain(quiet=2.0, overall=4)
        scenario(f"bad-{name}", "malformed", MAIN, go)
    # A request delivered in pieces.
    def pieces(w):
        good = rdp.connection_request(rdp.cookie("jsmith") + rdp.neg_req(1))
        for i in range(0, len(good), 3):
            w.send(good[i:i + 3])
            time.sleep(0.2)
        w.drain(quiet=1.0, overall=3)
    scenario("bad-pieces", "malformed", MAIN, pieces)


# ------------------------------------------------------------------------------ TLS


def capture_tls():
    def selected(w, value=1):
        w.send(rdp.connection_request(rdp.neg_req(value)))
        w.recv(5)

    def run(sid, after, target=MAIN, value=1):
        def go(w):
            selected(w, value)
            after(w)
        scenario(sid, "tls", target, go)

    def plaintext(w):
        w.send(rdp.connect_initial(rdp.Client()))
        w.drain(quiet=2, overall=4)

    def garbage(w):
        w.send(b"\x00" * 16)
        w.drain(quiet=2, overall=4)

    def hello_after_rdp(w):
        w.send(client_hello())
        w.drain(quiet=2, overall=4)

    run("tls-plaintext-mcs", plaintext)
    run("tls-zeros", garbage)
    run("tls-default", lambda w: w.tls())
    run("tls-1.2-only", lambda w: w.tls(maximum=ssl.TLSVersion.TLSv1_2))
    # Versions the server refuses: the ClientHello is sent as raw bytes, so that the alert
    # and what follows it are recorded as they are.
    def refused_hello(version):
        def after(w):
            w.send(client_hello(version))
            w.drain(quiet=2, overall=4)
        return after

    run("tls-1.1-only", refused_hello(ssl.TLSVersion.TLSv1_1))
    run("tls-1.0-only", refused_hello(ssl.TLSVersion.TLSv1))
    run("tls-hello-after-rdp", hello_after_rdp, value=0)


# ------------------------------------------------------------------------------ connection


class Session:
    def __init__(self, w, client=None, protocols=1, variable=None):
        self.w = w
        self.client = client or rdp.Client()
        self.protocols = protocols
        self.variable = rdp.neg_req(protocols) if variable is None else variable
        self.std = None
        self.user = None
        self.io = 1003
        self.channels = []
        self.share_id = None
        self.blocks = None

    def open(self):
        """Connection request and, when selected, TLS."""
        w = self.w
        w.send(rdp.connection_request(self.variable))
        cc = w.recv(5)
        info = rdp.parse_cc(cc) if cc and len(cc) >= 11 else {}
        selected = info.get("neg", {}).get("value", 0) if info.get("neg", {}).get("type") == 2 else 0
        self.selected = selected
        self.client.server_selected_protocol = selected
        if selected == 1 and not w.tls():
            raise RuntimeError("TLS failed")
        return self

    def connect_initial(self):
        w = self.w
        w.send(rdp.connect_initial(self.client))
        response = w.recv(5)
        if response is None:
            raise RuntimeError("no connect response")
        self.blocks = rdp.parse_connect_response(response)
        self.io, self.channels = rdp.server_channels(self.blocks)
        sec = self.blocks.get(0x0C02)
        if sec and len(sec) > 16:
            self.std = rdp.StandardSecurity(sec)
        return self

    def domain(self, joins=None, exchange=True, erect=None):
        w = self.w
        w.send(erect or rdp.erect_domain())
        w.send(rdp.attach_user())
        confirm = w.recv(5)
        if confirm is None or confirm[7] != 0x2E:
            raise RuntimeError("no attach user confirm")
        self.user = struct.unpack(">H", confirm[9:11])[0] + 1001
        for channel in ([self.user, self.io] + self.channels if joins is None else joins(self)):
            w.send(rdp.channel_join(self.user, channel))
            if w.recv(5) is None:
                raise RuntimeError("no join confirm")
        if self.std and exchange:
            w.send(rdp.send_data_request(self.user, self.io, self.std.exchange_pdu()))
        return self

    def connect(self):
        return self.open().connect_initial().domain()

    def send_secured(self, flags, payload):
        if self.std:
            data = self.std.seal(flags, payload)
        else:
            data = struct.pack("<HH", flags, 0) + payload
        self.w.send(rdp.send_data_request(self.user, self.io, data))

    def send_share(self, pdu):
        if self.std:
            self.w.send(rdp.send_data_request(self.user, self.io, self.std.seal(0, pdu)))
        else:
            self.w.send(rdp.send_data_request(self.user, self.io, pdu))

    def plain(self, pdu, secured_header=False):
        """The payload of a server Send Data Indication, decrypted."""
        parsed = rdp.parse_send_data_indication(pdu)
        if not parsed:
            return None
        data = parsed[2]
        if self.std:
            flags, plain, ok = self.std.open(data)
            self.w.note(plain=plain.hex(), sec_flags=flags, mac_ok=ok)
            return plain
        return data[4:] if secured_header else data

    def client_info(self, **kw):
        kw.setdefault("user", USER)
        self.send_secured(0x0040, rdp.client_info(**kw))
        return self

    def licence(self):
        pdu = self.w.recv(5)
        if pdu is not None:
            self.plain(pdu, secured_header=True)
        return pdu

    def demand_active(self):
        pdu = self.w.recv(5)
        if pdu is None:
            raise RuntimeError("no demand active")
        plain = self.plain(pdu)
        self.share_id = struct.unpack("<I", plain[6:10])[0]
        return plain

    def activate(self, after_font=True, font_flags=3):
        caps = rdp.client_capabilities(self.client)
        self.send_share(rdp.confirm_active(self.user, self.share_id, caps))
        self.collect()
        self.send_share(rdp.synchronize(self.user, self.share_id))
        self.collect()
        self.send_share(rdp.control(self.user, self.share_id, 4))
        self.collect()
        self.send_share(rdp.control(self.user, self.share_id, 1))
        self.collect()
        self.send_share(rdp.font_list(self.user, self.share_id, font_flags))
        if after_font:
            self.collect(quiet=2.0, overall=8, keep=12)

    def collect(self, quiet=0.7, overall=3, keep=24):
        got = self.w.drain(quiet=quiet, overall=overall, keep=keep)
        if self.std:
            for n, pdu in enumerate(got):
                if pdu[0] == 3:
                    if n < keep:
                        self.plain(pdu)
                    else:
                        parsed = rdp.parse_send_data_indication(pdu)
                        if parsed:
                            self.std.open(parsed[2])
                else:
                    # fast path: decrypt to keep the key stream in step
                    head = 3 if pdu[1] & 0x80 else 2
                    if pdu[0] & 0x80:
                        self.std.decryptor.apply(pdu[head + 8:])
        return got


def capture_full():
    """Whole connections, TLS and Standard RDP Security."""
    for sid, protocols, client, info, target in [
        ("full-tls", 1, rdp.Client(), {"flags": rdp.INFO_NORMAL}, MAIN),
        ("full-tls-autologon-wrong", 1, rdp.Client(),
         {"flags": rdp.INFO_NORMAL | rdp.INFO_AUTOLOGON, "password": WRONG}, MAIN),
        ("full-rdp", 0, rdp.Client(), {"flags": rdp.INFO_NORMAL}, MAIN),
        ("full-rdp-autologon-wrong", 0, rdp.Client(),
         {"flags": rdp.INFO_NORMAL | rdp.INFO_AUTOLOGON, "password": WRONG}, MAIN),
        ("full-rdp-only-server", 0, rdp.Client(), {}, "xrdp-rdp"),
        ("full-sysv-ssl-request", 1, rdp.Client(), {}, "xrdp-sysv"),
    ]:
        def go(w):
            s = Session(w, client, protocols).connect()
            s.client_info(**info)
            s.licence()
            s.demand_active()
            s.activate()
            w.send(rdp.disconnect_provider_ultimatum(3))
            w.drain(quiet=1.5, overall=3)
            return {"user_channel": s.user, "share_id": s.share_id, "channels": s.channels,
                    "client_random": s.std.client_random.hex() if s.std else None,
                    "server_random": s.std.server_random.hex() if s.std else None,
                    "method": s.std.method if s.std else 0}
        scenario(sid, "full", target, go)

    # A Connection Request with no RDP_NEG_REQ at all: the server core block is shorter.
    def no_request(w):
        s = Session(w, rdp.Client(), 0, variable=b"").connect()
        s.client_info()
        s.licence()
        s.demand_active()
        s.activate()
        w.send(rdp.disconnect_provider_ultimatum(3))
        w.drain(quiet=1.5, overall=3)
        return {"server_random": s.std.server_random.hex() if s.std else None,
                "client_random": s.std.client_random.hex() if s.std else None}
    scenario("full-rdp-no-neg-request", "full", MAIN, no_request)


# ------------------------------------------------------------------------------ MCS


def mcs_variants():
    C = rdp.Client
    many = [f"ch{n:02d}" for n in range(40)]
    out = [
        ("default", C()),
        ("no-cs-net", C(channels=None)),
        ("cs-net-empty", C(channels=[])),
        ("one-channel", C(channels=["rdpdr"])),
        ("three-channels", C(channels=["rdpdr", "rdpsnd", "cliprdr"])),
        ("seven-channels", C(channels=["rdpdr", "rdpsnd", "cliprdr", "drdynvc", "rail", "xrdpvr", "other"])),
        ("channels-30", C(channels=many[:30])),
        ("channels-31", C(channels=many[:31])),
        ("channels-32", C(channels=many[:32])),
        ("channel-names-odd", C(channels=["", "exactly8", "ok"])),
        ("short-core", C(core_length="short")),
        ("version-rdp4", C(version=0x00080001)),
        ("version-10", C(version=0x0008000C)),
        ("h221-mcdn", C(h221=b"McDn")),
        ("h221-other", C(h221=b"XXXX")),
        ("methods-0", C(encryption_methods=0)),
        ("methods-40", C(encryption_methods=1)),
        ("methods-56", C(encryption_methods=8)),
        ("methods-128", C(encryption_methods=2)),
        ("methods-fips", C(encryption_methods=0x10)),
        ("methods-ext", C(encryption_methods=0, ext_encryption_methods=2)),
    ]
    base = C()
    out += [
        ("no-core", C(blocks=[base.security(), base.network()])),
        ("no-security", C(blocks=[base.core(), base.network()])),
        ("no-blocks", C(blocks=[])),
        ("block-unknown", C(blocks=[base.core(), rdp.block(0xC0FF, b"abcd"), base.security(), base.network()])),
        ("block-length-bad", C(blocks=[base.core(), b"\x02\xc0\xff\xff\x00"])),
        ("block-length-2", C(blocks=[base.core(), b"\x02\xc0\x02\x00" + base.security()])),
        ("blocks-reordered", C(blocks=[base.network(), base.security(), base.core()])),
    ]
    return out


def capture_mcs():
    for name, client in mcs_variants():
        for protocols, label in [(1, "tls"), (0, "rdp")]:
            def go(w):
                s = Session(w, client, protocols).open()
                w.send(rdp.connect_initial(client))
                w.drain(quiet=1.5, overall=3)
            scenario(f"mcs-{label}-{name}", "mcs", MAIN, go)
    # Server selected protocol echoed wrongly by the client.
    def mismatch(w):
        s = Session(w, rdp.Client(), 1).open()
        s.client.server_selected_protocol = 0
        w.send(rdp.connect_initial(s.client))
        w.drain(quiet=1.5, overall=3)
    scenario("mcs-selected-protocol-mismatch", "mcs", MAIN, mismatch)

    good = rdp.connect_initial(rdp.Client())
    gcc = rdp.conference_create_request(rdp.Client())
    inner = good[7:]
    broken = [
        ("ber-tag-response", rdp.connect_initial(rdp.Client(), tag=b"\x7f\x66")),
        ("ber-tag-garbage", rdp.tpkt(rdp.data_tpdu(b"\x30\x03\x02\x01\x00"))),
        ("ber-truncated", rdp.tpkt(rdp.data_tpdu(inner[:40]))),
        ("ber-length-long", rdp.tpkt(rdp.data_tpdu(inner[:2] + b"\x82\x7f\xff" + inner[5:]))),
        ("gcc-empty", rdp.connect_initial(rdp.Client(), gcc=b"")),
        ("gcc-garbage", rdp.connect_initial(rdp.Client(), gcc=bytes(range(64)))),
        ("gcc-short", rdp.connect_initial(rdp.Client(), gcc=gcc[:20])),
        ("data-empty", rdp.tpkt(rdp.data_tpdu(b""))),
        ("data-garbage", rdp.tpkt(rdp.data_tpdu(b"\xde\xad\xbe\xef"))),
        ("x224-li-3", rdp.tpkt(b"\x03\xf0\x80\x00" + inner)),
        ("x224-not-data", rdp.connection_request(rdp.neg_req(1))),
        ("tpkt-version-4", b"\x04" + good[1:]),
        ("trailing", rdp.tpkt(rdp.data_tpdu(inner + b"\x00\x00\x00\x00"))),
        ("erect-domain-first", rdp.erect_domain()),
        ("dpum-first", rdp.disconnect_provider_ultimatum()),
    ]
    for name, data in broken:
        for protocols, label in [(1, "tls"), (0, "rdp")]:
            def go(w):
                Session(w, rdp.Client(), protocols).open()
                w.send(data)
                w.drain(quiet=2, overall=4)
            scenario(f"mcs-{label}-bad-{name}", "mcs", MAIN, go)
    capture_connect_reading()


def capture_connect_reading():
    """Connect Initials that show which parts the server looks at, and how."""
    C = rdp.Client

    def with_blocks(make, **kw):
        c = C(server_selected_protocol=1, **kw)
        c.blocks = make(c)
        return c

    def extra(*blocks):
        return C(server_selected_protocol=1, extra_blocks=list(blocks))

    two = [(0, 0, 1023, 767, 1), (1024, 0, 2047, 767, 0)]
    mon, monex, raw = rdp.monitor_block, rdp.monitor_extension_block, rdp.block

    def padded(client, n):
        return rdp.conference_create_request(client) + bytes(n)

    plain = C(server_selected_protocol=1)
    cases = [
        ("params-empty", {"parameters": [b"\x30\x00"] * 3}),
        ("params-garbage", {"parameters": [b"\x30\x04abcd"] * 3}),
        ("params-short", {"parameters": [rdp.domain_parameters(34, 2)] * 3}),
        ("selectors-empty", {"selectors": (b"", b"")}),
        ("selectors-long", {"selectors": (b"a" * 200, b"b" * 130)}),
        ("upward-two-bytes", {"upward": b"\xff\xff"}),
        ("upward-empty", {"upward": b""}),
        ("userdata-15k", {"gcc": padded(plain, 14000)}),
        ("userdata-18k", {"gcc": padded(plain, 17000)}),
        ("ber-length-5", {"outer": lambda b: b"\x7f\x65\x85\x00" + struct.pack(">I", len(b)) + b}),
        ("ber-length-3", {"outer": lambda b: b"\x7f\x65\x83\x00" + struct.pack(">H", len(b)) + b}),
        ("net-twice", {"client": with_blocks(lambda c: [c.core(), c.security(), c.network(), c.network()])}),
        ("net-count-beyond", {"client": with_blocks(lambda c: [
            c.core(), c.security(), raw(0xC003, struct.pack("<I", 4) + b"rdpdr\0\0\0" + bytes(4))])}),
        ("net-short", {"client": with_blocks(lambda c: [c.core(), c.security(), raw(0xC003, b"\x01")])}),
        ("security-short", {"client": with_blocks(lambda c: [c.core(), raw(0xC002, b"\x01\x00"), c.network()])}),
        ("security-4-bytes", {"client": with_blocks(lambda c: [
            c.core(), raw(0xC002, b"\x03\x00\x00\x00"), c.network()])}),
        ("core-short", {"client": with_blocks(lambda c: [
            raw(0xC001, c.core()[4:80]), c.security(), c.network()])}),
        ("cluster-empty", {"client": with_blocks(lambda c: [
            c.core(), raw(0xC004, b""), c.security(), c.network()])}),
        ("message-channel-empty", {"client": extra(raw(0xC006, b""))}),
        ("monitor-flags-1", {"client": extra(mon(two, flags=1))}),
        ("monitor-count-20", {"client": extra(mon(two, count=20))}),
        ("monitor-count-16", {"client": extra(mon(two * 8))}),
        ("monitor-count-15", {"client": extra(mon(two * 7 + two[:1]))}),
        ("monitor-count-3-of-2", {"client": extra(mon(two, count=3))}),
        ("monitor-none", {"client": extra(mon([]))}),
        ("monitor-empty-block", {"client": extra(raw(0xC005, b""))}),
        ("monitor-too-small", {"client": extra(mon([(0, 0, 198, 599, 1)]))}),
        ("monitor-200x200", {"client": extra(mon([(0, 0, 199, 199, 1)]))}),
        ("monitor-ex-alone", {"client": extra(monex(1))}),
        ("monitor-ex-size-24", {"client": extra(mon(two), monex(2, size=24))}),
        ("monitor-ex-count-1", {"client": extra(mon(two), monex(1))}),
        ("monitor-ex-flags-1", {"client": extra(mon(two), monex(2, flags=1))}),
    ]
    for name, kw in cases:
        client = kw.pop("client", None) or plain

        def go(w):
            Session(w, client, 1).open()
            w.send(rdp.connect_initial(client, **kw))
            w.drain(quiet=1.5, overall=3)
        scenario(f"mcs-tls-read-{name}", "mcs", MAIN, go)
    # Under Standard RDP Security the blocks are read the same way.
    for name, client in [("monitor-flags-1", C(extra_blocks=[mon(two, flags=1)])),
                         ("net-twice", C(blocks=[C().core(), C().security(), C().network(), C().network()]))]:
        def go(w):
            Session(w, client, 0).open()
            w.send(rdp.connect_initial(client))
            w.drain(quiet=1.5, overall=3)
        scenario(f"mcs-rdp-read-{name}", "mcs", MAIN, go)


# ------------------------------------------------------------------------------ domain


def capture_domain():
    def run(sid, fn, protocols=1, client=None):
        def go(w):
            s = Session(w, client or rdp.Client(), protocols).open().connect_initial()
            return fn(w, s)
        scenario(sid, "domain", MAIN, go)

    def quiet(w):
        w.drain(quiet=1.2, overall=3)

    def attach_first(w, s):
        w.send(rdp.attach_user())
        quiet(w)

    def erect_only_then_join(w, s):
        w.send(rdp.erect_domain())
        w.send(rdp.channel_join(1007, 1003))
        quiet(w)

    def data_first(w, s):
        w.send(rdp.send_data_request(1007, 1003, b"\x40\x00\x00\x00" + rdp.client_info(user=USER)))
        quiet(w)

    def dpum_now(w, s):
        w.send(rdp.disconnect_provider_ultimatum())
        quiet(w)

    def odd_erect(w, s):
        w.send(rdp.tpkt(rdp.data_tpdu(b"\x04\x01\x00\x01\x00\x00")))
        w.send(rdp.attach_user())
        quiet(w)

    def odd_attach(w, s):
        w.send(rdp.erect_domain())
        w.send(rdp.tpkt(rdp.data_tpdu(b"\x28\x00")))
        quiet(w)

    def join_with(channels, initiator=None):
        def fn(w, s):
            w.send(rdp.erect_domain())
            w.send(rdp.attach_user())
            confirm = w.recv(5)
            s.user = struct.unpack(">H", confirm[9:11])[0] + 1001
            for channel in channels(s):
                w.send(rdp.channel_join(initiator or s.user, channel))
                w.recv(2)
            quiet(w)
            return {"user_channel": s.user}
        return fn

    def join_then_info(channels):
        def fn(w, s):
            s.domain(joins=channels, exchange=True)
            s.client_info()
            quiet(w)
        return fn

    for protocols, label in [(1, "tls"), (0, "rdp")]:
        run(f"dom-{label}-attach-first", attach_first, protocols)
        run(f"dom-{label}-join-before-attach", erect_only_then_join, protocols)
        run(f"dom-{label}-data-first", data_first, protocols)
        run(f"dom-{label}-dpum", dpum_now, protocols)
        run(f"dom-{label}-erect-trailing", odd_erect, protocols)
        run(f"dom-{label}-attach-trailing", odd_attach, protocols)
        run(f"dom-{label}-join-unknown", join_with(lambda s: [s.user, s.io, 1234, 4000] + s.channels), protocols)
        run(f"dom-{label}-join-twice", join_with(lambda s: [s.io, s.io, s.user, s.user]), protocols)
        run(f"dom-{label}-join-many", join_with(lambda s: [s.user, s.io] + s.channels + [1010, 1011]), protocols)
        run(f"dom-{label}-join-other-initiator", join_with(lambda s: [s.user, s.io], initiator=1020), protocols)
        run(f"dom-{label}-info-without-joins", join_then_info(lambda s: []), protocols)
        run(f"dom-{label}-info-one-join", join_then_info(lambda s: [s.io]), protocols)
        run(f"dom-{label}-info-extra-join", join_then_info(lambda s: [s.user, s.io] + s.channels + [1010]), protocols)
    run("dom-tls-no-channels", join_with(lambda s: [s.user, s.io]), 1, rdp.Client(channels=None))
    capture_erect_forms()


def capture_erect_forms():
    """Erect Domain Requests that are not the two integers in PER, and a zero EOT."""
    forms = [
        ("rdesktop", b"\x04\x00\x01\x00\x01"),
        ("odd-lengths", b"\x04\x05\x06\x07\x08"),
        ("zeros", b"\x04\x00\x00\x00\x00"),
        ("two-octet-values", b"\x04\x02\x00\x01\x02\x00\x01"),
        ("option-bit", b"\x06\x01\x00\x01\x00\xaa\xbb"),
        ("option-bit-short", b"\x06\x01\x00\x01\x00"),
        ("three-octets", b"\x04\x01\x00\x01"),
    ]
    for protocols, label in [(1, "tls"), (0, "rdp")]:
        for name, body in forms:
            def go(w):
                s = Session(w, rdp.Client(), protocols).open().connect_initial()
                w.send(rdp.tpkt(rdp.data_tpdu(body)))
                w.send(rdp.attach_user())
                w.drain(quiet=1.2, overall=3)
            scenario(f"dom-{label}-erect-{name}", "domain", MAIN, go)

        def whole(w):
            s = Session(w, rdp.Client(), protocols).open().connect_initial()
            s.domain(erect=rdp.tpkt(rdp.data_tpdu(b"\x04\x00\x01\x00\x01")))
            s.client_info(flags=rdp.INFO_NORMAL | rdp.INFO_AUTOLOGON, password=WRONG)
            s.licence()
            s.demand_active()
            s.activate()
            return {"server_random": s.std.server_random.hex() if s.std else None,
                    "client_random": s.std.client_random.hex() if s.std else None}
        scenario(f"dom-{label}-erect-rdesktop-logon", "domain", MAIN, whole)

        def eot_zero(w):
            Session(w, rdp.Client(), protocols).open().connect_initial()
            w.send(rdp.erect_domain())
            w.send(rdp.tpkt(b"\x02\xf0\x00\x28"))
            w.drain(quiet=1.2, overall=3)
        scenario(f"dom-{label}-eot-zero", "domain", MAIN, eot_zero)


def capture_short_data():
    """A Connect Initial without CS_CORE: how far xrdp carries on before it gives up."""
    for protocols, label in [(1, "tls"), (0, "rdp")]:
        def go(w):
            base = rdp.Client()
            client = rdp.Client(blocks=[base.security(), base.network()])
            s = Session(w, client, protocols).open().connect_initial()
            w.send(rdp.erect_domain())
            w.send(rdp.attach_user())
            confirm = w.recv(5)
            if confirm is None or confirm[7] != 0x2E:
                return w.drain(quiet=1.5, overall=3)
            s.user = struct.unpack(">H", confirm[9:11])[0] + 1001
            for channel in [s.user, s.io] + s.channels:
                w.send(rdp.channel_join(s.user, channel))
                w.recv(2)
            w.drain(quiet=1.5, overall=3)
        scenario(f"short-{label}-no-core", "short", MAIN, go)


# ------------------------------------------------------------------------------ security exchange


def capture_security():
    def run(sid, fn, client=None):
        def go(w):
            s = Session(w, client or rdp.Client(), 0).open().connect_initial().domain(exchange=False)
            fn(w, s)
            return {"server_random": s.std.server_random.hex() if s.std else None,
                    "client_random": s.std.client_random.hex() if s.std else None}
        scenario(sid, "security", MAIN, go)

    def send(w, s, data):
        w.send(rdp.send_data_request(s.user, s.io, data))

    def full(w, s):
        send(w, s, s.std.exchange_pdu())
        s.client_info()
        s.licence()
        s.demand_active()
        s.activate()

    def quiet(w):
        w.drain(quiet=1.5, overall=3)

    for name, methods in [("128", 0x1B), ("40", 1), ("56", 8), ("only-128", 2)]:
        run(f"sec-full-{name}", full, rdp.Client(encryption_methods=methods))

    def bad_length(w, s):
        e = s.std.encrypted_random[:32]
        send(w, s, struct.pack("<HHI", 1, 0, len(e)) + e)
        quiet(w)

    def bad_random(w, s):
        e = os.urandom(264)
        send(w, s, struct.pack("<HHI", 1, 0, len(e)) + e)
        s.client_info()
        quiet(w)

    def no_exchange(w, s):
        w.send(rdp.send_data_request(s.user, s.io, struct.pack("<HH", 0x40, 0) + rdp.client_info(user=USER)))
        quiet(w)

    def plain_info(w, s):
        send(w, s, s.std.exchange_pdu())
        send(w, s, struct.pack("<HH", 0x40, 0) + rdp.client_info(user=USER))
        quiet(w)

    def bad_mac(w, s):
        send(w, s, s.std.exchange_pdu())
        sealed = bytearray(s.std.seal(0x40, rdp.client_info(user=USER)))
        sealed[4] ^= 0xFF
        send(w, s, bytes(sealed))
        s.licence()
        quiet(w)

    def flags_variants(w, s):
        send(w, s, s.std.exchange_pdu(flags=0x0201))
        s.client_info()
        s.licence()
        quiet(w)

    run("sec-exchange-short", bad_length)
    run("sec-exchange-garbage", bad_random)
    run("sec-no-exchange", no_exchange)
    run("sec-info-unencrypted", plain_info)
    run("sec-info-bad-mac", bad_mac)
    run("sec-exchange-license-encrypt", flags_variants)


# ------------------------------------------------------------------------------ logon


def capture_logon():
    """Client Info variants: what the server does with each, and what sesman logs."""
    n, a = rdp.INFO_NORMAL, rdp.INFO_AUTOLOGON
    cases = [
        ("no-autologon", {"flags": n, "password": WRONG}),
        ("autologon-wrong", {"flags": n | a, "password": WRONG}),
        ("autologon-right", {"flags": n | a, "password": PASSWORD}),
        ("autologon-unknown-user", {"flags": n | a, "user": "administrator", "password": WRONG}),
        ("autologon-empty-password", {"flags": n | a, "password": ""}),
        ("autologon-empty-user", {"flags": n | a, "user": "", "password": WRONG}),
        ("autologon-domain", {"flags": n | a, "domain": "NWT", "password": WRONG}),
        ("autologon-domain-xvnc", {"flags": n | a, "domain": "Xvnc", "password": WRONG}),
        ("logon-notify", {"flags": n | a | rdp.INFO_LOGONNOTIFY | rdp.INFO_LOGONERRORS, "password": WRONG}),
        ("flags-zero", {"flags": 0}),
        ("flags-no-unicode", {"flags": 0x23}),
        ("flags-no-mouse", {"flags": 0x32}),
        ("flags-normal-plus", {"flags": n | 0x10000 | rdp.INFO_ENABLEWINDOWSKEY}),
        ("long-user", {"flags": n | a, "user": "u" * 300, "password": WRONG}),
        ("long-password", {"flags": n | a, "password": "p" * 600}),
        ("long-domain", {"flags": n, "domain": "d" * 300}),
        ("basic", {"flags": n, "extended": False}),
    ]
    for name, info in cases:
        def go(w):
            s = Session(w, rdp.Client(), 1).connect()
            s.client_info(**info)
            s.licence()
            s.demand_active()
            started = time.time()
            s.activate(after_font=False)
            w.drain(quiet=4.0, overall=15, keep=6)
            return {"started": started}
        scenario(f"logon-{name}", "logon", MAIN, go, started_at=time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime()))

    def info_only(name, payload):
        def go(w):
            s = Session(w, rdp.Client(), 1).connect()
            w.send(rdp.send_data_request(s.user, s.io, payload(s)))
            w.drain(quiet=1.5, overall=3)
        scenario(f"logon-{name}", "logon", MAIN, go)

    def raw_info(flags, fields=("", USER, WRONG, "", ""), term=b"\0\0", ext=b"", lens=None):
        raw = [f.encode("utf-16-le") for f in fields]
        counts = lens or [len(r) for r in raw]
        return struct.pack("<II5H", 0, flags, *counts) + b"".join(r + term for r in raw) + ext

    full = rdp.client_info()[len(rdp.client_info(extended=False)):]
    winkey = rdp.INFO_NORMAL | rdp.INFO_ENABLEWINDOWSKEY
    long_address = struct.pack("<HH", 2, 200) + bytes(200) + full[4 + 26:]
    shapes = [
        ("winkey-no-extended", raw_info(winkey)),
        ("winkey-extended", raw_info(winkey, ext=full)),
        ("winkey-cut-time-zone", raw_info(winkey, ext=full[:120])),
        ("winkey-long-address", raw_info(winkey, ext=long_address)),
        ("garbage-extended", raw_info(rdp.INFO_NORMAL, ext=b"\xff" * 7)),
        ("cut-extended", raw_info(rdp.INFO_NORMAL, ext=full[:60])),
        ("bad-terminator", raw_info(rdp.INFO_NORMAL, term=b"AA")),
        ("missing-terminator", raw_info(rdp.INFO_NORMAL)[:-2]),
        ("odd-length", raw_info(rdp.INFO_NORMAL, fields=("", "", "", "", ""), lens=[0, 3, 0, 0, 0],
                                ext=b"abcabcabcabc")),
        ("user-255", raw_info(rdp.INFO_NORMAL, fields=("", "u" * 255, "", "", ""))),
        ("user-256", raw_info(rdp.INFO_NORMAL, fields=("", "u" * 256, "", "", ""))),
        ("long-directory", raw_info(rdp.INFO_NORMAL, fields=("", "u", "", "", "d" * 300))),
        ("utf8-overflow", raw_info(rdp.INFO_NORMAL, fields=("", "\u20ac" * 200, "", "", ""))),
        ("surrogates", raw_info(rdp.INFO_NORMAL, fields=("", "a\U0001f600b", "p", "", ""))),
    ]
    for name, payload in shapes:
        for protocols, label in [(1, "tls"), (0, "rdp")]:
            if label == "rdp" and name not in ("winkey-no-extended", "winkey-extended", "bad-terminator"):
                continue

            def go(w):
                s = Session(w, rdp.Client(), protocols).connect()
                s.send_secured(0x0040, payload)
                w.drain(quiet=1.5, overall=3)
                return {"server_random": s.std.server_random.hex() if s.std else None,
                        "client_random": s.std.client_random.hex() if s.std else None}
            scenario(f"logon-{label}-info-{name}", "logon", MAIN, go)

    def wrong_length(w):
        s = Session(w, rdp.Client(), 1).connect()
        data = struct.pack("<HH", 0x40, 0) + rdp.client_info(user=USER, password=WRONG)
        head = b"\x64" + struct.pack(">HHB", s.user - 1001, s.io, 0x70)
        w.send(rdp.tpkt(rdp.data_tpdu(head + b"\x05" + data)))
        w.drain(quiet=1.5, overall=3)
    scenario("logon-send-data-wrong-length", "logon", MAIN, wrong_length)

    info_only("no-info-flag", lambda s: struct.pack("<HH", 0, 0) + rdp.client_info(user=USER))
    info_only("truncated", lambda s: struct.pack("<HH", 0x40, 0) + rdp.client_info(user=USER)[:20])
    info_only("header-only", lambda s: struct.pack("<HH", 0x40, 0))
    info_only("empty", lambda s: b"")


# ------------------------------------------------------------------------------ demand active


def demand_variants():
    C = rdp.Client
    want32 = {"high_color_depth": 24, "supported_color_depths": 0x000F, "early_capability_flags": 0x0003}
    two = [(0, 0, 1023, 767, 1), (1024, 0, 2047, 767, 0)]
    return [
        ("1024x768x16", C(), {}),
        ("800x600x16", C(width=800, height=600), {}),
        ("1920x1080x32", C(width=1920, height=1080, **want32), {}),
        ("3840x2160x32", C(width=3840, height=2160, **want32), {}),
        ("640x480x8", C(width=640, height=480, high_color_depth=8), {}),
        ("1280x1024x15", C(width=1280, height=1024, high_color_depth=15), {}),
        ("1280x1024x24", C(width=1280, height=1024, high_color_depth=24), {}),
        ("1366x768x32", C(width=1366, height=768, **want32), {}),
        ("odd-1001x601", C(width=1001, height=601), {}),
        ("monitor-layout", C(early_capability_flags=0x0041, extra_blocks=[rdp.monitor_block(two)]), {}),
        ("dynvc-gfx", C(width=1920, height=1080, channels=["rdpdr", "drdynvc", "cliprdr"],
                        **dict(want32, early_capability_flags=0x012F)), {}),
        ("monitors-no-layout-pdu", C(extra_blocks=[rdp.monitor_block(two)]), {}),
        ("monitors-ex", C(early_capability_flags=0x0041,
                          extra_blocks=[rdp.monitor_block(two), rdp.monitor_extension_block(2)]), {}),
        ("monitor-one", C(early_capability_flags=0x0041,
                          extra_blocks=[rdp.monitor_block([(0, 0, 1919, 1079, 1)])]), {}),
        ("monitors-above-left", C(early_capability_flags=0x0041, extra_blocks=[
            rdp.monitor_block([(0, 0, 1279, 1023, 1), (-800, -600, -1, -1, 0)])]), {}),
        ("monitors-no-primary", C(early_capability_flags=0x0041, extra_blocks=[
            rdp.monitor_block([(0, 0, 1023, 767, 0), (1024, 0, 2047, 767, 0)])]), {}),
        ("monitors-two-primaries", C(early_capability_flags=0x0041, extra_blocks=[
            rdp.monitor_block([(1024, 0, 2047, 767, 1), (0, 0, 1023, 767, 1)])]), {}),
        ("core-128-bytes", C(core_bytes=128), {}),
        ("core-130-bytes", C(core_bytes=130), {}),
        ("core-131-bytes", C(core_bytes=131), {}),
        ("core-137-bytes", C(core_bytes=137, high_color_depth=24), {}),
        ("core-138-bytes", C(core_bytes=138, high_color_depth=24), {}),
        ("high-color-0", C(high_color_depth=0), {}),
        ("size-0x0", C(width=0, height=0), {}),
        ("size-65535x65535", C(width=65535, height=65535), {}),
        ("size-8192x8192", C(width=8192, height=8192), {}),
        ("rail", C(), {"flags": rdp.INFO_NORMAL | rdp.INFO_RAIL}),
        ("compression", C(), {"flags": rdp.INFO_NORMAL | rdp.INFO_COMPRESSION | 0x0200}),
        ("no-channels", C(channels=None), {}),
        ("many-channels", C(channels=["rdpdr", "rdpsnd", "cliprdr", "drdynvc", "rail", "a", "b", "c"]), {}),
        ("bpp32-high-color-24", C(high_color_depth=24, supported_color_depths=0x0007, early_capability_flags=1), {}),
    ]


def capture_demand():
    for name, client, info in demand_variants():
        for protocols, label in [(1, "tls"), (0, "rdp")]:
            if label == "rdp" and name not in ("1024x768x16", "1920x1080x32", "no-channels", "monitor-layout"):
                continue

            def go(w):
                s = Session(w, client, protocols).connect()
                s.client_info(**info)
                s.licence()
                s.demand_active()
                w.drain(quiet=0.7, overall=2)
                return {"user_channel": s.user, "width": client.width, "height": client.height,
                        "server_random": s.std.server_random.hex() if s.std else None,
                        "client_random": s.std.client_random.hex() if s.std else None}
            scenario(f"caps-{label}-{name}", "demand", MAIN, go)


# ------------------------------------------------------------------------------ activation


def capture_activation():
    def run(sid, fn, protocols=1):
        def go(w):
            s = Session(w, rdp.Client(), protocols).connect()
            s.client_info()
            s.licence()
            s.demand_active()
            fn(w, s)
        scenario(sid, "activation", MAIN, go)

    def quiet(s, **kw):
        s.collect(**dict({"quiet": 1.2, "overall": 4}, **kw))

    def confirm(s, share_id=None, user=None):
        s.send_share(rdp.confirm_active(user or s.user, share_id or s.share_id,
                                        rdp.client_capabilities(s.client)))

    def steps(*names, font_flags=3):
        def fn(w, s):
            table = {
                "confirm": lambda: confirm(s),
                "sync": lambda: s.send_share(rdp.synchronize(s.user, s.share_id)),
                "cooperate": lambda: s.send_share(rdp.control(s.user, s.share_id, 4)),
                "request": lambda: s.send_share(rdp.control(s.user, s.share_id, 1)),
                "detach": lambda: s.send_share(rdp.control(s.user, s.share_id, 3)),
                "font": lambda: s.send_share(rdp.font_list(s.user, s.share_id, font_flags)),
            }
            for name in names:
                table[name]()
                quiet(s, quiet=0.8, overall=4, keep=8)
        return fn

    for protocols, label in [(1, "tls"), (0, "rdp")]:
        run(f"act-{label}-pipelined", lambda w, s: (
            confirm(s), s.send_share(rdp.synchronize(s.user, s.share_id)),
            s.send_share(rdp.control(s.user, s.share_id, 4)),
            s.send_share(rdp.control(s.user, s.share_id, 1)),
            s.send_share(rdp.font_list(s.user, s.share_id)), quiet(s, keep=12)), protocols)
    run("act-confirm-wrong-share-id", lambda w, s: (confirm(s, share_id=0x1234), quiet(s),
        s.send_share(rdp.control(s.user, s.share_id, 1)), quiet(s)))
    run("act-sync-before-confirm", steps("sync", "request"))
    run("act-request-without-cooperate", steps("confirm", "request"))
    run("act-cooperate-only", steps("confirm", "cooperate"))
    run("act-detach", steps("confirm", "detach"))
    run("act-font-first", steps("confirm", "font"))
    run("act-font-flags-2", steps("confirm", "font", font_flags=2))
    run("act-font-flags-1", steps("confirm", "font", font_flags=1))
    run("act-font-flags-0", steps("confirm", "font", font_flags=0))
    run("act-request-twice", steps("confirm", "request", "request"))

    def shutdown_before(w, s):
        s.send_share(rdp.shutdown_request(s.user, s.share_id))
        quiet(s)

    def shutdown_after(w, s):
        s.activate()
        s.send_share(rdp.shutdown_request(s.user, s.share_id))
        quiet(s)
        w.send(rdp.disconnect_provider_ultimatum(3))
        w.drain(quiet=2, overall=4)

    def dpum(reason):
        def fn(w, s):
            s.activate()
            w.send(rdp.disconnect_provider_ultimatum(reason))
            w.drain(quiet=2, overall=4)
        return fn

    def typing(w, s):
        s.activate()
        # "jsmith" TAB "Summer1" ENTER in scancodes of the US layout (press, release).
        text = [0x24, 0x1F, 0x32, 0x17, 0x14, 0x23, 0x0F, 0x1F, 0x16, 0x32, 0x32, 0x12, 0x13, 0x02, 0x1C]
        codes = []
        for code in text:
            codes += [(code, 0), (code, 0x8000)]
        s.send_share(rdp.input_scancodes(s.user, s.share_id, codes))
        quiet(s, quiet=4, overall=12, keep=4)

    def typing_fast(w, s):
        s.activate()
        for code in [0x24, 0x1F, 0x0F, 0x1E, 0x1C]:
            w.send(rdp.fastpath_scancodes([(code, 0), (code, 0x8000)]))
            time.sleep(0.05)
        quiet(s, quiet=4, overall=12, keep=4)

    def refresh(w, s):
        s.activate()
        s.send_share(rdp.share_data(s.user, s.share_id, 35, struct.pack("<BBBB", 0, 0, 0, 0)))  # suppress
        quiet(s, keep=4)
        s.send_share(rdp.share_data(s.user, s.share_id, 33, struct.pack("<BBBBHHHH", 1, 0, 0, 0, 0, 0, 63, 63)))
        quiet(s, keep=4)

    def unknown(w, s):
        s.activate()
        s.send_share(rdp.share_data(s.user, s.share_id, 99, b"abcd"))
        quiet(s, keep=4)
        w.send(rdp.send_data_request(s.user, 1004, b"\x04\x00\x00\x00\x03\x00\x00\x00abcd"))
        quiet(s, keep=4)

    def idle(w, s):
        s.activate()
        quiet(s, quiet=75, overall=90, keep=4)

    def demand_idle(w, s):
        quiet(s, quiet=75, overall=90, keep=4)

    run("act-shutdown-before-activation", shutdown_before)
    run("act-shutdown-after", shutdown_after)
    run("act-shutdown-after-rdp", shutdown_after, 0)
    for reason in (0, 1, 3, 4):
        run(f"act-client-dpum-{reason}", dpum(reason))
    run("act-typing", typing)
    run("act-typing-fastpath", typing_fast)
    run("act-refresh", refresh)
    run("act-unknown-pdu", unknown)
    run("act-idle-90s", idle)
    run("act-demand-idle-90s", demand_idle)
    capture_finalisation_variants()
    capture_odd_activation()


def capture_finalisation_variants():
    """The finalisation of clients with dynamic channels or bulk compression."""
    dynvc = ["rdpdr", "drdynvc", "cliprdr"]
    compression = rdp.INFO_NORMAL | rdp.INFO_COMPRESSION | 0x0200
    cases = [
        ("drdynvc", dynvc, rdp.INFO_NORMAL),
        ("drdynvc-upper", ["DRDYNVC"], rdp.INFO_NORMAL),
        ("drdynvc-twice", ["drdynvc", "drdynvc"], rdp.INFO_NORMAL),
        ("compression", None, compression),
        ("compression-drdynvc", dynvc, compression),
    ]
    for protocols, label in [(1, "tls"), (0, "rdp")]:
        for name, channels, flags in cases:
            def go(w):
                client = rdp.Client(channels=channels) if channels else rdp.Client()
                s = Session(w, client, protocols).connect()
                s.client_info(flags=flags)
                s.licence()
                s.demand_active()
                s.activate()
                return {"server_random": s.std.server_random.hex() if s.std else None,
                        "client_random": s.std.client_random.hex() if s.std else None}
            scenario(f"act-{label}-{name}", "activation", MAIN, go)

    def font_twice(w):
        s = Session(w, rdp.Client(channels=dynvc), 1).connect()
        s.client_info()
        s.licence()
        s.demand_active()
        s.activate()
        s.send_share(rdp.font_list(s.user, s.share_id))
        s.collect(quiet=2.0, overall=8, keep=12)
    scenario("act-tls-drdynvc-font-twice", "activation", MAIN, font_twice)


def capture_odd_activation():
    """PDUs after the Demand Active that a client would not send, before and after the
    finalisation."""
    def shutdown(s):
        return rdp.shutdown_request(s.user, s.share_id)

    def raw_share(s, body, kind=7):
        return rdp.share_control(kind, s.user, body)

    def data_header(s, uncompressed, pdu_type2, compressed_type, compressed_length, payload=b""):
        return raw_share(s, struct.pack("<IBBHBBH", s.share_id, 0, 1, uncompressed, pdu_type2,
                                        compressed_type, compressed_length) + payload)

    def channel_data(w, s, channel):
        w.send(rdp.send_data_request(s.user, channel, b"\x04\0\0\0\x03\0\0\0abcd"))

    def then_shutdown(send):
        def fn(w, s):
            send(w, s)
            s.collect(quiet=0.8, overall=3)
            s.send_share(shutdown(s))
        return fn

    def send_data(s, length, data):
        head = b"\x64" + struct.pack(">HHB", s.user - 1001, s.io, 0x70)
        return rdp.tpkt(rdp.data_tpdu(head + length + data))

    cases = [
        ("unassigned-channel", then_shutdown(lambda w, s: channel_data(w, s, 1100))),
        ("low-channel", then_shutdown(lambda w, s: channel_data(w, s, 1001))),
        ("compressed-type", then_shutdown(lambda w, s: s.send_share(
            data_header(s, 8, 31, 0x21, 8, b"\1\0\xea\3")))),
        ("compressed-longer", then_shutdown(lambda w, s: s.send_share(data_header(s, 8, 36, 0, 99)))),
        ("two-share-pdus", lambda w, s: s.send_share(shutdown(s) + shutdown(s))),
        ("share-length-short", lambda w, s: s.send_share(struct.pack("<HHH", 5, 0x17, s.user) + b"abcdefgh")),
        ("share-length-long", lambda w, s: s.send_share(struct.pack("<HHH", 500, 0x17, s.user) + b"abcdefgh")),
        ("data-header-cut", then_shutdown(lambda w, s: s.send_share(raw_share(s, b"abcd")))),
        ("control-cut", then_shutdown(lambda w, s: s.send_share(
            rdp.share_data(s.user, s.share_id, 20, b"\1\0")))),
        ("synchronize-empty", then_shutdown(lambda w, s: s.send_share(
            rdp.share_data(s.user, s.share_id, 31, b"")))),
        ("font-list-6-bytes", lambda w, s: s.send_share(
            rdp.share_data(s.user, s.share_id, 39, b"\0\0\0\0\3\0"))),
        ("font-list-flags-6", lambda w, s: s.send_share(rdp.font_list(s.user, s.share_id, 6))),
        ("confirm-cut", then_shutdown(lambda w, s: s.send_share(raw_share(s, b"abcd", kind=3)))),
        ("fast-path-unknown-code", then_shutdown(lambda w, s: w.send(b"\x04\x04\xe0\x00"))),
        ("fast-path-no-events", then_shutdown(lambda w, s: w.send(b"\x00\x04\x00\x00"))),
        ("fast-path-action-bits", then_shutdown(lambda w, s: w.send(b"\x05\x04\x00\x1e"))),
        ("fast-path-cut-event", then_shutdown(lambda w, s: w.send(b"\x08\x04\x00\x1e"))),
        ("eot-zero", lambda w, s: w.send(rdp.tpkt(
            b"\x02\xf0\x00" + rdp.send_data_request(s.user, s.io, shutdown(s))[7:]))),
        ("tpkt-version-4", lambda w, s: w.send(
            b"\x04" + rdp.send_data_request(s.user, s.io, shutdown(s))[1:])),
        ("send-data-wrong-length", lambda w, s: w.send(send_data(s, b"\x05", shutdown(s)))),
        ("short-user-data", then_shutdown(lambda w, s: w.send(rdp.send_data_request(s.user, s.io, b"ab")))),
    ]
    # Under Standard RDP Security the share PDUs are encrypted, so the cases that build the
    # record by hand are kept to TLS.
    standard = ("compressed-type", "data-header-cut", "fast-path-cut-event", "control-cut")
    for when, activated in (("before", False), ("after", True)):
        for name, fn in cases:
            for protocols, label in [(1, "tls"), (0, "rdp")]:
                if label == "rdp" and name not in standard:
                    continue

                def go(w):
                    s = Session(w, rdp.Client(), protocols).connect()
                    s.client_info()
                    s.licence()
                    s.demand_active()
                    if activated:
                        s.activate(after_font=False)
                        s.collect(quiet=1.0, overall=4)
                    fn(w, s)
                    s.collect(quiet=1.2, overall=4)
                    return {"server_random": s.std.server_random.hex() if s.std else None,
                            "client_random": s.std.client_random.hex() if s.std else None}
                scenario(f"odd-{label}-{when}-{name}", "activation", MAIN, go)


# ------------------------------------------------------------------------------ dynamic channels

DVC_CAPS_RESPONSE, DVC_CREATE_RESPONSE, DVC_CLOSE = 0x50, 0x10, 0x40
DYNVC = ["rdpdr", "drdynvc", "cliprdr"]


def server_secrets(s):
    return {"server_random": s.std.server_random.hex() if s.std else None,
            "client_random": s.std.client_random.hex() if s.std else None}


def send_channel(s, channel, data, flags=3, total=None, header=True):
    """Client data on a virtual channel, behind its CHANNEL_PDU_HEADER."""
    payload = struct.pack("<II", len(data) if total is None else total, flags) + data if header else data
    s.w.send(rdp.send_data_request(s.user, channel, s.std.seal(0, payload) if s.std else payload))


def caps_response(version, pad=0):
    return bytes([DVC_CAPS_RESPONSE, pad]) + struct.pack("<H", version)


def create_response(channel, status=0, width=1):
    fmt, cb = {1: ("<B", 0), 2: ("<H", 1), 4: ("<I", 2)}[width]
    return bytes([DVC_CREATE_RESPONSE | cb]) + struct.pack(fmt, channel) + struct.pack("<I", status)


def gfx_client(channels=DYNVC, depth=32):
    """A client that takes the graphics pipeline, at 32 bits or not."""
    flags = 0x0001 | 0x0100 | (0x0002 if depth == 32 else 0)
    return rdp.Client(channels=channels, early_capability_flags=flags, high_color_depth=24 if depth == 32 else 16,
                      supported_color_depths=0x000F if depth == 32 else 0x0007)


def capture_dynamic_channels():
    """What the server does with the client's messages on drdynvc after its capability request."""
    def run(sid, fn, protocols=1, client=None, info=None, before_font=None):
        def go(w):
            s = Session(w, client or rdp.Client(channels=DYNVC), protocols).connect()
            s.client_info(**(info or {}))
            s.licence()
            s.demand_active()
            if before_font:
                before_font(w, s)
                s.collect(quiet=1.2, overall=4)
            s.activate(after_font=False)
            s.collect(quiet=2.0, overall=8, keep=40)
            fn(w, s, s.channels[s.client.channels.index("drdynvc") if "drdynvc" in s.client.channels else 0])
            return server_secrets(s)
        scenario(sid, "activation", MAIN, go)

    def messages(*payloads, **kw):
        def fn(w, s, channel):
            for payload in payloads:
                if isinstance(payload, tuple):
                    send_channel(s, channel, *payload)
                else:
                    send_channel(s, channel, payload)
                s.collect(**dict({"quiet": 1.0, "overall": 4, "keep": 24}, **kw))
        return fn

    for version in (1, 2, 3, 4, 0):
        run(f"dvc-tls-caps-{version}", messages(caps_response(version)))
    run("dvc-tls-caps-pad", messages(caps_response(2, pad=7)))
    run("dvc-tls-caps-longer", messages(caps_response(2) + b"\0\0\0\0"))
    run("dvc-tls-caps-short", messages(b"\x50", b"\x50\x00", b"\x50\x00\x02", caps_response(2)))
    run("dvc-tls-caps-no-header", lambda w, s, c: (
        send_channel(s, c, caps_response(2), header=False), s.collect(quiet=1.0, overall=4),
        messages(caps_response(2))(w, s, c)))
    run("dvc-tls-caps-header-only", messages((b"",), caps_response(2)))
    run("dvc-tls-caps-split", messages((caps_response(2)[:2], 1, 4), (caps_response(2)[2:], 2, 4), caps_response(2)))
    run("dvc-tls-caps-first-only", messages((caps_response(2), 1), caps_response(2)))
    run("dvc-tls-caps-total-wrong", messages((caps_response(2), 3, 999)))
    run("dvc-tls-caps-flags-extra", messages((caps_response(2), 0x13)))
    run("dvc-tls-before-font", messages(caps_response(2)), before_font=lambda w, s: send_channel(
        s, s.channels[1], caps_response(2)))
    run("dvc-tls-create-ok", messages(caps_response(2), create_response(1)))
    run("dvc-tls-create-refused", messages(caps_response(2), create_response(1, 0xC0000001)))
    run("dvc-tls-create-twice", messages(caps_response(2), create_response(1), create_response(1)))
    run("dvc-tls-create-unknown", messages(caps_response(2), create_response(9), create_response(1)))
    run("dvc-tls-create-wide-id", messages(caps_response(2), create_response(1, width=2),
                                          create_response(1, width=4)))
    run("dvc-tls-create-cut", messages(caps_response(2), b"\x10\x01", b"\x10\x01\0\0", create_response(1)))
    run("dvc-tls-create-large-id", messages(caps_response(2), create_response(300, width=2)))
    run("dvc-tls-caps-twice", messages(caps_response(2), caps_response(3), create_response(2),
                                      create_response(1)))
    run("dvc-tls-reuse-after-refusal", messages(caps_response(2), create_response(1, 5), caps_response(2),
                                               create_response(1)))
    run("dvc-tls-reuse-after-close", messages(caps_response(2), create_response(1), bytes([DVC_CLOSE, 1]),
                                             caps_response(2), create_response(1)))
    run("dvc-tls-close-unknown", messages(bytes([DVC_CLOSE, 5]), caps_response(2)))
    run("dvc-tls-reopened-after-close", messages(caps_response(2), bytes([DVC_CLOSE, 1]), create_response(1)))
    run("dvc-tls-other-commands", messages(b"\x00\x01", b"\x60\x01", b"\x70", caps_response(2)))
    run("dvc-tls-upper-name", messages(caps_response(2), create_response(1)),
        client=rdp.Client(channels=["DRDYNVC"]))
    run("dvc-tls-second-channel-ignored", lambda w, s, c: (
        send_channel(s, s.channels[1], caps_response(2)), s.collect(quiet=1.0, overall=4),
        messages(caps_response(2))(w, s, c)), client=rdp.Client(channels=["drdynvc", "drdynvc"]))
    run("dvc-tls-other-channel", lambda w, s, c: (
        send_channel(s, s.channels[0], caps_response(2)), s.collect(quiet=1.0, overall=4)))
    for depth in (32, 16):
        run(f"dvc-tls-gfx-{depth}", messages(caps_response(2), create_response(1), create_response(2)),
            client=gfx_client(depth=depth))
    run("dvc-tls-gfx-32-refused", messages(caps_response(3), create_response(1, 1), create_response(2, 1),
                                          caps_response(2)), client=gfx_client(depth=32))
    for name, payloads in [
        ("caps-2", (caps_response(2),)),
        ("create-ok", (caps_response(2), create_response(1))),
        ("caps-1", (caps_response(1),)),
    ]:
        run(f"dvc-rdp-{name}", messages(*payloads), protocols=0)
    run("dvc-rdp-gfx-32", messages(caps_response(2), create_response(2)), protocols=0, client=gfx_client(depth=32))


# ------------------------------------------------------------------------------ before the Client Info


def info_data(s, flags=0x0040, **kw):
    """A Client Info PDU behind its security header, sealed under Standard RDP Security."""
    kw.setdefault("user", USER)
    kw.setdefault("password", WRONG)
    payload = rdp.client_info(**kw)
    if s.std:
        return s.std.seal(flags, payload)
    return struct.pack("<HH", flags, 0) + payload


def headered(s, payload, flags=0):
    """`payload` behind a security header, sealed under Standard RDP Security."""
    return s.std.seal(flags, payload) if s.std else struct.pack("<HH", flags, 0) + payload


def send_on(s, channel, data):
    s.w.send(rdp.send_data_request(s.user, channel, data))


def then_logon(s, channel=None, data=None):
    """The Client Info, and the licence and Demand Active PDUs if the server still talks."""
    if s.w.closed:
        return
    send_on(s, s.io if channel is None else channel, info_data(s) if data is None else data)
    s.collect(quiet=1.5, overall=5, keep=6)


SHARE_ID = 0x000103EA


def capture_before_client_info():
    """What the server takes between the channel joins and the Client Info PDU."""
    def run(sid, fn, protocols=1):
        def go(w):
            s = Session(w, rdp.Client(), protocols).connect()
            fn(w, s)
            return server_secrets(s)
        scenario(sid, "logon", MAIN, go)

    def settle(s, keep=24):
        s.collect(quiet=1.0, overall=4, keep=keep)

    def channel_bytes(s):
        return headered(s, b"\x04\0\0\0\x03\0\0\0abcd") if s.std else b"\x04\0\0\0\x03\0\0\0abcd"

    for protocols, label in [(1, "tls"), (0, "rdp")]:
        def case(name, fn):
            run(f"ci-{label}-{name}", fn, protocols)

        def on(channel_of):
            return lambda w, s: then_logon(s, channel=channel_of(s))

        case("on-static-channel", on(lambda s: s.channels[0]))
        case("on-low-channel", on(lambda s: 1001))
        case("on-channel-zero", on(lambda s: 0))
        case("on-user-channel", on(lambda s: s.user))

        def after(send):
            def fn(w, s):
                send(w, s)
                settle(s)
                then_logon(s)
            return fn

        case("after-channel-data", after(lambda w, s: send_on(s, s.channels[0], channel_bytes(s))))
        case("after-low-channel-data", after(lambda w, s: send_on(s, 1001, channel_bytes(s))))
        case("after-unassigned-channel-data", after(lambda w, s: send_on(s, 1100, channel_bytes(s))))
        case("after-fastpath", after(lambda w, s: w.send(rdp.fastpath_scancodes([(0x1E, 0), (0x1E, 0x8000)]))))

        def share(pdu_of):
            return after(lambda w, s: send_on(s, s.io, headered(s, pdu_of(s))))

        case("after-shutdown-request", share(lambda s: rdp.shutdown_request(s.user, SHARE_ID)))
        case("after-synchronize", share(lambda s: rdp.synchronize(s.user, SHARE_ID)))
        case("after-request-control", share(lambda s: rdp.control(s.user, SHARE_ID, 1)))
        case("after-cooperate", share(lambda s: rdp.control(s.user, SHARE_ID, 4)))
        case("after-two-share-pdus", share(lambda s: rdp.shutdown_request(s.user, SHARE_ID) * 2))
        case("after-share-on-channel-zero", after(lambda w, s: send_on(
            s, 0, headered(s, rdp.shutdown_request(s.user, SHARE_ID)))))
        case("after-confirm-active", share(lambda s: rdp.confirm_active(
            s.user, SHARE_ID, rdp.client_capabilities(s.client))))
        case("after-input", share(lambda s: rdp.input_scancodes(s.user, SHARE_ID, [(0x1E, 0), (0x1E, 0x8000)])))
        case("after-unknown-data", share(lambda s: rdp.share_data(s.user, SHARE_ID, 99, b"abcd")))
        case("after-font-list", share(lambda s: rdp.font_list(s.user, SHARE_ID)))
        case("share-header-short", after(lambda w, s: send_on(s, s.io, headered(s, b"\x04\0"))))
        case("share-length-long", after(lambda w, s: send_on(s, s.io, headered(s, b"\x00\x10\x17\0\xee\x03"))))
        case("after-dpum", lambda w, s: (w.send(rdp.disconnect_provider_ultimatum()), settle(s)))
        case("short", lambda w, s: (send_on(s, s.io, b"\x40\x00"), settle(s)))
        case("short-on-channel", lambda w, s: (send_on(s, s.channels[0], b"\x40\x00"), settle(s)))
        case("after-bad-info-fields", lambda w, s: (
            send_on(s, s.channels[0], info_data(s, flags=0x40, password="x" * 600)), settle(s)))
        case("short-info-on-channel", lambda w, s: (
            send_on(s, s.channels[0], headered(s, b"\0\0\0\0\x33\0\0\0", 0x40)), settle(s)))
        case("no-info-flag-on-channel", after(lambda w, s: send_on(s, s.channels[0], info_data(s, flags=0))))
        case("huge-before-info", lambda w, s: (w.send(b"\x03\x00\xff\xff" + b"A" * 100), settle(s)))

    # A TLS client that sets SEC_ENCRYPT, with the strings in the clear.
    run("ci-tls-encrypt-flag", lambda w, s: then_logon(s, data=struct.pack("<HH", 0x48, 0) + rdp.client_info(
        user=USER, password=WRONG)))
    run("ci-tls-encrypt-flag-on-channel", lambda w, s: then_logon(
        s, channel=s.channels[0], data=struct.pack("<HH", 0x48, 0) + rdp.client_info(user=USER, password=WRONG)))
    run("ci-tls-info-and-exchange", lambda w, s: then_logon(
        s, data=struct.pack("<HH", 0x41, 0) + rdp.client_info(user=USER, password=WRONG)))


def capture_exchange_under_tls():
    """A Security Exchange PDU where none belongs."""
    def run(sid, body):
        def go(w):
            s = Session(w, rdp.Client(), 1).connect()
            send_on(s, s.io, struct.pack("<HH", 1, 0) + body)
            s.collect(quiet=1.0, overall=4)
            then_logon(s)
            return server_secrets(s)
        scenario(sid, "logon", MAIN, go)

    run("ci-tls-exchange-72", struct.pack("<I", 72) + bytes(64))
    run("ci-tls-exchange-264", struct.pack("<I", 264) + bytes(256))
    run("ci-tls-exchange-40", struct.pack("<I", 40) + bytes(32))
    run("ci-tls-exchange-cut", struct.pack("<I", 72) + bytes(10))


def capture_repeated_client_info():
    """A second Client Info PDU."""
    def run(sid, protocols, activated):
        def go(w):
            s = Session(w, rdp.Client(), protocols).connect()
            s.client_info()
            s.licence()
            s.demand_active()
            if activated:
                s.activate(after_font=False)
                s.collect(quiet=2.0, overall=8, keep=12)
            send_on(s, s.io, info_data(s, password="Second1", user="second"))
            s.collect(quiet=2.0, overall=6, keep=6)
            if not w.closed:
                s.send_share(rdp.confirm_active(s.user, s.share_id, rdp.client_capabilities(s.client)))
                s.collect()
                s.send_share(rdp.synchronize(s.user, s.share_id))
                s.collect()
                s.send_share(rdp.control(s.user, s.share_id, 1))
                s.collect()
                s.send_share(rdp.font_list(s.user, s.share_id))
                s.collect(quiet=2.0, overall=8, keep=12)
            return server_secrets(s)
        scenario(sid, "activation", MAIN, go)

    for protocols, label in [(1, "tls"), (0, "rdp")]:
        run(f"act-{label}-info-again-early", protocols, False)
        run(f"act-{label}-info-again", protocols, True)

    def thrice(w):
        s = Session(w, rdp.Client(), 0).connect()
        s.client_info()
        s.licence()
        s.demand_active()
        for n in range(3):
            send_on(s, s.channels[0], info_data(s, password=f"Again{n}"))
            s.collect(quiet=1.5, overall=5, keep=6)
        return server_secrets(s)

    scenario("act-rdp-info-again-on-channel", "activation", MAIN, thrice)

    def channel_zero(w):
        s = Session(w, rdp.Client(), 1).connect()
        s.client_info()
        s.licence()
        s.demand_active()
        s.activate(after_font=False)
        s.collect(quiet=2.0, overall=8, keep=12)
        # A Shutdown Request on channel 0, on a channel below the I/O channel, on channel 0.
        for channel in (0, 1001, 0):
            send_on(s, channel, rdp.shutdown_request(s.user, s.share_id))
            s.collect(quiet=1.5, overall=5, keep=4)
        return server_secrets(s)

    scenario("act-tls-channel-zero", "activation", MAIN, channel_zero)


# ------------------------------------------------------------------------------ capability sets


def confirm_raw(user, share_id, sets, number=None, combined=None, source=b"MSTSC\x00"):
    """A Confirm Active whose counts need not be true."""
    body = b"".join(sets)
    count = len(sets) if number is None else number
    head = struct.pack("<IHHH", share_id, 0x03EA, len(source), len(body) + 4 if combined is None else combined)
    return rdp.share_control(3, user, head + source + struct.pack("<HH", count, 0) + body)


def capture_capability_reading():
    """Which General capability set the server goes by: the form of its update synchronize."""
    def run(sid, confirms, protocols=1):
        def go(w):
            s = Session(w, rdp.Client(), protocols).connect()
            s.client_info()
            s.licence()
            s.demand_active()
            for confirm in confirms(s):
                s.send_share(confirm)
                s.collect(quiet=0.6, overall=3)
            for send in (rdp.synchronize, lambda u, i: rdp.control(u, i, 4), lambda u, i: rdp.control(u, i, 1),
                         rdp.font_list):
                if w.closed:
                    break
                s.send_share(send(s.user, s.share_id))
                s.collect(quiet=0.6, overall=4, keep=12)
            return server_secrets(s)
        scenario(sid, "activation", MAIN, go)

    def sets_of(s, fast):
        return rdp.client_capabilities(s.client, fastpath_output=fast)

    def one(sets_fn, **kw):
        return lambda s: [confirm_raw(s.user, s.share_id, sets_fn(s), **kw)]

    def slow_general(s):
        return sets_of(s, False)[0]

    def fast_general(s):
        return sets_of(s, True)[0]

    def rest(s):
        return sets_of(s, True)[1:]

    cut = lambda kind, size: struct.pack("<HH", kind, size + 4) + bytes(size)
    run("caps-slow", one(lambda s: [slow_general(s)] + rest(s)))
    run("caps-slow-then-fast", lambda s: [confirm_raw(s.user, s.share_id, sets_of(s, False)),
                                          confirm_raw(s.user, s.share_id, sets_of(s, True))])
    run("caps-fast-then-slow", lambda s: [confirm_raw(s.user, s.share_id, sets_of(s, True)),
                                          confirm_raw(s.user, s.share_id, sets_of(s, False))])
    run("caps-general-dup", one(lambda s: [slow_general(s), fast_general(s)] + rest(s)))
    run("caps-general-dup-reverse", one(lambda s: [fast_general(s), slow_general(s)] + rest(s)))
    run("caps-combined-length-wrong", one(lambda s: sets_of(s, False), combined=9999))
    run("caps-combined-length-zero", one(lambda s: sets_of(s, False), combined=0))
    run("caps-count-low", one(lambda s: [rest(s)[0], slow_general(s)], number=1))
    run("caps-count-high", one(lambda s: sets_of(s, False), number=40))
    run("caps-none", one(lambda s: [], number=0))
    for kind, size, name in [(3, 6, "order"), (2, 8, "bitmap"), (8, 4, "pointer"), (13, 1, "input"),
                             (4, 20, "bitmap-cache"), (16, 40, "glyph"), (29, 0, "codecs"), (15, 2, "brush"),
                             (19, 8, "bitmap-cache-rev2"), (26, 2, "multifragment"), (27, 0, "large-pointer"),
                             (28, 4, "surface"), (30, 2, "frame-ack"), (17, 4, "offscreen"), (23, 2, "rail"),
                             (24, 4, "window"), (6, 0, "codec-id"), (1, 8, "general")]:
        run(f"caps-{name}-cut", one(lambda s: [cut(kind, size), slow_general(s)] + rest(s)))
    run("caps-unknown-empty", one(lambda s: [cut(99, 0), slow_general(s)] + rest(s)))
    run("caps-set-length-2", one(lambda s: [struct.pack("<HH", 14, 2), slow_general(s)] + rest(s)))
    run("caps-set-length-over", one(lambda s: [struct.pack("<HH", 14, 4000), slow_general(s)] + rest(s)))
    run("caps-slow-then-set-cut", one(lambda s: [slow_general(s), cut(3, 6)]))
    run("caps-rdp-count-low", one(lambda s: [rest(s)[0], slow_general(s)], number=1), protocols=0)
    run("caps-rdp-general-dup", one(lambda s: [slow_general(s), fast_general(s)] + rest(s)), protocols=0)


# ------------------------------------------------------------------------------ channel join forms


def capture_join_forms():
    """Channel Join Requests with more, or fewer, octets than the two integers."""
    def join_bytes(s, channel, choice=0x38, extra=b""):
        return rdp.tpkt(rdp.data_tpdu(bytes([choice]) + struct.pack(">HH", s.user - 1001, channel) + extra))

    for protocols, label in [(1, "tls"), (0, "rdp")]:
        for name, choice, extra in [("join-trailing", 0x38, b"\0"), ("join-option-short", 0x3A, b""),
                                    ("join-option", 0x3A, b"\0\0"), ("join-option-long", 0x3A, b"\0\0\0"),
                                    ("join-option-one", 0x3A, b"\0"), ("join-bit-1", 0x39, b"")]:
            def go(w):
                s = Session(w, rdp.Client(), protocols).open().connect_initial()
                w.send(rdp.erect_domain())
                w.send(rdp.attach_user())
                confirm = w.recv(5)
                s.user = struct.unpack(">H", confirm[9:11])[0] + 1001
                channels = [s.user, s.io] + s.channels
                w.send(join_bytes(s, channels[0], choice, extra))
                if w.recv(3) is not None:
                    for channel in channels[1:]:
                        w.send(rdp.channel_join(s.user, channel))
                        w.recv(3)
                    if s.std:
                        send_on(s, s.io, s.std.exchange_pdu())
                    s.client_info()
                    s.licence()
                w.drain(quiet=1.2, overall=3, keep=2)
                return server_secrets(s)
            scenario(f"dom-{label}-{name}", "domain", MAIN, go)


# ------------------------------------------------------------------------------ oversized packets


def capture_oversize():
    """Packets at and beyond the size the server takes, before and after the finalisation."""
    def run(sid, stage, data, protocols=1):
        def go(w):
            s = Session(w, rdp.Client(), protocols).connect()
            s.client_info()
            s.licence()
            s.demand_active()
            if stage == "after":
                s.activate(after_font=False)
                s.collect(quiet=2.0, overall=8, keep=12)
            w.send(data)
            s.collect(quiet=3.0, overall=6, keep=4)
            return server_secrets(s)
        scenario(sid, "activation", MAIN, go)

    for stage in ("before", "after"):
        run(f"huge-tls-{stage}-65535", stage, b"\x03\x00\xff\xff" + b"A" * 100)
        run(f"huge-tls-{stage}-32769", stage, b"\x03\x00\x80\x01" + b"A" * 100)
        run(f"huge-tls-{stage}-32768", stage, b"\x03\x00\x80\x00" + b"A" * 100)
    run("huge-rdp-before-65535", "before", b"\x03\x00\xff\xff" + b"A" * 100, protocols=0)
    run("huge-rdp-after-32769", "after", b"\x03\x00\x80\x01" + b"A" * 100, protocols=0)


# ------------------------------------------------------------------------------ the login window


def capture_escape():
    """The Escape key at the login window."""
    def run(sid, fn, protocols=1, info=None, activated=True):
        def go(w):
            s = Session(w, rdp.Client(), protocols).connect()
            s.client_info(**(info or {}))
            s.licence()
            s.demand_active()
            if activated:
                s.activate(after_font=False)
                s.collect(quiet=2.0, overall=8, keep=12)
            fn(w, s)
            return server_secrets(s)
        scenario(sid, "activation", MAIN, go)

    def fast(codes):
        def fn(w, s):
            w.send(rdp.fastpath_scancodes(codes))
            s.collect(quiet=3.0, overall=8, keep=4)
        return fn

    def slow(codes):
        def fn(w, s):
            s.send_share(rdp.input_scancodes(s.user, s.share_id, codes))
            s.collect(quiet=3.0, overall=8, keep=4)
        return fn

    escape = [(1, 0), (1, 0x8000)]
    run("key-esc-fast", fast(escape))
    run("key-esc-fast-press", fast(escape[:1]))
    run("key-esc-fast-release", fast(escape[1:]))
    run("key-esc-slow", slow(escape))
    run("key-esc-slow-press", slow(escape[:1]))
    run("key-esc-rdp", fast(escape), protocols=0)
    run("key-esc-rdp-slow", slow(escape), protocols=0)
    run("key-esc-before-activation", fast(escape), activated=False)
    run("key-esc-autologon-wrong", fast(escape), info={"flags": rdp.INFO_NORMAL | rdp.INFO_AUTOLOGON,
                                                      "password": WRONG})
    run("key-esc-twice-autologon-wrong", lambda w, s: (fast(escape)(w, s), None if w.closed else fast(escape)(w, s)),
        info={"flags": rdp.INFO_NORMAL | rdp.INFO_AUTOLOGON, "password": WRONG})

    def after_attempt(w, s):
        # "jsmith" TAB "x" ENTER, then Escape once the attempt has failed.
        codes = []
        for code in [0x24, 0x1F, 0x32, 0x17, 0x14, 0x23, 0x0F, 0x2D, 0x1C]:
            codes += [(code, 0), (code, 0x8000)]
        s.send_share(rdp.input_scancodes(s.user, s.share_id, codes))
        s.collect(quiet=6.0, overall=12, keep=4)
        fast(escape)(w, s)
        if not w.closed:
            fast(escape)(w, s)

    run("key-esc-after-attempt", after_attempt)
    run("key-esc-autologon-no-password", fast(escape),
        info={"flags": rdp.INFO_NORMAL | rdp.INFO_AUTOLOGON, "password": ""})

    def after_enter(w, s):
        fast([(0x1C, 0), (0x1C, 0x8000)])(w, s)
        if not w.closed:
            fast(escape)(w, s)

    run("key-esc-after-enter", after_enter)
    for code, name in [(0x0F, "tab"), (0x1C, "enter"), (0x39, "space")]:
        run(f"key-{name}-alone", fast([(code, 0), (code, 0x8000)]))


# ------------------------------------------------------------------------------ timeouts


def capture_timeouts():
    """How long the server waits at each step. Run side by side."""
    WAIT = 330

    def wait(sid, fn, target=MAIN):
        def go(w):
            fn(w)
            start = time.monotonic()
            while time.monotonic() - start < WAIT and not w.closed:
                w.recv(10)
            w.note(waited_ms=int((time.monotonic() - start) * 1000), closed=w.closed)
        return threading.Thread(target=scenario, args=(sid, "timeouts", target, go))

    def nothing(w):
        pass

    def partial(w):
        w.send(b"\x03\x00")

    def partial_body(w):
        w.send(rdp.connection_request(rdp.neg_req(1))[:9])

    def after_cc_ssl(w):
        w.send(rdp.connection_request(rdp.neg_req(1)))
        w.recv(5)

    def after_cc_rdp(w):
        w.send(rdp.connection_request(rdp.neg_req(0)))
        w.recv(5)

    def after_tls(w):
        Session(w).open()

    def after_connect(w):
        Session(w).open().connect_initial()

    def after_domain(w):
        Session(w).connect()

    def after_demand(w):
        s = Session(w).connect()
        s.client_info()
        s.licence()
        s.demand_active()

    threads = [wait(f"wait-{n}", f) for n, f in [
        ("nothing", nothing), ("partial-header", partial), ("partial-body", partial_body),
        ("after-cc-ssl", after_cc_ssl), ("after-cc-rdp", after_cc_rdp), ("after-tls", after_tls),
        ("after-connect", after_connect), ("after-domain", after_domain), ("after-demand", after_demand),
    ]]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


# ------------------------------------------------------------------------------ real clients


def read_exactly(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError
        out += chunk
    return out


def read_tpkt(sock):
    head = read_exactly(sock, 4)
    return head + read_exactly(sock, struct.unpack(">H", head[2:4])[0] - 4)


class Relay:
    """Sits between a real client and the server, ending TLS on both sides, and records."""

    # What is on a dynamic channel comes behind the first drawing: keep enough of the server.
    def __init__(self, target, port=PORT, keep_server=600):
        self.target = (target, port)
        self.log = []
        self.lock = threading.Lock()
        self.keep_server = keep_server
        self.server_chunks = 0
        self.more = [0, 0]
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.connections = 0
        d = tempfile.mkdtemp()
        self.cert, self.key = f"{d}/cert.pem", f"{d}/key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", self.key,
                        "-out", self.cert, "-days", "2", "-subj", "/CN=relay"],
                       check=True, capture_output=True)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def note(self, entry):
        with self.lock:
            self.log.append(entry)

    def serve(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            try:
                self.handle(client, self.connections)
            except (OSError, EOFError, ssl.SSLError) as e:
                self.note({"conn": self.connections, "relay_end": type(e).__name__, "detail": str(e)[:160]})
            finally:
                client.close()

    def handle(self, client, number):
        server = socket.create_connection(self.target, timeout=10)
        cr = read_tpkt(client)
        self.note({"conn": number, "c": cr.hex()})
        server.sendall(cr)
        cc = read_tpkt(server)
        self.note({"conn": number, "s": cc.hex()})
        client.sendall(cc)
        if len(cc) >= 19 and cc[11] == 2 and struct.unpack("<I", cc[15:19])[0] == 1:
            inward = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            inward.load_cert_chain(self.cert, self.key)
            client = inward.wrap_socket(client, server_side=True)
            outward = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            outward.check_hostname = False
            outward.verify_mode = ssl.CERT_NONE
            server = outward.wrap_socket(server)
            self.note({"conn": number, "tls": True})
        client.settimeout(None)
        server.settimeout(None)
        pair = {client: ("c", server), server: ("s", client)}
        alive = True
        while alive:
            ready = [s for s in pair if getattr(s, "pending", lambda: 0)()]
            if not ready:
                ready, _, _ = select.select(list(pair), [], [], 30)
                if not ready:
                    break
            for source in ready:
                direction, sink = pair[source]
                try:
                    data = source.recv(65536)
                except (OSError, ssl.SSLError):
                    data = b""
                if not data:
                    self.note({"conn": number, "eof": direction})
                    alive = False
                    break
                if direction == "s":
                    self.server_chunks += 1
                if direction == "s" and self.server_chunks > self.keep_server:
                    self.more[0] += 1
                    self.more[1] += len(data)
                else:
                    self.note({"conn": number, direction: data.hex()})
                sink.sendall(data)
        server.close()
        client.close()

    def stop(self):
        self.listener.close()
        if self.more[0]:
            self.log.append({"more_server_chunks": self.more[0], "more_bytes": self.more[1]})


def freerdp(address, args, seconds=12):
    home = tempfile.mkdtemp()
    status = os.path.join(home, "status")
    # The exit status is taken inside xvfb-run: a failure of its own clean-up (status 5)
    # would otherwise replace FreeRDP's.
    command = ["xvfb-run", "-a", "-s", "-screen 0 1280x1024x24",
               "sh", "-c", 'timeout "$0" xfreerdp3 "$@"; echo $? >"$STATUS"', str(seconds),
               f"/v:{address}", "/cert:ignore", "/log-level:INFO"] + args
    done = subprocess.run(command, capture_output=True, text=True, timeout=seconds + 30,
                          env=dict(os.environ, HOME=home, STATUS=status))
    try:
        with open(status) as f:
            code = int(f.read())
    except (OSError, ValueError):
        code = done.returncode
    lines = []
    for line in (done.stdout + done.stderr).splitlines():
        # Strip time, process and thread identifiers of wlog.
        if "] [" in line and line.startswith("["):
            line = line.split("] ", 1)[1] if "] " in line else line
        lines.append(line.rstrip())
    return {"args": args, "exit": code, "output": lines[:80]}


FREERDP_CASES = [
    ("tls-wrong", ["/sec:tls", "/u:jsmith", "/p:" + WRONG, "/w:1024", "/h:768", "/bpp:16"]),
    ("rdp-wrong", ["/sec:rdp", "/u:jsmith", "/p:" + WRONG, "/w:1024", "/h:768", "/bpp:16"]),
    ("tls-no-password", ["/sec:tls", "/u:jsmith", "/p:", "/w:800", "/h:600"]),
    ("default-security", ["/u:jsmith", "/p:" + WRONG]),
    ("nla", ["/sec:nla", "/u:jsmith", "/p:" + WRONG]),
    ("auth-only", ["/u:jsmith", "/p:" + WRONG, "+auth-only"]),
    ("auth-only-tls", ["/u:jsmith", "/p:" + WRONG, "+auth-only", "/sec:tls"]),
    ("clipboard-drive", ["/sec:tls", "/u:jsmith", "/p:" + WRONG, "+clipboard", "/sound", "/drive:x,/tmp",
                         "/w:1920", "/h:1080", "/bpp:32"]),
]


def capture_freerdp(target, port=PORT, relay=True):
    for name, args in FREERDP_CASES:
        if relay:
            r = Relay(target, port)
            try:
                result = freerdp(f"127.0.0.1:{r.port}", args)
            finally:
                time.sleep(0.5)
                r.stop()
            add(f"freerdp-{name}", "freerdp", target, r.log, freerdp=result, connections=r.connections)
        else:
            result = freerdp(f"{target}:{port}", args)
            add(f"freerdp-{name}", "freerdp", target, [], freerdp=result)


def rdesktop(address, args, seconds=12):
    """rdesktop under Xvfb, accepting the server's certificate. It stays at the login window
    until the time is up."""
    home = tempfile.mkdtemp()
    status = os.path.join(home, "status")
    command = ["xvfb-run", "-a", "-s", "-screen 0 1280x1024x24",
               "sh", "-c", 'echo yes | timeout "$0" rdesktop "$@"; echo $? >"$STATUS"', str(seconds),
               "-g", "1024x768"] + args + [address]
    done = subprocess.run(command, capture_output=True, text=True, timeout=seconds + 30,
                          env=dict(os.environ, HOME=home, STATUS=status))
    try:
        with open(status) as f:
            code = int(f.read())
    except (OSError, ValueError):
        code = done.returncode
    lines = [line.rstrip() for line in (done.stdout + done.stderr).splitlines()]
    return {"args": args, "exit": code, "output": lines[:80]}


def capture_rdesktop(target, port=PORT, relay=True):
    args = ["-u", USER, "-p", WRONG]
    name = "tls-wrong"
    if relay:
        r = Relay(target, port)
        try:
            result = rdesktop(f"127.0.0.1:{r.port}", args)
        finally:
            time.sleep(0.5)
            r.stop()
        add(f"rdesktop-{name}", "rdesktop", target, r.log, rdesktop=result, connections=r.connections)
    else:
        result = rdesktop(f"{target}:{port}", args)
        add(f"rdesktop-{name}", "rdesktop", target, [], rdesktop=result)


def capture_nmap(targets, port=PORT):
    for target in targets:
        for name, args in [
            ("scripts", ["--script", "rdp-enum-encryption,rdp-ntlm-info"]),
            ("version", ["-sV", "--version-intensity", "7"]),
        ]:
            command = ["nmap", "-sT", "-Pn", "-n", "-p", str(port)] + args + [target]
            if port != PORT and name == "scripts":
                command = ["nmap", "-sT", "-Pn", "-n", "-p", str(port), "--script",
                           "+rdp-enum-encryption,+rdp-ntlm-info", target]
            done = subprocess.run(command, capture_output=True, text=True, timeout=600)
            add(f"nmap-{name}-{target}", "nmap", target, [], command=command,
                output=done.stdout.splitlines())


GROUPS = {
    "negotiation": capture_negotiation,
    "malformed": capture_malformed,
    "tls": capture_tls,
    "full": capture_full,
    "mcs": capture_mcs,
    "domain": capture_domain,
    "short": capture_short_data,
    "security": capture_security,
    "logon": capture_logon,
    "demand": capture_demand,
    "activation": capture_activation,
    "dynvc": capture_dynamic_channels,
    "early": capture_before_client_info,
    "exchange": capture_exchange_under_tls,
    "again": capture_repeated_client_info,
    "caps": capture_capability_reading,
    "joins": capture_join_forms,
    "oversize": capture_oversize,
    "escape": capture_escape,
    "timeouts": capture_timeouts,
    "freerdp": lambda: capture_freerdp(MAIN),
    "rdesktop": lambda: capture_rdesktop(MAIN),
    "nmap": lambda: capture_nmap([MAIN] + VARIANTS),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--target", default="")
    args = ap.parse_args()
    if args.target:
        host, port = args.target.rsplit(":", 1)
        capture_nmap([host], int(port))
        capture_freerdp(host, int(port))
        capture_rdesktop(host, int(port))
    else:
        for name in (args.only.split(",") if args.only else GROUPS):
            started = time.monotonic()
            GROUPS[name]()
            print(f"{name}: {time.monotonic() - started:.0f} s, {len(OUT)} scenarios so far", file=sys.stderr)
            save(args.out)
    save(args.out)


def save(path):
    with open(path, "w") as f:
        json.dump({"captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "scenarios": OUT}, f, indent=1)


if __name__ == "__main__":
    main()
