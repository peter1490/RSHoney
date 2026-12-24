#!/usr/bin/env python3
"""Asks an SMB server how its NTLM and SPNEGO acceptor behaves.

usage: acceptor_probe.py HOST PORT OUT.json

`acceptor.json` was recorded with it on 2026-12-24 from the lab reference `samba-4.22.11`
(lab/refs/samba-4.22.11: Samba smbd, Debian package 2:4.22.11+dfsg-0+deb13u1), run in a
container with Python 3 and impacket 0.12.0 on the reference's network. Lab use only: the
account is the reference's published one.

Every case is one connection (SMB 2.1) with account jsmith of the lab. A case records the
security tokens sent and answered with each SESSION_SETUP status, and for the logons that
succeed with signing the status of a signed TREE_CONNECT.
"""
import hashlib
import hmac
import json
import os
import socket
import struct
import sys

from impacket import ntlm

HOST, PORT, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
USER, PASSWORD = "jsmith", "Northwind2026!"
MORE = 0xC0000016

SPNEGO = bytes.fromhex("06062b0601050502")
KRB5 = bytes.fromhex("06092a864886f712010202")
MSKRB5 = bytes.fromhex("06092a864882f712010202")
NTLMSSP = bytes.fromhex("060a2b06010401823702020a")


def der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def init(mechs, token=None):
    body = der(0xA0, der(0x30, b"".join(mechs)))
    if token is not None:
        body += der(0xA2, der(0x04, token))
    return der(0x60, SPNEGO + der(0xA0, der(0x30, body)))


def resp(token, mic=None):
    body = der(0xA2, der(0x04, token))
    if mic is not None:
        body += der(0xA3, der(0x04, mic))
    return der(0xA1, der(0x30, body))


def response_token(blob):
    """The NTLMSSP message inside a SPNEGO answer (or the answer itself)."""
    at = blob.find(b"NTLMSSP\0")
    return blob[at:] if at >= 0 else b""


class Conn:
    def __init__(self):
        self.sock = socket.create_connection((HOST, PORT), timeout=10)
        self.mid, self.sid, self.steps = 0, 0, []
        body = struct.pack("<HHHHI16sQ", 36, 2, 1, 0, 0x7F, os.urandom(16), 0)
        body += struct.pack("<HH", 0x0202, 0x0210)
        assert self.call(0, body)[0] == 0

    def call(self, command, body, tree=0, key=None):
        flags = 8 if key else 0
        head = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, 0, command, 31, flags, 0,
                           self.mid, 0xFEFF, tree, self.sid, b"\0" * 16)
        self.mid += 1
        msg = head + body
        if key:
            sig = hmac.new(key, msg, hashlib.sha256).digest()[:16]
            msg = msg[:48] + sig + msg[64:]
        self.sock.sendall(struct.pack(">I", len(msg)) + msg)
        raw = b""
        while len(raw) < 4 or len(raw) < 4 + int.from_bytes(raw[1:4], "big"):
            chunk = self.sock.recv(65536)
            if not chunk:
                return None, b""
            raw += chunk
        m = raw[4:]
        return struct.unpack_from("<I", m, 8)[0], m

    def setup(self, token, note="", sent=None):
        body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token
        status, m = self.call(1, body)
        blob = b""
        if status in (0, MORE):
            self.sid = struct.unpack_from("<Q", m, 40)[0]
            off, ln = struct.unpack_from("<HH", m, 68)
            blob = m[off:off + ln]
        self.steps.append({"note": note, "sent": token.hex(), **(sent or {}),
                           "status": None if status is None else "0x%08X" % status,
                           "answer": blob.hex()})
        return status, blob

    def tree(self, key):
        path = "\\\\fs01\\public".encode("utf-16-le")
        status, _ = self.call(3, struct.pack("<HHHH", 9, 0, 72, len(path)) + path, key=key)
        self.steps.append({"note": "tree_connect signed=%s" % bool(key),
                           "status": None if status is None else "0x%08X" % status})
        return status


FLAGS = (ntlm.NTLMSSP_NEGOTIATE_UNICODE | ntlm.NTLMSSP_REQUEST_TARGET
         | ntlm.NTLMSSP_NEGOTIATE_SIGN | ntlm.NTLMSSP_NEGOTIATE_NTLM
         | ntlm.NTLMSSP_NEGOTIATE_ALWAYS_SIGN
         | ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
         | ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO | ntlm.NTLMSSP_NEGOTIATE_128
         | ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH | ntlm.NTLMSSP_NEGOTIATE_56)


def type1():
    return b"NTLMSSP\0" + struct.pack("<IIQQ", 1, FLAGS, 0, 0)


def type3(challenge, sent_domain, key_domain, password=PASSWORD, user=USER, key_exch=True):
    """AUTHENTICATE with a 64-byte header, and the session key it establishes."""
    flags = struct.unpack_from("<I", challenge, 20)[0]
    server = challenge[24:32]
    ln, _, off = struct.unpack_from("<HHI", challenge, 40)
    info = challenge[off:off + ln]
    # The server's timestamp, as a client with MsvAvTimestamp does.
    time, at = b"\0" * 8, 0
    while at + 4 <= len(info):
        av, n = struct.unpack_from("<HH", info, at)
        if av == 7:
            time = info[at + 4:at + 12]
        at += 4 + n
    temp = b"\x01\x01" + b"\0" * 6 + time + b"\xaa" * 8 + b"\0" * 4 + info + b"\0" * 4
    key = ntlm.NTOWFv2(user, password, key_domain)
    proof = hmac.new(key, server + temp, hashlib.md5).digest()
    base = hmac.new(key, proof, hashlib.md5).digest()
    exported, sealed = base, b""
    if key_exch and flags & ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH:
        exported = b"\x55" * 16
        sealed = ntlm.generateEncryptedSessionKey(base, exported)
    if not key_exch:
        flags &= ~ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH
    fields = [b"\0" * 24, proof + temp, sent_domain.encode("utf-16-le"),
              user.encode("utf-16-le"), "PROBE".encode("utf-16-le"), sealed]
    head, payload, pos = b"NTLMSSP\0" + struct.pack("<I", 3), b"", 64
    for f in fields:
        head += struct.pack("<HHI", len(f), len(f), pos)
        payload += f
        pos += len(f)
    head += struct.pack("<I", flags)
    return head + payload, exported


def params(sent, key_domain, password=PASSWORD, user=USER, key_exch=True):
    """What the AUTHENTICATE was computed from: the response depends on the challenge."""
    return {"params": {"sent_domain": sent, "key_domain": key_domain, "password": password,
                       "user": user, "key_exch": key_exch}}


def logon(c, sent, key_domain, sign=True, **kw):
    status, blob = c.setup(type1(), "negotiate")
    assert status == MORE
    message, key = type3(blob, sent, key_domain, **kw)
    status, _ = c.setup(message, "authenticate", params(sent, key_domain, **kw))
    if status == 0 and sign:
        c.tree(key)
    return status


CASES = []


def case(name):
    def add(fn):
        CASES.append((name, fn))
        return fn
    return add


for name, sent, key_domain in [
        ("domain_exact", "NORTHWIND", "NORTHWIND"),
        ("domain_as_sent_mixed", "NorthWind", "NorthWind"),
        ("domain_upper_of_sent", "NorthWind", "NORTHWIND"),
        ("domain_lower_of_sent", "NorthWind", "northwind"),
        ("domain_key_empty", "NorthWind", ""),
        ("domain_key_netbios_sent_empty", "", "NORTHWIND"),
        ("domain_both_empty", "", ""),
        ("domain_foreign", "OTHER", "OTHER"),
        ("domain_key_netbios_sent_foreign", "OTHER", "NORTHWIND"),
        ("domain_dns_name", "northwind-trading.example", "northwind-trading.example")]:
    def run(c, sent=sent, key_domain=key_domain):
        logon(c, sent, key_domain)
    CASES.append((name, run))


@case("wrong_password")
def wrong_password(c):
    logon(c, "NORTHWIND", "NORTHWIND", password="wrong")


@case("unknown_user")
def unknown_user(c):
    logon(c, "NORTHWIND", "NORTHWIND", user="nosuch")


@case("no_key_exchange_in_authenticate")
def no_key_exch(c):
    logon(c, "NORTHWIND", "NORTHWIND", key_exch=False)


def spnego_logon(c, first, password=PASSWORD, note="init"):
    """Continues after a first SPNEGO answer: NEGOTIATE if none was accepted yet."""
    status, blob = c.setup(first, note)
    if status != MORE:
        return
    challenge = response_token(blob)
    if not challenge:
        status, blob = c.setup(resp(type1()), "negotiate")
        if status != MORE:
            return
        challenge = response_token(blob)
    message, key = type3(challenge, "NORTHWIND", "NORTHWIND", password=password)
    status, _ = c.setup(resp(message), "authenticate",
                        params("NORTHWIND", "NORTHWIND", password=password))
    if status == 0:
        c.tree(key)


@case("spnego_ntlm_only")
def spnego_ntlm(c):
    spnego_logon(c, init([NTLMSSP], type1()))


@case("spnego_ntlm_wrong_password")
def spnego_wrong(c):
    spnego_logon(c, init([NTLMSSP], type1()), password="wrong")


@case("spnego_ntlm_no_optimistic_token")
def spnego_no_token(c):
    spnego_logon(c, init([NTLMSSP]))


@case("spnego_kerberos_first_no_token")
def krb_first(c):
    spnego_logon(c, init([KRB5, NTLMSSP]))


@case("spnego_kerberos_first_junk_token")
def krb_junk(c):
    spnego_logon(c, init([KRB5, NTLMSSP], bytes.fromhex("600b06092a864886f712010202")))


@case("spnego_mskerberos_first_junk_token")
def mskrb_junk(c):
    spnego_logon(c, init([MSKRB5, KRB5, NTLMSSP], bytes.fromhex("600b06092a864882f712010202")))


@case("spnego_kerberos_only")
def krb_only(c):
    c.setup(init([KRB5], bytes.fromhex("600b06092a864886f712010202")), "init")


@case("spnego_unknown_mech_only")
def unknown_mech(c):
    c.setup(init([bytes.fromhex("06062b0601050505")], b"junk"), "init")


def main():
    out = []
    for name, fn in CASES:
        c = Conn()
        try:
            fn(c)
        except Exception as e:
            print("%s: %r" % (name, e), file=sys.stderr)
        out.append({"case": name, "steps": c.steps})
        c.sock.close()
    with open(OUT, "w") as f:
        json.dump({"cases": out}, f, indent=1)
    for c in out:
        print(c["case"], [s["status"] for s in c["steps"]])


main()
