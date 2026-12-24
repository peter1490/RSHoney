#!/usr/bin/env python3
"""SASL NTLM and GSS-SPNEGO binds in the variants an intruder's tools use, and a search after
each, against one server. Run in the "tools" image (run.sh probes).

usage: ntlm_probe.py HOST OUT.json

OUT.json maps a variant to the list of [bytes received as hex, how the wait ended] of its
steps: the challenge, the answer to the AUTHENTICATE, the answer to the search (at most its
first 300 bytes). Keys starting "ntlm/" bind as mlopez with no channel binding and search the
root DSE; keys starting "ntlmtls/" add channel bindings and account states and search the
domain's head.
"""
import hashlib
import json
import socket
import ssl
import struct
import sys

from impacket import ntlm
from impacket.spnego import SPNEGO_NegTokenInit, SPNEGO_NegTokenResp, TypesMech

USER, PASSWORD, DOMAIN = "mlopez", "Welcome123", "NORTHWIND"
BASE = b"DC=northwind-trading,DC=example"
SIGN, SEAL = ntlm.NTLMSSP_NEGOTIATE_SIGN, ntlm.NTLMSSP_NEGOTIATE_SEAL
ALWAYS = ntlm.NTLMSSP_NEGOTIATE_ALWAYS_SIGN
HOST = None
out = {}


def tlv(tag, value):
    n = len(value)
    if n < 128:
        return bytes([tag, n]) + value
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(b)]) + b + value


def message(mid, op):
    return tlv(0x30, tlv(2, bytes([mid])) + op)


def bind(mid, mechanism, credentials):
    sasl = tlv(0xA3, tlv(4, mechanism) + tlv(4, credentials))
    return message(mid, tlv(0x60, tlv(2, b"\x03") + tlv(4, b"") + sasl))


def search(base, attribute):
    return message(3, tlv(0x63, tlv(4, base) + tlv(0x0A, b"\x00") + tlv(0x0A, b"\x00")
                          + tlv(2, b"\x00") + tlv(2, b"\x00") + tlv(1, b"\x00")
                          + tlv(0x87, b"objectClass") + tlv(0x30, tlv(4, attribute))))


def whole(b):
    if b[1] < 128:
        return len(b) >= 2 + b[1]
    n = b[1] & 0x7F
    return len(b) >= 2 + n + int.from_bytes(b[2:2 + n], "big")


def read(s):
    s.settimeout(3)
    buf = b""
    try:
        while True:
            d = s.recv(65535)
            if not d:
                return buf, "closed"
            buf += d
            if len(buf) > 2 and whole(buf):
                return buf, "ok"
    except (socket.timeout, ConnectionError, ssl.SSLError) as e:
        return buf, type(e).__name__


def connect(tls):
    s = socket.create_connection((HOST, 636 if tls else 389), timeout=5)
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        s = context.wrap_socket(s)
    return s


def channel_binding(s):
    der = s.getpeercert(binary_form=True)
    application = b"tls-server-end-point:" + hashlib.sha256(der).digest()
    return hashlib.md5(bytes(16) + struct.pack("<I", len(application)) + application).digest()


def run(name, tls, mechanism, clear, add, password=PASSWORD, user=USER, domain=DOMAIN,
        binding=None, root=False):
    spnego = mechanism == b"GSS-SPNEGO"
    s = connect(tls)
    log = []
    negotiate = ntlm.getNTLMSSPType1("", "", signingRequired=True, use_ntlmv2=True)
    negotiate["flags"] = (negotiate["flags"] & ~clear) | add
    token = negotiate.getData()
    if spnego:
        init = SPNEGO_NegTokenInit()
        init["MechTypes"] = [TypesMech["NTLMSSP - Microsoft NTLM Security Support Provider"]]
        init["MechToken"] = token
        token = init.getData()
    s.sendall(bind(1, mechanism, token))
    received, how = read(s)
    log.append([received.hex(), how])
    at = received.find(b"NTLMSSP\x00\x02")
    if at < 0:
        out[name] = log
        return
    value = b""
    if binding == "certificate":
        value = channel_binding(s)
    elif binding == "zeros":
        value = bytes(16)
    auth, _ = ntlm.getNTLMSSPType3(negotiate, received[at:], user, password, domain,
                                   channel_binding_value=value)
    token = auth.getData()
    if spnego:
        response = SPNEGO_NegTokenResp()
        response["ResponseToken"] = token
        token = response.getData()
    s.sendall(bind(2, mechanism, token))
    received, how = read(s)
    log.append([received.hex(), how])
    follow = search(b"", b"namingContexts") if root else search(BASE, b"name")
    s.sendall(follow)
    received, how = read(s)
    log.append([received.hex()[:600], how])
    out[name] = log
    s.close()


PLAIN, SIGNED, SEALED = (SIGN | SEAL | ALWAYS, 0), (SEAL, SIGN), (0, SIGN | SEAL)


def first_set():
    for tls in (False, True):
        tag = "tls" if tls else "clear"
        for mechanism in (b"NTLM", b"GSS-SPNEGO"):
            m = mechanism.decode().lower()
            for word, (clear, add) in (("plain", PLAIN), ("sign", SIGNED), ("seal", SEALED)):
                run(f"ntlm/{tag}-{m}-{word}", tls, mechanism, clear, add, root=True)
        for m, mechanism in (("ntlm", b"NTLM"), ("spnego", b"GSS-SPNEGO")):
            run(f"ntlm/{tag}-{m}-badpw", tls, mechanism, *PLAIN, password="nope", root=True)


def second_set():
    states = [("disabled", "tbaker", "Spring2025!"), ("expired", "ewilson", "Autumn2024!"),
              ("mustchange", "newstarter", "Changeme123!"),
              ("hours", "night-ops", "NightShift-2026"), ("workstation", "kiosk", "Kiosk-2026!"),
              ("nouser", "nobody", "x")]
    for mechanism in (b"NTLM", b"GSS-SPNEGO"):
        m = mechanism.decode().lower()

        def tls(word, flags=PLAIN, binding="certificate", **who):
            run(f"ntlmtls/tls-{m}-{word}", True, mechanism, *flags, binding=binding, **who)

        def clear(word, flags=SEALED, **who):
            run(f"ntlmtls/clear-{m}-{word}", False, mechanism, *flags, **who)

        tls("cbt-plain")
        tls("cbt-sign", SIGNED)
        tls("cbt-seal", SEALED)
        tls("cbt-badpw", password="nope")
        tls("zerocbt-plain", binding="zeros")
        tls("nocbt-badpw", binding=None, password="nope")
        for word, user, password in states:
            tls(f"cbt-{word}", user=user, password=password)
        tls("cbt-anon", user="", password="", domain="")
        clear("seal-disabled", user="tbaker", password="Spring2025!")
        clear("plain-disabled", PLAIN, user="tbaker", password="Spring2025!")
        clear("seal-expired", user="ewilson", password="Autumn2024!")
        clear("seal-badpw", password="nope")
        clear("seal-anon", user="", password="", domain="")
        clear("seal-upn", user="mlopez@northwind-trading.example", domain="")
        clear("seal-dnsdomain", domain="northwind-trading.example")
        clear("seal-wrongdomain", domain="OTHER")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    HOST = sys.argv[1]
    first_set()
    second_set()
    with open(sys.argv[2], "w") as f:
        rows = [json.dumps(k) + ": " + json.dumps(out[k], separators=(",", ":")) for k in sorted(out)]
        f.write("{\n" + ",\n".join(rows) + "\n}\n")
