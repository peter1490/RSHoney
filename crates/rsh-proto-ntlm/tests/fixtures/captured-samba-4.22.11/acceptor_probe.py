#!/usr/bin/env python3
"""Asks an SMB server how its NTLM and SPNEGO acceptor behaves.

usage: acceptor_probe.py HOST PORT OUT.json [refusals]

`acceptor.json` was recorded with it on 2026-12-24 from the lab reference `samba-4.22.11`
(lab/refs/samba-4.22.11: Samba smbd, Debian package 2:4.22.11+dfsg-0+deb13u1), run in a
container with Python 3 and impacket 0.12.0 on the reference's network. Lab use only: the
account is the reference's published one.

Every case is one connection (SMB 2.1) with account jsmith of the lab. A case records the
security tokens sent and answered with each SESSION_SETUP status, and for the logons that
succeed with signing the status of a signed TREE_CONNECT.

With `refusals`, the cases are instead the messages the server turns away or takes in part
(`refusals.json`, recorded the same day against the same reference): NTLMv1, messages out of
order, payload fields outside the message, NTLMv2 responses that do not decode, and clients that
offer no character set.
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
SELECT = sys.argv[4] if len(sys.argv) > 4 else ""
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

# --- refusals.json ---------------------------------------------------------------------------

REFUSALS = []
UNICODE, OEM, REQUEST_TARGET, NTLM_FLAG, ESS = 1, 2, 4, 0x200, 0x80000
SIGN_F, KEY_EXCH_F, F128, TARGET_INFO_F = 0x10, 0x40000000, 0x20000000, 0x800000
BASE = UNICODE | REQUEST_TARGET | NTLM_FLAG | ESS | SIGN_F | KEY_EXCH_F | F128 | TARGET_INFO_F
SESSION_KEY = b"\x33" * 16


def negotiate(flags):
    return b"NTLMSSP\0" + struct.pack("<II", 1, flags) + b"\0" * 16


def message3(challenge, user, domain, nt, lm=b"\0" * 24, key=SESSION_KEY, flags=None,
             unicode=True, outside=None, header=64):
    """An AUTHENTICATE with the payload given; `outside` = (field index, offset, length).
    A `header` of 60 bytes has no flags, one of 52 no session key either."""
    encode = (lambda t: t.encode("utf-16-le")) if unicode else (lambda t: t.encode())
    flags = struct.unpack_from("<I", challenge, 20)[0] if flags is None else flags
    fields = [lm, nt, encode(domain), encode(user), encode("WS"), key]
    if header == 52:
        fields = fields[:5]
    head, payload, pos = b"NTLMSSP\0" + struct.pack("<I", 3), b"", header
    for i, f in enumerate(fields):
        if outside and outside[0] == i:
            head += struct.pack("<HHI", outside[2], outside[2], outside[1])
        else:
            head += struct.pack("<HHI", len(f), len(f), pos)
        payload += f
        pos += len(f)
    return head + (struct.pack("<I", flags) if header == 64 else b"") + payload


def refusal(name):
    def add(fn):
        REFUSALS.append((name, fn))
        return fn
    return add


def raw_case(name, *tokens):
    def run(c):
        for token in tokens:
            c.setup(token, name)
    REFUSALS.append((name, run))


def second(name, flags, build, note="authenticate", extra=None):
    """NEGOTIATE with `flags`, then what `build(challenge)` returns (no `params`)."""
    def run(c):
        status, blob = c.setup(negotiate(flags), "negotiate")
        if status == MORE:
            challenge = response_token(blob) or blob
            made = build(challenge)
            token, sent = made if isinstance(made, tuple) else (made, None)
            c.setup(token, note, sent)
    REFUSALS.append((name, run))


raw_case("second_negotiate", negotiate(BASE), negotiate(BASE))


@refusal("spnego_second_negotiate")
def spnego_second(c):
    c.setup(init([NTLMSSP], negotiate(BASE)), "init")
    c.setup(resp(negotiate(BASE)), "second negotiate")


for name, flags in [("flags_none", 0), ("flags_request_target", REQUEST_TARGET),
                    ("flags_rt_ntlm", REQUEST_TARGET | NTLM_FLAG),
                    ("flags_unicode_and_oem", UNICODE | OEM | NTLM_FLAG),
                    ("flags_oem_request_target", OEM | REQUEST_TARGET)]:
    raw_case(name, negotiate(flags))

ANON = lambda ch, **kw: message3(ch, "", "", b"", b"\0", **kw)
second("anonymous", BASE, ANON)
for i, field in enumerate(["lm", "nt", "domain", "user", "workstation", "session_key"]):
    second("anonymous_%s_outside" % field, BASE,
           lambda ch, i=i: ANON(ch, outside=(i, 0xFFFFFF00, 24)))
second("anonymous_empty_workstation_outside", BASE,
       lambda ch: ANON(ch, outside=(4, 0xFFFFFF00, 0)))
second("anonymous_workstation_past_end", BASE,
       lambda ch: ANON(ch, outside=(4, 64, 4000)))
second("anonymous_short_session_key", BASE, lambda ch: ANON(ch, key=b"\x33" * 8))
second("anonymous_no_session_key", BASE, lambda ch: ANON(ch, key=b""))


# The older headers, and a session key field that matters only when keys are exchanged.
for suffix, negotiated in [("", BASE), ("_no_key_exchange", BASE & ~KEY_EXCH_F)]:
    second("anonymous_header_60" + suffix, negotiated, lambda ch: ANON(ch, header=60))
    second("anonymous_header_52" + suffix, negotiated, lambda ch: ANON(ch, header=52))
second("anonymous_session_key_outside_no_key_exchange", BASE & ~KEY_EXCH_F,
       lambda ch: ANON(ch, outside=(5, 0xFFFFFF00, 24)))
second("anonymous_no_session_key_no_key_exchange", BASE & ~KEY_EXCH_F,
       lambda ch: ANON(ch, key=b""))
# The flags of the AUTHENTICATE drop key exchange; with and without the key field outside.
second("anonymous_drops_key_exchange", BASE, lambda ch: ANON(ch, flags=BASE & ~KEY_EXCH_F))
second("anonymous_drops_key_exchange_session_key_outside", BASE,
       lambda ch: ANON(ch, flags=BASE & ~KEY_EXCH_F, outside=(5, 0xFFFFFF00, 24)))


def av(kind, value):
    return struct.pack("<HH", kind, len(value)) + value


def blob(pairs, proof=b"\0" * 16, types=b"\x01\x01", reserved=b"\0" * 6, tail=b"\0" * 4,
         after=b""):
    """An NTLMv2 response with nothing computed in it: for an account the server does not
    know, only its shape can matter."""
    return (proof + types + reserved + b"\0" * 8 + b"\xaa" * 8 + tail + pairs + after)


def server_pairs(challenge):
    """The AV pairs the server sent, without the MsvAvEOL."""
    ln, _, off = struct.unpack_from("<HHI", challenge, 40)
    info, out, at = challenge[off:off + ln], [], 0
    while at + 4 <= len(info):
        kind, n = struct.unpack_from("<HH", info, at)
        if kind == 0:
            break
        out.append((kind, info[at + 4:at + 4 + n]))
        at += 4 + n
    return out


def pairs_of(pairs):
    return b"".join(av(k, v) for k, v in pairs)


EOL = av(0, b"")


def echoed(challenge, change=lambda p: p, **kw):
    """A response that hands back the server's AV pairs, after `change`."""
    return blob(pairs_of(change(server_pairs(challenge))) + EOL + b"\0" * 4, **kw)


def without(kind):
    return lambda pairs: [p for p in pairs if p[0] != kind]


def replaced(kind, make):
    return lambda pairs: [(k, make(v) if k == kind else v) for k, v in pairs]


def plus(*more):
    return lambda pairs: pairs + list(more)


def lower(value):
    return value.decode("utf-16-le").lower().encode("utf-16-le")


SHAPES = [
    ("v2_echo", lambda c: echoed(c)),
    ("v2_resp_type_2", lambda c: echoed(c, types=b"\x02\x01")),
    ("v2_hi_resp_type_2", lambda c: echoed(c, types=b"\x01\x02")),
    ("v2_reserved_set", lambda c: echoed(c, reserved=b"\x07" * 6, tail=b"\x07" * 4)),
    ("v2_nothing_after_eol", lambda c: blob(pairs_of(server_pairs(c)) + EOL)),
    ("v2_bytes_after_eol", lambda c: echoed(c, after=b"\x09" * 9)),
    ("v2_reordered", lambda c: echoed(c, lambda p: p[::-1])),
    ("v2_without_timestamp", lambda c: echoed(c, without(7))),
    ("v2_without_nb_domain", lambda c: echoed(c, without(2))),
    ("v2_without_dns_computer", lambda c: echoed(c, without(3))),
    ("v2_other_timestamp", lambda c: echoed(c, replaced(7, lambda v: b"\1" * 8))),
    ("v2_name_other_case", lambda c: echoed(c, replaced(2, lower))),
    ("v2_second_name_differs", lambda c: echoed(c, plus((2, b"X\0")))),
    ("v2_first_name_differs", lambda c: echoed(c, lambda p: [(2, b"X\0")] + p)),
    ("v2_client_pairs", lambda c: echoed(c, plus((6, b"\0" * 4), (10, b"\0" * 16),
                                                 (9, "cifs/x".encode("utf-16-le"))))),
    ("v2_unknown_av", lambda c: echoed(c, plus((0x77, b"abc")))),
    ("v2_odd_target_name", lambda c: echoed(c, plus((9, b"abc")))),
    ("v2_short_extra_timestamp", lambda c: echoed(c, plus((7, b"\0" * 4)))),
    ("v2_short_flags", lambda c: echoed(c, plus((6, b"\0" * 2)))),
    ("v2_long_flags", lambda c: echoed(c, plus((6, b"\0" * 8)))),
    ("v2_short_channel_bindings", lambda c: echoed(c, plus((10, b"\0" * 4)))),
    ("v2_short_single_host", lambda c: echoed(c, plus((8, b"\0" * 4)))),
    ("v2_single_host", lambda c: echoed(c, plus((8, struct.pack("<II", 48, 0) + b"\0" * 40)))),
    ("v2_long_single_host", lambda c: echoed(c, plus((8, struct.pack("<II", 56, 0)
                                                        + b"\0" * 48)))),
    ("v2_single_host_47", lambda c: echoed(c, plus((8, struct.pack("<II", 47, 0) + b"\0" * 39)))),
    ("v2_single_host_16", lambda c: echoed(c, plus((8, struct.pack("<II", 16, 0) + b"\0" * 8)))),
    ("v2_single_host_size_lies", lambda c: echoed(c, plus((8, struct.pack("<II", 4, 9)
                                                          + b"\0" * 40)))),
    ("v2_long_extra_timestamp", lambda c: echoed(c, plus((7, b"\0" * 12)))),
    ("v2_long_channel_bindings", lambda c: echoed(c, plus((10, b"\0" * 20)))),
    ("v2_odd_extra_nb_computer", lambda c: echoed(c, plus((1, b"abc")))),
    ("v2_odd_extra_tree_name", lambda c: echoed(c, plus((5, b"abc")))),
    ("v2_odd_unknown", lambda c: echoed(c, plus((11, b"abc")))),
    ("v2_no_eol", lambda c: blob(pairs_of(server_pairs(c)))),
    ("v2_av_length_past_end",
     lambda c: blob(pairs_of(server_pairs(c)) + struct.pack("<HH", 2, 400) + b"ab")),
    ("v2_eol_with_length", lambda c: blob(pairs_of(server_pairs(c)) + av(0, b"ab"))),
    ("v2_half_av_header", lambda c: blob(pairs_of(server_pairs(c)) + b"\x01\x00")),
    ("v2_only_eol", lambda c: blob(EOL + b"\0" * 4)),
    ("v2_no_av_pairs", lambda c: blob(b"")),
    ("v2_25_bytes", lambda c: b"\0" * 25),
    ("v2_43_bytes", lambda c: blob(b"")[:43]),
    ("v2_60_twos", lambda c: b"\x02" * 60),
]
for name, make in SHAPES:
    def build(ch, make=make):
        return message3(ch, "nosuch", "NORTHWIND", make(ch))
    second(name, BASE, build)
second("v2_oem_echo", OEM | REQUEST_TARGET | NTLM_FLAG | ESS,
       lambda ch: message3(ch, "nosuch", "NORTHWIND", echoed(ch), unicode=False))


def computed(user, password, kind):
    """An NTLMv1 (`ntlmv1`, `ntlmv1-ess`) or LM-only (`lm`) logon, and how it was made."""
    def build(challenge):
        server = challenge[24:32]
        key = ntlm.compute_nthash(password)
        flags = struct.unpack_from("<I", challenge, 20)[0]
        if kind == "ntlmv1-ess":
            client = b"\xaa" * 8
            lm = client + b"\0" * 16
            nt = ntlm.ntlmssp_DES_encrypt(key, hashlib.md5(server + client).digest()[:8])
        elif kind == "ntlmv1":
            lm = b"\0" * 24
            nt = ntlm.ntlmssp_DES_encrypt(key, server)
            flags &= ~ESS
        else:
            lm = ntlm.ntlmssp_DES_encrypt(ntlm.compute_lmhash(password), server)
            nt = b""
            flags &= ~ESS
        flags &= ~KEY_EXCH_F
        token = message3(challenge, user, "NORTHWIND", nt, lm, key=b"", flags=flags)
        return token, {"params": {"sent_domain": "NORTHWIND", "key_domain": "NORTHWIND",
                                  "password": password, "user": user, "key_exch": False,
                                  "response": kind}}
    return build


for name, user, password, kind, flags in [
        ("ntlmv1", USER, PASSWORD, "ntlmv1", BASE & ~ESS),
        ("ntlmv1_wrong_password", USER, "wrong", "ntlmv1", BASE & ~ESS),
        ("ntlmv1_ess", USER, PASSWORD, "ntlmv1-ess", BASE),
        ("ntlmv1_unknown_user", "nosuch", "wrong", "ntlmv1", BASE & ~ESS),
        ("lm_only", USER, PASSWORD, "lm", (BASE & ~ESS) | 0x80)]:
    second(name, flags, computed(user, password, kind))


def key_of(length):
    def build(challenge):
        message, _ = type3(challenge, "NORTHWIND", "NORTHWIND")
        # The session key field (the sixth) is shortened in place.
        head = bytearray(message)
        struct.pack_into("<HH", head, 52, length, length)
        return bytes(head), params("NORTHWIND", "NORTHWIND")
    return build


for name, length in [("short_session_key", 8), ("no_session_key", 0)]:
    def run(c, length=length, name=name):
        status, blob_ = c.setup(type1(), "negotiate")
        assert status == MORE
        token, sent = key_of(length)(response_token(blob_) or blob_)
        sent["params"]["session_key_len"] = length
        c.setup(token, name, sent)
    REFUSALS.append((name, run))


# The session key field pointed outside the message of an account that exists.
for name, password, key_exch in [
        ("session_key_outside", PASSWORD, True),
        ("wrong_password_session_key_outside", "wrong", True),
        ("session_key_outside_no_key_exchange", PASSWORD, False)]:
    def run(c, name=name, password=password, key_exch=key_exch):
        offered = FLAGS if key_exch else FLAGS & ~ntlm.NTLMSSP_NEGOTIATE_KEY_EXCH
        status, blob_ = c.setup(negotiate(offered), "negotiate")
        assert status == MORE
        message, key = type3(blob_, "NORTHWIND", "NORTHWIND", password=password,
                             key_exch=key_exch)
        head = bytearray(message)
        struct.pack_into("<I", head, 56, 0xFFFFFF00)
        sent = params("NORTHWIND", "NORTHWIND", password=password, key_exch=key_exch)
        sent["params"]["session_key_outside"] = True
        status, _ = c.setup(bytes(head), "authenticate", sent)
        if status == 0:
            c.tree(key)
    REFUSALS.append((name, run))


def main():
    out = []
    for name, fn in (REFUSALS if SELECT == "refusals" else CASES):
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
