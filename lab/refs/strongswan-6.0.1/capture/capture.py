#!/usr/bin/env python3
"""Captures the strongSwan reference. Run inside the lab network (run.sh does):

    capture.py --target ADDR --group GROUP --out FILE [--only ID,...]

Each scenario sends datagrams built here and records every datagram sent and received, with the
time since the scenario started; decrypted content is added as `plain`. The groups that depend
on the state of the daemon (thresholds, timers) need a freshly started instance.
"""

import argparse
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives import serialization  # noqa: E402

from ikelib import *  # noqa: E402,F403

CERTS = "/certs"

GROUPS = {}


def group(name):
    def deco(fn):
        GROUPS[name] = fn
        return fn
    return deco


class Run:
    def __init__(self, target, only):
        self.target = target
        self.only = only
        self.done = []

    def scenario(self, sid, about, fn):
        if self.only and sid not in self.only:
            return
        rec = Recorder(self.target, sid, about)
        try:
            fn(rec)
        except Exception as e:  # recorded, not hidden: the reader sees which one failed
            rec.info["error"] = "%s: %s" % (type(e).__name__, e)
            print("scenario %s failed: %r" % (sid, e), file=sys.stderr)
        self.done.append(rec.done())


# --- IKEv2 helpers ----------------------------------------------------------------------------

NOTIFY_ALL = ("natd_s", "natd_d", "frag", "sighash", "redirect")


def client_notifies(c, spi, which, spi_r=bytes(8)):
    out = []
    for w in which:
        if w == "natd_s":
            out.append((NOTIFY2, notify2(16388, natd_hash(spi, spi_r, c.ip, c.sport))))
        elif w == "natd_d":
            out.append((NOTIFY2, notify2(16389, natd_hash(spi, spi_r, c.rec.target, c.port))))
        elif w == "frag":
            out.append((NOTIFY2, notify2(16430)))
        elif w == "sighash":
            out.append((NOTIFY2, notify2(16431, struct.pack("!HHHH", 2, 3, 4, 5))))
        elif w == "redirect":
            out.append((NOTIFY2, notify2(16406)))
    return out


DEFAULT2 = [(1, 12, 256), (3, 12), (2, 5), (4, 14)]


def sa_init_msg(c, spi, dh, proposals=None, which=NOTIFY_ALL, nonce=None, cookie=None,
                extra=(), version=0x20, exch=34, flags=0x08, msgid=0, spi_r=bytes(8), length=None,
                payloads=None):
    proposals = proposals if proposals is not None else [DEFAULT2]
    nonce = nonce if nonce is not None else os.urandom(32)
    if payloads is None:
        payloads = []
        if cookie is not None:
            payloads.append((NOTIFY2, notify2(16390, cookie)))
        payloads += [(SA2, sa2(proposals)), (KE2, ke2(dh.group, dh.public)), (NONCE2, nonce)]
        payloads += client_notifies(c, spi, which)
        payloads += list(extra)
    return message(spi, spi_r, payloads, version, exch, flags, msgid, length)


def init_once(rec, proposals=None, group=14, which=NOTIFY_ALL, port=500, wait=2.0, **kw):
    """One IKE_SA_INIT; returns (replies, parsed first reply or None, dh, message, nonce)."""
    c = rec.conn(port)
    spi = os.urandom(8)
    dh = kw.pop("dh", None) or DH(group)
    nonce = kw.pop("nonce", None) or os.urandom(32)
    msg = sa_init_msg(c, spi, dh, proposals, which, nonce, **kw)
    if port == 4500:
        msg = MARKER + msg
    out = c.exchange(msg, wait=wait)
    parsed = None
    if out:
        d = out[0][4:] if port == 4500 else out[0]
        h = parse_header(d)
        if h:
            parsed = (h, parse_chain(h["next"], d[28:]), d)
    return out, parsed, dh, msg, nonce


class V2Session:
    """An IKE SA up to IKE_AUTH and beyond, with the keys, every message recorded."""

    def __init__(self, rec, suite=None, port=500, which=NOTIFY_ALL, proposals=None, conn=None):
        self.rec = rec
        self.suite = suite or Suite()
        self.c = conn or rec.conn(port)
        self.port = self.c.port
        self.spi_i = os.urandom(8)
        self.ni = os.urandom(32)
        self.dh = DH(self.suite.dh)
        props = proposals if proposals is not None else [self.suite.transforms()]
        self.msg1 = sa_init_msg(self.c, self.spi_i, self.dh, props, which, self.ni)
        wire = MARKER + self.msg1 if self.port == 4500 else self.msg1
        out = self.c.exchange(wire, note="IKE_SA_INIT", wait=5)
        if not out:
            raise RuntimeError("no IKE_SA_INIT answer")
        self.msg2 = out[0][4:] if self.port == 4500 else out[0]
        h = parse_header(self.msg2)
        pl = parse_chain(h["next"], self.msg2[28:])
        ke = find(pl, KE2)
        if ke is None:
            raise RuntimeError("IKE_SA_INIT refused: %r" % [(t, parse_notify2(b)["type"])
                                                            for t, _, b in pl if t == NOTIFY2])
        self.spi_r = h["spi_r"]
        self.nr = find(pl, NONCE2)
        self.keys = Keys2(self.suite, self.ni, self.nr, self.dh.shared(ke[4:]), self.spi_i,
                          self.spi_r)
        self.next_id = 1

    def hdr(self, exch, msgid, flags=0x08, first=SK):
        return header(self.spi_i, self.spi_r, first, 0x20, exch, flags, msgid, 0)

    def seal(self, exch, inner, msgid, flags=0x08, frag=None, first_inner=None):
        first, body = chain(inner)
        if first_inner is not None:
            first = first_inner
        return sk_seal(self.suite, self.keys, True, self.hdr(exch, msgid, flags), first, body,
                       frag)

    def request(self, exch, inner, msgid=None, note="", wait=2.0, datagrams=None, flags=0x08):
        msgid = self.next_id if msgid is None else msgid
        data = datagrams or [self.seal(exch, inner, msgid, flags)]
        first, body = chain(inner)
        for i, d in enumerate(data):
            self.c.send(MARKER + d if self.port == 4500 else d, note or "request")
        if datagrams is None:
            self.rec.plain("send", describe(first, body))
        replies = []
        r = self.c.recv(wait)
        while r is not None:
            replies.append(r)
            r = self.c.recv(0.15)
        decoded = None
        if replies:
            decoded = self.open_replies(replies)
            if decoded is not None:
                self.rec.plain("recv", decoded)
        if msgid == self.next_id:
            self.next_id += 1
        return replies, decoded

    def open_replies(self, replies):
        parts, first = {}, None
        for r in replies:
            d = r[4:] if self.port == 4500 else r
            h = parse_header(d)
            if h is None or h["spi_r"] != self.spi_r or h["next"] not in (SK, SKF):
                return None
            f, plain, frag = sk_open(self.suite, self.keys, False, d)
            if frag is None:
                return describe(f, plain)
            parts[frag[0]] = plain
            if frag[0] == 1:
                first = f
        return describe(first, b"".join(parts[k] for k in sorted(parts))) if parts else None

    def auth_payloads(self, idtype=3, identity=b"jsmith@northwind-trading.example",
                      psk=b"Nw-Staff-Tunnel-2026", method=2, auth=None, key=None, cert=None,
                      idr=None, ts=(("10.20.0.1", "10.20.0.254"),), tsi=(("0.0.0.0",
                                                                           "255.255.255.255"),),
                      omit_auth=False, extra=(), child=True):
        idbody = id2(idtype, identity)
        octets = signed_octets(self.suite.h, self.msg1, self.nr, self.keys.pi, idbody)
        pl = [(IDI, idbody)]
        if cert is not None:
            pl.append((CERT2, bytes([4]) + cert))
        if idr is not None:
            pl.append((IDR, id2(*idr)))
        if not omit_auth:
            if auth is None:
                if method == 2:
                    auth = psk_auth(self.suite.h, psk, octets)
                elif method == 14:
                    auth = rsa_sig_auth(key, octets)
                elif method == 1:
                    auth = key.sign(octets, padding.PKCS1v15(), hashes.SHA1())
                else:
                    auth = os.urandom(20)
            pl.append((AUTH2, bytes([method, 0, 0, 0]) + auth))
        if child:
            spi = os.urandom(4)
            pl.append((SA2, sa2([(1, 3, spi, ESP_AES256_SHA256)])))
            pl.append((TSI, ts_payload(list(tsi))))
            pl.append((TSR, ts_payload(list(ts))))
        pl += list(extra)
        return pl

    def auth(self, note="IKE_AUTH", wait=3.0, msgid=None, **kw):
        return self.request(35, self.auth_payloads(**kw), msgid=msgid, note=note, wait=wait)

    def delete(self):
        self.request(37, [(DELETE2, struct.pack("!BBH", 1, 0, 0))], note="delete", wait=1.0)


def cert_der(name):
    with open(os.path.join(CERTS, name + ".pem"), "rb") as f:
        pem = f.read()
    from cryptography import x509
    return x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)


def private_key(name):
    with open(os.path.join(CERTS, name + ".key"), "rb") as f:
        return serialization.load_pem_private_key(f.read(), None)


# --- IKEv2 groups -----------------------------------------------------------------------------

@group("v2-init")
def v2_init(run):
    s = run.scenario

    def simple(sid, about, **kw):
        s(sid, about, lambda rec: init_once(rec, **kw))

    simple("base", "aes256-sha256-modp2048, strongSwan-like notifies")
    for sid, which in [("notify-none", ()), ("notify-natd", ("natd_s", "natd_d")),
                       ("notify-natd-source-only", ("natd_s",)),
                       ("notify-natd-destination-only", ("natd_d",)),
                       ("notify-frag", ("frag",)), ("notify-sighash", ("sighash",)),
                       ("notify-redirect", ("redirect",))]:
        simple(sid, "client notifies " + ",".join(which), which=which)

    # Every group alone, with its own key exchange value.
    for g in (1, 2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32):
        simple("dh-%d" % g, "only group %d" % g, group=g,
               proposals=[[(1, 12, 256), (3, 12), (2, 5), (4, g)]])

    encr = [("aes128", 12, 128), ("aes192", 12, 192), ("aes256", 12, 256), ("ctr128", 13, 128),
            ("ctr256", 13, 256), ("ccm8-128", 14, 128), ("ccm12-128", 15, 128),
            ("ccm16-128", 16, 128), ("gcm8-128", 18, 128), ("gcm12-128", 19, 128),
            ("gcm16-128", 20, 128), ("gcm16-192", 20, 192), ("gcm16-256", 20, 256),
            ("chacha", 28, None), ("3des", 3, None), ("des", 2, None), ("null", 11, None),
            ("blowfish", 7, 128), ("cast", 6, 128), ("camellia-cbc128", 23, 128),
            ("camellia-cbc256", 23, 256), ("camellia-ctr128", 24, 128), ("idea", 5, None),
            ("rc5", 4, 128), ("aes-nokeylen", 12, None), ("aes-badkeylen", 12, 111),
            ("3des-keylen", 3, 192)]
    for name, i, kl in encr:
        aead = i in (14, 15, 16, 18, 19, 20, 28)
        t = [(1, i, kl)] + ([] if aead else [(3, 12)]) + [(2, 5), (4, 14)]
        simple("encr-" + name, "only encryption %s" % name, proposals=[t])
    simple("aead-with-integ-none", "GCM with integrity NONE",
           proposals=[[(1, 20, 256), (3, 0), (2, 5), (4, 14)]])
    simple("aead-with-integ", "GCM with an integrity algorithm",
           proposals=[[(1, 20, 256), (3, 12), (2, 5), (4, 14)]])
    simple("cbc-without-integ", "CBC without integrity",
           proposals=[[(1, 12, 256), (2, 5), (4, 14)]])
    for p in (1, 2, 4, 5, 6, 7, 8, 9):
        simple("prf-%d" % p, "only PRF %d" % p,
               proposals=[[(1, 12, 256), (3, 12), (2, p), (4, 14)]])
    for i in (1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14):
        simple("integ-%d" % i, "only integrity %d" % i,
               proposals=[[(1, 12, 256), (3, i), (2, 5), (4, 14)]])

    # Orders and preferences.
    simple("order-encr-128-256", "AES 128 offered before 256",
           proposals=[[(1, 12, 128), (1, 12, 256), (3, 12), (2, 5), (4, 14)]])
    simple("order-encr-256-128", "AES 256 offered before 128",
           proposals=[[(1, 12, 256), (1, 12, 128), (3, 12), (2, 5), (4, 14)]])
    simple("order-encr-cbc-gcm-proposals", "a CBC proposal before a GCM proposal",
           proposals=[DEFAULT2, [(1, 20, 256), (2, 5), (4, 14)]])
    simple("order-encr-gcm-cbc-proposals", "a GCM proposal before a CBC proposal",
           proposals=[[(1, 20, 256), (2, 5), (4, 14)], DEFAULT2])
    simple("order-weak-first", "3DES-SHA1-MODP2048 before AES256-SHA256",
           proposals=[[(1, 3, None), (3, 2), (2, 2), (4, 14)], DEFAULT2])
    simple("order-strong-first", "AES256-SHA256 before 3DES-SHA1",
           proposals=[DEFAULT2, [(1, 3, None), (3, 2), (2, 2), (4, 14)]])
    simple("order-integ", "integrity SHA1 before SHA256",
           proposals=[[(1, 12, 256), (3, 2), (3, 12), (2, 5), (4, 14)]])
    simple("order-integ-rev", "integrity SHA512 before SHA256",
           proposals=[[(1, 12, 256), (3, 14), (3, 12), (2, 5), (4, 14)]])
    simple("order-prf", "PRF SHA1 before SHA256",
           proposals=[[(1, 12, 256), (3, 12), (2, 2), (2, 5), (4, 14)]])
    simple("order-prf-rev", "PRF SHA512 before SHA256",
           proposals=[[(1, 12, 256), (3, 12), (2, 7), (2, 5), (4, 14)]])
    simple("order-transform-types", "transform types in another order",
           proposals=[[(4, 14), (2, 5), (3, 12), (1, 12, 256)]])
    simple("num-2", "a single proposal numbered 5",
           proposals=[(5, 1, b"", DEFAULT2)])
    simple("second-proposal", "the first proposal unacceptable, the second acceptable",
           proposals=[[(1, 2, None), (3, 1), (2, 1), (4, 1)], DEFAULT2])
    simple("proposal-spi", "the proposal carries an 8-byte SPI",
           proposals=[(1, 1, os.urandom(8), DEFAULT2)])
    simple("proposal-esp", "an ESP proposal in IKE_SA_INIT",
           proposals=[(1, 3, os.urandom(4), [(1, 12, 256), (3, 12), (5, 0)])])
    simple("extra-esn", "an IKE proposal with an ESN transform",
           proposals=[DEFAULT2 + [(5, 0)]])
    simple("extra-type-6", "an unknown transform type 6",
           proposals=[DEFAULT2 + [(6, 1)]])
    simple("extra-type-6-none", "an additional-key-exchange transform of NONE",
           proposals=[DEFAULT2 + [(6, 0)]])
    simple("unknown-attribute", "an unknown attribute on the cipher",
           proposals=[[(1, 12, 256, struct.pack("!HH", 0x8001, 1)), (3, 12), (2, 5), (4, 14)]])
    simple("unknown-id-first", "an unknown cipher before a known one",
           proposals=[[(1, 1024, None), (1, 12, 256), (3, 12), (2, 5), (4, 14)]])
    simple("duplicate-transform", "the same cipher twice",
           proposals=[[(1, 12, 256), (1, 12, 256), (3, 12), (2, 5), (4, 14)]])
    simple("many-suites", "a typical broad offer",
           proposals=[[(1, 12, 256), (1, 12, 192), (1, 12, 128), (1, 3, None), (3, 14), (3, 13),
                       (3, 12), (3, 2), (3, 1), (2, 7), (2, 6), (2, 5), (2, 2), (2, 1), (4, 14),
                       (4, 19), (4, 31), (4, 2)],
                      [(1, 20, 256), (1, 20, 128), (2, 7), (2, 5), (4, 14), (4, 31)]])

    # The key exchange payload and the group.
    simple("ke-not-offered", "KE of group 31, proposal offers 14", group=31,
           proposals=[DEFAULT2])
    simple("ke-second-group", "DH 14 and 19 offered, KE of 19", group=19,
           proposals=[[(1, 12, 256), (3, 12), (2, 5), (4, 14), (4, 19)]])
    simple("ke-first-group", "DH 19 and 14 offered, KE of 14", group=14,
           proposals=[[(1, 12, 256), (3, 12), (2, 5), (4, 19), (4, 14)]])
    simple("ke-weak-of-two", "DH 2 and 14 offered, KE of 2", group=2,
           proposals=[[(1, 12, 256), (3, 12), (2, 5), (4, 2), (4, 14)]])
    simple("ke-offered-unacceptable", "DH 14 and 1 offered, KE of 1", group=1,
           proposals=[[(1, 12, 256), (3, 12), (2, 5), (4, 1), (4, 14)]])
    simple("ke-31-offered-14", "DH 31 and 14 offered, KE of 14", group=14,
           proposals=[[(1, 12, 256), (3, 12), (2, 5), (4, 31), (4, 14)]])
    simple("ke-wrong-group-field", "KE says group 19, data of group 14",
           dh=_Fixed(19, DH(14).public))

    # Refusals.
    simple("no-proposal-des", "only DES-MD5-MODP768", group=1,
           proposals=[[(1, 2, None), (3, 1), (2, 1), (4, 1)]])
    simple("no-proposal-modp1024", "AES-SHA2 with MODP1024 only", group=2,
           proposals=[[(1, 12, 256), (3, 12), (2, 5), (4, 2)]])
    simple("no-proposal-empty-transforms", "a proposal without transforms", proposals=[[]])
    simple("no-proposal-no-prf", "no PRF",
           proposals=[[(1, 12, 256), (3, 12), (4, 14)]])
    simple("no-proposal-no-dh", "no DH transform",
           proposals=[[(1, 12, 256), (3, 12), (2, 5)]])
    # Other payloads that may change the answer.
    s("extra-vid", "an unknown vendor identifier", lambda rec: init_once(
        rec, extra=[(VID2, b"rshoney-lab-unknown")]))
    s("extra-certreq", "a CERTREQ in the request", lambda rec: init_once(
        rec, extra=[(CERTREQ2, bytes([4]) + os.urandom(20))]))
    s("minimal-nonce", "a nonce of 16 bytes", lambda rec: init_once(rec, nonce=os.urandom(16)))


class _Fixed:
    """A KE payload with a chosen group number and data."""

    def __init__(self, g, public):
        self.group, self.public = g, public


@group("v2-errors")
def v2_errors(run):
    s = run.scenario

    def build(sid, about, make, wait=1.5):
        def fn(rec):
            c = rec.conn()
            spi = os.urandom(8)
            data = make(c, spi)
            c.exchange(data, wait=wait)
        s(sid, about, fn)

    def base(c, spi, **kw):
        return sa_init_msg(c, spi, DH(14), **kw)

    build("version-30", "major version 3", lambda c, p: base(c, p, version=0x30))
    build("version-21", "minor version 1", lambda c, p: base(c, p, version=0x21))
    build("version-2f", "minor version 15", lambda c, p: base(c, p, version=0x2F))
    build("version-f0", "major version 15", lambda c, p: base(c, p, version=0xF0))
    build("version-00", "major version 0", lambda c, p: base(c, p, version=0x00))
    build("exchange-99", "exchange type 99 without an SA",
          lambda c, p: base(c, p, exch=99))
    build("exchange-38", "exchange type 38 without an SA",
          lambda c, p: base(c, p, exch=38))
    build("exchange-0", "exchange type 0", lambda c, p: base(c, p, exch=0))
    build("flags-response", "IKE_SA_INIT with the response flag",
          lambda c, p: base(c, p, flags=0x28))
    build("flags-response-only", "response flag without initiator",
          lambda c, p: base(c, p, flags=0x20))
    build("flags-none", "no initiator flag", lambda c, p: base(c, p, flags=0x00))
    build("flags-reserved", "reserved flag bits set", lambda c, p: base(c, p, flags=0x0F))
    build("spi-zero", "initiator SPI zero", lambda c, p: sa_init_msg(c, bytes(8), DH(14)))
    build("spi-r-set", "responder SPI set in IKE_SA_INIT",
          lambda c, p: base(c, p, spi_r=os.urandom(8)))
    build("msgid-1", "message ID 1 in IKE_SA_INIT", lambda c, p: base(c, p, msgid=1))

    def without(*types):
        def make(c, spi):
            dh = DH(14)
            pl = [(SA2, sa2([DEFAULT2])), (KE2, ke2(14, dh.public)), (NONCE2, os.urandom(32))]
            pl = [x for x in pl if x[0] not in types] + client_notifies(c, spi, NOTIFY_ALL)
            return message(spi, bytes(8), pl, 0x20, 34, 0x08)
        return make

    build("no-sa", "without SA", without(SA2))
    build("no-ke", "without KE", without(KE2))
    build("no-nonce", "without nonce", without(NONCE2))
    build("only-header", "header only, no payload",
          lambda c, p: header(p, bytes(8), 0, 0x20, 34, 0x08, 0, 28))

    def doubled(t):
        def make(c, spi):
            dh = DH(14)
            pl = [(SA2, sa2([DEFAULT2])), (KE2, ke2(14, dh.public)), (NONCE2, os.urandom(32))]
            pl += [x for x in pl if x[0] == t] + client_notifies(c, spi, NOTIFY_ALL)
            return message(spi, bytes(8), pl, 0x20, 34, 0x08)
        return make

    build("two-sa", "SA twice", doubled(SA2))
    build("two-ke", "KE twice", doubled(KE2))
    build("two-nonce", "nonce twice", doubled(NONCE2))
    for n in (0, 1, 8, 15, 16, 256, 257, 512):
        build("nonce-%d" % n, "a nonce of %d bytes" % n,
              lambda c, p, n=n: sa_init_msg(c, p, DH(14), nonce=os.urandom(n) if n else b""))
    for sid, data in [("ke-short", os.urandom(128)), ("ke-long", os.urandom(384)),
                      ("ke-empty", b""), ("ke-zero", bytes(256)), ("ke-one", bytes(255) + b"\x01"),
                      ("ke-ff", b"\xff" * 256)]:
        build(sid, "group 14 KE of " + sid[3:], lambda c, p, d=data: sa_init_msg(c, p, _Fixed(14, d)))
    build("ke-ecp-off-curve", "group 19 KE that is no point",
          lambda c, p: sa_init_msg(c, p, _Fixed(19, os.urandom(64)),
                                   [[(1, 12, 256), (3, 12), (2, 5), (4, 19)]]))
    build("ke-x25519-zero", "group 31 KE of zeros",
          lambda c, p: sa_init_msg(c, p, _Fixed(31, bytes(32)),
                                   [[(1, 12, 256), (3, 12), (2, 5), (4, 31)]]))

    def unknown(t, crit, first):
        def make(c, spi):
            dh = DH(14)
            pl = [(SA2, sa2([DEFAULT2])), (KE2, ke2(14, dh.public)), (NONCE2, os.urandom(32))]
            extra = (t, b"\x01\x02\x03\x04", crit)
            pl = [extra] + pl if first else pl + [extra]
            return message(spi, bytes(8), pl, 0x20, 34, 0x08)
        return make

    build("payload-200", "unknown payload 200, not critical", unknown(200, 0, False))
    build("payload-200-critical", "unknown payload 200, critical", unknown(200, 0x80, False))
    build("payload-200-critical-first", "unknown payload 200 first, critical",
          unknown(200, 0x80, True))
    build("payload-1-critical", "IKEv1 SA payload type, critical", unknown(1, 0x80, False))
    build("payload-49-critical", "payload 49, critical", unknown(49, 0x80, False))

    def crit_known(c, spi):
        dh = DH(14)
        pl = [(SA2, sa2([DEFAULT2]), 0x80), (KE2, ke2(14, dh.public), 0x80),
              (NONCE2, os.urandom(32), 0x80)]
        return message(spi, bytes(8), pl, 0x20, 34, 0x08)

    build("critical-known", "critical bit on SA, KE and nonce", crit_known)

    def reserved_bits(c, spi):
        dh = DH(14)
        pl = [(SA2, sa2([DEFAULT2]), 0x7F), (KE2, ke2(14, dh.public), 0x7F),
              (NONCE2, os.urandom(32), 0x7F)]
        return message(spi, bytes(8), pl, 0x20, 34, 0x08)

    build("payload-reserved-bits", "reserved bits in the generic headers", reserved_bits)

    # Framing.
    def framing(sid, about, cut=None, length=None, append=b"", wait=1.5):
        def make(c, spi):
            m = base(c, spi)
            if length is not None:
                m = m[:24] + struct.pack("!I", length(len(m))) + m[28:]
            if cut is not None:
                m = m[:cut]
            return m + append
        build(sid, about, make, wait)

    framing("len-larger", "header length beyond the datagram", length=lambda n: n + 100)
    framing("len-smaller", "header length short of the datagram", length=lambda n: n - 8)
    framing("len-zero", "header length zero", length=lambda n: 0)
    framing("len-28", "header length 28", length=lambda n: 28)
    framing("len-huge", "header length 2^31", length=lambda n: 1 << 31)
    framing("trailing", "8 bytes after the message", append=b"\xaa" * 8)
    for cut in (1, 4, 16, 27, 28, 31, 40, 100):
        framing("truncated-%d" % cut, "the first %d bytes" % cut, cut=cut)

    def bad_payload_len(value):
        def make(c, spi):
            m = bytearray(base(c, spi))
            m[30:32] = struct.pack("!H", value)
            return bytes(m)
        return make

    for v in (0, 1, 3, 4, 5, 0xFFFF):
        build("payload-len-%d" % v, "first payload length %d" % v, bad_payload_len(v))

    def bad_sa(mutate):
        def make(c, spi):
            dh = DH(14)
            body = bytearray(sa2([DEFAULT2]))
            mutate(body)
            pl = [(SA2, bytes(body)), (KE2, ke2(14, dh.public)), (NONCE2, os.urandom(32))]
            return message(spi, bytes(8), pl, 0x20, 34, 0x08)
        return make

    def setb(off, v):
        def f(b):
            b[off:off + len(v)] = v
        return f

    build("sa-proposal-len", "proposal length too large", bad_sa(setb(2, b"\x00\xff")))
    build("sa-transform-count", "transform count too large", bad_sa(setb(7, b"\x09")))
    build("sa-proposal-more", "the last proposal says another follows", bad_sa(setb(0, b"\x02")))
    build("sa-spi-size", "SPI size beyond the proposal", bad_sa(setb(6, b"\xff")))
    build("sa-transform-len", "transform length zero", bad_sa(setb(10, b"\x00\x00")))
    build("sa-empty", "an empty SA payload",
          lambda c, p: message(p, bytes(8), [(SA2, b""), (KE2, ke2(14, DH(14).public)),
                                             (NONCE2, os.urandom(32))], 0x20, 34, 0x08))

    # Not IKE at all, and messages for SAs that do not exist.
    s("garbage-1", "one byte", lambda rec: rec.conn().exchange(b"\x00", wait=1.5))
    s("garbage-random", "100 random bytes", lambda rec: rec.conn().exchange(os.urandom(100), wait=1.5))
    s("garbage-zeros", "100 zero bytes", lambda rec: rec.conn().exchange(bytes(100), wait=1.5))
    s("garbage-http", "an HTTP request", lambda rec: rec.conn().exchange(
        b"GET / HTTP/1.1\r\nHost: vpn\r\n\r\n", wait=1.5))
    for sid, exch, flags in [("unknown-sa-auth", 35, 0x08), ("unknown-sa-info", 37, 0x08),
                             ("unknown-sa-child", 36, 0x08), ("unknown-sa-info-response", 37, 0x28),
                             ("unknown-sa-init-r", 34, 0x08)]:
        def fn(rec, exch=exch, flags=flags):
            c = rec.conn()
            body = os.urandom(64)
            m = message(os.urandom(8), os.urandom(8), [(SK, body)], 0x20, exch, flags, 1)
            c.exchange(m, wait=1.5)
        s(sid, "a message for an SA that does not exist, exchange %d" % exch, fn)
    s("unknown-sa-v1-exch", "IKEv1 exchange 2 with the IKEv2 version",
      lambda rec: rec.conn().exchange(message(os.urandom(8), bytes(8), [(SA1, os.urandom(32))], 0x20,
                                              2, 0x00), wait=1.5))


@group("v2-duplicate")
def v2_duplicate(run):
    def dup(rec):
        out, parsed, dh, msg, nonce = init_once(rec)
        c = rec.conns[-1]
        c.exchange(msg, note="the same bytes again", wait=2)
        c.exchange(msg, note="and again", wait=2)

    run.scenario("duplicate-init", "IKE_SA_INIT repeated", dup)

    def changed(rec):
        c = rec.conn()
        spi = os.urandom(8)
        dh = DH(14)
        c.exchange(sa_init_msg(c, spi, dh, nonce=os.urandom(32)), wait=2)
        c.exchange(sa_init_msg(c, spi, dh, nonce=os.urandom(32)), note="same SPI, new nonce",
                   wait=2)

    run.scenario("same-spi-new-message", "a second IKE_SA_INIT with the same initiator SPI",
                 changed)

    def moved(rec):
        out, parsed, dh, msg, nonce = init_once(rec)
        c2 = rec.conn()
        c2.exchange(msg, note="the same bytes from another port", wait=2)

    run.scenario("duplicate-new-port", "IKE_SA_INIT repeated from another source port", moved)


@group("v2-auth")
def v2_auth(run):
    s = run.scenario

    def auth(sid, about, suite=None, port=500, then=None, **kw):
        def fn(rec):
            v = V2Session(rec, suite, port=port)
            v.auth(**kw)
            if then:
                then(v)
        s(sid, about, fn)

    auth("psk-ok", "the right key and identity", then=lambda v: v.delete())
    auth("psk-ok-ts-mismatch", "the right key, traffic selectors that do not intersect",
         ts=(("192.168.200.1", "192.168.200.9"),), then=lambda v: v.delete())
    auth("psk-ok-no-child", "the right key, childless IKE_AUTH", child=False,
         then=lambda v: v.delete())
    auth("psk-ok-gcm", "the right key, AES-GCM and group 19",
         suite=Suite(encr=20, keylen=256, prf_id=6, integ=None, dh=19), then=lambda v: v.delete())
    auth("psk-wrong", "a wrong key", psk=b"not-the-key")
    auth("psk-wrong-gcm", "a wrong key, AES-GCM and group 19",
         suite=Suite(encr=20, keylen=256, prf_id=6, integ=None, dh=19), psk=b"not-the-key")
    auth("id-unknown-domain", "an identity outside the configured domain",
         identity=b"jsmith@kestrel.test")
    auth("id-unknown-user", "an unknown user of the domain with the staff key",
         identity=b"nobody@northwind-trading.example", then=lambda v: v.delete())
    auth("id-unknown-user-wrong-key", "an unknown user of the domain, wrong key",
         identity=b"nobody@northwind-trading.example", psk=b"not-the-key")
    auth("id-fqdn", "an FQDN identity", idtype=2, identity=b"attacker.kestrel.test")
    auth("id-ipv4", "an IPv4 identity", idtype=1, identity=bytes([192, 0, 2, 7]))
    auth("id-keyid", "a key identifier identity", idtype=11, identity=b"northwind-partners")
    auth("idr-right", "the responder identity asked for", idr=(2, b"vpn.northwind-trading.example"),
         then=lambda v: v.delete())
    auth("idr-wrong", "a responder identity it does not have",
         idr=(2, b"other.northwind-trading.example"))
    auth("no-auth", "no AUTH payload (asks for EAP)", omit_auth=True)
    auth("auth-method-rsa", "method 1 with random bytes, no certificate", method=1,
         auth=os.urandom(256))
    auth("auth-method-99", "an unknown authentication method", method=99)
    auth("auth-short", "a shared-key AUTH of 4 bytes", auth=b"\x00\x01\x02\x03")
    auth("auth-empty", "an empty shared-key AUTH", auth=b"")
    auth("msgid-2", "IKE_AUTH with message ID 2", msgid=2, wait=1.5)
    auth("msgid-0", "IKE_AUTH with message ID 0", msgid=0, wait=1.5)

    def two(rec):
        v = V2Session(rec)
        m = v.seal(35, v.auth_payloads(psk=b"not-the-key"), 1)
        v.c.exchange(m, note="IKE_AUTH wrong key", wait=3)
        v.c.exchange(m, note="the same bytes again", wait=1.5)
        v.next_id = 2
        v.request(35, v.auth_payloads(), msgid=2, note="IKE_AUTH right key after the failure",
                  wait=1.5)
        v.request(37, [], msgid=2, note="INFORMATIONAL after the failure", wait=1.5)

    s("after-failure", "what follows a failed IKE_AUTH", two)

    def ok_again(rec):
        v = V2Session(rec)
        m = v.seal(35, v.auth_payloads(), 1)
        v.c.exchange(m, note="IKE_AUTH", wait=3)
        v.c.exchange(m, note="the same bytes again", wait=1.5)
        v.next_id = 2
        v.request(37, [], note="empty INFORMATIONAL (liveness)")
        v.delete()

    s("after-success", "a repeated IKE_AUTH and a liveness check after success", ok_again)

    def integrity(rec):
        v = V2Session(rec)
        m = bytearray(v.seal(35, v.auth_payloads(), 1))
        m[-1] ^= 1
        v.c.exchange(bytes(m), note="corrupted checksum", wait=1.5)
        v.request(35, v.auth_payloads(), msgid=1, note="then the intact message", wait=3)
        v.delete()

    s("integrity", "an IKE_AUTH whose checksum does not verify", integrity)

    def chain_bad(rec):
        v = V2Session(rec)
        # An inner payload whose length runs past the decrypted data.
        first, body = IDI, struct.pack("!BBH", 0, 0, 400) + b"abcd"
        d = sk_seal(v.suite, v.keys, True, v.hdr(35, 1), first, body)
        v.c.send(d, "inner length too large")
        r = v.c.recv(2)
        if r:
            v.rec.plain("recv", v.open_replies([r]))

    s("inner-malformed", "a decrypted payload chain that does not parse", chain_bad)

    def no_idi(rec):
        v = V2Session(rec)
        pl = [x for x in v.auth_payloads() if x[0] != IDI]
        v.request(35, pl, note="IKE_AUTH without IDi")

    s("no-idi", "IKE_AUTH without IDi", no_idi)

    def crit_inner(rec):
        v = V2Session(rec)
        v.request(35, v.auth_payloads(extra=[(200, b"abcd", 0x80)]), note="critical unknown")

    s("inner-critical", "an unknown critical payload inside IKE_AUTH", crit_inner)

    def early(exch):
        def fn(rec):
            v = V2Session(rec)
            v.request(exch, [], note="exchange %d before IKE_AUTH" % exch, wait=1.5)
            v.next_id = 1
            v.request(35, v.auth_payloads(), msgid=1, note="then IKE_AUTH", wait=3)
            v.delete()
        return fn

    s("informational-before-auth", "INFORMATIONAL in a half-open SA", early(37))
    s("child-sa-before-auth", "CREATE_CHILD_SA in a half-open SA", early(36))

    def unknown_exchange(rec):
        v = V2Session(rec)
        v.request(99, [], note="exchange 99", wait=1.5)

    s("exchange-99-in-sa", "an unknown exchange type inside the SA", unknown_exchange)

    def fragments(rec, suite=None, psk=b"Nw-Staff-Tunnel-2026", parts=3):
        v = V2Session(rec, suite)
        first, body = chain(v.auth_payloads(psk=psk))
        size = (len(body) + parts - 1) // parts
        chunks = [body[i * size:(i + 1) * size] for i in range(parts)]
        dgrams = [sk_seal(v.suite, v.keys, True, v.hdr(35, 1), first if i == 0 else 0, ch,
                          (i + 1, parts)) for i, ch in enumerate(chunks)]
        v.request(35, [], msgid=1, note="fragment", datagrams=dgrams, wait=3)
        v.next_id = 2
        v.delete()

    s("fragmented-ok", "IKE_AUTH in three fragments", fragments)
    s("fragmented-wrong", "a wrong key, in three fragments",
      lambda rec: fragments(rec, psk=b"not-the-key"))

    # Certificates.
    def cert(sid, about, cert_name, key_name, method=14, idtype=3,
             identity=b"jsmith@northwind-trading.example", then=None, raw_cert=None, **kw):
        def fn(rec):
            v = V2Session(rec)
            v.auth(idtype=idtype, identity=identity, method=method, key=private_key(key_name),
                   cert=raw_cert or (cert_der(cert_name) if cert_name else None), **kw)
            if then:
                then(v)
        s(sid, about, fn)

    cert("cert-ok", "a certificate of the CA, method 14", "client", "client",
         then=lambda v: v.delete())
    cert("cert-ok-method1", "a certificate of the CA, method 1", "client", "client", method=1,
         then=lambda v: v.delete())
    cert("cert-untrusted", "a certificate of another CA", "client-untrusted", "client-untrusted")
    cert("cert-wrong-signature", "a certificate of the CA signed with another key", "client",
         "client-untrusted")
    cert("cert-no-cert", "a signature without a certificate", None, "client")
    cert("cert-id-mismatch", "a certificate that does not carry the identity", "client", "client",
         identity=b"mlopez@northwind-trading.example")
    cert("cert-gateway", "the gateway's own certificate as a user", "vpn", "vpn",
         idtype=2, identity=b"vpn.northwind-trading.example")
    cert("cert-garbage", "bytes that are not a certificate", None, "client",
         raw_cert=b"\x30\x82\xff\xffnot a certificate")

    def after_auth(rec):
        v = V2Session(rec)
        v.auth(child=False)
        spi = os.urandom(4)
        v.request(36, [(SA2, sa2([(1, 3, spi, ESP_AES256_SHA256)])), (NONCE2, os.urandom(32)),
                       (TSI, ts_payload([("0.0.0.0", "255.255.255.255")])),
                       (TSR, ts_payload([("10.20.0.1", "10.20.0.254")]))],
                  note="CREATE_CHILD_SA after IKE_AUTH")
        v.request(37, [], note="empty INFORMATIONAL afterwards")
        v.delete()

    s("after-success-create-child", "a child SA asked for after IKE_AUTH", after_auth)


@group("v2-cookie")
def v2_cookie(run):
    """Half-open thresholds from one source. Needs a fresh stock instance."""

    def flood(rec):
        seen = []
        for i in range(8):
            out, parsed, dh, msg, nonce = init_once(rec, wait=1.0)
            what = "silent"
            cookie = None
            if parsed:
                h, pl, d = parsed
                if find(pl, KE2) is not None:
                    what = "sa"
                else:
                    n = parse_notify2(find(pl, NOTIFY2))
                    what = "notify-%d" % n["type"]
                    if n["type"] == 16390:
                        cookie = n["data"]
            seen.append(what)
            if cookie is not None:
                c = rec.conns[-1]
                spi = msg[:8]
                again = sa_init_msg(c, spi, dh, None, NOTIFY_ALL, nonce, cookie=cookie)
                out2 = c.exchange(again, note="with the cookie", wait=1.0)
                if out2:
                    h = parse_header(out2[0])
                    pl = parse_chain(h["next"], out2[0][28:])
                    seen[-1] += " then " + ("sa" if find(pl, KE2) else "other")
                else:
                    seen[-1] += " then silent"
        rec.info["answers"] = seen

    run.scenario("flood", "eight IKE_SA_INITs from one source, cookies returned", flood)


@group("v2-cookie-rules")
def v2_cookie_rules(run):
    """What makes a cookie acceptable. Needs a fresh stock instance."""

    def rules(rec):
        for i in range(3):
            init_once(rec, wait=1.0)
        out, parsed, dh, msg, nonce = init_once(rec, wait=1.0)
        h, pl, d = parsed
        cookie = parse_notify2(find(pl, NOTIFY2))["data"]
        rec.info["cookie_len"] = len(cookie)
        c = rec.conns[-1]
        spi = msg[:8]

        def with_cookie(note, cookie, nonce=nonce, spi=spi, dh=dh, conn=c):
            conn.exchange(sa_init_msg(conn, spi, dh, None, NOTIFY_ALL, nonce, cookie=cookie),
                          note=note, wait=1.0)

        bad = bytes([cookie[0]]) + cookie[1:-1] + bytes([cookie[-1] ^ 1])
        with_cookie("last byte changed", bad)
        with_cookie("first byte changed", bytes([cookie[0] ^ 1]) + cookie[1:])
        with_cookie("truncated", cookie[:-1])
        with_cookie("extended", cookie + b"\x00")
        with_cookie("empty", b"")
        with_cookie("random", os.urandom(len(cookie)))
        with_cookie("another nonce", cookie, nonce=os.urandom(32))
        with_cookie("another SPI", cookie, spi=os.urandom(8))
        other = rec.conn()
        with_cookie("another port", cookie, conn=other)
        msg_tail = sa_init_msg(c, spi, dh, None, NOTIFY_ALL, nonce,
                               extra=[(NOTIFY2, notify2(16390, cookie))])
        c.exchange(msg_tail, note="cookie at the end", wait=1.0)
        init_once(rec, wait=1.0)
        init_once(rec, wait=1.0)

    run.scenario("cookie-rules", "variations of a returned cookie", rules)


@group("v2-timers")
def v2_timers(run):
    """Retransmissions and lifetimes. Needs a fresh stock instance; about three minutes."""

    def silent(rec):
        init_once(rec, wait=2.0)
        rec.conns[-1].listen(75)

    run.scenario("retransmit", "IKE_SA_INIT, then nothing for 75 s", silent)

    def lifetime(wait):
        def fn(rec):
            v = V2Session(rec)
            time.sleep(wait)
            v.auth(psk=b"not-the-key", wait=2)
        return fn

    run.scenario("half-open-25s", "IKE_AUTH 25 s after IKE_SA_INIT", lifetime(25))
    run.scenario("half-open-35s", "IKE_AUTH 35 s after IKE_SA_INIT", lifetime(35))

    def duplicate_late(rec):
        out, parsed, dh, msg, nonce = init_once(rec)
        time.sleep(35)
        rec.conns[-1].exchange(msg, note="the same bytes 35 s later", wait=2)

    run.scenario("duplicate-late", "IKE_SA_INIT repeated after its lifetime", duplicate_late)


@group("v2-natt")
def v2_natt(run):
    def on4500(rec):
        init_once(rec, port=4500)

    run.scenario("sa-init-4500", "IKE_SA_INIT on port 4500 with the non-ESP marker", on4500)

    def raw4500(data, wait=1.5):
        return lambda rec: rec.conn(4500).exchange(data, wait=wait)

    run.scenario("keepalive", "a NAT keepalive", raw4500(b"\xff"))
    run.scenario("esp", "an ESP packet for no SA", raw4500(os.urandom(4) + os.urandom(60)))
    run.scenario("marker-only", "the marker alone", raw4500(MARKER))
    run.scenario("no-marker", "an IKE message without the marker on 4500", lambda rec: (
        lambda c: c.exchange(sa_init_msg(c, os.urandom(8), DH(14)), wait=1.5))(rec.conn(4500)))
    run.scenario("marker-on-500", "the marker on port 500", lambda rec: (
        lambda c: c.exchange(MARKER + sa_init_msg(c, os.urandom(8), DH(14)), wait=1.5))(rec.conn()))

    def floated(rec):
        v = V2Session(rec, port=500)
        c = rec.conn(4500)
        m = v.seal(35, v.auth_payloads(), 1)
        v.c, v.port = c, 4500
        c.exchange(MARKER + m, note="IKE_AUTH floated to 4500", wait=3)
        v.next_id = 2
        v.delete()

    run.scenario("float", "IKE_SA_INIT on 500, IKE_AUTH on 4500", floated)


# --- IKEv1 ------------------------------------------------------------------------------------

DEF1 = attrs1("aes256", "sha1", 1, 14)
ALL_VIDS = (VID_XAUTH, VID_DPD, VID_FRAG, VID_NATT_RFC3947, VID_NATT_03, VID_NATT_02N,
            VID_NATT_02)


def v1_msg1(spi, sa, vids=(), extra=(), exch=2, version=0x10, flags=0, msgid=0, spi_r=bytes(8),
            length=None):
    payloads = [(SA1, sa)] + [(VID1, v) for v in vids] + list(extra)
    return message(spi, spi_r, payloads, version, exch, flags, msgid, length)


def v1_first(rec, transforms=None, vids=(), port=500, wait=2.0, sa=None, **kw):
    c = rec.conn(port)
    spi = os.urandom(8)
    sa = sa if sa is not None else sa1(transforms if transforms is not None else [DEF1])
    msg = v1_msg1(spi, sa, vids, **kw)
    return c.exchange(MARKER + msg if port == 4500 else msg, wait=wait)


class V1Session:
    """IKEv1 main or aggressive mode with a pre-shared key, XAUTH, every message recorded."""

    def __init__(self, rec, auth=65001, psk=b"Nw-Staff-Tunnel-2026", enc="aes256", hsh="sha1",
                 group=14, vids=(VID_XAUTH, VID_DPD, VID_NATT_RFC3947), port=500, ident=None):
        self.rec = rec
        self.c = rec.conn(port)
        self.port = port
        self.auth, self.psk, self.enc, self.hsh, self.group = auth, psk, enc, hsh, group
        self.vids = vids
        self.cky_i = os.urandom(8)
        self.cky_r = bytes(8)
        self.h = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256,
                  "sha384": hashlib.sha384, "sha512": hashlib.sha512}[hsh]
        self.ident = ident or (1, socket.inet_aton(self.c.ip))
        self.iv = None
        self.phase1_iv = None
        self.mid_iv = {}
        self.natd = VID_NATT_RFC3947 in vids

    def send(self, data, note=""):
        self.c.send(MARKER + data if self.port == 4500 else data, note)

    def recv(self, wait=2.0):
        r = self.c.recv(wait)
        if r is None:
            return None
        return r[4:] if self.port == 4500 else r

    def transaction_reply(self, msg, msgid, note=""):
        pass

    def mm1(self, transforms=None):
        attrs = attrs1(self.enc, self.hsh, self.auth, self.group)
        self.sa_body = sa1(transforms or [attrs])
        m = v1_msg1(self.cky_i, self.sa_body, self.vids)
        self.send(m, "MM1")
        r = self.recv(5)
        if r is None:
            raise RuntimeError("no MM2")
        self.cky_r = parse_header(r)["spi_r"]
        return r

    def natd_hashes(self):
        def h(ip, port):
            return self.h(self.cky_i + self.cky_r + socket.inet_aton(ip) +
                          struct.pack("!H", port)).digest()
        return [(NATD_RFC, h(self.c.rec.target, self.port)), (NATD_RFC, h(self.c.ip, self.c.sport))]

    def mm3(self):
        self.dh = DH(self.group)
        self.ni = os.urandom(32)
        payloads = [(KE1, self.dh.public), (NONCE1, self.ni)]
        if self.natd:
            payloads += self.natd_hashes()
        m = message(self.cky_i, self.cky_r, payloads, 0x10, 2, 0)
        self.send(m, "MM3")
        r = self.recv(5)
        if r is None:
            raise RuntimeError("no MM4")
        h = parse_header(r)
        pl = parse_chain(h["next"], r[28:])
        self.gxr = find(pl, KE1)
        self.nr = find(pl, NONCE1)
        if self.gxr is None:
            raise RuntimeError("MM3 refused")
        keylen = 32 if self.enc == "aes256" else 16
        self.keys = Keys1(self.h, self.psk, self.ni, self.nr, self.dh.shared(self.gxr), self.cky_i,
                          self.cky_r, keylen)
        self.iv = self.keys.iv1(self.dh.public, self.gxr)
        return r

    def hash_i(self, idbody):
        k = self.keys
        return prf(self.h, k.skeyid, self.dh.public + self.gxr + self.cky_i + self.cky_r +
                   self.sa_body + idbody)

    def mm5(self, ident=None, hash_override=None, note="MM5", wait=4.0, extra=()):
        idtype, data = ident or self.ident
        idbody = struct.pack("!BBH", idtype, 17 if idtype == 1 else 0, 500 if idtype == 1 else 0) + data
        hsh = hash_override or self.hash_i(idbody)
        payloads = [(ID1, idbody), (HASH1, hsh)] + list(extra)
        first, body = chain(payloads)
        m, self.iv = enc_message1(self.cky_i, self.cky_r, first, body, 2, 0, self.keys.enc,
                                  self.iv)
        self.send(m, note)
        self.rec.plain("send", describe(first, body))
        return self.drain(wait)

    def drain(self, wait=3.0, linger=0.3):
        """Every message that follows, decrypted where the keys allow it."""
        got = []
        r = self.recv(wait)
        while r is not None:
            got.append(self.open(r))
            r = self.recv(linger)
        return got

    def open(self, r):
        h = parse_header(r)
        if not h["flags"] & 1:
            d = describe(h["next"], r[28:])
            self.rec.plain("recv", {"clear": d, "exchange": h["exchange"], "msgid": h["msgid"]})
            return {"header": h, "plain": d, "encrypted": False, "raw": r}
        if h["exchange"] == 2:
            iv = self.iv
        else:
            iv = self.keys.iv2(self.phase1_iv or self.iv, h["msgid"])
            iv = self.mid_iv.get(h["msgid"], iv)
        try:
            _, plain, last = dec_message1(r, self.keys.enc, iv)
        except Exception as e:
            self.rec.plain("recv", {"undecryptable": str(e), "exchange": h["exchange"]})
            return {"header": h, "plain": None, "encrypted": True, "raw": r}
        if h["exchange"] == 2:
            self.iv = self.phase1_iv = last
        else:
            self.mid_iv[h["msgid"]] = last
        d = describe(h["next"], plain)
        total = sum(4 + len(bytes.fromhex(x["body"])) for x in d)
        self.rec.plain("recv", {"payloads": d, "exchange": h["exchange"], "msgid": h["msgid"],
                                "padding": plain[total:].hex()})
        return {"header": h, "plain": d, "encrypted": True, "raw": r}

    def main(self, **kw):
        self.mm1()
        self.mm3()
        return self.mm5(**kw)

    # Transaction (exchange 6) and informational (exchange 5) messages.
    def send_encrypted(self, exch, msgid, payloads, note):
        hdr_payloads = [(HASH1, bytes(self.h().digest_size))] + payloads
        _, body = chain(hdr_payloads)
        rest = body[4 + self.h().digest_size:]
        digest = prf(self.h, self.keys.a, struct.pack("!I", msgid) + rest)
        first, body = chain([(HASH1, digest)] + payloads)
        iv = self.mid_iv.get(msgid) or self.keys.iv2(self.phase1_iv, msgid)
        m, last = enc_message1(self.cky_i, self.cky_r, first, body, exch, msgid, self.keys.enc, iv)
        self.mid_iv[msgid] = last
        self.send(m, note)
        self.rec.plain("send", {"payloads": describe(first, body), "exchange": exch,
                                "msgid": msgid})

    def cfg(self, msgid, cfg_type, identifier, attributes, note):
        self.send_encrypted(6, msgid, [(ATTR1, cfg_attrs(cfg_type, identifier, attributes))], note)

    def xauth(self, got, user=b"jsmith", password=b"Northwind2026!", mode_config=True,
              after=True):
        """Answers the XAUTH request among `got`, acknowledges the status, asks for a
        configuration."""
        req = [g for g in got if g["header"]["exchange"] == 6]
        if not req:
            raise RuntimeError("no XAUTH request")
        msgid = req[-1]["header"]["msgid"]
        attr = parse_cfg(bytes.fromhex([p for p in req[-1]["plain"] if p["type"] == ATTR1][0]["body"]))
        ident = attr["identifier"]
        self.cfg(msgid, 2, ident, [(16521, user), (16522, password)], "XAUTH reply")
        status = self.drain(3)
        if not status:
            return
        smid = status[-1]["header"]["msgid"]
        sattr = parse_cfg(bytes.fromhex([p for p in status[-1]["plain"] if p["type"] == ATTR1][0]["body"]))
        ok = [a for a in sattr["attributes"] if a[0] == 16527]
        self.cfg(smid, 4, sattr["identifier"], [], "XAUTH status acknowledgement")
        self.drain(1.0)
        if ok and ok[0][1] == 1 and mode_config:
            self.cfg(0x11223344, 1, 0x1234, [(1, b""), (2, b""), (3, b""), (4, b""),
                                             (7, b""), (28672, b""), (28673, b""), (28676, b"")],
                     "mode-config request")
            self.drain(3)

    def quick(self, note="quick mode"):
        """A quick mode request (random key material: it is only to see the answer)."""
        mid = 0x0A0B0C0D
        nonce = os.urandom(16)
        sa = struct.pack("!II", 1, 1) + struct.pack("!BBHBBBB", 0, 0, 8 + 4 + 8 + 12, 1, 3, 4, 1) + \
            os.urandom(4) + struct.pack("!BBHBBH", 0, 0, 20, 1, 12, 0) + tv(6, 1) + tv(5, 2) + \
            tv(4, 1)
        ids = [struct.pack("!BBH4s", 1, 0, 0, socket.inet_aton(self.c.ip)),
               struct.pack("!BBH4s4s", 4, 0, 0, socket.inet_aton("10.20.0.0"),
                           socket.inet_aton("255.255.0.0"))]
        self.send_encrypted(32, mid, [(SA1, sa), (NONCE1, nonce), (ID1, ids[0]), (ID1, ids[1])],
                            note)
        self.drain(3)

    def dpd(self, seq=1, note="R-U-THERE"):
        body = struct.pack("!IBBH", 1, 1, 16, 36136) + self.cky_i + self.cky_r + struct.pack("!I", seq)
        self.send_encrypted(5, 0x55667788 + seq, [(NOTIFY1, body)], note)
        self.drain(2)

    def delete(self):
        body = struct.pack("!IBBH", 1, 1, 16, 1) + self.cky_i + self.cky_r
        self.send_encrypted(5, 0x99887766, [(DELETE1, body)], "delete")
        self.drain(0.5)


@group("probes")
def probes(run):
    """Questions the other groups leave open about identifiers and filters."""
    s = run.scenario
    for sid, about, vids in [
        ("vid-frag-c0", "fragmentation identifier with flag bytes c0000000",
         (VID_FRAG + bytes([0xC0, 0, 0, 0]),)),
        ("vid-frag-80", "fragmentation identifier with flag bytes 80000000",
         (VID_FRAG + bytes([0x80, 0, 0, 0]),)),
        ("natt-02-then-02n", "draft-02 then draft-02 with newline", (VID_NATT_02, VID_NATT_02N)),
        ("natt-02n-then-02", "draft-02 with newline then draft-02", (VID_NATT_02N, VID_NATT_02)),
    ]:
        s(sid, about, lambda rec, vids=vids: v1_first(rec, vids=vids))

    def probe(sid, about, make, wait=1.0):
        def fn(rec):
            c = rec.conn()
            c.exchange(make(c, os.urandom(8)), wait=wait)
        s(sid, about, fn)

    for exch in (1, 2, 4, 5, 6, 20, 32, 33, 35, 36, 37, 43, 44, 115, 255):
        probe("v3-exchange-%d" % exch, "major version 3, exchange type %d" % exch,
              lambda c, p, exch=exch: sa_init_msg(c, p, DH(14), version=0x30, exch=exch))
    for t, body in [(35, b"\x02\0\0\0x.example"), (37, b"\x04certificate"),
                    (39, b"\x02\0\0\0" + bytes(32)), (42, b"\x01\0\0\0"),
                    (44, bytes(8)), (47, b"\x01\0\0\0")]:
        s("sa-init-with-%d" % t, "a payload of type %d in the clear in IKE_SA_INIT" % t,
          lambda rec, t=t, body=body: init_once(rec, extra=[(t, body)]))


@group("v1-main")
def v1_main(run):
    s = run.scenario

    def first(sid, about, **kw):
        s(sid, about, lambda rec: v1_first(rec, **kw))

    first("base", "one transform aes256-sha1-modp2048 PSK")
    first("base-vids", "the same with the usual vendor identifiers",
          vids=(VID_XAUTH, VID_DPD, VID_NATT_RFC3947))
    first("base-all-vids", "with every NAT-T, DPD, XAUTH and fragmentation identifier",
          vids=ALL_VIDS)
    for sid, vid in [("vid-xauth", VID_XAUTH), ("vid-dpd", VID_DPD), ("vid-frag", VID_FRAG),
                     ("vid-natt-rfc3947", VID_NATT_RFC3947), ("vid-natt-03", VID_NATT_03),
                     ("vid-natt-02", VID_NATT_02), ("vid-natt-02n", VID_NATT_02N),
                     ("vid-unknown", b"rshoney-lab-unknown")]:
        first(sid, "only " + sid[4:], vids=(vid,))
    first("vids-natt-order", "draft-02n before RFC 3947", vids=(VID_NATT_02N, VID_NATT_RFC3947))
    first("vids-natt-drafts", "the drafts only", vids=(VID_NATT_02, VID_NATT_02N, VID_NATT_03))

    for enc in ("3des", "des", "aes128", "aes192", "aes256", "camellia128", "cast", "blowfish"):
        first("enc-" + enc, "only " + enc, transforms=[attrs1(enc, "sha1", 1, 14)])
    for h in ("md5", "sha1", "sha256", "sha384", "sha512"):
        first("hash-" + h, "only " + h, transforms=[attrs1("aes256", h, 1, 14)])
    for g in (1, 2, 5, 14, 15, 16, 19, 20, 21, 24, 31):
        first("group-%d" % g, "only group %d" % g, transforms=[attrs1("aes256", "sha256", 1, g)])
    for m in (1, 2, 3, 4, 5, 9, 65001, 65002, 65003, 65005):
        first("auth-%d" % m, "authentication method %d" % m, transforms=[attrs1(auth=m)])
    first("ike-scan-default", "the eight transforms of ike-scan's default",
          transforms=[attrs1(e, h, 1, g, 28800, True) for g in (2, 1) for e in ("3des", "des")
                      for h in ("sha1", "md5")])
    first("ike-scan-default-reordered", "the same, another order",
          transforms=[attrs1(e, h, 1, g, 28800, True) for e in ("des", "3des")
                      for h in ("md5", "sha1") for g in (1, 2)])
    first("order-weak-first", "3des-md5 before aes256-sha256",
          transforms=[attrs1("3des", "md5", 1, 14), attrs1("aes256", "sha256", 1, 14)])
    first("order-strong-first", "aes256-sha256 before aes128-sha1",
          transforms=[attrs1("aes256", "sha256", 1, 14), attrs1("aes128", "sha1", 1, 14)])
    first("order-auth", "XAUTH-PSK, then PSK",
          transforms=[attrs1(auth=65001), attrs1(auth=1)])
    first("order-auth-rsa", "RSA, then PSK", transforms=[attrs1(auth=3), attrs1(auth=1)])
    first("second-transform", "the first transform unacceptable",
          transforms=[attrs1("des", "md5", 1, 1), DEF1])
    first("lifetime-86400", "lifetime 86400", transforms=[attrs1(life=86400)])
    first("lifetime-long", "lifetime as four bytes", transforms=[attrs1(life=86400, long_life=True)])
    first("lifetime-huge", "lifetime 2^31", transforms=[attrs1(life=1 << 31, long_life=True)])
    first("lifetime-none", "no lifetime", transforms=[attrs1(life=None)])
    first("lifetime-60", "lifetime 60", transforms=[attrs1(life=60)])
    first("attribute-order", "attributes in another order",
          transforms=[attrs1(order=["life", "auth", "group", "hash", "keylen", "enc"])])
    first("attribute-unknown", "an unknown attribute", transforms=[attrs1(extra=tv(16000, 1))])
    first("attribute-prf", "with a PRF attribute", transforms=[attrs1(extra=tv(13, 2))])
    first("attribute-kilobytes", "a lifetime in kilobytes",
          transforms=[attrs1(extra=tv(11, 2) + tlv(12, struct.pack("!I", 4608000)))])
    first("aes-no-keylen", "AES without a key length",
          transforms=[tv(1, 7) + tv(2, 2) + tv(4, 14) + tv(3, 1)])
    first("transform-id-2", "transform identifier 2", sa=sa1([DEF1], ids=[2]))
    first("transform-num-7", "transform number 7", sa=sa1([DEF1], tnums=[7]))
    first("proposal-num-3", "proposal number 3", sa=sa1([DEF1], pnum=3))
    first("proposal-spi", "a proposal with an SPI", sa=sa1([DEF1], spi=os.urandom(8)))
    first("two-proposals", "two proposals",
          sa=sa1([], proposals=[[attrs1("des", "md5", 1, 1)], [DEF1]]))
    first("protocol-3", "protocol ESP", sa=sa1([DEF1], proto=3))
    first("doi-0", "DOI 0", sa=sa1([DEF1], doi=0))
    first("situation-3", "situation 3", sa=sa1([DEF1], situation=3))
    first("no-transform", "a proposal without transforms", sa=sa1([]))
    first("empty-sa", "an empty SA body", sa=b"")
    first("nothing-acceptable", "only des-md5-modp768", transforms=[attrs1("des", "md5", 1, 1)])
    first("msgid-1", "message ID 1", msgid=1)
    first("flags-encrypted", "the encryption flag on MM1", flags=1)
    first("flags-commit", "the commit flag", flags=2)
    first("version-11", "version 1.1", version=0x11)
    first("version-00", "version 0.0", version=0)
    first("version-20-shape", "a v1 message with version 2.0", version=0x20)
    first("version-30", "version 3.0", version=0x30)
    first("payload-unknown", "an unknown payload after SA", extra=[(200, b"abcd")])
    first("exchange-0", "exchange 0", exch=0)
    first("exchange-1", "base exchange", exch=1)
    first("exchange-3", "authentication only", exch=3)
    first("exchange-6", "transaction without SA", exch=6)
    first("exchange-32", "quick mode without SA", exch=32)
    first("exchange-99", "exchange 99", exch=99)
    first("responder-cookie", "a responder cookie that matches nothing", spi_r=os.urandom(8))
    first("len-larger", "header length beyond the datagram", length=4000)
    first("len-smaller", "header length short", length=60)
    s("informational-clear", "an unencrypted informational without an SA",
      lambda rec: rec.conn().exchange(message(os.urandom(8), bytes(8), [(NOTIFY1, struct.pack(
          "!IBBH", 1, 1, 0, 16))], 0x10, 5, 0, 1), wait=1.5))
    s("truncated", "MM1 cut in half", lambda rec: (lambda c: c.exchange(
        v1_msg1(os.urandom(8), sa1([DEF1]))[:40], wait=1.5))(rec.conn()))
    s("garbage", "not IKE", lambda rec: rec.conn().exchange(os.urandom(64), wait=1.5))

    def dup(rec):
        c = rec.conn()
        m = v1_msg1(os.urandom(8), sa1([DEF1]))
        c.exchange(m, wait=2)
        c.exchange(m, note="again", wait=2)

    s("duplicate-mm1", "MM1 repeated", dup)

    def cookie_change(rec):
        c = rec.conn()
        cky = os.urandom(8)
        c.exchange(v1_msg1(cky, sa1([DEF1])), wait=2)
        c.exchange(v1_msg1(cky, sa1([attrs1("aes128", "sha1", 1, 14)])), note="same cookie, new SA",
                   wait=2)

    s("same-cookie-new-sa", "a second MM1 with the same initiator cookie", cookie_change)


def server_view(v, got, server_psk):
    """Decrypts the reply to a wrong-key message with the keys the responder derived from its
    own pre-shared key (this side knows the Diffie-Hellman secret, so it can)."""
    keys = Keys1(v.h, server_psk, v.ni, v.nr, v.dh.shared(v.gxr), v.cky_i, v.cky_r,
                 32 if v.enc == "aes256" else 16)
    sent = [bytes.fromhex(e["hex"]) for e in v.rec.steps if e["dir"] == "send"][-1]
    ivs = {"initial": keys.iv1(v.dh.public, v.gxr), "last-block-received": sent[-16:]}
    for g in got:
        h = g["header"]
        if h["exchange"] == 2 or not g["encrypted"]:
            continue
        for name, base in ivs.items():
            try:
                _, plain, _ = dec_message1(g["raw"], keys.enc, keys.iv2(base, h["msgid"]))
                d = describe(h["next"], plain)
            except Exception:
                continue
            if d and d[0]["type"] == HASH1:
                total = sum(4 + len(bytes.fromhex(x["body"])) for x in d)
                v.rec.plain("recv", {"payloads": d, "exchange": h["exchange"],
                                     "msgid": h["msgid"], "padding": plain[total:].hex(),
                                     "decrypted-with": "the responder's key, IV base " + name})
                break


@group("v1-main-full")
def v1_main_full(run):
    s = run.scenario

    def mm(sid, about, fn, **kw):
        def run_fn(rec):
            v = V1Session(rec, **kw)
            fn(v)
        s(sid, about, run_fn)

    def ok(v, **kw):
        got = v.main()
        v.xauth(got, **kw)
        v.delete()

    mm("xauth-ok", "XAUTH-PSK, right user and password, mode-config", ok)
    mm("xauth-bad-password", "a wrong password",
       lambda v: ok(v, password=b"wrong"))
    mm("xauth-unknown-user", "an unknown user", lambda v: ok(v, user=b"nobody", password=b"x"))
    mm("xauth-no-modecfg", "right user, no mode-config, quick mode",
       lambda v: (v.xauth(v.main(), mode_config=False), v.quick(), v.delete()))
    mm("xauth-ok-dpd", "right user, then DPD",
       lambda v: (v.xauth(v.main()), v.dpd(1), v.dpd(2), v.delete()))
    mm("psk-plain", "plain PSK (method 1) on the XAUTH connection",
       lambda v: (v.main(), v.drain(2)), auth=1)
    mm("psk-wrong", "a wrong pre-shared key",
       lambda v: (v.mm1(), v.mm3(), server_view(v, v.mm5(), b"Nw-Staff-Tunnel-2026")),
       psk=b"not-the-key")
    mm("psk-wrong-retransmit", "a wrong key, then the same MM5 again",
       lambda v: (v.mm1(), v.mm3(), v.mm5(),
                  v.send(bytes.fromhex([e for e in v.rec.steps if e.get("note") == "MM5"][0]["hex"]),
                         "MM5 again"), v.drain(2)), psk=b"not-the-key")
    mm("id-unknown-fqdn", "the right key, an unknown FQDN identity",
       lambda v: (v.mm1(), v.mm3(), v.drain_after(v.mm5(ident=(2, b"stranger.kestrel.test")))))
    mm("id-unknown-ip", "the right key, another address as identity",
       lambda v: (v.mm1(), v.mm3(), v.mm5(ident=(1, bytes([192, 0, 2, 9])))))
    mm("hash-wrong", "the right key, a wrong HASH_I",
       lambda v: (v.mm1(), v.mm3(), v.mm5(hash_override=os.urandom(20))))
    mm("sha256-aes128", "XAUTH with aes128-sha256",
       lambda v: (ok(v)), enc="aes128", hsh="sha256")
    mm("group-19", "XAUTH with group 19", ok, group=19, hsh="sha256")
    mm("no-natt", "no NAT-T vendor identifier", lambda v: (ok(v)), vids=(VID_XAUTH,))
    mm("no-xauth-vid", "no XAUTH vendor identifier", lambda v: (ok(v)), vids=())
    mm("natt-draft02", "draft-02n NAT-T: MM3 and MM4",
       lambda v: (v.mm1(), v.mm3()), vids=(VID_NATT_02N,))
    mm("natt-draft02-newline", "draft-02 NAT-T (with the newline): MM3 and MM4",
       lambda v: (v.mm1(), v.mm3()), vids=(VID_NATT_02,))
    mm("natt-draft03", "draft-03 NAT-T: MM3 and MM4",
       lambda v: (v.mm1(), v.mm3()), vids=(VID_NATT_03,))

    def bad_mm3(sid, about, payloads_of):
        def fn(rec):
            v = V1Session(rec)
            v.mm1()
            v.dh = DH(14)
            payloads = payloads_of(v)
            v.send(message(v.cky_i, v.cky_r, payloads, 0x10, 2, 0), "MM3")
            v.drain(2)
        s(sid, about, fn)

    bad_mm3("mm3-short-ke", "KE of 128 bytes for group 14",
            lambda v: [(KE1, os.urandom(128)), (NONCE1, os.urandom(32))])
    bad_mm3("mm3-no-nonce", "MM3 without nonce", lambda v: [(KE1, v.dh.public)])
    bad_mm3("mm3-no-ke", "MM3 without KE", lambda v: [(NONCE1, os.urandom(32))])
    bad_mm3("mm3-nonce-4", "a nonce of 4 bytes", lambda v: [(KE1, v.dh.public), (NONCE1, b"abcd")])
    bad_mm3("mm3-garbage", "MM3 that is garbage", lambda v: [(200, os.urandom(32))])
    bad_mm3("mm3-with-vid", "MM3 with a vendor identifier",
            lambda v: [(KE1, v.dh.public), (NONCE1, os.urandom(32)), (VID1, b"x" * 16)])
    bad_mm3("mm3-certreq", "MM3 with a certificate request",
            lambda v: [(KE1, v.dh.public), (NONCE1, os.urandom(32)), (CERTREQ1, b"\x04")])

    def mm5_garbage(rec):
        v = V1Session(rec)
        v.mm1()
        v.mm3()
        m = header(v.cky_i, v.cky_r, 5, 0x10, 2, 1, 0, 28 + 64) + os.urandom(64)
        v.send(m, "MM5 of random bytes")
        v.drain(2)

    s("mm5-garbage", "MM5 of random bytes", mm5_garbage)

    def mm5_clear(rec):
        v = V1Session(rec)
        v.mm1()
        v.mm3()
        v.send(message(v.cky_i, v.cky_r, [(ID1, bytes(8)), (HASH1, bytes(20))], 0x10, 2, 0),
               "MM5 in clear")
        v.drain(2)

    s("mm5-clear", "MM5 without encryption", mm5_clear)

    def floated(rec):
        v = V1Session(rec)
        v.mm1()
        v.mm3()
        v.c, v.port = rec.conn(4500), 4500
        got = v.mm5()
        v.xauth(got)
        v.delete()

    s("float", "MM5 floated to port 4500", floated)

    def fragmented(rec):
        v = V1Session(rec, vids=(VID_XAUTH, VID_DPD, VID_NATT_RFC3947, VID_FRAG))
        v.mm1()
        v.dh = DH(14)
        v.ni = os.urandom(32)
        payloads = [(KE1, v.dh.public), (NONCE1, v.ni)] + v.natd_hashes()
        whole = message(v.cky_i, v.cky_r, payloads, 0x10, 2, 0)
        half = len(whole) // 2
        for i, part in enumerate((whole[:half], whole[half:])):
            frag = struct.pack("!HBB", 1, i + 1, 1 if i else 0) + part
            v.send(message(v.cky_i, v.cky_r, [(FRAG1, frag)], 0x10, 2, 0), "fragment %d" % (i + 1))
        v.drain(2)

    s("fragmented-mm3", "MM3 in two fragments", fragmented)


@group("v1-aggr")
def v1_aggr(run):
    s = run.scenario

    def am1(v, idval, auth=1, group=14, transforms=None, vids=None):
        v.group = group
        v.dh = DH(group)
        v.ni = os.urandom(32)
        v.sa_body = sa1(transforms or [attrs1(v.enc, v.hsh, auth, group)])
        idtype, data = idval
        v.idbody = struct.pack("!BBH", idtype, 0, 0) + data
        payloads = [(SA1, v.sa_body), (KE1, v.dh.public), (NONCE1, v.ni), (ID1, v.idbody)]
        payloads += [(VID1, x) for x in (v.vids if vids is None else vids)]
        m = message(v.cky_i, bytes(8), payloads, 0x10, 4, 0)
        v.send(m, "AM1")
        r = v.recv(5)
        if r is None:
            return None
        h = parse_header(r)
        v.cky_r = h["spi_r"]
        v.rec.plain("recv", {"clear": describe(h["next"], r[28:]), "exchange": h["exchange"]})
        return r

    def am2_keys(v, r, psk):
        h = parse_header(r)
        pl = parse_chain(h["next"], r[28:])
        gxr, nr = find(pl, KE1), find(pl, NONCE1)
        v.gxr, v.nr = gxr, nr
        keylen = 32 if v.enc == "aes256" else 16
        v.keys = Keys1(v.h, psk, v.ni, nr, v.dh.shared(gxr), v.cky_i, v.cky_r, keylen)
        v.iv = v.keys.iv1(v.dh.public, gxr)
        v.rec.info["hash_r_ok"] = find(pl, HASH1) == prf(
            v.h, v.keys.skeyid, gxr + v.dh.public + v.cky_r + v.cky_i + v.sa_body + find(pl, ID1))

    def am3(v, wrong=False, encrypt=True, extra=()):
        h_i = prf(v.h, v.keys.skeyid, v.dh.public + v.gxr + v.cky_i + v.cky_r + v.sa_body +
                  v.idbody)
        if wrong:
            h_i = os.urandom(len(h_i))
        payloads = [(HASH1, h_i)] + v.natd_hashes() + list(extra)
        first, body = chain(payloads)
        if encrypt:
            m, v.iv = enc_message1(v.cky_i, v.cky_r, first, body, 4, 0, v.keys.enc, v.iv)
        else:
            m = header(v.cky_i, v.cky_r, first, 0x10, 4, 0, 0, 28 + len(body)) + body
        v.send(m, "AM3")
        v.rec.plain("send", describe(first, body))
        v.phase1_iv = v.iv
        v.mid_iv = {}
        return v.drain(3)

    ident = (11, b"northwind-partners")

    def full(psk=b"partners2019", ident=ident, wrong=False, encrypt=True, after=None, **kw):
        def fn(rec):
            v = V1Session(rec, psk=psk)
            r = am1(v, ident, **kw)
            if r is None:
                return
            if parse_header(r)["exchange"] != 4:
                return
            am2_keys(v, r, psk)
            am3(v, wrong=wrong, encrypt=encrypt)
            if after:
                after(v)
        return fn

    s("ok", "the right identity and key", full(after=lambda v: (v.dpd(1), v.delete())))
    s("ok-clear-am3", "AM3 in clear", full(encrypt=False, after=lambda v: v.delete()))
    def wrong_key(rec):
        v = V1Session(rec, psk=b"not-the-key")
        r = am1(v, ident)
        am2_keys(v, r, b"not-the-key")
        got = am3(v)
        server_view_aggressive(v, got, b"partners2019")

    def server_view_aggressive(v, got, server_psk):
        keys = Keys1(v.h, server_psk, v.ni, v.nr, v.dh.shared(v.gxr), v.cky_i, v.cky_r, 32)
        sent = [bytes.fromhex(e["hex"]) for e in v.rec.steps if e["dir"] == "send"][-1]
        ivs = {"initial": keys.iv1(v.dh.public, v.gxr), "last-block-received": sent[-16:]}
        for g in got:
            h = g["header"]
            if not g["encrypted"]:
                continue
            for name, base in ivs.items():
                try:
                    _, plain, _ = dec_message1(g["raw"], keys.enc, keys.iv2(base, h["msgid"]))
                    d = describe(h["next"], plain)
                except Exception:
                    continue
                if d and d[0]["type"] == HASH1:
                    total = sum(4 + len(bytes.fromhex(x["body"])) for x in d)
                    v.rec.plain("recv", {"payloads": d, "exchange": h["exchange"],
                                         "msgid": h["msgid"], "padding": plain[total:].hex(),
                                         "decrypted-with": "the responder's key, IV base " + name})
                    break

    s("wrong-key", "the right identity, a wrong key", wrong_key)
    s("wrong-hash", "the right identity, a random HASH_I", full(wrong=True))
    s("unknown-id", "an unknown key identifier", full(ident=(11, b"nobody")))
    s("id-fqdn", "an FQDN identity", full(ident=(2, b"northwind-partners")))
    s("id-ip", "an address identity", full(ident=(1, bytes([192, 0, 2, 9]))))
    s("id-email", "an e-mail identity", full(ident=(3, b"jsmith@northwind-trading.example")))
    s("id-empty", "an empty key identifier", full(ident=(11, b"")))
    s("xauth-auth", "XAUTHInitPreShared in aggressive mode", full(auth=65001))
    s("sha256", "aes256-sha256-modp2048", lambda rec: full()(rec))

    def only1(sid, about, **kw):
        def fn(rec):
            v = V1Session(rec)
            am1(v, ident, **kw)
        s(sid, about, fn)

    only1("group-2", "group 2", group=2)
    only1("group-5", "group 5", group=5)
    only1("group-1", "group 1", group=1)
    only1("group-19", "group 19", group=19)
    only1("no-vids", "no vendor identifiers", vids=())
    only1("all-vids", "every vendor identifier", vids=ALL_VIDS)
    only1("transforms", "several transforms",
          transforms=[attrs1("des", "md5", 1, 14), attrs1("aes128", "sha1", 1, 14),
                      attrs1("aes256", "sha256", 1, 14)])
    only1("nothing", "no acceptable transform",
          transforms=[attrs1("des", "md5", 1, 14)])

    def missing(sid, about, drop):
        def fn(rec):
            v = V1Session(rec)
            v.dh = DH(14)
            payloads = [(SA1, sa1([DEF1])), (KE1, v.dh.public), (NONCE1, os.urandom(32)),
                        (ID1, struct.pack("!BBH", 11, 0, 0) + b"northwind-partners")]
            payloads = [p for p in payloads if p[0] != drop]
            v.send(message(v.cky_i, bytes(8), payloads, 0x10, 4, 0), "AM1")
            v.drain(2)
        s(sid, about, fn)

    missing("no-ke", "AM1 without KE", KE1)
    missing("no-nonce", "AM1 without nonce", NONCE1)
    missing("no-id", "AM1 without identity", ID1)
    missing("no-sa", "AM1 without SA", SA1)


@group("v1-timers")
def v1_timers(run):
    """Retransmissions of an IKEv1 responder. Needs a fresh stock instance; several minutes."""
    s = run.scenario

    def mm1(rec):
        v = V1Session(rec)
        v.mm1()
        rec.conns[-1].listen(200)

    s("mm2-unanswered", "MM1, then nothing", mm1)


@group("v1-timers-am")
def v1_timers_am(run):
    def am(rec):
        v = V1Session(rec)
        v.dh = DH(14)
        payloads = [(SA1, sa1([DEF1])), (KE1, v.dh.public), (NONCE1, os.urandom(32)),
                    (ID1, struct.pack("!BBH", 11, 0, 0) + b"northwind-partners")]
        v.send(message(v.cky_i, bytes(8), payloads, 0x10, 4, 0), "AM1")
        v.c.listen(200)

    run.scenario("am2-unanswered", "AM1, then nothing", am)


@group("v1-timers-mm4")
def v1_timers_mm4(run):
    def mm3(rec):
        v = V1Session(rec)
        v.mm1()
        v.mm3()
        rec.conns[-1].listen(200)

    run.scenario("mm4-unanswered", "MM3, then nothing", mm3)


@group("v1-timers-xauth")
def v1_timers_xauth(run):
    def xauth(rec):
        v = V1Session(rec)
        v.main()
        v.drain(200, 200)

    run.scenario("xauth-unanswered", "the XAUTH request, then nothing", xauth)


@group("v1-flood")
def v1_flood(run):
    """Half-open limit of IKEv1 first messages from one source. Needs a fresh stock instance."""

    def flood(rec):
        seen = []
        for i in range(8):
            c = rec.conn()
            out = c.exchange(v1_msg1(os.urandom(8), sa1([DEF1])), wait=1.0)
            seen.append("answer" if out else "silent")
        rec.info["answers"] = seen

    run.scenario("flood", "eight MM1 from one source", flood)

    def mixed(rec):
        seen = []
        for i in range(3):
            c = rec.conn()
            out = c.exchange(v1_msg1(os.urandom(8), sa1([DEF1])), wait=1.0)
            seen.append("answer" if out else "silent")
        rec.info["answers"] = seen

    run.scenario("after-wait", "three more after the flood", mixed)


@group("dpd")
def dpd_group(run):
    """An instance with dpd_delay: what the gateway sends to an established, silent peer."""

    def v2(rec):
        v = V2Session(rec)
        v.auth()
        got = v.c.listen(40)
        for r in got:
            f, plain, _ = sk_open(v.suite, v.keys, False, r)
            rec.plain("recv", describe(f, plain))

    run.scenario("v2-silent", "IKEv2: authenticate, then stay silent", v2)

    def v1(rec):
        v = V1Session(rec)
        v.main()
        v.drain(40, 40)

    run.scenario("v1-silent", "IKEv1: authenticate, then stay silent", v1)


def _drain_after(self, got):
    return got


V1Session.drain_after = _drain_after


# --- Follow-up groups -------------------------------------------------------------------------
# Repeated requests, unprotected messages, protected messages that are wrong, MOBIKE and
# configuration requests, every IKEv2 payload type, IKEv1 authentication methods and stray
# payloads.

def again(rec, conn, note="the same bytes again", wait=2.0, session=None):
    """Sends the last datagram sent once more, from `conn`."""
    last = next(s for s in reversed(rec.steps) if s["dir"] == "send")
    conn.send(bytes.fromhex(last["hex"]), note)
    replies = []
    r = conn.recv(wait)
    while r is not None:
        replies.append(r)
        r = conn.recv(0.15)
    if session is not None and replies:
        decoded = session.open_replies(replies)
        if decoded is not None:
            rec.plain("recv", decoded)
    return replies


def sealed_raw(v, exch, msgid, first, plain, flags=0x08):
    """An SK message around exactly `plain` (the padding and its length byte included)."""
    suite, keys = v.suite, v.keys
    iv = os.urandom(16)
    tag = INTEGS[suite.integ][2]
    plen = 4 + len(iv) + len(plain) + tag
    hdr = header(v.spi_i, v.spi_r, SK, 0x20, exch, flags, msgid, 28 + plen)
    body = hdr + struct.pack("!BBH", first, 0, plen) + iv
    if plain:
        body += cbc(keys.ei, iv, plain, True)
    h = INTEGS[suite.integ][0]
    return body + prf(h, keys.ai, body)[:tag]


def send_and_open(v, data, note, wait=2.0):
    v.c.send(data, note)
    replies = []
    r = v.c.recv(wait)
    while r is not None:
        replies.append(r)
        r = v.c.recv(0.15)
    if replies:
        decoded = v.open_replies(replies)
        if decoded is not None:
            v.rec.plain("recv", decoded)
    return replies


def cp_payload(cfg_type, *attributes):
    body = b"".join(struct.pack("!HH", a, 0) for a in attributes)
    return struct.pack("!B3x", cfg_type) + body


CP = 47
CHILD_REKEY = [(SA2, sa2([(1, 3, b"\x11\x22\x33\x44", ESP_AES256_SHA256)])),
               (NONCE2, bytes(32)),
               (TSI, ts_payload([("0.0.0.0", "255.255.255.255")])),
               (TSR, ts_payload([("10.20.0.1", "10.20.0.254")]))]
MISMATCH = (("192.168.200.1", "192.168.200.9"),)


@group("v2-followup")
def v2_followup(run):
    def keyed(sid, about, fn, **session):
        run.scenario(sid, about, lambda rec: fn(rec, V2Session(rec, **session)))

    def established(sid, about, fn, **auth):
        def f(rec, v):
            v.auth(child=False, **auth)
            fn(rec, v)
        keyed(sid, about, f)

    def probe_alive(v, note="empty INFORMATIONAL afterwards"):
        v.request(37, [], note=note)

    def dup_info(rec, v):
        v.request(37, [], note="empty INFORMATIONAL")
        again(rec, v.c, session=v)
        again(rec, v.c, session=v)
        probe_alive(v)

    established("dup-info-after-auth", "an INFORMATIONAL request repeated twice", dup_info)

    def dup_child(rec, v):
        v.request(36, CHILD_REKEY, note="CREATE_CHILD_SA")
        again(rec, v.c, session=v)
        probe_alive(v)

    established("dup-child-after-auth", "a CREATE_CHILD_SA request repeated", dup_child)

    def dup_early(rec, v):
        v.request(37, [], note="INFORMATIONAL before IKE_AUTH")
        again(rec, v.c, session=v)
        v.auth(child=False)

    keyed("dup-info-before-auth", "an INFORMATIONAL before IKE_AUTH, repeated", dup_early)

    def clear_auth(rec, v):
        data = message(v.spi_i, v.spi_r, v.auth_payloads(child=False), 0x20, 35, 0x08, 1)
        send_and_open(v, data, "in the clear", wait=1.5)
        v.auth(child=False, msgid=1)

    keyed("auth-in-clear", "IKE_AUTH not encrypted, then encrypted", clear_auth)

    def clear_info(rec, v):
        send_and_open(v, message(v.spi_i, v.spi_r, [], 0x20, 37, 0x08, v.next_id),
                      "in the clear", wait=1.5)
        send_and_open(v, message(v.spi_i, v.spi_r, [(DELETE2, struct.pack("!BBH", 1, 0, 0))],
                                 0x20, 37, 0x08, v.next_id), "in the clear", wait=1.5)
        probe_alive(v)

    established("info-in-clear", "INFORMATIONAL not encrypted to an established SA", clear_info)

    def flags(value):
        def f(rec, v):
            v.request(35, v.auth_payloads(child=False), msgid=1, flags=value,
                      note="IKE_AUTH with flags %#x" % value)
            v.auth(child=False, msgid=1)
        return f

    keyed("auth-no-initiator-flag", "IKE_AUTH without the initiator flag", flags(0x00))
    keyed("auth-response-flag", "IKE_AUTH with the response flag", flags(0x28))

    esp_delete = [(DELETE2, struct.pack("!BBH", 3, 4, 1) + b"\xde\xad\xbe\xef")]

    def delete_esp(rec, v):
        v.request(37, esp_delete, note="delete of an ESP SA")
        probe_alive(v)

    established("info-delete-esp", "a delete payload naming an ESP SPI", delete_esp)

    def delete_ike(rec, v):
        v.delete()
        probe_alive(v)

    established("info-delete-ike", "a delete payload for the IKE SA", delete_ike)

    def notify(data, crit=0):
        def f(rec, v):
            v.request(37, [(data[0], data[1], crit)], note="INFORMATIONAL", wait=1.5)
            probe_alive(v)
        return f

    established("info-auth-failed", "N(AUTHENTICATION_FAILED) received",
                notify((NOTIFY2, notify2(24))))
    established("info-initial-contact", "a status notify received",
                notify((NOTIFY2, notify2(16384))))
    established("info-unknown-notify", "an unknown error notify received",
                notify((NOTIFY2, notify2(9999))))
    established("info-malformed", "a notify of one byte", notify((NOTIFY2, b"\x00")))
    established("info-critical-unknown", "an unknown critical payload",
                notify((200, b"abcd"), 0x80))
    established("info-unknown", "an unknown payload", notify((200, b"abcd")))

    def cookie2(rec, v):
        v.request(37, [(NOTIFY2, notify2(16401, bytes(range(16))))], note="COOKIE2")
        v.request(37, [(NOTIFY2, notify2(16401, b"\xaa" * 40)),
                       (NOTIFY2, notify2(16401, b"\xbb" * 8))], note="two COOKIE2")
        v.request(37, [(NOTIFY2, notify2(16401, b""))], note="empty COOKIE2")
        probe_alive(v)

    established("info-cookie2", "the return routability check of MOBIKE", cookie2,
                extra=[(NOTIFY2, notify2(16396))])
    established("info-cookie2-nomobike", "COOKIE2 without MOBIKE", cookie2)

    def bad_pad(rec, v):
        send_and_open(v, sealed_raw(v, 37, v.next_id, 0, bytes(15) + b"\xff"), "bad padding")
        v.next_id += 1
        probe_alive(v)

    established("sk-bad-pad", "a pad length beyond the plaintext", bad_pad)

    def empty_sk(rec, v):
        send_and_open(v, sealed_raw(v, 37, v.next_id, 0, b""), "no plaintext")
        v.next_id += 1
        probe_alive(v)

    established("sk-empty", "an encrypted payload with no plaintext", empty_sk)

    def odd_block(rec, v):
        d = v.seal(37, [], v.next_id)
        # Cut one byte of the ciphertext and recompute the checksum.
        tag = INTEGS[v.suite.integ][2]
        body = bytearray(d[:-tag - 1])
        body[24:28] = struct.pack("!I", len(body) + tag)
        body[30:32] = struct.pack("!H", len(body) + tag - 28)
        mac = prf(INTEGS[v.suite.integ][0], v.keys.ai, bytes(body))[:tag]
        send_and_open(v, bytes(body) + mac, "not a whole block")
        probe_alive(v, "the same message ID again")

    established("sk-bad-block", "a ciphertext that is not a whole block", odd_block)

    def fragment_numbers(number, total, note):
        def f(rec, v):
            first, body = chain(v.auth_payloads(child=False))
            d = sk_seal(v.suite, v.keys, True, v.hdr(35, 1), first if number == 1 else 0, body,
                        (number, total))
            send_and_open(v, d, note)
            v.auth(child=False, msgid=1)
        return f

    keyed("frag-total-zero", "a fragment of zero", fragment_numbers(1, 0, "fragment total 0"))
    keyed("frag-number-over", "fragment 3 of 2",
          fragment_numbers(3, 2, "fragment number above the total"))
    keyed("frag-number-zero", "fragment 0 of 2",
          fragment_numbers(0, 2, "fragment number 0"))

    def many_fragments(n):
        def f(rec, v):
            first, body = chain(v.auth_payloads(child=False))
            size = -(-len(body) // n)
            parts = [body[i:i + size] for i in range(0, len(body), size)]
            assert len(parts) <= n
            parts += [b""] * (n - len(parts))
            for i, part in enumerate(parts):
                d = sk_seal(v.suite, v.keys, True, v.hdr(35, 1), first if i == 0 else 0, part,
                            (i + 1, n))
                v.c.send(d, "fragment")
            replies = []
            r = v.c.recv(3.0)
            while r is not None:
                replies.append(r)
                r = v.c.recv(0.3)
            if replies:
                rec.plain("recv", v.open_replies(replies))
        return f

    for n in (20, 255, 256):
        keyed("fragments-%d" % n, "IKE_AUTH in %d fragments" % n, many_fragments(n))

    def with_auth(sid, about, then=None, **kw):
        def f(rec, v):
            v.auth(**kw)
            if then:
                then(v)
        keyed(sid, about, f)

    mobike = (NOTIFY2, notify2(16396))
    cp4 = (CP, cp_payload(1, 1, 3))
    cp6 = (CP, cp_payload(1, 8))
    cpdns = (CP, cp_payload(1, 3))
    cpset = (CP, cp_payload(3, 1))
    stock = [(NOTIFY2, notify2(16384, b"", 1)), mobike, (NOTIFY2, notify2(16399)),
             (NOTIFY2, notify2(16404)), (NOTIFY2, notify2(16417)), (NOTIFY2, notify2(16420))]
    for sid, about, extra in [("mobike", "MOBIKE_SUPPORTED", [mobike]),
                              ("cp-address", "a configuration request for an address", [cp4]),
                              ("cp-address6", "a request for an IPv6 address", [cp6]),
                              ("cp-dns", "a configuration request for DNS only", [cpdns]),
                              ("cp-set", "a configuration set", [cpset]),
                              ("mobike-cp", "MOBIKE and a configuration request", [mobike, cp4]),
                              ("cp-mobike", "a configuration request and MOBIKE", [cp4, mobike]),
                              ("stock-notifies", "what a stock client sends", stock),
                              ("another-auth", "ANOTHER_AUTH_FOLLOWS",
                               [(NOTIFY2, notify2(16404)), (NOTIFY2, notify2(16405))])]:
        with_auth(sid, about, child=False, extra=extra)
    with_auth("mobike-ts-mismatch", "MOBIKE, a child SA with disjoint selectors",
              ts=MISMATCH, extra=[mobike])
    with_auth("cp-ts-match", "a child SA and an address request", extra=[cp4])
    with_auth("mobike-cp-ts-match", "a child SA, MOBIKE and an address request",
              extra=[mobike, cp4])
    with_auth("cp-ts-mismatch", "disjoint selectors and an address request", ts=MISMATCH,
              extra=[cp4])
    with_auth("another-auth-child", "ANOTHER_AUTH_FOLLOWS with a child SA", ts=MISMATCH,
              extra=[(NOTIFY2, notify2(16404)), (NOTIFY2, notify2(16405))])
    with_auth("mobike-cp-wrong-key", "MOBIKE, configuration and a wrong key", psk=b"nope",
              child=False, extra=[mobike, cp4])


@group("v2-stray")
def v2_stray(run):
    """Every IKEv2 payload type in IKE_SA_INIT, well-formed and not."""
    ts = ts_payload([("0.0.0.0", "255.255.255.255")])
    good = {33: sa2([DEFAULT2]), 34: ke2(14, bytes(range(256))), 35: id2(2, b"x.example"),
            36: id2(2, b"x.example"), 37: b"\x04certificate", 38: b"\x04" + bytes(20),
            39: b"\x02\0\0\0" + bytes(32), 40: bytes(32), 41: notify2(50000),
            42: struct.pack("!BBH", 1, 0, 0), 43: b"vendor-id-x", 44: ts, 45: ts,
            46: bytes(64), 47: cp_payload(1, 1), 48: b"\x02\x01\x00\x04", 49: b"abcd",
            50: b"abcd", 51: b"abcd", 52: b"abcd",
            53: struct.pack("!HH", 1, 1) + bytes(60), 54: b"abcd"}

    def stray(sid, about, t, body):
        run.scenario(sid, about, lambda rec: init_once(rec, extra=[(t, body)], wait=1.0))

    for t in range(33, 55):
        stray("good-%d" % t, "payload %d, well formed" % t, t, good[t])
        stray("empty-%d" % t, "payload %d, empty" % t, t, b"")
        stray("zeros-%d" % t, "payload %d, eight zero bytes" % t, t, bytes(8))
    for t in (36, 39, 41, 47, 53):
        stray("one-%d" % t, "payload %d, one byte" % t, t, b"\x01")
    stray("skf-total-zero", "a fragment payload, total 0", 53, struct.pack("!HH", 1, 0) + bytes(60))
    stray("skf-number-over", "a fragment payload, 3 of 2", 53,
          struct.pack("!HH", 3, 2) + bytes(60))


def raw_proposal(num, transforms, protocol=1, spi=b"", last=True):
    """`transforms`: [(type, id, attribute bytes)]."""
    body = b""
    for i, (t, tid, attrs) in enumerate(transforms):
        body += struct.pack("!BBHBBH", 0 if i + 1 == len(transforms) else 3, 0,
                            8 + len(attrs), t, 0, tid) + attrs
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(spi) + len(body), num, protocol,
                       len(spi), len(transforms)) + spi + body


STD = [(1, 12, tv(14, 256)), (3, 12, b""), (2, 5, b""), (4, 14, b"")]


@group("v2-first")
def v2_first(run):
    """What an IKE_SA_INIT may hold and still be answered."""
    def first(sid, about, **kw):
        kw.setdefault("wait", 1.0)
        run.scenario(sid, about, lambda rec: init_once(rec, **kw))

    def sa(sid, about, body):
        first(sid, about, which=(), payloads=[(SA2, body), (KE2, ke2(14, DH(14).public)),
                                              (NONCE2, os.urandom(32))])

    for n in (20, 21):
        first("vids-%d" % n, "%d vendor IDs" % n,
              extra=[(43, b"vendor-%d" % i) for i in range(n)])
    for n in (15, 16, 20, 21):
        first("notifies-%d" % n, "%d notifies of its own" % n,
              extra=[(NOTIFY2, notify2(50000 + i)) for i in range(n)])
    sa("proposal-0", "proposal number 0", raw_proposal(0, STD))
    sa("proposal-2", "a single proposal numbered 2", raw_proposal(2, STD))
    sa("proposal-duplicate", "two proposals numbered 1",
       raw_proposal(1, STD, last=False) + raw_proposal(1, STD))
    sa("proposal-1-3", "proposals numbered 1 and 3",
       raw_proposal(1, STD, last=False) + raw_proposal(3, STD))
    for n in (4, 8, 16):
        sa("spi-%d" % n, "an IKE proposal with a %d-byte SPI" % n,
           raw_proposal(1, STD, spi=b"s" * n))
    sa("keylen-twice", "two key lengths, 256 then 128",
       raw_proposal(1, [(1, 12, tv(14, 256) + tv(14, 128))] + STD[1:]))
    sa("keylen-twice-reversed", "two key lengths, 128 then 256",
       raw_proposal(1, [(1, 12, tv(14, 128) + tv(14, 256))] + STD[1:]))
    sa("keylen-long-form", "a key length in the long form",
       raw_proposal(1, [(1, 12, tlv(14, struct.pack("!H", 256)))] + STD[1:]))
    sa("transforms-240", "240 transforms",
       raw_proposal(1, [(1, 1000 + i, b"") for i in range(236)] + STD))
    for n in (0, 4, 19, 21):
        first("natd-%d" % n, "a NAT detection hash of %d bytes" % n, which=(),
              extra=[(NOTIFY2, notify2(16388, bytes(n)))])
    for sid, data in [("sighash-sha1", struct.pack("!H", 1)), ("sighash-empty", b""),
                      ("sighash-odd", b"\x00\x02\x00"), ("sighash-unknown", struct.pack("!H", 77)),
                      ("sighash-sha2-256", struct.pack("!H", 2)),
                      ("sighash-identity", struct.pack("!H", 5))]:
        first(sid, "SIGNATURE_HASH_ALGORITHMS " + data.hex(), which=(),
              extra=[(NOTIFY2, notify2(16431, data))])


@group("v1-followup")
def v1_followup(run):
    """Authentication methods, stray payloads and unusual first messages."""
    def s(sid, about, fn):
        run.scenario(sid, about, fn)

    methods = (list(range(0, 13)) + [64220, 64221, 64222, 64223, 64224] +
               [65000, 65001, 65002, 65003, 65004, 65005, 65006, 65007, 65008, 65009, 65010, 65535])

    def first(sid, about, **kw):
        kw.setdefault("wait", 1.0)
        s(sid, about, lambda rec: v1_first(rec, **kw))

    def send_mm3(v, extra=()):
        v.dh = DH(v.group)
        v.ni = os.urandom(32)
        payloads = [(KE1, v.dh.public), (NONCE1, v.ni)] + list(extra)
        v.send(message(v.cky_i, v.cky_r, payloads, 0x10, 2, 0), "MM3")
        got = []
        r = v.recv(1.5)
        while r is not None:
            got.append(r)
            r = v.recv(0.3)
        return got

    def am1(v, sa_body, extra=(), note="AM1"):
        v.dh = DH(14)
        v.ni = os.urandom(32)
        ident = struct.pack("!BBH", 11, 0, 0) + b"northwind-partners"
        pl = [(SA1, sa_body), (KE1, v.dh.public), (NONCE1, v.ni), (ID1, ident)] + list(extra)
        v.send(message(v.cky_i, bytes(8), pl, 0x10, 4, 0), note)
        r = v.recv(1.0)
        while r is not None:
            r = v.recv(0.3)

    for m in methods:
        first("mm1-auth-%d" % m, "main mode offering method %d" % m,
              transforms=[attrs1("aes256", "sha1", m, 14)])

        def mm3(rec, m=m):
            v = V1Session(rec, auth=m)
            v.mm1()
            send_mm3(v)
        s("mm3-auth-%d" % m, "a key exchange after method %d was chosen" % m, mm3)
        s("am1-auth-%d" % m, "aggressive mode offering method %d" % m,
          lambda rec, m=m: am1(V1Session(rec), sa1([attrs1("aes256", "sha1", m, 14)])))

    for hsh in ("sha256", "sha512"):
        def mm3(rec, hsh=hsh):
            v = V1Session(rec, auth=4, hsh=hsh)
            v.mm1()
            send_mm3(v)
        s("mm3-auth-4-%s" % hsh, "an unsupported method with %s" % hsh, mm3)

    def again_after_refusal(rec):
        v = V1Session(rec, auth=4)
        v.mm1()
        send_mm3(v)
        again(rec, v.c, wait=1.0)

    s("mm3-auth-4-again", "the refused key exchange repeated", again_after_refusal)

    for a, b in [(4, 1), (1, 4), (2, 1), (1, 2), (64221, 1), (1, 64221), (0, 1), (1, 0),
                 (4, 3), (3, 4)]:
        trs = [attrs1("aes256", "sha1", a, 14), attrs1("aes256", "sha1", b, 14)]

        def mm3(rec, trs=trs):
            v = V1Session(rec)
            v.mm1(trs)
            send_mm3(v)
        s("mm3-auth-%d-then-%d" % (a, b), "two transforms, methods %d and %d" % (a, b), mm3)
        s("am1-auth-%d-then-%d" % (a, b), "aggressive mode, methods %d then %d" % (a, b),
          lambda rec, trs=trs: am1(V1Session(rec), sa1(trs)))

    # The methods that need signature keys, read with pre-shared keys.
    for m in (3, 10, 11, 64221, 65005, 65006):
        def mm5(rec, m=m):
            v = V1Session(rec, auth=m)
            v.mm1()
            v.mm3()
            v.mm5()
        s("mm5-auth-%d" % m, "message 5 under pre-shared keys for method %d" % m, mm5)

    for n in (0, 15):
        def odd(rec, n=n):
            v = V1Session(rec)
            v.mm1()
            v.mm3()
            v.c.send(message(v.cky_i, v.cky_r, [], 0x10, 2, 1) if n == 0 else
                     header(v.cky_i, v.cky_r, 5, 0x10, 2, 1, 0, 28 + n) + bytes(n), "MM5")
            v.drain(1.5)
        s("mm5-length-%d" % n, "message 5 with an encrypted body of %d bytes" % n, odd)

    bodies = {1: sa1([DEF1]), 4: bytes(range(256)), 5: b"\x02\0\0\0x.example",
              6: b"\x04certificate", 7: b"\x04" + bytes(20), 8: bytes(20), 9: bytes(64),
              10: bytes(range(32)), 11: struct.pack("!IBBH", 1, 1, 0, 16),
              12: struct.pack("!IBBH", 1, 1, 0, 1) + bytes(8), 13: b"vendor-x",
              14: b"\x01\0\0\0", 20: bytes(20), 21: b"abcd", 130: bytes(20), 132: b"\0\1\1\0abcd",
              200: b"abcd", 2: b"abcd", 15: b"abcd"}
    for t, body in bodies.items():
        first("mm1-stray-%d" % t, "payload %d in message 1" % t, extra=[(t, body)])

        def mm3(rec, t=t, body=body):
            v = V1Session(rec)
            v.mm1()
            send_mm3(v, extra=[(t, body)])
        s("mm3-stray-%d" % t, "payload %d in message 3" % t, mm3)
        s("am1-stray-%d" % t, "payload %d in aggressive message 1" % t,
          lambda rec, t=t, body=body: am1(V1Session(rec), sa1([DEF1]), extra=[(t, body)]))

    for n in (20, 21):
        first("mm1-vids-%d" % n, "%d vendor IDs" % n,
              vids=[b"vendor-%d" % i for i in range(n)])
    for n in (10, 11, 20, 21):
        first("mm1-notifies-%d" % n, "%d notifications" % n,
              extra=[(11, struct.pack("!IBBH", 1, 1, 0, 30000 + i)) for i in range(n)])

    def cookie_zero(rec):
        c = rec.conn()
        c.exchange(v1_msg1(bytes(8), sa1([DEF1])), wait=1.0)

    s("mm1-initiator-cookie-zero", "an initiator cookie of zero", cookie_zero)

    def other_port(rec):
        c = rec.conn()
        c.exchange(v1_msg1(os.urandom(8), sa1([DEF1])), wait=1.0)
        other = rec.conn()
        data = next(s for s in reversed(rec.steps) if s["dir"] == "send")["hex"]
        other.send(bytes.fromhex(data), "the same bytes from another port")
        # The answer to that goes to the first port: read it there at once, so that its time
        # is the time it was sent.
        c.recv(1.0)
        other.recv(1.0)
        again(rec, c, wait=1.0)

    s("mm1-other-port", "message 1 repeated from another source port", other_port)

    for tid in (0, 3, 255):
        first("mm1-transform-id-%d" % tid, "transform ID %d" % tid,
              sa=sa1([DEF1], ids=[tid]))
    first("mm1-keylen-0", "AES with key length 0",
          transforms=[tv(1, 7) + tv(14, 0) + tv(2, 2) + tv(4, 14) + tv(3, 1)])
    first("mm1-life-8byte", "a life duration of eight bytes",
          transforms=[tv(1, 7) + tv(14, 256) + tv(2, 2) + tv(4, 14) + tv(3, 1) + tv(11, 1) +
                      tlv(12, struct.pack("!Q", 5000000000))])
    first("mm1-proposal-protocol-0", "a proposal for protocol 0", sa=sa1([DEF1], proto=0))
    first("mm1-sa-without-proposal", "an SA of DOI and situation only",
          sa=struct.pack("!II", 1, 1))


@group("v1-xauth-followup")
def v1_xauth_followup(run):
    """XAUTH and mode config. Needs a fresh instance: addresses are handed out in order."""
    def cfg_request(v, msgid, attributes, note):
        v.cfg(msgid, 1, 0x1234, [(a, b"") for a in attributes], note)
        v.drain(2.0)

    def signed_in(rec, **kw):
        v = V1Session(rec)
        got = v.main()
        v.xauth(got, mode_config=False, **kw)
        return v

    def first_address(rec):
        v = signed_in(rec)
        cfg_request(v, 0x0101, (1, 3), "mode-config request")
        cfg_request(v, 0x0102, (1, 3), "a second mode-config request")

    run.scenario("cfg-first", "the first client asks twice", first_address)

    def second_address(rec):
        v = signed_in(rec)
        cfg_request(v, 0x0201, (3, 4), "mode-config request for name servers only")
        cfg_request(v, 0x0202, (13,), "mode-config request for a netmask only")
        cfg_request(v, 0x0203, (1,), "mode-config request for an address only")
        cfg_request(v, 0x0204, (1, 1, 3, 1), "mode-config request with the address thrice")

    run.scenario("cfg-second", "the second client", second_address)

    def before_done(rec):
        v = V1Session(rec)
        got = v.main()
        v.quick("quick mode before the XAUTH reply")
        v.xauth(got, mode_config=False)
        cfg_request(v, 0x0301, (1, 3), "mode-config request")

    run.scenario("quick-before-xauth", "quick mode while XAUTH is pending", before_done)

    def reply_twice(rec):
        v = V1Session(rec)
        got = v.main()
        req = [g for g in got if g["header"]["exchange"] == 6]
        msgid = req[-1]["header"]["msgid"]
        attr = parse_cfg(bytes.fromhex([p for p in req[-1]["plain"] if p["type"] == ATTR1][0]["body"]))
        v.cfg(msgid, 2, attr["identifier"], [(16521, b"jsmith"), (16522, b"Northwind2026!")],
              "XAUTH reply")
        v.drain(2.0)
        again(rec, v.c, wait=1.5)

    run.scenario("xauth-reply-again", "the XAUTH reply repeated", reply_twice)

    def mm5_twice(rec):
        v = V1Session(rec)
        v.mm1()
        v.mm3()
        v.mm5()
        again(rec, v.c, note="MM5 again", wait=1.5)

    run.scenario("mm5-again", "message 5 repeated once XAUTH has started", mm5_twice)

    def kept(rec):
        v = signed_in(rec)
        v.quick("quick mode after XAUTH")
        v.dpd(1)
        v.dpd(2, "R-U-THERE again")

    run.scenario("quick-then-dpd", "is the SA still there after a refused quick mode", kept)


@group("v2-cookie-hold")
def v2_cookie_hold(run):
    """How long cookies stay demanded, and what is looked at first. Needs a fresh stock
    instance; about forty seconds."""
    def hold(rec):
        start = time.monotonic()

        def at(seconds):
            time.sleep(max(0.0, seconds - (time.monotonic() - start)))

        for _ in range(3):
            init_once(rec, wait=1.0)
        init_once(rec, wait=1.0)
        init_once(rec, nonce=b"\x01", wait=1.0)
        init_once(rec, extra=[(200, b"abcd", 0x80)], wait=1.0)
        init_once(rec, which=(), payloads=[(SA2, sa2([DEFAULT2])), (NONCE2, os.urandom(32))],
                  wait=1.0)
        at(27.0)
        init_once(rec, wait=1.0)
        at(35.0)
        init_once(rec, wait=1.0)
        at(38.5)
        init_once(rec, wait=1.0)

    run.scenario("hold", "after the threshold is no longer met", hold)


@group("v1-edges")
def v1_edges(run):
    """Delete payloads in phase-1 messages, and the numbers and SPIs of a chosen proposal."""
    s = run.scenario
    delete = struct.pack("!IBBH", 1, 1, 16, 1) + bytes(16)

    def first(sid, about, **kw):
        kw.setdefault("wait", 1.0)
        s(sid, about, lambda rec: v1_first(rec, **kw))

    def drain(v):
        r = v.recv(1.5)
        while r is not None:
            r = v.recv(0.3)

    def mm3_delete(rec):
        v = V1Session(rec)
        v.mm1()
        v.dh = DH(v.group)
        v.ni = os.urandom(32)
        payloads = [(KE1, v.dh.public), (NONCE1, v.ni), (DELETE1, delete)]
        v.send(message(v.cky_i, v.cky_r, payloads, 0x10, 2, 0), "MM3")
        drain(v)

    def am1(v, sa_body, extra=()):
        v.dh = DH(14)
        v.ni = os.urandom(32)
        ident = struct.pack("!BBH", 11, 0, 0) + b"northwind-partners"
        pl = [(SA1, sa_body), (KE1, v.dh.public), (NONCE1, v.ni), (ID1, ident)] + list(extra)
        v.send(message(v.cky_i, bytes(8), pl, 0x10, 4, 0), "AM1")
        drain(v)

    first("mm1-delete", "a delete payload in message 1", extra=[(DELETE1, delete)])
    s("mm3-delete", "a delete payload in message 3", mm3_delete)
    s("am1-delete", "a delete payload in aggressive message 1",
      lambda rec: am1(V1Session(rec), sa1([DEF1]), [(DELETE1, delete)]))
    for n in (1, 3, 4, 5, 7, 8, 9, 12, 16):
        first("spi-%d" % n, "a proposal SPI of %d bytes" % n,
              sa=sa1([DEF1], spi=bytes(range(0x61, 0x61 + n))))
    first("spi-4-low-byte", "a 4-byte SPI with one bit set", sa=sa1([DEF1], spi=b"\0\0\0\x01"))
    first("spi-8-zero", "an 8-byte SPI of zeros", sa=sa1([DEF1], spi=bytes(8)))
    for n in (0, 200):
        first("proposal-number-%d" % n, "proposal number %d" % n, sa=sa1([DEF1], pnum=n))
        first("transform-number-%d" % n, "transform number %d" % n, sa=sa1([DEF1], tnums=[n]))
    s("am1-numbers-and-spi", "aggressive mode, numbers of zero and a long SPI",
      lambda rec: am1(V1Session(rec), sa1([DEF1], pnum=0, tnums=[0], spi=b"abcdefgh" * 2)))
    for g in (17, 18, 28, 29):
        first("group-%d" % g, "only group %d" % g, transforms=[attrs1("aes256", "sha1", 1, g)])
    first("two-groups", "a transform with group 2 and then group 14", transforms=[
        tv(1, 7) + tv(14, 256) + tv(2, 2) + tv(4, 2) + tv(4, 14) + tv(3, 1)])


@group("v2-edges")
def v2_edges(run):
    """Encrypted payloads judged before their checksum, fragments after authentication, and the
    spelling of the responder's name."""
    def keyed(sid, about, fn):
        run.scenario(sid, about, lambda rec: fn(rec, V2Session(rec)))

    def raw(v, kind, exch, msgid, first, body):
        """A message whose encrypted payload holds exactly `body`."""
        h = v.hdr(exch, msgid)
        return (h[:16] + bytes([kind]) + h[17:24] + struct.pack("!I", 32 + len(body))
                + struct.pack("!BBH", first, 0, 4 + len(body)) + body)

    def before_auth(kind, body):
        def f(rec, v):
            send_and_open(v, raw(v, kind, 35, 1, IDI, body), "raw", wait=1.0)
            v.auth(child=False, msgid=1)
        return f

    def after_auth(kind, body):
        def f(rec, v):
            v.auth(child=False)
            send_and_open(v, raw(v, kind, 37, v.next_id, 0, body), "raw", wait=1.0)
            v.request(37, [], note="liveness", wait=1.0)
        return f

    def noise(number, total):
        return struct.pack("!HH", number, total) + os.urandom(48)

    cases = [("empty-sk", "an SK payload with nothing in it", SK, b""),
             ("empty-skf", "an SKF payload with nothing in it", SKF, b""),
             ("skf-three-bytes", "an SKF payload of 3 bytes", SKF, b"\0\1\0"),
             ("skf-no-data", "fragment 1 of 1 without data", SKF, struct.pack("!HH", 1, 1)),
             ("skf-over", "fragment 3 of 2, not authentic", SKF, noise(3, 2)),
             ("skf-total-zero", "a fragment of zero, not authentic", SKF, noise(1, 0)),
             ("skf-noise", "fragment 1 of 2, not authentic", SKF, noise(1, 2))]
    for sid, about, kind, body in cases:
        keyed("before-" + sid, about + ", before IKE_AUTH", before_auth(kind, body))
        keyed("after-" + sid, about + ", after IKE_AUTH", after_auth(kind, body))

    def fragmented(what, inner):
        def f(rec, v):
            v.auth(child=False, extra=[(NOTIFY2, notify2(16396))])
            first, body = chain(inner)
            half = (len(body) + 1) // 2
            for i, part in enumerate([body[:half], body[half:]]):
                d = sk_seal(v.suite, v.keys, True, v.hdr(37, v.next_id), first if i == 0 else 0,
                            part, (i + 1, 2))
                v.c.send(d, "%s fragment %d" % (what, i + 1))
            r = v.c.recv(1.0)
            if r is not None:
                rec.plain("recv", v.open_replies([r]))
            v.request(37, [], note="liveness", wait=1.0)
        return f

    keyed("fragmented-delete", "a delete in two fragments after IKE_AUTH",
          fragmented("delete", [(DELETE2, struct.pack("!BBH", 1, 0, 0))]))

    def child(payloads):
        def f(rec, v):
            v.auth(child=False)
            v.request(36, payloads, note="incomplete CREATE_CHILD_SA")
            v.request(37, [], note="liveness", wait=1.0)
        return f

    child_sa = (SA2, sa2([(1, 3, b"abcd", ESP_AES256_SHA256)]))
    for sid, about, payloads in [("child-empty", "nothing", []),
                                 ("child-sa-only", "no nonce", [child_sa]),
                                 ("child-nonce-only", "no SA", [(NONCE2, bytes(range(32)))])]:
        keyed(sid, "a CREATE_CHILD_SA request with " + about, child(payloads))

    def named(rec, v):
        v.auth(child=False, idr=(2, b"VPN.Northwind-Trading.EXAMPLE"))

    keyed("idr-other-case", "IDr in other letters than the responder's", named)

    for sid, about, idtype, identity in [
            ("id-other-case", "the identity in other letters", 3,
             b"JSmith@NorthWind-Trading.EXAMPLE"),
            ("id-bare-suffix", "nothing before the domain", 3, b"@northwind-trading.example"),
            ("id-not-utf8", "a local part that is not text", 3,
             b"j\xffsmith@northwind-trading.example"),
            ("id-trailing-nul", "a NUL after the domain", 3,
             b"jsmith@northwind-trading.example\0"),
            ("id-as-fqdn", "the address sent as an FQDN", 2, b"jsmith@northwind-trading.example")]:
        def who(rec, v, idtype=idtype, identity=identity):
            v.auth(child=False, idtype=idtype, identity=identity)
        keyed(sid, about, who)

# --- Established SAs, odd messages ------------------------------------------------------------

def signed_in(rec, mode_config=True, **kw):
    """Main mode, XAUTH and, unless told otherwise, mode config."""
    v = V1Session(rec)
    got = v.main()
    v.xauth(got, mode_config=mode_config, **kw)
    return v


def aggressive(rec, psk=b"partners2019"):
    """Aggressive mode with the partners' identity and key, up to the third message."""
    v = V1Session(rec, psk=psk)
    v.dh = DH(v.group)
    v.ni = os.urandom(32)
    v.sa_body = sa1([attrs1(v.enc, v.hsh, 1, v.group)])
    idbody = struct.pack("!BBH", 11, 0, 0) + b"northwind-partners"
    payloads = [(SA1, v.sa_body), (KE1, v.dh.public), (NONCE1, v.ni), (ID1, idbody)]
    payloads += [(VID1, x) for x in v.vids]
    v.send(message(v.cky_i, bytes(8), payloads, 0x10, 4, 0), "AM1")
    r = v.recv(5)
    if r is None:
        raise RuntimeError("no AM2")
    h = parse_header(r)
    v.cky_r = h["spi_r"]
    v.rec.plain("recv", {"clear": describe(h["next"], r[28:]), "exchange": h["exchange"]})
    pl = parse_chain(h["next"], r[28:])
    v.gxr, v.nr = find(pl, KE1), find(pl, NONCE1)
    v.keys = Keys1(v.h, psk, v.ni, v.nr, v.dh.shared(v.gxr), v.cky_i, v.cky_r, 32)
    v.iv = v.keys.iv1(v.dh.public, v.gxr)
    hash_i = prf(v.h, v.keys.skeyid,
                 v.dh.public + v.gxr + v.cky_i + v.cky_r + v.sa_body + idbody)
    first, body = chain([(HASH1, hash_i)] + v.natd_hashes())
    m, v.iv = enc_message1(v.cky_i, v.cky_r, first, body, 4, 0, v.keys.enc, v.iv)
    v.send(m, "AM3")
    v.rec.plain("send", describe(first, body))
    v.phase1_iv = v.iv
    v.mid_iv = {}
    v.drain(1.5)
    return v


def quick_offer(v, mid=0x0A0B0C0D, local="10.20.5.0", bits=(255, 255, 255, 0), trans=12,
                keylen=1, note="quick mode", client=None):
    """A quick mode request for `local` with an ESP transform of the given identifier, from
    the client's address or `client`. `keylen` 1, which no cipher has, is what the client of
    the other groups sends."""
    sa = struct.pack("!II", 1, 1) + struct.pack("!BBHBBBB", 0, 0, 8 + 4 + 8 + 12, 1, 3, 4, 1) + \
        os.urandom(4) + struct.pack("!BBHBBH", 0, 0, 20, 1, trans, 0) + tv(6, keylen) + \
        tv(5, 2) + tv(4, 1)
    ids = [struct.pack("!BBH4s", 1, 0, 0, socket.inet_aton(client or v.c.ip)),
           struct.pack("!BBH4s4s", 4, 0, 0, socket.inet_aton(local), bytes(bits))]
    v.send_encrypted(32, mid, [(SA1, sa), (NONCE1, os.urandom(16)), (ID1, ids[0]),
                               (ID1, ids[1])], note)
    v.drain(2.0)


def delete_body(v, protocol, spi_size, spis):
    return struct.pack("!IBBH", 1, protocol, spi_size, len(spis)) + b"".join(spis)


def delete_note(v, msgid, body, note):
    v.send_encrypted(5, msgid, [(DELETE1, body)], note)
    v.drain(0.5)


@group("v1-established")
def v1_established(run):
    """What an authenticated IKEv1 SA still does. Needs a fresh stock instance (addresses are
    handed out in order, and the block threshold matters); about three minutes."""
    s = run.scenario

    def five(rec):
        for _ in range(5):
            signed_in(rec)
        v1_first(rec, wait=1.5)

    s("five-then-mm1", "five logins from one address, then a new first message", five)

    def late_config(rec):
        v = signed_in(rec)
        time.sleep(33)
        v.dpd(1)
        again(rec, v.c, wait=1.5)

    s("dpd-after-config", "R-U-THERE 33 s after mode config, then repeated", late_config)

    def late_quick(rec):
        v = signed_in(rec, mode_config=False)
        v.quick("quick mode after XAUTH")
        time.sleep(35)
        v.dpd(1)

    s("dpd-after-quick", "R-U-THERE 35 s after a refused quick mode", late_quick)

    def before_reply(rec):
        v = V1Session(rec)
        got = v.main()
        v.dpd(1, "R-U-THERE before the XAUTH reply")
        v.xauth(got, mode_config=False)
        v.drain(1.0)

    s("dpd-before-reply", "R-U-THERE while XAUTH is pending", before_reply)

    def refused(rec):
        v = V1Session(rec)
        got = v.main()
        v.xauth(got, password=b"wrong", mode_config=False)
        v.dpd(1)

    s("dpd-after-refusal", "R-U-THERE after a refused login", refused)

    def plain_login(rec):
        v = V1Session(rec, auth=1)
        v.main()
        v.phase1_iv = v.iv
        v.dpd(1)

    s("dpd-after-psk-only", "a plain pre-shared-key login, then R-U-THERE", plain_login)

    def deletes(rec):
        v = signed_in(rec, mode_config=False)
        cookies = v.cky_i + v.cky_r
        delete_note(v, 0x21000001, delete_body(v, 3, 4, [b"\xde\xad\xbe\xef"]),
                    "delete of an ESP SPI")
        v.dpd(1)
        delete_note(v, 0x21000002, delete_body(v, 1, 16, [os.urandom(16)]),
                    "delete of an ISAKMP SA with other cookies")
        v.dpd(2)
        delete_note(v, 0x21000003, delete_body(v, 1, 16, []), "delete without an SPI")
        v.dpd(3)
        delete_note(v, 0x21000004, delete_body(v, 1, 0, []), "delete with SPI size 0")
        v.dpd(4)
        delete_note(v, 0x21000005, delete_body(v, 1, 16, [cookies]), "delete of this SA")
        v.dpd(5)

    s("deletes", "delete payloads that name other things, then this SA", deletes)

    def aggr_dpd(rec):
        v = aggressive(rec)
        v.dpd(1)
        again(rec, v.c, wait=1.5)
        time.sleep(33)
        v.dpd(2)

    s("aggr-dpd", "R-U-THERE after aggressive mode, repeated, and 33 s later", aggr_dpd)

    def aggr_quick(rec):
        v = aggressive(rec)
        quick_offer(v, local="10.20.0.0", bits=(255, 255, 0, 0))
        v.dpd(1)
        again(rec, v.c, wait=1.5)

    s("aggr-quick", "quick mode for selectors the connection does not have", aggr_quick)

    def aggr_quick_esp(rec):
        v = aggressive(rec)
        quick_offer(v, trans=2)
        v.dpd(1)

    s("aggr-quick-esp", "quick mode with ESP_DES for the connection's selectors",
      aggr_quick_esp)

    def aggr_cfg(rec):
        v = aggressive(rec)
        v.cfg(0x31000001, 1, 0x4321, [(1, b""), (3, b"")], "mode-config request")
        v.drain(2.0)
        v.cfg(0x31000002, 1, 0x4322, [(1, b"")], "a second mode-config request")
        v.drain(2.0)
        v.dpd(1)

    s("aggr-config", "mode config after aggressive mode", aggr_cfg)

    def repeats_after_config(rec):
        v = signed_in(rec)
        quick_offer(v, local="10.20.0.0", bits=(255, 255, 0, 0))
        again(rec, v.c, wait=1.5)
        v.dpd(1)
        again(rec, v.c, wait=1.5)

    s("repeat-after-quick", "a refused quick mode and R-U-THERE, each repeated",
      repeats_after_config)

    def two_probes(rec):
        v = V1Session(rec)
        got = v.main()
        v.dpd(1, "R-U-THERE before the XAUTH reply")
        v.dpd(2, "a second R-U-THERE before the XAUTH reply")
        v.xauth(got, mode_config=False)
        v.drain(1.0)

    s("two-dpd-before-reply", "two R-U-THERE while XAUTH is pending", two_probes)

    def aggr_quick_valid(rec):
        v = aggressive(rec)
        quick_offer(v, bits=(255, 255, 255, 0), keylen=256)
        v.dpd(1)

    s("aggr-quick-valid", "quick mode the reference accepts", aggr_quick_valid)

    def aggr_quick_disjoint(rec):
        v = aggressive(rec)
        quick_offer(v, local="192.168.200.0", keylen=256)
        v.dpd(1)

    s("aggr-quick-disjoint", "quick mode for a subnet the gateway does not have",
      aggr_quick_disjoint)

def clear_info(v, payloads, note, msgid=0x44556677):
    """An IKEv1 informational that is not encrypted."""
    v.send(message(v.cky_i, v.cky_r, payloads, 0x10, 5, 0, msgid), note)


def clear_notify(v, ntype):
    body = struct.pack("!IBBH", 1, 1, 16, ntype) + v.cky_i + v.cky_r
    return [(NOTIFY1, body)]


def send_mm3(v, extra=(), msgid=0, note="MM3"):
    """A main mode third message with more payloads, or another message ID."""
    v.dh = DH(v.group)
    v.ni = os.urandom(32)
    payloads = [(KE1, v.dh.public), (NONCE1, v.ni)] + list(extra)
    v.send(message(v.cky_i, v.cky_r, payloads, 0x10, 2, 0, msgid), note)
    v.drain(1.5)


def garbage(v, exchange, msgid, note, length=64):
    """A message of this SA that does not decrypt."""
    v.send(header(v.cky_i, v.cky_r, HASH1, 0x10, exchange, 1, msgid, 28 + length) +
           os.urandom(length), note)
    v.drain(1.5)


@group("v1-odd")
def v1_odd(run):
    """Odd and broken IKEv1 messages. Needs a fresh instance without thresholds."""
    s = run.scenario

    for sid, about, count in [("count-over", "a transform count one too high", 2),
                              ("count-zero", "a transform count of zero", 0)]:
        def bad_count(rec, count=count):
            sa = bytearray(sa1([DEF1]))
            sa[15] = count
            v1_first(rec, sa=bytes(sa), wait=1.5)
        s(sid, about, bad_count)

    def with_extra(sid, about, make, count):
        def fn(rec):
            v = V1Session(rec)
            v.mm1()
            send_mm3(v, [make(i) for i in range(count)])
        s("%s-%d" % (sid, count), "message 3 with %d %s" % (count, about), fn)

    info_body = struct.pack("!IBBH", 1, 1, 0, 24578)
    for count in (10, 11):
        with_extra("mm3-natd", "NAT detection payloads",
                   lambda i: (NATD_RFC, hashlib.sha1(b"%d" % i).digest()), count)

    for name, make, counts in [("certreq", lambda i: (CERTREQ1, b"\x04"), (20, 21)),
                               ("notify", lambda i: (NOTIFY1, info_body), (20, 21)),
                               ("natd", lambda i: (NATD_RFC, hashlib.sha1(b"%d" % i).digest()),
                                (10, 11))]:
        for count in counts:
            def am_more(rec, make=make, count=count):
                v = V1Session(rec)
                v.dh = DH(14)
                payloads = [(SA1, sa1([DEF1])), (KE1, v.dh.public), (NONCE1, os.urandom(32)),
                            (ID1, struct.pack("!BBH", 11, 0, 0) + b"northwind-partners")]
                payloads += [make(i) for i in range(count)]
                v.send(message(v.cky_i, bytes(8), payloads, 0x10, 4, 0), "AM1")
                v.drain(1.5)
            s("am-%s-%d" % (name, count), "aggressive mode with %d more payloads" % count,
              am_more)

    def mm5_msgid(rec):
        v = V1Session(rec)
        v.mm1()
        v.mm3()
        idtype, data = v.ident
        idbody = struct.pack("!BBH", idtype, 17, 500) + data
        first, body = chain([(ID1, idbody), (HASH1, v.hash_i(idbody))])
        m, _ = enc_message1(v.cky_i, v.cky_r, first, body, 2, 7, v.keys.enc, v.iv)
        v.send(m, "MM5 with a message ID")
        v.rec.plain("send", describe(first, body))
        v.drain(1.5)

    s("mm5-msgid", "message 5 with a message ID", mm5_msgid)

    for count in (20, 21):
        with_extra("mm3-vid", "vendor identifiers", lambda i: (VID1, b"vendor-%d" % i), count)
        with_extra("mm3-certreq", "certificate requests", lambda i: (CERTREQ1, b"\x04"), count)
        with_extra("mm3-notify", "notifications", lambda i: (NOTIFY1, info_body), count)
        with_extra("mm3-natd", "NAT detection payloads",
                   lambda i: (NATD_RFC, hashlib.sha1(b"%d" % i).digest()), count)

        def am_vids(rec, count=count):
            v = V1Session(rec)
            v.dh = DH(14)
            payloads = [(SA1, sa1([DEF1])), (KE1, v.dh.public), (NONCE1, os.urandom(32)),
                        (ID1, struct.pack("!BBH", 11, 0, 0) + b"northwind-partners")]
            payloads += [(VID1, b"vendor-%d" % i) for i in range(count)]
            v.send(message(v.cky_i, bytes(8), payloads, 0x10, 4, 0), "AM1")
            v.drain(1.5)
        s("am-vid-%d" % count, "aggressive mode with %d vendor identifiers" % count, am_vids)

    def mm3_msgid(rec):
        v = V1Session(rec)
        v.mm1()
        send_mm3(v, msgid=7, note="MM3 with a message ID")
        v.mm3()

    s("mm3-msgid", "message 3 with a message ID, then without", mm3_msgid)

    def after_mm2(ntype, sid, about):
        def fn(rec):
            v = V1Session(rec)
            v.mm1()
            clear_info(v, clear_notify(v, ntype), "notify in clear")
            v.drain(0.6)
            send_mm3(v)
        s(sid, about, fn)

    after_mm2(14, "clear-error-after-mm2", "an error notification in clear after message 2")
    after_mm2(24578, "clear-status-after-mm2", "a status notification in clear after message 2")

    def delete_after_mm2(rec):
        v = V1Session(rec)
        v.mm1()
        body = struct.pack("!IBBH", 1, 1, 16, 1) + v.cky_i + v.cky_r
        clear_info(v, [(DELETE1, body)], "delete in clear")
        v.drain(0.6)
        send_mm3(v)

    s("clear-delete-after-mm2", "a delete in clear after message 2", delete_after_mm2)

    def error_after_mm4(rec):
        v = V1Session(rec)
        v.mm1()
        v.mm3()
        clear_info(v, clear_notify(v, 14), "notify in clear")
        v.drain(0.6)
        v.mm5()

    s("clear-error-after-mm4", "an error notification in clear after message 4", error_after_mm4)

    def mm5_variant(sid, about, order):
        def fn(rec):
            v = V1Session(rec)
            v.mm1()
            v.mm3()
            idtype, data = v.ident
            idbody = struct.pack("!BBH", idtype, 17, 500) + data
            first, body = chain(order(idbody, v.hash_i(idbody)))
            m, v.iv = enc_message1(v.cky_i, v.cky_r, first, body, 2, 0, v.keys.enc, v.iv)
            v.send(m, "MM5")
            v.rec.plain("send", describe(first, body))
            v.drain(3.0)
        s(sid, about, fn)

    mm5_variant("mm5-hash-first", "message 5 with the hash before the identity",
                lambda i, h: [(HASH1, h), (ID1, i)])
    mm5_variant("mm5-unknown-payload", "message 5 with a payload of type 200",
                lambda i, h: [(ID1, i), (HASH1, h), (200, b"abcd")])

    for sid, cfg_type in [("cfg-set", 3), ("cfg-ack", 4), ("cfg-reply", 2), ("cfg-type-7", 7)]:
        def cfg(rec, cfg_type=cfg_type):
            v = signed_in(rec, mode_config=False)
            v.cfg(0x23000001, cfg_type, 0x1111, [(1, b"\x0a\x1e\x00\x01")],
                  "configuration of type %d" % cfg_type)
            v.drain(1.5)
            v.dpd(1)
        s(sid, "configuration message type %d after XAUTH" % cfg_type, cfg)

    def garbage_quick(rec):
        v = aggressive(rec)
        garbage(v, 32, 0x0A0B0C0D, "a quick mode that does not decrypt")
        v.dpd(1)

    s("garbage-quick", "an undecryptable quick mode after aggressive mode", garbage_quick)

    def garbage_transaction(rec):
        v = signed_in(rec, mode_config=False)
        garbage(v, 6, 0x22000001, "a transaction that does not decrypt")
        v.dpd(1)

    s("garbage-transaction", "an undecryptable transaction after XAUTH", garbage_transaction)

    def garbage_informational(rec):
        v = signed_in(rec, mode_config=False)
        garbage(v, 5, 0x24000001, "an informational that does not decrypt")
        v.dpd(1)

    s("garbage-informational", "an undecryptable informational after XAUTH",
      garbage_informational)

# --- More IKEv2: proposal numbers, message sizes, requests inside and before an IKE SA ---------

@group("v2-more-init")
def v2_more_init(run):
    """IKE_SA_INIT requests: proposal numbers and counts, key lengths where none belong, long
    messages."""
    def first(sid, about, **kw):
        kw.setdefault("wait", 1.0)
        run.scenario(sid, about, lambda rec: init_once(rec, **kw))

    def sa(sid, about, body):
        first(sid, about, which=(), payloads=[(SA2, body), (KE2, ke2(14, DH(14).public)),
                                              (NONCE2, os.urandom(32))])

    def numbered(*numbers):
        return b"".join(raw_proposal(n, STD, last=i + 1 == len(numbers))
                        for i, n in enumerate(numbers))

    for sid, numbers in [("order-3-2-1", (3, 2, 1)), ("order-2-1", (2, 1)),
                         ("order-1-2-3", (1, 2, 3)), ("order-2-3", (2, 3)),
                         ("order-1-3-2", (1, 3, 2))]:
        sa(sid, "proposals numbered " + " ".join(map(str, numbers)), numbered(*numbers))
    for n in (64, 65):
        sa("proposals-%d" % n, "%d proposals" % n, numbered(*range(1, n + 1)))
    sa("keylen-on-prf", "a key length on the PRF transform",
       raw_proposal(1, [STD[0], STD[1], (2, 5, tv(14, 256)), STD[3]]))
    sa("keylen-on-integ", "a key length on the integrity transform",
       raw_proposal(1, [STD[0], (3, 12, tv(14, 256)), STD[2], STD[3]]))
    sa("keylen-on-dh", "a key length on the group transform",
       raw_proposal(1, [STD[0], STD[1], STD[2], (4, 14, tv(14, 2048))]))
    for size in (10000, 10001):
        def big(rec, size=size):
            c = rec.conn()
            spi = os.urandom(8)
            dh = DH(14)
            base = len(sa_init_msg(c, spi, dh, which=()))
            c.exchange(sa_init_msg(c, spi, dh, which=(), extra=[(43, bytes(size - base - 4))]),
                       wait=1.5)
        run.scenario("size-%d" % size, "a message of %d bytes" % size, big)


@group("v2-more")
def v2_more(run):
    """Requests of an IKE SA that the other groups leave out."""
    def sa(sid, about, fn, **session):
        run.scenario(sid, about, lambda rec: fn(rec, V2Session(rec, **session)))

    def alive(v, note="empty INFORMATIONAL afterwards"):
        v.request(37, [], note=note, wait=1.0)

    def bare(v, body, exch, msgid, pt=SK, note="raw"):
        """One payload of type `pt` whose body is `body`, nothing encrypted."""
        d = header(v.spi_i, v.spi_r, pt, 0x20, exch, 0x08, msgid, 28 + 4 + len(body)) + \
            struct.pack("!BBH", 0, 0, 4 + len(body)) + body
        send_and_open(v, d, note, wait=1.0)

    def auth(v, **kw):
        kw.setdefault("wait", 1.5)
        v.auth(child=False, **kw)

    # The suites the client can seal with.
    suites = [("cbc", {}), ("gcm", dict(encr=20, keylen=256, integ=None))]
    for name, params in suites:
        def before(rec, v):
            bare(v, b"", 35, 1)
            auth(v, msgid=1)
        sa("empty-sk-before-" + name, "an empty SK before IKE_AUTH, " + name, before,
           suite=Suite(**params))

        def short_skf(rec, v):
            bare(v, struct.pack("!HH", 1, 2), 35, 1, pt=SKF)
            auth(v, msgid=1)
        sa("empty-skf-before-" + name, "an SKF with no data before IKE_AUTH, " + name,
           short_skf, suite=Suite(**params))

        def after(rec, v):
            auth(v)
            bare(v, b"", 37, v.next_id)
            alive(v)
        sa("empty-sk-after-" + name, "an empty SK after IKE_AUTH, " + name, after,
           suite=Suite(**params))

    for sid, extra in [("vid", (VID2, b"abcd")), ("notify", (NOTIFY2, notify2(16384)))]:
        def clear_then_empty(rec, v, extra=extra):
            send_and_open(v, message(v.spi_i, v.spi_r, [extra, (SK, b"")], 0x20, 35, 0x08, 1),
                          "raw", wait=1.0)
            auth(v, msgid=1)
        sa("clear-%s-then-empty-sk" % sid, "a clear payload and then an empty SK",
           clear_then_empty)

    def delete_before(rec, v):
        v.request(37, [(DELETE2, struct.pack("!BBH", 1, 0, 0))], note="delete", wait=1.0)
        auth(v)
    sa("delete-before-auth", "a delete of the IKE SA before IKE_AUTH", delete_before)

    def auth_failed_before(rec, v):
        v.request(37, [(NOTIFY2, notify2(24))], note="N(24)", wait=1.0)
        auth(v)
    sa("n24-before-auth", "N(AUTHENTICATION_FAILED) before IKE_AUTH", auth_failed_before)

    for sid, about, kw in [
        ("two-auth", "two AUTH payloads", dict(extra=[(AUTH2, b"\2\0\0\0" + bytes(32))])),
        ("two-idi", "two IDi payloads",
         dict(extra=[(IDI, id2(3, b"other@northwind-trading.example"))])),
        ("two-idr", "two IDr payloads",
         dict(idr=(2, b"vpn.northwind-trading.example"),
              extra=[(IDR, id2(2, b"vpn.northwind-trading.example"))])),
        ("notifies-20", "20 notifications in IKE_AUTH",
         dict(extra=[(NOTIFY2, notify2(50000 + i)) for i in range(20)])),
        ("notifies-21", "21 notifications in IKE_AUTH",
         dict(extra=[(NOTIFY2, notify2(50000 + i)) for i in range(21)])),
        ("vids-20", "20 vendor IDs in IKE_AUTH",
         dict(extra=[(VID2, b"v%d" % i) for i in range(20)])),
        ("vids-21", "21 vendor IDs in IKE_AUTH",
         dict(extra=[(VID2, b"v%d" % i) for i in range(21)])),
        ("idr-type-0", "an IDr of type 0", dict(idr=(0, b""))),
    ]:
        def f(rec, v, kw=kw):
            auth(v, **kw)
            alive(v)
        sa(sid, about, f)

    mobike = (NOTIFY2, notify2(16396))

    def natd(v):
        return client_notifies(v.c, v.spi_i, ("natd_s", "natd_d"), v.spi_r)

    for sid, about, inner, with_mobike in [
        ("update-addresses", "UPDATE_SA_ADDRESSES with NAT detection",
         lambda v: [(NOTIFY2, notify2(16400))] + natd(v), True),
        ("update-addresses-cookie2", "UPDATE_SA_ADDRESSES, COOKIE2 and NAT detection",
         lambda v: [(NOTIFY2, notify2(16400)), (NOTIFY2, notify2(16401, b"12345678"))] + natd(v),
         True),
        ("natd-only", "NAT detection alone", natd, True),
        ("natd-only-nomobike", "NAT detection without MOBIKE", natd, False),
        ("update-only", "UPDATE_SA_ADDRESSES alone",
         lambda v: [(NOTIFY2, notify2(16400))], True),
    ]:
        def f(rec, v, inner=inner, with_mobike=with_mobike):
            auth(v, extra=[mobike] if with_mobike else [])
            v.request(37, inner(v), note="INFORMATIONAL", wait=1.5)
            alive(v)
        sa(sid, about, f)

    def init_in_sa(rec, v):
        auth(v)
        v.request(34, [], note="exchange 34 in the SA", wait=1.0)
        alive(v)
    sa("init-in-sa", "exchange 34 inside an established IKE SA", init_in_sa)

    def rekey_unknown(rec, v):
        auth(v)
        v.request(36, [(NOTIFY2, notify2(16393, b"", 3, b"abcd"))] + CHILD_REKEY, note="rekey",
                  wait=1.5)
        alive(v)
    sa("rekey-unknown-child", "a rekey of a child SA that does not exist", rekey_unknown)

@group("v1-large")
def v1_large(run):
    """First messages with many proposals, transforms and attributes."""
    s = run.scenario

    def first(sid, about, body):
        s(sid, about, lambda rec: v1_first(rec, sa=body, wait=1.5))

    other = attrs1("des", "md5", 1, 2)
    for extra in (30, 50, 100):
        first("attributes-%d" % extra, "a transform with %d further attributes" % extra,
              sa1([DEF1 + b"".join(tv(16000 + i, 1) for i in range(extra))]))
    first("transforms-200", "200 transforms, the last one acceptable",
          sa1([other] * 199 + [DEF1]))

    def proposals(count):
        out = b""
        for n in range(1, count + 1):
            one = sa1([DEF1], pnum=n)[8:]
            out += (b"\0" if n == count else b"\2") + one[1:]
        return struct.pack("!II", 1, 1) + out

    for count in (65, 100):
        first("proposals-%d" % count, "%d proposals" % count, proposals(count))

@group("v1-quick")
def v1_quick(run):
    """Quick mode after XAUTH for the connection's own selectors: the first client of a fresh
    instance is given the first address of the pool."""
    def own(rec):
        v = signed_in(rec)
        quick_offer(v, 0x0A0B0C0D, local="10.20.0.0", bits=(255, 255, 0, 0), keylen=128,
                    client="10.30.0.1", note="quick mode for the connection's selectors")

    run.scenario("xauth-quick-own", "quick mode for the selectors the connection has", own)



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--group", required=True, choices=sorted(GROUPS))
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    run = Run(a.target, set(x for x in a.only.split(",") if x))
    GROUPS[a.group](run)
    with open(a.out, "w") as f:
        json.dump({"group": a.group, "target": a.target, "scenarios": run.done}, f, indent=1)
    print("%s: %d scenarios, %d with errors" % (
        a.group, len(run.done), sum(1 for d in run.done if "error" in d["info"])))


if __name__ == "__main__":
    main()
