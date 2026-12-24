#!/usr/bin/env python3
"""Captures the behaviour of the krb5-kdc lab reference from a container on its lab network.

  capture.py --out FILE                 raw conversations and real client tools
  capture.py --out FILE --target H:P    only the client tools, against another KDC (the
                                        engine under test), for the verdict comparison

Every request is written here byte by byte (kdc.py, der.py) or by the real tool; every reply
is recorded as received. Nothing comes from the engine."""

import argparse
import hashlib
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from impacket.krb5 import crypto as kc

import der
import kdc
import net
from kdc import (CANONICALIZE, CNAME_IN_ADDL_TKT, ENC_TKT_IN_SKEY, FORWARDABLE, FORWARDED,
                 POSTDATED, PROXIABLE, PROXY, REALM, RENEW, RENEWABLE, RENEWABLE_OK,
                 ALLOW_POSTDATE, VALIDATE, NT_ENTERPRISE, NT_SRV_HST, NT_SRV_INST)

SVC_HTTP = "HTTP/intranet.northwind-trading.example"
SVC_SQL = "MSSQLSvc/db01.northwind-trading.example:1433"
SVC_RC4 = "MSSQLSvc/legacy01.northwind-trading.example:1433"
SVC_OLD = "HTTP/old.northwind-trading.example"
SVC_HOST = "host/fs01.northwind-trading.example"

OUT = []


def record(rid, group, steps, host="kdc", transport="udp", cred=None, **extra):
    entry = {"id": rid, "group": group, "kdc": host, "transport": transport, "steps": steps}
    if cred is not None:
        entry["cred"] = {"user": cred["user"], "etype": cred["session"].enctype,
                         "session_key": cred["session"].contents.hex(),
                         "login": cred["step"]}
    reply = None
    for s in steps:
        r = s.get("received")
        if r:
            raw = bytes.fromhex(r)
            reply = net.first_record(raw) if transport == "tcp" else raw
    if reply:
        entry["summary"] = kdc.parse_reply(reply)
    entry.update(extra)
    OUT.append(entry)
    return entry


def send(rid, group, msg, host="kdc", transport="udp", port=88, **extra):
    if transport == "udp":
        step = net.udp(host, port, msg)
    else:
        step = net.tcp(host, port, [net.frame(msg)])
    return record(rid, group, [step], host=host, transport=transport, **extra)


def both(rid, group, build, host="kdc", **extra):
    """The same scenario over UDP and TCP, each with a fresh nonce and timestamp."""
    for transport in ("udp", "tcp"):
        send(f"{rid}-{transport}", group, build(), host=host, transport=transport, **extra)


def body(name, **kw):
    return kdc.req_body(cname=kdc.names(name) if name is not None else None, **kw)


def preauthed(name, etype=18, t=None, usec=None, password=None, pa_extra=(), **kw):
    """An AS-REQ with PA-ENC-TIMESTAMP under the user's (or a wrong) password."""
    key = kdc.user_key(name, etype) if password is None else kdc.s2k(etype, password, kdc.salt_of(name))
    ts = kdc.pa_enc_ts(key, t=None if t is None else time.time() + t, usec=usec)
    return kdc.as_req(body(name, **kw), [ts, *pa_extra])


def plain(name, pa=None, **kw):
    return kdc.as_req(body(name, **kw), pa)


# -- AS exchange ----------------------------------------------------------------------------

def as_cases():
    g = "as"
    both("as-nopreauth", g, lambda: plain("jsmith"))
    both("as-preauth-ok", g, lambda: preauthed("jsmith"))
    both("as-preauth-ok-aes128", g, lambda: preauthed("jsmith", 17, etypes=(17, 18)))
    both("as-preauth-wrong-password", g, lambda: preauthed("jsmith", password="wrong-password"))
    both("as-unknown", g, lambda: plain("nobody"))
    both("as-unknown-preauth", g, lambda: preauthed("jsmith", password="x") if False else
         kdc.as_req(body("nobody"), [kdc.pa_enc_ts(kdc.s2k(18, "x", REALM + "nobody"))]))
    both("as-skew-future", g, lambda: preauthed("jsmith", t=400))
    both("as-skew-past", g, lambda: preauthed("jsmith", t=-400))
    both("as-skew-within", g, lambda: preauthed("jsmith", t=250))
    both("as-skew-wrong-password", g, lambda: preauthed("jsmith", t=400, password="wrong"))
    both("as-preauth-garbage", g, lambda: plain("jsmith", [(2, b"\x30\x03\x01\x01\x00")]))
    both("as-preauth-etype-unknown-to-user", g,
         lambda: kdc.as_req(body("jsmith", etypes=(23, 18)),
                            [kdc.pa_enc_ts(kdc.s2k(23, "Northwind2026!", ""))]))
    both("as-preauth-bad-cipher", g,
         lambda: kdc.as_req(body("jsmith"), [(2, der.seq(der.ctx(0, der.integer(18)),
                                                          der.ctx(2, der.octets(b"\x00" * 44))))]))
    both("as-unsupported-padata", g, lambda: plain("jsmith", [(16, b"\x30\x00")]))
    both("as-pac-request-false", g,
         lambda: preauthed("jsmith", pa_extra=[(128, der.seq(der.ctx(0, der.tlv(0x01, b"\x00"))))]))
    both("as-pac-request-true", g,
         lambda: preauthed("jsmith", pa_extra=[(128, der.seq(der.ctx(0, der.tlv(0x01, b"\xff"))))]))
    both("as-enc-pa-rep", g, lambda: preauthed("jsmith", pa_extra=[(149, b"")]))
    both("as-nopreauth-enc-pa-rep", g, lambda: plain("jsmith", [(149, b"")]))
    # Encryption types offered and refused.
    lists = {"18": (18,), "17": (17,), "19": (19,), "20": (20,), "23": (23,), "16": (16,),
             "3": (3,), "24": (24,), "999": (999,), "999-18": (999, 18), "23-18": (23, 18),
             "17-18": (17, 18), "all": (20, 19, 18, 17, 16, 23, 24, 25, 26)}
    for label, etypes in lists.items():
        send(f"as-etypes-{label}", g, plain("jsmith", etypes=etypes))
        send(f"as-etypes-{label}-multi", g, plain("multi.etypes", etypes=etypes))
    for label, etypes in {"18": (18,), "23": (23,), "18-23": (18, 23)}.items():
        send(f"as-etypes-{label}-rc4only", g, plain("rc4.only", etypes=etypes))
    send("as-etypes-empty", g, plain("jsmith", etypes=()))
    send("as-preauth-rc4-rc4only", g,
         kdc.as_req(body("rc4.only", etypes=(23,)),
                    [kdc.pa_enc_ts(kdc.s2k(23, "Rc4Only-2016", ""))]))
    send("as-preauth-rc4only-aes-session", g,
         kdc.as_req(body("rc4.only", etypes=(18, 23)),
                    [kdc.pa_enc_ts(kdc.s2k(23, "Rc4Only-2016", ""))]))
    send("as-preauth-rc4only-no-reply-key", g,
         kdc.as_req(body("rc4.only", etypes=(18,)),
                    [kdc.pa_enc_ts(kdc.s2k(23, "Rc4Only-2016", ""))]))
    send("as-preauth-etype-17-multi", g, preauthed("multi.etypes", 17, etypes=(17, 18)))
    send("as-preauth-rc4-multi", g,
         kdc.as_req(body("multi.etypes", etypes=(23, 18)),
                    [kdc.pa_enc_ts(kdc.s2k(23, "Etypes-2026", ""))]))
    # Principals without pre-authentication, disabled, expired, locked.
    both("as-nopreauth-account", g, lambda: plain("legacy.scan"))
    send("as-nopreauth-account-rc4", g, plain("legacy.scan", etypes=(23,)))
    send("as-nopreauth-account-rc4-first", g, plain("legacy.scan", etypes=(23, 18)))
    both("as-nopreauth-account-preauth", g, lambda: preauthed("legacy.scan"))
    both("as-nopreauth-account-wrong", g, lambda: preauthed("legacy.scan", password="bad"))
    for user in ("old.admin", "temp.contractor", "pw.expired"):
        both(f"as-{user}-nopreauth", g, lambda u=user: plain(u))
        both(f"as-{user}-preauth", g, lambda u=user: preauthed(u))
        send(f"as-{user}-wrong", g, preauthed(user, password="wrong"))
    send("as-old.nopreauth", g, plain("old.nopreauth"))
    send("as-pw.expired-changepw", g, preauthed("pw.expired", sname=["kadmin", "changepw"],
                                                sname_type=NT_SRV_INST))
    send("as-old.admin-changepw", g, preauthed("old.admin", sname=["kadmin", "changepw"]))
    send("as-jsmith-changepw", g, preauthed("jsmith", sname=["kadmin", "changepw"]))
    send("as-jsmith-changepw-nopreauth", g, plain("jsmith", sname=["kadmin", "changepw"]))
    # Lockout: the policy locks after two failures.
    send("as-locked-fail1", g, preauthed("locked.user", password="bad1"))
    send("as-locked-fail2", g, preauthed("locked.user", password="bad2"))
    send("as-locked-then-right", g, preauthed("locked.user"))
    send("as-locked-nopreauth", g, plain("locked.user"))
    send("as-locked-then-wrong", g, preauthed("locked.user", password="bad3"))
    # Services from the AS.
    both("as-service-preauth", g, lambda: preauthed("jsmith", sname=kdc.names(SVC_HTTP)))
    send("as-service-sql", g, preauthed("jsmith", sname=kdc.names(SVC_SQL)))
    send("as-service-rc4", g, preauthed("jsmith", sname=kdc.names(SVC_RC4)))
    send("as-service-roast-nopreauth", g, plain("legacy.scan", sname=kdc.names(SVC_SQL), etypes=(23, 18, 17)))
    send("as-service-roast-rc4", g, plain("legacy.scan", sname=kdc.names(SVC_RC4), etypes=(23,)))
    send("as-service-roast-rc4-aes", g, plain("legacy.scan", sname=kdc.names(SVC_RC4), etypes=(18, 17, 23)))
    send("as-service-unknown", g, preauthed("jsmith", sname=["HTTP", "nothing.northwind-trading.example"]))
    send("as-service-unknown-nopreauth", g, plain("jsmith", sname=["HTTP", "nothing.northwind-trading.example"]))
    send("as-service-disabled", g, preauthed("jsmith", sname=kdc.names(SVC_OLD)))
    send("as-service-kadmin-admin", g, preauthed("jsmith", sname=["kadmin", "admin"]))
    send("as-sname-krbtgt-other", g, preauthed("jsmith", sname=["krbtgt", "PARTNER.KESTREL.TEST"]))
    send("as-sname-krbtgt-unknown", g, preauthed("jsmith", sname=["krbtgt", "OTHER.EXAMPLE"]))
    # Realms and names.
    send("as-realm-lowercase", g, plain("jsmith", realm=REALM.lower(), sname=["krbtgt", REALM.lower()]))
    send("as-realm-unknown", g, plain("jsmith", realm="OTHER.EXAMPLE", sname=["krbtgt", "OTHER.EXAMPLE"]))
    send("as-realm-unknown-preauth", g, preauthed("jsmith", realm="OTHER.EXAMPLE",
                                                  sname=["krbtgt", "OTHER.EXAMPLE"]))
    send("as-cname-uppercase", g, plain("JSMITH"))
    send("as-cname-enterprise", g, plain("jsmith@northwind-trading.example", cname_type=NT_ENTERPRISE,
                                         sname=["krbtgt", REALM]))
    send("as-cname-enterprise-canon", g, kdc.as_req(kdc.req_body(
        cname=["jsmith@" + REALM], cname_type=NT_ENTERPRISE, options=FORWARDABLE | CANONICALIZE)))
    send("as-cname-two-components", g, plain("jsmith/admin"))
    send("as-cname-unknown-long", g, plain("a" * 300))
    send("as-cname-nul", g, plain("js\x00mith"))
    send("as-canonicalize", g, preauthed("jsmith", options=FORWARDABLE | CANONICALIZE))
    send("as-cname-missing", g, kdc.as_req(kdc.req_body(cname=None)))
    send("as-sname-missing", g, kdc.as_req(kdc.req_body(cname=["jsmith"], sname=[])))
    # Options and times.
    send("as-options-all", g, preauthed("jsmith", options=FORWARDABLE | PROXIABLE | RENEWABLE | CANONICALIZE,
                                        rtime=int(time.time()) + 86400 * 30))
    send("as-renewable-ok-long-till", g, preauthed("jsmith", options=FORWARDABLE | RENEWABLE_OK,
                                                   till=int(time.time()) + 86400 * 30))
    send("as-till-zero", g, preauthed("jsmith", till=0))
    send("as-till-short", g, preauthed("jsmith", till=int(time.time()) + 60))
    send("as-till-past", g, preauthed("jsmith", till=int(time.time()) - 600))
    send("as-rtime-without-renewable", g, preauthed("jsmith", options=FORWARDABLE,
                                                    rtime=int(time.time()) + 86400))
    send("as-from-future", g, preauthed("jsmith", start=int(time.time()) + 3600))
    send("as-postdated", g, preauthed("jsmith", options=FORWARDABLE | ALLOW_POSTDATE | POSTDATED,
                                      start=int(time.time()) + 3600))
    send("as-allow-postdate", g, preauthed("jsmith", options=FORWARDABLE | ALLOW_POSTDATE))
    send("as-addresses", g, preauthed("jsmith", addresses=der.seq(der.seq(
        der.ctx(0, der.integer(20)), der.ctx(1, der.octets(b"WORKSTATION1    "))))))
    send("as-anonymous", g, kdc.as_req(kdc.req_body(
        cname=["WELLKNOWN", "ANONYMOUS"], cname_type=11, options=FORWARDABLE | 0x00008000)))
    send("as-nopreauth-option-renewable", g, plain("legacy.scan", options=FORWARDABLE | RENEWABLE,
                                                   rtime=int(time.time()) + 86400))


# -- TGS exchange -----------------------------------------------------------------------------

def tgs(rid, cred, sname, transport="tcp", host="kdc", group="tgs", **kw):
    msg, subkey = kdc.tgs_req(cred, sname, **kw)
    extra = {}
    if subkey is not None:
        extra["subkey"] = {"etype": subkey.enctype, "key": subkey.contents.hex()}
    send(rid, group, msg, host=host, transport=transport, cred=cred, **extra)


def rep_of(entry):
    step = entry["steps"][0]
    raw = bytes.fromhex(step["received"])
    return net.first_record(raw) if entry["transport"] == "tcp" else raw


def tgs_cases():
    me = kdc.login("kdc", "jsmith")
    tgs("tgs-service-udp", me, SVC_HTTP, transport="udp")
    tgs("tgs-service-tcp", me, SVC_HTTP)
    tgs("tgs-service-subkey", me, SVC_HTTP, subkey_etype=18)
    tgs("tgs-service-sql", me, SVC_SQL)
    tgs("tgs-service-etype-18", me, SVC_HTTP, etypes=(18,))
    tgs("tgs-service-etype-17", me, SVC_HTTP, etypes=(17,))
    tgs("tgs-service-etype-23", me, SVC_HTTP, etypes=(23,))
    tgs("tgs-service-etype-23-18", me, SVC_HTTP, etypes=(23, 18, 17))
    tgs("tgs-service-etype-999", me, SVC_HTTP, etypes=(999,))
    tgs("tgs-service-etype-20", me, SVC_HTTP, etypes=(20,))
    tgs("tgs-rc4-service-aes", me, SVC_RC4, etypes=(18, 17))
    tgs("tgs-rc4-service-rc4", me, SVC_RC4, etypes=(23,))
    tgs("tgs-rc4-service-mixed", me, SVC_RC4, etypes=(23, 18, 17))
    tgs("tgs-nameless-type", me, SVC_HTTP, sname_type=1)
    tgs("tgs-srv-hst", me, SVC_HOST, sname_type=NT_SRV_HST)
    tgs("tgs-no-canonicalize", me, SVC_HTTP, options=FORWARDABLE | RENEWABLE_OK)
    tgs("tgs-account-name", me, "svc-backup", sname_type=1)
    tgs("tgs-unknown-service", me, "HTTP/nothing.northwind-trading.example")
    tgs("tgs-unknown-host-canon", me, "host/web.unknown.test", sname_type=NT_SRV_HST)
    tgs("tgs-disabled-service", me, SVC_OLD)
    tgs("tgs-disabled-account", me, "old.admin", sname_type=1)
    tgs("tgs-user-as-service", me, "mlopez", sname_type=1)
    tgs("tgs-changepw", me, "kadmin/changepw")
    tgs("tgs-kadmin-admin", me, "kadmin/admin")
    tgs("tgs-krbtgt-self", me, "krbtgt/" + REALM)
    tgs("tgs-krbtgt-partner", me, "krbtgt/PARTNER.KESTREL.TEST")
    tgs("tgs-krbtgt-unknown", me, "krbtgt/OTHER.EXAMPLE")
    tgs("tgs-other-realm", me, SVC_HTTP, realm="OTHER.EXAMPLE")
    tgs("tgs-till-past", me, SVC_HTTP, till=int(time.time()) - 600)
    tgs("tgs-till-short", me, SVC_HTTP, till=int(time.time()) + 60)
    tgs("tgs-till-zero", me, SVC_HTTP, till=0)
    tgs("tgs-renewable-service", me, SVC_HTTP, options=FORWARDABLE | RENEWABLE | CANONICALIZE,
        rtime=int(time.time()) + 3600)
    tgs("tgs-options-proxiable", me, SVC_HTTP, options=FORWARDABLE | PROXIABLE | CANONICALIZE)
    tgs("tgs-s4u2self-by-user", me, "jsmith", sname_type=1, extra_pa=[kdc.pa_for_user(me, ["mlopez"])])
    tgs("tgs-postdated", me, SVC_HTTP, options=FORWARDABLE | ALLOW_POSTDATE | POSTDATED)
    tgs("tgs-validate", me, SVC_HTTP, options=VALIDATE)
    tgs("tgs-forward", me, "krbtgt/" + REALM, options=FORWARDABLE | FORWARDED, sname_type=2)
    tgs("tgs-proxy", me, SVC_HTTP, options=PROXY)
    tgs("tgs-enc-tkt-in-skey", me, "mlopez", sname_type=1, options=ENC_TKT_IN_SKEY,
        additional=[me["ticket"]])
    tgs("tgs-etype-empty", me, SVC_HTTP, etypes=())

    renewable = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE,
                          rtime=int(time.time()) + 86400)
    tgs("tgs-renew", renewable, "krbtgt/" + REALM, options=RENEW | RENEWABLE | FORWARDABLE, sname_type=2)
    tgs("tgs-renew-service-options", renewable, SVC_HTTP, options=FORWARDABLE | RENEWABLE | CANONICALIZE,
        rtime=int(time.time()) + 86400)
    plain_tgt = kdc.login("kdc", "jsmith", options=0)
    tgs("tgs-renew-not-renewable", plain_tgt, "krbtgt/" + REALM, options=RENEW, sname_type=2)
    tgs("tgs-forward-not-forwardable", plain_tgt, "krbtgt/" + REALM, options=FORWARDABLE | FORWARDED)
    tgs("tgs-forwardable-from-plain", plain_tgt, SVC_HTTP)
    proxiable = kdc.login("kdc", "jsmith", options=PROXIABLE | FORWARDABLE)
    tgs("tgs-proxy-allowed", proxiable, SVC_HTTP, options=PROXY)
    tgs("tgs-proxy-tgt", proxiable, "krbtgt/" + REALM, options=PROXY | PROXIABLE, sname_type=2)

    # Another user's service ticket, then S4U and user-to-user.
    mlopez = kdc.login("kdc", "mlopez")
    service = kdc.login("kdc", SVC_HTTP)
    tgs("tgs-s4u2self", service, SVC_HTTP, extra_pa=[kdc.pa_for_user(service, ["mlopez"])])
    tgs("tgs-s4u2self-unknown-user", service, SVC_HTTP, extra_pa=[kdc.pa_for_user(service, ["nobody"])])
    tgs("tgs-s4u2self-other-service", service, SVC_SQL, extra_pa=[kdc.pa_for_user(service, ["mlopez"])])
    tgs("tgs-u2u", me, "dpatel", sname_type=1, options=ENC_TKT_IN_SKEY,
        additional=[kdc.login("kdc", "dpatel")["ticket"]])
    msg, _ = kdc.tgs_req(mlopez, SVC_HTTP)
    record("tgs-s4u2proxy-evidence", "tgs", [net.tcp("kdc", 88, [net.frame(msg)])], transport="tcp",
           cred=mlopez)
    evidence = kdc.open_rep(rep_of(OUT[-1]), mlopez["session"], 8)
    ticket = evidence["ticket"]
    tgs("tgs-s4u2proxy", service, SVC_SQL, options=FORWARDABLE | CNAME_IN_ADDL_TKT, additional=[ticket])
    tgs("tgs-u2u-service-ticket", me, "mlopez", sname_type=1, options=ENC_TKT_IN_SKEY, additional=[ticket])
    # Service tickets presented where a TGT belongs.
    fake = dict(mlopez)
    fake["ticket"], fake["session"] = ticket, evidence["session"]
    tgs("tgs-service-ticket-as-tgt", fake, SVC_SQL)

    # Wrong or damaged proofs.
    tampered = dict(me)
    raw = bytearray(me["ticket"])
    raw[-3] ^= 0x55
    tampered["ticket"] = bytes(raw)
    tgs("tgs-tampered-ticket", tampered, SVC_HTTP)
    wrong = kc.Key(18, bytes(32))
    tgs("tgs-wrong-auth-key", me, SVC_HTTP, ap_kw={"auth_key": wrong})
    tgs("tgs-wrong-cname", me, SVC_HTTP, auth_kw={"cname": ["mlopez"]})
    tgs("tgs-wrong-crealm", me, SVC_HTTP, auth_kw={"crealm": "OTHER.EXAMPLE"})
    tgs("tgs-auth-skew-future", me, SVC_HTTP, auth_kw={"ctime": time.time() + 400})
    tgs("tgs-auth-skew-past", me, SVC_HTTP, auth_kw={"ctime": time.time() - 400})
    tgs("tgs-no-checksum", me, SVC_HTTP, auth_kw={"cksum": False})
    tgs("tgs-bad-checksum", me, SVC_HTTP, auth_kw={"extra_cksum": b"\x00"})
    tgs("tgs-wrong-checksum", me, SVC_HTTP, auth_kw={"flip_cksum": True})
    tgs("tgs-md5-checksum", me, SVC_HTTP, auth_kw={"cksumtype": 7})
    tgs("tgs-unknown-checksum", me, SVC_HTTP, auth_kw={"cksumtype": 99})
    tgs("tgs-subkey-17", me, SVC_HTTP, subkey_etype=17)
    bad = kdc.kdc_req(12, kdc.req_body(sname=kdc.names(SVC_HTTP), etypes=(18, 17)))
    send("tgs-no-pa-tgs-req", "tgs", bad, transport="tcp")
    send("tgs-pa-tgs-req-garbage", "tgs",
         kdc.kdc_req(12, kdc.req_body(sname=kdc.names(SVC_HTTP)), [(1, b"\x30\x03\x02\x01\x05")]),
         transport="tcp")
    msg, _ = kdc.tgs_req(me, SVC_HTTP)
    record("tgs-resend-first", "tgs", [net.udp("kdc", 88, msg)], cred=me)
    record("tgs-resend-again", "tgs", [net.udp("kdc", 88, msg)], cred=me)
    both_msg = plain("jsmith")
    send("as-resend-first", "tgs", both_msg)
    send("as-resend-again", "tgs", both_msg)
    return me


def expired_cases():
    host = "kdc-shortskew"
    soon = kdc.login(host, "jsmith", till=int(time.time()) + 4)
    armor = kdc.login(host, "mlopez", till=int(time.time()) + 4)
    time.sleep(16)
    tgs("tgs-expired-tgt", soon, SVC_HTTP, host=host, group="variant")
    send("fast-armor-expired", "variant", fast_as(armor), host=host, transport="tcp")
    send("as-shortskew-skew", "variant", preauthed("jsmith", t=30), host=host)


def lookaside_cases():
    """The same bytes again: at once, after a minute, and after more than two minutes and one
    other request."""
    g = "lookaside"
    udp_msg, tcp_msg = plain("jsmith"), plain("mlopez")

    def pair(label):
        send(f"lookaside-{label}-udp", g, udp_msg)
        send(f"lookaside-{label}-tcp", g, tcp_msg, transport="tcp")

    pair("first")
    pair("again")
    time.sleep(60)
    pair("after-60s")
    time.sleep(75)
    send("lookaside-other", g, plain("dpatel"))
    pair("after-135s")


# -- malformed requests -------------------------------------------------------------------------

def longer(msg, extra):
    """The same message declaring `extra` more octets of content than it has."""
    tag = msg[0]
    _, content, _, _ = der.read(msg)
    return bytes([tag]) + der.length(len(content) + extra) + content


def malformed_cases():
    good = plain("jsmith")
    _, content, _, _ = der.read(good)
    rng = random.Random(7)
    noise = bytes(rng.getrandbits(8) for _ in range(64))
    big = plain("x" * 6000)
    cases = {
        "random": noise,
        "one-byte": b"\x6a",
        "empty": b"",
        "half": good[: len(good) // 2],
        "length-longer": longer(good, 10),
        "length-shorter": longer(good, -10),
        "trailing": good + b"\x00\x00\x00\x00",
        "indefinite": bytes([good[0], 0x80]) + content + b"\x00\x00",
        "long-form-length": bytes([good[0], 0x82]) + struct.pack(">H", len(content)) + content,
        "no-app-tag": content,
        "pvno-4": kdc.as_req(body("jsmith"), pvno=4),
        "msg-type-12-in-as": kdc.kdc_req(12, body("jsmith"), tag=10),
        "tag-as-msg-type-tgs": kdc.kdc_req(10, body("jsmith"), tag=12),
        "ap-req": der.app(14, der.seq(der.ctx(0, der.integer(5)), der.ctx(1, der.integer(14)))),
        "krb-error": der.app(30, der.seq(der.ctx(0, der.integer(5)))),
        "safe": der.app(20, der.seq(der.ctx(0, der.integer(5)))),
        "empty-sequence-as": der.app(10, der.seq()),
        "body-only": der.app(10, der.seq(der.ctx(1, der.integer(5)), der.ctx(2, der.integer(10)))),
        "many-etypes": plain("jsmith", etypes=tuple(range(1, 201))),
        "huge-name": big,
        "name-30k": plain("y" * 30000),
        "etype-string": kdc.as_req(der.seq(der.ctx(0, der.bits(0)), der.ctx(8, der.gstr("x")))),
    }
    for label, msg in cases.items():
        send(f"malformed-{label}-udp", "malformed", msg)
        send(f"malformed-{label}-tcp", "malformed", msg, transport="tcp")


def tcp_cases():
    g = "tcp"

    def run(rid, chunks, **kw):
        record(rid, g, [net.tcp("kdc", 88, chunks, **kw)], transport="tcp")

    good = lambda: net.frame(plain("jsmith"))
    run("tcp-two-sequential", [good(), good()], want=2, pause=0.3)
    run("tcp-pipelined", [good() + good()], want=2)
    run("tcp-zero-length", [struct.pack(">I", 0)])
    run("tcp-high-bit", [struct.pack(">I", 0x80000000 | 10) + b"\x00" * 10])
    run("tcp-high-bit-only", [struct.pack(">I", 0x80000000)])
    run("tcp-over-1mb", [struct.pack(">I", 0x00100001)])
    run("tcp-all-ones", [struct.pack(">I", 0xFFFFFFFF)])
    run("tcp-short-half-close", [struct.pack(">I", 100) + b"\x6a\x10"], half_close=True)
    run("tcp-short-open", [struct.pack(">I", 100) + b"\x6a\x10"])
    run("tcp-connect-half-close", [], half_close=True)
    run("tcp-connect-idle", [], wait=6.0)
    run("tcp-split", [good()[:3], good()[:0] + good()[3:40]], pause=0.3)
    msg = good()
    run("tcp-split-good", [msg[:2], msg[2:9], msg[9:]], pause=0.2)
    # What follows a record of length zero, and the largest length that is waited for.
    run("tcp-zero-then-request", [struct.pack(">I", 0), good()], pause=0.3)
    run("tcp-zero-then-octet", [struct.pack(">I", 0), b"\x00"], pause=0.3)
    run("tcp-request-then-zero", [good(), struct.pack(">I", 0)], want=2, pause=0.3)
    for declared in (1048572, 1048573, 1048576):
        run(f"tcp-declared-{declared}", [struct.pack(">I", declared)])


# -- variants: too big, SPAKE, referrals --------------------------------------------------------

def variant_cases():
    big = "kdc-toobig"
    send("toobig-nopreauth-udp", "variant", plain("jsmith"), host=big)
    send("toobig-preauth-udp", "variant", preauthed("jsmith"), host=big)
    send("toobig-preauth-tcp", "variant", preauthed("jsmith"), host=big, transport="tcp")
    send("toobig-nopreauth-account-udp", "variant", plain("legacy.scan"), host=big)
    send("toobig-unknown-udp", "variant", plain("nobody"), host=big)
    cred = kdc.login(big, "jsmith")
    tgs("toobig-tgs-udp", cred, SVC_HTTP, host=big, transport="udp", group="variant")
    both("spake-nopreauth", "variant", lambda: plain("jsmith"), host="kdc-spake")
    send("spake-unknown", "variant", plain("nobody"), host="kdc-spake")
    send("spake-wrong-password", "variant", preauthed("jsmith", password="bad"), host="kdc-spake")
    ref = "kdc-referral"
    cred = kdc.login(ref, "jsmith")
    tgs("referral-host", cred, "host/web.kestrel.test", sname_type=NT_SRV_HST, host=ref, group="variant")
    tgs("referral-host-no-canon", cred, "host/web.kestrel.test", sname_type=NT_SRV_HST, host=ref,
        options=FORWARDABLE, group="variant")
    tgs("referral-krbtgt", cred, "krbtgt/PARTNER.KESTREL.TEST", host=ref, group="variant")


# -- kpasswd ----------------------------------------------------------------------------------

def kpasswd_frame(version, ap, priv, declared=None):
    length = 6 + len(ap) + len(priv) if declared is None else declared
    return struct.pack(">HHH", length, version, len(ap)) + ap + priv


def kpasswd_cases():
    cred = kdc.login("kdc", "jsmith", sname=["kadmin", "changepw"], options=0, etypes=(18, 17))
    tgt = kdc.login("kdc", "jsmith")
    plain_auth = kdc.authenticator(cred, b"", cksum=False)
    ap = kdc.ap_req(cred, plain_auth, usage=11)
    tgs_usage_ap = kdc.ap_req(cred, plain_auth)
    tgt_ap = kdc.ap_req(tgt, kdc.authenticator(tgt, b"", cksum=False))
    cases = {
        "garbage": b"not a kpasswd request at all",
        "short": b"\x00\x02",
        "bad-version": kpasswd_frame(7, ap, b"\x00" * 16),
        "bad-declared": kpasswd_frame(1, ap, b"\x00" * 16, declared=9),
        "no-ap": kpasswd_frame(1, b"", b""),
        "bad-ap": kpasswd_frame(1, b"\x6e\x03\x30\x01\x00", b""),
        "tgt": kpasswd_frame(1, tgt_ap, b"\x00" * 16),
        "bad-priv": kpasswd_frame(1, ap, b"\x00" * 16),
        "bad-authenticator": kpasswd_frame(1, tgs_usage_ap, b"\x00" * 16),
    }
    for label, msg in cases.items():
        record(f"kpasswd-{label}-udp", "kpasswd", [net.udp("kdc", 464, msg)])
        record(f"kpasswd-{label}-tcp", "kpasswd", [net.tcp("kdc", 464, [net.frame(msg)])], transport="tcp")
    record("kpasswd-tcp-high-bit", "kpasswd",
           [net.tcp("kdc", 464, [struct.pack(">I", 0x80000000 | 4) + b"\x00" * 4])], transport="tcp")


# -- AS options that only the TGS may carry ---------------------------------------------------

REQUEST_ANONYMOUS, DISABLE_TRANSITED_CHECK = 0x00008000, 0x00000020


def option_cases():
    g = "options"
    options = {"forwarded": FORWARDED, "proxy": PROXY, "renew": RENEW, "validate": VALIDATE,
               "enc-tkt-in-skey": ENC_TKT_IN_SKEY, "cname-in-addl-tkt": CNAME_IN_ADDL_TKT,
               "anonymous": REQUEST_ANONYMOUS}
    for label, bit in options.items():
        for user in ("jsmith", "old.admin", "nobody"):
            send(f"as-opt-{label}-{user}", g, plain(user, options=FORWARDABLE | bit))
        send(f"as-opt-{label}-jsmith-preauth", g, preauthed("jsmith", options=FORWARDABLE | bit))
    send("as-opt-forwarded-temp.contractor", g,
         plain("temp.contractor", options=FORWARDABLE | FORWARDED))
    send("as-opt-forwarded-legacy.scan", g, plain("legacy.scan", options=FORWARDABLE | FORWARDED))
    send("as-opt-anonymous-legacy.scan", g,
         plain("legacy.scan", options=FORWARDABLE | REQUEST_ANONYMOUS))


# -- which check of the AS comes first ----------------------------------------------------------

def order_cases():
    g = "order"
    old = kdc.names(SVC_OLD)
    for user in ("jsmith", "old.admin", "temp.contractor", "pw.expired", "nobody"):
        send(f"as-order-{user}-disabled-service", g, plain(user, sname=old))
        if user != "nobody":
            send(f"as-order-{user}-disabled-service-preauth", g, preauthed(user, sname=old))
    postdated = dict(options=FORWARDABLE | ALLOW_POSTDATE | POSTDATED, start=int(time.time()) + 3600)
    for user in ("nobody", "old.admin", "jsmith"):
        send(f"as-order-{user}-postdated", g, plain(user, **postdated))
    for target in ("temp.contractor", "pw.expired", "old.admin"):
        send(f"as-order-service-{target}", g, preauthed("jsmith", sname=[target], sname_type=1))
        send(f"as-order-service-{target}-nopreauth", g, plain("jsmith", sname=[target], sname_type=1))
    right = lambda: kdc.pa_enc_ts(kdc.user_key("jsmith", 18))
    wrong = lambda: kdc.pa_enc_ts(kdc.s2k(18, "wrong", kdc.salt_of("jsmith")))
    send("as-order-wrong-then-right", g, kdc.as_req(body("jsmith"), [wrong(), right()]))
    send("as-order-right-then-wrong", g, kdc.as_req(body("jsmith"), [right(), wrong()]))
    skewed = lambda: kdc.pa_enc_ts(kdc.user_key("jsmith", 18), t=time.time() + 400)
    for label, pas in {"skew-then-right": [skewed, right], "right-then-skew": [right, skewed],
                       "skew-then-wrong": [skewed, wrong], "wrong-then-skew": [wrong, skewed]}.items():
        send(f"as-order-{label}", g, kdc.as_req(body("jsmith"), [make() for make in pas]))
    send("as-order-cname-enterprise-type", g, preauthed("jsmith", cname_type=NT_ENTERPRISE))
    send("as-order-cname-enterprise-type-nopreauth", g, plain("jsmith", cname_type=NT_ENTERPRISE))
    challenge = der.seq(der.ctx(0, der.integer(18)), der.ctx(2, der.octets(b"\x00" * 44)))
    send("as-order-challenge-without-fast", g, plain("jsmith", [(138, challenge)]))
    send("as-order-challenge-without-fast-empty", g, plain("jsmith", [(138, b"")]))


# -- the administrative principals as clients -----------------------------------------------------

def name_cases():
    g = "names"
    for label, name in {"kadmin-admin": "kadmin/admin", "kadmin-changepw": "kadmin/changepw",
                        "k-m": "K/M", "krbtgt": "krbtgt/" + REALM,
                        "krbtgt-partner": "krbtgt/PARTNER.KESTREL.TEST", "http": SVC_HTTP}.items():
        send(f"as-client-{label}", g, plain(name))
    for label, name in {"kadmin-admin": "kadmin/admin", "kadmin-changepw": "kadmin/changepw",
                        "k-m": "K/M"}.items():
        send(f"as-client-{label}-wrong", g, preauthed(name, password="wrong"))
    send("as-client-kadmin-admin-renewable", g,
         plain("kadmin/admin", options=FORWARDABLE | RENEWABLE, rtime=int(time.time()) + 86400 * 30))
    send("as-client-kadmin-admin-service", g, plain("kadmin/admin", sname=kdc.names(SVC_HTTP)))
    send("as-client-kadmin-admin-kadmin-admin", g, plain("kadmin/admin", sname=["kadmin", "admin"]))
    send("as-client-kadmin-changepw-service", g,
         plain("kadmin/changepw", sname=kdc.names(SVC_HTTP)))


# -- session keys for services that hold one key type ---------------------------------------------

def sesskey_cases():
    g = "sesskey"
    me = kdc.login("kdc", "jsmith")
    lists = {"17": (17,), "17-23": (17, 23), "17-18": (17, 18), "23-17": (23, 17),
             "23-18": (23, 18), "18-23": (18, 23), "23": (23,), "19-20": (19, 20),
             "20-19-17": (20, 19, 17), "16": (16,)}
    for label, etypes in lists.items():
        tgs(f"tgs-sess-rc4-{label}", me, SVC_RC4, etypes=etypes, group=g)
    for label in ("17", "17-23", "17-18", "23-18"):
        send(f"as-sess-rc4-{label}", g,
             preauthed("multi.etypes", sname=kdc.names(SVC_RC4), etypes=lists[label]))
    for label, etypes in {"20-19": (20, 19), "19": (19,), "20": (20,), "23": (23,),
                          "19-18": (19, 18)}.items():
        tgs(f"tgs-sess-multi-{label}", me, "multi.etypes", etypes=etypes, sname_type=1, group=g)
        send(f"as-sess-multi-{label}", g,
             preauthed("multi.etypes", sname=["multi.etypes"], sname_type=1, etypes=etypes))
    for label, etypes in {"23-17": (23, 17), "19-17": (19, 17)}.items():
        tgs(f"tgs-sess-http-{label}", me, SVC_HTTP, etypes=etypes, group=g)


# -- what the decoder lets through ------------------------------------------------------------------

def str_tag(msg, text, tag):
    """The message with the first GeneralString `text` under another string tag."""
    return msg.replace(der.gstr(text), der.tlv(tag, text.encode()), 1)


def reordered(body_der, order):
    _, content, _, _ = der.read(body_der)
    parts = {t & 0x1F: raw for t, _, raw in der.items(content)}
    return der.seq(*[parts[n] for n in order])


def decode_cases():
    g = "decode"

    def d(rid, msg):
        send(rid, g, msg, transport="tcp")

    for label, tag in {"utf8": 0x0C, "ia5": 0x16, "octet": 0x04, "printable": 0x13,
                       "visible": 0x1A, "t61": 0x14}.items():
        d(f"dec-cname-{label}", str_tag(plain("jsmith"), "jsmith", tag))
    d("dec-realm-utf8", str_tag(plain("jsmith"), REALM, 0x0C))
    d("dec-sname-utf8", str_tag(plain("jsmith"), "krbtgt", 0x0C))
    for label, raw in {"fraction": b"20370913024805.123Z", "noz": b"20370913024805",
                       "month13": b"20371301000000Z", "day32": b"20370932000000Z",
                       "hour25": b"20370913250000Z", "sec60": b"20370913024860Z",
                       "offset": b"20370913024805+0100", "short": b"203709130248Z",
                       "letter": b"2037091302480aZ"}.items():
        d(f"dec-till-{label}", kdc.as_req(body("jsmith", till_raw=raw)))
        d(f"dec-till-{label}-rep", kdc.as_req(body("legacy.scan", till_raw=raw)))
    now = time.gmtime()
    near = {"hour-plus": (now.tm_year, now.tm_mon, now.tm_mday, now.tm_hour + 3),
            "day-plus": (now.tm_year, now.tm_mon, now.tm_mday + 0, now.tm_hour + 4),
            "month-plus": (now.tm_year - 1, now.tm_mon + 12, now.tm_mday, now.tm_hour + 5)}
    for label, (y, mo, day, hour) in near.items():
        raw = f"{y:04d}{mo:02d}{day:02d}{hour % 100:02d}{now.tm_min:02d}{now.tm_sec:02d}Z".encode()
        d(f"dec-till-near-{label}", kdc.as_req(body("legacy.scan", till_raw=raw)))
    for label, n in {"2p31m1": 2 ** 31 - 1, "2p31": 2 ** 31, "2p32m1": 2 ** 32 - 1, "minus1": -1,
                     "zero": 0, "minus2p31": -(2 ** 31), "2p32": 2 ** 32}.items():
        d(f"dec-nonce-{label}", plain("jsmith", n=n))
        d(f"dec-nonce-{label}-rep", plain("legacy.scan", n=n))
    for label, value in {"empty": b"", "garbage": b"\x30\x03\x02\x01\x01", "bytes": b"\xde\xad",
                         "choice": der.ctx(0, der.seq())}.items():
        d(f"dec-fast-{label}", plain("jsmith", [(136, value)]))
        d(f"dec-fast-{label}-unknown", plain("nobody", [(136, value)]))
    d("dec-field-repeat-etype", kdc.as_req(body("legacy.scan", extra=der.ctx(8, der.seq(der.integer(18))))))
    d("dec-field-repeat-cname", kdc.as_req(body("legacy.scan", extra=der.ctx(1, der.principal(1, ["nobody"])))))
    d("dec-field-unknown-last", kdc.as_req(body("legacy.scan", extra=der.ctx(13, der.integer(1)))))
    base = body("legacy.scan")
    d("dec-field-order-etype-nonce", kdc.as_req(reordered(base, [0, 1, 2, 3, 5, 8, 7])))
    d("dec-field-order-realm-cname", kdc.as_req(reordered(base, [0, 2, 1, 3, 5, 7, 8])))
    d("dec-field-repeat-nonce", kdc.as_req(reordered(base, [0, 1, 2, 3, 5, 7, 7, 8])))
    d("dec-field-no-till", kdc.as_req(reordered(base, [0, 1, 2, 3, 7, 8])))
    d("dec-etype-2p32", plain("legacy.scan", etypes=(2 ** 32, 18)))
    d("dec-etype-negative", plain("legacy.scan", etypes=(-5000, 18)))
    d("dec-etypes-600", plain("legacy.scan", etypes=tuple(range(1000, 1600)) + (18,)))
    d("dec-etypes-5000", plain("legacy.scan", etypes=tuple(range(1000, 6000)) + (18,)))
    d("dec-padata-600", plain("legacy.scan", [(999, b"")] * 600))
    d("dec-padata-5000", plain("legacy.scan", [(999, b"")] * 5000))
    d("dec-components-600", kdc.as_req(kdc.req_body(cname=["a"] * 600)))
    d("dec-cname-100000", plain("x" * 100000))


# -- ticket-granting service: checks on the request and its ticket ---------------------------------

def reticket(ticket, vno=None, realm=None, sname=None, etype=None, kvno=None):
    """The ticket with fields of its outer (unencrypted) part replaced."""
    _, content, _, _ = der.read(ticket)
    f = der.fields(content)
    enc = der.fields(f[3])
    sealed = [der.ctx(0, enc[0] if etype is None else der.integer(etype))]
    if kvno is not None:
        sealed.append(der.ctx(1, der.integer(kvno)))
    elif 1 in enc:
        sealed.append(der.ctx(1, enc[1]))
    sealed.append(der.ctx(2, enc[2]))
    return der.app(1, der.seq(
        der.ctx(0, f[0] if vno is None else der.integer(vno)),
        der.ctx(1, f[1] if realm is None else der.gstr(realm)),
        der.ctx(2, f[2] if sname is None else der.principal(2, sname)),
        der.ctx(3, der.seq(*sealed))))


def host_addresses(ip):
    return der.seq(der.seq(der.ctx(0, der.integer(2)), der.ctx(1, der.octets(socket.inet_aton(ip)))))


def authz_field(key, usage, ad_type=200):
    """enc-authorization-data [10] of a TGS-REQ body."""
    entry = der.seq(der.ctx(0, der.integer(ad_type)), der.ctx(1, der.octets(b"lab-authorization-data")))
    cipher = kdc.encrypt(key, usage, der.seq(entry))
    return der.ctx(10, der.seq(der.ctx(0, der.integer(key.enctype)), der.ctx(2, der.octets(cipher))))


def tgsx_cases():
    g = "tgsx"
    me = kdc.login("kdc", "jsmith")
    krbtgt = "krbtgt/" + REALM

    def t(rid, cred, sname=SVC_HTTP, **kw):
        tgs(rid, cred, sname, group=g, **kw)

    def with_ticket(cred, ticket):
        return dict(cred, ticket=ticket)

    for label, options in {"mutual": 0x20000000, "session-key": 0x40000000}.items():
        t(f"tgs-ap-{label}", me, ap_kw={"options": options})
    t("tgs-ap-version4", me, ap_kw={"pvno": 4})

    here = kdc.login("kdc", "jsmith", addresses=host_addresses("10.231.22.50"))
    there = kdc.login("kdc", "jsmith", addresses=host_addresses("192.0.2.77"))
    t("tgs-caddr-own", here)
    t("tgs-caddr-other", there)

    t("tgs-authz-session-key", me, body_extra=authz_field(me["session"], 4))
    sub = kc.Key(18, bytes(random.getrandbits(8) for _ in range(32)))
    t("tgs-authz-subkey", me, subkey=sub, auth_kw={}, body_extra=authz_field(sub, 5))
    t("tgs-authz-if-relevant", me, body_extra=authz_field(me["session"], 4, ad_type=1))
    t("tgs-authz-undecryptable", me, body_extra=authz_field(kc.Key(18, bytes(32)), 4))
    # AD-MANDATORY-FOR-KDC (8), AD-KDC-ISSUED (4), AD-WIN2K-PAC (128).
    for label, ad_type in {"mandatory": 8, "kdc-issued": 4, "pac": 128}.items():
        t(f"tgs-authz-{label}", me, body_extra=authz_field(me["session"], 4, ad_type=ad_type))

    t("tgs-disable-transited", me, options=FORWARDABLE | DISABLE_TRANSITED_CHECK)
    t("tgs-allow-postdate", me, options=FORWARDABLE | ALLOW_POSTDATE)
    t("tgs-postdated-only", me, options=FORWARDABLE | POSTDATED)

    edits = {"kvno2": {"kvno": 2}, "kvno0": {"kvno": 0}, "etype17": {"etype": 17},
             "etype23": {"etype": 23}, "etype999": {"etype": 999}, "version4": {"vno": 4},
             "other-realm": {"realm": "OTHER.EXAMPLE"},
             "unknown-server": {"sname": ["HTTP", "nothing.northwind-trading.example"]},
             "unknown-tgs": {"sname": ["krbtgt", "OTHER.EXAMPLE"]}}
    for label, kw in edits.items():
        t(f"tgs-ticket-{label}", with_ticket(me, reticket(me["ticket"], **kw)))

    checksums = {"sha1": 14, "hmac-md5": -138, "rsa-md4": 2, "hmac-sha1-des3": 12,
                 "aes128": 15, "aes128-sha2": 19, "aes256-sha2": 20, "rsa-md4-des": 3, "crc32": 1}
    for label, cksumtype in checksums.items():
        t(f"tgs-cksum-{label}", me, auth_kw={"cksumtype": cksumtype})
    for label, cusec in {"2000000": 2000000, "minus1": -1, "999999": 999999}.items():
        t(f"tgs-cusec-{label}", me, auth_kw={"cusec": cusec})

    t("tgs-additional-unasked", me, additional=[me["ticket"]])
    t("tgs-enc-tkt-in-skey-no-ticket", me, "mlopez", sname_type=1, options=ENC_TKT_IN_SKEY)
    t("tgs-pa-enc-pa-rep", me, extra_pa=[(149, b"")])
    pac_options = (167, der.seq(der.ctx(0, der.bits(0x10000000))))
    t("tgs-pa-pac-options", me, extra_pa=[pac_options])
    t("tgs-pa-pac-options-none", me, extra_pa=[(167, der.seq(der.ctx(0, der.bits(0))))])
    t("tgs-pa-both", me, extra_pa=[(149, b""), pac_options])
    t("tgs-pa-unknown", me, extra_pa=[(999, b"x")])
    t("tgs-fast-empty", me, extra_pa=[(136, b"")])
    t("tgs-fast-garbage", me, extra_pa=[(136, b"\x30\x03\x02\x01\x01")])

    for target in ("temp.contractor", "pw.expired", "old.admin"):
        t(f"tgs-service-state-{target}", me, target, sname_type=1)

    renewable = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE,
                          rtime=int(time.time()) + 86400)
    renewals = {"plain": RENEW, "renewable-ok": RENEW | RENEWABLE_OK, "forwardable": RENEW | FORWARDABLE,
                "proxiable": RENEW | PROXIABLE, "canonicalize": RENEW | CANONICALIZE,
                "renewable": RENEW | RENEWABLE}
    for label, options in renewals.items():
        t(f"tgs-renewx-{label}", renewable, krbtgt, options=options, sname_type=2)
    t("tgs-renewx-long-till", renewable, krbtgt, options=RENEW | RENEWABLE_OK,
      till=int(time.time()) + 86400 * 30, sname_type=2)
    t("tgs-renewx-rtime", renewable, krbtgt, options=RENEW, rtime=int(time.time()) + 86400, sname_type=2)
    service = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE,
                        rtime=int(time.time()) + 86400, sname=kdc.names(SVC_HTTP))
    t("tgs-renewx-service-plain", service, options=RENEW)
    t("tgs-renewx-service-renewable", service, options=RENEW | RENEWABLE | FORWARDABLE)
    t("tgs-renewx-service-other", service, SVC_SQL, options=RENEW)
    t("tgs-validate-renewable", renewable, krbtgt, options=VALIDATE, sname_type=2)


# -- a ticket obtained without pre-authentication ----------------------------------------------

def nopreauth_tgs_cases():
    g = "nopreauth"
    krbtgt = "krbtgt/" + REALM
    scan = kdc.login("kdc", "legacy.scan", preauth=False)
    targets = {"service": (SVC_HTTP, {}), "sql": (SVC_SQL, {}),
               "rc4": (SVC_RC4, {"etypes": (23, 18, 17)}), "user": ("mlopez", {"sname_type": 1}),
               "self": ("legacy.scan", {"sname_type": 1}), "disabled": (SVC_OLD, {}),
               "expired": ("temp.contractor", {"sname_type": 1}),
               "unknown": ("HTTP/nothing.northwind-trading.example", {}),
               "changepw": ("kadmin/changepw", {}), "kadmin": ("kadmin/admin", {}),
               "partner": ("krbtgt/PARTNER.KESTREL.TEST", {}), "krbtgt": (krbtgt, {"sname_type": 2}),
               "host": (SVC_HOST, {"sname_type": NT_SRV_HST})}
    for label, (sname, kw) in targets.items():
        tgs(f"tgs-np-{label}", scan, sname, group=g, **kw)
    tgs("tgs-np-forwarded", scan, krbtgt, options=FORWARDABLE | FORWARDED, sname_type=2, group=g)
    renewable = kdc.login("kdc", "legacy.scan", preauth=False, options=FORWARDABLE | RENEWABLE,
                          rtime=int(time.time()) + 86400)
    tgs("tgs-np-renew", renewable, krbtgt, options=RENEW, sname_type=2, group=g)
    with_preauth = kdc.login("kdc", "legacy.scan")
    tgs("tgs-np-after-preauth", with_preauth, SVC_HTTP, group=g)


# -- kpasswd: the change itself ----------------------------------------------------------------

def krb_priv(key, data, seqno, s_address=True, usage=13):
    part = [der.ctx(0, der.octets(data))]
    if seqno is not None:
        part.append(der.ctx(3, der.integer(seqno)))
    if s_address:
        part.append(der.ctx(4, der.seq(der.ctx(0, der.integer(2)),
                                       der.ctx(1, der.octets(socket.inet_aton("10.231.22.50"))))))
    cipher = kdc.encrypt(key, usage, der.app(28, der.seq(*part)))
    return der.app(21, der.seq(
        der.ctx(0, der.integer(5)), der.ctx(1, der.integer(21)),
        der.ctx(3, der.seq(der.ctx(0, der.integer(key.enctype)), der.ctx(2, der.octets(cipher))))))


def setpw(new, target=None, realm=REALM):
    """ChangePasswdData of RFC 3244."""
    parts = [der.ctx(0, der.octets(new))]
    if target is not None:
        parts.append(der.ctx(1, der.principal(1, target)))
        if realm is not None:
            parts.append(der.ctx(2, der.gstr(realm)))
    return der.seq(*parts)


def chpw(rid, who, data, version=0xFF80, priv=None, seq_offset=0, with_seq=True,
         with_subkey=True, **priv_kw):
    """One password change over TCP by `who`, with a fresh changepw ticket."""
    cred = kdc.login("kdc", who, sname=["kadmin", "changepw"], options=0, etypes=(18, 17))
    subkey = kc.Key(18, bytes(random.getrandbits(8) for _ in range(32))) if with_subkey else None
    seqno = random.randint(1, 0x3FFFFFFF) if with_seq else None
    auth = kdc.authenticator(cred, b"", cksum=False, subkey=subkey, seqno=seqno)
    ap = kdc.ap_req(cred, auth, usage=11)
    key = cred["session"] if subkey is None else subkey
    number = None if seqno is None else seqno + seq_offset
    sealed = krb_priv(key, data, number, **priv_kw) if priv is None else priv
    msg = kpasswd_frame(version, ap, sealed)
    step = net.tcp("kdc", 464, [net.frame(msg)])
    record(rid, "kpwchange", [step], transport="tcp", cred=cred,
           subkey={"etype": key.enctype, "key": key.contents.hex()})


def kpwchange_cases():
    # Successful changes set the password the account already has.
    same = kdc.PASSWORDS["pw.change"].encode()
    chpw("chpw-v1-self", "pw.change", same, version=1)
    chpw("chpw-set-self-target", "pw.change", setpw(same, ["pw.change"]))
    chpw("chpw-set-self-no-target", "pw.change", setpw(same))
    new = b"New-Pw-Capture-2027!"
    chpw("chpw-set-other", "mlopez", setpw(new, ["jsmith"]))
    chpw("chpw-set-other-unknown", "mlopez", setpw(new, ["nobody"]))
    chpw("chpw-set-other-realm", "mlopez", setpw(new, ["mlopez"], "OTHER.EXAMPLE"))
    chpw("chpw-set-other-empty", "mlopez", setpw(b"", ["jsmith"]))
    chpw("chpw-set-empty", "mlopez", setpw(b"", ["mlopez"]))
    chpw("chpw-v1-empty", "mlopez", b"", version=1)
    chpw("chpw-set-undecodable", "mlopez", b"not a ChangePasswdData")
    chpw("chpw-set-empty-data", "mlopez", b"")
    chpw("chpw-priv-usage", "mlopez", setpw(new, ["mlopez"]), usage=14)
    chpw("chpw-priv-no-address", "mlopez", setpw(new, ["mlopez"]), s_address=False)
    chpw("chpw-priv-sequence", "mlopez", setpw(new, ["mlopez"]), seq_offset=1)
    chpw("chpw-priv-garbage", "mlopez", b"", priv=b"\x00" * 16)
    chpw("chpw-priv-missing", "mlopez", b"", priv=b"")
    chpw("chpw-set-self-no-realm", "pw.change", setpw(same, ["pw.change"], None))
    chpw("chpw-no-sequence", "mlopez", setpw(new, ["jsmith"]), with_seq=False)
    chpw("chpw-no-subkey", "mlopez", setpw(new, ["jsmith"]), with_subkey=False)


# -- addresses of the request, the ticket and the reply ------------------------------------------

def address(kind, octets_):
    return der.seq(der.ctx(0, der.integer(kind)), der.ctx(1, der.octets(octets_)))


def netbios():
    return address(20, b"WORKSTATION1    ")


def ipv4(ip):
    return address(2, socket.inet_aton(ip))


def address_cases():
    g = "addr"
    own, other = "10.231.22.50", "192.0.2.77"
    lists = {"netbios": der.seq(netbios()), "netbios-own": der.seq(netbios(), ipv4(own)),
             "netbios-other": der.seq(netbios(), ipv4(other)),
             "netbios-twice": der.seq(netbios(), netbios()), "empty": der.seq(),
             "directional": der.seq(address(3, b"\x00\x00\x00\x00"))}
    for label, addresses in lists.items():
        send(f"as-addr-{label}", g, preauthed("jsmith", addresses=addresses), transport="tcp")
        cred = kdc.login("kdc", "jsmith", addresses=addresses)
        tgs(f"tgs-addr-{label}", cred, SVC_HTTP, group=g)
    me = kdc.login("kdc", "jsmith")
    krbtgt = "krbtgt/" + REALM
    for label, addresses in {"empty": der.seq(), "other": der.seq(ipv4(other))}.items():
        tgs(f"tgs-addr-forward-{label}", me, krbtgt, options=FORWARDABLE | FORWARDED, sname_type=2,
            addresses=addresses, group=g)


# -- the microseconds of successive errors ------------------------------------------------------

def susec_cases():
    g = "susec"
    for transport in ("udp", "tcp"):
        for i in range(30):
            send(f"susec-{transport}-{i:02d}", g, plain("nobody"), transport=transport)
            time.sleep(0.07)


# -- times outside 1970..2038 --------------------------------------------------------------------

def raw_time(text):
    return text.encode()


def time32_cases():
    g = "time32"
    times = {"1900": "19000101000000Z", "1960": "19600101000000Z", "1969-06": "19690601000000Z",
             "minus1": "19691231235959Z", "epoch": "19700101000000Z", "one": "19700101000001Z",
             "2038": "20380119031408Z", "2106-max": "21060207062815Z",
             "2106-wrap": "21060207062816Z", "2107": "21070101000000Z", "9999": "99991231235959Z"}
    renewable = FORWARDABLE | RENEWABLE
    for label, text in times.items():
        raw = raw_time(text)
        send(f"as-time32-till-{label}", g, preauthed("jsmith", till_raw=raw), transport="tcp")
        send(f"as-time32-rtime-{label}", g,
             preauthed("jsmith", options=renewable, rtime_raw=raw), transport="tcp")
        send(f"as-time32-renewable-ok-{label}", g,
             preauthed("jsmith", options=FORWARDABLE | RENEWABLE_OK, till_raw=raw), transport="tcp")
        send(f"as-time32-from-{label}", g, preauthed("jsmith", start_raw=raw), transport="tcp")
    me = kdc.login("kdc", "jsmith", options=renewable, rtime=int(time.time()) + 86400)
    for label, text in times.items():
        raw = raw_time(text)
        tgs(f"tgs-time32-till-{label}", me, SVC_HTTP, till_raw=raw, group=g)
        tgs(f"tgs-time32-rtime-{label}", me, SVC_HTTP, options=renewable, rtime_raw=raw, group=g)
    wrapped = lambda: time.gmtime(time.time() + 2 ** 32)
    stamp = time.strftime("%Y%m%d%H%M%SZ", wrapped()).encode()
    plain_ts = der.seq(der.ctx(0, der.tlv(0x18, stamp)), der.ctx(1, der.integer(1)))
    pa = (2, kdc.encrypted(kdc.user_key("jsmith", 18), 1, plain_ts))
    send("as-time32-wrapped-preauth", g, kdc.as_req(body("jsmith"), [pa]), transport="tcp")
    tgs("tgs-time32-wrapped-authenticator", me, SVC_HTTP,
        auth_kw={"ctime": time.time() + 2 ** 32}, group=g)


# -- how many PA-ENC-TIMESTAMPs are tried -----------------------------------------------------------

def preauth_count_cases():
    g = "attempts"
    key = kdc.user_key("jsmith", 18)
    bad = kdc.s2k(18, "wrong", kdc.salt_of("jsmith"))
    for n, transport in ((9, "udp"), (64, "tcp"), (65, "tcp"), (200, "tcp"), (600, "tcp"),
                         (2000, "tcp")):
        pas = [kdc.pa_enc_ts(bad) for _ in range(n)] + [kdc.pa_enc_ts(key)]
        send(f"as-attempts-{n}-then-right", g, kdc.as_req(body("jsmith"), pas), transport=transport)
    send("as-attempts-200-wrong", g,
         kdc.as_req(body("jsmith"), [kdc.pa_enc_ts(bad) for _ in range(200)]), transport="tcp")


# -- PA-PAC-OPTIONS in an AS-REQ ---------------------------------------------------------------------

def aspac_cases():
    g = "aspac"
    rbcd = der.seq(der.ctx(0, der.bits(0x10000000)))
    values = {"rbcd": rbcd, "none": der.seq(der.ctx(0, der.bits(0))), "all": der.seq(der.ctx(0, der.bits(0xFFFFFFFF))),
              "garbage": b"\x30\x03\x02\x01\x01", "empty": b""}
    for label, value in values.items():
        send(f"as-pacoptions-{label}", g, preauthed("jsmith", pa_extra=[(167, value)]),
             transport="tcp")
    send("as-pacoptions-garbage-nopreauth", g, plain("jsmith", [(167, b"")]), transport="tcp")
    send("as-pacoptions-garbage-wrong-password", g,
         preauthed("jsmith", password="wrong", pa_extra=[(167, b"")]), transport="tcp")
    send("as-pacoptions-garbage-unknown-server", g,
         preauthed("jsmith", sname=["HTTP", "nothing.northwind-trading.example"],
                   pa_extra=[(167, b"")]), transport="tcp")


# -- TGS: flags carried over, names, and the second ticket -----------------------------------------

def derived(cred, rid, sname, **kw):
    """Sends one TGS-REQ and returns the credential its reply grants."""
    tgs(rid, cred, sname, **kw)
    entry = OUT[-1]
    part = kdc.open_rep(rep_of(entry), cred["session"], 8)
    return dict(cred, ticket=part["ticket"], session=part["session"])


def tgsflag_cases():
    g = "tgsflags"
    krbtgt = "krbtgt/" + REALM
    fwd_opts = FORWARDABLE | FORWARDED
    later = int(time.time()) + 86400
    me = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE | PROXIABLE, rtime=later)

    forwarded = derived(me, "tgsf-forward", krbtgt, options=fwd_opts | RENEWABLE, rtime=later,
                        sname_type=2, group=g)
    tgs("tgsf-forwarded-service", forwarded, SVC_HTTP, group=g)
    tgs("tgsf-forwarded-service-plain", forwarded, SVC_HTTP, options=FORWARDABLE, group=g)
    tgs("tgsf-forwarded-again", forwarded, krbtgt, options=fwd_opts, sname_type=2, group=g)
    tgs("tgsf-forwarded-tgt", forwarded, krbtgt, options=FORWARDABLE, sname_type=2, group=g)
    tgs("tgsf-forwarded-renew", forwarded, krbtgt, options=RENEW, sname_type=2, group=g)

    renewals = {"forwarded": RENEW | FORWARDED, "forwardable-forwarded": RENEW | FORWARDABLE | FORWARDED,
                "proxy": RENEW | PROXY, "forwarded-proxy": RENEW | FORWARDED | PROXY}
    for label, options in renewals.items():
        tgs(f"tgsf-renew-{label}", me, krbtgt, options=options, sname_type=2, group=g)
    for label, kind in {"name1": 1, "name3": 3, "name0": 0}.items():
        tgs(f"tgsf-renew-{label}", me, krbtgt, options=RENEW, sname_type=kind, group=g)
        tgs(f"tgsf-forward-{label}", me, krbtgt, options=fwd_opts, sname_type=kind, group=g)

    tgs("tgsf-cname-no-ticket", me, SVC_HTTP, options=CNAME_IN_ADDL_TKT, group=g)
    tgs("tgsf-cname-no-ticket-forwardable", me, SVC_HTTP, options=FORWARDABLE | CNAME_IN_ADDL_TKT,
        group=g)
    tgs("tgsf-cname-no-ticket-unknown-server", me, "HTTP/nothing.northwind-trading.example",
        options=CNAME_IN_ADDL_TKT, group=g)
    garbage = b"\x30\x03\x02\x01\x01"
    for label, pa_type in {"foruser": 129, "x509user": 130, "pacoptions": 167}.items():
        tgs(f"tgsf-{label}-garbage", me, SVC_HTTP, extra_pa=[(pa_type, garbage)], group=g)
        tgs(f"tgsf-{label}-empty", me, SVC_HTTP, extra_pa=[(pa_type, b"")], group=g)
        tgs(f"tgsf-{label}-junk", me, SVC_HTTP, extra_pa=[(pa_type, b"\xff\xff\xff")], group=g)
        tgs(f"tgsf-{label}-garbage-unknown-server", me,
            "HTTP/nothing.northwind-trading.example", extra_pa=[(pa_type, garbage)], group=g)

    # A cross-realm ticket of the partner, and a ticket-granting ticket relabelled as one.
    partner = derived(me, "tgsf-get-partner", "krbtgt/PARTNER.KESTREL.TEST", group=g)
    tgs("tgsf-partner-ticket-service", partner, SVC_HTTP, group=g)
    tgs("tgsf-partner-ticket-krbtgt", partner, krbtgt, sname_type=2, group=g)
    tgs("tgsf-partner-ticket-krbtgt-partner", partner, "krbtgt/PARTNER.KESTREL.TEST",
        sname_type=2, group=g)
    relabelled = dict(me, ticket=reticket(me["ticket"], sname=["krbtgt", "PARTNER.KESTREL.TEST"]))
    tgs("tgsf-relabelled-partner", relabelled, SVC_HTTP, group=g)

    # Service tickets presented with the options that name the ticket's own server.
    for name in (["kadmin", "changepw"], kdc.names(SVC_HTTP)):
        label = "changepw" if name[0] == "kadmin" else "http"
        own = "/".join(name)
        cred = kdc.login("kdc", "jsmith", sname=name, rtime=later,
                         options=FORWARDABLE | PROXIABLE | RENEWABLE)
        tgs(f"tgsf-{label}-forwarded", cred, own, options=fwd_opts, group=g)
        tgs(f"tgsf-{label}-proxy", cred, own, options=PROXY, group=g)
        tgs(f"tgsf-{label}-renew", cred, own, options=RENEW, group=g)
        tgs(f"tgsf-{label}-forwarded-other", cred, SVC_SQL, options=fwd_opts, group=g)
        tgs(f"tgsf-{label}-as-tgt", cred, SVC_SQL, group=g)
    plain_cpw = kdc.login("kdc", "jsmith", sname=["kadmin", "changepw"], options=0)
    tgs("tgsf-changepw-forwarded-not-forwardable", plain_cpw, "kadmin/changepw", options=fwd_opts,
        group=g)


# -- TGS with an rc4-hmac subkey (the lab KDC grants no rc4-hmac session key) ------------------------

def rc4sub_cases():
    g = "rc4sub"
    me = kdc.login("kdc", "jsmith")
    tgs("tgs-rc4sub-http", me, SVC_HTTP, subkey_etype=23, group=g)
    tgs("tgs-rc4sub-rc4-service", me, SVC_RC4, subkey_etype=23, etypes=(23,), group=g)
    tgs("tgs-rc4sub-udp", me, SVC_HTTP, subkey_etype=23, group=g, transport="udp")
    sub = kc.Key(23, bytes(random.getrandbits(8) for _ in range(16)))
    tgs("tgs-rc4sub-authz", me, SVC_HTTP, subkey=sub, body_extra=authz_field(sub, 5), group=g)


# -- kpasswd: an AP-REQ the service cannot use ------------------------------------------------------

def kpwerr_cases():
    cred = kdc.login("kdc", "mlopez", sname=["kadmin", "changepw"], options=0, etypes=(18, 17))
    key = cred["session"]
    sealed = lambda: krb_priv(key, setpw(b"New-Pw-Capture-2027!", ["mlopez"]), None)

    def request(skew=0, pvno=5):
        ctime = time.time() + skew
        auth = kdc.authenticator(cred, b"", cksum=False, ctime=ctime)
        return kpasswd_frame(0xFF80, kdc.ap_req(cred, auth, usage=11, pvno=pvno), sealed())

    ap = lambda: kdc.ap_req(cred, kdc.authenticator(cred, b"", cksum=False), usage=11)
    cases = {
        "skew-future": lambda: request(400), "skew-past": lambda: request(-400),
        "pvno-4": lambda: request(pvno=4),
        "ap-empty": lambda: kpasswd_frame(1, b"", b"\x00" * 16),
        "ap-garbage": lambda: kpasswd_frame(1, b"\x6e\x03\x30\x01\x00", b"\x00" * 16),
        "ap-no-priv": lambda: kpasswd_frame(1, ap(), b""),
        "ap-overlong": lambda: kpasswd_frame(1, ap(), b"")[:4] + struct.pack(">H", 4000) + ap(),
        "priv-garbage": lambda: kpasswd_frame(0xFF80, ap(), b"\x00" * 16),
    }
    for label, build in cases.items():
        record(f"kpwerr-{label}-udp", "kpwerr", [net.udp("kdc", 464, build())])
        record(f"kpwerr-{label}-tcp", "kpwerr",
               [net.tcp("kdc", 464, [net.frame(build())])], transport="tcp")


# -- FX-FAST -----------------------------------------------------------------------------------

FAST_HIDE = 0x40000000


def fast_as(cred, user="jsmith", inner_challenge=True, wrong=False, armor_ap_kw=None,
            armor_type=1, armor=None, fast_kw=None, no_subkey=False, sub_cname=None,
            armor_ctime=None, ticket=None, auth_usage=11, password_user=None, inner_extra=(),
            outer_extra=()):
    """An AS-REQ armored with `cred`'s ticket-granting ticket."""
    sub = kdc.random_key()
    auth = kdc.authenticator(cred, b"", cksum=False, subkey=None if no_subkey else sub,
                             cname=sub_cname, ctime=armor_ctime)
    ap = kdc.ap_req(cred, auth, ticket=ticket, usage=auth_usage, **(armor_ap_kw or {}))
    armor_key = cred["session"] if no_subkey else kdc.cf2(sub, cred["session"], b"subkeyarmor",
                                                          b"ticketarmor")
    name = password_user or user
    client_key = kdc.user_key(name, 18) if name in kdc.PASSWORDS else kdc.s2k(18, "x", "x")
    if wrong:
        client_key = kdc.s2k(18, "wrong", "x")
    inner_body = body(user)
    inner = [kdc.pa_challenge(armor_key, client_key)] if inner_challenge else []
    inner += inner_extra
    if armor is None:
        armor = kdc.armor_field(ap, armor_type)
    elif armor == "none":
        armor = None
    pa = kdc.pa_fx_fast(armor_key, inner, inner_body, inner_body, armor, **(fast_kw or {}))
    return kdc.as_req(inner_body, [pa, *outer_extra])


def fast_tgs(cred, sname=SVC_HTTP, subkey=True, armor=None, armor_sub=None, fast_kw=None,
             options=FORWARDABLE | RENEWABLE_OK | CANONICALIZE, outer_options=None,
             outer_sname=None):
    """A TGS-REQ armored implicitly (its own subkey), or with an explicit `armor` field.
    `outer_options` and `outer_sname` give the body outside the armor its own KDC options and
    server name."""
    sub = kdc.random_key() if subkey else None
    inner_body = kdc.req_body(sname=kdc.names(sname), options=options)
    outer_body = inner_body if outer_options is None and outer_sname is None else kdc.req_body(
        sname=kdc.names(outer_sname or sname),
        options=options if outer_options is None else outer_options)
    auth = kdc.authenticator(cred, outer_body, subkey=sub)
    ap = kdc.ap_req(cred, auth)
    if sub is None and armor_sub is not None:
        armor_key = kdc.cf2(armor_sub[0], armor_sub[1], b"subkeyarmor", b"ticketarmor")
    else:
        armor_key = kdc.cf2(sub or kdc.random_key(), cred["session"], b"subkeyarmor", b"ticketarmor")
    pa = kdc.pa_fx_fast(armor_key, [], inner_body, ap, armor, **(fast_kw or {}))
    msg = kdc.kdc_req(12, outer_body, [(1, ap), pa])
    return msg, sub


def fast_cases():
    g = "fast"
    cred = kdc.login("kdc", "mlopez")
    http = kdc.login("kdc", "mlopez", sname=kdc.names(SVC_HTTP))
    cpw = kdc.login("kdc", "mlopez", sname=["kadmin", "changepw"], options=0)
    tampered = bytearray(cred["ticket"])
    tampered[-3] ^= 0x55

    def a(rid, c=cred, transport="tcp", **kw):
        send(f"fast-{rid}", g, fast_as(c, **kw), transport=transport)

    a("ok")
    a("ok-udp", transport="udp")
    a("no-challenge", inner_challenge=False)
    a("wrong-password", wrong=True)
    a("unknown-user", user="nobody", inner_challenge=False)
    a("hide-names", fast_kw={"fast_options": FAST_HIDE})
    a("hide-names-no-challenge", inner_challenge=False, fast_kw={"fast_options": FAST_HIDE})
    a("hide-names-wrong", wrong=True, fast_kw={"fast_options": FAST_HIDE})
    a("hide-names-unknown", user="nobody", inner_challenge=False, fast_kw={"fast_options": FAST_HIDE})
    a("hide-names-nopreauth", user="legacy.scan", fast_kw={"fast_options": FAST_HIDE},
      inner_challenge=False)
    a("hide-names-disabled", user="old.admin", fast_kw={"fast_options": FAST_HIDE})
    for label, bit in {"bit0": 0x80000000, "bit2": 0x20000000, "bit15": 0x00010000,
                       "bit16": 0x00008000, "bit31": 1}.items():
        a(f"option-{label}", fast_kw={"fast_options": bit})
    a("bad-checksum", fast_kw={"bad_cksum": True})
    a("checksum-usage", fast_kw={"cksum_usage": 51})
    a("checksum-type-sha1", fast_kw={"cksumtype": 14})
    a("checksum-type-aes128", fast_kw={"cksumtype": 15})
    a("checksum-type-unknown", fast_kw={"cksumtype": 99})
    md5 = lambda data: hashlib.md5(data).digest()
    a("checksum-unkeyed-md5", fast_kw={"cksumtype": 7, "cksum_value": md5})
    a("checksum-unkeyed-md5-wrong", fast_kw={"cksumtype": 7, "cksum_value": md5, "bad_cksum": True})
    a("checksum-unkeyed-sha1", fast_kw={"cksumtype": 14,
                                        "cksum_value": lambda data: hashlib.sha1(data).digest()})
    a("checksum-short", fast_kw={"cksum_value": lambda data: b"\x00" * 11})
    a("enc-usage", fast_kw={"enc_usage": 50})
    a("inner-garbage", fast_kw={"plain": b"hello"})
    a("inner-empty", fast_kw={"plain": der.seq()})
    a("armor-type0", armor_type=0)
    a("armor-type2", armor_type=2)
    a("armor-missing", armor="none")
    a("armor-garbage", armor=der.seq(der.ctx(0, der.integer(1)), der.ctx(1, der.octets(b"zzzz"))))
    a("armor-value-empty", armor=der.seq(der.ctx(0, der.integer(1)), der.ctx(1, der.octets(b""))))
    a("armor-no-subkey", no_subkey=True)
    a("armor-skew", armor_ctime=time.time() - 3600)
    a("armor-usage", auth_usage=7)
    a("armor-cname", sub_cname=["jsmith"])
    a("armor-http-ticket", c=http)
    a("armor-changepw-ticket", c=cpw)
    a("armor-tampered", ticket=bytes(tampered))
    a("armor-pvno4", armor_ap_kw={"pvno": 4})
    a("armor-kvno2", ticket=reticket(cred["ticket"], kvno=2))
    a("armor-unknown-server", ticket=reticket(cred["ticket"],
                                              sname=["HTTP", "nothing.northwind-trading.example"]))
    a("armor-partner", ticket=reticket(cred["ticket"], sname=["krbtgt", "PARTNER.KESTREL.TEST"]))
    a("armor-etype23", ticket=reticket(cred["ticket"], etype=23))
    a("armor-mutual", armor_ap_kw={"options": 0x20000000})

    me = kdc.login("kdc", "jsmith")

    def t(rid, **kw):
        msg, sub = fast_tgs(me, **kw)
        extra = {} if sub is None else {"subkey": {"etype": sub.enctype, "key": sub.contents.hex()}}
        send(f"fasttgs-{rid}", g, msg, transport="tcp", cred=me, **extra)

    hide = {"fast_options": FAST_HIDE}
    t("ok")
    t("hide-names", fast_kw=hide)
    t("hide-names-unknown-service", sname="HTTP/nothing.northwind-trading.example", fast_kw=hide)
    t("option-bit2", fast_kw={"fast_options": 0x20000000})
    t("bad-checksum", fast_kw={"bad_cksum": True})
    t("checksum-usage", fast_kw={"cksum_usage": 51})
    t("checksum-type-sha1", fast_kw={"cksumtype": 14})
    t("enc-usage", fast_kw={"enc_usage": 50})
    t("inner-garbage", fast_kw={"plain": b"hello"})
    t("no-subkey", subkey=False)
    asub = kdc.random_key()
    armor_auth = kdc.authenticator(cred, b"", cksum=False, subkey=asub)
    armor_ap = kdc.armor_field(kdc.ap_req(cred, armor_auth, usage=11))
    t("armor-with-subkey", armor=armor_ap)
    t("armor-garbage-with-subkey", armor=der.seq(der.ctx(0, der.integer(1)), der.ctx(1, der.octets(b"zz"))))
    t("armor-type2", armor=kdc.armor_field(b"zz", 2))
    t("armor-no-subkey", subkey=False, armor=armor_ap, armor_sub=(asub, cred["session"]))
    t("armor-garbage-no-subkey", subkey=False,
      armor=der.seq(der.ctx(0, der.integer(1)), der.ctx(1, der.octets(b"zz"))))
    t("armor-type2-no-subkey", subkey=False, armor=kdc.armor_field(b"zz", 2))


def fastreq_cases():
    """What of a FAST request counts inside and outside the armor, and the label of the sealed
    request."""
    g = "fastreq"
    cred = kdc.login("kdc", "mlopez")

    def a(rid, **kw):
        send(f"fastreq-{rid}", g, fast_as(cred, **kw), transport="tcp")

    # PA-REQ-ENC-PA-REP outside the armor only, inside only, and both.
    a("pa149-outer", outer_extra=[(149, b"")])
    a("pa149-inner", inner_extra=[(149, b"")])
    a("pa149-both", inner_extra=[(149, b"")], outer_extra=[(149, b"")])
    for label in (17, 99):
        a(f"label-{label}", fast_kw={"enc_label": label})

    me = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE, rtime=int(time.time()) + 86400)
    krbtgt = "krbtgt/" + REALM
    plain = FORWARDABLE | RENEWABLE_OK | CANONICALIZE

    def t(rid, **kw):
        msg, sub = fast_tgs(me, **kw)
        send(f"fastreq-tgs-{rid}", g, msg, transport="tcp", cred=me,
             subkey={"etype": sub.enctype, "key": sub.contents.hex()})

    for label in (17, 99):
        t(f"label-{label}", fast_kw={"enc_label": label})
    t("renew-outer", outer_options=RENEW)
    t("renew-outer-krbtgt", sname=krbtgt, outer_options=RENEW)
    t("renew-inner", sname=krbtgt, options=RENEW, outer_options=plain)
    t("renew-inner-service", options=RENEW, outer_options=plain)
    t("renew-both", sname=krbtgt, options=RENEW)
    t("forwarded-outer", outer_options=FORWARDABLE | FORWARDED)
    t("forwarded-inner", options=FORWARDABLE | FORWARDED, outer_options=plain)


def canon_cases():
    """The name types a reply writes with and without the canonicalize option."""
    g = "canon"
    plain = FORWARDABLE
    canon = FORWARDABLE | CANONICALIZE
    for flag, options in (("plain", plain), ("canon", canon)):
        for kind in (0, 1, 2, 3, 10):
            send(f"canon-as-cname{kind}-{flag}", g,
                 preauthed("jsmith", options=options, cname_type=kind), transport="tcp")
        for kind in (0, 1, 3):
            send(f"canon-as-krbtgt{kind}-{flag}", g,
                 preauthed("jsmith", options=options, sname_type=kind), transport="tcp")
        send(f"canon-as-service-{flag}", g,
             preauthed("jsmith", options=options, cname_type=2, sname=kdc.names(SVC_HTTP),
                       sname_type=1), transport="tcp")
        send(f"canon-as-changepw-{flag}", g,
             preauthed("jsmith", options=options, cname_type=2, sname=["kadmin", "changepw"],
                       sname_type=1), transport="tcp")

    me = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE | PROXIABLE,
                   rtime=int(time.time()) + 86400)
    krbtgt = "krbtgt/" + REALM
    for flag, extra in (("plain", 0), ("canon", CANONICALIZE)):
        tgs(f"canon-tgs-forward-{flag}", me, krbtgt, options=FORWARDABLE | FORWARDED | extra,
            sname_type=1, group=g)
        tgs(f"canon-tgs-renew-{flag}", me, krbtgt, options=RENEW | extra, sname_type=1, group=g)
        tgs(f"canon-tgs-krbtgt-{flag}", me, krbtgt, options=FORWARDABLE | extra, sname_type=3,
            group=g)
        tgs(f"canon-tgs-service-{flag}", me, SVC_HTTP, options=FORWARDABLE | extra, sname_type=1,
            group=g)


def emptyaddl_cases():
    """An additional-tickets list that holds nothing."""
    g = "emptyaddl"
    me = kdc.login("kdc", "jsmith")
    nothing = "HTTP/nothing.northwind-trading.example"
    for label, options in {"plain": FORWARDABLE, "cname": FORWARDABLE | CNAME_IN_ADDL_TKT,
                           "u2u": FORWARDABLE | ENC_TKT_IN_SKEY}.items():
        tgs(f"emptyaddl-{label}", me, SVC_HTTP, options=options, additional=[], group=g)
    tgs("emptyaddl-cname-unknown-server", me, nothing, options=CNAME_IN_ADDL_TKT, additional=[],
        group=g)


def optorder_cases():
    """Which fault answers a forward, proxy or renew request that has several."""
    g = "optorder"
    krbtgt = "krbtgt/" + REALM
    partner = "krbtgt/PARTNER.KESTREL.TEST"
    nothing = "HTTP/nothing.northwind-trading.example"
    later = int(time.time()) + 86400
    me = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE | PROXIABLE, rtime=later)
    bare = kdc.login("kdc", "jsmith", options=0)
    forward, renew, proxy = FORWARDABLE | FORWARDED, RENEW, PROXY
    asked = {"forward": forward, "renew": renew, "proxy": proxy}

    def t(rid, cred, sname, options, **kw):
        tgs(f"optorder-{rid}", cred, sname, options=options, group=g, **kw)

    for label, options in asked.items():
        t(f"{label}-unknown-server", me, nothing, options)
        # The ticket lacks what the option needs.
        t(f"{label}-bare-unknown-server", bare, nothing, options)
        t(f"{label}-bare-other-server", bare, SVC_HTTP, options)
        t(f"{label}-bare-partner", bare, partner, options)
        t(f"{label}-bare-locked", bare, "locked.user", options)
        t(f"{label}-bare-own-server", bare, krbtgt, options, sname_type=2)
        t(f"{label}-cname-no-ticket", me, SVC_HTTP, options | CNAME_IN_ADDL_TKT)
        t(f"{label}-bare-cname-no-ticket", bare, krbtgt, options | CNAME_IN_ADDL_TKT, sname_type=2)
    http = derived(me, "optorder-http-ticket", SVC_HTTP, options=FORWARDABLE | PROXIABLE, group=g)
    t("proxy-service-ticket-krbtgt", http, krbtgt, proxy, sname_type=2)
    t("proxy-tgt-partner", me, partner, proxy, sname_type=2)
    t("proxy-tgt-own", me, krbtgt, proxy, sname_type=2)
    t("proxy-tgt-other-server", me, SVC_HTTP, proxy)


def ended_cases():
    """Tickets past their end time on the instance with a 10 s clock skew: still within the
    skew, and beyond it. Their renewal, and what else they buy."""
    g, host = "ended", "kdc-shortskew"
    krbtgt = "krbtgt/" + REALM
    end = int(time.time()) + 6
    later = int(time.time()) + 86400
    renewable = FORWARDABLE | RENEWABLE
    tgt = kdc.login(host, "jsmith", options=renewable, till=end, rtime=later)
    http = kdc.login(host, "jsmith", options=renewable, till=end, rtime=later,
                     sname=kdc.names(SVC_HTTP))

    def ask(label):
        def t(rid, cred, sname, **kw):
            tgs(f"ended-{label}-{rid}", cred, sname, host=host, group=g, **kw)

        t("renew-tgt", tgt, krbtgt, options=RENEW, sname_type=2)
        t("renew-service", http, SVC_HTTP, options=RENEW)
        t("service", tgt, SVC_HTTP)
        t("service-renewable", tgt, SVC_HTTP, options=renewable, rtime=later)
        t("forward", tgt, krbtgt, options=FORWARDABLE | FORWARDED, sname_type=2)
        t("forward-service", http, SVC_HTTP, options=FORWARDABLE | FORWARDED)
        t("tgt", tgt, krbtgt, options=FORWARDABLE, sname_type=2)

    ask("valid")
    time.sleep(max(0, end + 3 - time.time()))
    ask("within")
    time.sleep(max(0, end + 13 - time.time()))
    ask("past")


def optfault_cases():
    """Which fault answers a TGS request that asks for something never served here, or that has
    several faults."""
    g = "optfault"
    krbtgt = "krbtgt/" + REALM
    nothing = "HTTP/nothing.northwind-trading.example"
    other_tgs = "krbtgt/OTHER.EXAMPLE"
    later = int(time.time()) + 86400
    me = kdc.login("kdc", "jsmith", options=FORWARDABLE | RENEWABLE | PROXIABLE, rtime=later)
    bare = kdc.login("kdc", "jsmith", options=0)

    def t(rid, cred, sname, options, **kw):
        tgs(f"optfault-{rid}", cred, sname, options=options, group=g, **kw)

    rare = {"validate": VALIDATE, "postdated": POSTDATED, "allow-postdate": ALLOW_POSTDATE,
            "u2u": ENC_TKT_IN_SKEY, "validate-renew": VALIDATE | RENEW,
            "postdated-forwarded": POSTDATED | FORWARDED,
            "allow-postdate-forwarded": ALLOW_POSTDATE | FORWARDED,
            "allow-postdate-renew": ALLOW_POSTDATE | RENEW,
            "u2u-forwarded": ENC_TKT_IN_SKEY | FORWARDED}
    for label, options in rare.items():
        t(f"{label}-unknown-server", me, nothing, options)
        t(f"{label}-other-server", me, SVC_HTTP, options)
        t(f"{label}-krbtgt", me, krbtgt, options, sname_type=2)
        t(f"{label}-bare-krbtgt", bare, krbtgt, options, sname_type=2)
    for label, options in (("u2u", ENC_TKT_IN_SKEY), ("u2u-forwarded", ENC_TKT_IN_SKEY | FORWARDED)):
        t(f"{label}-ticket-unknown-server", me, nothing, options, additional=[me["ticket"]])
        t(f"{label}-ticket-other-server", me, SVC_HTTP, options, additional=[me["ticket"]])
    served = {"plain": FORWARDABLE, "forward": FORWARDABLE | FORWARDED, "proxy": PROXY,
              "renew": RENEW}
    for label, options in {**served, "validate": VALIDATE}.items():
        t(f"{label}-other-tgs", me, other_tgs, options, sname_type=2)
        t(f"{label}-bare-other-tgs", bare, other_tgs, options, sname_type=2)
    for label, options in {**served, "validate": VALIDATE, "postdated": POSTDATED,
                           "u2u": ENC_TKT_IN_SKEY}.items():
        t(f"{label}-other-realm", me, krbtgt, options, sname_type=2, realm="OTHER.EXAMPLE")
        t(f"{label}-bare-other-realm", bare, krbtgt, options, sname_type=2, realm="OTHER.EXAMPLE")
    for label, options in served.items():
        t(f"{label}-for-user", me, krbtgt, options, sname_type=2,
          extra_pa=[kdc.pa_for_user(me, ["mlopez"])])
        t(f"{label}-bare-for-user", bare, krbtgt, options, sname_type=2,
          extra_pa=[kdc.pa_for_user(bare, ["mlopez"])])
    for label in ("u2u", "postdated", "allow-postdate"):
        t(f"{label}-other-tgs", me, other_tgs, rare[label], sname_type=2)
    # A host of the trusted realm's domain, which a plain request is referred for.
    ref = "kdc-referral"
    far = kdc.login(ref, "jsmith", options=FORWARDABLE | RENEWABLE | PROXIABLE, rtime=later)
    for label, options in {**served, **rare}.items():
        tgs(f"optfault-{label}-referral", far, "host/web.kestrel.test", sname_type=NT_SRV_HST,
            options=options | CANONICALIZE, host=ref, group=g)


def fastopt_cases():
    """Under FAST: whose options and server name decide what a ticket may be used for, and
    whose RENEW counts for an ended ticket."""
    g = "fastopt"
    later = int(time.time()) + 86400
    options = FORWARDABLE | RENEWABLE | PROXIABLE
    http = kdc.login("kdc", "jsmith", options=options, rtime=later, sname=kdc.names(SVC_HTTP))
    me = kdc.login("kdc", "jsmith", options=options, rtime=later)
    plain = FORWARDABLE
    krbtgt = "krbtgt/" + REALM

    def t(rid, cred, **kw):
        msg, sub = fast_tgs(cred, **kw)
        send(f"fastopt-{rid}", g, msg, transport="tcp", cred=cred,
             subkey={"etype": sub.enctype, "key": sub.contents.hex()})

    t("none-service", http, options=plain)
    for label, asked in (("renew", RENEW), ("forward", FORWARDABLE | FORWARDED), ("proxy", PROXY)):
        t(f"{label}-service-inner", http, options=asked, outer_options=plain)
        t(f"{label}-service-outer", http, options=plain, outer_options=asked)
        t(f"{label}-service-both", http, options=asked)
        t(f"{label}-service-inner-other", http, sname=SVC_SQL, options=asked, outer_sname=SVC_HTTP)
        t(f"{label}-service-outer-other", http, options=asked, outer_sname=SVC_SQL)
        t(f"{label}-tgt-inner", me, sname=krbtgt, options=asked, outer_options=plain)
        t(f"{label}-tgt-outer", me, sname=krbtgt, options=plain, outer_options=asked)
    old = kdc.login("kdc", "jsmith", options=options, till=int(time.time()) - 4000, rtime=later)
    for label, (inner, outer) in {"inner": (RENEW, plain), "outer": (plain, RENEW),
                                  "both": (RENEW, RENEW)}.items():
        t(f"ended-renew-{label}", old, sname=krbtgt, options=inner, outer_options=outer)


def canontrust_cases():
    """The name types a reply writes for the ticket-granting service of a trusted realm."""
    g = "canontrust"
    partner = "krbtgt/PARTNER.KESTREL.TEST"
    for flag, options in (("plain", FORWARDABLE), ("canon", FORWARDABLE | CANONICALIZE)):
        for kind in (0, 1, 2, 3):
            send(f"canontrust-as{kind}-{flag}", g,
                 preauthed("jsmith", options=options, sname=kdc.names(partner), sname_type=kind),
                 transport="tcp")
    me = kdc.login("kdc", "jsmith")
    for flag, extra in (("plain", 0), ("canon", CANONICALIZE)):
        for kind in (1, 2):
            tgs(f"canontrust-tgs{kind}-{flag}", me, partner, options=FORWARDABLE | extra,
                sname_type=kind, group=g)


# -- real client tools ------------------------------------------------------------------------

KRB5_CONF = """[libdefaults]
  default_realm = {realm}
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
  dns_canonicalize_hostname = false
  {libdefaults}
[realms]
  {realm} = {{
    kdc = {host}:{port}
    admin_server = {host}:{port}
    kpasswd_server = {host}:{kport}
  }}
"""


class Tools:
    def __init__(self, host, port, kport, relay, work):
        self.host, self.port, self.kport, self.relay, self.work = host, port, kport, relay, work
        self.configs = {}

    def config(self, libdefaults=""):
        if libdefaults not in self.configs:
            path = os.path.join(self.work, f"krb5-{len(self.configs)}.conf")
            with open(path, "w") as f:
                f.write(KRB5_CONF.format(realm=REALM, host=self.host, port=self.port,
                                         kport=self.kport, libdefaults=libdefaults))
            self.configs[libdefaults] = path
        return self.configs[libdefaults]

    def run(self, rid, argv, stdin="", libdefaults="", kdc_name="kdc", ccache="default", env_extra=None):
        if self.relay is not None:
            self.relay.point_at(kdc_name)
            self.relay.take()
        env = dict(os.environ)
        env["KRB5_CONFIG"] = self.config(libdefaults)
        env["KRB5CCNAME"] = f"FILE:{self.work}/cc-{ccache}"
        env["KDC_PORT"] = str(self.port)
        env.update(env_extra or {})
        if "impacket_port.py" in " ".join(argv):
            # impacket reads KRB5CCNAME as a bare path and fails when it names no file.
            del env["KRB5CCNAME"]
        try:
            p = subprocess.run(argv, input=stdin, capture_output=True, text=True, env=env,
                               timeout=90, cwd=self.work)
            code, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as e:
            code, out, err = "timeout", str(e.stdout or ""), str(e.stderr or "")
        entry = {"id": rid, "group": "tool", "kdc": kdc_name, "argv": argv, "exit": code,
                 "stdout": out[-6000:], "stderr": err[-3000:]}
        if self.relay is not None:
            entry["exchanges"] = self.relay.take()
        OUT.append(entry)
        return entry


def impacket_argv(script, *args):
    """An impacket example script with its KDC port taken from KDC_PORT (the port is fixed in
    the library's default argument)."""
    launcher = os.path.join(os.path.dirname(os.path.abspath(__file__)), "impacket_port.py")
    return [sys.executable, launcher, script, *args]


def tool_cases(t, kdc_ip):
    def pw(name):
        return kdc.PASSWORDS[name]

    t.run("kinit-ok", ["kinit", "jsmith"], pw("jsmith") + "\n")
    t.run("klist", ["klist", "-ef"])
    t.run("kvno-http", ["kvno", SVC_HTTP])
    t.run("kvno-sql", ["kvno", SVC_SQL])
    t.run("kvno-rc4", ["kvno", SVC_RC4])
    t.run("kvno-unknown", ["kvno", "HTTP/nothing.northwind-trading.example"])
    t.run("kvno-disabled", ["kvno", SVC_OLD])
    t.run("klist-after-kvno", ["klist", "-ef"])
    t.run("kinit-wrong", ["kinit", "jsmith"], "wrong\n")
    t.run("kinit-unknown", ["kinit", "nobody"], "wrong\n")
    t.run("kinit-disabled", ["kinit", "old.admin"], pw("old.admin") + "\n")
    t.run("kinit-expired", ["kinit", "temp.contractor"], pw("temp.contractor") + "\n")
    t.run("kinit-pwexpired", ["kinit", "pw.expired"], pw("pw.expired") + "\n")
    t.run("kinit-nopreauth", ["kinit", "legacy.scan"], pw("legacy.scan") + "\n", ccache="scan")
    t.run("kvno-nopreauth-tgt", ["kvno", SVC_HTTP], ccache="scan")
    t.run("kinit-nopreauth-wrong", ["kinit", "legacy.scan"], "wrong\n", ccache="scan")
    t.run("kinit-lockme-1", ["kinit", "locked.tool"], "wrong\n", ccache="lock")
    t.run("kinit-lockme-2", ["kinit", "locked.tool"], "wrong\n", ccache="lock")
    t.run("kinit-locked", ["kinit", "locked.tool"], pw("locked.tool") + "\n", ccache="lock")
    t.run("kinit-renewable", ["kinit", "-f", "-r", "7d", "jsmith"], pw("jsmith") + "\n", ccache="renew")
    t.run("kinit-renew", ["kinit", "-R"], ccache="renew")
    t.run("klist-renew", ["klist", "-ef"], ccache="renew")
    t.run("kinit-tcp", ["kinit", "jsmith"], pw("jsmith") + "\n", libdefaults="udp_preference_limit = 1", ccache="tcp")
    t.run("kvno-tcp", ["kvno", SVC_HTTP], libdefaults="udp_preference_limit = 1", ccache="tcp")
    t.run("kinit-aes128", ["kinit", "multi.etypes"], pw("multi.etypes") + "\n",
          libdefaults="default_tkt_enctypes = aes128-cts-hmac-sha1-96", ccache="m")
    t.run("kinit-sha2", ["kinit", "multi.etypes"], pw("multi.etypes") + "\n",
          libdefaults="default_tkt_enctypes = aes256-cts-hmac-sha384-192\n  permitted_enctypes = aes256-cts-hmac-sha384-192 aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96", ccache="m2")
    t.run("kinit-rc4", ["kinit", "rc4.only"], pw("rc4.only") + "\n",
          libdefaults="default_tkt_enctypes = arcfour-hmac\n  allow_rc4 = true\n  permitted_enctypes = arcfour-hmac aes256-cts-hmac-sha1-96", ccache="rc4")
    t.run("kinit-armor", ["kinit", "jsmith"], pw("jsmith") + "\n", ccache="armor")
    t.run("kinit-fast", ["kinit", "-T", f"FILE:{t.work}/cc-armor", "mlopez"], pw("mlopez") + "\n", ccache="fast")
    t.run("kvno-fast", ["kvno", SVC_HTTP], ccache="fast")
    armor = ["kinit", "-T", f"FILE:{t.work}/cc-armor"]
    t.run("kinit-fast-wrong", [*armor, "mlopez"], "wrong\n", ccache="fast-x")
    t.run("kinit-fast-unknown", [*armor, "nobody"], "wrong\n", ccache="fast-x")
    t.run("kinit-fast-disabled", [*armor, "old.admin"], pw("old.admin") + "\n", ccache="fast-x")
    t.run("kinit-fallback", ["kinit", "jsmith"], pw("jsmith") + "\n", kdc_name="kdc-toobig", ccache="tb")
    t.run("kinit-spake", ["kinit", "jsmith"], pw("jsmith") + "\n", kdc_name="kdc-spake", ccache="spake")
    t.run("kvno-referral", ["kvno", "-S", "host", "web.kestrel.test"], ccache="default", kdc_name="kdc-referral")

    users = os.path.join(t.work, "users.txt")
    with open(users, "w") as f:
        f.write("\n".join(["jsmith", "legacy.scan", "nobody", "old.admin", "temp.contractor",
                           "pw.expired", "locked.tool", "rc4.only", "svc-backup"]) + "\n")
    spns = os.path.join(t.work, "spns.txt")
    with open(spns, "w") as f:
        f.write("\n".join([SVC_HTTP, SVC_SQL, SVC_RC4, "svc-backup", "HTTP/nothing.northwind-trading.example"]) + "\n")
    dc = ["-dc-ip", kdc_ip]
    t.run("impacket-getnpusers", impacket_argv("GetNPUsers.py", f"{REALM}/", "-usersfile", users,
                                               "-no-pass", "-format", "hashcat", *dc))
    t.run("impacket-getnpusers-hash", impacket_argv("GetNPUsers.py", f"{REALM}/legacy.scan", "-no-pass",
                                                    "-format", "hashcat", *dc))
    t.run("impacket-getuserspns-usersfile", impacket_argv(
        "GetUserSPNs.py", f"{REALM}/jsmith:{pw('jsmith')}", "-usersfile", spns, *dc))
    t.run("impacket-getuserspns-nopreauth", impacket_argv(
        "GetUserSPNs.py", f"{REALM}/", "-no-preauth", "legacy.scan", "-usersfile", spns, *dc,
        "-dc-host", kdc_ip))
    t.run("impacket-gettgt", impacket_argv("getTGT.py", f"{REALM}/jsmith:{pw('jsmith')}", *dc), ccache="it")
    t.run("impacket-getst", impacket_argv("getST.py", "-spn", SVC_HTTP, f"{REALM}/jsmith:{pw('jsmith')}", *dc))
    t.run("impacket-getst-s4u", impacket_argv(
        "getST.py", "-spn", SVC_HTTP, "-impersonate", "mlopez",
        f"{REALM}/{SVC_HTTP}:{pw(SVC_HTTP)}", *dc))
    t.run("impacket-getst-s4u-self", impacket_argv(
        "getST.py", "-self", "-impersonate", "mlopez",
        f"{REALM}/{SVC_HTTP}:{pw(SVC_HTTP)}", *dc))
    # The script runs by itself on port 88 only; "+" forces it on another port (--target).
    script = "krb5-enum-users" if t.port == 88 else "+krb5-enum-users"
    nmap = ["nmap", "-Pn", "-n", "-sT", "-p", str(t.port), "--script", script,
            "--script-args", f"krb5-enum-users.realm={REALM},userdb={users}", kdc_ip]
    t.run("nmap-enum-users", nmap)
    admins = os.path.join(t.work, "admins.txt")
    with open(admins, "w") as f:
        f.write("\n".join(["kadmin/admin", "kadmin/changepw", "K/M", "krbtgt", "svc-backup"]) + "\n")
    t.run("impacket-getnpusers-admin", impacket_argv(
        "GetNPUsers.py", f"{REALM}/", "-usersfile", admins, "-no-pass", "-format", "hashcat", *dc))
    t.run("nmap-enum-users-admin", ["nmap", "-Pn", "-n", "-sT", "-p", str(t.port), "--script", script,
                                    "--script-args", f"krb5-enum-users.realm={REALM},userdb={admins}", kdc_ip])
    t.run("kvno-rc4-aes128", ["kvno", "-e", "aes128-cts-hmac-sha1-96", SVC_RC4])
    t.run("kpasswd-change", ["kpasswd", "pw.change"],
          f"{pw('pw.change')}\nChanged-Pw-2027!\nChanged-Pw-2027!\n")
    t.run("kpasswd-changed-login", ["kinit", "pw.change"], "Changed-Pw-2027!\n", ccache="changed")
    t.run("kpasswd-wrong-old", ["kpasswd", "jsmith"], "wrong\nChanged-Pw-2027!\nChanged-Pw-2027!\n")
    t.run("kpasswd-empty", ["kpasswd", "mlopez"], f"{pw('mlopez')}\n\n\n")
    t.run("kpasswd-expired-user", ["kinit", "pw.expired"],
          f"{pw('pw.expired')}\nRenewed-Pw-2027!\nRenewed-Pw-2027!\n", ccache="exp")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--target", help="HOST:PORT[:KPASSWD_PORT] of a KDC; run only the client tools")
    ap.add_argument("--only", help="comma separated groups (as,tgs,options,order,names,sesskey,decode,"
                    "tgsx,nopreauth,malformed,tcp,variant,expired,lookaside,kpasswd,kpwchange,"
                    "addr,susec,time32,attempts,tgsflags,rc4sub,kpwerr,fast,aspac,fastreq,canon,"
                    "emptyaddl,optorder,ended,optfault,fastopt,canontrust,tool)")
    args = ap.parse_args()
    work = tempfile.mkdtemp(prefix="krbcap")
    groups = args.only.split(",") if args.only else None
    wanted = lambda g: groups is None or g in groups
    started = time.time()
    if args.target:
        parts = args.target.split(":")
        host, port = parts[0], int(parts[1])
        kport = int(parts[2]) if len(parts) > 2 else port
        tool_cases(Tools(host, port, kport, None, work), host)
    else:
        if wanted("as"):
            as_cases()
        if wanted("tgs"):
            tgs_cases()
        if wanted("options"):
            option_cases()
        if wanted("order"):
            order_cases()
        if wanted("names"):
            name_cases()
        if wanted("sesskey"):
            sesskey_cases()
        if wanted("decode"):
            decode_cases()
        if wanted("tgsx"):
            tgsx_cases()
        if wanted("nopreauth"):
            nopreauth_tgs_cases()
        if wanted("malformed"):
            malformed_cases()
        if wanted("tcp"):
            tcp_cases()
        if wanted("variant"):
            variant_cases()
        if wanted("expired"):
            expired_cases()
        if wanted("lookaside"):
            lookaside_cases()
        if wanted("kpasswd"):
            kpasswd_cases()
        if wanted("kpwchange"):
            kpwchange_cases()
        if wanted("addr"):
            address_cases()
        if wanted("susec"):
            susec_cases()
        if wanted("time32"):
            time32_cases()
        if wanted("attempts"):
            preauth_count_cases()
        if wanted("tgsflags"):
            tgsflag_cases()
        if wanted("rc4sub"):
            rc4sub_cases()
        if wanted("kpwerr"):
            kpwerr_cases()
        if wanted("fast"):
            fast_cases()
        if wanted("aspac"):
            aspac_cases()
        if wanted("fastreq"):
            fastreq_cases()
        if wanted("canon"):
            canon_cases()
        if wanted("emptyaddl"):
            emptyaddl_cases()
        if wanted("optorder"):
            optorder_cases()
        if wanted("ended"):
            ended_cases()
        if wanted("optfault"):
            optfault_cases()
        if wanted("fastopt"):
            fastopt_cases()
        if wanted("canontrust"):
            canontrust_cases()
        if wanted("tool"):
            relay = net.Relay()
            tool_cases(Tools("127.0.0.1", 88, 464, relay, work), "127.0.0.1")
    doc = {"started_unix": int(started), "finished_unix": int(time.time()), "realm": REALM,
           "scenarios": OUT}
    with open(args.out, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    shutil.rmtree(work, ignore_errors=True)
    print(f"{len(OUT)} scenarios written to {args.out}")


if __name__ == "__main__":
    main()
