#!/usr/bin/env python3
"""Captures the behaviour of the krb5-kdc lab reference from a container on its lab network.

  capture.py --out FILE                 raw conversations and real client tools
  capture.py --out FILE --target H:P    only the client tools, against another KDC (the
                                        engine under test), for the verdict comparison

Every request is written here byte by byte (kdc.py, der.py) or by the real tool; every reply
is recorded as received. Nothing comes from the engine."""

import argparse
import json
import os
import random
import shutil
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
    time.sleep(16)
    tgs("tgs-expired-tgt", soon, SVC_HTTP, host=host, group="variant")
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
    ap = kdc.ap_req(cred, plain_auth)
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
    }
    for label, msg in cases.items():
        record(f"kpasswd-{label}-udp", "kpasswd", [net.udp("kdc", 464, msg)])
        record(f"kpasswd-{label}-tcp", "kpasswd", [net.tcp("kdc", 464, [net.frame(msg)])], transport="tcp")
    record("kpasswd-tcp-high-bit", "kpasswd",
           [net.tcp("kdc", 464, [struct.pack(">I", 0x80000000 | 4) + b"\x00" * 4])], transport="tcp")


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
    t.run("kpasswd-change", ["kpasswd", "pw.change"],
          f"{pw('pw.change')}\nChanged-Pw-2027!\nChanged-Pw-2027!\n")
    t.run("kpasswd-changed-login", ["kinit", "pw.change"], "Changed-Pw-2027!\n", ccache="changed")
    t.run("kpasswd-wrong-old", ["kpasswd", "jsmith"], "wrong\nChanged-Pw-2027!\nChanged-Pw-2027!\n")
    t.run("kpasswd-expired-user", ["kinit", "pw.expired"],
          f"{pw('pw.expired')}\nRenewed-Pw-2027!\nRenewed-Pw-2027!\n", ccache="exp")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--target", help="HOST:PORT[:KPASSWD_PORT] of a KDC; run only the client tools")
    ap.add_argument("--only", help="comma separated groups (as,tgs,variant,expired,lookaside,malformed,tcp,kpasswd,tool)")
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
