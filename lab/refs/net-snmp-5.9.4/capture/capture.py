#!/usr/bin/env python3
"""Probes the net-snmp reference and records every datagram and TCP segment, both ways.

Runs in a container on the reference's lab network (capture/run.sh):

    capture.py --target 10.231.23.10 --out /out --phase a|b
    capture.py ... --phase s|r|k     see survey.py

Phase a is the whole conversation; phase b, after a restart of snmpd, records what the
restart changed (engine boots and time, uptimes) and walks the tree a second time.
"""

import argparse
import hmac
import json
import os
import random
import select
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import snmp as s  # noqa: E402
import survey  # noqa: E402

PORT = 161
RO, RW, PUBLIC = "monitor", "private", "public"

OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_OBJECTID = "1.3.6.1.2.1.1.2.0"
OID_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_NAME = "1.3.6.1.2.1.1.5.0"
OID_LOCATION = "1.3.6.1.2.1.1.6.0"
OID_SERVICES = "1.3.6.1.2.1.1.7.0"
NSEXT = "1.3.6.1.4.1.8072.1.3.2.2.1"  # nsExtendConfigEntry
VTF = "1.3.6.1.6.3.16.1.5.2.1"        # vacmViewTreeFamilyEntry
USMSTATS = "1.3.6.1.6.3.15.1.1"

OUT = []
RID = [1000]


def rid():
    RID[0] += 1
    return RID[0]


def note(entry):
    OUT.append(entry)
    return entry


class Client:
    def __init__(self, target, port=PORT):
        self.addr = (target, port)

    def send(self, group, name, req, wait=1.0, quiet=0.15, record=True, **extra):
        """One datagram from a fresh socket; every datagram that comes back within `wait`."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(wait)
        t0 = time.time()
        m0 = time.monotonic()
        sock.sendto(req, self.addr)
        got = []
        rtt = None
        try:
            while True:
                data, _ = sock.recvfrom(65535)
                if rtt is None:
                    rtt = int((time.monotonic() - m0) * 1e6)
                got.append(data)
                sock.settimeout(quiet)
        except socket.timeout:
            pass
        except OSError as e:
            extra["error"] = str(e)
        sock.close()
        if record:
            note({"group": group, "name": name, "transport": "udp", "t": round(t0, 3),
                  "rtt_us": rtt, "req": req.hex(), "resp": [d.hex() for d in got], **extra})
            summary = s.describe(got[0]) if got else "(silence)"
            print(f"{group}/{name}: {len(req)}B -> {len(got[0]) if got else 0}B {summary[:230]}")
        return got[0] if got else None


class V3:
    """A minimal manager state: the engine, and how its time runs."""

    def __init__(self, client):
        self.client = client
        self.msg_id = 40000
        probe = s.v3_message(self.next_id(), 4, b"", 0, 0, b"", s.pdu(s.GET, rid(), []))
        got = client.send("v3", "discovery_reportable", probe)
        d = s.decode(got)
        self.engine_id = d["engine_id"]
        self.boots = d["boots"]
        self.time0 = d["time"]
        self.mono0 = time.monotonic()

    def next_id(self):
        self.msg_id += 1
        return self.msg_id

    def time(self):
        return self.time0 + int(time.monotonic() - self.mono0)

    def build(self, user, flags, pdu_bytes, **kw):
        u = s.USERS.get(user)
        eid = kw.pop("engine_id", self.engine_id)
        boots = kw.pop("boots", self.boots)
        t = kw.pop("t", self.time())
        auth = priv = None
        if u is not None and u.auth:
            ak, pk = u.keys(eid if eid else self.engine_id)
            auth = (u.auth, ak)
            if u.priv:
                priv = (u.priv, pk)
        kw.setdefault("auth", auth)
        kw.setdefault("priv", priv)
        return s.v3_message(kw.pop("msg_id", self.next_id()), flags, eid, boots, t, user.encode(), pdu_bytes, **kw)

    def ask(self, group, name, user, flags, pdu_bytes, wait=1.0, **kw):
        req = self.build(user, flags, pdu_bytes, **kw)
        return self.client.send(group, name, req, wait=wait, user=user)


def get_pdu(oids, tag=s.GET, r=None):
    return s.pdu(tag, r if r is not None else rid(), [s.varbind(o) for o in oids])


def bulk_pdu(oids, nonrep, maxrep):
    return s.tlv(s.GETBULK, s.integer(rid()) + s.integer(nonrep) + s.integer(maxrep)
                 + s.seq(*[s.varbind(o) for o in oids]))


def set_pdu(pairs, r=None):
    return s.pdu(s.SET, r if r is not None else rid(), [s.seq(s.oid(o), v) for o, v in pairs])


def decoded(resp):
    return s.decode(resp)["pdu"] if resp else None


# ------------------------------------------------------------------ groups

def basic(c):
    g = "basic"
    for version, vn in ((0, "v1"), (1, "v2c")):
        for comm in (PUBLIC, RO, RW):
            c.send(g, f"{vn}_{comm}_get_sysdescr", s.get(version, comm, rid(), [OID_SYSDESCR]))
        c.send(g, f"{vn}_get_system_group", s.get(version, RO, rid(), [
            OID_SYSDESCR, OID_OBJECTID, OID_UPTIME, OID_CONTACT, OID_NAME, OID_LOCATION, OID_SERVICES]))
        c.send(g, f"{vn}_getnext_root", s.get(version, RO, rid(), ["1"], tag=s.GETNEXT))
        c.send(g, f"{vn}_getnext_system", s.get(version, RO, rid(), ["1.3.6.1.2.1.1"], tag=s.GETNEXT))
        c.send(g, f"{vn}_getnext_multi", s.get(version, RO, rid(), [
            OID_SYSDESCR, "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.4.1.8072"], tag=s.GETNEXT))
        c.send(g, f"{vn}_get_no_varbinds", s.get(version, RO, rid(), []))
    c.send(g, "v2c_getbulk_system", s.bulk(RO, rid(), ["1.3.6.1.2.1.1"], 0, 5))
    c.send(g, "v2c_getbulk_two_repeaters", s.bulk(RO, rid(), ["1.3.6.1.2.1.2.2.1.1", "1.3.6.1.2.1.2.2.1.2"], 0, 3))
    c.send(g, "v2c_getbulk_nonrep", s.bulk(RO, rid(), [OID_UPTIME, "1.3.6.1.2.1.2.2.1.2"], 1, 3))
    c.send(g, "v1_getbulk", s.bulk(RO, rid(), ["1.3.6.1.2.1.1"], 0, 5, version=0))
    c.send(g, "v2c_rid_zero", s.get(1, RO, 0, [OID_NAME]))
    c.send(g, "v2c_rid_negative", s.get(1, RO, -1, [OID_NAME]))
    c.send(g, "v2c_rid_max", s.get(1, RO, 0x7FFFFFFF, [OID_NAME]))
    c.send(g, "v2c_rid_min", s.get(1, RO, -0x80000000, [OID_NAME]))
    # Forms the request may take that the response could echo or normalise.
    nonmin_rid = s.tlv(s.INTEGER, b"\x00\x00\x00\x07")
    c.send(g, "v2c_rid_padded", s.community(1, RO, s.pdu(s.GET, 0, [s.varbind(OID_NAME)], rid_raw=nonmin_rid)))
    c.send(g, "v2c_long_form_lengths", s.seq(
        s.integer(1), s.octets(RO), s.tlv(s.GET, s.integer(rid()) + s.integer(0) + s.integer(0)
                                          + s.seq(s.seq(s.oid(OID_NAME), s.null(), pad=2), pad=2), pad=2), pad=2))
    c.send(g, "v2c_value_in_get", s.community(1, RO, s.pdu(s.GET, rid(), [s.seq(s.oid(OID_NAME), s.octets("ignored"))])))
    c.send(g, "v2c_error_fields_in_get", s.community(1, RO, s.pdu(s.GET, rid(), [s.varbind(OID_NAME)], es=5, ei=3)))
    c.send(g, "v1_counter64_get", s.get(0, RO, rid(), ["1.3.6.1.2.1.31.1.1.1.6.1"]))
    c.send(g, "v2c_counter64_get", s.get(1, RO, rid(), ["1.3.6.1.2.1.31.1.1.1.6.1"]))
    c.send(g, "v1_counter64_getnext", s.get(0, RO, rid(), ["1.3.6.1.2.1.31.1.1.1.5"], tag=s.GETNEXT))
    c.send(g, "v2c_counter64_getnext", s.get(1, RO, rid(), ["1.3.6.1.2.1.31.1.1.1.5"], tag=s.GETNEXT))


def missing(c):
    g = "missing"
    probes = [
        "1.3.6.1.2.1.1.1", "1.3.6.1.2.1.1.1.0.0", "1.3.6.1.2.1.1.1.1", "1.3.6.1.2.1.1.3.1",
        "1.3.6.1.2.1.1.99.0", "1.3.6.1.2.1.1", "1.3.6.1.2.1.1.9", "1.3.6.1.2.1.1.9.1",
        "1.3.6.1.2.1.1.9.1.1.1", "1.3.6.1.2.1.1.9.1.2", "1.3.6.1.2.1.1.9.1.2.99", "1.3.6.1.2.1.1.9.1.9.1",
        "1.3.6.1.2.1.2.2.1.2.99", "1.3.6.1.2.1.2.2.1.99.1", "1.3.6.1.2.1.2.2.1", "1.3.6.1.2.1.2.2.1.2",
        "1.3.6.1.2.1.2.1", "1.3.6.1.2.1.2.99.0", "1.3.6.1.2.1.999.1.0", "1.3.6.1.4.1.99999.1.0",
        "1.3.6.1.4.1.8072.99.0", "1.3.6", "0.0", "1", "2.999.3", "1.3.6.1.2.1.11.99.0",
        "1.3.6.1.2.1.11.1.1", "1.3.6.1.2.1.25.1.1", "1.3.6.1.2.1.25.1.99.0", "1.3.6.1.2.1.25.2.3.1.3.999",
        "1.3.6.1.2.1.4.20.1.1.9.9.9.9", "1.3.6.1.6.3.10.2.1.1", "1.3.6.1.6.3.15.1.1.1", "1.3.6.1.6.3.16.1.4.1.9",
        "1.3.6.1.4.1.2021.4.999.0", "1.3.6.1.2.1.31.1.1.1.6.99",
    ]
    for o in probes:
        c.send(g, f"v2c_get_{o}", s.get(1, RO, rid(), [o]))
    c.send(g, "v1_get_missing", s.get(0, RO, rid(), ["1.3.6.1.2.1.1.99.0"]))
    c.send(g, "v1_get_second_missing", s.get(0, RO, rid(), [OID_NAME, "1.3.6.1.2.1.1.99.0", "1.3.6.1.2.1.999"]))
    c.send(g, "v2c_get_mixed_missing", s.get(1, RO, rid(), [OID_NAME, "1.3.6.1.2.1.1.99.0", OID_NAME, "1.3.6.1.2.1.1.1.9"]))
    for o in ["1.3.6.1.2.1.2.1.0", "1.3.6.1.2.1.25.1.1.0", "1.3.6.1.2.1.25.2.2.0", "1.3.6.1.6.3.10.2.1.1.0"]:
        c.send(g, f"v2c_public_get_{o}", s.get(1, PUBLIC, rid(), [o]))
    c.send(g, "v1_public_get_hidden", s.get(0, PUBLIC, rid(), ["1.3.6.1.2.1.2.1.0"]))
    c.send(g, "v2c_public_getnext_after_system", s.get(1, PUBLIC, rid(), ["1.3.6.1.2.1.1.9.1.4.10"], tag=s.GETNEXT))
    c.send(g, "v2c_public_getnext_end", s.get(1, PUBLIC, rid(), ["1.3.6.1.2.1.25.1.7.0"], tag=s.GETNEXT))
    c.send(g, "v1_public_getnext_end", s.get(0, PUBLIC, rid(), ["1.3.6.1.2.1.25.1.7.0"], tag=s.GETNEXT))


def walk(c, group, community, version, root, maxrep, tag):
    """A walk; returns the (oid, value element) pairs seen under `root`."""
    seen = []
    cur = root
    prefix = root + "." if root else ""
    i = 0
    while True:
        i += 1
        if tag == s.GETBULK:
            req = s.bulk(community, rid(), [cur], 0, maxrep)
        else:
            req = s.get(version, community, rid(), [cur], tag=tag)
        got = c.send(group, f"{community}_{i:04d}", req, wait=3.0, quiet=0.02)
        if got is None:
            break
        p = decoded(got)
        if p["error_status"]:
            break
        done = False
        for name, vtag, value in p["varbinds"]:
            if vtag == s.ENDOFMIBVIEW or (root and not name.startswith(prefix)):
                done = True
                break
            seen.append((name, value.hex()))
            cur = name
        if done or not p["varbinds"]:
            break
    print(f"{group}: {len(seen)} instances in {i} requests")
    return seen


def last_instances(c):
    """The last instances of the tree, to probe the end of the view."""
    got = c.send("end", "find_last", s.bulk(RO, rid(), ["1.3.6.1.6.3.16.1.5"], 0, 60), record=False, wait=3)
    names = [n for n, t, _ in decoded(got)["varbinds"] if t != s.ENDOFMIBVIEW]
    while True:
        got = c.send("end", "find_last", s.get(1, RO, rid(), [names[-1]], tag=s.GETNEXT), record=False, wait=3)
        n, t, _ = decoded(got)["varbinds"][0]
        if t == s.ENDOFMIBVIEW:
            return names[-3:]
        names.append(n)


def v1_bulk(c):
    """get-bulk inside an SNMPv1 message at the edges this snmpd answers."""
    g = "end"
    c.send(g, "v1_bulk_past_end", s.bulk(RO, rid(), ["2.0"], 0, 3, version=0))
    c.send(g, "v1_bulk_counter64", s.bulk(RO, rid(), ["1.3.6.1.2.1.31.1.1.1.5.2"], 0, 3, version=0))
    c.send(g, "v1_bulk_negative", s.bulk(RO, rid(), ["1.3.6.1.2.1.1"], -1, -1, version=0))


def end_and_bulk(c):
    g = "end"
    a, b, last = last_instances(c)
    for version, vn in ((0, "v1"), (1, "v2c")):
        c.send(g, f"{vn}_getnext_last", s.get(version, RO, rid(), [last], tag=s.GETNEXT))
        c.send(g, f"{vn}_getnext_past", s.get(version, RO, rid(), ["2.0"], tag=s.GETNEXT))
        c.send(g, f"{vn}_getnext_multi_end", s.get(version, RO, rid(), [OID_NAME, last, a], tag=s.GETNEXT))
    c.send(g, "v2c_bulk_end", s.bulk(RO, rid(), [a], 0, 10))
    c.send(g, "v2c_bulk_past_end_two", s.bulk(RO, rid(), [last, "2.0"], 0, 4))
    c.send(g, "v2c_bulk_one_ends_one_not", s.bulk(RO, rid(), [b, "1.3.6.1.2.1.1"], 0, 6))
    c.send(g, "v2c_bulk_nonrep_past", s.bulk(RO, rid(), [last, "1.3.6.1.2.1.1"], 1, 3))
    c.send(g, "v2c_bulk_nonrep_exceeds", s.bulk(RO, rid(), [OID_NAME, OID_UPTIME], 5, 3))
    c.send(g, "v2c_bulk_nonrep_negative", s.bulk(RO, rid(), ["1.3.6.1.2.1.1"], -3, 3))
    c.send(g, "v2c_bulk_maxrep_negative", s.bulk(RO, rid(), ["1.3.6.1.2.1.1"], 0, -3))
    c.send(g, "v2c_bulk_maxrep_zero", s.bulk(RO, rid(), ["1.3.6.1.2.1.1"], 0, 0))
    c.send(g, "v2c_bulk_maxrep_zero_nonrep", s.bulk(RO, rid(), [OID_UPTIME, "1.3.6.1.2.1.1"], 1, 0))
    c.send(g, "v2c_bulk_no_varbinds", s.bulk(RO, rid(), [], 0, 10))
    c.send(g, "v2c_bulk_public_end", s.bulk(PUBLIC, rid(), ["1.3.6.1.2.1.25.1.5.0"], 0, 10))
    c.send(g, "v2c_bulk_public_all_end", s.bulk(PUBLIC, rid(), ["1.3.6.1.2.1.25.1.7.0", "2.0"], 0, 5))
    c.send(g, "v2c_bulk_maxrep_50", s.bulk(RO, rid(), ["1.3.6.1.2.1.25.6.3.1.2"], 0, 50), wait=3)
    c.send(g, "v2c_bulk_maxrep_100", s.bulk(RO, rid(), ["1.3.6.1.2.1.25.6.3.1.2"], 0, 100), wait=3)
    c.send(g, "v2c_bulk_maxrep_101", s.bulk(RO, rid(), ["1.3.6.1.2.1.25.6.3.1.2"], 0, 101), wait=3)
    c.send(g, "v2c_bulk_maxrep_1000", s.bulk(RO, rid(), ["1.3.6.1.2.1"], 0, 1000), wait=5)
    c.send(g, "v2c_bulk_maxrep_huge", s.bulk(RO, rid(), ["1.3.6.1.2.1"], 0, 0x7FFFFFFF), wait=5)
    c.send(g, "v2c_bulk_many_repeaters", s.bulk(RO, rid(), ["1.3.6.1.2.1.25.6.3.1.2"] * 20, 0, 20), wait=5)
    c.send(g, "v2c_bulk_over_message_size", s.bulk(RO, rid(), ["1.3.6.1.2.1.1.1"] * 100, 0, 100), wait=5)
    # How the repetitions are bounded: non-repeaters, repeaters, max-repetitions.
    col = "1.3.6.1.2.1.25.6.3.1"
    for n, r, m in ((0, 3, 100), (0, 7, 100), (0, 1, 200), (0, 99, 5), (0, 100, 5), (0, 101, 5),
                    (1, 3, 100), (3, 3, 100), (10, 3, 100), (101, 1, 5), (98, 1, 100), (5, 50, 10), (2, 49, 100)):
        c.send(g, f"v2c_bulk_cap_{n}_{r}_{m}", s.bulk(RO, rid(), [OID_NAME] * n + [col] * r, n, m), wait=3)


def toobig(c):
    g = "toobig"
    for version, vn in ((0, "v1"), (1, "v2c")):
        for n in (200, 600, 800, 828, 829, 1200):
            c.send(g, f"{vn}_get_{n}_sysdescr", s.get(version, RO, rid(), [OID_SYSDESCR] * n), wait=4)
    c.send(g, "v2c_getnext_1200", s.get(1, RO, rid(), ["1.3.6.1.2.1.1.1"] * 1200, tag=s.GETNEXT), wait=4)
    c.send(g, "v2c_set_big_readonly", s.community(1, RO, set_pdu([(OID_NAME, s.octets("x" * 200))] * 300)), wait=4)


def communities(c):
    g = "community"
    for version, vn in ((0, "v1"), (1, "v2c")):
        for comm in ("wrong", "Public", "public ", "", "publi"):
            c.send(g, f"{vn}_{comm!r}", s.get(version, comm, rid(), [OID_SYSDESCR]), wait=1.0)
    c.send(g, "v2c_long_community", s.get(1, "x" * 300, rid(), [OID_SYSDESCR]))
    c.send(g, "v2c_nul_community", s.get(1, "public\0", rid(), [OID_SYSDESCR]))
    c.send(g, "v1_get_getbulk_wrong_community", s.bulk("wrong", rid(), ["1.3.6.1"], 0, 3))
    c.send(g, "v2c_set_wrong_community", s.community(1, "wrong", set_pdu([(OID_NAME, s.octets("x"))])))
    for v in (2, 4, 5, 99, -1):
        c.send(g, f"version_{v}", s.get(v, RO, rid(), [OID_SYSDESCR]))
    c.send(g, "version_1_padded", s.community(1, RO, get_pdu([OID_NAME]), version_raw=s.tlv(s.INTEGER, b"\x00\x01")))


def stats(c, group, name):
    """The SNMP and USM statistics counters, as one request."""
    oids = [f"1.3.6.1.2.1.11.{i}.0" for i in (1, 3, 4, 5, 6, 30, 31, 32)]
    oids += [f"{USMSTATS}.{i}.0" for i in range(1, 7)]
    oids += ["1.3.6.1.6.3.11.2.1.1.0", "1.3.6.1.6.3.11.2.1.2.0", "1.3.6.1.6.3.11.2.1.3.0",
             "1.3.6.1.6.3.12.1.5.0", "1.3.6.1.6.3.12.1.4.0"]
    c.send(group, name, s.get(1, RO, rid(), oids), wait=2)


def sets(c):
    g = "set"

    def q(name, version, comm, pairs, r=None):
        return c.send(g, name, s.community(version, comm, set_pdu(pairs, r)), wait=2)

    def cur(name):
        c.send(g, name, s.get(1, RO, rid(), [OID_NAME, OID_CONTACT, OID_LOCATION]))

    cur("before")
    for version, vn in ((0, "v1"), (1, "v2c")):
        q(f"{vn}_readonly_public", version, PUBLIC, [(OID_NAME, s.octets("x"))])
        q(f"{vn}_readonly_monitor", version, RO, [(OID_NAME, s.octets("x"))])
        q(f"{vn}_readonly_hidden", version, PUBLIC, [("1.3.6.1.2.1.11.30.0", s.integer(1))])
        q(f"{vn}_readonly_nonexistent", version, RO, [("1.3.6.1.4.1.99999.1.0", s.integer(1))])
        q(f"{vn}_contact_configured", version, RW, [(OID_CONTACT, s.octets("x"))])
        q(f"{vn}_location_configured", version, RW, [(OID_LOCATION, s.octets("x"))])
        q(f"{vn}_services_readonly", version, RW, [(OID_SERVICES, s.integer(7))])
        q(f"{vn}_sysdescr_readonly", version, RW, [(OID_SYSDESCR, s.octets("x"))])
        q(f"{vn}_uptime_readonly", version, RW, [(OID_UPTIME, s.unsigned(s.TIMETICKS, 0))])
        q(f"{vn}_name_wrong_type", version, RW, [(OID_NAME, s.integer(5))])
        q(f"{vn}_name_wrong_length", version, RW, [(OID_NAME, s.octets("n" * 300))])
        q(f"{vn}_authentraps_wrong_value", version, RW, [("1.3.6.1.2.1.11.30.0", s.integer(3))])
        q(f"{vn}_authentraps_wrong_type", version, RW, [("1.3.6.1.2.1.11.30.0", s.octets("1"))])
        q(f"{vn}_ifadmin_wrong_value", version, RW, [("1.3.6.1.2.1.2.2.1.7.2", s.integer(4))])
        q(f"{vn}_nonexistent", version, RW, [("1.3.6.1.4.1.99999.1.0", s.integer(1))])
        q(f"{vn}_nonexistent_instance", version, RW, [("1.3.6.1.2.1.1.5.1", s.octets("x"))])
        q(f"{vn}_object_no_instance", version, RW, [("1.3.6.1.2.1.1.5", s.octets("x"))])
        q(f"{vn}_table_column_missing_row", version, RW, [("1.3.6.1.2.1.2.2.1.7.99", s.integer(1))])
        q(f"{vn}_two_first_bad", version, RW, [(OID_CONTACT, s.octets("x")), (OID_NAME, s.octets("y"))])
        q(f"{vn}_two_second_bad", version, RW, [(OID_NAME, s.octets("changed")), (OID_CONTACT, s.octets("x"))])
        q(f"{vn}_two_second_type", version, RW, [(OID_NAME, s.octets("changed")), (OID_NAME, s.integer(1))])
        cur(f"{vn}_after_failed")
        q(f"{vn}_name_ok", version, RW, [(OID_NAME, s.octets(f"set-{vn}"))])
        cur(f"{vn}_after_ok")
        q(f"{vn}_name_restore", version, RW, [(OID_NAME, s.octets("nwt-mon01"))])
    q("v2c_authentraps_ok", 1, RW, [("1.3.6.1.2.1.11.30.0", s.integer(1))])
    q("v2c_authentraps_restore", 1, RW, [("1.3.6.1.2.1.11.30.0", s.integer(2))])
    q("v2c_name_binary", 1, RW, [(OID_NAME, s.octets(b"a\x00b\xff"))])
    cur("after_binary")
    q("v2c_name_restore_binary", 1, RW, [(OID_NAME, s.octets("nwt-mon01"))])
    q("v2c_name_empty", 1, RW, [(OID_NAME, s.octets(""))])
    q("v2c_name_255", 1, RW, [(OID_NAME, s.octets("z" * 255))])
    q("v2c_name_256", 1, RW, [(OID_NAME, s.octets("z" * 256))])
    q("v2c_name_restore_long", 1, RW, [(OID_NAME, s.octets("nwt-mon01"))])
    q("v2c_null_value", 1, RW, [(OID_NAME, s.null())])
    q("v2c_exception_value", 1, RW, [(OID_NAME, s.tlv(s.NOSUCHOBJECT, b""))])
    q("v2c_no_varbinds", 1, RW, [])
    q("v2c_ro_no_varbinds", 1, RO, [])
    # Missing instances of read-only objects, and of an object that holds no instance at all.
    for version, vn in ((0, "v1"), (1, "v2c")):
        q(f"{vn}_sysdescr_other_instance", version, RW, [("1.3.6.1.2.1.1.1.1", s.octets("x"))])
        q(f"{vn}_ifdescr_missing_row", version, RW, [("1.3.6.1.2.1.2.2.1.2.99", s.octets("x"))])
        q(f"{vn}_ifdescr_readonly_row", version, RW, [("1.3.6.1.2.1.2.2.1.2.1", s.octets("x"))])
    q("v2c_authentraps_missing_instance", 1, RW, [("1.3.6.1.2.1.11.30.1", s.integer(1))])
    q("v2c_services_wrong_type", 1, RW, [(OID_SERVICES, s.octets("x"))])
    q("v2c_ifadmin_wrong_type", 1, RW, [("1.3.6.1.2.1.2.2.1.7.2", s.octets("x"))])
    q("v2c_ifadmin_value_0", 1, RW, [("1.3.6.1.2.1.2.2.1.7.2", s.integer(0))])
    q("v2c_ifadmin_value_3", 1, RW, [("1.3.6.1.2.1.2.2.1.7.1", s.integer(3))])
    q("v2c_ifadmin_up_lo", 1, RW, [("1.3.6.1.2.1.2.2.1.7.1", s.integer(1))])
    q("v2c_ifadmin_down_lo", 1, RW, [("1.3.6.1.2.1.2.2.1.7.1", s.integer(2))])
    c.send(g, "ifadmin_after", s.get(1, RO, rid(), ["1.3.6.1.2.1.2.2.1.7.1", "1.3.6.1.2.1.2.2.1.7.2"]))
    cur("end")


def rows(c):
    g = "rows"

    def q(name, pairs, comm=RW, version=1):
        return c.send(g, name, s.community(version, comm, set_pdu(pairs)), wait=2)

    def see(name, row_oids):
        c.send(g, name, s.get(1, RO, rid(), row_oids), wait=2)

    def idx(label):
        return f"{len(label)}." + ".".join(str(b) for b in label.encode())

    def col(n, label):
        return f"{NSEXT}.{n}.{idx(label)}"

    def status(label):
        return col(21, label)

    def view(label):
        return [col(2, label), col(3, label), col(4, label), col(5, label), col(6, label), col(7, label),
                col(20, label), status(label)]

    see("go_before", view("go"))
    q("go_create_and_go", [(col(2, "go"), s.octets("/bin/true")), (status("go"), s.integer(4))])
    see("go_after", view("go"))
    q("go_create_and_go_again", [(col(2, "go"), s.octets("/bin/true")), (status("go"), s.integer(4))])
    q("go_create_and_wait_on_existing", [(status("go"), s.integer(5))])
    q("go_set_not_ready", [(status("go"), s.integer(3))])
    q("go_set_invalid_status", [(status("go"), s.integer(7))])
    q("go_set_invalid_status_0", [(status("go"), s.integer(0))])
    q("go_not_in_service", [(status("go"), s.integer(2))])
    see("go_after_nis", view("go"))
    q("go_activate", [(status("go"), s.integer(1))])
    q("go_change_args", [(col(3, "go"), s.octets("-n x"))])
    q("go_change_cache", [(col(5, "go"), s.integer(30))])
    q("go_wrong_type", [(col(2, "go"), s.integer(1))])
    q("go_wrong_type_status", [(status("go"), s.octets("1"))])
    q("go_bad_column", [(f"{NSEXT}.99.{idx('go')}", s.integer(1))])
    q("go_destroy", [(status("go"), s.integer(6))])
    see("go_destroyed", view("go"))
    q("go_destroy_again", [(status("go"), s.integer(6))])
    q("missing_active", [(status("none"), s.integer(1))])
    q("missing_not_in_service", [(status("none"), s.integer(2))])
    q("missing_column", [(col(2, "none"), s.octets("/bin/true"))])
    q("missing_column_args", [(col(3, "none"), s.octets("x"))])
    q("nocommand_create_and_go", [(status("nc"), s.integer(4))])
    see("nocommand_after_go", view("nc"))
    q("wait_create_and_wait", [(status("cw"), s.integer(5))])
    see("wait_after", view("cw"))
    q("wait_activate_incomplete", [(status("cw"), s.integer(1))])
    q("wait_not_in_service_incomplete", [(status("cw"), s.integer(2))])
    q("wait_set_command", [(col(2, "cw"), s.octets("/bin/true"))])
    see("wait_after_command", view("cw"))
    q("wait_activate", [(status("cw"), s.integer(1))])
    see("wait_after_activate", view("cw"))
    q("readonly_create", [(col(2, "ro"), s.octets("/bin/true")), (status("ro"), s.integer(4))], comm=RO)
    q("public_create", [(col(2, "ro"), s.octets("/bin/true")), (status("ro"), s.integer(4))], comm=PUBLIC)
    q("v1_create", [(col(2, "v1row"), s.octets("/bin/true")), (status("v1row"), s.integer(4))], version=0)
    q("two_statuses", [(status("two"), s.integer(5)), (status("two"), s.integer(6))])
    q("two_rows", [(col(2, "r1"), s.octets("/bin/true")), (status("r1"), s.integer(4)),
                   (col(2, "r2"), s.octets("/bin/true")), (status("r2"), s.integer(5))])
    see("two_rows_after", [status("r1"), status("r2")])
    c.send(g, "walk_table", s.bulk(RO, rid(), ["1.3.6.1.4.1.8072.1.3.2.2"], 0, 40), wait=3)
    q("cleanup", [(status(n), s.integer(6)) for n in ("cw", "v1row", "r1", "r2")])
    see("after_cleanup", [status("cw"), status("r1")])
    # A second RowStatus table: the VACM view tree families.
    fam = f"{VTF}.{{c}}.{idx('labview')}.9.1.3.6.1.2.1.999.0"
    fam = lambda c_: f"{VTF}.{c_}.{idx('labview')}.8.1.3.6.1.4.1.9999.99"
    q("vtf_create_and_go", [(fam(6), s.integer(4))])
    see("vtf_after", [fam(3), fam(4), fam(5), fam(6)])
    q("vtf_create_again", [(fam(6), s.integer(4))])
    q("vtf_destroy", [(fam(6), s.integer(6))])
    see("vtf_destroyed", [fam(6)])
    q("vtf_destroy_again", [(fam(6), s.integer(6))])
    other = lambda c_, l="other": f"{VTF}.{c_}.{idx(l)}.8.1.3.6.1.4.1.9999.98"
    q("vtf_active_missing", [(other(6), s.integer(1))])
    q("vtf_nis_missing", [(other(6), s.integer(2))])
    q("vtf_column_missing", [(other(4), s.integer(2))])
    q("vtf_not_ready_missing", [(other(6), s.integer(3))])
    q("vtf_invalid_status_missing", [(other(6), s.integer(7))])
    q("vtf_invalid_status_0", [(other(6), s.integer(0))])
    q("vtf_status_wrong_type", [(other(6), s.octets("1"))])
    q("vtf_create_and_wait", [(other(6), s.integer(5))])
    see("vtf_wait_after", [other(3), other(4), other(5), other(6)])
    q("vtf_wait_set_type", [(other(4), s.integer(2))])
    q("vtf_wait_set_mask", [(other(3), s.octets(bytes([0xfe])))])
    q("vtf_wait_bad_type", [(other(4), s.integer(3))])
    q("vtf_wait_type_wrong_type", [(other(4), s.octets("x"))])
    q("vtf_wait_bad_column", [(other(2), s.octets("x"))])
    q("vtf_wait_activate", [(other(6), s.integer(1))])
    see("vtf_active_after", [other(3), other(4), other(5), other(6)])
    q("vtf_active_nis", [(other(6), s.integer(2))])
    q("vtf_active_create_and_wait", [(other(6), s.integer(5))])
    q("vtf_storage_set", [(other(5), s.integer(2))])
    see("vtf_other_after", [other(3), other(4), other(5), other(6)])
    q("vtf_both_destroy", [(other(6), s.integer(6))])
    q("vtf_ro_create", [(other(6), s.integer(4))], comm=RO)
    q("vtf_v1_create", [(other(6, "v1row"), s.integer(4))], version=0)
    q("vtf_v1_create_again", [(other(6, "v1row"), s.integer(4))], version=0)
    q("vtf_v1_destroy", [(other(6, "v1row"), s.integer(6))], version=0)
    q("vtf_cols_and_create", [(other(4, "multi"), s.integer(2)), (other(6, "multi"), s.integer(4))])
    see("vtf_multi_after", [other(3, "multi"), other(4, "multi"), other(5, "multi"), other(6, "multi")])
    q("vtf_multi_destroy", [(other(6, "multi"), s.integer(6))])


def v3_malformed(c):
    """SNMPv3 messages that are wrong in one place each."""
    v = V3(c)
    g = "v3_malformed"
    get = s.pdu(s.GET, 77, [s.varbind(OID_NAME)])
    eid = v.engine_id

    def header(msg_id=77, size=65507, flags=b"\x04", model=3, extra=b""):
        return s.seq(s.integer(msg_id), s.integer(size), s.octets(flags), s.integer(model), extra)

    def usm(engine_id=None, user=b"noauthuser", boots=None, t=None, auth=b"", priv=b"", extra=b"",
            after=b"", priv_tag=s.OCTETS):
        fields = [s.octets(eid if engine_id is None else engine_id),
                  s.integer(v.boots if boots is None else boots),
                  s.integer(v.time() if t is None else t), s.octets(user), s.octets(auth),
                  s.octets(priv, priv_tag)]
        return s.octets(s.seq(*fields, extra) + after)

    def scoped(cei=None, name=b"", cei_tag=s.OCTETS, name_tag=s.OCTETS, extra=b""):
        return s.seq(s.octets(eid if cei is None else cei, cei_tag), s.octets(name, name_tag), get, extra)

    def send(name, u=None, d=None, h=None):
        msg = s.seq(s.integer(3), h or header(), u or usm(), scoped() if d is None else d)
        c.send(g, name, msg, wait=0.6)

    send("good")
    send("flags_empty", h=header(flags=b""))
    send("flags_two_octets", h=header(flags=b"\x04\x00"))
    send("header_fifth_element", h=header(extra=s.integer(0)))
    send("msg_id_negative", h=header(msg_id=-1))
    send("msg_max_size_483", h=header(size=483))
    send("msg_max_size_484", h=header(size=484))
    send("model_zero", h=header(model=0))
    send("model_negative", h=header(model=-1))
    send("octets_after_usm", u=usm(after=s.null()))
    send("usm_seventh_element", u=usm(extra=s.null()))
    send("boots_negative", u=usm(boots=-1))
    send("time_negative", u=usm(t=-1))
    send("boots_2_32", u=usm(boots=2**32))
    send("user_32", u=usm(user=b"u" * 32))
    send("user_33", u=usm(user=b"u" * 33))
    send("engine_id_33_context_33", u=usm(engine_id=b"\x80" * 33), d=scoped(cei=b"\x80" * 33))
    send("engine_id_33", u=usm(engine_id=b"\x80" * 33))
    send("engine_id_65", u=usm(engine_id=b"\x80" * 65))
    send("auth_params_48", u=usm(auth=b"\x01" * 48))
    send("auth_params_64", u=usm(auth=b"\x01" * 64))
    send("priv_params_17", u=usm(priv=b"\x01" * 17))
    send("priv_params_wrong_type", u=usm(priv_tag=s.INTEGER, priv=b"\x01"))
    send("context_engine_id_33", d=scoped(cei=b"\x80" * 33))
    send("context_engine_id_opaque", d=scoped(cei_tag=0x44))
    send("context_engine_id_integer", d=scoped(cei_tag=s.INTEGER))
    send("context_name_ipaddress", d=scoped(name_tag=0x40))
    send("context_name_257", d=scoped(name=b"c" * 257))
    send("scoped_extra_field", d=scoped(extra=s.null()))
    send("scoped_as_octet_string", d=s.octets(scoped()))
    send("unknown_user_unreadable_scoped", u=usm(user=b"nobody"), d=s.seq(b"\x01\x02\x03"))
    send("unknown_user_no_scoped", u=usm(user=b"nobody"), d=b"")
    send("unknown_engine_scoped_integer", u=usm(engine_id=b"\x80\x00\x00\x01"), d=s.integer(5))
    send("known_user_unreadable_scoped", d=s.seq(b"\x01\x02\x03"))
    send("priv_flag_plain_scoped", u=usm(user=b"shauser", auth=b"\x01" * 12, priv=b"\x01" * 8),
         h=header(flags=b"\x07"))
    send("short_salt_unknown_engine", u=usm(engine_id=b"\x80\x00\x00\x01", user=b"shauser",
                                             priv=b"\x01" * 7),
         d=s.octets(b"\x01" * 40), h=header(flags=b"\x07"))
    send("short_salt_not_reportable", u=usm(user=b"shauser", priv=b"\x01" * 7),
         d=s.octets(b"\x01" * 40), h=header(flags=b"\x03"))

    # Correctly authenticated messages with something too many.
    def authed(name, user, flags, extra=b"", after=b""):
        u = s.USERS[user]
        ak, pk = u.keys(eid)
        salt = os.urandom(8) if flags & 2 else b""
        now = v.time()
        plain = scoped()
        data = s.octets(s.aes_cfb(pk, v.boots, now, salt, plain, True)) if flags & 2 else plain
        blank = bytes(s.MAC_LEN[u.auth])
        params = usm(user=user.encode(), t=now, auth=blank, priv=salt, extra=extra, after=after)
        msg = s.seq(s.integer(3), header(flags=bytes([flags])), params, data)
        at = msg.index(s.octets(blank)) + 2
        mac = hmac.new(ak, msg, s.HASH[u.auth]).digest()[: len(blank)]
        c.send(g, name, msg[:at] + mac + msg[at + len(blank):], wait=0.6, user=user)

    authed("auth_good", "shauser", 5)
    authed("auth_usm_seventh_element", "shauser", 5, extra=s.null())
    authed("auth_octets_after_usm", "shauser", 5, after=s.null())
    authed("priv_good", "shauser", 7)
    authed("priv_usm_seventh_element", "shauser", 7, extra=s.null())


def damaged(c):
    """Scoped data that is wrong somewhere inside the PDU, context names holding NUL octets and
    variable bindings whose length is off: the key phase starts with these."""
    v = V3(c)
    g = "damaged"
    eid = v.engine_id
    name = s.varbind(OID_NAME)
    number = s.integer(4321)
    zero = s.integer(0)

    def body(rid_=number, es=zero, ei=zero, vbl=None):
        return rid_ + es + ei + (s.seq(name) if vbl is None else vbl)

    def scoped(context=b"", cei=None, pdu=None, name_tag=s.OCTETS):
        return s.seq(s.octets(eid if cei is None else cei), s.octets(context, name_tag),
                     s.tlv(s.GET, body()) if pdu is None else pdu)

    pdus = {
        "good": s.tlv(s.GET, body()),
        "status_type": s.tlv(s.GET, body(es=s.octets(b"x"))),
        "index_type": s.tlv(s.GET, body(ei=s.octets(b"x"))),
        "list_type": s.tlv(s.GET, body(vbl=s.integer(1))),
        "name_type": s.tlv(s.GET, body(vbl=s.seq(s.seq(s.integer(1), s.null())))),
        "id_type": s.tlv(s.GET, body(rid_=s.octets(b"x"))),
        "no_fields": s.tlv(s.GET, b""),
        "cut": s.tlv(s.GET, body())[:-3],
        "none": b"",
        "tag_octets": s.octets(b"x"),
        "tag_sequence": s.tlv(0x30, body()),
        "tag_a9": s.tlv(0xA9, body()),
        "tag_response": s.tlv(s.RESPONSE, body()),
        "tag_response_status_type": s.tlv(s.RESPONSE, body(es=s.octets(b"x"))),
    }
    who = {"engine": dict(user=b"", engine=b"\x80\x00\x00\x01"),
           "user": dict(user=b"nobody", engine=eid), "known": dict(user=b"noauthuser", engine=eid)}

    def send(label, user, engine, data, flags=b"\x04"):
        usm = s.octets(s.seq(s.octets(engine), s.integer(v.boots), s.integer(v.time()),
                             s.octets(user), s.octets(b""), s.octets(b"")))
        header = s.seq(s.integer(77), s.integer(65507), s.octets(flags), s.integer(3))
        c.send(g, label, s.seq(s.integer(3), header, usm, data), wait=0.6)

    for key, party in who.items():
        for label, pdu in pdus.items():
            send(f"{key}_{label}", party["user"], party["engine"], scoped(pdu=pdu))
        send(f"{key}_context_name_type", party["user"], party["engine"], scoped(name_tag=s.INTEGER))
        send(f"{key}_context_engine_type", party["user"], party["engine"],
             s.seq(s.integer(1), s.octets(b""), pdus["good"]))
    for label, context in (("nul", b"\x00"), ("nul_a", b"\x00a"), ("two_nuls", b"\x00\x00"), ("a_nul", b"a\x00")):
        send(f"context_{label}", b"noauthuser", eid, scoped(context=context))

    # Community requests whose first binding claims another length than its content has.
    for label, delta in (("longer", 1), ("much_longer", 2), ("shorter", -1)):
        for count in (1, 2):
            binding = bytearray(s.varbind(OID_NAME))
            binding[1] += delta
            pdu = s.tlv(s.GET, s.integer(rid()) + zero + zero
                        + s.seq(bytes(binding), *[s.varbind(OID_NAME)] * (count - 1)))
            c.send(g, f"binding_{label}_{count}", s.community(1, RO, pdu), wait=0.6)


def value_types(c):
    """A get whose (ignored) value is of each type and length the decoder has to judge."""
    g = "value_types"

    def q(name, value):
        pdu = s.pdu(s.GET, rid(), [s.varbind(OID_NAME, value)])
        c.send(g, name, s.community(1, RO, pdu), wait=0.6)

    for n in (0, 1, 8, 9):
        q(f"integer_{n}", s.tlv(s.INTEGER, b"\x01" * n))
    for tag, label in ((0x41, "counter32"), (0x42, "gauge32"), (0x43, "timeticks"), (0x46, "counter64"),
                       (0x47, "uinteger32")):
        for n in (0, 5, 8):
            q(f"{label}_{n}", s.tlv(tag, b"\x01" * n))
        q(f"{label}_9_leading_zero", s.tlv(tag, b"\x00" + b"\x01" * 8))
        q(f"{label}_9", s.tlv(tag, b"\x01" * 9))
        q(f"{label}_10", s.tlv(tag, b"\x00" * 2 + b"\x01" * 8))
    q("bit_string_empty", s.tlv(0x03, b""))
    q("bit_string", s.tlv(0x03, b"\x00\x80"))
    q("opaque", s.tlv(0x44, b"\x01\x02"))
    q("nsap", s.tlv(0x45, b"\x01\x02"))
    for n in (0, 3, 4, 5):
        q(f"ip_address_{n}", s.tlv(0x40, b"\x01" * n))
    for tag in (0x05, 0x80, 0x81, 0x82):
        q(f"tag_{tag:02x}_with_content", s.tlv(tag, b"\x01"))
    q("oid_empty", s.tlv(s.OID, b""))
    q("float_4", s.tlv(0x78, b"\x3f\x80\x00\x00"))
    q("float_3", s.tlv(0x78, b"\x3f\x80\x00"))
    q("double_8", s.tlv(0x79, b"\x3f\xf0" + bytes(6)))
    for tag in (0x01, 0x07, 0x09, 0x0A, 0x13, 0x16, 0x20, 0x24, 0x48, 0x49, 0x4F, 0x60, 0x83, 0xA0):
        q(f"tag_{tag:02x}", s.tlv(tag, b"\x01\x02\x03\x04"))


COUNTERS = ([f"1.3.6.1.2.1.11.{i}.0" for i in (1, 2, 3, 4, 5, 6, 13, 14, 15, 16, 17, 18, 19, 20, 21,
                                               22, 24, 28, 29, 31, 32)]
            + ["1.3.6.1.6.3.11.2.1.1.0", "1.3.6.1.6.3.11.2.1.2.0", "1.3.6.1.6.3.11.2.1.3.0",
               "1.3.6.1.6.3.12.1.4.0", "1.3.6.1.6.3.12.1.5.0"]
            + [f"{USMSTATS}.{i}.0" for i in range(1, 7)])


def counters(c):
    """The statistics counters before and after one message of each kind."""
    v = V3(c)
    g = "counters"
    name = s.pdu(s.GET, 88, [s.varbind(OID_NAME)])

    def read(label):
        c.send(g, label, s.get(1, RO, rid(), COUNTERS), wait=2)

    def act(label, message, **extra):
        c.send(g, f"do_{label}", message, wait=0.6, **extra)
        read(f"after_{label}")

    def v3(label, user, flags, pdu_bytes, **kw):
        act(label, v.build(user, flags, pdu_bytes, **kw), user=user)

    def pdu(tag, vbs, a=0, b=0):
        return s.tlv(tag, s.integer(rid()) + s.integer(a) + s.integer(b) + s.seq(*vbs))

    def community(label, p, comm=RO, version=1):
        act(label, s.community(version, comm, p))

    read("start")
    community("get", get_pdu([OID_NAME, OID_CONTACT, OID_LOCATION]))
    community("getnext", get_pdu(["1.3.6.1.2.1.1"], tag=s.GETNEXT))
    community("bulk", bulk_pdu(["1.3.6.1.2.1.1"], 0, 10))
    community("bulk_past_end", bulk_pdu(["1.3.6.1.6.3.16.1.5.2.1.6"], 0, 100))
    community("get_missing", get_pdu(["1.3.6.1.4.1.99999.1.0"]))
    community("v1_get_missing", get_pdu(["1.3.6.1.4.1.99999.1.0"]), version=0)
    community("v1_getnext_end", get_pdu(["2.0"], tag=s.GETNEXT), version=0)
    community("set_ok", set_pdu([(OID_NAME, s.octets("nwt-mon01"))]), comm=RW)
    community("set_two", set_pdu([(OID_NAME, s.octets("nwt-mon01"))] * 2), comm=RW)
    community("set_read_only", set_pdu([(OID_NAME, s.octets("x"))]))
    community("set_public", set_pdu([(OID_NAME, s.octets("x"))]), comm=PUBLIC)
    community("set_wrong_type", set_pdu([(OID_NAME, s.integer(1))]), comm=RW)
    community("set_not_writable", set_pdu([(OID_SYSDESCR, s.octets("x"))]), comm=RW)
    community("set_gen_err", set_pdu([("1.3.6.1.2.1.2.2.1.7.1", s.integer(1))]), comm=RW)
    community("v1_set_wrong_type", set_pdu([(OID_NAME, s.integer(1))]), comm=RW, version=0)
    community("v1_set_not_writable", set_pdu([(OID_SYSDESCR, s.octets("x"))]), comm=RW, version=0)
    community("too_big", get_pdu([OID_SYSDESCR] * 800))
    community("bad_community", name, comm="wrong")
    community("bad_version", name, version=7)
    act("garbage", b"\x30\x03\x02\x01")
    act("unknown_pdu", s.community(1, RO, s.tlv(0xA9, s.integer(1) + s.integer(0) + s.integer(0) + s.seq())))
    trap = pdu(s.TRAPV2, [s.varbind(OID_UPTIME, s.unsigned(s.TIMETICKS, 1))])
    community("trap", trap, comm="public")
    community("trap_wrong_community", trap, comm="wrong")
    community("inform", pdu(s.INFORM, [s.varbind(OID_UPTIME, s.unsigned(s.TIMETICKS, 1))]), comm="wrong")
    community("response_pdu", pdu(s.RESPONSE, []))
    community("report_pdu", pdu(s.REPORT, []))
    community("response_wrong_community", pdu(s.RESPONSE, []), comm="wrong")
    community("bulk_in_v1", bulk_pdu(["1.3.6.1.2.1.1"], 0, 10), version=0)

    v3("v3_get", "shauser", 5, name)
    v3("v3_bulk", "shauser", 5, bulk_pdu(["1.3.6.1.2.1.1"], 0, 5))
    v3("v3_discovery", "", 4, s.pdu(s.GET, 1, []), engine_id=b"")
    v3("v3_unknown_user", "nobody", 4, name)
    v3("v3_unknown_user_silent", "nobody", 0, name)
    v3("v3_wrong_digest", "shauser", 5, name, auth_override=b"\x01" * 12)
    v3("v3_unsupported_level", "noauthuser", 5, name, auth=("sha", bytes(20)))
    v3("v3_not_in_time", "shauser", 5, name, boots=v.boots + 7)
    v3("v3_decryption_error", "shauser", 7, name, priv_override=b"\x01" * 4)
    v3("v3_unknown_context", "shauser", 5, name, context_name=b"nope")
    v3("v3_unknown_context_engine", "shauser", 5, name, context_engine_id=b"\x80\x00\x00\x01\x02")
    v3("v3_access_denied", "rwuser", 5, name)
    v3("v3_msg_id_negative", "noauthuser", 4, name, msg_id=-5)
    v3("v3_msg_max_size_483", "noauthuser", 4, name, max_size=483)
    v3("v3_unknown_model", "noauthuser", 4, name, model=9)
    v3("v3_priv_without_auth", "noauthuser", 6, name)
    v3("v3_set", "rwuser", 7, set_pdu([(OID_NAME, s.octets("nwt-mon01"))]))
    v3("v3_set_refused", "shauser", 5, set_pdu([(OID_NAME, s.octets("x"))]))
    v3("v3_trap", "shauser", 1, s.pdu(s.TRAPV2, rid(), [s.varbind(OID_UPTIME, s.unsigned(s.TIMETICKS, 1))]))
    v3("v3_response_pdu", "shauser", 5, s.pdu(s.RESPONSE, rid(), []))


def discover(c, walk_pairs):
    """Which names are registered objects: GET of the children of every prefix of the walked
    instances and of every registration the module table lists, to tell noSuchInstance
    (a registered object) from noSuchObject."""
    names = [tuple(int(x) for x in n.split(".")) for n, _ in walk_pairs]
    parents = set()
    for n in names:
        for length in range(7, min(len(n), 12)):
            parents.add(n[:length])
    modules = (1, 3, 6, 1, 4, 1, 8072, 1, 2, 1, 1, 4, 0)
    roots = set()
    for n in names:
        if n[:len(modules)] == modules:
            count = n[len(modules)]
            roots.add(tuple(n[len(modules) + 1:len(modules) + 1 + count]))
    for r in roots:
        parents.update([r, r + (1,)])
    probes = set(roots)
    for p in sorted(parents):
        seen = {n[len(p)] for n in names if len(n) > len(p) and n[:len(p)] == p}
        for k in sorted(set(range(0, 24)) | {x for x in seen if x < 64}):
            probes.add(p + (k,))
    probes = sorted(probes)
    print(f"discover: {len(probes)} names")
    for i in range(0, len(probes), 40):
        oids = [".".join(map(str, o)) for o in probes[i:i + 40]]
        c.send("discover", f"batch_{i // 40:04d}", s.get(1, RO, rid(), oids), wait=3, quiet=0.02)


def malformed(c):
    g = "malformed"
    good = s.get(1, RO, 77, [OID_NAME])
    vb = s.varbind(OID_NAME)
    body = lambda **kw: s.community(1, RO, s.pdu(s.GET, 77, [vb]), **kw)
    cases = {
        "empty": b"",
        "one_byte": b"\x30",
        "two_bytes": b"\x30\x00",
        "zeros": bytes(64),
        "random": bytes(random.Random(7).randrange(256) for _ in range(64)),
        "text": b"GET / HTTP/1.1\r\n\r\n",
        "truncated": good[:-4],
        "outer_short": good[:1] + bytes([good[1] - 4]) + good[2:],
        "outer_long": good[:1] + bytes([good[1] + 4]) + good[2:],
        "trailing_garbage": good + b"\xde\xad\xbe\xef",
        "trailing_zero": good + b"\x00",
        "outer_set": b"\x31" + good[1:],
        "version_string": s.seq(s.octets("1"), s.octets(RO), s.pdu(s.GET, 77, [vb])),
        "community_integer": s.seq(s.integer(1), s.integer(5), s.pdu(s.GET, 77, [vb])),
        "no_pdu": s.seq(s.integer(1), s.octets(RO)),
        "pdu_unknown_tag": s.community(1, RO, s.tlv(0xAF, s.integer(77) + s.integer(0) + s.integer(0) + s.seq(vb))),
        "pdu_universal_tag": s.community(1, RO, s.tlv(0x30, s.integer(77) + s.integer(0) + s.integer(0) + s.seq(vb))),
        "varbindlist_not_sequence": s.community(1, RO, s.tlv(s.GET, s.integer(77) + s.integer(0) + s.integer(0) + s.octets(b"x"))),
        "varbind_not_sequence": s.community(1, RO, s.pdu(s.GET, 77, [s.octets(b"x")])),
        "varbind_extra_element": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.oid(OID_NAME), s.null(), s.null())])),
        "varbind_missing_value": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.oid(OID_NAME))])),
        "name_not_oid": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.octets("x"), s.null())])),
        "rid_string": s.community(1, RO, s.tlv(s.GET, s.octets("x") + s.integer(0) + s.integer(0) + s.seq(vb))),
        "rid_zero_length": s.community(1, RO, s.pdu(s.GET, 0, [vb], rid_raw=b"\x02\x00")),
        "rid_nine_octets": s.community(1, RO, s.pdu(s.GET, 0, [vb], rid_raw=s.tlv(2, bytes([1]) + bytes(8)))),
        "rid_five_octets": s.community(1, RO, s.pdu(s.GET, 0, [vb], rid_raw=s.tlv(2, bytes([1, 0, 0, 0, 0])))),
        "null_with_content": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.oid(OID_NAME), b"\x05\x01\x00")])),
        "indefinite_outer": b"\x30\x80" + good[2:] + b"\x00\x00",
        "length_five_octets": b"\x30\x85\x00\x00\x00\x00" + bytes([good[1]]) + good[2:],
        "length_reserved": b"\x30\xff" + good[2:],
        "oid_nonminimal_subid": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.tlv(6, bytes([0x2B, 0x80, 6, 1, 2, 1, 1, 5, 0])), s.null())])),
        "oid_empty": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(b"\x06\x00", s.null())])),
        "oid_unterminated": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.tlv(6, bytes([0x2B, 6, 1, 0x86])), s.null())])),
        "oid_huge_subid": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.tlv(6, bytes([0x2B, 6, 1, 0x90, 0x80, 0x80, 0x80, 0x00])), s.null())])),
        "oid_max32_subid": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.tlv(6, bytes([0x2B, 6, 1, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F])), s.null())])),
        "oid_129_arcs": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.oid([1, 3] + [1] * 127), s.null())])),
        "community_long_form": s.seq(s.integer(1), b"\x04\x81\x07monitor", s.pdu(s.GET, 77, [vb])),
        "inner_trailing": s.seq(s.integer(1), s.octets(RO), s.pdu(s.GET, 77, [vb]), s.null()),
        "pdu_inner_trailing": s.community(1, RO, s.tlv(s.GET, s.integer(77) + s.integer(0) + s.integer(0) + s.seq(vb) + s.null())),
        "bad_value_type": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.oid(OID_NAME), s.tlv(0x09, b""))])),
        "high_tag_number": s.community(1, RO, s.pdu(s.GET, 77, [s.seq(s.oid(OID_NAME), b"\x1f\x81\x00\x00")])),
    }
    for name, req in cases.items():
        stats(c, g, f"{name}__before")
        c.send(g, name, req, wait=0.6)
        stats(c, g, f"{name}__after")
    c.send(g, "alive", s.get(1, RO, rid(), [OID_NAME]))


def v3_probes(c):
    g = "v3"
    v = V3(c)
    eid = v.engine_id

    def q(name, user, flags, pdu_bytes, **kw):
        return v.ask(g, name, user, flags, pdu_bytes, **kw)

    name_pdu = lambda: get_pdu([OID_NAME])
    # Discovery variants.
    c.send(g, "discovery_not_reportable", s.v3_message(v.next_id(), 0, b"", 0, 0, b"", get_pdu([])))
    c.send(g, "discovery_with_oid", s.v3_message(v.next_id(), 4, b"", 0, 0, b"", name_pdu()))
    c.send(g, "discovery_with_user", s.v3_message(v.next_id(), 4, b"", 0, 0, b"shauser", get_pdu([])))
    c.send(g, "discovery_wrong_engine", s.v3_message(v.next_id(), 4, b"\x80\x00\x1f\x88\x80nope", 0, 0, b"", get_pdu([])))
    q("good_noauth", "noauthuser", 4, name_pdu())
    q("good_auth_sha", "shauser", 5, name_pdu())
    q("good_priv_sha_aes", "shauser", 7, name_pdu())
    q("good_priv_sha256_aes256", "sha256user", 7, name_pdu())
    q("good_priv_rw", "rwuser", 7, name_pdu())
    q("getnext_priv", "shauser", 7, get_pdu(["1.3.6.1.2.1.1"], tag=s.GETNEXT))
    q("bulk_priv", "shauser", 7, bulk_pdu(["1.3.6.1.2.1.1"], 0, 4))
    q("get_missing_priv", "shauser", 7, get_pdu(["1.3.6.1.2.1.1.99.0", "1.3.6.1.2.1.1.1.9"]))
    q("get_snmpengine", "shauser", 5, get_pdu([f"1.3.6.1.6.3.10.2.1.{i}.0" for i in (1, 2, 3, 4)]))
    q("good_not_reportable", "shauser", 1, name_pdu())
    q("empty_context_engine", "shauser", 5, name_pdu(), context_engine_id=b"")
    q("other_context_engine", "shauser", 5, name_pdu(), context_engine_id=b"\x80\x00\x00\x00\x01other")
    q("other_context_name", "shauser", 5, name_pdu(), context_name=b"nocontext")
    q("other_context_priv", "shauser", 7, name_pdu(), context_name=b"nocontext")
    q("other_context_noauth", "noauthuser", 4, name_pdu(), context_name=b"nocontext")
    q("other_context_not_reportable", "shauser", 1, name_pdu(), context_name=b"nocontext")

    # Reports: unknown user.
    for flags, fn in ((4, "noauth"), (5, "auth"), (7, "priv")):
        u = s.User("nobody", "sha", "xxxxxxxx", "aes128", "yyyyyyyy")
        s.USERS["nobody"] = u
        q(f"unknown_user_{fn}", "nobody", flags, name_pdu())
    q("unknown_user_noreport", "nobody", 1, name_pdu())
    # Unknown engine id.
    for flags, fn in ((4, "noauth"), (5, "auth"), (7, "priv")):
        q(f"unknown_engine_{fn}", "shauser", flags, name_pdu(), engine_id=b"\x80\x00\x1f\x88\x80wrong123")
    q("unknown_engine_short", "shauser", 5, name_pdu(), engine_id=b"\x80\x00")
    # Wrong digest.
    bad = s.User("shauser", "sha", "not-the-password", "aes128", "Northwind-priv-2026")
    for flags, fn in ((5, "auth"), (7, "priv")):
        s.USERS["shauser_bad"] = bad
        ak, pk = bad.keys(eid)
        q(f"wrong_digest_{fn}", "shauser", flags, name_pdu(), auth=("sha", ak))
    q("wrong_digest_noreport", "shauser", 1, name_pdu(), auth=("sha", bad.keys(eid)[0]))
    q("wrong_digest_short", "shauser", 5, name_pdu(), auth_override=bytes(8))
    q("wrong_digest_empty", "shauser", 5, name_pdu(), auth_override=b"")
    q("wrong_digest_sha256", "sha256user", 5, name_pdu(), auth_override=bytes(24))
    q("wrong_digest_unknown_context", "shauser", 5, name_pdu(), auth=("sha", bad.keys(eid)[0]), context_name=b"nocontext")
    # Not in time window.
    q("time_low", "shauser", 5, name_pdu(), t=max(v.time() - 1000, 0))
    q("time_high", "shauser", 5, name_pdu(), t=v.time() + 1000)
    q("time_priv", "shauser", 7, name_pdu(), t=v.time() + 1000)
    q("boots_wrong", "shauser", 5, name_pdu(), boots=v.boots + 1)
    q("boots_zero", "shauser", 5, name_pdu(), boots=0, t=0)
    q("boots_wrong_priv", "sha256user", 7, name_pdu(), boots=v.boots + 7)
    q("time_noreport", "shauser", 1, name_pdu(), t=v.time() + 1000)
    q("time_edge_149", "shauser", 5, name_pdu(), t=max(v.time() - 149, 0))
    q("time_edge_151", "shauser", 5, name_pdu(), t=v.time() + 151)
    while v.time() < 220:
        time.sleep(5)
    for delta in (-160, -155, -152, -151, -150, -148, 148, 150, 151, 152, 155, 160):
        q(f"time_delta_{delta}", "shauser", 5, name_pdu(), t=v.time() + delta)
    q("time_wrong_digest_and_time", "shauser", 5, name_pdu(), auth=("sha", bad.keys(eid)[0]), t=v.time() + 1000)
    q("noauth_time_garbage", "noauthuser", 4, name_pdu(), boots=99, t=99999)
    # Unsupported security level.
    q("level_noauthuser_auth", "noauthuser", 5, name_pdu(), auth=("sha", bytes(20)))
    q("level_noauthuser_priv", "noauthuser", 7, name_pdu(), auth=("sha", bytes(20)), priv=("aes128", bytes(16)))
    q("level_noauthuser_noreport", "noauthuser", 1, name_pdu(), auth=("sha", bytes(20)))
    # Below the level the access rule asks.
    q("below_level_sha256_auth", "sha256user", 5, name_pdu())
    q("below_level_sha256_noauth", "sha256user", 4, name_pdu())
    q("below_level_shauser_noauth", "shauser", 4, name_pdu())
    q("below_level_rw_auth", "rwuser", 5, name_pdu())
    q("below_level_bulk", "sha256user", 5, bulk_pdu(["1.3.6.1"], 0, 3))
    q("below_level_bulk_nonrep", "sha256user", 5, bulk_pdu(["1.3.6.1", "1.3.6.2"], 1, 7))
    q("below_level_bulk_large", "sha256user", 5, bulk_pdu(["1.3.6.1"], 0, 200), max_size=484)
    q("below_level_two_get", "sha256user", 5, get_pdu([OID_NAME, OID_UPTIME]))
    q("below_level_next", "sha256user", 5, get_pdu(["1.3.6.1"], tag=s.GETNEXT))
    q("below_level_set", "rwuser", 5, set_pdu([(OID_NAME, s.octets("x"))]))
    # Decryption errors.
    q("decrypt_short_salt", "shauser", 7, name_pdu(), priv_override=bytes(7))
    q("decrypt_no_salt", "shauser", 7, name_pdu(), priv_override=b"")
    q("decrypt_garbage", "shauser", 7, name_pdu(), encrypted_override=bytes(range(40)))
    q("decrypt_empty", "shauser", 7, name_pdu(), encrypted_override=b"")
    bad_priv = s.priv_key("sha", "aes128", "wrong-privacy-pw", eid)
    q("decrypt_wrong_key", "shauser", 7, name_pdu(), priv=("aes128", bad_priv))
    q("decrypt_plaintext_with_priv_flag", "shauser", 7, name_pdu(), priv=None)
    q("decrypt_noreport", "shauser", 3, name_pdu(), priv=("aes128", bad_priv))
    # Encrypted requests (their PDU cannot be read) without the reportable flag.
    q("unknown_user_priv_noreport", "nobody", 3, name_pdu())
    q("unknown_engine_priv_noreport", "shauser", 3, name_pdu(), engine_id=b"\x80\x00\x1f\x88\x80wrong123")
    q("wrong_digest_priv_noreport", "shauser", 3, name_pdu(), auth=("sha", bad.keys(eid)[0]))
    q("time_priv_noreport", "shauser", 3, name_pdu(), t=v.time() + 1000)
    q("level_noauthuser_priv_noreport", "noauthuser", 3, name_pdu(), auth=("sha", bytes(20)), priv=("aes128", bytes(16)))
    # Header oddities.
    q("flags_priv_without_auth", "shauser", 6, name_pdu(), auth=None)
    q("flags_reserved_bits", "shauser", 0xF4 | 1, name_pdu())
    q("security_model_1", "shauser", 5, name_pdu(), model=1)
    q("security_model_4", "shauser", 5, name_pdu(), model=4)
    q("max_size_484", "shauser", 5, get_pdu([OID_SYSDESCR] * 12), max_size=484)
    # A response larger than msgMaxSize.
    soft = "1.3.6.1.2.1.25.6.3.1.2"
    q("max_size_1000_bulk", "shauser", 5, bulk_pdu([soft], 0, 50), max_size=1000)
    q("max_size_600_bulk", "shauser", 5, bulk_pdu([soft], 0, 50), max_size=600)
    q("max_size_1000_bulk_two", "shauser", 5, bulk_pdu([soft, "1.3.6.1.2.1.1"], 0, 50), max_size=1000)
    q("max_size_1000_bulk_nonrep", "shauser", 5, bulk_pdu([OID_NAME, soft], 1, 50), max_size=1000)
    q("max_size_1000_bulk_priv", "shauser", 7, bulk_pdu([soft], 0, 50), max_size=1000)
    q("max_size_484_bulk_fits", "shauser", 5, bulk_pdu([soft], 0, 5), max_size=484)
    q("max_size_484_get_big", "shauser", 5, get_pdu([OID_SYSDESCR] * 30), max_size=484)
    q("max_size_100", "shauser", 5, name_pdu(), max_size=100)
    q("max_size_483", "shauser", 5, name_pdu(), max_size=483)
    q("max_size_negative", "shauser", 5, name_pdu(), max_size=-1)
    q("msg_id_zero", "shauser", 5, name_pdu(), msg_id=0)
    q("msg_id_max", "shauser", 5, name_pdu(), msg_id=0x7FFFFFFF)
    q("msg_id_negative", "shauser", 5, name_pdu(), msg_id=-5)
    # PDU classes a report must never answer (RFC 3412 7.2).
    for tag, tn in ((s.RESPONSE, "response"), (s.REPORT, "report"), (s.TRAPV2, "trap"), (s.INFORM, "inform"), (s.SET, "set")):
        q(f"class_{tn}_unknown_engine", "shauser", 4, get_pdu([OID_UPTIME], tag=tag), engine_id=b"\x80\x00\x1f\x88\x80wrong123")
        q(f"class_{tn}_unknown_user", "nobody", 4, get_pdu([OID_UPTIME], tag=tag))
        q(f"class_{tn}_good", "shauser", 5, get_pdu([OID_UPTIME], tag=tag))
    # Set through v3.
    q("v3_set_readonly", "shauser", 5, set_pdu([(OID_NAME, s.octets("x"))]))
    q("v3_set_noauthuser", "noauthuser", 4, set_pdu([(OID_NAME, s.octets("x"))]))
    q("v3_set_rw_priv", "rwuser", 7, set_pdu([(OID_NAME, s.octets("set-v3"))]))
    q("v3_set_rw_restore", "rwuser", 7, set_pdu([(OID_NAME, s.octets("nwt-mon01"))]))
    q("v3_set_rw_notwritable", "rwuser", 7, set_pdu([(OID_CONTACT, s.octets("x"))]))
    stats(c, g, "stats_after")


def relay_tools(c, target, outdir):
    """Runs the net-snmp tools through a recording relay: their own bytes, both ways."""
    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay.bind(("127.0.0.1", 16100))
    stop = threading.Event()
    current = {"name": None}

    def pump():
        up = {}
        while not stop.is_set():
            r, _, _ = select.select([relay] + list(up.values()), [], [], 0.2)
            for sock in r:
                if sock is relay:
                    data, addr = relay.recvfrom(65535)
                    if addr not in up:
                        up[addr] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        up[addr].connect((target, PORT))
                    up[addr].send(data)
                    note({"group": "tools", "name": current["name"], "transport": "udp", "t": round(time.time(), 3),
                          "dir": "c2s", "data": data.hex()})
                else:
                    data = sock.recv(65535)
                    addr = next(a for a, v in up.items() if v is sock)
                    relay.sendto(data, addr)
                    note({"group": "tools", "name": current["name"], "transport": "udp", "t": round(time.time(), 3),
                          "dir": "s2c", "data": data.hex()})

    th = threading.Thread(target=pump, daemon=True)
    th.start()
    v3 = lambda user, level, *extra: ["-v3", "-u", user, "-l", level, *extra]
    a1 = ["-a", "SHA", "-A", "Northwind-auth-2026", "-x", "AES", "-X", "Northwind-priv-2026"]
    a2 = ["-a", "SHA-256", "-A", "Northwind-auth-256", "-x", "AES-256", "-X", "Northwind-priv-256"]
    addr = "127.0.0.1:16100"
    runs = {
        "snmpget_v1": ["snmpget", "-v1", "-c", "public", addr, OID_SYSDESCR, OID_UPTIME],
        "snmpget_v2c": ["snmpget", "-v2c", "-c", "public", addr, OID_SYSDESCR, OID_UPTIME],
        "snmpwalk_v2c_system": ["snmpwalk", "-v2c", "-c", "public", addr, "1.3.6.1.2.1.1"],
        "snmpbulkwalk_v2c_interfaces": ["snmpbulkwalk", "-v2c", "-c", "monitor", addr, "1.3.6.1.2.1.2"],
        "snmpget_v3_noauth": ["snmpget", *v3("noauthuser", "noAuthNoPriv"), addr, OID_NAME],
        "snmpget_v3_sha_aes": ["snmpget", *v3("shauser", "authPriv", *a1), addr, OID_NAME, OID_LOCATION],
        "snmpget_v3_sha_auth": ["snmpget", *v3("shauser", "authNoPriv", *a1[:4]), addr, OID_NAME],
        "snmpget_v3_sha256_aes256": ["snmpget", *v3("sha256user", "authPriv", *a2), addr, OID_NAME],
        "snmpwalk_v3_system": ["snmpwalk", *v3("shauser", "authPriv", *a1), addr, "1.3.6.1.2.1.1"],
        "snmpbulkwalk_v3_if": ["snmpbulkwalk", *v3("sha256user", "authPriv", *a2), addr, "1.3.6.1.2.1.2"],
        "snmpget_v3_wrong_password": ["snmpget", *v3("shauser", "authNoPriv", "-a", "SHA", "-A", "wrong-password"), addr, OID_NAME],
        "snmpget_v3_unknown_user": ["snmpget", *v3("ghost", "authNoPriv", "-a", "SHA", "-A", "wrong-password"), addr, OID_NAME],
        "snmpget_v3_unknown_context": ["snmpget", *v3("shauser", "authNoPriv", *a1[:4]), "-n", "nocontext", addr, OID_NAME],
        "snmpget_v3_below_level": ["snmpget", *v3("sha256user", "authNoPriv", *a2[:4]), addr, OID_NAME],
        "snmpset_v2c_readonly": ["snmpset", "-v2c", "-c", "public", addr, OID_NAME, "s", "x"],
        "snmpset_v2c_notwritable": ["snmpset", "-v2c", "-c", "private", addr, OID_CONTACT, "s", "x"],
    }
    outputs = {}
    env = dict(os.environ, MIBS="", SNMP_PERSISTENT_DIR="/tmp/snmp-persist")
    for name, argv in runs.items():
        current["name"] = name
        p = subprocess.run([argv[0], "-On", "-r", "0", "-t", "2", "-m", "", *argv[1:]],
                           capture_output=True, text=True, env=env, timeout=60)
        time.sleep(0.3)
        outputs[name] = {"argv": argv, "status": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
        print(f"tools/{name}: {p.returncode} {(p.stdout or p.stderr)[:120]!r}")
    stop.set()
    th.join()
    relay.close()
    with open(os.path.join(outdir, "tool_outputs.json"), "w") as f:
        json.dump(outputs, f, indent=1)


def tcp_session(target, name, steps, idle_probe=None):
    """A scripted TCP conversation: ("send", bytes), ("recv", seconds), ("sleep", s),
    ("half_close",). Records what arrives and how the server ends."""
    events = []
    started = time.time()
    sock = socket.create_connection((target, PORT), timeout=3)
    t0 = time.monotonic()

    def stamp():
        return round(time.monotonic() - t0, 3)

    def recv(seconds):
        end = time.monotonic() + seconds
        buf = b""
        while True:
            left = end - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                d = sock.recv(65535)
            except socket.timeout:
                break
            except ConnectionResetError:
                events.append({"at": stamp(), "close": "reset"})
                return False
            if not d:
                if buf:
                    events.append({"at": stamp(), "recv": buf.hex()})
                events.append({"at": stamp(), "close": "fin"})
                return False
            buf += d
        if buf:
            events.append({"at": stamp(), "recv": buf.hex()})
        return True

    alive = True
    for step in steps:
        if not alive:
            break
        try:
            if step[0] == "send":
                sock.sendall(step[1])
                events.append({"at": stamp(), "send": step[1].hex()})
            elif step[0] == "recv":
                alive = recv(step[1])
            elif step[0] == "sleep":
                time.sleep(step[1])
                events.append({"at": stamp(), "sleep": step[1]})
            elif step[0] == "half_close":
                sock.shutdown(socket.SHUT_WR)
                events.append({"at": stamp(), "half_close": True})
        except (BrokenPipeError, ConnectionResetError) as e:
            events.append({"at": stamp(), "close": f"send failed: {type(e).__name__}"})
            alive = False
    sock.close()
    # The time the conversation began: what the replay's clock starts from.
    note({"group": "tcp", "name": name, "transport": "tcp", "t": round(started, 3), "events": events})
    summary = []
    for e in events:
        if "recv" in e:
            summary.append(f"recv@{e['at']} {len(e['recv']) // 2}B")
        if "close" in e:
            summary.append(f"close@{e['at']} {e['close']}")
    print(f"tcp/{name}: {summary}")


def tcp_probes(target):
    a = s.get(1, RO, 5001, [OID_NAME])
    b = s.get(1, RO, 5002, [OID_SERVICES])
    v1 = s.get(0, "public", 5003, [OID_NAME])
    tcp_session(target, "one", [("send", a), ("recv", 1)])
    tcp_session(target, "two_in_one_write", [("send", a + b), ("recv", 1)])
    tcp_session(target, "two_writes", [("send", a), ("recv", 1), ("send", b), ("recv", 1)])
    tcp_session(target, "split_header", [("send", a[:1]), ("sleep", 0.3), ("send", a[1:2]), ("sleep", 0.3), ("send", a[2:]), ("recv", 1)])
    tcp_session(target, "split_body", [("send", a[:10]), ("sleep", 1.0), ("send", a[10:]), ("recv", 1)])
    tcp_session(target, "v1_then_v2c", [("send", v1 + a), ("recv", 1)])
    tcp_session(target, "wrong_community_then_good", [("send", s.get(1, "wrong", 1, [OID_NAME]) + a), ("recv", 1.5)])
    tcp_session(target, "malformed_then_good", [("send", s.seq(s.integer(1), s.integer(5)) + a), ("recv", 1.5)])
    tcp_session(target, "garbage_text", [("send", b"GET / HTTP/1.1\r\n\r\n"), ("recv", 3)])
    tcp_session(target, "garbage_zero", [("send", bytes(16)), ("recv", 3)])
    tcp_session(target, "huge_length", [("send", b"\x30\x84\x7f\xff\xff\xff"), ("recv", 3), ("send", a), ("recv", 1)])
    tcp_session(target, "length_64k", [("send", b"\x30\x83\x01\x00\x00\x02\x01\x01"), ("recv", 3)])
    tcp_session(target, "indefinite", [("send", b"\x30\x80\x02\x01\x01"), ("recv", 3)])
    tcp_session(target, "outer_set", [("send", b"\x31" + a[1:]), ("recv", 3)])
    tcp_session(target, "trailing_byte", [("send", a + b"\x00"), ("recv", 2), ("send", b), ("recv", 1)])
    tcp_session(target, "half_close", [("send", a), ("half_close",), ("recv", 3)])
    tcp_session(target, "partial_then_half_close", [("send", a[:8]), ("half_close",), ("recv", 3)])
    tcp_session(target, "idle_30s", [("send", a), ("recv", 1), ("recv", 30), ("send", b), ("recv", 1)])
    tcp_session(target, "partial_idle_30s", [("send", a[:6]), ("recv", 30), ("send", a[6:]), ("recv", 1)])
    tcp_session(target, "bulk_large", [("send", s.bulk(RO, 6001, ["1.3.6.1.2.1.25.6"], 0, 200)), ("recv", 3)])
    tcp_session(target, "get_over_datagram_size", [("send", s.get(1, RO, 6002, [OID_SYSDESCR] * 1200)), ("recv", 4)])
    tcp_session(target, "stray_octet_then_wait", [("send", s.get(1, RO, 6004, [OID_NAME]) + b"\x00"), ("recv", 4)])
    tcp_session(target, "indefinite_wait", [("send", b"\x30\x80\x02\x01\x01"), ("recv", 6)])
    tcp_session(target, "bulk_101_repeaters", [("send", s.bulk(RO, 6003, ["1.3.6.1.2.1.25.6"] * 101, 0, 1)), ("recv", 3)])


def tcp_v3(c, target):
    """SNMPv3 over TCP, and lengths in more octets than four."""
    v = V3(c)
    a = s.get(1, RO, 5101, [OID_NAME])
    b = s.get(1, RO, 5102, [OID_SERVICES])
    get = s.pdu(s.GET, 5103, [s.varbind(OID_NAME)])
    discovery = s.v3_message(5104, 4, b"", 0, 0, b"", s.pdu(s.GET, 5105, []))
    tcp_session(target, "v3_discovery", [("send", discovery), ("recv", 1)])
    tcp_session(target, "v3_report", [("send", v.build("nobody", 4, get, msg_id=5106)), ("recv", 1)])
    tcp_session(target, "v3_auth_priv", [("send", v.build("shauser", 7, get, msg_id=5107)), ("recv", 1)])
    tcp_session(target, "v3_bulk", [("send", v.build("shauser", 5, bulk_pdu(["1.3.6.1.2.1.1"], 0, 8),
                                                     msg_id=5108)), ("recv", 1)])
    tcp_session(target, "three_versions", [("send", s.get(0, "public", 5109, [OID_NAME]) + a
                                            + v.build("noauthuser", 4, get, msg_id=5110)), ("recv", 1)])
    hello = b"hello"
    for n in (5, 8):
        frame = bytes([0x30, 0x80 | n]) + len(hello).to_bytes(n, "big") + hello
        tcp_session(target, f"length_{n}_octets", [("send", frame + a), ("recv", 1.5), ("send", b),
                                                   ("recv", 1)])
        whole = bytes([0x30, 0x80 | n]) + (len(a) - 2).to_bytes(n, "big") + a[2:]
        tcp_session(target, f"get_with_length_{n}_octets", [("send", whole), ("recv", 1.5)])
    for n in (9, 16, 127):
        frame = bytes([0x30, 0x80 | n]) + bytes(n) + hello
        tcp_session(target, f"length_{n}_octets", [("send", frame + a), ("recv", 2), ("send", b),
                                                   ("recv", 1)])


def restart_time(c, phase):
    """What moves with time and restarts."""
    g = f"time_{phase}"
    v = V3(c)
    print("engine", v.engine_id.hex(), "boots", v.boots, "time", v.time0)
    times = []
    for i in range(3):
        got = c.send(g, f"uptime_{i}", s.get(1, RO, rid(), [
            OID_UPTIME, "1.3.6.1.2.1.25.1.1.0", "1.3.6.1.2.1.25.1.2.0",
            "1.3.6.1.6.3.10.2.1.1.0", "1.3.6.1.6.3.10.2.1.2.0", "1.3.6.1.6.3.10.2.1.3.0"]))
        times.append(got)
        time.sleep(3)
    v.ask(g, "v3_after", "shauser", 5, get_pdu([OID_UPTIME]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="10.231.23.10")
    ap.add_argument("--out", default="/out")
    ap.add_argument("--phase", choices=["a", "b", "k", "r", "s"], default="a")
    args = ap.parse_args()
    if args.phase == "s":
        survey.set_survey(args.target, args.out)
        return
    c = Client(args.target)
    walks = {}
    if args.phase == "a":
        restart_time(c, "first")
        walks["monitor"] = walk(c, "walk", RO, 1, "", 20, s.GETBULK)
        walks["public"] = walk(c, "walk_public", PUBLIC, 1, "", 20, s.GETBULK)
        discover(c, walks["monitor"])
        walks["v1_ifx"] = walk(c, "walk_v1_ifx", RO, 0, "1.3.6.1.2.1.31", 0, s.GETNEXT)
        basic(c)
        missing(c)
        end_and_bulk(c)
        v1_bulk(c)
        toobig(c)
        communities(c)
        sets(c)
        rows(c)
        v3_probes(c)
        relay_tools(c, args.target, args.out)
        tcp_probes(args.target)
        malformed(c)
        value_types(c)
        v3_malformed(c)
        tcp_v3(c, args.target)
        counters(c)
        walks["monitor_late"] = walk(c, "walk_late", RO, 1, "", 20, s.GETBULK)
    elif args.phase == "r":
        engine_id = V3(c).engine_id
        survey.fresh_rows(c, set_pdu, rid)
        survey.absent_instances(c, engine_id, set_pdu, rid)
        survey.row_admin(c, engine_id, set_pdu, rid)
    elif args.phase == "k":
        damaged(c)
        survey.key_rows(c, V3(c).engine_id, set_pdu, rid)
    else:
        restart_time(c, "restarted")
        walks["monitor"] = walk(c, "walk_b", RO, 1, "", 20, s.GETBULK)
        V3(c)  # discovery once more: the engine time of the new boot has moved on
    with open(os.path.join(args.out, f"transcripts_{args.phase}.json"), "w") as f:
        json.dump(OUT, f, indent=0)
    with open(os.path.join(args.out, f"walks_{args.phase}.json"), "w") as f:
        json.dump(walks, f, indent=0)


if __name__ == "__main__":
    main()
