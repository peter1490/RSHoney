"""BER, SNMP message and USM helpers for the net-snmp capture and comparison scripts.

Written for probing: every element can be built wrong on purpose.
"""

import hashlib
import hmac
import os
import struct

# Types.
INTEGER = 0x02
OCTETS = 0x04
NULL = 0x05
OID = 0x06
SEQUENCE = 0x30
IPADDRESS = 0x40
COUNTER32 = 0x41
GAUGE32 = 0x42
TIMETICKS = 0x43
OPAQUE = 0x44
COUNTER64 = 0x46
NOSUCHOBJECT = 0x80
NOSUCHINSTANCE = 0x81
ENDOFMIBVIEW = 0x82

# PDU tags.
GET = 0xA0
GETNEXT = 0xA1
RESPONSE = 0xA2
SET = 0xA3
TRAPV1 = 0xA4
GETBULK = 0xA5
INFORM = 0xA6
TRAPV2 = 0xA7
REPORT = 0xA8

PDU_NAMES = {0xA0: "get", 0xA1: "getnext", 0xA2: "response", 0xA3: "set", 0xA4: "trapv1",
             0xA5: "getbulk", 0xA6: "inform", 0xA7: "trapv2", 0xA8: "report"}

ES = {0: "noError", 1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr",
      6: "noAccess", 7: "wrongType", 8: "wrongLength", 9: "wrongEncoding", 10: "wrongValue",
      11: "noCreation", 12: "inconsistentValue", 13: "resourceUnavailable", 14: "commitFailed",
      15: "undoFailed", 16: "authorizationError", 17: "notWritable", 18: "inconsistentName"}


def length(n, pad=0):
    """Minimal definite length, or long form with at least `pad` length octets."""
    if n < 128 and not pad:
        return bytes([n])
    body = n.to_bytes(max((n.bit_length() + 7) // 8, 1, pad), "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content, pad=0):
    return bytes([tag]) + length(len(content), pad) + content


def int_content(v):
    n = max(1, ((v if v >= 0 else ~v).bit_length() + 8) // 8)
    return v.to_bytes(n, "big", signed=True)


def integer(v, tag=INTEGER, pad=0):
    return tlv(tag, int_content(v), pad)


def unsigned(tag, v):
    return tlv(tag, int_content(v))


def oid_content(arcs):
    arcs = list(arcs)
    if not arcs:
        return b""
    first = arcs[0] * 40 + (arcs[1] if len(arcs) > 1 else 0)
    out = b""
    for a in [first] + arcs[2:]:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.append(0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(reversed(chunk))
    return out


def arcs_of(text):
    return [int(x) for x in text.strip(".").split(".")] if text.strip(".") else []


def oid(o):
    return tlv(OID, oid_content(arcs_of(o) if isinstance(o, str) else o))


def octets(b, tag=OCTETS):
    return tlv(tag, b.encode() if isinstance(b, str) else b)


def null():
    return b"\x05\x00"


def seq(*items, tag=SEQUENCE, pad=0):
    return tlv(tag, b"".join(items), pad)


def varbind(o, value=None):
    return seq(oid(o), value if value is not None else null())


def pdu(tag, rid, varbinds, es=0, ei=0, rid_raw=None):
    return tlv(tag, (rid_raw if rid_raw is not None else integer(rid))
               + integer(es) + integer(ei) + seq(*varbinds))


def community(version, comm, pdu_bytes, version_raw=None):
    return seq(version_raw if version_raw is not None else integer(version),
               octets(comm), pdu_bytes)


def get(version, comm, rid, oids, tag=GET):
    return community(version, comm, pdu(tag, rid, [varbind(o) for o in oids]))


def bulk(comm, rid, oids, nonrep, maxrep, version=1):
    return community(version, comm, tlv(
        GETBULK, integer(rid) + integer(nonrep) + integer(maxrep)
        + seq(*[varbind(o) for o in oids])))


# ---------------------------------------------------------------- decoding

def read(buf, off=0):
    """(tag, content start, content end) of the element at `off`."""
    tag = buf[off]
    i = off + 1
    first = buf[i]
    i += 1
    if first & 0x80:
        n = first & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    else:
        ln = first
    if i + ln > len(buf):
        raise ValueError("short element")
    return tag, i, i + ln


def children(buf, start, end):
    out = []
    off = start
    while off < end:
        tag, s, e = read(buf, off)
        out.append((tag, s, e, off))
        off = e
    return out


def decode_oid(c):
    arcs = []
    v = 0
    for b in c:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(v)
            v = 0
    if not arcs:
        return []
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return head + arcs[1:]


def oid_text(c):
    return ".".join(map(str, decode_oid(c)))


def decode_pdu(buf, off):
    tag, s, e = read(buf, off)
    parts = children(buf, s, e)
    if tag == TRAPV1:
        vbs = parts[-1]
        return {"type": "trapv1", "enterprise": oid_text(buf[parts[0][1]:parts[0][2]]),
                "varbinds": decode_varbinds(buf, vbs[1], vbs[2])}
    rid, es, ei, vbs = parts[:4]
    return {
        "type": PDU_NAMES.get(tag, hex(tag)),
        "request_id": int.from_bytes(buf[rid[1]:rid[2]], "big", signed=True),
        "error_status": int.from_bytes(buf[es[1]:es[2]], "big", signed=True),
        "error_index": int.from_bytes(buf[ei[1]:ei[2]], "big", signed=True),
        "varbinds": decode_varbinds(buf, vbs[1], vbs[2]),
    }


def decode_varbinds(buf, start, end):
    out = []
    for _, s, e, _ in children(buf, start, end):
        name, val = children(buf, s, e)[:2]
        out.append((oid_text(buf[name[1]:name[2]]), val[0], bytes(buf[val[3]:val[2]])))
    return out


def decode(buf):
    """Decodes a community or v3 message; for v3 the scoped PDU only when in clear."""
    tag, s, e = read(buf, 0)
    parts = children(buf, s, e)
    version = int.from_bytes(buf[parts[0][1]:parts[0][2]], "big", signed=True)
    if version != 3:
        return {"version": version, "community": bytes(buf[parts[1][1]:parts[1][2]]),
                "pdu": decode_pdu(buf, parts[2][3])}
    gd = children(buf, parts[1][1], parts[1][2])
    msg_id = int.from_bytes(buf[gd[0][1]:gd[0][2]], "big", signed=True)
    max_size = int.from_bytes(buf[gd[1][1]:gd[1][2]], "big", signed=True)
    flags = buf[gd[2][1]]
    model = int.from_bytes(buf[gd[3][1]:gd[3][2]], "big", signed=True)
    sp = parts[2]
    usm_seq = read(buf, sp[1])
    u = children(buf, usm_seq[1], usm_seq[2])
    f = [bytes(buf[x[1]:x[2]]) for x in u]
    out = {"version": 3, "msg_id": msg_id, "max_size": max_size, "flags": flags,
           "model": model, "engine_id": f[0],
           "boots": int.from_bytes(f[1], "big", signed=True),
           "time": int.from_bytes(f[2], "big", signed=True),
           "user": f[3], "auth": f[4], "priv": f[5],
           "auth_range": (u[4][1], u[4][2])}
    d = parts[3]
    if d[0] == OCTETS:
        out["encrypted"] = bytes(buf[d[1]:d[2]])
    else:
        out["scoped"] = decode_scoped(buf, d[3])
    return out


def decode_scoped(buf, off):
    _, s, e = read(buf, off)
    parts = children(buf, s, e)
    return {"context_engine_id": bytes(buf[parts[0][1]:parts[0][2]]),
            "context_name": bytes(buf[parts[1][1]:parts[1][2]]),
            "pdu": decode_pdu(buf, parts[2][3])}


# ---------------------------------------------------------------- USM

HASH = {"md5": hashlib.md5, "sha": hashlib.sha1, "sha224": hashlib.sha224,
        "sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}
MAC_LEN = {"md5": 12, "sha": 12, "sha224": 16, "sha256": 24, "sha384": 32, "sha512": 48}
KEY_LEN = {"aes128": 16, "aes192": 24, "aes256": 32, "des": 16}


def password_to_key(proto, password):
    h = HASH[proto]()
    pw = password.encode()
    total = 0
    buf = (pw * (64 // len(pw) + 2))
    i = 0
    while total < 1048576:
        chunk = bytes(pw[(i + j) % len(pw)] for j in range(64))
        h.update(chunk)
        i = (i + 64) % len(pw)
        total += 64
    del buf
    return h.digest()


def localize(proto, ku, engine_id):
    return HASH[proto](ku + engine_id + ku).digest()


def priv_key(auth_proto, priv_proto, password, engine_id):
    """Localized privacy key, extended the Blumenthal way when the hash is short."""
    k = localize(auth_proto, password_to_key(auth_proto, password), engine_id)
    need = KEY_LEN[priv_proto]
    while len(k) < need:
        k += HASH[auth_proto](k).digest()
    return k[:need]


def aes_cfb(key, boots, t, salt, data, encrypt):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    iv = struct.pack(">II", boots & 0xFFFFFFFF, t & 0xFFFFFFFF) + salt
    c = Cipher(algorithms.AES(key), modes.CFB(iv))
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


class User:
    def __init__(self, name, auth=None, auth_pw=None, priv=None, priv_pw=None):
        self.name, self.auth, self.auth_pw, self.priv, self.priv_pw = name, auth, auth_pw, priv, priv_pw
        self._cache = {}

    def keys(self, engine_id):
        if engine_id not in self._cache:
            ak = localize(self.auth, password_to_key(self.auth, self.auth_pw), engine_id) if self.auth else None
            pk = priv_key(self.auth, self.priv, self.priv_pw, engine_id) if self.priv else None
            self._cache[engine_id] = (ak, pk)
        return self._cache[engine_id]


def v3_message(msg_id, flags, engine_id, boots, t, user, pdu_bytes, *, auth=None, priv=None,
               context_engine_id=None, context_name=b"", max_size=65507, model=3, version=3,
               auth_override=None, priv_override=None, encrypted_override=None, salt=None,
               scoped_override=None):
    """Builds a v3 message. `auth`/`priv` are (proto, key) pairs applied when flags ask."""
    cei = engine_id if context_engine_id is None else context_engine_id
    scoped = scoped_override if scoped_override is not None else seq(octets(cei), octets(context_name), pdu_bytes)
    priv_params = b""
    data = scoped
    if flags & 2 and priv is not None:
        salt = salt or os.urandom(8)
        priv_params = salt
        data = octets(aes_cfb(priv[1], boots, t, salt, scoped, True))
    if encrypted_override is not None:
        data = octets(encrypted_override)
    if priv_override is not None:
        priv_params = priv_override
    auth_params = b""
    if flags & 1 and auth is not None:
        auth_params = bytes(MAC_LEN[auth[0]])
    if auth_override is not None:
        auth_params = auth_override
    usm = seq(octets(engine_id), integer(boots), integer(t), octets(user), octets(auth_params), octets(priv_params))
    head = seq(integer(msg_id), integer(max_size), octets(bytes([flags])), integer(model))
    msg = seq(integer(version), head, octets(usm), data)
    if flags & 1 and auth is not None and auth_override is None:
        mac = hmac.new(auth[1], msg, HASH[auth[0]]).digest()[:MAC_LEN[auth[0]]]
        start, end = decode(msg)["auth_range"]
        msg = msg[:start] + mac + msg[end:]
    return msg


def decrypt_response(msg, user):
    """Decodes a v3 message, decrypting the scoped PDU with `user`'s key when possible."""
    d = decode(msg)
    if "encrypted" in d and user is not None and user.priv:
        _, pk = user.keys(d["engine_id"])
        plain = aes_cfb(pk, d["boots"], d["time"], d["priv"], d["encrypted"], False)
        d["scoped"] = decode_scoped(plain, 0)
        d["plain"] = plain
    return d


def verify(msg, user):
    """Whether the message's digest verifies with `user`'s key."""
    d = decode(msg)
    if not d["auth"] or user is None or not user.auth:
        return False
    ak, _ = user.keys(d["engine_id"])
    s, e = d["auth_range"]
    zeroed = msg[:s] + bytes(e - s) + msg[e:]
    return hmac.new(ak, zeroed, HASH[user.auth]).digest()[:MAC_LEN[user.auth]] == d["auth"]


USERS = {
    "noauthuser": User("noauthuser"),
    "shauser": User("shauser", "sha", "Northwind-auth-2026", "aes128", "Northwind-priv-2026"),
    "sha256user": User("sha256user", "sha256", "Northwind-auth-256", "aes256", "Northwind-priv-256"),
    "rwuser": User("rwuser", "sha", "Northwind-rw-auth", "aes128", "Northwind-rw-priv"),
}


def describe(buf):
    """One-line human summary of a message (for the capture log)."""
    try:
        d = decode(buf)
    except Exception as e:  # noqa: BLE001 - diagnostics only
        return f"undecodable ({e}) {buf.hex()[:80]}"
    if d["version"] != 3:
        p = d["pdu"]
        head = f"v{d['version']} {p['type']}"
    else:
        p = d.get("scoped", {}).get("pdu")
        head = (f"v3 flags={d['flags']} user={d['user']!r} boots={d['boots']} time={d['time']}"
                f" {p['type'] if p else 'encrypted'}")
    if not p or p["type"] == "trapv1":
        return head
    vbs = ", ".join(f"{n}={show(v)}" for n, _, v in p["varbinds"][:4])
    more = f" ...({len(p['varbinds'])} varbinds)" if len(p["varbinds"]) > 4 else ""
    return f"{head} es={ES.get(p['error_status'], p['error_status'])} ei={p['error_index']} [{vbs}{more}]"


def show(element):
    tag, s, e = read(element, 0)
    c = element[s:e]
    if tag == OCTETS:
        return repr(c[:40])
    if tag == OID:
        return "oid:" + oid_text(c)
    if tag in (INTEGER, COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return f"{tag:#x}:{int.from_bytes(c, 'big', signed=tag == INTEGER)}"
    if tag in (NOSUCHOBJECT, NOSUCHINSTANCE, ENDOFMIBVIEW):
        return {0x80: "noSuchObject", 0x81: "noSuchInstance", 0x82: "endOfMibView"}[tag]
    if tag == NULL:
        return "null"
    return f"{tag:#x}:{c[:16].hex()}"
