"""IKEv1 and IKEv2 messages, their cryptography and a recording UDP client for the captures.

Written from RFC 7296, RFC 2408/2409, RFC 3947, RFC 3706 and the XAUTH and mode-config drafts,
independently of the crate under test. Nothing here is a fact about strongSwan: it only makes
requests and reads answers.
"""

import hashlib
import hmac
import os
import socket
import struct
import subprocess
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, x25519, x448
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MARKER = b"\x00\x00\x00\x00"

# --- DH ---------------------------------------------------------------------------------------

_MODP = {}


def modp_prime(group):
    """The prime of MODP group 5/14/15/16 (RFC 3526), read from OpenSSL's named group."""
    name = {5: "modp_1536", 14: "modp_2048", 15: "modp_3072", 16: "modp_4096"}[group]
    if name not in _MODP:
        pem = subprocess.run(
            ["openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:" + name],
            check=True, capture_output=True).stdout
        _MODP[name] = serialization.load_pem_parameters(pem).parameter_numbers().p
    return _MODP[name]


MODP_LEN = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512, 17: 768, 18: 1024}
CURVES = {19: (ec.SECP256R1(), 32), 20: (ec.SECP384R1(), 48), 21: (ec.SECP521R1(), 66),
          25: (ec.SECP192R1(), 24), 26: (ec.SECP224R1(), 28), 28: (ec.BrainpoolP256R1(), 32),
          29: (ec.BrainpoolP384R1(), 48), 30: (ec.BrainpoolP512R1(), 64)}


class DH:
    """A key pair of one group. `public` is the KE data. Groups whose shared secret is never
    needed here (the MODP groups other than 5 and 14-16) get a random value below the prime."""

    def __init__(self, group):
        self.group = group
        self.priv = None
        if group == 31:
            self.priv = x25519.X25519PrivateKey.generate()
            self.public = self.priv.public_key().public_bytes_raw()
        elif group == 32:
            self.priv = x448.X448PrivateKey.generate()
            self.public = self.priv.public_key().public_bytes_raw()
        elif group in CURVES:
            curve, size = CURVES[group]
            self.priv = ec.generate_private_key(curve)
            n = self.priv.public_key().public_numbers()
            self.public = n.x.to_bytes(size, "big") + n.y.to_bytes(size, "big")
        elif group in (5, 14, 15, 16):
            p = modp_prime(group)
            self.priv = int.from_bytes(os.urandom(40), "big")
            self.public = pow(2, self.priv, p).to_bytes(MODP_LEN[group], "big")
        else:
            length = MODP_LEN.get(group, 256)
            self.public = b"\x00" + os.urandom(length - 1)

    def shared(self, peer):
        g = self.group
        if g == 31:
            return self.priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
        if g == 32:
            return self.priv.exchange(x448.X448PublicKey.from_public_bytes(peer))
        if g in CURVES:
            curve, size = CURVES[g]
            key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(peer[:size], "big"), int.from_bytes(peer[size:], "big"),
                curve).public_key()
            return self.priv.exchange(ec.ECDH(), key)
        p = modp_prime(g)
        return pow(int.from_bytes(peer, "big"), self.priv, p).to_bytes(MODP_LEN[g], "big")


# --- PRF, integrity, ciphers ------------------------------------------------------------------

PRFS = {1: hashlib.md5, 2: hashlib.sha1, 5: hashlib.sha256, 6: hashlib.sha384,
        7: hashlib.sha512}
INTEGS = {1: (hashlib.md5, 16, 12), 2: (hashlib.sha1, 20, 12), 12: (hashlib.sha256, 32, 16),
          13: (hashlib.sha384, 48, 24), 14: (hashlib.sha512, 64, 32)}


def prf(h, key, data):
    return hmac.new(key, data, h).digest()


def prf_plus(h, key, seed, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = prf(h, key, t + seed + bytes([i]))
        out += t
        i += 1
    return out[:n]


def cbc(key, iv, data, enc):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    f = c.encryptor() if enc else c.decryptor()
    return f.update(data) + f.finalize()


# --- Wire building ----------------------------------------------------------------------------

def header(spi_i, spi_r, first, version, exch, flags, msgid, length):
    return spi_i + spi_r + struct.pack("!BBBBII", first, version, exch, flags, msgid, length)


def chain(payloads, first_crit=0):
    """payloads: [(type, body)] or [(type, body, critical byte)]; returns (first type, bytes)."""
    out = b""
    for i, p in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        crit = p[2] if len(p) > 2 else first_crit
        out += struct.pack("!BBH", nxt, crit, 4 + len(p[1])) + p[1]
    return (payloads[0][0] if payloads else 0), out


def message(spi_i, spi_r, payloads, version, exch, flags, msgid=0, length=None):
    first, body = chain(payloads)
    total = 28 + len(body) if length is None else length
    return header(spi_i, spi_r, first, version, exch, flags, msgid, total) + body


def parse_header(d):
    if len(d) < 28:
        return None
    first, ver, exch, flags, msgid, length = struct.unpack("!BBBBII", d[16:28])
    return {"spi_i": d[:8], "spi_r": d[8:16], "next": first, "version": ver, "exchange": exch,
            "flags": flags, "msgid": msgid, "length": length}


def parse_chain(first, d):
    """[(type, critical byte, body)] of a payload chain; stops at a bad length."""
    out, t = [], first
    while t and len(d) >= 4:
        nxt, crit, ln = struct.unpack("!BBH", d[:4])
        if ln < 4 or ln > len(d):
            break
        out.append((t, crit, d[4:ln]))
        t, d = nxt, d[ln:]
    return out


def find(payloads, t):
    for p in payloads:
        if p[0] == t:
            return p[2]
    return None


def notifies(payloads, nt):
    return [parse_notify2(p[2]) for p in payloads if p[0] == nt]


def parse_notify2(b):
    proto, spisize, ntype = struct.unpack("!BBH", b[:4])
    return {"protocol": proto, "type": ntype, "spi": b[4:4 + spisize], "data": b[4 + spisize:]}


# --- IKEv2 ------------------------------------------------------------------------------------

SA2, KE2, IDI, IDR, CERT2, CERTREQ2, AUTH2, NONCE2, NOTIFY2, DELETE2, VID2 = range(33, 44)
TSI, TSR, SK, CP2, EAP2 = 44, 45, 46, 47, 48
SKF = 53


def transform2(last, ttype, tid, keylen=None, extra=b""):
    attrs = extra
    if keylen is not None:
        attrs = struct.pack("!HH", 0x800E, keylen) + attrs
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def proposal2(last, num, transforms, protocol=1, spi=b""):
    body = b""
    for i, t in enumerate(transforms):
        ttype, tid = t[0], t[1]
        keylen = t[2] if len(t) > 2 else None
        extra = t[3] if len(t) > 3 else b""
        body += transform2(i + 1 == len(transforms), ttype, tid, keylen, extra)
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(spi) + len(body), num, protocol,
                       len(spi), len(transforms)) + spi + body


def sa2(proposals):
    """proposals: [transforms] or [(num, protocol, spi, transforms)]."""
    out = b""
    for i, p in enumerate(proposals):
        if isinstance(p, tuple):
            num, proto, spi, ts = p
        else:
            num, proto, spi, ts = i + 1, 1, b"", p
        out += proposal2(i + 1 == len(proposals), num, ts, proto, spi)
    return out


def parse_sa2(b):
    props = []
    while len(b) >= 8:
        last, _, ln, num, proto, spisize, ntr = struct.unpack("!BBHBBBB", b[:8])
        body = b[8 + spisize:ln]
        trs = []
        while len(body) >= 8:
            _, _, tl, ttype, _, tid = struct.unpack("!BBHBBH", body[:8])
            trs.append({"type": ttype, "id": tid, "attrs": body[8:tl].hex()})
            body = body[tl:]
        props.append({"num": num, "protocol": proto, "spi": b[8:8 + spisize].hex(),
                      "transforms": trs})
        b = b[ln:]
    return props


def ke2(group, data):
    return struct.pack("!HH", group, 0) + data


def notify2(ntype, data=b"", protocol=0, spi=b""):
    return struct.pack("!BBH", protocol, len(spi), ntype) + spi + data


def natd_hash(spi_i, spi_r, ip, port):
    return hashlib.sha1(spi_i + spi_r + socket.inet_aton(ip) + struct.pack("!H", port)).digest()


def id2(idtype, data):
    return struct.pack("!B3x", idtype) + data


def ts_payload(ranges):
    out = struct.pack("!B3x", len(ranges))
    for a, b in ranges:
        out += struct.pack("!BBHHH", 7, 0, 16, 0, 65535) + socket.inet_aton(a) + socket.inet_aton(b)
    return out


ESP_AES256_SHA256 = [(1, 12, 256), (3, 12), (5, 0)]


class Suite:
    """An IKEv2 suite this client can compute: AES-CBC + HMAC, or AES-GCM-16."""

    def __init__(self, encr=12, keylen=256, prf_id=5, integ=12, dh=14):
        self.encr, self.keylen, self.prf_id, self.integ, self.dh = encr, keylen, prf_id, integ, dh

    def transforms(self):
        t = [(1, self.encr, self.keylen)]
        if self.integ is not None:
            t.append((3, self.integ))
        t += [(2, self.prf_id), (4, self.dh)]
        return t

    @property
    def h(self):
        return PRFS[self.prf_id]


class Keys2:
    def __init__(self, suite, ni, nr, shared, spi_i, spi_r):
        h = suite.h
        n = hashlib.new(h().name).digest_size
        skeyseed = prf(h, ni + nr, shared)
        aead = suite.integ is None
        al = 0 if aead else INTEGS[suite.integ][1]
        el = suite.keylen // 8 + (4 if aead else 0)
        total = n + 2 * al + 2 * el + 2 * n
        km = prf_plus(h, skeyseed, ni + nr + spi_i + spi_r, total)
        names = [("d", n), ("ai", al), ("ar", al), ("ei", el), ("er", el), ("pi", n), ("pr", n)]
        for name, length in names:
            setattr(self, name, km[:length])
            km = km[length:]


def sk_seal(suite, keys, initiator, hdr_without_len, first_inner, inner, frag=None):
    """The whole message with an SK (or SKF) payload around `inner`."""
    e = keys.ei if initiator else keys.er
    a = keys.ai if initiator else keys.ar
    ptype = SK if frag is None else SKF
    extra = b"" if frag is None else struct.pack("!HH", *frag)
    if suite.integ is None:
        iv = os.urandom(8)
        plain = inner + bytes([0])
        ct_len = len(plain) + 16
    else:
        iv = os.urandom(16)
        pad = 15 - (len(inner) % 16)
        plain = inner + bytes(pad) + bytes([pad])
        ct_len = len(plain) + INTEGS[suite.integ][2]
    plen = 4 + len(extra) + len(iv) + ct_len
    hdr = hdr_without_len[:16] + bytes([ptype]) + hdr_without_len[17:24] + struct.pack("!I", 28 + plen)
    gen = struct.pack("!BBH", first_inner, 0, plen)
    if suite.integ is None:
        ct = AESGCM(e[:-4]).encrypt(e[-4:] + iv, plain, hdr + gen + extra)
        return hdr + gen + extra + iv + ct
    ct = cbc(e, iv, plain, True)
    body = hdr + gen + extra + iv + ct
    h, _, tag = INTEGS[suite.integ]
    return body + prf(h, a, body)[:tag]


def sk_open(suite, keys, initiator_sent, msg):
    """(first inner type, plaintext without padding, (number, total) or None)."""
    e = keys.ei if initiator_sent else keys.er
    a = keys.ai if initiator_sent else keys.ar
    hdr = parse_header(msg)
    off, t = 28, hdr["next"]
    while True:
        nxt, _, ln = struct.unpack("!BBH", msg[off:off + 4])
        if t in (SK, SKF):
            break
        off, t = off + ln, nxt
    frag = None
    pos = off + 4
    if t == SKF:
        frag = struct.unpack("!HH", msg[pos:pos + 4])
        pos += 4
    if suite.integ is None:
        iv = msg[pos:pos + 8]
        plain = AESGCM(e[:-4]).decrypt(e[-4:] + iv, msg[pos + 8:off + ln], msg[:pos])
    else:
        h, _, tag = INTEGS[suite.integ]
        if prf(h, a, msg[:-tag])[:tag] != msg[-tag:]:
            raise ValueError("integrity check failed")
        iv = msg[pos:pos + 16]
        plain = cbc(e, iv, msg[pos + 16:off + ln - tag], False)
    padlen = plain[-1]
    return nxt, plain[:-(padlen + 1)], frag


def psk_auth(h, psk, octets):
    return prf(h, prf(h, psk, b"Key Pad for IKEv2"), octets)


def signed_octets(h, msg, other_nonce, sk_p, idbody):
    return msg + other_nonce + prf(h, sk_p, idbody)


SHA256_RSA_ALGID = bytes.fromhex("300d06092a864886f70d01010b0500")


def rsa_sig_auth(key, octets):
    """AUTH data of method 14 (RFC 7427) with sha256WithRSAEncryption."""
    sig = key.sign(octets, padding.PKCS1v15(), hashes.SHA256())
    return bytes([len(SHA256_RSA_ALGID)]) + SHA256_RSA_ALGID + sig


# --- IKEv1 ------------------------------------------------------------------------------------

SA1, KE1, ID1, CERT1, CERTREQ1, HASH1, SIG1, NONCE1, NOTIFY1, DELETE1, VID1, ATTR1 = (
    1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14)
NATD_RFC, NATD_DRAFT = 20, 130
FRAG1 = 132

VID_XAUTH = bytes.fromhex("09002689dfd6b712")
VID_DPD = bytes.fromhex("afcad71368a1f1c96b8696fc77570100")
VID_NATT_RFC3947 = hashlib.md5(b"RFC 3947").digest()
VID_NATT_02 = hashlib.md5(b"draft-ietf-ipsec-nat-t-ike-02\n").digest()
VID_NATT_02N = hashlib.md5(b"draft-ietf-ipsec-nat-t-ike-02").digest()
VID_NATT_03 = hashlib.md5(b"draft-ietf-ipsec-nat-t-ike-03").digest()
VID_FRAG = bytes.fromhex("4048b7d56ebce88525e7de7f00d6c2d3")

# attribute types (RFC 2409): 1 encryption, 2 hash, 3 auth method, 4 group, 11 life type,
# 12 life duration, 14 key length
ENC = {"3des": (5, None), "aes128": (7, 128), "aes192": (7, 192), "aes256": (7, 256),
       "des": (1, None), "aes": (7, 128), "camellia128": (8, 128), "cast": (6, None),
       "blowfish": (3, None)}
HASHES1 = {"md5": 1, "sha1": 2, "sha256": 4, "sha384": 5, "sha512": 6}


def tv(t, v):
    return struct.pack("!HH", 0x8000 | t, v)


def tlv(t, v):
    return struct.pack("!HH", t, len(v)) + v


def attrs1(enc="aes256", hsh="sha1", auth=1, group=14, life=28800, long_life=False, extra=b"",
           order=None):
    eid, keylen = ENC[enc]
    items = {"enc": tv(1, eid), "keylen": tv(14, keylen) if keylen else b"", "hash": tv(2, HASHES1[hsh]),
             "group": tv(4, group), "auth": tv(3, auth)}
    lt = b""
    if life is not None:
        long_life = long_life or life > 0xFFFF
        lt = tv(11, 1) + (tlv(12, struct.pack("!I", life)) if long_life else tv(12, life))
    items["life"] = lt
    order = order or ["enc", "keylen", "hash", "group", "auth", "life"]
    return b"".join(items[k] for k in order) + extra


def sa1(transforms, doi=1, situation=1, proto=1, spi=b"", pnum=1, ids=None, tnums=None,
        proposals=None):
    """transforms: [attribute bytes]."""
    def prop(last, num, trs, protocol=proto, pspi=spi):
        body = b""
        for i, a in enumerate(trs):
            tnum = tnums[i] if tnums else i + 1
            tid = ids[i] if ids else 1
            body += struct.pack("!BBHBBH", 0 if i + 1 == len(trs) else 3, 0, 8 + len(a), tnum, tid,
                                0) + a
        return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(pspi) + len(body), num,
                           protocol, len(pspi), len(trs)) + pspi + body
    if proposals is None:
        p = prop(True, pnum, transforms)
    else:
        p = b"".join(prop(i + 1 == len(proposals), i + 1, t) for i, t in enumerate(proposals))
    return struct.pack("!II", doi, situation) + p


def parse_sa1(b):
    doi, sit = struct.unpack("!II", b[:8])
    b = b[8:]
    props = []
    while len(b) >= 8:
        _, _, ln, num, proto, spisize, ntr = struct.unpack("!BBHBBBB", b[:8])
        body = b[8 + spisize:ln]
        trs = []
        while len(body) >= 8:
            _, _, tl, tnum, tid, _ = struct.unpack("!BBHBBH", body[:8])
            a = body[8:tl]
            attrs = []
            while len(a) >= 4:
                t, v = struct.unpack("!HH", a[:4])
                if t & 0x8000:
                    attrs.append([t & 0x7FFF, v, "short"])
                    a = a[4:]
                else:
                    attrs.append([t, int.from_bytes(a[4:4 + v], "big"), "long"])
                    a = a[4 + v:]
            trs.append({"num": tnum, "id": tid, "attributes": attrs})
            body = body[tl:]
        props.append({"num": num, "protocol": proto, "spi": b[8:8 + spisize].hex(),
                      "transforms": trs})
        b = b[ln:]
    return {"doi": doi, "situation": sit, "proposals": props}


class Keys1:
    def __init__(self, h, psk, ni, nr, gxy, cky_i, cky_r, key_len):
        self.h = h
        self.skeyid = prf(h, psk, ni + nr)
        self.d = prf(h, self.skeyid, gxy + cky_i + cky_r + b"\x00")
        self.a = prf(h, self.skeyid, self.d + gxy + cky_i + cky_r + b"\x01")
        self.e = prf(h, self.skeyid, self.a + gxy + cky_i + cky_r + b"\x02")
        if len(self.e) >= key_len:
            self.enc = self.e[:key_len]
        else:
            k, last = b"", b"\x00"
            while len(k) < key_len:
                last = prf(h, self.e, last)
                k += last
            self.enc = k[:key_len]

    def iv1(self, gxi, gxr):
        return hashlib.new(self.h().name, gxi + gxr).digest()[:16]

    def iv2(self, last_block, mid):
        return hashlib.new(self.h().name, last_block + struct.pack("!I", mid)).digest()[:16]


def pad1(data):
    pad = -len(data) % 16
    return data + bytes(pad)


def enc_message1(spi_i, spi_r, first, plain, exch, mid, key, iv, flags=1):
    ct = cbc(key, iv, pad1(plain), True)
    return header(spi_i, spi_r, first, 0x10, exch, flags, mid, 28 + len(ct)) + ct, ct[-16:]


def dec_message1(msg, key, iv):
    h = parse_header(msg)
    ct = msg[28:]
    if len(ct) == 0 or len(ct) % 16:
        raise ValueError("not a multiple of the block size")
    plain = cbc(key, iv, ct, False)
    return h, plain, ct[-16:]


def cfg_attrs(cfg_type, identifier, attributes, reserved=0):
    out = struct.pack("!BBH", cfg_type, reserved, identifier)
    for t, v in attributes:
        out += tv(t, v) if isinstance(v, int) else tlv(t, v)
    return out


def parse_cfg(b):
    cfg_type, reserved, ident = struct.unpack("!BBH", b[:4])
    a, out = b[4:], []
    while len(a) >= 4:
        t, v = struct.unpack("!HH", a[:4])
        if t & 0x8000:
            out.append([t & 0x7FFF, v, "short"])
            a = a[4:]
        else:
            out.append([t, a[4:4 + v].hex(), "long"])
            a = a[4 + v:]
    return {"cfg_type": cfg_type, "reserved": reserved, "identifier": ident, "attributes": out}


# --- Recording client -------------------------------------------------------------------------

def local_ip_towards(dst):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((dst, 500))
    ip = s.getsockname()[0]
    s.close()
    return ip


class Conn:
    """One UDP socket towards the target, every datagram recorded in the scenario."""

    def __init__(self, rec, port=500, sport=0):
        self.rec = rec
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", sport))
        self.sock.connect((rec.target, port))
        self.port = port
        self.ip = self.sock.getsockname()[0]
        self.sport = self.sock.getsockname()[1]

    def send(self, data, note=""):
        self.rec.add("send", data, self.port, note)
        self.sock.send(data)

    def recv(self, timeout=2.0):
        self.sock.settimeout(max(timeout, 0.001))
        try:
            data = self.sock.recv(65535)
        except (socket.timeout, TimeoutError):
            return None
        except ConnectionRefusedError:
            return None
        self.rec.add("recv", data, self.port)
        return data

    def exchange(self, data, note="", wait=2.0, linger=0.15):
        """Sends and returns every datagram received: the first within `wait`, others within
        `linger` of the previous one."""
        self.send(data, note)
        out = []
        r = self.recv(wait)
        while r is not None:
            out.append(r)
            r = self.recv(linger)
        return out

    def listen(self, duration):
        """Everything received during `duration` seconds."""
        end = time.monotonic() + duration
        out = []
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return out
            r = self.recv(left)
            if r is not None:
                out.append(r)


class Recorder:
    def __init__(self, target, sid, about):
        self.target = target
        self.sid = sid
        self.about = about
        self.t0 = time.monotonic()
        self.steps = []
        self.info = {}
        self.conns = []

    def conn(self, port=500, sport=0):
        c = Conn(self, port, sport)
        self.conns.append(c)
        return c

    def add(self, direction, data, port, note=""):
        e = {"dir": direction, "t_ms": round((time.monotonic() - self.t0) * 1000, 1), "port": port,
             "hex": data.hex()}
        if note:
            e["note"] = note
        self.steps.append(e)

    def plain(self, direction, description):
        """The decrypted content of the last datagram of `direction`."""
        for e in reversed(self.steps):
            if e["dir"] == direction:
                e["plain"] = description
                return

    def done(self):
        for c in self.conns:
            c.sock.close()
        return {"id": self.sid, "about": self.about, "info": self.info, "steps": self.steps}


def describe(first, data):
    """A decrypted payload chain, as data."""
    return [{"type": t, "critical": c, "body": b.hex()} for t, c, b in parse_chain(first, data)]
