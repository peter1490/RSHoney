"""Builds the requests of the captures (AS, TGS, kpasswd) and reads the replies. Passwords
are those of seed.sh; keys are derived with impacket's RFC 3961/3962 implementation."""

import hashlib
import hmac
import random
import struct
import time

from impacket.krb5 import crypto as kc

from der import (app, app_tag, as_bytes, as_int, bits, ctx, fields, gstr, gtime, integer, items,
                 octets, padata, principal, read, seq, tlv)
import net

REALM = "NORTHWIND-TRADING.EXAMPLE"

PASSWORDS = {
    "jsmith": "Northwind2026!",
    "mlopez": "Welcome123",
    "dpatel": "P@ssw0rd-IT",
    "pw.change": "Change-Me-2026",
    "legacy.scan": "Summer2019",
    "old.admin": "OldAdmin-2018",
    "temp.contractor": "Contractor-2018",
    "pw.expired": "Expired-2019",
    "locked.user": "Locked-2019",
    "locked.tool": "Locked-2019",
    "multi.etypes": "Etypes-2026",
    "rc4.only": "Rc4Only-2016",
    "old.nopreauth": "Disabled-Np-2019",
    "HTTP/intranet.northwind-trading.example": "Intranet-Svc-2019",
    "MSSQLSvc/db01.northwind-trading.example:1433": "Sql-Svc-2018",
    "MSSQLSvc/legacy01.northwind-trading.example:1433": "Legacy-Sql-2012",
    "svc-backup": "Backup-2019",
    "HTTP/old.northwind-trading.example": "Old-Web-2015",
    "host/fs01.northwind-trading.example": "Fs-Host-2020",
    "krbtgt/PARTNER.KESTREL.TEST": "Trust-Partner-2026",
}

# kdc-options bits (RFC 4120 5.4.1, counted from the most significant bit).
FORWARDABLE, FORWARDED, PROXIABLE, PROXY = 0x40000000, 0x20000000, 0x10000000, 0x08000000
ALLOW_POSTDATE, POSTDATED, RENEWABLE, CANONICALIZE = 0x04000000, 0x02000000, 0x00800000, 0x00010000
CNAME_IN_ADDL_TKT, RENEWABLE_OK, ENC_TKT_IN_SKEY = 0x00020000, 0x00000010, 0x00000008
RENEW, VALIDATE = 0x00000002, 0x00000001

NT_PRINCIPAL, NT_SRV_INST, NT_SRV_HST, NT_ENTERPRISE = 1, 2, 3, 10


def profile(etype):
    return kc._enctype_table[etype]


def s2k(etype, password, salt):
    return profile(etype).string_to_key(password, salt, None)


def salt_of(name):
    return REALM + "".join(name.split("/"))


def user_key(name, etype):
    return s2k(etype, PASSWORDS[name], salt_of(name))


def encrypt(key, usage, plain):
    return profile(key.enctype).encrypt(key, usage, plain, None)


def decrypt(key, usage, cipher):
    return profile(key.enctype).decrypt(key, usage, cipher)


def checksum(cksumtype, key, usage, data):
    return kc.make_checksum(cksumtype, key, usage, data)


def nonce():
    return random.randint(1, 0x7FFFFFFF)


def names(text):
    return text.split("/")


def tgs_name(realm=REALM):
    return ["krbtgt", realm]


def req_body(cname=None, sname=None, realm=REALM, options=FORWARDABLE | RENEWABLE_OK,
             etypes=(18, 17), till=None, rtime=None, start=None, sname_type=None,
             cname_type=NT_PRINCIPAL, n=None, addresses=None, additional=None, extra=b"",
             till_raw=None, rtime_raw=None, start_raw=None):
    sname = tgs_name() if sname is None else sname
    if sname_type is None:
        sname_type = NT_SRV_INST
    till = int(time.time()) + 86400 if till is None else till
    parts = [ctx(0, bits(options))]
    if cname is not None:
        parts.append(ctx(1, principal(cname_type, cname)))
    parts.append(ctx(2, gstr(realm)))
    if sname != []:
        parts.append(ctx(3, principal(sname_type, sname)))
    if start_raw is not None:
        parts.append(ctx(4, tlv(0x18, start_raw)))
    elif start is not None:
        parts.append(ctx(4, gtime(start)))
    parts.append(ctx(5, gtime(till) if till_raw is None else tlv(0x18, till_raw)))
    if rtime_raw is not None:
        parts.append(ctx(6, tlv(0x18, rtime_raw)))
    elif rtime is not None:
        parts.append(ctx(6, gtime(rtime)))
    parts.append(ctx(7, integer(nonce() if n is None else n)))
    parts.append(ctx(8, seq(*[integer(e) for e in etypes])))
    if addresses is not None:
        parts.append(ctx(9, addresses))
    if additional is not None:
        parts.append(ctx(11, seq(*additional)))
    return seq(*parts, extra)


def kdc_req(msg_type, body, pa=None, pvno=5, tag=None):
    parts = [ctx(1, integer(pvno)), ctx(2, integer(msg_type))]
    if pa is not None:
        parts.append(ctx(3, padata(pa)))
    parts.append(ctx(4, body))
    return app(msg_type if tag is None else tag, seq(*parts))


def as_req(body, pa=None, **kw):
    return kdc_req(10, body, pa, **kw)


def pa_enc_ts(key, t=None, usec=None, pvno_etype=None):
    now = time.time() if t is None else t
    usec = int((now % 1) * 1_000_000) if usec is None else usec
    plain = seq(ctx(0, gtime(int(now))), ctx(1, integer(usec)))
    cipher = encrypt(key, 1, plain)
    etype = key.enctype if pvno_etype is None else pvno_etype
    return (2, seq(ctx(0, integer(etype)), ctx(2, octets(cipher))))


def parse_reply(msg):
    """Summary of a KDC reply, for the capture's own bookkeeping."""
    tag = app_tag(msg)
    if tag is None:
        return {"kind": "other"}
    _, body, _, _ = read(msg)
    f = fields(body)
    if tag == 30:
        out = {"kind": "error", "code": as_int(f[6])}
        if 11 in f:
            out["text"] = as_bytes(f[11]).decode("latin-1")
        return out
    return {"kind": "as-rep" if tag == 11 else "tgs-rep" if tag == 13 else f"app{tag}"}


def open_rep(msg, key, usage):
    """The ticket and the decrypted EncKDCRepPart of an AS-REP or TGS-REP."""
    _, body, _, _ = read(msg)
    f = fields(body)
    ticket = f[5]
    enc = fields(f[6])
    plain = decrypt(key, usage, as_bytes(enc[2]))
    _, part, _, _ = read(plain)
    pf = fields(part)
    key_f = fields(pf[0])
    etype = as_int(key_f[0])
    session = kc.Key(etype, as_bytes(key_f[1]))
    return {"ticket": ticket, "session": session, "part": plain, "crealm": as_bytes(f[3]),
            "cname": f[4]}


# -- TGS ----------------------------------------------------------------------------------

CKSUM_OF = {18: 16, 17: 15, 23: -138}


def hmac_md5_checksum(key, usage, data):
    """The HMAC-MD5 checksum of RFC 4757 section 4, with any key's octets."""
    ksign = hmac.new(key, b"signaturekey\x00", hashlib.md5).digest()
    digest = hashlib.md5(struct.pack("<I", usage) + data).digest()
    return hmac.new(ksign, digest, hashlib.md5).digest()


def authenticator(cred, body, cksum=True, cksumtype=None, subkey=None, ctime=None, cusec=None,
                  cname=None, crealm=None, extra_cksum=b"", flip_cksum=False, seqno=None):
    now = time.time() if ctime is None else ctime
    usec = int((now % 1) * 1_000_000) if cusec is None else cusec
    parts = [ctx(0, integer(5)), ctx(1, gstr(cred["crealm"] if crealm is None else crealm))]
    parts.append(ctx(2, cred["cname"] if cname is None else principal(1, cname)))
    if cksum:
        ct = CKSUM_OF[cred["session"].enctype] if cksumtype is None else cksumtype
        if ct == 7:
            value = hashlib.md5(body).digest()
        elif ct == 14:
            value = hashlib.sha1(body).digest()
        elif ct == -138 and cred["session"].enctype != 23:
            value = hmac_md5_checksum(cred["session"].contents, 6, body)
        elif ct in (15, 16, -138) and (ct != 15 or cred["session"].enctype == 17):
            value = checksum(ct, cred["session"], 6, body)
        else:
            value = b"\x00" * 16
        if flip_cksum:
            value = bytes([value[0] ^ 1]) + value[1:]
        parts.append(ctx(3, seq(ctx(0, integer(ct)), ctx(1, octets(value + extra_cksum)))))
    parts.append(ctx(4, integer(usec)))
    parts.append(ctx(5, gtime(int(now))))
    if subkey is not None:
        parts.append(ctx(6, seq(ctx(0, integer(subkey.enctype)), ctx(1, octets(subkey.contents)))))
    if seqno is not None:
        parts.append(ctx(7, integer(seqno)))
    return app(2, seq(*parts))


def ap_req(cred, auth_plain, ticket=None, auth_key=None, options=0, pvno=5, usage=7):
    """`usage` is 7 in a TGS-REQ and 11 in an AP-REQ sent to a service (RFC 4120 7.5.1)."""
    key = cred["session"] if auth_key is None else auth_key
    cipher = encrypt(key, usage, auth_plain)
    return app(14, seq(
        ctx(0, integer(pvno)), ctx(1, integer(14)), ctx(2, bits(options)),
        ctx(3, cred["ticket"] if ticket is None else ticket),
        ctx(4, seq(ctx(0, integer(key.enctype)), ctx(2, octets(cipher)))),
    ))


def tgs_req(cred, sname, options=FORWARDABLE | RENEWABLE_OK | CANONICALIZE, etypes=(18, 17),
            till=None, rtime=None, sname_type=None, realm=REALM, extra_pa=(), additional=None,
            subkey_etype=None, auth_kw=None, ap_kw=None, n=None, body_extra=b"", subkey=None,
            till_raw=None, rtime_raw=None, addresses=None):
    body = req_body(sname=names(sname) if isinstance(sname, str) else sname, realm=realm,
                    options=options, etypes=etypes, till=till, rtime=rtime,
                    sname_type=sname_type, additional=additional, n=n, extra=body_extra,
                    till_raw=till_raw, rtime_raw=rtime_raw, addresses=addresses)
    if subkey_etype is not None:
        subkey = kc.Key(subkey_etype, bytes(random.getrandbits(8)
                                            for _ in range(32 if subkey_etype == 18 else 16)))
    auth = authenticator(cred, body, subkey=subkey, **(auth_kw or {}))
    ap = ap_req(cred, auth, **(ap_kw or {}))
    msg = kdc_req(12, body, [(1, ap), *extra_pa])
    return msg, subkey


def pa_for_user(cred, user, realm=REALM, name_type=NT_PRINCIPAL):
    """PA-FOR-USER (MS-SFU 2.2.1) with its HMAC-MD5 checksum, keyed with the TGT session key."""
    data = struct.pack("<i", name_type) + b"".join(p.encode() for p in user) + realm.encode()
    data += b"Kerberos"
    key = cred["session"].contents
    ksign = hmac.new(key, b"signaturekey\x00", hashlib.md5).digest()
    tmp = hashlib.md5(struct.pack("<I", 17) + data).digest()
    value = hmac.new(ksign, tmp, hashlib.md5).digest()
    return (129, seq(
        ctx(0, principal(name_type, user)), ctx(1, gstr(realm)),
        ctx(2, seq(ctx(0, integer(-138)), ctx(1, octets(value)))), ctx(3, gstr("Kerberos")),
    ))


def login(host, name, etype=18, options=FORWARDABLE | RENEWABLE_OK, till=None, rtime=None,
          etypes=(18, 17), sname=None, preauth=True, addresses=None):
    """An AS exchange over TCP; returns the credential (ticket, session key) and the step."""
    body = req_body(cname=names(name), sname=sname, options=options, etypes=etypes, till=till,
                    rtime=rtime, addresses=addresses)
    key = user_key(name, etype)
    msg = as_req(body, [pa_enc_ts(key)] if preauth else None)
    step = net.tcp(host, 88, [net.frame(msg)])
    reply = net.first_record(bytes.fromhex(step["received"]))
    if reply is None or app_tag(reply) != 11:
        raise RuntimeError(f"login {name}: {parse_reply(reply or b'x')}")
    cred = open_rep(reply, key, 3)
    cred["user"] = name
    cred["step"] = step
    return cred


# -- FX-FAST (RFC 6113) ----------------------------------------------------------------------

def cf2(k1, k2, pepper1, pepper2):
    return kc.cf2(k1.enctype, k1, k2, pepper1, pepper2)


def random_key(etype=18):
    size = 32 if etype == 18 else 16
    return kc.Key(etype, bytes(random.getrandbits(8) for _ in range(size)))


def encrypted(key, usage, plain, label=None):
    etype = key.enctype if label is None else label
    return seq(ctx(0, integer(etype)), ctx(2, octets(encrypt(key, usage, plain))))


def armor_field(ap, armor_type=1):
    """KrbFastArmor around an AP-REQ."""
    return seq(ctx(0, integer(armor_type)), ctx(1, octets(ap)))


def pa_fx_fast(armor_key, inner_pa, inner_body, cksum_over, armor=None, fast_options=0,
               cksumtype=None, bad_cksum=False, cksum_usage=50, enc_usage=51, plain=None,
               cksum_value=None, enc_label=None):
    """PA-FX-FAST with a KrbFastArmoredReq. `plain` replaces the KrbFastReq to be sealed,
    `cksum_value` (a function of the covered octets) the checksum octets, `enc_label` the
    encryption type the sealed request claims."""
    if plain is None:
        plain = seq(ctx(0, bits(fast_options)), ctx(1, padata(inner_pa)), ctx(2, inner_body))
    kind = CKSUM_OF[armor_key.enctype] if cksumtype is None else cksumtype
    value = checksum(CKSUM_OF[armor_key.enctype], armor_key, cksum_usage, cksum_over)
    if cksum_value is not None:
        value = cksum_value(cksum_over)
    if bad_cksum:
        value = bytes([value[0] ^ 1]) + value[1:]
    parts = [] if armor is None else [ctx(0, armor)]
    parts.append(ctx(1, seq(ctx(0, integer(kind)), ctx(1, octets(value)))))
    parts.append(ctx(2, encrypted(armor_key, enc_usage, plain, enc_label)))
    return (136, ctx(0, seq(*parts)))


def pa_challenge(armor_key, client_key, t=None):
    """PA-ENCRYPTED-CHALLENGE of the client (RFC 6113 section 5.4.6)."""
    key = cf2(armor_key, client_key, b"clientchallengearmor", b"challengelongterm")
    now = time.time() if t is None else t
    usec = int((now % 1) * 1_000_000)
    return (138, encrypted(key, 54, seq(ctx(0, gtime(int(now))), ctx(1, integer(usec)))))
