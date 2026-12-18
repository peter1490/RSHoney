#!/usr/bin/env python3
"""Generate the `smb` probe set (lab/corpus/FORMAT.md v1) for SMB 1/2/3 servers.

    python3 -I crates/rsh-proto-smb/scripts/gen-smb-corpus.py            # write
    python3 -I crates/rsh-proto-smb/scripts/gen-smb-corpus.py --check    # exit 1 if stale

Output: crates/rsh-proto-smb/tests/fixtures/captured-samba-4.22.11/corpus/smb/*.yaml and README.md.
Every length field is computed. Every client value (GUID, salts, names, flags) is fixed and
fictional: nothing identifies the machine that runs the probes. The lab should adopt this set
under lab/corpus/smb (it lives in the crate because lab/ belongs to another owner).

Format v1 has no response-derived values, so no probe can reuse the server's SessionId: a
two-leg NTLM logon, a tree connect and anything after it are out of reach of fixed bytes. Those
flows are covered by the replay transcripts of tests/captured_samba.rs instead.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "tests", "fixtures", "captured-samba-4.22.11", "corpus", "smb")
NMAP_SOURCE = os.path.join(HERE, "..", "..", "..", "lab", "corpus", "postgres", "nmap.yaml")
SET = "smb"
VERSION = 1

# ------------------------------------------------------------------------------------------
# Encoders
# ------------------------------------------------------------------------------------------

CLIENT_GUID = bytes.fromhex("5253484c41425f534d42434c49454e54")  # "RSHLAB_SMBCLIENT"
SALT = bytes(range(0x20, 0x40))  # 32 fixed bytes


def nbss(payload, kind=0):
    return bytes([kind]) + len(payload).to_bytes(3, "big") + payload


def smb2_header(cmd, mid, credits=1, charge=0, flags=0, sid=0, tid=0, nxt=0, pid=0xFEFF, status=0):
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, charge, status, cmd, credits, flags, nxt, mid, pid, tid, sid)
            + b"\x00" * 16)


def pad8(b):
    return b + b"\x00" * (-len(b) % 8)


def neg_context(ctype, data):
    return struct.pack("<HHI", ctype, len(data), 0) + data


PREAUTH = neg_context(1, struct.pack("<HHH", 1, len(SALT), 1) + SALT)
ENCRYPTION = neg_context(2, struct.pack("<H", 4) + struct.pack("<4H", 2, 1, 4, 3))
SIGNING = neg_context(8, struct.pack("<H", 3) + struct.pack("<3H", 2, 1, 0))
COMPRESSION = neg_context(3, struct.pack("<HHI", 3, 0, 0) + struct.pack("<3H", 2, 1, 3))
NETNAME = neg_context(5, "fs01.northwind-trading.example".encode("utf-16-le"))
TRANSPORT = neg_context(6, struct.pack("<I", 0))


def negotiate(dialects, secmode=1, caps=0x7F, contexts=None, mid=0, credits=1, structure=36, guid=CLIENT_GUID):
    """SMB2 NEGOTIATE request message (no transport header)."""
    hdr = smb2_header(0, mid, credits=credits)
    body_fixed_len = 36
    dl = b"".join(struct.pack("<H", d) for d in dialects)
    if contexts:
        ctx_off = 64 + body_fixed_len + len(dl)
        ctx_off += -ctx_off % 8
        tail = struct.pack("<IHH", ctx_off, len(contexts), 0)
    else:
        tail = b"\x00" * 8
    body = struct.pack("<HHHHI", structure, len(dialects), secmode, 0, caps) + guid + tail + dl
    msg = hdr + body
    if contexts:
        msg = pad8(msg)
        for i, c in enumerate(contexts):
            if i:
                msg = pad8(msg)
            msg += c
    return msg


def session_setup(token, mid, sid=0, flags=0, secmode=1, credits=1, charge=0, prev=0, smb_flags=0):
    hdr = smb2_header(1, mid, credits=credits, charge=charge, sid=sid, flags=smb_flags)
    body = struct.pack("<HBBIIHHQ", 25, flags, secmode, 1, 0, 64 + 24, len(token), prev)
    return hdr + body + token


def tree_connect(path, mid, sid=0, tid=0, credits=1):
    p = path.encode("utf-16-le")
    hdr = smb2_header(3, mid, credits=credits, sid=sid, tid=tid)
    return hdr + struct.pack("<HHHH", 9, 0, 64 + 8, len(p)) + p


def simple(cmd, mid, structure, sid=0, tid=0, extra=b""):
    return smb2_header(cmd, mid, sid=sid, tid=tid) + struct.pack("<HH", structure, 0) + extra


def create(name, mid, sid=0, tid=0):
    n = name.encode("utf-16-le")
    body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x0012019F, 0, 7, 1, 0, 64 + 56, len(n), 0, 0)
    return smb2_header(5, mid, sid=sid, tid=tid) + body + (n or b"\x00")


def ioctl_validate_negotiate(mid, sid=0, tid=0):
    data = struct.pack("<I", 0x7F) + CLIENT_GUID + struct.pack("<HH", 1, 4) + struct.pack("<4H", 0x202, 0x210, 0x300, 0x302)
    body = struct.pack("<HHI", 57, 0, 0x00140204) + b"\xff" * 16 + struct.pack(
        "<IIIIIIII", 64 + 56, len(data), 0, 0, 0, 24, 1, 0)
    return smb2_header(11, mid, sid=sid, tid=tid) + body + data


# --- NTLMSSP and SPNEGO ---------------------------------------------------------------------

NTLMSSP_OID = bytes.fromhex("060a2b06010401823702020a")
KRB5_OID = bytes.fromhex("06092a864886f712010202")
MSKRB5_OID = bytes.fromhex("06092a864882f712010202")
SPNEGO_OID = bytes.fromhex("06062b0601050502")
VERSION_FIELD = bytes.fromhex("0a007c4f0000000f")  # 10.0.20348, NTLM revision 15 (illustrative client)


def der(tag, content):
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + ln + content


def ntlm_negotiate(flags=0xE2088297, version=True):
    body = b"NTLMSSP\x00" + struct.pack("<II", 1, flags) + struct.pack("<HHI", 0, 0, 0) * 2
    if version:
        body += VERSION_FIELD
    return body


def ntlm_authenticate_anonymous(flags=0xE2088A15):
    # LM response: one zero byte; everything else empty (MS-NLMP anonymous).
    off = 64 + 8
    lm = b"\x00"
    fields = struct.pack("<HHI", 1, 1, off)  # LM
    fields += struct.pack("<HHI", 0, 0, off + 1) * 5  # NT, domain, user, workstation, session key
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + struct.pack("<I", flags) + VERSION_FIELD + b"\x00" * 16 + lm


def spnego_init(mechs, token=None):
    content = der(0xA0, der(0x30, b"".join(mechs)))
    if token is not None:
        content += der(0xA2, der(0x04, token))
    return der(0x60, SPNEGO_OID + der(0xA0, der(0x30, content)))


def spnego_resp(token):
    return der(0xA1, der(0x30, der(0xA2, der(0x04, token))))


# --- SMB1 -------------------------------------------------------------------------------------

def smb1_negotiate(dialects, flags=0x18, flags2=0xC853, mid=1, pid=0xFEFF):
    hdr = b"\xffSMB" + struct.pack("<BIBH", 0x72, 0, flags, flags2) + struct.pack("<H", 0) + b"\x00" * 8 + struct.pack(
        "<HHHHH", 0, 0xFFFF, pid, 0, mid)
    data = b"".join(b"\x02" + d.encode() + b"\x00" for d in dialects)
    return hdr + struct.pack("<BH", 0, len(data)) + data


def smb1_session_setup_ext(blob, mid=2):
    hdr = b"\xffSMB" + struct.pack("<BIBH", 0x73, 0, 0x18, 0xC807) + struct.pack("<H", 0) + b"\x00" * 8 + struct.pack(
        "<HHHHH", 0, 0xFFFF, 0xFEFF, 0, mid)
    words = struct.pack("<BBBHHHHIHII", 0xFF, 0, 0, 0xFFFF, 2, 1, 0, 0, len(blob), 0, 0x800000D4)
    native = "Unix\x00Samba\x00".encode()
    data = blob + native
    return hdr + bytes([12]) + words + struct.pack("<H", len(data)) + data


def netbios_name(name, suffix=0x20):
    raw = name.upper().encode()[:15].ljust(15, b" ") + bytes([suffix])
    enc = bytes([32]) + b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 0xF)]) for c in raw) + b"\x00"
    return enc


def session_request(called, calling="RSHLAB-CLIENT"):
    return nbss(netbios_name(called) + netbios_name(calling, 0x00), kind=0x81)


# ------------------------------------------------------------------------------------------
# YAML emission
# ------------------------------------------------------------------------------------------

RECV = '{ until: "idle", idle_ms: 800, timeout_ms: 5000 }'
RECV_CLOSE = '{ until: "close", timeout_ms: 5000 }'


def q(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Probe:
    def __init__(self, pid, desc, tags, steps, service=None):
        self.id, self.desc, self.tags, self.steps, self.service = pid, desc, tags, steps, service


def send(b):
    return ("send_hex", b.hex())


def recv(close=False):
    return ("recv", RECV_CLOSE if close else RECV)


def emit_file(fname, title, probes, service="smb"):
    lines = [
        "# GENERATED by crates/rsh-proto-smb/scripts/gen-smb-corpus.py. Edit the generator and re-run it;",
        "# hand edits are overwritten.",
        f"# Set {SET}, file {fname}: {title}.",
        f"set: {SET}",
        f"version: {VERSION}",
        f"description: {q(title)}",
        f'defaults: {{ transport: "tcp", service: "{service}" }}',
        "probes:",
    ]
    for p in probes:
        lines.append(f"  - id: {p.id}")
        lines.append(f"    description: {q(p.desc)}")
        lines.append("    tags: [" + ", ".join(q(t) if ":" in t else t for t in p.tags) + "]")
        if p.service:
            lines.append(f'    service: "{p.service}"')
        lines.append("    steps:")
        for k, v in p.steps:
            if k == "send_hex":
                lines.append(f'      - send_hex: "{v}"')
            elif k == "send":
                lines.append(f"      - send: {v}")
            elif k == "recv":
                lines.append(f"      - recv: {v}")
            elif k == "sleep_ms":
                lines.append(f"      - sleep_ms: {v}")
            elif k == "close":
                lines.append(f"      - close: {v}")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------------------------
# Probe definitions
# ------------------------------------------------------------------------------------------

ALL = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
WIN_CTX = [PREAUTH, ENCRYPTION, SIGNING]


def neg_probe(pid, desc, msg, tags=("negotiate",)):
    return Probe(pid, desc, list(tags), [send(nbss(msg)), recv()])


def negotiate_probes():
    p = []
    for d in [0x0202, 0x0210, 0x0300, 0x0302]:
        p.append(neg_probe(f"neg-{d:04x}", f"NEGOTIATE offering only dialect {d:#06x}", negotiate([d]),
                           ("negotiate", "baseline", "class:negotiate")))
    p.append(neg_probe("neg-0311", "NEGOTIATE 3.1.1 only, with pre-auth, encryption and signing contexts",
                       negotiate([0x0311], contexts=WIN_CTX), ("negotiate", "baseline", "class:negotiate")))
    p.append(neg_probe("neg-all", "NEGOTIATE 2.0.2 to 3.1.1 with pre-auth, encryption and signing contexts",
                       negotiate(ALL, contexts=WIN_CTX), ("negotiate", "baseline", "class:negotiate")))
    p.append(neg_probe("neg-all-reversed", "NEGOTIATE with the dialect list in descending order",
                       negotiate(list(reversed(ALL)), contexts=WIN_CTX), ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-2x-3x-no311", "NEGOTIATE 2.0.2 to 3.0.2 (no 3.1.1)", negotiate(ALL[:4]),
                       ("negotiate", "baseline", "class:negotiate")))
    p.append(neg_probe("neg-smb3-only", "NEGOTIATE 3.0 and 3.0.2 only", negotiate([0x0300, 0x0302]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-preauth-only", "NEGOTIATE 3.1.1 with the pre-auth context only",
                       negotiate([0x0311], contexts=[PREAUTH]), ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-all-contexts",
                       "NEGOTIATE 3.1.1 with pre-auth, encryption, compression, netname, transport and signing contexts",
                       negotiate(ALL, contexts=[PREAUTH, ENCRYPTION, COMPRESSION, NETNAME, TRANSPORT, SIGNING]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-no-contexts", "NEGOTIATE 3.1.1 without any negotiate context",
                       negotiate([0x0311]), ("negotiate", "malformed")))
    p.append(neg_probe("neg-0311-bad-hash", "NEGOTIATE 3.1.1 whose pre-auth context offers only hash 2",
                       negotiate([0x0311], contexts=[neg_context(1, struct.pack("<HHH", 1, 32, 2) + SALT)]),
                       ("negotiate", "malformed")))
    p.append(neg_probe("neg-0311-unknown-cipher", "NEGOTIATE 3.1.1 offering only an unknown cipher",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(2, struct.pack("<HH", 1, 9))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-gcm128-only", "NEGOTIATE 3.1.1 offering AES-128-GCM only",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(2, struct.pack("<HH", 1, 2))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-hmac-signing", "NEGOTIATE 3.1.1 offering HMAC-SHA256 signing only",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(8, struct.pack("<HH", 1, 0))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-cipher-ccm-first", "NEGOTIATE 3.1.1 offering AES-128-CCM before AES-128-GCM",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(2, struct.pack("<HHH", 2, 1, 2))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-cipher-256", "NEGOTIATE 3.1.1 offering AES-256-CCM before AES-256-GCM",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(2, struct.pack("<HHH", 2, 3, 4))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-signing-cmac-first", "NEGOTIATE 3.1.1 offering AES-CMAC before AES-GMAC signing",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(8, struct.pack("<HHH", 2, 1, 2))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-signing-hmac-cmac", "NEGOTIATE 3.1.1 offering HMAC-SHA256 before AES-CMAC signing",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(8, struct.pack("<HHH", 2, 0, 1))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-signing-unknown", "NEGOTIATE 3.1.1 offering only an unknown signing algorithm",
                       negotiate([0x0311], contexts=[PREAUTH, neg_context(8, struct.pack("<HH", 1, 7))]),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-0311-dup-preauth", "NEGOTIATE 3.1.1 with two pre-auth contexts",
                       negotiate([0x0311], contexts=[PREAUTH, PREAUTH]), ("negotiate", "malformed")))
    p.append(neg_probe("neg-unknown-dialect", "NEGOTIATE offering only the unknown dialect 0x0222",
                       negotiate([0x0222]), ("negotiate", "malformed")))
    p.append(neg_probe("neg-wildcard-dialect", "NEGOTIATE offering only 0x02FF", negotiate([0x02FF]),
                       ("negotiate", "malformed")))
    p.append(neg_probe("neg-zero-dialects", "NEGOTIATE with a dialect count of zero", negotiate([]),
                       ("negotiate", "malformed")))
    p.append(neg_probe("neg-signing-required", "NEGOTIATE with SecurityMode signing required",
                       negotiate(ALL[:4], secmode=2), ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-caps-zero", "NEGOTIATE with no client capabilities and SecurityMode 0",
                       negotiate([0x0210, 0x0300], secmode=0, caps=0), ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-credits-64", "NEGOTIATE asking for 64 credits", negotiate(ALL[:4], credits=64),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-mid-7", "NEGOTIATE with MessageId 7", negotiate(ALL[:4], mid=7),
                       ("negotiate", "class:negotiate")))
    p.append(neg_probe("neg-bad-structure-size", "NEGOTIATE with StructureSize 37",
                       negotiate(ALL[:4], structure=37), ("negotiate", "malformed")))
    p.append(neg_probe("neg-truncated", "NEGOTIATE cut after 10 body bytes", negotiate(ALL[:4])[:74],
                       ("negotiate", "malformed")))
    p.append(neg_probe("neg-dialects-past-end", "NEGOTIATE whose dialect count runs past the message",
                       negotiate(ALL[:2])[:-2] + b"", ("negotiate", "malformed")))
    p.append(Probe("neg-twice", "Two NEGOTIATE requests on one connection", ["negotiate", "malformed"],
                   [send(nbss(negotiate(ALL[:4], mid=0))), recv(), send(nbss(negotiate(ALL[:4], mid=1))), recv()]))
    p.append(Probe("neg-0311-then-0202", "NEGOTIATE 3.1.1, then NEGOTIATE 2.0.2 on the same connection",
                   ["negotiate", "malformed"],
                   [send(nbss(negotiate([0x0311], contexts=WIN_CTX, mid=0))), recv(),
                    send(nbss(negotiate([0x0202], mid=1))), recv()]))
    return p


def smb1_probes():
    p = []
    p.append(neg_probe("smb1-ntlm012", "SMB1 NEGOTIATE offering only NT LM 0.12", smb1_negotiate(["NT LM 0.12"]),
                       ("smb1", "class:smb1")))
    p.append(neg_probe("smb1-legacy-dialects", "SMB1 NEGOTIATE with the LANMAN dialects of old scanners",
                       smb1_negotiate(["PC NETWORK PROGRAM 1.0", "LANMAN1.0", "Windows for Workgroups 3.1a",
                                       "LM1.2X002", "LANMAN2.1", "NT LM 0.12"]), ("smb1", "class:smb1")))
    p.append(neg_probe("smb1-2002", "SMB1 NEGOTIATE offering NT LM 0.12 and SMB 2.002",
                       smb1_negotiate(["NT LM 0.12", "SMB 2.002"]), ("smb1", "baseline", "class:smb1")))
    p.append(neg_probe("smb1-wildcard", "SMB1 NEGOTIATE offering NT LM 0.12, SMB 2.002 and SMB 2.???",
                       smb1_negotiate(["NT LM 0.12", "SMB 2.002", "SMB 2.???"]), ("smb1", "baseline", "class:smb1")))
    p.append(neg_probe("smb1-wildcard-only", "SMB1 NEGOTIATE offering only SMB 2.???",
                       smb1_negotiate(["SMB 2.???"]), ("smb1", "class:smb1")))
    p.append(neg_probe("smb1-no-unicode", "SMB1 NEGOTIATE (NT LM 0.12) without Unicode or extended security",
                       smb1_negotiate(["NT LM 0.12"], flags2=0x0001), ("smb1", "class:smb1")))
    p.append(Probe("smb1-wildcard-then-smb2", "SMB1 NEGOTIATE with SMB 2.???, then SMB2 NEGOTIATE (Windows and macOS clients)",
                   ["smb1", "baseline", "negotiate"],
                   [send(nbss(smb1_negotiate(["NT LM 0.12", "SMB 2.002", "SMB 2.???"]))), recv(),
                    send(nbss(negotiate(ALL, contexts=WIN_CTX, mid=1))), recv()]))
    p.append(Probe("smb1-2002-then-session-setup", "SMB1 NEGOTIATE with SMB 2.002, then SMB2 SESSION_SETUP",
                   ["smb1", "session"],
                   [send(nbss(smb1_negotiate(["NT LM 0.12", "SMB 2.002"]))), recv(),
                    send(nbss(session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1))), recv()]))
    p.append(neg_probe("smb1-session-setup-first", "SMB1 SESSION_SETUP_ANDX before any negotiate",
                       smb1_session_setup_ext(ntlm_negotiate()), ("smb1", "malformed")))
    p.append(neg_probe("smb1-echo-first", "SMB1 ECHO before any negotiate",
                       b"\xffSMB" + struct.pack("<BIBH", 0x2B, 0, 0x18, 0xC801) + b"\x00" * 12 + struct.pack(
                           "<HHHH", 0, 0xFEFF, 0, 1) + struct.pack("<BHH", 1, 1, 4) + b"ping", ("smb1", "malformed")))
    p.append(neg_probe("smb1-truncated", "SMB1 header only (32 bytes)", smb1_negotiate(["NT LM 0.12"])[:32],
                       ("smb1", "malformed")))
    return p


def session_probes():
    p = []
    neg311 = nbss(negotiate(ALL, contexts=WIN_CTX, mid=0))
    neg302 = nbss(negotiate(ALL[:4], mid=0))
    neg202 = nbss(negotiate([0x0202], mid=0))

    def two(pid, desc, first, msg, tags):
        return Probe(pid, desc, tags, [send(first), recv(), send(nbss(msg)), recv()])

    p.append(two("ss-spnego-ntlm-311", "3.1.1, then SESSION_SETUP with SPNEGO NegTokenInit (NTLMSSP NEGOTIATE)",
                 neg311, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1),
                 ["session", "baseline", "class:session"]))
    p.append(two("ss-spnego-ntlm-302", "3.0.2, then SESSION_SETUP with SPNEGO NegTokenInit (NTLMSSP NEGOTIATE)",
                 neg302, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1),
                 ["session", "baseline", "class:session"]))
    p.append(two("ss-spnego-ntlm-202", "2.0.2, then SESSION_SETUP with SPNEGO NegTokenInit (NTLMSSP NEGOTIATE)",
                 neg202, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1),
                 ["session", "class:session"]))
    p.append(two("ss-raw-ntlm", "3.0.2, then SESSION_SETUP with a raw NTLMSSP NEGOTIATE (Impacket style)",
                 neg302, session_setup(ntlm_negotiate(0xE2088297), mid=1), ["session", "baseline", "class:session"]))
    p.append(two("ss-raw-ntlm-minimal-flags", "SESSION_SETUP with a raw NTLMSSP NEGOTIATE, Unicode and NTLM flags only",
                 neg302, session_setup(ntlm_negotiate(0x00000201, version=False), mid=1), ["session", "class:session"]))
    p.append(two("ss-raw-ntlm-oem", "SESSION_SETUP with a raw NTLMSSP NEGOTIATE, OEM and request-target only",
                 neg302, session_setup(ntlm_negotiate(0x00000206, version=False), mid=1), ["session", "class:session"]))
    p.append(two("ss-raw-ntlm-anonymous-flag", "SESSION_SETUP with NTLMSSP NEGOTIATE carrying the anonymous flag (macOS -a)",
                 neg302, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate(0x02000A05, version=False)), mid=1),
                 ["session", "class:session"]))
    for pid, flags, what in [
        ("ss-raw-ntlm-no-ntlm-flag", 0x00000005, "Unicode and request-target, no NTLM flag"),
        ("ss-raw-ntlm-unicode-only", 0x00000001, "Unicode only"),
        ("ss-raw-ntlm-lmkey-no-ess", 0x00000295, "LM_KEY and sign without extended session security"),
        ("ss-raw-ntlm-keyexch-no-128", 0x40000215, "key exchange without 128/56"),
        ("ss-raw-ntlm-seal-datagram", 0x00000275, "sign, seal and datagram"),
        ("ss-raw-ntlm-identify-nonnt", 0x00500205, "identify and non-NT session key"),
        ("ss-raw-ntlm-oem-supplied", 0x00003207, "OEM domain and workstation supplied"),
        ("ss-raw-ntlm-target-info-only", 0x00800201, "target-info without request-target"),
    ]:
        p.append(two(pid, f"SESSION_SETUP with a raw NTLMSSP NEGOTIATE: {what} ({flags:#010x})",
                     neg302, session_setup(ntlm_negotiate(flags, version=False), mid=1), ["session", "class:session"]))
    p.append(two("ss-first-leg-credits-8", "SESSION_SETUP first leg asking for 8 credits",
                 neg302, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1, credits=8),
                 ["session", "credits", "class:session"]))
    p.append(two("ss-spnego-krb-first", "SESSION_SETUP with mechs Kerberos then NTLMSSP and an NTLMSSP token",
                 neg302, session_setup(spnego_init([MSKRB5_OID, KRB5_OID, NTLMSSP_OID], ntlm_negotiate()), mid=1),
                 ["session", "class:session"]))
    p.append(two("ss-spnego-krb-only", "SESSION_SETUP with a SPNEGO NegTokenInit listing Kerberos only, no token",
                 neg302, session_setup(spnego_init([KRB5_OID]), mid=1), ["session", "malformed"]))
    p.append(two("ss-spnego-no-token", "SESSION_SETUP with a SPNEGO NegTokenInit listing NTLMSSP, no token",
                 neg302, session_setup(spnego_init([NTLMSSP_OID]), mid=1), ["session", "class:session"]))
    p.append(two("ss-empty-token", "SESSION_SETUP with an empty security buffer", neg302,
                 session_setup(b"", mid=1), ["session", "malformed"]))
    p.append(two("ss-garbage-token", "SESSION_SETUP with 32 bytes of garbage", neg302,
                 session_setup(bytes(range(0x41, 0x61)), mid=1), ["session", "malformed"]))
    p.append(two("ss-ntlm-auth-first", "SESSION_SETUP with an anonymous NTLMSSP AUTHENTICATE and no prior challenge",
                 neg302, session_setup(ntlm_authenticate_anonymous(), mid=1), ["session", "malformed"]))
    p.append(two("ss-spnego-resp-first", "SESSION_SETUP with a SPNEGO negTokenResp as the first token",
                 neg302, session_setup(spnego_resp(ntlm_authenticate_anonymous()), mid=1), ["session", "malformed"]))
    p.append(two("ss-unknown-session", "SESSION_SETUP on SessionId 0x1234 that was never issued",
                 neg302, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1, sid=0x1234),
                 ["session", "malformed"]))
    p.append(two("ss-binding", "SESSION_SETUP with the binding flag and SessionId 0x1234 on 3.0.2",
                 neg302, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1, sid=0x1234, flags=1),
                 ["session", "malformed"]))
    p.append(two("ss-signing-required", "SESSION_SETUP with SecurityMode signing required",
                 neg302, session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1, secmode=2),
                 ["session", "class:session"]))
    p.append(two("ss-bad-structure-size", "SESSION_SETUP with StructureSize 24", neg302,
                 session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1)[:64] + struct.pack("<H", 24)
                 + session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1)[66:], ["session", "malformed"]))
    p.append(two("ss-buffer-past-end", "SESSION_SETUP whose security buffer runs past the message", neg302,
                 session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=1)[:-8], ["session", "malformed"]))
    tok = spnego_init([NTLMSSP_OID], ntlm_negotiate())
    p.append(Probe("ss-two-sessions", "Two SESSION_SETUP first legs on one connection", ["session", "class:session"],
                   [send(neg302), recv(), send(nbss(session_setup(tok, mid=1))), recv(),
                    send(nbss(session_setup(tok, mid=2))), recv()]))
    first = session_setup(ntlm_negotiate(0xE2088297), mid=1, credits=1)
    compound = pad8(first)
    compound = compound[:20] + struct.pack("<I", len(compound)) + compound[24:]
    second = session_setup(ntlm_authenticate_anonymous(), mid=2, sid=0xFFFFFFFFFFFFFFFF, smb_flags=0x4)
    p.append(two("ss-compound-anonymous", "Compound of an NTLMSSP NEGOTIATE leg and a related anonymous AUTHENTICATE leg",
                 neg302, compound + second, ["session", "malformed"]))
    return p


def unauth_probes():
    p = []
    neg = nbss(negotiate(ALL[:4], mid=0))

    def two(pid, desc, msg, tags=("unauthenticated",)):
        return Probe(pid, desc, list(tags), [send(neg), recv(), send(nbss(msg)), recv()])

    p.append(two("tree-ipc-no-session", "TREE_CONNECT \\\\fs01\\IPC$ with SessionId 0",
                 tree_connect("\\\\fs01.northwind-trading.example\\IPC$", 1), ("unauthenticated", "class:unauth")))
    p.append(two("tree-ipc-fake-session", "TREE_CONNECT \\\\fs01\\IPC$ with a SessionId that was never issued",
                 tree_connect("\\\\fs01.northwind-trading.example\\IPC$", 1, sid=0x0000000012345678),
                 ("unauthenticated", "class:unauth")))
    p.append(two("tree-public-no-session", "TREE_CONNECT \\\\fs01\\public with SessionId 0",
                 tree_connect("\\\\fs01.northwind-trading.example\\public", 1), ("unauthenticated", "class:unauth")))
    p.append(two("echo-no-session", "ECHO after NEGOTIATE, SessionId 0", simple(13, 1, 4),
                 ("unauthenticated", "class:unauth")))
    p.append(two("echo-credits-8", "ECHO asking for 8 credits", smb2_header(13, 1, credits=8) + struct.pack("<HH", 4, 0),
                 ("unauthenticated", "credits", "class:unauth")))
    p.append(two("echo-mid-reused", "ECHO reusing the MessageId of the NEGOTIATE", simple(13, 0, 4),
                 ("unauthenticated", "credits", "malformed")))
    p.append(two("echo-mid-ungranted", "ECHO with a MessageId that was never granted", simple(13, 5, 4),
                 ("unauthenticated", "credits", "malformed")))
    p.append(two("logoff-no-session", "LOGOFF with SessionId 0", simple(2, 1, 4), ("unauthenticated", "class:unauth")))
    p.append(two("logoff-fake-session", "LOGOFF with a SessionId that was never issued", simple(2, 1, 4, sid=0x5678),
                 ("unauthenticated", "class:unauth")))
    p.append(two("create-no-session", "CREATE srvsvc with SessionId 0 and TreeId 1", create("srvsvc", 1, tid=1),
                 ("unauthenticated", "class:unauth")))
    p.append(two("ioctl-validate-no-session", "IOCTL FSCTL_VALIDATE_NEGOTIATE_INFO with SessionId 0",
                 ioctl_validate_negotiate(1), ("unauthenticated", "class:unauth")))
    p.append(two("tree-disconnect-no-session", "TREE_DISCONNECT with SessionId 0 and TreeId 1",
                 simple(4, 1, 4, tid=1), ("unauthenticated", "class:unauth")))
    p.append(two("unknown-command-0x13", "Command 0x0013 (beyond OPLOCK_BREAK) after NEGOTIATE",
                 simple(0x13, 1, 4), ("unauthenticated", "malformed")))
    p.append(two("cancel-no-session", "CANCEL after NEGOTIATE", simple(12, 1, 4), ("unauthenticated", "malformed")))
    p.append(two("oplock-break-no-session", "OPLOCK_BREAK acknowledgement with SessionId 0",
                 smb2_header(18, 1) + struct.pack("<HBB I", 24, 0, 0, 0) + b"\xff" * 16, ("unauthenticated", "malformed")))
    p.append(neg_probe("tree-before-negotiate", "TREE_CONNECT as the first message of the connection",
                       tree_connect("\\\\fs01.northwind-trading.example\\IPC$", 0), ("unauthenticated", "malformed")))
    p.append(neg_probe("echo-before-negotiate", "ECHO as the first message of the connection", simple(13, 0, 4),
                       ("unauthenticated", "malformed")))
    p.append(neg_probe("session-setup-before-negotiate", "SESSION_SETUP as the first message of the connection",
                       session_setup(spnego_init([NTLMSSP_OID], ntlm_negotiate()), mid=0),
                       ("unauthenticated", "malformed")))
    return p


def transport_probes():
    p = []
    p.append(Probe("netbios-session-request-smbserver", "NetBIOS session request for *SMBSERVER, then NEGOTIATE",
                   ["transport", "netbios"],
                   [send(session_request("*SMBSERVER")), recv(), send(nbss(negotiate(ALL[:4]))), recv()]))
    p.append(Probe("netbios-session-request-name", "NetBIOS session request for NWT-FS01, then NEGOTIATE",
                   ["transport", "netbios"],
                   [send(session_request("NWT-FS01")), recv(), send(nbss(negotiate(ALL[:4]))), recv()]))
    p.append(Probe("netbios-session-request-other", "NetBIOS session request for an unrelated name",
                   ["transport", "netbios"], [send(session_request("OTHERHOST")), recv(), send(nbss(negotiate(ALL[:4]))),
                                              recv()]))
    p.append(Probe("netbios-session-request-139", "Port 139: session request for *SMBSERVER, then NEGOTIATE",
                   ["transport", "netbios", "port:139"],
                   [send(session_request("*SMBSERVER")), recv(), send(nbss(negotiate(ALL, contexts=WIN_CTX))), recv()],
                   service="netbios-ssn"))
    p.append(Probe("netbios-session-request-139-other", "Port 139: session request for an unrelated name",
                   ["transport", "netbios", "port:139"],
                   [send(session_request("OTHERHOST")), recv(), send(nbss(negotiate(ALL[:4]))), recv()],
                   service="netbios-ssn"))
    p.append(Probe("direct-139", "Port 139: NEGOTIATE without a NetBIOS session request", ["transport", "port:139"],
                   [send(nbss(negotiate(ALL[:4]))), recv()], service="netbios-ssn"))
    p.append(Probe("keepalive-then-negotiate", "NetBIOS keep-alive (type 0x85), then NEGOTIATE", ["transport"],
                   [send(bytes.fromhex("85000000")), recv(), send(nbss(negotiate(ALL[:4]))), recv()]))
    p.append(Probe("bad-transport-type", "Transport message type 0x82 from the client", ["transport", "malformed"],
                   [send(bytes.fromhex("82000000")), recv()]))
    p.append(Probe("zero-length-frame", "A session message of length zero", ["transport", "malformed"],
                   [send(bytes.fromhex("00000000")), recv()]))
    p.append(Probe("oversized-frame", "A session message declaring 0xFFFFFF bytes, then 64 bytes and a close",
                   ["transport", "malformed"],
                   [send(bytes.fromhex("00ffffff") + negotiate(ALL[:4])[:64]), recv()]))
    p.append(neg_probe("bad-protocol-id", "SMB2 NEGOTIATE with protocol id FE 'SMC'",
                       b"\xfeSMC" + negotiate(ALL[:4])[4:], ("transport", "malformed")))
    p.append(neg_probe("transform-header", "An SMB3 transform header (0xFD 'SMB') as the first message",
                       b"\xfdSMB" + b"\x00" * 48 + b"\x00" * 16, ("transport", "malformed")))
    p.append(neg_probe("compression-header", "An SMB3 compression transform header (0xFC 'SMB')",
                       b"\xfcSMB" + struct.pack("<IHHI", 64, 0, 0, 0) + b"\x00" * 64, ("transport", "malformed")))
    p.append(neg_probe("smb2-header-only", "An SMB2 header cut to 40 bytes", negotiate(ALL[:4])[:40],
                       ("transport", "malformed")))
    p.append(Probe("http-get", "An HTTP request on the SMB port", ["transport", "malformed"],
                   [send(b"GET / HTTP/1.0\r\n\r\n"), recv()]))
    return p


def nmap_probes():
    """nmap service probes taken from the lab's generated nmap.yaml (NPSL, see lab/tools/README.md)."""
    keep = {"nmap-null", "nmap-smbprogneg", "nmap-genericlines", "nmap-getrequest", "nmap-rpccheck",
            "nmap-dnsversionbindreqtcp", "nmap-helprequest", "nmap-tlssessionreq"}
    probes = []
    cur = None
    for line in open(NMAP_SOURCE):
        s = line.rstrip("\n")
        if s.startswith("  - id: "):
            cur = {"id": s[8:], "steps": []}
            probes.append(cur)
        elif cur and s.startswith("    description: "):
            cur["desc"] = s[17:].strip('"')
        elif cur and s.startswith("    tags: "):
            cur["tags"] = s[10:]
        elif cur and s.startswith("      - send_hex: "):
            cur["steps"].append(("send_hex", s[18:].strip('"')))
        elif cur and s.startswith("      - send: "):
            cur["steps"].append(("send", s[14:]))
        elif cur and s.startswith("      - recv: "):
            cur["steps"].append(("recv", s[14:]))
    out = []
    for pr in probes:
        if pr["id"] not in keep:
            continue
        tags = [t.strip().strip('"') for t in pr["tags"].strip("[]").split(",")]
        steps = []
        for k, v in pr["steps"]:
            steps.append((k, v))
        out.append(Probe(pr["id"], pr["desc"], tags, steps))
    return out


def readme(files):
    lines = [
        "<!-- GENERATED by crates/rsh-proto-smb/scripts/gen-smb-corpus.py; do not edit -->",
        f"# Probe set `{SET}` (version {VERSION})",
        "",
        "SMB 1/2/3 probes that need no response-derived value: NEGOTIATE in every dialect and with",
        "malformed variants, SMB1 NEGOTIATE, the first SESSION_SETUP leg (NTLMSSP and SPNEGO variants),",
        "requests scanners send without a session, NetBIOS session service handling, transport errors and",
        "a few nmap service probes.",
        "",
        "Format: lab/corpus/FORMAT.md v1. Generated; edit the generator, not the YAML. Proposed for",
        "adoption as `lab/corpus/smb`.",
        "",
        "Fixed client values: ClientGuid `RSHLAB_SMBCLIENT`, pre-auth salt 0x20..0x3F, NTLM version",
        "10.0.20348 rev 15, NetBIOS calling name `RSHLAB-CLIENT`, no workstation or user names.",
        "",
        "Not reachable with format v1 (no response-derived values): the second SESSION_SETUP leg with the",
        "server's SessionId, so no completed logon, tree connect, pipe or file operation. Those are",
        "covered by the replay transcripts of `tests/captured_samba.rs`.",
        "",
    ]
    total = sum(len(p) for _, _, p, _ in files)
    lines.append(f"{total} probes in {len(files)} files.")
    lines.append("")
    for fname, title, probes, service in files:
        lines.append(f"## {fname} — {title}")
        lines.append("")
        lines.append(f"Defaults: transport `tcp`, service `{service}`. {len(probes)} probes.")
        lines.append("")
        lines.append("| id | tags | description |")
        lines.append("|---|---|---|")
        for pr in probes:
            lines.append(f"| `{pr.id}` | {' '.join(pr.tags)} | {pr.desc.replace('|', '/')} |")
        lines.append("")
    return "\n".join(lines)


def main():
    files = [
        ("negotiate.yaml", "SMB2 NEGOTIATE in each dialect, contexts, malformed variants", negotiate_probes(), "smb"),
        ("session.yaml", "SESSION_SETUP first legs: SPNEGO and raw NTLMSSP variants, malformed tokens",
         session_probes(), "smb"),
        ("smb1.yaml", "SMB1 NEGOTIATE and other SMB1 messages", smb1_probes(), "smb"),
        ("transport.yaml", "NetBIOS session service, framing and protocol identifier errors", transport_probes(),
         "smb"),
        ("unauthenticated.yaml", "Requests without a session, and before NEGOTIATE", unauth_probes(), "smb"),
        ("nmap.yaml", "nmap instrumentisto/nmap:7.98 service probes sent to SMB ports by -sV (subset)",
         nmap_probes(), "smb"),
    ]
    ids = set()
    for _, _, probes, _ in files:
        for pr in probes:
            assert pr.id not in ids, pr.id
            ids.add(pr.id)
    outputs = {fname: emit_file(fname, title, probes, service) for fname, title, probes, service in files}
    outputs["README.md"] = readme(files)
    check = "--check" in sys.argv
    stale = False
    os.makedirs(OUT, exist_ok=True)
    for fname, text in outputs.items():
        path = os.path.join(OUT, fname)
        old = open(path).read() if os.path.exists(path) else None
        if old != text:
            stale = True
            if not check:
                with open(path, "w") as f:
                    f.write(text)
    if check and stale:
        print("smb corpus is stale; re-run gen-smb-corpus.py")
        sys.exit(1)
    print(f"{sum(len(p) for _, _, p, _ in files)} probes")


if __name__ == "__main__":
    main()
