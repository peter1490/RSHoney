"""Which requests smbd refuses for want of a signature, and which answers it signs.

    python3 signing_probe.py HOST PORT signing.json

Run in a container with impacket 0.12.0 (rsh-proto-smb-tools:1) on the reference's network.
For every dialect, a session is set up with raw NTLMSSP as the anonymous user, as an unknown
account (guest) and as jsmith; then TREE_CONNECT, ECHO and LOGOFF are sent unsigned, signed with
the session's signing key and signed with a wrong key. For guest sessions the signing key is the
one derived from an all-zero session key; for anonymous sessions it is derived from all zeros or,
with key exchange ("-kx"), from the key the client sent encrypted with an all-zero one.
"""
import hashlib
import hmac
import json
import os
import socket
import struct
import sys

from Cryptodome.Cipher import AES, ARC4
from Cryptodome.Hash import CMAC
from impacket import ntlm

HOST, PORT, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ZERO = b"\0" * 16
CHOSEN = b"\x55" * 16
KEY_EXCHANGE = 0x40000000
PATH = "\\\\fs01\\public".encode("utf-16-le")


def kdf(key, label, context):
    return hmac.new(key, b"\0\0\0\1" + label + b"\0" + context + b"\0\0\0\x80",
                    hashlib.sha256).digest()[:16]


class Conn:
    def __init__(self, dialect):
        self.dialect = dialect
        self.sock = socket.create_connection((HOST, PORT), timeout=10)
        self.mid, self.sid, self.preauth, self.key = 0, 0, b"\0" * 64, ZERO
        contexts, count = b"", 0
        if dialect == 0x311:
            data = struct.pack("<HHH", 1, 32, 1) + os.urandom(32)
            contexts, count = struct.pack("<HHI", 1, len(data), 0) + data, 1
        pad = (8 - (64 + 38) % 8) % 8
        body = struct.pack("<HHHHI16sIHH", 36, 1, 1, 0, 0x7F, b"g" * 16,
                           64 + 38 + pad if count else 0, count, 0)
        body += struct.pack("<H", dialect) + b"\0" * pad + contexts
        status, request, response = self.send(0, body, None)
        assert status == 0, hex(status)
        self.hash(request)
        self.hash(response)

    def hash(self, message):
        self.preauth = hashlib.sha512(self.preauth + message).digest()

    def signature(self, key, message):
        zeroed = message[:48] + b"\0" * 16 + message[64:]
        if self.dialect < 0x300:
            return hmac.new(key, zeroed, hashlib.sha256).digest()[:16]
        mac = CMAC.new(key, ciphermod=AES)
        mac.update(zeroed)
        return mac.digest()

    def signing_key(self, session_key):
        if self.dialect < 0x300:
            return session_key
        if self.dialect < 0x311:
            return kdf(session_key, b"SMB2AESCMAC\0", b"SmbSign\0")
        return kdf(session_key, b"SMBSigningKey\0", self.preauth)

    def send(self, command, body, key):
        head = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, 0, command, 31,
                           8 if key else 0, 0, self.mid, 0xFEFF, 0, self.sid, b"\0" * 16)
        self.mid += 1
        message = head + body
        if key:
            message = message[:48] + self.signature(key, message) + message[64:]
        self.sock.sendall(struct.pack(">I", len(message)) + message)
        raw = b""
        while len(raw) < 4 or len(raw) < 4 + int.from_bytes(raw[1:4], "big"):
            chunk = self.sock.recv(65536)
            if not chunk:
                raise SystemExit("connection closed")
            raw += chunk
        response = raw[4:]
        return struct.unpack_from("<I", response, 8)[0], message, response

    def setup(self, token, security_mode):
        body = struct.pack("<HBBIIHHQ", 25, 0, security_mode, 0, 0, 64 + 24, len(token), 0) + token
        status, request, response = self.send(1, body, None)
        self.hash(request)
        if status == 0xC0000016:
            self.hash(response)
        self.sid = struct.unpack_from("<Q", response, 40)[0]
        offset, length = struct.unpack_from("<HH", response, 68)
        return status, response[offset:offset + length], response

    def signed(self, response, request=None):
        """"key": signed with the session's signing key. "no": not signed. Otherwise the signed
        flag is set over "zero" bytes or something "other"."""
        if not struct.unpack_from("<I", response, 16)[0] & 8:
            return "no"
        if self.signature(self.key, response) == response[48:64]:
            return "key"
        if request is not None and response[48:64] == request[48:64]:
            return "request's"
        return "zero" if response[48:64] == b"\0" * 16 else "other"


def logon(conn, who, security_mode):
    who, key_exchange = who.removesuffix("-kx"), who.endswith("-kx")
    status, blob, _ = conn.setup(
        b"NTLMSSP\0" + struct.pack("<IIQQ", 1, 0xE0888215, 0, 0), security_mode)
    assert status == 0xC0000016, hex(status)
    flags = struct.unpack_from("<I", blob, 20)[0] & ~KEY_EXCHANGE
    session_key = ZERO
    if who == "anonymous":
        fields = [b"\0", b"", b"", b"", "PROBE".encode("utf-16-le"), b""]
        flags |= 0x800
    else:
        user, password = ("jsmith", "Northwind2026!") if who == "user" else ("nosuch", "whatever")
        server = blob[24:32]
        length = struct.unpack_from("<H", blob, 40)[0]
        offset = struct.unpack_from("<I", blob, 44)[0]
        temp = (b"\x01\x01" + b"\0" * 14 + b"\xaa" * 8 + b"\0" * 4
                + blob[offset:offset + length] + b"\0" * 4)
        owf = ntlm.NTOWFv2(user, password, "NORTHWIND")
        proof = hmac.new(owf, server + temp, hashlib.md5).digest()
        if who == "user":
            session_key = hmac.new(owf, proof, hashlib.md5).digest()
        fields = [b"\0" * 24, proof + temp, "NORTHWIND".encode("utf-16-le"),
                  user.encode("utf-16-le"), "PROBE".encode("utf-16-le"), b""]
    if key_exchange:
        # The key exchange key is all zero for an anonymous logon, and the client's own for a
        # password; a guest's password is not known to the server.
        exchange = ZERO
        if who != "anonymous":
            exchange = hmac.new(owf, proof, hashlib.md5).digest()
        fields[5] = ARC4.new(exchange).encrypt(CHOSEN)
        flags |= KEY_EXCHANGE
        if who != "guest":
            session_key = CHOSEN
    head, payload, position = b"NTLMSSP\0" + struct.pack("<I", 3), b"", 64
    for field in fields:
        head += struct.pack("<HHI", len(field), len(field), position)
        payload += field
        position += len(field)
    status, _, response = conn.setup(head + struct.pack("<I", flags) + payload, security_mode)
    conn.key = conn.signing_key(session_key)
    return status, response


STEPS = [
    ("tree_connect", "unsigned"), ("tree_connect", "signed"), ("tree_connect", "wrong"),
    ("tree_connect", "unsigned"), ("echo", "unsigned"), ("echo", "signed"), ("echo", "wrong"),
    ("logoff", "wrong"), ("logoff", "unsigned"), ("logoff", "signed"),
]

cases = []
for dialect in (0x202, 0x210, 0x300, 0x302, 0x311):
    for who in ("anonymous", "anonymous-kx", "guest", "guest-kx", "user"):
        for security_mode in (1, 2):
            conn = Conn(dialect)
            status, response = logon(conn, who, security_mode)
            case = {"case": "%x-%s-mode%d" % (dialect, who, security_mode), "dialect": dialect,
                    "who": who, "security_mode": security_mode,
                    "setup": "0x%08X" % status, "setup_answer": conn.signed(response), "steps": []}
            for command, signing in STEPS:
                body = (struct.pack("<HHHH", 9, 0, 72, len(PATH)) + PATH
                        if command == "tree_connect" else struct.pack("<HH", 4, 0))
                key = {"unsigned": None, "signed": conn.key, "wrong": b"w" * 16}[signing]
                code = {"tree_connect": 3, "echo": 13, "logoff": 2}[command]
                status, request, response = conn.send(code, body, key)
                case["steps"].append({"command": command, "signing": signing,
                                      "status": "0x%08X" % status,
                                      "answer": conn.signed(response, request)})
            conn.sock.close()
            cases.append(case)
            print(case["case"], case["setup"], case["setup_answer"],
                  " ".join("%s:%s" % (s["status"][-2:], s["answer"]) for s in case["steps"]))
# A SessionId the server never gave out.
for dialect in (0x202, 0x210, 0x300, 0x302, 0x311):
    conn = Conn(dialect)
    conn.sid = 0x1122334455667788
    case = {"case": "%x-unknown-session" % dialect, "dialect": dialect, "who": "unknown",
            "security_mode": 1, "setup": "", "setup_answer": "", "steps": []}
    for command in ("tree_connect", "logoff"):
        for signing in ("unsigned", "wrong"):
            body = (struct.pack("<HHHH", 9, 0, 72, len(PATH)) + PATH
                    if command == "tree_connect" else struct.pack("<HH", 4, 0))
            code = {"tree_connect": 3, "logoff": 2}[command]
            status, request, response = conn.send(
                code, body, None if signing == "unsigned" else b"w" * 16)
            case["steps"].append({"command": command, "signing": signing,
                                  "status": "0x%08X" % status,
                                  "answer": conn.signed(response, request)})
    conn.sock.close()
    cases.append(case)
    print(case["case"], " ".join("%s:%s" % (s["status"][-2:], s["answer"]) for s in case["steps"]))
with open(OUT, "w") as f:
    json.dump({"cases": cases}, f, indent=1)
    f.write("\n")
