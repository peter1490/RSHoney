#!/usr/bin/env python3
"""Reference values from independent implementations, for the honeytoken tests.

Challenge-response exchanges come from client libraries (smtplib, poplib, impacket, PyMySQL,
passlib, scramp, requests, and MIT libkrb5 for the Kerberos AES types) and password hashes
from libxcrypt, argon2-cffi, python-bcrypt, passlib and impacket. Where no library covers a variant, the RFC formula is computed with
hashlib and the entry says so (`source`). All passwords are invented.

    docker build -t rsh-honeytoken-vectors -f Dockerfile.vectors .
    docker run --rm --network none -v "$PWD":/gen:ro -v OUT:/out rsh-honeytoken-vectors \
        python3 -I -B /gen/make_vectors.py /out

Writes `vectors.json` and `vectors-extra.json` into the directory given. Some values of the
first are random (nonces of `requests` and `scramp`, `bcrypt` salts) and differ between runs.
"""

import base64
import crypt
import ctypes
import hashlib
import hmac
import json
import poplib
import random
import smtplib
import sys
import warnings

import argon2.low_level
import bcrypt
import passlib.hash
import pymysql._auth
import requests.auth
import scramp
from impacket import ntlm
from impacket.krb5 import crypto as krb

warnings.filterwarnings("ignore", category=DeprecationWarning)

RNG = random.Random(20261221)
ASCII_PASSWORDS = ["Tuvo-Kabomi2041!", "p", "x9#" * 30]
PASSWORDS = ASCII_PASSWORDS + ["p\u00e4ssw\u00f6rd \u20ac 1"]


def noise(n):
    return bytes(RNG.randrange(256) for _ in range(n))


def entry(scheme, password, challenge, response, source, username=None, domain=None):
    return {
        "scheme": scheme,
        "username": username,
        "domain": domain,
        "password": password,
        "challenge": challenge.hex(),
        "response": response.hex(),
        "source": source,
    }


def cram_and_apop():
    out = []
    for password in ASCII_PASSWORDS:
        challenge = b"<%d.%d@decoy.example>" % (RNG.randrange(10**6), RNG.randrange(10**9))
        client = smtplib.SMTP()
        client.user, client.password = "svc-backup", password
        answer = client.auth_cram_md5(challenge).split(" ")[1]
        out.append(entry("cram-md5", password, challenge, answer.encode(), "smtplib", "svc-backup"))
    for password in PASSWORDS:
        challenge = b"<%d.%d@decoy.example>" % (RNG.randrange(10**6), RNG.randrange(10**9))
        client = poplib.POP3.__new__(poplib.POP3)
        client.encoding = "utf-8"
        client.welcome = b"+OK ready " + challenge
        client._shortcmd = lambda line: line
        answer = client.apop("svc-backup", password).split(" ")[2]
        out.append(entry("apop", password, challenge, answer.encode(), "poplib", "svc-backup"))
    return out


def netntlm():
    out = []
    ess = ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
    server_name = ntlm.AV_PAIRS()
    server_name[ntlm.NTLMSSP_AV_HOSTNAME] = "DECOY".encode("utf-16le")
    for password in PASSWORDS:
        for user, domain in [("Alice", "CorpDom"), ("svc_sql", "")]:
            challenge = noise(8)
            client = noise(8)
            nt, _, _ = ntlm.computeResponseNTLMv2(
                0, challenge, client, server_name.getData(), domain, user, password
            )
            out.append(entry("ntlmv2", password, challenge, nt, "impacket", user, domain or None))
            # impacket computes the LM hash alongside, which has no non-ASCII form.
            for scheme, flags in [("ntlmv1", 0), ("ntlmv1-ess", ess)] if password.isascii() else []:
                nt, lm, _ = ntlm.computeResponseNTLMv1(
                    flags, challenge, client, b"", domain, user, password, use_ntlmv2=False
                )
                out.append(entry(scheme, password, challenge, lm + nt, "impacket", user, domain or None))
        if password.isascii() and len(password) <= 14:
            challenge = noise(8)
            lm = ntlm.ntlmssp_DES_encrypt(ntlm.LMOWFv1(password, ""), challenge)
            out.append(entry("lm", password, challenge, lm, "impacket", "Alice", "CorpDom"))
    return out


def databases():
    out = []
    for password in PASSWORDS:
        scramble = noise(20)
        out.append(entry(
            "mysql_native_password", password, scramble,
            pymysql._auth.scramble_native_password(password.encode(), scramble), "PyMySQL", "app"))
        out.append(entry(
            "caching_sha2_password", password, scramble,
            pymysql._auth.scramble_caching_sha2(password.encode(), scramble), "PyMySQL", "app"))
        salt = noise(4)
        stored = passlib.hash.postgres_md5.hash(password, user="app")
        answer = b"md5" + hashlib.md5(stored[3:].encode() + salt).hexdigest().encode()
        out.append(entry("postgres-md5", password, salt, answer + b"\0",
                         "passlib postgres_md5, then md5 with the salt", "app"))
    return out


def scram():
    """Each exchange is completed against scramp's own server, then recorded in the two shapes
    the protocol engines of this workspace capture."""
    out = []
    for name in ["SCRAM-SHA-1", "SCRAM-SHA-256", "SCRAM-SHA-512"]:
        for password in PASSWORDS:
            mechanism = scramp.ScramMechanism(name)
            salt = noise(16)
            info = mechanism.make_auth_info(password, iteration_count=4096, salt=salt)
            server = mechanism.make_server(lambda user: info)
            client = scramp.ScramClient([name], "alice", password)
            first = client.get_client_first()
            server.set_client_first(first)
            server_first = server.get_server_first()
            client.set_server_first(server_first)
            final = client.get_client_final()
            server.set_client_final(final)
            client.set_server_final(server.get_server_final())
            bare = first[len("n,,"):]
            without_proof, proof = final.rsplit(",p=", 1)
            scheme = name.lower()
            auth_message = ",".join([bare, server_first, without_proof])
            out.append(entry(scheme, password, auth_message.encode(),
                             base64.b64decode(proof), "scramp (AuthMessage and proof)", "alice"))
            out.append(entry(scheme, password, (bare + "," + server_first).encode(),
                             final.encode(), "scramp (client-final message)", "alice"))
    return out


def parse_digest(header):
    fields = requests.utils.parse_dict_header(header[len("Digest "):])
    return fields


def http_digest():
    out = []
    uris = ["/", "/admin/index.html?next=a:b:c", "/dav/Reports%202026/q1.xlsx"]
    for algorithm in ["MD5", "MD5-SESS", "SHA-256", "SHA-512"]:
        for qop in ["auth", None]:
            if qop is None and algorithm.endswith("-SESS"):
                continue
            for password, uri in zip(PASSWORDS, uris + ["/x"]):
                auth = requests.auth.HTTPDigestAuth("Mufasa", password)
                auth.init_per_thread_state()
                chal = {"realm": "Decoy: Operations", "nonce": noise(12).hex(), "algorithm": algorithm}
                if qop:
                    chal["qop"] = qop
                auth._thread_local.chal = chal
                header = auth.build_digest_header("GET", "http://decoy.example" + uri)
                got = parse_digest(header)
                challenge = ":".join([
                    got["realm"], got["nonce"], "GET", got["uri"],
                    got.get("qop", ""), got.get("nc", ""), got.get("cnonce", ""),
                ])
                out.append(entry("http-digest-" + algorithm.lower(), password, challenge.encode(),
                                 got["response"].encode(), "requests", "Mufasa", got["realm"]))
    # requests has no SHA-512-256: RFC 7616 section 3.4 computed directly.
    for password in PASSWORDS:
        h = lambda s: hashlib.new("sha512_256", s.encode()).hexdigest()
        nonce, cnonce = noise(12).hex(), noise(8).hex()
        answer = h(":".join([h("Mufasa:decoy:" + password), nonce, "00000001", cnonce, "auth",
                             h("GET:/x")]))
        challenge = ":".join(["decoy", nonce, "GET", "/x", "auth", "00000001", cnonce])
        out.append(entry("http-digest-sha-512-256", password, challenge.encode(), answer.encode(),
                         "RFC 7616 formula with hashlib", "Mufasa", "decoy"))
    return out


def kerberos():
    out = []
    names = {17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96", 23: "rc4-hmac"}
    for etype, name in names.items():
        for password in PASSWORDS:
            salt = b"DECOY.EXAMPLEalice"
            # RC4 takes the characters (it hashes UTF-16); the AES types take UTF-8 bytes.
            key = krb.string_to_key(etype, password if etype == 23 else password.encode(), salt)
            # PA-ENC-TS-ENC: SEQUENCE { patimestamp [0] GeneralizedTime, pausec [1] INTEGER }
            stamp = bytes.fromhex("301aa011180f32303236313232313132303030305aa10502030186a0")
            cipher = krb.encrypt(key, 1, stamp, noise(8 if etype == 23 else 16))
            out.append(entry("kerberos-pa-enc-timestamp-" + name, password, salt, cipher,
                             "impacket", "alice", "DECOY.EXAMPLE"))
    return out


def hashes():
    out = []

    def add(scheme, password, value, source, **params):
        out.append(dict(scheme=scheme, password=password, value=value, source=source, **params))

    alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

    def salt(n):
        return "".join(RNG.choice(alphabet) for _ in range(n))

    lengths = ["p" * n for n in (1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 130)]
    for password in PASSWORDS + lengths:
        for scheme, prefix in [("sha256_crypt", "$5$"), ("sha512_crypt", "$6$")]:
            s = salt(RNG.choice([1, 8, 16]))
            add(scheme, password, crypt.crypt(password, prefix + s + "$"), "libxcrypt", salt=s)
            s = salt(16)
            add(scheme, password, crypt.crypt(password, prefix + "rounds=1234$" + s + "$"),
                "libxcrypt", salt=s, rounds=1234)
        s = salt(8)
        add("md5_crypt", password, crypt.crypt(password, "$1$" + s + "$"), "libxcrypt", salt=s)

    # yescrypt: libxcrypt chooses the parameter string for each cost.
    lib = ctypes.CDLL("libcrypt.so.1")
    lib.crypt_gensalt.restype = ctypes.c_char_p
    lib.crypt_gensalt.argtypes = [ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_int]
    for cost in [1, 2, 3, 4, 5]:
        for password in PASSWORDS:
            random_bytes = noise(16)
            setting = lib.crypt_gensalt(b"$y$", cost, random_bytes, len(random_bytes)).decode()
            add("yescrypt", password, crypt.crypt(password, setting), "libxcrypt",
                salt=setting.split("$")[3])

    for name, kind in [("argon2id", argon2.low_level.Type.ID), ("argon2i", argon2.low_level.Type.I),
                       ("argon2d", argon2.low_level.Type.D)]:
        for password, (m, t, p, length) in zip(PASSWORDS, [(64, 1, 1, 32), (256, 3, 2, 16),
                                                           (1024, 2, 4, 64), (32, 2, 1, 33)]):
            raw = noise(RNG.choice([8, 16, 17, 18]))
            value = argon2.low_level.hash_secret(password.encode(), raw, t, m, p, length, kind).decode()
            add(name, password, value, "argon2-cffi", salt=value.split("$")[4], m_cost=m,
                t_cost=t, p_cost=p, output_len=length)

    for password in PASSWORDS:
        setting = b"$2b$04$" + bcrypt.gensalt(4)[7:]
        add("bcrypt", password, bcrypt.hashpw(password.encode(), setting).decode(), "python-bcrypt",
            salt=setting.decode()[7:])
        s = "".join(RNG.choice(alphabet[2:]) for _ in range(22))
        add("pbkdf2_sha256", password,
            passlib.hash.django_pbkdf2_sha256.using(rounds=1000, salt=s).hash(password),
            "passlib", salt=s, rounds=1000)
        add("ntlm", password, ntlm.compute_nthash(password).hex(), "impacket", salt="")
        add("mysql_native", password, passlib.hash.mysql41.hash(password), "passlib", salt="")
    return out


class KrbData(ctypes.Structure):
    _fields_ = [("magic", ctypes.c_int32), ("length", ctypes.c_uint), ("data", ctypes.c_void_p)]


class KrbKeyblock(ctypes.Structure):
    _fields_ = [("magic", ctypes.c_int32), ("enctype", ctypes.c_int32),
                ("length", ctypes.c_uint), ("contents", ctypes.c_void_p)]


class KrbEncData(ctypes.Structure):
    _fields_ = [("magic", ctypes.c_int32), ("enctype", ctypes.c_int32),
                ("kvno", ctypes.c_uint), ("ciphertext", KrbData)]


def krb_data(value):
    buffer = ctypes.create_string_buffer(value, len(value))
    data = KrbData(0, len(value), ctypes.cast(buffer, ctypes.c_void_p))
    data.keep = buffer
    return data


def mit_timestamp(etype, password, salt, iterations):
    """An encrypted timestamp by MIT libkrb5 (key usage 1), with its own confounder."""
    lib = ctypes.CDLL("libkrb5.so.3")
    context = ctypes.c_void_p()
    assert lib.krb5_init_context(ctypes.byref(context)) == 0
    params = None if iterations is None else ctypes.byref(krb_data(iterations.to_bytes(4, "big")))
    key = KrbKeyblock()
    string, salted = krb_data(password.encode()), krb_data(salt)
    assert lib.krb5_c_string_to_key_with_params(
        context, etype, ctypes.byref(string), ctypes.byref(salted), params, ctypes.byref(key)) == 0
    stamp = bytes.fromhex("301aa011180f32303236313232313132303030305aa10502030186a0")
    length = ctypes.c_size_t()
    assert lib.krb5_c_encrypt_length(context, etype, ctypes.c_size_t(len(stamp)),
                                     ctypes.byref(length)) == 0
    output = KrbEncData()
    cipher = ctypes.create_string_buffer(length.value)
    output.ciphertext = KrbData(0, length.value, ctypes.cast(cipher, ctypes.c_void_p))
    plain = krb_data(stamp)
    assert lib.krb5_c_encrypt(context, ctypes.byref(key), 1, None, ctypes.byref(plain),
                              ctypes.byref(output)) == 0
    return cipher.raw[:output.ciphertext.length]


def mit_kerberos():
    out = []
    names = {17: "aes128-cts-hmac-sha1-96", 18: "aes256-cts-hmac-sha1-96",
             19: "aes128-cts-hmac-sha256-128", 20: "aes256-cts-hmac-sha384-192"}
    salt = b"DECOY.EXAMPLEalice"
    source = "MIT libkrb5 (krb5_c_string_to_key_with_params, krb5_c_encrypt)"
    for etype, name in names.items():
        # MIT refuses counts below the type's default, so the other count is above it.
        other = 10000 if etype < 19 else 40000
        for password, iterations in [(p, None) for p in PASSWORDS] + [(PASSWORDS[0], other)]:
            made = entry("kerberos-pa-enc-timestamp-" + name, password, salt,
                         mit_timestamp(etype, password, salt, iterations), source, "alice",
                         "DECOY.EXAMPLE")
            if iterations is not None:
                made["iterations"] = iterations
            out.append(made)
    return out


# Passwords SASLprep changes: a soft hyphen (mapped to nothing), a no-break space (mapped to
# a space) and a Roman numeral (normalised to letters).
PREPARED = ["I\u00adX-Tuvo 2041", "Kabo\u00a0mi \u2168!"]


def scram_saslprep():
    """scramp prepares a password with SASLprep; a client that does not is computed from the
    RFC 5802 formula."""
    out = []
    for name, digest in [("SCRAM-SHA-1", "sha1"), ("SCRAM-SHA-256", "sha256")]:
        for password in PREPARED:
            mechanism = scramp.ScramMechanism(name)
            salt = noise(16)
            info = mechanism.make_auth_info(password, iteration_count=4096, salt=salt)
            server = mechanism.make_server(lambda user: info)
            client = scramp.ScramClient([name], "alice", password)
            first = client.get_client_first()
            server.set_client_first(first)
            server_first = server.get_server_first()
            client.set_server_first(server_first)
            final = client.get_client_final()
            server.set_client_final(final)
            without_proof, proof = final.rsplit(",p=", 1)
            bare = first[len("n,,"):]
            auth_message = ",".join([bare, server_first, without_proof]).encode()
            proof = base64.b64decode(proof)

            def formula(secret):
                salted = hashlib.pbkdf2_hmac(digest, secret, salt, 4096)
                key = hmac.new(salted, b"Client Key", digest).digest()
                signature = hmac.new(hashlib.new(digest, key).digest(), auth_message, digest)
                return bytes(a ^ b for a, b in zip(key, signature.digest()))

            raw = formula(password.encode())
            assert proof != raw, "scramp did not prepare the password"
            out.append(entry(name.lower(), password, auth_message, proof,
                             "scramp (SASLprep applied)", "alice"))
            out.append(entry(name.lower(), password, auth_message, raw,
                             "RFC 5802 formula with hashlib, no SASLprep", "alice"))
    return out


def lm_long():
    """impacket computes the LM hash of a longer password from its first 14 characters."""
    out = []
    for password in ["x9#" * 30, "Tuvo-Kabomi2041!"]:
        challenge = noise(8)
        response = ntlm.ntlmssp_DES_encrypt(ntlm.LMOWFv1(password, ""), challenge)
        out.append(entry("lm", password, challenge, response, "impacket", "Alice", "CorpDom"))
    return out


def write(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=0, sort_keys=True)
        f.write("\n")


def main(out):
    random.seed(20261221)
    data = {
        "challenges": cram_and_apop() + netntlm() + databases() + scram() + http_digest() + kerberos(),
        "hashes": hashes(),
    }
    write(out + "/vectors.json", data)
    RNG.seed(20261224)
    extra = {"challenges": mit_kerberos() + scram_saslprep() + lm_long()}
    write(out + "/vectors-extra.json", extra)
    print(len(data["challenges"]), "exchanges,", len(data["hashes"]), "hashes,",
          len(extra["challenges"]), "extra exchanges")


if __name__ == "__main__":
    main(sys.argv[1])
