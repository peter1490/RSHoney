#!/usr/bin/env python3
"""S18: DUMP payloads of every type, RESTORE of them, its options, and payloads that do not
load. Usage: surveys_s18.py PORT OUTDIR."""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step
T = "4102444800000"


def dumped(key):
    """Dumps `key` and returns the payload."""
    t("DUMP", key)
    c = s.conn("a")
    c.s.sendall(enc(("DUMP", key)))
    r = c.read()
    head = r.index(b"\r\n")
    return r[head + 2:-2]


def config(name, value):
    t("CONFIG", "SET", name, value)


PAYLOADS = {}


def keep(key):
    PAYLOADS[key] = dumped(key)


s.scene("strings")
for key, value in (("s", "hello"), ("i", "12345"), ("neg", "-1"), ("big", "a" * 100),
                   ("e", ""), ("i64", "9223372036854775807"), ("text", "0123456789abcdefghij01")):
    t("SET", key, value)
    keep(key)
config("rdbcompression", "no")
t("DUMP", "big")
config("rdbcompression", "yes")
t("SET", "ttl", "v", "EX", "100")
t("DUMP", "ttl")
t("DUMP", "nokey")

s.scene("collections")
t("RPUSH", "l", "a", "b", "3")
keep("l")
t("SADD", "si", "3", "1", "2")
keep("si")
t("SADD", "sl", "x", "y", "1")
keep("sl")
t("HSET", "h", "f1", "v1", "f2", "2")
keep("h")
t("ZADD", "z", "1", "a", "2.5", "b", "-inf", "c", "inf", "d")
keep("z")
t("HSET", "hx", "a", "1", "b", "2")
t("HPEXPIREAT", "hx", T, "FIELDS", "1", "b")
keep("hx")
config("list-max-listpack-size", "2")
t("RPUSH", "ql", "a", "b", "c", "d", "e")
keep("ql")
config("list-max-listpack-size", "-2")
t("RPUSH", "plain", "x" * 9000, "y")
keep("plain")
config("zset-max-listpack-entries", "1")
t("ZADD", "zs", "1", "a", "2.5", "b", "-inf", "c", "inf", "d", "0.1", "e")
keep("zs")
config("zset-max-listpack-entries", "128")

s.scene("large_encodings")
config("hash-max-listpack-entries", "1")
config("set-max-listpack-entries", "1")
config("set-max-intset-entries", "1")
t("HSET", "ht", "f1", "v1", "f2", "2")
keep("ht")
t("HSET", "htx", "a", "1", "b", "2")
t("HPEXPIREAT", "htx", T, "FIELDS", "1", "b")
keep("htx")
t("SADD", "sh", "x", "y")
keep("sh")
config("hash-max-listpack-entries", "512")
config("set-max-listpack-entries", "128")
config("set-max-intset-entries", "512")

s.scene("streams")
t("XADD", "x", "1-1", "f", "v")
keep("x")
t("XADD", "x3", "5-5", "a", "1")
t("XADD", "x3", "5-6", "a", "2")
t("XADD", "x3", "7-0", "b", "3")
t("XADD", "x3", "7-1", "a", "4", "c", "5")
keep("x3")
config("stream-node-max-entries", "2")
for i in range(1, 6):
    t("XADD", "x4", "%d-0" % i, "f", str(i))
keep("x4")
config("stream-node-max-entries", "100")
t("XGROUP", "CREATE", "mk", "g", "$", "MKSTREAM")
keep("mk")
t("XADD", "xg", "1-1", "f", "v")
t("XADD", "xg", "2-1", "f", "w")
t("XGROUP", "CREATE", "xg", "g", "0")
t("XGROUP", "CREATE", "xg", "h", "$")
keep("xg")
t("XREADGROUP", "GROUP", "g", "c", "COUNT", "1", "STREAMS", "xg", ">")
t("XGROUP", "CREATECONSUMER", "xg", "h", "idle")
# Delivery and consumer times come from the clock: this payload is only restored.
c = s.conn("a")
c.s.sendall(enc(("DUMP", "xg")))
r = c.read()
PAYLOADS["xgt"] = r[r.index(b"\r\n") + 2:-2]

s.scene("restored")
for key, data in PAYLOADS.items():
    t("RESTORE", key, "0", data)
    t("TYPE", key)
    t("OBJECT", "ENCODING", key)
for key in ("s", "i", "neg", "big", "e", "i64", "text"):
    t("GET", key)
for key in ("l", "ql", "plain"):
    t("LRANGE", key, "0", "-1")
for key in ("si", "sl", "sh"):
    t("SCARD", key)
    t("SMISMEMBER", key, "x", "y", "1", "3")
for key in ("h", "hx", "ht", "htx"):
    t("HGET", key, "a")
    t("HGET", key, "b")
    t("HGET", key, "f1")
    t("HLEN", key)
    t("HPEXPIRETIME", key, "FIELDS", "2", "a", "b")
for key in ("z", "zs"):
    t("ZRANGE", key, "0", "-1", "WITHSCORES")
for key in ("x", "x3", "x4", "mk", "xg", "xgt"):
    t("XRANGE", key, "-", "+")
    t("XINFO", "STREAM", key)
    t("XINFO", "GROUPS", key)
t("XPENDING", "xgt", "g")
t("XACK", "xgt", "g", "1-1")
t("XREADGROUP", "GROUP", "g", "c", "STREAMS", "xgt", ">")
# A payload of the decoy's own is what the next RESTORE takes.
t("DUMP", "s")
t("DUMP", "x3")
t("DUMP", "hx")


def crc64(data):
    poly = 0x95AC9329AC4BC9B5
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ poly if crc & 1 else crc >> 1
    return crc


def pay(body, version=17):
    b = bytes(body) + struct.pack("<H", version)
    return b + struct.pack("<Q", crc64(b))


def st(x):
    return bytes([len(x)]) + x


def lp(items):
    body = b""
    for it in items:
        if isinstance(it, int):
            e = b"\xf4" + struct.pack("<q", it)
        else:
            e = bytes([0x80 | len(it)]) + it
        body += e + bytes([len(e)])
    return struct.pack("<IH", len(body) + 7, len(items)) + body + b"\xff"


good = pay(b"\x00\x05hello")

s.scene("options")
t("RESTORE", "k", "0", good)
t("GET", "k")
t("PTTL", "k")
t("RESTORE", "k", "0", good)
t("RESTORE", "k", "0", good, "REPLACE")
t("RESTORE", "k", "x", good)
t("RESTORE", "k", "-1", good)
t("RESTORE", "k", "-1", good, "REPLACE")
t("RESTORE", "k", "0", good, "BOGUS")
t("RESTORE", "k", "0", "junk")
t("RESTORE", "k2", "0", "junk")
t("RESTORE", "k2", "0", "")
t("RESTORE", "k2", "0", good[:-1] + b"\x00")
t("RESTORE", "k2", "0", good[:-8] + b"\x01" + b"\x00" * 7)
t("RESTORE", "crc0", "0", good[:-8] + b"\x00" * 8)
t("RESTORE", "v18", "0", pay(b"\x00\x05hello", 18))
t("RESTORE", "v12", "0", pay(b"\x00\x05hello", 12))
t("RESTORE", "k6", "100000", good)
t("PTTL", "k6")
t("RESTORE", "k7", T, good, "ABSTTL")
t("PEXPIRETIME", "k7")
t("RESTORE", "k8", "1", good, "ABSTTL")
t("EXISTS", "k8")
t("RESTORE", "k", "1", good, "ABSTTL", "REPLACE")
t("EXISTS", "k")
t("RESTORE", "k9", "0", good, "IDLETIME", "100")
t("OBJECT", "IDLETIME", "k9")
t("RESTORE", "k10", "0", good, "IDLETIME", "-1")
t("RESTORE", "k10", "0", good, "IDLETIME", "x")
t("RESTORE", "k10", "0", good, "FREQ", "256")
t("RESTORE", "k10", "0", good, "FREQ", "-1")
t("RESTORE", "k10", "0", good, "FREQ", "5")
t("RESTORE", "k11", "0", good, "IDLETIME", "5", "FREQ", "5")
t("RESTORE", "k11", "0", good, "FREQ", "5", "IDLETIME", "5")
t("RESTORE", "k11", "0", good, "IDLETIME")
t("RESTORE", "k11", "0", good, "replace", "absttl", "replace")
t("RESTORE", "k12", "0", good, "IDLETIME", "5", "IDLETIME", "6")
t("RESTORE", "k13", "9223372036854775807", good)
t("PTTL", "k13")
t("RESTORE", "k14", "9223372036854775807", good, "ABSTTL")
t("PEXPIRETIME", "k14")
t("RESTORE-ASKING", "k15", "0", good)
t("RESTORE", "k", "0", "x", "BOGUS")
t("RESTORE", "k")
t("DUMP")
t("DUMP", "a", "b")
t("RESTORE", "k16", "-1", "junk")
t("RESTORE", "k16", "x", "junk", "BOGUS")
t("RESTORE", "r1", "9223372036854775807", pay(b"\xc8"))
t("RESTORE", "r2", "9223372036854775807", "junkjunkjunk")

s.scene("payloads")
CASES = {
    "short": b"\x00\x05hell",
    "long": b"\x00\x05hello!",
    "over": b"\x00\x3fhello",
    "type200": b"\xc8\x05hello",
    "nothing": b"",
    "no_string": b"\x00",
    "set_empty": b"\x02\x00",
    "hash_empty": b"\x04\x00",
    "set_twice": b"\x02\x02\x01a\x01a",
    "hash_twice": b"\x04\x02\x01a\x01a\x01a\x01b",
    "zset_twice": b"\x05\x02\x01a" + struct.pack("<d", 1) + b"\x01a" + struct.pack("<d", 2),
    "zset_old": b"\x03\x01\x01a\x031.5",
    "zset_nan": b"\x05\x01\x01a" + struct.pack("<d", float("nan")),
    "list_old": b"\x01\x02\x01a\x01b",
    "list_empty": b"\x01\x00",
    "string_empty": b"\x00\x00",
    "lp_hash": b"\x10" + st(lp([b"f", b"v"])),
    "lp_hash_odd": b"\x10" + st(lp([b"f"])),
    "lp_hash_twice": b"\x10" + st(lp([b"f", b"1", b"f", b"2"])),
    "lp_hash_empty": b"\x10" + st(lp([])),
    "lp_zset_text": b"\x11" + st(lp([b"m", b"x"])),
    "lp_extra": b"\x10" + st(lp([b"f", b"v"]) + b"x"),
    "ql": b"\x12\x01\x02" + st(lp([b"a", b"b"])),
    "ql_plain": b"\x12\x01\x01\x03abc",
    "ql_container": b"\x12\x01\x03\x03abc",
    "ql_empty": b"\x12\x00",
    "intset": b"\x0b" + st(struct.pack("<IIhh", 2, 2, 2, 1)),
    "intset_twice": b"\x0b" + st(struct.pack("<IIhh", 2, 2, 1, 1)),
    "intset_count": b"\x0b" + st(struct.pack("<IIhh", 2, 3, 1, 2)),
    "intset_width": b"\x0b" + st(struct.pack("<IIhh", 3, 2, 1, 2)),
    "module": b"\x07\x01\x02\x03",
    "bomb": b"\x00\xc3\x40\x09\x81" + struct.pack(">Q", 1 << 40) + b"\x01aa\xe0\x57\x00\x01aa",
    "huge_count": b"\x04\x81" + struct.pack(">Q", 1 << 60),
}
for name, body in CASES.items():
    t("RESTORE", name, "0", pay(body))
    t("TYPE", name)
for name in ("short", "long"):
    t("GET", name)
t("HGETALL", "hash_twice")
t("OBJECT", "ENCODING", "hash_twice")
t("ZRANGE", "zset_old", "0", "-1", "WITHSCORES")
t("DUMP", "zset_old")
t("LRANGE", "list_old", "0", "-1")
t("OBJECT", "ENCODING", "list_old")
t("HGETALL", "lp_hash")
t("LRANGE", "ql", "0", "-1")
t("LRANGE", "ql_plain", "0", "-1")
t("SCARD", "intset_twice")

s.save(os.path.join(OUT, "dump.json"))
