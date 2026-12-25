#!/usr/bin/env python3
"""S17b: order of checks of the hash field expiry commands, conversions of the compact
encoding, the order it keeps fields in, watched keys and INFO keyspace.
Usage: surveys_s17b.py PORT OUTDIR."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step
MAX = "9223372036854775807"
T = "4102444800000"
LATER = "4102444900000"


def keys(*args):
    t(*args)
    t("HKEYS", "h")


s.scene("refusal_order")
t("HSET", "h", "a", "1")
t("SET", "str", "v")
t("HEXPIRE", "str", "100", "FIELDS", "0", "a")
t("HEXPIRE", "str", "100", "BOGUS")
t("HEXPIRE", "h", "x", "BOGUS", "FIELDS", "1", "a")
t("HEXPIRE", "h", "x", "FIELDS", "0", "a")
t("HEXPIRE", "nokey", "x", "FIELDS", "1", "a")
t("HEXPIRE", "h", "100", "FIELDS", "0", "a", "BOGUS")
t("HEXPIRE", "nokey", "100", "FIELDS", "0", "a")
t("HEXPIRE", "nokey", "100", "BOGUS", "FIELDS", "1", "a")
t("HEXPIRE", "h", "100", "FIELDS", "1", "a", "FIELDS", "1", "b")
t("HEXPIRE", "h", "100", "GT", "LT", "FIELDS", "1", "a")
t("HEXPIRE", "h", "100", "NX")
t("HEXPIRE", "h", "100", "NX", "XX", "FIELDS", "1", "a", "BOGUS")
t("HEXPIRE", "h", "100", "NX", "XX", "GT", "LT")
t("HEXPIRE", "h", "100", "NX", "NX", "NX", "NX")
t("HEXPIRE", "h", "100", "NX", "FIELDS")
t("HEXPIRE", "h", "100", "NX", "FIELDS", "1")
t("HEXPIRE", "h", "100", "NX", "FIELDS", "x")
t("HEXPIRE", "h", "100", "BOGUS", "FIELDS")
t("HEXPIRE", "h", "100", "BOGUS", "NX", "XX")
t("HEXPIRE", "h", "100", "NX", "XX", "FIELDS")
t("HEXPIRE", "h", "100", "FIELDS", "1", "a", "FIELDS")
t("HEXPIRE", "h", "100", "FIELDS", "99999999999999999999", "a")
t("HEXPIRE", "h", "99999999999999999999", "FIELDS", "1", "a")
t("HEXPIRE", "h", "1.5", "FIELDS", "1", "a")
t("HEXPIREAT", "h", "-9223372036854775808", "FIELDS", "1", "a")
t("HEXPIRE", "h", MAX, "BOGUS", "FIELDS", "1", "a")
t("HEXPIRE", "h", MAX, "FIELDS", "0", "a")
t("HEXPIRE", "h", "-1", "BOGUS", "FIELDS", "1", "a")
t("HPEXPIREAT", "h", "70368744177664", "FIELDS", "1", "a")
t("HPEXPIREAT", "h", "70368744177663", "FIELDS", "1", "a")
t("HPEXPIRETIME", "h", "FIELDS", "1", "a")
t("HSETEX", "h", "EX", MAX, "BOGUS", "FIELDS", "1", "a", "1")
t("HSETEX", "h", "EX", MAX, "FIELDS", "0", "a", "1")
t("HGETEX", "h", "EX", MAX, "BOGUS", "FIELDS", "1", "a")
t("HSETEX", "h", "FNX", "EX", "10", "FIELDS")
t("HSETEX", "h", "FIELDS", "2", "a", "1", "b")
t("HSETEX", "h", "FIELDS", "1", "a", "1", "b")
t("HSETEX", "h", "EX", "1", "FIELDS", "1", "a", "1", "FNX")
t("HSETEX", "h", "FIELDS", "0")
t("HSETEX", "h", "BOGUS", "x", "y", "z")
t("HSETEX", "h", "FIELDS", "0", "a", "1", "BOGUS")
t("HSETEX", "h", "EX", "1", "EX", "2", "FIELDS", "1", "a", "1")
t("HSETEX", "h", "FNX", "FNX", "FIELDS", "1", "a", "1")
t("HSETEX", "h", "FIELDS", "1", "a", "1", "FIELDS", "1", "b", "2")
t("HSETEX", "str", "BOGUS", "FIELDS", "1", "a", "1")
t("HSETEX", "h", "EX", "1", "FNX", "a", "b")
t("HSETEX", "h", "FNX", "FXX", "a", "b", "c")
t("HSETEX", "h", "EX", "FIELDS", "1", "a", "1")
t("HSETEX", "h", "EX", "10", "FIELDS")
t("HSETEX", "h", "EX", "10", "FIELDS", "1")
t("HSETEX", "h", "FIELDS", "x", "a", "1")
t("HSETEX", "h", "FIELDS", "-1", "a", "1")
t("HSETEX", "h", "FIELDS", "99999999999999999999", "a", "1")
t("HSETEX", "nokey", "FXX", "FIELDS", "1", "a", "1")
t("HGETEX", "str", "EX", "x", "FIELDS", "1", "a")
t("HGETEX", "h", "EX", "x", "FIELDS", "0", "a")
t("HGETEX", "nokey", "FIELDS", "0", "a")
t("HGETEX", "nokey", "EX", "x", "FIELDS", "1", "a")
t("HGETEX", "nokey", "BOGUS", "FIELDS", "1", "a")
t("HGETEX", "h", "EX", "1", "EX", "2", "FIELDS", "1", "a")
t("HGETEX", "h", "FIELDS", "1", "a", "FIELDS", "1", "b")
t("HGETEX", "h", "FIELDS", "1", "a", "b")
t("HGETEX", "h", "FIELDS", "2", "a")
t("HGETEX", "h", "a", "b", "c")
t("HGETEX", "h", "FIELDS", "0", "a", "BOGUS")
t("HGETEX", "h", "PERSIST", "PERSIST", "FIELDS")
t("HGETEX", "h", "PERSIST", "c", "d", "e")
t("HGETEX", "h", "BOGUS", "FIELDS")
t("HGETEX", "h", "EX", "FIELDS")
t("HGETEX", "h", "EX", "10", "FIELDS", "1")
t("HGETEX", "h", "EX", "10", "FIELDS")
t("HGETEX", "h", "FIELDS", "x", "a")
t("HGETDEL", "h", "FIELDS", "0", "a")
t("HGETDEL", "h", "FIELDS", "2", "a")
t("HGETDEL", "h", "BOGUS", "1", "a")
t("HGETDEL", "str", "FIELDS", "1", "a")
t("HGETDEL", "h", "FIELDS", "1", "a", "EX")
t("HTTL", "str", "FIELDS", "0", "a")
t("HTTL", "nokey", "FIELDS", "0", "a")
t("HGETEX", "h", "ex", "100", "fields", "1", "a")
t("hexpire", "h", "100", "nx", "Fields", "1", "a")
t("HEXPIRE", "h", "100", "fields", "1", "a", "xx")
t("HPEXPIRE", "h", "0", "NX", "FIELDS", "1", "a")
t("HGETALL", "h")

s.scene("conversions")
for command in (
    ("HEXPIRE", "h", "100", "FIELDS", "1", "nof"),
    ("HEXPIRE", "h", "100", "XX", "FIELDS", "1", "x"),
    ("HPERSIST", "h", "FIELDS", "1", "x"),
    ("HTTL", "h", "FIELDS", "1", "x"),
    ("HSETEX", "h", "FIELDS", "1", "x", "9"),
    ("HSETEX", "h", "KEEPTTL", "FIELDS", "1", "x", "9"),
    ("HGETEX", "h", "PERSIST", "FIELDS", "1", "x"),
    ("HGETEX", "h", "FIELDS", "1", "x"),
    ("HGETEX", "h", "EX", "100", "FIELDS", "1", "nof"),
    ("HEXPIRE", "h", "0", "FIELDS", "1", "x"),
    ("HSETEX", "h", "EXAT", "1", "FIELDS", "1", "q", "9"),
):
    t("DEL", "h")
    t("HSET", "h", "x", "1", "y", "2", "z", "3")
    t(*command)
    t("OBJECT", "ENCODING", "h")
    t("INFO", "keyspace")
for command in (
    ("HSETEX", "h", "FIELDS", "1", "x", "9"),
    ("HSETEX", "h", "KEEPTTL", "FIELDS", "1", "x", "9"),
    ("HSETEX", "h", "EX", "900", "FIELDS", "1", "x", "9"),
    ("HSETEX", "h", "EXAT", "1", "FIELDS", "1", "x", "9"),
    ("HSETEX", "h", "FXX", "EX", "1", "FIELDS", "1", "x", "9"),
):
    t("DEL", "h")
    t(*command)
    t("OBJECT", "ENCODING", "h")
    t("EXISTS", "h")
t("HSETEX", "big", "EX", "900", "FIELDS", "1", "a", "x" * 100)
t("OBJECT", "ENCODING", "big")

s.scene("order")
t("HSET", "h", "a", "1", "b", "2", "c", "3", "d", "4")
keys("HPEXPIREAT", "h", T, "FIELDS", "1", "c")
keys("HPEXPIREAT", "h", T, "FIELDS", "1", "d")
keys("HPEXPIREAT", "h", T, "FIELDS", "2", "a", "b")
keys("HPEXPIREAT", "h", T, "FIELDS", "1", "c")
keys("HPEXPIREAT", "h", LATER, "FIELDS", "1", "d")
keys("HPERSIST", "h", "FIELDS", "1", "a")
keys("HPERSIST", "h", "FIELDS", "2", "c", "b")
keys("HSET", "h", "d", "x")
keys("HSET", "h", "e", "5")
keys("HPEXPIREAT", "h", "4102444700000", "FIELDS", "1", "e")
keys("HSET", "h", "e", "6")
keys("HSETEX", "h", "PXAT", T, "FIELDS", "2", "f", "1", "g", "2")
keys("HSETEX", "h", "PXAT", T, "FIELDS", "1", "a", "1")
keys("HSETEX", "h", "KEEPTTL", "FIELDS", "1", "g", "3")
keys("HSETEX", "h", "FIELDS", "1", "g", "3")
keys("HGETEX", "h", "PERSIST", "FIELDS", "1", "f")
keys("HGETEX", "h", "PXAT", T, "FIELDS", "2", "e", "b")
keys("HINCRBY", "h", "e", "1")
keys("HSET", "h", "e", "1", "d", "2")
keys("HDEL", "h", "e")
t("HGETALL", "h")
t("HVALS", "h")

s.scene("new_fields_with_a_time")
t("HSET", "h", "x", "1", "y", "2")
keys("HPEXPIREAT", "h", T, "FIELDS", "2", "x", "y")
keys("HSETEX", "h", "PXAT", T, "FIELDS", "1", "n", "3")
keys("HSETEX", "h", "PXAT", T, "FIELDS", "1", "m", "3")
keys("HSETEX", "h", "PXAT", LATER, "FIELDS", "1", "q", "3")
keys("HSETEX", "h", "PXAT", T, "FIELDS", "2", "r", "3", "s", "1")
keys("HSET", "h", "t", "1")
keys("HPEXPIREAT", "h", T, "FIELDS", "1", "t")
t("HSET", "h", "u", "1")
keys("HPEXPIREAT", "h", LATER, "FIELDS", "1", "u")

s.scene("watched")
t("HSET", "h", "a", "1", "b", "2")
t("HPEXPIRE", "h", "50", "FIELDS", "1", "a")
t("WATCH", "h")
s.sleep(2500)
t("MULTI")
t("PING")
t("EXEC")
t("DEL", "h")
t("HSET", "h", "a", "1", "b", "2")
for command in (
    ("HPEXPIRE", "h", "100000", "FIELDS", "1", "a"),
    ("HTTL", "h", "FIELDS", "1", "a"),
    ("HPERSIST", "h", "FIELDS", "1", "a"),
    ("HPERSIST", "h", "FIELDS", "1", "a"),
    ("HGETEX", "h", "FIELDS", "1", "a"),
    ("HEXPIRE", "h", "100", "XX", "FIELDS", "1", "a"),
    ("HEXPIRE", "h", "100", "FIELDS", "1", "nof"),
    ("HSETEX", "h", "FNX", "FIELDS", "1", "a", "9"),
):
    t("WATCH", "h")
    t(*command, on="b")
    t("MULTI")
    t("PING")
    t("EXEC")

s.scene("info")
t("HSET", "h", "a", "1")
t("HSET", "g", "a", "1")
t("INFO", "keyspace")
t("HEXPIRE", "h", "100", "FIELDS", "1", "a")
t("INFO", "keyspace")
t("HPERSIST", "h", "FIELDS", "1", "a")
t("INFO", "keyspace")
t("HEXPIRE", "h", "100", "FIELDS", "1", "a")
t("HSET", "h", "a", "5")
t("INFO", "keyspace")
t("HEXPIRE", "g", "100", "FIELDS", "1", "a")
t("HDEL", "g", "a")
t("INFO", "keyspace")
t("RENAME", "h", "i")
t("COPY", "i", "j")
t("INFO", "keyspace")
t("DEL", "i")
t("SET", "j", "1")
t("INFO", "keyspace")

s.save(os.path.join(OUT, "hash_fields_more.json"))
