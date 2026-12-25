#!/usr/bin/env python3
"""S21: arguments the server refuses: CONFIG SET values and names, REPLICAOF and REPLCONF,
CLIENT SETINFO, CLIENT LIST and KILL filters, and numbers that overflow.
Usage: surveys_s21.py PORT OUTDIR. Every parameter a scene changes is put back by it."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step


def config(name, *values):
    """Tries each value, reading it back, and puts the first reading back."""
    t("CONFIG", "GET", name)
    admin = Conn()
    reply = admin.cmd("CONFIG", "GET", name)
    old = reply.split(b"\r\n")[4].decode()
    for v in values:
        t("CONFIG", "SET", name, v)
        t("CONFIG", "GET", name)
    t("CONFIG", "SET", name, old)
    admin.s.close()


s.scene("hostnames")
for name in ("cluster-announce-hostname", "cluster-announce-ip"):
    config(name, "", "abc", "-1", "a.b-c", "a b", "x/y", "a_b", b"\xc3\xa9", b"a\x00b", "a" * 45, "a" * 46, "a" * 255, "a" * 256)
config("cluster-announce-human-nodename", "a b", "x/y", "x_y", "a!b", "a,b", "a'b", "a\\b", "a~b", "a`b", b"\xc3\xa9", b"a\x7fb", b"a\x01b", "a" * 300)

s.scene("percentiles")
config("latency-tracking-info-percentiles", "abc", "-1", "a b", "100", "", "0", "100.0001", "99.999999999", "-0", "1e1", "inf", "nan", "50  99",
       " 50", "50 ", "0x10", "+5", ".5", "5.", "50,99", "50.10", "1 2 3 4 5", "12.3456789")

s.scene("title_template")
config("proc-title-template", "", "abc", "{title} {listen-addr} {server-mode}", "{port}", "{tls-port}", "{unixsocket}", "{config-file}",
       "{bogus}", "{}", "{", "}", "a{title", "{{title}}", "{TITLE}", " ", "{ title }", "x{unixsocket}", "{{", "a}b")

s.scene("buffer_limits")
config("client-output-buffer-limit", "", "abc", "normal 1 2 3", "replica 1mb 2MB 3", "slave 1k 1kb 1", "pubsub 0 0 0", "NORMAL 1 1 1",
       "normal 1 2 3 pubsub 4 5 6", "normal 1 2 3 normal 4 5 6", "foo 1 2 3", "normal x 2 3", "normal 1 x 3", "normal 1 2 x",
       "normal 1 2 -1", "normal -1 2 3", "normal 1 2 3 4", "normal 1 2", "normal  1  2  3", " normal 1 2 3 ", "normal 1 2 1.5",
       "normal 100000000000000000000 1 1", "normal 9223372036854775807 1 1", "normal 1 2 3000000000", "master 1 1 1",
       "normal 1b 1g 1gb", "normal 1b 1g 7", "normal 1m 1M 0", "foo x y z", "normal 1 2 3 foo 1 2 3", "normal 1 2 2147483647",
       "normal 1 2 2147483648", "normal +1 2 3", "normal 1 2 +3")

s.scene("oom_values")
config("oom-score-adj-values", "", "abc", "0 200 800", "1 2 3", "-1000 0 1000", "0 0 2001", "0 0 -2001", "2000 2000 2000", "a b c",
       "1 2 3 4", "1 2", "  1 2 3", "1.5 2 3", "+1 2 3", "800 200 0", "1 2 3 ", "0x1 2 3", "0001 2 3")

s.scene("bind")
config("bind", "", "abc", "-1", "*", "::*", "-::*", "0.0.0.0", "127.0.0.1", "::1", "::", "10.0.0.1", "*  -::*", "127.0.0.1 ::1",
       "-", "- 127.0.0.1", "localhost", "-foo", "1.2.3.4 -::1", " ", "a b c d e f g h i j k l m n o p q", "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17")

s.scene("names_twice_and_aliases")
t("CONFIG", "SET", "maxmemory", "1", "maxmemory", "2")
t("CONFIG", "SET", "maxmemory", "1", "MAXMEMORY", "2")
t("CONFIG", "SET", "maxmemory", "abc", "maxmemory", "2")
t("CONFIG", "SET", "maxmemory", "1", "bogus", "2", "maxmemory", "3")
t("CONFIG", "SET", "dir", "/tmp", "dir", "/tmp")
t("CONFIG", "SET", "dbfilename", "a", "maxmemory", "1", "maxmemory", "1")
t("CONFIG", "SET", "maxmemory", "1mb", "hz", "abc")
t("CONFIG", "SET", "hz", "abc", "maxmemory", "1", "maxmemory", "1")
t("CONFIG", "GET", "maxmemory")
t("CONFIG", "SET", "replica-announce-ip", "x", "slave-announce-ip", "y")
t("CONFIG", "GET", "replica-announce-ip")
t("CONFIG", "SET", "hash-max-ziplist-entries", "5", "hash-max-listpack-entries", "6")
for a, b in (("slave-announce-ip", "replica-announce-ip"), ("hash-max-ziplist-entries", "hash-max-listpack-entries"),
             ("slave-read-only", "replica-read-only"), ("min-replicas-max-lag", "min-slaves-max-lag")):
    admin = Conn()
    old = admin.cmd("CONFIG", "GET", a).split(b"\r\n")[4].decode()
    new = "no" if old == "yes" else "7"
    t("CONFIG", "SET", a, new)
    t("CONFIG", "GET", b)
    t("CONFIG", "GET", a)
    t("CONFIG", "SET", b, old)
    t("CONFIG", "GET", a)
    admin.s.close()

s.scene("replication")
for port in ("0", "65536", "-1", "abc", "65535", "1.5", "+1", " 1", "", "99999", "9223372036854775808"):
    t("REPLICAOF", "host", port)
t("SLAVEOF", "host", "99999")
t("REPLICAOF", "", "1")
t("REPLICAOF", "a b", "1")
t("REPLICAOF", "NO", "ONE")
for port in ("abc", "-1", "65536", "99999999999999999999", "0", "", " 5", "+5"):
    t("REPLCONF", "listening-port", port)
t("REPLCONF", "listening-port", "1", "listening-port", "x")
t("REPLCONF", "capa", "x")
t("REPLCONF", "ip-address", "a" * 50)
for value in ("abc", "2", "-1", "0", "1"):
    t("REPLCONF", "rdb-only", value)
for value in ("abc", "2", "1"):
    t("REPLCONF", "rdb-channel", value)
for value in ("abc", "functions", "", "FUNCTIONS"):
    t("REPLCONF", "rdb-filter-only", value)
for option in ("version", "fack", "set-rdb-client-id", "main-channel", "identity"):
    t("REPLCONF", option, "abc")

s.scene("client_info")
for name in ("abc", "a b", "a\nb", "", "a" * 1000, b"\xc3\xa9", b"a\x00b", b"a\x7fb", "!~"):
    t("CLIENT", "SETINFO", "LIB-NAME", name)
t("CLIENT", "SETINFO", "lib-name", "a b")
t("CLIENT", "SETINFO", "LIB-VER", "a b")
t("CLIENT", "SETINFO", "BOGUS", "x")
t("CLIENT", "SETINFO", "bogus", "a b")
t("CLIENT", "SETINFO", "LIB-NAME")
t("CLIENT", "SETINFO", "LIB-NAME", "a", "b")

s.scene("client_filters")
for args in (("TYPE", "master"), ("TYPE", "replica"), ("TYPE", "slave"), ("TYPE", "pubsub"), ("TYPE", "bogus"), ("TYPE",),
             ("ID", "999999"), ("ID",), ("ID", "x"), ("ID", "0"), ("ID", "-1"), ("ID", "999999", "x"), ("ADDR", "x"), ("BOGUS",),
             ("BOGUS", "x"), ("USER", "default"), ("LADDR", "1.2.3.4:1"), ("MAXAGE", "10"), ("SKIPME", "yes")):
    t("CLIENT", "LIST", *args)
for args in (("1.2.3.4:5",), ("nonsense",), ("ID", "999999"), ("ID", "x"), ("ID", "0"), ("ID", "-1"), ("TYPE", "normal", "SKIPME", "yes"),
             ("TYPE", "bogus"), ("USER", "nobody"), ("USER", "default"), ("ADDR", "1.2.3.4:5"), ("LADDR", "x"), ("SKIPME", "maybe"),
             ("SKIPME", "yes"), ("MAXAGE", "x"), ("MAXAGE", "0"), ("MAXAGE", "-1"), ("MAXAGE", "100000"), ("ID", "1", "ID", "2"),
             ("BOGUS", "x"), ("ID",), (), ("TYPE", "normal", "SKIPME", "yes", "extra"), ("ID", "x", "BOGUS", "y"), ("BOGUS", "y", "ID", "x"),
             ("TYPE", "bogus", "USER", "nobody")):
    t("CLIENT", "KILL", *args)

s.scene("overflows")
t("INCRBY", "n", "9223372036854775807")
t("INCRBY", "n", "1")
t("INCR", "n")
t("DECRBY", "n", "-9223372036854775808")
t("DECRBY", "n", "9223372036854775808")
t("INCRBY", "n", "9223372036854775808")
t("SET", "m", "-9223372036854775808")
t("DECR", "m")
t("DECRBY", "m", "1")
t("HSET", "h", "f", "9223372036854775807", "s", "abc")
t("HINCRBY", "h", "f", "1")
t("HINCRBY", "h", "f", "x")
t("HINCRBY", "h", "f", "9223372036854775808")
t("HINCRBY", "h", "s", "1")
t("SET", "k", "v")
for args in (("EXPIRE", "k", "9223372036854775807"), ("EXPIRE", "k", "-9223372036854775808"), ("EXPIRE", "k", "-9223372036854775"),
             ("EXPIRE", "k", "9223372036854776"), ("PEXPIRE", "k", "9223372036854775807"), ("EXPIREAT", "k", "9223372036854775807"),
             ("EXPIRE", "k", "99999999999999999999"), ("EXPIRE", "k", "10", "NX", "XX"), ("SET", "k", "v", "EX", "9223372036854775807"),
             ("SETEX", "k", "9223372036854775807", "v"), ("GETEX", "k", "EX", "9223372036854775807"),
             ("PSETEX", "k", "9223372036854775807", "v"), ("HEXPIRE", "h", "9223372036854775807", "FIELDS", "1", "f")):
    t(*args)
t("PEXPIREAT", "k", "9223372036854775807")
t("PEXPIRETIME", "k")
t("SET", "k", "v")
t("EXPIRE", "k", "-9223372036854775")
t("EXISTS", "k")
t("PEXPIRE", "nokey", "-9223372036854775808")

s.save(os.path.join(OUT, "arguments.json"))
