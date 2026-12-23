#!/usr/bin/env python3
"""S13 survey of the Redis 8.12.2 image without its modules: CLIENT UNBLOCK of a blocked
command, the vector set commands on keys that do not exist, and more HELP and error forms.

Usage: surveys_s13.py PORT OUTDIR."""
import json
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "surveys_s11.py")) as f:
    SOURCE = f.read()
PORT = int(sys.argv[1])
OUT = sys.argv[2]
exec(SOURCE[SOURCE.index("def enc("):SOURCE.index("def save(")])

out = []


def step(conn, *args):
    out.append([list(args), esc(conn.cmd(*args))])


a, b = Conn(), Conn()
client = a.cmd("CLIENT", "ID")[1:-2].decode()
for how in ["ERROR", "TIMEOUT", None]:
    a.s.sendall(enc(["BLPOP", "n:none", "0"]))
    time.sleep(0.2)
    args = ["CLIENT", "UNBLOCK", client] + ([how] if how else [])
    step(b, *args)
    out.append([["(BLPOP n:none 0)"], esc(a.read())])
for args in [
    ["VADD", "n:v", "VALUES", "2", "1.0", "2.0", "a"], ["VADD", "n:v2", "x"],
    ["VADD", "n:v2", "VALUES", "x", "a"], ["VCARD", "n:nv"], ["VDIM", "n:nv"],
    ["VEMB", "n:nv", "a"], ["VGETATTR", "n:nv", "a"], ["VINFO", "n:nv"],
    ["VISMEMBER", "n:nv", "a"], ["VLINKS", "n:nv", "a"], ["VRANDMEMBER", "n:nv"],
    ["VRANDMEMBER", "n:nv", "3"], ["VREM", "n:nv", "a"], ["VSETATTR", "n:nv", "a", "{}"],
    ["VSIM", "n:nv", "ELE", "a"], ["VSIM", "n:nv", "VALUES", "2", "1", "2"],
    ["VCARD", "config:maintenance"], ["VRANGE", "n:nv", "-", "+"],
    ["VDIM", "config:maintenance"], ["VEMB", "config:maintenance", "a"],
    ["VGETATTR", "config:maintenance", "a"], ["VINFO", "config:maintenance"],
    ["VISMEMBER", "config:maintenance", "a"], ["VLINKS", "config:maintenance", "a"],
    ["VRANDMEMBER", "config:maintenance"], ["VREM", "config:maintenance", "a"],
    ["VSETATTR", "config:maintenance", "a", "{}"], ["VSIM", "config:maintenance", "ELE", "a"],
    ["VRANGE", "config:maintenance", "-", "+"], ["VADD", "config:maintenance", "VALUES", "2", "1", "2", "a"],
    ["VADD", "n:v3", "VALUES", "0", "a"], ["VCARD"], ["VSIM", "n:nv"],
    ["XREAD", "STREAMS", "n:x", "+"], ["XADD", "n:st", "5-5", "a", "b"],
    ["XREAD", "COUNT", "1", "STREAMS", "n:st", "+"],
    ["XRANGE", "n:st", "(18446744073709551615-18446744073709551615", "+"],
    ["XRANGE", "n:st", "-", "(0-0"],
    ["SET", "n:s", "v"], ["SET", "n:s", "w", "IFEQ", "x"], ["SET", "n:s", "w", "IFEQ", "v"],
    ["SET", "n:s", "z", "IFNE", "w"], ["SET", "n:s", "z", "IFNE", "q"], ["GET", "n:s"],
    ["SET", "n:s", "1", "IFDEQ", "abc"], ["SET", "n:s", "1", "IFEQ", "a", "NX"],
    ["SET", "n:nn", "1", "IFEQ", "a"], ["SET", "n:nn", "1", "IFNE", "a"],
    ["DELEX", "n:s", "IFEQ", "no"], ["DELEX", "n:s", "IFNE", "no"], ["DELEX", "n:s"],
    ["DELEX", "n:s", "BOGUS", "x"],
    ["REPLICAOF", "192.0.2.7", "6379"], ["SLAVEOF", "192.0.2.7", "6379"],
    ["REPLICAOF", "no", "one"],
    ["ROLE"], ["SCRIPT", "FLUSH", "SYNC"], ["FUNCTION", "FLUSH", "ASYNC"],
    ["CLIENT", "TRACKING", "ON", "BCAST", "PREFIX", "a"], ["CLIENT", "TRACKINGINFO"],
    ["CLIENT", "GETREDIR"], ["CLIENT", "TRACKING", "ON", "OPTIN"],
    ["CLIENT", "TRACKING", "OFF"], ["CLIENT", "TRACKING", "ON", "OPTOUT"],
    ["CLIENT", "CACHING", "no"], ["CLIENT", "CACHING", "yes"], ["CLIENT", "TRACKINGINFO"],
    ["CLIENT", "TRACKING", "OFF"],
]:
    step(b, *args)
with open(os.path.join(OUT, "more.json"), "w") as f:
    json.dump({"more": out}, f, indent=0)
    f.write("\n")
