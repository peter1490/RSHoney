#!/usr/bin/env python3
"""S12 survey of the Redis 8.12.2 image without its modules: what CONFIG SET answers to
values it refuses, for every parameter CONFIG GET * lists. Each gets a word, a large
negative and a large positive number; the server is a throwaway one.

Usage: surveys_s12.py PORT OUTDIR."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# The connection and RESP helpers of the S11 survey.
with open(os.path.join(HERE, "surveys_s11.py")) as f:
    SOURCE = f.read()
PORT = int(sys.argv[1])
OUT = sys.argv[2]
exec("import socket\nimport time\n" + SOURCE[SOURCE.index("def enc("):SOURCE.index("def save(")])

c = Conn()
reply = c.cmd("CONFIG", "GET", "*").split(b"\r\n")
# *N, then $len, name, $len, value for each parameter.
items = reply[2:-1:2]
names = [n.decode() for n in items[0::2]]
out = {}
for name in sorted(names):
    out[name] = {}
    for label, probe in [("word", "__x__"), ("negative", "-987654321"), ("large", "98765432123")]:
        out[name][label] = esc(c.cmd("CONFIG", "SET", name, probe))
with open(os.path.join(OUT, "config_refusals.json"), "w") as f:
    json.dump({"config_refusals": out}, f, indent=0, sort_keys=True)
    f.write("\n")
print(len(out))
