#!/usr/bin/env python3
"""S25: CLUSTER on a server without cluster support and the arguments of LOLWUT.
Usage: surveys_s25.py PORT OUTDIR.

Writes `cluster.json` (scenes) and `lolwut_outputs.json`: outputs of `LOLWUT`, whose text is
drawn at random on each call, from which the persona takes what it answers."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step

s.scene("cluster")
for args in (
    [], ["nosuch"], ["nosuch", "a"], ["INFO"], ["INFO", "x"], ["KEYSLOT"], ["KEYSLOT", "a"],
    ["KEYSLOT", "a", "b"], ["MEET"], ["MEET", "1.2.3.4", "6379"], ["NODES"], ["SLOTS"],
    ["SHARDS"], ["MYID"], ["HELP"], ["help", "x"], ["ADDSLOTS", "1"], ["ADDSLOTS"], ["RESET"],
    ["RESET", "x"], ["COUNTKEYSINSLOT", "abc"], ["SETSLOT", "1", "node", "x"], ["MIGRATION"],
    ["SYNCSLOTS", "x"], [""], [b"\x00x\r\n"], ["FORGET"], ["REPLICATE"], ["FAILOVER", "x"],
    ["SAVECONFIG", "x"], ["MYSHARDID"], ["LINKS"], ["GETKEYSINSLOT", "1"],
):
    t("CLUSTER", *args)
t("cLuStEr", "iNfO")

s.scene("lolwut")
for args in (
    ["VERSION", "x"], ["VERSION", "5", "x"], ["VERSION", "6", "x"], ["VERSION", "1e3"],
    ["VERSION", "9223372036854775808"], ["VERSION", "5", "x", "y"], ["VERSION", "7"],
    ["VERSION", "0"], ["VERSION", "-1"], ["VERSION", "4"], ["version", "10"], ["VERSION", " 6"],
    ["VERSION", ""], ["VERSION", "7", "x"],
):
    t("LOLWUT", *args)
for args in ([], ["x"], ["VERSION"], ["a", "b", "c"], ["VERSION", "5"], ["VERSION", "6"],
             ["VERSION", "8"]):
    t("LOLWUT", *args)
t("HELLO", "3", on="c")
t("LOLWUT", "VERSION", "7", on="c")
t("LOLWUT", on="c")
t("LOLWUT", "VERSION", "5", on="c")
s.save(os.path.join(OUT, "cluster.json"))


def bulk(c, *args):
    reply = c.cmd(*args)
    return reply.split(b"\r\n", 1)[1][:-2].decode()


c = Conn()
outputs = {
    "8": [bulk(c, "LOLWUT") for _ in range(32)],
    "5": [bulk(c, "LOLWUT", "VERSION", "5") for _ in range(4)],
    "6": [bulk(c, "LOLWUT", "VERSION", "6") for _ in range(2)],
}
c.s.close()
with open(os.path.join(OUT, "lolwut_outputs.json"), "w") as f:
    json.dump(outputs, f, indent=0, ensure_ascii=False)
    f.write("\n")
