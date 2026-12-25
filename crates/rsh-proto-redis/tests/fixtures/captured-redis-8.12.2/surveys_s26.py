#!/usr/bin/env python3
"""S26: permissions again: rules in upper and mixed case, rules that replace earlier ones,
shard channels, an EXEC that may not run, patterns with spaces, DRYRUN of commands open to
everybody and of names that are none, ACL LOG counts. Usage: surveys_s26.py PORT OUTDIR."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step


def b(*args):
    return t(*args, on="b")


def done(*users):
    for user in users:
        t("ACL", "DELUSER", user)
    t("ACL", "LOG", "RESET")


s.scene("case")
t("ACL", "SETUSER", "f", "on", ">pw", "~*", "&*", "+GET", "+Set|ABC", "+Config|Get",
  "+SELECT|0", "+@String", "-@Admin")
t("ACL", "GETUSER", "f")
b("AUTH", "f", "pw")
for cmd in (["get", "a"], ["GeT", "a"], ["set", "abc"], ["SET", "ABC"], ["set", "Abc"],
            ["set", "xyz", "1"], ["CONFIG", "GET", "maxmemory"], ["config", "set", "maxmemory", "1"],
            ["SELECT", "0"], ["SELECT", "1"], ["append", "a", "1"], ["hset", "h", "f", "v"]):
    b(*cmd)
t("ACL", "SETUSER", "f", "reset", "-Set|ABC")
t("ACL", "SETUSER", "f", "reset", "+Debug|ObJeCt", "(+Get ~x)", "(-@all +SET|k +Set|k %R~a)")
t("ACL", "GETUSER", "f")
done("f")

s.scene("subsumption")
for rules in (["+config|get", "+config|set", "-config"], ["+client|id", "+client|kill", "+client"],
              ["+set|a", "+set|b", "+set"], ["+set|a", "-set"], ["+acl|cat", "+acl|cat", "+ACL|CAT"],
              ["+Client|Kill", "-CLIENT", "+CLIENT|id", "+@ALL", "-@ALL", "+Get", "+get"],
              ["+get", "+set", "-get"], ["+@read", "+get", "-@read", "+@Read"]):
    t("ACL", "SETUSER", "g", "reset", *rules)
    t("ACL", "GETUSER", "g")
done("g")

s.scene("bare_signs")
for rule in ("+", "-", "+@", "-@", "+ get", "~a b", "&a b", "%R~a b", "~a\tb", "~a\nb",
             "~a\x00b", "&a\x00b", "~", "&", "%R~", "%~a"):
    t("ACL", "SETUSER", "w", "reset", rule)
    t("ACL", "GETUSER", "w")
done("w")

s.scene("shard_channels")
for cmd in (["spublish", "c1", "m"], ["ssubscribe", "c1", "c2"], ["sunsubscribe"],
            ["sunsubscribe", "c1"], ["publish", "c1", "m"]):
    t("COMMAND", "GETKEYS", *cmd)
t("COMMAND", "GETKEYSANDFLAGS", "spublish", "c1", "m")
t("ACL", "SETUSER", "v", "on", ">pw", "&c*", "+@all")
b("AUTH", "v", "pw")
b("SPUBLISH", "x1", "m")
b("SPUBLISH", "c1", "m")
b("SSUBSCRIBE", "c1", "x2")
b("SSUBSCRIBE", "c1")
b("SUNSUBSCRIBE", "x9")
b("SUNSUBSCRIBE")
b("SUNSUBSCRIBE", "c1")
for cmd in (["SPUBLISH", "x1", "m"], ["SPUBLISH", "c1", "m"], ["SSUBSCRIBE", "c1", "x3"],
            ["SUNSUBSCRIBE", "x3"]):
    t("ACL", "DRYRUN", "v", *cmd)
b("MULTI")
b("SPUBLISH", "c1", "m")
t("ACL", "SETUSER", "v", "resetchannels")
b("EXEC")
t("AUTH", "v", "pw", on="c")
t("SPUBLISH", "c1", "m", on="c")
t("SUNSUBSCRIBE", "c1", on="c")
t("ACL", "LOG", "RESET")
t("SSUBSCRIBE", "zz", on="c")
t("ACL", "LOG")
done("v")

s.scene("exec_refused")
t("ACL", "SETUSER", "u", "on", ">pw", "~*", "&*", "+@all", "-exec")
b("AUTH", "u", "pw")
b("MULTI")
b("PING")
b("EXEC")
b("EXEC")
b("DISCARD")
b("MULTI")
b("DISCARD")
b("EXEC")
t("ACL", "LOG")
done("u")

s.scene("dryrun")
t("ACL", "SETUSER", "d", "reset", "on", ">pw", "+get")
for words in (["HELLO"], ["HELLO", "3"], ["AUTH", "x"], ["AUTH", "x", "y"], ["QUIT"], ["RESET"],
              ["CONFIG"], ["config"], ["CONFIG", "NOSUCH"], ["config", "nosuch", "x"],
              ["CONFIG", "GET"], ["CLIENT"], ["client", "help"], ["object"], ["memory", "nosuch"],
              ["nosuch"], ["get"], ["set", "a"], ["get", "a"]):
    t("ACL", "DRYRUN", "d", *words)
t("ACL", "DRYRUN", "nouser", "nosuch")
done("d")

s.scene("log_counts")
for args in (["-1"], ["-100"], ["x"], ["0"], ["9223372036854775808"], ["RESET", "x"], ["1", "x"]):
    t("ACL", "LOG", *args)
done("nobody")

s.save(os.path.join(OUT, "acl.json"))
