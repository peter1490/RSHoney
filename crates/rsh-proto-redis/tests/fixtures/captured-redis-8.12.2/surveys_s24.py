#!/usr/bin/env python3
"""S24: what users created with ACL SETUSER are refused. Usage: surveys_s24.py PORT OUTDIR."""
import hashlib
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


def ev(script, *args, keys=0):
    return b("EVAL", script, str(keys), *args)


s.scene("rules")
t("ACL", "SETUSER", "r", "on", ">pw", "~app:*", "&chan:*", "+get", "+set", "+ping",
  "+config|get", "+multi", "+exec", "+eval", "+publish", "+subscribe", "+del", "+mget",
  "+mset", "+info", "+select")
t("SET", "app:1", "v")
t("SET", "other", "v")
b("AUTH", "r", "pw")
for cmd in (
    ["GET", "app:1"], ["GET", "other"], ["DEL", "app:1", "other"], ["HSET", "app:h", "f", "v"],
    ["CONFIG", "SET", "x", "y"], ["CONFIG", "RESETSTAT"], ["ACL", "WHOAMI"], ["CLIENT", "ID"],
    ["FLUSHALL"], ["MGET", "app:1", "other"], ["MSET", "app:1", "a", "other", "b"],
    ["PUBLISH", "chan:1", "m"], ["PUBLISH", "x", "m"], ["SUBSCRIBE", "chan:a", "zzz"],
    ["nosuch"], ["GET"], ["PING"], ["KEYS", "*"], ["SCAN", "0"], ["DBSIZE"],
    ["MULTI"], ["GET", "app:1"], ["GET", "other"], ["EXEC"],
    ["MULTI"], ["HGET", "app:1", "f"], ["EXEC"],
):
    b(*cmd)
ev("return redis.call('get','other')")
ev("return redis.call('get',KEYS[1])", "other", keys=1)
ev("return redis.call('hset','app:1','a','b')")
ev("return redis.pcall('get','other')")
ev("return redis.pcall('flushall')")
ev("return redis.call('publish','x','y')")
ev("return redis.call('get','app:1')")
for cmd in (["XADD", "app:x", "*", "f", "v"], ["SORT", "app:l", "BY", "x_*", "GET", "#"],
            ["RENAME", "app:1", "zzz"], ["COPY", "app:1", "zzz"]):
    b(*cmd)
t("ACL", "DRYRUN", "r", "get", "app:2")
t("ACL", "DRYRUN", "r", "get", "nope")
t("ACL", "DELUSER", "r")
t("ACL", "LOG", "RESET")

s.scene("log")
t("ACL", "SETUSER", "r", "on", ">pw", "~app:*", "&chan:*", "+get", "+eval", "+publish", "+multi", "+exec")
b("AUTH", "r", "pw")
b("GET", "other")
b("GET", "other")
b("HSET", "app:h", "f", "v")
b("PUBLISH", "x", "m")
ev("return redis.call('set','app:1','v')")
b("MULTI")
b("HGET", "app:1", "f")
b("DISCARD")
t("ACL", "LOG", "1")
t("ACL", "LOG")
t("ACL", "LOG", "RESET")
t("ACL", "DELUSER", "r")
# A repeated refusal shares its entry, which moves to the front; only the newest ten entries
# are looked at.
for user in ("a", "b", "a"):
    t("AUTH", user, "x", on="c")
t("ACL", "LOG")
for i in range(12):
    t("AUTH", "u%d" % i, "x", on="c")
t("AUTH", "b", "x", on="c")
t("ACL", "LOG", "3")
t("ACL", "LOG", "RESET")

s.scene("changes")
t("ACL", "SETUSER", "r", "on", ">pw", "~app:*", "+get", "+set", "+select", "+hset", "+publish", "+subscribe")
t("SET", "app:1", "v")
b("AUTH", "r", "pw")
b("GET", "app:1")
t("ACL", "SETUSER", "r", "off")
b("GET", "app:1")
t("AUTH", "r", "pw", on="c")
t("ACL", "SETUSER", "r", "on", "-get")
b("GET", "app:1")
t("ACL", "SETUSER", "r", "+get", "resetkeys")
b("GET", "app:1")
t("ACL", "SETUSER", "r", "~app:*")
b("GET", "app:1")
t("ACL", "SETUSER", "r", "%R~ro:*", "%W~wo:*")
for cmd in (["GET", "ro:1"], ["SET", "ro:1", "v"], ["GET", "wo:1"], ["SET", "wo:1", "v"],
            ["SET", "wo:1", "v", "GET"]):
    b(*cmd)
t("ACL", "SETUSER", "r", "(~sel:* +lpush)")
for cmd in (["LPUSH", "sel:l", "a"], ["LPUSH", "app:l", "a"], ["HSET", "sel:h", "a", "b"]):
    b(*cmd)
t("ACL", "SETUSER", "r", "resetchannels", "allcommands", "allkeys")
for cmd in (["PUBLISH", "chan:1", "m"], ["SUBSCRIBE", "chan:1"], ["SELECT", "3"], ["SELECT", "0"],
            ["FLUSHALL"]):
    b(*cmd)
t("ACL", "DELUSER", "r")

s.scene("first_arguments")
t("ACL", "SETUSER", "r", "on", ">pw", "~*", "+get|x", "+select|3", "+client|id", "+eval")
b("AUTH", "r", "pw")
for cmd in (["SELECT", "3"], ["SELECT", "4"], ["GET", "x"], ["GET", "X"], ["GET", "y"],
            ["CLIENT", "GETNAME"]):
    b(*cmd)
t("ACL", "DRYRUN", "r", "select", "3")
t("ACL", "DRYRUN", "r", "select", "4")
t("ACL", "DELUSER", "r")

s.scene("rule_checks")
for rule in ("+config|nosuch", "+get|", "+get|x|y", "-config|get", "+nosuch|x", "-get|x",
             "+config|get", "+CONFIG|GET", "+Get|X", "+select|0", "+client|no-evict|on",
             "+@nosuch", "+config|", "+|x", "-select|3", "+config|get|x", "-config|nosuch"):
    t("ACL", "SETUSER", "t", rule)
t("ACL", "DELUSER", "t")

s.scene("exec_recheck")
t("ACL", "SETUSER", "r", "on", ">pw", "~app:*", "&chan:*", "+get", "+set", "+publish",
  "+multi", "+exec")
t("SET", "app:1", "v")
b("AUTH", "r", "pw")
b("MULTI")
b("GET", "app:1")
b("PUBLISH", "chan:1", "x")
b("SET", "app:2", "v")
t("ACL", "SETUSER", "r", "resetkeys", "resetchannels", "-set")
b("EXEC")
t("ACL", "LOG", "3")
t("ACL", "SETUSER", "r", "allkeys", "allcommands")
b("MULTI")
b("GET", "app:1")
t("ACL", "SETUSER", "r", "off")
b("EXEC")
t("ACL", "DELUSER", "r")
t("ACL", "LOG", "RESET")

s.scene("channels")
t("ACL", "SETUSER", "r", "on", ">pw", "&chan:*", "+psubscribe", "+subscribe", "+publish",
  "+ping", "+acl|dryrun")
b("AUTH", "r", "pw")
b("PSUBSCRIBE", "chan:*")
b("PSUBSCRIBE", "chan:1*")
b("PSUBSCRIBE", "x*")
t("ACL", "DRYRUN", "r", "publish", "x", "m")
t("ACL", "DRYRUN", "r", "subscribe", "x")
t("ACL", "DRYRUN", "r", "psubscribe", "chan:?")
t("AUTH", "r", "pw", on="c")
t("SUBSCRIBE", "chan:a", on="c")
t("ACL", "SETUSER", "r", "allchannels")
t("PING", on="c")
t("ACL", "SETUSER", "r", "resetchannels")
t("PING", on="c")
t("ACL", "DELUSER", "r")
t("ACL", "LOG", "RESET")

s.scene("deleted_user")
t("ACL", "SETUSER", "r", "on", ">pw", "+@all", "~*", "&*")
b("AUTH", "r", "pw")
b("PING")
t("ACL", "DELUSER", "r")
b("PING")

s.scene("check_in_scripts")
t("ACL", "SETUSER", "r", "on", ">pw", "~app:*", "&chan:*", "+get", "+eval", "+publish")
b("AUTH", "r", "pw")
for args in ("'get'", "'get','app:1'", "'get','x'", "'get','app:1','x','y'", "'set','app:1'",
             "'publish','chan:1','m'", "'publish','z','m'", "'config','nosuch'", "'config'",
             "'config','get','a'", "1", "'get',1", "{}", "true", "'GeT','app:1'", "'hello'",
             "'auth','x'", "'eval','x','0'", "'select','0'", "'nosuch'", ""):
    ev("return redis.acl_check_cmd(%s)" % args)
ev("return type(redis.acl_check_cmd('get','x'))")
t("EVAL", "return redis.acl_check_cmd('get',1)", "0")
t("ACL", "LOG")
t("ACL", "DELUSER", "r")

s.scene("default_user")
t("ACL", "SETUSER", "default", "-flushall", "-config|set", "-@dangerous", "+ping", "+acl")
for cmd in (["FLUSHALL"], ["CONFIG", "SET", "dir", "/tmp"], ["CONFIG", "GET", "dir"], ["KEYS", "*"],
            ["PING"], ["GET", "a"]):
    t(*cmd)
t("ACL", "SETUSER", "default", "+@all")
t("FLUSHALL")

s.save(os.path.join(OUT, "acl.json"))
