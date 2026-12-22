#!/usr/bin/env python3
"""S15 survey of the Redis 8.12.2 image without its modules: the core commands the decoy
computes (their edge cases and error texts). Usage: surveys_s15.py PORT OUTDIR."""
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
c = Conn()


def step(*args):
    out.append([list(args), esc(c.cmd(*args))])


step("SET", "k", "v")
step("MIGRATE", "10.231.12.200", "6379", "k", "0", "200")
step("MIGRATE", "10.231.12.200", "6379", "k", "0", "200", "COPY", "REPLACE")
step("MIGRATE", "10.231.12.200", "x", "k", "0", "200")
step("MIGRATE", "10.231.12.200", "70000", "k", "0", "200")
step("MIGRATE", "10.231.12.200", "6379", "k", "x", "200")
step("MIGRATE", "10.231.12.200", "6379", "k", "0", "x")
step("MIGRATE", "10.231.12.200", "6379", "k", "0", "200", "AUTH", "pw")
step("MIGRATE", "10.231.12.200", "6379", "k", "0", "200", "BOGUS")
step("MIGRATE", "10.231.12.200", "6379", "", "0", "200", "KEYS")
step("MIGRATE", "10.231.12.10", "6379", "k", "0", "200")
step("MIGRATE", "127.0.0.1", "6379", "k", "0", "200")
step("EXISTS", "k")
step("ACL", "SETUSER", "u1", "on", ">pw", "~a*", "+get")
for a in [["u1", "get", "a1"], ["u1", "get", "b"], ["u1", "set", "a1", "v"], ["u1", "publish", "c", "m"],
          ["u1", "get"], ["default", "get"], ["default", "flushall"]]:
    step("ACL", "DRYRUN", *a)
step("ACL", "DELUSER", "u1")
for a in [["1"], ["16"], ["17"], ["4096"], ["-1"], ["x"]]:
    step("ACL", "GENPASS", *a)
step("ACL", "GENPASS")
for a in [["TRACKING", "maybe"], ["TRACKING", "ON", "PREFIX", "a"], ["TRACKING", "ON", "OPTIN", "OPTOUT"],
          ["TRACKING", "ON", "BCAST", "OPTIN"], ["TRACKING", "ON", "REDIRECT", "x"],
          ["TRACKING", "ON", "NOLOOP"], ["TRACKINGINFO"], ["TRACKING", "OFF"], ["CACHING", "maybe"],
          ["TRACKING", "ON", "OPTIN"], ["CACHING", "no"], ["CACHING", "YES"], ["TRACKINGINFO"],
          ["TRACKING", "OFF"], ["TRACKINGINFO"], ["GETREDIR"], ["KILL", "ID", "x"], ["KILL", "ID", "99999"],
          ["KILL", "LADDR", "x"], ["KILL", "ADDR", "1.2.3.4:5"], ["KILL", "SKIPME", "maybe"],
          ["KILL", "MAXAGE", "x"], ["KILL", "TYPE"], ["LIST", "ID"], ["LIST", "ID", "99999"],
          ["LIST", "TYPE", "pubsub"], ["LIST", "TYPE", "replica"], ["LIST", "FOO", "1"],
          ["NO-EVICT", "maybe"], ["NO-TOUCH", "maybe"], ["PAUSE", "-1"], ["SETNAME", "a b"],
          ["SETINFO", "lib-ver", "a\nb"], ["SETINFO", "bad", "x"], ["REPLY", "maybe"]]:
    step("CLIENT", *a)
for a in [["SWAPDB", "0", "0"], ["SWAPDB", "0", "99"], ["SWAPDB", "0", "b"], ["SWAPDB", "-1", "0"]]:
    step(*a)
for a in [["a"], ["1", "a"], ["1", "1", "x"], ["1", "100", "x"]]:
    step("WAIT", *a)
step("MSETEX", "1", "a", "1", "EX", "0")
step("MSETEX", "1", "a", "1", "EX", "x")
step("MSETEX", "1", "a", "1", "NX", "XX")
step("MSETEX", "1", "a", "1", "FOO")
step("MSETEX", "x", "a", "1")
step("MSETNX", "a")
step("MSETNX", "a", "1", "b")
step("SET", "s", "abc")
step("INCRBYFLOAT", "s", "1")
step("SET", "n", "10")
step("INCRBYFLOAT", "n", "0.1")
step("INCRBYFLOAT", "n", "-5")
step("INCRBYFLOAT", "n", "2.0e2")
step("INCRBYFLOAT", "n", " 1")
step("INCRBYFLOAT", "n", "0x10")
step("HSET", "h", "f", "s", "n", "5")
step("HINCRBYFLOAT", "h", "f", "1")
step("HINCRBYFLOAT", "h", "n", "inf")
step("HINCRBYFLOAT", "h", "new", "2.5")
step("SET", "k1", "ohmytext")
step("SET", "k2", "mynewtext")
step("LCS", "k1", "k2")
step("LCS", "k1", "k2", "LEN")
step("LCS", "k1", "k2", "IDX")
step("LCS", "k1", "h")
step("LCS", "k1", "k2", "LEN", "IDX")
step("LCS", "k1", "nokey")
step("RPUSH", "l", "3", "1", "2")
step("SADD", "st", "b", "a", "c")
step("ZADD", "z", "3", "x", "1", "y")
step("SORT", "l")
step("SORT", "l", "DESC")
step("SORT", "l", "LIMIT", "1", "1")
step("SORT", "l", "LIMIT", "-1", "-1")
step("SORT", "l", "STORE", "dst")
step("LRANGE", "dst", "0", "-1")
step("SORT", "st", "ALPHA", "DESC")
step("SORT", "st", "BY", "nosort")
step("SORT", "z")
step("SORT", "z", "ALPHA")
step("SORT", "nokey")
step("SORT", "nokey", "STORE", "dst")
step("EXISTS", "dst")
step("SORT", "k1")
step("SORT_RO", "l", "STORE", "x")
step("SORT", "l", "LIMIT", "a", "1")
step("SORT", "l", "BOGUS")
step("SORT", "l", "BY", "w_*")
step("SORT", "l", "GET", "#", "GET", "#")
step("ZADD", "z2", "1", "y", "2", "w")
for a in [["ZUNION", "2", "z", "z2", "WITHSCORES"], ["ZINTER", "2", "z", "z2", "WITHSCORES"],
          ["ZDIFF", "2", "z", "z2", "WITHSCORES"], ["ZUNION", "2", "z", "st", "WITHSCORES"],
          ["ZUNION", "1", "l"], ["ZUNION", "x", "z"], ["ZUNION", "3", "z", "z2"],
          ["ZUNION", "1", "z", "WEIGHTS"], ["ZUNION", "1", "z", "AGGREGATE", "AVG"],
          ["ZUNION", "2", "z", "z2", "AGGREGATE", "MIN", "WITHSCORES"], ["ZDIFF", "1", "z", "WEIGHTS", "1"],
          ["ZUNIONSTORE", "u", "2", "z", "z2"], ["ZRANGE", "u", "0", "-1", "WITHSCORES"],
          ["ZINTERSTORE", "i", "2", "z", "nokey"], ["EXISTS", "i"], ["ZDIFFSTORE", "d", "2", "z", "z2"],
          ["ZINTERCARD", "2", "z", "z2"], ["ZINTERCARD", "2", "z", "z2", "LIMIT", "-1"],
          ["ZINTERCARD", "0", "z"], ["ZRANGESTORE", "r", "z", "0", "-1", "REV"],
          ["ZRANGE", "r", "0", "-1", "WITHSCORES"], ["ZRANGESTORE", "r", "nokey", "0", "-1"], ["EXISTS", "r"],
          ["ZRANDMEMBER", "nokey"], ["ZRANDMEMBER", "nokey", "3"], ["ZRANDMEMBER", "z", "x"],
          ["ZRANDMEMBER", "z", "1", "BOGUS"]]:
    step(*a)
for a in [["COMMAND", "GETKEYS", "SET", "a"], ["COMMAND", "GETKEYS", "nosuch", "a"],
          ["COMMAND", "GETKEYS", "ZUNION", "2", "a", "b"], ["COMMAND", "GETKEYS", "ZUNIONSTORE", "d", "2", "a", "b"],
          ["COMMAND", "GETKEYS", "SORT", "a", "STORE", "b"], ["COMMAND", "GETKEYS", "MIGRATE", "h", "1", "", "0", "1", "KEYS", "a", "b"],
          ["COMMAND", "GETKEYS", "EVAL", "x", "x"], ["COMMAND", "GETKEYSANDFLAGS", "GET", "a"],
          ["COMMAND", "GETKEYSANDFLAGS", "LMOVE", "a", "b", "LEFT", "RIGHT"], ["COMMAND", "GETKEYSANDFLAGS", "PING"],
          ["COMMAND", "GETKEYS"], ["COMMAND", "GETKEYSANDFLAGS", "SET", "a", "b", "GET"]]:
    step(*a)
step("EXPIRE", "k", "10", "NX", "GT")
step("EXPIRE", "k", "10", "GT", "LT")
step("SLOWLOG", "GET", "5")
step("SLOWLOG", "GET", "1", "2")
for a in [["#!lua name=l1\nredis.register_function('f1', function(k, a) return 1 end)"],
          ["#!lua name=l1\nredis.register_function('f9', function() return 1 end)"],
          ["#!lua name=l2\nredis.register_function('f1', function() return 1 end)"],
          ["#!lua name=l3\nreturn 1"], ["#!lua\nreturn 1"], ["#!js name=x\nreturn 1"],
          ["#!lua name=l-4\nredis.register_function('g', function() return 1 end)"],
          ["#!lua name=l5\nredis.register_function{function_name='h', callback=function() return {1,'a'} end, flags={'no-writes'}}"]]:
    step("FUNCTION", "LOAD", *a)
step("FUNCTION", "LIST")
step("FUNCTION", "LIST", "LIBRARYNAME", "l1")
step("FUNCTION", "STATS")
step("FCALL", "h", "0")
step("FCALL_RO", "f1", "0")
step("FCALL", "f1", "x")
step("FCALL", "f1", "-1")
step("FCALL", "f1", "1")
step("FUNCTION", "DELETE", "l1")
step("FUNCTION", "FLUSH")
step("FUNCTION", "LIST")
step("FUNCTION", "BOGUS")
for script, extra in [("return", []), ("return 1", []), ("return 'a b'", []), ("return \"q\"", []),
                      ("return 3.7", []), ("return true", []), ("return false", []), ("return nil", []),
                      ("return {ok='x'}", []), ("return {err='x'}", []), ("return {1,nil,3}", []),
                      ("return redis.call('ping')", []), ("return redis.call('set','a','1')", []),
                      ("return redis.call('keys','*')", []), ("return redis.pcall('nosuch')", []),
                      ("return redis.call('nosuch')", []), ("return redis.call()", []),
                      ("return redis.call('set')", []), ("return redis.call('subscribe','x')", []),
                      ("return redis.call('eval','return 1',0)", []), ("return redis.status_reply('x')", []),
                      ("return redis.error_reply('x')", []), ("return #KEYS", []), ("return {KEYS[1],ARGV[1]}", []),
                      ("return require('os')", []), ("return os.getenv('PATH')", []), ("return os.clock()", []),
                      ("return package.loadlib('a','b')", []), ("return debug.getregistry()", []),
                      ("local x = io.open('/etc/passwd')", []), ("return loadstring('return 1')()", []),
                      ("return dofile('x')", []), ("return 1 + 1", []), ("return string.rep('a', 3)", [])]:
    step("EVAL", script, "1", "kk", "arg1", *extra)
step("EVAL", "return 1", "-1")
step("EVAL", "return 1", "x")
step("EVAL", "return 1", "5")
step("EVAL_RO", "return redis.call('set','a','1')", "0")
step("SCRIPT", "LOAD", "return 9")
step("EVALSHA_RO", "ffffffffffffffffffffffffffffffffffffffff", "0")
for a in [["XGROUP", "CREATE", "nk", "g", "$"], ["XGROUP", "CREATE", "nk", "g", "0", "ENTRIESREAD", "x"],
          ["XGROUP", "DESTROY", "nk", "g"], ["XGROUP", "SETID", "nk", "g", "0"],
          ["XGROUP", "CREATECONSUMER", "nk", "g", "c"], ["XGROUP", "DELCONSUMER", "nk", "g", "c"],
          ["XINFO", "STREAM", "nk"], ["XINFO", "GROUPS", "nk"], ["XINFO", "CONSUMERS", "nk", "g"],
          ["XSETID", "nk", "1-1"], ["XACK", "nk", "g", "1-1"], ["XPENDING", "nk", "g"],
          ["XPENDING", "nk", "g", "-", "+", "10"], ["XCLAIM", "nk", "g", "c", "0", "1-1"],
          ["XAUTOCLAIM", "nk", "g", "c", "0", "0"], ["XREADGROUP", "GROUP", "g", "c", "STREAMS", "nk", ">"],
          ["XINFO", "STREAM", "k"], ["XACK", "k", "g", "1-1"],
          ["GEODIST", "nk", "a", "b"], ["GEOPOS", "nk", "a", "b"], ["GEOPOS", "nk"],
          ["GEOHASH", "nk", "a"], ["GEOSEARCH", "nk", "FROMLONLAT", "15", "37", "BYRADIUS", "200", "km"],
          ["HTTL", "nk", "FIELDS", "2", "a", "b"], ["HPTTL", "nk", "FIELDS", "1", "a"],
          ["HEXPIRETIME", "nk", "FIELDS", "1", "a"], ["HPEXPIRETIME", "nk", "FIELDS", "1", "a"],
          ["HPERSIST", "nk", "FIELDS", "1", "a"], ["HEXPIRE", "nk", "10", "FIELDS", "1", "a"],
          ["HPEXPIRE", "nk", "10", "FIELDS", "1", "a"], ["HEXPIREAT", "nk", "10", "FIELDS", "1", "a"],
          ["HPEXPIREAT", "nk", "10", "FIELDS", "1", "a"], ["HGETDEL", "nk", "FIELDS", "1", "a"],
          ["HGETEX", "nk", "FIELDS", "1", "a"], ["HSET", "hh", "a", "1"],
          ["HTTL", "hh", "FIELDS", "2", "a", "b"], ["HPERSIST", "hh", "FIELDS", "2", "a", "b"],
          ["HTTL", "hh", "FIELDS", "0"], ["HTTL", "hh", "FIELDS", "x", "a"], ["HTTL", "hh", "a", "1", "b"],
          ["HGETDEL", "hh", "FIELDS", "2", "a"], ["HGETDEL", "hh", "FIELDS", "1", "a"], ["EXISTS", "hh"],
          ["HSETEX", "hh2", "FIELDS", "1", "a", "1"], ["HSETEX", "hh2", "FNX", "FIELDS", "1", "a", "2"],
          ["HSETEX", "hh2", "FXX", "FIELDS", "1", "a", "2"], ["HGET", "hh2", "a"],
          ["RESTORE", "k", "0", "abc"], ["RESTORE", "nk", "x", "abc"], ["RESTORE", "nk", "0", "abc", "REPLACE"],
          ["DUMP", "nk"], ["SWAPDB", "0", "1"], ["DBSIZE"], ["SWAPDB", "0", "1"],
          ["MSETEX", "1", "m1", "v", "EX", "100"], ["TTL", "m1"], ["MSETEX", "1", "m1", "w", "KEEPTTL"],
          ["TTL", "m1"], ["MSETEX", "1", "m1", "w", "NX"], ["MSETEX", "1", "m2", "w", "XX"],
          ["SET", "dk", "v"], ["DELEX", "dk", "IFEQ", "v"], ["DELEX", "dk"], ["SET", "dk", "v"],
          ["DELEX", "dk"], ["LPUSH", "dl", "v"], ["DELEX", "dl", "IFEQ", "v"],
          ["SET", "dl2", "v"], ["DELEX", "dl2", "BOGUS", "x"],
          ["SET", "dl", "x", "IFEQ", "v"], ["SET", "nk2", "x", "IFEQ", "v", "GET"],
          ["SET", "dl2", "w", "IFEQ", "v", "GET"], ["GET", "dl2"],
          ["EXPIRE", "k", "9223372036854775807"], ["SET", "k", "v", "PX", "9223372036854775807"],
          ["SET", "cnt", "9223372036854775807"], ["INCR", "cnt"], ["DECRBY", "cnt", "-9223372036854775808"],
          ["HSET", "hh", "c", "9223372036854775807"], ["HINCRBY", "hh", "c", "1"], ["LPOP", "nk", "-1"],
          ["RPOP", "l", "abc"], ["SCRIPT", "FLUSH", "x"], ["BGSAVE", "SCHEDULE", "x"]]:
    step(*a)
with open(os.path.join(OUT, "core.json"), "w") as f:
    json.dump({"core": out}, f, indent=0)
    f.write("\n")

# Ranges: exclusive bounds with nothing beyond, the last entry of a stream, and lexical ranges
# over members with different scores.
out = []
for a in [["DEL", "st", "z", "e"], ["XADD", "st", "5-5", "a", "1"],
          ["XRANGE", "st", "(18446744073709551615-18446744073709551615", "+"], ["XRANGE", "st", "-", "(0-0"],
          ["XRANGE", "st", "(", "+"], ["XREAD", "COUNT", "1", "STREAMS", "st", "+"],
          ["XREAD", "STREAMS", "nosuch", "+"], ["XADD", "e", "1-1", "a", "1"], ["XDEL", "e", "1-1"],
          ["XREAD", "STREAMS", "e", "+"], ["ZADD", "z", "1", "a", "2", "b", "3", "c"],
          ["ZRANGEBYLEX", "z", "[a", "(c"], ["ZRANGEBYLEX", "z", "[a", "[z"],
          ["ZREVRANGEBYLEX", "z", "[z", "[a"], ["ZLEXCOUNT", "z", "[a", "(c"], ["ZRANGEBYLEX", "z", "[b", "+"],
          ["ZADD", "z", "4", "0"], ["ZRANGEBYLEX", "z", "[a", "(c"], ["ZRANGEBYLEX", "z", "-", "[b"],
          ["ZRANGEBYLEX", "z", "[b", "+"]]:
    step(*a)
with open(os.path.join(OUT, "ranges.json"), "w") as f:
    json.dump({"ranges": out}, f, indent=0)
    f.write("\n")
