#!/usr/bin/env python3
"""S27: what a script's libraries answer (cjson, cmsgpack, struct, metatables, seeded random
numbers, commands a script sends), help texts, argument refusals, stream trimming and
deletion rules, field order of a hash with expiry, CONFIG SET checks, number texts, function
payloads and the memory of sorted sets held in trees. Usage: surveys_s27.py PORT OUTDIR."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step


def lua(script, *rest):
    return t("EVAL", script, "0", *rest)


s.scene("cjson")
for script in (
    "return cjson.encode({b=1,a=2,c={3,4},d='x'})",
    "return cjson.encode({zeta=1,alpha=2,beta=3,gamma=4,delta=5,epsilon=6})",
    "return cjson.encode({1,2,nil,4})",
    "return cjson.encode({[1]=1,[5]=5})",
    "return cjson.encode({[1]=1,[20]=5})",
    "return cjson.encode({})",
    "return cjson.encode({s='a/b\\tc\\nd\"e\\\\f'})",
    "return cjson.encode({1.5,-0.25,1e100,123456789012,true,false,cjson.null})",
    "return cjson.encode({nested={list={1,{two=2}},empty={}}})",
    "return cjson.decode('{\"a\":1,\"b\":[2,3],\"c\":{\"d\":null}}').b[2]",
    "return type(cjson.decode('{\"n\":null}').n)",
    "return cjson.decode('[1,2,3]')",
    "return cjson.decode('\"\\\\u00e9\\\\u20ac\"')",
    "return cjson.decode('[1,2')",
    "return cjson.decode('{\"a\":}')",
    "return cjson.decode('nope')",
    "return cjson.decode('')",
    "return cjson.decode('[1] x')",
    "return cjson.decode('{a:1}')",
    "return cjson.decode('\"abc')",
    "return cjson.encode(function() end)",
    "local ok,e=pcall(cjson.decode,'{') return {ok,e}",
    "local r={} for k,v in pairs(cjson.decode('{\"q\":1,\"w\":2,\"e\":3,\"r\":4}')) do r[#r+1]=k end return r",
):
    lua(script)

s.scene("cmsgpack_struct")
for script in (
    "return cmsgpack.pack(1,-1,128,-129,65536,-70000,4294967296,1.5,'abc',true,false,nil)",
    "return cmsgpack.pack({1,2,3},{a=1},{})",
    "return cmsgpack.pack(string.rep('x',40),string.rep('y',300))",
    "return {cmsgpack.unpack(cmsgpack.pack(1,'two',{3,'four'}))}",
    "local a,b=cmsgpack.unpack_one(cmsgpack.pack(1,2)) return {a,b}",
    "return {cmsgpack.unpack_limit(cmsgpack.pack(1,2,3),2)}",
    "return cmsgpack.unpack('\\x93\\x01')",
    "return struct.pack('>I4bBhHlLfd',1,-2,200,-300,60000,5,6,1.5,2.5)",
    "return struct.pack('<i2i8s c3',-5,7,'hi','abcdef')",
    "return {struct.unpack('>I2 s c2 i4','\\0\\7ab\\0xy\\0\\0\\0\\1')}",
    "return struct.size('>I4bBhHlL')",
    "return struct.size('s')",
    "return struct.pack('!8bd',1,2)",
):
    lua(script)

s.scene("metatables")
for script in (
    "local t=setmetatable({}, {__index=function(_,k) return k..'!' end}) return t.hello",
    "local b={x=1} local t=setmetatable({}, {__index=b}) return {t.x, tostring(rawget(t,'x'))}",
    "local log={} local t=setmetatable({}, {__newindex=function(s,k,v) rawset(s,k,v*2) end}) t.a=21 return t.a",
    "local c=setmetatable({}, {__call=function(self,a,b) return a+b end}) return c(2,3)",
    "local t=setmetatable({}, {__tostring=function() return 'me' end}) return tostring(t)",
    "local t=setmetatable({}, {__metatable='locked'}) return getmetatable(t)",
    "local t=setmetatable({}, {__metatable='locked'}) local ok,e=pcall(setmetatable,t,{}) return e",
    "return tostring(rawequal({}, {}))",
    "return getmetatable('abc').__index ~= nil",
    "local t={5,2,8,1} table.sort(t) return t",
    "local t={'b','a','c'} table.sort(t, function(x,y) return x>y end) return t",
    "return table.maxn({1,2,3,[10]=1})",
    "return {math.modf(-3.7)}",
    "return tostring(select(2, math.modf(2.25)))",
    "math.randomseed(42) return {math.random(1,100), math.random(1,100), math.random(10)}",
    "math.randomseed(0) return tostring(math.random())",
    "local r={} for k,v in pairs({a=1,b=2,c=3,d=4,e=5,f=6,g=7,h=8}) do r[#r+1]=k end return r",
    "local t={} t.one=1 t.two=2 t.three=3 t[1]=4 t[2]=5 t[10]=6 local r={} for k in pairs(t) do r[#r+1]=tostring(k) end return r",
):
    lua(script)

s.scene("protected_calls")
for script in (
    "return {xpcall(function() return 1,2 end, function() return 'h' end)}",
    "return {xpcall(function() error('boom') end, function(m) return 'h:'..m end)}",
    "return {xpcall(function() redis.call('nope') end, function(m) return type(m) end)}",
    "return {xpcall(function() redis.call('nope') end, function(m) return m end)}",
    "return {xpcall(function() error('q') end, 5)}",
    "return {xpcall(function() return 1 end, 5)}",
    "return xpcall(function() end)",
    "return {xpcall(function() error('a') end, function(m) error('b') end)}",
    "return {pcall(5)}",
    "return {cjson._NAME, cjson._VERSION, cmsgpack._NAME, cmsgpack._VERSION}",
    "return {cmsgpack._COPYRIGHT, cmsgpack._DESCRIPTION, type(struct.pack), type(cjson.null)}",
):
    lua(script)

s.scene("script_commands")
t("RPUSH", "l", "a", "b")
for script in (
    "return redis.call('blpop','l',0)",
    "return redis.call('blpop','nolist',0)",
    "return redis.call('brpop','nolist',5)",
    "return redis.call('wait',0,0)",
    "redis.call('set','k','v') return redis.call('get','k')",
    "return redis.pcall('nope')",
    "return redis.call('script','load','return 1')",
    "return redis.pcall('eval','return 1',0)",
    "return redis.pcall('multi')",
    "return redis.pcall('subscribe','c')",
    "return redis.pcall('shutdown')",
    "return redis.pcall('auth','a')",
    "return {redis.sha1hex('abc'), redis.REDIS_VERSION, redis.REDIS_VERSION_NUM}",
    "return redis.status_reply('PONG')",
    "return redis.error_reply('My error')",
    "return 1.9e300",
    "return -1e300",
    "return {1,2,{3,'x',{true,false}}}",
):
    lua(script)

s.scene("function_payload")
t("FUNCTION", "DUMP")
t("FUNCTION", "LOAD", "#!lua name=one\nredis.register_function('f', function() return 1 end)")
t("FUNCTION", "DUMP")
for args in (["FUNCTION", "LIST", "LIBRARYNAME"], ["FUNCTION", "LIST", "WITHCODE", "x"],
             ["FUNCTION", "FLUSH", "NOW"], ["FUNCTION", "FLUSH", "ASYNC", "x"],
             ["FUNCTION", "RESTORE", "abc", "BOTH"], ["FUNCTION", "RESTORE", "abc", "APPEND", "x"], ["FUNCTION", "RESTORE", "abc"],
             ["SCRIPT", "FLUSH", "x"], ["SCRIPT", "EXISTS"], ["SCRIPT", "KILL", "x"],
             ["SCRIPT", "LOAD"], ["SCRIPT", "NOPE"], ["PUBSUB", "NUMPAT", "x"],
             ["PUBSUB", "NOPE"], ["DELEX"], ["DELEX", "k", "IFEQ"],
             ["MEMORY", "USAGE", "k", "SAMPLES"], ["MEMORY", "USAGE", "k", "SAMPLES", "-1"],
             ["MEMORY", "USAGE", "k", "SAMPLES", "x"], ["LATENCY", "RESET", "a"]):
    t(*args)

s.scene("refusal_order")
t("SET", "a", "x")
for args in (["ZUNION", "1", "a", "WEIGHTS"], ["ZUNION", "1", "a", "WEIGHTS", "x"],
             ["ZUNIONSTORE", "d", "1", "a", "AGGREGATE", "foo"], ["ZINTER", "1", "a", "WEIGHTS"],
             ["ZINTERCARD", "1", "a", "LIMIT", "-1"], ["ZDIFF", "1", "a", "BOGUS"],
             ["PUBSUB", "CHANNELS", "a", "b"], ["PUBSUB", "SHARDCHANNELS", "a", "b"],
             ["ZUNION", "0", "a"], ["ZUNION", "2", "a"], ["ZUNION", "x", "a"]):
    t(*args)

s.scene("help")
for command in ("FUNCTION", "LATENCY", "PUBSUB", "SCRIPT", "SLOWLOG", "HOTKEYS", "BACKUP"):
    t(command, "HELP")

s.scene("stream_trim")
for i in range(1, 8):
    t("XADD", "s", "%d-0" % i, "f", "v")
for args in (["XTRIM", "s", "MAXLEN", "~", "3", "LIMIT", "-1"],
             ["XTRIM", "s", "MAXLEN", "3", "LIMIT", "1"],
             ["XTRIM", "s", "MAXLEN", "3", "MINID", "2"],
             ["XTRIM", "s", "LIMIT", "1"],
             ["XTRIM", "s", "KEEPREF"],
             ["XADD", "s", "MAXLEN", "~", "3", "LIMIT", "-1", "*", "f", "v"],
             ["XADD", "s", "MAXLEN", "3", "MINID", "2", "*", "f", "v"],
             ["XADD", "s", "LIMIT", "-5"],
             ["XADD", "s", "MAXLEN", "3", "LIMIT", "1"],
             ["XTRIM", "s", "MAXLEN", "~", "0", "ACKED"],
             ["XTRIM", "s", "MAXLEN", "=", "5", "DELREF"],
             ["XLEN", "s"]):
    t(*args)

s.scene("stream_delete")
t("SET", "str", "v")
for i in range(1, 6):
    t("XADD", "s", "%d-0" % i, "f", "v")
t("XGROUP", "CREATE", "s", "g", "0")
t("XREADGROUP", "GROUP", "g", "c", "COUNT", "3", "STREAMS", "s", ">")
for args in (["XDELEX", "str", "IDS", "1", "1-0"], ["XACKDEL", "str", "g", "IDS", "1", "1-0"],
             ["XDELEX", "str", "BOGUS"], ["XACKDEL", "str", "g", "BOGUS"],
             ["XDELEX", "nokey", "IDS", "1", "x"], ["XACKDEL", "s", "nog", "IDS", "1", "x"],
             ["XDELEX", "s", "IDS", "2", "9-0", "1-0"], ["XDELEX", "s", "ACKED", "IDS", "2", "2-0", "4-0"],
             ["XACKDEL", "s", "g", "IDS", "2", "8-0", "3-0"], ["XDELEX", "s", "DELREF", "IDS", "1", "2-0"],
             ["XDELEX", "s", "IDS", "1", "2-0", "IDS", "1", "4-0"],
             ["XDELEX", "s", "KEEPREF", "DELREF", "IDS", "1", "5-0"],
             ["XSETID", "nokey", "1-0", "MAXDELETEDID", "2-0"],
             ["XSETID", "str", "1-0", "MAXDELETEDID", "2-0"],
             ["XSETID", "s", "9-0", "ENTRIESADDED", "20", "MAXDELETEDID", "3-0"],
             ["XINFO", "GROUPS", "s"], ["XPENDING", "s", "g"]):
    t(*args)
t("XADD", "e", "1-0", "f", "v")
t("XGROUP", "CREATE", "e", "g", "0")
t("XDEL", "e", "1-0")
t("XINFO", "GROUPS", "e")
for i in range(2, 6):
    t("XADD", "e", "%d-0" % i, "f", "v")
t("XGROUP", "CREATE", "e", "h", "1")
t("XINFO", "GROUPS", "e")
t("XDEL", "e", "4-0")
t("XINFO", "GROUPS", "e")

s.scene("hash_order")
t("HSET", "h", "a", "1", "b", "2", "c", "3")
t("HEXPIRE", "h", "1000", "FIELDS", "1", "a")
t("HSET", "h", "a", "9", "d", "4")
t("HKEYS", "h")
t("HSET", "h", "b", "8")
t("HKEYS", "h")
t("HSETEX", "h", "FIELDS", "2", "c", "7", "e", "5")
t("HKEYS", "h")

s.scene("config_checks")
for name, value in (("maxmemory", "1GB"), ("maxmemory-clients", "5%"), ("maxmemory-clients", "101%"),
                    ("maxmemory-clients", "12Mb"), ("hz", "0"), ("hz", "1000"),
                    ("proto-max-bulk-len", "1000"), ("proto-max-bulk-len", "2mb"),
                    ("repl-backlog-size", "0"), ("active-defrag-ignore-bytes", "1kb"),
                    ("cluster-slot-stats-enabled", "yes"), ("key-memory-histograms", "yes"),
                    ("tls-port", "6380"), ("tls-cluster", "yes"), ("array-sparse-kmax", "1"),
                    ("array-sparse-kmin", "100000"), ("notify-keyspace-events", "KA"),
                    ("notify-keyspace-events", "Egxmb$"), ("notify-keyspace-events", "Z"),
                    ("maxmemory-policy", "AllKeys-LRU"), ("appendonly", "YES"),
                    ("slowlog-log-slower-than", "-5"), ("maxmemory-samples", "0"),
                    ("timeout", "-1"), ("tcp-keepalive", "1.5")):
    t("CONFIG", "SET", name, value)
    t("CONFIG", "GET", name)
for name, value in (("shutdown-on-sigint", "now SAVE"), ("shutdown-on-sigint", "save nosave"),
                    ("shutdown-on-sigint", "default now"), ("shutdown-on-sigint", "now  save"),
                    ("shutdown-on-sigint", ""), ("shutdown-on-sigterm", "force now save"),
                    ("shutdown-on-sigterm", "default"), ("shutdown-on-sigterm", "bogus"),
                    ("maxmemory-clients", "9223372036854775808"),
                    ("maxmemory-clients", "18446744073709551516"),
                    ("maxmemory-clients", "99999999999999999999"),
                    ("maxmemory-clients", "9999999999gb")):
    t("CONFIG", "SET", name, value)
    t("CONFIG", "GET", name)
t("CONFIG", "SET", "hz", "20", "maxmemory", "bad")
t("CONFIG", "GET", "hz")

s.scene("numbers")
t("ZADD", "z", "1e400", "a")
t("ZADD", "z", "-1e400", "a")
t("ZADD", "z", "1e-400", "a")
t("ZADD", "z", "inf", "a", "-infinity", "b")
t("ZADD", "z", "9223372036854775807", "c", "18446744073709551616", "d", "1.7976931348623157e308", "e")
t("ZADD", "z", "0.1", "f", "3.14159265358979", "g", "1e-300", "h", "123456789012345678", "i",
  "2.5e25", "j", "-0.000001234", "k", "5e-324", "l")
t("ZRANGE", "z", "0", "-1", "WITHSCORES")
t("ZRANGEBYSCORE", "z", "-1e400", "1e400")
t("BLPOP", "nokey", "1e-400")
t("GEOADD", "g", "13.361389", "38.115556", "p", "15.087269", "37.502669", "c",
  "-122.27652", "37.805186", "o")
t("GEOPOS", "g", "p", "c", "o")
t("GEODIST", "g", "p", "c")
t("GEODIST", "g", "p", "o", "km")
t("GEOSEARCH", "g", "FROMLONLAT", "15", "37", "BYRADIUS", "20000", "km", "ASC", "WITHCOORD",
  "WITHDIST", "WITHHASH")


def member(i, width):
    return "m%0*d" % (width - 1, i)


def members(key, count, width):
    args = ["ZADD", key]
    for i in range(1, count + 1):
        args += [str(i), member(i, width)]
    return args


s.scene("memory_trees")
# One leaf: sorted sets with a member longer than a compact one may hold.
for count, width in ((1, 65), (2, 65), (5, 65), (20, 65), (50, 65), (1, 100), (5, 100), (38, 100),
                     (1, 200), (19, 200), (1, 500), (8, 500)):
    t("DEL", "z")
    t(*members("z", count, width))
    t("OBJECT", "ENCODING", "z")
    t("MEMORY", "USAGE", "z")
# Several leaves.
for count, width in ((129, 6), (1000, 6), (200, 20), (300, 40), (39, 100), (129, 100), (2000, 6)):
    t("DEL", "z")
    t(*members("z", count, width))
    t("MEMORY", "USAGE", "z", "SAMPLES", "0")

s.scene("memory_hash_expiry")
for count, ttl, width in ((200, 200, 3), (200, 10, 100), (600, 100, 8), (200, 1, 120)):
    t("DEL", "h")
    args = ["HSET", "h"]
    for i in range(count):
        args += ["%0*d" % (width, i), "v" * width]
    t(*args)
    # Lookups, so that a table being rehashed is done with it.
    t("HMGET", "h", *["-"] * 600)
    t("MEMORY", "USAGE", "h", "SAMPLES", "0")
    t("HEXPIRE", "h", "1000", "FIELDS", str(ttl), *["%0*d" % (width, i) for i in range(ttl)])
    t("OBJECT", "ENCODING", "h")
    t("MEMORY", "USAGE", "h", "SAMPLES", "0")

s.scene("list_nodes")
# Elements that compress to little, so that the payloads stay short.
words = [c * n for c, n in (("a", 1000), ("b", 3000), ("c", 4000), ("d", 100), ("e", 80),
                            ("f", 4080), ("g", 4090), ("h", 9000), ("i", 5), ("j", 8100),
                            ("k", 40), ("l", 40))]
t("RPUSH", "l", *words)
t("OBJECT", "ENCODING", "l")
t("DUMP", "l")
t("MEMORY", "USAGE", "l", "SAMPLES", "0")
for fill in ("-1", "-3", "4", "128"):
    t("CONFIG", "SET", "list-max-listpack-size", fill)
    t("DEL", "l")
    t("RPUSH", "l", *words)
    t("OBJECT", "ENCODING", "l")
    t("DUMP", "l")
    t("MEMORY", "USAGE", "l", "SAMPLES", "0")
t("DEL", "s")
t("RPUSH", "s", "x" * 3000, "y" * 3000, "z" * 3000)
t("OBJECT", "ENCODING", "s")
t("CONFIG", "SET", "list-max-listpack-size", "-2")

s.save(os.path.join(OUT, "other.json"))
