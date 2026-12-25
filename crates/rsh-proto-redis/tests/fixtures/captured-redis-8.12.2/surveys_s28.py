#!/usr/bin/env python3
"""S28: which keys a command reads and writes (`COMMAND GETKEYSANDFLAGS`) and what `%R~` and
`%W~` rules then allow, selectors and how key and channel patterns add up, the script cache
across connections, a refused `AUTH`, function libraries (shebang lines, `FUNCTION RESTORE`),
`EXPIRE`, `ZRANK` and `ZSCAN` refusals, `HOTKEYS`, what a script is told (`string`, `table`,
`select`, `redis.set_repl`, patterns, the order `pairs` walks the sandbox), `XSETID`, and what a
blocked command answers after its keys or its user change. Usage: surveys_s28.py PORT OUTDIR."""
import os
import hashlib
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step

# Command lines that name keys (`k`, `j`, `d`, `e`).
CASES=[l.split(' ') for l in """EXISTS k
TYPE k
STRLEN k
TTL k
PTTL k
EXPIRETIME k
PEXPIRETIME k
TOUCH k j
OBJECT ENCODING k
OBJECT REFCOUNT k
OBJECT IDLETIME k
OBJECT FREQ k
MEMORY USAGE k
LLEN k
SCARD k
ZCARD k
HLEN k
XLEN k
HEXISTS k f
HSTRLEN k f
SISMEMBER k f
SMISMEMBER k f
GET k
MGET k j
GETRANGE k 0 1
SUBSTR k 0 1
APPEND k a
SETRANGE k 0 a
SETBIT k 1 1
GETBIT k 1
INCR k
DECRBY k 2
INCRBYFLOAT k 1
GETSET k 1
GETDEL k
GETEX k
GETEX k PERSIST
SET k v
SET k v NX
SET k v GET
SET k v EX 10 GET
SET k v IFEQ x
SET k v IFEQ x GET
SET k v KEEPTTL
SETNX k v
SETEX k 10 v
PSETEX k 10 v
MSET k v j w
MSETNX k v
MSETEX 2 k v j w
DEL k j
UNLINK k
DELEX k
DELEX k IFEQ v
DELEX k IFDNE 0123456789abcdef
EXPIRE k 100
PEXPIRE k 100
EXPIREAT k 99999999999
PERSIST k
RENAME k j
RENAMENX k j
COPY k j
DUMP k
RESTORE k 0 x
MOVE k 1
LPUSH k a
RPUSH k a
LPUSHX k a
LPOP k
RPOP k 2
LSET k 0 a
LREM k 0 a
LTRIM k 0 1
LINSERT k BEFORE a b
LRANGE k 0 1
LINDEX k 0
LPOS k a
LMOVE k j LEFT LEFT
RPOPLPUSH k j
BRPOPLPUSH k j 0
BLMOVE k j LEFT LEFT 0
LMPOP 2 k j LEFT
BLMPOP 0 2 k j LEFT
BLPOP k j 0
BRPOP k 0
SADD k a
SREM k a
SPOP k
SRANDMEMBER k
SMOVE k j a
SMEMBERS k
SINTER k j
SINTERCARD 2 k j
SINTERSTORE d k j
SUNION k j
SUNIONSTORE d k j
SDIFF k j
SDIFFSTORE d k j
SSCAN k 0
HSET k a b
HMSET k a b
HSETNX k a b
HDEL k a
HGET k a
HMGET k a
HGETALL k
HKEYS k
HVALS k
HINCRBY k a 1
HINCRBYFLOAT k a 1
HRANDFIELD k
HSCAN k 0
HEXPIRE k 10 FIELDS 1 a
HPEXPIRE k 10 FIELDS 1 a
HEXPIREAT k 99999999999 FIELDS 1 a
HTTL k FIELDS 1 a
HPTTL k FIELDS 1 a
HEXPIRETIME k FIELDS 1 a
HPERSIST k FIELDS 1 a
HGETDEL k FIELDS 1 a
HGETEX k FIELDS 1 a
HGETEX k PERSIST FIELDS 1 a
HSETEX k FIELDS 1 a b
HSETEX k FNX EX 10 FIELDS 1 a b
ZADD k 1 a
ZADD k INCR 1 a
ZINCRBY k 1 a
ZREM k a
ZREMRANGEBYRANK k 0 1
ZREMRANGEBYSCORE k 0 1
ZREMRANGEBYLEX k - +
ZPOPMIN k
ZPOPMAX k
ZMPOP 1 k MIN
BZMPOP 0 1 k MIN
BZPOPMIN k 0
BZPOPMAX k 0
ZSCORE k a
ZMSCORE k a
ZRANK k a
ZREVRANK k a
ZRANGE k 0 1
ZREVRANGE k 0 1
ZRANGEBYSCORE k 0 1
ZRANGEBYLEX k - +
ZREVRANGEBYSCORE k 1 0
ZREVRANGEBYLEX k + -
ZCOUNT k 0 1
ZLEXCOUNT k - +
ZSCAN k 0
ZRANDMEMBER k
ZRANGESTORE d k 0 1
ZUNION 2 k j
ZUNIONSTORE d 2 k j
ZINTER 2 k j
ZINTERSTORE d 2 k j
ZINTERCARD 2 k j
ZDIFF 2 k j
ZDIFFSTORE d 2 k j
XADD k * a b
XTRIM k MAXLEN 1
XDEL k 1-1
XACK k g 1-1
XGROUP CREATE k g 0
XGROUP CREATECONSUMER k g c
XGROUP DELCONSUMER k g c
XGROUP DESTROY k g
XGROUP SETID k g 0
XCLAIM k g c 0 1-1
XAUTOCLAIM k g c 0 0
XPENDING k g
XINFO STREAM k
XINFO GROUPS k
XINFO CONSUMERS k g
XREAD STREAMS k j 0 0
XREADGROUP GROUP g c STREAMS k >
XSETID k 1-1
XDELEX k IDS 1 1-1
XACKDEL k g IDS 1 1-1
XRANGE k - +
XREVRANGE k + -
GEOADD k 1 1 a
GEOPOS k a
GEODIST k a b
GEOHASH k a
GEOSEARCH k FROMLONLAT 1 1 BYRADIUS 1 m
GEOSEARCHSTORE d k FROMLONLAT 1 1 BYRADIUS 1 m
GEORADIUS k 1 1 1 m
GEORADIUS k 1 1 1 m STORE d
GEORADIUS k 1 1 1 m STOREDIST d
GEORADIUS k 1 1 1 m STORE d STOREDIST e
GEORADIUSBYMEMBER k a 1 m STORE d
GEORADIUS_RO k 1 1 1 m
GEORADIUSBYMEMBER_RO k a 1 m
PFADD k a
PFCOUNT k
PFCOUNT k j
PFMERGE d k j
PFMERGE d
PFDEBUG ENCODING k
BITFIELD k GET u8 0
BITFIELD k SET u8 0 1
BITFIELD k INCRBY u8 0 1
BITFIELD k GET u8 0 SET u8 0 1
BITFIELD k OVERFLOW WRAP GET u8 0
BITFIELD k
BITFIELD_RO k GET u8 0
BITOP NOT d k
BITOP AND d k j
BITCOUNT k
BITPOS k 1
SORT k
SORT k STORE d
SORT k ALPHA STORE d
SORT k BY x* STORE d
SORT k LIMIT 0 1 ASC STORE d
SORT k STORE d STORE e
SORT k BY STORE STORE d
SORT k GET STORE STORE d
SORT_RO k
SORT_RO k BY x* GET y*
DIGEST k
WATCH k j
LCS k j
EVAL return 2 k j
EVALSHA 0000000000000000000000000000000000000000 1 k
EVAL_RO return 1 k
EVALSHA_RO 0000000000000000000000000000000000000000 1 k
FCALL nof 1 k
FCALL_RO nof 1 k
MIGRATE 127.0.0.1 1 k 0 10
MIGRATE 127.0.0.1 1 k 0 10 COPY
MIGRATE 127.0.0.1 1 k 0 10 COPY REPLACE
DEBUG OBJECT k
SWAPDB 0 1
KEYS k
SCAN 0
RANDOMKEY
DBSIZE
FLUSHALL
PUBLISH c m
SPUBLISH c m""".split('\n')]
CASES.append(['MIGRATE','127.0.0.1','1','','0','10','KEYS','k','j'])
CASES.append(['MIGRATE','127.0.0.1','1','','0','10','COPY','KEYS','k','j'])
CASES.append(['XGROUP','CREATE','k','g','$','MKSTREAM'])


# Command lines the key finding treats specially.
VARIANTS = [
    l.split(" ")
    for l in """SET k v IFNE x
SET k v IFDEQ 0123456789abcdef
SET k v IFDNE 0123456789abcdef
SET k v XX
SET k v get
SET k v IFEQ
SET k v EX
SET k v BOGUS
SET k v EX GET
SET k GET
DELEX k IFNE v
DELEX k IFDEQ 0123456789abcdef
DELEX k bogus v
DELEX k IFEQ
BITFIELD k GET
BITFIELD k GET u8
BITFIELD k FOO
BITFIELD k GET u8 0 INCRBY u8 0 1
BITFIELD k OVERFLOW
BITFIELD k GET u8 0 GET u8 8
SORT k STORE k
SORT k STORE
SORT k LIMIT STORE d
SORT k BY
SORT k STORE d BY x GET y
GEORADIUS k 1 1 1 m STORE
GEORADIUS k 1 1 1 m STOREDIST d STORE e
XREAD COUNT 1 STREAMS a b c 0 0 0
XREAD STREAMS a 0 b
MIGRATE h p k 0 1 KEYS a
MIGRATE h p "" 0 1 AUTH x KEYS a b
ZUNIONSTORE d 0 a
ZUNIONSTORE d x a
EVAL s 0 a
EVAL s 3 a b
LMPOP 3 a b LEFT
PFMERGE d a b c
BITOP DIFF d a b
XGROUP HELP
OBJECT HELP
MEMORY HELP
PING
SPUBLISH c m
SORT_RO k STORE d""".split("\n")
]
VARIANTS = [["" if a == '""' else a for a in v] for v in VARIANTS]

s.scene("keys_and_flags")
for case in CASES + VARIANTS:
    t("COMMAND", "GETKEYSANDFLAGS", *case)

s.scene("read_and_write_rules")
t("ACL", "SETUSER", "w", "on", "nopass", "%W~*", "&*", "+@all")
t("ACL", "SETUSER", "r", "on", "nopass", "%R~*", "&*", "+@all")
for user in ("w", "r"):
    for case in CASES:
        t("ACL", "DRYRUN", user, *case)
# The same rules on commands that run.
t("RPUSH", "l", "3", "1", "2")
t("PFADD", "h", "a")
t("SET", "n", "1")
t("AUTH", "r", "x", on="r")
for command in (
    ["GET", "n"], ["SORT", "l"], ["SORT", "l", "STORE", "m"], ["PFCOUNT", "h"],
    ["BITFIELD", "n", "GET", "u8", "0"], ["BITFIELD", "n", "SET", "u8", "0", "1"],
    ["APPEND", "n", "x"], ["SET", "n", "2"], ["DEL", "n"], ["EXISTS", "n"], ["LPOP", "l"],
):
    t(*command, on="r")
t("AUTH", "w", "x", on="w")
for command in (
    ["SET", "n", "2"], ["SET", "n", "3", "GET"], ["GET", "n"], ["INCR", "n"], ["APPEND", "n", "x"],
    ["SORT", "l"], ["PFCOUNT", "h"], ["LPUSH", "l", "4"], ["RENAME", "n", "o"],
):
    t(*command, on="w")
t("ACL", "DELUSER", "w", "r")

USERS = {
    "mix": ["%R~r*", "%W~w*", "%RW~b*", "&*", "+@all"],
    "sel": ["~a", "+@all", "(~j +@all)", "(%R~d +@all)", "(&c* +@all ~k)"],
    "sel2": ["%W~d", "+@all", "(%R~k +@all)", "(%R~j %W~e +@all)"],
    "merge": ["%R~k", "%W~k", "%R~j*", "%W~j", "+@all", "&c"],
}
KEYS_OF = ["r1", "w1", "b1", "a", "d", "j", "k", "e", "x"]
s.scene("selectors")
for user, rules in USERS.items():
    t("ACL", "SETUSER", user, "reset", "on", "nopass", *rules)
    t("ACL", "GETUSER", user)
t("ACL", "LIST")
rng = random.Random(28)
for case in CASES:
    for user in USERS:
        drawn = [case[0]] + [rng.choice(KEYS_OF) if a in ("k", "j", "d", "e") else a for a in case[1:]]
        t("ACL", "DRYRUN", user, *drawn)
t("ACL", "DELUSER", *USERS)

s.scene("patterns")
for rules in (
    ["~k", "~*"], ["&c", "&*"], ["%R~a", "%W~a"], ["~*", "%X~a"], ["~*", "%R~a"], ["~*", "a"],
    ["~*", "~*"], ["allkeys", "~*"], ["%RW~*", "~x"], ["%RW~*", "%R~a"], ["%R~*", "~a"],
    ["~a", "%R~*"], ["%R~*", "%W~*"], ["%R~*", "%W~*", "~x"], ["~a", "%R~a"], ["%R~a", "~a"],
    ["%R~a", "%R~a"], ["allkeys", "resetkeys", "~a"], ["~*", "~a"], ["~*", "%W~*"], ["&*", "&a"],
    ["&*", "&*"], ["allchannels", "&a"], ["&a", "allchannels"], ["&a", "&a"],
    ["&*", "resetchannels", "&a"], ["~a", "allkeys"], ["~*", "%~a"], ["~*", "%"], ["%R~a b"],
    ["~*", "(~a +get)"], ["(~* %R~a +get)"], ["(%R~a %W~a +get)"], ["(~k ~* +get)"],
    ["(&c &* +get)"], ["%W~a", "~b", "%R~a"], ["%R~a", "%W~b"], ["~a", "~b", "~a"],
    ["~*", "resetkeys"], ["%R~*", "%R~x"], ["%RW~a"], ["%WR~a"], ["%WRW~a"], ["%RR~a"], ["%R~"],
    ["~"], ["&"],
):
    t("ACL", "DELUSER", "p")
    t("ACL", "SETUSER", "p", "reset", *rules)
    t("ACL", "GETUSER", "p")
t("ACL", "DELUSER", "p")

s.scene("script_cache")
source = "return redis.call('incr',KEYS[1])"
sha = hashlib.sha1(source.encode()).hexdigest()
t("SCRIPT", "LOAD", source)
t("EVALSHA", sha, "1", "cnt", on="b")
t("SCRIPT", "EXISTS", sha, on="b")
t("SCRIPT", "FLUSH")
t("EVALSHA", sha, "1", "cnt", on="b")
t("SCRIPT", "EXISTS", sha, on="b")
t("EVAL", "return 7", "0")
t("EVALSHA", hashlib.sha1(b"return 7").hexdigest(), "0", on="b")
t("SCRIPT", "FLUSH")
# The digest of a script nobody sent to this server.
recorded = "e0e1f9fabfc9d4800c877a703b823ac0578ff8db"
t("SCRIPT", "EXISTS", recorded)
t("EVALSHA", recorded, "0")

s.scene("refused_auth")
t("AUTH", "x")
t("ACL", "WHOAMI")
t("ACL", "SETUSER", "u", "reset", "on", "nopass", "~*", "+auth", "+acl|whoami")
t("AUTH", "u", "x", on="b")
t("AUTH", "x", on="b")
t("ACL", "WHOAMI", on="b")
t("FLUSHALL", on="b")
t("ACL", "DELUSER", "u")


s.scene("login_without_a_password")
t("SET", "a", "1")
t("AUTH", "default", "x")
t("ACL", "WHOAMI")
t("GET", "a")


def crc64(data):
    """The CRC-64 of a payload's footer."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x95AC9329AC4BC9B5 if crc & 1 else crc >> 1
    return crc


def sealed(body, version):
    body = body + struct.pack("<H", version)
    return body + struct.pack("<Q", crc64(body))


def entry(code):
    n = len(code)
    length = bytes([n]) if n < 64 else bytes([0x40 | (n >> 8), n & 255])
    return b"\xf5" + length + code


BODY = "\nredis.register_function('f1', function(keys, args) return 1 end)"
s.scene("shebang_lines")
for head in (
    "#!foo", "#!foo name=x", "#!foo name=bad-name", "#!foo name=x bad", "#!lua name=x bad more",
    "#!lua bad name=x", "#!lua name=\"quoted\"", "#!lua name=\"q u\"", "#!lua name=\"unbal",
    "#! lua name=x", "#!", "#!lua", "#!lua name=ab\x00c", "#!lu name=x", "#!lua name=x name=",
    "#!lua name= name=y", "#!lua name=",
):
    t("FUNCTION", "LOAD", "REPLACE", head + BODY)
for code in ("#!lua name=noeol", "", "#", "return 1"):
    t("FUNCTION", "LOAD", code)
for head in ("#!lua NAME=up", "#!LUA name=up2", "#!lua   name=up3   ", "#!lua\tname=up4", "#!lua name='sq'"):
    t("FUNCTION", "FLUSH")
    t("FUNCTION", "LOAD", head + BODY)

s.scene("function_restore")
lib = b"#!lua name=mylib\nredis.register_function('f1',function() return 1 end)"
other = (
    b"#!lua name=other\nredis.register_function('f2',function() return 2 end)\n"
    b"redis.register_function('f1',function() return 3 end)"
)
t("FUNCTION", "LOAD", lib.decode())
dumped = t("FUNCTION", "DUMP")
# The footer's version is the server's own, read off its dump.
admin = Conn()
payload = admin.cmd("FUNCTION", "DUMP")
payload = payload[payload.index(b"\r\n") + 2:-2]
version = payload[-10] | payload[-9] << 8
admin.s.close()
mine = sealed(entry(lib), version)
t("FUNCTION", "RESTORE", mine)
t("FUNCTION", "RESTORE", mine, "APPEND")
t("FUNCTION", "RESTORE", mine, "replace")
t("FUNCTION", "RESTORE", mine, "FLUSH")
t("FCALL", "f1", "0")
t("FUNCTION", "RESTORE", sealed(entry(other), version))
t("FUNCTION", "RESTORE", sealed(entry(other), version), "REPLACE")
t("SET", "k", "v")
admin = Conn()
k = admin.cmd("DUMP", "k")
k = k[k.index(b"\r\n") + 2:-2]
admin.s.close()
t("FUNCTION", "RESTORE", k)
t("FUNCTION", "RESTORE", k, "FLUSH")
t("FUNCTION", "RESTORE", "")
t("FUNCTION", "RESTORE", mine[:-1] + bytes([mine[-1] ^ 1]))
t("FUNCTION", "RESTORE", sealed(entry(lib), version + 1))
t("FUNCTION", "RESTORE", sealed(b"", version))
t("FUNCTION", "LIST")
t("FUNCTION", "RESTORE", sealed(b"", version), "FLUSH")
t("FUNCTION", "LIST")
for body in (
    entry(b"#!lua name=bad\nsyntax error here"),
    entry(b"#!lua name=nr\nlocal x=1"),
    entry(lib) + entry(lib),
    entry(lib) + entry(other),
    entry(b"return 1"),
    b"\xf5\x40",
    b"\xf6\x01a",
    b"\xf6",
    entry(lib) + b"x",
):
    t("FUNCTION", "RESTORE", sealed(body, version))
t("FUNCTION", "RESTORE", sealed(entry(lib) + entry(lib), version), "REPLACE")
t("FUNCTION", "LIST")
t("FUNCTION", "RESTORE", mine, "BOGUS")
t("FUNCTION", "RESTORE", mine, "APPEND", "x")

s.scene("refusals")
t("SET", "k", "v")
for command in ("EXPIRE", "PEXPIRE", "EXPIREAT", "PEXPIREAT"):
    t(command, "k", "10", "foo")
    t(command, "k", "abc", "foo")
    t(command, "k", "10", "NX", "XX", "foo")
    t(command, "k", "10", "NX", "XX")
    t(command, "k", "abc")
t("ZADD", "z", "1", "a")
for command in ("ZRANK", "ZREVRANK"):
    t(command, "z", "a", "WITHSCORE")
    t(command, "z", "a", "WITHSCORE", "x")
    t(command, "z", "a", "x")
    t(command, "z", "a", "x", "y")
    t(command, "k", "k", "k", "k")
t("ZSCAN", "k", "0", "foo")
t("ZSCAN", "nokey", "0", "foo")
t("ZSCAN", "z", "0", "foo")
t("ZSCAN", "k", "x")
t("ZSCAN", "nokey", "0")
t("HOTKEYS", "GET")
t("HOTKEYS", "STOP")
t("HOTKEYS", "RESET")
# Argument counts: a subcommand is looked up before they are counted.
t("BACKUP", "k", "1")
t("BACKUP", "STATUS", "x")
t("BACKUP")
t("CONFIG", "GET")
t("ACL", "CAT", "k", "1")
t("CLIENT", "UNBLOCK", "1", "TIMEOUT", "x")
t("ZRANDMEMBER", "z", "a", "b", "c")
t("ZRANDMEMBER", "z", "1", "b", "c")

s.scene("lua_refusals")
for script in (
    "redis.set_repl(99)", "redis.set_repl()", "redis.set_repl('a')", "redis.set_repl(1,2)",
    "redis.set_repl(3)", "redis.set_repl(0)", "redis.set_repl(1.5)", "redis.set_repl(-1)",
    "redis.set_repl(4)",
    "return ('%s'):format(true)", "return ('%d'):format('x')", "return ('abc'):sub('x')",
    "return ('abc'):rep({})", "local s='abc' return s:byte('q')", "return ('x'):len(1)",
    "local t={} t.f=string.rep return t:f(2)", "return ('abc'):find({})",
    "return ('abc'):gsub('a', 1, {})", "return ('a'):upper()",
    "local g=string.rep return g({})", "return string.rep({})", "local t={x=string.rep} return t.x({})",
    "local t={x=string.rep} return t['x']({})", "return math.abs('a')", "local f = math.abs return f('a')",
    "local s='x' return s:find('a', {})", "return table.concat()", "return tostring()",
    "local ok,e = pcall(string.format, '%d', 'x') return e",
    "return string.find('a','[')", "return string.match('a','%')", "return string.gsub('a','(','x')",
    "return string.find('a','[a')", "return string.match('a','(')", "return string.find('a',')')",
    "return string.find('a','%1')", "return string.match('a','%b')", "return string.find('a','%f')",
    "return string.gsub('a','a','%2')", "return string.gsub('a','(a)','%2')",
    "return string.gsub('a','a','%x')", "return string.find('a','(()')", "return string.match('a','.)')",
    "return string.match('a', string.rep('(',33))", "return ({string.match('a','a','x')})",
    "return string.format('%+d',1)", "return string.format('% d',1)", "return string.format('%#x',255)",
    "return string.format('%-5d|',3)", "return string.format('%05d',3)", "return string.format('%+.3f',1.5)",
    "return string.format('%10.4s|','abcdefg')", "return string.format('%+d %+d % d % d', -3, 0, -2, 0)",
    "return string.format('%#o %#o %#X %#x', 8, 0, 255, 0)",
    "return string.format('%#010x|%-#10x|%+010.2f|% 05d', 255, 255, -1.5, 3)",
    "return string.format('%+s %+x', 'a', 5)", "return string.format('%#.0f %#.0e', 2, 2)",
    "return string.format('%------d',1)",
    "local t={} table.insert(t,1,2,3) return 1", "local t={} table.insert(t) return 1",
    "local t={} table.insert(t,'x',1) return 1",
    "return select()", "return select('x')", "return select(0)", "return select(-1)", "return select(10, 1)",
    "local function f(n) if n == 0 then return 0 end return 1 + f(n - 1) end return f(100)",
):
    t("EVAL", script, "0")

s.scene("lua_walk")
for name in ("_G", "redis", "os", "string", "table", "math", "cjson", "cmsgpack", "struct", "bit"):
    t("EVAL", "local out={} for k,v in pairs(%s) do out[#out+1]=tostring(k)..':'..type(v) end return out" % name, "0")
for script in (
    "local t={} for k in pairs(_G) do t[#t+1]=k end return t", "return next(_G)",
    "local n=0 for k,v in next,redis do n=n+1 end return n", "local k=next(_G,'table') return k",
    "local m={} table.foreach(os,function(k,v) m[#m+1]=k end) return m",
    "return table.maxn(math)",
    "local r={} for k,v in pairs(redis) do if type(v)=='number' then r[#r+1]=k..'='..v end end return r",
    "for k,v in pairs(cjson) do if k=='null' then return type(v) end end",
):
    t("EVAL", script, "0")
t("EVAL", "local t={} for k in pairs(_G) do t[#t+1]=k end return t", "2", "a", "b", "x")

s.scene("xsetid")
for i in range(1, 5):
    t("XADD", "x", "%d-%d" % (i, i), "f", "v")
t("XGROUP", "CREATE", "x", "g", "0")
t("XREADGROUP", "GROUP", "g", "c", "COUNT", "4", "STREAMS", "x", ">")
t("XDEL", "x", "2-2")
t("XINFO", "GROUPS", "x")
for last, added in (("4-4", "3"), ("4-4", "10"), ("9-9", "3")):
    t("XSETID", "x", last, "ENTRIESADDED", added)
    t("XINFO", "GROUPS", "x")
t("XADD", "x", "10-1", "f", "v")
t("XINFO", "GROUPS", "x")
t("XREADGROUP", "GROUP", "g", "c", "STREAMS", "x", ">")
t("XINFO", "GROUPS", "x")
for i in range(1, 7):
    t("XADD", "y", "%d-%d" % (i, i), "f", "v")
t("XGROUP", "CREATE", "y", "g", "0")
t("XREADGROUP", "GROUP", "g", "c", "COUNT", "5", "STREAMS", "y", ">")
t("XTRIM", "y", "MAXLEN", "2")
t("XSETID", "y", "6-6", "ENTRIESADDED", "2")
t("XINFO", "GROUPS", "y")
t("XADD", "y", "7-7", "f", "v")
t("XINFO", "GROUPS", "y")

for name, op in (
    ("flushall", ["FLUSHALL"]), ("flushdb", ["FLUSHDB"]), ("del", ["DEL", "s"]),
    ("set", ["SET", "s", "x"]), ("destroy", ["XGROUP", "DESTROY", "s", "g"]),
    ("expire", ["EXPIRE", "s", "0"]), ("rename", ["RENAME", "s", "u"]), ("swapdb", ["SWAPDB", "0", "1"]),
):
    s.scene("group_reader_after_" + name)
    t("XADD", "s", "1-1", "f", "v")
    t("XGROUP", "CREATE", "s", "g", "$")
    s.send("XREADGROUP", "GROUP", "g", "c", "BLOCK", "30000", "STREAMS", "s", ">")
    t(*op)
    s.read()

for name, command, push, change, count in (
    ("keys", ["BLPOP", "k", "0"], ["RPUSH", "k", "x"], ["resetkeys"], ["LLEN", "k"]),
    ("command", ["BLPOP", "k", "0"], ["RPUSH", "k", "x"], ["-blpop"], ["LLEN", "k"]),
    ("one_of_two", ["BLPOP", "j", "k", "0"], ["RPUSH", "k", "x"], ["resetkeys", "~j"], ["LLEN", "k"]),
    ("other_of_two", ["BLPOP", "j", "k", "0"], ["RPUSH", "j", "x"], ["resetkeys", "~j"], ["LLEN", "j"]),
    ("sorted", ["BZPOPMIN", "z", "0"], ["ZADD", "z", "1", "m"], ["resetkeys"], ["ZCARD", "z"]),
    ("move_from", ["BLMOVE", "k", "d", "LEFT", "RIGHT", "0"], ["RPUSH", "k", "x"], ["resetkeys", "~k"], ["LLEN", "k"]),
    ("move_to", ["BLMOVE", "k", "d", "LEFT", "RIGHT", "0"], ["RPUSH", "k", "x"], ["resetkeys", "~d"], ["LLEN", "k"]),
    ("group", ["XREADGROUP", "GROUP", "g", "c", "BLOCK", "0", "STREAMS", "s", ">"], ["XADD", "s", "5-5", "f", "v"], ["resetkeys"], ["XPENDING", "s", "g"]),
    ("stream", ["XREAD", "BLOCK", "0", "STREAMS", "s", "$"], ["XADD", "s", "6-6", "f", "v"], ["resetkeys"], ["XLEN", "s"]),
    ("disabled", ["BLPOP", "k", "0"], ["RPUSH", "k", "x"], ["off"], ["LLEN", "k"]),
):
    s.scene("blocked_then_" + name)
    t("XADD", "s", "1-1", "f", "v")
    t("XGROUP", "CREATE", "s", "g", "$")
    t("ACL", "SETUSER", "u1", "reset", "on", "nopass", "+@all", "~*", "&*")
    t("AUTH", "u1", "x", on="u")
    s.send(*command, on="u")
    t("ACL", "SETUSER", "u1", *change)
    t(*push)
    s.read(on="u")
    t(*count)
    t("ACL", "LOG", "1")
    t("ACL", "LOG", "RESET")
    t("ACL", "DELUSER", "u1")

s.save(os.path.join(OUT, "other.json"))
