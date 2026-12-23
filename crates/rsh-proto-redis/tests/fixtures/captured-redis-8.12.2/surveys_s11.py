#!/usr/bin/env python3
"""S11 survey of the Redis 8.12.2 image started without its modules (`--entrypoint
redis-server --user redis`, so that the entrypoint's `--loadmodule` flags are not added),
seeded as lab/refs/redis-8.12.2 seeds it. Two parts:

  identity  what the server says of itself: COMMAND, COMMAND DOCS, COMMAND LIST, MODULE
            LIST, HELLO, INFO, CONFIG GET *, the ACL categories, and module commands
  forms     the answers to core commands the engine does not implement: scanners' and
            attackers' forms (no argument, wrong arity, missing keys, HELP), and the simple
            forms it does implement

Usage: surveys_s11.py PORT OUTDIR identity|forms [...]. Replies are kept escaped."""
import json
import socket
import sys
import time

PORT = int(sys.argv[1])
OUT = sys.argv[2]


def enc(args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        if isinstance(a, str):
            a = a.encode()
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


def esc(b):
    return "".join(
        chr(c) if 32 <= c < 127 and c != 92
        else {13: "\\r", 10: "\\n", 9: "\\t", 92: "\\\\"}.get(c, "\\x%02x" % c)
        for c in b
    )


def reply_len(b, i=0):
    """End offset of the RESP value at i, or None if incomplete."""
    if i >= len(b):
        return None
    j = b.find(b"\r\n", i)
    if j < 0:
        return None
    t, line = b[i:i + 1], b[i + 1:j]
    if t in b"+-:,#(_":
        return j + 2
    if t in b"$=!":
        n = int(line)
        if n < 0:
            return j + 2
        e = j + 2 + n + 2
        return e if e <= len(b) else None
    n = int(line)
    if n < 0:
        return j + 2
    if t in b"%|":
        n *= 2
    k = j + 2
    for _ in range(n):
        k = reply_len(b, k)
        if k is None:
            return None
    return k


class Conn:
    def __init__(self, proto=2):
        self.s = socket.create_connection(("127.0.0.1", PORT))
        self.buf = b""
        if proto == 3:
            self.cmd("HELLO", "3")

    def read(self, timeout=10.0):
        end = time.time() + timeout
        while True:
            n = reply_len(self.buf)
            if n is not None:
                r, self.buf = self.buf[:n], self.buf[n:]
                return r
            left = end - time.time()
            if left <= 0:
                return b"<timeout>"
            self.s.settimeout(left)
            try:
                d = self.s.recv(1 << 20)
            except socket.timeout:
                return b"<timeout>"
            if not d:
                return b"<closed>"
            self.buf += d

    def cmd(self, *a):
        self.s.sendall(enc(a))
        return self.read()


def save(name, items):
    with open(f"{OUT}/{name}.json", "w") as f:
        json.dump({name: items}, f, indent=0)
        f.write("\n")


def run(conn, commands):
    out = []
    for args in commands:
        out.append([args, esc(conn.cmd(*args))])
    return out


MODULE_COMMANDS = [
    ["FT.SEARCH", "idx", "hello"],
    ["FT._LIST"],
    ["FT.CREATE", "idx", "SCHEMA", "t", "TEXT"],
    ["JSON.GET", "doc", "$"],
    ["JSON.SET", "doc", "$", "{\"a\":1}"],
    ["BF.ADD", "bf", "a"],
    ["BF.RESERVE", "bf2", "0.01", "100"],
    ["CF.ADD", "cf", "a"],
    ["CMS.INITBYDIM", "c", "10", "10"],
    ["TOPK.RESERVE", "t", "5"],
    ["TDIGEST.CREATE", "td"],
    ["TS.CREATE", "ts"],
    ["TS.ADD", "ts", "*", "1"],
]


def identity():
    c3 = Conn(3)
    for name, args in [
        ("command", ["COMMAND"]),
        ("command_docs", ["COMMAND", "DOCS"]),
        ("command_list", ["COMMAND", "LIST"]),
    ]:
        with open(f"{OUT}/{name}.resp", "wb") as f:
            f.write(c3.cmd(*args))
    c2 = Conn()
    items = run(c2, [
        ["COMMAND", "COUNT"],
        ["MODULE", "LIST"],
        ["INFO"],
        ["INFO", "modules"],
        ["INFO", "all"],
        ["INFO", "everything"],
        ["INFO", "default"],
        ["CONFIG", "GET", "*"],
        ["ACL", "CAT"],
        ["ACL", "LIST"],
        ["ACL", "GETUSER", "default"],
        ["COMMAND", "INFO", "ft.search", "json.get", "vadd"],
    ] + MODULE_COMMANDS)
    cats = c2.cmd("ACL", "CAT")
    names = [p for p in cats.split(b"\r\n")[1:] if p and not p.startswith(b"$")]
    for n in names:
        items.append([["ACL", "CAT", n.decode()], esc(c2.cmd("ACL", "CAT", n))])
    for p in (2, 3):
        c = Conn()
        items.append([["HELLO", str(p)], esc(c.cmd("HELLO", str(p)))])
    save("identity", items)


# Keys called n:* do not exist; the seeded ones are those of lab/refs/redis-8.12.2.
FORMS = {
    "admin": [
        ["WAIT", "0", "10"], ["WAIT", "1", "1"], ["WAIT", "-1", "1"], ["WAIT", "a", "1"],
        ["WAIT", "1", "-1"], ["WAIT", "1", "a"],
        ["WAITAOF", "0", "0", "0"], ["WAITAOF", "1", "0", "1"], ["WAITAOF", "2", "0", "0"],
        ["WAITAOF", "0", "-1", "0"], ["WAITAOF", "0", "a", "0"], ["WAITAOF", "a", "0", "0"],
        ["WAITAOF", "0", "0", "-1"],
        ["FAILOVER"], ["FAILOVER", "ABORT"], ["FAILOVER", "TO", "1.2.3.4", "1"],
        ["FAILOVER", "TIMEOUT", "0"], ["FAILOVER", "FORCE"], ["FAILOVER", "bogus"],
        ["ASKING"], ["READONLY"], ["READWRITE"], ["CLUSTER", "INFO"], ["CLUSTER", "NODES"],
        ["CLUSTER", "SLOTS"], ["CLUSTER", "HELP"], ["CLUSTER", "KEYSLOT", "a"],
        ["SLOWLOG", "LEN"], ["SLOWLOG", "GET"], ["SLOWLOG", "GET", "-1"],
        ["SLOWLOG", "GET", "0"], ["SLOWLOG", "GET", "10"], ["SLOWLOG", "GET", "-2"],
        ["SLOWLOG", "GET", "abc"], ["SLOWLOG", "RESET"], ["SLOWLOG", "HELP"],
        ["LATENCY", "LATEST"], ["LATENCY", "RESET"], ["LATENCY", "RESET", "a"],
        ["LATENCY", "GRAPH", "a"], ["LATENCY", "HISTORY", "a"], ["LATENCY", "DOCTOR"],
        ["LATENCY", "HISTOGRAM", "nosuch"], ["LATENCY", "HELP"],
        ["MEMORY", "PURGE"], ["MEMORY", "HELP"], ["MEMORY", "DOCTOR"],
        ["LOLWUT"], ["LOLWUT", "VERSION", "x"], ["LOLWUT", "VERSION", "5", "1", "1", "1"],
        ["PUBSUB", "CHANNELS"], ["PUBSUB", "CHANNELS", "x*"], ["PUBSUB", "NUMSUB"],
        ["PUBSUB", "NUMSUB", "a", "b"], ["PUBSUB", "NUMPAT"], ["PUBSUB", "SHARDCHANNELS"],
        ["PUBSUB", "SHARDNUMSUB", "a"], ["PUBSUB", "HELP"],
        ["CLIENT", "PAUSE", "0"], ["CLIENT", "PAUSE", "abc"],
        ["CLIENT", "PAUSE", "1", "FOO"], ["CLIENT", "PAUSE", "-1"], ["CLIENT", "UNPAUSE"],
        ["CLIENT", "NO-TOUCH", "off"], ["CLIENT", "NO-TOUCH", "x"],
        ["CLIENT", "NO-EVICT", "on"], ["CLIENT", "NO-EVICT", "x"],
        ["CLIENT", "UNBLOCK", "99999"], ["CLIENT", "UNBLOCK", "abc"],
        ["CLIENT", "UNBLOCK", "1", "FOO"],
        ["CLIENT", "CACHING", "yes"], ["CLIENT", "CACHING", "x"],
        ["CLIENT", "TRACKINGINFO"],
        ["CLIENT", "TRACKING", "ON", "REDIRECT", "99999"],
        ["CLIENT", "TRACKING", "ON", "PREFIX", "x"],
        ["CLIENT", "TRACKING", "ON", "OPTIN", "OPTOUT"],
        ["CLIENT", "TRACKING", "ON", "BOGUS"], ["CLIENT", "TRACKING", "maybe"],
        ["CLIENT", "TRACKING", "OFF"], ["CLIENT", "GETREDIR"], ["CLIENT", "HELP"],
        ["CLIENT", "KILL", "ID", "abc"], ["CLIENT", "KILL", "ID", "0"],
        ["CLIENT", "KILL", "ID", "999999"], ["CLIENT", "KILL", "TYPE", "foo"],
        ["CLIENT", "KILL", "USER", "nosuch"], ["CLIENT", "KILL", "USER", "default", "SKIPME", "yes"],
        ["CLIENT", "KILL", "ADDR", "1.2.3.4:1"], ["CLIENT", "KILL", "LADDR", "1.2.3.4:1"],
        ["CLIENT", "KILL", "1.2.3.4:1"], ["CLIENT", "KILL", "SKIPME", "maybe"],
        ["CLIENT", "KILL", "MAXAGE", "x"], ["CLIENT", "KILL", "BOGUS", "1"],
        ["CLIENT", "KILL", "ID"], ["CLIENT", "KILL", "TYPE", "master"],
        ["CLIENT", "KILL", "TYPE", "pubsub"],
        ["CLIENT", "LIST", "TYPE", "foo"], ["CLIENT", "LIST", "ID", "abc"],
        ["CLIENT", "LIST", "ID"], ["CLIENT", "LIST", "ID", "999999"],
        ["CLIENT", "LIST", "TYPE", "master"], ["CLIENT", "LIST", "TYPE", "replica"],
        ["CLIENT", "LIST", "TYPE", "pubsub"], ["CLIENT", "LIST", "BOGUS"],
        ["CLIENT", "SETINFO", "lib-name", "a b"], ["CLIENT", "SETINFO", "lib-ver", "a\nb"],
        ["CLIENT", "SETINFO", "bogus", "x"],
        ["ACL", "HELP"], ["ACL", "CAT", "foo"], ["ACL", "GENPASS", "0"],
        ["ACL", "GENPASS", "5000"], ["ACL", "GENPASS", "x"], ["ACL", "GENPASS", "5", "6"],
        ["ACL", "DRYRUN", "default", "nosuch"], ["ACL", "DRYRUN", "nosuch", "get", "x"],
        ["ACL", "DRYRUN", "default", "get"], ["ACL", "DRYRUN", "default", "get", "x"],
        ["ACL", "LOAD"], ["ACL", "SAVE"],
        ["COMMAND", "HELP"], ["COMMAND", "GETKEYS", "SET", "a", "b"],
        ["COMMAND", "GETKEYS", "PING"], ["COMMAND", "GETKEYS", "nosuch", "a"],
        ["COMMAND", "GETKEYS", "GET"],
        ["COMMAND", "GETKEYS", "EVAL", "return 1", "2", "a", "b", "c"],
        ["COMMAND", "GETKEYSANDFLAGS", "SET", "a", "b"],
        ["COMMAND", "GETKEYSANDFLAGS", "MSET", "a", "b", "c", "d"],
        ["COMMAND", "LIST", "FILTERBY", "FOO", "x"],
        ["CONFIG", "HELP"], ["SCRIPT", "HELP"], ["SCRIPT", "KILL"],
        ["SCRIPT", "DEBUG", "NO"], ["SCRIPT", "DEBUG", "x"], ["SCRIPT", "FLUSH", "FOO"],
        ["SCRIPT", "LOAD", "return ("], ["SCRIPT", "EXISTS"],
        ["MODULE", "HELP"], ["OBJECT", "HELP"], ["XINFO", "HELP"], ["XGROUP", "HELP"],
        ["FUNCTION", "HELP"], ["PFDEBUG", "ENCODING", "n:p"],
        ["REPLCONF"], ["REPLCONF", "foo", "bar"], ["REPLCONF", "ip-address", "1.2.3.4"],
        ["REPLCONF", "listening-port", "x"],
    ],
    "config_values": [
        ["CONFIG", "SET", "rdbcompression", "maybe"],
        ["CONFIG", "SET", "save", "x"], ["CONFIG", "SET", "save", "1"],
        ["CONFIG", "SET", "loglevel", "xyz"],
        ["CONFIG", "SET", "timeout", "5000000000"], ["CONFIG", "SET", "timeout", "-1"],
        ["CONFIG", "SET", "timeout", "x"], ["CONFIG", "SET", "maxmemory", "x"],
        ["CONFIG", "SET", "maxmemory-policy", "x"],
        ["CONFIG", "SET", "appendonly", "maybe"],
        ["CONFIG", "SET", "slave-read-only", "x"],
        ["CONFIG", "SET", "dir", "/nonexistent/x"],
        ["CONFIG", "SET", "dbfilename", "a/b"],
        ["CONFIG", "SET", "maxclients", "0"],
        ["CONFIG", "SET", "hz", "x"],
        ["CONFIG", "SET", "stop-writes-on-bgsave-error", "1"],
        ["CONFIG", "SET", "rdbchecksum", "x"],
        ["CONFIG", "SET", "notify-keyspace-events", "Q"],
        ["CONFIG", "SET", "maxmemory", "100mb", "maxmemory", "1gb"],
        ["CONFIG", "SET", "nosuchparam", "1"],
        ["CONFIG", "SET", "dir", "/tmp", "nosuchparam", "1"],
        ["CONFIG", "SET", "repl-diskless-sync-delay", "-1"],
        ["CONFIG", "SET", "slaveof", "1.2.3.4 6379"],
        ["SHUTDOWN", "x"],
        ["REPLICAOF", "198.51.100.7", "-1"], ["SLAVEOF", "198.51.100.7", "70000"],
        ["REPLICAOF", "198.51.100.7", "x"], ["REPLICAOF", "no", "one"],
        ["BGSAVE", "X"], ["BGSAVE", "SCHEDULE"],
    ],
    "keys": [
        ["SWAPDB", "0", "1"], ["SWAPDB", "1", "0"], ["SWAPDB", "a", "0"],
        ["SWAPDB", "0", "b"], ["SWAPDB", "0", "99"], ["SWAPDB", "-1", "0"],
        ["MSETNX", "n:a", "1", "n:b", "2"], ["MSETNX", "n:a", "1", "n:c", "2"],
        ["MSETNX", "n:a"], ["MSETNX", "n:x", "1", "n:y"],
        ["MSETEX", "1", "n:m", "1", "EX", "100"], ["MSETEX", "0", "a", "1"],
        ["MSETEX", "2", "a", "1"], ["MSETEX", "x", "a", "1"],
        ["MSETEX", "1", "n:m", "2", "NX"], ["MSETEX", "1", "n:q", "2", "XX"],
        ["MSETEX", "1", "n:m", "2", "BOGUS"],
        ["SET", "n:s", "7"], ["INCRBYFLOAT", "n:s", "1.5"], ["INCRBYFLOAT", "n:s", "-0.5"],
        ["INCRBYFLOAT", "n:s", "nan"], ["INCRBYFLOAT", "n:s", "inf"],
        ["INCRBYFLOAT", "n:s", "abc"], ["INCRBYFLOAT", "config:maintenance", "1"],
        ["INCRBYFLOAT", "n:f", "0.1"], ["INCRBYFLOAT", "n:f", "0.2"], ["INCRBYFLOAT", "n:f", "5e3"],
        ["INCRBYFLOAT", "n:g", "3"], ["INCRBYFLOAT", "n:g", "-3"],
        ["INCRBYFLOAT", "user:1001", "1"],
        ["HINCRBYFLOAT", "n:h", "f", "3.0"], ["HINCRBYFLOAT", "n:h", "f", "1.1"],
        ["HINCRBYFLOAT", "n:h", "z", "abc"], ["HINCRBYFLOAT", "n:h", "z", "nan"],
        ["HINCRBYFLOAT", "user:1001", "name", "1"],
        ["SET", "n:ov", "9223372036854775807"], ["INCR", "n:ov"],
        ["INCRBY", "n:ov", "1"], ["DECRBY", "n:ov", "-9223372036854775808"],
        ["SET", "n:ov2", "-9223372036854775808"], ["DECR", "n:ov2"],
        ["HSET", "n:ho", "a", "9223372036854775807"], ["HINCRBY", "n:ho", "a", "1"],
        ["SET", "n:e", "1", "EX", "9223372036854775807"],
        ["SET", "n:e", "1", "PX", "9223372036854775807"],
        ["SETEX", "n:e", "9223372036854775807", "1"],
        ["PSETEX", "n:e", "9223372036854775807", "1"],
        ["GETEX", "n:ov", "EX", "9223372036854775807"],
        ["EXPIRE", "n:ov", "9223372036854775807"],
        ["PEXPIRE", "n:ov", "9223372036854775807"],
        ["EXPIREAT", "n:ov", "9223372036854775807"],
        ["PEXPIREAT", "n:ov", "9223372036854775807"],
        ["LPOP", "queue:invoices", "-1"], ["RPOP", "queue:invoices", "-1"],
        ["LCS", "n:l1", "n:l2"], ["LCS", "n:l1", "n:l2", "LEN"],
        ["LCS", "n:l1", "n:l2", "IDX"], ["LCS", "a"], ["LCS", "user:1001", "a"],
        ["MSET", "n:l1", "ohmytext", "n:l2", "mynewtext"], ["LCS", "n:l1", "n:l2"],
        ["LCS", "n:l1", "n:l2", "LEN"], ["LCS", "n:l1", "n:l2", "BOGUS"],
        ["LCS", "n:l1", "n:l2", "LEN", "IDX"],
        ["DUMP", "n:nokey"],
        ["RESTORE", "n:r", "0", "abc"], ["RESTORE", "n:r", "-1", "abc"],
        ["RESTORE", "n:r", "x", "abc"],
        ["RESTORE", "n:r", "0",
         "\u0000\u0003abc\u000c\u0000\u00e2\u0017\u0008\u00f9\u0091\u00b5\u00d4\u0000"],
        ["RESTORE", "n:s", "0", "abc"], ["RESTORE", "n:r", "0", "abc", "BOGUS"],
        ["MIGRATE", "1.2.3.4", "6379", "n:nokey", "0", "1000"],
        ["MIGRATE", "1.2.3.4", "6379", "", "0", "1000", "KEYS", "n:a1", "n:b1"],
        ["MIGRATE", "1.2.3.4", "x", "n:nokey", "0", "1000"],
        ["MIGRATE", "1.2.3.4", "6379", "n:nokey", "x", "1000"],
        ["MIGRATE", "1.2.3.4", "6379", "n:nokey", "0", "x"],
        ["MIGRATE", "1.2.3.4", "6379", "k", "0", "1000", "BOGUS"],
        ["MIGRATE", "1.2.3.4", "6379", "k", "0", "1000", "KEYS", "a"],
        ["DELEX", "n:nokey"], ["DELEX", "n:s", "IFEQ", "nope"],
        ["DIGEST", "n:nokey"],
    ],
    "sort_zsets": [
        ["SORT", "n:nokey"], ["SORT", "n:nokey", "ALPHA"], ["SORT_RO", "n:nokey"],
        ["SORT", "n:nokey", "STORE", "n:sd"],
        ["RPUSH", "n:sl", "3", "1", "2", "4"], ["SORT", "n:sl"], ["SORT", "n:sl", "DESC"],
        ["SORT", "n:sl", "LIMIT", "0", "2"], ["SORT", "n:sl", "LIMIT", "1", "-1"],
        ["SORT", "n:sl", "LIMIT", "x", "1"], ["SORT", "n:sl", "ALPHA", "DESC"],
        ["SORT", "n:sl", "STORE", "n:sd"], ["LRANGE", "n:sd", "0", "-1"],
        ["SORT", "n:sl", "BY", "nosort"], ["SORT", "n:sl", "BY", "nosort", "GET", "#"],
        ["SORT", "n:sl", "BOGUS"],
        ["SADD", "n:ss", "a", "1"], ["SORT", "n:ss"], ["SORT", "n:ss", "ALPHA"],
        ["SORT", "user:1001"], ["SORT_RO", "n:sl", "STORE", "x"],
        ["ZADD", "n:z1", "1", "a", "2", "b", "3", "c"],
        ["ZADD", "n:z2", "10", "b", "20", "d"],
        ["ZUNION", "2", "n:z1", "n:z2"], ["ZUNION", "2", "n:z1", "n:z2", "WITHSCORES"],
        ["ZUNION", "2", "n:z1", "n:z2", "WEIGHTS", "2", "3", "AGGREGATE", "MAX", "WITHSCORES"],
        ["ZUNION", "0", "n:z1"], ["ZUNION", "x", "n:z1"], ["ZUNION", "3", "n:z1", "n:z2"],
        ["ZUNION", "1", "n:nokey"], ["ZUNION", "1", "user:1001"],
        ["ZUNION", "1", "n:z1", "WEIGHTS", "nan"], ["ZUNION", "1", "n:z1", "AGGREGATE", "x"],
        ["ZUNION", "1", "n:z1", "WEIGHTS"],
        ["ZINTER", "2", "n:z1", "n:z2", "WITHSCORES"], ["ZDIFF", "2", "n:z1", "n:z2"],
        ["ZDIFF", "2", "n:z1", "n:z2", "WITHSCORES"],
        ["ZDIFF", "2", "n:z1", "n:z2", "WEIGHTS", "1", "1"],
        ["ZUNION", "0"], ["ZINTER", "0", "a"], ["ZDIFF", "0", "a"],
        ["ZINTERCARD", "2", "n:z1", "n:z2"], ["ZINTERCARD", "0", "a"],
        ["ZINTERCARD", "2", "n:z1", "n:z2", "LIMIT", "-1"],
        ["ZINTERCARD", "2", "n:z1", "n:z2", "LIMIT", "x"],
        ["ZUNIONSTORE", "n:zu", "2", "n:z1", "n:z2"], ["ZRANGE", "n:zu", "0", "-1", "WITHSCORES"],
        ["ZINTERSTORE", "n:zi", "2", "n:z1", "n:z2"],
        ["ZDIFFSTORE", "n:zd", "2", "n:z1", "n:z2"],
        ["ZUNIONSTORE", "n:zu", "1", "n:nokey"], ["EXISTS", "n:zu"],
        ["ZUNIONSTORE", "n:zu", "0", "n:z1"],
        ["ZUNIONSTORE", "n:zu", "1", "n:z1", "WITHSCORES"],
        ["ZRANGESTORE", "n:zr", "n:z1", "0", "-1"], ["ZRANGESTORE", "n:zr", "n:nokey", "0", "-1"],
        ["ZRANGESTORE", "n:zr", "n:z1", "0", "-1", "WITHSCORES"],
        ["ZRANGESTORE", "n:zr", "n:z1", "a", "b"],
        ["ZRANDMEMBER", "n:nokey"], ["ZRANDMEMBER", "n:nokey", "2"],
        ["ZRANDMEMBER", "n:z1", "0"], ["ZRANDMEMBER", "n:z1", "x"],
        ["ZRANDMEMBER", "n:z1", "2", "BOGUS"], ["ZRANDMEMBER", "user:1001"],
    ],
    "scripts": [
        ["EVAL", "return 1", "0"], ["EVAL", "return 'a'", "0"], ["EVAL", "return", "0"],
        ["EVAL", "return nil", "0"], ["EVAL", "return true", "0"],
        ["EVAL", "return false", "0"], ["EVAL", "return 3.7", "0"],
        ["EVAL", "return {1,2,{3,'a'}}", "0"], ["EVAL", "return {1,nil,3}", "0"],
        ["EVAL", "return KEYS[1]", "1", "a"], ["EVAL", "return ARGV[1]", "0", "b"],
        ["EVAL", "return ARGV[2]", "0", "b"], ["EVAL", "return KEYS", "2", "a", "b"],
        ["EVAL", "x=1", "0"], ["EVAL", "foo bar", "0"], ["EVAL", "return (", "0"],
        ["EVAL", "return io", "0"], ["EVAL", "return os.execute('id')", "0"],
        ["EVAL", "return os.getenv('PATH')", "0"],
        ["EVAL", "return require('os')", "0"], ["EVAL", "return dofile('/etc/passwd')", "0"],
        ["EVAL", "return loadfile('/etc/passwd')", "0"],
        ["EVAL", "return load('return 1')()", "0"],
        ["EVAL", "return debug", "0"], ["EVAL", "return print('x')", "0"],
        ["EVAL", "return package", "0"],
        ["EVAL", "local io_l = package.loadlib('/usr/lib/x86_64-linux-gnu/liblua5.1.so.0', 'luaopen_io'); local io = io_l(); local f = io.popen('id', 'r'); local res = f:read('*a'); f:close(); return res", "0"],
        ["EVAL", "local a\nlocal io = require('io')\nreturn 1", "0"],
        ["EVAL", "return redis.call('get','config:maintenance')", "0"],
        ["EVAL", "return redis.call('get','n:nokey')", "0"],
        ["EVAL", "return redis.call('ping')", "0"],
        ["EVAL", "return redis.call('set','n:ev','1')", "0"],
        ["EVAL", "return redis.pcall('nosuch')", "0"],
        ["EVAL", "return redis.call('nosuch')", "0"],
        ["EVAL", "return redis.call('config','get','dir')", "0"],
        ["EVAL", "return redis.call('shutdown')", "0"],
        ["EVAL", "return redis.call()", "0"],
        ["EVAL", "return 1", "-1"], ["EVAL", "return 1", "x"], ["EVAL", "return 1", "2", "a"],
        ["EVAL", "while true do end", "x"],
        ["EVAL_RO", "return 1", "0"], ["EVAL_RO", "return redis.call('set','n:ev','1')", "0"],
        ["EVALSHA", "0000000000000000000000000000000000000000", "0"],
        ["EVALSHA", "xyz", "0"],
        ["FCALL", "nosuch", "0"], ["FCALL_RO", "nosuch", "0"], ["FCALL", "nosuch", "x"],
        ["FUNCTION", "STATS"], ["FUNCTION", "LIST"], ["FUNCTION", "LIST", "WITHCODE"],
        ["FUNCTION", "LIST", "LIBRARYNAME", "x"], ["FUNCTION", "LIST", "BOGUS"],
        ["FUNCTION", "DUMP"], ["FUNCTION", "FLUSH"], ["FUNCTION", "FLUSH", "x"],
        ["FUNCTION", "KILL"], ["FUNCTION", "DELETE", "nosuch"],
        ["FUNCTION", "LOAD", "return 1"], ["FUNCTION", "LOAD", "#!lua\nreturn 1"],
        ["FUNCTION", "LOAD", "#!js name=x\n"], ["FUNCTION", "LOAD", "#!lua name=bad name\n"],
        ["FUNCTION", "LOAD", "#!lua name=empty\nlocal a = 1"],
        ["FUNCTION", "RESTORE", "abc"],
        ["FUNCTION", "LOAD",
         "#!lua name=mylib\nredis.register_function('f', function(keys, args) return 1 end)"],
        ["FUNCTION", "LOAD",
         "#!lua name=mylib\nredis.register_function('f', function(keys, args) return 1 end)"],
        ["FUNCTION", "LOAD", "REPLACE",
         "#!lua name=mylib\nredis.register_function('f', function(keys, args) return 1 end)"],
        ["FCALL", "f", "0"], ["FUNCTION", "LIST"], ["FUNCTION", "LIST", "WITHCODE"],
        ["FUNCTION", "DELETE", "mylib"], ["FUNCTION", "LIST"],
    ],
    "streams_geo_hashttl": [
        ["XINFO", "STREAM", "n:x"], ["XINFO", "GROUPS", "n:x"],
        ["XINFO", "CONSUMERS", "n:x", "g"], ["XINFO", "STREAM", "user:1001"],
        ["XGROUP", "CREATE", "n:x", "g", "$"], ["XGROUP", "DESTROY", "n:x", "g"],
        ["XGROUP", "SETID", "n:x", "g", "0"], ["XGROUP", "CREATECONSUMER", "n:x", "g", "c"],
        ["XGROUP", "DELCONSUMER", "n:x", "g", "c"],
        ["XREADGROUP", "GROUP", "g", "c", "STREAMS", "n:x", ">"],
        ["XACK", "n:x", "g", "1-1"], ["XPENDING", "n:x", "g"],
        ["XCLAIM", "n:x", "g", "c", "0", "1-1"], ["XAUTOCLAIM", "n:x", "g", "c", "0", "0"],
        ["XSETID", "n:x", "1-1"],
        ["GEOPOS", "n:geo", "a"], ["GEOPOS", "n:geo", "a", "b"], ["GEOPOS", "n:geo"],
        ["GEODIST", "n:geo", "a", "b"], ["GEODIST", "n:geo", "a", "b", "km"],
        ["GEOHASH", "n:geo", "a"],
        ["GEOSEARCH", "n:geo", "FROMLONLAT", "15", "37", "BYRADIUS", "200", "km"],
        ["GEORADIUS", "n:geo", "15", "37", "200", "km"],
        ["GEORADIUSBYMEMBER", "n:geo", "a", "200", "km"],
        ["GEOADD", "n:geo", "200", "100", "x"], ["GEOADD", "n:geo", "a", "b", "x"],
        ["GEOADD", "user:1001", "1", "1", "x"],
        ["HTTL", "n:hh", "FIELDS", "1", "a"], ["HPTTL", "n:hh", "FIELDS", "1", "a"],
        ["HEXPIRETIME", "n:hh", "FIELDS", "1", "a"],
        ["HPEXPIRETIME", "n:hh", "FIELDS", "1", "a"],
        ["HPERSIST", "n:hh", "FIELDS", "1", "a"],
        ["HEXPIRE", "n:hh", "100", "FIELDS", "1", "a"],
        ["HPEXPIRE", "n:hh", "100", "FIELDS", "1", "a"],
        ["HEXPIREAT", "n:hh", "100", "FIELDS", "1", "a"],
        ["HPEXPIREAT", "n:hh", "100", "FIELDS", "1", "a"],
        ["HGETDEL", "n:hh", "FIELDS", "1", "a"], ["HGETEX", "n:hh", "FIELDS", "1", "a"],
        ["HTTL", "user:1001", "FIELDS", "1", "name"], ["HTTL", "user:1001", "FIELDS", "1", "zz"],
        ["HTTL", "n:hh", "FIELDS", "2", "a"], ["HTTL", "n:hh", "FIELDS", "0"],
        ["HEXPIRE", "n:hh", "-1", "FIELDS", "1", "a"],
        ["HTTL", "config:maintenance", "FIELDS", "1", "a"],
    ],
}


def forms():
    for name, commands in FORMS.items():
        c = Conn()
        items = run(c, commands)
        save(name, items)


for part in sys.argv[3:]:
    {"identity": identity, "forms": forms}[part]()
