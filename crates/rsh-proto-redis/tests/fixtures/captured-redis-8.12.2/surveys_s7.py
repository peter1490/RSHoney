#!/usr/bin/env python3
"""S7 survey of the Redis 8.12.2 reference: the RDB form of sorted sets, the replication
stream of sorted-set, stream, bitmap, HyperLogLog and blocking writes, and a few replies
S6 did not take. Replies are kept escaped; nothing local is sent."""
import json, socket, sys, time

PORT = int(sys.argv[2])


def enc(args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        if isinstance(a, int):
            a = str(a)
        if isinstance(a, str):
            a = a.encode()
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


def esc(b):
    return ''.join(chr(c) if 32 <= c < 127 and c != 92 else
                   {13: '\\r', 10: '\\n', 92: '\\\\'}.get(c, '\\x%02x' % c) for c in b)


def reply_len(b, i=0):
    if i >= len(b):
        return None
    j = b.find(b'\r\n', i)
    if j < 0:
        return None
    t, line = b[i:i+1], b[i+1:j]
    if t in b'+-:,#(_':
        return j + 2
    if t in b'$=!':
        n = int(line)
        if n < 0:
            return j + 2
        e = j + 2 + n + 2
        return e if e <= len(b) else None
    if t in b'*%~>|':
        n = int(line)
        if n < 0:
            return j + 2
        if t in b'%|':
            n *= 2
        k = j + 2
        for _ in range(n):
            k = reply_len(b, k)
            if k is None:
                return None
        return k
    return j + 2


class Conn:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT))
        self.buf = b''

    def read_one(self, timeout=3.0):
        end = time.time() + timeout
        while True:
            n = reply_len(self.buf)
            if n is not None:
                r, self.buf = self.buf[:n], self.buf[n:]
                return r
            left = end - time.time()
            if left <= 0:
                return b'<timeout>'
            self.s.settimeout(left)
            try:
                d = self.s.recv(1 << 20)
            except socket.timeout:
                return b'<timeout>'
            if not d:
                return b'<closed>'
            self.buf += d

    def cmd(self, *a):
        self.s.sendall(enc(list(a)))
        return self.read_one()

    def drain(self, seconds):
        got = b''
        end = time.time() + seconds
        while time.time() < end:
            self.s.settimeout(0.1)
            try:
                d = self.s.recv(1 << 20)
                if not d:
                    return got + b'<closed>'
                got += d
            except socket.timeout:
                pass
        return got


out = {}


def run(name, cmds):
    c = Conn()
    out[name] = [[[str(x) for x in cm], esc(c.cmd(*cm))] for cm in cmds]
    c.s.close()


def payload_of(raw):
    """The RDB bytes of a disk-type full resynchronisation."""
    j = raw.find(b'$')
    k = raw.find(b'\r\n', j)
    n = int(raw[j+1:k])
    return raw[k+2:k+2+n]


def sync_payload():
    r = Conn()
    r.s.sendall(enc(['PSYNC', '?', '-1']))
    raw = r.drain(1.5)
    r.s.close()
    return payload_of(raw)


def rdb():
    res = {}
    c = Conn()
    c.cmd('FLUSHALL')
    c.cmd('ZADD', 'z', '1', 'a', '2.5', 'b', '-3', 'c', 'inf', 'd', '-inf', 'e', '1e300', 'f', '17', 'g')
    res['listpack_cmds'] = [['ZADD', 'z', '1', 'a', '2.5', 'b', '-3', 'c', 'inf', 'd', '-inf', 'e', '1e300', 'f', '17', 'g']]
    res['listpack'] = sync_payload().hex()
    c.cmd('CONFIG', 'SET', 'zset-max-listpack-entries', '2')
    c.cmd('FLUSHALL')
    c.cmd('ZADD', 's', '1', 'a', '2.5', 'b', '-3', 'c')
    res['skiplist'] = sync_payload().hex()
    res['skiplist_encoding'] = esc(c.cmd('OBJECT', 'ENCODING', 's'))
    c.cmd('CONFIG', 'SET', 'zset-max-listpack-entries', '128')
    c.cmd('FLUSHALL')
    c.s.close()
    out['rdb'] = res


def propagation():
    w = Conn()
    w.cmd('FLUSHALL')
    r = Conn()
    r.s.sendall(enc(['PSYNC', '?', '-1']))
    r.drain(1.0)
    res = []

    def do(*cm):
        reply = w.cmd(*cm)
        res.append([[str(x) for x in cm], esc(reply), esc(r.drain(0.25))])

    do('SET', 'first', 'v')
    do('ZADD', 'z', '1', 'a', '2', 'b', '3', 'c', '4', 'd', '5', 'e', '6', 'f')
    do('ZADD', 'z', '1', 'a')
    do('ZADD', 'z', 'NX', '9', 'a')
    do('ZADD', 'z', 'XX', '9', 'nosuch')
    do('ZADD', 'z', 'INCR', '1', 'a')
    do('ZADD', 'z', 'NX', 'INCR', '1', 'a')
    do('ZINCRBY', 'z', '0', 'a')
    do('ZREM', 'z', 'nosuch')
    do('ZREM', 'z', 'f')
    do('ZPOPMIN', 'z')
    do('ZPOPMAX', 'z', '2')
    do('ZPOPMIN', 'nokey')
    do('BZPOPMIN', 'z', '0')
    do('ZMPOP', '1', 'z', 'MIN')
    do('ZADD', 'y', '1', 'a', '2', 'b', '3', 'c', '4', 'd')
    do('BZMPOP', '0', '1', 'y', 'MAX', 'COUNT', '2')
    do('ZREMRANGEBYRANK', 'y', '0', '0')
    do('ZREMRANGEBYSCORE', 'y', '100', '200')
    do('ZADD', 'x', '1', 'a', '2', 'b')
    do('ZREMRANGEBYSCORE', 'x', '-inf', '1')
    do('ZREMRANGEBYLEX', 'x', '-', '+')
    do('XADD', 'st', '1-1', 'f', 'v')
    do('XADD', 'st', '*', 'f', 'v')
    do('XADD', 'st', '2000000000000-*', 'f', 'v')
    do('XADD', 'st', 'MAXLEN', '~', '10', '2000000000001-0', 'f', 'v')
    do('XADD', 'st', 'MAXLEN', '=', '2', '2000000000002-0', 'f', 'v')
    do('XADD', 'st', 'MINID', '2000000000001', '2000000000003-0', 'f', 'v')
    do('XADD', 'nost', 'NOMKSTREAM', '*', 'f', 'v')
    do('XDEL', 'st', '9-9')
    do('XDEL', 'st', '2000000000003-0')
    do('XTRIM', 'st', 'MAXLEN', '100')
    do('XTRIM', 'st', 'MAXLEN', '0')
    do('SETBIT', 'b', '7', '1')
    do('SETBIT', 'b', '7', '1')
    do('BITOP', 'NOT', 'bn', 'b')
    do('BITOP', 'AND', 'gone', 'nokey')
    do('BITOP', 'AND', 'b', 'nokey')
    do('PFADD', 'p', 'a', 'b')
    do('PFADD', 'p', 'a')
    do('PFCOUNT', 'p')
    do('PFMERGE', 'm', 'p')
    do('PFMERGE', 'm', 'p')
    do('RPUSH', 'l', '1', '2', '3', '4', '5', '6', '7', '8')
    do('BLPOP', 'l', '0')
    do('BRPOP', 'nokey', 'l', '0')
    do('BLMOVE', 'l', 'd', 'LEFT', 'RIGHT', '0')
    do('BRPOPLPUSH', 'l', 'd', '0')
    do('BLMPOP', '0', '1', 'l', 'LEFT', 'COUNT', '2')
    do('LMOVE', 'l', 'd', 'RIGHT', 'LEFT')
    do('LMOVE', 'nokey', 'd', 'RIGHT', 'LEFT')
    do('RPOPLPUSH', 'l', 'd')
    do('LMPOP', '1', 'd', 'RIGHT')
    do('BLPOP', 'nokey', '0.05')
    do('LINSERT', 'd', 'BEFORE', 'nosuch', 'z')
    do('LINSERT', 'd', 'AFTER', '7', 'z')
    do('LSET', 'd', '0', 'w')
    do('LREM', 'd', '0', 'nosuch')
    do('LREM', 'd', '0', 'w')
    do('LTRIM', 'd', '0', '-1')
    do('LTRIM', 'd', '1', '0')
    do('SADD', 's', 'a', 'b', 'c')
    do('SPOP', 's')
    do('COPY', 'first', 'second')
    do('COPY', 'first', 'second')
    do('TOUCH', 'first')
    do('GETEX', 'first', 'EX', '100')
    do('GETEX', 'first')
    do('GETEX', 'first', 'PERSIST')
    do('INCRBYFLOAT', 'fl', '1.5')
    do('SETRANGE', 'sr', '2', 'x')
    do('HINCRBYFLOAT', 'h', 'f', '1.5')
    r.s.close()
    w.s.close()
    out['propagation'] = res


def replies():
    c = Conn()
    c.cmd('FLUSHALL')
    run('zset_more', [
        ('ZADD', 'z', '1', 'a', '2', 'b', '3', 'c', '4', 'd', '5', 'e'),
        ('ZREMRANGEBYRANK', 'z', '0', '0'), ('ZREMRANGEBYRANK', 'z', 'a', '0'),
        ('ZREMRANGEBYSCORE', 'z', '(2', '3'), ('ZREMRANGEBYSCORE', 'z', 'x', '3'),
        ('ZREMRANGEBYLEX', 'z', '[b', '[b'), ('ZREMRANGEBYLEX', 'z', 'b', '[b'),
        ('ZREMRANGEBYRANK', 'nokey', '0', '1'), ('ZRANGE', 'z', '0', '-1', 'WITHSCORES'),
        ('ZSCAN', 'z', '0'), ('ZSCAN', 'z', '0', 'MATCH', 'd*'), ('ZSCAN', 'z', '0', 'NOSCORES'),
        ('COPY', 'z', 'z2'), ('ZCARD', 'z2'), ('TYPE', 'z2'), ('OBJECT', 'ENCODING', 'z2'),
        ('RENAME', 'z2', 'z3'), ('SCAN', '0', 'TYPE', 'zset', 'COUNT', '100'),
        ('XADD', 'st', '1-1', 'a', 'b'), ('SCAN', '0', 'TYPE', 'stream', 'COUNT', '100'),
        ('ZREM', 'z', 'a', 'b', 'c', 'd', 'e'), ('EXISTS', 'z'), ('ZADD', 'z', '1', 'a'),
        ('ZPOPMIN', 'z', '5'), ('EXISTS', 'z'), ('ZRANGE', 'z3', '-100', '100'),
        ('ZRANGE', 'z3', '5', '10'), ('ZRANGE', 'z3', '1', '0'),
        ('ZRANGE', 'z3', '0', '-1', 'REV', 'WITHSCORES'),
        ('ZRANGEBYSCORE', 'z3', '3', '1'), ('ZRANGEBYSCORE', 'z3', '-inf', '+inf', 'LIMIT', '-1', '1'),
        ('ZRANGEBYSCORE', 'z3', '-inf', '+inf', 'LIMIT', '10', '1'),
        ('ZRANGEBYSCORE', 'z3', '-inf', '+inf', 'LIMIT', '0'),
        ('ZRANGEBYLEX', 'z3', '[b', '(d'), ('ZRANGEBYLEX', 'z3', '+', '-'),
        ('ZREVRANGEBYLEX', 'z3', '+', '-', 'LIMIT', '1', '2'),
        ('ZCOUNT', 'nokey', '0', '1'), ('ZLEXCOUNT', 'z3', '[c', '+'),
        ('ZMSCORE', 'nokey', 'a'), ('ZRANK', 'nokey', 'a'), ('ZREVRANK', 'z3', 'nosuch', 'WITHSCORE'),
        ('ZPOPMIN', 'z3', '0'), ('ZPOPMIN', 'z3', 'x'), ('ZPOPMIN', 'z3', '1', '2'),
        ('ZINCRBY', 'z3', 'inf', 'b'), ('ZADD', 'z3', 'GT', 'INCR', '-1', 'c'),
        ('ZADD', 'z3', 'LT', 'INCR', '-1', 'c'), ('ZADD', 'z3', 'BAD', '1', 'c'),
    ])


def errors():
    c = Conn()
    c.cmd('FLUSHALL')
    run('errors', [
        ('RPUSH', 'l', 'a', 'b', 'c', 'b', 'a', 'b'), ('LSET', 'l', '99', 'x'), ('LSET', 'nokey', '0', 'x'),
        ('LSET', 'l', 'x', 'y'), ('LINSERT', 'l', 'MIDDLE', 'a', 'x'), ('LINSERT', 'nokey', 'BEFORE', 'a', 'x'),
        ('LPOS', 'l', 'b'), ('LPOS', 'l', 'b', 'RANK', '2'), ('LPOS', 'l', 'b', 'RANK', '-1'),
        ('LPOS', 'l', 'b', 'COUNT', '0'), ('LPOS', 'l', 'b', 'RANK', '-2', 'COUNT', '2'),
        ('LPOS', 'l', 'b', 'RANK', '0'), ('LPOS', 'l', 'b', 'COUNT', '-1'), ('LPOS', 'l', 'b', 'MAXLEN', '-1'),
        ('LPOS', 'l', 'b', 'MAXLEN', '1'), ('LPOS', 'l', 'zz'), ('LPOS', 'l', 'zz', 'COUNT', '1'),
        ('LPOS', 'nokey', 'a'), ('LPOS', 'nokey', 'a', 'COUNT', '1'), ('LPOS', 'l', 'b', 'BAD', '1'),
        ('LREM', 'l', '-2', 'b'), ('LRANGE', 'l', '0', '-1'), ('LREM', 'nokey', '0', 'a'),
        ('LTRIM', 'nokey', '0', '1'), ('LTRIM', 'l', 'a', '1'), ('LPUSHX', 'nokey', 'a'), ('RPUSHX', 'l', 'z'),
        ('LMPOP', '0', 'l', 'LEFT'), ('LMPOP', '-1', 'l', 'LEFT'), ('LMPOP', '2', 'l', 'LEFT'),
        ('LMPOP', '1', 'l', 'UP'), ('LMPOP', '1', 'l', 'LEFT', 'COUNT', '0'),
        ('LMPOP', '1', 'l', 'LEFT', 'COUNT', 'x'), ('LMPOP', 'x', 'l', 'LEFT'),
        ('ZMPOP', '0', 'z', 'MIN'), ('ZMPOP', '1', 'z', 'MID'), ('ZMPOP', '1', 'z', 'MIN', 'COUNT', '0'),
        ('ZMPOP', '2', 'z', 'MIN'), ('BLMPOP', '0', '0', 'l', 'LEFT'), ('BZMPOP', 'x', '1', 'z', 'MIN'),
        ('XREAD', 'STREAMS', 'a', 'b', '0'), ('XREAD', 'COUNT', 'x', 'STREAMS', 'a', '0'),
        ('XREAD', 'BAD', 'STREAMS', 'a', '0'), ('XADD', 's', '1-1', 'f', 'v'),
        ('XTRIM', 's', 'MAXLEN', '-1'), ('XTRIM', 's', 'MAXLEN', 'x'), ('XTRIM', 's', 'BAD', '1'),
        ('XTRIM', 's', 'MAXLEN', '=', '1', 'LIMIT', '10'), ('XTRIM', 'nokey', 'MAXLEN', '0'),
        ('XRANGE', 's', '-', '+', 'COUNT', 'x'), ('XRANGE', 's', '-', '+', 'COUNT', '0'),
        ('XRANGE', 's', '-', '+', 'COUNT', '-1'), ('XADD', 's', 'MAXLEN', '-1', '*', 'f', 'v'),
        ('XDEL', 's', 'x'), ('XDEL', 'nokey', '1-1'), ('XRANGE', 's', '+', '-'),
        ('SPOP', 'nokey'), ('SADD', 'q', 'a'), ('SPOP', 'q', '-1'), ('SPOP', 'q', '0'),
        ('SET', 'hyll', 'HYLL\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00garbage'),
        ('PFCOUNT', 'hyll'), ('PFADD', 'hyll', 'a'), ('PFMERGE', 'm', 'hyll'),
        ('SET', 'dense', 'HYLL\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00short'),
        ('PFCOUNT', 'dense'), ('PFCOUNT'), ('PFMERGE'), ('OBJECT', 'FREQ', 'l'),
        ('ZADD', 'z', 'INCR', '1', 'm'), ('BITCOUNT', 'l', '0', '1'), ('WATCH',),
        ('COPY', 'l', 'l'), ('COPY', 'l', 'c2', 'DB', '99'), ('COPY', 'l', 'c2', 'BAD'),
        ('RENAME', 'nokey', 'x'),
    ])

step = sys.argv[3].split(',')
for s in step:
    {'rdb': rdb, 'propagation': propagation, 'replies': replies, 'errors': errors}[s]()
    json.dump(out, open('%s/%s.json' % (sys.argv[1], s), 'w'), separators=(',', ':'))
    out.clear()
