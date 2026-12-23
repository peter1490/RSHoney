#!/usr/bin/env python3
"""S8 survey of the Redis 8.12.2 reference: the points the engine's implementation left
open (the last stream ID, corrupt HyperLogLogs, key patterns after all keys, memory of
expiring strings, encodings after modification, what a blocked command does when its key
changes type, UNWATCH). Replies are kept escaped; nothing local is sent."""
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



def misc():
    c = Conn()
    c.cmd('FLUSHALL')
    c.cmd('ACL', 'SETUSER', 'x')
    hyll = b'HYLL\x01' + b'\x00' * 11
    run('misc', [
        ('XADD', 'st', '18446744073709551615-18446744073709551615', 'a', '1'),
        ('XADD', 'st', '*', 'a', '1'), ('XADD', 'st', '18446744073709551615-*', 'a', '1'),
        ('SET', 'h1', hyll + b'\x00'), ('PFCOUNT', 'h1'), ('PFADD', 'h1', 'a'), ('PFMERGE', 'm', 'h1'),
        ('SET', 'h2', hyll + b'\x7f\xff\x00'), ('PFCOUNT', 'h2'), ('PFADD', 'h2', 'b'),
        ('ACL', 'SETUSER', 'k1', 'allkeys', '~x'), ('ACL', 'SETUSER', 'k2', '~*', '%R~x'),
        ('ACL', 'SETUSER', 'k3', 'allkeys', '~*'), ('ACL', 'SETUSER', 'k4', 'allchannels', '&*'),
    ])
    mem = []
    for key, n, ex in [('a', 40, True), ('a', 40, False), ('a', 41, True), ('a', 41, False),
                       ('k' * 32, 9, True), ('k' * 32, 9, False), ('k' * 31, 10, True),
                       ('r', 100, True), ('r', 100, False), ('s', 8, True), ('s', 7, True)]:
        mem += [('DEL', key), ('SET', key, 'v' * n) + (('EX', '1000') if ex else ()),
                ('MEMORY', 'USAGE', key), ('OBJECT', 'ENCODING', key)]
    for cm in [('HSET', 'h', 'f', 'v'), ('RPUSH', 'l', 'a'), ('SADD', 'si', '1'), ('ZADD', 'z', '1', 'a')]:
        mem += [cm, ('MEMORY', 'USAGE', cm[1]), ('EXPIRE', cm[1], '1000'), ('MEMORY', 'USAGE', cm[1])]
    run('memory', mem)
    run('encodings', [
        ('SET', 'a', 'abc'), ('APPEND', 'a', 'd'), ('RENAME', 'a', 'b'), ('OBJECT', 'ENCODING', 'b'),
        ('APPEND', 'n', '12'), ('OBJECT', 'ENCODING', 'n'),
        ('SETBIT', 'sb', '1', '1'), ('OBJECT', 'ENCODING', 'sb'),
        ('BITOP', 'OR', 'bo', 'sb', 'sb'), ('OBJECT', 'ENCODING', 'bo'),
        ('SET', 'i', '1'), ('APPEND', 'i', '2'), ('INCR', 'i'), ('OBJECT', 'ENCODING', 'i'),
        ('SET', 'sb2', '1'), ('SETBIT', 'sb2', '7', '1'), ('OBJECT', 'ENCODING', 'sb2'),
        ('SET', 'sb3', '1'), ('SETBIT', 'sb3', '7', '1'), ('GET', 'sb3'), ('OBJECT', 'ENCODING', 'sb3'),
    ])
    w = Conn()
    c = Conn()
    c.cmd('FLUSHALL')
    steps = []
    def note(who, conn, *cm):
        steps.append([who, [str(x) for x in cm], esc(conn.cmd(*cm))])
    note('a', c, 'WATCH', 'w'); note('a', c, 'MULTI'); note('a', c, 'UNWATCH')
    note('b', w, 'SET', 'w', '1'); note('a', c, 'EXEC')
    note('a', c, 'WATCH', 'w'); note('a', c, 'MULTI'); note('a', c, 'DISCARD')
    note('b', w, 'SET', 'w', '2'); note('a', c, 'MULTI'); note('a', c, 'GET', 'w'); note('a', c, 'EXEC')
    # A blocked command whose key is created with another type.
    c.s.sendall(enc(['BLPOP', 'k', '1']))
    time.sleep(0.2)
    note('b', w, 'SET', 'k', 'v')
    steps.append(['a', ['(BLPOP k 1)'], esc(c.read_one(5.0))])
    note('b', w, 'SET', 'dst', 'x')
    c.s.sendall(enc(['BLMOVE', 'src', 'dst', 'LEFT', 'LEFT', '2']))
    time.sleep(0.2)
    note('b', w, 'RPUSH', 'src', 'a')
    steps.append(['a', ['(BLMOVE src dst LEFT LEFT 2)'], esc(c.read_one(5.0))])
    note('b', w, 'LRANGE', 'src', '0', '-1')
    out['blocked'] = steps


misc()
json.dump(out, open('%s/misc.json' % sys.argv[1], 'w'), separators=(',', ':'))
