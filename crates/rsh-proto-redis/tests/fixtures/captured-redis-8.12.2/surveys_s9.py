#!/usr/bin/env python3
"""S9 survey of the Redis 8.12.2 reference: ACL selectors, BITFIELD, the set, string, key,
scan and random-member commands, and what of them a replica receives. Replies are kept
escaped; nothing local is sent. Usage: surveys_s9.py OUTDIR step[,step...] with the
reference on 127.0.0.1:18170."""
import json, socket, sys, time

PORT = 18170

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
    """End offset of the RESP value at i, or None if incomplete."""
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
    def __init__(self, proto=2):
        self.s = socket.create_connection(("127.0.0.1", PORT))
        self.buf = b''
        if proto == 3:
            self.cmd('HELLO', '3')

    def read_one(self, timeout=3.0):
        end = time.time() + timeout
        while True:
            n = reply_len(self.buf)
            if n is not None:
                r, self.buf = self.buf[:n], self.buf[n:]
                return r
            left = end - time.time()
            if left <= 0:
                return None
            self.s.settimeout(left)
            try:
                d = self.s.recv(1 << 20)
            except socket.timeout:
                return None
            if not d:
                return b'<closed>'
            self.buf += d

    def send(self, *a):
        self.s.sendall(enc(list(a)))

    def cmd(self, *a, timeout=3.0):
        self.send(*a)
        r = self.read_one(timeout)
        return r

    def close(self):
        self.s.close()

out = {}


def run(name, cmds, proto=2):
    c = Conn(proto)
    res = []
    for cm in cmds:
        r = c.cmd(*cm)
        res.append([[str(x) for x in cm], None if r is None else esc(r)])
    out[name] = res
    c.close()


def flush():
    c = Conn()
    c.cmd('FLUSHALL')
    c.close()


def selectors():
    flush()
    cmds = []
    cases = [
        ['(~a', '+get)'], ['(~a', '+get', ')'], ['(+get', '~a'], ['(~a +get)', '(~b +set)'],
        ['()'], ['( )'], ['(+nosuchcommand)'], ['(on)'], ['(>pw)'], ['(nopass)'], ['(~a', '+nosuch)'],
        ['(&c +publish)'], ['(allkeys +@all)'], ['(%R~x +get)', 'clearselectors'],
        ['on', '>pw', '~k', '&ch', '+set', '(~a +get)', '(%W~w resetchannels &z +@read -keys)'],
        ['(~a +get -get)'], ['(~a ~* ~b)'], ['(clearselectors)'], ['(reset)'],
    ]
    for i, rules in enumerate(cases):
        u = 'sel%d' % i
        cmds += [('ACL', 'SETUSER', u, *rules), ('ACL', 'GETUSER', u)]
    cmds += [('ACL', 'LIST')]
    run('selectors', cmds)
    run('selectors3', [('ACL', 'GETUSER', 'sel14'), ('ACL', 'GETUSER', 'sel3')], proto=3)
    c = Conn()
    for i in range(len(cases)):
        c.cmd('ACL', 'DELUSER', 'sel%d' % i)
    c.close()


def bitfield():
    flush()
    cmds = [
        ('BITFIELD', 'bf', 'GET', 'u8', '0'), ('EXISTS', 'bf'),
        ('BITFIELD', 'bf', 'SET', 'u8', '0', '200', 'GET', 'u8', '0'), ('GET', 'bf'),
        ('BITFIELD', 'bf', 'SET', 'i8', '8', '-100', 'GET', 'i8', '8', 'GET', 'u8', '8'),
        ('BITFIELD', 'bf', 'INCRBY', 'u8', '0', '100'), ('BITFIELD', 'bf', 'OVERFLOW', 'SAT', 'INCRBY', 'u8', '0', '250'),
        ('BITFIELD', 'bf', 'OVERFLOW', 'FAIL', 'INCRBY', 'u8', '0', '1'),
        ('BITFIELD', 'bf', 'OVERFLOW', 'FAIL', 'SET', 'u8', '0', '256'),
        ('BITFIELD', 'bf', 'OVERFLOW', 'SAT', 'SET', 'i8', '0', '500', 'GET', 'i8', '0'),
        ('BITFIELD', 'bf', 'OVERFLOW', 'WRAP', 'SET', 'u8', '0', '-1', 'GET', 'u8', '0'),
        ('BITFIELD', 'bf', 'OVERFLOW', 'SAT', 'INCRBY', 'i8', '8', '-1000'),
        ('BITFIELD', 'bf', 'SET', 'u8', '#3', '7', 'GET', 'u8', '24'), ('STRLEN', 'bf'),
        ('BITFIELD', 'big', 'SET', 'i64', '0', '9223372036854775807', 'INCRBY', 'i64', '0', '1'),
        ('BITFIELD', 'big', 'OVERFLOW', 'SAT', 'INCRBY', 'i64', '0', '9223372036854775807'),
        ('BITFIELD', 'big', 'SET', 'u63', '64', '9223372036854775807', 'INCRBY', 'u63', '64', '1'),
        ('BITFIELD', 'bf', 'GET', 'u64', '0'), ('BITFIELD', 'bf', 'GET', 'i65', '0'),
        ('BITFIELD', 'bf', 'GET', 'u0', '0'), ('BITFIELD', 'bf', 'GET', 'x8', '0'),
        ('BITFIELD', 'bf', 'GET', 'u8', '-1'), ('BITFIELD', 'bf', 'GET', 'u8', 'x'),
        ('BITFIELD', 'bf', 'SET', 'u8', '4294967296', '1'), ('BITFIELD', 'bf', 'SET', 'u8', '0', 'x'),
        ('BITFIELD', 'bf', 'OVERFLOW', 'BAD', 'GET', 'u8', '0'), ('BITFIELD', 'bf', 'NOPE'),
        ('BITFIELD', 'bf', 'GET', 'u8'), ('BITFIELD', 'bf', 'OVERFLOW'), ('BITFIELD', 'bf', 'OVERFLOW', 'SAT'),
        ('BITFIELD_RO', 'bf', 'SET', 'u8', '0', '1'), ('BITFIELD_RO', 'bf', 'OVERFLOW', 'SAT'),
        ('BITFIELD_RO', 'bf', 'get', 'u8', '0'),
        ('BITFIELD', 'bf', 'get', 'u8', '1000'),
        ('RPUSH', 'l', 'x'), ('BITFIELD', 'l', 'GET', 'u8', '0'), ('BITFIELD', 'bf', 'GET', 'u8', '0'),
        ('OBJECT', 'ENCODING', 'bf'), ('BITFIELD',), ('BITFIELD', 'nokey'), ('EXISTS', 'nokey'),
        ('BITFIELD', 'bf', 'SET', 'u8', '0', '1', 'GET', 'bad', '0'), ('GET', 'bf'),
    ]
    run('bitfield', cmds)


def sets():
    flush()
    cmds = [
        ('SADD', 'one', 'a'), ('SRANDMEMBER', 'one'), ('SRANDMEMBER', 'one', '5'),
        ('SRANDMEMBER', 'one', '-3'), ('SRANDMEMBER', 'one', '0'), ('SRANDMEMBER', 'nokey'),
        ('SRANDMEMBER', 'nokey', '2'), ('SRANDMEMBER', 'one', 'x'), ('SRANDMEMBER', 'one', '1', '2'),
        ('SRANDMEMBER', 'one', '-9223372036854775808'),
        ('SPOP', 'one'), ('EXISTS', 'one'), ('SPOP', 'one'), ('SPOP', 'one', '1'),
        ('SADD', 'two', 'a', 'b', 'c'), ('SPOP', 'two', '10'), ('EXISTS', 'two'),
        ('SPOP', 'two', 'x'), ('SPOP', 'two', '1', '2'),
        ('SET', 'str', 'v'), ('SPOP', 'str'), ('SRANDMEMBER', 'str'),
        ('SADD', 'a', '1', '2', '3', '4'), ('SADD', 'b', '3', '4', '5'), ('SADD', 'c', '4'),
        ('SINTER', 'a', 'b'), ('SINTER', 'a', 'b', 'c'), ('SINTER', 'a', 'nokey'), ('SINTER', 'a'),
        ('SUNION', 'a', 'b'), ('SUNION', 'nokey'), ('SDIFF', 'a', 'b'), ('SDIFF', 'a', 'b', 'c'), ('SDIFF', 'nokey', 'a'),
        ('SINTERSTORE', 'd', 'a', 'b'), ('SMEMBERS', 'd'), ('OBJECT', 'ENCODING', 'd'),
        ('SUNIONSTORE', 'd', 'a', 'b'), ('SMEMBERS', 'd'), ('SDIFFSTORE', 'd', 'a', 'b'), ('SMEMBERS', 'd'),
        ('SINTERSTORE', 'd', 'a', 'nokey'), ('EXISTS', 'd'), ('SET', 'd', 'v'), ('SUNIONSTORE', 'd', 'a'), ('TYPE', 'd'),
        ('SINTERCARD', '2', 'a', 'b'), ('SINTERCARD', '2', 'a', 'b', 'LIMIT', '1'), ('SINTERCARD', '2', 'a', 'b', 'LIMIT', '0'),
        ('SINTERCARD', '0', 'a'), ('SINTERCARD', 'x', 'a'), ('SINTERCARD', '3', 'a', 'b'),
        ('SINTERCARD', '2', 'a', 'b', 'LIMIT', '-1'), ('SINTERCARD', '2', 'a', 'b', 'LIMIT', 'x'),
        ('SINTERCARD', '2', 'a', 'b', 'BAD'), ('SINTERCARD', '1'),
        ('SMISMEMBER', 'a', '1', '9', '2'), ('SMISMEMBER', 'nokey', '1'), ('SMISMEMBER', 'str', '1'),
        ('SINTER', 'a', 'str'), ('SUNION', 'str'), ('SINTERSTORE', 'e', 'str'),
        ('SMOVE', 'a', 'b', '1'), ('SMEMBERS', 'a'), ('SMEMBERS', 'b'), ('SMOVE', 'a', 'b', '99'),
        ('SMOVE', 'nokey', 'b', '1'), ('SMOVE', 'a', 'str', '2'), ('SMOVE', 'nokey', 'str', '2'),
        ('SMOVE', 'a', 'a', '2'), ('SMOVE', 'a', 'a', '99'), ('SMOVE', 'c', 'newset', '4'), ('EXISTS', 'c'),
        ('SINTERSTORE',), ('SINTERSTORE', 'x'), ('SINTER',),
    ]
    run('sets', cmds)


def strings():
    flush()
    cmds = [
        ('SETRANGE', 'e', '0', ''), ('EXISTS', 'e'), ('SETRANGE', 'e', '3', 'xy'), ('GET', 'e'),
        ('SETRANGE', 'e', '1', 'z'), ('GET', 'e'), ('SETRANGE', 'e', '-1', 'z'), ('SETRANGE', 'e', 'x', 'z'),
        ('SETRANGE', 'e', '536870911', 'zz'), ('SETRANGE', 'e', '0', ''), ('OBJECT', 'ENCODING', 'e'),
        ('SET', 'n', '12345'), ('SETRANGE', 'n', '0', '9'), ('GET', 'n'), ('OBJECT', 'ENCODING', 'n'),
        ('SET', 's', 'This is a string'), ('GETRANGE', 's', '0', '3'), ('GETRANGE', 's', '-3', '-1'),
        ('GETRANGE', 's', '0', '-1'), ('GETRANGE', 's', '10', '100'), ('GETRANGE', 's', '5', '2'),
        ('GETRANGE', 's', '-100', '-200'), ('GETRANGE', 's', '-1', '-5'), ('GETRANGE', 'nokey', '0', '-1'),
        ('GETRANGE', 's', 'x', '1'), ('GETRANGE', 's', '0'), ('SUBSTR', 's', '1', '2'),
        ('SET', 'num', '12345'), ('GETRANGE', 'num', '1', '2'),
        ('RPUSH', 'l', 'x'), ('SETRANGE', 'l', '0', 'a'), ('GETRANGE', 'l', '0', '1'),
        ('COPY', 'nokey', 'x'), ('SET', 'a', 'v1'), ('SET', 'b', 'v2'), ('COPY', 'a', 'b'), ('GET', 'b'),
        ('COPY', 'a', 'b', 'REPLACE'), ('GET', 'b'), ('COPY', 'a', 'a'), ('COPY', 'a', 'a', 'DB', '1'),
        ('SELECT', '1'), ('GET', 'a'), ('SELECT', '0'), ('COPY', 'a', 'a', 'DB', '1'), ('COPY', 'a', 'c', 'DB', '16'),
        ('COPY', 'a', 'c', 'DB', '-1'), ('COPY', 'a', 'c', 'DB', 'x'), ('COPY', 'a', 'c', 'DB'), ('COPY', 'a', 'c', 'BAD'),
        ('SET', 't', 'v', 'EX', '100'), ('COPY', 't', 't2'), ('TTL', 't2'),
        ('TOUCH', 'a', 'b', 'nokey', 'a'), ('TOUCH',),
        ('EXPIRETIME', 'nokey'), ('EXPIRETIME', 'a'), ('PEXPIRETIME', 'a'), ('PEXPIRETIME', 'nokey'),
        ('SET', 'x', 'v', 'PXAT', '4102444800123'), ('EXPIRETIME', 'x'), ('PEXPIRETIME', 'x'),
        ('GETEX', 'nokey'), ('GETEX', 'a'), ('TTL', 'a'), ('GETEX', 'a', 'EX', '100'), ('TTL', 'a'),
        ('GETEX', 'a', 'PERSIST'), ('TTL', 'a'), ('GETEX', 'a', 'PX', '100000'), ('TTL', 'a'),
        ('GETEX', 'a', 'EXAT', '4102444800'), ('EXPIRETIME', 'a'), ('GETEX', 'a', 'PXAT', '4102444800999'),
        ('PEXPIRETIME', 'a'), ('GETEX', 'a', 'EX', '0'), ('GETEX', 'a', 'EX', '-1'), ('GETEX', 'a', 'EX', 'x'),
        ('GETEX', 'a', 'EX', '9223372036854775807'), ('GETEX', 'a', 'EX'), ('GETEX', 'a', 'EX', '1', 'PX', '1'),
        ('GETEX', 'a', 'BAD'), ('GETEX', 'a', 'EXAT', '1'), ('EXISTS', 'a'), ('GETEX', 'l'),
    ]
    run('strings', cmds)


def scans():
    flush()
    cmds = [
        ('HSET', 'h', 'f1', 'v1', 'f2', 'v2', 'g', 'v3'), ('HSCAN', 'h', '0'), ('HSCAN', 'h', '0', 'MATCH', 'f*'),
        ('HSCAN', 'h', '0', 'COUNT', '1'), ('HSCAN', 'h', '0', 'NOVALUES'), ('HSCAN', 'h', 'x'),
        ('HSCAN', 'h', '0', 'COUNT', '0'), ('HSCAN', 'h', '0', 'COUNT', 'x'), ('HSCAN', 'h', '0', 'BAD'),
        ('HSCAN', 'h', '0', 'MATCH'), ('HSCAN', 'h', '5'), ('HSCAN', 'nokey', '0'),
        ('SADD', 's', 'a', 'b', 'ab'), ('SSCAN', 's', '0'), ('SSCAN', 's', '0', 'MATCH', 'a*'),
        ('SSCAN', 's', '0', 'NOVALUES'), ('SSCAN', 's', 'x'), ('SSCAN', 'h', '0'),
        ('SET', 'str', 'v'), ('HSCAN', 'str', '0'), ('SCAN', 'x'), ('SCAN', '0', 'NOVALUES'),
        ('HSET', 'o', 'f', 'v'), ('HRANDFIELD', 'o'), ('HRANDFIELD', 'o', '5'), ('HRANDFIELD', 'o', '-3'),
        ('HRANDFIELD', 'o', '5', 'WITHVALUES'), ('HRANDFIELD', 'o', '-2', 'WITHVALUES'), ('HRANDFIELD', 'o', '0'),
        ('HRANDFIELD', 'nokey'), ('HRANDFIELD', 'nokey', '1'), ('HRANDFIELD', 'o', 'x'),
        ('HRANDFIELD', 'o', '1', 'BAD'), ('HRANDFIELD', 'o', '1', 'WITHVALUES', 'x'), ('HRANDFIELD', 'str'),
        ('HRANDFIELD', 'o', '-9223372036854775808', 'WITHVALUES'),
        ('HSTRLEN', 'h', 'f1'), ('HSTRLEN', 'h', 'nosuch'), ('HSTRLEN', 'nokey', 'f'), ('HSTRLEN', 'str', 'f'),
    ]
    run('scans', cmds)
    run('scans3', [('HRANDFIELD', 'o', '5', 'WITHVALUES'), ('HSCAN', 'o', '0'), ('SSCAN', 's', '0'),
                   ('SINTER', 's'), ('SUNION', 's'), ('SDIFF', 's', 'nokey'), ('SMISMEMBER', 's', 'a', 'z'),
                   ('SRANDMEMBER', 'nokey', '2'), ('SPOP', 'nokey', '2')], proto=3)


def propagation():
    flush()
    r = Conn()
    r.cmd('PING')
    r.send('PSYNC', '?', '-1')
    chunks = b''
    def drain(t=0.5):
        got = b''
        end = time.time() + t
        while time.time() < end:
            try:
                r.s.settimeout(0.1)
                d = r.s.recv(1 << 20)
                if not d:
                    break
                got += d
            except socket.timeout:
                pass
        return got
    drain(2.0)
    c = Conn()
    res = []
    def do(*a):
        rep = c.cmd(*a)
        res.append([[str(x) for x in a], esc(rep), esc(drain(0.3))])
    do('SADD', 's', 'a')
    do('SPOP', 's')
    do('SPOP', 's')
    do('SADD', 't', 'a', 'b', 'c')
    do('SPOP', 't', '10')
    do('SPOP', 't', '1')
    do('SADD', 'u', 'a', 'b', 'c')
    do('SPOP', 'u', '0')
    do('SRANDMEMBER', 'u')
    do('SADD', 'x', '1', '2')
    do('SINTERSTORE', 'd', 'x', 'x')
    do('SINTERSTORE', 'd', 'x', 'nokey')
    do('SINTERSTORE', 'd', 'x', 'nokey')
    do('SMOVE', 'x', 'y', '1')
    do('SMOVE', 'x', 'y', '99')
    do('SET', 'k', 'v')
    do('SETRANGE', 'k', '1', 'z')
    do('SETRANGE', 'k', '0', '')
    do('GETRANGE', 'k', '0', '1')
    do('COPY', 'k', 'k2')
    do('COPY', 'k', 'k2')
    do('COPY', 'k', 'k2', 'REPLACE', 'DB', '2')
    do('TOUCH', 'k')
    do('GETEX', 'k')
    do('GETEX', 'k', 'PERSIST')
    do('GETEX', 'k', 'EX', '100')
    do('GETEX', 'k', 'PERSIST')
    do('GETEX', 'k', 'EXAT', '1')
    do('BITFIELD', 'bf', 'GET', 'u8', '0')
    do('BITFIELD', 'bf', 'SET', 'u8', '0', '1', 'INCRBY', 'u8', '0', '1')
    do('BITFIELD', 'bf', 'OVERFLOW', 'FAIL', 'INCRBY', 'u8', '0', '1000')
    do('ACL', 'SETUSER', 'p', '(~a +get)')
    do('ACL', 'DELUSER', 'p')
    out['propagation'] = res
    r.close()
    c.close()


for step in sys.argv[2].split(','):
    {'selectors': selectors, 'bitfield': bitfield, 'sets': sets, 'strings': strings, 'scans': scans,
     'propagation': propagation}[step]()
    with open(sys.argv[1] + '/' + step + '.json', 'w') as f:
        json.dump(out, f, indent=0, ensure_ascii=True)
    out.clear()
    print(step, 'done')
