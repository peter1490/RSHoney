#!/usr/bin/env python3
"""S6 survey of the Redis 8.12.2 reference: replication stream and keepalives, ACL rules,
memory units, sorted sets, streams, bitmaps, HyperLogLog, blocking commands, OBJECT and
MEMORY USAGE, WATCH, READONLY while a replica. Replies are kept escaped; nothing local."""
import json, socket, sys, threading, time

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

def run(name, cmds, proto=2, conn=None):
    c = conn or Conn(proto)
    res = []
    for cm in cmds:
        r = c.cmd(*cm)
        res.append([[x if isinstance(x, str) else str(x) for x in cm], None if r is None else esc(r)])
    out[name] = res
    if conn is None:
        c.close()

def flush():
    c = Conn()
    c.cmd('FLUSHALL')
    c.close()

# ---- replication ---------------------------------------------------------------------------

def replication(capa_eof):
    flush()
    r = Conn()
    log = []
    hs = [('PING',), ('REPLCONF', 'listening-port', '7777')]
    if capa_eof:
        hs.append(('REPLCONF', 'capa', 'eof', 'capa', 'psync2'))
    for h in hs:
        log.append([list(h), esc(r.cmd(*h))])
    chunks = []
    stop = threading.Event()
    t0 = time.time()
    def reader():
        r.s.settimeout(0.05)
        while not stop.is_set():
            try:
                d = r.s.recv(1 << 20)
                if not d:
                    chunks.append((round(time.time()-t0, 2), b'<closed>'))
                    return
                chunks.append((round(time.time()-t0, 2), d))
            except socket.timeout:
                pass
    r.send('PSYNC', '?', '-1')
    th = threading.Thread(target=reader, daemon=True)
    th.start()
    time.sleep(7.5 if capa_eof else 1.5)
    def mark(label):
        time.sleep(0.25)
        chunks.append((round(time.time()-t0, 2), b'##' + label.encode()))
    mark('synced')
    c = Conn()
    info = []
    def do(*a):
        rep = c.cmd(*a)
        info.append([[str(x) for x in a], esc(rep)])
        mark(' '.join(str(x) for x in a))
    do('SET', 'k1', 'v1')
    do('SET', 'k2', 'v2', 'EX', '100')
    do('SET', 'k3', 'v3', 'PX', '500000')
    do('SET', 'k4', 'v4', 'EXAT', '1999999999')
    do('SET', 'k1', 'x', 'NX')
    do('SET', 'k1', 'y', 'GET')
    do('SET', 'k1', 'z', 'KEEPTTL')
    do('SETNX', 'k5', 'v5')
    do('SETNX', 'k5', 'v6')
    do('SETEX', 'k6', '100', 'v')
    do('PSETEX', 'k7', '100000', 'v')
    do('GETSET', 'k1', 'new')
    do('GETDEL', 'k5')
    do('GETDEL', 'nokey')
    do('MSET', 'a', '1', 'b', '2')
    do('INCR', 'n')
    do('INCRBY', 'n', '5')
    do('DECR', 'n')
    do('APPEND', 'a', 'x')
    do('DEL', 'nokey')
    do('DEL', 'a', 'nokey')
    do('UNLINK', 'b')
    do('EXPIRE', 'k2', '200')
    do('PEXPIRE', 'k2', '200000')
    do('EXPIRE', 'k2', '100', 'NX')
    do('EXPIRE', 'nokey', '100')
    do('PERSIST', 'k2')
    do('PERSIST', 'k2')
    do('EXPIRE', 'k2', '-1')
    do('RENAME', 'k1', 'k9')
    do('HSET', 'h', 'f', '1', 'g', '2')
    do('HSET', 'h', 'f', '1')
    do('HSETNX', 'h', 'z', '1')
    do('HINCRBY', 'h', 'f', '2')
    do('HDEL', 'h', 'nosuch')
    do('HDEL', 'h', 'g')
    do('LPUSH', 'l', '1', '2', '3', '4', '5')
    do('RPUSH', 'l', '6')
    do('LPOP', 'l')
    do('RPOP', 'l', '2')
    do('SADD', 's', 'a', 'b', 'c', 'd')
    do('SADD', 's', 'a')
    do('SREM', 's', 'a')
    do('SREM', 's', 'nosuch')
    do('SELECT', '3')
    do('SET', 'db3key', 'v')
    do('SELECT', '0')
    do('SET', 'k10', 'v')
    do('MULTI')
    do('SET', 'm1', '1')
    do('INCR', 'm1')
    do('EXEC')
    do('MULTI')
    do('GET', 'm1')
    do('EXEC')
    do('MULTI')
    do('SET', 'm2', '1')
    do('EXEC')
    do('LPUSH', 'k10', 'x')
    do('GET', 'k10')
    do('PUBLISH', 'ch', 'hi')
    do('FLUSHDB')
    do('FLUSHALL')
    do('SAVE')
    # ACK handling
    r.send('REPLCONF', 'ACK', '0')
    mark('ACK-0')
    do('INFO', 'replication')
    do('ROLE')
    time.sleep(2.2)
    do('INFO', 'replication')
    r.send('REPLCONF', 'ACK', '100')
    mark('ACK-100')
    do('INFO', 'replication')
    do('ROLE')
    r.send('REPLCONF', 'GETACK', '*')
    mark('replica GETACK')
    r.send('REPLCONF', 'nosuch', 'x')
    mark('replica REPLCONF bad')
    do('INFO', 'replication')
    time.sleep(11)
    mark('after-wait')
    do('INFO', 'replication')
    do('SET', 'late', '1')
    do('CLIENT', 'LIST', 'TYPE', 'replica')
    do('CLIENT', 'KILL', 'TYPE', 'replica')
    do('INFO', 'replication')
    do('ROLE')
    stop.set()
    th.join()
    r.close()
    c.close()
    out['replication_eof' if capa_eof else 'replication_disk'] = {
        'handshake': log, 'stream': [[t, esc(d)] for t, d in chunks], 'writer': info}

def replica_commands():
    res = []
    for cm in [('PING',), ('GET', 'k'), ('SET', 'k', 'v'), ('REPLCONF', 'ACK', '0'),
               ('REPLCONF', 'listening-port', '1'), ('REPLCONF', 'nosuch', 'x'), ('NOSUCH',),
               ('SELECT', '1'), ('CLIENT', 'SETNAME', 'x'), ('INFO', 'server'), ('PSYNC', '?', '-1'),
               ('SYNC',), ('GET',), ('AUTH', 'x'), ('QUIT',), ('MULTI',), ('SUBSCRIBE', 'c'),
               ('CONFIG', 'GET', 'dir'), ('PUBLISH', 'c', 'm'), ('WATCH', 'k'), ('BLPOP', 'k', '0.1')]:
        flush()
        r = Conn()
        r.cmd('PING')
        r.send('PSYNC', '?', '-1')
        r.s.settimeout(3)
        got = b''
        t = time.time()
        while time.time() - t < 1.2:
            try:
                r.s.settimeout(0.3)
                d = r.s.recv(65536)
                if not d:
                    break
                got += d
            except socket.timeout:
                pass
        r.send(*cm)
        after = b''
        closed = False
        t = time.time()
        while time.time() - t < 1.0:
            try:
                r.s.settimeout(0.3)
                d = r.s.recv(65536)
                if not d:
                    closed = True
                    break
                after += d
            except socket.timeout:
                pass
        res.append([list(cm), esc(after), closed])
        r.close()
    out['replica_commands'] = res

def more():
    flush()
    vals = ['1e-7', '1.5e-7', '0.000001', '0.0000012', '1.5e17', '1e19', '2.5e19', '1e20', '9.3e18',
            '123456.789', '1e-10', '5e-324', '1.7976931348623157e308', '-2.5e-8', '4611686018427387904',
            '1e18', '12345678901234567890', '-1e22', '100', '-100.25', '0.000000123456', '3.14159265358979',
            '1e-6', '1e-5', '12e15', '1.25e22', '7.5e-9']
    cmds = []
    for i, v in enumerate(vals):
        cmds += [('ZADD', 'fz', v, 'm%d' % i), ('ZSCORE', 'fz', 'm%d' % i)]
    cmds += [('ZADD', 'fz', 'INCR', '0x10', 'hx'), ('ZADD', 'fz', ' 1', 'sp'), ('ZADD', 'fz', '+inf', 'pi'),
             ('ZADD', 'fz', 'Infinity', 'pj'), ('ZSCORE', 'fz', 'pj'), ('ZADD', 'fz', '1_000', 'u')]
    run('floats', cmds)
    flush()
    cmds = []
    for klen in (1, 2, 10, 20, 30, 31, 32, 40):
        k = 'k' * klen
        for vlen in range(0, 46):
            if 23 + klen + vlen < 52 and vlen % 8 != 0:
                continue
            cmds += [('SET', k, 'v' * vlen), ('OBJECT', 'ENCODING', k), ('MEMORY', 'USAGE', k)]
    for vlen in (64, 100, 128, 200, 255, 256, 500, 4000, 100000):
        cmds += [('SET', 'r', 'v' * vlen), ('MEMORY', 'USAGE', 'r')]
    cmds += [('SET', 'x' * 100, 'v'), ('MEMORY', 'USAGE', 'x' * 100), ('SET', 'x' * 300, '1'), ('MEMORY', 'USAGE', 'x' * 300),
             ('SET', 't', 'v', 'EX', '100'), ('MEMORY', 'USAGE', 't'), ('OBJECT', 'ENCODING', 't'),
             ('APPEND', 'ap', 'abc'), ('OBJECT', 'ENCODING', 'ap'), ('MEMORY', 'USAGE', 'ap'),
             ('SETRANGE', 'sr', '0', 'ab'), ('OBJECT', 'ENCODING', 'sr'), ('MEMORY', 'USAGE', 'sr'),
             ('SETBIT', 'bb', '7', '1'), ('OBJECT', 'ENCODING', 'bb'), ('MEMORY', 'USAGE', 'bb'),
             ('SETBIT', 'bc', '10000', '1'), ('OBJECT', 'ENCODING', 'bc'), ('MEMORY', 'USAGE', 'bc'),
             ('PFADD', 'pf', 'a'), ('MEMORY', 'USAGE', 'pf'), ('INCRBY', 'cnt', '41'), ('OBJECT', 'ENCODING', 'cnt'),
             ('SET', 'num', '3.0'), ('INCRBYFLOAT', 'num', '1.5'), ('OBJECT', 'ENCODING', 'num'), ('GET', 'num')]
    run('strings_mem', cmds)
    flush()
    def fill(key, verb, n, width=None):
        c = Conn()
        args = []
        for i in range(n):
            m = ('m%d' % i) if width is None else ('%0*d' % (width, i))
            if verb == 'ZADD':
                args += [str(i), m]
            elif verb == 'HSET':
                args += [m, 'v']
            else:
                args.append(m)
        r = c.cmd(verb, key, *args, timeout=10)
        c.close()
        return r
    res = []
    for verb, sizes in (('HSET', (128, 129, 512, 513)), ('ZADD', (128, 129)), ('SADD', (128, 129, 512, 513)), ('RPUSH', (128, 129, 400, 800, 1000))):
        for n in sizes:
            flush()
            fill('k', verb, n)
            c = Conn()
            res.append([verb, n, 'm', esc(c.cmd('OBJECT', 'ENCODING', 'k')), esc(c.cmd('MEMORY', 'USAGE', 'k'))])
            c.close()
    for n in (128, 129, 512, 513):
        flush()
        c = Conn()
        c.cmd('SADD', 'k', *[str(i) for i in range(n)])
        res.append(['SADDint', n, '', esc(c.cmd('OBJECT', 'ENCODING', 'k')), esc(c.cmd('MEMORY', 'USAGE', 'k'))])
        c.close()
    for n in (8000, 8150, 8185, 8200, 8300):
        flush()
        c = Conn()
        c.cmd('RPUSH', 'k', 'x' * n)
        res.append(['RPUSHbig', n, '', esc(c.cmd('OBJECT', 'ENCODING', 'k')), esc(c.cmd('MEMORY', 'USAGE', 'k'))])
        c.close()
    flush()
    c = Conn()
    c.cmd('SADD', 'k', 'a'); c.cmd('SADD', 'k', '1')
    res.append(['SADDmix', 0, '', esc(c.cmd('OBJECT', 'ENCODING', 'k')), esc(c.cmd('MEMORY', 'USAGE', 'k'))])
    c.cmd('SADD', 'i', '1', '2', '100000'); res.append(['intset32', 0, '', esc(c.cmd('OBJECT', 'ENCODING', 'i')), esc(c.cmd('MEMORY', 'USAGE', 'i'))])
    c.cmd('SADD', 'j', '1', '5000000000'); res.append(['intset64', 0, '', esc(c.cmd('OBJECT', 'ENCODING', 'j')), esc(c.cmd('MEMORY', 'USAGE', 'j'))])
    c.cmd('HSET', 'h', 'f', '123456', 'g', '-5000', 'i', '100000000000'); res.append(['hashint', 0, '', esc(c.cmd('OBJECT', 'ENCODING', 'h')), esc(c.cmd('MEMORY', 'USAGE', 'h'))])
    c.cmd('RPUSH', 'l', '0', '127', '128', '4095', '4096', '32767', '32768', '8388607', '8388608', '2147483647', '2147483648', '-1', '-4096', '-4097', '9223372036854775807', '007', '-0', 'x' * 63, 'y' * 64, 'z' * 127, 'w' * 4095)
    res.append(['lpenc', 0, '', esc(c.cmd('OBJECT', 'ENCODING', 'l')), esc(c.cmd('MEMORY', 'USAGE', 'l'))])
    c.close()
    out['encodings'] = res

def extra():
    flush()
    cmds = [('SET', 'x', 'abc'), ('SET', 'y', 'ABCD'), ('SET', 'z', 'a')]
    for op in ('DIFF', 'DIFF1', 'ANDOR', 'ONE'):
        cmds += [('BITOP', op, 'd', 'x', 'y', 'z'), ('GET', 'd'), ('BITOP', op, 'd', 'x')]
    cmds += [('XADD', 's', '99999999999999-5', 'a', 'b'), ('XADD', 's', '*', 'a', 'b'), ('XADD', 's', '*', 'c', 'd'),
             ('XADD', 't', '5-1', 'a', 'b'), ('XADD', 't', 'MINID', '6-0', '7-1', 'a', 'b'), ('XLEN', 't'),
             ('XADD', 't', 'MAXLEN', '=', '1', '8-1', 'a', 'b'), ('XLEN', 't'),
             ('XADD', 't', '18446744073709551615-18446744073709551615', 'a', 'b'), ('XADD', 't', '*', 'a', 'b'),
             ('XADD', 'u', '18446744073709551615-*', 'a', 'b'),
             ('SET', 'i', 'v'), ('OBJECT', 'IDLETIME', 'i'),
             ('PFADD', 'h1', 'a'), ('STRLEN', 'h1'), ('GET', 'h1'), ('MEMORY', 'USAGE', 'h1'),
             ('ZADD', 'z1', '1', 'a'), ('EXPIRE', 'z1', '100'), ('MEMORY', 'USAGE', 'z1'),
             ('SETRANGE', 'sr', '10', 'ab'), ('GET', 'sr'), ('GETRANGE', 'sr', '0', '-1'),
             ('COPY', 'x', 'x2'), ('GET', 'x2'), ('TOUCH', 'x', 'nokey'), ('EXPIRETIME', 'x'),
             ('GETEX', 'x', 'EX', '10'), ('SUBSTR', 'x', '0', '1'), ('LCS', 'x', 'y'),
             ('SINTER', 'nokey'), ('SCARD', 'nokey'), ('HRANDFIELD', 'nokey'), ('HSCAN', 'nokey', '0'),
             ('ZSCAN', 'nokey', '0'), ('SSCAN', 'nokey', '0')]
    run('extra', cmds)
    time.sleep(2.1)
    run('idle', [('OBJECT', 'IDLETIME', 'i'), ('OBJECT', 'IDLETIME', 'x'), ('GET', 'i'), ('OBJECT', 'IDLETIME', 'i')])
    flush()

# ---- ACL -----------------------------------------------------------------------------------

def acl():
    bad = ['+nosuchcommand', '+@nosuchcat', '-nosuchcommand', '-@nosuchcat', 'foo', '~', '>', '<', '&',
           '%X~a', '%~a', '%R', '#nothex', '#abcd', '!abcd', '+get|nosub', '+config|', '+|get',
           '(+get', 'on off', '~*~', 'allchannels &x', '<nosuch', '!0000000000000000000000000000000000000000000000000000000000000000',
           '', ' ', '+get set', '~a b', 'resetpass x', 'clearselectors', '(~a +get)']
    c = Conn()
    res = []
    for i, rule in enumerate(bad):
        r = c.cmd('ACL', 'SETUSER', 'bad%d' % i, *rule.split(' ') if rule.strip() else [rule])
        res.append([rule, esc(r)])
        g = c.cmd('ACL', 'GETUSER', 'bad%d' % i)
        res.append([rule + ' getuser', esc(g)])
        c.cmd('ACL', 'DELUSER', 'bad%d' % i)
    out['acl_bad'] = res
    run('acl_users', [
        ('ACL', 'SETUSER', 'newu'), ('ACL', 'GETUSER', 'newu'), ('ACL', 'LIST'),
        ('ACL', 'SETUSER', 'u2', 'on', '>pw', '~cache:*', '&chan:*', '+get', '+set', '-@dangerous'),
        ('ACL', 'GETUSER', 'u2'), ('ACL', 'LIST'),
        ('ACL', 'SETUSER', 'u3', 'on', 'nopass', '+@all', '-config', '+config|get', '%R~ro:*', '%W~wo:*', '~a', 'allchannels'),
        ('ACL', 'GETUSER', 'u3'), ('ACL', 'LIST'),
        ('ACL', 'SETUSER', 'u4', '+@read', '+@write', '-@all', '+ping', 'resetkeys', 'sanitize-payload'),
        ('ACL', 'GETUSER', 'u4'),
        ('ACL', 'SETUSER', 'u5', '-get', '+get', '-get', '~*', '&*', '>a', '>b', '>a'),
        ('ACL', 'GETUSER', 'u5'),
        ('ACL', 'SETUSER', 'u6', 'allcommands', 'allkeys', 'nocommands', 'off'),
        ('ACL', 'GETUSER', 'u6'),
        ('ACL', 'USERS'),
        ('ACL', 'DELUSER', 'default'), ('ACL', 'DELUSER', 'nosuch'),
        ('ACL', 'SETUSER', 'with space'),
        ('ACL', 'SETUSER', 'u u', 'on'),
        ('ACL', 'DELUSER', 'newu', 'u2', 'u3', 'u4', 'u5', 'u6'),
    ])

# ---- memory units --------------------------------------------------------------------------

def memory_units():
    cmds = []
    for v in ['1b', '1B', '1k', '1K', '1kb', '1KB', '1Kb', '1m', '1mb', '1MB', '1g', '1gb', '1GB',
              '2t', '1tb', '1kbb', '1 kb', '1.5kb', '-1', '-1kb', 'kb', '', '0x10', '010', '+5',
              ' 5', '5 ', '1e3', '99999999999999999999', '18446744073709551615', '17179869184gb', '123']:
        cmds += [('CONFIG', 'SET', 'maxmemory', v), ('CONFIG', 'GET', 'maxmemory')]
        cmds += [('CONFIG', 'SET', 'maxmemory', '0')]
    cmds += [('CONFIG', 'SET', 'repl-backlog-size', '1mb'), ('CONFIG', 'GET', 'repl-backlog-size'),
             ('CONFIG', 'SET', 'repl-backlog-size', '1kbb'), ('CONFIG', 'SET', 'repl-backlog-size', '1')]
    cmds += [('CONFIG', 'GET', 'repl-backlog-size'), ('CONFIG', 'SET', 'repl-backlog-size', '1mb'),
             ('CONFIG', 'SET', 'proto-max-bulk-len', '1mb'), ('CONFIG', 'GET', 'proto-max-bulk-len'),
             ('CONFIG', 'SET', 'proto-max-bulk-len', '10'),
             ('CONFIG', 'SET', 'proto-max-bulk-len', '512mb'), ('CONFIG', 'GET', 'proto-max-bulk-len')]
    run('memory_units', cmds)

# ---- sorted sets ----------------------------------------------------------------------------

def zsets():
    flush()
    for proto in (2, 3):
        flush()
        cmds = [
            ('ZADD', 'z', '1', 'a', '2', 'b', '3', 'c'), ('ZADD', 'z', 'NX', '9', 'a', '4', 'd'),
            ('ZADD', 'z', 'XX', '10', 'a', '5', 'e'), ('ZADD', 'z', 'GT', 'CH', '5', 'a', '20', 'b'),
            ('ZADD', 'z', 'LT', 'CH', '5', 'a', '30', 'c'), ('ZADD', 'z', 'CH', '6', 'a', '7', 'f'),
            ('ZADD', 'z', 'INCR', '1.5', 'a'), ('ZADD', 'z', 'NX', 'INCR', '1', 'a'),
            ('ZADD', 'z', 'XX', 'INCR', '1', 'nokey'), ('ZADD', 'z', 'NX', 'XX', '1', 'a'),
            ('ZADD', 'z', 'GT', 'LT', '1', 'a'), ('ZADD', 'z', 'INCR', '1', 'a', '2', 'b'),
            ('ZADD', 'z', 'one', 'a'), ('ZADD', 'z', 'nan', 'a'), ('ZADD', 'z', '1', 'a', '2'),
            ('ZADD', 'z'), ('ZADD', 'z', 'CH'), ('ZADD', 'z', 'XX', 'CH', '1', 'zz'),
            ('ZADD', 'nz', 'XX', '1', 'a'), ('EXISTS', 'nz'),
            ('ZSCORE', 'z', 'a'), ('ZSCORE', 'z', 'nosuch'), ('ZSCORE', 'nokey', 'a'),
            ('ZCARD', 'z'), ('ZCARD', 'nokey'),
            ('ZRANK', 'z', 'a'), ('ZREVRANK', 'z', 'a'), ('ZRANK', 'z', 'a', 'WITHSCORE'),
            ('ZRANK', 'z', 'nosuch'), ('ZRANK', 'z', 'nosuch', 'WITHSCORE'), ('ZRANK', 'z', 'a', 'BAD'),
            ('ZRANGE', 'z', '0', '-1'), ('ZRANGE', 'z', '0', '-1', 'WITHSCORES'),
            ('ZRANGE', 'z', '0', '1', 'REV'), ('ZRANGE', 'z', '(1', '+inf', 'BYSCORE'),
            ('ZRANGE', 'z', '-inf', '+inf', 'BYSCORE', 'LIMIT', '1', '2', 'WITHSCORES'),
            ('ZRANGE', 'z', '+inf', '-inf', 'BYSCORE', 'REV'),
            ('ZRANGE', 'z', '-', '+', 'BYLEX'), ('ZRANGE', 'z', '0', '-1', 'LIMIT', '0', '1'),
            ('ZRANGE', 'z', '0', '-1', 'BYSCORE', 'BYLEX'), ('ZRANGE', 'z', 'a', 'b'),
            ('ZRANGE', 'z', '(a', 'x', 'BYLEX', 'WITHSCORES'), ('ZRANGE', 'nokey', '0', '-1'),
            ('ZREVRANGE', 'z', '0', '-1', 'WITHSCORES'), ('ZRANGEBYSCORE', 'z', '2', '8'),
            ('ZRANGEBYSCORE', 'z', '-inf', '+inf', 'WITHSCORES', 'LIMIT', '0', '-1'),
            ('ZREVRANGEBYSCORE', 'z', '+inf', '-inf'), ('ZRANGEBYLEX', 'z', '-', '+'),
            ('ZRANGEBYSCORE', 'z', 'x', '1'), ('ZRANGEBYLEX', 'z', 'a', '+'),
            ('ZCOUNT', 'z', '-inf', '+inf'), ('ZCOUNT', 'z', '(1', '8'), ('ZCOUNT', 'z', 'x', '1'),
            ('ZLEXCOUNT', 'z', '-', '+'),
            ('ZINCRBY', 'z', '2.5', 'a'), ('ZINCRBY', 'z', 'x', 'a'), ('ZINCRBY', 'nz', '1', 'm'),
            ('ZMSCORE', 'z', 'a', 'nosuch', 'b'), ('ZREM', 'z', 'a', 'nosuch'), ('ZREM', 'nokey', 'a'),
            ('ZPOPMIN', 'z'), ('ZPOPMAX', 'z', '2'), ('ZPOPMIN', 'nokey'), ('ZPOPMIN', 'z', '-1'),
            ('TYPE', 'z'), ('OBJECT', 'ENCODING', 'z'),
            ('SET', 'str', 'v'), ('ZADD', 'str', '1', 'a'), ('ZCARD', 'str'),
            ('ZADD', 'f', 'inf', 'pinf', '-inf', 'ninf', '-0', 'nz', '0', 'z', '1.1', 'x', '0.1', 'y',
             '1e17', 'big', '1e21', 'huge', '3e-7', 'small', '17.0', 'int', '1.5e300', 'e300', '123456789012', 'i12',
             '-1.5', 'neg', '0.30000000000000004', 'pt'),
            ('ZRANGE', 'f', '0', '-1', 'WITHSCORES'),
            ('ZINCRBY', 'f', 'inf', 'ninf'),
            ('DEL', 'z'), ('ZRANGE', 'z', '0', '-1'),
        ]
        run('zsets_resp%d' % proto, cmds, proto=proto)

# ---- streams --------------------------------------------------------------------------------

def streams():
    for proto in (2, 3):
        flush()
        cmds = [
            ('XADD', 'st', '1-1', 'a', '1'), ('XADD', 'st', '1-2', 'b', '2', 'c', '3'),
            ('XADD', 'st', '1-1', 'a', '1'), ('XADD', 'st', '0-0', 'a', '1'), ('XADD', 'st', '2', 'd', '4'),
            ('XADD', 'st', '2-*', 'e', '5'), ('XADD', 'st', 'bad', 'a', '1'), ('XADD', 'st', '5-5', 'a'),
            ('XADD', 'st'), ('XADD', 'nostream', 'NOMKSTREAM', '*', 'a', '1'),
            ('XLEN', 'st'), ('XLEN', 'nokey'), ('XRANGE', 'st', '-', '+'), ('XRANGE', 'st', '1', '1'),
            ('XRANGE', 'st', '(1-1', '+'), ('XRANGE', 'st', '-', '+', 'COUNT', '1'),
            ('XREVRANGE', 'st', '+', '-'), ('XREVRANGE', 'st', '+', '-', 'COUNT', '2'),
            ('XRANGE', 'nokey', '-', '+'), ('XRANGE', 'st', 'x', '+'),
            ('XREAD', 'STREAMS', 'st', '0'), ('XREAD', 'COUNT', '1', 'STREAMS', 'st', '1-1'),
            ('XREAD', 'STREAMS', 'st', '$'), ('XREAD', 'STREAMS', 'st', '99'),
            ('XREAD', 'STREAMS', 'nokey', '0'), ('XREAD', 'STREAMS', 'st'),
            ('XREAD', 'BLOCK', '100', 'STREAMS', 'st', '$'),
            ('XREAD', 'BLOCK', 'x', 'STREAMS', 'st', '$'), ('XREAD', 'BLOCK', '-1', 'STREAMS', 'st', '$'),
            ('XDEL', 'st', '1-1', '9-9'), ('XLEN', 'st'),
            ('XTRIM', 'st', 'MAXLEN', '2'), ('XRANGE', 'st', '-', '+'),
            ('XTRIM', 'st', 'MINID', '2-1'), ('XTRIM', 'st', 'MAXLEN', '~', '1'), ('XLEN', 'st'),
            ('XDEL', 'st', '2-1'), ('EXISTS', 'st'), ('XLEN', 'st'), ('TYPE', 'st'),
            ('XADD', 'st', 'MAXLEN', '1', '3-1', 'a', 'b'), ('XRANGE', 'st', '-', '+'),
            ('XADD', 'st', '2-9', 'a', '1'), ('XINFO', 'STREAM', 'st'),
            ('XGROUP', 'CREATE', 'st', 'g1', '$'), ('XREADGROUP', 'GROUP', 'g1', 'c', 'STREAMS', 'st', '>'),
            ('OBJECT', 'ENCODING', 'st'),
            ('SET', 'str', 'v'), ('XADD', 'str', '*', 'a', 'b'), ('XLEN', 'str'),
        ]
        run('streams_resp%d' % proto, cmds, proto=proto)
    flush()
    c = Conn()
    ids = []
    for i in range(3):
        ids.append(esc(c.cmd('XADD', 'auto', '*', 'f', str(i))))
    ids.append(esc(c.cmd('XADD', 'auto', '*', 'f', 'x')))
    out['stream_auto_ids'] = [ids, int(time.time() * 1000)]
    c.close()

# ---- bitmaps --------------------------------------------------------------------------------

def bitmaps():
    flush()
    run('bitmaps', [
        ('SETBIT', 'b', '7', '1'), ('SETBIT', 'b', '7', '0'), ('SETBIT', 'b', '100', '1'), ('STRLEN', 'b'),
        ('GET', 'b'), ('GETBIT', 'b', '100'), ('GETBIT', 'b', '9999'), ('GETBIT', 'nokey', '0'),
        ('SETBIT', 'b', '-1', '1'), ('SETBIT', 'b', 'x', '1'), ('SETBIT', 'b', '0', '2'),
        ('SETBIT', 'b', '4294967296', '1'), ('GETBIT', 'b', '4294967296'),
        ('SET', 'f', 'foobar'), ('BITCOUNT', 'f'), ('BITCOUNT', 'f', '0', '0'), ('BITCOUNT', 'f', '1', '1'),
        ('BITCOUNT', 'f', '-2', '-1'), ('BITCOUNT', 'f', '5', '30', 'BIT'), ('BITCOUNT', 'f', '0', '1', 'BYTE'),
        ('BITCOUNT', 'f', '1'), ('BITCOUNT', 'f', '0', '1', 'XX'), ('BITCOUNT', 'nokey'),
        ('BITCOUNT', 'f', '3', '1'), ('BITCOUNT', 'f', '100', '200'), ('BITCOUNT', 'f', 'a', '1'),
        ('BITPOS', 'f', '1'), ('BITPOS', 'f', '0'), ('BITPOS', 'f', '1', '2'), ('BITPOS', 'f', '1', '2', '3'),
        ('BITPOS', 'f', '1', '7', '15', 'BIT'), ('BITPOS', 'nokey', '1'), ('BITPOS', 'nokey', '0'),
        ('SET', 'ones', b'\xff\xff'), ('BITPOS', 'ones', '0'), ('BITPOS', 'ones', '0', '0'),
        ('BITPOS', 'ones', '0', '0', '-1'), ('BITPOS', 'f', '2'),
        ('SET', 'x', 'abc'), ('SET', 'y', 'ABCD'),
        ('BITOP', 'AND', 'd', 'x', 'y'), ('GET', 'd'), ('BITOP', 'OR', 'd', 'x', 'y'), ('GET', 'd'),
        ('BITOP', 'XOR', 'd', 'x', 'y'), ('GET', 'd'), ('BITOP', 'NOT', 'd', 'x'), ('GET', 'd'),
        ('BITOP', 'NOT', 'd', 'x', 'y'), ('BITOP', 'XXX', 'd', 'x'), ('BITOP', 'AND', 'd', 'nokey'),
        ('EXISTS', 'd'), ('BITOP', 'OR', 'd', 'x', 'nokey'), ('GET', 'd'),
        ('BITOP', 'DIFF', 'd', 'x', 'y'), ('BITOP', 'ONE', 'd', 'x', 'y'),
        ('LPUSH', 'l', 'a'), ('SETBIT', 'l', '1', '1'), ('BITCOUNT', 'l'),
        ('BITFIELD', 'bf', 'SET', 'u8', '0', '255', 'GET', 'u4', '0', 'INCRBY', 'i8', '0', '1'),
        ('BITFIELD', 'bf'), ('BITFIELD_RO', 'bf', 'GET', 'u8', '0'),
    ])

# ---- HyperLogLog -----------------------------------------------------------------------------

def hll():
    flush()
    cmds = [('PFADD', 'h', 'a', 'b', 'c'), ('PFADD', 'h', 'a'), ('PFADD', 'h'), ('PFADD', 'e'),
            ('PFCOUNT', 'h'), ('PFCOUNT', 'e'), ('PFCOUNT', 'nokey'), ('GET', 'h'), ('GET', 'e'),
            ('STRLEN', 'h'), ('TYPE', 'h'), ('OBJECT', 'ENCODING', 'h'),
            ('PFADD', 'g', 'c', 'd', 'e'), ('PFCOUNT', 'h', 'g'), ('PFMERGE', 'm', 'h', 'g'), ('PFCOUNT', 'm'),
            ('GET', 'm'), ('PFMERGE', 'm2'), ('GET', 'm2'), ('PFMERGE', 'm', 'nokey'),
            ('SET', 'str', 'notahll'), ('PFADD', 'str', 'a'), ('PFCOUNT', 'str'), ('PFMERGE', 'm3', 'str'),
            ('LPUSH', 'l', 'x'), ('PFADD', 'l', 'a'),
            ('APPEND', 'h', 'junk'), ('PFCOUNT', 'h'), ('GET', 'h')]
    cmds += [('PFADD', 'big', *['elem%d' % i for i in range(500)]), ('PFCOUNT', 'big'), ('GET', 'big'),
             ('PFADD', 'bigger', *['item:%d' % i for i in range(5000)]), ('PFCOUNT', 'bigger'),
             ('STRLEN', 'bigger'), ('PFADD', 'p', *['u%d' % i for i in range(100000)]), ('PFCOUNT', 'p'),
             ('STRLEN', 'p'), ('PFADD', 'q', 'x', 'y', 'z', 'w', 'v', 'u'), ('GET', 'q'),
             ('PFADD', 'bin', '\x00\x01\x02', '', 'héllo'), ('GET', 'bin')]
    for n in (10, 50, 100, 200, 1000, 10000):
        cmds += [('PFADD', 'n%d' % n, *['k-%d-%d' % (n, i) for i in range(n)]), ('PFCOUNT', 'n%d' % n),
                 ('STRLEN', 'n%d' % n)]
    run('hll', cmds)

# ---- blocking ---------------------------------------------------------------------------------

def blocking():
    for proto in (2, 3):
        flush()
        cmds = [('RPUSH', 'l', 'a', 'b', 'c'), ('BLPOP', 'l', '0'), ('BRPOP', 'l', '0'),
                ('BLPOP', 'nokey', 'l', '0'), ('EXISTS', 'l'),
                ('BLPOP', 'nokey', '0.1'), ('BRPOP', 'nokey', '0.1'), ('BLPOP', 'nokey', '-1'),
                ('BLPOP', 'nokey', 'x'), ('BLPOP', 'nokey'), ('BLPOP', 'nokey', '1e100'),
                ('RPUSH', 'src', '1', '2'), ('BLMOVE', 'src', 'dst', 'LEFT', 'RIGHT', '0'),
                ('LRANGE', 'dst', '0', '-1'), ('BLMOVE', 'nokey', 'dst', 'LEFT', 'RIGHT', '0.1'),
                ('BLMOVE', 'src', 'dst', 'UP', 'RIGHT', '0'), ('LMOVE', 'src', 'dst', 'RIGHT', 'LEFT'),
                ('LMOVE', 'nokey', 'dst', 'RIGHT', 'LEFT'), ('BRPOPLPUSH', 'dst', 'src', '0'),
                ('RPOPLPUSH', 'src', 'dst'), ('BRPOPLPUSH', 'nokey', 'dst', '0.1'),
                ('ZADD', 'z', '1', 'a', '2', 'b'), ('BZPOPMIN', 'z', '0'), ('BZPOPMAX', 'z', '0'),
                ('BZPOPMIN', 'z', '0.1'),
                ('BLMPOP', '0.1', '1', 'nokey', 'LEFT'), ('RPUSH', 'm', 'q', 'r'),
                ('BLMPOP', '0', '2', 'nokey', 'm', 'LEFT', 'COUNT', '5'), ('LMPOP', '1', 'm', 'LEFT'),
                ('BZMPOP', '0.1', '1', 'nz', 'MIN'), ('ZADD', 'z', '3', 'c'), ('ZMPOP', '1', 'z', 'MIN'),
                ('SET', 'str', 'v'), ('BLPOP', 'str', '0'), ('BLPOP', 'nokey', 'str', '0'),
                ('MULTI',), ('BLPOP', 'nokey', '0'), ('BZPOPMIN', 'nokey', '0'),
                ('BLMOVE', 'nokey', 'd', 'LEFT', 'LEFT', '0'), ('EXEC',),
                ('LINSERT', 'l', 'BEFORE', 'a', 'b'), ('RPUSH', 'x', 'y'), ('LINSERT', 'x', 'BEFORE', 'y', 'z'),
                ('LPOS', 'x', 'y'), ('LSET', 'x', '0', 'w'), ('LREM', 'x', '0', 'w'), ('LTRIM', 'x', '1', '0'),
                ('EXISTS', 'x')]
        run('blocking_resp%d' % proto, cmds, proto=proto)
    # timing of a timeout and waking by another client
    flush()
    a, b = Conn(), Conn()
    t = time.time()
    r = a.cmd('BLPOP', 'w', '0.5')
    out['blpop_timeout'] = [esc(r), round(time.time() - t, 2)]
    a.send('BLPOP', 'w', '0')
    time.sleep(0.2)
    pushed = b.cmd('RPUSH', 'w', 'v1', 'v2')
    got = a.read_one()
    out['blpop_woken'] = [esc(pushed), esc(got), esc(b.cmd('LRANGE', 'w', '0', '-1'))]
    a.send('BZPOPMIN', 'wz', '0')
    time.sleep(0.2)
    pushed = b.cmd('ZADD', 'wz', '2', 'b', '1', 'a')
    out['bzpop_woken'] = [esc(pushed), esc(a.read_one())]
    a.send('XREAD', 'BLOCK', '0', 'STREAMS', 'ws', '$')
    time.sleep(0.2)
    pushed = b.cmd('XADD', 'ws', '5-1', 'f', 'v')
    out['xread_woken'] = [esc(pushed), esc(a.read_one())]
    a.send('BLPOP', 'w2', '0')
    a.send('PING')
    time.sleep(0.2)
    b.cmd('RPUSH', 'w2', 'z')
    out['blpop_pipelined'] = [esc(a.read_one() or b''), esc(a.read_one() or b'')]
    # a key of the wrong type does not wake
    a.send('BLPOP', 'w3', '0.5')
    time.sleep(0.1)
    b.cmd('SET', 'w3', 'x')
    out['blpop_wrongtype_wake'] = esc(a.read_one() or b'')
    a.close(); b.close()

# ---- OBJECT / MEMORY -------------------------------------------------------------------------

def object_memory():
    flush()
    cmds = []
    values = {'s0': '', 's1': 'a', 's8': 'x' * 8, 's20': 'x' * 20, 's44': 'x' * 44, 's45': 'x' * 45,
              's100': 'x' * 100, 's1000': 'x' * 1000, 's10000': 'x' * 10000,
              'i0': '0', 'i1': '1', 'i9999': '9999', 'i10000': '10000', 'ineg': '-5',
              'ibig': '123456789012345', 'if': '1.5', 'isp': '007', 'i20': '9223372036854775807',
              'ov': '9223372036854775808',
              'k2222222222222222222222222222222': 'v'}
    for k, v in values.items():
        cmds += [('SET', k, v), ('OBJECT', 'ENCODING', k), ('MEMORY', 'USAGE', k), ('OBJECT', 'REFCOUNT', k)]
    cmds += [('OBJECT', 'IDLETIME', 's1'), ('OBJECT', 'FREQ', 's1'), ('OBJECT', 'ENCODING', 'nokey'),
             ('OBJECT', 'REFCOUNT', 'nokey'), ('OBJECT', 'IDLETIME', 'nokey'), ('MEMORY', 'USAGE', 'nokey'),
             ('MEMORY', 'USAGE', 's1', 'SAMPLES', '0'), ('MEMORY', 'USAGE', 's1', 'BAD'),
             ('APPEND', 's1', 'bcd'), ('OBJECT', 'ENCODING', 's1'), ('APPEND', 'i1', '2'), ('OBJECT', 'ENCODING', 'i1'),
             ('INCR', 'i0'), ('OBJECT', 'ENCODING', 'i0'),
             ('RPUSH', 'l1', 'a'), ('OBJECT', 'ENCODING', 'l1'), ('MEMORY', 'USAGE', 'l1'),
             ('RPUSH', 'l10', *[str(i) for i in range(10)]), ('OBJECT', 'ENCODING', 'l10'), ('MEMORY', 'USAGE', 'l10'),
             ('RPUSH', 'l200', *['item-%04d' % i for i in range(200)]), ('OBJECT', 'ENCODING', 'l200'), ('MEMORY', 'USAGE', 'l200'),
             ('RPUSH', 'll', 'x' * 9000), ('OBJECT', 'ENCODING', 'll'), ('MEMORY', 'USAGE', 'll'),
             ('HSET', 'h1', 'f', 'v'), ('OBJECT', 'ENCODING', 'h1'), ('MEMORY', 'USAGE', 'h1'),
             ('HSET', 'h10', *sum([['f%d' % i, 'v%d' % i] for i in range(10)], [])), ('OBJECT', 'ENCODING', 'h10'), ('MEMORY', 'USAGE', 'h10'),
             ('HSET', 'hbig', 'f', 'y' * 65), ('OBJECT', 'ENCODING', 'hbig'), ('MEMORY', 'USAGE', 'hbig'),
             ('HSET', 'h600', *sum([['f%d' % i, 'v'] for i in range(600)], [])), ('OBJECT', 'ENCODING', 'h600'),
             ('SADD', 'si', '1', '2', '3'), ('OBJECT', 'ENCODING', 'si'), ('MEMORY', 'USAGE', 'si'),
             ('SADD', 'sl', 'a', 'b', 'c'), ('OBJECT', 'ENCODING', 'sl'), ('MEMORY', 'USAGE', 'sl'),
             ('SADD', 'sbig', 'x' * 65), ('OBJECT', 'ENCODING', 'sbig'),
             ('SADD', 'smany', *[str(i) for i in range(600)]), ('OBJECT', 'ENCODING', 'smany'),
             ('SADD', 'smanys', *['m%d' % i for i in range(200)]), ('OBJECT', 'ENCODING', 'smanys'),
             ('ZADD', 'z1', '1', 'a'), ('OBJECT', 'ENCODING', 'z1'), ('MEMORY', 'USAGE', 'z1'),
             ('ZADD', 'zm', *sum([[str(i), 'm%d' % i] for i in range(200)], [])), ('OBJECT', 'ENCODING', 'zm'),
             ('XADD', 'x1', '1-1', 'f', 'v'), ('OBJECT', 'ENCODING', 'x1'), ('MEMORY', 'USAGE', 'x1'),
             ('OBJECT', 'BAD', 's1'), ('OBJECT',), ('MEMORY', 'NOPE'), ('OBJECT', 'HELP'), ('MEMORY', 'HELP'),
             ('OBJECT', 'ENCODING'), ('DEBUG', 'OBJECT', 's1')]
    run('object_memory', cmds)

# ---- WATCH -----------------------------------------------------------------------------------

def watch():
    flush()
    for proto in (2, 3):
        a, b = Conn(proto), Conn()
        log = []
        def do(c, *cm):
            log.append([('a' if c is a else 'b'), [str(x) for x in cm], esc(c.cmd(*cm) or b'')])
        do(b, 'SET', 'w', '1')
        do(a, 'WATCH', 'w'); do(b, 'SET', 'w', '2'); do(a, 'MULTI'); do(a, 'SET', 'w', '3'); do(a, 'EXEC'); do(a, 'GET', 'w')
        do(a, 'WATCH', 'w'); do(a, 'MULTI'); do(a, 'SET', 'w', '3'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(a, 'SET', 'w', '4'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'GET', 'w'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'SETNX', 'w', '9'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'DEL', 'nokey'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'DEL', 'w'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'absent'); do(b, 'SET', 'absent', '1'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(b, 'DEL', 'absent')
        do(a, 'WATCH', 'w'); do(b, 'FLUSHDB'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(b, 'SET', 'w', '1')
        do(a, 'WATCH', 'w'); do(b, 'FLUSHALL'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'FLUSHALL'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(b, 'SET', 'w', '1')
        do(a, 'WATCH', 'w'); do(a, 'UNWATCH'); do(b, 'SET', 'w', '2'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'SET', 'w', '2'); do(a, 'MULTI'); do(a, 'DISCARD'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'MULTI'); do(a, 'WATCH', 'w'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(b, 'SET', 'e', '1', 'PX', '100')
        do(a, 'WATCH', 'e'); time.sleep(0.3); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(b, 'SET', 'w', '1')
        do(a, 'WATCH', 'w'); do(b, 'EXPIRE', 'w', '100'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'PERSIST', 'w'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(a, 'WATCH', 'w'); do(b, 'SELECT', '2'); do(b, 'SET', 'w', '7'); do(a, 'MULTI'); do(a, 'GET', 'w'); do(a, 'EXEC')
        do(b, 'SELECT', '0')
        do(a, 'WATCH', 'w'); do(b, 'SET', 'w', '8'); do(a, 'MULTI'); do(a, 'BADCMD'); do(a, 'EXEC')
        out['watch_resp%d' % proto] = log
        a.close(); b.close()

# ---- READONLY ---------------------------------------------------------------------------------

def readonly():
    flush()
    c = Conn()
    c.cmd('SET', 'ro', '1')
    c.close()
    cmds = [('REPLICAOF', '127.0.0.1', '1'), ('ROLE',),
            ('SET', 'a', '1'), ('DEL', 'ro'), ('INCR', 'ro'), ('APPEND', 'ro', 'x'), ('EXPIRE', 'ro', '1'),
            ('LPUSH', 'l', '1'), ('HSET', 'h', 'f', 'v'), ('SADD', 's', 'm'), ('ZADD', 'z', '1', 'm'),
            ('XADD', 'st', '*', 'a', 'b'), ('FLUSHALL',), ('FLUSHDB',), ('PFADD', 'p', 'a'), ('SETBIT', 'b', '1', '1'),
            ('GETDEL', 'ro'), ('RENAME', 'ro', 'x'), ('MSET', 'a', '1'), ('BLPOP', 'nokey', '0.1'),
            ('GET', 'ro'), ('EXISTS', 'ro'), ('KEYS', '*'), ('PING',), ('PUBLISH', 'c', 'm'),
            ('SPUBLISH', 'c', 'm'), ('SAVE',), ('CONFIG', 'SET', 'dir', '/tmp'), ('CONFIG', 'SET', 'dir', '/data'),
            ('SCRIPT', 'LOAD', 'return 1'), ('EVAL', "return 1", '0'), ('EVAL', "return redis.call('set','a','1')", '0'),
            ('EVAL_RO', "return 1", '0'), ('EVAL', "#!lua flags=no-writes\nreturn 1", '0'),
            ('WAIT', '0', '0'), ('SORT', 'nokey'), ('SORT_RO', 'nokey'), ('GEOADD', 'g', '1', '1', 'm'),
            ('SPOP', 's'), ('BITFIELD', 'bf', 'GET', 'u8', '0'),
            ('MULTI',), ('SET', 'a', '1'), ('GET', 'ro'), ('EXEC',),
            ('MULTI',), ('GET', 'ro'), ('EXEC',),
            ('NOSUCH',), ('SET',), ('GET',),
            ('REPLICAOF', 'NO', 'ONE'), ('SET', 'a', '1'), ('ROLE',)]
    run('readonly', cmds)
    c = Conn()
    c.cmd('REPLICAOF', '127.0.0.1', '1')
    time.sleep(1.2)
    r = [['info-replication', esc(c.cmd('INFO', 'replication'))], ['role', esc(c.cmd('ROLE'))]]
    c.cmd('REPLICAOF', 'NO', 'ONE')
    r.append(['info-after', esc(c.cmd('INFO', 'replication'))])
    out['readonly_info'] = r
    c.close()

for step in sys.argv[2].split(','):
    print(step, flush=True) if False else print(step)
    sys.stdout.flush()
    if step == 'repl':
        replication(True)
        replication(False)
    elif step == 'extra':
        extra()
    elif step == 'more':
        more()
    elif step == 'replcmd':
        replica_commands()
    else:
        {'acl': acl, 'mem': memory_units, 'z': zsets, 'x': streams, 'b': bitmaps, 'hll': hll,
         'blk': blocking, 'obj': object_memory, 'watch': watch, 'ro': readonly}[step]()
    with open(sys.argv[1] + '/' + step + '.json', 'w') as f:
        json.dump(out, f, indent=0, ensure_ascii=True)
    out.clear()
