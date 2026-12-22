#!/usr/bin/env python3
"""S10 survey of the Redis 8.12.2 reference: MEMORY USAGE of long keys, large strings,
HyperLogLogs and strings grown in place. Usage: surveys_s10.py OUTDIR with the reference on
127.0.0.1:18170."""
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

out = []
c = Conn()


def do(*a):
    r = c.cmd(*a, timeout=10)
    out.append([[x if len(x) <= 40 else {'rep': x[0], 'n': len(x)} for x in map(str, a)] if a[0] != 'PFADD' else [str(x) for x in a], esc(r)])


c.cmd('FLUSHALL')
# Keys longer than 31 and 255 bytes.
for n in (31, 32, 200, 250, 254, 255, 256, 257, 300, 1000, 5000, 65535, 65536):
    for v in ('1', 'a' * 10, 'b' * 100):
        do('SET', 'k' * n, v)
        do('MEMORY', 'USAGE', 'k' * n)
        do('DEL', 'k' * n)
# Raw strings above the listed size classes.
for n in (16000, 16400, 20000, 32000, 40000, 65536, 70000, 100000, 1000000, 5000000):
    do('SET', 'r', 'v' * n)
    do('MEMORY', 'USAGE', 'r')
    do('DEL', 'r')
# HyperLogLog strings, built one element at a time and in one command.
for step, total in ((1, 1), (1, 2), (1, 5), (1, 12), (1, 40), (10, 10), (40, 40), (200, 200)):
    do('DEL', 'h')
    for i in range(0, total, step):
        do('PFADD', 'h', *['e%d' % j for j in range(i, i + step)])
    do('STRLEN', 'h')
    do('MEMORY', 'USAGE', 'h')
do('PFADD', 'empty')
do('STRLEN', 'empty')
do('MEMORY', 'USAGE', 'empty')
# Strings grown in place.
for first, more in ((3, 1), (3, 100), (40, 1), (100, 1), (100, 500), (2000, 1)):
    do('DEL', 'a')
    do('SET', 'a', 'x' * first)
    do('MEMORY', 'USAGE', 'a')
    do('APPEND', 'a', 'y' * more)
    do('MEMORY', 'USAGE', 'a')
    do('APPEND', 'a', 'z')
    do('MEMORY', 'USAGE', 'a')
for first, offset in ((3, 3), (3, 200), (100, 100), (0, 0), (0, 100), (0, 5000)):
    do('DEL', 'a')
    if first:
        do('SET', 'a', 'x' * first)
    do('SETRANGE', 'a', str(offset), 'qq')
    do('STRLEN', 'a')
    do('MEMORY', 'USAGE', 'a')
for first, bit in ((0, 7), (0, 1000), (0, 100000), (3, 7), (3, 100), (100, 2000)):
    do('DEL', 'a')
    if first:
        do('SET', 'a', 'x' * first)
    do('SETBIT', 'a', str(bit), '1')
    do('STRLEN', 'a')
    do('MEMORY', 'USAGE', 'a')
do('DEL', 'a')
do('APPEND', 'a', 'x' * 100)
do('MEMORY', 'USAGE', 'a')
c.close()
with open(sys.argv[1] + '/memory.json', 'w') as f:
    json.dump({'memory': out}, f, separators=(',', ':'), ensure_ascii=True)
print(len(out))
