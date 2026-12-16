#!/usr/bin/env python3
"""Surveys S3 and S4 of the Redis 8.12.2 reference: what the probe set of probes.yaml does not
reach. Each runs against a freshly started reference (`lab/up.sh redis-8.12.2`, gateway
127.0.0.1:18170) and writes raw replies, escaped like the recordings, to a JSON file:

    python3 surveys.py s3 lab/out/rsh-proto-redis/s1.json lab/out/rsh-proto-redis/s3.json
    python3 surveys.py s4 lab/out/rsh-proto-redis/s1.json lab/out/rsh-proto-redis/s4.json
    python3 surveys.py s5 lab/out/rsh-proto-redis/s1.json lab/out/rsh-proto-redis/s5.json

S3: each CONFIG parameter set to its own current value (classifies settable, immutable and
protected parameters, with the exact error texts), plus error texts of a few commands.
S4: client flag letters, key-size units, main-table growth, the OOM and NOAUTH texts.
S5: replies real clients need first (READONLY, REPLCONF, MEMORY USAGE, ACL LOG/DRYRUN,
COMMAND GETKEYS).
Both restore every setting they change. Only replies are stored, never local names.
"""
import json
import socket
import sys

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


def talk(cmds, idle=0.4, host="127.0.0.1"):
    """One connection; each command is written, then the socket is read until `idle` passes."""
    s = socket.create_connection((host, PORT))
    s.settimeout(idle)
    res = []
    for p in cmds:
        s.sendall(enc(p) if isinstance(p, list) else p)
        buf, closed = b"", False
        while True:
            try:
                d = s.recv(1 << 20)
                if not d:
                    closed = True
                    break
                buf += d
            except socket.timeout:
                break
        res.append((buf, closed))
        if closed:
            break
    s.close()
    return res


def esc(b):
    return ''.join(chr(c) if 32 <= c < 127 and c != 92 else
                   {13: '\\r', 10: '\\n', 92: '\\\\'}.get(c, '\\x%02x' % c) for c in b)


def unesc(s):
    out, i = bytearray(), 0
    while i < len(s):
        c = s[i]
        if c != '\\':
            out += c.encode()
            i += 1
            continue
        n = s[i + 1]
        if n == 'x':
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
            continue
        out += {'r': b'\r', 'n': b'\n', 't': b'\t', '\\': b'\\'}[n]
        i += 2
    return bytes(out)


def s3(s1):
    raw = unesc(s1['src-config-all']['steps'][0]).decode('latin1').split('\r\n')
    names = raw[2::4]
    out = {'config_set': {}, 'extra': {}}
    for n in names:
        (g, _), = talk([['CONFIG', 'GET', n]], idle=0.15)
        parts = g.decode('latin1').split('\r\n')
        if len(parts) < 5:
            out['config_set'][n] = {'get': esc(g)}
            continue
        value = parts[4]
        (r, _), = talk([['CONFIG', 'SET', n, value.encode('latin1')]], idle=0.15)
        out['config_set'][n] = {'value': value, 'set': esc(r)}
    extra = {
        'rename-missing': [['RENAME', 'rshlab:nokey', 'rshlab:other']],
        'set-ex-zero': [['SET', 'rshlab:k', 'v', 'EX', '0']],
        'expire-not-int': [['EXPIRE', 'rshlab:k', 'abc']],
        'object-encoding': [['OBJECT', 'ENCODING', 'user:1001'], ['OBJECT', 'ENCODING', 'queue:invoices'],
                            ['OBJECT', 'ENCODING', 'feature:flags'],
                            ['OBJECT', 'ENCODING', 'config:maintenance'],
                            ['OBJECT', 'ENCODING', 'session:3f9c2b1e7d4a']],
        'client-reply-off': [['CLIENT', 'REPLY', 'OFF'], ['PING'], ['CLIENT', 'REPLY', 'ON']],
        'replicaof-no-one': [['REPLICAOF', 'NO', 'ONE']],
        'shutdown-abort': [['SHUTDOWN', 'ABORT']],
        'acl-setuser-bad': [['ACL', 'SETUSER', 'x', 'nosuchrule']],
        'acl-deluser-default': [['ACL', 'DELUSER', 'default']],
        'auth-default-wrong-after': [['AUTH', 'default', 'x'], ['ACL', 'WHOAMI']],
        'eval-ok': [['EVAL', "return redis.call('ping')", '0']],
        'script-exists': [['SCRIPT', 'EXISTS', 'e0e1f9fabfc9d4800c877a703b823ac0578ff8db']],
        'migrate': [['MIGRATE', '10.231.12.99', '6379', 'k', '0', '100', 'AUTH', 'pw']],
        'sync-psync-bad': [['PSYNC', 'a']],
        'failover': [['FAILOVER']],
        'swapdb-bad': [['SWAPDB', '0', '99']],
        'cluster-nodes': [['CLUSTER', 'NODES']],
        'config-get-many': [['CONFIG', 'GET', 'dir', 'maxmemory', 'port']],
        'info-everything-later': [['INFO', 'everything']],
    }
    for k, cmds in extra.items():
        out['extra'][k] = [{'reply': esc(b), 'closed': c} for b, c in talk(cmds, idle=0.4)]
    return out


def s4(_s1):
    raw = {}

    def run(name, cmds, idle=0.4):
        res = talk(cmds, idle=idle)
        raw[name] = [{'reply': esc(b), 'closed': c} for b, c in res]
        return [b for b, _ in res]

    def flags(b):
        t = b.decode('latin-1')
        i = t.find('flags=')
        return t[i + 6:t.index(' ', i)] if i >= 0 else None

    letters = []
    r = run('flags-multi', [['MULTI'], ['CLIENT', 'INFO'], ['EXEC']])
    letters.append(['multi', flags(r[2])])
    r = run('flags-pubsub', [['HELLO', '3'], ['SUBSCRIBE', 'rshlab'], ['CLIENT', 'INFO']])
    letters.append(['pubsub', flags(r[2])])
    r = run('flags-monitor', [['MONITOR'], ['CLIENT', 'INFO']])
    letters.append(['monitor', flags(r[1])])
    run('keysizes', [['SET', 'rshlab:k2', 'x' * 2048], ['SET', 'rshlab:k1m', 'x' * 1048576],
                     ['INFO', 'keysizes'], ['DEL', 'rshlab:k2', 'rshlab:k1m']], idle=0.8)
    run('growth', [['SET', 'rshlab:g1', '1'], ['SET', 'rshlab:g2', '1'], ['SET', 'rshlab:g3', '1'],
                   ['SCAN', '0', 'COUNT', '1'], ['SCAN', '8', 'COUNT', '1'], ['KEYS', '*'],
                   ['DEL', 'rshlab:g1', 'rshlab:g2', 'rshlab:g3'],
                   ['SET', 'rshlab:g1', '1'], ['SET', 'rshlab:g2', '1'],
                   ['SCAN', '0', 'COUNT', '1'], ['DEL', 'rshlab:g1', 'rshlab:g2']])
    run('oom', [['CONFIG', 'SET', 'maxmemory', '1'], ['SET', 'rshlab:oom', 'v'],
                ['CONFIG', 'SET', 'maxmemory', '0']])
    # NOAUTH: one connection sets a password, another probes, the first clears it.
    a = socket.create_connection(('127.0.0.1', PORT))
    a.settimeout(0.5)
    a.sendall(enc(['CONFIG', 'SET', 'requirepass', 'rshlab-pw']))
    a.recv(1000)
    try:
        run('noauth', [['PING'], ['HELLO', '3'], ['AUTH', 'wrong'], ['AUTH', 'rshlab-pw'], ['PING']])
    finally:
        a.sendall(enc(['CONFIG', 'SET', 'requirepass', '']))
        raw['noauth-restore'] = [{'reply': esc(a.recv(1000)), 'closed': False}]
        a.close()
    return {'flag_letters': letters, 'raw': raw}


# S5: replies real clients need before their main work (redis-cli --bigkeys sends READONLY,
# --rdb sends REPLCONF, --memkeys sends MEMORY USAGE), each as its own connection.
S5_COMMANDS = {
    'readonly': [['READONLY']],
    'readwrite': [['READWRITE']],
    'replconf-capa-eof': [['REPLCONF', 'capa', 'eof']],
    'replconf-capa-psync2': [['REPLCONF', 'capa', 'psync2']],
    'replconf-rdb-only': [['REPLCONF', 'rdb-only', '1']],
    'replconf-listening-port': [['REPLCONF', 'listening-port', '6380']],
    'memory-usage': [['MEMORY', 'USAGE', k] for k in
                     ['session:3f9c2b1e7d4a', 'config:maintenance', 'user:1001', 'user:1002',
                      'queue:invoices', 'feature:flags', 'rshlab:nokey']],
    'acl-log': [['ACL', 'LOG']],
    'acl-dryrun': [['ACL', 'DRYRUN', 'default', 'GET', 'k']],
    'command-getkeys': [['COMMAND', 'GETKEYS', 'SET', 'k', 'v']],
}


def s5(_s1):
    raw = {}
    for name, cmds in S5_COMMANDS.items():
        raw[name] = [{'reply': esc(b), 'closed': c} for b, c in talk(cmds, idle=0.3)]
    return {'raw': raw}


if __name__ == '__main__':
    which, s1_path, out_path = sys.argv[1:4]
    with open(s1_path) as f:
        s1 = json.load(f)
    result = {'s3': s3, 's4': s4, 's5': s5}[which](s1)
    with open(out_path, 'w') as f:
        json.dump(result, f, indent=1)
    print(f'{which}: wrote {out_path}')
