#!/usr/bin/env python3
"""Drives Oracle's `mysql` and `mysqladmin` 8.4.13 clients (from the reference's own image)
against two servers with the same actions and compares what they print. Standard library
only; needs Docker. One container at a time, named rsh-proto-mysql-client-<n>, removed after
each run.

usage: real_client.py <reference host:port> <candidate host:port> <out.json>

Hosts are as seen from a container (Docker Desktop: host.docker.internal; Linux: 127.0.0.1,
the client then shares the host's network namespace). Outputs are
normalised where the server legitimately varies (connection id, uptime, counters) and for
the port the client was given; the raw
outputs go to <out.json> (scratch: client output can name the local machine, keep it out of
the repository). Exit status 3 when an action differs.
"""
import json
import re
import subprocess
import sys

IMAGE = 'mysql@sha256:32e5836cf9530d670b55a27114f647c7d6bca27efacb87b47f83b41e7362c378'
ROOT = ['-u', 'root', '-pLabRoot-2026']
ERP = ['-u', 'erp_app', '-perp-app-2026']
ATTACK = ("SELECT @@version; SELECT @@version_comment; SELECT @@secure_file_priv; "
          "SELECT 'rsh' INTO OUTFILE '/tmp/rsh.txt'; SELECT LOAD_FILE('/etc/passwd'); "
          "CREATE FUNCTION sys_exec RETURNS INT SONAME 'lib_mysqludf_sys.so'; "
          "INSTALL PLUGIN rsh SONAME 'rsh.so'; SET GLOBAL general_log_file = '/tmp/x.php'; "
          "SET GLOBAL general_log = 'ON'; SET GLOBAL general_log = 'OFF'; SHOW GRANTS")

# (name, binary, arguments). Order matters: the first empties the authentication cache.
ACTIONS = [
    ('root-flush-tls', 'mysql', ROOT + ['-e', 'FLUSH PRIVILEGES']),
    ('erp-plain-no-key', 'mysql', ERP + ['--ssl-mode=DISABLED', '-e', 'SELECT 1']),
    ('erp-tls-status', 'mysql', ERP + ['-e', 'status']),
    ('erp-tls-recon', 'mysql', ERP + ['-e', 'SELECT @@version, @@version_comment; SHOW DATABASES; '
                                       'SELECT DATABASE(), USER(), CURRENT_USER(); SHOW GRANTS']),
    ('erp-plain-cached', 'mysql', ERP + ['--ssl-mode=DISABLED', '-e', 'SELECT @@version_comment']),
    ('root-rsa-key', 'mysql', ROOT + ['--ssl-mode=DISABLED', '--get-server-public-key', '-e', 'FLUSH PRIVILEGES']),
    ('erp-rsa-key', 'mysql', ERP + ['--ssl-mode=DISABLED', '--get-server-public-key', '-e', 'SELECT USER()']),
    ('erp-wrong-password', 'mysql', ['-u', 'erp_app', '-pwrong-password', '-e', 'SELECT 1']),
    ('unknown-user', 'mysql', ['-u', 'rshlab_scanner', '-pwrong-password', '-e', 'SELECT 1']),
    ('root-empty-password', 'mysql', ['-u', 'root', '-e', 'SELECT 1']),
    ('erp-unknown-database', 'mysql', ERP + ['-D', 'nosuchdb', '-e', 'SELECT 1']),
    ('erp-other-database', 'mysql', ERP + ['-D', 'mysql', '-e', 'SELECT 1']),
    ('erp-attack', 'mysql', ERP + ['--force', '-e', ATTACK]),
    ('root-attack', 'mysql', ROOT + ['--force', '-e', ATTACK]),
    ('erp-local-infile', 'mysql', ERP + ['--local-infile=1', '-D', 'northwind_erp', '-e',
                                         "LOAD DATA LOCAL INFILE '/etc/hostname' INTO TABLE customers"]),
    ('erp-native-plugin', 'mysql', ERP + ['--default-auth=mysql_native_password', '-e', 'SELECT 1']),
    ('erp-sha256-plugin', 'mysql', ERP + ['--default-auth=sha256_password', '-e', 'SELECT 1']),
    ('erp-mysqladmin', 'mysqladmin', ERP + ['version', 'status', 'ping']),
    ('erp-table', 'mysql', ERP + ['-D', 'northwind_erp', '-e', 'SELECT COUNT(*) FROM customers']),
    # The compressed protocol, with each algorithm.
    ('erp-zlib', 'mysql', ERP + ['--compression-algorithms=zlib', '-e',
                                 r'SHOW DATABASES; SHOW GRANTS; \s']),
    ('erp-zstd', 'mysql', ERP + ['--compression-algorithms=zstd', '-e',
                                 r'SHOW DATABASES; SHOW GRANTS; \s']),
]

MASKS = [
    (r'Connection id:\s+\d+', 'Connection id: <n>'),
    # The port the client was given (mysqladmin version prints it).
    (r'TCP port:?\t+\d+', 'TCP port <port>'),
    (r'Uptime:\s+[0-9a-z ]+?(?=\n|  Threads)', 'Uptime: <t>'),
    (r'Threads: \d+  Questions: \d+  Slow queries: \d+  Opens: \d+  Flush tables: \d+  '
     r'Open tables: \d+  Queries per second avg: \d+\.\d+', 'Threads: <n>  Questions: <n> …'),
]


def run(n, host, port, binary, args):
    # Linux: a server on this host's loopback needs the host's network namespace.
    net = ['--network', 'host'] if host.startswith('127.') else []
    cmd = ['docker', 'run', '--rm', '--name', f'rsh-proto-mysql-client-{n}', '--memory', '256m',
           *net, '--entrypoint', binary, IMAGE, '-h', host, '-P', str(port), '--connect-timeout=10'] + args
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    return {'status': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}


def norm(r):
    out = {}
    for k in ('stdout', 'stderr'):
        t = r[k]
        for pat, rep in MASKS:
            t = re.sub(pat, rep, t)
        out[k] = t
    out['status'] = r['status']
    return out


def main():
    ref, cand, path = sys.argv[1], sys.argv[2], sys.argv[3]
    raw = {'reference': {}, 'candidate': {}}
    n = 0
    for side, target in (('reference', ref), ('candidate', cand)):
        host, port = target.rsplit(':', 1)
        for name, binary, args in ACTIONS:
            n += 1
            raw[side][name] = run(n, host, int(port), binary, args)
    json.dump(raw, open(path, 'w'), indent=1)
    differ = 0
    for name, _, _ in ACTIONS:
        a, b = norm(raw['reference'][name]), norm(raw['candidate'][name])
        if a == b:
            print(f'SAME {name}')
            continue
        differ += 1
        print(f'DIFF {name}')
        for k in ('status', 'stdout', 'stderr'):
            if a[k] != b[k]:
                print(f'  {k} reference: {a[k]!r}')
                print(f'  {k} candidate: {b[k]!r}')
    sys.exit(3 if differ else 0)


main()
