#!/usr/bin/env python3
"""Derives the variable tables of persona.yaml and exchanges.yaml from captures of the lab
reference mysql-8.4.13 (see PROVENANCE.md). Inputs are the scratch captures under
lab/out/rsh-proto-mysql/ produced by examples/lab_scenarios; outputs are written to stdout as
YAML fragments that persona.yaml and exchanges.yaml include verbatim between the
`# BEGIN derived` / `# END derived` markers. Standard library only.

usage:
  derive.py <run.json> select-each                      # scenario file: one SELECT per variable
  derive.py <run.json> <select-each.json> persona|exchanges
  derive.py charset-sweep                               # scenario file: every handshake collation
  derive.py <charset-sweep.json> charsets               # the `charsets:` block of persona.yaml

<run.json> is a run of scenarios.yaml (lab_scenarios --out); its show-variables-erp and
variables-set-sweep recordings are read. <select-each.json> is a run of the select-each file.
"""
import json
import sys

def unesc(s):
    out = bytearray(); i = 0
    while i < len(s):
        if s[i] == '\\' and s[i + 1] == 'x':
            out.append(int(s[i + 2:i + 4], 16)); i += 4
        elif s[i] == '\\' and s[i + 1] == '\\':
            out.append(92); i += 2
        else:
            out += s[i].encode(); i += 1
    return bytes(out)

def lenenc(b, i):
    f = b[i]
    if f < 251: return f, i + 1
    if f == 0xfc: return b[i + 1] | b[i + 2] << 8, i + 3
    if f == 0xfd: return b[i + 1] | b[i + 2] << 8 | b[i + 3] << 16, i + 4
    if f == 0xfb: return None, i + 1
    raise ValueError(f)

def payload(p):
    return unesc(p.split('|', 1)[1])

def records(path):
    d = json.load(open(path))
    return {r['id']: r for r in d['reps'][0]}

VARS = "SELECT @@character_set_client, @@character_set_connection, @@character_set_results, @@collation_connection"

if sys.argv[1] == 'charset-sweep':
    # One login per handshake collation byte, then the two information_schema tables.
    print('format: rsh-mysql-scenarios/1')
    print('scenarios:')
    for i in range(256):
        print(f'  - id: cs-{i}')
        print('    steps:')
        print('      - greeting: {}')
        print(f'      - login: {{ user: erp_app, password: erp-app-2026, charset: {i} }}')
        print(f'      - query: "{VARS}"')
        print('      - command: { hex: "01", read: close }')
    print('  - id: cs-tables')
    print('    steps:')
    print('      - greeting: {}')
    print('      - login: { user: erp_app, password: erp-app-2026 }')
    print('      - query: "SELECT ID, CHARACTER_SET_NAME, COLLATION_NAME, IS_DEFAULT FROM information_schema.COLLATIONS ORDER BY ID"')
    print('      - query: "SELECT CHARACTER_SET_NAME, DEFAULT_COLLATE_NAME, MAXLEN FROM information_schema.CHARACTER_SETS ORDER BY CHARACTER_SET_NAME"')
    print('      - command: { hex: "01", read: close }')
    sys.exit(0)

def rows(step, n):
    """Text rows of a result set: column count, n definitions, rows, end packet."""
    out = []
    for p in step['packets'][1 + n:-1]:
        b = payload(p); i = 0; r = []
        for _ in range(n):
            l, i = lenenc(b, i)
            r.append(None if l is None else b[i:i + l].decode()); i += l if l else 0
        out.append(r)
    return out

if len(sys.argv) > 2 and sys.argv[2] == 'charsets':
    run = records(sys.argv[1])
    t = run['cs-tables']['steps']
    collations = [(int(r[0]), r[1], r[2]) for r in rows(t[2], 4)]
    sets = {r[0]: (r[1], int(r[2])) for r in rows(t[3], 3)}
    by_id = {c[0]: c for c in collations}
    refused = {}
    for i in range(256):
        login = run[f'cs-{i}']['steps'][1]['packets']
        last = payload(login[-1])
        if last[0] == 0xff:
            # 1231 "Variable 'character_set_client' can't be set to the value of '<charset>'"
            msg = last[9:].decode()
            cs = by_id[i][1]
            assert msg.endswith(f"'{cs}'"), msg
            refused[cs] = 'client_charset_refused'
            continue
        vals = rows(run[f'cs-{i}']['steps'][2], 4)[0]
        if i in by_id:
            c = by_id[i]
            assert vals == [c[1], c[1], c[1], c[2]], (i, vals)
        else:
            assert vals == ['utf8mb4', 'utf8mb4', 'utf8mb4', 'utf8mb4_0900_ai_ci'], (i, vals)
    print('charsets:')
    print('  # information_schema.COLLATIONS and CHARACTER_SETS on the reference; the handshake')
    print('  # sweep (one login per collation byte) refused exactly these character sets.')
    print('  refused_client:')
    for cs in sorted(refused):
        print(f'    {cs}: {refused[cs]}')
    print('  client_charset_variables: [character_set_client, character_set_connection, character_set_results]')
    print('  client_collation_variables: [collation_connection]')
    print('  results_variable: character_set_results')
    print('  linked:')
    print('    - { charset: character_set_connection, collation: collation_connection }')
    print('  sets:')
    for n in sorted(sets):
        print(f'    {n}: {{ default_collation: {sets[n][0]}, maxlen: {sets[n][1]} }}')
    print('  collations:')
    for c in collations:
        print(f'    - {{ id: {c[0]}, charset: {c[1]}, name: {c[2]} }}')
    sys.exit(0)

sweep = records(sys.argv[1])

# Names and values: SHOW VARIABLES as erp_app (scenario show-variables-erp, step 2: column
# count, two column definitions, the rows, the end packet).
showvars = []
for p in sweep['show-variables-erp']['steps'][2]['packets'][3:-1]:
    b = payload(p)
    l, i = lenenc(b, 0); name = b[i:i + l].decode(); i += l
    l, i = lenenc(b, i); value = '' if l is None else b[i:i + l].decode()
    showvars.append((name, value))
names = [n for n, _ in showvars]
values = dict(showvars)

if sys.argv[2] == 'select-each':
    print('format: rsh-mysql-scenarios/1')
    print('scenarios:')
    print('  - id: select-each')
    print('    description: "one SELECT per variable"')
    print('    steps:')
    print('      - greeting: {}')
    print('      - login: { user: erp_app, password: erp-app-2026 }')
    for n in names:
        print(f'      - query: "SELECT @@{n}"')
    print('      - command: { hex: "01", read: close }')
    sys.exit(0)

# One SELECT per variable, in SHOW VARIABLES order.
show = [s for s in json.load(open(sys.argv[2]))['reps'][0][0]['steps']][2:-1]

# Column type and SELECT value of each variable, from one SELECT per variable.
cols, selected, warned = {}, {}, set()
for n, st in zip(names, show):
    pk = [payload(p) for p in st['packets']]
    b = pk[1]; i = 0
    for _ in range(6):
        l, i = lenenc(b, i); i += l
    i += 1
    cols[n] = (b[i] | b[i + 1] << 8, int.from_bytes(b[i + 2:i + 6], 'little'), b[i + 6], b[i + 7] | b[i + 8] << 8, b[i + 9])
    l, j = lenenc(pk[2], 0)
    selected[n] = None if l is None else pk[2][j:j + l].decode()
    end = pk[3]
    if end[5] | end[6] << 8:
        warned.add(n)

# SET SESSION n = DEFAULT, one per variable.
set_steps = sweep['variables-set-sweep']['steps'][2:-1]
set_err, set_warn, set_msg = {}, {}, {}
for n, st in zip(names, set_steps):
    p = payload(st['packets'][0])
    if p[0] == 0xff:
        set_err[n] = p[1] | p[2] << 8
        set_msg[n] = p[9:].decode()
    elif p[0] == 0x00:
        # OK: header, affected, last id, status(2), warnings(2)
        set_warn[n] = p[5] | p[6] << 8

ERR_KEYS = {1238: None, 1229: 'global_variable', 1621: 'session_read_only', 1227: 'variable_admin_required'}
# 1227 names different privileges per variable: one error key per text.
ADMIN_KEYS = {
    'Access denied; you need (at least one of) the SUPER, SYSTEM_VARIABLES_ADMIN or SESSION_VARIABLES_ADMIN privilege(s) for this operation': 'variable_admin_required',
    'Access denied; you need (at least one of) the SUPER, SYSTEM_VARIABLES_ADMIN, SESSION_VARIABLES_ADMIN or REPLICATION_APPLIER privilege(s) for this operation': 'variable_admin_required_applier',
    'Access denied; you need (at least one of) the SYSTEM_VARIABLES_ADMIN or SESSION_VARIABLES_ADMIN privilege(s) for this operation': 'variable_admin_required_no_super',
}
# Variables SET GLOBAL refuses as session variables (error 1228, read on 2026-12-24).
SESSION_ONLY = {"sql_log_bin", "timestamp", "insert_id", "last_insert_id", "identity",
                "pseudo_thread_id", "rand_seed1", "rand_seed2", "gtid_next",
                "original_commit_timestamp", "immediate_server_version",
                "original_server_version", "pseudo_replica_mode", "use_secondary_engine"}
# Where SET GLOBAL accepts a log file: the directories probed on 2026-12-24 that the server
# may write (`/etc`, `/var/www/html`, `/root` and the plugin directory are refused).
LOG_FILES = {'general_log_file', 'slow_query_log_file'}
LOG_DIRECTORIES = '[' + ', '.join([
    '/tmp', '/var/tmp', '/var/lib/mysql', '/var/lib/mysql/mysql', '/var/lib/mysql/northwind_erp',
    '/var/lib/mysql/sys', '/var/lib/mysql/performance_schema', '/var/lib/mysql-files',
    '/var/lib/mysql-keyring', '/var/run/mysqld', '/run/mysqld', '/dev/shm']) + ']'
TRACKED = values['session_track_system_variables'].split(',')
# Values that the server computes per connection or per statement.
TEMPLATES = {
    'pseudo_thread_id': '{conn_id}',
    'timestamp': '{now_unix}.{now:[subsecond digits:6]}',
    'hostname': '{fact.hostname}',
    'version': '{fact.version}',
    'version_comment': '{fact.version_comment}',
    'server_uuid': '{fact.server_uuid}',
    'general_log_file': '/var/lib/mysql/{fact.hostname}.log',
    'slow_query_log_file': '/var/lib/mysql/{fact.hostname}-slow.log',
    'relay_log': '{fact.hostname}-relay-bin',
    'relay_log_index': '/var/lib/mysql/{fact.hostname}-relay-bin.index',
}
KIND = {
    (63, 1, 8, 128, 0): 'boolean',
    (63, 21, 8, 160, 0): 'unsigned',
    (63, 21, 8, 128, 0): 'signed',
    (63, 23, 5, 128, 6): 'double',
    (255, 87380, 253, 0, 31): 'string',
}

def q(v):
    return json.dumps(v, ensure_ascii=False)

BOOLEAN = '{ "1": "ON", "0": "OFF", "on": "ON", "off": "OFF", "true": "ON", "false": "OFF" }'
# Accounts not refused by the 1227 checks (assumed: root holds SUPER; not captured per variable).
ADMINS = '[root]'

if sys.argv[3] == 'persona':
    print('  # BEGIN derived (derive.py persona): SHOW VARIABLES, SET SESSION … = DEFAULT, SELECT @@…')
    print('  variables:')
    anchors = set()

    def anchor(name, value):
        if name in anchors:
            return '*' + name
        anchors.add(name)
        return f'&{name} {value}'

    for n in names:
        kind = KIND[cols[n]]
        parts = [f'name: {n}', f'value: {q(TEMPLATES.get(n, values[n]))}']
        code = set_err.get(n)
        if code == 1238:
            parts.append('read_only: true')
        elif code == 1227:
            parts.append(f'set_error: {ADMIN_KEYS[set_msg[n]]}')
            parts.append(f"set_error_exempt: {anchor('admins', ADMINS)}")
        elif code in ERR_KEYS:
            parts.append(f'set_error: {ERR_KEYS[code]}')
            if code == 1229:
                parts.append('global_only: true')
        if n in LOG_FILES:
            parts.append(f"directories: {anchor('log_dirs', LOG_DIRECTORIES)}")
            parts.append('invalid_error: wrong_value')
            parts.append('type_error: wrong_type')
        elif code == 1230:
            parts.append('default_error: no_default_value')
        elif code is not None:
            raise SystemExit(f'unexpected SET error {code} for {n}')
        if n in TRACKED:
            parts.append('track: true')
        if n == 'character_set_results':
            # SET character_set_results = NULL is tracked and shown as '' (session-state-erp).
            parts.append('values: { "null": "" }')
        if kind == 'boolean':
            parts.append(f"values: {anchor('boolean', BOOLEAN)}")
            # A literal that is not a boolean is refused (variables-invalid-boolean).
            parts.append('invalid_error: wrong_value')
        if n == 'resultset_metadata':
            # metadata-variable: 1 and 0 are FULL and NONE; anything else, and SET GLOBAL,
            # are refused.
            parts.append('values: { "full": "FULL", "1": "FULL", "none": "NONE", "0": "NONE" }')
            parts.append('invalid_error: wrong_value')
        if n == 'resultset_metadata' or n in SESSION_ONLY:
            parts.append('global_error: session_variable')
        if set_warn.get(n):
            parts.append(f'set_warnings: {set_warn[n]}')
        print('    - { ' + ', '.join(parts) + ' }')
    print('  # END derived')
else:
    groups = {}
    for n in names:
        kind = KIND[cols[n]]
        if kind == 'string' and selected[n] is None and values[n] == '':
            kind = 'nullable'
        groups.setdefault(kind, []).append(n)
    spec = {
        'boolean': ('{ charset: 63, length: 1, type: longlong, flags: 128 }', '{ "ON": "1", "OFF": "0" }'),
        'unsigned': ('{ charset: 63, length: 21, type: longlong, flags: 160 }', None),
        'signed': ('{ charset: 63, length: 21, type: longlong, flags: 128 }', None),
        'double': ('{ charset: 63, length: 23, type: double, flags: 128, decimals: 6 }', None),
        'nullable': ('{ charset: 255, length: 87380, type: var_string, decimals: 31 }', '{ "": null }'),
    }
    print('    # BEGIN derived (derive.py exchanges): column type of each SELECT @@variable')
    print('    typed:')
    for kind in ['boolean', 'unsigned', 'signed', 'double', 'nullable']:
        col, vals = spec[kind]
        print(f'      - column: {col}')
        if vals:
            print(f'        values: {vals}')
        print('        variables: [' + ', '.join(groups.get(kind, [])) + ']')
    print('    deprecated: [' + ', '.join(n for n in names if n in warned) + ']')
    print('    # END derived')
