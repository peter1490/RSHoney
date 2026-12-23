exec(open('/tmp/cap.py').read().split('def svcctl')[0])
import json, sys, struct
from impacket.dcerpc.v5 import scmr, rrp
d = connect('root', 'winreg', rrp.MSRPC_UUID_RRP)
def raw(req):
    d.call(req.opnum, req)
    return d.recv()
def H(b):
    x = rrp.RPC_HKEY(); x.fromString(b); return x
out = []
def walk(h, path, depth):
    r = rrp.BaseRegQueryInfoKey(); r['hKey'] = H(h); r['lpClassIn'] = '\0'
    x = raw(r)
    w = struct.unpack('<12L', x[-48:]) if len(x) >= 48 else None
    rec = {'path': path, 'info': x.hex(), 'values': [], 'subkeys': []}
    out.append(rec)
    i = 0
    while i < 200:
        r = rrp.BaseRegEnumValue(); r['hKey'] = H(h); r['dwIndex'] = i
        r.fields['lpValueNameIn'].fields['MaximumLength'] = 1024
        r.fields['lpValueNameIn'].fields['Data'].fields['Data'].fields['MaximumCount'] = 512
        r['lpType'] = 0; r['lpData'] = b' ' * 2048; r['lpcbData'] = 2048; r['lpcbLen'] = 2048
        r = d.request(r, checkError=False)
        if r['ErrorCode'] != 0: break
        rec['values'].append({'name': r['lpValueNameOut'].rstrip('\0'), 'type': r['lpType'], 'data': b''.join(r['lpData']).hex()})
        i += 1
    i = 0
    while i < 200 and depth < 9:
        r = rrp.BaseRegEnumKey(); r['hKey'] = H(h); r['dwIndex'] = i
        r.fields['lpNameIn'].fields['MaximumLength'] = 1024
        r.fields['lpNameIn'].fields['Data'].fields['Data'].fields['MaximumCount'] = 512
        r['lpClassIn'] = ' ' * 64
        r['lpftLastWriteTime'] = NULL
        r = d.request(r, checkError=False)
        if r['ErrorCode'] != 0: break
        name = r['lpNameOut'].rstrip('\0')
        rec['subkeys'].append(name)
        o = rrp.BaseRegOpenKey(); o['hKey'] = H(h); o['lpSubKey'] = name + '\0'; o['dwOptions'] = 1; o['samDesired'] = 0x02000000
        o = d.request(o, checkError=False)
        if o['ErrorCode'] == 0:
            sub = o['phkResult'].getData()
            walk(sub, path + '\\' + name, depth + 1)
        i += 1
for name, req in [('HKLM', rrp.OpenLocalMachine()), ('HKU', rrp.OpenUsers()), ('HKCR', rrp.OpenClassesRoot()), ('HKCU', rrp.OpenCurrentUser()), ('HKPD', rrp.OpenPerformanceData()), ('HKPT', rrp.OpenPerformanceText())]:
    req['ServerName'] = NULL; req['samDesired'] = 0x02000000
    x = d.request(req, checkError=False)
    if x['ErrorCode'] != 0:
        print('root', name, x['ErrorCode'], file=sys.stderr); continue
    walk(x['phKey'].getData(), name, 0)
print(json.dumps(out))
d = connect('root', 'svcctl', scmr.MSRPC_UUID_SCMR)
scm = scmr.hROpenSCManagerW(d, dwDesiredAccess=0x02000000)['lpScHandle']
for n in ['Spooler', 'NETLOGON', 'RemoteRegistry', 'WINS']:
    s = scmr.hROpenServiceW(d, scm, n + '\0', dwDesiredAccess=0x02000000)['lpServiceHandle']
    r = scmr.RQueryServiceConfig2W(); r['hService'] = s; r['dwInfoLevel'] = 1; r['cbBufSize'] = 4096
    d.call(r.opnum, r); x = d.recv()
    blob = x[4:4+4096]
    desc = blob[4:].decode('utf-16le', 'replace').split('\0')[0]
    r = scmr.RQueryServiceStatusEx(); r['hService'] = s; r['InfoLevel'] = 0; r['cbBufSize'] = 36
    d.call(r.opnum, r); y = d.recv()
    print('SVC', n, json.dumps(desc), struct.unpack('<9L', y[4:40]))
