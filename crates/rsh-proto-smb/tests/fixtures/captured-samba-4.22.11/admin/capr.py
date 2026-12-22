import sys, struct
sys.path.insert(0, '/tmp')
exec(open('/tmp/cap.py').read().split('def svcctl')[0])

def H(raw):
    x = rrp.RPC_HKEY(); x.fromString(raw); return x

def rcall(d, req, label):
    return call(d, req, label)

def rstr(v):
    u = rrp.RPC_UNICODE_STRING()
    u['Data'] = v
    return u

def reg(user):
    print('==== winreg as', user)
    d = connect(user, 'winreg', rrp.MSRPC_UUID_RRP)
    roots = {}
    for cls, n in [(rrp.OpenClassesRoot, 'HKCR'), (rrp.OpenCurrentUser, 'HKCU'), (rrp.OpenLocalMachine, 'HKLM'), (rrp.OpenPerformanceData, 'HKPD'), (rrp.OpenUsers, 'HKU'), (rrp.OpenCurrentConfig, 'HKCC'), (rrp.OpenPerformanceText, 'HKPT')]:
        r = cls(); r['ServerName'] = NULL; r['samDesired'] = 0x02000000
        roots[n] = h(call(d, r, 'Open%s MAX' % n))
    r = rrp.OpenLocalMachine(); r['ServerName'] = NULL; r['samDesired'] = 0xF003F; call(d, r, 'OpenHKLM ALL')
    hklm = roots['HKLM']
    r = rrp.BaseRegGetVersion(); r['hKey'] = H(hklm); call(d, r, 'GetVersion')
    def openk(parent, name, access, label, options=1):
        r = rrp.BaseRegOpenKey(); r['hKey'] = H(parent); r['lpSubKey'] = name + '\0'; r['dwOptions'] = options; r['samDesired'] = access
        return call(d, r, label)
    for name, a in [('SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 0x02000000), ('software\\microsoft\\windows nt\\currentversion', 0x20019), ('SOFTWARE', 0xF003F), ('nosuch', 0x02000000), ('SOFTWARE\\nosuch', 0x02000000), ('', 0x02000000), ('SYSTEM\\CurrentControlSet\\Control\\Lsa', 0x02000000), ('SAM', 0x02000000), ('SECURITY', 0x02000000), ('SYSTEM\\CurrentControlSet\\Services', 0x02000000)]:
        openk(hklm, name, a, 'OpenKey %r %x' % (name, a))
    cv = h(openk(hklm, 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 0x02000000, 'OpenKey CV kept'))
    def info(k, label):
        r = rrp.BaseRegQueryInfoKey(); r['hKey'] = H(k); r['lpClassIn'] = NULL if False else ''
        r['lpClassIn'] = '\0' * 0
        return call(d, r, label)
    r = rrp.BaseRegQueryInfoKey(); r['hKey'] = H(cv); r['lpClassIn'] = '\0'; call(d, r, 'QueryInfoKey CV')
    r = rrp.BaseRegQueryInfoKey(); r['hKey'] = H(hklm); r['lpClassIn'] = '\0'; call(d, r, 'QueryInfoKey HKLM')
    def enumk(k, i, label, size=1024):
        r = rrp.BaseRegEnumKey(); r['hKey'] = H(k); r['dwIndex'] = i
        r.fields['lpNameIn'].fields['MaximumLength'] = size; r.fields['lpNameIn'].fields['Data'].fields['Data'].fields['MaximumCount'] = size // 2
        r['lpClassIn'] = ' ' * 64
        r['lpftLastWriteTime'] = NULL
        return call(d, r, label)
    for i in [0, 1, 200]:
        enumk(hklm, i, 'EnumKey HKLM %d' % i)
    enumk(hklm, 0, 'EnumKey HKLM 0 tiny', 4)
    def enumv(k, i, label, size=1024, nsize=512):
        r = rrp.BaseRegEnumValue(); r['hKey'] = H(k); r['dwIndex'] = i
        r.fields['lpValueNameIn'].fields['MaximumLength'] = nsize; r.fields['lpValueNameIn'].fields['Data'].fields['Data'].fields['MaximumCount'] = nsize // 2
        r['lpData'] = b' ' * size; r['lpcbData'] = size; r['lpcbLen'] = 0; r['lpType'] = 0
        return call(d, r, label)
    for i in [0, 1, 100]:
        enumv(cv, i, 'EnumValue CV %d' % i)
    def queryv(k, name, size, label, hasdata=True):
        r = rrp.BaseRegQueryValue(); r['hKey'] = H(k); r['lpValueName'] = name + '\0'
        r['lpData'] = (b' ' * size) if hasdata else NULL; r['lpcbData'] = size; r['lpcbLen'] = size; r['lpType'] = 0
        return call(d, r, label)
    for name, size in [('CurrentVersion', 512), ('currentversion', 512), ('CurrentVersion', 1), ('nosuch', 512), ('', 512)]:
        queryv(cv, name, size, 'QueryValue %r %d' % (name, size))
    queryv(cv, 'CurrentVersion', 0, 'QueryValue CurrentVersion no data', hasdata=False)
    r = rrp.BaseRegCreateKey(); r['hKey'] = H(hklm); r['lpSubKey'] = 'SOFTWARE\\Acme\0'; r['lpClass'] = NULL; r['dwOptions'] = 0; r['samDesired'] = 0x02000000; r['lpSecurityAttributes'] = NULL; r['lpdwDisposition'] = 1
    a = call(d, r, 'CreateKey SOFTWARE\\Acme')
    k = h(a)
    r = rrp.BaseRegCreateKey(); r['hKey'] = H(hklm); r['lpSubKey'] = 'SOFTWARE\\Acme\0'; r['lpClass'] = NULL; r['dwOptions'] = 0; r['samDesired'] = 0x02000000; r['lpSecurityAttributes'] = NULL; r['lpdwDisposition'] = 1
    call(d, r, 'CreateKey SOFTWARE\\Acme again')
    r = rrp.BaseRegSetValue(); r['hKey'] = H(k); r['lpValueName'] = 'v\0'; r['dwType'] = 1; r['lpData'] = 'hi\0'.encode('utf-16le'); r['cbData'] = 6
    call(d, r, 'SetValue v')
    queryv(k, 'v', 512, 'QueryValue v')
    r = rrp.BaseRegDeleteValue(); r['hKey'] = H(k); r['lpValueName'] = 'v\0'; call(d, r, 'DeleteValue v')
    r = rrp.BaseRegDeleteValue(); r['hKey'] = H(k); r['lpValueName'] = 'v\0'; call(d, r, 'DeleteValue v again')
    r = rrp.BaseRegSaveKey(); r['hKey'] = H(k); r['lpFile'] = 'C:\\Windows\\Temp\\x.tmp\0'; r['pSecurityAttributes'] = NULL; call(d, r, 'SaveKey')
    r = rrp.BaseRegSaveKey(); r['hKey'] = H(k); r['lpFile'] = 'x.tmp\0'; r['pSecurityAttributes'] = NULL; call(d, r, 'SaveKey relative')
    r = rrp.BaseRegFlushKey(); r['hKey'] = H(k); call(d, r, 'FlushKey')
    r = rrp.BaseRegDeleteKey(); r['hKey'] = H(hklm); r['lpSubKey'] = 'SOFTWARE\\Acme\0'; call(d, r, 'DeleteKey SOFTWARE\\Acme')
    r = rrp.BaseRegDeleteKey(); r['hKey'] = H(hklm); r['lpSubKey'] = 'SOFTWARE\\Acme\0'; call(d, r, 'DeleteKey again')
    r = rrp.BaseRegDeleteKey(); r['hKey'] = H(hklm); r['lpSubKey'] = 'SOFTWARE\0'; call(d, r, 'DeleteKey with subkeys')
    r = rrp.BaseRegCloseKey(); r['hKey'] = H(k); call(d, r, 'CloseKey')
    r = rrp.BaseRegCloseKey(); r['hKey'] = H(k); call(d, r, 'CloseKey again')
    r = rrp.BaseRegQueryInfoKey(); r['hKey'] = H(k); r['lpClassIn'] = '\0'; call(d, r, 'QueryInfoKey closed')
    r = rrp.BaseRegQueryValue(); r['hKey'] = H(k); r['lpValueName'] = 'v\0'; r['lpData'] = b' ' * 4; r['lpcbData'] = 4; r['lpcbLen'] = 4; r['lpType'] = 0
    call(d, r, 'QueryValue closed')
    for op in [12, 14, 24, 30, 40]:
        d.call(op, b'')
        try:
            print('opnum %d ->' % op, d.recv().hex())
        except Exception as e:
            print('opnum %d FAULT %s' % (op, e))

for u in ['root', 'honey']:
    reg(u)
