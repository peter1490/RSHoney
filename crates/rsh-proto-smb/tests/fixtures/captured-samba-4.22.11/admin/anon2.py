exec(open('/tmp/capr.py').read().split('def reg(user)')[0])
USERS[''] = ''
d = connect('', 'winreg', rrp.MSRPC_UUID_RRP)
r = rrp.OpenLocalMachine(); r['ServerName'] = NULL; r['samDesired'] = 0x02000000
hklm = h(call(d, r, 'anon OpenHKLM'))
for a in [0x02000000, 0x20019, 0x20006, 0x1, 0xF003F]:
    o = rrp.BaseRegOpenKey(); o['hKey'] = H(hklm); o['lpSubKey'] = 'SOFTWARE\0'; o['dwOptions'] = 1; o['samDesired'] = a
    call(d, o, 'anon OpenKey SOFTWARE %x' % a)
o = rrp.BaseRegGetVersion(); o['hKey'] = H(hklm); call(d, o, 'anon GetVersion')
d = connect('', 'svcctl', scmr.MSRPC_UUID_SCMR)
scm = h(open_scm(d, 0x02000000, 'anon OpenSCM'))
for a in [0x02000000, 0x1, 0x4, 0x2008d, 0x10, 0x20]:
    open_svc(d, scm, 'Spooler', a, 'anon OpenService %x' % a)
d = connect('honey', 'svcctl', scmr.MSRPC_UUID_SCMR)
scm = h(open_scm(d, 0x02000000, 'honey OpenSCM'))
for a in [0x1, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x2, 0x10000, 0x20000, 0x40000, 0x80000, 0x80000000, 0x40000000]:
    open_svc(d, scm, 'Spooler', a, 'honey OpenService %x' % a)
d = connect('root', 'svcctl', scmr.MSRPC_UUID_SCMR)
scm = h(open_scm(d, 0x02000000, 'root OpenSCM'))
for a in [0xf01ff, 0x40000000, 0x1000000]:
    open_svc(d, scm, 'Spooler', a, 'root OpenService %x' % a)
