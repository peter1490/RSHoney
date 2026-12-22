import sys, struct
from impacket.dcerpc.v5 import transport, scmr, rrp
from impacket.dcerpc.v5.dtypes import NULL

USERS = {'root': 'Summer2026!', 'honey': 'Winter2026!'}

def connect(user, pipe, uuid):
    t = transport.DCERPCTransportFactory(r'ncacn_np:127.0.0.1[\pipe\%s]' % pipe)
    t.set_credentials(user, USERS[user])
    d = t.get_dce_rpc()
    d.connect()
    d.bind(uuid)
    return d

def call(d, req, label):
    stub = req.getData()
    d.call(req.opnum, req)
    try:
        data = d.recv()
    except Exception as e:
        print('%-60s FAULT %s' % (label, e))
        return None
    code = struct.unpack('<L', data[-4:])[0]
    print('%-60s %5d(0x%x) len=%d %s' % (label, code, code, len(data), data.hex() if len(data) < 400 else data[:200].hex() + '..'))
    return data

def h(data):
    return data[:20] if data is not None else b'\0' * 20

def s(x):
    return NULL if x is None else x + '\0'

def open_scm(d, access, label, db='ServicesActive'):
    r = scmr.ROpenSCManagerW()
    r['lpMachineName'] = 'DUMMY\0'
    r['lpDatabaseName'] = s(db)
    r['dwDesiredAccess'] = access
    return call(d, r, label)

def open_svc(d, scm, name, access, label):
    r = scmr.ROpenServiceW()
    r['hSCManager'] = scm
    r['lpServiceName'] = name + '\0'
    r['dwDesiredAccess'] = access
    return call(d, r, label)

def svcctl(user):
    print('==== svcctl as', user)
    d = connect(user, 'svcctl', scmr.MSRPC_UUID_SCMR)
    for a, n in [(0x02000000, 'MAX'), (0xF003F, 'ALL'), (0x5, 'CONNECT|ENUM'), (0x80000000, 'GENREAD'), (0x2, 'CREATE'), (0x20005, 'READ'), (0xF01FF, 'SVCALL')]:
        x = open_scm(d, a, 'OpenSCM %s' % n)
    open_scm(d, 0x02000000, 'OpenSCM db=NULL', None)
    open_scm(d, 0x02000000, 'OpenSCM db=Bogus', 'Bogus')
    scm = h(open_scm(d, 0x02000000, 'OpenSCM MAX (kept)'))
    for name in ['Spooler', 'spooler', 'NETLOGON', 'RemoteRegistry', 'nosuch', '']:
        x = open_svc(d, scm, name, 0x02000000, 'OpenService %r MAX' % name)
    x = open_svc(d, scm, 'Spooler', 0xF01FF, 'OpenService Spooler ALL')
    svc = h(open_svc(d, scm, 'Spooler', 0x02000000, 'OpenService Spooler kept'))
    open_svc(d, b'\x11' * 20, 'Spooler', 0x02000000, 'OpenService bad handle')
    open_svc(d, svc, 'Spooler', 0x02000000, 'OpenService on service handle')
    r = scmr.RQueryServiceStatus(); r['hService'] = svc; call(d, r, 'QueryServiceStatus Spooler')
    r = scmr.RQueryServiceStatus(); r['hService'] = scm; call(d, r, 'QueryServiceStatus on scm handle')
    for size in [0, 36, 8192]:
        r = scmr.RQueryServiceStatusEx(); r['hService'] = svc; r['InfoLevel'] = 0; r['cbBufSize'] = size
        call(d, r, 'QueryServiceStatusEx size=%d' % size)
    r = scmr.RQueryServiceStatusEx(); r['hService'] = svc; r['InfoLevel'] = 1; r['cbBufSize'] = 100; call(d, r, 'QueryServiceStatusEx level1')
    for size in [0, 10, 8192]:
        r = scmr.RQueryServiceConfigW(); r['hService'] = svc; r['cbBufSize'] = size
        call(d, r, 'QueryServiceConfigW size=%d' % size)
    for lvl in [1, 2, 3]:
        for size in [0, 4096]:
            r = scmr.RQueryServiceConfig2W(); r['hService'] = svc; r['dwInfoLevel'] = lvl; r['cbBufSize'] = size
            call(d, r, 'QueryServiceConfig2W level=%d size=%d' % (lvl, size))
    for size in [0, 4096]:
        r = scmr.REnumServicesStatusW(); r['hSCManager'] = scm; r['dwServiceType'] = 0x30; r['dwServiceState'] = 3; r['cbBufSize'] = size; r['lpResumeIndex'] = NULL
        call(d, r, 'EnumServicesStatusW size=%d' % size)
    r = scmr.REnumServicesStatusW(); r['hSCManager'] = scm; r['dwServiceType'] = 0x30; r['dwServiceState'] = 3; r['cbBufSize'] = 200; r['lpResumeIndex'] = 0
    call(d, r, 'EnumServicesStatusW size=200 resume0')
    for st, ty in [(1, 0x30), (2, 0x30), (3, 0x0b)]:
        r = scmr.REnumServicesStatusW(); r['hSCManager'] = scm; r['dwServiceType'] = ty; r['dwServiceState'] = st; r['cbBufSize'] = 4096; r['lpResumeIndex'] = NULL
        call(d, r, 'EnumServicesStatusW state=%d type=%x' % (st, ty))
    r = scmr.RGetServiceDisplayNameW(); r['hSCManager'] = scm; r['lpServiceName'] = 'Spooler\0'; r['lpcchBuffer'] = 0; call(d, r, 'GetServiceDisplayName 0')
    r = scmr.RGetServiceDisplayNameW(); r['hSCManager'] = scm; r['lpServiceName'] = 'Spooler\0'; r['lpcchBuffer'] = 256; call(d, r, 'GetServiceDisplayName 256')
    r = scmr.RGetServiceKeyNameW(); r['hSCManager'] = scm; r['lpDisplayName'] = 'Print Spooler\0'; r['lpcchBuffer'] = 256; call(d, r, 'GetServiceKeyName 256')
    r = scmr.RGetServiceDisplayNameW(); r['hSCManager'] = scm; r['lpServiceName'] = 'nosuch\0'; r['lpcchBuffer'] = 256; call(d, r, 'GetServiceDisplayName nosuch')
    r = scmr.REnumDependentServicesW(); r['hService'] = svc; r['dwServiceState'] = 3; r['cbBufSize'] = 4096; call(d, r, 'EnumDependentServices')
    r = scmr.RStartServiceW(); r['hService'] = svc; r['argc'] = 0; r['argv'] = NULL; call(d, r, 'StartService Spooler')
    for c, n in [(1, 'STOP'), (2, 'PAUSE'), (3, 'CONTINUE'), (4, 'INTERROGATE'), (200, '200')]:
        r = scmr.RControlService(); r['hService'] = svc; r['dwControl'] = c; call(d, r, 'ControlService %s' % n)
    r = scmr.RDeleteService(); r['hService'] = svc; call(d, r, 'DeleteService Spooler')
    r = scmr.RCreateServiceW()
    r['hSCManager'] = scm; r['lpServiceName'] = 'evil\0'; r['lpDisplayName'] = 'evil\0'; r['dwDesiredAccess'] = 0xF01FF
    r['dwServiceType'] = 0x10; r['dwStartType'] = 3; r['dwErrorControl'] = 1; r['lpBinaryPathName'] = 'C:\\x.exe\0'
    r['lpLoadOrderGroup'] = NULL; r['lpdwTagId'] = NULL; r['lpDependencies'] = NULL; r['dwDependSize'] = 0
    r['lpServiceStartName'] = NULL; r['lpPassword'] = NULL; r['dwPwSize'] = 0
    call(d, r, 'CreateService evil')
    r = scmr.RChangeServiceConfigW()
    r['hService'] = svc; r['dwServiceType'] = 0xffffffff; r['dwStartType'] = 0xffffffff; r['dwErrorControl'] = 0xffffffff
    r['lpBinaryPathName'] = 'C:\\y.exe\0'; r['lpLoadOrderGroup'] = NULL; r['lpdwTagId'] = NULL; r['lpDependencies'] = NULL; r['dwDependSize'] = 0
    r['lpServiceStartName'] = NULL; r['lpPassword'] = NULL; r['dwPwSize'] = 0; r['lpDisplayName'] = NULL
    call(d, r, 'ChangeServiceConfig Spooler')
    r = scmr.RCloseServiceHandle(); r['hSCObject'] = svc; call(d, r, 'CloseServiceHandle svc')
    r = scmr.RCloseServiceHandle(); r['hSCObject'] = svc; call(d, r, 'CloseServiceHandle again')
    r = scmr.RQueryServiceStatus(); r['hService'] = svc; call(d, r, 'QueryServiceStatus closed')
    r = scmr.RQueryServiceLockStatusW(); r['hSCManager'] = scm; r['cbBufSize'] = 4096; call(d, r, 'QueryServiceLockStatus')
    r = scmr.RLockServiceDatabase(); r['hSCManager'] = scm; call(d, r, 'LockServiceDatabase')
    for op in [7, 9, 22, 35, 47, 60]:
        d.call(op, b'')
        try:
            print('opnum %d ->' % op, d.recv().hex())
        except Exception as e:
            print('opnum %d FAULT %s' % (op, e))

for u in ['root', 'honey']:
    svcctl(u)
