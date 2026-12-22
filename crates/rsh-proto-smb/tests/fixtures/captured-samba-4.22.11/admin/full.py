exec(open('/tmp/cap.py').read().split('def svcctl')[0])
import struct
d = connect('root', 'svcctl', scmr.MSRPC_UUID_SCMR)
scm = h(open_scm(d, 0x02000000, 'scm'))
def raw(d, req):
    d.call(req.opnum, req)
    return d.recv()
r = scmr.REnumServicesStatusW(); r['hSCManager'] = scm; r['dwServiceType'] = 0x30; r['dwServiceState'] = 3; r['cbBufSize'] = 600; r['lpResumeIndex'] = 0
x = raw(d, r); print('enum600', x.hex())
r['cbBufSize'] = 388; x = raw(d, r); print('enum388', x.hex())
r['cbBufSize'] = 60; x = raw(d, r); print('enum60', x.hex())
svc = h(open_svc(d, scm, 'Spooler', 0x02000000, 'svc'))
r = scmr.RQueryServiceConfigW(); r['hService'] = svc; r['cbBufSize'] = 512; print('cfg', raw(d, r).hex())
r = scmr.RQueryServiceStatusEx(); r['hService'] = svc; r['InfoLevel'] = 0; r['cbBufSize'] = 40; print('stex', raw(d, r).hex())
for lvl in [1,2]:
    r = scmr.RQueryServiceConfig2W(); r['hService'] = svc; r['dwInfoLevel'] = lvl; r['cbBufSize'] = 256; print('cfg2_%d' % lvl, raw(d, r).hex())
r = scmr.REnumDependentServicesW(); r['hService'] = svc; r['dwServiceState'] = 3; r['cbBufSize'] = 16; print('dep', raw(d, r).hex())
