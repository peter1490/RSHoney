exec(open('/tmp/capr.py').read().split('def reg(user)')[0])
USERS[''] = ''
for pipe, uuid, mk in [('svcctl', scmr.MSRPC_UUID_SCMR, 'scm'), ('winreg', rrp.MSRPC_UUID_RRP, 'reg')]:
    try:
        d = connect('', pipe, uuid)
    except Exception as e:
        print(pipe, 'connect', e); continue
    if mk == 'scm':
        for a in [0x02000000, 0x1, 0x20015]:
            open_scm(d, a, 'anon OpenSCM %x' % a)
    else:
        r = rrp.OpenLocalMachine(); r['ServerName'] = NULL; r['samDesired'] = 0x02000000
        call(d, r, 'anon OpenHKLM')
