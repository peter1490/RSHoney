exec(open('/tmp/capr.py').read().split('def reg(user)')[0])
for user in ['root','honey']:
    d = connect(user, 'winreg', rrp.MSRPC_UUID_RRP)
    r = rrp.OpenLocalMachine(); r['ServerName'] = NULL; r['samDesired'] = 0x02000000
    hklm = h(call(d, r, 'OpenHKLM'))
    r = rrp.BaseRegOpenKey(); r['hKey'] = H(hklm); r['lpSubKey'] = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\0'; r['dwOptions']=1; r['samDesired']=0x02000000
    cv = h(call(d, r, 'open cv'))
    for i, n, size in [(0, 1024, 512), (1, 1024, 512), (100, 1024, 512), (0, 4, 512), (0, 1024, 1)]:
        r = rrp.BaseRegEnumValue(); r['hKey'] = H(cv); r['dwIndex'] = i
        r.fields['lpValueNameIn'].fields['MaximumLength'] = n; r.fields['lpValueNameIn'].fields['Data'].fields['Data'].fields['MaximumCount'] = n // 2
        r['lpType'] = 0; r['lpData'] = b' ' * size; r['lpcbData'] = size; r['lpcbLen'] = size
        call(d, r, 'EnumValue %d name=%d data=%d' % (i, n, size))
    r = rrp.BaseRegEnumValue(); r['hKey'] = H(cv); r['dwIndex'] = 0
    r.fields['lpValueNameIn'].fields['MaximumLength'] = 1024; r.fields['lpValueNameIn'].fields['Data'].fields['Data'].fields['MaximumCount'] = 512
    r['lpType'] = 0; r['lpData'] = NULL; r['lpcbData'] = 0; r['lpcbLen'] = 0
    call(d, r, 'EnumValue 0 nodata')
    r = rrp.BaseRegQueryMultipleValues(); r['hKey'] = H(cv)
    d.call(29, b''); 
    try: d.recv()
    except Exception as e: print('29', e)
