#!/bin/sh
# Samba's `net rpc service` and `net rpc registry` against the server given, as an
# administrator (`root`) and as an ordinary user (`honey`). The same script runs against the
# smbd of the image and against the decoy; `tests/docker_admin.rs` compares the two outputs.
#
#   net_rpc.sh ADDRESS
S=$1
run() {
    printf '%s\n' "--- ${U%%\%*}: net rpc $*"
    timeout 30 net rpc "$@" -S "$S" -U "$U" 2>&1 | sed "s/$S/SERVER/g"
}
CV='HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
T='HKLM\SOFTWARE\RshTest'
for U in 'root%Summer2026!' 'honey%Winter2026!'; do
    run service list
    for s in spooler Spooler RemoteRegistry NETLOGON WINS nosuch; do
        run service status "$s"
    done
    run service stop Spooler
    run service start Spooler
    run service pause Spooler
    run service resume Spooler
    run service stop nosuch
    for k in HKLM 'HKLM\SOFTWARE' "$CV" 'HKLM\SYSTEM\CurrentControlSet\Services\Spooler' \
        'HKLM\SYSTEM\CurrentControlSet\Control' HKU HKCU HKCR 'HKLM\nosuch' 'HKLM\SAM'; do
        run registry enumerate "$k"
    done
    run registry getvalue "$CV" SystemRoot
    run registry getvalue 'HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions' ProductType
    run registry getvalue "$CV" nosuch
    run registry createkey "$T"
    run registry createkey "$T"
    run registry setvalue "$T" v1 sz hello
    run registry setvalue "$T" v2 dword 5
    run registry enumerate "$T"
    run registry getvalue "$T" v1
    run registry deletevalue "$T" v1
    run registry deletevalue "$T" v1
    run registry enumerate "$T"
    run registry deletekey "$T"
    run registry enumerate 'HKLM\SOFTWARE'
    run registry save 'HKLM\SOFTWARE' 'c:\t.hiv'
done
