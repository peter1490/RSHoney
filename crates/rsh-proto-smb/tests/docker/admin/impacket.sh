#!/bin/sh
# Impacket's example clients against the decoy. Each block starts with `--- name` and ends with
# `=== name exit N`; `tests/docker_admin.rs` reads them.
#
#   impacket.sh ADDRESS
T="Administrator:Summer2026!@$1"
U="honey:Winter2026!@$1"
cd /opt/impacket-examples || exit 1
run() {
    name=$1
    limit=$2
    shift 2
    printf '%s\n' "--- $name"
    timeout "$limit" python3 -W ignore "$@" 2>&1
    printf '%s\n' "=== $name exit $?"
}
run list 30 services.py "$T" list
run status 30 services.py "$T" status -name RemoteRegistry
run config 30 services.py "$T" config -name Spooler
run create 30 services.py "$T" create -name rshsvc -display "Rsh Service" -path 'cmd.exe /c whoami'
run new-config 30 services.py "$T" config -name rshsvc
run start 30 services.py "$T" start -name rshsvc
run change 30 services.py "$T" change -name rshsvc -path 'C:\Windows\Temp\x.exe' \
    -start_name '.\svc' -password 'Hunter2!'
run stop 30 services.py "$T" stop -name rshsvc
run delete 30 services.py "$T" delete -name rshsvc
run user-create 30 services.py "$U" create -name nope -display nope -path 'cmd.exe'
run query 60 reg.py "$T" query -keyName 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
run tree 60 reg.py "$T" query -keyName 'HKLM\SYSTEM\CurrentControlSet\Control' -s
run add 60 reg.py "$T" add -keyName 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' \
    -v Updater -vt REG_SZ -vd 'C:\Windows\Temp\x.exe'
run added 60 reg.py "$T" query -keyName 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
run save 60 reg.py "$T" save -keyName 'HKLM\SAM' -o 'C:\Windows\Temp'
run remove 60 reg.py "$T" delete -keyName 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' \
    -v Updater
printf '%s\n' "--- smbexec"
printf 'whoami\nexit\n' | timeout 60 python3 -W ignore smbexec.py "$T" 2>&1
printf '%s\n' "=== smbexec exit $?"
run psexec 180 psexec.py "$T" whoami
run secretsdump 120 secretsdump.py "$T"
