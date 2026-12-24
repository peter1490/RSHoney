#!/bin/sh
# Persona northwind: the lab's fictional accounts, groups and computers. Passwords are lab
# values only (README.md). Account states exist so that each bind failure can be observed.
set -eux
BASE='DC=northwind-trading,DC=example'
U() { samba-tool user create "$@"; }

samba-tool ou create "OU=Staff,$BASE" --description='Staff accounts'
samba-tool ou create "OU=Service Accounts,$BASE" --description='Service accounts'
samba-tool ou create "OU=Workstations,$BASE"
samba-tool ou create "OU=Servers,$BASE"

U jsmith 'Northwind2026!' --userou='OU=Staff' --given-name=John --surname=Smith \
  --job-title='Purchasing Manager' --mail-address='john.smith@northwind-trading.example' \
  --telephone-number='+44 20 7946 0321' --department=Purchasing --company='Northwind Trading Ltd'
U mlopez 'Welcome123' --userou='OU=Staff' --given-name=Maria --surname=Lopez \
  --job-title='Sales Executive' --mail-address='maria.lopez@northwind-trading.example' \
  --department=Sales
U dpatel 'P@ssw0rd-IT' --userou='OU=Staff' --given-name=Dev --surname=Patel \
  --job-title='IT Administrator' --mail-address='dev.patel@northwind-trading.example' \
  --department=IT
U tbaker 'Spring2025!' --userou='OU=Staff' --given-name=Tom --surname=Baker
U ewilson 'Autumn2024!' --userou='OU=Staff' --given-name=Emma --surname=Wilson
U newstarter 'Changeme123!' --userou='OU=Staff' --given-name=Nora --surname=Kane
U night-ops 'NightShift-2026' --userou='OU=Staff' --given-name=Sam --surname=Reed
U kiosk 'Kiosk-2026!' --userou='OU=Staff' --given-name=Kiosk --surname=Terminal
U svc-backup 'Backup-2019!' --userou='OU=Service Accounts' --description='Nightly backup job'
U svc-sql 'SqlSvc-2020!' --userou='OU=Service Accounts' --description='SQL Server service account'
U svc-legacy 'Legacy-2015!' --userou='OU=Service Accounts' --description='Legacy application'

# Account states.
samba-tool user disable tbaker
samba-tool user setexpiry ewilson --days=0
samba-tool user setpassword newstarter --newpassword='Changeme123!' --must-change-at-next-login

# Kerberoastable and AS-REP roastable accounts, as real domains tend to hold.
samba-tool spn add MSSQLSvc/nwt-sql01.northwind-trading.example:1433 svc-sql
samba-tool spn add MSSQLSvc/nwt-sql01.northwind-trading.example svc-sql

samba-tool user setexpiry svc-backup --noexpiry
samba-tool user setexpiry svc-sql --noexpiry

# Logon hours that never allow a logon, and a workstation list that excludes the client.
python3 - <<'EOF'
import base64, ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
lp = LoadParm(); lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
def modify(account, attr, value):
    res = db.search(base=db.domain_dn(), expression="(sAMAccountName=%s)" % account)
    m = ldb.Message(); m.dn = res[0].dn
    m[attr] = ldb.MessageElement(value, ldb.FLAG_MOD_REPLACE, attr)
    db.modify(m)
# AS-REP roastable: NORMAL_ACCOUNT | DONT_REQ_PREAUTH.
modify("svc-legacy", "userAccountControl", "4194816")
modify("night-ops", "logonHours", b"\x00" * 21)
modify("kiosk", "userWorkstations", "NWT-KIOSK01")
EOF

samba-tool group add IT-Admins --description='Domain and server administrators'
samba-tool group add Finance --description='Finance department'
samba-tool group add Helpdesk --description='First line support'
samba-tool group addmembers IT-Admins dpatel
samba-tool group addmembers 'Domain Admins' IT-Admins
samba-tool group addmembers Finance jsmith
samba-tool group addmembers Helpdesk mlopez
samba-tool group addmembers 'Backup Operators' svc-backup

samba-tool computer create NWT-WS01 --computerou='OU=Workstations' \
  --description='John Smith workstation'
samba-tool computer create NWT-FS01 --computerou='OU=Servers' --description='File server'
samba-tool computer create NWT-SQL01 --computerou='OU=Servers'
