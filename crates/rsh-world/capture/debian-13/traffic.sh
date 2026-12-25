#!/bin/sh
# Runs inside the booted capture system (systemd is PID 1): drives each daemon with a few
# clients and keeps what they write in /root/logs. Passwords here are throwaway values of
# the capture run.
set -u
umask 022
unset http_proxy https_proxy no_proxy
L=/root/logs
mkdir -p "$L"
note() { printf '== %s\n' "$*"; }

note boot
timeout 200 systemctl is-system-running --wait
# The kernel of the capture has no IPv6 and no unprivileged user namespaces: what depends on
# them is turned off before the daemons are restarted. Nothing of this reaches the catalogue.
sed -i 's/^listen=NO/listen=YES/; s/^listen_ipv6=YES/listen_ipv6=NO/' /etc/vsftpd.conf
sed -i '/listen \[::\]/d' /etc/nginx/sites-available/default
mkdir -p /etc/systemd/system/redis-server.service.d
printf '[Service]\nPrivateUsers=false\n' > /etc/systemd/system/redis-server.service.d/capture.conf
systemctl daemon-reload
systemctl restart vsftpd redis-server nginx
sleep 3
systemctl list-units --no-pager --no-legend --type=service,timer,socket > "$L/units.list"
systemctl list-unit-files --no-pager --no-legend > "$L/unit-files.list"
cp /var/log/syslog "$L/boot.syslog"

# Name resolution for the mail and directory lines.
echo "127.0.1.1 debsrv.example.test debsrv" >> /etc/hosts

note users
useradd -m -s /bin/bash -c 'Alice Martin' alice
useradd -m -s /bin/bash -c 'Bob Durand' bob
printf 'alice:Capture-1\nbob:Capture-2\n' | chpasswd
usermod -aG sudo alice

note ssh
SSHO='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no'
sshpass -p Capture-1 ssh $SSHO alice@127.0.0.1 true
sshpass -p Capture-1 ssh -tt $SSHO alice@127.0.0.1 exit </dev/null
sshpass -p wrong ssh $SSHO -o NumberOfPasswordPrompts=1 alice@127.0.0.1 true
sshpass -p wrong ssh $SSHO -o NumberOfPasswordPrompts=1 oracle@127.0.0.1 true
mkdir -p /root/.ssh
ssh-keygen -q -t ed25519 -N '' -C capture -f /root/.ssh/capture
install -d -m 700 -o bob -g bob /home/bob/.ssh
install -m 600 -o bob -g bob /root/.ssh/capture.pub /home/bob/.ssh/authorized_keys
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /root/.ssh/capture bob@127.0.0.1 true

note sudo
su - alice -c "echo Capture-1 | sudo -S -p '' /usr/bin/id" >/dev/null
su - alice -c "echo wrong | sudo -S -p '' /usr/bin/true" >/dev/null 2>&1
su -l bob -c 'true'

note postfix
printf 'Subject: nightly report\n\nAll jobs completed.\n' | /usr/sbin/sendmail alice
printf 'EHLO client.example.test\r\n' > /tmp/smtp
( printf 'EHLO client.example.test\r\n'; sleep 1
  printf 'MAIL FROM:<bob@debsrv.example.test>\r\n'; sleep 0.3
  printf 'RCPT TO:<alice@debsrv.example.test>\r\n'; sleep 0.3
  printf 'DATA\r\n'; sleep 0.3
  printf 'Subject: hello\r\n\r\nhi\r\n.\r\n'; sleep 0.5
  printf 'QUIT\r\n' ) | curl -s -m 10 telnet://127.0.0.1:25 >/dev/null
( sleep 1; printf 'EHLO outside.example.net\r\n'; sleep 0.3
  printf 'MAIL FROM:<x@outside.example.net>\r\n'; sleep 0.3
  printf 'RCPT TO:<someone@elsewhere.example.net>\r\n'; sleep 0.3
  printf 'QUIT\r\n' ) | curl -s -m 10 telnet://127.0.0.1:25 >/dev/null
sleep 3

note vsftpd
systemctl is-active vsftpd
sed -i 's/^#write_enable=YES/write_enable=YES/' /etc/vsftpd.conf
systemctl restart vsftpd
sleep 1
echo data > /tmp/up.txt
curl -s -m 10 -T /tmp/up.txt ftp://alice:Capture-1@127.0.0.1/report.txt
curl -s -m 10 -o /dev/null ftp://alice:Capture-1@127.0.0.1/report.txt
curl -s -m 10 -o /dev/null ftp://alice:wrong@127.0.0.1/
curl -s -m 10 -o /dev/null ftp://anonymous:guest@127.0.0.1/

note samba
systemctl is-active smbd
printf 'Capture-1\nCapture-1\n' | smbpasswd -s -a alice >/dev/null
smbclient //127.0.0.1/homes -U 'alice%Capture-1' -c 'ls' >/dev/null
smbclient //127.0.0.1/homes -U 'alice%nope' -c 'ls' >/dev/null

note mariadb
systemctl is-active mariadb
mariadb -e 'select version()' > "$L/mariadb.version"
mariadb -uroot -pwrong -h127.0.0.1 -e 'select 1' >/dev/null 2>&1

note postgresql
systemctl is-active 'postgresql@17-main'
su - postgres -c "psql -Atc 'select version()'" > "$L/postgresql.version"
su - postgres -c "psql -qc \"create role app login password 'Capture-3'\""
PGPASSWORD=wrong psql -h 127.0.0.1 -U app -d postgres -c 'select 1' >/dev/null 2>&1
PGPASSWORD=Capture-3 psql -h 127.0.0.1 -U app -d postgres -c 'select 1' >/dev/null
su - postgres -c "psql -qc 'select * from missing_table'" >/dev/null 2>&1

note redis
systemctl is-active redis-server
redis-cli set k v >/dev/null
redis-cli bgsave >/dev/null
sleep 2
redis-cli info server > "$L/redis.info"

note apache2
systemctl is-active apache2
curl -s -m 10 -o /dev/null -D "$L/apache2.headers" http://127.0.0.1/
curl -s -m 10 -o /dev/null http://127.0.0.1/favicon.ico
curl -s -m 10 -o /dev/null http://127.0.0.1/wp-login.php
curl -s -m 10 -o /dev/null -X POST -d a=b http://127.0.0.1/login
curl -s -m 10 -o /dev/null --http1.0 -A 'Mozilla/5.0 (X11; Linux x86_64)' http://127.0.0.1/index.html

note nginx
systemctl is-active nginx
sed -i 's/listen 80 default_server;/listen 8080 default_server;/' /etc/nginx/sites-available/default
systemctl restart nginx
sleep 1
curl -s -m 10 -o /dev/null -D "$L/nginx.headers" http://127.0.0.1:8080/
curl -s -m 10 -o /dev/null http://127.0.0.1:8080/missing.php
curl -s -m 10 -o /dev/null http://127.0.0.1:8080/.env

note slapd
systemctl is-active slapd
ldapsearch -x -H ldap://127.0.0.1 -s base -b '' namingContexts >/dev/null
slapd -VV > "$L/slapd.version" 2>&1

note banners
(sleep 1; printf 'QUIT\r\n') | curl -s -m 5 telnet://127.0.0.1:25 | head -1 > "$L/smtp.banner"
(sleep 1) | curl -s -m 5 telnet://127.0.0.1:22 | head -1 > "$L/ssh.banner"
(sleep 1; printf 'QUIT\r\n') | curl -s -m 5 telnet://127.0.0.1:21 | head -1 > "$L/ftp.banner"
smbclient -L 127.0.0.1 -N -d0 > "$L/smb.shares" 2>&1
smbd --version > "$L/smb.version"

# One run of cron, the daily jobs, and a mail to root.
sleep 65
note processes
ps -eo pid,ppid,user,lstart,args --forest > "$L/ps.txt"
ss -lntup > "$L/ss.txt" 2>&1

note reboot-lines
systemctl restart rsyslog cron
sleep 2

note collect
find /var/log /var/mail -printf '%p\t%y\t%m\t%U\t%G\t%u\t%g\n' > "$L/var-log.ls"
cp /etc/shadow /tmp/shadow.copy
awk -F: 'BEGIN { OFS = ":" } { if (length($2) > 2) $2 = "$"; print }' /tmp/shadow.copy > "$L/shadow.shape"
cp /etc/hostname "$L/hostname"
cp -r /var/log/. "$L/var-log/"
journalctl --no-pager -o short-iso > "$L/journal.txt" 2>&1
mkdir -p "$L/mail" && cp /var/mail/* "$L/mail/" 2>/dev/null
ls -la /var/mail > "$L/mail.ls"
postqueue -p > "$L/postqueue.txt" 2>&1
note done
