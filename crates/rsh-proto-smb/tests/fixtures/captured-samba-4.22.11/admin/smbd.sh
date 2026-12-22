#!/bin/sh
set -e
mkdir -p /srv/public /run/samba /var/lib/samba/private /tmp/l
cat > /tmp/smb.conf <<C
[global]
  workgroup = NORTHWIND
  netbios name = NWT-FS01
  server min protocol = SMB2_02
  disable spoolss = yes
  load printers = no
  bind interfaces only = yes
  interfaces = lo
  log level = 1
[public]
  path = /srv/public
  read only = no
C
useradd -M honey >/dev/null 2>&1 || true
printf 'Winter2026!\nWinter2026!\n' | smbpasswd -c /tmp/smb.conf -a -s honey >/dev/null
printf 'Summer2026!\nSummer2026!\n' | smbpasswd -c /tmp/smb.conf -a -s root >/dev/null
echo "127.0.0.1 $(hostname)" >> /etc/hosts
chown -R honey /srv/public
smbd -D -s /tmp/smb.conf -l /tmp/l
sleep 2
