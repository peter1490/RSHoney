#!/bin/sh
# What the "server" holds beyond its distribution: an administrator, a key, a history, a
# web page. Invented values; the passwords are lab-only.
set -e
if command -v useradd >/dev/null 2>&1; then
    useradd -m -s /bin/bash -c 'Site Admin' admin
    usermod -aG sudo admin
    history=/root/.bash_history
else
    adduser -D -s /bin/sh -g 'Site Admin' admin
    history=/root/.ash_history
fi
printf 'root:toor4web\nadmin:admin2026\n' | chpasswd >/dev/null 2>&1
mkdir -p /root/.ssh /var/www/html /var/log /var/spool/cron/crontabs /etc/ssh
chmod 700 /root/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIllustrativeKeyOfTheAdministratorXXXXXXX admin@laptop' >/root/.ssh/authorized_keys
printf 'ls\ncd /var/www/html\nsystemctl restart nginx\nexit\n' >"$history"
chmod 600 /root/.ssh/authorized_keys "$history"
echo '<h1>web01</h1>' >/var/www/html/index.html

# A server has host keys; `service ssh restart` fails without them.
if command -v ssh-keygen >/dev/null 2>&1; then ssh-keygen -A >/dev/null; mkdir -p /run/sshd; fi
