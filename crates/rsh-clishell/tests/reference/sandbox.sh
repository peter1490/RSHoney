#!/bin/sh
# Runs one command line of the corpus in a fresh copy of the reference system.
# Called by runner.sh inside `unshare -m -p -f -u`, so its mounts and processes are gone
# when it ends. POSIX sh: it runs under bash (Debian) and BusyBox ash.
#   sandbox.sh SHELL CASEFILE
set -e
shell=$1
cmd=$(cat "$2")
mount -t tmpfs tmpfs /work
mkdir -p /work/u /work/w /work/m
mount -t overlay overlay -o lowerdir=/,upperdir=/work/u,workdir=/work/w /work/m
mount -t proc proc /work/m/proc
mount -o rbind /dev /work/m/dev
mount -t tmpfs -o mode=1777 shm /work/m/dev/shm
mount -t sysfs -o ro sysfs /work/m/sys
# The sources are on the filesystem of the new root, and removed once bound: a `df` then
# shows no mount of them (same device as `/`), so its column widths are the reference's own.
mkdir /work/m/.fixed
for f in cpuinfo meminfo uptime loadavg version partitions; do
    cp "/fixed/$f" "/work/m/.fixed/$f"
    mount -o bind "/work/m/.fixed/$f" "/work/m/proc/$f"
done
rm -r /work/m/.fixed
if [ -d /work/m/sys/class/dmi/id ]; then
    mount -t tmpfs tmpfs /work/m/sys/class/dmi/id
    echo QEMU >/work/m/sys/class/dmi/id/sys_vendor
fi
for f in hosts hostname resolv.conf; do
    cp "/fixed/$f" "/work/m/etc/$f"
done
hostname web01
# sshd runs the login shell under its basename: `sh` where root's shell is /bin/sh (dash on
# Debian, ash on BusyBox), which is the name those shells put in their messages.
if [ "$shell" = bash ]; then login=/bin/bash; else login=/bin/sh; shell=sh; fi
set +e
# The environment an OpenSSH `exec` request gives the login shell (see PROVENANCE.md).
# No corpus line reads the kernel log: it would be the host's.
# The timeout runs inside: killing the namespace from outside would leave its processes.
timeout -s KILL 20 chroot /work/m /bin/sh -c 'cd /root && exec /usr/bin/env -i \
    SHELL="$2" PWD=/root LOGNAME=root MOTD_SHOWN=pam HOME=/root \
    SSH_CONNECTION="10.66.0.1 51000 10.66.0.2 22" USER=root \
    SSH_CLIENT="10.66.0.1 51000 22" \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    "$0" -c "$1"' "$shell" "$cmd" "$login"
exit $?
