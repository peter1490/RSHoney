#!/bin/sh
# The guest's first and only process: runs /job/job.sh, sends /out back over the second serial
# line and powers off.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mkdir -p /out
touch /.rsh-netlab
echo "guest kernel $(uname -r)"
for m in veth tun af_packet; do
    modprobe "$m" 2>/dev/null || true
done
ip link set lo up
sh /job/job.sh </dev/null || echo "job failed: $?"
stty -F /dev/ttyS1 raw 2>/dev/null
tar -c -C /out . | base64 >/dev/ttyS1
sync
sleep 1
echo 1 >/proc/sys/kernel/sysrq
echo o >/proc/sysrq-trigger
sleep 30
