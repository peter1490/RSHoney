#!/bin/sh
# Inside the privileged reference container: sets up the "server" once, records its
# filesystem, and runs every corpus line under each shell. Driven by capture.py, which
# mounts this directory on /capture, the corpus lines on /cases and the results on /out.
#   runner.sh SHELL...
set -e
mkdir -p /work /fixed /srv/www/bin

# Files the kernel would fill with what this host is: fixed for every case.
cp /proc/cpuinfo /fixed/cpuinfo
cp /proc/meminfo /fixed/meminfo
echo '356412.27 1401233.10' >/fixed/uptime
echo '0.08 0.03 0.01 1/132 4242' >/fixed/loadavg
cp /capture/persona/proc_version /fixed/version
printf 'major minor  #blocks  name\n\n 254        0   41943040 vda\n 254        1   41941999 vda1\n' >/fixed/partitions
printf '127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nff02::1\tip6-allnodes\nff02::2\tip6-allrouters\n10.66.0.2\tweb01\n' >/fixed/hosts
echo web01 >/fixed/hostname
printf 'search example.internal\nnameserver 10.66.0.1\n' >/fixed/resolv.conf

# The web server the download chains reach, and an address that refuses.
ip addr add 198.51.100.23/32 dev lo
ip addr add 198.51.100.24/32 dev lo
printf '#!/bin/sh\necho x-ran\nid -un\n' >/srv/www/x.sh
printf '#!/bin/sh\necho y-ran\n' >/srv/www/y.sh
cp /srv/www/x.sh /srv/www/t.sh
cp /srv/www/x.sh /srv/www/ftp.sh
for a in x86 arm mips; do head -c 4096 /bin/true >"/srv/www/bin/$a"; done
chmod 0644 /srv/www/x.sh /srv/www/y.sh /srv/www/t.sh /srv/www/ftp.sh /srv/www/bin/*
busybox httpd -p 198.51.100.23:80 -h /srv/www

sh /capture/setup.sh

unshare -m -p -f -u sh /capture/sandbox.sh sh /capture/snapshot.case >/out/snapshot.txt 2>/out/snapshot.err

for shell in "$@"; do
    mkdir -p "/out/$shell"
    while read -r id; do
        echo "$shell $id"
        date +%s >"/out/$shell/$id.t"
        st=0
        unshare -m -p -f -u sh /capture/sandbox.sh "$shell" "/cases/$id" \
            </dev/null >"/out/$shell/$id.out" 2>"/out/$shell/$id.err" || st=$?
        echo "$st" >"/out/$shell/$id.st"
    done </cases/list
done
echo done
