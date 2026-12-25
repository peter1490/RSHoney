#!/bin/sh
# Captures the results of scenarios.txt on tmpfs and on ext4, for each access-time mount
# option, in a throw-away privileged container (it mounts file systems there).
#
#   ./capture.sh [OUTPUT_DIRECTORY]
#
# Any Debian 13 image with perl-base, coreutils, mount and e2fsprogs serves; the default is
# the reference image of rsh-clishell (its tests/reference/Dockerfile).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../fixtures/captured-linux}
image=${IMAGE:-rsh-clishell-reference:trixie}
mkdir -p "$out"
docker run --rm --privileged --network none --name rsh-vfs-reference \
    -v "$here":/capture:ro "$image" sh -ec '
        for fs in tmpfs ext4; do
            for atime in relatime strictatime noatime; do
                mkdir -p /mnt/t
                if [ $fs = tmpfs ]; then
                    mount -t tmpfs -o $atime,size=8m tmpfs /mnt/t
                else
                    truncate -s 16M /tmp/disk
                    mkfs.ext4 -q -F /tmp/disk
                    mount -o loop,$atime /tmp/disk /mnt/t
                fi
                echo "== $fs $atime"
                perl /capture/run.pl /mnt/t /capture/scenarios.txt
                umount /mnt/t
            done
        done
        echo "== facts"
        uname -sr | sed "s/-.*//"
        cat /etc/debian_version
        perl -e "print qq(perl \$^V\n)"
        dpkg-query -W coreutils e2fsprogs mount 2>/dev/null
        cat /proc/sys/fs/protected_hardlinks
    ' > "$out/results.txt"
echo "wrote $out/results.txt"
