#!/bin/sh
# Runs inside the capture container: records the state of the filesystem and of the
# package database into the directory given as $1. Read-only for the system.
set -eu
out=$1
mkdir -p "$out"

# Packages, with what is needed to follow dependencies.
dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${Priority}\t${Section}\t${db:Status-Abbrev}\t${Depends}\t${Pre-Depends}\t${Provides}\t${binary:Summary}\t${Maintainer}\n' \
    > "$out/packages.tsv"

# Every file of the root filesystem: type, mode, uid, gid, size, mtime, path, link target.
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /capture \) -prune -o \
    -printf '%y\t%m\t%U\t%G\t%s\t%T@\t%p\t%l\n' > "$out/files.tsv"

# Which package owns which path.
: > "$out/owners.tsv"
dpkg-query -W -f='${binary:Package}\n' | while read -r p; do
    dpkg-query -L "$p" 2>/dev/null | awk -v p="$p" '/^\// { print p "\t" $0 }' >> "$out/owners.tsv"
done

cp /etc/passwd "$out/passwd"
cp /etc/group "$out/group"
# Only the shape of the shadow entries: hashes are replaced by their first character.
awk -F: 'BEGIN { OFS = ":" } { if (length($2) > 2) $2 = "$"; print }' /etc/shadow > "$out/shadow.shape"
