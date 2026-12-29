#!/usr/bin/env bash
# Builds the disk image of a Debian 13 twin for Firecracker.
#
#   twins/debian/build.sh <persona.yaml> <output directory>
#
# Run it as root on a Debian 13 host (the KVM VM of lab/kvm, or a twin host). The image is for
# the host's own architecture, arm64 or amd64. It needs the network to reach
# snapshot.debian.org. The output directory gets vmlinuz, initrd.img, disk.img, kind.yaml,
# manifest.json, host-keys/, persona.json (the checked persona) and twin-net.conf (the lines of
# deploy/twinhost's configuration that follow from the persona).
#
# Environment: SNAPSHOT (another snapshot.debian.org date; recorded in the manifest),
# INSTALL_DIR (where the output will live on the twin host, for the paths in kind.yaml),
# JAIL_GID (group that may read disk.img, the jailer's gid; default 65010).
set -euo pipefail

# Every package comes from this date of snapshot.debian.org, signed by Debian's archive key.
SNAPSHOT=${SNAPSHOT:-20261220T000000Z}
SUITE=trixie
JAIL_GID=${JAIL_GID:-65010}

here=$(cd "$(dirname "$0")" && pwd)
die() { echo "build.sh: $*" >&2; exit 1; }

[ $# -eq 2 ] || die "usage: build.sh <persona.yaml> <output directory>"
persona=$1
out=$2
[ -f "$persona" ] || die "no such persona: $persona"
[ "$(id -u)" = 0 ] || die "run as root (package installation in a chroot)"
# shellcheck disable=SC1091
[ "$(. /etc/os-release && echo "$VERSION_CODENAME")" = "$SUITE" ] || die "the build host must be Debian $SUITE"
for tool in mmdebstrap sfdisk mke2fs debugfs e2fsck unshare chroot dd python3; do
  command -v "$tool" >/dev/null || die "missing tool: $tool (apt-get install mmdebstrap fdisk e2fsprogs util-linux python3)"
done
python3 -c 'import yaml' 2>/dev/null || die "missing python3-yaml"
[[ $SNAPSHOT =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "SNAPSHOT: expected 20261220T000000Z"
[[ $JAIL_GID =~ ^[0-9]+$ ]] || die "JAIL_GID: expected a number"
arch=$(dpkg --print-architecture)
case $arch in arm64 | amd64) ;; *) die "architecture $arch is not supported" ;; esac
keyring=/usr/share/keyrings/debian-archive-keyring.gpg
[ -f "$keyring" ] || die "no Debian archive key: $keyring"

mkdir -p "$out"
out=$(cd "$out" && pwd)
# Never remove or overwrite something that is not an earlier output of this script.
if [ -n "$(ls -A "$out")" ] && ! grep -q '"builder": "twins/debian"' "$out/manifest.json" 2>/dev/null; then
  die "$out is not empty and is not an earlier image"
fi
install_dir=${INSTALL_DIR:-$out}
case $install_dir in /*) ;; *) die "INSTALL_DIR must be absolute" ;; esac

work=$(mktemp -d "${out%/}.work.XXXXXX")
# The mounts of the chroot live in their own mount namespace and are gone before this runs;
# --one-file-system keeps it that way whatever happens.
trap 'rm -rf --one-file-system "$work"' EXIT
umask 022

echo "== persona"
python3 -I "$here/lib/persona.py" "$persona" "$work/persona.json" --snapshot "$SNAPSHOT"
packages=$(python3 -I -c 'import json,sys; print(",".join(json.load(open(sys.argv[1]))["packages"]))' "$work/persona.json")
packages+=",linux-image-cloud-$arch,debian-archive-keyring"

started=$(date +%s)
echo "== Debian $SUITE ($arch) from snapshot.debian.org/$SNAPSHOT"
# The build host's proxy settings stay on the build host: they are never written in the image.
mmdebstrap --mode=root --variant=important --architectures="$arch" \
  --keyring="$keyring" \
  --aptopt='Acquire::Check-Valid-Until "false"' \
  --aptopt='Acquire::Retries "5"' \
  --skip=cleanup/apt/lists \
  --include="$packages" \
  "$SUITE" "$work/root" \
  "deb http://snapshot.debian.org/archive/debian/$SNAPSHOT $SUITE main" \
  "deb http://snapshot.debian.org/archive/debian/$SNAPSHOT $SUITE-updates main" \
  "deb http://snapshot.debian.org/archive/debian-security/$SNAPSHOT $SUITE-security main"

echo "== configuration"
uuid=$(cat /proc/sys/kernel/random/uuid)
unshare --mount --propagation private -- \
  python3 -I "$here/lib/customize.py" --root "$work/root" --persona "$work/persona.json" \
  --snapshot "$SNAPSHOT" --root-uuid "$uuid" --host-keys "$work/host-keys" --packages "$work/packages.tsv"

echo "== disk, kernel, manifest"
python3 -I "$here/lib/assemble.py" --root "$work/root" --persona "$work/persona.json" \
  --persona-source "$persona" --out "$work/out" --install-dir "$install_dir" --arch "$arch" \
  --snapshot "$SNAPSHOT" --root-uuid "$uuid" --started "$started" --packages "$work/packages.tsv"

# Put the new files in place of the old ones only once everything has worked.
chmod 0600 "$work/persona.json"
mv "$work/persona.json" "$work/out/persona.json"
mv "$work/host-keys" "$work/out/host-keys"
chmod 0700 "$work/out/host-keys"
chmod 0640 "$work/out/disk.img"
chgrp "$JAIL_GID" "$work/out/disk.img"
rm -rf --one-file-system "$out/host-keys"
mv -f "$work/out/"* "$out/"

echo "== built $out"
cat "$out/twin-net.conf"
