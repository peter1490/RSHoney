#!/bin/sh
# Runs inside the emulator's container: boots the guest with /job (its files under /job) and
# unpacks what it writes back into /out.
set -eu
tmp=$(mktemp -d)
mkdir -p "$tmp/root/proc" "$tmp/root/sys" "$tmp/root/dev"
cp -r /job "$tmp/root/job"
cp /job/vm-init.sh "$tmp/root/init"
chmod +x "$tmp/root/init"
cp /guest.cpio "$tmp/initrd"
(cd "$tmp/root" && find . -print0 | cpio --quiet --null -o -H newc) >>"$tmp/initrd"
# The window scale a kernel offers follows the memory it has, so the size is part of what
# was observed.
cpus=2
memory_mb=8192
printf '%s virtual CPUs, %s MB of memory' "$cpus" "$memory_mb" >/out/machine.txt
timeout "${VM_TIMEOUT:-2700}" qemu-system-x86_64 \
    -machine q35 -cpu max -accel tcg,thread=multi -smp "$cpus" -m "$memory_mb" \
    -display none -monitor none -nic none -no-reboot \
    -kernel /vmlinuz -initrd "$tmp/initrd" -append "console=ttyS0 panic=-1 quiet" \
    -serial "file:/out/console.log" -serial "file:/out/result.b64"
base64 -d -i /out/result.b64 | tar -x -C /out
rm -rf "$tmp" /out/result.b64
