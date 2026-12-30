#!/usr/bin/env python3
"""Makes the files a twin host needs from the configured tree: kernel, initrd, a GPT disk with
one ext4 root, kind.yaml, manifest.json and the twin-net.conf lines of the persona. Run by
build.sh.
"""

from __future__ import annotations

import argparse
import bz2
import datetime
import glob
import gzip
import hashlib
import json
import lzma
import os
import shutil
import stat
import struct
import subprocess
import sys
import zlib

import yaml

SECTOR = 512
FIRST_SECTOR = 2048
# Discoverable Partitions Specification, root partition of the architecture.
ROOT_TYPE = {"arm64": "B921B045-1DF0-41C3-AF44-4C6F280D3FAE", "amd64": "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"}
# Firecracker: aarch64 boots a PE `Image`; x86_64 boots an ELF vmlinux or a bzImage and
# recommends the former (its docs/rootfs-and-kernel-setup.md, v1.19.0). Debian's arm64
# vmlinuz is an Image already.
BOOT_ARGS = {"arm64": "root=/dev/vda1 ro console=tty0 console=ttyS0,115200", "amd64": "root=/dev/vda1 ro console=tty0 console=ttyS0,115200 reboot=k panic=1"}


def extract_vmlinux(image: bytes) -> bytes:
    """The ELF kernel inside an x86 bzImage (Linux boot protocol, fields of the setup header)."""
    if image[0x202:0x206] != b"HdrS" or struct.unpack_from("<H", image, 0x206)[0] < 0x0208:
        raise SystemExit("assemble: not a bzImage of boot protocol 2.08 or later")
    start = ((image[0x1F1] or 4) + 1) * SECTOR
    offset, length = struct.unpack_from("<II", image, 0x248)
    payload = image[start + offset : start + offset + length]
    if payload.startswith(b"\x1f\x8b"):
        kernel = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(payload)
    elif payload.startswith((b"\xfd7zXZ\x00", b"\x5d\x00\x00")):
        kernel = lzma.LZMADecompressor().decompress(payload)
    elif payload.startswith(b"BZh"):
        kernel = bz2.BZ2Decompressor().decompress(payload)
    elif payload.startswith(b"\x28\xb5\x2f\xfd"):
        # The kernel's build appends the uncompressed size (4 bytes) after the frame.
        kernel = subprocess.run(["zstd", "-dc"], input=payload[:-4], stdout=subprocess.PIPE, check=True).stdout
    else:
        raise SystemExit(f"assemble: unknown kernel compression {payload[:4].hex()}")
    if not kernel.startswith(b"\x7fELF"):
        raise SystemExit("assemble: the decompressed kernel is not an ELF file")
    return kernel


def guest_kernel(vmlinuz: bytes, arch: str) -> tuple[bytes, str]:
    if arch == "amd64":
        return extract_vmlinux(vmlinuz), "ELF vmlinux"
    if vmlinuz.startswith(b"\x1f\x8b"):
        vmlinuz = gzip.decompress(vmlinuz)
    if vmlinuz[0x38:0x3C] != b"ARM\x64":
        raise SystemExit("assemble: the arm64 kernel is not an Image")
    return vmlinuz, "arm64 Image"


def tree(root):
    """Every path of the tree with its lstat, parents first."""
    yield root, os.lstat(root)
    for directory, subdirectories, names in os.walk(root):
        for name in subdirectories + names:
            path = os.path.join(directory, name)
            yield path, os.lstat(path)


def set_times(root, install, started):
    """Gives the files the build wrote the dates of the persona's installation.

    What a package shipped keeps the modification date of the package, as after a real
    installation, and none of those may be later than the installation. What the build created
    or changed gets the install date, spread as the build spread it. Returns the change and creation time of every path, which only the file system
    can be given.
    """
    entries = list(tree(root))
    seen, stamps = set(), []
    newer = [p[len(root) :] for p, info in entries if info.st_mtime < started - 5 and info.st_mtime > install]
    if newer:
        raise SystemExit(f"assemble: {len(newer)} file(s) are dated after install_date: {sorted(newer)[:5]}")
    for path, info in entries:
        if (info.st_dev, info.st_ino) in seen:
            continue
        seen.add((info.st_dev, info.st_ino))
        since = max(0, info.st_ctime - started)
        written = install + since
        if info.st_mtime >= started - 5:
            modified = install + max(0, info.st_mtime - started)
        else:
            modified = info.st_mtime
        # A file newer than the install date was upgraded since then: changed after it.
        changed = int(max(written, modified))
        os.utime(path, (max(written, modified), modified), follow_symlinks=False)
        stamps.append((path[len(root) :] or "/", changed))
    return stamps


def debugfs_commands(stamps, install):
    commands = []
    skipped = 0
    for path, changed in stamps:
        if '"' in path or "\n" in path or "\\" in path:
            skipped += 1
            continue
        for field in ("ctime", "crtime"):
            commands.append(f'set_inode_field "{path}" {field} @{changed}\n')
    for field in ("atime", "ctime", "crtime", "mtime"):
        commands.append(f'set_inode_field "/lost+found" {field} @{install}\n')
    if skipped:
        print(f"assemble: {skipped} path(s) keep the build's change time (unusual names)", file=sys.stderr)
    return "".join(commands)


def make_disk(root, out, work, persona, arch, root_uuid, stamps):
    disk = os.path.join(out, "disk.img")
    part = os.path.join(work, "root.ext4")
    size = persona["machine"]["disk_gib"] << 30
    with open(disk, "wb") as fh:
        fh.truncate(size)
    layout = f"label: gpt\nunit: sectors\nstart={FIRST_SECTOR}, type={ROOT_TYPE[arch]}\n"
    subprocess.run(["sfdisk", "--quiet", disk], input=layout, text=True, check=True)
    table = json.loads(subprocess.run(["sfdisk", "--json", disk], stdout=subprocess.PIPE, text=True, check=True).stdout)
    partition = table["partitiontable"]["partitions"][0]
    blocks_kib = partition["size"] * SECTOR // 1024
    # The file system says it was made on the install day.
    env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(persona["install_date"]))
    with open(part, "wb") as fh:
        fh.truncate(partition["size"] * SECTOR)
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-U", root_uuid, "-d", root, part, f"{blocks_kib}k"], env=env, check=True)
    commands = os.path.join(work, "times.debugfs")
    with open(commands, "w", encoding="utf-8") as fh:
        fh.write(debugfs_commands(stamps, persona["install_date"]))
    done = subprocess.run(["debugfs", "-w", "-f", commands, part], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=True)
    errors = [line for line in done.stderr.splitlines() if line and not line.startswith("debugfs ")]
    if errors:
        raise SystemExit("assemble: debugfs: " + "; ".join(errors[:5]))
    subprocess.run(["e2fsck", "-fn", part], env=env, stdout=subprocess.DEVNULL, check=True)
    subprocess.run(["dd", f"if={part}", f"of={disk}", "bs=1M", f"seek={FIRST_SECTOR * SECTOR >> 20}", "conv=sparse,notrunc", "status=none"], check=True)
    os.unlink(part)


def kind_yaml(persona, arch, install_dir):
    net, machine = persona["network"], persona["machine"]
    document = [
        {
            "warm": 1,
            "max_twins": 2,
            "session_time_limit_ms": 1_800_000,
            "session_idle_limit_ms": 600_000,
            "spec": {
                "kind": persona["kind"],
                "services": [{"name": "ssh", "port": 22}],
                "limits": {
                    "cpu_millis": machine["vcpus"] * 1000,
                    "memory_mib": machine["memory_mib"],
                    "disk_mib": machine["disk_gib"] * 1024,
                    "bandwidth_kbit": machine["bandwidth_kbit"],
                    "max_pids": 128,
                },
                "network": {
                    "subnet": net["subnet"],
                    "twin_address": net["address"],
                    "gateway": net["gateway"],
                    "dns_servers": net["resolvers"],
                },
                "backend": {
                    "driver": "firecracker",
                    "source": {
                        "from": "boot",
                        "kernel_path": os.path.join(install_dir, "vmlinuz"),
                        "initrd_path": os.path.join(install_dir, "initrd.img"),
                        "rootfs_path": os.path.join(install_dir, "disk.img"),
                        "rootfs": "private_copy",
                        "network_setup": "guest",
                        "base_boot_args": BOOT_ARGS[arch],
                    },
                },
            },
        }
    ]
    header = (
        "# The twin kind of this image: the list of `twins.pool.kinds` of a farm configuration.\n"
        "# Written by twins/debian/build.sh from the persona; do not edit, rebuild.\n"
    )
    return header + yaml.safe_dump(document, sort_keys=False, default_flow_style=None, width=120)


def digest(path):
    total = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            total.update(block)
    return {"sha256": total.hexdigest(), "bytes": os.path.getsize(path)}


def image_files(directory):
    """Every file of the image, by its path in it: what the manifest lists, so that
    whoever checks the manifest checks the whole directory."""
    files = {}
    for top, _, names in os.walk(directory):
        for name in names:
            path = os.path.join(top, name)
            files[os.path.relpath(path, directory)] = digest(path)
    return dict(sorted(files.items()))


def main():
    parser = argparse.ArgumentParser()
    for name in ("--root", "--persona", "--persona-source", "--host-keys", "--out", "--install-dir", "--arch", "--snapshot", "--root-uuid", "--packages"):
        parser.add_argument(name, required=True)
    parser.add_argument("--started", required=True, type=int)
    args = parser.parse_args()
    root = os.path.abspath(args.root)
    with open(args.persona, encoding="utf-8") as fh:
        persona = json.load(fh)
    os.umask(0o022)
    os.mkdir(args.out, 0o755)
    work = os.path.dirname(os.path.abspath(args.out))

    (vmlinuz,) = glob.glob(os.path.join(root, "boot/vmlinuz-*"))
    (initrd,) = glob.glob(os.path.join(root, "boot/initrd.img-*"))
    version = os.path.basename(vmlinuz).removeprefix("vmlinuz-")
    with open(vmlinuz, "rb") as fh:
        kernel, kernel_format = guest_kernel(fh.read(), args.arch)
    with open(os.path.join(args.out, "vmlinuz"), "wb") as fh:
        fh.write(kernel)
    shutil.copyfile(initrd, os.path.join(args.out, "initrd.img"))
    for name in ("vmlinuz", "initrd.img"):
        os.chmod(os.path.join(args.out, name), 0o644)

    # The host's own name must not be in the image.
    host = os.uname().nodename
    if host and host != persona["host"]["hostname"]:
        found = subprocess.run(["grep", "-rIlF", "--", host, os.path.join(root, "etc"), os.path.join(root, "var")], stdout=subprocess.PIPE, text=True)
        if found.stdout:
            raise SystemExit(f"assemble: the build host's name is in the image: {found.stdout.split()[:5]}")

    stamps = set_times(root, persona["install_date"], args.started)
    make_disk(root, args.out, work, persona, args.arch, args.root_uuid, stamps)

    with open(os.path.join(args.out, "kind.yaml"), "w", encoding="utf-8") as fh:
        fh.write(kind_yaml(persona, args.arch, args.install_dir))
    net = persona["network"]
    with open(os.path.join(args.out, "twin-net.conf"), "w", encoding="utf-8") as fh:
        fh.write(
            "# The lines of deploy/twinhost/twin-net.conf that follow from the persona.\n"
            f"GUEST_ADDRESS={net['address']}\nGUEST_PREFIX={net['prefix']}\nGATEWAY={net['gateway']}\nSERVICE_PORTS=22\n"
        )
    # They are part of the image, so they are in it before the manifest is written.
    persona_out = os.path.join(args.out, "persona.json")
    shutil.copyfile(args.persona, persona_out)
    os.chmod(persona_out, 0o600)
    keys_out = os.path.join(args.out, "host-keys")
    shutil.copytree(args.host_keys, keys_out)
    os.chmod(keys_out, 0o700)

    with open(args.packages, encoding="utf-8") as fh:
        packages = [dict(zip(("name", "version", "arch"), line.rstrip("\n").split("\t"))) for line in fh if line.strip()]
    manifest = {
        "builder": "twins/debian",
        "built_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": persona["kind"],
        "suite": "trixie",
        "arch": args.arch,
        "snapshot": args.snapshot,
        "persona_sha256": digest(args.persona_source)["sha256"],
        "ssh_banner": persona["ssh"]["banner"],
        "kernel": {"version": version, "format": kernel_format},
        "files": image_files(args.out),
        "packages": packages,
    }
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
