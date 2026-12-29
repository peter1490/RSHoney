#!/usr/bin/env python3
"""Turns the bootstrapped Debian tree into the persona's machine.

Run by build.sh inside its own mount namespace (`unshare -m`), so that the mounts made here
cannot outlive it. Every value comes from the persona file.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import secrets
import shutil
import subprocess
import sys
import time

# What `apt` is configured with on the finished machine: Debian's normal sources.
SOURCES = """Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://security.debian.org/debian-security
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
"""
HOST_KEYS = (("rsa", ["-b", "3072"]), ("ecdsa", ["-b", "256"]), ("ed25519", []))


class Image:
    def __init__(self, root):
        self.root = os.path.abspath(root)

    def path(self, inside):
        return os.path.join(self.root, inside.lstrip("/"))

    def run(self, argv, data=None, quiet=False):
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive", "HOME": "/root"}
        return subprocess.run(
            ["chroot", self.root, *argv],
            input=data,
            env=env,
            text=True,
            check=True,
            stdout=subprocess.PIPE if quiet else None,
            stderr=subprocess.STDOUT if quiet else None,
        ).stdout

    def write(self, inside, content, mode=0o644, owner=(0, 0)):
        target = self.path(inside)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        # Never write through a link a package left there.
        if os.path.islink(target) or os.path.exists(target):
            os.unlink(target)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(target, mode)
        os.chown(target, *owner)

    def remove(self, pattern):
        for target in glob.glob(self.path(pattern)):
            if os.path.isdir(target) and not os.path.islink(target):
                shutil.rmtree(target)
            else:
                os.unlink(target)


def mount(image):
    for argv in (
        ["mount", "-t", "proc", "proc", image.path("/proc")],
        ["mount", "-t", "sysfs", "-o", "ro", "sysfs", image.path("/sys")],
        ["mount", "--rbind", "/dev", image.path("/dev")],
        ["mount", "--make-rslave", image.path("/dev")],
        ["mount", "-t", "tmpfs", "tmpfs", image.path("/run")],
    ):
        subprocess.run(argv, check=True)


def check_ssh_version(image, banner):
    version = image.run(["/usr/sbin/sshd", "-V"], quiet=True).strip().splitlines()[-1]
    served = "SSH-2.0-" + version.split(",")[0]
    if served != banner:
        raise SystemExit(f"customize: the installed sshd is {served!r}, the engine persona's banner is {banner!r}")


def identity(image, persona):
    host = persona["host"]
    image.write("/etc/hostname", host["hostname"] + "\n")
    image.write(
        "/etc/hosts",
        "127.0.0.1\tlocalhost\n"
        f"127.0.1.1\t{host['fqdn']} {host['hostname']}\n\n"
        "# The following lines are desirable for IPv6 capable hosts\n"
        "::1     localhost ip6-localhost ip6-loopback\n"
        "ff02::1 ip6-allnodes\n"
        "ff02::2 ip6-allrouters\n",
    )
    zone = f"/usr/share/zoneinfo/{host['timezone']}"
    if not os.path.isfile(image.path(zone)):
        raise SystemExit(f"customize: no such time zone: {host['timezone']}")
    image.remove("/etc/localtime")
    os.symlink(zone, image.path("/etc/localtime"))
    with open(image.path("/usr/share/i18n/SUPPORTED"), encoding="utf-8") as fh:
        if f"{host['locale']} UTF-8" not in fh.read().splitlines():
            raise SystemExit(f"customize: no such locale: {host['locale']}")
    # As `dpkg-reconfigure locales` leaves it: the chosen line uncommented, the others kept.
    with open(image.path("/etc/locale.gen"), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    wanted = f"{host['locale']} UTF-8"
    lines = [wanted if line.lstrip("# ").rstrip() == wanted else line for line in lines]
    if wanted not in lines:
        lines.append(wanted)
    image.write("/etc/locale.gen", "".join(line + "\n" for line in lines))
    image.run(["locale-gen"], quiet=True)
    # Trixie keeps the setting in /etc/locale.conf, with /etc/default/locale a link to it.
    image.run(["update-locale", f"LANG={host['locale']}"], quiet=True)


def network(image, persona):
    net = persona["network"]
    # A Debian cloud image configures its network with systemd-networkd alone. The `important`
    # set brings ifupdown too, which needs the interface's name and would be a second manager.
    image.run(["dpkg", "--purge", "ifupdown"], quiet=True)
    image.remove("/etc/network/interfaces*")
    image.write(
        "/etc/systemd/network/10-cloud.network",
        "[Match]\nName=en* eth*\nType=ether\n\n"
        "[Network]\n"
        f"Address={net['address']}/{net['prefix']}\n"
        f"Gateway={net['gateway']}\n"
        "IPv6AcceptRA=no\n\n"
        # Booting never waits for the network.
        "[Link]\nRequiredForOnline=no\n",
    )
    image.write(
        "/etc/resolv.conf",
        f"search {persona['host']['domain']}\n" + "".join(f"nameserver {r}\n" for r in net["resolvers"]),
    )
    image.run(["systemctl", "enable", "systemd-networkd.service"], quiet=True)
    image.run(["systemctl", "disable", "systemd-networkd-wait-online.service"], quiet=True)


def accounts(image, persona):
    day = time.strftime("%Y-%m-%d", time.gmtime(persona["install_date"]))
    for account in persona["accounts"]:
        name = account["name"]
        argv = ["useradd", "--create-home", "--uid", str(account["uid"]), "--comment", account["gecos"]]
        argv += ["--shell", account["shell"]]
        if not os.path.exists(image.path(account["shell"])):
            raise SystemExit(f"customize: {name}: no such shell: {account['shell']}")
        groups = list(account["groups"]) + (["sudo"] if account["sudo"] else [])
        if groups:
            argv += ["--groups", ",".join(groups)]
        if account["primary_group"]:
            argv += ["--gid", account["primary_group"]]
        else:
            argv += ["--user-group"]
        image.run([*argv, name])
    lines = [f"root:{persona['root_password']}"] + [f"{a['name']}:{a['password']}" for a in persona["accounts"]]
    image.run(["chpasswd"], data="".join(line + "\n" for line in lines))
    # The date of the last password change is the install day, not the day of the build.
    for name in ["root"] + [a["name"] for a in persona["accounts"]]:
        image.run(["chage", "--lastday", day, name])


def ssh(image, persona):
    image.write(
        "/etc/ssh/sshd_config.d/10-access.conf",
        "PasswordAuthentication yes\n"
        "UseDNS no\n"
        f"PermitRootLogin {persona['ssh']['permit_root_login']}\n"
        # Every relayed session comes from the gateway: failures there must not lock it out.
        f"PerSourcePenaltyExemptList {persona['network']['gateway']}\n",
    )
    image.remove("/etc/ssh/ssh_host_*")


def host_keys(image, persona, out):
    os.mkdir(out, 0o700)
    comment = f"root@{persona['host']['hostname']}"
    for kind, extra in HOST_KEYS:
        target = f"/etc/ssh/ssh_host_{kind}_key"
        image.run(["ssh-keygen", "-q", "-t", kind, *extra, "-N", "", "-C", comment, "-f", target])
        for suffix in ("", ".pub"):
            copy = os.path.join(out, f"ssh_host_{kind}_key{suffix}")
            shutil.copyfile(image.path(target + suffix), copy)
            os.chmod(copy, 0o600)
    os.mkdir(image.path("/run/sshd"), 0o755)
    image.run(["/usr/sbin/sshd", "-t"])


def files(image, persona):
    if persona["motd"] is not None:
        image.write("/etc/motd", persona["motd"])
    ids = {}
    for database, name in (("passwd", "uid"), ("group", "gid")):
        with open(image.path(f"/etc/{database}"), encoding="utf-8") as fh:
            ids[name] = {line.split(":")[0]: int(line.split(":")[2]) for line in fh if line.strip()}
    homes = {}
    with open(image.path("/etc/passwd"), encoding="utf-8") as fh:
        for line in fh:
            fields = line.rstrip("\n").split(":")
            if int(fields[2]) >= 1000 and fields[5].startswith("/home/"):
                homes[fields[5]] = (int(fields[2]), int(fields[3]))
    for entry in persona["files"]:
        user, group = entry["owner"].split(":")
        if user not in ids["uid"] or group not in ids["gid"]:
            raise SystemExit(f"customize: {entry['path']}: no such owner {entry['owner']}")
        # A directory made for a file under a home belongs to the home's owner.
        parent = os.path.dirname(entry["path"])
        missing = []
        while not os.path.isdir(image.path(parent)):
            if os.path.lexists(image.path(parent)):
                raise SystemExit(f"customize: {entry['path']}: {parent} is not a directory")
            missing.append(parent)
            parent = os.path.dirname(parent)
        for directory in reversed(missing):
            os.mkdir(image.path(directory), 0o755)
            for home, (uid, gid) in homes.items():
                if directory.startswith(home + "/"):
                    os.chown(image.path(directory), uid, gid)
        resolved = os.path.realpath(image.path(parent))
        if not (resolved + "/").startswith(image.root + "/"):
            raise SystemExit(f"customize: {entry['path']}: leaves the image through a link")
        image.write(entry["path"], entry["content"], int(entry["mode"], 8), (ids["uid"][user], ids["gid"][group]))


def apt(image, snapshot):
    image.remove("/etc/apt/sources.list")
    image.remove("/etc/apt/sources.list.d/*")
    image.remove("/etc/apt/apt.conf.d/99mmdebstrap")
    image.remove("/etc/dpkg/dpkg.cfg.d/99mmdebstrap")
    image.write("/etc/apt/sources.list.d/debian.sources", SOURCES)
    # The package lists are Debian's signed lists of the snapshot date: the same files the
    # normal mirrors served then. Named after those mirrors they are what `apt` expects.
    lists = image.path("/var/lib/apt/lists")
    renames = {
        f"snapshot.debian.org_archive_debian_{snapshot}_": "deb.debian.org_debian_",
        f"snapshot.debian.org_archive_debian-security_{snapshot}_": "security.debian.org_debian-security_",
    }
    renamed = 0
    for name in os.listdir(lists):
        for old, new in renames.items():
            if name.startswith(old):
                os.rename(os.path.join(lists, name), os.path.join(lists, new + name[len(old):]))
                renamed += 1
    if renamed == 0:
        raise SystemExit("customize: no package list to rename")
    image.remove("/var/cache/apt/*.bin")
    image.remove("/var/cache/apt/archives/*.deb")
    image.run(["apt-cache", "gencaches"])


def boot(image, root_uuid):
    image.write("/etc/fstab", f"UUID={root_uuid} / ext4 errors=remount-ro 0 1\n")
    # No swap: without this the initramfs could remember the build host's.
    image.write("/etc/initramfs-tools/conf.d/resume", "RESUME=none\n")
    # The root device does not exist while building, so the file system type cannot be probed:
    # say it, or the initramfs would be made without fsck.
    image.write("/etc/initramfs-tools/conf.d/fstype", "FSTYPE=ext4\n")
    image.run(["update-initramfs", "-u", "-k", "all"])
    initrds = glob.glob(image.path("/boot/initrd.img-*"))
    kernels = glob.glob(image.path("/boot/vmlinuz-*"))
    if len(initrds) != 1 or len(kernels) != 1:
        raise SystemExit("customize: expected one kernel and one initrd in /boot")
    version = os.path.basename(kernels[0]).removeprefix("vmlinuz-")
    listing = image.run(["lsinitramfs", "/boot/" + os.path.basename(initrds[0])], quiet=True)
    with open(image.path(f"/lib/modules/{version}/modules.builtin"), encoding="utf-8") as fh:
        builtin = fh.read()
    for module in ("virtio_blk", "virtio_pci", "virtio_mmio", "ext4"):
        if f"/{module}.ko" not in listing and f"/{module}.ko" not in builtin:
            raise SystemExit(f"customize: {module} is neither in the initrd nor built into the kernel")


def unique(image):
    """The identifiers that must differ between images."""
    image.write("/etc/machine-id", secrets.token_hex(16) + "\n", 0o444)
    image.remove("/var/lib/dbus/machine-id")
    os.makedirs(image.path("/var/lib/dbus"), exist_ok=True)
    os.symlink("/etc/machine-id", image.path("/var/lib/dbus/machine-id"))
    os.makedirs(image.path("/var/lib/systemd"), exist_ok=True)
    seed = image.path("/var/lib/systemd/random-seed")
    with open(seed, "wb") as fh:
        fh.write(os.urandom(32))
    os.chmod(seed, 0o600)


def clean(image):
    """Nothing of the build stays: its logs, caches and temporary files."""
    for pattern in (
        "/var/log/dpkg.log",
        "/var/log/alternatives.log",
        "/var/log/bootstrap.log",
        "/var/log/fontconfig.log",
        "/var/log/apt/*",
        "/var/log/journal/*",
        "/var/cache/debconf/*-old",
        "/var/lib/dpkg/*-old",
        "/var/cache/ldconfig/aux-cache",
        "/usr/sbin/policy-rc.d",
        "/tmp/*",
        "/var/tmp/*",
        "/root/.bash_history",
        "/root/.cache",
    ):
        image.remove(pattern)
    for log in ("/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/faillog"):
        if os.path.exists(image.path(log)):
            os.truncate(image.path(log), 0)


def package_list(image, out):
    listing = image.run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\n"], quiet=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("".join(sorted(listing.splitlines(keepends=True))))


def main():
    parser = argparse.ArgumentParser()
    for name in ("--root", "--persona", "--snapshot", "--root-uuid", "--host-keys", "--packages"):
        parser.add_argument(name, required=True)
    args = parser.parse_args()
    with open(args.persona, encoding="utf-8") as fh:
        persona = json.load(fh)
    image = Image(args.root)
    os.umask(0o022)
    mount(image)
    check_ssh_version(image, persona["ssh"]["banner"])
    identity(image, persona)
    network(image, persona)
    accounts(image, persona)
    ssh(image, persona)
    host_keys(image, persona, args.host_keys)
    files(image, persona)
    apt(image, args.snapshot)
    boot(image, args.root_uuid)
    unique(image)
    package_list(image, args.packages)
    clean(image)
    return 0


if __name__ == "__main__":
    sys.exit(main())
