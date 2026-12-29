#!/usr/bin/env python3
"""Boots a built image in a network slot with plain Firecracker and checks it over SSH.

    check.sh <image directory> [--twin-net PATH] [--firecracker PATH] [--keep]

Root, on a host with /dev/kvm. Everything it makes (a private network namespace standing for
the host, one slot, a copy of the disk) is its own and is removed. No fake internet runs while
the machine boots and serves: nothing answers on its network. At the end a stand-in listens
on the private host, to see what the guest sends arrive.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import yaml

# Names of the platform that nothing an intruder can read may carry.
PLATFORM = r"rshoney|rsh-twin|rsh_twin|rshtw|honeypot|honeytoken|\bhoney|\bdecoy|fakenet|snapshot\.debian|img\.work"
# What the stand-in listener answers every name with.
SINK = "198.51.100.77"
SO_ORIGINAL_DST = 80
# What the health checks of the farm and of the twin driver do: connect, then leave without
# logging in. Prints how many of the connections were answered with a banner.
PROBES = """
import socket, sys
answered = 0
for _ in range(int(sys.argv[2])):
    with socket.create_connection((sys.argv[1], 22), timeout=5) as s:
        answered += s.recv(64).startswith(b"SSH-2.0-")
print(answered)
"""
# No file of the image is older than what it was made from.
DATES = """stat -c %Y /boot/vmlinuz-* /boot/initrd.img-* | tr '\\n' ' '; echo
echo "newer-than-their-list: $(for f in /var/lib/dpkg/info/*.md5sums; do
  l=${f%.md5sums}.list
  [ "$(stat -c %Y "$f")" -le "$(stat -c %Y "$l")" ] || basename "$f"
done | head -3 | tr '\\n' ' ')"
[ "$(stat -c %Y /usr/sbin/sshd)" -le "$(stat -c %Y /var/lib/dpkg/info/openssh-server.list)" ] && echo sshd-before-its-list
"""
HOME_DATES = """for h in /root /home/*; do find "$h" -mindepth 1 -newer "$h" -print -quit; done"""


def farm_logins(hostname):
    """The SSH logins of the farm's persona of this host, from the repository's catalogue."""
    here = os.path.dirname(os.path.abspath(__file__))
    logins = {}
    for path in glob.glob(os.path.join(here, "../../../deploy/compose/catalog/personas/*.yaml")):
        with open(path, encoding="utf-8") as fh:
            document = yaml.safe_load(fh)
        if document["host"]["hostname"] == hostname:
            logins.update({a["username"]: a["password"] for a in document["accounts"] if "ssh" in a["services"]})
    return logins


def dns_answer(query):
    """An A record of SINK for an A question, an empty answer for any other."""
    end = 12
    while query[end]:
        end += query[end] + 1
    end += 5  # the root label, the type and the class
    answers = 1 if query[end - 4 : end - 2] == b"\0\1" else 0
    header = query[:2] + b"\x81\x80\0\1" + answers.to_bytes(2, "big") + b"\0\0\0\0"
    record = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\x04" + socket.inet_aton(SINK)
    return header + query[12:end] + record * answers


class Checks:
    def __init__(self):
        self.failed = []
        self.passed = 0

    def check(self, name, condition, detail=""):
        if condition:
            self.passed += 1
            print(f"  ok    {name}")
        else:
            self.failed.append(name)
            print(f"  FAIL  {name}: {str(detail).strip()[:600]}")
        return bool(condition)


class Vm:
    def __init__(self, image, work, firecracker, twin_net):
        self.image, self.work, self.firecracker, self.twin_net = image, work, firecracker, twin_net
        with open(os.path.join(image, "persona.json"), encoding="utf-8") as fh:
            self.persona = json.load(fh)
        with open(os.path.join(image, "kind.yaml"), encoding="utf-8") as fh:
            self.kind = yaml.safe_load(fh)[0]["spec"]
        tag = f"c{os.getpid() % 100000}"
        self.host_ns, self.prefix = f"{tag}h", f"{tag}t"
        self.slot = f"{self.prefix}0"
        self.address = "10.99.0.2"
        self.process = None
        self.conf = os.path.join(work, "twin-net.conf")
        self.serial = os.path.join(work, "serial.log")
        self.known_hosts = os.path.join(work, "known_hosts")

    def on_host(self, argv, **kw):
        return subprocess.run(["nsenter", f"--net=/run/netns/{self.host_ns}", *argv], **kw)

    def net(self, command):
        return self.on_host(["bash", self.twin_net, "-c", self.conf, command], capture_output=True, text=True)

    def start(self):
        net = self.persona["network"]
        with open(self.conf, "w", encoding="utf-8") as fh:
            fh.write(
                f"SLOTS=1\nPREFIX={self.prefix}\nGUEST_ADDRESS={net['address']}\n"
                f"GUEST_PREFIX={net['prefix']}\nGATEWAY={net['gateway']}\nSERVICE_PORTS=22\n"
            )
        subprocess.run(["ip", "netns", "add", self.host_ns], check=True)
        self.on_host(["ip", "link", "set", "lo", "up"], check=True)
        up = self.net("up")
        if up.returncode:
            raise SystemExit(f"twin-net up failed: {up.stdout}{up.stderr}")
        keys = os.path.join(self.image, "host-keys")
        with open(self.known_hosts, "w", encoding="utf-8") as fh:
            for name in sorted(os.listdir(keys)):
                if name.endswith(".pub"):
                    with open(os.path.join(keys, name), encoding="utf-8") as key:
                        fh.write(f"{self.address} {' '.join(key.read().split()[:2])}\n")
        disk = os.path.join(self.work, "disk.img")
        subprocess.run(["cp", "--sparse=always", "--reflink=auto", os.path.join(self.image, "disk.img"), disk], check=True)
        machine = self.persona["machine"]
        config = {
            "boot-source": {
                "kernel_image_path": os.path.join(self.image, "vmlinuz"),
                "initrd_path": os.path.join(self.image, "initrd.img"),
                "boot_args": self.kind["backend"]["source"]["base_boot_args"],
            },
            "drives": [{"drive_id": "rootfs", "path_on_host": disk, "is_root_device": False, "is_read_only": False}],
            "network-interfaces": [{"iface_id": "eth0", "guest_mac": "02:00:0a:00:00:02", "host_dev_name": "tap0"}],
            "machine-config": {"vcpu_count": machine["vcpus"], "mem_size_mib": machine["memory_mib"]},
        }
        config_file = os.path.join(self.work, "vm.json")
        with open(config_file, "w", encoding="utf-8") as fh:
            json.dump(config, fh)
        with open(self.serial, "wb") as log:
            self.process = subprocess.Popen(
                ["ip", "netns", "exec", self.slot, self.firecracker, "--no-api", "--enable-pci", "--config-file", config_file],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            )

    def listen(self):
        """Stands in for the fake internet on the private host: TCP 19000 says what it was
        asked for and by whom, UDP 19053 answers DNS."""
        ready = threading.Event()

        def serve():
            # A namespace is per thread: the sockets made here are the private host's.
            with open(f"/run/netns/{self.host_ns}", encoding="ascii") as ns:
                os.setns(ns.fileno(), os.CLONE_NEWNET)
            tcp = socket.socket()
            tcp.bind(("0.0.0.0", 19000))
            tcp.listen()
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("0.0.0.0", 19053))
            ready.set()
            while True:
                for ready_socket in select.select([tcp, udp], [], [])[0]:
                    if ready_socket is udp:
                        query, peer = udp.recvfrom(4096)
                        udp.sendto(dns_answer(query), peer)
                        continue
                    client, peer = tcp.accept()
                    with client:
                        raw = client.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
                        asked = f"{socket.inet_ntoa(raw[4:8])}:{int.from_bytes(raw[2:4], 'big')}"
                        client.sendall(f"{asked} {peer[0]}\n".encode())

        threading.Thread(target=serve, daemon=True).start()
        return ready.wait(10)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        if os.path.exists(f"/run/netns/{self.host_ns}"):
            self.net("down")
            # What twin-net.sh kept for this run's own private host.
            shutil.rmtree(f"/run/rsh-twin-net/{os.stat(f'/run/netns/{self.host_ns}').st_ino}", ignore_errors=True)
            subprocess.run(["ip", "netns", "del", self.host_ns], check=False)

    def options(self):
        return [
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=3",
            "-o", "NumberOfPasswordPrompts=1", "-o", "LogLevel=ERROR",
        ]

    def ssh(self, user, password, script, timeout=60):
        """Runs `script` with bash as `user`, logging in with `password`, from the host."""
        return self.on_host(
            ["sshpass", "-e", "ssh", *self.options(), f"{user}@{self.address}", "bash -s"],
            input=script,
            env=dict(os.environ, SSHPASS=password),
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def transfer(self, tool, user, password, batch):
        return self.on_host(
            ["sshpass", "-e", tool, *self.options(), "-o", "BatchMode=no", *batch],
            env=dict(os.environ, SSHPASS=password),
            capture_output=True,
            text=True,
            timeout=60,
        )


def run(vm, checks):
    persona = vm.persona
    host, net = persona["host"], persona["network"]
    accounts = persona["accounts"]
    first = accounts[0]
    admin = next((a for a in accounts if a["sudo"]), None)

    started = time.monotonic()
    while True:
        answer = vm.ssh(first["name"], first["password"], "true\n", timeout=30)
        if answer.returncode == 0 or time.monotonic() - started > 180 or vm.process.poll() is not None:
            break
        time.sleep(0.5)
    if not checks.check(f"sshd answers {first['name']}'s password after boot", answer.returncode == 0, answer.stderr):
        return
    print(f"  info  first login {time.monotonic() - started:.1f} s after the VM started")

    def guest(script, account=None, timeout=60):
        account = account or first
        done = vm.ssh(account["name"], account["password"], script, timeout)
        return done.returncode, done.stdout.strip(), done.stderr.strip()

    def sudo(command):
        return f"echo {shlex.quote(admin['password'])} | sudo -S -p '' {command}"

    code, out, err = guest("systemctl is-system-running --wait\n", timeout=200)
    checks.check("boot finished with no failed unit", out == "running", out + err)
    code, out, err = guest("systemctl --failed --no-legend --plain\n")
    checks.check("systemctl --failed is empty", code == 0 and out == "", out + err)

    # Before anything is written in the guest.
    code, out, err = guest(DATES)
    lines = out.split("\n")
    kernel, initrd = (int(n) for n in lines[0].split())
    checks.check("the initrd is not older than its kernel", initrd >= kernel, out)
    checks.check("dpkg's lists are not older than what they list", lines[1:] == ["newer-than-their-list: ", "sshd-before-its-list"], out + err)
    if admin:
        code, out, err = guest(f"{sudo('sh -c ' + shlex.quote(HOME_DATES))}\n", admin)
        checks.check("no home directory is older than what is in it", code == 0 and out == "", out + err)

    probed = vm.on_host(["python3", "-I", "-c", PROBES, vm.address, "60"], capture_output=True, text=True, timeout=120)
    checks.check("60 connections that leave at once are all answered", probed.stdout.strip() == "60", probed.stdout + probed.stderr)
    after = vm.ssh(first["name"], first["password"], "true\n")
    checks.check("a login from the same address still works after them", after.returncode == 0, after.stderr)
    if admin:
        code, out, err = guest(f"{sudo('journalctl -b -t sshd -t sshd-session --no-pager -o cat')} | grep -F {net['gateway']} | sed 's/port [0-9]*/port N/' | sort | uniq -c | sort -rn | head -5\n", admin)
        print("  info  what the journal keeps of them:\n" + "\n".join("          " + l for l in out.split("\n")))

    for name, secret in farm_logins(host["hostname"]).items():
        answer = vm.ssh(name, secret, "id -un\n")
        checks.check(f"farm persona's {name}: its password logs in", answer.stdout.split() == [name], answer.stderr)

    for account in accounts:
        name = account["name"]
        code, out, err = guest("id -un; hostname; hostname -f\n", account)
        checks.check(f"{name}: password login, hostname", out.split("\n") == [name, host["hostname"], host["fqdn"]], out + err)
        code, out, err = guest(f"echo {shlex.quote(persona['root_password'])} | su -c 'id -u' root\n", account)
        checks.check(f"{name}: su to root with the root password", out.endswith("0"), out + err)
        code, out, err = guest(f"echo {shlex.quote(account['password'])} | sudo -S -p '' id -u\n", account)
        if account["sudo"]:
            checks.check(f"{name}: sudo", code == 0 and out == "0", out + err)
        else:
            checks.check(f"{name}: no sudo", code != 0, out + err)
    bad = vm.ssh(first["name"], first["password"] + "x", "true\n")
    checks.check("a wrong password is refused", bad.returncode != 0, bad.stdout)

    if admin:
        script = f"""set -e
{sudo('useradd --create-home --shell /bin/bash probe')}
echo probe:Probe-Secret-1 | {{ {sudo('true')}; sudo chpasswd; }}
{sudo('id probe')}
"""
        code, out, err = guest(script, admin)
        checks.check("useradd and chpasswd", code == 0, out + err)
        done = vm.ssh("probe", "Probe-Secret-1", "id -un; echo $HOME\n")
        checks.check("the new account logs in", done.stdout.split() == ["probe", "/home/probe"], done.stdout + done.stderr)
        # Its login left a user manager behind: end it first, as an administrator would.
        code, out, err = guest(f"set -e\n{sudo('loginctl terminate-user probe')}\nsleep 2\n{sudo('userdel --remove probe')}\n! id probe\n", admin)
        checks.check("userdel", code == 0, out + err)
        script = f"""set -e
echo one > ~/probe; echo two > /tmp/probe; echo three > /var/tmp/probe
{sudo('true')}
echo four | sudo tee /etc/probe >/dev/null
echo five | sudo tee /opt/probe >/dev/null
cat ~/probe /tmp/probe /var/tmp/probe /etc/probe /opt/probe | tr '\\n' ' '
rm ~/probe /tmp/probe /var/tmp/probe; sudo rm /etc/probe /opt/probe
"""
        code, out, err = guest(script, admin)
        checks.check("writing files in home, /tmp, /etc, /opt", out == "one two three four five", out + err)

    # File transfers, as the farm's relay would carry them.
    payload = os.path.join(vm.work, "payload")
    with open(payload, "wb") as fh:
        fh.write(os.urandom(300_000))
    remote = f"{first['name']}@{vm.address}"
    batch = os.path.join(vm.work, "sftp.batch")
    with open(batch, "w", encoding="utf-8") as fh:
        fh.write(f"put {payload} upload.bin\nget upload.bin {payload}.sftp\nrm upload.bin\n")
    done = vm.transfer("sftp", first["name"], first["password"], ["-b", batch, remote])
    same = done.returncode == 0 and open(payload, "rb").read() == open(payload + ".sftp", "rb").read()
    checks.check("sftp upload and download", same, done.stderr)
    done = vm.transfer("sftp", first["name"], first["password"], ["-s", "/usr/lib/openssh/sftp-server", "-b", batch, remote])
    checks.check("sftp-server also runs as a command", done.returncode == 0, done.stderr)
    up = vm.transfer("scp", first["name"], first["password"], [payload, f"{remote}:copy.bin"])
    down = vm.transfer("scp", first["name"], first["password"], ["-O", f"{remote}:copy.bin", payload + ".scp"])
    same = up.returncode == 0 and down.returncode == 0 and open(payload, "rb").read() == open(payload + ".scp", "rb").read()
    checks.check("scp upload and download (SFTP and the old protocol)", same, up.stderr + down.stderr)
    guest("rm -f copy.bin\n")

    code, out, err = guest("apt-get --version | head -1; cat /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null; apt-cache policy openssh-server\n")
    checks.check("apt-get runs", out.startswith("apt "), out + err)
    checks.check("apt has Debian's normal sources", "http://deb.debian.org/debian" in out and "snapshot" not in out, out)
    checks.check("apt knows the installed sshd from the mirror", "deb.debian.org/debian trixie/main" in out, out)

    code, out, err = guest("/usr/sbin/sshd -V 2>&1\n")
    checks.check("sshd is the engine persona's version", persona["ssh"]["banner"] == "SSH-2.0-" + out.split(",")[0], out)

    code, out, err = guest("ip -4 -o addr show scope global | awk '{print $4}'; ip -4 route show default; cat /etc/resolv.conf\n")
    lines = out.split("\n")
    checks.check("address", lines[0] == f"{net['address']}/{net['prefix']}", out)
    checks.check("default route", any(line.startswith(f"default via {net['gateway']} ") for line in lines), out)
    checks.check("resolvers", [l.split()[1] for l in lines if l.startswith("nameserver")] == net["resolvers"], out)
    code, out, err = guest("readlink /etc/localtime; echo $LANG; findmnt -no SOURCE,OPTIONS /; df -B1 --output=size / | tail -1\n")
    lines = out.split("\n")
    checks.check("time zone and locale", lines[0].endswith(host["timezone"]) and lines[1] == host["locale"], out)
    checks.check("root is /dev/vda1, writable", lines[2].startswith("/dev/vda1 rw"), out)
    checks.check("the disk has the persona's size", int(lines[3]) > 0.85 * (persona["machine"]["disk_gib"] << 30), out)

    scanned = vm.on_host(["ssh-keyscan", "-t", "rsa,ecdsa,ed25519", vm.address], capture_output=True, text=True, timeout=30)
    served = {tuple(line.split()[1:3]) for line in scanned.stdout.splitlines() if line.startswith(vm.address)}
    keys = os.path.join(vm.image, "host-keys")
    expected = set()
    for name in os.listdir(keys):
        if name.endswith(".pub"):
            with open(os.path.join(keys, name), encoding="utf-8") as fh:
                expected.add(tuple(fh.read().split()[:2]))
    checks.check("the three host keys are those of host-keys/", served == expected, f"{served} != {expected}")

    if admin:
        pattern = PLATFORM + "|" + os.uname().nodename.replace(".", r"\.")
        # The pattern goes in a file: on a sudo command line it would end up in the guest's
        # own logs and be found there.
        script = f"""printf '%s\\n' {shlex.quote(pattern)} > /tmp/names
{sudo('true')}
echo cmdline; cat /proc/cmdline
echo dmesg; sudo dmesg | grep -iE -f /tmp/names
echo files; sudo grep -rIliE -f /tmp/names /etc /var/log /root /home /boot /var/lib/systemd /var/cache/debconf 2>/dev/null
echo journal; sudo journalctl -b --no-pager | grep -iE -f /tmp/names | head
rm /tmp/names
"""
        code, out, err = guest(script, admin)
        sections = {}
        current = None
        for line in out.split("\n"):
            if line in ("cmdline", "dmesg", "files", "journal"):
                current = line
                sections[current] = []
            elif current:
                sections[current].append(line)
        cmdline = " ".join(sections.get("cmdline", []))
        base = vm.kind["backend"]["source"]["base_boot_args"]
        checks.check("/proc/cmdline: the kind's arguments, no ip=", cmdline.startswith(base) and " ip=" not in cmdline, cmdline)
        print(f"  info  /proc/cmdline: {cmdline}")
        for section in ("dmesg", "files", "journal"):
            checks.check(f"nothing names the platform in {section}", sections.get(section) == [], sections.get(section))

        # `last` records logins with a terminal, as an intruder's shell through the farm has.
        vm.on_host(
            ["sshpass", "-e", "ssh", "-tt", *vm.options(), f"{first['name']}@{vm.address}", "exit"],
            env=dict(os.environ, SSHPASS=first["password"]),
            capture_output=True,
            timeout=60,
        )
        code, out, err = guest("last -n 8 2>&1\n", admin)
        recorded = any(line.startswith(first["name"]) and net["gateway"] in line for line in out.split("\n"))
        checks.check("last shows the login from the gateway", recorded, out + err)
        code, out, err = guest(f"{sudo('journalctl -b -p err --no-pager -o cat')}; ls -l /var/log\n", admin)
        print("  info  journal errors and /var/log:\n" + "\n".join("          " + l for l in out.split("\n")))
    code, out, err = guest("systemd-detect-virt; uptime -p; systemd-analyze 2>/dev/null | head -1; getcap /usr/bin/ping\n")
    print("  info  " + out.replace("\n", "\n  info  "))
    code, out, err = guest(f"ping -c1 -W1 127.0.0.1 >/dev/null && echo works; ping -c1 -W1 {net['gateway']} >/dev/null 2>&1 || echo no-reply\n")
    checks.check("ping works, and the gateway does not answer (nothing of the slot is reachable)", out.split("\n") == ["works", "no-reply"], out + err)

    # The real machine's own network stack against the slot's rules.
    if checks.check("a stand-in listens on the private host", vm.listen()):
        code, out, err = guest("timeout 5 bash -c 'exec 3<>/dev/tcp/203.0.113.9/4444 && head -n1 <&3'\n")
        checks.check("TCP to any address arrives with its destination and the slot's source", out == f"203.0.113.9:4444 {vm.address}", out + err)
        code, out, err = guest("getent ahostsv4 probe.example.test | head -n1\n")
        checks.check("DNS to the persona's resolver is answered on the host", out.split()[:1] == [SINK], out + err)

    if admin:
        guest(f"{sudo('systemctl reboot')}\n", admin)
        try:
            vm.process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            pass
        checks.check("reboot ends the VM (the pool replaces the twin)", vm.process.poll() is not None)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("image")
    here = os.path.dirname(os.path.abspath(__file__))
    parser.add_argument("--twin-net", default=os.path.join(here, "../../../deploy/twinhost/twin-net.sh"))
    parser.add_argument("--firecracker", default="firecracker")
    parser.add_argument("--keep", action="store_true", help="keep the work directory")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("check: run as root")
    for tool in (args.firecracker, "sshpass", "ssh", "sftp", "scp", "ssh-keyscan", "nsenter", "ip", "nft"):
        if not shutil.which(tool):
            raise SystemExit(f"check: missing tool: {tool}")
    work = tempfile.mkdtemp(prefix="twin-check.", dir="/var/tmp")
    checks = Checks()
    vm = Vm(os.path.abspath(args.image), work, args.firecracker, os.path.abspath(args.twin_net))
    try:
        vm.start()
        run(vm, checks)
    finally:
        if checks.failed and os.path.exists(vm.serial):
            with open(vm.serial, "rb") as fh:
                tail = fh.read()[-3000:].decode("utf-8", "replace")
            print("  --- end of the serial console ---\n" + tail)
        vm.stop()
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    print(f"{checks.passed} passed, {len(checks.failed)} failed" + (": " + "; ".join(checks.failed) if checks.failed else ""))
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
