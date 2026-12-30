#!/usr/bin/env python3
"""The twin network slots, proved from inside: `sudo python3 test_twin_net.py [-v]` (Linux).

Everything happens in network namespaces made here: a "host" where twin-net.sh runs, an
"internet" and a "farm" beside it, listeners standing in for the fake internet, and one
guest per slot wired to the slot's real tap (a pump copies the frames, as a virtual machine
would). The rules of the machine's own namespace are never touched.

The test skips when it is not root on Linux with `ip`, `nft`, `nsenter`, `conntrack` and `ping`.
The units are not loaded by systemd here: their commands are run in the order it would run them.
"""

import errno
import fcntl
import json
import os
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TWIN_NET = HERE.parent / "twin-net.sh"
ZONES = HERE.parents[1] / "zones"

# Matches the zone model's "rshtw*" without being a name a real slot can have.
P = f"rshtwq{os.getpid() % 1000:03d}"
HOST, INTERNET, FARM = f"{P}h", f"{P}i", f"{P}f"
GUESTS = [f"{P}g0", f"{P}g1"]
SLOTS = [f"{P}0", f"{P}1"]
GUEST_ADDRESS, GATEWAY, RESOLVER = "10.20.4.12", "10.20.4.1", "10.20.0.10"
FARM_ADDRESS, FARM_OTHER = "10.66.1.10", "10.66.1.13"
FAKE_TCP, FAKE_UDP = 19000, 19053
# A port the stand-in fake internet keeps open, and two echo ports of the host: the second
# listens on `::` and so holds IPv4-mapped sockets.
HELD_PORT, ECHO_PORT, ECHO_V6_PORT = 7000, 8024, 8025
UNIT, CHECK_UNIT = "rsh-twin-net.service", "rsh-twin-net-check.service"
# What a Docker host has: everything leaving by the uplink is masqueraded.
MASQUERADE = """table ip docker_like {
  chain post {
    type nat hook postrouting priority srcnat
    oifname "wan0" masquerade
  }
}
"""
# Counts what arrives in the "internet" namespace.
COUNTER = """table inet count {
  counter seen {
  }
  chain pre {
    type filter hook prerouting priority raw
    iifname "eth0" meta nfproto ipv4 counter name "seen"
  }
}
"""
TUNSETIFF, IFF_TAP, IFF_NO_PI, SO_ORIGINAL_DST = 0x400454CA, 0x0002, 0x1000, 80


# ---------------------------------------------------------------- run inside a namespace


def serve(role, log):
    """The listeners of one namespace. `log` gets a line per connection or datagram."""
    lock = threading.Lock()

    def record(*words):
        with lock, open(log, "a") as f:
            print(*words, file=f, flush=True)

    def tcp(port, reply):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(256)

        def answer_one(c, peer):
            with c:
                answer = reply(c, peer)
                record("tcp", port, json.dumps(answer))
                try:
                    c.sendall(json.dumps(answer).encode() + b"\n")
                    if role == "fake" and answer["orig"].endswith(f":{HELD_PORT}"):
                        while c.recv(4096):
                            pass
                except OSError:
                    pass

        def run():
            while True:
                threading.Thread(target=answer_one, args=s.accept(), daemon=True).start()

        threading.Thread(target=run, daemon=True).start()

    def echo(port, family):
        s = socket.socket(family)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", port))
        s.listen(16)

        def serve_one(c):
            with c, c.makefile("rb") as lines:
                try:
                    for line in lines:
                        record("echo", port, line.decode().strip())
                        c.sendall(line)
                except OSError:
                    pass

        def run():
            while True:
                threading.Thread(target=serve_one, args=(s.accept()[0],), daemon=True).start()

        threading.Thread(target=run, daemon=True).start()

    def udp(port, who):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))

        def run():
            while True:
                data, peer = s.recvfrom(4096)
                answer = {"who": who, "peer": peer[0]}
                record("udp", port, json.dumps(answer))
                s.sendto(json.dumps(answer).encode(), peer)

        threading.Thread(target=run, daemon=True).start()

    def fake(c, peer):
        raw = c.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port = struct.unpack("!H", raw[2:4])[0]
        return {"who": "fake", "orig": f"{socket.inet_ntoa(raw[4:8])}:{port}", "peer": peer[0]}

    def tag(name):
        return lambda c, peer: {"who": name, "peer": peer[0]}

    if role == "fake":
        tcp(FAKE_TCP, fake)
        udp(FAKE_UDP, "fake")
    elif role == "host":
        for port in (22, 8022):
            tcp(port, tag("host"))
        udp(8023, "host")
        echo(ECHO_PORT, socket.AF_INET)
        echo(ECHO_V6_PORT, socket.AF_INET6)
    elif role == "internet":
        for port in (80, 4444):
            tcp(port, tag("internet"))
        udp(4444, "internet")
    else:
        for port in (22, 80):
            tcp(port, tag(role))
    print("ready", flush=True)
    while True:
        time.sleep(3600)


def pump(slot_ns, guest_ns):
    """Frames between the slot's tap0 and a tap `eth0` made in the guest's namespace."""
    taps = []
    for namespace, name in ((slot_ns, "tap0"), (guest_ns, "eth0")):
        with open(f"/run/netns/{namespace}") as ns:
            os.setns(ns.fileno(), os.CLONE_NEWNET)
        fd = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", name.encode(), IFF_TAP | IFF_NO_PI))
        taps.append(fd)
    print("ready", flush=True)
    a, b = taps
    while True:
        for fd in select.select(taps, [], [])[0]:
            frame = os.read(fd, 65536)
            try:
                os.write(b if fd == a else a, frame)
            except OSError:
                pass  # the other end is down


def probe(kind, host, port, source=None):
    """What a client gets: the listener's line, or `refused`, `timeout`, `error N`."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    s.settimeout(2)
    try:
        if source:
            s.bind((source, 0))
        s.connect((host, int(port)))
        if kind == "udp":
            s.send(b"probe")
        data = s.recv(4096)
        print(data.decode().strip() or "closed")
    except ConnectionRefusedError:
        print("refused")
    except TimeoutError:
        print("timeout")
    except OSError as e:
        print("error", e.errno)


def hold(host, port):
    """One connection kept open: each line of stdin is sent, and what comes back printed."""
    s = socket.create_connection((host, int(port)), timeout=3)
    s.settimeout(2)
    print("ready", flush=True)
    for line in sys.stdin:
        try:
            s.sendall(line.encode())
            print(s.recv(4096).decode().strip() or "closed", flush=True)
        except TimeoutError:
            print("timeout", flush=True)
        except OSError as e:
            print("error", e.errno, flush=True)


def burst(host, port, count):
    """`count` connections attempted at once; prints how many opened within 1.5 s."""
    sockets = []
    for _ in range(int(count)):
        s = socket.socket()
        s.setblocking(False)
        s.connect_ex((host, int(port)))
        sockets.append(s)
    waiting, opened, end = set(sockets), 0, time.monotonic() + 1.5
    poller = select.poll()
    by_fd = {s.fileno(): s for s in sockets}
    for fd in by_fd:
        poller.register(fd, select.POLLOUT)
    while waiting and time.monotonic() < end:
        for fd, _ in poller.poll(100):
            poller.unregister(fd)
            waiting.discard(by_fd[fd])
            opened += by_fd[fd].getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    print(opened)
    for s in sockets:
        s.close()


def arp_frame(mac, sender, target):
    """An ARP request, broadcast, saying that `sender` is at `mac`."""
    head = b"\xff" * 6 + mac + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1)
    return head + mac + socket.inet_aton(sender) + bytes(6) + socket.inet_aton(target)


def arp_socket(interface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    s.bind((interface, 0x0806))
    return s


def arp_ask(interface, sender, target):
    """Prints `reply` when `target` answers an ARP request made in `sender`'s name."""
    s = arp_socket(interface)
    s.send(arp_frame(s.getsockname()[4], sender, target))
    end = time.monotonic() + 1
    while (left := end - time.monotonic()) > 0:
        if select.select([s], [], [], left)[0]:
            frame = s.recv(2048)
            if frame[20:22] == b"\x00\x02" and frame[28:32] == socket.inet_aton(target):
                print("reply")
                return
    print("none")


def arp_flood(interface, target, count):
    """Requests in the name of `count` hosts that do not exist."""
    s = arp_socket(interface)
    for i in range(int(count)):
        sender = f"10.20.4.{i + 2}" if i < 250 else f"10.20.6.{i - 249}"
        if sender in (GUEST_ADDRESS, target):
            sender = f"10.20.7.{i}"
        s.send(arp_frame(bytes([2, 0, 0, 0, i >> 8, i & 0xFF]), sender, target))
        time.sleep(0.001)


def tap_open(interface, uid, gid):
    """Attaches to an existing tap as `uid`: prints `refused`, or `allowed` (it may be busy)."""
    os.setgroups([])
    os.setgid(int(gid))
    os.setuid(int(uid))
    fd = os.open("/dev/net/tun", os.O_RDWR)
    try:
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH22x", interface.encode(), IFF_TAP | IFF_NO_PI))
    except PermissionError:
        print("refused")
        return
    except OSError as e:
        if e.errno != errno.EBUSY:
            raise
    print("allowed")


# ------------------------------------------------------------------------------ the test


def run(*cmd, ns=None, check=True, data=None, env=None):
    prefix = ["nsenter", f"--net=/run/netns/{ns}", "--"] if ns else []
    done = subprocess.run(
        prefix + [str(c) for c in cmd], input=data, capture_output=True, text=True, timeout=60,
        env=env,
    )
    if check and done.returncode != 0:
        raise AssertionError(f"{ns or 'machine'}: {cmd}: {done.returncode}: {done.stdout}{done.stderr}")
    return done


def missing():
    if sys.platform != "linux" or os.geteuid() != 0:
        return "needs root on Linux"
    tools = ("ip", "nft", "nsenter", "ping", "ss", "flock", "conntrack")
    absent = [t for t in tools if not shutil.which(t)]
    if not os.path.exists("/dev/net/tun"):
        absent.append("/dev/net/tun")
    return f"missing: {', '.join(absent)}" if absent else None


class Units:
    """The unit files' commands, run as systemd would order them. `systemctl` is a stand-in
    that records what it is asked."""

    def __init__(self, config, directory):
        self.config, self.state = config, "inactive"
        self.failures = ""  # what the commands that failed said, for the assertion messages
        self.asked = directory / "systemctl.log"
        stub = directory / "bin" / "systemctl"
        stub.parent.mkdir(exist_ok=True)
        stub.write_text(f'#!/bin/sh\necho "$@" >>{self.asked}\n')
        stub.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{stub.parent}:{os.environ['PATH']}"}

    def commands(self, unit, key):
        here = f"bash {TWIN_NET} -c {self.config}"
        return [
            shlex.split(line.split("=", 1)[1].replace("$$", "$").replace("/usr/local/sbin/twin-net.sh", here))
            for line in (TWIN_NET.parent / unit).read_text().splitlines()
            if line.startswith(f"{key}=")
        ]

    def succeeds(self, command, **env):
        done = run(*command, ns=HOST, check=False, env={**self.env, **env})
        if done.returncode != 0:
            self.failures += f"{command[-1]}: {done.returncode}: {done.stdout}{done.stderr}"
        return done.returncode == 0

    def stop(self, state="inactive"):
        for command in self.commands(UNIT, "ExecStopPost"):
            if not self.succeeds(command):
                state = "failed"
        self.state = state

    def follow_systemctl(self):
        if self.asked.exists() and f"stop --no-block {UNIT}" in self.asked.read_text():
            self.stop()
        self.asked.unlink(missing_ok=True)

    def start(self):
        for command in self.commands(UNIT, "ExecStart") + self.commands(UNIT, "ExecStartPost"):
            if not self.succeeds(command):
                self.stop("failed")
                return
        self.state = "active"

    def reload(self):
        for command in self.commands(UNIT, "ExecReload"):
            if not self.succeeds(command):
                break
        self.follow_systemctl()

    def timer(self):
        """What the timer starts, while the unit is active."""
        passed = all(self.succeeds(c) for c in self.commands(CHECK_UNIT, "ExecStart"))
        for command in self.commands(CHECK_UNIT, "ExecStopPost"):
            self.succeeds(command, SERVICE_RESULT="success" if passed else "exit-code")
        self.follow_systemctl()


@unittest.skipIf(missing(), str(missing()))
class TwinNet(unittest.TestCase):
    helpers = {}

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="twin-net-test-"))
        cls.config = cls.dir / "twin-net.conf"
        cls.config.write_text(
            f"SLOTS=2\nPREFIX={P}\nRANGE=10.99.0.0/16\n"
            f"GUEST_ADDRESS={GUEST_ADDRESS}\nGUEST_PREFIX=24\nGATEWAY={GATEWAY}\n"
            f"SERVICE_PORTS=22\nRELAY_SOURCES={FARM_ADDRESS}/32\n"
        )
        cls.addClassCleanup(cls.teardown_everything)
        for ns in (HOST, INTERNET, FARM, *GUESTS):
            run("ip", "netns", "add", ns)
            run("ip", "link", "set", "lo", "up", ns=ns)
        # Where twin-net.sh records what it made in the "host".
        cls.record = Path("/run/rsh-twin-net") / str(os.stat(f"/run/netns/{HOST}").st_ino)
        # A twin host that already forwards and masquerades (a Docker host does): the worst case.
        run("sysctl", "-qw", "net.ipv4.ip_forward=1", ns=HOST)
        cls.link(INTERNET, "wan0", "192.0.2.1/24", "192.0.2.2/24")
        run("ip", "route", "add", "default", "via", "192.0.2.2", ns=HOST)
        run("nft", "-f", "-", ns=HOST, data=MASQUERADE)
        for address in ("203.0.113.9/32", "169.254.169.254/32"):
            run("ip", "addr", "add", address, "dev", "lo", ns=INTERNET)
        for network in ("10.99.0.0/16", "10.20.4.0/24"):
            run("ip", "route", "add", network, "via", "192.0.2.1", ns=INTERNET)
        run("nft", "-f", "-", ns=INTERNET, data=COUNTER)
        cls.link(FARM, "lan0", f"10.66.1.9/29", f"{FARM_ADDRESS}/29")
        run("ip", "addr", "add", f"{FARM_OTHER}/29", "dev", "eth0", ns=FARM)
        run("ip", "route", "add", "10.99.0.0/16", "via", "10.66.1.9", ns=FARM)

        cls.start("host", HOST, "serve", "host", cls.dir / "host.log")
        cls.start("internet", INTERNET, "serve", "internet", cls.dir / "internet.log")
        cls.fake_up()
        cls.twin_net("up")
        for slot, guest in zip(SLOTS, GUESTS):
            cls.wire(slot, guest)

    @classmethod
    def link(cls, other, name, here, there):
        run("ip", "link", "add", name, "netns", HOST, "type", "veth", "peer", "name", "eth0", "netns", other)
        run("ip", "addr", "add", here, "dev", name, ns=HOST)
        run("ip", "addr", "add", there, "dev", "eth0", ns=other)
        run("ip", "link", "set", name, "up", ns=HOST)
        run("ip", "link", "set", "eth0", "up", ns=other)

    @classmethod
    def start(cls, name, ns, *args):
        prefix = ["nsenter", f"--net=/run/netns/{ns}", "--"] if ns else []
        process = subprocess.Popen(
            prefix + [sys.executable, "-I", __file__] + [str(a) for a in args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        cls.helpers[name] = process
        ready = select.select([process.stdout], [], [], 10)[0]
        if not ready or process.stdout.readline().strip() != "ready":
            raise AssertionError(f"helper {name} did not start")

    @classmethod
    def stop(cls, name):
        process = cls.helpers.pop(name, None)
        if process:
            process.send_signal(signal.SIGKILL)
            process.wait()
            process.stdin.close()
            process.stdout.close()

    @classmethod
    def fake_up(cls):
        cls.start("fake", HOST, "serve", "fake", cls.dir / "fake.log")

    @classmethod
    def wire(cls, slot, guest):
        """A guest on the slot's tap, configured as the image's systemd-networkd does it."""
        cls.stop(f"pump-{guest}")
        cls.stop(f"guest-{guest}")
        cls.start(f"pump-{guest}", None, "pump", slot, guest)
        run("ip", "addr", "add", f"{GUEST_ADDRESS}/24", "dev", "eth0", ns=guest)
        run("ip", "link", "set", "eth0", "up", ns=guest)
        run("ip", "route", "add", "default", "via", GATEWAY, ns=guest)
        cls.start(f"guest-{guest}", guest, "serve", f"guest{guest[-1]}", cls.dir / f"{guest}.log")

    @classmethod
    def twin_net(cls, command, check=True):
        return run("bash", TWIN_NET, "-c", cls.config, command, ns=HOST, check=check)

    @classmethod
    def teardown_everything(cls):
        for name in list(cls.helpers):
            cls.stop(name)
        if os.path.exists(f"/run/netns/{HOST}"):
            cls.twin_net("down", check=False)
        for ns in (*GUESTS, *SLOTS, FARM, INTERNET, HOST):
            if os.path.lexists(f"/run/netns/{ns}"):
                run("ip", "netns", "del", ns, check=False)
                if os.path.islink(f"/run/netns/{ns}"):
                    os.unlink(f"/run/netns/{ns}")
        if hasattr(cls, "record"):
            shutil.rmtree(cls.record, ignore_errors=True)
        shutil.rmtree(cls.dir, ignore_errors=True)

    # ------------------------------------------------------------------------- helpers

    def probe(self, ns, kind, address, port, source=None):
        args = [kind, address, str(port)] + ([source] if source else [])
        out = run(sys.executable, "-I", __file__, "probe", *args, ns=ns).stdout.strip()
        return json.loads(out) if out.startswith("{") else out

    def assert_fake(self, address, port, ns=None, original=None):
        answer = self.probe(ns or GUESTS[0], "tcp", address, port)
        self.assertIsInstance(answer, dict, f"{address}:{port}: {answer}")
        slot = GUESTS.index(ns or GUESTS[0])
        self.assertEqual(
            answer,
            {"who": "fake", "orig": original or f"{address}:{port}", "peer": f"10.99.{slot}.2"},
        )

    def internet_packets(self):
        out = run("nft", "-j", "list", "counter", "inet", "count", "seen", ns=INTERNET).stdout
        return next(o["counter"]["packets"] for o in json.loads(out)["nftables"] if "counter" in o)

    def assert_no_internet(self, before):
        time.sleep(0.2)
        self.assertEqual(self.internet_packets(), before, "packets reached the internet namespace")

    def pings(self, ns, address):
        return run("ping", "-c", "1", "-W", "1", address, ns=ns, check=False).returncode == 0

    def log(self, name):
        path = self.dir / f"{name}.log"
        return path.read_text() if path.exists() else ""

    def assert_no_link(self):
        for slot in SLOTS:
            self.assertNotEqual(run("ip", "link", "show", slot, ns=HOST, check=False).returncode, 0,
                                f"the link {slot} is left")

    def assert_nothing_left(self):
        self.assert_no_link()
        for slot in SLOTS:
            self.assertFalse(os.path.exists(f"/run/netns/{slot}"), f"namespace {slot} is left")
        self.assertNotIn("rsh_slots_", run("nft", "list", "tables", ns=HOST).stdout)
        self.assertNotIn(f"iif {P}", run("ip", "rule", "show", ns=HOST).stdout)
        self.assertNotIn("blackhole", run("ip", "route", "show", ns=HOST).stdout)
        self.assertEqual(list(self.record.glob("*.slots")), [])

    def say(self, name, line):
        """Sends a line down a `hold` helper's connection; what it got back."""
        process = self.helpers[name]
        process.stdin.write(line + "\n")
        process.stdin.flush()
        if not select.select([process.stdout], [], [], 10)[0]:
            return "nothing"
        return process.stdout.readline().strip()

    def flush_host_firewall(self):
        """What a distribution's nftables.conf does when it is loaded."""
        run("nft", "flush", "ruleset", ns=HOST)
        run("nft", "-f", "-", ns=HOST, data=MASQUERADE)

    def broken_configurations(self):
        """The configuration changed in ways no slot can be checked against."""
        good = self.config.read_text()
        self.addCleanup(self.config.write_text, good)
        return good, {
            "a line that is no setting": good + "NOT A SETTING\n",
            "a value that is refused": good.replace("10.99.0.0/16", "10.99.0.0/8"),
            "another range": good.replace("10.99.0.0/16", "10.98.0.0/16"),
        }

    def rebuild(self):
        self.twin_net("down")
        self.twin_net("up")
        for slot, guest in zip(SLOTS, GUESTS):
            self.wire(slot, guest)

    # --------------------------------------------------------------------------- tests

    def test_01_up_check_and_slots(self):
        self.assertIn("ok: 2 slot(s)", self.twin_net("check").stdout)
        self.assertNotIn("note:", self.twin_net("check").stdout)
        self.assertNotIn("warning:", self.twin_net("check").stdout)
        self.assertEqual(self.twin_net("reload").stderr, "")
        self.assertIn("already up", self.twin_net("up").stdout)
        slots = self.twin_net("slots").stdout
        self.assertIn(f"{{ netns: /run/netns/{P}1, tap: tap0, address: 10.99.1.2, uid: 65011 }}", slots)

    def test_02_positive_controls(self):
        """The internet and the host's services are reachable from where they should be."""
        before = self.internet_packets()
        self.assertEqual(self.probe(HOST, "tcp", "203.0.113.9", 4444)["who"], "internet")
        self.assertGreater(self.internet_packets(), before)
        self.assertEqual(self.probe(HOST, "tcp", "127.0.0.1", 8022)["who"], "host")
        self.assertTrue(self.pings(HOST, "203.0.113.9"))
        self.assertEqual(self.probe(HOST, "udp", "127.0.0.1", 8023)["who"], "host")

    def test_03_tcp_to_anywhere_ends_at_the_fake_internet(self):
        before = self.internet_packets()
        for address, port in (("203.0.113.9", 4444), ("203.0.113.9", 1), ("203.0.113.9", 65535),
                              ("203.0.113.9", 80), ("203.0.113.9", 443), ("198.18.0.7", 25),
                              ("169.254.169.254", 80), ("10.20.0.30", 22)):
            with self.subTest(address=address, port=port):
                self.assert_fake(address, port)
        self.assert_fake("203.0.113.9", 4444, ns=GUESTS[1])
        # The gateway is the slot itself: nothing of it answers but DNS. A neighbour that
        # does not exist does not answer either.
        self.assertEqual(self.probe(GUESTS[0], "tcp", GATEWAY, 2222), "timeout")
        self.assertIn(self.probe(GUESTS[0], "tcp", "10.20.4.200", 22), ("timeout", "error 113"))
        self.assert_no_internet(before)

    def test_04_dns_ends_at_the_fake_internet(self):
        before = self.internet_packets()
        for resolver in (RESOLVER, "203.0.113.9"):
            answer = self.probe(GUESTS[0], "udp", resolver, 53)
            self.assertEqual(answer, {"who": "fake", "peer": "10.99.0.2"}, resolver)
            self.assert_fake(resolver, 53)
        # The gateway as a resolver: the slot sends it on to the host, which sees its own address.
        self.assertEqual(self.probe(GUESTS[0], "udp", GATEWAY, 53), {"who": "fake", "peer": "10.99.0.2"})
        self.assert_fake(GATEWAY, 53, original="10.99.0.1:53")
        self.assert_no_internet(before)

    def test_05_other_udp_and_icmp_are_dropped(self):
        before = self.internet_packets()
        seen = self.log("fake") + self.log("host")
        for address, port in (("203.0.113.9", 4444), (RESOLVER, 123), ("203.0.113.9", 5353),
                              ("10.99.0.1", 8023), ("192.0.2.1", 8023), ("10.99.0.1", FAKE_UDP)):
            with self.subTest(address=address, port=port):
                self.assertEqual(self.probe(GUESTS[0], "udp", address, port), "timeout")
        for address in ("203.0.113.9", "10.99.0.1", "192.0.2.1", "10.99.1.2", GATEWAY):
            with self.subTest(ping=address):
                self.assertFalse(self.pings(GUESTS[0], address))
        self.assertEqual(self.log("fake") + self.log("host"), seen)
        self.assert_no_internet(before)

    def test_06_the_host_and_the_other_slot_are_out_of_reach(self):
        before = self.internet_packets()
        hosts = self.log("host")
        guest1 = self.log(GUESTS[1])
        for address, port in (("10.99.0.1", 8022), ("10.99.0.1", 22), ("192.0.2.1", 8022),
                              ("10.66.1.9", 22), ("10.99.1.1", 8022), ("10.99.1.2", 22),
                              ("10.99.1.2", 80)):
            with self.subTest(address=address, port=port):
                # Answered by the fake internet, whatever address was asked for.
                self.assert_fake(address, port)
        # A relay source may connect to a twin; a twin may not even try to reach it.
        self.assertEqual(self.probe(GUESTS[0], "tcp", FARM_ADDRESS, 22), "timeout")
        self.assertEqual(self.probe(GUESTS[0], "tcp", "127.0.0.1", 8022), "refused")
        self.assertEqual(self.log("host"), hosts)
        self.assertEqual(self.log(GUESTS[1]), guest1)
        self.assert_no_internet(before)

    def test_07_inbound_only_the_service_ports_from_the_host_and_the_relay(self):
        for slot, guest in enumerate(("guest0", "guest1")):
            address = f"10.99.{slot}.2"
            expected = {"who": guest, "peer": GATEWAY}
            self.assertEqual(self.probe(HOST, "tcp", address, 22), expected)
            self.assertEqual(self.probe(FARM, "tcp", address, 22), expected)
            # Not a service port of the kind.
            self.assertIn(self.probe(HOST, "tcp", address, 80), ("refused", "timeout"))
            self.assertIn(self.probe(FARM, "tcp", address, 80), ("refused", "timeout"))
            # Another address of the farm's machine, and the internet: not relay sources.
            self.assertEqual(self.probe(FARM, "tcp", address, 22, FARM_OTHER), "timeout")
            self.assertEqual(self.probe(INTERNET, "tcp", address, 22), "timeout")

    def test_08_no_ipv6(self):
        for slot in SLOTS:
            self.assertEqual(run("ip", "-6", "addr", "show", ns=slot).stdout.strip(), "")
        reply = run("ping", "-6", "-c", "1", "-W", "1", "ff02::2%eth0", ns=GUESTS[0], check=False)
        self.assertNotEqual(reply.returncode, 0, reply.stdout)

    def test_09_with_the_listeners_down_nothing_is_reached(self):
        self.stop("fake")
        try:
            before = self.internet_packets()
            hosts = self.log("host")
            for address, port in (("203.0.113.9", 4444), ("192.0.2.1", 8022), ("10.99.1.2", 22),
                                  (RESOLVER, 53)):
                with self.subTest(address=address, port=port):
                    self.assertEqual(self.probe(GUESTS[0], "tcp", address, port), "refused")
            self.assertIn(self.probe(GUESTS[0], "udp", RESOLVER, 53), ("timeout", "refused"))
            self.assertEqual(self.log("host"), hosts)
            self.assert_no_internet(before)
            self.assertIn("note: nothing listens", self.twin_net("check").stdout)
        finally:
            self.fake_up()

    def test_10_check_sees_tampering_and_a_flushed_firewall_still_forwards_nothing(self):
        # A rule added in a slot.
        run("nft", "add", "rule", "inet", "rsh_slot", "forward", "accept", ns=SLOTS[0])
        failed = self.twin_net("check", check=False)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("FAIL slot 0: rules of the namespace", failed.stdout)
        self.rebuild()
        self.twin_net("check")

        # The host's firewall flushed by someone else. The slots' own rules and the routing
        # rules still hold, before anything has noticed.
        self.flush_host_firewall()
        before = self.internet_packets()
        for address, port in (("203.0.113.9", 4444), ("169.254.169.254", 80), (FARM_ADDRESS, 22)):
            with self.subTest(address=address, port=port):
                self.assertNotIsInstance(self.probe(GUESTS[0], "tcp", address, port), dict)
        self.assertNotIsInstance(self.probe(GUESTS[0], "udp", "203.0.113.9", 53), dict)
        self.assert_no_internet(before)
        # The documented residual: without the table, what the host itself listens on answers.
        residual = self.probe(GUESTS[0], "tcp", "192.0.2.1", 8022)
        print(f"\n  after `nft flush ruleset`, a guest asking the host's 8022 gets: {residual}")
        checked = self.twin_net("check")
        self.assertIn("was missing or changed", checked.stderr)
        self.assert_fake("203.0.113.9", 4444)

        # A table that was changed is loaded again the same way.
        run("nft", "insert", "rule", "inet", f"rsh_slots_{P}", "forward", "accept", ns=HOST)
        self.assertIn("was missing or changed", self.twin_net("check").stderr)
        self.assertEqual(self.twin_net("check").stderr, "")
        self.assert_fake("203.0.113.9", 4444)

        # A link removed: `up` rebuilds what `check` refuses.
        run("ip", "link", "del", SLOTS[1], ns=HOST)
        self.assertEqual(self.twin_net("check", check=False).returncode, 1)
        self.assertIn("removing what an earlier run left", self.twin_net("up").stdout)
        for slot, guest in zip(SLOTS, GUESTS):
            self.wire(slot, guest)
        self.twin_net("check")
        self.assert_fake("203.0.113.9", 4444, ns=GUESTS[1])

    def test_11_beside_the_zone_model_host_rules(self):
        """The generated firewall of a twin host, with the slots in its environment."""
        if not ZONES.is_dir():
            self.skipTest("deploy/zones is not here")
        sys.path.insert(0, str(ZONES))
        try:
            import yaml
            import zonectl
        except ImportError as e:
            self.skipTest(f"needs PyYAML and zonectl: {e}")
        model = zonectl.load_model()
        data = yaml.safe_load((ZONES / "environments/prod.yaml").read_text())
        data["environment"] = "twintest"
        data["zones"]["z2_twin"] = {"local": ["10.99.0.0/16"]}
        data["zones"]["z2_fakenet"] = {"local": ["10.99.0.1/32", "10.99.1.1/32"]}
        data["twin_networks"] = [
            {"name": slot, "subnet": f"10.99.{i}.0/30", "gateway": f"10.99.{i}.1"}
            for i, slot in enumerate(SLOTS)
        ]
        (self.dir / "twintest.yaml").write_text(yaml.safe_dump(data))
        rules = zonectl.gen_nft(model, zonectl.load_env("twintest", model, self.dir), "z2_twin_host")
        # The service user of the fake internet does not exist on a test machine.
        rules = rules.replace('meta skuid "rsh-fakenet"', "meta skuid 65011")
        run("nft", "-f", "-", ns=HOST, data=rules)
        try:
            self.twin_net("check")
            before = self.internet_packets()
            self.assert_fake("203.0.113.9", 4444)
            self.assert_fake("192.0.2.1", 8022)
            self.assertEqual(self.probe(GUESTS[0], "udp", RESOLVER, 53), {"who": "fake", "peer": "10.99.0.2"})
            self.assertEqual(self.probe(GUESTS[0], "udp", "203.0.113.9", 4444), "timeout")
            self.assertEqual(self.probe(FARM, "tcp", "10.99.0.2", 22), {"who": "guest0", "peer": GATEWAY})
            self.assert_no_internet(before)
            from_host = self.probe(HOST, "tcp", "10.99.0.2", 22)
            print(f"\n  with the zone rules, the twin host itself asking a twin gets: {from_host}")
        finally:
            run("nft", "delete", "table", "inet", "rsh_zone", ns=HOST)

    def test_12_a_failed_up_takes_everything_down(self):
        self.twin_net("down")
        self.assert_nothing_left()
        # Slot 1 cannot be made: its name under /run/netns is taken by a dangling link.
        trap = f"/run/netns/{SLOTS[1]}"
        os.symlink("/nonexistent/twin-net-test", trap)
        try:
            failed = self.twin_net("up", check=False)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("taking everything down", failed.stderr)
            self.assertFalse(os.path.exists(f"/run/netns/{SLOTS[0]}"), "slot 0 is left")
            self.assertNotIn("rsh_slots_", run("nft", "list", "tables", ns=HOST).stdout)
            self.assertNotIn(f"iif {P}", run("ip", "rule", "show", ns=HOST).stdout)
        finally:
            if os.path.islink(trap):
                os.unlink(trap)
        self.assert_nothing_left()

    def test_13_a_lowered_slot_count_is_not_already_up(self):
        self.twin_net("up")
        text = self.config.read_text()
        self.config.write_text(text.replace("SLOTS=2", "SLOTS=1"))
        try:
            failed = self.twin_net("check", check=False)
            self.assertEqual(failed.returncode, 1)
            self.assertIn("not the one the slots were made with", failed.stdout)
            self.assert_nothing_left()
            self.twin_net("up")
            self.assertFalse(os.path.exists(f"/run/netns/{SLOTS[1]}"))
            self.twin_net("check")
            # A link of a slot nobody asked for is not vouched for either.
            run("ip", "link", "add", f"{P}5", "type", "dummy", ns=HOST)
            failed = self.twin_net("check", check=False)
            self.assertIn("FAIL slot 5 exists, but SLOTS is 1", failed.stdout)
            self.twin_net("down")
            self.assertNotEqual(run("ip", "link", "show", f"{P}5", ns=HOST, check=False).returncode, 0)
        finally:
            self.config.write_text(text)

    def test_14_down_twice(self):
        self.twin_net("down")
        self.twin_net("down")
        self.assert_nothing_left()
        self.assertEqual(self.twin_net("check", check=False).returncode, 1)

    def test_28_the_namespace_of_a_check_that_was_stopped_is_removed(self):
        self.twin_net("up")
        stopped = subprocess.Popen(["true"])
        stopped.wait()
        gone, running, other = f"{P}-check-{stopped.pid}", f"{P}-check-{os.getpid()}", f"{P}-check-mine"
        for name in (gone, running, other):
            run("ip", "netns", "add", name)
            self.addCleanup(run, "ip", "netns", "del", name, check=False)
        self.assertIn("ok: 2 slot(s)", self.twin_net("check").stdout)
        left = [name for name in (gone, running, other) if os.path.exists(f"/run/netns/{name}")]
        self.assertEqual(left, [running, other])

    def test_15_down_needs_no_usable_configuration(self):
        good, broken = self.broken_configurations()
        broken["another prefix"] = good.replace(f"PREFIX={P}", "PREFIX=otherpfx")
        broken["no file at all"] = None
        for label, text in broken.items():
            with self.subTest(label):
                self.config.write_text(good)
                self.twin_net("up")
                self.assertEqual(self.record.stat().st_mode & 0o777, 0o700)
                self.assertTrue((self.record / f"{P}.slots").is_file())
                if text is None:
                    self.config.unlink()
                else:
                    self.config.write_text(text)
                self.twin_net("down")
                self.assert_nothing_left()
        # Without the record either: the loaded table says which slots are there.
        self.config.write_text(good)
        self.twin_net("up")
        (self.record / f"{P}.slots").unlink()
        self.config.write_text(good + "NOT A SETTING\n")
        self.twin_net("down")
        self.assert_nothing_left()

    def test_16_check_and_reload_with_a_broken_configuration_take_everything_down(self):
        good, broken = self.broken_configurations()
        for command in ("check", "reload"):
            for label, text in broken.items():
                with self.subTest(command=command, broken=label):
                    self.config.write_text(good)
                    self.twin_net("up")
                    self.config.write_text(text)
                    self.assertNotEqual(self.twin_net(command, check=False).returncode, 0)
                    self.assert_nothing_left()

    def test_17_the_units_leave_no_link_behind_a_failure(self):
        self.twin_net("down")
        good, broken = self.broken_configurations()
        units = Units(self.config, self.dir)
        for label, text in broken.items():
            for what in (Units.reload, Units.timer, Units.stop, Units.start):
                with self.subTest(broken=label, run=what.__name__):
                    self.config.write_text(good)
                    units.failures = ""
                    units.start()
                    self.assertEqual(units.state, "active", units.failures)
                    units.timer()
                    self.assertEqual(units.state, "active", units.failures)
                    self.config.write_text(text)
                    what(units)  # `start`: a restart over the links of an earlier run
                    if what is Units.start and label == "another range":
                        # A usable file: it replaces the slots.
                        self.assertEqual(units.state, "active")
                        units.stop()
                    self.assertIn(units.state, ("inactive", "failed"))
                    self.assert_no_link()
        self.config.write_text(good)

    def test_18_a_connection_opened_without_the_firewall_does_not_outlive_it(self):
        self.rebuild()
        for command, port in (("reload", ECHO_PORT), ("check", ECHO_V6_PORT)):
            with self.subTest(command=command, port=port):
                self.flush_host_firewall()
                self.start("held", GUESTS[0], "hold", "10.99.0.1", port)
                self.assertEqual(self.say("held", "before"), "before")  # positive control
                self.twin_net(command)
                self.assertNotEqual(self.say("held", f"after-{port}"), f"after-{port}")
                self.assertNotIn(f"after-{port}", self.log("host"))
                self.stop("held")
                left = run("ss", "-Htn", "state", "established", "dst", "10.99.0.0/16", ns=HOST)
                self.assertEqual(left.stdout, "")
                self.assertNotIn("blackhole", run("ip", "route", "show", ns=HOST).stdout)
                self.assert_fake("203.0.113.9", 4444)

    def test_19_a_connection_a_twin_opened_is_not_let_through_as_established(self):
        """The rules alone, without the cut: they ask which side opened a connection."""
        self.rebuild()
        table = ("inet", f"rsh_slots_{P}")
        saved = run("nft", "list", "table", *table, ns=HOST).stdout
        run("nft", "delete", "table", *table, ns=HOST)
        self.start("held", GUESTS[0], "hold", "10.99.0.1", ECHO_PORT)
        self.addCleanup(self.stop, "held")
        self.assertEqual(self.say("held", "before"), "before")
        run("nft", "-f", "-", ns=HOST, data=saved)
        self.assertEqual(self.say("held", "kept"), "timeout")
        self.assertNotIn("kept", self.log("host"))

    def test_20_arp_reaches_the_gateway_only_and_adds_no_neighbour(self):
        self.rebuild()

        def ask(sender, target):
            return run(sys.executable, "-I", __file__, "arp-ask", "eth0", sender, target, ns=GUESTS[0]).stdout.strip()

        self.assertEqual(ask(GUEST_ADDRESS, GATEWAY), "reply")
        for sender, target in ((GUEST_ADDRESS, "10.99.0.2"), (GUEST_ADDRESS, "10.99.0.1"),
                               ("10.20.4.77", GATEWAY), ("0.0.0.0", GATEWAY)):
            with self.subTest(sender=sender, target=target):
                self.assertEqual(ask(sender, target), "none")
        run(sys.executable, "-I", __file__, "arp-flood", "eth0", GATEWAY, "300", ns=GUESTS[0])
        time.sleep(0.5)
        neighbours = run("ip", "neigh", "show", "dev", "tap0", ns=SLOTS[0]).stdout.splitlines()
        self.assertLessEqual(len(neighbours), 1, neighbours[:5])
        self.assert_fake("203.0.113.9", 4444)

    def tracked(self, namespace, port):
        """(state, seconds left) of what `namespace` tracks of a guest's connections to `port`."""
        listed = run("conntrack", "-L", "-p", "tcp", ns=namespace).stdout.splitlines()
        return [(line.split()[3], int(line.split()[2])) for line in listed if f"dport={port} " in line]

    def test_21_what_a_twin_can_keep_tracked_is_bounded(self):
        good = self.config.read_text()
        self.addCleanup(self.config.write_text, good)
        self.config.write_text(good + "NEW_CONNECTIONS_PER_SECOND=5\nNEW_CONNECTIONS_BURST=20\n")
        self.rebuild()
        # An open connection is not kept for days.
        self.start("held", GUESTS[0], "hold", "203.0.113.9", HELD_PORT)
        for namespace in (HOST, SLOTS[0]):
            entries = self.tracked(namespace, HELD_PORT)
            self.assertEqual([state for state, _ in entries], ["ESTABLISHED"], namespace)
            self.assertLessEqual(entries[0][1], 3600, namespace)
        self.stop("held")
        opened = int(run(sys.executable, "-I", __file__, "burst", "203.0.113.9", "4321", "200", ns=GUESTS[0]).stdout)
        self.assertGreaterEqual(opened, 10)
        self.assertLessEqual(opened, 40)
        for namespace in (HOST, SLOTS[0]):
            entries = self.tracked(namespace, 4321)
            self.assertTrue(entries, namespace)
            self.assertLessEqual(len(entries), 40, namespace)
            # What is over is forgotten soon.
            self.assertEqual([e for e in entries if e[0] != "ESTABLISHED" and e[1] > 10], [], namespace)
        run("sysctl", "-qw", "net.netfilter.nf_conntrack_tcp_timeout_time_wait=120", ns=SLOTS[0])
        failed = self.twin_net("check", check=False)
        self.assertIn("FAIL slot 0: nf_conntrack_tcp_timeout_time_wait", failed.stdout)

    def test_22_check_warns_when_the_host_cannot_track_the_slots(self):
        good = self.config.read_text()
        self.addCleanup(self.config.write_text, good)
        for setting, warning in (("MAX_CONNECTIONS=1000000", "warning: net.netfilter.nf_conntrack_max is"),
                                 ("MAX_CONNECTIONS=0", "warning: MAX_CONNECTIONS=0")):
            with self.subTest(setting):
                self.config.write_text(good + setting + "\n")
                self.rebuild()
                self.assertIn(warning, self.twin_net("check").stdout)

    def test_23_every_address_and_port_of_the_slot_answers_alike(self):
        self.rebuild()
        # The listener's own port, where the redirect has nothing to change.
        self.assert_fake("10.99.0.1", FAKE_TCP)
        for port in (22, 80, FAKE_TCP):
            with self.subTest(port=port):
                self.assert_fake("10.99.0.2", port, original=f"10.99.0.1:{port}")

    def test_24_a_routing_rule_added_later_gets_no_twin_forwarded(self):
        self.rebuild()
        # As wg-quick adds its rule: without a preference.
        added = ("not", "fwmark", "51820", "lookup", "main")
        run("ip", "rule", "add", *added, ns=HOST)
        self.addCleanup(run, "ip", "rule", "del", *added, ns=HOST, check=False)
        self.twin_net("check")
        self.flush_host_firewall()
        before = self.internet_packets()
        self.assertNotIsInstance(self.probe(GUESTS[0], "tcp", "203.0.113.9", 4444), dict)
        self.assert_no_internet(before)
        self.twin_net("check")

    def test_25_a_routing_rule_before_the_refusal_is_refused(self):
        self.twin_net("down")
        first = ("pref", "0", "to", "203.0.113.0/24", "lookup", "main")
        remove = lambda rule: run("ip", "rule", "del", *rule, ns=HOST, check=False)
        self.addCleanup(remove, first)
        run("ip", "rule", "add", *first, ns=HOST)
        failed = self.twin_net("up", check=False)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("routing rules come before", failed.stderr)
        self.assert_nothing_left()
        remove(first)
        # Rules that cannot touch what a slot sends are no obstacle.
        harmless = (("pref", "0", "iif", "wan0", "lookup", "main"),
                    ("pref", "0", "from", "192.0.2.0/24", "lookup", "main"),
                    ("pref", "0", "to", "203.0.113.0/24", "blackhole"))
        for rule in harmless:
            self.addCleanup(remove, rule)
            run("ip", "rule", "add", *rule, ns=HOST)
        self.twin_net("up")
        self.twin_net("check")
        for rule in harmless:
            remove(rule)
        # One that gets before a slot's refusal after `up` is seen by `check`.
        while run("ip", "rule", "del", "pref", "0", "iif", SLOTS[0], ns=HOST, check=False).returncode == 0:
            pass
        run("ip", "rule", "add", *first, ns=HOST)
        failed = self.twin_net("check", check=False)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("routing rules come before", failed.stdout)
        remove(first)
        self.twin_net("check")

    def test_27_each_slot_belongs_to_a_user_of_its_own(self):
        self.rebuild()

        def attach(slot, uid):
            return run(sys.executable, "-I", __file__, "tap-open", "tap0", uid, "65010", ns=SLOTS[slot]).stdout.strip()

        self.assertEqual([attach(0, 65010), attach(1, 65011)], ["allowed", "allowed"])
        # The machine of one slot, taken over, cannot open another's tap.
        self.assertEqual([attach(1, 65010), attach(0, 65011)], ["refused", "refused"])
        good = self.config.read_text()
        self.addCleanup(self.config.write_text, good)
        for first in (4294967294, 65533):
            with self.subTest(first=first):
                self.config.write_text(good + f"TAP_UID={first}\n")
                refused = self.twin_net("slots", check=False)
                self.assertEqual(refused.returncode, 1, refused.stdout)
                self.assertIn("leaves the usable ones", refused.stderr)

    def test_26_a_reload_that_cannot_finish_takes_everything_down(self):
        self.rebuild()
        self.flush_host_firewall()
        run("ip", "link", "del", SLOTS[1], ns=HOST)
        self.assertNotEqual(self.twin_net("reload", check=False).returncode, 0)
        self.assert_nothing_left()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3])
    elif len(sys.argv) > 1 and sys.argv[1] == "pump":
        pump(sys.argv[2], sys.argv[3])
    elif len(sys.argv) > 1 and sys.argv[1] == "probe":
        probe(*sys.argv[2:])
    elif len(sys.argv) > 1 and sys.argv[1] in ("hold", "burst", "arp-ask", "arp-flood", "tap-open"):
        commands = {"hold": hold, "burst": burst, "arp-ask": arp_ask, "arp-flood": arp_flood, "tap-open": tap_open}
        commands[sys.argv[1]](*sys.argv[2:])
    else:
        unittest.main()
