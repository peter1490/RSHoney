#!/usr/bin/env python3
"""The zone ruleset of a host with twin slots, loaded beside twin-net.sh (Linux, root).

    sudo python3 deploy/tests/twin-slots/test_zone_slots.py -v

It reuses the namespaces, listeners and guests of
deploy/twinhost/tests/test_twin_net.py: a "host" where twin-net.sh runs, an
"internet" (with the metadata address) and a "farm" beside it, stand-ins for the
fake internet, and one guest per slot. Here the host also runs the firewall
zonectl.py generates:

* a farm node with its own slots: the committed
  deploy/ansible/inventories/gcp/zone-rules/z1_farm.nft;
* a separate slot host: the gcp environment with its slots on z2_twin_host.

Each layer is tried on its own: both loaded; then with twin-net's table and
routing rules removed, so that the zone ruleset is all that stands; and with
neither, to show that the probes would see a leak.

The test skips when it is not root on Linux with what the twin-net test needs,
or PyYAML for the slot host.
"""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[2]
RULES = DEPLOY / "ansible/inventories/gcp/zone-rules/z1_farm.nft"
ZONES = DEPLOY / "zones"

spec = importlib.util.spec_from_file_location("twin_net_test", DEPLOY / "twinhost/tests/test_twin_net.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

# Answers that mean the connection did not happen.
NOTHING = ("timeout", "refused", "error 1", "error 101", "error 113")
OUTSIDE, METADATA = "203.0.113.9", "169.254.169.254"


class Slots(base.TwinNet):
    """The base harness with a zone ruleset loaded beside twin-net's own rules."""

    helpers = {}
    relays = ""
    rules = ""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        text = cls.config.read_text().replace(f"RELAY_SOURCES={base.FARM_ADDRESS}/32\n",
                                              f"RELAY_SOURCES={cls.relays}\n")
        cls.config.write_text(text)
        cls.twin_net("down")
        cls.twin_net("up")
        for slot, guest in zip(base.SLOTS, base.GUESTS):
            cls.wire(slot, guest)
        cls.rules = cls.zone_rules()
        base.run("nft", "-f", "-", ns=base.HOST, data=cls.rules)

    def setUp(self):
        self.twin_net("check")

    # --------------------------------------------------------------------- layers

    def without_twin_net(self):
        """Removes twin-net's host table and routing rules; `check` puts them back."""
        base.run("nft", "delete", "table", "inet", f"rsh_slots_{base.P}", ns=base.HOST)
        for line in base.run("ip", "-4", "rule", "show", ns=base.HOST).stdout.splitlines():
            rule = line.split(":", 1)[1].split()
            if "iif" in rule and rule[rule.index("iif") + 1].startswith(base.P):
                words = [w for w in rule if w not in ("[detached]",)]
                base.run("ip", "-4", "rule", "del", "pref", "0", *words, ns=base.HOST)
        self.assertNotIn(f"iif {base.P}", base.run("ip", "rule", "show", ns=base.HOST).stdout)

    def restore(self):
        base.run("nft", "-f", "-", ns=base.HOST, data=self.rules)
        self.rebuild()

    def assert_nothing(self, ns, kind, address, port):
        answer = self.probe(ns, kind, address, port)
        self.assertIn(answer, NOTHING, f"{kind} {address}:{port} from {ns} got {answer}")

    def assert_slot_answers(self, ns, slot):
        self.assertEqual(self.probe(ns, "tcp", f"10.99.{slot}.2", 22),
                         {"who": f"guest{slot}", "peer": base.GATEWAY})


for name in dir(base.TwinNet):
    if name.startswith("test_"):
        setattr(Slots, name, None)


class Farm(Slots):
    """The farm node runs its own twins (deploy/runbooks/gcp.md)."""

    @classmethod
    def zone_rules(cls):
        return RULES.read_text()

    def test_1_a_twin_reaches_the_fake_internet_and_nothing_else(self):
        before = self.internet_packets()
        for address, port in ((OUTSIDE, 4444), (METADATA, 80), ("192.0.2.1", 8022), ("10.99.1.2", 22),
                              (base.FARM_ADDRESS, 22), ("10.99.0.1", 22)):
            with self.subTest(address=address, port=port):
                self.assert_fake(address, port)
        self.assertEqual(self.probe(base.GUESTS[0], "udp", base.RESOLVER, 53), {"who": "fake", "peer": "10.99.0.2"})
        self.assert_nothing(base.GUESTS[0], "udp", OUTSIDE, 4444)
        self.assertFalse(self.pings(base.GUESTS[0], OUTSIDE))
        self.assert_no_internet(before)

    def test_2_the_farm_reaches_its_slots_on_the_service_port_only(self):
        for slot in (0, 1):
            self.assert_slot_answers(base.HOST, slot)
            self.assert_nothing(base.HOST, "tcp", f"10.99.{slot}.2", 80)
        # A machine of the private network or the internet reaches no slot.
        self.assert_nothing(base.FARM, "tcp", "10.99.0.2", 22)
        self.assert_nothing(base.INTERNET, "tcp", "10.99.0.2", 22)

    def test_3_the_zone_ruleset_alone_keeps_a_twin_in(self):
        self.without_twin_net()
        try:
            before = self.internet_packets()
            logs = self.log("host") + self.log(base.GUESTS[1])
            for address, port in ((OUTSIDE, 4444), (METADATA, 80), ("10.99.1.2", 22), ("10.99.1.1", 8022),
                                  ("192.0.2.1", 8022), ("10.99.0.1", 22), ("10.99.0.1", 8022),
                                  (base.FARM_ADDRESS, 22)):
                with self.subTest(address=address, port=port):
                    self.assert_nothing(base.GUESTS[0], "tcp", address, port)
            self.assert_nothing(base.GUESTS[0], "udp", base.RESOLVER, 53)
            self.assert_nothing(base.GUESTS[0], "udp", METADATA, 53)
            # The one way out the ruleset leaves open: the listeners, at the host's end of the slot.
            self.assertEqual(self.probe(base.GUESTS[0], "tcp", "10.99.0.1", base.FAKE_TCP)["who"], "fake")
            self.assert_slot_answers(base.HOST, 0)
            self.assertEqual(self.log("host") + self.log(base.GUESTS[1]), logs)
            self.assert_no_internet(before)
        finally:
            self.restore()

    def test_4_without_either_layer_the_probes_see_the_leak(self):
        self.without_twin_net()
        base.run("nft", "delete", "table", "inet", "rsh_zone", ns=base.HOST)
        try:
            before = self.internet_packets()
            self.assertEqual(self.probe(base.GUESTS[0], "tcp", OUTSIDE, 4444)["who"], "internet")
            self.assertGreater(self.internet_packets(), before)
        finally:
            self.restore()

    def test_5_a_flush_of_the_zone_ruleset_alone_leaves_the_twin_net_drops(self):
        base.run("nft", "delete", "table", "inet", "rsh_zone", ns=base.HOST)
        try:
            before = self.internet_packets()
            self.assert_fake(OUTSIDE, 4444)
            self.assert_fake(METADATA, 80)
            self.assert_nothing(base.FARM, "tcp", "10.99.0.2", 22)
            self.assert_no_internet(before)
        finally:
            self.restore()


class SlotHost(Slots):
    """A separate slot host, with the farm on another machine (RELAY_SOURCES)."""

    relays = f"{base.FARM_ADDRESS}/32"

    @classmethod
    def zone_rules(cls):
        try:
            import yaml
        except ImportError as e:
            raise unittest.SkipTest(f"needs PyYAML: {e}") from e
        sys.path.insert(0, str(ZONES))
        import zonectl

        text = (ZONES / "environments/gcp.yaml").read_text()
        data = yaml.safe_load(text)
        data["environment"] = "slothost"
        data["twin_slots"]["host"] = "z2_twin_host"
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "slothost.yaml").write_text(yaml.safe_dump(data))
            model = zonectl.load_model()
            env = zonectl.load_env("slothost", model, Path(directory))
            rules = zonectl.gen_nft(model, env, "z2_twin_host")
        # The service user of the fake internet does not exist on a test machine.
        return rules.replace('meta skuid "rsh-fakenet"', "meta skuid 65011")

    def test_1_a_twin_reaches_the_fake_internet_and_nothing_else(self):
        before = self.internet_packets()
        for address, port in ((OUTSIDE, 4444), (METADATA, 80), ("10.99.1.2", 22)):
            with self.subTest(address=address, port=port):
                self.assert_fake(address, port)
        # The farm may reach the twins; a twin does not even reach the farm.
        self.assert_nothing(base.GUESTS[0], "tcp", base.FARM_ADDRESS, 22)
        self.assert_no_internet(before)

    def test_2_the_farm_and_the_host_reach_the_slots_on_the_service_port_only(self):
        for slot in (0, 1):
            self.assert_slot_answers(base.FARM, slot)
            self.assert_slot_answers(base.HOST, slot)
            self.assert_nothing(base.FARM, "tcp", f"10.99.{slot}.2", 80)
        self.assertIn(self.probe(base.FARM, "tcp", "10.99.0.2", 22, base.FARM_OTHER), NOTHING)
        self.assert_nothing(base.INTERNET, "tcp", "10.99.0.2", 22)

    def test_3_the_zone_ruleset_alone_keeps_a_twin_in(self):
        self.without_twin_net()
        try:
            before = self.internet_packets()
            for address, port in ((OUTSIDE, 4444), (METADATA, 80), ("10.99.1.2", 22),
                                  ("192.0.2.1", 8022), (base.FARM_ADDRESS, 22)):
                with self.subTest(address=address, port=port):
                    self.assert_nothing(base.GUESTS[0], "tcp", address, port)
            self.assert_slot_answers(base.FARM, 0)
            self.assert_no_internet(before)
        finally:
            self.restore()


if __name__ == "__main__":
    unittest.main()
