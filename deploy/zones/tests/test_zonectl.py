"""Tests of the zone model, the generated artefacts and the checker.

Run: python3 -m unittest discover -s deploy/zones/tests -v
(Python 3.11+ only; PyYAML is optional, see miniyaml.py).
"""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import miniyaml  # noqa: E402

import zonectl as zc  # noqa: E402

FIXTURES = sorted((HERE / "fixtures").glob("bad-*.yaml"))


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.model = zc.load_model()

    def test_invariants_hold(self):
        self.assertEqual(zc.check_invariants(self.model), [])

    def test_every_environment_loads(self):
        envs = zc.all_envs()
        self.assertIn("prod", envs)
        for name in envs:
            zc.load_env(name, self.model)

    def test_every_zone_of_docs_07_is_modelled(self):
        docs = {z["doc"] for z in self.model.zones.values()}
        for want in ("Z0", "Z1", "Z2", "Z3", "Z4", "Z5", "CORP", "INTERNET"):
            self.assertIn(want, docs)

    def test_lab_has_no_flow(self):
        self.assertFalse([f for f in self.model.flows if "z4_lab" in (f.src, f.dst)])

    def test_only_the_egress_host_reaches_the_internet(self):
        to_internet = {(f.src, f.id) for f in self.model.flows if f.dst == "internet"}
        self.assertEqual(to_internet, {("z2_fetch_egress", "fetch-egress-out")})
        flow = next(f for f in self.model.flows if f.id == "fetch-egress-out")
        self.assertTrue(flow.exclude_reserved)
        self.assertEqual(flow.ports, (80, 443))

    def test_internal_sensor_has_a_single_flow(self):
        out = [f for f in self.model.flows if f.src == "z0_sensor_internal"]
        self.assertEqual([(f.dst, f.proto, f.ports) for f in out], [("z1_farm", "udp", (51820,))])

    def test_platform_never_initiates_towards_data_plane(self):
        bad = [f.id for f in self.model.flows
               if f.src.startswith("z3_") and f.dst.split("_")[0] in ("z0", "z1", "z2")]
        self.assertEqual(bad, [])

    def test_dropping_reserved_exclusion_breaks_an_invariant(self):
        m = copy.deepcopy(self.model)
        m.flows = [f if f.id != "fetch-egress-out" else zc.Flow(**{**f.__dict__, "exclude_reserved": False})
                   for f in m.flows]
        self.assertTrue(any("fetch-egress-web-only" in v for v in zc.check_invariants(m)))

    def test_unknown_zone_is_refused(self):
        with self.assertRaises(zc.ModelError):
            path = HERE / "fixtures" / "_tmp-unknown-zone.yaml"
            path.write_text(miniyaml.dump({
                "schema": "rsh-zone-model/1", "extends": "../../zones.yaml",
                "add_flows": [{"id": "x", "from": "nowhere", "to": "z1_farm", "service": "ssh",
                               "via": "private", "purpose": "test"}]}))
            try:
                zc.load_model(path)
            finally:
                path.unlink()


class GeneratedArtefactTests(unittest.TestCase):
    """Committed artefacts equal the generator's output and permit only model flows."""

    def setUp(self):
        self.model = zc.load_model()

    def test_committed_artefacts_conform_and_are_current(self):
        for name in zc.all_envs():
            env = zc.load_env(name, self.model)
            with self.subTest(env=name):
                self.assertEqual(zc.check_env(self.model, env), [])

    def test_every_host_zone_has_a_ruleset_in_prod(self):
        env = zc.load_env("prod", self.model)
        paths = {p.name for p in zc.outputs_for(self.model, env)}
        for host in zc.host_zones(self.model):
            self.assertIn(f"{host}.nft", paths)

    def test_sensor_ruleset_accepts_nothing_inbound(self):
        env = zc.load_env("prod", self.model)
        parsed, errs = zc.parse_nft(zc.gen_nft(self.model, env, "z0_sensor"))
        self.assertEqual(errs, [])
        flows = [r for r in parsed["chains"]["input"]["rules"] if "flow:" in r]
        self.assertEqual(flows, [])

    def test_internal_sensor_output_is_the_tunnel_only(self):
        env = zc.load_env("prod", self.model)
        parsed, _ = zc.parse_nft(zc.gen_nft(self.model, env, "z0_sensor_internal"))
        flows = {r.split('comment "flow:')[1].rstrip('"') for r in parsed["chains"]["output"]["rules"] if "flow:" in r}
        self.assertEqual(flows, {"sensor-internal-tunnel"})
        self.assertFalse(any("dhcp" in r for c in parsed["chains"].values() for r in c["rules"]))

    def test_twin_host_guards_and_redirect(self):
        env = zc.load_env("prod", self.model)
        text = zc.gen_nft(self.model, env, "z2_twin_host")
        self.assertIn('counter name "twin_egress_blocked" drop comment "guard:twin-egress"', text)
        self.assertIn("redirect comment \"flow:twin-to-fakenet\"", text)
        self.assertIn('meta skuid "rsh-fakenet" accept comment "flow:fakenet-fetch-proxy"', text)

    def test_farm_decoy_leak_guard_precedes_stateful_accept(self):
        env = zc.load_env("prod", self.model)
        parsed, _ = zc.parse_nft(zc.gen_nft(self.model, env, "z1_farm"))
        rules = parsed["chains"]["output"]["rules"]
        guard = next(i for i, r in enumerate(rules) if "guard:decoy-leak" in r)
        stateful = next(i for i, r in enumerate(rules) if "infra:stateful" in r)
        self.assertLess(guard, stateful)

    def test_cloud_rules_have_no_world_open_management(self):
        env = zc.load_env("prod", self.model)
        doc = json.loads(zc.gen_cloud(self.model, env))
        for host, z in doc["zones"].items():
            for r in z["inbound"]:
                if "0.0.0.0/0" in r["cidrs"]:
                    self.assertEqual((host, r["flow"]), ("z0_sensor", "decoy-in-external"))

    def test_every_managed_namespace_has_default_deny(self):
        env = zc.load_env("prod", self.model)
        docs = list(zc.yaml_load_all(zc.gen_k8s(self.model, env)))
        deny = {d["metadata"]["namespace"] for d in docs if d and d["metadata"]["name"] == "default-deny-all"}
        self.assertEqual(deny, {"rsh-control", "rsh-data", "rsh-gateway", "rsh-workers"})


class NegativeFixtureTests(unittest.TestCase):
    """Each deliberately bad fixture must be caught, with the expected message."""

    def test_fixtures_exist(self):
        self.assertGreaterEqual(len(FIXTURES), 8)

    def test_each_bad_fixture_is_caught(self):
        for path in FIXTURES:
            with self.subTest(fixture=path.name):
                found, expect = zc.run_fixture(path)
                self.assertTrue(found, f"{path.name} was not caught")
                joined = "\n".join(found)
                for e in expect:
                    self.assertIn(e, joined)


class CheckerTests(unittest.TestCase):
    def setUp(self):
        self.model = zc.load_model()
        self.env = zc.load_env("prod", self.model)
        self.farm = zc.gen_nft(self.model, self.env, "z1_farm")

    def check(self, text, zone="z1_farm"):
        return zc.check_nft(self.model, self.env, zone, text, "t")

    def test_generated_farm_ruleset_is_clean(self):
        self.assertEqual(self.check(self.farm), [])

    def test_unknown_match_is_refused(self):
        text = self.farm.replace("    iif \"lo\" accept", "    tcp flags syn accept comment \"flow:sensor-tunnel\"\n    iif \"lo\" accept", 1)
        self.assertTrue(any("unrecognised match" in v for v in self.check(text)))

    def test_set_with_extra_address_is_refused(self):
        text = self.farm.replace("elements = { 10.66.1.5/32 }", "elements = { 10.66.1.5/32, 192.0.2.1/32 }")
        self.assertTrue(any("set z5_bastion_prv4 holds" in v for v in self.check(text)))

    def test_flush_ruleset_is_refused(self):
        self.assertTrue(any("flush ruleset" in v for v in self.check("flush ruleset\n" + self.farm)))

    def test_mislabelled_rule_is_refused(self):
        text = self.farm.replace('tcp dport { 22 } accept comment "flow:bastion-ssh-hosts"',
                                 'tcp dport { 22 } accept comment "flow:sensor-tunnel"')
        self.assertTrue(any("labelled sensor-tunnel" in v for v in self.check(text)))

    def test_rule_without_comment_is_refused(self):
        text = self.farm.replace(' comment "flow:bastion-ssh-hosts"', "")
        self.assertTrue(any("needs a comment" in v for v in self.check(text)))

    def test_missing_guard_is_refused(self):
        lines = [ln for ln in self.farm.splitlines() if "guard:decoy-leak" not in ln]
        self.assertTrue(any("missing guard:decoy-leak" in v for v in self.check("\n".join(lines) + "\n")))

    def test_fetch_proxy_without_uid_is_refused_on_the_twin_host(self):
        twin = zc.gen_nft(self.model, self.env, "z2_twin_host")
        text = twin.replace(' meta skuid "rsh-fakenet"', "")
        self.assertTrue(any("z2_twin_host -> z2_fetch_egress tcp/3128" in v for v in self.check(text, "z2_twin_host")))

    def test_extra_table_is_refused(self):
        self.assertTrue(any("unexpected top-level" in v for v in self.check(self.farm + "table ip nat {\n}\n")))


class TwinSlotTests(unittest.TestCase):
    """`twin_slots`: the slots of deploy/twinhost on the host an environment names."""

    GUEST = [f"10.99.{i}.2/32" for i in range(4)]
    GATE = [f"10.99.{i}.1/32" for i in range(4)]
    FAKENET = ('iifname "rshtw*" ip saddr @z2_slot_loc4 ip daddr @z2_slot_fakenet_loc4 '
               '{} dport {{ {} }} accept comment "flow:{}"')
    EGRESS = 'iifname "rshtw*" counter name "twin_egress_blocked" drop comment "guard:twin-egress"'
    INPUT = 'iifname "rshtw*" counter name "twin_input_blocked" drop comment "guard:twin-input"'

    def setUp(self):
        self.model = zc.load_model()
        self.gcp = zc.load_env("gcp", self.model)

    def variant(self, base: str, change) -> zc.Env:
        data = zc.yaml_load((zc.ENV_DIR / f"{base}.yaml").read_text(encoding="utf-8"))
        change(data)
        data["environment"] = "t"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "t.yaml").write_text(miniyaml.dump(data), encoding="utf-8")
            return zc.load_env("t", self.model, Path(tmp))

    def separate_host(self) -> zc.Env:
        def change(d):
            d["twin_slots"] = {"host": "z2_twin_host", "count": 2, "range": "10.99.0.0/16"}
            d["twin_networks"] = []
            d["zones"]["z2_twin"] = {}
            d["zones"]["z2_fakenet"] = {}
        return self.variant("prod", change)

    def rules(self, env, host, chain):
        parsed, errs = zc.parse_nft(zc.gen_nft(self.model, env, host))
        self.assertEqual(errs, [])
        return parsed["chains"].get(chain, {}).get("rules", [])

    def test_addresses_are_derived_from_the_section(self):
        self.assertEqual(self.gcp.slot_host, "z1_farm")
        self.assertEqual(self.gcp.addrs("z2_slot", "local"), self.GUEST)
        self.assertEqual(self.gcp.addrs("z2_slot_fakenet", "local"), self.GATE)

    def test_a_slot_gets_the_two_listeners_and_nothing_else(self):
        rules = self.rules(self.gcp, "z1_farm", "input")
        self.assertEqual([r for r in rules if "rshtw" in r], [
            self.FAKENET.format("tcp", 19000, "slot-to-fakenet"),
            self.FAKENET.format("udp", 19053, "slot-to-fakenet-dns"),
            self.INPUT,
        ])
        # Only the replies to what the host opened come before them.
        before = rules[:rules.index(self.INPUT)]
        self.assertEqual([r for r in before if "rshtw" not in r],
                         [r for r in zc.INFRA["input"] if zc._infra_name(r) in ("loopback", "invalid", "stateful")])

    def test_forwarding_stays_closed(self):
        forward = self.rules(self.gcp, "z1_farm", "forward")
        self.assertEqual([r for r in forward if " accept " in f"{r} "], zc.INFRA["forward"][1:])
        self.assertIn(self.EGRESS, forward)
        # The redirect is twin-net.sh's, in its own table.
        self.assertEqual(self.rules(self.gcp, "z1_farm", "prerouting"), [])

    def test_the_slot_host_reaches_the_service_ports(self):
        out = [r for r in self.rules(self.gcp, "z1_farm", "output") if "z2_slot" in r]
        self.assertEqual(out, ['oifname "rshtw*" ip daddr @z2_slot_loc4 tcp dport { 22 } accept '
                               'comment "flow:slot-host-to-twin"'])

    def test_no_other_host_hears_of_the_slots(self):
        for host in zc.host_zones(self.model):
            if host == "z1_farm":
                continue
            with self.subTest(host=host):
                text = zc.gen_nft(self.model, self.gcp, host)
                self.assertNotIn("z2_slot", text)
                self.assertNotIn("10.99.", text)
                self.assertNotIn("flow:slot", text)

    def test_a_separate_slot_host(self):
        env = self.separate_host()
        for host in ("z1_farm", "z2_twin_host"):
            with self.subTest(host=host):
                self.assertEqual(zc.check_nft(self.model, env, host, zc.gen_nft(self.model, env, host), "t"), [])
        holder = zc.gen_nft(self.model, env, "z2_twin_host")
        self.assertIn('oifname "rshtw*" ip daddr @z2_slot_loc4 tcp dport { 22 } accept '
                      'comment "flow:slot-host-to-twin"', holder)
        self.assertIn('ip saddr @z1_farm_prv4 oifname "rshtw*" ip daddr @z2_slot_loc4 tcp dport { 22 } '
                      'accept comment "flow:farm-to-remote-slot"', holder)
        self.assertIn(self.FAKENET.format("tcp", 19000, "slot-to-fakenet"), holder)
        self.assertEqual(holder.count(self.EGRESS), 1)
        farm = zc.gen_nft(self.model, env, "z1_farm")
        self.assertIn('ip daddr @z2_slot_loc4 tcp dport { 22 } accept comment "flow:farm-to-remote-slot"', farm)
        self.assertNotIn("rshtw", farm)

    def test_a_ruleset_of_one_placement_fails_in_the_other(self):
        farm = zc.gen_nft(self.model, self.gcp, "z1_farm")
        moved = self.variant("gcp", lambda d: d.update(twin_slots={**d["twin_slots"], "host": "z2_twin_host"},
                                                       provider_firewall="public_interfaces"))
        self.assertTrue(zc.check_nft(self.model, moved, "z1_farm", farm, "t"))
        none = self.variant("gcp", lambda d: d.pop("twin_slots"))
        found = zc.check_nft(self.model, none, "z1_farm", farm, "t")
        self.assertTrue(any("set z2_slot_loc4 holds" in v for v in found), found)

    def test_the_checker_wants_both_guards_first(self):
        farm = zc.gen_nft(self.model, self.gcp, "z1_farm")
        check = lambda text: "\n".join(zc.check_nft(self.model, self.gcp, "z1_farm", text, "t"))
        for guard, name in ((self.INPUT, "guard:twin-input"), (self.EGRESS, "guard:twin-egress")):
            with self.subTest(guard=name):
                self.assertIn(f"missing {name}", check(farm.replace(f"    {guard}\n", "")))
        # A rule of the host, legal in itself, moved in front of the guard.
        ssh = '    ip saddr @z5_bastion_prv4 tcp dport { 22 } accept comment "flow:bastion-ssh-hosts"\n'
        self.assertIn(ssh, farm)
        moved = farm.replace(ssh, "").replace(f"    {self.INPUT}\n", ssh + f"    {self.INPUT}\n")
        self.assertIn("comes before guard:twin-input", check(moved))

    def test_a_flow_to_a_twin_counts_only_as_the_slots_are_placed(self):
        # The farm holds the slots here, so the flow of a farm on another machine
        # than the slots permits nothing: its label on the same rule is refused.
        farm = zc.gen_nft(self.model, self.gcp, "z1_farm")
        self.assertEqual(farm.count("flow:slot-host-to-twin"), 1)
        relabelled = farm.replace("flow:slot-host-to-twin", "flow:farm-to-remote-slot")
        self.assertTrue(zc.check_nft(self.model, self.gcp, "z1_farm", relabelled, "t"))

    def test_bad_sections_are_refused(self):
        def slots(**over):
            return lambda d: d.update(twin_slots={**d["twin_slots"], **over})
        cases = {
            "count 0": slots(count=0),
            "count 65": slots(count=65),
            "count true": slots(count=True),
            "a host without slots": slots(host="z5_bastion"),
            "a /24": slots(range="10.99.1.0/24"),
            "a public range": slots(range="100.0.0.0/16"),
            "the VPC's own range": slots(range="10.66.0.0/16"),
            "an unknown key": slots(prefix="x"),
            "addresses written by hand": lambda d: d["zones"].update(z2_slot={"local": ["10.99.0.2/32"]}),
            "a bridge of a slot's name": lambda d: (
                d.update(twin_slots={**d["twin_slots"], "host": "z2_twin_host"},
                         twin_networks=[{"name": "rshtw0", "subnet": "10.77.0.0/24", "gateway": "10.77.0.1"}]),
                d["zones"].update(z2_twin={"local": ["10.77.0.0/24"]}, z2_fakenet={"local": ["10.77.0.1/32"]})),
            "an unknown provider firewall": lambda d: d.update(provider_firewall="all"),
        }
        for name, change in cases.items():
            with self.subTest(case=name), self.assertRaises(zc.ModelError):
                self.variant("gcp", change)

    def test_cloud_rules_list_private_flows_for_an_all_interfaces_firewall_only(self):
        flows = lambda env: {(z, d, r["flow"]) for z, v in json.loads(zc.gen_cloud(self.model, env))["zones"].items()
                             for d in ("inbound", "outbound") for r in v[d]}
        gcp = flows(self.gcp)
        for want in (("z1_farm", "inbound", "bastion-ssh-hosts"), ("z1_farm", "outbound", "farm-config-pull"),
                     ("z5_bastion", "outbound", "bastion-ssh-hosts")):
            self.assertIn(want, gcp)
        self.assertNotIn(("z1_farm", "inbound", "bastion-ssh-hosts"), flows(zc.load_env("prod", self.model)))
        text = zc.gen_cloud(self.model, self.gcp)
        self.assertEqual(zc.check_cloud(self.model, self.gcp, text, "t"), [])
        self.assertNotIn("10.99.", text)
        narrow = copy.copy(self.gcp)
        narrow.provider_filters_private = False
        self.assertTrue(any("bastion-ssh-hosts" in v for v in zc.check_cloud(self.model, narrow, text, "t")))


if __name__ == "__main__":
    unittest.main()
