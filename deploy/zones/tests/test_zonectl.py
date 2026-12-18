"""Tests of the zone model, the generated artefacts and the checker.

Run: python3 -m unittest discover -s deploy/zones/tests -v
(Python 3.11+ only; PyYAML is optional, see miniyaml.py).
"""

from __future__ import annotations

import copy
import json
import sys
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


if __name__ == "__main__":
    unittest.main()
