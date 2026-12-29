"""The persona loader: what stops a build, and what it resolves. Needs PyYAML, no root.

    python3 -m unittest discover -s twins/debian/tests
"""

import ast
import copy
import importlib.util
import os
import re
import tempfile
import time
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - a host without PyYAML
    yaml = None

HERE = Path(__file__).resolve().parent.parent
ENGINE = HERE.parent.parent / "crates/rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1/persona.yaml"
PERSONA = HERE / "personas/illustrative-jump-01.yaml"


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"lib/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipIf(yaml is None, "PyYAML is not installed")
class PersonaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module, cls.assemble = (load(name) for name in ("persona", "assemble"))
        cls.base = yaml.safe_load(PERSONA.read_text())
        cls.base["ssh"]["engine_persona"] = str(ENGINE)

    def resolve(self, document=None, text=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "persona.yaml"
            path.write_text(text if text is not None else yaml.safe_dump(document))
            return self.module.resolve(str(path))

    def refused(self, change, message):
        document = copy.deepcopy(self.base)
        change(document)
        with self.assertRaisesRegex(self.module.Invalid, message):
            self.resolve(document)

    def test_the_shipped_persona_resolves(self):
        out = self.module.resolve(str(PERSONA))
        self.assertEqual(out["ssh"]["banner"], "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4")
        self.assertEqual(out["network"]["subnet"], "10.20.4.0/24")
        self.assertEqual(out["host"]["domain"], "demo.example.test")
        self.assertEqual(out["install_date"], 1797843600)
        self.assertIn("openssh-server", out["packages"])

    def test_the_accounts_are_those_of_the_farm_persona(self):
        catalogue = HERE.parent.parent / "deploy/compose/catalog/personas"
        farm = None
        for path in catalogue.glob("*.yaml"):
            document = yaml.safe_load(path.read_text())
            if document["persona"] == "jump-01":
                farm = {a["username"]: a["password"] for a in document["accounts"] if "ssh" in a["services"]}
        self.assertTrue(farm, "no jump-01 in the catalogue")
        ours = {a["name"]: a["password"] for a in self.base["accounts"]}
        self.assertEqual(farm, {name: ours.get(name) for name in farm})

    def test_unknown_and_repeated_keys_are_refused(self):
        self.refused(lambda d: d.update(colour="red"), "unknown key")
        self.refused(lambda d: d["network"].update(mtu=1500), "network: unknown key")
        self.refused(lambda d: d["accounts"][0].update(sudoer=True), "unknown key")
        self.refused(lambda d: d.pop("root_password"), "missing key")
        text = PERSONA.read_text().replace("kind: debian-jump-01", "kind: debian-jump-01\nkind: other")
        with self.assertRaisesRegex(self.module.Invalid, "repeated key"):
            self.resolve(text=text)

    def test_bad_names_are_refused(self):
        self.refused(lambda d: d["host"].update(hostname="Jump_01"), "host.hostname")
        self.refused(lambda d: d["host"].update(fqdn="other.example.test"), "host.fqdn")
        self.refused(lambda d: d.update(kind="a b"), "kind")
        self.refused(lambda d: d["accounts"][0].update(name="root"), "taken")
        self.refused(lambda d: d["accounts"][0].update(name="Admin"), "not allowed")
        self.refused(lambda d: d["accounts"][1].pop("primary_group"), "Debian group")
        self.refused(lambda d: d["accounts"][1].update(uid=1000), "taken")
        self.refused(lambda d: d["accounts"][0].update(uid=0), "from 1000")
        self.refused(lambda d: d["accounts"][0].update(password="a\nroot:x"), "control characters")
        self.refused(lambda d: d["accounts"][0].update(gecos="a:b"), "not allowed")
        self.refused(lambda d: d["packages"].append("--option"), "not allowed")
        self.refused(lambda d: d["packages"].append("linux-image-amd64"), "kernel")
        self.refused(lambda d: d["packages"].remove("openssh-server"), "openssh-server")

    def test_bad_paths_are_refused(self):
        for path in ("etc/x", "/etc/../root/x", "/etc//x", "/proc/x", "/tmp/x", "/etc/ssh/ssh_host_rsa_key",
                     "/etc/shadow", "/home/a b", "/", "/etc/x/"):
            with self.subTest(path=path):
                self.refused(lambda d: d["files"][0].update(path=path), "files")
        self.refused(lambda d: d["files"][0].update(owner="nobody-here"), "owner")
        self.refused(lambda d: d["files"][0].update(mode="644"), "mode")
        self.refused(lambda d: d["files"].append(dict(d["files"][0])), "twice")
        self.refused(lambda d: d["files"].append(dict(d["files"][0], path="/home/admin/maintenance.txt/x")), "both a file")

    def test_nothing_the_build_writes_can_be_a_file_of_the_persona(self):
        tree = ast.parse((HERE / "lib/customize.py").read_text())
        written = {
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and node.value.startswith(("/etc/", "/var/", "/root/", "/usr/sbin/policy"))
        } - {"/etc/"}
        self.assertGreater(len(written), 30)
        for literal in sorted(written):
            path = literal.replace("*", "x")
            if path.endswith("_"):
                path += "x"
            if path in ("/var/lib/dbus", "/var/lib/systemd"):
                path += "/x"
            with self.subTest(path=path):
                self.refused(lambda d: d["files"][0].update(path=path), "files")
        # What the tools it runs make, and other names of the same places.
        for path in ("/etc/default/locale", "/etc/locale.conf", "/etc/subuid", "/etc/shadow-", "/var/lib/dpkg/status",
                     "/var/run/x", "/bin/ls", "/lib/x", "/usr/sbin/policy-rc.d",
                     "/etc/systemd/system/multi-user.target.wants/systemd-networkd.service"):
            with self.subTest(path=path):
                self.refused(lambda d: d["files"][0].update(path=path), "files")

    def test_the_install_date_is_not_before_the_packages(self):
        snapshot = re.search(r"SNAPSHOT=\$\{SNAPSHOT:-(\w+)\}", (HERE / "build.sh").read_text()).group(1)
        self.module.resolve(str(PERSONA), snapshot=snapshot)  # the shipped one, as build.sh runs it
        self.assertIn('--snapshot "$SNAPSHOT"', (HERE / "build.sh").read_text())
        with self.assertRaisesRegex(self.module.Invalid, "earlier than the packages"):
            self.module.resolve(str(PERSONA), snapshot="20261222T000000Z")

    def test_a_package_file_dated_after_the_installation_stops_the_build(self):
        install, started = 1_700_000_000, time.time() - 1
        with tempfile.TemporaryDirectory() as root:
            packaged = Path(root) / "binary"
            packaged.write_text("x")
            os.utime(packaged, (install - 100, install - 100))
            self.assemble.set_times(root, install, started)
            self.assertEqual(packaged.stat().st_mtime, install - 100)
            os.utime(packaged, (install + 100, install + 100))
            os.utime(root)  # as a directory the build has just written in
            with self.assertRaisesRegex(SystemExit, "after install_date: \\['/binary'\\]"):
                self.assemble.set_times(root, install, started)

    def test_a_boot_is_not_throttled(self):
        document = self.assemble.kind_yaml(self.module.resolve(str(PERSONA)), "arm64", "/srv/image")
        self.assertEqual(yaml.safe_load(document)[0]["spec"]["limits"]["cpu_millis"], 2000)

    def test_bad_networks_are_refused(self):
        self.refused(lambda d: d["network"].update(gateway="10.20.5.1"), "gateway")
        self.refused(lambda d: d["network"].update(address="10.20.4.1"), "gateway")
        self.refused(lambda d: d["network"].update(address="10.20.4.255"), "host address")
        self.refused(lambda d: d["network"].update(address="10.99.0.2", gateway="10.99.0.1"), "slot range")
        self.refused(lambda d: d["network"].update(resolvers=["10.99.3.1"]), "slot range")
        self.refused(lambda d: d["network"].update(resolvers=[]), "one to three")
        self.refused(lambda d: d["network"].update(resolvers=["::1"]), "IPv4")
        self.refused(lambda d: d["network"].update(resolvers=["127.0.0.1"]), "cannot be used")

    def test_bad_dates_sizes_and_engine_are_refused(self):
        self.refused(lambda d: d.update(install_date="2999-01-01T00:00:00Z"), "past")
        self.refused(lambda d: d.update(install_date="yesterday"), "expected")
        self.refused(lambda d: d["machine"].update(disk_gib=1), "disk_gib")
        self.refused(lambda d: d["machine"].update(vcpus=True), "vcpus")
        self.refused(lambda d: d["ssh"].update(engine_persona="/nonexistent.yaml"), "cannot read")
        self.refused(lambda d: d["ssh"].update(permit_root_login="maybe"), "permit_root_login")


if __name__ == "__main__":
    unittest.main()
