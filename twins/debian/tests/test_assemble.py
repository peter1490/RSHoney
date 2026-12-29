"""The manifest lists every file of the image. Needs PyYAML, no root: the kernel and disk steps,
which need a configured tree and e2fsprogs, are stood in for.

    python3 -m unittest discover -s twins/debian/tests
"""

import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import yaml  # noqa: F401 - assemble.py imports it
except ImportError:  # pragma: no cover - a host without PyYAML
    yaml = None

HERE = Path(__file__).resolve().parent.parent
PERSONA = HERE / "personas/illustrative-jump-01.yaml"
KEYS = [f"ssh_host_{kind}_key{suffix}" for kind in ("ed25519", "ecdsa", "rsa") for suffix in ("", ".pub")]


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"lib/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_disk(root, out, *_):
    Path(out, "disk.img").write_bytes(b"a disk")


@unittest.skipIf(yaml is None, "needs PyYAML")
class ManifestTest(unittest.TestCase):
    def assemble(self, work: Path) -> Path:
        assemble = load("assemble")
        for directory in ("root/boot", "root/etc", "root/var", "host-keys"):
            (work / directory).mkdir(parents=True)
        (work / "root/boot/vmlinuz-6.0-test").write_bytes(b"a kernel")
        (work / "root/boot/initrd.img-6.0-test").write_bytes(b"an initrd")
        (work / "packages.tsv").write_text("openssh-server\t1\tarm64\n")
        for name in KEYS:
            (work / "host-keys" / name).write_text(f"{name}\n")
            (work / "host-keys" / name).chmod(0o600)
        subprocess.run([sys.executable, HERE / "lib/persona.py", PERSONA, work / "persona.json"], check=True)
        options = {
            "root": work / "root", "persona": work / "persona.json", "persona-source": PERSONA,
            "host-keys": work / "host-keys", "out": work / "out", "install-dir": "/var/lib/rsh-twin/debian",
            "arch": "arm64", "snapshot": "20261220T000000Z", "root-uuid": "0" * 32,
            "packages": work / "packages.tsv", "started": 0,
        }
        argv = ["assemble.py"] + [word for key, value in options.items() for word in (f"--{key}", str(value))]
        umask = os.umask(0o022)
        try:
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(assemble, "guest_kernel", lambda data, arch: (data, "raw")), \
                    mock.patch.object(assemble, "set_times", lambda *_: None), \
                    mock.patch.object(assemble, "make_disk", fake_disk):
                self.assertEqual(assemble.main(), 0)
        finally:
            os.umask(umask)
        return work / "out"

    def test_every_file_of_the_image_is_listed_with_its_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.assemble(Path(tmp))
            listed = json.loads((out / "manifest.json").read_text())["files"]
            there = {str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()} - {"manifest.json"}
            self.assertEqual(set(listed), there)
            self.assertLessEqual(
                {"vmlinuz", "initrd.img", "disk.img", "kind.yaml", "twin-net.conf", "persona.json"}
                | {f"host-keys/{name}" for name in KEYS}, there)
            for name, digest in listed.items():
                data = (out / name).read_bytes()
                self.assertEqual(digest, {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}, name)
            for name, mode in (("persona.json", 0o600), ("host-keys", 0o700), (f"host-keys/{KEYS[0]}", 0o600)):
                self.assertEqual(stat.S_IMODE((out / name).stat().st_mode), mode, name)

    def test_the_build_adds_no_file_after_the_manifest(self):
        after = (HERE / "build.sh").read_text().split('lib/assemble.py"', 1)[1]
        self.assertEqual(re.findall(r'^\s*(?:mv|cp|install)\b.*\s"\$work/out/[^"]+"\s*$', after, re.M), [])


if __name__ == "__main__":
    unittest.main()
