#!/usr/bin/env python3
"""When rsh-twin-net-check.service counts as failed: `sudo python3 test_check_unit.py [-v]`.

A failure of that unit means a check found something: role twin_slots then contains the
twins until an operator looks. So maintenance must not make it fail. Real systemd is asked,
with the unit as it is but for its name, what it runs (a sleep, true or false in place of the
script) and what it is tied to: no slot is made or touched. Skips without root and systemd.
"""

import os
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

UNIT = Path(__file__).resolve().parent.parent / "rsh-twin-net-check.service"
RUNTIME = Path("/run/systemd/system")
STOPS_SLOTS = "systemctl stop --no-block rsh-twin-net.service"


def systemctl(*args):
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=60).stdout.strip()


def wait(condition, seconds=10):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if condition():
            return True
        time.sleep(0.1)
    return condition()


@unittest.skipUnless(os.geteuid() == 0 and RUNTIME.is_dir(), "needs root and systemd")
class CheckUnit(unittest.TestCase):
    def setUp(self):
        self.name = f"rsh-test-check-{uuid.uuid4().hex[:8]}"
        self.unit = f"{self.name}.service"
        marks = tempfile.TemporaryDirectory()
        self.addCleanup(marks.cleanup)
        self.failed = Path(marks.name) / "failed"
        self.stopped_slots = Path(marks.name) / "stopped-slots"
        self.addCleanup(self.remove)

    def install(self, exec_start, drop_in=""):
        lines = []
        for line in UNIT.read_text().splitlines():
            if line.startswith(("After=", "Requisite=")):
                continue
            if line.startswith("ExecStart="):
                line = f"ExecStart={exec_start}"
            lines.append(line)
        lines.insert(lines.index("[Unit]") + 1, f"OnFailure={self.name}-failed.service")
        text = "\n".join(lines) + "\n"
        self.assertEqual(text.count(STOPS_SLOTS), 1, "ExecStopPost= no longer stops the slots as written here")
        (RUNTIME / self.unit).write_text(text.replace(STOPS_SLOTS, f"touch {self.stopped_slots}"))
        (RUNTIME / f"{self.name}-failed.service").write_text(
            f"[Service]\nType=oneshot\nExecStart=/usr/bin/touch {self.failed}\n")
        if drop_in:
            (RUNTIME / f"{self.unit}.d").mkdir()
            (RUNTIME / f"{self.unit}.d/50-test.conf").write_text(drop_in)
        systemctl("daemon-reload")

    def remove(self):
        systemctl("stop", f"{self.name}.timer", self.unit)
        systemctl("reset-failed", self.unit)
        for path in (RUNTIME / f"{self.unit}.d/50-test.conf", RUNTIME / self.unit,
                     RUNTIME / f"{self.name}.timer", RUNTIME / f"{self.name}-failed.service"):
            path.unlink(missing_ok=True)
        if (RUNTIME / f"{self.unit}.d").is_dir():
            (RUNTIME / f"{self.unit}.d").rmdir()
        systemctl("daemon-reload")

    def state(self):
        return systemctl("show", "-p", "ActiveState", "--value", self.unit)

    def assert_failed(self, result):
        self.assertTrue(wait(self.failed.exists), "OnFailure= was not started")
        self.assertEqual(systemctl("show", "-p", "Result", "--value", self.unit), result)
        self.assertTrue(wait(self.stopped_slots.exists), "ExecStopPost= did not stop the slots")

    def assert_no_failure(self):
        time.sleep(1)  # OnFailure= and ExecStopPost= run after the unit's end
        self.assertFalse(self.failed.exists(), "OnFailure= was started")
        self.assertFalse(self.stopped_slots.exists(), "ExecStopPost= stopped the slots")

    def test_a_check_that_is_stopped_found_nothing(self):
        self.install("/bin/sleep 60")
        systemctl("start", "--no-block", self.unit)
        self.assertTrue(wait(lambda: self.state() == "activating"), self.state())
        systemctl("stop", self.unit)
        self.assert_no_failure()

    def test_a_check_that_finds_something_fails(self):
        self.install("/bin/false")
        systemctl("start", self.unit)
        self.assert_failed("exit-code")

    def test_a_check_that_hangs_fails(self):
        self.install("/bin/sleep 60")
        self.assertNotEqual(systemctl("show", "-p", "TimeoutStartUSec", "--value", self.unit), "infinity",
                            "a oneshot has no timeout of its own: a hung check is never a failure")
        self.remove()
        self.install("/bin/sleep 60", "[Service]\nTimeoutStartSec=2s\n")
        systemctl("start", self.unit)
        self.assert_failed("timeout")

    def test_a_check_started_often_does_not_fail(self):
        self.install("/bin/true")
        # A timer holds the unit loaded, as the real one does: systemd unloads an idle
        # unit that nothing names, and counts its starts afresh.
        (RUNTIME / f"{self.name}.timer").write_text("[Timer]\nOnActiveSec=1h\n")
        systemctl("daemon-reload")
        systemctl("start", f"{self.name}.timer")
        for _ in range(12):  # systemd's default refuses the sixth start within 10 s
            systemctl("start", self.unit)
        self.assert_no_failure()


if __name__ == "__main__":
    unittest.main()
