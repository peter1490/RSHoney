#!/usr/bin/env python3
"""Records interactive shell sessions for the line reader of the SSH twin hand-over.

Drives the OpenSSH client of this machine on a pseudo-terminal against a real OpenSSH
server and keeps both directions in the order the client saw them. See PROVENANCE.md for
how the server is started.

    python3 capture-shell-sessions.py PORT OUTPUT_DIRECTORY

Each session is one JSON file: the window size, and a list of events, each ["i", text] (what
was typed) or ["o", text] (what the client wrote to its terminal). Text is the bytes read
as Latin-1, so that every byte is kept.
"""

import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

COLS, ROWS = 80, 24
PASSWORD = "correct-horse"

UP, DOWN, RIGHT, LEFT = "\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D"
ENTER, TAB, BACK, CTRL_A, CTRL_C, CTRL_D, CTRL_E, CTRL_R, CTRL_U, CTRL_W = (
    "\r", "\t", "\x7f", "\x01", "\x03", "\x04", "\x05", "\x12", "\x15", "\x17",
)


def keys(text):
    """Typed one key at a time."""
    return list(text)


SESSIONS = {
    "bash-basics": [
        *keys("id"), ENTER,
        *keys("pwd"), ENTER,
        ENTER,
        *keys('echo "hello  world"'), ENTER,
        *keys("uname -s -m"), ENTER,
        *keys("false; echo $?"), ENTER,
        *keys("exit"), ENTER,
    ],
    "bash-completion-history": [
        *keys("cat /etc/hostn"), TAB, ENTER,
        *keys("echo one two"), ENTER,
        UP, UP, ENTER,
        UP, UP, BACK, BACK, BACK, *keys("name"), ENTER,
        *keys("echo wrld"), LEFT, LEFT, LEFT, *keys("o"), CTRL_E, *keys(" end"), ENTER,
        *keys("hoge"), CTRL_A, *keys("echo "), ENTER,
        *keys("echo dropped half"), CTRL_C,
        *keys("echo after interrupt"), ENTER,
        *keys("junk junk"), CTRL_U, *keys("echo cleared"), ENTER,
        *keys("echo keep drop"), CTRL_W, *keys("this"), ENTER,
        CTRL_R, *keys("hostname"), ENTER,
        *keys("ls /etc/ssh/ssh_co"), TAB, ENTER,
        *keys("ls /etc/ssh/ssh"), TAB, TAB, *keys("d_co"), TAB, ENTER,
        *keys("echo !!"), ENTER,
        *keys("ech"), UP, DOWN, *keys("o back"), ENTER,
        *keys("exit"), ENTER,
    ],
    "bash-wrapped": [
        *keys("echo " + "abcdefghij " * 14 + "END"), ENTER,
        *keys("echo " + "0123456789" * 9), *([LEFT] * 85), *keys("X"), ENTER,
        UP, ENTER,
        *keys("printf '%s\\n' " + "w" * 75), ENTER,
        *keys("exit"), ENTER,
    ],
    "bash-paste": [
        "echo first\recho second\recho third\r",
        "sleep 1; echo slept\recho typed-ahead\r",
        "\x1b[200~echo bracket-one\necho bracket-two\x1b[201~", ENTER,
        "cat > /tmp/here <<EOF\rline one\rline two\rEOF\r",
        *keys("cat /tmp/here"), ENTER,
        "for i in 1 2; do\r", *keys("echo $i"), ENTER, *keys("done"), ENTER,
        *keys("exit"), ENTER,
    ],
    "bash-fullscreen": [
        *keys("seq 1 100 > /tmp/n"), ENTER,
        *keys("less /tmp/n"), ENTER,
        *keys("jj"), " ", *keys("/50"), ENTER, *keys("q"),
        *keys("echo after less"), ENTER,
        *keys("vi /tmp/note"), ENTER,
        *keys("i"), *keys("secret note"), ENTER, *keys("rm -rf /"), "\x1b",
        *keys(":wq"), ENTER,
        *keys("cat /tmp/note"), ENTER,
        *keys("exit"), ENTER,
    ],
    "bash-no-echo": [
        *keys('read -s -p "Password: " x; echo; echo ok'), ENTER,
        *keys("hunter2"), ENTER,
        *keys("su root"), ENTER,
        *keys("toor"), ENTER,
        *keys('read -p "Name: " n; echo "[$n]"'), ENTER,
        *keys("bob"), ENTER,
        *keys("echo done"), ENTER,
        *keys("exit"), ENTER,
    ],
    "dash-basics": [
        *keys("sh"), ENTER,
        *keys("echo hi"), ENTER,
        *keys("echo mistaky"), BACK, *keys("e"), ENTER,
        "echo p1\recho p2\r",
        *keys("cd /tmp && pwd"), ENTER,
        *keys("exit"), ENTER,
        *keys("exit"), ENTER,
    ],
}


class Session:
    def __init__(self, port, work):
        askpass = os.path.join(work, "askpass.sh")
        with open(askpass, "w") as f:
            f.write("#!/bin/sh\necho %s\n" % PASSWORD)
        os.chmod(askpass, 0o700)
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

        def controlling():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        options = [
            "StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "LogLevel=ERROR",
            "PubkeyAuthentication=no", "PreferredAuthentications=password",
            "IdentityAgent=none", "ControlMaster=no", "ControlPath=none",
        ]
        command = ["ssh", "-F", "/dev/null", "-tt", "-p", str(port)]
        for option in options:
            command += ["-o", option]
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": work,
            "TERM": "xterm-256color",
            "SSH_ASKPASS": askpass,
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": ":0",
        }
        self.child = subprocess.Popen(
            command + ["admin@127.0.0.1"], stdin=slave, stdout=slave, stderr=slave,
            preexec_fn=controlling, env=env, cwd=work,
        )
        os.close(slave)
        self.events = []

    def drain(self, quiet, most):
        """Reads until nothing came for `quiet` seconds, for `most` seconds at most."""
        got = b""
        end = time.monotonic() + most
        while time.monotonic() < end:
            ready, _, _ = select.select([self.master], [], [], quiet)
            if not ready:
                break
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                break
            if not chunk:
                break
            got += chunk
        if got:
            self.events.append(["o", got.decode("latin-1")])
        return got

    def send(self, data):
        self.events.append(["i", data])
        os.write(self.master, data.encode("latin-1"))

    def run(self, script):
        # The prompt, after what the server says at login.
        seen = b""
        end = time.monotonic() + 20
        while b"$ " not in seen and time.monotonic() < end:
            seen += self.drain(0.5, 5)
        for step in script:
            self.send(step)
            if step.endswith("\r"):
                self.drain(1.3 if "sleep" in step else 0.4, 8)
            else:
                self.drain(0.08, 4)
        self.drain(0.5, 5)
        self.child.wait(timeout=20)
        os.close(self.master)


def main():
    port, out = int(sys.argv[1]), sys.argv[2]
    for name, script in SESSIONS.items():
        with tempfile.TemporaryDirectory() as work:
            session = Session(port, work)
            session.run(script)
        with open(os.path.join(out, name + ".json"), "w") as f:
            json.dump({"cols": COLS, "rows": ROWS, "events": session.events}, f, indent=0)
            f.write("\n")
        print(name, len(session.events))


if __name__ == "__main__":
    main()
