"""Records the window the reference gives a forwarding channel, both ways.

    lab/up.sh openssh-10.0p1
    python3 -I forward_windows.py <this directory>

Needs the reference on 127.0.0.1:18120 and the `ssh` client. One connection forwards a local
port (`direct-tcpip`) to a remote forward of the same connection (`forwarded-tcpip`), so data
crosses both kinds of channel. The client's debug log names what the server sent; writes
`forward-windows.json`, which `src/testclient.rs` holds the persona and the engine against.
"""

import atexit
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

OUT = pathlib.Path(sys.argv[1])
PORT = sys.argv[sys.argv.index("--port") + 1] if "--port" in sys.argv else "18120"
DEST = "jsmith@127.0.0.1"
PASSWORD = "Northwind2026!"  # lab-only, listed in the reference's Dockerfile
REMOTE = 40022  # the port the remote forward listens on, inside the reference
SENT = 500_000  # well past the three packets after which the reference adjusts a window


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


tmp = pathlib.Path(tempfile.mkdtemp())
atexit.register(shutil.rmtree, tmp, ignore_errors=True)
askpass = tmp / "askpass"
askpass.write_text("#!/bin/sh\necho '%s'\n" % PASSWORD)
askpass.chmod(0o700)
log = tmp / "ssh.log"

sink = socket.socket()
sink.bind(("127.0.0.1", 0))
sink.listen(1)
sink.settimeout(20)
local = free_port()
command = ["ssh", "-F", "/dev/null", "-p", PORT, "-vvv", "-E", str(log), "-N"]
for option in (
    "StrictHostKeyChecking=no",
    "UserKnownHostsFile=/dev/null",
    "GlobalKnownHostsFile=/dev/null",
    "IdentityAgent=none",
    "PubkeyAuthentication=no",
    "ExitOnForwardFailure=yes",
):
    command += ["-o", option]
command += ["-L", "127.0.0.1:%d:127.0.0.1:%d" % (local, REMOTE)]
command += ["-R", "127.0.0.1:%d:127.0.0.1:%d" % (REMOTE, sink.getsockname()[1]), DEST]
env = dict(os.environ, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE="force")
ssh = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL)


def logged(pattern, seconds=20):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        text = log.read_text(errors="replace") if log.exists() else ""
        if re.search(pattern, text):
            return text
        time.sleep(0.05)
    sys.exit("not seen in the client's log: %s\n%s" % (pattern, text[-3000:]))


try:
    logged(r"remote forward success")
    logged(r"Entering interactive session")
    near = socket.create_connection(("127.0.0.1", local), timeout=20)
    far, _ = sink.accept()
    far.settimeout(20)
    near.sendall(b"x" * SENT)
    got = 0
    while got < SENT:
        part = far.recv(65536)
        if not part:
            break
        got += len(part)
    far.sendall(b"reply\n")
    reply = near.recv(16)
    near.close()
    far.close()
    time.sleep(0.5)
finally:
    ssh.terminate()
    ssh.wait(timeout=10)

text = log.read_text(errors="replace")
forwarded = re.search(r"ctype forwarded-tcpip rchan \d+ win (\d+) max (\d+)", text)
direct = re.search(r"channel (\d+): new direct-tcpip", text)
if not (forwarded and direct and got == SENT and reply == b"reply\n"):
    sys.exit("incomplete run: %r %r %d %r\n%s" % (forwarded, direct, got, reply, text[-4000:]))
channel = direct.group(1)
confirmed = re.search(r"channel %s: open confirm rwindow (\d+) rmax (\d+)" % channel, text)
adjusts = [int(n) for n in re.findall(r"channel %s: rcvd adjust (\d+)" % channel, text)]
if not confirmed:
    sys.exit("no confirmation of the direct-tcpip channel\n%s" % text[-4000:])

result = {
    "schema": "rsh-proto-ssh/forward-windows@1",
    "captured": time.strftime("%Y-%m-%d"),
    "client": subprocess.run(["ssh", "-V"], capture_output=True, text=True).stderr.strip(),
    "direct_tcpip_confirmation": {
        "window": int(confirmed.group(1)),
        "max_packet": int(confirmed.group(2)),
    },
    "forwarded_tcpip_open": {
        "window": int(forwarded.group(1)),
        "max_packet": int(forwarded.group(2)),
    },
    "direct_tcpip_bytes_sent": SENT,
    # How often and by how much depends on when the reference wrote the data on: kept as
    # evidence that the window is replenished, not compared.
    "direct_tcpip_adjusts": adjusts,
}
(OUT / "forward-windows.json").write_text(json.dumps(result, indent=1) + "\n")
print(json.dumps(result))
