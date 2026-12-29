#!/usr/bin/env python3
"""Records shell sessions in which input is typed with the echo off, for the line reader of the
SSH twin hand-over: what it must never report as a command, and what it still must.

Drives `docker exec -it` of this machine on a pseudo-terminal against a real bash and keeps
both directions in the order the terminal saw them. See PROVENANCE.md for the container.

    python3 capture-hidden-input.py CONTAINER OUTPUT_DIRECTORY [SESSION ...]

Each session is one JSON file, as capture-shell-sessions.py writes them. Every secret is
made up, and holds "Zq7" so that a test can look for it everywhere.
"""

import fcntl
import json
import os
import pty
import select
import struct
import sys
import termios
import time

COLS, ROWS = 80, 24
ENTER, BACK, CTRL_C, CTRL_D, CTRL_W, ESC, TAB, UP, LEFT = (
    "\r", "\x7f", "\x03", "\x04", "\x17", "\x1b", "\t", "\x1b[A", "\x1b[D",
)


def keys(text):
    """Typed one key at a time."""
    return list(text)


def line(text):
    """Typed one key at a time, then entered."""
    return [*keys(text), ENTER]


def pasted(text):
    """Sent at once."""
    return [text]


class Wait:
    def __init__(self, seconds):
        self.seconds = seconds


HIDDEN = [
    *line("read -s PW"), *line("Zq7-bare"), *line("id -un"),
    *line("read -s PW; echo ok"), *line("Zq7-semi"), *line("id -un"),
    *line("echo Password:; read -s PW"), *line("Zq7-echoed-prompt"), *line("id -un"),
    *line("printf 'Password:\\n'; read -s PW"), *line("Zq7-printf"), *line("id -un"),
    *line("read -sp 'PIN: ' PW"), *line("Zq7-pin"), *line("echo pin-done"),
    *line("read -sp 'PIN: ' PW; echo"), *line("Zq7-pin-nl"), *line("echo pin-done"),
    *line("stty -echo; read PW; stty echo"), *line("Zq7-stty"), *line("id -un"),
    *line("python3 -c \"import getpass; getpass.getpass('')\""), Wait(1.5),
    *line("Zq7-getpass"), *line("id -un"),
    *pasted("read -sp 'Password: ' PW\rZq7-pasted-prompt\r"), *line("id -un"),
    *pasted("read -s PW\rZq7-pasted-bare\r"), *line("id -un"),
    *line("read -sp 'PIN: ' PW"), *keys("Zq7-backX"), BACK, *keys("space"), ENTER, *line("id -un"),
    *line("for i in 1 2; do read -s PW; done"), *line("Zq7-loop-one"), *line("Zq7-loop-two"),
    *line("id -un"),
    *line("stty -echo; cat > /tmp/hidden; stty echo"), *line("Zq7-cat"), CTRL_D,
    *line("id -un"),
    *line("read -s PW"), *keys("Zq7-interrupted"), CTRL_C, *line("id -un"),
    *line("read -s PW"), *line("Zq7-last"),
]

ECHOED = [
    *line("sleep 2"), *line("echo ahead-typed"), Wait(2.5),
    *line("sleep 2"), *pasted("echo ahead-pasted\r"), Wait(2.5),
    *line("cat > /tmp/typed"), *line("typed at column zero"), *line("mysql>no-space"),
    CTRL_D,
    *line("python3 -c \"input('db>'); input('db>')\""), Wait(1.5),
    *line("show tables;"), *line("quit"),
    *line("read ANSWER"), *line("visible-answer"),
    *line("printf 'name: '; read N"), *line("bob"),
    UP, ENTER, *line("carol"),
    *keys("cat /etc/hostn"), TAB, ENTER,
    *keys("echo wrld"), LEFT, LEFT, LEFT, *keys("o"), ENTER,
    *line("echo " + "abcdefghij " * 9 + "END"),
    ENTER,
    *line("exit"),
]

ALTERNATE = [
    *line("screen -q bash -i"), Wait(1.5),
    *line("read -sp 'PIN: ' PW"), *line("Zq7-screen-pin"), *line("id -un"),
    *line("read -s PW"), *line("Zq7-screen-bare"), *line("echo visible"),
    *line("echo Password:; read -s PW"), *line("Zq7-screen-echoed"), *line("id -un"),
    *line("exit"), Wait(1.0),
    *line("vi /tmp/note"), Wait(1.0),
    *keys("i"), *line("visible text in vi"), ESC, Wait(0.5),
    *keys("Zq7jjkk"), ENTER,
    *keys(":wq"), ENTER, Wait(0.5),
    *line("exit"),
]

# What the program reads is shown by its length, on the row where it was typed.
READS = "read -s PW; echo is-${#PW}"
CORRECTED = [
    *line(READS), *pasted("wrong" + CTRL_W + "Zq7-whole" + ENTER), *line("id -un"),
    *line(READS), *keys("wrong"), CTRL_W, *line("Zq7-keyed"), *line("id -un"),
    *line(READS), *pasted("Zq7-t" + TAB + "ab" + ENTER), *line("id -un"),
    *line(READS), *pasted("Zq7-le" + LEFT + "ft" + ENTER), *line("id -un"),
    *line("read -sp 'PIN: ' PW; echo is-${#PW}"),
    *pasted("wrong" + CTRL_W + "Zq7-prompted" + ENTER), *line("id -un"),
    *line("read -sp 'PIN: ' PW; echo is-${#PW}"),
    *pasted("Zq7-q" + TAB + "x" + ENTER), *line("id -un"),
    *line("read -s A; read -s B; echo ${#A}-${#B}"), *line("Zq7-first"),
    *keys("wrong"), CTRL_W, *line("Zq7-second"), *line("id -un"),
    # The echo is on: what was corrected is a line like another.
    *line("read A; echo it-is-$A"), *pasted("wrong" + CTRL_W + "shown-whole" + ENTER),
    *line("read A; echo it-is-$A"), *keys("wrong"), CTRL_W, *line("shown-keyed"),
    *line("cat > /tmp/edited"), *keys("one"), TAB, *line("two"), *line("three"),
    *keys("fo"), LEFT, *line("ur"), CTRL_D,
    # A question with a line editor of its own.
    *line("read -e -p 'file: ' F"), *keys("/etc/hostn"), TAB, ENTER,
    *line("read -e -p 'file: ' F"), *pasted("/etc/hostn" + TAB + ENTER),
    *line("read -e -p 'name: ' N"), *keys("bo"), LEFT, *line("x"),
    # Ahead of the shell, which draws it as it reads it.
    *line("sleep 2"), UP, UP, ENTER, Wait(2.5), CTRL_C,
    *line("sleep 2"), *keys("cat /etc/hostn"), TAB, ENTER, Wait(2.5),
    *line("sleep 2"), *keys("cat /etc/hostn"), TAB, Wait(2.5), ENTER,
    *line("sleep 2"), *keys("echo not-this"), CTRL_W, *line("this"), Wait(2.5),
    *pasted("cd /tmp" + ENTER + UP + UP + ENTER),
    *line("exit"),
]

SESSIONS = {
    "bash-hidden-input": HIDDEN,
    "bash-echoed-input": ECHOED,
    "bash-alternate-input": ALTERNATE,
    "bash-corrected-input": CORRECTED,
}


class Session:
    def __init__(self, container):
        self.pid, self.master = pty.fork()
        if self.pid == 0:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
            os.execvp("env", [
                "env", "DOCKER_CLI_HINTS=false", "docker", "exec", "-it", "-u", "admin", "-w", "/home/admin",
                "-e", "TERM=xterm-256color", "-e", "HOME=/home/admin", container, "bash", "-i",
            ])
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

    def run(self, script):
        seen = b""
        end = time.monotonic() + 20
        while b"$ " not in seen and time.monotonic() < end:
            seen += self.drain(0.5, 5)
        for step in script:
            if isinstance(step, Wait):
                self.drain(step.seconds, step.seconds + 1)
                continue
            self.events.append(["i", step])
            os.write(self.master, step.encode("latin-1"))
            if step.endswith("\r"):
                self.drain(0.5, 1.2)
            else:
                self.drain(0.08, 4)
        self.drain(0.8, 5)
        try:
            os.kill(self.pid, 9)
        except OSError:
            pass
        os.waitpid(self.pid, 0)
        os.close(self.master)


def main():
    container, out, *names = sys.argv[1:]
    for name, script in SESSIONS.items():
        if names and name not in names:
            continue
        session = Session(container)
        session.run(script)
        with open(os.path.join(out, name + ".json"), "w") as f:
            json.dump({"cols": COLS, "rows": ROWS, "events": session.events}, f, indent=0)
            f.write("\n")
        print(name, len(session.events))


if __name__ == "__main__":
    main()
