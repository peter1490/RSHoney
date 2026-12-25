"""The `telnet` probe set: the opening negotiation, the login dialogue and hostile input.

`sets()` has the shape of the other sets_*.py modules, so lab/tools/gen-corpus.py can import it.
Run on its own to (re)write lab/corpus/telnet/ with the generator's own rendering:

    python3 -I lab/tools/corpus/sets_telnet.py           # write
    python3 -I lab/tools/corpus/sets_telnet.py --check   # fail if a file would change

The nmap -sV probes need the pinned nmap image (Docker); without it nmap.yaml is left alone.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gen_lib import probe, recv, ri, send, send_hex  # noqa: E402

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

# What a client that agrees to the usual options sends, whichever server asked first: BINARY is
# left out, and the subnegotiations answer what inetutils asks for.
AGREE = bytes([
    IAC, DONT, 37, IAC, DONT, 38, IAC, WILL, 24, IAC, WILL, 32, IAC, WILL, 35, IAC, WILL, 39,
    IAC, WONT, 36,
])
ANSWERS = (
    bytes([IAC, SB, 32, 0]) + b"38400,38400" + bytes([IAC, SE])
    + bytes([IAC, SB, 35, 0]) + b"h:0" + bytes([IAC, SE])
    + bytes([IAC, SB, 39, 0, IAC, SE])
    + bytes([IAC, SB, 24, 0]) + b"xterm" + bytes([IAC, SE])
)
OPTIONS = bytes([IAC, DO, 3, IAC, WONT, 1, IAC, WONT, 34, IAC, WILL, 31, IAC, DO, 5, IAC, WONT, 33,
                 IAC, DO, 1, IAC, WONT, 6, IAC, WONT, 0])
REFUSE = bytes([IAC, DONT, 37, IAC, DONT, 38] + [x for o in (24, 32, 35, 39, 36) for x in (IAC, WONT, o)])


def wait(idle_ms=2000, timeout_ms=15000):
    return recv(ri(idle_ms, timeout_ms))


def logged_in():
    """Steps up to the login prompt."""
    return [wait(), send_hex(AGREE), wait(), send_hex(ANSWERS), wait(), send_hex(OPTIONS), wait()]


def at_prompt(pid, desc, tags, *steps):
    return probe(pid, desc, tags, *logged_in(), *steps)


def telnet() -> list:
    base = ["baseline", "class:negotiation"]
    login = ["baseline", "class:login"]
    bad = ["malformed", "class:hostile"]
    probes = [
        probe("silent", "Connect and wait for the server to speak", base, wait(3000, 20000)),
        probe("text-without-negotiation", "A line of text with no negotiation", base,
              wait(), send("root\r\n"), wait()),
        probe("refuse-all", "Every option refused", base, wait(), send_hex(REFUSE), wait()),
        probe("agree", "The usual options agreed to, up to the login prompt", base, *logged_in()),
        probe("early-data", "A user name and password sent before the server speaks", ["class:negotiation"],
              send("root\r\nroot\r\n"), wait()),
        probe("unknown-options", "Options nobody has, asked for and offered", base,
              wait(), send_hex(bytes([IAC, WILL, 99, IAC, DO, 99, IAC, DONT, 99, IAC, WONT, 99])), wait()),
        probe("ayt-before-negotiation", "Are-you-there as the first thing sent", base,
              wait(), send_hex(bytes([IAC, 246])), wait()),
        probe("ttype-unknown", "Terminal types no list knows, then a repeat", base,
              wait(), send_hex(bytes([IAC, DONT, 37, IAC, DONT, 38, IAC, WILL, 24])), wait(),
              send_hex(bytes([IAC, WONT, 32, IAC, WONT, 35, IAC, WONT, 39, IAC, WONT, 36])), wait(),
              send_hex(bytes([IAC, SB, 24, 0]) + b"nope" + bytes([IAC, SE])), wait(),
              send_hex(bytes([IAC, SB, 24, 0]) + b"nope" + bytes([IAC, SE])), wait()),
        at_prompt("status-request", "STATUS SEND after the prompt", base,
                  send_hex(bytes([IAC, SB, 5, 1, IAC, SE])), wait()),
        at_prompt("logout", "DO LOGOUT at the prompt", base, send_hex(bytes([IAC, DO, 18])), wait()),
        at_prompt("wrong-password", "One wrong password", login,
                  send("jsmith\r\0"), wait(), send("wrong\r\0"), wait(3000, 20000)),
        at_prompt("unknown-user", "A user that does not exist", login,
                  send("nosuchuser\r\0"), wait(), send("x\r\0"), wait(3000, 20000)),
        at_prompt("empty-user", "An empty user name, twice", login, send("\r\0"), wait(), send("\r\n"), wait(3000, 20000)),
        at_prompt("dash-user", "A user name that starts with a dash", login, send("-froot\r\0"), wait(3000, 20000)),
        at_prompt("pipelined-login", "User name and password in one segment", login,
                  send("jsmith\r\0wrong\r\0"), wait(3000, 20000)),
        at_prompt("line-erase", "Erase, word erase, kill and reprint while typing", login,
                  send_hex(b"abc\x7f\x08 def\x17\x15gh\x12\x16\x03i"), wait(), send("\r\0"), wait()),
        at_prompt("interrupt", "Control-C, control-Z and control-backslash at the prompt", login,
                  send_hex(b"ab\x03"), wait(), send_hex(b"cd\x1a"), wait(), send_hex(b"ef\x1c"), wait()),
        at_prompt("end-of-file", "Control-D on an empty line and after text", login,
                  send_hex(b"\x04"), wait(), send_hex(b"ab\x04"), wait()),
        at_prompt("inband-commands", "IAC NOP, AYT, IP, EC, EL and BRK mid-line", ["class:negotiation"],
                  send_hex(b"ab\xff\xf1"), wait(), send_hex(b"\xff\xf6"), wait(), send_hex(b"\xff\xf4"), wait(),
                  send_hex(b"cd\xff\xf7\xff\xf8\xff\xf3"), wait()),
        at_prompt("line-endings", "CR NUL, CR LF, bare CR and bare LF", login,
                  send("a\r\0"), wait(), send("x\r\n"), wait(3000, 20000), send("b\r"), wait(), send("y\n"), wait(3000, 20000)),
        at_prompt("iac-doubled", "IAC IAC inside a user name", bad, send_hex(b"js\xff\xffm\r\x00"), wait()),
        at_prompt("sb-unterminated", "A subnegotiation that is never closed", bad,
                  send_hex(b"\xff\xfa\x1f\x00P\x00\x18"), wait(), send("jsmith\r\0"), wait()),
        at_prompt("sb-oversized", "A very long subnegotiation", bad,
                  send_hex(b"\xff\xfa\x1f" + b"A" * 4000 + b"\xff\xf0"), wait(), send("jsmith\r\0"), wait()),
        at_prompt("long-line", "A line of several thousand bytes", bad, send("a" * 5000 + "\r\0"), wait(3000, 20000)),
        probe("iac-soup", "IAC codes with no negotiation", bad,
              wait(), send_hex(bytes([IAC, SE, IAC, 0, IAC, IAC, IAC, SB, IAC, SE, IAC])), wait()),
        probe("client-leaves-early", "Closes as soon as the server speaks", ["class:negotiation"], wait(1000, 15000)),
        at_prompt("five-failures", "Attempts until the server gives up", login,
                  *[s for i in range(5) for s in (send("jsmith\r\0"), wait(), send(f"w{i}\r\0"), wait(3000, 20000))]),
    ]
    return probes


def sets():
    return {
        "telnet": {
            "telnet.yaml": ("Telnet negotiation, login dialogue and hostile input",
                            {"transport": "tcp", "service": "telnet"}, telnet()),
        }
    }


def main(argv: list) -> int:
    import importlib.util

    check = "--check" in argv
    tools = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("gen_corpus", os.path.join(tools, "gen-corpus.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.SET_DOC["telnet"] = ("Telnet option negotiation, the login dialogue (user name, password, editing keys, "
                             "attempt limit) and hostile input, with the nmap -sV probes.")
    files = sets()["telnet"]
    try:
        nmap_file = gen.ensure_nmap_file()
        rev = gen.nmap_revision(nmap_file)
        files["nmap.yaml"] = (
            f"nmap {gen.NMAP_IMAGE.split('@')[0]} service probes, rarity <= {gen.NMAP_MAX_RARITY} (TCP)",
            {"transport": "tcp", "service": "telnet"}, gen.nmap_set(nmap_file), rev)
    except (OSError, SystemExit, Exception) as err:  # no Docker: keep what is there
        print(f"nmap probes not generated: {err}", file=sys.stderr)
    want = {name: gen.render("telnet", name, spec) for name, spec in files.items()}
    want["README.md"] = gen.readme("telnet", files) + "\n"
    ids = [p["id"] for spec in files.values() for p in spec[2]]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        print(f"duplicate probe ids {dup}", file=sys.stderr)
        return 2
    target = os.path.join(gen.CORPUS, "telnet")
    os.makedirs(target, exist_ok=True)
    changed = []
    for name, text in want.items():
        path = os.path.join(target, name)
        old = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                old = f.read()
        if old != text:
            changed.append(path)
            if not check:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
    print(f"telnet: {len(ids)} probes; {len(changed)} files " + ("would change" if check else "written"))
    return 1 if check and changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
