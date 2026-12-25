"""Probe sets for IMAP and POP3 (lab reference lab/refs/dovecot-*).

Each probe is one connection: the greeting is read first, then one send/recv pair per command.
`imap` and `pop3` are the clear-text ports (STARTTLS / STLS), `imaps` and `pop3s` the TLS ones.
Logins use the accounts of persona A and carry the tag `persona-a`. A failed login slows the
next ones from the same address on the reference, so restart it before timing-sensitive captures.

`sets()` has the form the other modules of this directory use. Until `lab/tools/gen-corpus.py`
lists this module, running this file writes lab/corpus/imap and lab/corpus/pop3 with that
script's own renderer:

    python3 lab/tools/corpus/sets_mailbox.py            # write
    python3 lab/tools/corpus/sets_mailbox.py --check    # fail if a file would change

`--scenarios FILE` instead writes the probes as conversations for the capture program of
crates/rsh-proto-mailbox (examples/capture_reference.rs), which the crate's replay test also
runs; FILE is committed there as tests/fixtures/captured-dovecot-*/corpus-scenarios.yaml.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from gen_lib import probe, rc, recv, ri, send, starttls  # noqa: E402

GREET = ri(1000, 10000)
STEP = ri(1000, 10000)
# A refused login is answered after several seconds.
SLOW = ri(2000, 20000)
USER, PASSWORD = "jsmith", "Northwind2026!"

SET_DOC = {
    "imap": "IMAP greeting, capabilities before and after TLS and login, authentication, the mailbox "
            "commands, literals, malformed input and limits.",
    "pop3": "POP3 greeting, CAPA, STLS, USER/PASS and SASL, the transaction commands, malformed input "
            "and limits.",
}


def chat(pid, desc, tags, *lines, r=None, end=None):
    """Greeting, then one send/recv pair per line, then `end` steps. The transport and the
    service are those of the file."""
    steps = [recv(GREET)]
    for line in lines:
        steps += [send(line), recv(r or STEP)]
    steps += end or []
    return probe(pid, desc, tags, *steps)


def b64(data: str) -> str:
    return base64.b64encode(data.encode()).decode()


# =====================================================================
# imap
# =====================================================================

def imap_prelogin():
    T = ["imap"]
    out = "a9 LOGOUT\r\n"
    P = [
        probe("greeting", "Greeting, then LOGOUT", T + ["baseline"], recv(GREET), send("a1 LOGOUT\r\n"),
              recv(rc(10000))),
        chat("capability", "CAPABILITY before TLS", T + ["baseline"], "a1 CAPABILITY\r\n", out),
        chat("noop", "NOOP before login", T, "a1 NOOP\r\n", out),
        chat("id-nil", "ID NIL before login", T + ["baseline"], "a1 ID NIL\r\n", out),
        chat("id-client", "ID with client fields", T, 'a1 ID ("name" "probe" "version" "1")\r\n', out),
        chat("login-plain", "LOGIN over clear text", T + ["persona-a"], f"a1 LOGIN {USER} {PASSWORD}\r\n", out),
        chat("authenticate-plain-clear", "AUTHENTICATE PLAIN over clear text", T,
             "a1 AUTHENTICATE PLAIN\r\n", "*\r\n", out),
        chat("starttls", "STARTTLS, then CAPABILITY", T + ["baseline"], "a1 STARTTLS\r\n",
             end=[starttls(), send("a2 CAPABILITY\r\n"), recv(STEP), send(out), recv(rc(10000))]),
        chat("starttls-pipelined", "Command pipelined after STARTTLS", T,
             "a1 STARTTLS\r\na2 NOOP\r\n"),
        chat("starttls-argument", "STARTTLS with an argument", T, "a1 STARTTLS now\r\n", out),
        chat("select-before-login", "SELECT before login", T + ["class:state-error"], "a1 SELECT INBOX\r\n", out),
        chat("unknown-command", "Unknown command", T + ["class:bad-command"], "a1 FOOBAR\r\n", out),
        chat("empty-line", "Empty line", T + ["class:bad-command"], "\r\n", out),
        chat("tag-only", "A tag and nothing else", T + ["class:bad-command"], "a1\r\n", out),
        chat("bad-tag", "A tag that is none", T + ["class:bad-command"], "* NOOP\r\n", out),
        chat("lowercase", "Lower-case command", T, "a1 capability\r\n", out),
        chat("bare-lf", "Command ended by LF alone", T, "a1 NOOP\n", out),
        chat("unterminated-quote", "LOGIN with an unterminated quoted string", T, 'a1 LOGIN "x\r\n', out),
        chat("literal-small", "LOGIN with a synchronising literal", T + ["persona-a"], "a1 LOGIN {6}\r\n",
             f"jsmith {PASSWORD}\r\n", out),
        chat("literal-huge", "Literal above the pre-login limit", T + ["class:limit"], "a1 LOGIN {100000}\r\n"),
        chat("three-bad-commands", "Bad commands up to the disconnect", T + ["class:limit"],
             "a1 X\r\n", "a2 X\r\n", "a3 X\r\n"),
        chat("long-line", "A 70000-character command", T + ["class:limit"],
             "a1 NOOP {{rand.alnum:4096}}{{rand.alnum:4096}}{{rand.alnum:4096}}\r\n"),
        probe("tls-on-clear-port", "A TLS ClientHello sent to the clear-text port", T + ["class:bad-command"],
              recv(GREET), ("send_hex", bytes.fromhex("1603010005010000010303")), recv(rc(10000))),
        probe("http-request", "An HTTP request", T + ["class:bad-command"], recv(GREET),
              send("GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"), recv(rc(10000))),
    ]
    return P


def imap_tls():
    T = ["imaps"]
    out = "z LOGOUT\r\n"
    login = f"a1 LOGIN {USER} {PASSWORD}\r\n"
    selected = [login, "a2 SELECT INBOX\r\n"]

    def after_login(pid, desc, tags, *lines):
        return chat(pid, desc, T + ["persona-a"] + tags, login, *lines, out)

    def in_inbox(pid, desc, tags, *lines):
        return chat(pid, desc, T + ["persona-a"] + tags, *selected, *lines, out)

    P = [
        chat("tls-greeting", "Greeting and CAPABILITY on the TLS port", T + ["baseline"],
             "a1 CAPABILITY\r\n", out),
        chat("auth-plain-wrong", "AUTHENTICATE PLAIN with a wrong password", T + ["class:auth-failure"],
             f"a1 AUTHENTICATE PLAIN {b64(chr(0) + 'nobody' + chr(0) + 'wrong')}\r\n", out, r=SLOW),
        chat("auth-login", "AUTHENTICATE LOGIN (not offered)", T, "a1 AUTHENTICATE LOGIN\r\n", out),
        chat("auth-cram-md5", "AUTHENTICATE CRAM-MD5 (not offered)", T, "a1 AUTHENTICATE CRAM-MD5\r\n", out),
        chat("login-wrong", "LOGIN with a wrong password", T + ["class:auth-failure"],
             "a1 LOGIN nobody wrong\r\n", out, r=SLOW),
        after_login("login", "LOGIN and the capabilities after it", ["baseline"], "a2 CAPABILITY\r\n"),
        after_login("namespace", "NAMESPACE", [], "a2 NAMESPACE\r\n"),
        after_login("id", "ID after login", [], "a2 ID NIL\r\n"),
        after_login("list-all", "LIST all folders", ["baseline"], 'a2 LIST "" "*"\r\n'),
        after_login("list-root", "LIST the delimiter", [], 'a2 LIST "" ""\r\n'),
        after_login("list-special-use", "LIST SPECIAL-USE", [], 'a2 LIST (SPECIAL-USE) "" "*"\r\n'),
        after_login("lsub", "LSUB", [], 'a2 LSUB "" "*"\r\n'),
        after_login("status", "STATUS of INBOX", ["baseline"],
                    "a2 STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)\r\n"),
        after_login("status-missing", "STATUS of a missing folder", [], "a2 STATUS NoSuch (MESSAGES)\r\n"),
        after_login("select", "SELECT INBOX", ["baseline"], "a2 SELECT INBOX\r\n"),
        after_login("examine", "EXAMINE INBOX", [], "a2 EXAMINE INBOX\r\n"),
        after_login("select-missing", "SELECT of a missing folder", [], "a2 SELECT NoSuch\r\n"),
        in_inbox("fetch-fast", "FETCH ALL", ["baseline"], "a3 FETCH 1:* ALL\r\n"),
        in_inbox("fetch-headers", "Header fields", [],
                 "a3 FETCH 1:3 (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])\r\n"),
        in_inbox("fetch-structure", "ENVELOPE and BODYSTRUCTURE", [], "a3 FETCH 3 (ENVELOPE BODYSTRUCTURE)\r\n"),
        in_inbox("fetch-partial", "A partial section", [], "a3 FETCH 2 (BODY.PEEK[1]<0.20>)\r\n"),
        in_inbox("fetch-preview", "PREVIEW", [], "a3 FETCH 1:* (PREVIEW)\r\n"),
        in_inbox("fetch-bad", "FETCH of an unknown item", ["class:bad-command"], "a3 FETCH 1 (NOPE)\r\n"),
        in_inbox("search", "SEARCH", [], "a3 SEARCH UNSEEN\r\n", "a4 UID SEARCH ALL\r\n"),
        in_inbox("sort-thread", "SORT and THREAD", [], "a3 SORT (REVERSE DATE) UTF-8 ALL\r\n",
                 "a4 THREAD REFERENCES UTF-8 ALL\r\n"),
        in_inbox("store", "STORE flags", ["writes"], "a3 STORE 1 +FLAGS (\\Flagged)\r\n",
                 "a4 STORE 1 -FLAGS.SILENT (\\Flagged)\r\n"),
        after_login("append", "APPEND with a synchronising literal", ["writes"], "a2 APPEND Drafts {20+}\r\n"
                    "Subject: x\r\n\r\nbody\r\n\r\n"),
        in_inbox("idle", "IDLE and DONE", [], "a3 IDLE\r\n", "DONE\r\n"),
        after_login("enable", "ENABLE CONDSTORE QRESYNC", [], "a2 ENABLE CONDSTORE QRESYNC\r\n"),
        after_login("compress", "COMPRESS with an unknown mechanism", [], "a2 COMPRESS GZIP\r\n"),
        after_login("getquota", "GETQUOTAROOT (not offered)", [], "a2 GETQUOTAROOT INBOX\r\n"),
        after_login("unknown-after-login", "Unknown command after login", ["class:bad-command"], "a2 FOOBAR\r\n"),
        after_login("select-no-args", "SELECT without a mailbox", ["class:bad-command"], "a2 SELECT\r\n"),
    ]
    return P


# =====================================================================
# pop3
# =====================================================================

def pop3_prelogin():
    T = ["pop3"]
    Q = "QUIT\r\n"
    return [
        probe("greeting", "Greeting, then QUIT", T + ["baseline"], recv(GREET), send(Q), recv(rc(10000))),
        chat("capa", "CAPA before TLS", T + ["baseline"], "CAPA\r\n", Q),
        chat("stls", "STLS, then CAPA", T + ["baseline"], "STLS\r\n",
             end=[starttls(), send("CAPA\r\n"), recv(STEP), send(Q), recv(rc(10000))]),
        chat("stls-pipelined", "Command pipelined after STLS", T, "STLS\r\nNOOP\r\n"),
        chat("user-clear", "USER over clear text", T + ["persona-a"], f"USER {USER}\r\n", Q),
        chat("auth-list", "AUTH without a mechanism", T, "AUTH\r\n", Q),
        chat("auth-plain-clear", "AUTH PLAIN over clear text", T, "AUTH PLAIN\r\n", "*\r\n", Q),
        chat("apop", "APOP", T, "APOP nobody 00000000000000000000000000000000\r\n", Q),
        chat("unknown-command", "Unknown command", T + ["class:bad-command"], "FOOBAR\r\n", Q),
        chat("empty-line", "Empty line", T + ["class:bad-command"], "\r\n", Q),
        chat("lowercase", "Lower-case command", T, "capa\r\n", Q),
        chat("stat-before-login", "STAT before login", T + ["class:state-error"], "STAT\r\n", Q),
        chat("three-bad-commands", "Bad commands up to the disconnect", T + ["class:limit"],
             "X\r\n", "X\r\n", "X\r\n"),
        chat("long-line", "A 12000-character command", T + ["class:limit"],
             "USER {{rand.alnum:4096}}{{rand.alnum:4096}}{{rand.alnum:4096}}\r\n"),
        probe("http-request", "An HTTP request", T + ["class:bad-command"], recv(GREET),
              send("GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"), recv(rc(10000))),
    ]


def pop3_tls():
    T = ["pop3s"]
    Q = "QUIT\r\n"
    login = [f"USER {USER}\r\n", f"PASS {PASSWORD}\r\n"]

    def after_login(pid, desc, tags, *lines):
        return chat(pid, desc, T + ["persona-a"] + tags, *login, *lines, Q)

    return [
        chat("tls-capa", "Greeting and CAPA on the TLS port", T + ["baseline"], "CAPA\r\n", Q),
        chat("wrong-password", "USER and a wrong PASS", T + ["class:auth-failure"], "USER nobody\r\n",
             "PASS wrong\r\n", Q, r=SLOW),
        chat("pass-without-user", "PASS without USER", T, "PASS x\r\n", Q),
        chat("auth-plain-wrong", "AUTH PLAIN with a wrong password", T + ["class:auth-failure"],
             f"AUTH PLAIN {b64(chr(0) + 'nobody' + chr(0) + 'wrong')}\r\n", Q, r=SLOW),
        chat("auth-bad-base64", "AUTH PLAIN with bad base64", T, "AUTH PLAIN !!!\r\n", Q, r=SLOW),
        chat("auth-login", "AUTH LOGIN (not offered)", T, "AUTH LOGIN\r\n", Q),
        after_login("stat", "STAT", ["baseline"], "STAT\r\n"),
        after_login("list", "LIST, all and one", ["baseline"], "LIST\r\n", "LIST 2\r\n"),
        after_login("uidl", "UIDL", [], "UIDL\r\n", "UIDL 1\r\n"),
        after_login("retr", "RETR", [], "RETR 1\r\n"),
        after_login("top", "TOP", [], "TOP 1 0\r\n", "TOP 3 2\r\n"),
        after_login("dele-rset", "DELE and RSET", ["writes"], "DELE 1\r\n", "STAT\r\n", "RSET\r\n"),
        after_login("noop", "NOOP", [], "NOOP\r\n"),
        after_login("bad-number", "A message number that is none", ["class:bad-command"], "RETR 0\r\n",
                    "RETR abc\r\n", "RETR 99\r\n"),
        after_login("unknown-after-login", "Unknown command after login", ["class:bad-command"], "FOOBAR\r\n"),
    ]


def sets():
    return {
        "imap": {
            "prelogin.yaml": ("IMAP before login on the clear-text port",
                              {"transport": "tcp", "service": "imap"}, imap_prelogin()),
            "tls.yaml": ("IMAP over TLS: authentication and the mailbox commands",
                         {"transport": "tls", "service": "imaps"}, imap_tls()),
        },
        "pop3": {
            "prelogin.yaml": ("POP3 before login on the clear-text port",
                              {"transport": "tcp", "service": "pop3"}, pop3_prelogin()),
            "tls.yaml": ("POP3 over TLS: authentication and the maildrop commands",
                         {"transport": "tls", "service": "pop3s"}, pop3_tls()),
        },
    }


def expand(text: str) -> str:
    """The bytes of a `send`, one character per byte, with fixed values for the placeholders."""
    text = text.replace("{{target.host}}", "mail.northwind-trading.example")
    text = re.sub(r"\{\{rand\.alnum:(\d+)\}\}", lambda m: "a" * int(m.group(1)), text)
    if "{{" in text or any(ord(c) > 0x7F for c in text):
        raise ValueError(f"not a plain conversation step: {text[:60]!r}")
    return text


def scenario(set_name: str, probe_: dict, service: str) -> dict:
    """A probe as one conversation: the greeting is implicit, each send is a step with the
    reply that follows it."""
    steps: list[dict] = []
    for kind, value in probe_["steps"]:
        if kind == "send":
            steps.append({"raw": expand(value)})
        elif kind == "send_hex":
            steps.append({"raw": expand(value.decode("latin-1"))})
        elif kind == "starttls":
            steps[-1]["starttls"] = True
        elif kind != "recv":
            raise ValueError(f"{probe_['id']}: step {kind} has no conversation form")
    return {"id": f"corpus-{set_name}-{probe_['id']}", "service": service, "steps": steps}


def write_scenarios(path: str) -> int:
    out = []
    for set_name, files in sorted(sets().items()):
        for name in sorted(files):
            _, defaults, probes = files[name][:3]
            out += [scenario(set_name, p, p.get("service", defaults["service"])) for p in probes]
    with open(path, "w", encoding="utf-8") as f:
        f.write("# GENERATED by lab/tools/corpus/sets_mailbox.py --scenarios; do not edit.\n")
        f.write("scenarios:\n")
        for sc in out:
            f.write("  - " + json.dumps(sc) + "\n")
    print(f"{len(out)} scenarios", file=sys.stderr)
    return 0


def main() -> int:
    if sys.argv[1:2] == ["--scenarios"] and len(sys.argv) == 3:
        return write_scenarios(sys.argv[2])
    check = "--check" in sys.argv[1:]
    path = os.path.join(os.path.dirname(HERE), "gen-corpus.py")
    spec = importlib.util.spec_from_file_location("gen_corpus", path)
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.SET_DOC.update(SET_DOC)
    changed = []
    for set_name, files in sorted(sets().items()):
        directory = os.path.join(gen.CORPUS, set_name)
        want = {name: gen.render(set_name, name, s) for name, s in files.items()}
        want["README.md"] = gen.readme(set_name, files) + "\n"
        ids = [p["id"] for s in files.values() for p in s[2]]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            print(f"{set_name}: duplicate probe ids {duplicates}", file=sys.stderr)
            return 2
        if not check:
            os.makedirs(directory, exist_ok=True)
        for name, text in want.items():
            target = os.path.join(directory, name)
            old = None
            if os.path.exists(target):
                with open(target, encoding="utf-8") as f:
                    old = f.read()
            if old != text:
                changed.append(target)
                if not check:
                    with open(target, "w", encoding="utf-8") as f:
                        f.write(text)
        print(f"{set_name:8s} {len(ids):4d} probes")
    if changed:
        print(("would change" if check else "wrote") + f" {len(changed)} files", file=sys.stderr)
        return 1 if check else 0
    print("up to date", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
