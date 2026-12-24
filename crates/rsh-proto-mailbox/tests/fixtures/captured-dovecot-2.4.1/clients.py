"""Real clients against a mailbox server: imaplib, poplib, raw TLS sockets, curl and openssl.

Usage: python3 -I clients.py HOST IMAP IMAPS POP3 POP3S

Prints one block per step. Run once against the reference (the output is clients.txt) and by
tests/real_clients.rs against the engine; both must print the same.

The reference answers LOGIN differently to a client which asked for CAPABILITY before
authenticating (an untagged CAPABILITY, then `OK Logged in`) and to one which did not (the
list inside the tagged OK). imaplib before Python 3.13 asks when it connects and 3.13 does
not, so the imaplib sessions ask explicitly, which every version then does, and the clients
which do not ask are spoken over plain sockets.

Three things are replaced in what is printed, and nothing else: Dovecot's command times
(`(0.001 + 0.000 secs)`), its \\Marked and \\UnMarked mailbox attributes, which depend on file
times and which the decoy does not send, and the b'...' which imaplib before 3.13 puts around
a server text inside an error.
"""

import base64
import imaplib
import poplib
import re
import shutil
import socket
import ssl
import subprocess
import sys

HOST = sys.argv[1]
IMAP, IMAPS, POP3, POP3S = (int(x) for x in sys.argv[2:6])
USER, PASSWORD = "jsmith", "Northwind2026!"
TIMEOUT = 60

TLS = ssl.create_default_context()
TLS.check_hostname = False
TLS.verify_mode = ssl.CERT_NONE

TIMES = re.compile(rb"\(\d+\.\d{3} \+ \d+\.\d{3}(?: \+ \d+\.\d{3})? secs\)")
# Dovecot marks some mailboxes of a listing by file times; the decoy does not.
MARKS = re.compile(rb" \\(?:Un)?Marked\b")


def clean(value):
    if isinstance(value, bytes):
        value = TIMES.sub(b"(T secs)", value)
        value = MARKS.sub(b"", value)
        return value
    if isinstance(value, str):
        return clean(value.encode("latin-1", "replace")).decode("latin-1")
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    return value


def show(name, value):
    print(f"== {name}")
    print(repr(clean(value)))
    sys.stdout.flush()


def step(name, call):
    try:
        show(name, call())
    except (imaplib.IMAP4.error, poplib.error_proto) as e:
        # Before Python 3.13 imaplib puts the server text into the message as b'...'.
        show(name, ["error", re.sub(r"^b(['\"])(.*)\1$", r"\2", str(e))])


def imap_session():
    c = imaplib.IMAP4(HOST, IMAP, timeout=TIMEOUT)
    show("imap greeting", c.welcome)
    show("imap capabilities before TLS", list(c.capabilities))
    step("imap capability before TLS", lambda: c.capability())
    step("imap login without TLS", lambda: c.login(USER, PASSWORD))
    c.starttls(ssl_context=TLS)
    show("imap capabilities after STARTTLS", list(c.capabilities))
    step("imap wrong password", lambda: c.login(USER, "not-the-password"))
    step("imap login", lambda: c.login(USER, PASSWORD))
    # Asked for again: whether imaplib refreshes its own list after LOGIN depends on its version.
    step("imap capabilities after login", lambda: c.capability())
    step("list", lambda: c.list())
    step("list subfolders", lambda: c.list('""', "Archive.*"))
    step("lsub", lambda: c.lsub())
    step("namespace", lambda: c.namespace())
    step("status", lambda: c.status("INBOX", "(MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)"))
    step("select", lambda: c.select("INBOX"))
    step("flags", lambda: c.fetch("1:*", "(UID FLAGS RFC822.SIZE INTERNALDATE)"))
    step("headers", lambda: c.fetch("1:3", "(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM DATE)])"))
    step("envelope", lambda: c.fetch("3", "(ENVELOPE)"))
    step("bodystructure", lambda: c.fetch("4", "(BODYSTRUCTURE)"))
    step("partial", lambda: c.fetch("2", "(BODY.PEEK[TEXT]<0.40>)"))
    step("uid search all", lambda: c.uid("search", None, "ALL"))
    step("search unseen", lambda: c.search(None, "UNSEEN"))
    step("search text", lambda: c.search(None, "SUBJECT", "invoice"))
    step("sort", lambda: c.sort("(REVERSE DATE)", "UTF-8", "ALL"))
    step("thread", lambda: c.thread("REFERENCES", "UTF-8", "ALL"))
    step("full message", lambda: c.fetch("1", "(RFC822)"))
    step("store", lambda: c.store("1", "+FLAGS", "(\\Flagged)"))
    step("copy", lambda: c.copy("1", "Archive"))
    step("copy to nothing", lambda: c.copy("1", "NoSuchFolder"))
    step("delete flag", lambda: c.store("2", "+FLAGS", "(\\Deleted)"))
    step("expunge", lambda: c.expunge())
    step("examine", lambda: c.select("Sent", readonly=True))
    step("store read-only", lambda: c.store("1", "+FLAGS", "(\\Seen)"))
    step("select missing", lambda: c.select("Nope"))
    step("close", lambda: c.close())
    step("logout", lambda: c.logout())


def imaps_session():
    c = imaplib.IMAP4_SSL(HOST, IMAPS, ssl_context=TLS, timeout=TIMEOUT)
    show("imaps greeting", c.welcome)
    step("imaps capability before login", lambda: c.capability())
    step("imaps login", lambda: c.login(USER, PASSWORD))
    step("imaps append", lambda: c.append("Drafts", "(\\Draft)", None, b"Subject: x\r\n\r\ny\r\n"))
    step("imaps select", lambda: c.select("Drafts"))
    step("imaps fetch appended", lambda: c.fetch("2", "(RFC822.SIZE FLAGS)"))
    step("imaps logout", lambda: c.logout())


class Raw:
    """A client which sends exactly the lines it is given."""

    def __init__(self, port, implicit_tls):
        self.sock = socket.create_connection((HOST, port), timeout=TIMEOUT)
        if implicit_tls:
            self.sock = TLS.wrap_socket(self.sock)
        self.file = self.sock.makefile("rb")

    def line(self):
        return self.file.readline(1 << 16)

    def command(self, tag, text):
        """Every line up to the tagged one."""
        self.sock.sendall(tag + b" " + text + b"\r\n")
        lines = [self.line()]
        while lines[-1] and not lines[-1].startswith(tag + b" "):
            lines.append(self.line())
        return lines

    def starttls(self):
        self.file.close()
        self.sock = TLS.wrap_socket(self.sock)
        self.file = self.sock.makefile("rb")

    def close(self):
        self.file.close()
        self.sock.close()


def raw_sessions():
    """Clients which do not ask for CAPABILITY before authenticating."""
    login = f"LOGIN {USER} {PASSWORD}".encode()
    plain = base64.b64encode(f"\0{USER}\0{PASSWORD}".encode())
    c = Raw(IMAPS, True)
    show("raw imaps greeting", c.line())
    show("raw imaps login without CAPABILITY", c.command(b"a1", login))
    show("raw imaps logout", c.command(b"a2", b"LOGOUT"))
    c.close()
    c = Raw(IMAPS, True)
    c.line()
    show("raw imaps authenticate without CAPABILITY", c.command(b"a1", b"AUTHENTICATE PLAIN " + plain))
    c.close()
    c = Raw(IMAPS, True)
    c.line()
    show("raw imaps capability", c.command(b"c1", b"CAPABILITY"))
    show("raw imaps authenticate after CAPABILITY", c.command(b"a1", b"AUTHENTICATE PLAIN " + plain))
    c.close()
    c = Raw(IMAP, False)
    c.line()
    show("raw imap starttls", c.command(b"t", b"STARTTLS"))
    c.starttls()
    show("raw imap login after STARTTLS without CAPABILITY", c.command(b"a1", login))
    c.close()


def pop_call(name, call):
    step(name, lambda: call())


def pop3_session():
    c = poplib.POP3(HOST, POP3, timeout=TIMEOUT)
    show("pop3 greeting", c.getwelcome())
    step("pop3 capa before TLS", lambda: sorted(c.capa().items()))
    step("pop3 user without TLS", lambda: c.user(USER))
    step("pop3 stls", lambda: c.stls(TLS))
    step("pop3 capa after STLS", lambda: sorted(c.capa().items()))
    step("pop3 wrong password", lambda: [c.user(USER), c.pass_("not-the-password")])
    step("pop3 user", lambda: c.user(USER))
    step("pop3 pass", lambda: c.pass_(PASSWORD))
    step("pop3 stat", lambda: c.stat())
    step("pop3 list", lambda: c.list())
    step("pop3 list one", lambda: c.list(2))
    step("pop3 uidl", lambda: c.uidl())
    step("pop3 retr", lambda: c.retr(1))
    step("pop3 top", lambda: c.top(3, 2))
    step("pop3 bad number", lambda: c.retr(99))
    step("pop3 dele", lambda: c.dele(1))
    step("pop3 rset", lambda: c.rset())
    step("pop3 noop", lambda: c.noop())
    step("pop3 quit", lambda: c.quit())


def pop3s_session():
    c = poplib.POP3_SSL(HOST, POP3S, context=TLS, timeout=TIMEOUT)
    show("pop3s greeting", c.getwelcome())
    step("pop3s user", lambda: c.user(USER))
    step("pop3s pass", lambda: c.pass_(PASSWORD))
    step("pop3s stat", lambda: c.stat())
    step("pop3s quit", lambda: c.quit())


def curl(name, *args):
    # -s -S: no progress meter; the exit code and what the server sent are compared.
    r = subprocess.run(
        ["curl", "-s", "-k", "--max-time", str(TIMEOUT), *args],
        capture_output=True,
        check=False,
    )
    show("curl " + name, [r.returncode, r.stdout])


def curl_steps():
    auth = f"{USER}:{PASSWORD}"
    curl("imaps list", f"imaps://{HOST}:{IMAPS}/", "-u", auth)
    curl("imaps fetch", f"imaps://{HOST}:{IMAPS}/INBOX;UID=3", "-u", auth)
    curl(
        "imaps status",
        f"imaps://{HOST}:{IMAPS}/",
        "-u",
        auth,
        "--request",
        "STATUS Archive (MESSAGES UNSEEN)",
    )
    curl("imap starttls list", f"imap://{HOST}:{IMAP}/", "--ssl-reqd", "-u", auth)
    curl("imap without TLS", f"imap://{HOST}:{IMAP}/", "-u", auth)
    curl("imaps wrong password", f"imaps://{HOST}:{IMAPS}/", "-u", f"{USER}:wrong")
    curl("pop3s list", f"pop3s://{HOST}:{POP3S}/", "-u", auth)
    curl("pop3s retr", f"pop3s://{HOST}:{POP3S}/2", "-u", auth)
    curl("pop3 stls list", f"pop3://{HOST}:{POP3}/", "--ssl-reqd", "-u", auth)
    curl("pop3s wrong password", f"pop3s://{HOST}:{POP3S}/", "-u", f"{USER}:wrong")


def s_client(name, protocol, port, send):
    r = subprocess.run(
        [
            "openssl",
            "s_client",
            "-connect",
            f"{HOST}:{port}",
            "-starttls",
            protocol,
            "-quiet",
            "-ign_eof",
        ],
        input=send,
        capture_output=True,
        timeout=TIMEOUT,
        check=False,
    )
    show("s_client " + name, [r.returncode, r.stdout])


def openssl_steps():
    s_client("imap", "imap", IMAP, b"a1 CAPABILITY\r\na2 LOGOUT\r\n")
    s_client("pop3", "pop3", POP3, b"CAPA\r\nQUIT\r\n")


def main():
    imap_session()
    imaps_session()
    raw_sessions()
    pop3_session()
    pop3s_session()
    if shutil.which("curl"):
        curl_steps()
    else:
        print("SKIPPED curl: not installed")
    if shutil.which("openssl"):
        openssl_steps()
    else:
        print("SKIPPED openssl: not installed")


main()
