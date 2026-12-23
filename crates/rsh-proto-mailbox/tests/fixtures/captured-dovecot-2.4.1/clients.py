"""Real clients against a mailbox server: imaplib, poplib, curl and openssl s_client.

Usage: python3 -I clients.py HOST IMAP IMAPS POP3 POP3S

Prints one block per step. Run once against the reference (the output is clients.txt) and by
tests/real_clients.rs against the engine; both must print the same. What cannot be equal in two
runs (Dovecot's command times, dates of the run) is replaced here.
"""

import imaplib
import poplib
import re
import shutil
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
TODAY = re.compile(rb"\b23-Dec-2026 \d\d:\d\d:\d\d")
# Dovecot marks some mailboxes of a listing by file times; the decoy does not.
MARKS = re.compile(rb" \\(?:Un)?Marked\b")


def clean(value):
    if isinstance(value, bytes):
        value = TIMES.sub(b"(T secs)", value)
        value = TODAY.sub(b"23-Dec-2026 T", value)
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


def logged_in(reply):
    """Python 3.13 keeps the response code in the text of a tagged OK, older releases drop it.
    The code itself is shown by the capability step that follows."""
    typ, data = reply
    return [typ, [re.sub(rb"^\[CAPABILITY [^\]]*\] ", b"", d) for d in data]]


def imap_session():
    c = imaplib.IMAP4(HOST, IMAP, timeout=TIMEOUT)
    show("imap greeting", c.welcome)
    show("imap capabilities before TLS", list(c.capabilities))
    step("imap login without TLS", lambda: c.login(USER, PASSWORD))
    c.starttls(ssl_context=TLS)
    show("imap capabilities after STARTTLS", list(c.capabilities))
    step("imap wrong password", lambda: c.login(USER, "not-the-password"))
    step("imap login", lambda: logged_in(c.login(USER, PASSWORD)))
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
    step("imaps login", lambda: logged_in(c.login(USER, PASSWORD)))
    step("imaps append", lambda: c.append("Drafts", "(\\Draft)", None, b"Subject: x\r\n\r\ny\r\n"))
    step("imaps select", lambda: c.select("Drafts"))
    step("imaps fetch appended", lambda: c.fetch("2", "(RFC822.SIZE FLAGS)"))
    step("imaps logout", lambda: c.logout())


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
