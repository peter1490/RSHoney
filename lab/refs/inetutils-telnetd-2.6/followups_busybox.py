# Follow-up conversations against BusyBox telnetd (variant busybox): input typed ahead of the
# shell, control characters in names, empty names, line editing of long lines, and the login
# time limit. Run with capture.py from inside the lab network, like scenarios_busybox.py; the
# recordings are tests/fixtures/captured-busybox-telnetd-1.37.0/followups.json of
# crates/rsh-proto-telnet.
FULL = policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5),
              sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"})


def go(*steps):
    return [negotiate(FULL, stop=b"login: ", max_ms=20000)] + list(steps)


def ask_pw(user=b"jsmith"):
    # The pause keeps a fast client from having its password echoed before echo is off.
    return [send(user + b"\r\x00"), until(b"Password: ", 15000), pause(200)]


def at_password(*steps):
    return go(*ask_pw(), *steps)


def pair(user, password, end=b"login: "):
    return ask_pw(user) + [send(password + b"\r\x00"), until(end, 20000)]


Q = idle
SCENARIOS = []


def add(name, steps):
    SCENARIOS.append({"id": name, "steps": steps})


# --- input typed ahead of the shell ---
for i in range(2):
    add("pwcmd-same-%d" % i,
        at_password(send(b"Northwind2026!\r\x00id\r\x00"), Q(900, 3000)))
    add("pwcmd-crlf-%d" % i, at_password(send(b"Northwind2026!\r\nid\r\n"), Q(900, 3000)))
    add("pwpart-%d" % i, at_password(send(b"Northwind2026!\r\x00i"), Q(900, 3000),
                                     send(b"d\r\x00"), Q(900, 3000)))
add("pwsep100", at_password(send(b"Northwind2026!\r\x00"), pause(100), send(b"id\r\x00"),
                            Q(900, 3000)))

# --- empty names ---
EMPTY = [s for _ in range(5) for s in (send(b"\r\x00"), Q(300, 900))]
add("empties-then-fail", go(*EMPTY, *pair(b"a", b"x"), *EMPTY, send(b"\r\x00"), Q(300, 900)))
add("empty-nine", go(*EMPTY, *EMPTY[:8], *pair(b"jsmith", b"x"), send(b"\r\x00"), Q(900, 2500)))

# --- long lines in the terminal's echo buffer ---
for name, data, key in (
    ("kill-1365", b"u" * 1365, b"\x15"), ("kill-1366", b"u" * 1366, b"\x15"),
    ("kill-long", b"u" * 3000, b"\x15"), ("werase-long", b"u" * 3000, b"\x17"),
    ("kill-ctrl-1000", b"\x01" * 1000, b"\x15"), ("kill-tabs", b"\t" * 400, b"\x15"),
):
    add(name, go(send(data), Q(700, 2500), send(key), Q(900, 2500), send(b"ab\r\x00"),
                 Q(700, 2000)))
add("werase-high", go(send(b"ab \xe9t\xe9\x17"), Q(900, 2500), send(b"cd\r\x00"), Q(900, 2500)))
add("werase-punct", go(send(b"foo.bar_baz-1\x17"), Q(900, 2500), send(b"x\r\x00"), Q(900, 2500)))

# --- IAC, NUL and control characters ---
add("n-iac-alone-nul", go(send(b"ab\xff"), pause(300), send(b"\x00"), pause(300), send(b"cd"),
                          Q(700, 2000), send(b"\r\x00"), Q(700, 2000)))
add("name-ctrl-lead", go(*ask_pw(b"\x01jsmith"), send(b"Northwind2026!\r\x00"), Q(3500, 6000)))
add("name-ctrl-only", go(send(b"\x01\r\x00"), Q(900, 3000), send(b"x\r\x00"), Q(3500, 8000)))
add("name-esc", go(send(b"\x1b[A\r\x00"), Q(900, 2500), send(b"x\r\x00"), Q(3500, 8000)))

# --- the login time limit ---
add("tmo-delay", go(pause(58500), send(b"jsmith\r\x00"), until(b"Password: ", 4000),
                    pause(200), send(b"wrong\r\x00"), eof(9000)))
add("tmo-stopped-pw", go(*ask_pw(), send(b"\x13"), eof(80000)))
add("tmo-stopped-fail", go(*ask_pw(), send(b"wrong\r\x00"), pause(200), send(b"\x13"),
                           eof(80000)))
add("tmo-name-held", go(send(b"\x13"), send(b"jsmith\r\x00"), eof(80000)))


# --- a signal key behind complete lines in one segment ---
def flushed(name, *steps):
    add(name, go(*steps, Q(900, 2500), send(b"x\r\x00"), Q(900, 3000)))


flushed("sig-name-susp", send(b"root\r\n\x1a"))
flushed("sig-name-intr", send(b"root\r\n\x03"))
flushed("sig-name-quit", send(b"root\r\n\x1c"))
# The same two once more: whether the echo of the flushed line is written varies.
flushed("sig-name-susp-2", send(b"root\r\n\x1a"))
flushed("sig-name-intr-2", send(b"root\r\n\x03"))
add("sig-pw-intr", at_password(send(b"Northwind2026!\r\n\x03"), Q(3500, 6000),
                               send(b"x\r\x00"), Q(900, 3000)))
add("sig-pw-susp", at_password(send(b"Northwind2026!\r\n\x1a"), Q(900, 2500),
                               send(b"x\r\x00"), Q(3500, 6000)))
add("sig-pw-text-susp", at_password(send(b"Northwind2026!\r\nls\x1a"), Q(900, 2500),
                                    send(b"x\r\x00"), Q(3500, 6000)))

# --- text behind a signal key during the failure delay ---
for name, data in (("delay-intr-text", b"ab\x03cd"), ("delay-quit-text", b"ab\x1ccd"),
                   ("delay-intr-lines", b"ab\x03cd\rsecret\rmore")):
    add(name, at_password(send(b"wrong\r\x00"), pause(500), send(data), eof(9000)))

# --- text behind a wrong password in the same segment ---
add("typed-silent", at_password(send(b"wrong\r\nabc"), pause(300), send(b"def"), pause(200),
                                send(b"\x7f" * 5), pause(200), send(b"\x12"), Q(3300, 6000)))
add("typed-silent2", at_password(send(b"wrong\r\nab"), pause(300), send(b"\x7f\x7f\x7f"),
                                 pause(200), send(b"\x12"), Q(3300, 6000)))

# --- several AYT in one segment ---
AYT = b"\xff\xf6"
NOP = b"\xff\xf1"
for n in (1, 2, 3, 4, 5, 6, 8, 12):
    add("ayt-%d" % n, go(send(AYT * n), Q(700, 2000)))
for name, data in (("ayt-nop-ayt", AYT + NOP + AYT), ("nop-ayt-ayt", NOP + AYT + AYT),
                   ("ayt-ayt-nop-ayt", AYT + AYT + NOP + AYT), ("ayt-x-ayt", AYT + b"x" + AYT),
                   ("ayt-ff-ayt", AYT + b"\xff\xff" + AYT),
                   ("ayt-will-ayt", AYT + b"\xff\xfb\x22" + AYT),
                   ("ayt-naws-ayt", AYT + b"\xff\xfa\x1f\x00\x50\x00\x18" + AYT + AYT)):
    add(name, go(send(data), Q(700, 2000), send(b"\r\x00"), Q(700, 2000)))
add("ayt-split", go(send(AYT), pause(200), send(AYT), Q(700, 2000)))
add("ayt-run-twice", go(send(AYT * 3), pause(200), send(AYT * 3), Q(700, 2000)))

# --- a signal key at the name prompt with text behind it in the same segment ---
for name, data in (("name-intr-text", b"ab\x03cd"), ("name-quit-lines", b"ab\x1ccd\rmore")):
    add(name, go(send(data), eof(6000)))
