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
