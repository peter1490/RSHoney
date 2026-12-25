# Follow-up conversations against GNU inetutils telnetd (variant a): login start against the
# client's speed, refused options, input held or typed ahead, echo, line editing of long lines,
# LINEMODE, and the login time limit. Run with capture.py from inside the lab network, like
# scenarios_inetutils.py; the recordings are tests/fixtures/captured-*/followups.json of
# crates/rsh-proto-telnet.


def agree(do=(1, 3, 5), will=(24, 31, 32, 35, 39), **more):
    return policy(will=will, do=do,
                  sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"},
                  **more)


FULL = agree()
NOECHO = agree(do=(3, 5))
LM = agree(will=(24, 31, 32, 34, 35, 39))
NONAWS = agree(will=(24, 32, 35, 39), mute=(31,))


def iac(*codes):
    out = b""
    for code in codes:
        out += bytes([255]) + bytes(code if isinstance(code, tuple) else (code,))
    return out


def sb(option, payload):
    return bytes([255, 250, option]) + payload + bytes([255, 240])


def go(*steps, p=FULL):
    return [negotiate(p, stop=b"login: ")] + list(steps)


def ask_pw(user=b"jsmith"):
    return [send(user + b"\r\x00"), until(b"Password: ", 8000)]


def at_password(*steps):
    return go(*ask_pw(), *steps)


def pair(user, password, end=b"login: "):
    return ask_pw(user) + [send(password + b"\r\x00"), until(end, 20000)]


Q = idle
SCENARIOS = []


def add(name, steps):
    SCENARIOS.append({"id": name, "steps": steps})


# --- the client answers each round of the opening g ms after it could have ---
ROUND1 = iac((254, 37), (254, 38), (251, 24), (251, 32), (251, 35), (251, 39), (252, 36))
SUBS = (sb(32, b"\x0038400,38400") + sb(35, b"\x00h:0") + sb(39, b"\x00")
        + sb(24, b"\x00xterm"))
ROUND2 = iac((253, 3), (252, 1), (252, 34), (251, 31), (253, 5), (252, 33))
ROUND3 = iac((253, 1), (252, 6), (252, 0))
REFUSE1 = iac((252, 38), (254, 38), (254, 37), (252, 24), (252, 32), (252, 35), (252, 39),
              (252, 36))
REFUSE2 = iac((252, 31), (252, 1), (253, 1), (253, 3), (254, 5), (252, 34), (252, 33))
for g in (0, 20, 40, 150, 300):
    add("rtt%d" % g, [until(b"\xff\xfd\x24", 2000), pause(g), send(ROUND1),
                      until(b"\x18\x01\xff\xf0", 2000), pause(g), send(SUBS),
                      until(b"\xff\xfd\x21", 2000), pause(g), send(ROUND2),
                      until(b"\xff\xfd\x00", 2000), pause(g), send(ROUND3),
                      until(b"login: ", 3000), Q(300, 900)])
    add("blind%d" % g, [until(b"\xff\xfd\x24", 2000), pause(g),
                        send(REFUSE1 + b"jsmith\r\nNorthwind2026!\r\n"),
                        until(b"\xff\xfd\x21", 2000), pause(g), send(REFUSE2), Q(1500, 4000)])
    add("blindname%d" % g, [send(b"jsmith\r\n"), until(b"\xff\xfd\x24", 2000), pause(g),
                            send(REFUSE1), until(b"\xff\xfd\x21", 2000), pause(g),
                            send(REFUSE2), Q(1500, 4000)])

# --- window size refused, ECHO answered or not ---
for name, codes in (
    ("noecho-refuse", ((254, 3), (252, 34), (252, 31), (254, 5), (252, 33))),
    ("noecho-naws-only", ((252, 31),)),
    ("noecho-will-naws", ((254, 3), (252, 34), (251, 31), (254, 5), (252, 33))),
    ("noecho-will-naws-only", ((251, 31),)),
    ("noecho-do-sga", ((253, 3), (252, 34), (252, 31), (254, 5), (252, 33))),
    ("noecho-do-status", ((254, 3), (252, 34), (252, 31), (253, 5), (252, 33))),
    ("noecho-not-naws", ((254, 3), (252, 34), (254, 5), (252, 33))),
    ("echo-not-naws", ((254, 3), (252, 1), (252, 34), (254, 5), (252, 33))),
    ("naws-then-nothing-sga", ((252, 31), (253, 3))),
):
    add(name, [until(b"\xff\xfd\x24", 2000), send(REFUSE1), until(b"\xff\xfd\x21", 2000),
               send(iac(*codes)), Q(1500, 4000)])

# --- options answered after the login prompt ---
REFUSE_NAWS = iac((254, 3), (252, 34), (252, 31), (254, 5), (252, 33))


def late(name, *tail):
    add(name, [until(b"\xff\xfd\x24", 2000), send(REFUSE1), until(b"\xff\xfd\x21", 2000),
               send(REFUSE_NAWS), until(b"login: ", 4000), Q(500, 1500), *tail])


late("late-wont-echo", send(iac((252, 1))), Q(700, 2000), send(iac((252, 1))), Q(700, 2000),
     send(b"jsmith\r\x00"), Q(900, 2500))
late("late-will-echo", send(iac((251, 1))), Q(700, 2000), send(iac((251, 1))), Q(700, 2000),
     send(b"jsmith\r\x00"), Q(900, 2500))
late("late-status", send(iac((253, 5)) + sb(5, b"\x01")), Q(900, 2500))
late("late-will-naws", send(iac((251, 31)) + sb(31, b"\x00\x84\x00+")), Q(900, 2500),
     send(iac((252, 1))), Q(700, 2000))

# --- input in the same segment as the accepted password ---
for i in range(2):
    add("pwcmd-same-%d" % i,
        at_password(send(b"Northwind2026!\r\x00id\r\x00"), Q(900, 3000)))
    add("pwcmd-crlf-%d" % i, at_password(send(b"Northwind2026!\r\nid\r\n"), Q(900, 3000)))
add("pwmany", at_password(send(b"Northwind2026!\r\nenable\r\nshell\r\nsh\r\n"), Q(900, 3000)))

# --- echo refused ---
add("noecho-delay", go(send(b"root\r\x00"), until(b"Password: "), send(b"x\r\x00"), pause(300),
                       send(b"abc\r\x00"), until(b"login: ", 9000), send(b"de\r\x00"),
                       Q(900, 2500), p=NOECHO))
add("dontecho-delay", go(send(iac((254, 1))), Q(400, 1000), send(b"root\r\x00"),
                         until(b"Password: "), send(b"x\r\x00"), pause(300), send(b"abc\r\x00"),
                         until(b"login: ", 9000), send(b"de\r\x00"), Q(900, 2500)))
add("dont-echo-name", go(send(iac((254, 1))), Q(400, 1000), send(b"root\r\x00"),
                         until(b"Password: "), send(b"x\r\x00"), until(b"login: ", 9000),
                         send(b"abc"), Q(500, 1500), send(b"\r\x00"), Q(900, 2500)))
add("intr-echo-in", go(send(b"abc\x03def\r\x00"), Q(900, 2500), send(b"x\r\x00"), Q(900, 3000)))

# --- long lines in the terminal's echo buffer ---
for name, data, key in (
    ("kill-1300", b"u" * 1300, b"\x15"), ("kill-1365", b"u" * 1365, b"\x15"),
    ("kill-1366", b"u" * 1366, b"\x15"), ("kill-1400", b"u" * 1400, b"\x15"),
    ("kill-long", b"u" * 3000, b"\x15"), ("werase-long", b"u" * 3000, b"\x17"),
    ("werase-2000", b"u" * 2000, b"\x17"), ("kill-ctrl-700", b"\x01" * 700, b"\x15"),
    ("kill-ctrl-1000", b"\x01" * 1000, b"\x15"), ("kill-tabs", b"\t" * 400, b"\x15"),
    ("kill-mixed", b"a b\x01" * 400, b"\x15"),
):
    add(name, go(send(data), Q(700, 2500), send(key), Q(900, 2500), send(b"ab\r\x00"),
                 Q(700, 2000)))
add("werase-high", go(send(b"ab \xe9t\xe9\x17"), Q(900, 2500), send(b"cd\r\x00"), Q(900, 2500)))
add("werase-high2", go(send(b"ab \xc3\xa9\x80\xff\xff\x17"), Q(900, 2500), send(b"cd\r\x00"),
                       Q(900, 2500)))
add("werase-punct", go(send(b"foo.bar_baz-1\x17"), Q(900, 2500), send(b"x\r\x00"), Q(900, 2500)))

# --- text handed to the login program by ^D ---
for name, tail in (("eof-hold-erase2", b"\x7f\x7fcd\r\x00"), ("eof-hold-kill", b"cd\x15ef\r\x00"),
                   ("eof-hold-werase", b"cd\x17ef\r\x00"),
                   ("eof-hold-reprint", b"cd\x12ef\r\x00")):
    add(name, go(send(b"ab\x04"), Q(400, 1000), send(tail), Q(900, 2500), send(b"x\r\x00"),
                 until(b"login: ", 9000)))
add("eof-text-ahead", go(send(b"ab\x04cd\r\x00"), Q(1500, 5000), send(b"x\r\x00"), Q(900, 3000)))
add("eof-text-ahead2", go(send(b"ab\x04cd"), Q(1500, 5000), send(b"ef\r\x00"), Q(900, 3000)))

# --- signals and rejected names ---
add("intr-and-text2", go(send(b"abc\x03def\r\x00"), Q(900, 2500), send(b"x\r\x00"),
                         Q(900, 3000)))
add("susp-and-text", go(send(b"abc\x1adef\r\x00"), Q(900, 2500), send(b"x\r\x00"),
                        Q(900, 3000)))
add("flood-dash", go(send(b"-a\r\x00-b\r\x00-c\r\x00"), Q(1500, 5000)))
add("flood-dash-ahead", go(send(b"-a\r\x00xy"), Q(1500, 5000), send(b"z\r\x00"), Q(900, 2500)))

# --- a stopped terminal during the failure delay ---
add("d-stop-enter-later", go(*ask_pw(), send(b"wrong\r\x00"), pause(300), send(b"\x13"),
                             pause(3500), send(b"abc\r\x00"), pause(400), send(b"\x11"),
                             Q(900, 3000), send(b"y\r\x00"), Q(700, 2500)))
add("s-stop-dash5", go(send(b"\x13"),
                       *[x for c in b"abcde"
                         for x in (send(b"-" + bytes([c]) + b"\r\x00"), pause(200))],
                       Q(700, 2000), send(b"\x11"), Q(900, 3000), send(b"q\r\x00"),
                       Q(900, 3000)))
add("d-stop-two-lines", go(*ask_pw(), send(b"wrong\r\x00"), pause(300), send(b"\x13"),
                           pause(3500), send(b"abc\r\x00def\r\x00"), pause(400), send(b"gh"),
                           pause(400), send(b"\x11"), Q(900, 3000), send(b"y\r\x00"),
                           Q(700, 2500)))

# --- IAC, NUL and control characters ---
add("n-iac-nul", go(send(b"ab\xff\x00"), pause(300), send(b"cd"), Q(700, 2000),
                    send(b"\r\x00"), Q(700, 2000)))
add("n-iac-alone-nul", go(send(b"ab\xff"), pause(300), send(b"\x00"), pause(300), send(b"cd"),
                          Q(700, 2000), send(b"\r\x00"), Q(700, 2000)))
add("n-iac-end", go(send(b"ab\xff\xff\xff"), pause(300), send(b"\xf1cd"), Q(700, 2000),
                    send(b"\r\x00"), Q(700, 2000)))
add("name-ctrl-lead", go(*ask_pw(b"\x01jsmith"), send(b"Northwind2026!\r\x00"), Q(3500, 6000)))
add("name-ctrl-only", go(send(b"\x01\r\x00"), Q(900, 3000), send(b"x\r\x00"), Q(3500, 8000)))
add("name-ctrl-space", go(send(b" \x01 jsmith\r\x00"), Q(900, 3000), send(b"x\r\x00"),
                          Q(3500, 8000)))
add("name-esc", go(send(b"\x1b[A\r\x00"), Q(900, 2500), send(b"x\r\x00"), Q(3500, 8000)))
add("name-tab-mid", go(*ask_pw(b"jsmith\tx"), send(b"Northwind2026!\r\x00"), Q(3500, 6000),
                       close()))


# --- LINEMODE after the server has said DONT and the client has not answered ---
def lm(name, *payloads):
    steps = []
    for payload in payloads:
        steps += [send(sb(34, payload)), Q(600, 1500)]
    add(name, go(*steps, p=LM))


add("lm-early", go(send(sb(34, b"\x03\x03\x62\x03\x05\x00\x00\x09\x42\x1a")), Q(600, 1500),
                   send(b"ab\r\x00"), Q(900, 2500), p=LM))
lm("lm-slc0-var", b"\x03\x00\x02\x00", b"\x03\x00\x03\x00", b"\x03\x00\x00\x00",
   b"\x03\x00\x01\x00")
lm("lm-slc0-default", b"\x03\x00\x03\x00", b"\x03\x00\x02\x00")
lm("lm-func-high", b"\x03\x1f\x02\x05", b"\x03\x13\x82\x05\x12\x02\x0f\x1e\x00\x00")
lm("lm-mode", b"\x01\x07", b"\x01\x01", b"\x01\x03", b"\x01\x02", b"\x01\x10")
lm("lm-mode-same", b"\x01\x03", b"\x01\x13", b"\x01\x1f")
lm("lm-fwdmask", b"\x02\x01", b"\x04\x00")
lm("lm-many", b"\x03" + b"\x1f\x02\x05" * 40)
lm("lm-two-defaults", b"\x03" + b"\x00\x03\x00" * 3)
lm("lm-ff", b"\x03\x03\x62\xff\xff\x1f\x02\xff\xff", b"\x03\x03\x62", b"\x01\xff\xff",
   b"\x01\x20")
# The same value again, the server's own (a default) and one the client had set.
lm("lm-same-default", b"\x03\x00\x03\x00", b"\x03\x03\x62\x03", b"\x03\x03\x62\x05",
   b"\x03\x03\x62\x05", b"\x03\x03\x62\x03")
lm("lm-same-set", b"\x03\x03\x62\x03\x05\x02\x14", b"\x03\x03\x62\x03\x05\x02\x14",
   b"\x03\x03\x02\x03", b"\x03\x05\x00\x00", b"\x03\x05\x00\x00")
# Requests for a function's default, and the whole list after the client has set values.
lm("lm-level-default",
   b"\x03\x03\x03\x00\x05\x03\x07\x0a\x03\x00\x01\x03\x00\x0f\x43\x00",
   b"\x03\x03\x03\x00", b"\x03\x03\x62\x03")
lm("lm-variable-after-set", b"\x03\x03\x62\x05\x0a\x02\x08", b"\x03\x00\x02\x00")
lm("lm-variable-after-default", b"\x03\x00\x03\x00", b"\x03\x03\x62\x05\x04\x00\x00",
   b"\x03\x00\x02\x00", b"\x03\x00\x03\x00", b"\x03\x00\x02\x00")


# --- the login time limit ---
def bad():
    return [*ask_pw(), send(b"wrong\r\x00"), until(b"login: ", 9000)]


add("tmo-delay", go(pause(58500), send(b"jsmith\r\x00"), until(b"Password: ", 4000),
                    send(b"wrong\r\x00"), eof(9000)))
add("tmo-stopped-pw", go(*ask_pw(), send(b"\x13"), eof(80000)))
add("tmo-stopped-fail", go(*ask_pw(), send(b"wrong\r\x00"), pause(200), send(b"\x13"),
                           eof(80000)))
add("tmo-stopped-long-start", go(*ask_pw(), send(b"\x13"), pause(65000), send(b"\x11"),
                                 eof(60000)))
add("tmo-naws-late", [negotiate(NONAWS, quiet_ms=600, max_ms=3000), pause(8000),
                      send(iac((251, 31)) + sb(31, b"\x00\x50\x00\x18")),
                      until(b"login: ", 8000), eof(75000)])
add("tmo-naws-never", [negotiate(NONAWS, quiet_ms=600, max_ms=3000), eof(75000)])


# --- a signal key behind complete lines in one segment: the terminal flushes what the login
# program has not read yet ---
def flushed(name, *steps):
    add(name, go(*steps, Q(900, 2500), send(b"x\r\x00"), Q(900, 3000)))


flushed("sig-name-susp", send(b"root\r\n\x1a"))
flushed("sig-name-intr", send(b"root\r\n\x03"))
flushed("sig-name-ip", send(b"root\r\n" + iac(244)))
flushed("sig-name-susp-text", send(b"root\r\n\x1aadmin\r\n"))
flushed("sig-two-lines", send(b"root\r\nNorthwind2026!\r\n\x03"))
# A literal-next before the key: it is data, and nothing is flushed.
flushed("sig-literal", send(b"root\r\n\x16\x03"))
add("sig-pw-intr", at_password(send(b"Northwind2026!\r\n\x03"), Q(900, 2500),
                               send(b"Northwind2026!\r\x00"), Q(3500, 6000), close()))
add("sig-pw-ip", at_password(send(b"wrong\r\n" + iac(244, 242)), Q(3400, 6000),
                             send(b"y\r\x00"), Q(3500, 6000)))
add("sig-pw-text-susp", at_password(send(b"Northwind2026!\r\nls\x1a"), Q(900, 2500),
                                    send(b"z\r\x00"), Q(3500, 6000)))


# --- the 8th bit with BINARY, before and after a failed attempt ---
def binary(name, *steps):
    # The pause lets login save its terminal modes before BINARY turns the stripping off.
    add(name, go(pause(300), send(iac((251, 0))), Q(500, 1500), *steps))


def attempt(data):
    return [send(data), Q(500, 1500), send(b"p\r"), until(b"login: ", 9000), Q(300, 900)]


binary("bin-high-fail", *attempt(b"\xe9a\r"), send(b"\xe9b\r"), Q(500, 1500), send(b"q\r"),
       until(b"login: ", 9000), send(b"\xe9c\r"), Q(500, 1500))
binary("bin-high-empty", send(b"\r"), Q(500, 1500), send(b"\r"), until(b"login: ", 9000),
       Q(300, 900), send(b"\xe9b\r"), Q(500, 1500))
binary("bin-dash", send(b"-x\r"), Q(1500, 5000), send(b"\xe9b\r"), Q(500, 1500))
binary("bin-high-again", *attempt(b"\xe9a\r"), send(iac((252, 0))), Q(500, 1500),
       send(iac((251, 0))), Q(500, 1500), send(b"\xe9b\r"), Q(500, 1500))
binary("bin-werase", send(b"ab \xe9t\xe9\x17"), Q(900, 2500), send(b"cd\r"), Q(900, 2500))
binary("bin-werase-times", send(b"ab \xe9\xd7\xe9\x17"), Q(900, 2500), send(b"cd\r"),
       Q(900, 2500))

# BINARY turned on during the failure delay, and offered with the first answers.
add("bin-delay", go(pause(300), *ask_pw(b"root"), send(b"p\r\x00"), pause(500),
                    send(iac((251, 0))), until(b"login: ", 9000), Q(300, 900),
                    send(b"\xe9b\r"), Q(500, 1500)))
add("bin-early", [until(b"\xff\xfd\x24", 3000), send(iac((251, 0)) + REFUSE1),
                  until(b"\xff\xfd\x21", 3000),
                  send(iac((253, 3), (252, 34), (252, 31), (253, 5), (252, 33))),
                  until(b"login: ", 6000), Q(500, 1500), send(b"\xe9a\r"), Q(500, 1500),
                  send(b"p\r"), until(b"login: ", 9000), Q(300, 900), send(b"\xe9b\r"),
                  Q(500, 1500)])

# --- text behind a wrong password in the same segment ---
add("typed-silent", at_password(send(b"wrong\r\nabc"), pause(300), send(b"def"), pause(200),
                                send(b"\x7f" * 5), pause(200), send(b"\x12"), Q(3300, 6000)))
add("typed-silent2", at_password(send(b"wrong\r\nab"), pause(300), send(b"\x7f\x7f\x7f"),
                                 pause(200), send(b"\x12"), Q(3300, 6000)))
add("typed-silent-lines", at_password(send(b"wrong\r\nabc\r\nxyz"), Q(3300, 6000),
                                      send(b"\r\x00"), Q(900, 3000)))
add("typed-silent-stop", at_password(send(b"wrong\r\n\x13ab"), Q(3000, 5000), send(b"\x11"),
                                     Q(900, 3000), send(b"y\r\x00"), Q(900, 3000)))


# --- DONT ECHO against LINEMODE ---
def echo(name, *steps):
    add(name, [*steps, idle(700, 3000), send(b"j"), Q(600, 2000), send(b"\r\x00"),
               until(b"Password: ", 4000), send(b"x\r\x00"), until(b"login: ", 9000),
               send(b"k"), Q(600, 2000)])


OFFER = [until(b"\xff\xfd\x24", 3000), send(REFUSE1 + iac((251, 34))),
         until(b"\xff\xfd\x21", 3000), send(iac((254, 3), (252, 1), (252, 31), (254, 5),
                                                (252, 33))),
         until(b"login: ", 4000), Q(300, 1500)]
PLAIN = [until(b"\xff\xfd\x24", 3000), send(REFUSE1), until(b"\xff\xfd\x21", 3000),
         send(iac((254, 3), (252, 1), (252, 31), (254, 5), (252, 33), (252, 34))),
         until(b"\xff\xfd\x00", 3000), send(iac((252, 6), (252, 0))), until(b"login: ", 4000),
         Q(300, 1500)]
# The login prompt may be out before BINARY is refused: it is not waited for by name.
AGREE = [until(b"\xff\xfd\x24", 3000), send(REFUSE1), until(b"\xff\xfd\x21", 3000),
         send(iac((254, 3), (252, 1), (252, 31), (254, 5), (252, 33), (251, 34))),
         until(b"\xff\xfd\x00", 3000), send(iac((252, 0))), Q(700, 3000)]
echo("echo-offer", *OFFER, send(iac((254, 1))))
echo("echo-offer-wont", *OFFER, send(iac((252, 34))), Q(300, 1500), send(iac((254, 1))))
echo("echo-plain", *PLAIN, send(iac((254, 1))))
echo("echo-agree", *AGREE, send(iac((254, 1))))
echo("echo-late-lm", *PLAIN, send(iac((251, 34))), Q(400, 1500), send(iac((254, 1))))
echo("echo-before-lm", *PLAIN, send(iac((254, 1))), Q(400, 1500), send(iac((251, 34))))
echo("echo-toggle", *OFFER, send(iac((254, 1))), Q(400, 1500), send(iac((253, 1))),
     Q(400, 1500), send(iac((254, 1))))

# --- every DO, then every WILL, each in one segment ---
add("do-again", go(send(b"".join(iac((253, o)) for o in (0, 1, 3, 5, 6, 37, 38))), Q(700, 2500),
                   send(b"".join(iac((251, o)) for o in
                                 (0, 1, 3, 5, 6, 24, 31, 32, 33, 34, 35, 36, 37, 38, 39))),
                   Q(700, 2500)))

# --- LINEMODE offered late, after other options ---
def offered(name, *chunks):
    steps = []
    for codes in chunks:
        steps += [send(b"".join(iac(c) for c in codes)), Q(500, 1500)]
    add(name, go(*steps))


offered("linemode-after-tm", [(251, 6), (251, 34)])
offered("linemode-after-do", [(253, o) for o in (0, 1, 3, 5, 6, 37, 38)], [(251, 34)])
