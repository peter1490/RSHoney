# Conversations recorded against BusyBox telnetd (variant busybox). Run with capture.py from
# inside the lab network; the transcripts are the engine's replay fixtures.
FULL = policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5),
              sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"})
NONE = policy()


def sb(option, payload):
    return bytes([255, 250, option]) + payload + bytes([255, 240])


def go(*steps, p=FULL):
    return [negotiate(p, stop=b"login: ", max_ms=20000)] + list(steps)


def line(data, ms=2500):
    return [send(data), idle(900, ms)]


def ask_pw(user=b"jsmith"):
    # BusyBox login writes its prompt before it turns echo off: the pause keeps a fast client
    # from having its password echoed by that race.
    return [send(user + b"\r\x00"), until(b"Password: ", 15000), pause(200)]


def at_password(*steps):
    return go(*ask_pw(), *steps)


def pair(user, password, end=b"login: "):
    return ask_pw(user) + [send(password + b"\r\x00"), until(end, 20000)]


def opts(verb, codes):
    steps = []
    for code in codes:
        steps += [send(bytes([255, verb, code])), idle(350, 1500)]
    return steps


SCENARIOS = [
    {"id": "silent", "note": "sends nothing", "steps": [eof(75000)]},
    {"id": "data-only", "steps": [send(b"jsmith\r\n"), idle(3000, 8000)]},
    {"id": "refuse-all", "steps": [negotiate(NONE, stop=b"login: ", max_ms=20000), idle(1500, 5000)]},
    {"id": "full", "steps": go(idle(1500, 5000))},
    {"id": "sweep-do", "steps": go(*opts(253, [0, 1, 3, 5, 6, 18, 24, 31, 34, 39, 99]))},
    {"id": "sweep-will", "steps": go(*opts(251, [0, 1, 3, 5, 6, 18, 24, 31, 34, 39, 99]))},
    {"id": "sweep-dont-wont", "steps": go(*opts(254, [1, 3, 0, 99]), *opts(252, [31, 1, 0, 99]))},
    {"id": "commands", "steps": go(*[s for c in (241, 242, 243, 244, 245, 247, 248, 249) for s in (send(b"a" + bytes([255, c]) + b"b"), idle(500, 2000))], *line(b"\r\x00"))},
    {"id": "three-byte-commands", "steps": go(*[s for c in (239, 236, 237, 238, 0, 5) for s in (send(b"a\xff" + bytes([c]) + b"xyz"), idle(500, 2000))], *line(b"\r\x00"))},
    {"id": "ayt", "steps": go(send(b"\xff\xf6"), idle(900, 2500), send(b"x\xff\xf6y"), idle(900, 2500), *line(b"\r\x00"))},
    {"id": "naws-and-other-sb", "steps": go(send(b"\xff\xfb\x18"), idle(800, 2000), send(sb(31, b"\x00\x84\x00+")), idle(800, 2000), send(sb(24, b"\x00vt100")), idle(800, 2000), *line(b"\r\x00"))},
    {"id": "naws-unterminated", "steps": go(send(b"ab\xff\xfa\x1f\x00P\x00\x18cd\r\x00"), idle(900, 3000))},
    {"id": "other-sb-unterminated", "steps": go(send(b"ab\xff\xfaccd\r\x00"), idle(900, 3000))},
    {"id": "se-and-unknown-command", "steps": go(send(b"ab\xff\xf0cd\xff\x01e"), idle(900, 3000))},
    {"id": "iac-iac-and-utf8", "steps": go(send(b"js\xff\xffm\xc3\xafth"), idle(900, 3000), *line(b"\r\x00"))},
    {"id": "iac-in-sb", "steps": go(send(b"ab\xff\xfa\x1f\x00P\x00\xff\xf6\x18\xff\xf0"), idle(900, 3000), *line(b"\r\x00"))},
    {"id": "negotiation-flood", "steps": go(send(bytes([255, 253, 99]) * 300), idle(900, 4000), *line(b"jsmith\r\x00"))},
    {"id": "erase-kill", "steps": go(send(b"jsx\x7fm\x08ith\x15ab\x17c\x12d\x01e"), idle(900, 3000), *line(b"\r\x00", 3000))},
    {"id": "intr-at-login", "steps": go(send(b"abc\x03"), idle(1200, 4000), eof(4000))},
    {"id": "susp-then-quit", "steps": go(send(b"ab\x1a"), idle(1500, 4000), send(b"cd\x1c"), idle(1500, 4000))},
    {"id": "intr-at-password", "steps": at_password(send(b"abc\x03"), idle(5000, 9000))},
    {"id": "quit-at-password", "steps": at_password(send(b"ab\x1a\x1ccd\r\x00"), idle(4000, 9000))},
    {"id": "eof-empty", "steps": go(send(b"\x04"), idle(1500, 5000))},
    {"id": "eof-with-text", "steps": go(send(b"ab\x04"), idle(1500, 5000), send(b"\x04"), idle(1500, 5000))},
    {"id": "eof-password-empty", "steps": at_password(send(b"\x04"), idle(5000, 9000))},
    {"id": "eof-password-text", "steps": at_password(send(b"abc\x04"), idle(1500, 3000), send(b"\x04"), idle(5000, 9000))},
    {"id": "cr-lf", "steps": go(send(b"jsmith\r\n"), until(b"Password: ", 15000), idle(800, 2000), send(b"x\r\n"), until(b"login: ", 9000))},
    {"id": "bare-lf", "steps": go(send(b"jsmith\n"), until(b"Password: ", 15000), idle(800, 2000), send(b"x\n"), until(b"login: ", 9000))},
    {"id": "cr-then-late-lf", "steps": go(send(b"ab\r"), idle(900, 3000), send(b"\n"), idle(4000, 9000))},
    {"id": "nul-inside", "steps": go(send(b"ab\x00cd\r\x00"), idle(900, 3000))},
    {"id": "lf-nul", "steps": go(send(b"ab\n\x00"), idle(900, 3000))},
    {"id": "empty-names", "steps": go(*[s for _ in range(10) for s in (send(b"\r\x00"), idle(400, 2000))])},
    {"id": "space-name", "steps": go(send(b"  jsmith  \r\x00"), idle(900, 3000), send(b"x\r\x00"), until(b"login: ", 9000))},
    {"id": "name-61", "steps": go(send(b"u" * 61 + b"\r\x00"), idle(900, 4000))},
    {"id": "name-62", "steps": go(send(b"u" * 62 + b"\r\x00"), idle(900, 4000))},
    {"id": "dash-name", "steps": go(send(b"-froot\r\x00"), idle(1500, 6000))},
    {"id": "three-failures", "steps": go(*pair(b"jsmith", b"wrong0"), *pair(b"jsmith", b"wrong1"), *ask_pw(), send(b"wrong2\r\x00"), eof(9000))},
    {"id": "unknown-user", "steps": go(*pair(b"nosuch", b"x"))},
    {"id": "empty-password", "steps": go(*pair(b"jsmith", b""))},
    {"id": "root", "steps": go(*pair(b"root", b"x"))},
    {"id": "long-password", "steps": go(*pair(b"jsmith", b"p" * 3000))},
    {"id": "pipelined", "steps": go(send(b"jsmith\r\x00Northwind2026!\r\x00"), idle(1500, 5000), idle(4000, 7000))},
    {"id": "pipelined-lines", "steps": go(send(b"jsmith\r\x00wrong\r\x00jsmith\r\x00Northwind2026!\r\x00"), idle(1500, 5000))},
    {"id": "typed-ahead-after-failure", "steps": go(*ask_pw(), send(b"wrong\r\x00jsmith\r\x00"), idle(5000, 9000), send(b"Northwind2026!\r\x00"), idle(1500, 5000))},
    {"id": "early-data", "steps": [send(b"jsmith\r\nNorthwind2026!\r\n"), negotiate(FULL, stop=b"login: ", max_ms=20000), idle(3000, 9000)]},
    {"id": "good", "steps": go(*ask_pw(), send(b"Northwind2026!\r\x00"), until(b"$ ", 15000), close())},
    {"id": "password-edit", "steps": at_password(send(b"xx\x15Northwind2026!!\x7f"), idle(600, 2000), send(b"\r\x00"), until(b"$ ", 15000), close())},
    {"id": "session-exit", "steps": go(*ask_pw(), send(b"Northwind2026!\r\x00"), until(b"$ ", 15000), send(b"exit\r\x00"), eof(8000))},
    {"id": "half-close-prompt", "steps": go(half_close(), eof(5000))},
    {"id": "login-timeout", "steps": go(eof(75000))},
    {"id": "login-timeout-password", "steps": go(pause(20000), *ask_pw(), eof(75000))},
]
