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
    # --- typing while login waits after a failure ---
    {"id": "delay-type-partial", "steps": at_password(send(b"wrong\r\x00"), pause(400), send(b"abc"), pause(300), send(b"\x7f\x15"), pause(300), send(b"jsm"), until(b"login: ", 8000), idle(300, 900), send(b"ith\r\x00"), until(b"Password: ", 8000))},
    {"id": "delay-type-lines", "steps": at_password(send(b"wrong\r\x00"), pause(400), send(b"jsmith\r\x00Northwind2026!\r\x00"), until(b"login: ", 8000), idle(900, 4000))},
    {"id": "delay-type-keys", "steps": at_password(send(b"wrong\r\x00"), pause(400), send(b"ab cd\x17ef\x12"), pause(300), send(b"\x16\x03g\x04h\ti\x7f\x7f\x7f"), until(b"login: ", 8000), idle(900, 2500))},
    {"id": "delay-type-intr", "steps": at_password(send(b"wrong\r\x00"), pause(400), send(b"abc\x03"), eof(8000))},
    {"id": "delay-type-literal-pending", "steps": at_password(send(b"wrong\r\x00"), pause(400), send(b"a\x16"), until(b"login: ", 8000), idle(300, 900), send(b"\x03b"), idle(900, 2500))},
    {"id": "delay-type-third", "steps": go(*pair(b"jsmith", b"w1"), *pair(b"jsmith", b"w2"), *ask_pw(), send(b"w3\r\x00"), pause(400), send(b"abc\x7fd"), pause(300), send(b"e\r\x00"), eof(8000))},
    # --- tabs are expanded to spaces ---
    {"id": "tab-echo", "steps": go(send(b"a\tb\tc\td"), idle(900, 2500))},
    {"id": "tab-erase", "steps": go(send(b"x\ty"), idle(400, 900), send(b"\x7f\x7f"), idle(400, 900), send(b"\x7f\t"), idle(400, 900), send(b"12345678\t"), idle(400, 900), send(b"\x15"), idle(900, 2500))},
    {"id": "tab-control", "steps": go(send(b"a\x01\tb\x02\x02\tc"), idle(900, 2500))},
    {"id": "tab-reprint", "steps": go(send(b"a\tb\x12"), idle(900, 2500), send(b"\x7f\x7f"), idle(900, 2500))},
    {"id": "tab-after-wrong", "steps": go(*pair(b"jsmith", b"wrong"), send(b"\ta\tb"), idle(900, 2500))},
    {"id": "tab-password", "steps": at_password(send(b"a\tb\r\x00"), until(b"login: ", 8000), idle(900, 2500))},
    {"id": "tab-session", "steps": go(*pair(b"jsmith", b"Northwind2026!", b"$ "), send(b"printf 'a\\tb\\n'\r\x00"), until(b"$ ", 8000), send(b"exit\r\x00"), eof(5000))},
    # --- ^S and ^Q ---
    {"id": "stop-name-enter", "steps": go(send(b"jsmith\x13"), pause(300), send(b"\r"), idle(900, 2500), send(b"\x11"), until(b"Password: ", 8000))},
    {"id": "stop-password-enter", "steps": at_password(send(b"\x13wrong\r\x00"), idle(900, 3000), send(b"\x11"), until(b"login: ", 9000))},
    {"id": "stop-typeahead-name", "steps": go(send(b"\x13jsmith\r"), pause(300), send(b"Northwind2026!\r"), idle(900, 2500), send(b"\x11"), until(b"$ ", 15000), send(b"exit\r"), eof(5000))},
    {"id": "stop-typeahead-other", "steps": go(send(b"\x13jsmith\r"), pause(300), send(b"xyz\r"), idle(900, 2500), send(b"\x11"), idle(900, 1500), send(b"Northwind2026!\r"), until(b"login: ", 9000))},
    {"id": "stop-typeahead-password", "steps": at_password(send(b"\x13wrong\r"), pause(300), send(b"next\r"), pause(300), send(b"\x11"), until(b"login: ", 9000))},
    {"id": "stop-in-delay", "steps": at_password(send(b"wrong\r"), pause(400), send(b"\x13abcd"), pause(3500), send(b"\x11"), until(b"login: ", 9000))},
    {"id": "stop-intr-blocked", "steps": go(send(b"\x13jsmith\r"), pause(500), send(b"\x03"), eof(5000))},
    {"id": "stop-intr-typing", "steps": go(send(b"\x13ab"), pause(300), send(b"\x03"), eof(5000))},
    {"id": "stop-empty-name", "steps": go(send(b"\x13\r"), idle(900, 2500), send(b"\x11"), idle(900, 2500))},
    {"id": "stop-limit", "steps": go(*pair(b"jsmith", b"w1"), *pair(b"jsmith", b"w2"), *ask_pw(), send(b"\x13w3\r"), pause(500), send(b"\x11"), eof(8000))},
    # --- signals, CR, C strings, long names ---
    {"id": "signals-repeated", "steps": go(send(b"\x1a\x1a\x1a"), idle(600, 1500), send(b"ab\x1a\x1a"), idle(600, 1500), send(b"cd\x1a\r\x00"), until(b"login: ", 8000))},
    {"id": "literal-cr", "steps": go(send(b"ab\x16\r\x00cd\r\x00"), until(b"Password: ", 8000))},
    {"id": "cr-command-lf", "steps": go(send(b"ab\r\xff\xf1\n"), idle(900, 2500), send(b"c\r"), idle(900, 2500))},
    {"id": "nul-in-password", "steps": go(*pair(b"jsmith", b"Northwind2026!\x00junk", b"$ "), send(b"exit\r\x00"), eof(5000))},
    {"id": "nul-in-name", "steps": go(send(b"jsmith\x00junk\r"), eof(5000))},
    {"id": "name-padded-61", "steps": go(send(b"jsmith" + b" " * 55 + b"\r"), until(b"Password: ", 8000))},
    {"id": "name-padded-62", "steps": go(send(b"jsmith" + b" " * 56 + b"\r"), eof(5000))},
    {"id": "name-led-long", "steps": go(send(b" " * 100 + b"jsmith\r"), until(b"Password: ", 8000))},
    {"id": "name-vertical-tab", "steps": go(*pair(b"\x0bjsmith\x0bfoo", b"Northwind2026!", b"$ "), send(b"exit\r\x00"), eof(5000))},
    # --- commands split between two reads ---
    {"id": "split-negotiation", "steps": go(send(b"ab\xff\xfb"), pause(300), send(b"xcd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-iac-command", "steps": go(send(b"ab\xff"), pause(300), send(b"\xf9cd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-iac-other", "steps": go(send(b"ab\xff"), pause(300), send(b"xcd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-naws-payload", "steps": go(send(b"ab\xff\xfa\x1f\x00"), pause(300), send(b"P\x00\x18\xff\xf0cd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-sb-verb", "steps": go(send(b"ab\xff\xfa"), pause(300), send(b"\x1f\x00P\x00\x18\xff\xf0cd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-sb-option", "steps": go(send(b"ab\xff\xfa\x1f"), pause(300), send(b"\x00P\x00\x18\xff\xf0cd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-sb-end", "steps": go(send(b"ab\xff\xfa\x1f\x00P\x00\x18\xff"), pause(300), send(b"\xf0cd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-sb-other", "steps": go(send(b"ab\xff\xfa\x18\x00xt"), pause(300), send(b"erm\xff\xf0cd"), pause(300), send(b"\r"), idle(900, 2500))},
    {"id": "split-naws-last", "steps": go(send(b"ab\xff\xfa\x1f\x00P\x00"), pause(300), send(b"\x18\xff\xf0cd"), pause(300), send(b"\r"), idle(900, 2500))},
    # --- the reprint of a long line in the terminal's echo buffer ---
    {"id": "reprint-ring-four", "steps": go(send(b"0123456789" * 150 + b"\x12\x12\x12\x12"), idle(900, 4000))},
]
