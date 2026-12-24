# Conversations recorded against GNU inetutils telnetd (variant a). Run with capture.py from
# inside the lab network; the transcripts are the engine's replay fixtures.
FULL = policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5),
              sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"})
NONE = policy()


def V(name, value):
    return b"\x00\x00" + name + b"\x01" + value


def sb(option, payload):
    return bytes([255, 250, option]) + payload + bytes([255, 240])


def iac(*codes):
    out = b""
    for code in codes:
        out += bytes([255]) + bytes(code if isinstance(code, tuple) else (code,))
    return out


def go(*steps, p=FULL):
    return [negotiate(p, stop=b"login: ")] + list(steps)


def line(data, ms=2500):
    return [send(data), idle(700, ms)]


def ask_pw(user=b"jsmith"):
    return [send(user + b"\r\x00"), until(b"Password: ", 8000)]


def at_password(*steps, p=FULL):
    return go(send(b"jsmith\r\x00"), until(b"Password: "), *steps, p=p)


def opts(verb, codes):
    steps = []
    for code in codes:
        steps += [send(bytes([255, verb, code])), idle(350, 1200)]
    return steps


def pair(user, password, end=b"login: "):
    return [send(user + b"\r\x00"), until(b"Password: ", 8000), send(password + b"\r\x00"),
            until(end, 12000)]


ALWAYS_DIFFERENT = [b"\x00T%02d" % i for i in range(20)]

SCENARIOS = [
    # --- opening ---
    {"id": "silent", "note": "sends nothing", "steps": [idle(3000, 6000)]},
    {"id": "data-only", "note": "data, no negotiation", "steps": [send(b"jsmith\r\n"), idle(3000, 5000)]},
    {"id": "mute-status-answer", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), mute=(35,), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 39: b"\x00"}), stop=b"login: ", max_ms=5000)]},
    {"id": "refuse-all", "note": "refuses every option", "steps": [negotiate(NONE, stop=b"login: "), idle(1500, 4000)]},
    {"id": "full", "note": "agrees to the usual set", "steps": go(idle(800, 2000))},
    {"id": "auth-answered", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39, 37, 38), do=(1, 3, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}), stop=b"login: "), idle(800, 2000)]},
    {"id": "only-new-environ-old", "steps": [negotiate(policy(will=(24, 31, 36), do=(1, 3), sb={24: b"\x00xterm", 36: b"\x00"}), stop=b"login: "), idle(800, 2000)]},
    {"id": "both-environ", "note": "both environment options: the server waits for the old one", "steps": [negotiate(policy(will=(24, 31, 36, 39), do=(1, 3), sb={24: b"\x00xterm", 39: b"\x00"}), stop=b"login: ", max_ms=5000)]},
    {"id": "timing-mark-yes", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39, 6), do=(1, 3, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}), stop=b"login: "), idle(800, 2000)]},
    {"id": "lflow-and-linemode", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39, 33, 34), do=(1, 3, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}), stop=b"login: "), idle(800, 2000)]},
    {"id": "echo-refused", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(3, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}), stop=b"login: "), *pair(b"jsmith", b"wrong")]},
    {"id": "sga-refused", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}), stop=b"login: "), *pair(b"jsmith", b"wrong")]},
    {"id": "client-echoes", "note": "the client accepts DO ECHO", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39, 1), do=(1, 3, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}), stop=b"login: "), idle(800, 2000)]},
    {"id": "early-unknown", "steps": [send(iac((251, 99), (253, 99), (253, 6), (251, 6)) + sb(99, b"\x01\x02") + iac(246)), negotiate(FULL, stop=b"login: "), idle(800, 2000)]},
    {"id": "early-data", "steps": [send(b"jsmith\r\nNorthwind2026!\r\n"), negotiate(FULL, stop=b"login: "), idle(1500, 4000)]},
    {"id": "ayt-before-negotiation", "steps": [send(iac(246)), idle(1500, 3000)]},
    # --- terminal type cycle ---
    {"id": "ttype-unknown-then-repeat", "steps": [negotiate(policy(will=(24, 31), do=(1, 3), sb={24: [b"\x00FOO", b"\x00BAR", b"\x00BAR"]}), stop=b"login: ")]},
    {"id": "ttype-unknown-twice", "steps": [negotiate(policy(will=(24, 31), do=(1, 3), sb={24: b"\x00UNKNOWN"}), stop=b"login: ")]},
    {"id": "ttype-empty", "steps": [negotiate(policy(will=(24, 31), do=(1, 3), sb={24: b"\x00"}), stop=b"login: ")]},
    {"id": "ttype-second-known", "steps": [negotiate(policy(will=(24, 31), do=(1, 3), sb={24: [b"\x00FOO", b"\x00VT100"]}), stop=b"login: ")]},
    {"id": "ttype-three-then-repeat", "steps": [negotiate(policy(will=(24, 31), do=(1, 3), sb={24: [b"\x00A", b"\x00B", b"\x00C", b"\x00C"]}), stop=b"login: ")]},
    {"id": "ttype-back-to-first", "steps": [negotiate(policy(will=(24, 31), do=(1, 3), sb={24: [b"\x00A", b"\x00B", b"\x00A", b"\x00A"]}), stop=b"login: ")]},
    {"id": "ttype-many", "steps": [negotiate(policy(will=(24, 31), do=(1, 3), sb={24: ALWAYS_DIFFERENT + [ALWAYS_DIFFERENT[-1]]}), stop=b"login: ", max_ms=20000)]},
    # --- what the client may ask at the prompt ---
    {"id": "sweep-do", "steps": go(*opts(253, [0, 1, 3, 4, 5, 6, 6, 36, 37, 38, 39, 99]))},
    {"id": "sweep-will", "steps": go(*opts(251, [0, 1, 1, 3, 4, 33, 34, 34, 36, 37, 38, 99]))},
    {"id": "sweep-dont", "steps": go(*opts(254, [1, 3, 5, 99]))},
    {"id": "sweep-wont", "steps": go(*opts(252, [24, 31, 32, 35, 39, 99]))},
    {"id": "logout", "steps": go(send(iac((253, 18))), eof(3000))},
    {"id": "timing-mark-unsolicited", "steps": go(send(iac((251, 6))), idle(600, 1500), send(iac((251, 6))), idle(600, 1500), p=policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), mute=(6,), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}))},
    {"id": "status", "steps": go(send(sb(5, b"\x01")), idle(800, 2000), send(iac((253, 6)) + sb(5, b"\x01")), idle(800, 2000))},
    {"id": "status-refused", "steps": go(send(sb(5, b"\x01")), idle(800, 2000), send(iac((253, 5))), idle(600, 1500), send(sb(5, b"\x01")), idle(800, 2000), p=policy(will=(24, 31, 32, 35, 39), do=(1, 3), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}))},
    {"id": "status-lflow-binary", "steps": go(send(sb(5, b"\x01")), idle(800, 2000), p=policy(will=(24, 31, 32, 35, 39, 33, 0), do=(1, 3, 5, 0), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}))},
    {"id": "naws-and-unknown-sb", "steps": go(send(sb(31, b"\x00\x84\x00+")), idle(600, 1500), send(sb(99, b"\x01\x02")), idle(600, 1500), *line(b"jsmith\r\x00"))},
    {"id": "sb-unterminated", "steps": go(send(bytes([255, 250, 31, 0, 80, 0, 24])), idle(800, 2000), *line(b"jsmith\r\x00", 2000), send(iac(240)), idle(800, 2000))},
    {"id": "sb-malformed", "steps": go(send(bytes([255, 250, 31, 0, 255, 1, 255, 240])), idle(600, 1500), *line(b"jsmith\r\x00"))},
    {"id": "sb-long", "steps": go(send(sb(31, b"A" * 1500)), idle(600, 1500), *line(b"jsmith\r\x00"))},
    {"id": "stray-se", "steps": go(*line(b"ab\xff\xf0cd\r\x00"))},
    # --- a command inside a subnegotiation, and a flood of one negotiation ---
    {"id": "iac-in-sb", "steps": go(send(b"ab\xff\xfa\x1f\x00P\x00\xff\xf6\x18\xff\xf0"), idle(900, 3000), *line(b"\r\x00"))},
    {"id": "negotiation-flood", "steps": go(send(bytes([255, 253, 99]) * 300), idle(900, 4000), *line(b"jsmith\r\x00"))},
    # --- in-band commands ---
    {"id": "commands", "steps": go(*[s for c in (240, 241, 242, 249, 239, 235, 5, 0) for s in (send(b"a" + bytes([255, c])), idle(600, 2000))], *line(b"\r\x00"))},
    {"id": "ayt", "steps": go(send(iac(246)), idle(600, 2000), send(b"ab\xff"), pause(400), send(b"\xf6cd\r\x00"), idle(900, 2500))},
    {"id": "ip", "steps": go(send(b"abc" + iac(244)), idle(800, 2000), *line(b"jsmith\r\x00"))},
    {"id": "brk", "steps": go(send(b"abc" + iac(243)), idle(800, 2000), *line(b"jsmith\r\x00"))},
    {"id": "ao", "steps": go(send(b"abc" + iac(245)), idle(800, 2000), *line(b"def\r\x00"))},
    {"id": "abort-susp", "steps": go(send(b"abc" + iac(238)), idle(800, 2000), send(b"def" + iac(237)), idle(800, 2000), *line(b"gh\r\x00"))},
    {"id": "ec-el", "steps": go(send(b"abc" + iac(247)), idle(600, 2000), send(b"def" + iac(248)), idle(600, 2000), *line(b"gh\r\x00"))},
    {"id": "eof-command", "steps": go(send(b"abc" + iac(236)), idle(900, 2500), *line(b"def\r\x00", 5000))},
    {"id": "ip-password", "steps": at_password(send(b"abc" + iac(244)), idle(600, 2000), send(b"Northwind2026!\r\x00"), until(b"$ ", 9000), close())},
    {"id": "brk-password", "steps": at_password(send(b"abc" + iac(243)), idle(600, 2000), send(b"\r\x00"), idle(3500, 8000))},
    {"id": "ayt-password", "steps": at_password(send(iac(246)), idle(600, 1500), send(b"\r\x00"), idle(3500, 8000))},
    # --- line editing ---
    {"id": "erase", "steps": go(*line(b"jsx\x7fmith"), *line(b"\r\x00"))},
    {"id": "backspace-is-data", "steps": go(*line(b"jsx\x08mith"), *line(b"\r\x00"))},
    {"id": "kill", "steps": go(*line(b"abcdef\x15jsmith"), *line(b"\r\x00"))},
    {"id": "word-erase", "steps": go(*line(b"foo bar baz\x17"), *line(b"\r\x00"))},
    {"id": "reprint", "steps": go(*line(b"abc\x12def"), *line(b"\r\x00"))},
    {"id": "literal-next", "steps": go(*line(b"ab\x16\x15cd"), *line(b"\r\x00"))},
    {"id": "erase-empty", "steps": go(*line(b"\x7f\x7f\x15\x17"), *line(b"a\x7f\x7f"))},
    {"id": "control-echo", "steps": go(*line(b"a\x01b\x1b[Ac\x07\t"), *line(b"\x00d"), *line(b"\x0b\x0c\x0e\x10"))},
    {"id": "erase-control-and-tab", "steps": go(*line(b"ab\tcd\x7f\x7f\x7f\x7f"), *line(b"e\x01\x7f"), *line(b"\r\x00"))},
    {"id": "flow-control", "steps": go(send(b"ab\x13cd"), idle(900, 2000), send(b"\x11ef\r\x00"), idle(900, 2500))},
    {"id": "intr-at-login", "steps": go(*line(b"abc\x03"), *line(b"jsmith\r\x00"))},
    {"id": "susp-quit-at-login", "steps": go(*line(b"ab\x1a"), *line(b"cd\x1c"), *line(b"ef\r\x00"))},
    {"id": "signal-at-password", "steps": at_password(send(b"ab\x1a\x1ccd\r\x00"), idle(3500, 8000))},
    {"id": "eof-empty", "steps": go(send(b"\x04"), idle(1500, 5000))},
    {"id": "eof-with-text", "steps": go(*line(b"abc\x04"), send(b"\x04"), idle(1500, 5000))},
    {"id": "eof-password-empty", "steps": at_password(send(b"\x04"), idle(1500, 5000))},
    {"id": "eof-password-text", "steps": at_password(send(b"abc\x04"), idle(3500, 8000))},
    {"id": "eof-to-limit", "steps": go(*[s for _ in range(5) for s in (send(b"\x04"), idle(900, 3000))], eof(8000))},
    {"id": "line-endings", "steps": go(*ask_pw(), send(b"wrong\r\x00"), until(b"login: ", 9000), send(b"jsmith\r\n"), until(b"Password: "), send(b"wrong\r\n"), until(b"login: ", 9000), send(b"jsmith\r"), until(b"Password: "), send(b"wrong\r"), until(b"login: ", 9000), send(b"jsmith\n"), until(b"Password: "), send(b"wrong\n"), until(b"login: ", 9000))},
    {"id": "cr-nul-inside", "steps": go(*line(b"ab\r\x00cd\r\x00"))},
    {"id": "lf-nul", "steps": go(*line(b"ab\n\x00"))},
    {"id": "iac-iac-data", "steps": go(*line(b"js\xff\xffm"), *line(b"\r\x00"))},
    {"id": "eighth-bit", "steps": go(*line(b"js\xc3\xafth"), *line(b"\x7f\x7f\x7f"), *line(b"\r\x00"))},
    {"id": "binary-input", "steps": go(send(b"js\xc3\xafth\xff\xff\x7f"), idle(800, 2000), *line(b"\r\x00"), p=policy(will=(24, 31, 32, 35, 39, 0), do=(1, 3, 5, 0), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: b"\x00"}))},
    {"id": "echo-toggled", "steps": go(send(iac((254, 1))), idle(600, 1500), send(b"abc"), idle(600, 1500), send(iac((253, 1))), idle(600, 1500), *line(b"def\r\x00"))},
    {"id": "long-name", "steps": go(*line(b"a" * 200 + b"\r\x00", 4000))},
    {"id": "space-name", "steps": go(*line(b"  jsmith  \r\x00"))},
    {"id": "dash-name", "steps": go(send(b"-froot\r\x00"), idle(1500, 5000))},
    # --- urgent data and lines beyond the terminal's buffer ---
    {"id": "urgent-data", "steps": go(send(b"ab"), pause(200), oob(b"c"), idle(700, 2000), *line(b"d\r\x00"))},
    {"id": "very-long-line", "steps": go(send(b"a" * 5000 + b"\r\x00"), idle(1500, 8000), send(b"x\r\x00"), idle(3500, 9000))},
    # --- the dialogue ---
    {"id": "good", "steps": go(*ask_pw(), send(b"Northwind2026!\r\x00"), until(b"$ ", 15000), close())},
    {"id": "good-root-refused", "steps": go(*pair(b"root", b"toor"))},
    {"id": "unknown-user", "steps": go(*pair(b"nosuchuser", b"x"))},
    {"id": "empty-password", "steps": go(*pair(b"jsmith", b""))},
    {"id": "empty-user", "steps": go(send(b"\r\x00"), idle(1200, 4000), send(b"\r\n"), idle(3500, 8000))},
    {"id": "five-failures", "steps": go(*[s for i in range(4) for s in pair(b"jsmith", b"wrong%d" % i)], *ask_pw(), send(b"wrong4\r\x00"), eof(15000))},
    {"id": "pipelined", "steps": go(send(b"jsmith\r\x00Northwind2026!\r\x00"), idle(1500, 5000), idle(4000, 7000))},
    {"id": "pipelined-lines", "steps": go(send(b"jsmith\r\x00wrong\r\x00jsmith\r\x00Northwind2026!\r\x00"), idle(1500, 5000))},
    {"id": "typed-ahead-after-failure", "steps": at_password(send(b"wrong\r\x00jsmith\r\x00"), idle(4000, 9000), send(b"Northwind2026!\r\x00"), idle(1500, 5000))},
    {"id": "user-environment", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: V(b"USER", b"jsmith")}), stop=b"login: "), idle(1500, 4000)]},
    {"id": "user-environment-injection", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={24: b"\x00xterm", 32: b"\x0038400,38400", 35: b"\x00h:0", 39: V(b"USER", b"-f root")}), stop=b"login: "), idle(1500, 4000)]},
    # --- session ---
    {"id": "session-exit", "steps": go(*ask_pw(), send(b"Northwind2026!\r\x00"), until(b"$ ", 15000), send(b"exit\r\x00"), eof(5000))},
    # --- the client leaving ---
    {"id": "half-close-early", "steps": [idle(1500, 3000), half_close(), eof(8000)]},
    {"id": "half-close-prompt", "steps": go(half_close(), eof(6000))},
    {"id": "half-close-password", "steps": at_password(half_close(), eof(8000))},
    {"id": "half-close-partial", "steps": go(send(b"jsm"), idle(500, 1500), half_close(), eof(6000))},
    # --- time limits ---
    {"id": "login-timeout", "steps": go(eof(90000))},
    {"id": "login-timeout-password", "steps": go(pause(20000), send(b"jsmith\r\x00"), until(b"Password: "), eof(90000))},
    # --- typing while login waits after a failure ---
    {"id": "delay-type-partial", "steps": at_password(send(b"wrong\r\x00"), pause(300), send(b"abc"), pause(200), send(b"\x7f\x15"), pause(200), send(b"jsm"), until(b"login: ", 8000), idle(300, 900), send(b"ith\r\x00"), until(b"Password: ", 8000))},
    {"id": "delay-type-lines", "steps": at_password(send(b"wrong\r\x00"), pause(300), send(b"jsmith\r\x00Northwind2026!\r\x00"), until(b"login: ", 8000), idle(900, 3000))},
    {"id": "delay-type-keys", "steps": at_password(send(b"wrong\r\x00"), pause(300), send(b"ab cd\x17ef\x12"), pause(200), send(b"\x16\x03g\x04h\ti\x7f\x7f\x7f"), until(b"login: ", 8000), idle(900, 2500))},
    {"id": "delay-type-intr", "steps": at_password(send(b"wrong\r\x00"), pause(300), send(b"abc\x03"), pause(200), send(b"xy\xff\xf6z"), until(b"login: ", 8000), idle(900, 2500))},
    {"id": "delay-type-literal-pending", "steps": at_password(send(b"wrong\r\x00"), pause(300), send(b"a\x16"), until(b"login: ", 8000), idle(300, 900), send(b"\x03b"), idle(900, 2500))},
    {"id": "delay-type-at-limit", "steps": go(*[s for i in range(4) for s in pair(b"jsmith", b"wrong%d" % i)], *ask_pw(), send(b"wrong4\r\x00"), pause(300), send(b"ab\x7f"), until(b"incorrect\r\n", 8000), pause(400), send(b"cd\r\x00ef\x03"), eof(12000))},
    # --- ^S and ^Q ---
    {"id": "stop-name-enter", "steps": go(send(b"js\x13mith\r\x00"), idle(900, 2500), send(b"\x11"), until(b"Password: ", 8000))},
    {"id": "stop-password-enter", "steps": at_password(send(b"\x13wrong\r\x00"), idle(900, 3000), send(b"\x11"), until(b"login: ", 9000))},
    {"id": "stop-typeahead-name", "steps": go(send(b"\x13jsmith\r\x00"), pause(300), send(b"Northwind2026!\r\x00"), idle(900, 2500), send(b"\x11"), until(b"$ ", 15000), send(b"exit\r\x00"), eof(5000))},
    {"id": "stop-typeahead-password", "steps": at_password(send(b"\x13wrong\r\x00"), pause(300), send(b"next\r\x00"), pause(300), send(b"\x11"), until(b"login: ", 9000))},
    {"id": "stop-in-delay", "steps": at_password(send(b"wrong\r\x00"), pause(300), send(b"\x13jsmith\r\x00"), pause(3500), send(b"\x11"), idle(900, 3000))},
    {"id": "stop-intr-blocked", "steps": go(send(b"\x13jsmith\r\x00"), pause(500), send(b"\x03"), idle(900, 2500), send(b"x\r\x00"), until(b"login: ", 9000))},
    {"id": "stop-intr-typing", "steps": go(send(b"\x13ab"), pause(300), send(b"\x03"), idle(900, 2500), send(b"cd\r\x00"), until(b"Password: ", 8000))},
    {"id": "stop-eof", "steps": go(send(b"\x13\x04"), idle(900, 2500), send(b"\x11"), idle(900, 2500))},
    {"id": "stop-empty-name", "steps": go(send(b"\x13\r\x00"), idle(900, 2500), send(b"\x11"), idle(900, 2500))},
    {"id": "stop-dash-name", "steps": go(send(b"\x13-b\r\x00"), idle(900, 2500), send(b"\x11"), idle(900, 3000))},
    {"id": "stop-session", "steps": go(*pair(b"jsmith", b"Northwind2026!", b"$ "), send(b"\x13"), pause(300), send(b"exit\r\x00"), idle(900, 2500), send(b"\x11"), eof(5000))},
    {"id": "stop-opening", "steps": [send(b"\x13"), negotiate(FULL, stop=b"(pts/0)\r\n\r\n"), idle(900, 2500), send(b"\x11"), idle(900, 2500)]},
    {"id": "stop-replies-not-held", "steps": go(send(b"\x13jsm"), pause(300), send(iac((251, 0), 246)), idle(900, 2500), send(b"\x11"), idle(900, 2500))},
    # --- the server's BINARY ---
    {"id": "binary-at-name", "steps": go(send(iac((253, 0))), idle(600, 1500), *pair(b"jsmith", b"wrong"), *ask_pw())},
    {"id": "binary-in-delay", "steps": at_password(send(b"wrong\r\x00"), pause(300), send(iac((253, 0))), until(b"login: ", 9000), *pair(b"jsmith", b"wrong2"))},
    {"id": "binary-at-password", "steps": at_password(send(iac((253, 0))), pause(300), send(b"wrong\r\x00"), until(b"login: ", 9000), *ask_pw())},
    {"id": "binary-both-at-name", "steps": go(send(iac((253, 0), (251, 0))), idle(600, 1500), *pair(b"jsmith", b"x"))},
    {"id": "binary-keys", "steps": go(send(iac((253, 0))), idle(600, 1500), send(b"\x16\r\x00f\r\x00"), until(b"Password: ", 8000))},
    {"id": "binary-then-dont", "steps": go(send(iac((253, 0))), idle(600, 1500), send(iac((254, 0))), idle(600, 1500), *ask_pw())},
    {"id": "binary-session", "steps": go(*pair(b"jsmith", b"Northwind2026!", b"$ "), send(iac((253, 0))), idle(600, 1500), send(b"exit\r\x00"), eof(5000))},
    # --- LOGOUT ---
    {"id": "logout-first", "steps": [send(iac((253, 18))), eof(5000)]},
    {"id": "logout-opening", "steps": [negotiate(FULL, stop=b"\xff\xfa\x18\x01\xff\xf0"), send(iac((253, 18))), eof(5000)]},
    {"id": "logout-session", "steps": go(*pair(b"jsmith", b"Northwind2026!", b"$ "), send(iac((253, 18))), eof(5000))},
    # --- empty and odd subnegotiations, signals, CR ---
    {"id": "sb-empty", "steps": go(send(b"ab\xff\xfa\xff\xf0cd"), idle(600, 1500), send(b"\r\x00"), until(b"Password: ", 8000))},
    {"id": "sb-option-iac", "steps": go(send(b"ab\xff\xfa\xff\xffzz\xff\xf0cd"), idle(600, 1500), send(b"\r\x00"), until(b"Password: ", 8000))},
    {"id": "sb-option-command", "steps": go(send(b"ab\xff\xfa\xff\xf6cd"), idle(600, 1500), send(b"\r\x00"), until(b"Password: ", 8000))},
    {"id": "signals-repeated", "steps": go(send(b"\x03\x03\x03"), idle(600, 1500), send(b"ab\x1a\x1c\x03cd\x03"), idle(600, 1500), send(b"ab\x03cd\x03ef"), idle(600, 1500), send(b"\r\x00"), until(b"Password: ", 8000))},
    {"id": "literal-cr", "steps": go(send(b"ab\x16\r\x00cd\r\x00"), until(b"Password: ", 8000))},
    {"id": "cr-command-lf", "steps": go(send(b"ab\r\xff\xf1\n"), idle(900, 2500))},
    {"id": "nul-in-name", "steps": go(*pair(b"jsmith\x00junk", b"Northwind2026!", b"$ "), send(b"exit\r\x00"), eof(5000))},
    {"id": "nul-in-password", "steps": go(*pair(b"jsmith", b"Northwind2026!\x00junk", b"$ "), send(b"exit\r\x00"), eof(5000))},
    {"id": "status-before-answers", "steps": [send(iac((253, 5))), idle(600, 1500), send(sb(5, b"\x01")), idle(900, 2500)]},
    {"id": "linemode-late-slc", "steps": go(send(iac((251, 34))), idle(600, 1500), send(sb(34, b"\x03\x03\x62\x03\x09\x42\x1a")), idle(900, 2500))},
    # --- the reprint of a long line in the terminal's echo buffer ---
    {"id": "reprint-ring-text", "steps": go(send(b"a" * 4095 + b"\x12"), idle(900, 4000))},
    {"id": "reprint-ring-control", "steps": go(send(b"\x01" * 4095 + b"\x12"), idle(900, 4000))},
    {"id": "reprint-ring-four", "steps": go(send(b"0123456789" * 150 + b"\x12\x12\x12\x12"), idle(900, 4000))},
    # --- one answer to the server's SEND wrong at a time ---
    {"id": "sb-answer-ttype-not-is", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 24: b"\x05junk"}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-ttype-empty", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 24: b""}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-tspeed-not-is", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 32: b"\x05zz"}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-tspeed-empty", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 32: b""}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-xdisploc-not-is", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 35: b"\x07"}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-xdisploc-empty", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 35: b""}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-environ-info", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 39: b"\x02abc"}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-environ-send", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 39: b"\x01"}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-environ-empty", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 39: b""}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-environ-junk-is", "steps": [negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb={**FULL["sb"], 39: b"\x00\x09\x08"}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    {"id": "sb-answer-old-environ-info", "steps": [negotiate(policy(will=(24, 31, 36), do=(1, 3), sb={24: b"\x00xterm", 36: b"\x02"}), stop=b"login: ", max_ms=5000), idle(900, 2500)]},
    # --- options the client offers before the server has asked for them ---
    {"id": "early-lflow", "steps": [send(iac((251, 33))), negotiate(policy(will=(24, 31, 32, 33, 35, 39), do=(1, 3, 5), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
    {"id": "early-linemode", "steps": [send(iac((251, 34))), negotiate(policy(will=(24, 31, 32, 34, 35, 39), do=(1, 3, 5), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
    {"id": "early-lflow-linemode", "steps": [send(iac((251, 34), (251, 33))), negotiate(policy(will=(24, 31, 32, 33, 34, 35, 39), do=(1, 3, 5), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
    {"id": "early-will-binary", "steps": [send(iac((251, 0))), negotiate(policy(will=(24, 31, 32, 35, 39), do=(1, 3, 5), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
    {"id": "early-both-binary", "steps": [send(iac((251, 0), (253, 0))), negotiate(policy(will=(0, 24, 31, 32, 35, 39), do=(0, 1, 3, 5), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
    {"id": "early-do-binary", "steps": [send(iac((253, 0))), negotiate(policy(will=(24, 31, 32, 35, 39), do=(0, 1, 3, 5), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
    {"id": "early-gnu-client", "steps": [send(b"\xff\xfd&\xff\xfb&\xff\xfd\x03\xff\xfb\x18\xff\xfb\x1f\xff\xfb \xff\xfb!\xff\xfb\"\xff\xfb\'\xff\xfd\x05"), negotiate(policy(will=(24, 31, 32, 33, 34, 38, 39), do=(1, 3, 5), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
    {"id": "early-putty-client", "steps": [send(iac((251, 31), (251, 32), (251, 24), (251, 39), (253, 1), (251, 3), (253, 3))), negotiate(policy(will=(24, 31, 32, 39), do=(1, 3), sb=FULL["sb"]), stop=b"login: "), idle(900, 2500)]},
]
