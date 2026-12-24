# Timed conversations with a lab reference, written as the fixtures of this directory.
# usage: capture_timed.py httpd|nginx HOST:PORT OUTDIR WHAT...  (WHAT: timers requestline partial expect)
# Each case is one connection: its sends at their times (ms from the connect), what came back,
# when the first byte came and how and when the connection ended.
import json, socket, sys, time, threading
from concurrent.futures import ThreadPoolExecutor

HOST = "www.northwind-trading.example"
H = f"Host: {HOST}\r\n"

def enc(parts):
    """A send as parts: a string, or [string, count] for a repeated one."""
    out = []
    for p in parts:
        out.append(p)
    return out

def bytes_of(parts):
    return b"".join((p if isinstance(p, str) else p[0] * p[1]).encode("latin1") for p in parts)

def fill(n, line=100):
    """`n` bytes of complete header lines."""
    out = []
    full = "X-Fill: " + "a" * (line - 10) + "\r\n"
    if n // line:
        out.append([full, n // line])
    rest = n % line
    if rest:
        out.append("X-R: " + "a" * max(rest - 7, 1) + "\r\n")
    return out

RL = "GET / HTTP/1.1\r\n"
GET = RL + H + "\r\n"
def post(cl, extra=""):
    return f"POST / HTTP/1.1\r\n{H}Content-Type: application/x-www-form-urlencoded\r\n{extra}Content-Length: {cl}\r\n\r\n"
def chunked_head():
    return f"POST / HTTP/1.1\r\n{H}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"

def timer_cases(product):
    c = []
    def add(i, sends, wait_ms=75000):
        c.append({"id": i, "send": [[t, enc(p)] for t, p in sends], "wait_ms": wait_ms})
    if product == "httpd":
        add("head-partial-request-line", [(0, ["GET / HT"])])
        add("head-request-line-and-host", [(0, [RL + H])])
        add("head-plus-500-at-1s", [(0, [RL + H]), (1000, fill(500))])
        add("head-plus-5000-at-1s", [(0, [RL + H]), (1000, fill(5000))])
        add("head-plus-40000-at-1s", [(0, [RL + H]), (1000, fill(40000, 5000))])
        add("head-unfinished-line-5000", [(0, [RL, "X-A: ", ["a", 5000]])])
        add("head-unfinished-line-5000-then-byte", [(0, [RL, "X-A: ", ["a", 5000]]), (1000, ["b"])])
        add("head-unfinished-request-line-5000", [(0, ["GET /", ["a", 5000]])])
        add("head-byte-per-second", [(0, [RL])] + [(1000 * k, ["a"]) for k in range(1, 30)])
        add("head-byte-per-1500ms", [(0, [RL])] + [(1500 * k, ["a"]) for k in range(1, 20)])
        add("head-byte-at-19900-end-at-20400", [(0, [RL + "X: "]), (19900, ["a"]), (20400, ["\r\n\r\n"])])
        add("head-first-byte-at-5s", [(5000, [RL + H])])
        add("head-second-request-partial-at-2s", [(0, [GET]), (2000, ["GET / HT"])])
        add("head-slow-complete-5s", [(0, [RL]), (5000, [H + "Connection: close\r\n\r\n"])])
        add("head-slowloris-25s", [(0, [RL + H]), (25000, ["Connection: close\r\n\r\n"])])
        add("body-short", [(0, [post(100), "a=1"])])
        add("body-with-head-5000", [(0, [post(100000), ["b", 5000]])])
        add("body-750-at-1s", [(0, [post(100000)]), (1000, [["b", 750]])])
        add("body-2000-at-19900", [(0, [post(100000)]), (19900, [["b", 2000]])])
        add("body-complete-at-20400", [(0, [post(2, "Connection: close\r\n")]), (19900, ["a"]), (20400, ["b"])])
        add("body-partial-at-20400", [(0, [post(5, "Connection: close\r\n")]), (19900, ["a"]), (20400, ["b"])])
        add("body-50000-at-1s-then-silence", [(0, [post(100000)]), (1000, [["b", 50000]])], 90000)
        add("body-chunk-framing-counts", [(0, [chunked_head()]), (1000, ["1388\r\n", ["c", 5000], "\r\n"])])
        add("silent-connection", [], 75000)
    else:
        add("silent-connection", [], 90000)
        add("head-partial-request-line", [(0, ["GET / HT"])], 90000)
        add("head-request-line-and-host", [(0, [RL + H])], 90000)
        add("head-first-byte-at-30s", [(30000, ["GET / HT"])], 90000)
        add("head-header-every-10s", [(0, [RL])] + [(10000 * k, [f"X-{k}: a\r\n"]) for k in range(1, 7)], 90000)
        add("head-second-request-partial-at-3s", [(0, [GET]), (3000, ["GET / HT"])], 90000)
        add("keep-alive-idle", [(0, [GET])], 90000)
    return c

def line_cases(product):
    c = []
    def add(i, line):
        c.append({"id": i, "send": [[0, [line + "\r\n" + H + "Connection: close\r\n\r\n"]]], "wait_ms": 3000})
    for i, l in [("space", "GET / HTTP/1.1"), ("tab-after-method", "GET\t/ HTTP/1.1"), ("tab-before-version", "GET /\tHTTP/1.1"),
                 ("tabs", "GET\t/\tHTTP/1.1"), ("space-tab", "GET \t/ HTTP/1.1"), ("trailing-tab", "GET / HTTP/1.1\t"),
                 ("trailing-space", "GET / HTTP/1.1 "), ("leading-space", " GET / HTTP/1.1"), ("double-space", "GET  /  HTTP/1.1"),
                 ("tab-in-target", "GET /a\tb HTTP/1.1"), ("http-0", "GET / HTTP/0"), ("http-1", "GET / HTTP/1"),
                 ("http-2", "GET / HTTP/2"), ("http-3", "GET / HTTP/3"), ("http-3x", "GET / HTTP/3x"), ("http-9", "GET / HTTP/9"),
                 ("http-10", "GET / HTTP/10"), ("http-2-0", "GET / HTTP/2.0"), ("http-2-0x", "GET / HTTP/2.0x"),
                 ("http-10-0", "GET / HTTP/10.0"), ("http-300-0", "GET / HTTP/300.0"), ("http-03", "GET / HTTP/03"),
                 ("http-01-1", "GET / HTTP/01.1"), ("http-1-1-1", "GET / HTTP/1.1.1"), ("http-dot-1", "GET / HTTP/.1"),
                 ("http-9-9", "GET / HTTP/9.9"), ("http-1-10", "GET / HTTP/1.10"), ("lower-http-3", "GET / http/3")]:
        add(i, l)
    return c

def partial_cases(product):
    """One send each and no header block: what the server does with a request line, ended or
    not, before the head ends. Those it keeps waiting on are left open for the whole wait."""
    c = []
    def add(i, text):
        c.append({"id": i, "send": [[0, [text]]], "wait_ms": 3000})
    for i, t in [("open-http-3", "GET / HTTP/3"), ("open-http-2", "GET / HTTP/2"), ("open-http-10", "GET / HTTP/10"),
                 ("open-http-1", "GET / HTTP/1"), ("open-http-x", "GET / HTTP/x"), ("open-http-1-x", "GET / HTTP/1.x"),
                 ("open-http-02", "GET / HTTP/02"), ("open-http-junk", "GET / HTTP/3 junk"), ("open-http-2-0-tab", "GET / HTTP/2.0\t"),
                 ("open-http-2-sp-0", "GET / HTTP/2 0"), ("open-lower-name", "GET / hTTP/2"), ("open-double-space", "GET  /"),
                 ("open-tab-after-method", "GET\t/"), ("open-tab-after-target", "GET /\t"), ("open-trailing-tab", "GET / HTTP/1.1\t"),
                 ("open-lower-method", "get /"), ("open-paren-method", "G(T"), ("open-leading-space", " GET"),
                 ("open-ctl-target", "GET /\x01"), ("open-digit-method", "G1T /"), ("open-bang-method", "G!T /"),
                 ("open-ok", "GET / HTTP/1.1"), ("line-http-3", "GET / HTTP/3\r\n"), ("line-http-x", "GET / HTTP/x\r\n"),
                 ("line-http-1", "GET / HTTP/1\r\n"), ("line-http-1-dot", "GET / HTTP/1.\r\n"), ("line-http-dot-1", "GET / HTTP/.1\r\n"),
                 ("line-http-1-1", "GET / HTTP/1.1\r\n"), ("line-http-2-0", "GET / HTTP/2.0\r\n"), ("line-http-9-9", "GET / HTTP/9.9\r\n"),
                 ("line-http-0-9", "GET / HTTP/0.9\r\n"), ("line-http-1-01", "GET / HTTP/1.01\r\n"), ("line-http-1-10", "GET / HTTP/1.10\r\n"),
                 ("line-http-1-99", "GET / HTTP/1.99\r\n"), ("line-http-1-999", "GET / HTTP/1.999\r\n"), ("line-http-1-1000", "GET / HTTP/1.1000\r\n"),
                 ("line-http-1-000001", "GET / HTTP/1.000001\r\n"), ("line-lower-method", "get / HTTP/1.1\r\n"), ("line-bang-method", "G!T / HTTP/1.1\r\n"),
                 ("line-digit-method", "G1T / HTTP/1.1\r\n"), ("line-underscore-method", "G_T / HTTP/1.1\r\n"), ("line-dash-method", "G-T / HTTP/1.1\r\n"),
                 ("line-double-space", "GET  / HTTP/1.1\r\n"), ("line-tab-after-method", "GET\t/ HTTP/1.1\r\n"), ("line-trailing-tab", "GET / HTTP/1.1\t\r\n"),
                 ("line-lf-http-3", "GET / HTTP/3\n"), ("line-bare-lf", "GET / HTTP/1.1\n"), ("line-bare-lf-first", "\nGET / HTTP/1.1\r\n"), ("head-open-http-3-0", "GET / HTTP/3.0\r\n" + H), ("head-open-http-2", "GET / HTTP/2\r\n" + H),
                 ("line-method-only", "GET\r\n"), ("line-method-space", "GET \r\n")]:
        add(i, t)
    return c

def expect_cases(product):
    c = []
    def add(i, sends):
        c.append({"id": i, "send": [[t, p] for t, p in sends], "wait_ms": 4000})
    E = "Expect: 100-continue\r\nConnection: close\r\n"
    for target, name in [("/", "root"), ("/nothing-here", "missing")]:
        def head(cl):
            return post(cl, E).replace("POST / ", f"POST {target} ")
        add(f"{name}-body-with-head", [(0, [head(17) + "name=test&value=1"])])
        add(f"{name}-body-after-500ms", [(0, [head(17)]), (500, ["name=test&value=1"])])
        add(f"{name}-half-then-rest", [(0, [head(17) + "name=test"]), (500, ["&value=1"])])
    add("root-no-body", [(0, [post(0, E)])])
    add("root-get-body-with-head", [(0, [post(5, E).replace("POST / ", "GET / ") + "hello"])])
    add("root-get-no-length", [(0, [f"GET / HTTP/1.1\r\n{H}{E}\r\n"])])
    add("root-http10-body-with-head", [(0, [post(17, E).replace("HTTP/1.1", "HTTP/1.0") + "name=test&value=1"])])
    return c

def run(addr, case):
    host, port = addr.rsplit(":", 1)
    t0 = time.monotonic()
    s = socket.create_connection((host, int(port)), timeout=10)
    s.settimeout(0.005)
    pending = list(case["send"])
    rx = bytearray()
    events = []
    end = "open"
    end_ms = None
    now = lambda: int(round((time.monotonic() - t0) * 1000))
    while True:
        t = now()
        if pending and t >= pending[0][0]:
            _, parts = pending.pop(0)
            try:
                s.settimeout(10)
                s.sendall(bytes_of(parts))
            except OSError:
                pass
            s.settimeout(0.005)
            continue
        if t >= case["wait_ms"] and not pending:
            break
        try:
            d = s.recv(65536)
            if not d:
                end, end_ms = "fin", now()
                break
            events.append([now(), len(rx), len(d)])
            rx += d
        except socket.timeout:
            pass
        except OSError:
            end, end_ms = "rst", now()
            break
    # Late sends after the server closed are part of the conversation.
    for at, parts in pending:
        time.sleep(max(0, at / 1000 - (time.monotonic() - t0)))
        try:
            s.sendall(bytes_of(parts))
        except OSError:
            pass
    s.close()
    out = {"id": case["id"], "send": case["send"], "end": end, "end_ms": end_ms,
           "first_rx_ms": events[0][0] if events else None, "rx": rx.decode("latin1")}
    return out

if __name__ == "__main__":
    product, addr, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    for what in sys.argv[4:]:
        cases = {"timers": timer_cases, "requestline": line_cases, "partial": partial_cases, "expect": expect_cases}[what](product)
        with ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(lambda c: run(addr, c), cases))
        with open(f"{outdir}/{what}.json", "w") as f:
            json.dump({"product": product, "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases": results}, f, indent=1)
            f.write("\n")
        for r in results:
            status = r["rx"].split("\r\n")[0] if r["rx"].startswith("HTTP/") else (repr(r["rx"][:30]) if r["rx"] else "-")
            print(f'{product:6} {what:12} {r["id"]:38} {r["end"]:4} end={r["end_ms"]} rx@{r["first_rx_ms"]} {status}')
