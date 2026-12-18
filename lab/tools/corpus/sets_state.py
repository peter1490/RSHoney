"""Set http-state (corpus format 2, lab/corpus/FORMAT.md section 2.1): requests built from
an earlier response of the same connection (validators, redirect targets), client half-close
(`shutdown`), and first requests after a server start (`fresh_server`).

Nothing here states what a server answers: the probes only ask. Every value a later request
carries comes from the bytes the reference sent earlier in the run (`recv.extract`).
"""

from __future__ import annotations

from gen_lib import HOST, RC, probe, rc, recv, req, send, shutdown

# Validators and redirect targets, as a client reads them (header names case-insensitive).
ETAG = r'(?mi)^ETag:[ \t]*((?:W/)?"[^"\r\n]*")'
LAST_MODIFIED = r"(?mi)^Last-Modified:[ \t]*([^\r\n]+)"
LOCATION_PATH = r"(?mi)^Location:[ \t]*(?:https?://[^/\r\n]*)?(/[^\r\n]*)"

KEEP = None  # no Connection header: HTTP/1.1 keep-alive


def ri_extract(**extract) -> dict:
    """Read until idle, extracting `extract` (variable -> regular expression)."""
    return {"until": "idle", "idle_ms": 1500, "timeout_ms": 10000, "extract": extract}


def revalidate():
    c = ["state", "class:revalidate"]
    return [
        probe("etag-if-none-match", "GET /robots.txt, then the same with If-None-Match: the ETag it returned",
              c, send(req(target="/robots.txt", conn=KEEP)), recv(ri_extract(etag=ETAG)),
              send(req(target="/robots.txt", headers=["If-None-Match: {{var.etag}}"])), recv(RC)),
        probe("etag-if-none-match-list", "If-None-Match listing another tag first, then the returned ETag",
              c, send(req(target="/robots.txt", conn=KEEP)), recv(ri_extract(etag=ETAG)),
              send(req(target="/robots.txt", headers=['If-None-Match: "rsh-other", {{var.etag}}'])), recv(RC)),
        probe("etag-if-match", "GET /robots.txt with If-Match: the returned ETag",
              c, send(req(target="/robots.txt", conn=KEEP)), recv(ri_extract(etag=ETAG)),
              send(req(target="/robots.txt", headers=["If-Match: {{var.etag}}"])), recv(RC)),
        probe("last-modified-if-modified-since", "GET /robots.txt, then If-Modified-Since: its Last-Modified",
              c, send(req(target="/robots.txt", conn=KEEP)), recv(ri_extract(lastmod=LAST_MODIFIED)),
              send(req(target="/robots.txt", headers=["If-Modified-Since: {{var.lastmod}}"])), recv(RC)),
        probe("last-modified-if-unmodified-since", "If-Unmodified-Since: the returned Last-Modified",
              c, send(req(target="/robots.txt", conn=KEEP)), recv(ri_extract(lastmod=LAST_MODIFIED)),
              send(req(target="/robots.txt", headers=["If-Unmodified-Since: {{var.lastmod}}"])), recv(RC)),
        probe("if-range-etag", "Range bytes=0-9 with If-Range: the returned ETag",
              c, send(req(target="/robots.txt", conn=KEEP)), recv(ri_extract(etag=ETAG)),
              send(req(target="/robots.txt", headers=["Range: bytes=0-9", "If-Range: {{var.etag}}"])), recv(RC)),
        probe("if-range-date", "Range bytes=0-9 with If-Range: the returned Last-Modified",
              c, send(req(target="/robots.txt", conn=KEEP)), recv(ri_extract(lastmod=LAST_MODIFIED)),
              send(req(target="/robots.txt", headers=["Range: bytes=0-9", "If-Range: {{var.lastmod}}"])),
              recv(RC)),
        probe("head-etag-then-get", "HEAD /robots.txt, then GET with If-None-Match: the ETag the HEAD returned",
              c, send(req(method="HEAD", target="/robots.txt", conn=KEEP)), recv(ri_extract(etag=ETAG)),
              send(req(target="/robots.txt", headers=["If-None-Match: {{var.etag}}"])), recv(RC)),
        probe("root-etag-if-none-match", "GET /, then If-None-Match: the ETag it returned (when it returns one)",
              c, send(req(target="/", conn=KEEP)), recv(ri_extract(etag=ETAG)),
              send(req(target="/", headers=["If-None-Match: {{var.etag}}"])), recv(RC)),
    ]


def redirect():
    c = ["state", "class:redirect-follow"]
    return [
        probe("follow-directory-redirect", "GET /downloads without the slash, then GET the Location path",
              c, send(req(target="/downloads", conn=KEEP)), recv(ri_extract(loc=LOCATION_PATH)),
              send(req(target="{{var.loc}}")), recv(RC)),
        probe("follow-admin-redirect", "GET /wp-admin/, then GET the Location path (log-in redirects)",
              c, send(req(target="/wp-admin/", conn=KEEP)), recv(ri_extract(loc=LOCATION_PATH)),
              send(req(target="{{var.loc}}")), recv(RC)),
    ]


def half_close():
    c = ["state", "class:half-close"]
    until_close = rc(10000)
    return [
        probe("half-close-after-get", "GET / (keep-alive), then the client half-closes before reading",
              c, send(req(target="/", conn=KEEP)), shutdown(), recv(until_close)),
        probe("half-close-after-get-close", "GET / with Connection: close, then half-close",
              c, send(req(target="/")), shutdown(), recv(until_close)),
        probe("half-close-pipelined", "Two pipelined GETs, then half-close",
              c, send(req(target="/robots.txt", conn=KEEP) + req(target="/", conn=KEEP)), shutdown(),
              recv(until_close)),
        probe("half-close-partial-head", "A request line and Host but no empty line, then half-close",
              c, send(f"GET / HTTP/1.1\r\nHost: {HOST}\r\n"), shutdown(), recv(until_close)),
        probe("half-close-partial-request-line", "Part of a request line, then half-close",
              c, send("GET /index"), shutdown(), recv(until_close)),
        probe("half-close-short-body", "POST declaring 10 body bytes, 5 sent, then half-close",
              c + ["malformed"], send(req(method="POST", target="/", headers=["Content-Type: text/plain", "Content-Length: 10"],
                          body="hello", auto_length=False)), shutdown(), recv(until_close)),
        probe("half-close-after-response", "GET / (keep-alive), read the answer, then half-close the idle connection",
              c, send(req(target="/", conn=KEEP)), recv({"until": "idle", "idle_ms": 1500, "timeout_ms": 10000}),
              shutdown(), recv(until_close)),
        probe("half-close-immediately", "Connect and half-close at once, without a byte",
              c, shutdown(), recv(until_close)),
    ]


def fresh():
    c = ["state", "class:fresh-start"]
    return [
        probe("fresh-get-root", "GET / as the first request after the server started",
              c, send(req(target="/")), recv(RC), fresh_server=True),
        probe("fresh-get-robots", "GET /robots.txt as the first request after the server started",
              c, send(req(target="/robots.txt")), recv(RC), fresh_server=True),
        probe("fresh-get-missing", "GET of a missing path as the first request after the server started",
              c, send(req(target="/{{rand.alnum:12}}.html")), recv(RC), fresh_server=True),
    ]


def sets():
    d = {"transport": "tcp", "service": "http"}
    return {
        "http-state": {
            "revalidate.yaml": ("Conditional requests carrying validators the server returned earlier on the "
                                "connection", d, revalidate()),
            "redirect.yaml": ("Requests for the Location path the server returned earlier on the connection", d,
                              redirect()),
            "half-close.yaml": ("Client half-close (shutdown) after complete, pipelined and partial requests", d,
                                half_close()),
            "fresh.yaml": ("First requests after a server start (fresh_server: the capture restarts the "
                           "reference before each run)", d, fresh()),
        },
    }
