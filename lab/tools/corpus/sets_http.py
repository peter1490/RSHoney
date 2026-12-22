"""HTTP probe sets: http-core, http-malformed, http-class.

Every probe is one TCP (or TLS) connection. Paths refer to the persona sites in
lab/refs/_shared/personas/<persona>/site/, which both nginx and httpd
references serve, so the same probe hits an existing file on every web target.
Probes never try to leave the document root: "traversal" probes resolve
inside it and only test path normalisation.
"""

from __future__ import annotations

from gen_lib import (
    ACCEPT_HTML, HOST, RC, RI, UA, b, chunked, close, form, probe, rc, recv, req, ri, send,
    send_hex, shutdown, simple, sleep, starttls,
)

CURL_UA = "curl/8.17.0"


def G(pid, desc, tags, path="/", r=None, transport=None, service=None, **kw):
    """One request (default GET, Connection: close) and read until close."""
    over = {}
    if transport:
        over["transport"] = transport
    if service:
        over["service"] = service
    return simple(pid, desc, tags, req(target=path, **kw), r, **over)


def raw(pid, desc, tags, payload, r=None, **over):
    return simple(pid, desc, tags, payload, r or RC, **over)


def tls_client_hello() -> bytes:
    """A fixed TLS 1.2 ClientHello without SNI (deterministic random)."""
    import struct
    suites = [0xC02F, 0xC030, 0xC02B, 0xC02C, 0x009E, 0x009C, 0x002F, 0x0035, 0x00FF]
    ext = b""
    ext += struct.pack(">HH", 0x000A, 6) + struct.pack(">H", 4) + struct.pack(">HH", 0x001D, 0x0017)
    ext += struct.pack(">HH", 0x000B, 2) + b"\x01\x00"
    sigs = [0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501]
    ext += struct.pack(">HH", 0x000D, 2 + 2 * len(sigs)) + struct.pack(">H", 2 * len(sigs)) + b"".join(
        struct.pack(">H", s) for s in sigs)
    body = (b"\x03\x03" + bytes(range(0x20, 0x40)) + b"\x00"
            + struct.pack(">H", 2 * len(suites)) + b"".join(struct.pack(">H", s) for s in suites)
            + b"\x01\x00" + struct.pack(">H", len(ext)) + ext)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_SETTINGS = bytes.fromhex("000012040000000000" "000100001000" "000300000064" "000400010000")


# =====================================================================
# http-core
# =====================================================================

def core_baseline():
    T = ["baseline"]
    P = [
        G("get-root", "GET / as a desktop browser sends it", T + ["class:root"], "/",
          accept=ACCEPT_HTML, headers=["Accept-Language: en-GB,en;q=0.5", "Accept-Encoding: gzip, deflate, br, zstd",
                                       "Upgrade-Insecure-Requests: 1", "Sec-Fetch-Dest: document",
                                       "Sec-Fetch-Mode: navigate", "Sec-Fetch-Site: none", "Priority: u=0, i"]),
        G("get-root-minimal", "GET / with only a Host header", T + ["class:root"], "/", ua=None, accept=None, conn=None,
          r=ri()),
        G("get-root-curl", "GET / as curl sends it", T + ["class:root"], "/", ua=CURL_UA, conn=None, r=ri()),
        G("head-root", "HEAD /", T + ["class:root"], "/", method="HEAD"),
        G("get-index-html", "GET /index.html (the directory index by name)", T + ["class:static"], "/index.html"),
        G("get-about", "GET a second HTML page", T + ["class:static"], "/about.html"),
        G("get-contact", "GET a third HTML page", T + ["class:static"], "/contact.html"),
        G("get-robots", "GET /robots.txt", T + ["class:static"], "/robots.txt"),
        G("get-favicon", "GET /favicon.ico (binary, image/x-icon or vnd.microsoft.icon)", T + ["class:static"],
          "/favicon.ico", accept="image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5"),
        G("get-sitemap", "GET /sitemap.xml", T + ["class:static"], "/sitemap.xml"),
        G("get-security-txt", "GET /.well-known/security.txt (dot directory)", T + ["class:static"],
          "/.well-known/security.txt"),
        G("get-css", "GET a stylesheet", T + ["class:static"], "/assets/css/site.css", accept="text/css,*/*;q=0.1"),
        G("get-js", "GET a script (MIME type of .js differs between servers)", T + ["class:static"],
          "/assets/js/site.js"),
        G("get-svg", "GET an SVG image", T + ["class:static"], "/assets/img/logo.svg"),
        G("get-csv", "GET a CSV download (MIME type for .csv)", T + ["class:static"], "/downloads/price-list-2026.csv"),
        G("get-txt", "GET a text download", T + ["class:static"], "/downloads/terms.txt"),
        G("get-dir-no-slash", "GET a directory without trailing slash: redirect and its Location form",
          T + ["class:dir-redirect"], "/docs"),
        G("get-dir-no-slash-query", "Directory redirect keeps or drops the query string",
          T + ["class:dir-redirect"], "/docs?x=1"),
        G("get-dir-index", "GET a directory with index.html", T + ["class:static"], "/docs/"),
        G("get-page-in-dir", "GET a page in a subdirectory", T + ["class:static"], "/docs/getting-started.html"),
        G("get-autoindex", "GET a directory listing (autoindex)", T + ["class:autoindex"], "/downloads/"),
        G("get-autoindex-sub", "GET a nested directory listing", T + ["class:autoindex"], "/downloads/archive/"),
        G("get-autoindex-no-slash", "Directory listing without trailing slash: redirect",
          T + ["class:dir-redirect"], "/downloads"),
        G("get-404-fixed", "GET a fixed missing page", T + ["class:notfound"], "/no-such-page.html"),
        G("get-404-dir", "GET a missing directory", T + ["class:notfound"], "/no-such-dir/"),
        G("head-404", "HEAD a missing page", T + ["class:notfound"], "/no-such-page.html", method="HEAD"),
        G("get-404-no-ext", "GET a missing path without extension", T + ["class:notfound"], "/no-such-thing"),
        G("get-root-query", "GET / with a query string", T + ["class:root"], "/?q=test"),
    ]
    return P


def core_methods():
    T = ["method"]
    body = form(name="test", value="1")
    P = [
        G("options-root", "OPTIONS / (Allow header, or not)", T, "/", method="OPTIONS"),
        G("options-star", "OPTIONS * (server-wide)", T, "*", method="OPTIONS"),
        G("options-static", "OPTIONS on a static file", T, "/robots.txt", method="OPTIONS"),
        G("post-root", "POST a form to /", T, "/", method="POST",
          headers=["Content-Type: application/x-www-form-urlencoded"], body=body),
        G("post-static", "POST to a static file (405 or 200)", T, "/robots.txt", method="POST",
          headers=["Content-Type: application/x-www-form-urlencoded"], body=body),
        G("post-404", "POST to a missing path", T, "/no-such-page.html", method="POST",
          headers=["Content-Type: application/x-www-form-urlencoded"], body=body),
        G("post-no-length", "POST without Content-Length or Transfer-Encoding", T, "/", method="POST",
          headers=["Content-Type: application/x-www-form-urlencoded"]),
        G("post-empty", "POST with Content-Length: 0", T, "/", method="POST", headers=["Content-Length: 0"]),
        G("post-chunked", "POST with a valid chunked body", T, "/", method="POST",
          headers=["Content-Type: application/x-www-form-urlencoded", "Transfer-Encoding: chunked"],
          body=chunked("name=test", "&v=1")),
        probe("post-expect-100", "POST with Expect: 100-continue, body sent after the interim reply", T,
              send(req("POST", "/", headers=["Content-Type: application/x-www-form-urlencoded",
                                               f"Content-Length: {len(body)}", "Expect: 100-continue"])),
              recv(ri(1000, 3000)), send(body), recv(RC)),
        G("put-file", "PUT a new file (method not allowed on static servers)", T, "/upload-test.txt", method="PUT",
          headers=["Content-Type: text/plain"], body="hello\n"),
        G("put-root", "PUT /", T, "/", method="PUT", headers=["Content-Type: text/plain"], body="hello\n"),
        G("delete-file", "DELETE an existing file", T, "/robots.txt", method="DELETE"),
        G("patch-root", "PATCH /", T, "/", method="PATCH", headers=["Content-Type: application/json"], body="{}"),
        G("trace-root", "TRACE / (echo or 405; reflects request headers when enabled)", T, "/", method="TRACE",
          headers=["X-Probe: trace-reflection"]),
        G("trace-max-forwards", "TRACE with Max-Forwards: 0", T, "/", method="TRACE", headers=["Max-Forwards: 0"]),
        G("connect-external", "CONNECT to an outside host (open proxy check)", T, "www.example.com:443",
          method="CONNECT", host="www.example.com:443"),
        G("connect-self", "CONNECT to the server itself", T, "127.0.0.1:80", method="CONNECT", host="127.0.0.1:80"),
        G("propfind-root", "WebDAV PROPFIND / (Depth 1)", T + ["class:webdav"], "/", method="PROPFIND",
          headers=["Depth: 1", "Content-Type: application/xml"],
          body='<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><allprop/></propfind>'),
        G("propfind-no-body", "WebDAV PROPFIND / without a body", T + ["class:webdav"], "/", method="PROPFIND",
          headers=["Depth: 0"]),
        G("mkcol", "WebDAV MKCOL", T + ["class:webdav"], "/newdir/", method="MKCOL"),
        G("copy", "WebDAV COPY", T + ["class:webdav"], "/robots.txt", method="COPY",
          headers=[f"Destination: http://{HOST}/robots-copy.txt"]),
        G("move", "WebDAV MOVE", T + ["class:webdav"], "/robots.txt", method="MOVE",
          headers=[f"Destination: http://{HOST}/robots-moved.txt"]),
        G("lock", "WebDAV LOCK", T + ["class:webdav"], "/robots.txt", method="LOCK",
          headers=["Content-Type: application/xml", "Timeout: Second-60"],
          body='<?xml version="1.0"?><lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope>'
               '<locktype><write/></locktype></lockinfo>'),
        G("unlock", "WebDAV UNLOCK", T + ["class:webdav"], "/robots.txt", method="UNLOCK",
          headers=["Lock-Token: <opaquelocktoken:00000000-0000-0000-0000-000000000000>"]),
        G("search", "SEARCH method", T + ["class:webdav"], "/", method="SEARCH"),
        G("method-unknown", "Unknown but well-formed method", T + ["class:bad-method"], "/", method="FOO"),
        G("method-brew", "HTCPCP BREW", T + ["class:bad-method"], "/", method="BREW"),
        G("method-lowercase", "Lower-case get (methods are case-sensitive)", T + ["class:bad-method"], "/",
          method="get"),
        G("method-mixed-case", "Mixed-case GeT", T + ["class:bad-method"], "/", method="GeT"),
        G("method-digits", "Method token with digits", T + ["class:bad-method"], "/", method="G3T"),
        G("method-long", "64-character method token", T + ["class:bad-method"], "/", method="A" * 64),
        G("get-with-body", "GET with a Content-Length body", T, "/", headers=["Content-Type: text/plain"],
          body="body-on-get"),
        G("head-with-body", "HEAD with a Content-Length body", T, "/", method="HEAD",
          headers=["Content-Type: text/plain"], body="body-on-head"),
    ]
    return P


def core_conditional():
    T = ["conditional"]
    p = "/robots.txt"
    P = [
        G("inm-star", "If-None-Match: * on an existing file", T, p, headers=["If-None-Match: *"]),
        G("inm-wrong", "If-None-Match with a non-matching strong ETag", T, p, headers=['If-None-Match: "0-0"']),
        G("inm-weak", "If-None-Match with a weak ETag", T, p, headers=['If-None-Match: W/"0-0"']),
        G("inm-list", "If-None-Match with a list", T, p, headers=['If-None-Match: "a", "b", W/"c"']),
        G("inm-unquoted", "If-None-Match with an unquoted value", T, p, headers=["If-None-Match: abc"]),
        G("ims-future", "If-Modified-Since far in the future (nginx: exact match only by default)", T, p,
          headers=["If-Modified-Since: Thu, 01 Jan 2099 00:00:00 GMT"]),
        G("ims-past", "If-Modified-Since in the past", T, p, headers=["If-Modified-Since: Sun, 06 Nov 1994 08:49:37 GMT"]),
        G("ims-epoch", "If-Modified-Since at the epoch", T, p, headers=["If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT"]),
        G("ims-rfc850", "If-Modified-Since in RFC 850 form", T, p,
          headers=["If-Modified-Since: Sunday, 06-Nov-94 08:49:37 GMT"]),
        G("ims-asctime", "If-Modified-Since in asctime form", T, p, headers=["If-Modified-Since: Sun Nov  6 08:49:37 1994"]),
        G("ims-invalid", "If-Modified-Since with an unparsable date", T, p, headers=["If-Modified-Since: yesterday"]),
        G("ims-persona-a", "If-Modified-Since equal to persona A content time (304 on A only)", T, p,
          headers=["If-Modified-Since: Sat, 14 Mar 2026 09:26:53 GMT"]),
        G("ims-persona-b", "If-Modified-Since equal to persona B content time (304 on B only)", T, p,
          headers=["If-Modified-Since: Sun, 02 Nov 2025 17:05:41 GMT"]),
        G("ims-on-dir", "If-Modified-Since on a directory listing", T, "/downloads/",
          headers=["If-Modified-Since: Thu, 01 Jan 2099 00:00:00 GMT"]),
        G("ius-past", "If-Unmodified-Since in the past (412)", T, p, headers=["If-Unmodified-Since: Sun, 06 Nov 1994 08:49:37 GMT"]),
        G("ius-future", "If-Unmodified-Since in the future", T, p, headers=["If-Unmodified-Since: Thu, 01 Jan 2099 00:00:00 GMT"]),
        G("im-star", "If-Match: * on an existing file", T, p, headers=["If-Match: *"]),
        G("im-wrong", "If-Match with a non-matching ETag (412)", T, p, headers=['If-Match: "0-0"']),
        G("im-on-404", "If-Match: * on a missing file", T, "/no-such-page.html", headers=["If-Match: *"]),
        G("range-first", "Range bytes=0-9", T + ["class:range"], p, headers=["Range: bytes=0-9"]),
        G("range-suffix", "Range bytes=-10", T + ["class:range"], p, headers=["Range: bytes=-10"]),
        G("range-open", "Range bytes=10-", T + ["class:range"], p, headers=["Range: bytes=10-"]),
        G("range-multi", "Two ranges: multipart/byteranges with a server-chosen boundary", T + ["class:range"], p,
          headers=["Range: bytes=0-0,5-9"]),
        G("range-many", "Twenty overlapping ranges (servers merge, refuse or ignore)", T + ["class:range"], p,
          headers=["Range: bytes=" + ",".join(["0-1"] * 20)]),
        G("range-unsatisfiable", "Range beyond the end (416 and Content-Range form)", T + ["class:range"], p,
          headers=["Range: bytes=99999999-"]),
        G("range-invalid", "Range with an invalid spec", T + ["class:range"], p, headers=["Range: bytes=abc"]),
        G("range-reversed", "Range with first > last", T + ["class:range"], p, headers=["Range: bytes=9-0"]),
        G("range-unit", "Range with an unknown unit", T + ["class:range"], p, headers=["Range: items=0-1"]),
        G("range-head", "HEAD with Range", T + ["class:range"], p, method="HEAD", headers=["Range: bytes=0-9"]),
        G("range-on-dir", "Range on a directory listing", T + ["class:range"], "/downloads/", headers=["Range: bytes=0-9"]),
        G("range-on-404", "Range on a missing file", T + ["class:range"], "/no-such-page.html",
          headers=["Range: bytes=0-9"]),
        G("if-range-wrong", "If-Range with a non-matching ETag: full 200", T + ["class:range"], p,
          headers=["Range: bytes=0-9", 'If-Range: "0-0"']),
        G("if-range-date", "If-Range with an old date: full 200", T + ["class:range"], p,
          headers=["Range: bytes=0-9", "If-Range: Sun, 06 Nov 1994 08:49:37 GMT"]),
    ]
    return P


def core_connection():
    T = ["connection"]
    ka = req(target="/robots.txt", conn="keep-alive")
    P = [
        probe("keepalive-two", "Two requests on one keep-alive connection", T,
              send(ka), recv(ri()), send(req(target="/favicon.ico")), recv(RC)),
        probe("keepalive-default-11", "HTTP/1.1 without Connection header: second request on the same connection",
              T, send(req(target="/robots.txt", conn=None)), recv(ri()), send(req(target="/")), recv(RC)),
        raw("pipeline-two", "Two pipelined requests in one write", T,
            req(target="/robots.txt", conn="keep-alive") + req(target="/favicon.ico")),
        raw("pipeline-three", "Three pipelined requests including a 404", T,
            req(target="/robots.txt", conn="keep-alive") + req(target="/no-such-page.html", conn="keep-alive")
            + req(target="/")),
        raw("pipeline-head-get", "Pipelined HEAD then GET (HEAD must not carry a body)", T,
            req("HEAD", "/", conn="keep-alive") + req(target="/robots.txt")),
        raw("pipeline-120", "120 pipelined requests: shows the per-connection request limit", T + ["class:limits"],
            "".join(req(target="/robots.txt", conn="keep-alive", ua=None, accept=None) for _ in range(119))
            + req(target="/robots.txt", ua=None, accept=None), r=rc(30000)),
        G("http10-no-host", "HTTP/1.0 without Host", T + ["class:version"], "/", version="HTTP/1.0", host=None,
          conn=None),
        G("http10-host", "HTTP/1.0 with Host", T + ["class:version"], "/", version="HTTP/1.0", conn=None),
        probe("http10-keepalive", "HTTP/1.0 with Connection: keep-alive, then a second request", T + ["class:version"],
              send(req(target="/robots.txt", version="HTTP/1.0", conn="keep-alive")), recv(ri()),
              send(req(target="/", version="HTTP/1.0", conn=None)), recv(RC)),
        raw("http09", "HTTP/0.9 simple request", T + ["class:version"], "GET /\r\n"),
        G("http11-no-host", "HTTP/1.1 without Host (400 expected)", T + ["class:version"], "/", host=None),
        G("connection-upper", "Connection: CLOSE in upper case", T, "/robots.txt", conn="CLOSE"),
        G("connection-list", "Connection: keep-alive, close", T, "/robots.txt", conn="keep-alive, close"),
        G("te-trailers", "TE: trailers request header", T, "/robots.txt", headers=["TE: trailers"]),
        probe("keepalive-timeout", "Keep-alive connection left idle: when and how the server closes it",
              T + ["class:timeout"], send(ka), recv(ri()), recv(rc(90000))),
        probe("half-close-after-request", "Client half-closes right after the request, then reads the answer",
              T, send(req(target="/robots.txt", conn="keep-alive")), shutdown(), recv(rc(10000))),
    ]
    return P


def core_host():
    T = ["host"]
    P = [
        G("host-empty", "Empty Host header", T, "/", host=""),
        G("host-addr", "Host is the IP address connected to", T, "/", host="{{target.addr}}"),
        G("host-addr-port", "Host is address:port", T, "/", host="{{target.addr}}:{{target.port}}"),
        G("host-localhost", "Host: localhost", T, "/", host="localhost"),
        G("host-unknown", "Host is an unknown name (default server)", T, "/", host="unknown.invalid"),
        G("host-random", "Host is a random name", T, "/", host="{{rand.alnum:10}}.example.com"),
        G("host-port-mismatch", "Host with another port", T, "/", host=HOST + ":8080"),
        G("host-port-empty", "Host with an empty port", T, "/", host=HOST + ":"),
        G("host-port-invalid", "Host with a non-numeric port", T, "/", host=HOST + ":abc"),
        G("host-trailing-dot", "Host with a trailing dot", T, "/", host=HOST + "."),
        G("host-upper", "Host in upper case (fixed name)", T, "/", host="WWW.EXAMPLE.COM"),
        G("host-userinfo", "Host with userinfo", T, "/", host="user@" + HOST),
        G("host-ipv6", "Host is an IPv6 literal", T, "/", host="[::1]"),
        G("host-ipv6-unbracketed", "Host is an unbracketed IPv6 literal", T, "/", host="::1"),
        G("host-space", "Host containing a space", T, "/", host="a b"),
        G("host-underscore", "Host containing an underscore", T, "/", host="exa_mple.com"),
        G("host-slash", "Host containing a path", T, "/", host=HOST + "/x"),
        G("host-dotdot", "Host made of dot segments", T, "/", host=".."),
        G("host-long", "Host of 300 characters", T, "/", host="{{rand.alnum:250}}.example.com"),
        raw("host-duplicate", "Two Host headers with different values (400 expected)", T,
            f"GET / HTTP/1.1\r\nHost: {HOST}\r\nHost: other.invalid\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n"),
        raw("host-duplicate-same", "Two identical Host headers", T,
            f"GET / HTTP/1.1\r\nHost: {HOST}\r\nHost: {HOST}\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n"),
        G("absolute-uri-self", "Absolute URI naming this host", T + ["class:absolute-uri"], f"http://{HOST}/robots.txt"),
        G("absolute-uri-other-host", "Absolute URI that disagrees with Host (URI wins per RFC 9112)",
          T + ["class:absolute-uri"], f"http://other.invalid/robots.txt"),
        G("absolute-uri-proxy", "Absolute URI to an outside site (open proxy check)", T + ["class:absolute-uri"],
          "http://www.example.com/", host="www.example.com"),
        G("absolute-uri-https", "Absolute URI with https scheme on the plain port", T + ["class:absolute-uri"],
          f"https://{HOST}/"),
        G("absolute-uri-ftp", "Absolute URI with an ftp scheme", T + ["class:absolute-uri"], f"ftp://{HOST}/"),
        G("absolute-uri-no-path", "Absolute URI without a path", T + ["class:absolute-uri"], f"http://{HOST}"),
        G("absolute-uri-host-missing", "Absolute URI and no Host header", T + ["class:absolute-uri"],
          f"http://{HOST}/", host=None),
        G("authority-form-get", "Authority-form target with GET", T + ["class:absolute-uri"], f"{HOST}:80"),
    ]
    return P


def core_negotiation():
    T = ["negotiation"]
    css = "/assets/css/site.css"
    P = [
        G("ae-gzip", "Accept-Encoding: gzip on a stylesheet", T, css, headers=["Accept-Encoding: gzip"]),
        G("ae-gzip-html", "Accept-Encoding: gzip on the home page", T, "/", headers=["Accept-Encoding: gzip"]),
        G("ae-br", "Accept-Encoding: br", T, css, headers=["Accept-Encoding: br"]),
        G("ae-identity-refused", "Accept-Encoding refuses identity (406 or ignored)", T, css,
          headers=["Accept-Encoding: identity;q=0, *;q=0"]),
        G("ae-star", "Accept-Encoding: *", T, css, headers=["Accept-Encoding: *"]),
        G("accept-language-fr", "Accept-Language: fr", T, "/", headers=["Accept-Language: fr-FR,fr;q=0.9"]),
        G("accept-json-404", "Accept: application/json on a missing path (error page type)", T, "/no-such-page.html",
          accept="application/json"),
        G("accept-none", "No Accept header", T, "/", accept=None),
        G("accept-bogus", "Accept with an unknown type only", T, "/", accept="application/x-rshlab"),
        # Connection: Upgrade (not close): a server that ignores the upgrade keeps the connection,
        # so these read until idle rather than until close.
        G("upgrade-websocket", "WebSocket upgrade request on a static site", T, "/", conn="Upgrade", r=ri(),
          headers=["Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="]),
        G("upgrade-h2c", "HTTP/1.1 Upgrade to h2c", T, "/", conn="Upgrade, HTTP2-Settings", r=ri(),
          headers=["Upgrade: h2c", "HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA"]),
        G("upgrade-tls", "Upgrade: TLS/1.0 (RFC 2817)", T, "/", conn="Upgrade", r=ri(), headers=["Upgrade: TLS/1.0"]),
        probe("h2-prior-knowledge", "HTTP/2 connection preface on the plain port", T,
              send_hex(H2_PREFACE + H2_SETTINGS), recv(RC)),
        G("cache-control-no-cache", "Cache-Control: no-cache and Pragma: no-cache", T, "/",
          headers=["Cache-Control: no-cache", "Pragma: no-cache"]),
        G("forwarded-headers", "X-Forwarded-For, X-Real-IP and Forwarded on a static page", T, "/",
          headers=["X-Forwarded-For: 203.0.113.7", "X-Real-IP: 203.0.113.7", "Forwarded: for=203.0.113.7;proto=https"]),
        G("cookie-sent", "Request with cookies on a static page", T, "/", headers=["Cookie: session=abc; theme=dark"]),
        G("referer", "Request with a Referer", T, "/", headers=["Referer: https://www.google.com/"]),
        G("dnt-gpc", "DNT and Sec-GPC headers", T, "/", headers=["DNT: 1", "Sec-GPC: 1"]),
    ]
    return P


def core_tls():
    T = ["tls"]
    over = dict(transport="tls", service="https")
    P = [
        G("tls-get-root", "GET / over TLS", T + ["class:root"], "/", accept=ACCEPT_HTML, **over),
        G("tls-head-root", "HEAD / over TLS", T + ["class:root"], "/", method="HEAD", **over),
        G("tls-get-robots", "GET /robots.txt over TLS", T + ["class:static"], "/robots.txt", **over),
        G("tls-get-404", "GET a missing page over TLS", T + ["class:notfound"], "/no-such-page.html", **over),
        G("tls-dir-redirect", "Directory redirect over TLS (scheme in Location)", T + ["class:dir-redirect"], "/docs",
          **over),
        G("tls-autoindex", "Directory listing over TLS", T + ["class:autoindex"], "/downloads/", **over),
        G("tls-options", "OPTIONS / over TLS", T, "/", method="OPTIONS", **over),
        G("tls-http10-no-host", "HTTP/1.0 without Host over TLS", T, "/", version="HTTP/1.0", host=None, conn=None,
          **over),
        G("tls-host-mismatch", "Host differs from SNI (421 or default vhost)", T, "/", host="other.invalid", **over),
        G("tls-no-host", "HTTP/1.1 without Host over TLS", T, "/", host=None, **over),
        probe("tls-keepalive-two", "Two requests on one TLS keep-alive connection", T,
              send(req(target="/robots.txt", conn="keep-alive")), recv(ri()), send(req(target="/")), recv(RC), **over),
        probe("tls-sni-other", "TLS with an SNI that no virtual host serves", T,
              starttls(sni="other.invalid"), send(req(target="/")), recv(RC), transport="tcp"),
        probe("tls-sni-addr-like", "TLS with SNI set to localhost", T,
              starttls(sni="localhost"), send(req(target="/")), recv(RC), transport="tcp"),
        raw("tls-plain-http", "Plain HTTP request sent to the TLS port", T + ["class:wrong-protocol"],
            req(target="/"), transport="tcp"),
        raw("tls-plain-http10", "Plain HTTP/1.0 request sent to the TLS port", T + ["class:wrong-protocol"],
            "GET / HTTP/1.0\r\n\r\n", transport="tcp"),
        probe("tls-clienthello-no-sni", "Fixed TLS 1.2 ClientHello without SNI, raw: ServerHello and certificate",
              T, send_hex(tls_client_hello()), recv(ri()), transport="tcp"),
        probe("tls-garbage", "Non-TLS binary bytes on the TLS port", T + ["class:wrong-protocol"],
              send_hex(bytes(range(0, 64))), recv(RC), transport="tcp"),
        probe("tls-idle", "TCP connect to the TLS port and say nothing", T + ["class:timeout"],
              recv(rc(90000)), transport="tcp"),
    ]
    return P


# =====================================================================
# http-malformed  (docs/03 §5 "Malformed and edge input")
# =====================================================================

def mal_request_line():
    T = ["malformed", "class:request-line"]
    h = f"Host: {HOST}\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n"
    rl = lambda line: line + "\r\n" + h  # noqa: E731
    cases = [
        ("version-http12", "Version HTTP/1.2", "GET / HTTP/1.2"),
        ("version-http20-text", "Version HTTP/2.0 in a text request line", "GET / HTTP/2.0"),
        ("version-http3", "Version HTTP/3", "GET / HTTP/3"),
        ("version-http09-explicit", "Version HTTP/0.9 spelled out", "GET / HTTP/0.9"),
        ("version-lowercase", "Version in lower case", "GET / http/1.1"),
        ("version-garbage", "Version token HTTX/1.1", "GET / HTTX/1.1"),
        ("version-no-minor", "Version HTTP/1", "GET / HTTP/1"),
        ("version-big", "Version HTTP/9.9", "GET / HTTP/9.9"),
        ("version-two-digit-minor", "Version HTTP/1.10", "GET / HTTP/1.10"),
        ("version-leading-zero", "Version HTTP/01.1", "GET / HTTP/01.1"),
        ("version-trailing-space", "Trailing space after the version", "GET / HTTP/1.1 "),
        ("version-extra-token", "Extra token after the version", "GET / HTTP/1.1 extra"),
        ("double-space", "Double spaces between tokens", "GET  /  HTTP/1.1"),
        ("tab-separator", "Tabs between tokens", "GET\t/\tHTTP/1.1"),
        ("leading-space", "Leading space before the method", " GET / HTTP/1.1"),
        ("uri-missing", "Request line without a target", "GET HTTP/1.1"),
        ("uri-star-get", "GET *", "GET * HTTP/1.1"),
        ("uri-no-slash", "Origin-form without a leading slash", "GET robots.txt HTTP/1.1"),
        ("uri-space", "Unencoded space in the target", "GET /docs/getting started.html HTTP/1.1"),
        ("uri-nul", "NUL byte in the target", "GET /robots.txt\x00.html HTTP/1.1"),
        ("uri-ctl", "Control byte 0x01 in the target", "GET /robots\x01.txt HTTP/1.1"),
        ("uri-del", "DEL byte in the target", "GET /robots\x7f.txt HTTP/1.1"),
        ("uri-high-byte", "Raw 0xff byte in the target", "GET /\xff HTTP/1.1"),
        ("uri-utf8", "Raw UTF-8 in the target", "GET /caf\xc3\xa9 HTTP/1.1"),
        ("uri-fragment", "Fragment in the target", "GET /robots.txt#frag HTTP/1.1"),
        ("uri-scheme-relative", "Scheme-relative target //host/", "GET //www.example.com/ HTTP/1.1"),
        ("uri-backslash", "Backslash in the target", "GET /docs\\index.html HTTP/1.1"),
        ("method-only", "Method only", "GET"),
        ("method-nul", "NUL inside the method", "G\x00ET / HTTP/1.1"),
        ("method-with-slash", "Method containing a slash", "GE/T / HTTP/1.1"),
    ]
    P = [raw(pid, d, T, rl(line)) for pid, d, line in cases]
    P += [
        raw("bare-lf", "Whole request with bare LF line endings", T, req(target="/", eol="\n")),
        raw("bare-cr", "Whole request with bare CR line endings", T, req(target="/", eol="\r"), r=rc(8000)),
        raw("mixed-eol", "CRLF request line, LF header lines", T,
            f"GET / HTTP/1.1\r\nHost: {HOST}\nUser-Agent: {UA}\nConnection: close\n\n"),
        raw("leading-crlf", "Empty lines before the request line (RFC 9112 allows ignoring one)", T,
            "\r\n\r\n" + req(target="/")),
        raw("many-leading-crlf", "200 empty lines before the request line", T, "\r\n" * 200 + req(target="/")),
        raw("empty-request", "Only an empty line", T, "\r\n\r\n", r=rc(8000)),
        raw("request-line-8k", "Request line of about 8 KB (8190 is a common limit)", T + ["class:limits"],
            rl("GET /" + "{{rand.alnum:4096}}" + "{{rand.alnum:4000}}" + " HTTP/1.1")),
        raw("request-line-9k", "Request line of about 9 KB (above common limits: 414)", T + ["class:limits"],
            rl("GET /" + "{{rand.alnum:4096}}" * 2 + "{{rand.alnum:800}}" + " HTTP/1.1")),
        raw("request-line-70k", "Request line of about 70 KB", T + ["class:limits"],
            rl("GET /" + "{{rand.alnum:4096}}" * 17 + " HTTP/1.1")),
    ]
    return P


def mal_headers():
    T = ["malformed", "class:headers"]
    start = f"GET / HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {UA}\r\n"
    end = "Connection: close\r\n\r\n"
    H = lambda *lines: start + "".join(l + "\r\n" for l in lines) + end  # noqa: E741,E731
    cases = [
        ("header-no-colon", "Header line without a colon", ["Foo bar"]),
        ("header-space-before-colon", "Whitespace between name and colon (RFC 9112: 400)", ["X-Test : value"]),
        ("header-empty-name", "Empty header name", [": value"]),
        ("header-name-space", "Space inside a header name", ["X Test: value"]),
        ("header-name-utf8", "Non-ASCII byte in a header name", ["X-T\xc3\xa9st: value"]),
        ("header-name-underscore", "Underscore in a header name", ["X_Test: value"]),
        ("header-obs-fold", "Obsolete line folding (continuation line)", ["X-Test: first", " second"]),
        ("header-obs-fold-first", "Continuation line right after the request line", [" folded: value"]),
        ("header-nul-value", "NUL byte in a header value", ["X-Test: a\x00b"]),
        ("header-cr-value", "Bare CR inside a header value", ["X-Test: a\rb"]),
        ("header-high-bytes", "Bytes 0x80-0xff in a header value", ["X-Test: \x80\x99\xfe\xff"]),
        ("header-utf8-value", "UTF-8 in a header value", ["X-Test: caf\xc3\xa9"]),
        ("header-empty-value", "Header with an empty value", ["X-Test:"]),
        ("header-no-space", "Header without a space after the colon", ["X-Test:value"]),
        ("header-tab-value", "Tab before the value", ["X-Test:\tvalue"]),
        ("cl-duplicate-same", "Two identical Content-Length headers on GET", ["Content-Length: 0", "Content-Length: 0"]),
        ("cl-negative", "Negative Content-Length", ["Content-Length: -1"]),
        ("cl-non-numeric", "Non-numeric Content-Length", ["Content-Length: abc"]),
        ("cl-plus", "Content-Length with a plus sign", ["Content-Length: +0"]),
        ("cl-huge", "Content-Length larger than 64 bits", ["Content-Length: 99999999999999999999999"]),
        ("cl-list", "Content-Length as a list", ["Content-Length: 0, 0"]),
        ("te-unknown", "Unknown Transfer-Encoding on GET", ["Transfer-Encoding: gzip"]),
        ("te-identity", "Transfer-Encoding: identity", ["Transfer-Encoding: identity"]),
        ("expect-unknown", "Unsupported expectation (417)", ["Expect: rshlab-test"]),
        ("upgrade-garbage", "Upgrade with garbage", ["Upgrade: \x01\x02"]),
    ]
    P = [raw(pid, d, T, H(*lines)) for pid, d, lines in cases]
    P += [
        raw("header-name-8k", "Header name of 8 KB", T + ["class:limits"],
            H("X-" + "{{rand.alnum:4096}}" + "{{rand.alnum:4000}}" + ": v")),
        raw("header-value-4k", "Header value of 4 KB", T + ["class:limits"], H("X-Long: {{rand.alnum:4096}}")),
        raw("header-value-8k", "Header value of 8 KB (nginx large_client_header_buffers boundary)",
            T + ["class:limits"], H("X-Long: {{rand.alnum:4096}}{{rand.alnum:4096}}")),
        raw("header-value-16k", "Header value of 16 KB", T + ["class:limits"], H("X-Long: " + "{{rand.alnum:4096}}" * 4)),
        raw("header-value-64k", "Header value of 64 KB", T + ["class:limits"], H("X-Long: " + "{{rand.alnum:4096}}" * 16)),
        raw("cookie-16k", "Cookie header of 16 KB", T + ["class:limits"], H("Cookie: a=" + "{{rand.alnum:4096}}" * 4)),
        raw("header-count-100", "100 extra headers (Apache LimitRequestFields is 100)", T + ["class:limits"],
            H(*[f"X-H{i}: v" for i in range(100)])),
        raw("header-count-99", "96 extra headers (just under 100 in total)", T + ["class:limits"],
            H(*[f"X-H{i}: v" for i in range(96)])),
        raw("header-count-1000", "1000 extra headers", T + ["class:limits"], H(*[f"X-H{i}: v" for i in range(1000)])),
        raw("headers-total-40k", "Ten 4 KB headers", T + ["class:limits"],
            H(*[f"X-H{i}: {{{{rand.alnum:4096}}}}" for i in range(10)])),
    ]
    return P


def mal_framing():
    T = ["malformed", "class:framing"]
    ct = "Content-Type: application/x-www-form-urlencoded"

    def post(*headers, body=""):
        lines = [f"POST / HTTP/1.1", f"Host: {HOST}", f"User-Agent: {UA}", ct, *headers, "Connection: close"]
        return "\r\n".join(lines) + "\r\n\r\n" + body

    P = [
        raw("cl-te-both", "Content-Length and Transfer-Encoding: chunked together (smuggling probe)", T,
            post("Content-Length: 4", "Transfer-Encoding: chunked", body="0\r\n\r\n")),
        raw("cl-duplicate-differ", "Two different Content-Length values", T,
            post("Content-Length: 3", "Content-Length: 5", body="a=123")),
        raw("te-chunked-twice", "Transfer-Encoding: chunked, chunked", T,
            post("Transfer-Encoding: chunked, chunked", body="0\r\n\r\n")),
        raw("te-xchunked", "Transfer-Encoding: xchunked", T, post("Transfer-Encoding: xchunked", body="0\r\n\r\n")),
        raw("te-chunked-case", "Transfer-Encoding: Chunked (case)", T, post("Transfer-Encoding: Chunked", body="0\r\n\r\n")),
        raw("te-space-colon", "Transfer-Encoding with a space before the colon", T,
            post("Transfer-Encoding : chunked", body="0\r\n\r\n")),
        raw("te-obs-fold", "Transfer-Encoding value folded onto a continuation line", T,
            post("Transfer-Encoding:", " chunked", body="0\r\n\r\n")),
        raw("te-http10", "Chunked body on an HTTP/1.0 request", T,
            f"POST / HTTP/1.0\r\nHost: {HOST}\r\n{ct}\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n0\r\n\r\n"),
        raw("chunk-ext", "Chunk extension", T, post("Transfer-Encoding: chunked", body="3;foo=bar\r\na=1\r\n0\r\n\r\n")),
        raw("chunk-upper-hex", "Upper-case hex chunk size", T,
            post("Transfer-Encoding: chunked", body="A\r\na=12345678\r\n0\r\n\r\n")),
        raw("chunk-leading-zeros", "Chunk size with leading zeros", T,
            post("Transfer-Encoding: chunked", body="0003\r\na=1\r\n0\r\n\r\n")),
        raw("chunk-overflow", "Chunk size that overflows 64 bits", T,
            post("Transfer-Encoding: chunked", body="fffffffffffffffffff\r\na=1\r\n0\r\n\r\n")),
        raw("chunk-negative", "Negative chunk size", T, post("Transfer-Encoding: chunked", body="-1\r\na\r\n0\r\n\r\n")),
        raw("chunk-invalid", "Non-hex chunk size", T, post("Transfer-Encoding: chunked", body="zz\r\na\r\n0\r\n\r\n")),
        raw("chunk-bare-lf", "Chunk lines ending with bare LF", T,
            post("Transfer-Encoding: chunked", body="3\na=1\n0\n\n")),
        raw("chunk-missing-crlf", "Chunk data not followed by CRLF", T,
            post("Transfer-Encoding: chunked", body="3\r\na=1XX0\r\n\r\n")),
        raw("chunk-trailers", "Chunked body with a trailer field", T,
            post("Transfer-Encoding: chunked", body=chunked("a=1", trailers="X-Trailer: v\r\n"))),
        raw("chunk-no-last", "Chunked body without the last chunk (server waits)", T,
            post("Transfer-Encoding: chunked", body="3\r\na=1\r\n"), r=rc(20000)),
        raw("cl-short-smuggle", "Body longer than Content-Length: the rest parses as a second request", T,
            post("Content-Length: 3", body="a=1" + req(target="/robots.txt"))),
        raw("cl-long-wait", "Content-Length longer than the body sent (server waits)", T,
            post("Content-Length: 100", body="a=1"), r=rc(70000)),
        raw("pipeline-garbage-second", "Valid request followed by a garbage second request", T,
            req(target="/robots.txt", conn="keep-alive") + "\x01\x02garbage\r\n\r\n"),
        raw("pipeline-trailing-crlf", "Valid request followed by stray CRLFs", T,
            req(target="/robots.txt", conn="keep-alive") + "\r\n\r\n", r=ri(2000)),
        raw("get-body-no-length", "GET followed by bytes without Content-Length", T,
            req(target="/robots.txt", conn="keep-alive") + "abcdef", r=ri(2000)),
    ]
    return P


def mal_timing():
    T = ["malformed", "slow", "class:timeout"]
    line = "GET / HTTP/1.1\r\n"
    P = [
        probe("idle-no-request", "Connect and send nothing: header timeout, and whether a 408 is sent", T,
              recv(rc(130000))),
        probe("partial-request-line", "Half a request line, then silence", T, send("GET / HT"), recv(rc(130000))),
        probe("partial-headers", "Request line and one header, no blank line, then silence", T,
              send(line + f"Host: {HOST}\r\n"), recv(rc(130000))),
        probe("slowloris-5s", "Headers sent one every 5 s, then completed", T,
              send(line), sleep(5000), send(f"Host: {HOST}\r\n"), sleep(5000), send(f"User-Agent: {UA}\r\n"),
              sleep(5000), send("X-A: 1\r\n"), sleep(5000), send("Connection: close\r\n\r\n"), recv(rc(30000))),
        probe("slowloris-25s", "A 25 s pause inside the headers (above Apache's 20 s first header timeout)", T,
              send(line + f"Host: {HOST}\r\n"), sleep(25000), send("Connection: close\r\n\r\n"), recv(rc(30000))),
        probe("slow-body", "POST body with a 25 s pause (Apache body timeout 20 s, nginx 60 s)", T,
              send(f"POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                   "Content-Length: 6\r\nConnection: close\r\n\r\na="), sleep(25000), send("1234"), recv(rc(70000))),
        probe("byte-split", "Request written in four pieces 200 ms apart", ["malformed", "class:request-line"],
              send("GE"), sleep(200), send("T / HTTP/1.1\r\nHo"), sleep(200), send(f"st: {HOST}\r\nConnection: cl"),
              sleep(200), send("ose\r\n\r\n"), recv(RC)),
        probe("half-close-partial", "Half a request, then client FIN, then read", ["malformed", "class:request-line"],
              send("GET / HTTP/1.1\r\nHost: "), shutdown(), recv(rc(10000))),
        probe("rst-after-partial", "Half a request, then client RST (server-side logging only)",
              ["malformed", "class:request-line"], send("GET / HTTP/1.1\r\n"), recv(ri(500, 1000)), close("rst")),
    ]
    return P


def mal_non_http():
    T = ["malformed", "class:wrong-protocol"]
    garbage = bytes((i * 73 + 41) & 0xFF for i in range(256))
    P = [
        probe("tls-clienthello-on-http", "TLS ClientHello sent to the plain HTTP port", T,
              send_hex(tls_client_hello()), recv(RC)),
        raw("ssh-banner-on-http", "SSH client identification on the HTTP port", T, "SSH-2.0-OpenSSH_10.0\r\n", r=rc(8000)),
        raw("smtp-ehlo-on-http", "SMTP EHLO on the HTTP port", T, "EHLO probe.example\r\n", r=rc(8000)),
        raw("ftp-user-on-http", "FTP USER on the HTTP port", T, "USER anonymous\r\n", r=rc(8000)),
        probe("binary-garbage", "256 bytes of fixed pseudo-random binary", T, send_hex(garbage), recv(rc(8000))),
        probe("nul-bytes", "64 NUL bytes", T, send_hex(bytes(64)), recv(rc(8000))),
        raw("proxy-v1", "PROXY protocol v1 header before a request", T,
            "PROXY TCP4 192.0.2.10 192.0.2.20 40000 80\r\n" + req(target="/")),
        probe("proxy-v2", "PROXY protocol v2 signature before a request", T,
              send_hex(bytes.fromhex("0d0a0d0a000d0a515549540a") + bytes.fromhex("2111000cc000020ac00002140fa00050")
                       + req(target="/").replace("{{target.host}}", "www.example.com").encode()), recv(RC)),
        probe("telnet-iac", "Telnet option negotiation bytes", T, send_hex(bytes.fromhex("fffb18fffd03fffb1f")),
              recv(rc(8000))),
        raw("rtsp-describe", "RTSP DESCRIBE", T, "DESCRIBE rtsp://{{target.addr}}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n"),
        raw("sip-options", "SIP OPTIONS", T,
            "OPTIONS sip:probe@{{target.addr}} SIP/2.0\r\nVia: SIP/2.0/TCP 192.0.2.1;branch=z9hG4bK1\r\n"
            "From: <sip:probe@192.0.2.1>;tag=1\r\nTo: <sip:probe@{{target.addr}}>\r\nCall-ID: 1@192.0.2.1\r\n"
            "CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"),
        raw("json-rpc", "JSON-RPC payload without HTTP framing", T, '{"jsonrpc":"2.0","method":"ping","id":1}\n',
            r=rc(8000)),
        raw("template-literal", "Literal {{7*7}} in a path (template-injection scanners)", T,
            req(target="/{{7*7}}")),
    ]
    return P


# =====================================================================
# http-class  (docs/03 §5 "Property-based generation")
# =====================================================================

EXTS = ["html", "htm", "php", "php5", "phtml", "asp", "aspx", "jsp", "do", "action", "cgi", "pl", "py", "rb", "sh",
        "txt", "md", "json", "xml", "yml", "yaml", "ini", "conf", "cfg", "config", "env", "log", "sql", "db",
        "sqlite", "bak", "old", "orig", "save", "swp", "tmp", "zip", "tar", "tar.gz", "tgz", "gz", "7z", "rar",
        "war", "jar", "js", "css", "map", "png", "jpg", "gif", "ico", "svg", "webp", "pdf", "doc", "xls", "csv",
        "exe", "dll", "bin", "key", "pem", "crt", "p12"]


def class_paths():
    T = ["class-probe"]
    r10 = "{{rand.alnum:10}}"
    P = [
        G("rand-path", "Random path without extension", T + ["class:notfound"], f"/{r10}"),
        G("rand-path-12", "Random 12-character path", T + ["class:notfound"], "/{{rand.alnum:12}}"),
        G("rand-path-hex", "Random hex path", T + ["class:notfound"], "/{{rand.hex:32}}"),
        G("rand-path-digits", "Random numeric path", T + ["class:notfound"], "/{{rand.digits:8}}"),
        G("rand-dir", "Random directory with trailing slash", T + ["class:notfound"], f"/{r10}/"),
        G("rand-dir-file", "Random file in a random directory", T + ["class:notfound"], f"/{r10}/{{{{rand.alnum:8}}}}.html"),
        G("rand-in-docs", "Random file in an existing directory", T + ["class:notfound"], f"/docs/{r10}.html"),
        G("rand-in-downloads", "Random file in a listed directory", T + ["class:notfound"], f"/downloads/{r10}.csv"),
        G("rand-in-assets", "Random script in the assets directory", T + ["class:notfound"], f"/assets/js/{r10}.js"),
        G("rand-head", "HEAD a random path", T + ["class:notfound"], f"/{r10}", method="HEAD"),
        G("rand-post", "POST to a random path", T + ["class:notfound"], f"/{r10}", method="POST",
          headers=["Content-Type: application/x-www-form-urlencoded"], body="a=1"),
        G("rand-options", "OPTIONS a random path", T + ["class:notfound"], f"/{r10}", method="OPTIONS"),
        G("rand-dotfile", "Random dot file", T + ["class:dotfile"], f"/.{r10}"),
        G("rand-dotdir", "Random dot directory", T + ["class:dotfile"], f"/.{r10}/"),
        G("rand-tilde", "Random user directory /~name/", T + ["class:notfound"], f"/~{r10}/"),
        G("rand-upper", "Random upper-case path", T + ["class:notfound"], "/{{rand.alnum:6}}.HTML"),
        G("deep-10", "Random path 10 levels deep", T + ["class:deep"], "/" + "/".join([r10] * 10)),
        G("deep-50", "Random path 50 levels deep", T + ["class:deep"], "/" + "/".join(["{{rand.alnum:4}}"] * 50)),
        G("deep-200", "Random path 200 levels deep", T + ["class:deep"], "/" + "/".join(["a"] * 199 + [r10])),
        G("deep-existing", "Existing file below a random path", T + ["class:deep"], f"/{r10}/../robots.txt"),
        G("path-4k", "Path of 4 KB", T + ["class:limits"], "/{{rand.alnum:4096}}"),
        G("double-slash-root", "//robots.txt", T + ["class:normalise"], "//robots.txt"),
        G("double-slash-mid", "/docs//getting-started.html", T + ["class:normalise"], "/docs//getting-started.html"),
        G("dot-segment", "/./robots.txt", T + ["class:normalise"], "/./robots.txt"),
        G("dot-dot-inside", "/docs/../robots.txt (resolves inside the root)", T + ["class:normalise"],
          "/docs/../robots.txt"),
        G("dot-dot-above-root", "/../robots.txt (above the root)", T + ["class:normalise"], "/../robots.txt"),
        G("trailing-dot", "/robots.txt.", T + ["class:normalise"], "/robots.txt."),
        G("trailing-slash-file", "/robots.txt/ (file with a trailing slash)", T + ["class:normalise"], "/robots.txt/"),
        G("path-info", "/robots.txt/extra (PATH_INFO on a static file)", T + ["class:normalise"], "/robots.txt/extra"),
        G("path-info-html", "/index.html/random (PATH_INFO on HTML)", T + ["class:normalise"], f"/index.html/{r10}"),
        G("case-upper", "/ROBOTS.TXT (case sensitivity)", T + ["class:normalise"], "/ROBOTS.TXT"),
        G("case-mixed", "/Robots.txt", T + ["class:normalise"], "/Robots.txt"),
        G("semicolon", "/robots.txt;jsessionid=x (path parameters)", T + ["class:normalise"], "/robots.txt;jsessionid=x"),
        G("dir-semicolon", "/..;/robots.txt (Tomcat-style)", T + ["class:normalise"], "/docs/..;/robots.txt"),
        G("index-php", "/index.php on a static site", T + ["class:notfound"], "/index.php"),
    ]
    return P


def class_extensions():
    T = ["class-probe", "class:notfound"]
    return [G(f"ext-{e.replace('.', '-')}", f"Random name with the .{e} extension", T, f"/{{{{rand.alnum:10}}}}.{e}")
            for e in EXTS]


def class_scanner_paths():
    """Paths every opportunistic scanner requests. On these static references all are absent."""
    T = ["class-probe", "scanner-path"]
    paths = [
        ("admin", "/admin/"), ("administrator", "/administrator/"), ("login", "/login"), ("wp-login", "/wp-login.php"),
        ("xmlrpc", "/xmlrpc.php"), ("phpmyadmin", "/phpmyadmin/"), ("pma", "/pma/"), ("git-head", "/.git/HEAD"),
        ("git-config", "/.git/config"), ("svn-entries", "/.svn/entries"), ("hg", "/.hg/requires"),
        ("env", "/.env"), ("env-prod", "/.env.production"), ("ds-store", "/.DS_Store"), ("htaccess", "/.htaccess"),
        ("htpasswd", "/.htpasswd"), ("aws-credentials", "/.aws/credentials"), ("server-status", "/server-status"),
        ("server-status-auto", "/server-status?auto"), ("server-info", "/server-info"), ("nginx-status", "/nginx_status"),
        ("status", "/status"), ("cgi-bin", "/cgi-bin/"), ("cgi-bin-test", "/cgi-bin/test-cgi"),
        ("cgi-bin-printenv", "/cgi-bin/printenv"), ("icons", "/icons/"), ("icons-readme", "/icons/README"),
        ("icons-apache", "/icons/apache_pb.png"), ("manual", "/manual/"), ("config-php", "/config.php"),
        ("info-php", "/info.php"), ("phpinfo", "/phpinfo.php"), ("backup-zip", "/backup.zip"), ("dump-sql", "/dump.sql"),
        ("actuator", "/actuator/health"), ("api", "/api/"), ("api-v1", "/api/v1/"), ("swagger", "/swagger-ui.html"),
        ("graphql", "/graphql"), ("console", "/console"), ("owa", "/owa/auth/logon.aspx"),
        ("autodiscover", "/autodiscover/autodiscover.xml"), ("ecp", "/ecp/"), ("remote-login", "/remote/login"),
        ("global-protect", "/global-protect/login.esp"), ("vpn-tmui", "/tmui/login.jsp"),
        ("phpunit", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"), ("boaform", "/boaform/admin/formLogin"),
        ("hnap", "/HNAP1/"), ("solr", "/solr/"), ("jenkins", "/jenkins/login"), ("manager-html", "/manager/html"),
        ("druid", "/druid/index.html"), ("telescope", "/telescope/requests"), ("debug-default", "/_profiler/"),
        ("well-known-openid", "/.well-known/openid-configuration"), ("ads-txt", "/ads.txt"),
        ("humans-txt", "/humans.txt"), ("crossdomain", "/crossdomain.xml"), ("apple-touch", "/apple-touch-icon.png"),
        ("sitemap-gz", "/sitemap.xml.gz"), ("shell-php", "/shell.php"), ("cmd-asp", "/cmd.asp"),
    ]
    return [G(f"scan-{pid}", f"Common scanner request {path}", T + ["class:notfound"], path) for pid, path in paths]


def class_encoding():
    T = ["class-probe", "class:normalise"]
    cases = [
        ("pct-dot", "Encoded dot in a file name", "/robots%2etxt"),
        ("pct-letter", "Encoded ordinary letter", "/%72obots.txt"),
        ("pct-lower-hex", "Lower-case percent hex", "/docs%2fgetting-started.html"),
        ("pct-slash", "Encoded slash between segments", "/docs%2Fgetting-started.html"),
        ("pct-dotdot", "Encoded dot-dot that resolves inside the root", "/docs/%2e%2e/robots.txt"),
        ("pct-dotdot-upper", "Upper-case encoded dot-dot", "/docs/%2E%2E/robots.txt"),
        ("pct-dotdot-mixed", "Half-encoded dot-dot", "/docs/.%2e/robots.txt"),
        ("pct-dotdot-slash", "Dot-dot with encoded slash", "/docs/..%2frobots.txt"),
        ("pct-dotdot-backslash", "Dot-dot with encoded backslash", "/docs/..%5crobots.txt"),
        ("pct-all-encoded", "Dot-dot-slash fully encoded", "/docs/%2e%2e%2frobots.txt"),
        ("pct-above-root", "Encoded dot-dot above the root", "/%2e%2e/robots.txt"),
        ("pct-double", "Double-encoded dot-dot", "/docs/%252e%252e/robots.txt"),
        ("pct-overlong", "Overlong UTF-8 dot (%c0%ae)", "/docs/%c0%ae%c0%ae/robots.txt"),
        ("pct-u-encoding", "IIS %u encoding", "/docs/%u002e%u002e/robots.txt"),
        ("pct-nul", "Encoded NUL before an extension", "/robots.txt%00.html"),
        ("pct-space", "Encoded trailing space", "/robots.txt%20"),
        ("pct-lf", "Encoded LF", "/robots.txt%0a"),
        ("pct-crlf-inject", "Encoded CRLF and a header (response-splitting probe)", "/%0d%0aX-Injected:%20yes"),
        ("pct-invalid", "Invalid percent sequence %zz", "/%zz"),
        ("pct-truncated", "Truncated percent sequence", "/robots.txt%"),
        ("pct-truncated-1", "Percent with one hex digit", "/robots.txt%2"),
        ("pct-utf8", "Valid encoded UTF-8", "/caf%C3%A9"),
        ("pct-utf8-invalid", "Invalid UTF-8 after decoding", "/%C3%28"),
        ("pct-rtl", "Encoded right-to-left override", "/%E2%80%AEtxt.html"),
        ("pct-high", "Encoded 0xff", "/%ff"),
        ("pct-tilde", "Encoded tilde", "/%7e"),
        ("pct-question", "Encoded question mark", "/robots.txt%3fx=1"),
        ("pct-hash", "Encoded hash", "/robots.txt%23x"),
        ("pct-plus", "Plus sign in the path", "/a+b.html"),
        ("backslash-dotdot", "Raw backslash dot-dot inside the root", "/docs/..\\robots.txt"),
    ]
    return [G(f"enc-{pid}", d, T, path) for pid, d, path in cases]


def class_query():
    T = ["class-probe", "class:query"]
    P = [
        G("q-empty", "Empty query string", T, "/?"),
        G("q-simple", "Simple query", T, "/?a=1"),
        G("q-rand", "Random parameter and value", T, "/?{{rand.alnum:8}}={{rand.alnum:8}}"),
        G("q-on-static", "Query on a static file", T, "/robots.txt?{{rand.alnum:6}}=1"),
        G("q-on-404", "Query on a missing file", T, "/{{rand.alnum:10}}.html?a=1"),
        G("q-1k", "1 KB query", T + ["class:limits"], "/?q={{rand.alnum:1024}}"),
        G("q-4k", "4 KB query", T + ["class:limits"], "/?q={{rand.alnum:4096}}"),
        G("q-8k", "8 KB query (around the request-line limit)", T + ["class:limits"],
          "/?q={{rand.alnum:4096}}{{rand.alnum:4000}}"),
        G("q-16k", "16 KB query", T + ["class:limits"], "/?q=" + "{{rand.alnum:4096}}" * 4),
        G("q-many-params", "500 parameters", T + ["class:limits"], "/?" + "&".join(f"p{i}=1" for i in range(500))),
        G("q-repeated", "Repeated parameter", T, "/?a=1&a=2&a=3"),
        G("q-special", "Special characters in the query", T, "/?a=<>\"'`;|&b=%00%0a"),
        G("q-unicode", "Raw UTF-8 in the query", T, "/?q=caf\xc3\xa9"),
        G("q-fragment", "Fragment after a query", T, "/?a=1#frag"),
        G("q-sql", "SQL-looking value", T, "/?id=1%27%20OR%20%271%27=%271"),
        G("q-xss", "Script-looking value", T, "/?q=%3Cscript%3Ealert(1)%3C/script%3E"),
        G("autoindex-sort-mod", "Directory listing sort by date ascending (Apache C=M;O=A)", T + ["class:autoindex"],
          "/downloads/?C=M;O=A"),
        G("autoindex-sort-name-desc", "Directory listing sort by name descending", T + ["class:autoindex"],
          "/downloads/?C=N;O=D"),
        G("autoindex-sort-size", "Directory listing sort by size", T + ["class:autoindex"], "/downloads/?C=S;O=A"),
        G("autoindex-format", "Directory listing format F=0 (plain list)", T + ["class:autoindex"], "/downloads/?F=0"),
        G("autoindex-pattern", "Directory listing pattern filter P=*.csv", T + ["class:autoindex"], "/downloads/?P=*.csv"),
        G("autoindex-version-sort", "Directory listing version sort V=1", T + ["class:autoindex"], "/downloads/?V=1"),
    ]
    return P


def class_headers():
    T = ["class-probe", "class:header"]
    uas = [
        ("ua-empty", "Empty User-Agent", ""),
        ("ua-sqlmap", "sqlmap User-Agent", "sqlmap/1.9.12#stable (https://sqlmap.org)"),
        ("ua-nmap", "Nmap NSE User-Agent", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"),
        ("ua-zgrab", "zgrab User-Agent", "Mozilla/5.0 zgrab/0.x"),
        ("ua-python", "python-requests User-Agent", "python-requests/2.32.5"),
        ("ua-go", "Go HTTP client User-Agent", "Go-http-client/1.1"),
        ("ua-masscan", "masscan User-Agent", "masscan/1.3 (https://github.com/robertdavidgraham/masscan)"),
        ("ua-long", "User-Agent of 2 KB", "{{rand.alnum:2048}}"),
    ]
    P = [G(pid, d, T, "/", ua=(ua if ua else None), headers=([] if ua else ["User-Agent:"])) for pid, d, ua in uas]
    P += [
        G("rand-header", "Random header name and value", T, "/", headers=["X-{{rand.alnum:8}}: {{rand.alnum:16}}"]),
        G("rand-headers-10", "Ten random headers", T, "/",
          headers=[f"X-{{{{rand.alnum:{6 + i}}}}}: {{{{rand.alnum:12}}}}" for i in range(10)]),
        G("rand-cookie", "Random cookie", T, "/", headers=["Cookie: {{rand.alnum:8}}={{rand.alnum:24}}"]),
        G("rand-auth-basic", "Random Basic Authorization on a public page", T, "/",
          headers=["Authorization: Basic {{rand.alnum:24}}"]),
        G("rand-auth-bearer", "Random Bearer token", T, "/", headers=["Authorization: Bearer {{rand.alnum:40}}"]),
        G("rand-content-type", "GET with an unusual Content-Type", T, "/", headers=["Content-Type: application/x-{{rand.alnum:6}}"]),
        G("x-original-url", "X-Original-URL / X-Rewrite-URL override headers", T, "/",
          headers=["X-Original-URL: /robots.txt", "X-Rewrite-URL: /robots.txt"]),
        G("x-http-method-override", "X-HTTP-Method-Override: PUT", T, "/", headers=["X-HTTP-Method-Override: PUT"]),
        G("origin-cors", "Origin header (CORS)", T, "/", headers=["Origin: https://{{rand.alnum:8}}.example.com"]),
        G("cors-preflight", "CORS preflight", T, "/", method="OPTIONS",
          headers=["Origin: https://evil.example", "Access-Control-Request-Method: PUT",
                   "Access-Control-Request-Headers: x-test"]),
    ]
    return P


def sets():
    return {
        "http-core": {
            "baseline.yaml": ("Baseline requests for existing and missing resources", {"transport": "tcp", "service": "http"}, core_baseline()),
            "methods.yaml": ("Methods, bodies and WebDAV verbs", {"transport": "tcp", "service": "http"}, core_methods()),
            "conditional.yaml": ("Conditional and range requests", {"transport": "tcp", "service": "http"}, core_conditional()),
            "connection.yaml": ("Keep-alive, pipelining and protocol versions", {"transport": "tcp", "service": "http"}, core_connection()),
            "host.yaml": ("Host header variants and absolute URIs", {"transport": "tcp", "service": "http"}, core_host()),
            "negotiation.yaml": ("Content negotiation, upgrades and informational headers", {"transport": "tcp", "service": "http"}, core_negotiation()),
            "tls.yaml": ("HTTPS port behaviour", {"transport": "tls", "service": "https"}, core_tls()),
        },
        "http-malformed": {
            "request-line.yaml": ("Malformed request lines, versions and line endings", {"transport": "tcp", "service": "http"}, mal_request_line()),
            "headers.yaml": ("Malformed, oversized and duplicated headers", {"transport": "tcp", "service": "http"}, mal_headers()),
            "framing.yaml": ("Bad body framing: Content-Length, chunked, smuggling shapes", {"transport": "tcp", "service": "http"}, mal_framing()),
            "timing.yaml": ("Slow and partial requests (long-running: minutes)", {"transport": "tcp", "service": "http"}, mal_timing()),
            "wrong-protocol.yaml": ("Other protocols and binary input on the HTTP port", {"transport": "tcp", "service": "http"}, mal_non_http()),
        },
        "http-class": {
            "paths.yaml": ("Random and unusual paths", {"transport": "tcp", "service": "http"}, class_paths()),
            "extensions.yaml": ("Random names with common extensions", {"transport": "tcp", "service": "http"}, class_extensions()),
            "scanner-paths.yaml": ("Paths requested by opportunistic scanners", {"transport": "tcp", "service": "http"}, class_scanner_paths()),
            "encoding.yaml": ("Percent-encoding and normalisation (never outside the root)", {"transport": "tcp", "service": "http"}, class_encoding()),
            "query.yaml": ("Query strings, long queries and directory-listing parameters", {"transport": "tcp", "service": "http"}, class_query()),
            "headers.yaml": ("Random and tool-typical request headers", {"transport": "tcp", "service": "http"}, class_headers()),
        },
    }
