"""Request-form sets and the held-out sets.

What a server does with a request depends on more than its method and target: HTTP version,
`Connection`, `Host`, `Expect` and how a body is framed decide the status and whether the
connection stays open. The `*-forms` sets ask for the same few targets (a resource that exists,
missing paths, a directory, a malformed target) in each of those forms, so that the compiler
has seen what the reference does and never carries the answer of one form over to another.
Several missing paths per form let it propose a class rule for each.

The `*-holdout` sets (`held_out: true`) are what an attacker might send that no compiled set
sends. `rsh-lab compile` refuses them; only the gate replays them, so that it measures what the
profile does with requests it was not built from. Do not add a held-out request to a compiled
set to make the gate pass: write a new held-out request instead.
"""

from __future__ import annotations

import sets_wordpress
from gen_lib import HOST, UA, chunked, probe, recv, req, ri, send

FORM_TYPE = "Content-Type: application/x-www-form-urlencoded"
SMALL = "name=test&value=1"

CONNS = [("absent", None), ("close", "close"), ("ka", "keep-alive")]
VERSIONS = [("11", "HTTP/1.1"), ("10", "HTTP/1.0")]


def one(pid, desc, tags, **request):
    """One request; read until the server closes or has been quiet for a moment."""
    return probe(pid, desc, tags, send(req(**request)), recv(ri(600, 4000)))


def request(method, target, conn, version="HTTP/1.1", host=HOST, headers=(), body=None, ua=UA, accept="*/*"):
    """Keyword arguments of `req`. A POST carries a small form unless `body` says otherwise."""
    headers = list(headers)
    if body is None:
        body = SMALL if method == "POST" else ""
    if body:
        headers = [FORM_TYPE] + headers
    return dict(method=method, target=target, conn=conn, version=version, host=host,
                headers=headers, body=body, ua=ua, accept=accept)


class Targets:
    """The targets of one site: a resource that exists, missing paths, a directory named
    without its slash and malformed targets."""

    def __init__(self, hit, misses, directory, errors, existing=()):
        self.hit = hit
        self.misses = misses
        self.directory = directory
        self.errors = errors
        #: Further resources that exist, asked for in the common forms only.
        self.existing = existing

    def all(self):
        """(label, path, class tag) of the hit, the misses, the directory and one error."""
        out = [("hit", self.hit, "class:root")]
        out += [(f"miss{i}", p, "class:notfound") for i, p in enumerate(self.misses, 1)]
        out += [("dir", self.directory, "class:dir-redirect"), ("err", self.errors[0], "class:bad-uri")]
        return out

    def found_and_missing(self):
        return [t for t in self.all() if t[0] == "hit" or t[0].startswith("miss")]


SITE = Targets(
    hit="/",
    misses=["/form-miss.html", "/form-miss-plain", "/form-miss-dir/"],
    directory="/docs",
    errors=["/%zz", "/%q1", "/a%2"],
    existing=[
        "/index.html", "/about.html", "/contact.html", "/robots.txt", "/favicon.ico", "/sitemap.xml",
        "/.well-known/security.txt", "/assets/css/site.css", "/assets/js/site.js", "/assets/img/logo.svg",
        "/downloads/price-list-2026.csv", "/downloads/terms.txt", "/docs/", "/docs/getting-started.html",
        "/downloads", "/downloads/", "/downloads/archive/",
    ],
)

WORDPRESS = Targets(
    hit="/",
    misses=["/form-miss-one/", "/form-miss-two", "/form-miss-three.html"],
    directory="/wp-admin",
    errors=["/%zz", "/%q1", "/a%2"],
    existing=["/wp-login.php", "/readme.html", "/wp-admin/", "/feed/", "/wp-json/"],
)


def slug(path: str) -> str:
    out = "".join(c if c.isalnum() else "-" for c in path.lower())
    return "-".join(p for p in out.split("-") if p) or "root"


def matrix(t: Targets, prefix: str, tags: list):
    """Method × Connection × version, for every target."""
    P = []
    for method in ("GET", "HEAD", "POST"):
        for cname, conn in CONNS:
            for vname, version in VERSIONS:
                for label, path, cls in t.all():
                    P.append(one(f"{prefix}{method.lower()}-{cname}-{vname}-{label}",
                                 f"{method} {path}, {version}, Connection {cname}", tags + [cls],
                                 **request(method, path, conn, version)))
    for cname, conn in CONNS:
        for vname, version in VERSIONS:
            for i, path in enumerate(t.errors[1:], 2):
                P.append(one(f"{prefix}get-{cname}-{vname}-err{i}",
                             f"GET {path}, {version}, Connection {cname}", tags + ["class:bad-uri"],
                             **request("GET", path, conn, version)))
    return P


HOSTS = [("nohost", None, "no Host header"), ("emptyhost", "", "an empty Host"),
         ("otherhost", "other.example.net", "a Host the server does not have"),
         ("iphost", "192.0.2.10", "an IP address as Host")]


def hosts(t: Targets, prefix: str, tags: list, kinds=HOSTS):
    P = []
    for hname, host, what in kinds:
        for cname, conn in CONNS[:2]:
            for label, path, cls in t.all():
                P.append(one(f"{prefix}get-{cname}-{hname}-{label}", f"GET {path} with {what}, Connection {cname}",
                             tags + [cls], **request("GET", path, conn, host=host)))
    for hname, host, what in kinds:
        if hname not in ("nohost", "iphost"):
            continue
        for label, path, cls in t.found_and_missing():
            P.append(one(f"{prefix}head-absent-{hname}-{label}", f"HEAD {path} with {what}", tags + [cls],
                         **request("HEAD", path, None, host=host)))
    # HTTP/1.0 without Host, as many scanners send it.
    for method in ("GET", "HEAD"):
        for cname, conn in (CONNS[0], CONNS[2]):
            for label, path, cls in t.found_and_missing():
                P.append(one(f"{prefix}{method.lower()}-{cname}-10-nohost-{label}",
                             f"{method} {path}, HTTP/1.0 without Host, Connection {cname}", tags + [cls],
                             **request(method, path, conn, "HTTP/1.0", host=None)))
    return P


def expects(t: Targets, prefix: str, tags: list):
    P = []
    for ename, value in (("continue", "100-continue"), ("unknown", "x-unknown")):
        for method in ("GET", "POST"):
            for cname, conn in CONNS[:2]:
                for label, path, cls in t.all()[:-1]:
                    P.append(one(f"{prefix}{method.lower()}-{cname}-expect-{ename}-{label}",
                                 f"{method} {path} with Expect: {value}, Connection {cname}", tags + [cls],
                                 **request(method, path, conn, headers=[f"Expect: {value}"])))
    return P


def bodies(t: Targets, prefix: str, tags: list, kinds=("cl0", "nolength", "large", "huge", "chunked")):
    """POST with each framing and size class. A large body is announced and never sent."""
    spec = {
        "cl0": ("Content-Length: 0", ["Content-Length: 0"], ""),
        "nolength": ("neither Content-Length nor Transfer-Encoding", [FORM_TYPE], ""),
        "large": ("a 10 MiB body announced and not sent", [FORM_TYPE, "Content-Length: 10485760"], ""),
        "huge": ("a 4 GiB body announced and not sent", [FORM_TYPE, "Content-Length: 4294967296"], ""),
        "chunked": ("a chunked body", [FORM_TYPE, "Transfer-Encoding: chunked"], chunked(SMALL)),
    }
    P = []
    for kind in kinds:
        what, headers, body = spec[kind]
        for cname, conn in CONNS[:2]:
            for label, path, cls in t.found_and_missing():
                r = request("POST", path, conn, body="")
                r.update(headers=headers, body=body)
                extra = ["body-not-sent"] if kind in ("large", "huge") else []
                P.append(one(f"{prefix}post-{cname}-{kind}-{label}", f"POST {path} with {what}, Connection {cname}",
                             tags + extra + [cls], **r))
    return P


def existing(t: Targets, prefix: str, tags: list):
    """Every `Connection` form of every further resource that exists."""
    P = []
    for path in t.existing:
        for method, (cname, conn) in ((m, c) for m in ("GET", "HEAD") for c in CONNS):
            cls = "class:dir-redirect" if path in (t.directory, "/downloads") else "class:static"
            # A trailing slash is part of the name: /downloads and /downloads/ differ.
            name = slug(path) + ("-slash" if path.endswith("/") else "")
            P.append(one(f"{prefix}{method.lower()}-{cname}-{name}", f"{method} {path}, Connection {cname}",
                         tags + [cls], **request(method, path, conn)))
    return P


#: Query strings no server has seen: the parameter names are drawn anew in every run.
QUERIES = [("pair", "?{{rand.alnum:3}}={{rand.digits:4}}"), ("word", "?{{rand.hex:8}}")]


def queried(paths: list, prefix: str, tags: list):
    """A resource asked with a query string it has no use for, in two shapes. What the
    captures show for both, the compiler may answer to any query."""
    asked = [("pair", "GET", cname, conn) for cname, conn in CONNS]
    asked += [("word", "GET", "close", "close"), ("pair", "HEAD", "absent", None),
              ("word", "HEAD", "close", "close"), ("pair", "HEAD", "ka", "keep-alive")]
    P = []
    for path in paths:
        for shape, method, cname, conn in asked:
            P.append(one(f"{prefix}{method.lower()}-{cname}-{slug(path)}-query-{shape}",
                         f"{method} {path} with a query nobody knows, Connection {cname}",
                         tags + ["class:static"], **request(method, path + dict(QUERIES)[shape], conn)))
    return P


def spelled(spellings: list, prefix: str, tags: list):
    """Spellings of a resource that `http-core` and `http-class` ask with `Connection: close`,
    without that header and with keep-alive."""
    P = []
    for name, target in spellings:
        for cname, conn in (CONNS[0], CONNS[2]):
            P.append(one(f"{prefix}get-{cname}-spelled-{name}", f"GET {target}, Connection {cname}",
                         tags + ["class:normalise"], **request("GET", target, conn)))
    return P


SPELLINGS = [
    ("encoded-letter", "/%72obots.txt"), ("encoded-dot", "/robots%2etxt"), ("upper", "/ROBOTS.TXT"),
    ("capital", "/Robots.txt"), ("dot-segment", "/./robots.txt"), ("double-slash", "//robots.txt"),
    ("dot-dot", "/docs/../robots.txt"), ("encoded-dots", "/docs/%2e%2e/robots.txt"),
    ("encoded-slash", "/docs%2Fgetting-started.html"), ("inner-slashes", "/docs//getting-started.html"),
    ("directory-query", "/docs?x=1"), ("absolute", f"http://{HOST}/robots.txt"),
    ("absolute-root", f"http://{HOST}/"),
]


def attacked(prefix: str, tags: list):
    """What a credential attack on WordPress and its discovery ask, without `Connection` and
    with keep-alive: the forms tools send (the `wordpress` set asks with `Connection: close`,
    and a form nobody captured is answered 404)."""
    cookie = "Cookie: wordpress_test_cookie=WP%20Cookie%20check"
    login = "log={{rand.alnum:10}}&pwd={{rand.alnum:12}}&wp-submit=Log+In&testcookie=1"
    call = ('<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params>'
            "<param><value><string>{{rand.alnum:10}}</string></value></param>"
            "<param><value><string>{{rand.alnum:12}}</string></value></param>"
            "</params></methodCall>")
    P = []
    for cname, conn in (("absent", None), ("ka", "keep-alive")):
        for name, desc, headers in (("login", "Failed login", [cookie]),
                                    ("login-nocookie", "Failed login without the test cookie", [])):
            P.append(one(f"{prefix}post-{cname}-{name}", f"{desc}, Connection {cname}",
                         tags + ["class:login"],
                         **request("POST", "/wp-login.php", conn, headers=headers, body=login)))
        xml = request("POST", "/xmlrpc.php", conn, body=call)
        xml["headers"] = ["Content-Type: text/xml"]
        P.append(one(f"{prefix}post-{cname}-xmlrpc-login", f"XML-RPC login, Connection {cname}",
                     tags + ["class:xmlrpc"], **xml))
        paths = ["/robots.txt", "/wp-cron.php", "/wp-content/uploads/", "/favicon.ico"]
        # The keep-alive GET of the XML-RPC endpoint is a held-out request.
        for path in paths + (["/xmlrpc.php"] if conn is None else []):
            P.append(one(f"{prefix}get-{cname}-{slug(path)}", f"GET {path}, Connection {cname}",
                         tags + ["class:static"], **request("GET", path, conn)))
    return P


def forms_of_wordpress(tags: list):
    """Every page, file and API route the `wordpress` set asks, in each `Connection` form, by
    GET and HEAD: a client that sends no `Connection` header must not get another answer than
    the one that sends `close`, and a resource must be asked in clear and over TLS alike.
    Derived from that set, so that a resource added there is asked in these forms too."""
    # The home page, the directory without slash and the `existing` resources are asked in
    # every form already.
    seen = {WORDPRESS.hit, WORDPRESS.directory, *WORDPRESS.existing}
    probes = [p for make in (sets_wordpress.discovery, sets_wordpress.users, sets_wordpress.rest,
                             sets_wordpress.content, sets_wordpress.plugins, sets_wordpress.auth)
              for p in make()]
    P = []
    for p in probes:
        sent = [step[1] for step in p["steps"] if step[0] == "send"]
        if len(sent) != 1:
            continue
        head, _, body = sent[0].partition("\r\n\r\n")
        line, *headers = head.split("\r\n")
        method, target, _ = line.split(" ", 2)
        if method not in ("GET", "HEAD") or body or target in seen:
            continue
        if any(h.lower().startswith(("cookie:", "content-", "expect:")) for h in headers):
            continue
        seen.add(target)
        for m, (cname, conn) in ((m, c) for m in ("GET", "HEAD") for c in CONNS):
            P.append(one(f"{m.lower()}-{cname}-{p['id']}", f"{m} {target}, Connection {cname}",
                         tags + [t for t in p["tags"] if t.startswith("class:")],
                         **request(m, target, conn)))
    return P


#: Files the web server serves by itself: a query changes nothing to them.
WORDPRESS_FILES = [
    "/readme.html", "/license.txt", "/wp-includes/js/jquery/jquery.min.js",
    "/wp-includes/css/dist/block-library/style.min.css", "/wp-content/themes/astra/style.css",
]

#: Paths discovery tools ask that the `wordpress` set did not.
DISCOVERY = [
    ("plugins-no-slash", "/wp-content/plugins"), ("themes-no-slash", "/wp-content/themes"),
    ("uploads-no-slash", "/wp-content/uploads"),
]


def discovery(tags: list):
    P = []
    for name, path in DISCOVERY:
        for method, (cname, conn) in ((m, c) for m in ("GET", "HEAD") for c in CONNS):
            P.append(one(f"{method.lower()}-{cname}-{name}", f"{method} {path}, Connection {cname}",
                         tags + ["class:dir-redirect"], **request(method, path, conn)))
    listing = ('<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName>'
               "<params></params></methodCall>")
    for cname, conn in CONNS:
        r = request("POST", "/xmlrpc.php", conn, body=listing)
        r["headers"] = ["Content-Type: text/xml"]
        P.append(one(f"post-{cname}-xmlrpc-list-methods", f"system.listMethods, Connection {cname}",
                     tags + ["class:xmlrpc"], **r))
    return P


#: Who tries to log in: a name no site has, the accounts the site does have (persona facts,
#: so that no name is written here), and empty fields.
LOGINS = [
    ("unknown", "{{rand.alnum:10}}"),
    ("admin", "{{fact.admin_login}}"),
    ("user-1", "{{fact.users.logins.0}}"),
    ("user-2", "{{fact.users.logins.1}}"),
    ("user-3", "{{fact.users.logins.2}}"),
    ("email", "{{fact.users.emails.0}}"),
    ("unknown-email", "{{rand.alnum:8}}%40example.com"),
    ("empty", ""),
]


def posted(body: str) -> dict:
    """A form whose length is known only when the probe runs (it may hold a persona fact)."""
    return dict(headers=["Cookie: wordpress_test_cookie=WP%20Cookie%20check", "Content-Length: {{len:body}}"],
                body="{{begin:body}}" + body + "{{end:body}}")


def logins(tags: list):
    """Failed logins with a wrong password: an existing account is told apart from a name the
    site does not have, so both must be asked, in each `Connection` form."""
    P = []
    for i, (name, user) in enumerate(LOGINS):
        for cname, conn in CONNS:
            # The password and the return address are drawn anew, with differing lengths, so
            # that no answer can be told apart by the size of the request.
            body = (f"log={user}&pwd={{{{rand.alnum:{9 + i}}}}}&wp-submit=Log+In&testcookie=1")
            P.append(one(f"post-{cname}-login-{name}", f"Wrong password for {name}, Connection {cname}",
                         tags + ["class:login"],
                         **request("POST", "/wp-login.php", conn, **posted(body))))
        body = (f"log={user}&pwd={{{{rand.alnum:{20 - i}}}}}&wp-submit=Log+In"
                f"&redirect_to=%2F{{{{rand.alnum:{5 + i}}}}}&testcookie=1")
        P.append(one(f"post-close-login-{name}-redirect", f"Wrong password for {name} with a return address",
                     tags + ["class:login"],
                     **request("POST", "/wp-login.php", "close", **posted(body))))
    for name, user in (("unknown", "{{rand.alnum:10}}"), ("admin", "{{fact.admin_login}}")):
        body = f"log={user}&pwd=&wp-submit=Log+In&testcookie=1"
        P.append(one(f"post-close-login-{name}-no-password", f"Login as {name} without a password",
                     tags + ["class:login"],
                     **request("POST", "/wp-login.php", "close", **posted(body))))
    return P


#: (method, target, Connection, version) a held-out request of the site asks: left out here.
HELD = {
    ("GET", "/about.html", "keep-alive", "HTTP/1.0"), ("GET", "/assets/js/site.js", "keep-alive", "HTTP/1.0"),
    ("HEAD", "/assets/css/site.css", "keep-alive", "HTTP/1.0"), ("GET", "/sitemap.xml", "close", "HTTP/1.0"),
    ("OPTIONS", "/about.html", None, "HTTP/1.1"), ("POST", "/about.html", None, "HTTP/1.1"),
}


def scanned(paths: list, files: list, prefix: str, tags: list):
    """What scanners ask of a resource they know: HTTP/1.0, with and without `Host`, of every
    resource, and the two methods a file has no use for (`existing` asks GET and HEAD in
    HTTP/1.1). No class tag on those two: what a file answers says nothing about a path nobody
    has."""
    P = []
    old = [("GET", cname, conn, HOST) for cname, conn in CONNS]
    old += [("HEAD", cname, conn, HOST) for cname, conn in (CONNS[0], CONNS[2])]
    old += [("GET", cname, conn, None) for cname, conn in (CONNS[0], CONNS[2])]
    old += [("HEAD", CONNS[0][0], CONNS[0][1], None)]
    for path in paths:
        name = slug(path) + ("-slash" if path.endswith("/") else "")
        cls = "class:dir-redirect" if path == "/downloads" else "class:static"
        for method, cname, conn, host in old:
            if (method, path, conn, "HTTP/1.0") in HELD:
                continue
            without = "" if host else "-nohost"
            P.append(one(f"{prefix}{method.lower()}-{cname}-10{without}-{name}",
                         f"{method} {path}, HTTP/1.0{' without Host' if not host else ''}, Connection {cname}",
                         tags + [cls], **request(method, path, conn, "HTTP/1.0", host=host)))
    for path in files:
        for method, (cname, conn) in ((m, c) for m in ("OPTIONS", "POST") for c in CONNS):
            if (method, path, conn, "HTTP/1.1") in HELD:
                continue
            P.append(one(f"{prefix}{method.lower()}-{cname}-{slug(path)}", f"{method} {path}, Connection {cname}",
                         tags, **request(method, path, conn)))
    return P


# ---------------------------------------------------------------- held out

def H(pid, desc, method, path, conn="close", **kw):
    return one(pid, desc, ["held-out"], **request(method, path, conn, **kw))


def variants():
    """The forms held-out requests to missing paths take, in turn."""
    return [
        ("get-absent", dict(method="GET", conn=None)),
        ("get-close", dict(method="GET", conn="close")),
        ("get-ka", dict(method="GET", conn="keep-alive")),
        ("head-close", dict(method="HEAD", conn="close")),
        ("head-absent", dict(method="HEAD", conn=None)),
        ("post-close", dict(method="POST", conn="close", body="user=admin&password=admin")),
        ("get-10", dict(method="GET", conn=None, version="HTTP/1.0")),
        ("get-iphost", dict(method="GET", conn="close", host="198.51.100.23")),
        ("get-headers", dict(method="GET", conn=None,
                             headers=["Accept-Encoding: gzip", "X-Forwarded-For: 203.0.113.9"])),
        ("post-absent", dict(method="POST", conn=None, body="cmd=id")),
    ]


def missing(paths):
    P = []
    forms = variants()
    for i, path in enumerate(paths):
        name, v = forms[i % len(forms)]
        v = dict(v)
        method, conn = v.pop("method"), v.pop("conn")
        P.append(H(f"missing-{name}-{slug(path)}", f"{name} of the missing path {path}", method, path, conn, **v))
    return P


def holdout_site():
    P = missing([
        "/admin/", "/signin.aspx", "/.env", "/wp-login.php", "/phpmyadmin/index.php", "/config.json", "/backup.zip",
        "/api/v1/users", "/server-status", "/cgi-bin/luci",
        "/manager/html", "/.svn/wc.db", "/actuator/health", "/index.php", "/boaform/admin/formLogin",
        "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/owa/auth/logon.aspx", "/console/",
        "/shell.jsp", "/solr/admin/info/system",
    ])
    P += [
        H("about-10-keep-alive-cased", "A page, HTTP/1.0 with Connection: Keep-Alive as some clients write it",
          "GET", "/about.html", "Keep-Alive", version="HTTP/1.0", ua="Mozilla/5.0 zgrab/0.x"),
        H("js-10-keep-alive-cased", "A script, HTTP/1.0 with Connection: KEEP-ALIVE", "GET", "/assets/js/site.js",
          "KEEP-ALIVE", version="HTTP/1.0", ua="python-requests/2.32.5"),
        H("docs-host-dot", "A directory index, the Host with a trailing dot", "GET", "/docs/", None,
          host="www.northwind-trading.example."),
        H("index-query-host-upper", "The Host in capitals", "GET", "/index.html?lang=en", None,
          host="WWW.NORTHWIND-TRADING.EXAMPLE"),
        H("contact-query-cookies", "A page with cookies and a forwarded address", "GET", "/contact.html?ref=mail",
          "keep-alive", headers=["Cookie: session=0123456789abcdef", "X-Forwarded-For: 203.0.113.9"]),
        H("css-head-10-ka", "HEAD of a stylesheet, HTTP/1.0 keep-alive", "HEAD", "/assets/css/site.css",
          "keep-alive", version="HTTP/1.0"),
        H("sitemap-get-10-close", "A file, HTTP/1.0 close", "GET", "/sitemap.xml", "close", version="HTTP/1.0",
          ua="Wget/1.25.0"),
        H("about-post", "POST to a page", "POST", "/about.html", None, body="a=1"),
        H("root-post-300", "POST / with a longer form", "POST", "/", "keep-alive", body="q=" + "x" * 298),
        H("csv-head-iphost", "HEAD of a download, IP address as Host", "HEAD", "/downloads/price-list-2026.csv",
          None, host="198.51.100.23"),
        H("dir-assets", "A directory without slash", "GET", "/assets", None),
        H("dir-assets-css", "A nested directory without slash", "GET", "/assets/css", "keep-alive"),
        H("dir-archive-head", "HEAD of a directory without slash", "HEAD", "/downloads/archive", "close"),
        H("dir-assets-img", "A directory without slash, HTTP/1.0", "GET", "/assets/img", None, version="HTTP/1.0"),
        H("query-about", "A page with a query", "GET", "/about.html?utm_source=feed&utm_medium=rss", None),
        H("query-root", "/ with two parameters", "GET", "/?a=1&b=2", "keep-alive"),
        H("query-robots", "A file with an empty parameter", "GET", "/robots.txt?x=", "close"),
        H("norm-dot", "A dot segment", "GET", "/./about.html", None),
        H("norm-slashes", "A double slash", "GET", "//about.html", "close"),
        H("norm-encoded", "A percent-encoded letter", "GET", "/%61bout.html", "keep-alive"),
        H("norm-dotdot", "A parent segment inside the root", "GET", "/docs/../about.html", None),
        H("bad-percent-q9", "An invalid escape", "GET", "/%q9", None),
        H("bad-percent-alone", "A lone percent sign", "GET", "/%", "close"),
        H("bad-percent-miss", "An invalid escape below a path", "GET", "/images/%g1", "keep-alive"),
        H("post-5000", "POST a 5000 byte form to a missing path", "POST", "/upload", "close", body="f=" + "y" * 4998),
        one("post-2m-announced", "POST announcing 2 MiB to a missing path, nothing sent", ["held-out", "body-not-sent"],
            method="POST", target="/upload.php", headers=[FORM_TYPE, "Content-Length: 2097152"]),
        one("post-100g-announced", "POST announcing 100 GiB to /", ["held-out", "body-not-sent"],
            method="POST", target="/", conn=None, headers=[FORM_TYPE, "Content-Length: 107374182400"]),
        H("expect-cased", "Expect: 100-Continue as some clients write it", "POST", "/submit", None,
          headers=["Expect: 100-Continue"]),
        H("expect-head", "HEAD with Expect: 100-continue", "HEAD", "/about.html", None,
          headers=["Expect: 100-continue"]),
        H("expect-other", "An expectation nobody has", "GET", "/", None, headers=["Expect: ping"]),
        H("options-about", "OPTIONS of a page", "OPTIONS", "/about.html", None),
        H("put-shell", "PUT of a script", "PUT", "/uploads/shell.php", "close", body="<?php echo 1; ?>"),
        H("delete-index", "DELETE of the index", "DELETE", "/index.html", "keep-alive"),
    ]
    return P


def holdout_wordpress():
    P = missing([
        "/admin/", "/login-old/", "/.env", "/phpmyadmin/index.php", "/config.json", "/backup.zip",
        "/api/v1/users", "/server-status", "/cgi-bin/luci", "/vendor/autoload.php",
    ])
    P += [
        H("login-return", "The login page with a return address, without Connection", "GET",
          "/wp-login.php?redirect_to=%2Fwp-admin%2Fprofile.php", None, headers=["Accept-Language: en-GB"]),
        H("readme-head-10", "HEAD of readme.html, HTTP/1.0", "HEAD", "/readme.html", None, version="HTTP/1.0",
          ua="WPScan v3 (https://wpscan.org)"),
        H("logo-get", "A core image, as a scanner hashes it", "GET", "/wp-includes/images/w-logo-blue.png",
          "keep-alive"),
        H("mu-plugins-dir", "A content directory without slash", "GET", "/wp-content/mu-plugins", None),
        H("xmlrpc-get", "GET of the XML-RPC endpoint", "GET", "/xmlrpc.php", "keep-alive"),
        H("author-8", "User enumeration by number", "GET", "/?author=8", None),
        H("includes-dir", "The includes directory without slash", "GET", "/wp-includes", None),
        H("root-iphost", "The home page by address", "HEAD", "/", "close", host="198.51.100.23"),
    ]
    return P


#: The static files of the site, asked with a query as well.
SITE_FILES = [p for p in SITE.existing if not p.endswith("/") and p not in ("/downloads",)]


def sets():
    d = {"transport": "tcp", "service": "http"}
    tls = {"transport": "tls", "service": "https"}
    site = [(n, f(SITE, "", ["form"])) for n, f in (
        ("matrix.yaml", matrix), ("host.yaml", hosts), ("expect.yaml", expects), ("body.yaml", bodies),
        ("existing.yaml", existing))]
    site.append(("query.yaml", queried(["/", "/docs/"] + SITE_FILES, "", ["form"])))
    site.append(("spelled.yaml", spelled(SPELLINGS, "", ["form"])))
    wordpress = [
        ("matrix.yaml", matrix(WORDPRESS, "", ["form"])),
        ("host.yaml", hosts(WORDPRESS, "", ["form"], [h for h in HOSTS if h[0] in ("nohost", "iphost")])),
        ("expect.yaml", expects(WORDPRESS, "", ["form"])),
        ("body.yaml", bodies(WORDPRESS, "", ["form"], ("cl0", "huge", "chunked"))),
        ("existing.yaml", existing(WORDPRESS, "", ["form"])),
        ("attack.yaml", attacked("", ["form"])),
        ("resources.yaml", forms_of_wordpress(["form"])),
        ("query.yaml", queried(WORDPRESS_FILES, "", ["form"])),
        ("discovery-paths.yaml", discovery(["form"])),
        ("logins.yaml", logins(["form"])),
    ]
    about = {
        "matrix.yaml": "Method, Connection and HTTP version for an existing resource, missing paths, "
                       "a directory and a malformed target",
        "host.yaml": "The forms of Host",
        "expect.yaml": "Expect: 100-continue and an expectation no server knows",
        "body.yaml": "How a request body is framed and how large it is announced",
        "existing.yaml": "Further existing resources, in every Connection form",
        "attack.yaml": "Login and discovery requests, without Connection and with keep-alive",
        "query.yaml": "Files asked with a query string they have no use for",
        "spelled.yaml": "Spellings of a resource, without Connection and with keep-alive",
        "resources.yaml": "Every resource of the wordpress set, without Connection and with keep-alive",
        "discovery-paths.yaml": "Directories without their slash and the XML-RPC method list",
        "logins.yaml": "Wrong passwords for existing accounts, unknown names and empty fields",
    }
    return {
        "http-known": {"scanned.yaml": ("HTTP/1.0 of every resource, OPTIONS and POST of every file", d,
                                        scanned(SITE.existing, SITE_FILES, "", ["form"]))},
        "http-forms": {n: (about[n], d, p) for n, p in site},
        # The same probes over HTTPS: what a server answers there holds its own scheme (a
        # redirect to a directory with its slash names `https://`), and no request asked only
        # in clear shows it.
        "http-forms-tls": {n: (about[n], tls, p) for n, p in site},
        "wordpress-forms": {n: (about[n], d, p) for n, p in wordpress},
        # The same probes over HTTPS: without them a form asked only in clear is answered over
        # TLS as it was in clear (the login page's redirect to HTTPS then points to itself).
        "wordpress-forms-tls": {n: (about[n], tls, p) for n, p in wordpress},
        "http-holdout": {"requests.yaml": ("Requests no compiled set sends", d, holdout_site())},
        "wordpress-holdout": {"requests.yaml": ("Requests no compiled set sends", d, holdout_wordpress())},
    }
