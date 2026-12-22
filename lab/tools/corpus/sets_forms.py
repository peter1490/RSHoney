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
    """The common forms of every further resource that exists."""
    P = []
    for path in t.existing:
        for method, cname, conn in (("GET", "absent", None), ("GET", "ka", "keep-alive"),
                                    ("HEAD", "absent", None), ("HEAD", "close", "close")):
            cls = "class:dir-redirect" if path in (t.directory, "/downloads") else "class:static"
            # A trailing slash is part of the name: /downloads and /downloads/ differ.
            name = slug(path) + ("-slash" if path.endswith("/") else "")
            P.append(one(f"{prefix}{method.lower()}-{cname}-{name}", f"{method} {path}, Connection {cname}",
                         tags + [cls], **request(method, path, conn)))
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
        H("about-close-cased", "A page, Connection: Close as some clients write it", "GET", "/about.html", "Close",
          ua="Mozilla/5.0 zgrab/0.x"),
        H("robots-ka-cased", "robots.txt, Connection: Keep-Alive", "GET", "/robots.txt", "Keep-Alive",
          ua="python-requests/2.32.5"),
        H("docs-host-port", "A directory index, the Host with its port", "GET", "/docs/", None, host=HOST + ":80"),
        H("root-host-upper", "The Host in capitals", "GET", "/", None, host="WWW.NORTHWIND-TRADING.EXAMPLE"),
        H("contact-cookies", "A page with cookies and a forwarded address", "GET", "/contact.html", "keep-alive",
          headers=["Cookie: session=0123456789abcdef", "X-Forwarded-For: 203.0.113.9"]),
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
        H("expect-cased", "Expect: 100-Continue as some clients write it", "POST", "/", None,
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
        H("login-absent", "The login page without Connection", "GET", "/wp-login.php", None,
          headers=["Accept-Language: en-GB"]),
        H("readme-head", "HEAD of readme.html", "HEAD", "/readme.html", None, ua="WPScan v3 (https://wpscan.org)"),
        H("license-get", "license.txt, a core file", "GET", "/license.txt", "keep-alive"),
        H("content-dir", "The content directory", "GET", "/wp-content/", None),
        H("xmlrpc-get", "GET of the XML-RPC endpoint", "GET", "/xmlrpc.php", "keep-alive"),
        H("author-2", "User enumeration by number", "GET", "/?author=2", None),
        H("includes-dir", "The includes directory without slash", "GET", "/wp-includes", None),
        H("root-iphost", "The home page by address", "HEAD", "/", "close", host="198.51.100.23"),
    ]
    return P


def sets():
    d = {"transport": "tcp", "service": "http"}
    site = [(n, f(SITE, "", ["form"])) for n, f in (
        ("matrix.yaml", matrix), ("host.yaml", hosts), ("expect.yaml", expects), ("body.yaml", bodies),
        ("existing.yaml", existing))]
    wordpress = [
        ("matrix.yaml", matrix(WORDPRESS, "", ["form"])),
        ("host.yaml", hosts(WORDPRESS, "", ["form"], [h for h in HOSTS if h[0] in ("nohost", "iphost")])),
        ("expect.yaml", expects(WORDPRESS, "", ["form"])),
        ("body.yaml", bodies(WORDPRESS, "", ["form"], ("cl0", "huge", "chunked"))),
        ("existing.yaml", existing(WORDPRESS, "", ["form"])),
    ]
    about = {
        "matrix.yaml": "Method, Connection and HTTP version for an existing resource, missing paths, "
                       "a directory and a malformed target",
        "host.yaml": "The forms of Host",
        "expect.yaml": "Expect: 100-continue and an expectation no server knows",
        "body.yaml": "How a request body is framed and how large it is announced",
        "existing.yaml": "Further existing resources, in the common forms",
    }
    return {
        "http-forms": {n: (about[n], d, p) for n, p in site},
        "wordpress-forms": {n: (about[n], d, p) for n, p in wordpress},
        "http-holdout": {"requests.yaml": ("Requests no compiled set sends", d, holdout_site())},
        "wordpress-holdout": {"requests.yaml": ("Requests no compiled set sends", d, holdout_wordpress())},
    }
