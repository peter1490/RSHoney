"""The `phpmyadmin` probe set and its held-out set `phpmyadmin-holdout`.

Targets: lab/refs/phpmyadmin-*/ (both personas). Probes hold no persona value: names of the
persona's databases and users are not used, the host is `{{target.host}}` and IP addresses of
the documentation ranges stand for scanners that ask by address. Failed logins draw their user
names and passwords; the token and session cookie of the login page are taken from its answer
(format 2 `extract`), so the request is the one a browser or a brute forcer sends.

No probe asks for a compressed login page (`Accept-Encoding` on `/`, `/index.php` or the login POST),
although every browser does: the reference compresses it, the body then differs from answer to
answer (it holds a token), and the profile compiler cannot express a compressed body. It refused
some of these probes and compiled one into random bytes labelled gzip, so none is in the set.

`sets()` has the shape of the other sets_*.py modules. Run on its own to (re)write
lab/corpus/phpmyadmin/ and lab/corpus/phpmyadmin-holdout/ with the generator's rendering:

    python3 -I lab/tools/corpus/sets_phpmyadmin.py           # write
    python3 -I lab/tools/corpus/sets_phpmyadmin.py --check   # fail if a file would change

It exits 2 if a probe id repeats or a held-out probe asks what a compiled one asks.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from gen_lib import ACCEPT_HTML, HOST, probe, recv, req, send  # noqa: E402

SET = "phpmyadmin"
HELD = "phpmyadmin-holdout"

TCP = {"transport": "tcp", "service": "http"}
TLS = {"transport": "tls", "service": "https"}

WAIT = {"until": "idle", "idle_ms": 500, "timeout_ms": 4000}
#: The login form's two values that every POST must send back (the cookie is the session id).
FORM_VARS = {"ss": 'name="set_session" value="([0-9a-f]+)"', "tok": 'name="token" value="([0-9a-f]+)"'}
NEXT_VARS = {"ss2": 'name="set_session" value="([0-9a-f]+)"', "tok2": 'name="token" value="([0-9a-f]+)"'}
FORM_TYPE = "Content-Type: application/x-www-form-urlencoded"

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
CURL = "curl/8.17.0"
PYREQ = "python-requests/2.32.5"
NUCLEI = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"
ENCODING = "Accept-Encoding: gzip, deflate"
#: A client that refuses compression: what Python's `urllib` and `http.client` send by themselves.
IDENTITY = "Accept-Encoding: identity"
#: How current browsers, and Go's HTTP client, spell the offer.
OTHER_ENCODINGS = [("gz-browser", "Accept-Encoding: gzip, deflate, br, zstd"), ("gz-go", "Accept-Encoding: gzip")]
#: Compressed answers that scripts fetch to read a version: asked also with `IDENTITY`, so that
#: the compiled bundle does not send gzip to a client that did not offer it, and with the other
#: usual spellings, which it then has to know by their value.
VARIED = ("theme-css", "jquery", "messages", "doc-root", "doc-index", "doc-intro", "doc-search",
          "doc-doctools", "doc-options")
REFERER = f"Referer: http://{HOST}/"
#: Cookies another application of the same host left in the browser.
FOREIGN_COOKIE = "Cookie: _ga=GA1.2.1234567890.1700000000; theme=dark"

#: The three ways a client states the connection's fate, as the id suffix and the header value.
CONNS = [("absent", None), ("ka", "keep-alive"), ("close", "close")]


def one(pid, desc, tags, method="GET", target="/", r=None, **kw):
    """One request and its answer."""
    kw.setdefault("conn", "close")
    return probe(pid, desc, tags, send(req(method, target, **kw)), recv(r or WAIT))


def forms(pid, desc, tags, method="GET", target="/", conns=CONNS, **kw):
    """The same request in each `Connection` form."""
    return [one(f"{pid}-{name}", f"{desc}, Connection {name}", tags, method, target, conn=conn, **kw)
            for name, conn in conns]


def post_body(user, password, server="1", session="{{var.ss}}", token="{{var.tok}}"):
    return (f"set_session={session}&pma_username={user}&pma_password={password}"
            f"&server={server}&token={token}")


def post(body, cookie="phpMyAdmin={{var.ss}}; pma_lang=en", target="/index.php?route=/", extra=(),
         conn=None, region="body"):
    """A login form POST; the length is computed from the values of the run. A probe with two
    POSTs gives each its own `region`."""
    headers = [FORM_TYPE, *extra]
    if cookie is not None:
        headers.append(f"Cookie: {cookie}")
    headers.append(f"Content-Length: {{{{len:{region}}}}}")
    return send(req("POST", target, headers=headers, conn=conn, accept=ACCEPT_HTML,
                    body=f"{{{{begin:{region}}}}}{body}{{{{end:{region}}}}}"))


def login_get(target="/", conn=None, extra=()):
    """Loads the login page and keeps what the form sends back."""
    return [send(req("GET", target, conn=conn, accept=ACCEPT_HTML, headers=extra)),
            recv(dict(WAIT, extract=FORM_VARS))]


def flow(pid, desc, tags, *posts, target="/", extra=()):
    """GET of the login page, then the POSTs, all on one connection."""
    steps = login_get(target, extra=extra)
    for p in posts:
        steps += [p, recv(WAIT)]
    return probe(pid, desc, tags, *steps)


# ------------------------------------------------------------------ the site

#: Every asset the login page asks for, as it names them.
ASSETS = [
    ("jquery-ui-css", "/themes/pmahomme/jquery/jquery-ui.css"),
    ("codemirror-css", "/js/vendor/codemirror/lib/codemirror.css?v=5.2.3"),
    ("show-hint-css", "/js/vendor/codemirror/addon/hint/show-hint.css?v=5.2.3"),
    ("lint-css", "/js/vendor/codemirror/addon/lint/lint.css?v=5.2.3"),
    ("theme-css", "/themes/pmahomme/css/theme.css?v=5.2.3"),
    ("jquery", "/js/vendor/jquery/jquery.min.js?v=5.2.3"),
    ("jquery-migrate", "/js/vendor/jquery/jquery-migrate.min.js?v=5.2.3"),
    ("sprintf", "/js/vendor/sprintf.js?v=5.2.3"),
    ("ajax", "/js/dist/ajax.js?v=5.2.3"),
    ("keyhandler", "/js/dist/keyhandler.js?v=5.2.3"),
    ("jquery-ui", "/js/vendor/jquery/jquery-ui.min.js?v=5.2.3"),
    ("name-conflict-fixes", "/js/dist/name-conflict-fixes.js?v=5.2.3"),
    ("bootstrap", "/js/vendor/bootstrap/bootstrap.bundle.min.js?v=5.2.3"),
    ("js-cookie", "/js/vendor/js.cookie.js?v=5.2.3"),
    ("jquery-validate", "/js/vendor/jquery/jquery.validate.min.js?v=5.2.3"),
    ("timepicker", "/js/vendor/jquery/jquery-ui-timepicker-addon.js?v=5.2.3"),
    ("jquery-debounce", "/js/vendor/jquery/jquery.debounce-1.0.6.js?v=5.2.3"),
    ("menu-resizer", "/js/dist/menu_resizer.js?v=5.2.3"),
    ("cross-framing", "/js/dist/cross_framing_protection.js?v=5.2.3"),
    ("messages", "/js/messages.php?l=en&v=5.2.3&lang=en"),
    ("config-js", "/js/dist/config.js?v=5.2.3"),
    ("doclinks", "/js/dist/doclinks.js?v=5.2.3"),
    ("functions", "/js/dist/functions.js?v=5.2.3"),
    ("navigation", "/js/dist/navigation.js?v=5.2.3"),
    ("indexes", "/js/dist/indexes.js?v=5.2.3"),
    ("common", "/js/dist/common.js?v=5.2.3"),
    ("page-settings", "/js/dist/page_settings.js?v=5.2.3"),
    ("tracekit", "/js/vendor/tracekit.js?v=5.2.3"),
    ("error-report", "/js/dist/error_report.js?v=5.2.3"),
    ("drag-drop-import", "/js/dist/drag_drop_import.js?v=5.2.3"),
    ("shortcuts", "/js/dist/shortcuts_handler.js?v=5.2.3"),
    ("console-js", "/js/dist/console.js?v=5.2.3"),
    ("sql-lint", "/js/dist/codemirror/addon/lint/sql-lint.js?v=5.2.3"),
    ("codemirror-js", "/js/vendor/codemirror/lib/codemirror.js?v=5.2.3"),
    ("sql-mode", "/js/vendor/codemirror/mode/sql/sql.js?v=5.2.3"),
    ("runmode", "/js/vendor/codemirror/addon/runmode/runmode.js?v=5.2.3"),
    ("show-hint", "/js/vendor/codemirror/addon/hint/show-hint.js?v=5.2.3"),
    ("sql-hint", "/js/vendor/codemirror/addon/hint/sql-hint.js?v=5.2.3"),
    ("lint", "/js/vendor/codemirror/addon/lint/lint.js?v=5.2.3"),
    ("favicon", "/favicon.ico"),
    ("logo", "/themes/pmahomme/img/logo_right.png"),
    ("dot-gif", "/themes/dot.gif"),
    ("s-error-png", "/themes/pmahomme/img/s_error.png"),
    ("b-help-png", "/themes/pmahomme/img/b_help.png"),
    ("s-notice-png", "/themes/pmahomme/img/s_notice.png"),
    ("s-success-png", "/themes/pmahomme/img/s_success.png"),
]

#: Files that tell a version, and files a scanner reads because they should not be readable.
FILES = [
    ("readme", "/README"),
    ("changelog", "/ChangeLog"),
    ("package-json", "/package.json"),
    ("composer-json", "/composer.json"),
    ("composer-lock", "/composer.lock"),
    ("yarn-lock", "/yarn.lock"),
    ("license", "/LICENSE"),
    ("robots", "/robots.txt"),
    ("create-tables-sql", "/sql/create_tables.sql"),
    ("installed-json", "/vendor/composer/installed.json"),
    ("login-twig", "/templates/login/form.twig"),
    ("config-sample", "/config.sample.inc.php"),
    ("config-default", "/libraries/config.default.php"),
    ("vendor-config", "/libraries/vendor_config.php"),
    ("vendor-autoload", "/vendor/autoload.php"),
    ("show-config-errors", "/show_config_errors.php"),
    ("url-php", "/url.php"),
    ("url-php-external", "/url.php?url=https%3A%2F%2Fwww.phpmyadmin.net%2F"),
]

DOCS = [
    ("doc-root", "/doc/html/"),
    ("doc-index", "/doc/html/index.html"),
    ("doc-intro", "/doc/html/intro.html"),
    ("doc-search", "/doc/html/search.html"),
    ("doc-doctools", "/doc/html/_static/doctools.js"),
    ("doc-options", "/doc/html/_static/documentation_options.js"),
]


def front():
    t = ["class:login"]
    P = []
    P += forms("root", "Login page at /", t, accept=ACCEPT_HTML)
    P += forms("root-head", "HEAD of the login page", t, "HEAD")
    P += forms("index-php", "/index.php", t, target="/index.php")
    P += forms("route-root", "The login page by its route", t, target="/index.php?route=/",
               conns=CONNS[1:])
    P += [
        one("root-curl", "Login page as curl asks", t, ua=CURL),
        one("root-python", "Login page as a script asks", t, ua=PYREQ, conn="keep-alive"),
        one("root-lang-query", "?lang=fr", t, target="/?lang=fr"),
        one("index-lang-query", "/index.php?lang=de", t, target="/index.php?route=/&lang=de"),
        one("root-accept-language-fr", "Login page in French by Accept-Language", t,
            headers=["Accept-Language: fr-FR,fr;q=0.9,en;q=0.5"]),
        one("root-accept-language-en", "Login page with an English Accept-Language", t,
            headers=["Accept-Language: en-GB,en;q=0.9"]),
        one("root-accept-language-us", "Login page with a browser's usual Accept-Language", t,
            headers=["Accept-Language: en-US,en;q=0.5"], accept=ACCEPT_HTML, ua=FIREFOX, conn="keep-alive"),
        one("root-accept-language-us-close", "The same browser closing", t,
            headers=["Accept-Language: en-US,en;q=0.5"], accept=ACCEPT_HTML, ua=FIREFOX),
        one("root-accept-language-us9", "Login page with another browser's usual Accept-Language", t,
            headers=["Accept-Language: en-US,en;q=0.9"]),
        one("root-accept-language-unknown", "A language nobody translates", t,
            headers=["Accept-Language: xx,zz;q=0.5"]),
        one("root-accept-language-fr-ka", "Login page in French by Accept-Language, keep-alive", t,
            headers=["Accept-Language: fr-FR,fr;q=0.9,en;q=0.5"], conn="keep-alive"),
        one("root-accept-language-en-ka", "Login page with an English Accept-Language, keep-alive", t,
            headers=["Accept-Language: en-GB,en;q=0.9"], conn="keep-alive"),
        one("root-accept-language-unknown-ka", "A language nobody translates, keep-alive", t,
            headers=["Accept-Language: xx,zz;q=0.5"], conn="keep-alive"),
        one("root-cookie-foreign", "A visitor with another application's cookies", t,
            headers=[FOREIGN_COOKIE]),
        one("root-cookie-foreign-ka", "The same, keep-alive", t, headers=[FOREIGN_COOKIE],
            conn="keep-alive"),
        one("index-cookie-foreign-ka", "/index.php with another application's cookies", t,
            target="/index.php", headers=[FOREIGN_COOKIE], conn="keep-alive"),
        one("root-cookie-lang", "A visitor who already chose a language", t,
            headers=["Cookie: pma_lang=en"]),
        one("root-cookie-lang-fr", "A visitor who chose French", t, headers=["Cookie: pma_lang=fr"]),
        one("root-cookie-order", "A returning visitor, the language cookie first", t,
            headers=["Cookie: pma_lang=en; phpMyAdmin={{rand.hex:32}}"], conn="keep-alive"),
        one("root-cookie-stale", "A session cookie the server does not know", t,
            headers=["Cookie: phpMyAdmin={{rand.hex:32}}; pma_lang=en"]),
        one("root-cookie-junk", "A malformed session cookie", t, headers=["Cookie: phpMyAdmin=zzz"]),
        one("root-pma-auth-cookies", "Cookies of an expired login", t,
            headers=["Cookie: pmaUser-1={{rand.alnum:24}}; pmaAuth-1={{rand.alnum:48}}"]),
        one("root-session-expired", "?session_expired=1", t, target="/index.php?session_expired=1"),
        one("root-credentials-query", "Credentials in the query", t,
            target="/?pma_username={{rand.alnum:8#u}}&pma_password={{rand.alnum:10#p}}&server=1"),
        one("root-ten", "Login page, HTTP/1.0", t, version="HTTP/1.0", conn=None),
        one("root-ten-ka", "Login page, HTTP/1.0 keep-alive", t, version="HTTP/1.0", conn="keep-alive"),
        one("root-ten-nohost", "Login page, HTTP/1.0 without Host", t, version="HTTP/1.0", conn=None,
            host=None),
        one("root-head-ten", "HEAD of the login page, HTTP/1.0", t, "HEAD", version="HTTP/1.0",
            conn=None),
    ]
    # A visitor who comes back with the session the page gave: the server echoes it.
    P.append(probe(
        "root-revisit", "The login page twice with the session cookie of the first answer", t,
        *login_get(conn=None),
        send(req("GET", "/", headers=["Cookie: phpMyAdmin={{var.ss}}; pma_lang=en"], conn=None,
                 accept=ACCEPT_HTML)),
        recv(WAIT)))
    return P


def assets():
    P = []
    for pid, path in ASSETS:
        static = ["class:asset"]
        P.append(one(f"asset-{pid}", f"{path}", static, target=path, conn="keep-alive"))
        # The plain request plus `Accept-Encoding` and nothing else: the compiler tells the two
        # answers apart by what differs between the requests. (With `Accept-Language` beside it, as a
        # browser sends, it took that header for the one that decides.)
        P.append(one(f"asset-{pid}-gz", f"{path}, accepting gzip", ["class:asset-gzip"],
                     target=path, conn="keep-alive", headers=[ENCODING]))
        if pid in VARIED:
            P.append(one(f"asset-{pid}-identity", f"{path}, refusing compression", ["class:asset"],
                         target=path, conn="keep-alive", headers=[IDENTITY]))
            for tag, header in OTHER_ENCODINGS:
                P.append(one(f"asset-{pid}-{tag}", f"{path}, {header}", ["class:asset-gzip"],
                             target=path, conn="keep-alive", headers=[header]))
    for pid, path in [("theme-css", ASSETS[4][1]), ("jquery", ASSETS[5][1]), ("favicon", "/favicon.ico")]:
        P += forms(f"asset-{pid}-form", f"{path}", ["class:asset"], target=path,
                   conns=[CONNS[0], CONNS[2]])
        P.append(one(f"asset-{pid}-head", f"HEAD {path}", ["class:asset"], "HEAD", path))
    return P


def files():
    P = []
    for pid, path in FILES:
        P.append(one(pid, path, ["class:file"], target=path))
    for pid, path in FILES[:4] + FILES[6:8]:
        P.append(one(f"{pid}-ka", f"{path}, keep-alive", ["class:file"], target=path, conn="keep-alive"))
        P.append(one(f"{pid}-absent", f"{path}, no Connection header", ["class:file"], target=path,
                     conn=None))
        P.append(one(f"{pid}-head", f"HEAD {path}", ["class:file"], "HEAD", path))
    P += [
        one("changelog-gz", "ChangeLog asking for compression", ["class:file"], target="/ChangeLog",
            headers=["Accept-Encoding: gzip"]),
        one("package-json-gz", "package.json asking for compression", ["class:file"],
            target="/package.json", headers=["Accept-Encoding: gzip, deflate"]),
        one("sql-gz", "A SQL file asking for compression", ["class:file"],
            target="/sql/create_tables.sql", headers=["Accept-Encoding: gzip"]),
        one("readme-ten", "README, HTTP/1.0", ["class:file"], target="/README", version="HTTP/1.0",
            conn=None),
        one("readme-ten-ka", "README, HTTP/1.0 keep-alive", ["class:file"], target="/README",
            version="HTTP/1.0", conn="keep-alive"),
        one("readme-range", "The first bytes of README", ["class:file"], target="/README",
            headers=["Range: bytes=0-10"]),
        one("readme-query", "README with a query", ["class:file"], target="/README?v=1"),
        one("changelog-post", "POST to a file", ["class:file"], "POST", "/ChangeLog",
            headers=["Content-Length: 0"]),
        one("readme-options", "OPTIONS of a file", ["class:file"], "OPTIONS", "/README"),
    ]
    for pid, path in DOCS:
        P.append(one(pid, path, ["class:doc"], target=path, accept=ACCEPT_HTML))
        P.append(one(f"{pid}-gz", f"{path}, compressed", ["class:doc-gzip"], target=path,
                     accept=ACCEPT_HTML, headers=[ENCODING], conn="keep-alive"))
        P.append(one(f"{pid}-identity", f"{path}, refusing compression", ["class:doc"], target=path,
                     accept=ACCEPT_HTML, headers=[IDENTITY], conn="keep-alive"))
        for tag, header in OTHER_ENCODINGS:
            P.append(one(f"{pid}-{tag}", f"{path}, {header}", ["class:doc-gzip"], target=path,
                         accept=ACCEPT_HTML, headers=[header], conn="keep-alive"))
    P += forms("doc-root-form", "/doc/html/", ["class:doc"], target="/doc/html/", conns=CONNS[:2])
    P.append(one("doc-root-head", "HEAD /doc/html/", ["class:doc"], "HEAD", "/doc/html/"))
    return P


def conditional():
    t = ["class:conditional"]
    P = []
    for pid, path in [("readme", "/README"), ("theme-css", "/themes/pmahomme/css/theme.css?v=5.2.3"),
                      ("favicon", "/favicon.ico"), ("jquery", "/js/vendor/jquery/jquery.min.js?v=5.2.3")]:
        etag = {"etag": r'(?mi)^ETag: ("[^"\r\n]*")', "lm": r"(?mi)^Last-Modified: ([^\r\n]+)"}
        first = [send(req("GET", path, conn=None)), recv(dict(WAIT, extract=etag))]
        P.append(probe(f"{pid}-if-none-match", f"{path} with the ETag it sent", t, *first,
                       send(req("GET", path, headers=["If-None-Match: {{var.etag}}"], conn=None)),
                       recv(WAIT)))
        P.append(probe(f"{pid}-if-modified-since", f"{path} with the date it sent", t, *first,
                       send(req("GET", path, headers=["If-Modified-Since: {{var.lm}}"], conn=None)),
                       recv(WAIT)))
    P += [
        one("readme-etag-stale", "An ETag the file does not have", t, target="/README",
            headers=['If-None-Match: "0-0000000000000"']),
        one("readme-ims-old", "A date before the file's", t, target="/README",
            headers=["If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT"]),
    ]
    return P


# ------------------------------------------------------------------ logins

#: The session and language cookies, which have other names over TLS.
SESSION_COOKIES = {"http": "phpMyAdmin={{var.ss}}; pma_lang=en",
                   "https": "__Secure-phpMyAdmin_https={{var.ss}}; __Secure-pma_lang_https=en"}
#: The same as another client writes them: the language first, or the session cookie alone.
COOKIE_ORDER = {"http": "pma_lang=en; phpMyAdmin={{var.ss}}",
                "https": "__Secure-pma_lang_https=en; __Secure-phpMyAdmin_https={{var.ss}}"}
COOKIE_ALONE = {"http": "phpMyAdmin={{var.ss}}", "https": "__Secure-phpMyAdmin_https={{var.ss}}"}


def logins(surface):
    t = ["class:auth"] if surface == "http" else ["class:auth-tls"]
    tag = "" if surface == "http" else "tls-"
    drawn = [("short", 4), ("eight", 8), ("twelve", 12)]
    P = []

    def submit(body, cookie=SESSION_COOKIES[surface], **kw):
        return post(body, cookie=cookie, **kw)

    for name, n in drawn:
        u = f"{{{{rand.alnum:{n}#u}}}}"
        P.append(flow(f"{tag}fail-{name}", f"A wrong password, a user of {n} drawn characters", t,
                      submit(post_body(u, "{{rand.alnum:10#p}}"))))
    P += [
        flow(f"{tag}fail-empty-password", "A drawn user and no password", t,
             submit(post_body("{{rand.alnum:8#u}}", ""))),
        flow(f"{tag}fail-root", "root / toor", t, submit(post_body("root", "toor"))),
        flow(f"{tag}fail-admin", "admin / admin", t, submit(post_body("admin", "admin"))),
        flow(f"{tag}fail-cookie-order", "The cookies in the other order", t,
             submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}"), cookie=COOKIE_ORDER[surface])),
        flow(f"{tag}fail-cookie-alone", "The session cookie alone", t,
             submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}"), cookie=COOKIE_ALONE[surface])),
        flow(f"{tag}fail-no-token", "A login form without a token", t,
             submit(f"pma_username={{{{rand.alnum:8#u}}}}&pma_password={{{{rand.alnum:10#p}}}}&server=1")),
    ]
    P.append(flow(f"{tag}fail-bare", "User, password and server only: no cookie, no token", t,
                  submit("pma_username={{rand.alnum:8#u}}&pma_password={{rand.alnum:10#p}}&server=1",
                         cookie=None)))
    if surface != "http":
        P += [
            flow(f"{tag}fail-empty-user", "An empty user name", t, submit(post_body("", "{{rand.alnum:10#p}}"))),
            flow(f"{tag}fail-no-cookie", "The form without the session cookie", t,
                 submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}"), cookie=None)),
            flow(f"{tag}fail-index-php", "The form posted to /index.php", t,
                 submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}"), target="/index.php")),
            flow(f"{tag}fail-server-only", "The user, the password and nothing else, no cookie", t,
                 submit("pma_username={{rand.alnum:8#u}}&pma_password={{rand.alnum:10#p}}", cookie=None)),
            flow(f"{tag}fail-stale-cookie", "A cookie of no session and no token", t,
                 submit("pma_username={{rand.alnum:8#u}}&pma_password={{rand.alnum:10#p}}&server=1",
                        cookie="__Secure-phpMyAdmin_https={{rand.hex:32}}; __Secure-pma_lang_https=en")),
        ]
        return P
    P += [
        flow(f"{tag}fail-server-only", "The user, the password and nothing else, no cookie", t,
             submit("pma_username={{rand.alnum:8#u}}&pma_password={{rand.alnum:10#p}}", cookie=None)),
        flow(f"{tag}fail-session-no-token", "The session of the form, but no token", t,
             submit("set_session={{var.ss}}&pma_username={{rand.alnum:8#u}}"
                  "&pma_password={{rand.alnum:10#p}}&server=1")),
        flow(f"{tag}fail-stale-cookie", "A cookie of no session and no token", t,
             submit("pma_username={{rand.alnum:8#u}}&pma_password={{rand.alnum:10#p}}&server=1",
                  cookie="phpMyAdmin={{rand.hex:32}}; pma_lang=en")),
        flow(f"{tag}fail-bad-token", "A token the session does not have", t,
             submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}", token="{{rand.hex:32}}"))),
        flow(f"{tag}fail-empty-user", "An empty user name", t, submit(post_body("", "{{rand.alnum:10#p}}"))),
        flow(f"{tag}fail-server-two", "A server number that is not configured", t,
             submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}", server="2"))),
        flow(f"{tag}fail-no-cookie", "The form without the session cookie", t,
             submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}"), cookie=None)),
        flow(f"{tag}fail-index-php", "The form posted to /index.php", t,
             submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}"), target="/index.php")),
        probe(f"{tag}fail-twice", "Two wrong passwords, the second with what the first answer sends", t,
              *login_get(),
              submit(post_body("{{rand.alnum:8#u}}", "{{rand.alnum:10#p}}")),
              recv(dict(WAIT, extract=NEXT_VARS)),
              submit(post_body("{{rand.alnum:8#u2}}", "{{rand.alnum:10#p2}}", session="{{var.ss2}}",
                             token="{{var.tok2}}"),
                   cookie="phpMyAdmin={{var.ss2}}; pma_lang=en", region="second"),
              recv(WAIT)),
        flow(f"{tag}fail-quote", "A user name with a quote", t,
             submit(post_body("%27+OR+1%3D1--+-", "{{rand.alnum:8#p}}"))),
    ]
    return P


# ------------------------------------------------------------------ scanners and odd requests

#: Paths scanners ask that do not exist here.
ABSENT = [
    "/phpmyadmin/", "/phpMyAdmin/", "/pma/", "/mysql/", "/dbadmin/", "/phpmyadmin",
    "/phpmyadmin/index.php", "/setup", "/setup/", "/setup/index.php", "/scripts/setup.php",
    "/phpmyadmin/scripts/setup.php", "/admin/", "/.env", "/.git/config", "/config.inc.php",
    "/config.inc.php.bak", "/config.inc.php~", "/wp-login.php", "/xmlrpc.php", "/phpinfo.php",
    "/server-info", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/cgi-bin/",
    "/HNAP1", "/manager/html", "/actuator/health", "/boaform/admin/formLogin", "/backup.sql",
    "/dump.sql", "/api/index.php",
]

#: Directories that answer 403, and those asked without their slash.
FORBIDDEN = ["/js/", "/libraries/", "/templates/", "/vendor/", "/themes/", "/tmp/", "/sql/", "/doc/",
             "/locale/", "/server-status", "/.htaccess", "/.htpasswd"]
NO_SLASH = ["/js", "/themes", "/libraries", "/doc", "/doc/html", "/sql", "/templates",
            "/themes/pmahomme", "/themes/pmahomme/img"]

#: Requests to the application's own entry points.
ROUTES = [
    ("route-setup", "/index.php?route=/setup"),
    ("route-databases", "/index.php?route=/server/databases"),
    ("route-export", "/index.php?route=/server/export"),
    ("route-version", "/index.php?route=/version-check"),
    ("route-structure", "/index.php?route=/database/structure&db=mysql"),
    ("route-ajax", "/index.php?ajax_request=true&ajax_page_request=true"),
    ("lfi-db-sql", "/index.php?target=db_sql.php%253f/../../../../../../etc/passwd"),
    ("lfi-server-sql", "/?target=server_sql.php%253F/../../sessions/sess_x"),
    ("path-info", "/index.php/{{rand.alnum:8}}"),
]


def slug(path):
    out = "".join(c if c.isalnum() else "-" for c in path.strip("/")).strip("-").lower()
    while "--" in out:
        out = out.replace("--", "-")
    return out or "root"


def scanners():
    P = []
    seen = set()
    for path in ABSENT:
        pid = f"absent-{slug(path)}"
        if pid in seen:
            pid += "-b" if path.endswith("/") else "-c"
        seen.add(pid)
        P.append(one(pid, f"{path} (absent)", ["class:notfound"], target=path, ua=NUCLEI))
    for path in FORBIDDEN:
        P.append(one(f"forbidden-{slug(path)}", f"{path} (403)", ["class:forbidden"], target=path))
    for path in NO_SLASH:
        P.append(one(f"noslash-{slug(path)}", f"{path} without a slash", ["class:redirect"], target=path))
    for path in ["/doc/html", "/js"]:
        P.append(one(f"noslash-{slug(path)}-ka", f"{path} without a slash, keep-alive", ["class:redirect"],
                     target=path, conn="keep-alive"))
        P.append(one(f"noslash-{slug(path)}-ten", f"{path} without a slash, HTTP/1.0 without Host",
                     ["class:redirect"], target=path, version="HTTP/1.0", conn=None, host=None))
    for pid, path in ROUTES:
        P.append(one(pid, path, ["class:route"], target=path))
    for n, ext in [(8, ""), (10, ""), (12, ""), (8, ".php"), (10, ".php"), (8, ".html"), (8, ".txt"),
                   (8, "/"), (6, ".png")]:
        tag = ext.strip("./") or ("dir" if ext == "/" else "plain")
        P.append(one(f"missing-{tag}-{n}", f"A missing path of {n} drawn characters {ext}", ["class:notfound"],
                     target=f"/{{{{rand.alnum:{n}}}}}{ext}"))
    for n, ext in [(8, ""), (10, ".php"), (12, ""), (8, ".html"), (10, "/"), (8, ".txt"), (12, ".php")]:
        tag = ext.strip("./") or ("dir" if ext == "/" else "plain")
        P.append(one(f"missing-{tag}-{n}-ka", f"A missing path of {n} drawn characters {ext}, keep-alive",
                     ["class:notfound"], target=f"/{{{{rand.alnum:{n}}}}}{ext}", conn="keep-alive"))
    # Without a Connection header, as many HTTP libraries ask, and with a query.
    for n, ext in [(8, ""), (10, ".php"), (12, ""), (8, ".html"), (10, "/"), (8, ".txt"), (12, ".php")]:
        tag = ext.strip("./") or ("dir" if ext == "/" else "plain")
        P.append(one(f"missing-{tag}-{n}-no-conn", f"A missing path of {n} drawn characters {ext}, no Connection",
                     ["class:notfound"], target=f"/{{{{rand.alnum:{n}}}}}{ext}", conn=None))
    for n, ext, conn, name in [(8, ".php", "keep-alive", "ka"), (10, "", "keep-alive", "ka"),
                               (12, ".php", "keep-alive", "ka"), (8, ".php", None, "no-conn"),
                               (10, "", None, "no-conn"), (12, ".php", None, "no-conn")]:
        P.append(one(f"missing-query-{n}-{name}", f"A missing path with a query, {name}", ["class:notfound"],
                     target=f"/{{{{rand.alnum:{n}}}}}{ext}?{{{{rand.alnum:3}}}}={{{{rand.alnum:5}}}}", conn=conn))
    P += [
        one("missing-ka", "A missing path, keep-alive", ["class:notfound"], target="/{{rand.alnum:10}}",
            conn="keep-alive"),
        one("missing-absent-conn", "A missing path, no Connection header", ["class:notfound"],
            target="/{{rand.alnum:10}}", conn=None),
        one("missing-head", "HEAD of a missing path", ["class:notfound"], "HEAD", "/{{rand.alnum:10}}"),
        one("missing-head-ka", "HEAD of a missing path, keep-alive", ["class:notfound"], "HEAD",
            "/{{rand.alnum:10}}", conn="keep-alive"),
        one("missing-post", "POST to a missing path", ["class:notfound"], "POST", "/{{rand.alnum:10}}",
            headers=[FORM_TYPE, "Content-Length: 9"], body="cmd=whoami"[:9]),
        one("missing-ten", "A missing path, HTTP/1.0", ["class:notfound"], target="/{{rand.alnum:10}}",
            version="HTTP/1.0", conn=None),
        one("missing-gzip", "A missing path asking for compression", ["class:notfound"],
            target="/{{rand.alnum:10}}", headers=["Accept-Encoding: gzip"]),
        one("missing-query", "A missing path with a query", ["class:notfound"],
            target="/{{rand.alnum:10}}?{{rand.alnum:4}}={{rand.alnum:4}}"),
        one("missing-deep", "A missing path below a missing directory", ["class:notfound"],
            target="/{{rand.alnum:6}}/{{rand.alnum:8}}.php"),
        one("forbidden-ka", "A directory without index, keep-alive", ["class:forbidden"], target="/js/",
            conn="keep-alive"),
        one("forbidden-head", "HEAD of a directory without index", ["class:forbidden"], "HEAD", "/libraries/"),
        one("forbidden-ten", "A directory without index, HTTP/1.0 without Host", ["class:forbidden"],
            target="/js/", version="HTTP/1.0", conn=None, host=None),
    ]
    return P


def methods():
    t = ["class:method"]
    P = [
        one("options-root", "OPTIONS /", t, "OPTIONS"),
        one("options-star", "OPTIONS *", t, "OPTIONS", "*"),
        one("trace-root", "TRACE /", t, "TRACE"),
        one("put-root", "PUT /", t, "PUT", headers=["Content-Length: 0"]),
        one("delete-root", "DELETE /", t, "DELETE"),
        one("foo-root", "A method nobody defines", t, "FOO"),
        one("propfind-root", "PROPFIND /", t, "PROPFIND", headers=["Depth: 1", "Content-Length: 0"]),
        one("trace-missing", "TRACE of a missing path", t, "TRACE", "/{{rand.alnum:8}}"),
        one("options-missing", "OPTIONS of a missing path", t, "OPTIONS", "/{{rand.alnum:8}}"),
        one("put-missing", "PUT of a missing path", t, "PUT", "/{{rand.alnum:8}}.php",
            headers=["Content-Length: 3"], body="abc"),
        one("post-root-empty", "POST / with no body", t, "POST", headers=["Content-Length: 0"]),
        one("post-root-junk", "POST / with a body that is no login", t, "POST",
            headers=[FORM_TYPE], body="a={{rand.alnum:8}}"),
    ]
    for i, ip in enumerate(["198.51.100.23", "203.0.113.77"]):
        P += [
            one(f"iphost-{i}-root", f"/ asked by the address {ip}", ["class:login"], host=ip),
            one(f"iphost-{i}-readme", f"README asked by the address {ip}", ["class:file"], target="/README",
                host=ip),
            one(f"iphost-{i}-missing", f"A missing path asked by the address {ip}", ["class:notfound"],
                target="/{{rand.alnum:10}}", host=ip),
            one(f"iphost-{i}-forbidden", f"A directory asked by the address {ip}", ["class:forbidden"],
                target="/js/", host=ip),
            one(f"iphost-{i}-noslash", f"A directory without slash asked by the address {ip}",
                ["class:redirect"], target="/themes", host=ip),
        ]
    P += [
        one("localhost-root", "/ asked as localhost", ["class:login"], host="localhost"),
        one("localhost-missing", "A missing path asked as localhost", ["class:notfound"],
            target="/{{rand.alnum:10}}", host="localhost"),
    ]
    return P


def hostile():
    t = ["malformed", "class:hostile"]
    return [
        one("no-host", "HTTP/1.1 without Host", t, host=None),
        one("bad-percent", "A lone percent sign", t, target="/%"),
        one("bad-percent-hex", "An invalid escape", t, target="/%zz"),
        one("encoded-traversal", "Encoded parent segments", t, target="/%2e%2e/%2e%2e/etc/passwd"),
        one("encoded-slash", "An encoded slash", t, target="/..%2f..%2fetc/passwd"),
        one("dot-segment", "A parent segment inside the root", t, target="/themes/../README"),
        one("double-slash", "A double slash", t, target="//README"),
        one("long-target", "A request target of 9000 bytes", t, target="/" + "a" * 9000),
        one("long-header", "A header of 9000 bytes", t, headers=["X-Pad: " + "a" * 9000]),
        one("bad-version", "A version that does not exist", t, version="HTTP/9.9"),
        one("lowercase-method", "get in lower case", t, "get"),
        probe("garbage-line", "A line that is no request", t, send("NONSENSE\r\n\r\n"), recv(WAIT)),
        probe("tls-on-http", "A TLS client hello on the plain port", t,
              send("\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"), recv(WAIT)),
        probe("pipelined", "Two requests in one write", t,
              send(req("GET", "/README", conn="keep-alive") + req("GET", "/robots.txt", conn="close")),
              recv(WAIT)),
    ]


# ------------------------------------------------------------------ limits and idle connections

def limits():
    """Where the reference stops reading a request, and when it gives up on a silent client.

    Apache's defaults are about 8 KB a line and 100 header fields; each limit is asked just below
    and just above, so that the compiler brackets it. The reference's `KeepAliveTimeout` and
    request read timeout show in the three connections left idle."""
    t = ["class:limits"]
    long_path = "/" + ("a" * 99 + "/") * 81
    fields = [f"X-Probe-{i}: {i}" for i in range(96)]
    P = [
        one("line-8100", "A request line of about 8 KB the server reads", t, target=long_path),
        one("line-8200", "A request line just over the limit", t, target=long_path + "a" * 100),
        one("field-8100", "A header line of about 8 KB the server reads", t, target="/README",
            headers=["X-Pad: " + "a" * 8100]),
        one("field-8200", "A header line just over the limit", t, target="/README",
            headers=["X-Pad: " + "a" * 8200]),
        one("fields-100", "A hundred header lines", t, target="/README", headers=fields),
        one("fields-101", "A hundred and one header lines", t, target="/README",
            headers=fields + ["X-Probe-96: 96"]),
        probe("requests-on-one-connection", "105 requests on one connection: the request limit", t,
              send("".join(req(target="/robots.txt", conn="keep-alive", ua=None, accept=None)
                           for _ in range(104))
                   + req(target="/robots.txt", ua=None, accept=None)),
              recv({"until": "close", "timeout_ms": 20000})),
    ]
    s = ["class:timeout"]
    P += [
        probe("idle-keepalive", "A keep-alive connection left idle", s,
              send(req("GET", "/robots.txt", conn="keep-alive")),
              recv({"until": "close", "timeout_ms": 20000})),
        probe("idle-silent", "Connect and send nothing", s, recv({"until": "close", "timeout_ms": 70000})),
        probe("idle-partial", "A request line and one header, then silence", s,
              send(f"GET / HTTP/1.1\r\nHost: {HOST}\r\n"), recv({"until": "close", "timeout_ms": 45000})),
    ]
    return P


# ------------------------------------------------------------------ the same over TLS

def tls():
    P = []
    t = ["class:login-tls"]
    P += forms("tls-root", "Login page over TLS", t, accept=ACCEPT_HTML)
    P += [
        one("tls-root-head", "HEAD over TLS", t, "HEAD"),
        one("tls-index-php", "/index.php over TLS", t, target="/index.php"),
        one("tls-root-curl", "Login page over TLS as curl asks", t, ua=CURL, conn="keep-alive"),
        one("tls-root-ten", "Login page over TLS, HTTP/1.0", t, version="HTTP/1.0", conn=None),
        one("tls-root-iphost", "/ over TLS asked by address", t, host="198.51.100.23"),
        probe("tls-root-revisit", "The page twice with the session cookie of the first answer", t,
              *login_get(conn=None),
              send(req("GET", "/", conn=None, accept=ACCEPT_HTML,
                       headers=["Cookie: __Secure-phpMyAdmin_https={{var.ss}}; __Secure-pma_lang_https=en"])),
              recv(WAIT)),
    ]
    st = ["class:asset-tls"]
    for pid, path in [("favicon", "/favicon.ico"), ("theme-css", "/themes/pmahomme/css/theme.css?v=5.2.3"),
                      ("jquery", "/js/vendor/jquery/jquery.min.js?v=5.2.3"),
                      ("logo", "/themes/pmahomme/img/logo_right.png"), ("readme", "/README"),
                      ("changelog", "/ChangeLog"), ("robots", "/robots.txt"), ("doc-root", "/doc/html/"),
                      ("package-json", "/package.json"), ("messages", "/js/messages.php?l=en&v=5.2.3&lang=en")]:
        P.append(one(f"tls-{pid}", f"{path} over TLS", st, target=path, conn="keep-alive"))
        if pid in ("theme-css", "jquery", "doc-root", "messages"):
            P.append(one(f"tls-{pid}-gz", f"{path} over TLS, accepting gzip", ["class:asset-gzip-tls"],
                         target=path, conn="keep-alive", headers=[ENCODING]))
            P.append(one(f"tls-{pid}-identity", f"{path} over TLS, refusing compression", st,
                         target=path, conn="keep-alive", headers=[IDENTITY]))
            for tag, header in OTHER_ENCODINGS:
                P.append(one(f"tls-{pid}-{tag}", f"{path} over TLS, {header}", ["class:asset-gzip-tls"],
                             target=path, conn="keep-alive", headers=[header]))
    P += [
        one("tls-noslash-doc", "/doc/html without slash over TLS", ["class:redirect-tls"], target="/doc/html"),
        one("tls-noslash-themes", "/themes without slash over TLS", ["class:redirect-tls"], target="/themes"),
        one("tls-forbidden-js", "/js/ over TLS", ["class:forbidden-tls"], target="/js/"),
        one("tls-forbidden-libraries", "/libraries/ over TLS", ["class:forbidden-tls"], target="/libraries/"),
        one("tls-options-root", "OPTIONS / over TLS", ["class:method-tls"], "OPTIONS"),
        one("tls-trace-root", "TRACE / over TLS", ["class:method-tls"], "TRACE"),
    ]
    # The dynamic pages and Apache's own answers as a browser asks them, on a kept connection:
    # they name their surface (cookie names, the `Port` of an error page, `https://` in a redirect).
    P += forms("tls-index-php-form", "/index.php over TLS", t, target="/index.php", conns=CONNS[:2])
    P += forms("tls-route-root", "The login page by its route over TLS", t, target="/index.php?route=/",
               conns=CONNS[1:])
    P += forms("tls-head", "HEAD of the login page over TLS", t, "HEAD", conns=CONNS[:2])
    P += [
        one("tls-root-cookie-lang-fr", "A visitor who chose French, over TLS", t,
            headers=["Cookie: __Secure-pma_lang_https=fr"], conn="keep-alive"),
        one("tls-root-cookie-foreign", "Another application's cookies, over TLS", t,
            headers=[FOREIGN_COOKIE]),
        one("tls-root-cookie-foreign-ka", "The same over TLS, keep-alive", t, headers=[FOREIGN_COOKIE],
            conn="keep-alive"),
        one("tls-root-cookie-back", "A returning visitor over TLS", t,
            headers=["Cookie: __Secure-pma_lang_https=en; __Secure-phpMyAdmin_https={{rand.hex:32}}"],
            conn="keep-alive"),
        one("tls-root-python", "Login page over TLS as a script asks", t, ua=PYREQ, conn="keep-alive"),
        one("tls-forbidden-js-ka", "/js/ over TLS, keep-alive", ["class:forbidden-tls"], target="/js/",
            conn="keep-alive"),
        one("tls-forbidden-libraries-ka", "/libraries/ over TLS, keep-alive", ["class:forbidden-tls"],
            target="/libraries/", conn="keep-alive"),
        one("tls-forbidden-js-no-conn", "/js/ over TLS, no Connection header", ["class:forbidden-tls"],
            target="/js/", conn=None),
        one("tls-forbidden-libraries-no-conn", "/libraries/ over TLS, no Connection header",
            ["class:forbidden-tls"], target="/libraries/", conn=None),
        one("tls-noslash-doc-ka", "/doc/html without slash over TLS, keep-alive", ["class:redirect-tls"],
            target="/doc/html", conn="keep-alive"),
        one("tls-noslash-themes-ka", "/themes without slash over TLS, keep-alive", ["class:redirect-tls"],
            target="/themes", conn="keep-alive"),
    ]
    for path in ["/phpmyadmin/", "/setup/index.php", "/.env", "/config.inc.php"]:
        P.append(one(f"tls-absent-{slug(path)}", f"{path} over TLS (absent)", ["absent-tls"],
                     target=path))
        P.append(one(f"tls-absent-{slug(path)}-ka", f"{path} over TLS (absent), keep-alive", ["absent-tls"],
                     target=path, conn="keep-alive"))
    for n, ext in [(8, ""), (10, ".php"), (8, "/"), (10, ".txt")]:
        tag = ext.strip("./") or ("dir" if ext == "/" else "plain")
        P.append(one(f"tls-missing-{tag}-{n}", f"A missing path over TLS ({n} drawn characters {ext})",
                     ["absent-tls"], target=f"/{{{{rand.alnum:{n}}}}}{ext}"))
    P.append(one("tls-missing-head", "HEAD of a missing path over TLS", ["class:notfound-tls"], "HEAD",
                 "/{{rand.alnum:10}}"))
    P += logins("https")
    # No route class for anything sent over TLS: the compiler's class rules do not tell the two
    # surfaces apart, and one learned from TLS answers served them in clear (a `Port 443` footer,
    # the `__Secure-` cookies of the login page) to whoever asked a path nobody captured.
    for p in P:
        p["tags"] = [t[len("class:"):] if t.startswith("class:") else t for t in p["tags"]]
    return P


# ------------------------------------------------------------------ held out

def held_out():
    """Requests no compiled probe sends: other paths, forms, lengths and spellings."""
    t = ["held-out"]

    def H(pid, desc, method="GET", target="/", **kw):
        return one(pid, desc, t, method, target, **kw)

    P = [
        H("pma-index", "A phpMyAdmin below /pma/", target="/pma/index.php", ua=CURL),
        H("mysqladmin-head", "HEAD of another usual directory", "HEAD", "/mysqladmin/"),
        H("phpmyadmin2", "A versioned directory name", target="/phpMyAdmin-5.2.3/index.php",
          ua=NUCLEI, conn="keep-alive"),
        H("route-variables", "Another route of the application", target="/index.php?route=/server/variables"),
        H("route-structure-is", "The structure of another database",
          target="/index.php?route=/database/structure&db=information_schema", conn=None),
        H("lang-es-query", "The login page in another language by query", target="/index.php?lang=es"),
        H("root-no-cache", "Reload of the login page", headers=["Cache-Control: max-age=0",
          "Upgrade-Insecure-Requests: 1"], conn="keep-alive", accept=ACCEPT_HTML),
        H("root-dnt", "The login page with a header nobody reads", headers=["DNT: 1"], conn=None),
        H("css-plain", "The theme without its version query", target="/themes/pmahomme/css/theme.css"),
        H("readme-query-ka", "README with another query", target="/README?release=1", conn="keep-alive"),
        H("changelog-head-ka", "HEAD of the ChangeLog, keep-alive", "HEAD", "/ChangeLog", conn="keep-alive"),
        H("favicon-ten-ka", "The icon, HTTP/1.0 keep-alive", target="/favicon.ico", version="HTTP/1.0",
          conn="keep-alive"),
        H("robots-iphost", "robots.txt asked by address", target="/robots.txt", host="192.0.2.99"),
        H("package-ims", "package.json not changed since a date",
          target="/package.json", headers=["If-Modified-Since: Wed, 08 Oct 2025 00:00:00 GMT"]),
        H("readme-encoded", "A percent-encoded letter in a file name", target="/%52EADME"),
        H("changelog-dot", "A dot segment", target="/./ChangeLog", conn="keep-alive"),
        H("index-double-slash", "A double slash before index.php", target="//index.php"),
        H("missing-bak", "A missing backup", target="/{{rand.alnum:14}}.bak"),
        H("missing-nested-php", "A missing PHP file two levels down",
          target="/{{rand.alnum:6}}/{{rand.alnum:5}}/{{rand.alnum:7}}.php", conn=None),
        H("missing-ten-ka", "A missing path, HTTP/1.0 keep-alive", target="/{{rand.alnum:9}}",
          version="HTTP/1.0", conn="keep-alive"),
        H("patch-root", "PATCH /", "PATCH", headers=["Content-Length: 0"]),
        H("search-root", "SEARCH /", "SEARCH", headers=["Content-Length: 0"]),
        H("js-noslash-ten", "/themes/pmahomme/js, HTTP/1.0", target="/themes/pmahomme/js",
          version="HTTP/1.0", conn=None),
        H("forbidden-img", "A directory of images", target="/themes/pmahomme/img/"),
        H("forbidden-composer", "Another directory without index", target="/vendor/composer/",
          conn="keep-alive"),
        H("autoload-real", "A vendor script", target="/vendor/composer/autoload_real.php"),
        H("doc-glossary", "Another documentation page", target="/doc/html/glossary.html"),
        H("logo-left", "An image the login page does not use", target="/themes/pmahomme/img/logo_left.png"),
        H("url-php-other", "A redirect asked for another site", target="/url.php?url=https%3A%2F%2Fexample.org%2F"),
        H("setup-servers", "The servers page of an installer", target="/setup/index.php?page=servers"),
    ]
    P += [
        flow("fail-six", "A wrong password, a user of 6 drawn characters", t,
             post(post_body("{{rand.alnum:6#u}}", "{{rand.alnum:9#p}}"))),
        flow("fail-sixteen", "A wrong password, a user of 16 drawn characters", t,
             post(post_body("{{rand.alnum:16#u}}", "{{rand.alnum:7#p}}"))),
        flow("fail-written-user", "A user name no compiled probe writes", t,
             post(post_body("sa", "{{rand.alnum:10#p}}"))),
        probe("post-without-get", "A login form sent with no page asked first", t,
              send(req("POST", "/index.php?route=/", headers=[FORM_TYPE], accept=ACCEPT_HTML, conn="close",
                       body="pma_username={{rand.alnum:8#u}}&pma_password={{rand.alnum:8#p}}"
                            "&server=1&token={{rand.hex:32}}")),
              recv(WAIT)),
    ]
    over_tls = [
        one("tls-changelog-ten", "ChangeLog over TLS, HTTP/1.0", t, target="/ChangeLog", version="HTTP/1.0",
            conn=None),
        one("tls-doc-head", "HEAD /doc/html/ over TLS", t, "HEAD", "/doc/html/"),
        one("tls-missing-asp", "A missing ASP file over TLS", t, target="/{{rand.alnum:8}}.asp"),
        flow("tls-fail-ten", "A wrong password over TLS, 10 drawn characters", t,
             post(post_body("{{rand.alnum:10#u}}", "{{rand.alnum:10#p}}"))),
    ]
    for p in over_tls:
        p["transport"], p["service"] = TLS["transport"], TLS["service"]
    return P + over_tls


# ------------------------------------------------------------------ the plain twins

def as_plain(text):
    """What a request sent over TLS would be in clear: the cookies have their plain names."""
    return (text.replace("__Secure-phpMyAdmin_https", "phpMyAdmin")
            .replace("__Secure-pma_lang_https", "pma_lang")
            .replace(f"https://{HOST}/", f"http://{HOST}/"))


def asked(p):
    """What a probe sends, comparable across the two surfaces."""
    return tuple((kind, as_plain(value)) for kind, value in p["steps"] if kind == "send")


def twins(plain, over_tls):
    """A plain-HTTP copy of every TLS probe that no plain probe already sends.

    The compiler tells the surfaces apart only between probes that are otherwise alike: without
    the twin of a TLS request its answer (a `Port 443` footer, a `__Secure-` cookie) was served
    in clear to whoever sent the same request there."""
    seen = {asked(p) for p in plain}
    out = []
    for p in over_tls:
        if asked(p) in seen:
            continue
        seen.add(asked(p))
        q = {"id": "clear-" + p["id"][len("tls-"):], "description": "In clear: " + p["description"],
             "tags": [t[:-len("-tls")] if t.endswith("-tls") else t for t in p["tags"]],
             "steps": [(k, as_plain(v) if k == "send" else v) for k, v in p["steps"]]}
        # No route class either: a twin held back to test a class rule is answered by its TLS
        # original meanwhile, and the rule is refused.
        out.append(q)
    return out


#: Request headers that change nothing about which page is meant.
PLAIN_HEADERS = {"host", "user-agent", "accept", "connection", "referer"}
FORMS = ("", "Connection: keep-alive\r\n", "Connection: close\r\n")


#: What the held-out set asks itself (method, target, `Connection` form): never compiled.
HELD_OUT_ASKS = {("HEAD", "/ChangeLog", "ka")}


def connection_forms(probes):
    """Each plain `GET` and `HEAD` of the set in the `Connection` forms it was not asked in.

    A compiled route answers only the request forms it was captured with: a file asked for only
    with `Connection: keep-alive` was a 404 for `curl` and Go tools, which send no `Connection`
    header, and for `urllib`, which sends `close`."""
    def parts(p):
        sends = [v for k, v in p["steps"] if k == "send"]
        if len(sends) != 1 or not sends[0].endswith("\r\n\r\n"):
            return None
        line, *headers = sends[0][:-4].split("\r\n")
        words = line.split(" ")
        names = {h.split(":", 1)[0].lower() for h in headers}
        if (len(words) != 3 or words[0] not in ("GET", "HEAD") or words[2] != "HTTP/1.1"
                or "{{rand" in words[1] or len(words[1]) > 200 or not names <= PLAIN_HEADERS
                # A path that is not there is answered in any form by the rules for missing paths.
                or words[1] in ABSENT):
            return None
        conn = next((h + "\r\n" for h in headers if h.lower().startswith("connection:")), "")
        return words[0], words[1], [h for h in headers if not h.lower().startswith("connection:")], conn

    taken = {(x[0], x[1], x[3]) for x in map(parts, probes) if x}
    out = []
    for p in probes:
        x = parts(p)
        if not x:
            continue
        method, target, headers, _ = x
        for name, form in zip(("absent", "ka", "close"), FORMS):
            if (method, target, form) in taken or (method, target, name) in HELD_OUT_ASKS:
                continue
            taken.add((method, target, form))
            text = "".join(f"{h}\r\n" for h in [f"{method} {target} HTTP/1.1", *headers]) + form + "\r\n"
            out.append({"id": f"{p['id']}-form-{name}", "description": f"{p['description']}, Connection {name}",
                        "tags": [t.removeprefix("class:") for t in p["tags"]],
                        "steps": [(k, text if k == "send" else v) for k, v in p["steps"]]})
    return out


def sets():
    plain = {
        "site.yaml": front() + assets(),
        "files.yaml": files() + conditional(),
        "auth.yaml": logins("http"),
        "scanner.yaml": scanners(),
        "methods.yaml": methods() + hostile() + limits(),
    }
    over_tls = tls()
    plain["forms.yaml"] = connection_forms([p for probes in plain.values() for p in probes])
    over_tls += connection_forms(over_tls)
    plain_twins = twins([p for probes in plain.values() for p in probes], over_tls)
    return {
        SET: {
            "site.yaml": ("The login page, its assets and the documentation", TCP, plain["site.yaml"]),
            "files.yaml": ("Version files, documentation, conditional and range requests", TCP,
                           plain["files.yaml"]),
            "auth.yaml": ("Failed logins with the token and session of the login page", TCP,
                          plain["auth.yaml"]),
            "scanner.yaml": ("Scanner paths, routes, missing paths, directories", TCP,
                             plain["scanner.yaml"]),
            "methods.yaml": ("Methods, addresses as Host, malformed requests, limits and idle connections",
                             TCP, plain["methods.yaml"]),
            "forms.yaml": ("The other `Connection` forms of the files and pages above", TCP, plain["forms.yaml"]),
            "tls.yaml": ("The same over TLS", TLS, over_tls),
            "twins.yaml": ("The requests only asked over TLS, in clear", TCP, plain_twins),
        },
        HELD: {
            "requests.yaml": ("Requests no compiled set sends", TCP, held_out()),
        },
    }


# ------------------------------------------------------------------ writing

OWN_HEADER = ("# GENERATED by lab/tools/corpus/sets_phpmyadmin.py. Edit it and re-run it\n"
              "# (python3 -I lab/tools/corpus/sets_phpmyadmin.py); hand edits are overwritten.\n")


def main(argv: list) -> int:
    import importlib.util

    check = "--check" in argv
    tools = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("gen_corpus", os.path.join(tools, "gen-corpus.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.FORMAT2_SETS = set(gen.FORMAT2_SETS) | {SET, HELD}
    gen.HELD_OUT = {HELD: (SET,)}
    gen.SET_DOC[SET] = ("What scanners, brute forcers and visitors ask a phpMyAdmin: the login page and its "
                        "assets, failed logins with drawn user names, version files, scanner paths, missing "
                        "paths, methods, HTTP/1.0, HEAD, conditional requests, addresses as Host, over HTTP "
                        "and TLS.")
    gen.SET_DOC[HELD] = ("Held out: requests no probe of `phpmyadmin` sends. `rsh-lab build --held-out` replays "
                         "them; `rsh-lab compile` refuses them.")
    all_sets = sets()
    repeated = gen.repeats(all_sets)
    if repeated:
        print("held-out probes must send what no compiled probe sends:\n  " + "\n  ".join(repeated),
              file=sys.stderr)
        return 2
    changed = []
    for set_name, files_of_set in all_sets.items():
        ids = [p["id"] for s in files_of_set.values() for p in s[2]]
        dup = sorted({i for i in ids if ids.count(i) > 1})
        if dup:
            print(f"{set_name}: duplicate probe ids {dup}", file=sys.stderr)
            return 2
        want = {}
        for name, s in files_of_set.items():
            text = gen.render(set_name, name, s)
            want[name] = OWN_HEADER + "\n".join(text.split("\n")[2:])
        note = gen.readme(set_name, files_of_set) + "\n"
        note = note.replace(
            "Generated by `lab/tools/gen-corpus.py` from `lab/tools/corpus/`; edit the generator, not the YAML.",
            "Generated by `lab/tools/corpus/sets_phpmyadmin.py`; edit the generator, not the YAML.")
        note = note.replace("GENERATED by lab/tools/gen-corpus.py", "GENERATED by lab/tools/corpus/sets_phpmyadmin.py")
        want["README.md"] = note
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
    print(f"{len(changed)} files " + ("would change" if check else "written"))
    return 1 if check and changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
