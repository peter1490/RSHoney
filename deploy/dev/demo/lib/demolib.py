"""Shared helpers of the demo scripts (Python standard library only).

- `Api`: a small JSON client for rsh-api over loopback http, with the dev API key or a
  person's OIDC access token.
- `oidc_login`: the console's sign-in (authorization code with PKCE, public client) against
  the dev stack's Dex, driven without a browser through Dex's local password form. Used for
  the steps the API reserves to people (two-person approvals).

Everything here talks to 127.0.0.1 only; any other host is refused.
"""

import base64
import hashlib
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

DEV_PASSWORD = "rshoney-dev-only"  # deploy/dev/dex/config.yaml: shared development password


def require_loopback(url):
    host = urllib.parse.urlsplit(url).hostname or ""
    try:
        ok = ipaddress.ip_address(host).is_loopback
    except ValueError:
        ok = host == "localhost"
    if not ok:
        raise SystemExit(f"refusing non-loopback URL: {url}")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body[:300]!r}")
        self.status = status
        self.body = body

    def code(self):
        try:
            return json.loads(self.body).get("code")
        except Exception:
            return None


class Api:
    def __init__(self, base, token):
        self.base = require_loopback(base.rstrip("/"))
        self.token = token
        self.opener = urllib.request.build_opener(_NoRedirect)

    def request(self, method, path, body=None, headers=None, raw=False, timeout=30):
        url = self.base + path
        data = None
        h = {"Accept": "application/json", "Authorization": f"Bearer {self.token}"}
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                payload = resp.read()
                if raw:
                    return resp.status, dict(resp.headers), payload
                return json.loads(payload) if payload else None
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, e.read().decode("utf-8", "replace")) from None

    def get(self, path, **params):
        q = {k: v for k, v in params.items() if v is not None}
        return self.request("GET", path + ("?" + urllib.parse.urlencode(q) if q else ""))

    def post(self, path, body=None, headers=None):
        return self.request("POST", path, body if body is not None else {}, headers)

    def list_all(self, path, limit=500, max_pages=50, **params):
        items, cursor = [], None
        for _ in range(max_pages):
            page = self.get(path, limit=limit, cursor=cursor, **params)
            items.extend(page.get("items", []))
            cursor = page.get("next_cursor")
            if not cursor:
                break
        return items


def wait_for(what, fn, timeout, interval=1.0):
    """Polls fn() until it returns something truthy; returns it, or None after timeout."""
    deadline = time.monotonic() + timeout
    last_error = None
    while True:
        try:
            value = fn()
            if value:
                return value
        except Exception as e:  # noqa: BLE001 - polled operations may fail while starting
            last_error = e
        if time.monotonic() >= deadline:
            if last_error is not None:
                print(f"  ({what}: last error {last_error})")
            return None
        time.sleep(interval)


def oidc_login(api_base, email, password=DEV_PASSWORD):
    """Signs `email` in the way the console does and returns the access token."""
    with urllib.request.urlopen(require_loopback(api_base.rstrip("/")) + "/api/v1/auth/config", timeout=10) as r:
        config = json.loads(r.read())
    client_id = config.get("console_client_id")
    issuer = config.get("issuer")
    if not client_id or not issuer:
        raise SystemExit("the API publishes no console client or issuer (oidc.console_client_id)")
    discovery_url = config.get("discovery_url") or issuer.rstrip("/") + "/.well-known/openid-configuration"
    with urllib.request.urlopen(require_loopback(discovery_url), timeout=10) as r:
        discovery = json.loads(r.read())
    scopes = ["openid"] + [s for s in config.get("scopes", []) if s != "openid"]
    redirect_uri = "http://127.0.0.1:5173/auth/callback"
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    url = require_loopback(discovery["authorization_endpoint"]) + "?" + urllib.parse.urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPCookieProcessor(jar))

    def fetch(u, data=None):
        req = urllib.request.Request(require_loopback(u), data=data, method="POST" if data else "GET")
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, resp.headers, resp.read().decode("utf-8", "replace"), resp.url
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode("utf-8", "replace"), u

    code = None
    data = None
    for _ in range(12):
        status, headers, body, at = fetch(url, data)
        data = None
        if status in (301, 302, 303, 307, 308):
            loc = urllib.parse.urljoin(url, headers.get("Location", ""))
            if loc.startswith(redirect_uri):
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
                if q.get("state", [""])[0] != state:
                    raise SystemExit("sign-in: state mismatch")
                if "error" in q:
                    raise SystemExit(f"sign-in refused: {q['error'][0]}")
                code = q["code"][0]
                break
            url = loc
            continue
        if status == 200 and 'name="password"' in body:
            m = re.search(r'<form[^>]*action="([^"]*)"', body)
            action = urllib.parse.urljoin(url, m.group(1).replace("&amp;", "&")) if m else url
            url = action
            data = urllib.parse.urlencode({"login": email, "password": password}).encode()
            continue
        raise SystemExit(f"sign-in for {email}: unexpected answer {status} at {at}")
    if not code:
        raise SystemExit(f"sign-in for {email}: no authorization code")
    form = urllib.parse.urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
        }
    ).encode()
    req = urllib.request.Request(
        require_loopback(discovery["token_endpoint"]),
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        tokens = json.loads(r.read())
    return tokens["access_token"]


def release_kill_switch(api_base, kill_switch_id, reason, requester="admin@rsh-dev.test", approver="admin2@rsh-dev.test"):
    """Releases a kill switch the way the API demands: one person files the request, a second
    approves it, the first executes it. Returns the executed approval."""
    first = Api(api_base, oidc_login(api_base, requester))
    second = Api(api_base, oidc_login(api_base, approver))
    approval = first.post(
        "/api/v1/approvals",
        {"kind": "killswitch.release", "object_id": kill_switch_id, "reason": reason},
    )
    second.post(f"/api/v1/approvals/{approval['id']}/approve", {"comment": "local demo: second approver"})
    return first.post(f"/api/v1/approvals/{approval['id']}/execute")


def read_secret(path):
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def run_dir():
    return os.environ.get("RUN") or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), ".run")


def dev_env():
    """KEY=VALUE pairs of the dev stack's environment file (deploy/dev/.env, else .env.example)."""
    dev = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    path = os.path.join(dev, ".env")
    if not os.path.exists(path):
        path = os.path.join(dev, ".env.example")
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def state_query(sql, params=()):
    """Rows of a read-only query on the dev stack's state store (its own container, psql -At).

    For seam checks of what the pipeline and the API write to tables the API does not serve.
    `params` are passed as psql variables (:'p1', :'p2'…), never spliced into the text.
    """
    env = dev_env()
    container = os.environ.get("DEMO_COMPOSE_PROJECT", "rsh-dev") + "-postgres-1"
    cmd = ["docker", "exec", "-i", container, "psql", "-X", "-At", "-v", "ON_ERROR_STOP=1",
           "-U", env.get("POSTGRES_USER", "rshoney"), "-d", env.get("POSTGRES_DB", "rshoney")]
    for i, p in enumerate(params, 1):
        cmd += ["-v", f"p{i}={p}"]
    r = subprocess.run(cmd, input="BEGIN READ ONLY;\n" + sql + ";\nCOMMIT;\n", capture_output=True,
                       text=True, timeout=30, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"psql: {r.stderr.strip()[:200]}")
    rows = [line.split("|") for line in r.stdout.splitlines() if line and line not in ("BEGIN", "COMMIT")]
    return rows
