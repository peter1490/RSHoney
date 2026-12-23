#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml==6.0.3"]
# ///
"""Validate the Golden Lab corpus and target definitions against lab/corpus/FORMAT.md (v1, and
format 2 of section 2.1 in files that declare `format: 2`).

    lab/tools/validate-corpus.sh                 # everything under lab/corpus and lab/refs
    lab/tools/validate-corpus.sh lab/corpus/smtp # one set (or file, or target.yaml)

Independent of crates/rsh-lab (a second implementation of the same rules), plus
lab-specific checks:
  * YAML parses; set name equals its directory; one version per set; ids unique in a set
  * steps: exactly one key each, known keys, value types and ranges, escapes, placeholders,
    send_hex / send_b64 decoding, no step after close, starttls only on plain TCP
  * HTTP requests with Content-Length: the declared length equals the body length
    (rand placeholders counted at their length); mismatches are errors unless the probe
    is tagged `malformed`
  * every service a probe uses is defined by at least one lab target
  * target.yaml: ref/variant/services/facts shape, host:port forms, unknown keys

Exit status 1 if any error. Warnings mirror the rsh-lab linter.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import sys

import yaml

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_STEPS = 1000
MAX_WAIT_MS = 600_000
MAX_RECV = 64 * 1024 * 1024
MAX_SEND = 16 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
KEBAB = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
PH_OK = re.compile(r"^(target\.(host|addr|port)|client\.(addr|port)|rand\.(alnum|hex|digits):([0-9]+)(#([A-Za-z0-9_-]+))?)$")
# Format 2 placeholders (FORMAT.md section 2.1).
PH2_VAR = re.compile(r"^var\.([A-Za-z0-9_-]+)$")
PH2_FACT = re.compile(r"^fact\.[A-Za-z0-9_.-]+$")
PH2_REGION = re.compile(r"^(begin|end|len(?:\.(hex|u8|u16be|u16le|u24le|u32be|u32le))?):([A-Za-z0-9_-]+)$")
VAR_NAME = re.compile(r"^[A-Za-z0-9_-]+$")
TARGET_KEYS = {"ref", "reference", "name", "id", "variant", "description", "product", "host", "services", "facts",
               "persona", "persona_facts"}


class Report:
    def __init__(self):
        self.errors = 0
        self.warnings = 0

    def err(self, where, msg):
        self.errors += 1
        print(f"error: {where}: {msg}")

    def warn(self, where, msg):
        self.warnings += 1
        print(f"warning: {where}: {msg}")


def decode_escapes(s: str):
    """FORMAT §2 escapes. Returns (bytes-with-placeholder-markers, error)."""
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
            continue
        if i + 1 >= len(s):
            return None, "trailing backslash"
        n = s[i + 1]
        simple = {"r": 13, "n": 10, "t": 9, "0": 0, "\\": 92, '"': 34, "'": 39}
        if n in simple:
            out.append(simple[n])
            i += 2
        elif n == "x":
            h = s[i + 2 : i + 4]
            if len(h) != 2 or not all(ch in "0123456789abcdefABCDEF" for ch in h):
                return None, f"bad \\x escape at offset {i}"
            out.append(int(h, 16))
            i += 4
        else:
            return None, f"unknown escape \\{n} at offset {i}"
    return bytes(out), None


def parse_send(s: str, where, rep: Report, fmt: int = 1, state: dict | None = None):
    """Split like rsh-lab: raw `{{...}}` are placeholders, escapes are decoded in literal parts only.

    Returns a list of ("lit", bytes) and ("ph", kind, length-or-None) parts, or None on error.
    With `fmt` 2, `state` holds the variables extracted so far (`vars`) and the regions begun
    and ended (`begun`, `ended`, `lens`)."""
    parts = []
    named = {}
    rest = s
    while True:
        i = rest.find("{{")
        lit = rest if i < 0 else rest[:i]
        if lit:
            b, e = decode_escapes(lit)
            if e:
                rep.err(where, f"send: {e}")
                return None
            parts.append(("lit", b))
        if i < 0:
            return parts
        j = rest.find("}}", i + 2)
        if j < 0:
            rep.err(where, "send: unterminated placeholder")
            return None
        expr = rest[i + 2 : j].strip()
        rest = rest[j + 2 :]
        pm = PH_OK.match(expr)
        if not pm and fmt == 2 and state is not None:
            vm, rm = PH2_VAR.match(expr), PH2_REGION.match(expr)
            if vm:
                if vm.group(1) not in state["vars"]:
                    rep.err(where, f"variable {vm.group(1)!r} is not extracted by an earlier recv step")
                parts.append(("ph", expr, None))
                continue
            if PH2_FACT.match(expr):
                parts.append(("ph", expr, None))
                continue
            if rm:
                kind, name = rm.group(1), rm.group(3)
                if kind == "begin":
                    if name in state["begun"]:
                        rep.err(where, f"region {name!r} begins twice")
                    state["begun"].add(name)
                elif kind == "end":
                    if name not in state["begun"]:
                        rep.err(where, f"region {name!r} ends before it begins")
                    if name in state["ended"]:
                        rep.err(where, f"region {name!r} ends twice")
                    state["ended"].add(name)
                else:
                    state["lens"].add(name)
                    parts.append(("ph", expr, None))
                continue
        if not pm:
            rep.err(where, f"unknown placeholder {{{{{expr}}}}}" + (" (format 2 only)" if fmt == 1 and (
                PH2_VAR.match(expr) or PH2_FACT.match(expr) or PH2_REGION.match(expr)) else ""))
            return None
        if pm.group(4):
            n = int(pm.group(5))
            if not 1 <= n <= 4096:
                rep.err(where, f"placeholder length {n} outside 1..4096")
            if pm.group(7):
                spec = (pm.group(4), n)
                if named.setdefault(pm.group(7), spec) != spec:
                    rep.err(where, f"named placeholder #{pm.group(7)} used with different kinds or lengths")
            parts.append(("ph", pm.group(4), n))
        else:
            parts.append(("ph", expr, None))


UNKNOWN = "\x00\x01?\x01\x00"
REQ_RE = re.compile(r"[A-Z]{3,10} \S+ HTTP/1\.[01]\r\n")


def render(parts) -> str:
    """Payload as latin-1 text; rand placeholders as filler of their length, others as a sentinel."""
    out = []
    for p in parts:
        if p[0] == "lit":
            out.append(p[1].decode("latin-1"))
        else:
            out.append("X" * p[2] if p[2] is not None else UNKNOWN)
    return "".join(out)


def check_http_stream(stream: str, where, tags, rep: Report):
    """Follow HTTP/1.x requests through everything a probe sends and compare Content-Length with the body."""
    if "malformed" in tags or "body-not-sent" in tags:
        return
    pos = 0
    while REQ_RE.match(stream, pos):
        hend = stream.find("\r\n\r\n", pos)
        if hend < 0:
            return
        hl = [h.lower() for h in stream[pos:hend].split("\r\n")[1:]]
        te = [h.split(":", 1)[1].strip() for h in hl if h.startswith("transfer-encoding:")]
        if te:
            if te != ["chunked"] or any(h.startswith("content-length:") for h in hl):
                return
            q = hend + 4
            while True:
                e = stream.find("\r\n", q)
                if e < 0:
                    rep.err(where, "chunked body ends inside a chunk-size line")
                    return
                size_s = stream[q:e].split(";", 1)[0].strip()
                if UNKNOWN in size_s:
                    return
                try:
                    size = int(size_s, 16)
                except ValueError:
                    rep.err(where, f"chunk size {size_s!r} is not hexadecimal")
                    return
                if size == 0:
                    t = stream.find("\r\n\r\n", e) if stream[e + 2 : e + 4] != "\r\n" else e
                    if t < 0:
                        rep.err(where, "chunked body has no final CRLF")
                        return
                    pos = t + 4
                    break
                data = stream[e + 2 : e + 2 + size]
                if UNKNOWN in data:
                    return
                if stream[e + 2 + size : e + 4 + size] != "\r\n":
                    rep.err(where, f"chunk of declared size {size} is not followed by CRLF (size mismatch)")
                    return
                q = e + 4 + size
            continue
        cls = [h for h in hl if h.startswith("content-length:")]
        body_start = hend + 4
        if len(cls) != 1:
            pos = body_start
            continue
        try:
            declared = int(cls[0].split(":", 1)[1].strip())
        except ValueError:
            return
        rest = stream[body_start:]
        nxt = REQ_RE.search(rest, 1)
        avail = nxt.start() if nxt else len(rest)
        if UNKNOWN in rest[: max(avail, declared)]:
            return
        if avail < declared:
            rep.err(where, f"Content-Length {declared} but only {avail} body bytes are sent")
            return
        if avail > declared and nxt is None:
            rep.err(where, f"Content-Length {declared} but {avail} body bytes follow")
            return
        pos = body_start + declared


BDAT_RE = re.compile(r"(?:^|\r\n)BDAT (\d+)( LAST)?\r\n")
SMTP_CMD_RE = re.compile(r"[A-Za-z]{4}( |\r\n)")


def check_bdat_stream(stream: str, where, tags, rep: Report):
    """SMTP CHUNKING: the BDAT size must equal the chunk bytes that follow the command line."""
    if "malformed" in tags:
        return
    for m in BDAT_RE.finditer(stream):
        size = int(m.group(1))
        rest = stream[m.end():]
        if UNKNOWN in rest[:size]:
            continue
        if len(rest) < size:
            rep.err(where, f"BDAT {size} but only {len(rest)} chunk bytes are sent")
        elif len(rest) > size and not SMTP_CMD_RE.match(rest, size):
            rep.err(where, f"BDAT {size}: the bytes after the chunk do not start a command (size mismatch)")


def check_resp_stream(stream: str, where, tags, rep: Report):
    """Redis RESP: every bulk string length must match its data, for a stream of RESP arrays."""
    if "malformed" in tags:
        return
    pos = 0
    while pos < len(stream) and stream[pos] == "*":
        e = stream.find("\r\n", pos)
        if e < 0 or not stream[pos + 1 : e].isdigit():
            return
        n, pos = int(stream[pos + 1 : e]), e + 2
        for _ in range(n):
            e = stream.find("\r\n", pos)
            if e < 0 or stream[pos : pos + 1] != "$" or not stream[pos + 1 : e].isdigit():
                return
            size = int(stream[pos + 1 : e])
            data = stream[e + 2 : e + 2 + size]
            if UNKNOWN in data:
                return
            if len(data) < size or stream[e + 2 + size : e + 4 + size] != "\r\n":
                rep.err(where, f"RESP bulk string of declared length {size} does not match its data")
                return
            pos = e + 4 + size


def check_recv(v, where, transport, rep, fmt: int = 1, state: dict | None = None):
    if not isinstance(v, dict):
        rep.err(where, "recv must be a map")
        return
    for k in v:
        if k == "extract" and fmt == 2:
            continue
        if k not in ("until", "idle_ms", "max_bytes", "timeout_ms", "bytes", "delimiter"):
            rep.err(where, f"unknown recv key {k!r}" + (" (format 2 only)" if k == "extract" else ""))
    if fmt == 2 and "extract" in v:
        ex = v["extract"]
        if not isinstance(ex, dict) or not ex:
            rep.err(where, "recv.extract must be a non-empty map of variable to regular expression")
        else:
            for name, rx in ex.items():
                if not isinstance(name, str) or not VAR_NAME.match(name):
                    rep.err(where, f"extract: bad variable name {name!r}")
                    continue
                if not isinstance(rx, str) or not rx or len(rx.encode()) > 1024:
                    rep.err(where, f"extract.{name}: a regular expression of 1..1024 bytes")
                    continue
                try:
                    # Python's syntax approximates Rust's `regex` for the constructs the corpus uses.
                    re.compile(rx)
                except re.error as e:
                    rep.err(where, f"extract.{name}: {e}")
                    continue
                if state is not None:
                    state["vars"].add(name)
    until = v.get("until", "idle")
    if until not in ("close", "idle", "bytes", "delimiter"):
        rep.err(where, f"recv.until {until!r} invalid")
    for k, hi in (("idle_ms", MAX_WAIT_MS), ("timeout_ms", MAX_WAIT_MS), ("max_bytes", MAX_RECV), ("bytes", MAX_RECV)):
        if k in v and (not isinstance(v[k], int) or isinstance(v[k], bool) or not 1 <= v[k] <= hi):
            rep.err(where, f"recv.{k} must be an integer 1..={hi}")
    if until == "bytes" and "bytes" not in v:
        rep.err(where, "until: bytes requires `bytes`")
    if until == "delimiter":
        if not isinstance(v.get("delimiter"), str) or not v.get("delimiter"):
            rep.err(where, "until: delimiter requires a non-empty `delimiter`")
        else:
            _, e = decode_escapes(v["delimiter"])
            if e:
                rep.err(where, f"delimiter: {e}")
    if "bytes" in v and until != "bytes":
        rep.warn(where, "`bytes` is ignored unless until: bytes")
    if "delimiter" in v and until != "delimiter":
        rep.warn(where, "`delimiter` is ignored unless until: delimiter")
    if v.get("idle_ms", 1500) > v.get("timeout_ms", 10000):
        rep.warn(where, "idle_ms is larger than timeout_ms")
    if until == "close" and transport == "udp":
        rep.warn(where, "until: close over udp behaves as idle")


def check_probe(p, where, defaults, rep: Report, services_used: set, fmt: int = 1):
    if not isinstance(p, dict):
        rep.err(where, "probe must be a map")
        return None
    pid = p.get("id")
    if not isinstance(pid, str) or not KEBAB.match(pid):
        rep.err(where, f"bad probe id {pid!r}")
        return None
    w = f"{where} probe {pid}"
    for k in p:
        if k == "fresh_server" and fmt == 2:
            if not isinstance(p[k], bool):
                rep.err(w, "fresh_server must be true or false")
            continue
        if k not in ("id", "description", "tags", "transport", "service", "steps"):
            if k == "fresh_server":
                rep.err(w, "fresh_server is format 2 only")
            else:
                rep.warn(w, f"unknown key {k!r}")
    tags = p.get("tags") or []
    if not isinstance(tags, list) or not all(isinstance(t, str) and t and not re.search(r"\s", t) for t in tags):
        rep.err(w, "tags must be a list of non-empty words")
        tags = []
    if sum(1 for t in tags if t.startswith("class:")) > 1:
        rep.warn(w, "more than one class: tag")
    transport = p.get("transport", defaults.get("transport", "tcp"))
    if transport not in ("tcp", "tls", "udp"):
        rep.err(w, f"transport {transport!r} invalid")
    service = p.get("service", defaults.get("service"))
    if not isinstance(service, str) or not service:
        rep.err(w, "no service after defaults")
    else:
        services_used.add((service, w))
    steps = p.get("steps")
    if not isinstance(steps, list) or not steps:
        rep.err(w, "steps must be a non-empty list")
        return pid
    if len(steps) > MAX_STEPS:
        rep.err(w, f"more than {MAX_STEPS} steps")
    closed = False
    shut = False
    tls = transport == "tls"
    has_recv = False
    stream: list[str] = []
    state = {"vars": set(), "begun": set(), "ended": set(), "lens": set()}
    for i, st in enumerate(steps):
        sw = f"{w} step {i}"
        if not isinstance(st, dict) or len(st) != 1:
            rep.err(sw, "a step must be a map with exactly one key")
            continue
        (k, v), = st.items()
        if closed:
            rep.err(sw, "step after close")
        if shut and k in ("send", "send_hex", "send_b64", "starttls"):
            rep.err(sw, "nothing can be sent after shutdown")
        if k == "send":
            if not isinstance(v, str):
                rep.err(sw, "send must be a string")
                continue
            if any("\u0080" <= ch <= "ÿ" for ch in v):
                rep.warn(sw, "send contains U+0080-U+00FF (sent as two UTF-8 bytes)")
            parts = parse_send(v, sw, rep, fmt, state)
            if parts is None:
                continue
            if sum(len(p[1]) for p in parts if p[0] == "lit") > MAX_SEND:
                rep.err(sw, "send payload too large")
            stream.append(render(parts))
        elif k == "send_hex":
            if not isinstance(v, str):
                rep.err(sw, "send_hex must be a string")
                continue
            h = re.sub(r"[\s:]", "", v)
            try:
                data = bytes.fromhex(h)
            except ValueError:
                rep.err(sw, "send_hex is not valid hexadecimal")
                continue
            if not data:
                rep.err(sw, "send_hex is empty")
            stream.append(data.decode("latin-1"))
        elif k == "send_b64":
            try:
                base64.b64decode(v + "=" * (-len(v) % 4), validate=True)
            except (binascii.Error, TypeError):
                rep.err(sw, "send_b64 is not valid base64")
        elif k == "recv":
            has_recv = True
            check_recv(v, sw, transport, rep, fmt, state)
        elif k == "shutdown" and fmt == 2:
            if v not in ({}, None):
                rep.err(sw, "shutdown takes an empty map")
            if transport == "udp":
                rep.err(sw, "shutdown is not possible over udp")
            if shut:
                rep.err(sw, "second shutdown")
            shut = True
        elif k == "sleep_ms":
            if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= MAX_WAIT_MS:
                rep.err(sw, f"sleep_ms must be an integer 0..={MAX_WAIT_MS}")
        elif k == "starttls":
            if not isinstance(v, dict) or any(x != "sni" for x in v):
                rep.err(sw, "starttls takes a map with optional sni")
            if transport == "udp":
                rep.err(sw, "starttls is not possible over udp")
            if tls:
                rep.err(sw, "connection is already TLS")
            tls = True
        elif k == "close":
            if not isinstance(v, dict):
                rep.err(sw, "close must be a map")
                continue
            mode = v.get("mode", "fin")
            if mode not in ("fin", "rst"):
                rep.err(sw, f"close mode {mode!r} invalid")
            if mode == "rst" and transport == "udp":
                rep.err(sw, "close mode rst is not possible over udp")
            if "linger_ms" in v and (not isinstance(v["linger_ms"], int) or not 0 <= v["linger_ms"] <= MAX_WAIT_MS):
                rep.err(sw, "linger_ms out of range")
            closed = True
        else:
            rep.err(sw, f"unknown step {k!r}")
    for name in sorted(state["begun"] - state["ended"]):
        rep.err(w, f"region {name!r} begins but does not end")
    for name in sorted(state["lens"] - state["begun"]):
        rep.err(w, f"length of region {name!r} that is never delimited")
    if not has_recv:
        rep.warn(w, "no recv step: the response will not be analysed")
    joined = "".join(stream)
    check_http_stream(joined, w, tags, rep)
    check_bdat_stream(joined, w, tags, rep)
    check_resp_stream(joined, w, tags, rep)
    return pid


def check_set_dir(d, rep: Report, services_used: set) -> int:
    files = sorted(f for f in os.listdir(d) if f.endswith((".yaml", ".yml")))
    if not files:
        rep.err(d, "no .yaml files")
        return 0
    name = os.path.basename(os.path.normpath(d))
    version = None
    held_out = None
    ids = {}
    for f in files:
        path = os.path.join(d, f)
        rel = os.path.relpath(path, LAB)
        if os.path.getsize(path) > MAX_FILE:
            rep.err(rel, "file larger than 8 MiB")
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except (yaml.YAMLError, UnicodeDecodeError) as e:
            rep.err(rel, f"YAML: {e}")
            continue
        if not isinstance(doc, dict):
            rep.err(rel, "top level must be a map")
            continue
        for k in doc:
            if k not in ("set", "version", "description", "defaults", "probes", "format", "held_out"):
                rep.warn(rel, f"unknown top-level key {k!r}")
        here = doc.get("held_out", False)
        if not isinstance(here, bool):
            rep.err(rel, f"held_out {here!r}: true or false")
        elif held_out is None:
            held_out = here
        elif here != held_out:
            rep.err(rel, "held_out differs from the other files of the set")
        fmt = doc.get("format", 1)
        if fmt not in (1, 2) or isinstance(fmt, bool):
            rep.err(rel, f"format {fmt!r}: 1 or 2")
            fmt = 1
        if doc.get("set") != name:
            rep.err(rel, f"set {doc.get('set')!r} differs from directory {name!r}")
        if not isinstance(doc.get("version"), int) or doc["version"] < 1:
            rep.err(rel, "version must be an integer >= 1")
        elif version is None:
            version = doc["version"]
        elif doc["version"] != version:
            rep.err(rel, f"version {doc['version']} differs from {version} in the same set")
        defaults = doc.get("defaults") or {}
        if not isinstance(defaults, dict):
            rep.err(rel, "defaults must be a map")
            defaults = {}
        probes = doc.get("probes")
        if not isinstance(probes, list) or not probes:
            rep.err(rel, "probes must be a non-empty list")
            continue
        for i, p in enumerate(probes):
            pid = check_probe(p, f"{rel}#{i}", defaults, rep, services_used, fmt)
            if pid:
                if pid in ids:
                    rep.err(rel, f"probe id {pid} already used in {ids[pid]}")
                ids[pid] = f
    return len(ids)


def hostport_ok(s) -> bool:
    return isinstance(s, str) and bool(re.match(r"^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$", s))


def flatten(prefix, v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            flatten(f"{prefix}.{k}" if prefix else str(k), x, out)
    elif isinstance(v, list):
        for x in v:
            flatten(prefix, x, out)
    elif v is not None:
        out.append((prefix, str(v)))


def check_target(path, rep: Report) -> set:
    rel = os.path.relpath(path, LAB)
    try:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        rep.err(rel, f"YAML: {e}")
        return set()
    if not isinstance(doc, dict):
        rep.err(rel, "top level must be a map")
        return set()
    for k in doc:
        if k not in TARGET_KEYS:
            rep.warn(rel, f"unknown top-level key {k!r}")
    ref = doc.get("ref") or doc.get("reference") or doc.get("name") or doc.get("id")
    if not isinstance(ref, str) or not ref:
        rep.err(rel, "ref missing")
    if not isinstance(doc.get("variant"), str):
        rep.err(rel, "variant must be a string")
    svcs = doc.get("services")
    if not isinstance(svcs, dict) or not svcs:
        rep.err(rel, "services must be a non-empty map")
        return set()
    for name, s in svcs.items():
        if isinstance(s, str):
            if not hostport_ok(s):
                rep.err(rel, f"service {name}: {s!r} is not host:port")
        elif isinstance(s, dict):
            for k in s:
                if k not in ("host", "port", "sni", "vhost"):
                    rep.err(rel, f"service {name}: unknown key {k!r}")
            if not isinstance(s.get("host"), str) or not isinstance(s.get("port"), int) or not 1 <= s["port"] <= 65535:
                rep.err(rel, f"service {name}: host (string) and port (1..65535) required")
        else:
            rep.err(rel, f"service {name}: must be host:port or a map")
    facts = doc.get("facts", doc.get("persona", doc.get("persona_facts")))
    if not isinstance(facts, dict) or not facts:
        rep.err(rel, "facts must be a non-empty map")
    else:
        flat = []
        flatten("", facts, flat)
        if not flat:
            rep.err(rel, "facts contain no values")
    return set(svcs)


SELF_TESTS = [
    # (name, yaml text of set "t", expected error count > 0, expected substring)
    ("good", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
             "      - send: 'GET / HTTP/1.1\\r\\nHost: {{target.host}}\\r\\nContent-Length: 3\\r\\n\\r\\nabc'\n"
             "      - recv: {until: close}\n", False, ""),
    ("bad-escape", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                   "      - send: 'a\\qb'\n      - recv: {}\n", True, "unknown escape"),
    ("bad-placeholder", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                        "      - send: '{{rand.alnum:5000}}'\n      - recv: {}\n", True, "outside 1..4096"),
    ("literal-braces", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                       "      - send: '\\x7b\\x7b7*7}}'\n      - recv: {}\n", False, ""),
    ("content-length", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                       "      - send: 'POST / HTTP/1.1\\r\\nContent-Length: 9\\r\\n\\r\\n{{rand.hex:4}}'\n"
                       "      - recv: {}\n", True, "Content-Length 9 but only 4"),
    ("chunk-size", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                   "      - send: 'POST / HTTP/1.1\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\nc\\r\\nname=test&v=1\\r\\n0\\r\\n\\r\\n'\n"
                   "      - recv: {}\n", True, "not followed by CRLF"),
    ("chunk-ok", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                 "      - send: 'POST / HTTP/1.1\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\nd\\r\\nname=test&v=1\\r\\n0\\r\\n\\r\\n'\n"
                 "      - recv: {}\n", False, ""),
    ("step-after-close", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                         "      - close: {}\n      - recv: {}\n", True, "step after close"),
    ("starttls-on-tls", "set: t\nversion: 1\ndefaults: {service: http, transport: tls}\nprobes:\n  - id: a\n"
                        "    steps:\n      - starttls: {}\n      - recv: {}\n", True, "already TLS"),
    ("two-keys", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                 "      - {send: 'a', recv: {}}\n", True, "exactly one key"),
    ("dup-id", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps: [{recv: {}}]\n"
               "  - id: a\n    steps: [{recv: {}}]\n", True, "already used"),
    ("bad-hex", "set: t\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n    steps:\n"
                "      - send_hex: 'zz'\n      - recv: {}\n", True, "not valid hexadecimal"),
    ("unknown-service", "set: t\nversion: 1\ndefaults: {service: gopher}\nprobes:\n  - id: a\n"
                        "    steps: [{recv: {}}]\n", True, "not defined by any lab target"),
    ("set-name", "set: other\nversion: 1\ndefaults: {service: http}\nprobes:\n  - id: a\n"
                 "    steps: [{recv: {}}]\n", True, "differs from directory"),
    ("bdat-size", "set: t\nversion: 1\ndefaults: {service: smtp}\nprobes:\n  - id: a\n    steps:\n"
                  "      - send: 'BDAT 5 LAST\\r\\n'\n      - send: 'QUIT\\r\\n'\n      - recv: {}\n",
     True, "do not start a command"),
    ("bdat-ok", "set: t\nversion: 1\ndefaults: {service: smtp}\nprobes:\n  - id: a\n    steps:\n"
                "      - send: 'BDAT 5 LAST\\r\\nhello'\n      - send: 'QUIT\\r\\n'\n      - recv: {}\n", False, ""),
    ("resp-size", "set: t\nversion: 1\ndefaults: {service: redis}\nprobes:\n  - id: a\n    steps:\n"
                  "      - send: '*2\\r\\n$3\\r\\nGET\\r\\n$2\\r\\nkey\\r\\n'\n      - recv: {}\n",
     True, "RESP bulk string"),
    ("resp-ok", "set: t\nversion: 1\ndefaults: {service: redis}\nprobes:\n  - id: a\n    steps:\n"
                "      - send: '*2\\r\\n$3\\r\\nGET\\r\\n$4\\r\\n{{rand.alnum:4}}\\r\\n'\n"
                "      - recv: {}\n", False, ""),
]


def self_test() -> int:
    import contextlib
    import io
    import tempfile
    failed = 0
    for name, text, want_err, needle in SELF_TESTS:
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "corpus", "t")
            os.makedirs(d)
            with open(os.path.join(d, "a.yaml"), "w", encoding="utf-8") as f:
                f.write(text)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([d])
            out = buf.getvalue()
            ok = (rc == 1) == want_err and (needle in out)
            print(f"{'ok  ' if ok else 'FAIL'} {name}")
            if not ok:
                failed += 1
                print(out)
    print(f"self-test: {len(SELF_TESTS) - failed} passed, {failed} failed")
    return 1 if failed else 0


def main(argv) -> int:
    if argv[:1] == ["--self-test"]:
        return self_test()
    rep = Report()
    paths = argv or [os.path.join(LAB, "corpus"), os.path.join(LAB, "refs")]
    set_dirs, targets = [], []
    for p in paths:
        p = os.path.abspath(p)
        if os.path.isfile(p):
            (targets if os.path.basename(p) == "target.yaml" else set_dirs).append(
                p if os.path.basename(p) == "target.yaml" else os.path.dirname(p))
            continue
        for root, dirs, files in os.walk(p):
            dirs[:] = sorted(x for x in dirs if not x.startswith("."))
            if "target.yaml" in files:
                targets.append(os.path.join(root, "target.yaml"))
            elif any(f.endswith((".yaml", ".yml")) for f in files) and (
                    os.path.basename(os.path.dirname(root)) == "corpus" or root == p):
                set_dirs.append(root)
    services_used: set = set()
    counts = {}
    for d in sorted(set(set_dirs)):
        counts[os.path.basename(d)] = check_set_dir(d, rep, services_used)
    all_targets = sorted({os.path.join(r, "target.yaml") for r, _, f in os.walk(os.path.join(LAB, "refs"))
                          if "target.yaml" in f})
    known = set()
    for t in all_targets:
        s = check_target(t, rep) if t in targets else None
        if s is None:
            with open(t, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
            s = set((doc.get("services") or {}))
        known |= s
    for svc, w in sorted(services_used):
        if svc not in known:
            rep.err(w, f"service {svc!r} is not defined by any lab target")
    for k, v in counts.items():
        print(f"set {k:16s} {v:5d} probes")
    print(f"{len(counts)} sets, {sum(counts.values())} probes, {len(targets)} targets checked: "
          f"{rep.errors} error(s), {rep.warnings} warning(s)")
    return 1 if rep.errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
