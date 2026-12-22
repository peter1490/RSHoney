"""Helpers shared by the corpus generator (lab/tools/gen-corpus.py).

Payloads are Python ``str`` values in which every character is one byte
(U+0000-U+00FF), except placeholders such as ``{{target.host}}`` that are kept
verbatim. ``ylit`` turns such a payload into a YAML single-quoted scalar that
uses only the escapes of lab/corpus/FORMAT.md, so rsh-lab is the only decoder:
YAML single quotes leave backslashes alone.
"""

from __future__ import annotations

import json
import re
import struct

PH_RE = re.compile(
    r"\{\{(target\.(?:host|addr|port)|client\.(?:addr|port)"
    r"|rand\.(alnum|hex|digits):([0-9]+)(?:#[A-Za-z0-9_-]+)?"
    # Format 2 (lab/corpus/FORMAT.md section 2.1): variables extracted from an earlier response,
    # persona facts of the target, and lengths computed when the probe runs.
    r"|var\.[A-Za-z0-9_-]+|fact\.[A-Za-z0-9_.-]+|(?:begin|end|len):[A-Za-z0-9_-]+)\}\}"
)

HOST = "{{target.host}}"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
ACCEPT_HTML = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

# recv presets
RC = {"until": "close", "timeout_ms": 10000}           # server answers and closes
RI = {"until": "idle", "idle_ms": 1500, "timeout_ms": 10000}


def rc(timeout_ms: int) -> dict:
    return {"until": "close", "timeout_ms": timeout_ms}


def ri(idle_ms: int = 1500, timeout_ms: int = 10000) -> dict:
    return {"until": "idle", "idle_ms": idle_ms, "timeout_ms": timeout_ms}


def rd(delim: str, timeout_ms: int = 10000) -> dict:
    return {"until": "delimiter", "delimiter": delim, "timeout_ms": timeout_ms}


def u8(s: str) -> str:
    """UTF-8 bytes of a Unicode string, as a byte-per-character payload."""
    return s.encode("utf-8").decode("latin-1")


def b(data: bytes) -> str:
    """Raw bytes as a byte-per-character payload."""
    return data.decode("latin-1")


def plen(s: str) -> int:
    """Length in bytes after expansion; only rand.* placeholders have a known length."""
    n = 0
    i = 0
    while i < len(s):
        m = PH_RE.match(s, i)
        if m:
            if m.group(2) is None:
                raise ValueError(f"length of {m.group(0)} is not known in advance")
            n += int(m.group(3))
            i = m.end()
            continue
        if ord(s[i]) > 0xFF:
            raise ValueError("payload characters must be bytes (<= U+00FF)")
        n += 1
        i += 1
    return n


def ylit(s: str) -> str:
    """YAML single-quoted scalar using only FORMAT v1 escapes."""
    out = []
    i = 0
    while i < len(s):
        m = PH_RE.match(s, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            continue
        c = s[i]
        o = ord(c)
        if o > 0xFF:
            raise ValueError(f"character U+{o:04X} is not a byte; use u8()")
        if c == "\\":
            out.append("\\\\")
        elif c == "\r":
            out.append("\\r")
        elif c == "\n":
            out.append("\\n")
        elif c == "\t":
            out.append("\\t")
        elif c == "'":
            out.append("''")
        elif c == "{" and s[i + 1 : i + 2] == "{":
            out.append("\\x7b\\x7b")  # FORMAT.md: a literal {{ is written \x7b\x7b
            i += 2
            continue
        elif 0x20 <= o < 0x7F:
            out.append(c)
        else:
            out.append(f"\\x{o:02x}")
        i += 1
    return "'" + "".join(out) + "'"


# ---------------------------------------------------------------- steps

def send(s: str):
    return ("send", s)


def send_hex(data: bytes):
    return ("send_hex", data)


def recv(spec: dict):
    return ("recv", spec)


def sleep(ms: int):
    return ("sleep_ms", ms)


def starttls(**kw):
    return ("starttls", kw)


def shutdown():
    """Format 2: half-close the client's sending side; later recv steps read what follows."""
    return ("shutdown", {})


def close(mode: str = "fin", **kw):
    d = {"mode": mode}
    d.update(kw)
    return ("close", d)


def probe(pid: str, desc: str, tags, *steps, **over) -> dict:
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", pid):
        raise ValueError(f"bad probe id {pid!r}")
    # One route class per probe (rsh-lab uses the first `class:` tag for timing): the
    # last, most specific one wins; earlier ones are kept as plain words.
    tags = list(dict.fromkeys(tags))
    classes = [t for t in tags if t.startswith("class:")]
    tags = [t if (not t.startswith("class:") or t == classes[-1]) else t[len("class:"):] for t in tags]
    tags = list(dict.fromkeys(tags))
    p = {"id": pid, "description": desc, "tags": tags}
    p.update(over)
    p["steps"] = list(steps)
    return p


def simple(pid, desc, tags, payload, r=None, **over):
    return probe(pid, desc, tags, send(payload), recv(r or RC), **over)


# ---------------------------------------------------------------- HTTP

def req(method="GET", target="/", version="HTTP/1.1", host=HOST, headers=(), body="",
        conn="close", ua=UA, accept="*/*", auto_length=True, eol="\r\n") -> str:
    """An HTTP/1.x request. Host/User-Agent/Accept/Connection are added unless None."""
    lines = [f"{method} {target} {version}" if version is not None else f"{method} {target}"]
    if host is not None:
        lines.append(f"Host: {host}")
    if ua:
        lines.append(f"User-Agent: {ua}")
    if accept:
        lines.append(f"Accept: {accept}")
    lines += list(headers)
    if conn:
        lines.append(f"Connection: {conn}")
    has_len = any(h.lower().startswith(("content-length:", "transfer-encoding:")) for h in headers)
    if body and auto_length and not has_len:
        lines.append(f"Content-Length: {plen(body)}")
    return eol.join(lines) + eol + eol + body


def chunked(*chunks: str, trailers: str = "") -> str:
    """A valid chunked body: sizes computed from the chunk lengths (rand placeholders counted)."""
    return "".join(f"{plen(c):x}\r\n{c}\r\n" for c in chunks) + "0\r\n" + trailers + "\r\n"


def form(**kv) -> str:
    return "&".join(f"{k}={v}" for k, v in kv.items())


# ---------------------------------------------------------------- emission

def _q(s: str) -> str:
    return json.dumps(s, ensure_ascii=True)


def _scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _q(v)
    raise TypeError(type(v))


def _map(d: dict, delim_keys=("delimiter",)) -> str:
    parts = []
    for k, v in d.items():
        if k in delim_keys:
            parts.append(f"{k}: {ylit(v)}")
        elif isinstance(v, dict):
            # Format 2 `recv.extract`: variable -> regular expression (plain strings).
            parts.append(f"{k}: {_map(v, delim_keys=())}")
        else:
            parts.append(f"{k}: {_scalar(v)}")
    return "{ " + ", ".join(parts) + " }" if parts else "{}"


def emit_step(step) -> str:
    kind, val = step
    if kind == "send":
        return f"- send: {ylit(val)}"
    if kind == "send_hex":
        return f"- send_hex: {_q(val.hex())}"
    if kind == "recv":
        return f"- recv: {_map(val)}"
    if kind == "sleep_ms":
        return f"- sleep_ms: {val}"
    if kind == "starttls":
        return f"- starttls: {_map(val)}"
    if kind == "close":
        return f"- close: {_map(val)}"
    if kind == "shutdown":
        return "- shutdown: {}"
    raise ValueError(kind)


def render_file(set_name: str, version: int, description: str, defaults: dict, probes: list,
                header: str, fmt: int = 1, held_out: bool = False) -> str:
    """One set document as YAML text (`fmt` 2: lab/corpus/FORMAT.md §2.1)."""
    lines = [
        "# GENERATED by lab/tools/gen-corpus.py. Edit the generator and re-run it",
        "# (python3 lab/tools/gen-corpus.py); hand edits are overwritten.",
    ]
    lines += ["# " + l if l else "#" for l in header.strip().splitlines()]
    lines += [
        f"set: {set_name}",
        f"version: {version}",
    ]
    if fmt != 1:
        lines.append(f"format: {fmt}")
    if held_out:
        lines.append("held_out: true")
    lines += [
        f"description: {_q(description)}",
        f"defaults: {_map(defaults)}",
        "probes:",
    ]
    for p in probes:
        lines.append(f"  - id: {p['id']}")
        lines.append(f"    description: {_q(p['description'])}")
        lines.append("    tags: [" + ", ".join(_q(t) if ":" in t else t for t in p["tags"]) + "]")
        for k in ("transport", "service"):
            if k in p:
                lines.append(f"    {k}: {p[k]}")
        if p.get("fresh_server"):
            lines.append("    fresh_server: true")
        lines.append("    steps:")
        for s in p["steps"]:
            lines.append("      " + emit_step(s))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- binary encoders

def be16(n): return struct.pack(">H", n)
def be32(n): return struct.pack(">I", n)
def le16(n): return struct.pack("<H", n)
def le32(n): return struct.pack("<I", n)


def ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    out = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(out)]) + out


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + ber_len(len(content)) + content


def ber_int(n: int, tag: int = 0x02) -> bytes:
    if n == 0:
        return tlv(tag, b"\x00")
    out = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
    return tlv(tag, out)


def ostr(s, tag: int = 0x04) -> bytes:
    return tlv(tag, s.encode() if isinstance(s, str) else s)


def seq(*parts: bytes, tag: int = 0x30) -> bytes:
    return tlv(tag, b"".join(parts))


def ldap_msg(msgid: int, op: bytes, controls: bytes = b"") -> bytes:
    return seq(ber_int(msgid), op, controls)


def ldap_bind_simple(dn: str, pw: str, version: int = 3) -> bytes:
    return seq(ber_int(version), ostr(dn), ostr(pw, 0x80), tag=0x60)


def ldap_bind_sasl(dn: str, mech: str, cred: bytes | None = None, version: int = 3) -> bytes:
    inner = ostr(mech) + (ostr(cred) if cred is not None else b"")
    return seq(ber_int(version), ostr(dn), seq(inner, tag=0xA3), tag=0x60)


def ldap_filter_present(attr: str) -> bytes:
    return tlv(0x87, attr.encode())


def ldap_filter_eq(attr: str, val: str) -> bytes:
    return seq(ostr(attr), ostr(val), tag=0xA3)


def ldap_search(base: str, scope: int, filt: bytes, attrs=(), size_limit: int = 0) -> bytes:
    return seq(
        ostr(base), ber_int(scope, 0x0A), ber_int(0, 0x0A), ber_int(size_limit), ber_int(0),
        tlv(0x01, b"\x00"), filt, seq(*[ostr(a) for a in attrs]), tag=0x63,
    )


def ldap_extended(oid: str, value: bytes | None = None) -> bytes:
    return seq(tlv(0x80, oid.encode()) + (tlv(0x81, value) if value is not None else b""), tag=0x77)


def ldap_unbind() -> bytes:
    return bytes([0x42, 0x00])


def ldap_abandon(msgid: int) -> bytes:
    return ber_int(msgid, 0x50)


def ldap_modify(dn: str, attr: str, val: str) -> bytes:
    change = seq(ber_int(2, 0x0A), seq(ostr(attr), seq(ostr(val), tag=0x31)))
    return seq(ostr(dn), seq(change), tag=0x66)


# MySQL classic protocol
CLIENT_LONG_PASSWORD = 0x1
CLIENT_PROTOCOL_41 = 0x200
CLIENT_SSL = 0x800
CLIENT_TRANSACTIONS = 0x2000
CLIENT_SECURE_CONNECTION = 0x8000
CLIENT_PLUGIN_AUTH = 0x80000
CLIENT_PLUGIN_AUTH_LENENC = 0x200000
CLIENT_DEPRECATE_EOF = 0x1000000
MYSQL_CAPS = (CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_TRANSACTIONS
              | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH | CLIENT_PLUGIN_AUTH_LENENC
              | CLIENT_DEPRECATE_EOF)


def mysql_packet(seq_id: int, payload: bytes) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq_id]) + payload


def mysql_ssl_request(seq_id: int = 1) -> bytes:
    return mysql_packet(seq_id, le32(MYSQL_CAPS | CLIENT_SSL) + le32(16 * 1024 * 1024) + bytes([255]) + bytes(23))


def mysql_handshake_response(user: str, auth: bytes, plugin: str, seq_id: int = 1, ssl: bool = False) -> bytes:
    caps = MYSQL_CAPS | (CLIENT_SSL if ssl else 0)
    payload = (le32(caps) + le32(16 * 1024 * 1024) + bytes([255]) + bytes(23)
               + user.encode() + b"\x00" + bytes([len(auth)]) + auth + plugin.encode() + b"\x00")
    return mysql_packet(seq_id, payload)


# PostgreSQL
def pg_startup(params: dict, version: int = 196608) -> bytes:
    body = be32(version) + b"".join(k.encode() + b"\0" + v.encode() + b"\0" for k, v in params.items()) + b"\0"
    return be32(len(body) + 4) + body


def pg_msg(tag: bytes, body: bytes) -> bytes:
    return tag + be32(len(body) + 4) + body


# SSH
def ssh_namelist(names) -> bytes:
    s = ",".join(names).encode()
    return be32(len(s)) + s


def ssh_packet(payload: bytes, block: int = 8) -> bytes:
    pad = block - ((5 + len(payload)) % block)
    if pad < 4:
        pad += block
    return be32(1 + len(payload) + pad) + bytes([pad]) + payload + bytes(pad)


def ssh_kexinit(kex, hostkey, ciphers, macs, comp=("none",), cookie=bytes(range(16))) -> bytes:
    payload = (bytes([20]) + cookie + ssh_namelist(kex) + ssh_namelist(hostkey)
               + ssh_namelist(ciphers) + ssh_namelist(ciphers) + ssh_namelist(macs) + ssh_namelist(macs)
               + ssh_namelist(comp) + ssh_namelist(comp) + ssh_namelist([]) + ssh_namelist([])
               + b"\x00" + be32(0))
    return ssh_packet(payload)


# ---------------------------------------------------------------- nmap probes

def nmap_unescape(s: str) -> bytes:
    """Decode the C-like escapes of nmap-service-probes q|...| strings."""
    out = bytearray()
    i = 0
    simple_esc = {"0": 0, "a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, "\\": 92, "|": 124}
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "x":
                out.append(int(s[i + 2 : i + 4], 16))
                i += 4
                continue
            if n in simple_esc:
                out.append(simple_esc[n])
                i += 2
                continue
            out.append(ord(n))
            i += 2
            continue
        out.append(ord(c))
        i += 1
    return bytes(out)


def nmap_probes(path: str, max_rarity: int = 7) -> list[dict]:
    """TCP probes of nmap-service-probes with rarity <= max_rarity, in file order."""
    txt = open(path, encoding="latin-1").read()
    out = []
    for block in re.split(r"\n(?=Probe )", txt):
        m = re.match(r"Probe (TCP|UDP) (\S+) q\|(.*?)\|", block)
        if not m or m.group(1) != "TCP":
            continue
        rar = re.search(r"\nrarity (\d+)", block)
        rarity = int(rar.group(1)) if rar else 0
        if rarity > max_rarity:
            continue
        wait = re.search(r"\ntotalwaitms (\d+)", block)
        out.append({
            "name": m.group(2),
            "payload": nmap_unescape(m.group(3)),
            "rarity": rarity,
            "totalwaitms": int(wait.group(1)) if wait else 5000,
        })
    return out
