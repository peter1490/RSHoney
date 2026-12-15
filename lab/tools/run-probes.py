#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyyaml==6.0.3"]
# ///
"""Smoke-run corpus probes against a running lab target (format v1 step semantics).

    lab/tools/run-probes.sh <target.yaml> <set-dir> [--skip-slow] [--jobs N] [--only ID[,ID]] [--json OUT]

A lightweight executor for checking the corpus itself: does every probe run, what does the
reference answer (first response line, bytes, end reason). It is NOT the capture rig: use
crates/rsh-lab (`rsh-lab capture`) for captures that feed the analysis. It connects only to
loopback or lab (10.231.0.0/16) addresses taken from a lab target.yaml.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import ipaddress
import json
import os
import random
import re
import select
import socket
import ssl
import string
import struct
import sys
import time

import yaml

PH_OK = re.compile(r"^(target\.(host|addr|port)|client\.(addr|port)|rand\.(alnum|hex|digits):([0-9]+)(#([A-Za-z0-9_-]+))?)$")
ALPHA = {"alnum": string.ascii_letters + string.digits, "hex": "0123456789abcdef", "digits": string.digits}
SIMPLE = {"r": 13, "n": 10, "t": 9, "0": 0, "\\": 92, '"': 34, "'": 39}


def decode(s: str) -> bytes:
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
        elif s[i + 1] == "x":
            out.append(int(s[i + 2 : i + 4], 16))
            i += 4
        else:
            out.append(SIMPLE[s[i + 1]])
            i += 2
    return bytes(out)


def expand(s: str, ctx: dict, named: dict, rng: random.Random) -> bytes:
    out = bytearray()
    rest = s
    while True:
        i = rest.find("{{")
        out += decode(rest if i < 0 else rest[:i])
        if i < 0:
            return bytes(out)
        j = rest.find("}}", i + 2)
        expr = rest[i + 2 : j].strip()
        rest = rest[j + 2 :]
        m = PH_OK.match(expr)
        if m.group(4):
            kind, n, name = m.group(4), int(m.group(5)), m.group(7)
            if name and name in named:
                val = named[name]
            else:
                val = "".join(rng.choice(ALPHA[kind]) for _ in range(n))
                if name:
                    named[name] = val
            out += val.encode()
        else:
            out += str(ctx[expr]).encode()


def allowed(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except (OSError, ValueError):
        return False
    return ip.is_loopback or ip in ipaddress.ip_network("10.231.0.0/16")


class Conn:
    def __init__(self, sock):
        self.sock = sock
        self.closed = False

    def wrap(self, sni):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        self.sock = ctx.wrap_socket(self.sock, server_hostname=sni or None)

    def recv(self, until="idle", idle_ms=1500, timeout_ms=10000, max_bytes=1048576, nbytes=None, delim=None):
        data = bytearray()
        start = time.monotonic()
        last = None
        reason = "timeout"
        while True:
            now = time.monotonic()
            deadline = start + timeout_ms / 1000
            if until == "idle" and last is not None:
                deadline = min(deadline, last + idle_ms / 1000)
            wait = deadline - now
            if wait <= 0:
                reason = "idle" if (until == "idle" and last is not None) else "timeout"
                break
            pending = isinstance(self.sock, ssl.SSLSocket) and self.sock.pending()
            if not pending:
                r, _, _ = select.select([self.sock], [], [], wait)
                if not r:
                    continue
            try:
                chunk = self.sock.recv(65536)
            except (ConnectionResetError, ssl.SSLError, OSError) as e:
                reason = "reset" if isinstance(e, ConnectionResetError) else f"error:{type(e).__name__}"
                self.closed = True
                break
            if not chunk:
                reason = "fin"
                self.closed = True
                break
            data += chunk
            last = time.monotonic()
            if len(data) >= max_bytes:
                reason = "max_bytes"
                break
            if until == "bytes" and nbytes and len(data) >= nbytes:
                reason = "bytes"
                break
            if until == "delimiter" and delim and delim in data:
                reason = "delimiter"
                break
        return bytes(data), reason


def run_probe(p, defaults, target, seed):
    rng = random.Random(seed)
    transport = p.get("transport", defaults.get("transport", "tcp"))
    svc_name = p.get("service", defaults.get("service"))
    svc = target["services"][svc_name]
    if isinstance(svc, str):
        h, _, port = svc.rpartition(":")
        svc = {"host": h.strip("[]"), "port": int(port)}
    host, port = svc["host"], svc["port"]
    vhost = svc.get("vhost") or target.get("host") or host
    sni = svc.get("sni") or (vhost if not re.match(r"^[0-9.:]+$", vhost) else None)
    if not allowed(host):
        raise SystemExit(f"refusing non-lab address {host}")
    t0 = time.monotonic()
    sock = socket.create_connection((host, port), timeout=10)
    sock.setblocking(True)
    sock.settimeout(None)
    c = Conn(sock)
    ctx = {"target.host": vhost, "target.addr": sock.getpeername()[0], "target.port": port,
           "client.addr": sock.getsockname()[0], "client.port": sock.getsockname()[1]}
    named = {}
    recvs = []
    try:
        if transport == "tls":
            c.wrap(sni)
        for st in p["steps"]:
            (k, v), = st.items()
            if c.closed and k in ("send", "send_hex", "send_b64"):
                recvs.append((b"", "send-after-close"))
                continue
            try:
                if k == "send":
                    c.sock.sendall(expand(v, ctx, named, rng))
                elif k == "send_hex":
                    c.sock.sendall(bytes.fromhex(re.sub(r"[\s:]", "", v)))
                elif k == "send_b64":
                    c.sock.sendall(base64.b64decode(v + "=" * (-len(v) % 4)))
            except OSError as e:
                recvs.append((b"", f"send-failed:{type(e).__name__}"))
                c.closed = True
                continue
            if k == "recv":
                v = v or {}
                delim = decode(v["delimiter"]) if "delimiter" in v else None
                if c.closed:
                    recvs.append((b"", "already-closed"))
                else:
                    recvs.append(c.recv(v.get("until", "idle"), v.get("idle_ms", 1500), v.get("timeout_ms", 10000),
                                        v.get("max_bytes", 1048576), v.get("bytes"), delim))
            elif k == "sleep_ms":
                time.sleep(v / 1000)
            elif k == "starttls":
                try:
                    c.wrap((v or {}).get("sni", sni))
                except (ssl.SSLError, OSError) as e:
                    recvs.append((b"", f"tls-failed:{type(e).__name__}"))
                    c.closed = True
            elif k == "close":
                mode = (v or {}).get("mode", "fin")
                if mode == "rst":
                    c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    c.sock.close()
                    c.closed = True
                else:
                    try:
                        if isinstance(c.sock, ssl.SSLSocket):
                            c.sock.unwrap().shutdown(socket.SHUT_WR)
                        else:
                            c.sock.shutdown(socket.SHUT_WR)
                    except (OSError, ssl.SSLError):
                        pass
                    recvs.append(c.recv("close", timeout_ms=(v or {}).get("linger_ms", 1000)))
    except (ssl.SSLError, OSError) as e:
        recvs.append((b"", f"error:{type(e).__name__}"))
    finally:
        try:
            c.sock.close()
        except OSError:
            pass
    return {"id": p["id"], "ms": int((time.monotonic() - t0) * 1000),
            "recv": [{"bytes": len(d), "end": r, "first_line": d.split(b"\n", 1)[0][:100].decode("latin-1")}
                     for d, r in recvs], "data": [base64.b64encode(d).decode() for d, _ in recvs]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("set_dir")
    ap.add_argument("--skip-slow", action="store_true", help="skip probes tagged slow or class:timeout")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--only", default="")
    ap.add_argument("--json", default="")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    with open(a.target, encoding="utf-8") as f:
        target = yaml.safe_load(f)
    work = []
    for fn in sorted(os.listdir(a.set_dir)):
        if not fn.endswith((".yaml", ".yml")):
            continue
        with open(os.path.join(a.set_dir, fn), encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        for p in doc["probes"]:
            if a.only and p["id"] not in a.only.split(","):
                continue
            if a.skip_slow and ({"slow", "class:timeout"} & set(p.get("tags") or [])):
                continue
            work.append((fn, p, doc.get("defaults") or {}))
    results = []
    with cf.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {ex.submit(run_probe, p, d, target, a.seed + i): (fn, p) for i, (fn, p, d) in enumerate(work)}
        for fu in cf.as_completed(futs):
            fn, p = futs[fu]
            try:
                r = fu.result()
            except Exception as e:  # noqa: BLE001 - report and continue
                r = {"id": p["id"], "ms": 0, "recv": [{"bytes": 0, "end": f"runner-error:{e}", "first_line": ""}],
                     "data": []}
            r["file"] = fn
            results.append(r)
    order = {p["id"]: i for i, (_, p, _) in enumerate(work)}
    results.sort(key=lambda r: order[r["id"]])
    no_answer = 0
    for r in results:
        last = r["recv"][-1] if r["recv"] else {"bytes": 0, "end": "-", "first_line": ""}
        total = sum(x["bytes"] for x in r["recv"])
        if total == 0:
            no_answer += 1
        print(f"{r['id'][:34]:34s} {r['ms']:6d}ms {total:8d}B {last['end'][:12]:12s} {r['recv'][0]['first_line'][:60]!r}"
              if r["recv"] else f"{r['id']:34s} (no recv)")
    print(f"{len(results)} probes run, {len(results) - no_answer} with a response, {no_answer} without")
    if a.json:
        os.makedirs(os.path.dirname(os.path.abspath(a.json)), exist_ok=True)
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"target": a.target, "set": a.set_dir, "results": results}, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
