#!/usr/bin/env python3
"""Compiles test vectors from the pcaps of `crates/rsh-attrib/capture/capture.sh`.

Usage: python3 -I vectors.py <rsh-attrib/capture dir> <pcap dir> <out vectors.json>
[<pcap dir of measure-mtu.sh>]

The expected values are not computed by rsh-fingerprint: JA3, JA3S, JA4, HASSH and
hasshServer are what tshark 4.2 reports for the same packets; the SYN fields are those of
tshark's TCP dissector; header-order digests are computed here with hashlib from the
documented definition. Requires tshark.
"""
import hashlib
import json
import os
import re
import sys

capture_dir, pcaps, out = sys.argv[1], sys.argv[2], sys.argv[3]
mtu_pcaps = sys.argv[4] if len(sys.argv) > 4 else None
sys.path.append(capture_dir)
import extract  # noqa: E402  (path given on the command line)

TLS_RUNS = ["curl-a", "curl-b", "requests-a", "go-a", "zgrab2-a", "masscan-a", "nmap-a", "nmap-b",
            "nikto-b", "ffuf-b", "wget-a", "wget-b", "sqlmap-b", "nuclei-b", "chromium-b",
            "chromium-ua", "firefox-a", "whatweb-b", "wpscan-b"]
SSH_RUNS = ["openssh-a", "hydra-a", "hydra-b", "nmap-a", "nmap-b", "zgrab2-a"]
SYN_RUNS = ["curl-a", "requests-b", "chromium-a", "nmap-syn", "masscan-syn", "zgrab2-a"]
HTTP_RUNS = ["curl-a", "curl-b", "requests-a", "go-a", "zgrab2-a", "masscan-a", "nmap-a",
             "nikto-a", "ffuf-a", "wget-a", "sqlmap-a", "nuclei-a", "chromium-a",
             "chromium-b", "firefox-a", "whatweb-a", "wpscan-a", "hydra-a"]
SERVER_RUNS = ["curl-a", "curl-b", "nikto-a", "hydra-a", "nmap-a"]


def records_of(data):
    """The TLS records that hold the first handshake message."""
    off, handshake = 0, b""
    while len(data) >= off + 5 and data[off] == 0x16:
        length = int.from_bytes(data[off + 3:off + 5], "big")
        handshake += data[off + 5:off + 5 + length]
        off += 5 + length
        if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(handshake[1:4], "big"):
            return data[:off]
    return b""


def streams_of(path):
    streams = {}
    for t, sid, src, sport, dst, dport, seq, flags, payload in extract.tshark_rows(path):
        sid, sport, dport, seq, flags = int(sid), int(sport), int(dport), int(seq), int(flags, 16)
        s = streams.setdefault(sid, extract.Stream())
        syn, ack = bool(flags & 0x02), bool(flags & 0x10)
        if s.client is None:
            if syn and not ack:
                s.client, s.server, s.isn = (src, sport), (dst, dport), seq
            elif dport in extract.TARGET_PORTS:
                s.client, s.server = (src, sport), (dst, dport)
            else:
                continue
        if (src, sport) == s.server and syn and ack:
            s.server_isn = seq
        if payload:
            s.add(seq, bytes.fromhex(payload.replace(":", "")), reply=(src, sport) == s.server)
    return streams


def by_stream(path, display_filter, fields):
    out = {}
    for row in extract.tshark_values(path, display_filter, ["tcp.stream"] + fields):
        if all(row[1:]):
            out.setdefault(int(row[0]), [v.split(",")[0] for v in row[1:]])
    return out


def tls_vectors(run, path, streams, seen):
    client = by_stream(path, "tls.handshake.type==1",
                       ["tls.handshake.ja3", "tls.handshake.ja4"])
    # The raw form contains commas: taken whole.
    # A stream may hold a second ClientHello (after HelloRetryRequest): the first counts.
    full = {}
    for sid, value in extract.tshark_values(
            path, "tls.handshake.type==1", ["tcp.stream", "tls.handshake.ja4_r"]):
        if value:
            full.setdefault(int(sid), value)
    server = by_stream(path, "tls.handshake.type==2", ["tls.handshake.ja3s"])
    picked = []
    for sid, (ja3, ja4) in sorted(client.items()):
        hello = records_of(streams[sid].bytes()) if sid in streams else b""
        if not hello or (run, ja4) in seen or len([p for p in picked]) >= 2:
            continue
        seen.add((run, ja4))
        v = {"run": run, "hello": hello.hex(), "ja3": ja3, "ja4": ja4}
        if sid in full:
            v["ja4_r"] = full[sid]
        reply = records_of(streams[sid].bytes(reply=True))
        if sid in server and reply:
            v["server_hello"] = reply.hex()
            v["ja3s"] = server[sid][0]
        picked.append(v)
    return picked


def ssh_vectors(run, path, streams, seen):
    ja4, hassh, hassh_server = extract.tshark_fingerprints(path)
    picked = []
    for sid, value in sorted(hassh.items()):
        if sid not in streams or (run, value) in seen:
            continue
        seen.add((run, value))
        ident, kex = extract.ssh_parts(streams[sid].bytes())
        server_ident, server_kex = extract.ssh_parts(streams[sid].bytes(reply=True))
        if not kex or not server_kex:
            continue
        picked.append({"run": run, "client_ident": ident.decode("latin-1"),
                       "client_kexinit": kex.hex(), "hassh": value,
                       "server_ident": server_ident.decode("latin-1"),
                       "server_kexinit": server_kex.hex(),
                       "hassh_server": hassh_server[sid]})
    return picked


def syn_vectors(run, path):
    fields = ["tcp.stream", "tcp.flags.ack", "tcp.window_size_value", "tcp.option_kind",
              "tcp.options.mss_val", "tcp.options.wscale.shift", "ip.ttl", "frame.number"]
    rows = extract.tshark_values(path, "tcp.flags.syn==1 && !icmp", fields)
    frames = list(extract.raw_frames(path))
    # raw_frames yields the same frames, in the same order, as this filter.
    assert len(frames) == len(rows), (run, len(frames), len(rows))
    picked, done = [], {}
    for row, packet in zip(rows, frames):
        stream, ack, window, kinds, mss, ws, ttl, _ = row
        ack = ack in ("1", "True")
        value = {"packet": packet.hex(), "window": int(window),
                 "kinds": [int(k) for k in kinds.split(",") if k],
                 "mss": int(mss) if mss else 0, "wscale": int(ws) if ws else 0,
                 "ttl": int(ttl)}
        if not ack and not done:
            done[stream] = {"run": run, "syn": value}
        elif ack and stream in done and "synack" not in done[stream]:
            done[stream]["synack"] = value
    return list(done.values())


def names_of(head):
    lines = re.split(rb"\r?\n", head)
    return [l.partition(b":")[0] for l in lines[1:] if l]


def digests(names):
    exact = b",".join(names)
    lower = b",".join(n.lower() for n in names)
    return (hashlib.sha256(lower).hexdigest()[:12], hashlib.sha256(exact).hexdigest()[:12])


def head_of(data):
    end = data.find(b"\r\n\r\n")
    return data[:end + 4] if end >= 0 else b""


def http_vector(run, head, seen):
    names = names_of(head)
    key = tuple(names)
    if not names or key in seen:
        return None
    seen.add(key)
    order, casing = digests(names)
    return {"run": run, "head": head.decode("latin-1"),
            "names": [n.decode("latin-1") for n in names],
            "order_hash": order, "casing_hash": casing}


def main():
    result = {"tls": [], "ssh": [], "tcp": [], "http_client": [], "http_server": []}
    seen_tls, seen_ssh, seen_client, seen_server = set(), set(), set(), set()
    runs = sorted(set(TLS_RUNS + SSH_RUNS + SYN_RUNS + HTTP_RUNS + SERVER_RUNS))
    for run in runs:
        path = os.path.join(pcaps, run + ".pcap")
        streams = streams_of(path)
        if run in TLS_RUNS:
            result["tls"] += tls_vectors(run, path, streams, seen_tls)
        if run in SSH_RUNS:
            result["ssh"] += ssh_vectors(run, path, streams, seen_ssh)
        if run in SYN_RUNS:
            result["tcp"] += syn_vectors(run, path)
        for sid in sorted(streams):
            s = streams[sid]
            if s.client is None or s.server[1] not in (80, extract.TLS_PLAIN_PORT):
                continue
            request, reply = head_of(s.bytes()), head_of(s.bytes(reply=True))
            if run in HTTP_RUNS and b" HTTP/" in request.split(b"\n")[0]:
                v = http_vector(run, request, seen_client)
                if v:
                    result["http_client"].append(v)
            if run in SERVER_RUNS and reply.startswith(b"HTTP/"):
                v = http_vector(run, reply, seen_server)
                if v:
                    result["http_server"].append(v)
    if mtu_pcaps:
        result["mtu"] = []
        for link in ("ethernet", "vxlan", "loopback"):
            for v in syn_vectors(link, os.path.join(mtu_pcaps, link + ".pcap")):
                result["mtu"].append(v)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print({k: len(v) for k, v in result.items()}, file=sys.stderr)


if __name__ == "__main__":
    main()
