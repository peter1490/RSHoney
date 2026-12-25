#!/usr/bin/env python3
"""Puts the label of each request nuclei printed on the bytes it really sent.

Usage: python3 -I wire_join.py <labelled.jsonl> <pcap> <out.jsonl>

`labelled.jsonl` is the output of nuclei_debug.py (one request per line, with its template),
`pcap` the capture of the same run. nuclei's request dump is not the wire: it has printed an
empty body and `Content-Length: 0` for requests that carried one. Each printed request is
paired with the next request on the wire that has its method and path (the run sends one
request at a time, `-c 1 -bs 1 -pc 1`), and the wire head and body are written with the
template id. Requests of one side only are counted and left out. Requires tshark.
"""
import difflib
import json
import os
import subprocess
import sys
import urllib.parse

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import extract  # noqa: E402

WEB_PORT = 80
WINDOW = 256


def wire_requests(pcap):
    """(time, method, target, head, body) of every request to the web target, in time order."""
    cmd = ["tshark", "-r", pcap, "-n", "-T", "fields", "-E", "separator=|",
           "-e", "frame.time_epoch", "-e", "tcp.stream", "-e", "tcp.seq_raw",
           "-e", "tcp.flags", "-e", "tcp.payload",
           "-o", "tcp.desegment_tcp_streams:false",
           "-Y", "tcp.dstport=={} && ip && !icmp".format(WEB_PORT)]
    streams = {}
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            p = line.rstrip("\n").split("|")
            if len(p) != 5:
                continue
            t, sid, seq, flags, payload = p
            s = streams.setdefault(int(sid), {"isn": None, "segments": {}})
            if int(flags, 16) & 0x02:
                s["isn"] = int(seq)
            if payload:
                s["segments"].setdefault(int(seq), (float(t), bytes.fromhex(payload.replace(":", ""))))
        if proc.wait() != 0:
            raise SystemExit("tshark failed")
    out = []
    for s in streams.values():
        if not s["segments"]:
            continue
        isn = s["isn"]
        base = (isn + 1) & 0xFFFFFFFF if isn is not None else min(s["segments"])
        data, starts = bytearray(), []
        for off, t, part in sorted(((q - base) & 0xFFFFFFFF, t, d)
                                   for q, (t, d) in s["segments"].items()):
            if off > len(data):
                break
            starts.append((off, t))
            data[off:off + len(part)] = part
        at = 0
        for head, body, off in extract.http_requests(bytes(data)):
            while at + 1 < len(starts) and starts[at + 1][0] <= off:
                at += 1
            line = head.split(b"\n", 1)[0].rstrip(b"\r").split(b" ")
            if len(line) < 3:
                continue
            out.append((starts[at][1], line[0].decode("latin-1"),
                        b" ".join(line[1:-1]).decode("latin-1"), head.decode("latin-1"), body))
    out.sort(key=lambda r: r[0])
    return out


def path_of(target):
    """The path as far as the dump and the wire agree on it: decoded, no query or fragment."""
    if "://" in target:
        rest = target.split("://", 1)[1]
        target = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    path = target.split("#", 1)[0].split("?", 1)[0].split(" ", 1)[0]
    for _ in range(3):
        path = urllib.parse.unquote(path)
    return path.rstrip("/")


def pair(records, wire):
    """Which wire request each printed one is: the two orders are aligned on method and path;
    what is left over (requests a template sends at once arrive in another order) is looked
    for among the unclaimed wire requests nearby."""
    printed = [(r["method"], path_of(r["target"])) for r in records]
    sent = [(w[1], path_of(w[2])) for w in wire]
    pairs = {}
    for i, j, n in difflib.SequenceMatcher(None, printed, sent, autojunk=False).get_matching_blocks():
        pairs.update((i + d, j + d) for d in range(n))
    claimed = set(pairs.values())
    near = 0
    for i, key in enumerate(printed):
        if i in pairs:
            near = pairs[i]
            continue
        window = range(max(0, near - WINDOW), min(len(wire), near + WINDOW))
        free = [k for k in window if k not in claimed and sent[k] == key]
        if free:
            exact = [k for k in free if wire[k][2] == records[i]["target"]]
            pairs[i] = min(exact or free, key=lambda k: abs(k - near))
            claimed.add(pairs[i])
    return pairs


def main(labelled, pcap, out):
    extract.MAX_BODY = 1 << 20
    wire = wire_requests(pcap)
    with open(labelled, encoding="utf-8") as src:
        records = [json.loads(line) for line in src]
    pairs = pair(records, wire)
    with open(out, "w", encoding="utf-8") as dst:
        for i, k in sorted(pairs.items()):
            _, _, _, head, body = wire[k]
            dst.write(json.dumps({"template": records[i]["template"], "kind": "http", "head": head,
                                  "body": body.hex()}, sort_keys=True) + "\n")
    joined, lost, claimed = len(pairs), len(records) - len(pairs), set(pairs.values())
    print("{} joined, {} printed requests not found on the wire, {} wire requests of no "
          "printed one".format(joined, lost, len(wire) - len(claimed)), file=sys.stderr)


if __name__ == "__main__":
    main(*sys.argv[1:4])
