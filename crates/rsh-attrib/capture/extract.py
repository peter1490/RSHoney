#!/usr/bin/env python3
"""Turns the pcaps of capture.sh into labelled JSON lines, one per client transaction.

Usage: python3 -I extract.py <pcap dir> <out.jsonl>

Each line has `run` (the pcap name), `kind` and the raw material the client sent:
  http   request head (latin-1, lossless) and body prefix (hex) of one request
  tls    the client's first TLS records (ClientHello), hex, and the JA4 tshark computes
  ssh    identification line and KEXINIT packet (hex) of both ends, and the HASSH and
         hasshServer tshark computes
  line   the command lines of one FTP connection
  raw    the first bytes of anything else, hex
  syn    the IP packet of a client SYN, hex (and `synack` when the server answered)
Times are milliseconds since the first packet of the run. Requires tshark (4.2 or later
for JA4).
"""
import json
import os
import subprocess
import sys
from collections import OrderedDict

MAX_BODY = 4096
MAX_RAW = 512
MAX_STREAM = 1 << 20
# 8081 is the plain leg of the TLS terminator (lib.sh TLS_PLAIN_PORT): the requests there
# were sent over TLS by the client.
TLS_PLAIN_PORT = 8081
TARGET_PORTS = {21: "ftp", 22: "ssh", 80: "http", 443: "tls", 8080: "http", TLS_PLAIN_PORT: "http"}


def tshark_rows(path):
    fields = [
        "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport",
        "tcp.seq_raw", "tcp.flags", "tcp.payload",
    ]
    cmd = ["tshark", "-r", path, "-n", "-T", "fields", "-E", "separator=|"]
    for f in fields:
        cmd += ["-e", f]
    # -2 is not used: one pass, and no dissector reassembly may hide a segment.
    cmd += ["-o", "tcp.desegment_tcp_streams:false", "-Y", "tcp && ip && !icmp"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        p = line.split("|")
        if len(p) != len(fields):
            continue
        yield p


def tshark_values(path, display_filter, fields):
    """Rows of `fields` for the frames `display_filter` selects."""
    cmd = ["tshark", "-r", path, "-n", "-Y", display_filter, "-T", "fields", "-E", "separator=|"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return [p for p in (line.split("|") for line in out.splitlines()) if len(p) == len(fields)]


def tshark_fingerprints(path):
    """By stream: JA4 of the ClientHello, HASSH and hasshServer of the KEXINITs."""
    ja4, hassh, server = {}, {}, {}
    for sid, value in tshark_values(path, "tls.handshake.type==1",
                                    ["tcp.stream", "tls.handshake.ja4"]):
        if value:
            ja4.setdefault(int(sid), value.split(",")[0])
    for sid, h, hs in tshark_values(path, "ssh.message_code==20",
                                    ["tcp.stream", "ssh.kex.hassh", "ssh.kex.hasshserver"]):
        if h:
            hassh.setdefault(int(sid), h)
        if hs:
            server.setdefault(int(sid), hs)
    return ja4, hassh, server


def raw_frames(path):
    """IP packets by frame number, for the SYN and SYN-ACK samples."""
    cmd = ["tshark", "-r", path, "-n", "-Y", "tcp.flags.syn==1", "-T", "json", "-x",
           "-j", "frame ip tcp"]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    pkts = json.loads(out) if out.strip() else []
    for p in pkts:
        layers = p["_source"]["layers"]
        frame_hex = layers["frame_raw"][0]
        frame = bytes.fromhex(frame_hex)
        # Ethernet II without VLAN tags (the rig's bridge).
        if len(frame) < 14 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        total = int.from_bytes(ip[2:4], "big")
        yield ip[:total]


class Stream:
    def __init__(self):
        self.client = None
        self.server = None
        self.t0 = None
        self.segments = {}
        self.isn = None
        self.replies = {}
        self.server_isn = None

    def add(self, seq, payload, reply=False):
        segments = self.replies if reply else self.segments
        if payload and seq not in segments:
            segments[seq] = payload

    def bytes(self, reply=False):
        segments, isn = (self.replies, self.server_isn) if reply else (self.segments, self.isn)
        if not segments:
            return b""
        base = (isn + 1) & 0xFFFFFFFF if isn is not None else min(segments)
        parts = sorted(((s - base) & 0xFFFFFFFF, d) for s, d in segments.items())
        out = bytearray()
        for off, data in parts:
            if off > MAX_STREAM:
                continue
            if off > len(out):
                break  # a gap: keep the contiguous prefix only
            out[off:off + len(data)] = data
        return bytes(out[:MAX_STREAM])


def http_requests(data):
    """Splits a client byte stream into (head, body, offset) tuples."""
    off = 0
    while off < len(data):
        end = data.find(b"\r\n\r\n", off)
        sep = 4
        alt = data.find(b"\n\n", off)
        if end < 0 or (0 <= alt < end):
            end, sep = alt, 2
        if end < 0:
            yield data[off:], b"", off
            return
        head = data[off:end + sep]
        first = head.split(b"\n", 1)[0]
        if b" HTTP/" not in first and b" RTSP/" not in first and b" SIP/" not in first:
            # not a request line: binary data after a request
            yield data[off:off + MAX_RAW], b"", off
            return
        length, chunked = 0, False
        for line in head.split(b"\n")[1:]:
            name, _, value = line.partition(b":")
            name = name.strip().lower()
            if name == b"content-length" and value.strip().isdigit():
                length = int(value.strip())
            if name == b"transfer-encoding" and b"chunked" in value.lower():
                chunked = True
        start = end + sep
        if chunked:
            stop = data.find(b"0\r\n\r\n", start)
            stop = len(data) if stop < 0 else stop + 5
        else:
            stop = min(len(data), start + length)
        yield head, data[start:stop][:MAX_BODY], off
        off = stop


def ssh_parts(data):
    nl = data.find(b"\n")
    if nl < 0:
        return data[:255], b""
    ident = data[:nl].rstrip(b"\r")
    rest = data[nl + 1:]
    if len(rest) >= 6:
        length = int.from_bytes(rest[:4], "big")
        if rest[5] == 20 and length + 4 <= len(rest):
            return ident, rest[: length + 4]
    return ident, b""


def looks_http(data):
    head = data.split(b"\n", 1)[0]
    method = head.split(b" ", 1)[0]
    return (b" HTTP/" in head or b" RTSP/" in head) and 0 < len(method) <= 20


def extract(run, path):
    streams = OrderedDict()
    t_start = None
    for t, sid, src, sport, dst, dport, seq, flags, payload in tshark_rows(path):
        t = float(t)
        t_start = t if t_start is None else t_start
        sid, sport, dport = int(sid), int(sport), int(dport)
        seq = int(seq)
        flags = int(flags, 16)
        s = streams.setdefault(sid, Stream())
        syn, ack = bool(flags & 0x02), bool(flags & 0x10)
        if s.client is None:
            if syn and not ack:
                s.client, s.server, s.isn = (src, sport), (dst, dport), seq
            elif dport in TARGET_PORTS:
                s.client, s.server = (src, sport), (dst, dport)
            elif sport in TARGET_PORTS:
                s.client, s.server = (dst, dport), (src, sport)
            else:
                continue
            s.t0 = t
        if (src, sport) == s.server and syn and ack:
            s.server_isn = seq
        if payload:
            s.add(seq, bytes.fromhex(payload.replace(":", "")), reply=(src, sport) == s.server)

    ja4, hassh, hassh_server = tshark_fingerprints(path)
    records = []
    for sid, s in streams.items():
        if s.client is None:
            continue
        data = s.bytes()
        if not data:
            continue
        base = {
            "run": run,
            "stream": sid,
            "t_ms": int((s.t0 - t_start) * 1000),
            "src_port": s.client[1],
            "dst_ip": s.server[0],
            "dst_port": s.server[1],
        }
        if s.server[1] == TLS_PLAIN_PORT:
            base["dst_port"], base["tls"] = 443, True
        if data.startswith(b"SSH-"):
            ident, kex = ssh_parts(data)
            rec = dict(base, kind="ssh", ident=ident.decode("latin-1"), kexinit=kex.hex())
            reply = s.bytes(reply=True)
            if reply.startswith(b"SSH-"):
                ident, kex = ssh_parts(reply)
                rec["server_ident"] = ident.decode("latin-1")
                rec["server_kexinit"] = kex.hex()
            if sid in hassh:
                rec["hassh"] = hassh[sid]
            if sid in hassh_server:
                rec["hassh_server"] = hassh_server[sid]
            records.append(rec)
        elif len(data) > 5 and data[0] == 0x16 and data[1] == 0x03:
            rec = dict(base, kind="tls", hello=data[:2048].hex())
            if sid in ja4:
                rec["ja4"] = ja4[sid]
            records.append(rec)
        elif looks_http(data):
            for n, (head, body, _) in enumerate(http_requests(data)):
                records.append(dict(base, kind="http", n=n, head=head.decode("latin-1"), body=body.hex()))
        elif s.server[1] == 21:
            lines = [l.decode("latin-1") for l in data.split(b"\r\n") if l][:32]
            records.append(dict(base, kind="line", lines=lines))
        else:
            records.append(dict(base, kind="raw", data=data[:MAX_RAW].hex()))

    # SYNs (one per distinct option layout and window is enough per run) and their SYN-ACKs.
    syns, synacks = {}, {}
    for ip in raw_frames(path):
        ihl = (ip[0] & 0x0F) * 4
        tcp = ip[ihl:]
        flags = tcp[13]
        sport = int.from_bytes(tcp[0:2], "big")
        dport = int.from_bytes(tcp[2:4], "big")
        if flags & 0x12 == 0x02:
            off = (tcp[12] >> 4) * 4
            shape = (tcp[14:16], tcp[20:off].hex()[:0], _option_kinds(tcp[20:off]), ip[8] > 64)
            syns.setdefault(shape, (sport, dport, ip))
        elif flags & 0x12 == 0x12:
            synacks[(dport, sport)] = ip
    for sport, dport, ip in syns.values():
        rec = {"run": run, "kind": "syn", "src_port": sport, "dst_port": dport, "packet": ip.hex()}
        if (sport, dport) in synacks:
            rec["synack"] = synacks[(sport, dport)].hex()
        records.append(rec)
    return records


def _option_kinds(opts):
    kinds, i = [], 0
    while i < len(opts):
        k = opts[i]
        kinds.append(k)
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        if i + 1 >= len(opts) or opts[i + 1] < 2:
            break
        i += opts[i + 1]
    return tuple(kinds)


def main():
    src, out = sys.argv[1], sys.argv[2]
    total = 0
    with open(out, "w", encoding="utf-8") as fh:
        for name in sorted(os.listdir(src)):
            if not name.endswith(".pcap"):
                continue
            recs = extract(name[: -len(".pcap")], os.path.join(src, name))
            for r in recs:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
            total += len(recs)
            print(f"{name}: {len(recs)} records", file=sys.stderr)
    print(f"{total} records", file=sys.stderr)


if __name__ == "__main__":
    main()
