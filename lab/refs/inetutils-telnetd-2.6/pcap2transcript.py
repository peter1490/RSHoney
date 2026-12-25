#!/usr/bin/env python3
"""A packet capture of one client's Telnet connection, as an entry of `real-client.json`.

For tools that cannot be put behind a relay without changing what they see: capture on the
client with `tcpdump -i eth0 -s 0 -w tool.pcap tcp port 23` (classic pcap, Ethernet, IPv4) and
run `python3 -I pcap2transcript.py --id ID --note TEXT tool.pcap`. Times are milliseconds from
the client's SYN. The capture must hold exactly one connection, whole.
"""
import argparse
import json
import struct


def packets(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        raise SystemExit(f"not a little-endian pcap: {magic!r}")
    per_second = 1e9 if magic == b"\x4d\x3c\xb2\xa1" else 1e6
    off = 24
    while off + 16 <= len(data):
        sec, frac, included, original = struct.unpack_from("<IIII", data, off)
        off += 16
        packet = data[off:off + included]
        if not len(packet) == included == original:
            raise SystemExit("a packet of the capture is cut")
        off += included
        yield sec + frac / per_second, packet
    if off != len(data):
        raise SystemExit("the capture is cut")


def before(a, b):
    """Whether TCP sequence number `a` is before `b`."""
    return 0 < ((b - a) & 0xFFFFFFFF) < 0x80000000


def events(path, port):
    start = None
    sent = {"c": None, "s": None}
    closed = set()
    out = []
    for time, packet in packets(path):
        if packet[12:14] != b"\x08\x00":
            continue
        ip = packet[14:]
        if ip[9] != 6:
            continue
        tcp = ip[(ip[0] & 15) * 4:struct.unpack_from(">H", ip, 2)[0]]
        sport, dport, seq = struct.unpack_from(">HHI", tcp, 0)
        if port not in (sport, dport):
            continue
        flags = tcp[13]
        payload = tcp[(tcp[12] >> 4) * 4:]
        who = "c" if dport == port else "s"
        if flags & 0x12 == 0x02 and who == "c":
            if start is not None:
                raise SystemExit("more than one connection in the capture")
            start = time
            continue
        if start is None:
            continue
        ms = round((time - start) * 1000, 1)
        if payload:
            end = (seq + len(payload)) & 0xFFFFFFFF
            if sent[who] is None or before(sent[who], end):
                if sent[who] is not None and before(seq, sent[who]):
                    payload = payload[(sent[who] - seq) & 0xFFFFFFFF:]
                sent[who] = end
                out.append({"t": ms, "d": who, "hex": payload.hex()})
        if flags & 0x04:
            raise SystemExit("the connection was reset; describe that by hand")
        if flags & 0x01 and who not in closed:
            closed.add(who)
            out.append({"t": ms, "d": who, "ctl": "fin" if who == "s" else "close"})
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("pcap")
    parser.add_argument("--id", required=True)
    parser.add_argument("--note", required=True)
    parser.add_argument("--port", type=int, default=23, help="the server's port")
    args = parser.parse_args()
    entry = {"id": args.id, "note": args.note, "events": events(args.pcap, args.port)}
    print(json.dumps(entry, indent=1))


if __name__ == "__main__":
    main()
