#!/usr/bin/env python3
"""Sends recorded CLDAP datagrams to a server and keeps what comes back, one source port for
each. Run in the "tools" image (run.sh probes).

usage: cldap_probe.py HOST PORT REQUESTS.json OUT.json

REQUESTS.json maps a name to an object with "request" (hex), as the recorded answers
(tests/fixtures/captured-samba-ad-4.22.11/cldap.json of the crate) do: the requests are part
of the recording, so it can be taken again with no other source.
"""
import json
import socket
import sys


def main(host, port, requests, out):
    with open(requests) as f:
        probes = json.load(f)
    results = {}
    for name in sorted(probes):
        request = probes[name]["request"]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.sendto(bytes.fromhex(request), (host, port))
        responses = []
        try:
            while True:
                datagram, _ = s.recvfrom(65535)
                responses.append(datagram.hex())
                s.settimeout(0.3)
        except socket.timeout:
            pass
        s.close()
        results[name] = {"request": request, "responses": responses}
    with open(out, "w") as f:
        rows = [json.dumps(k) + ": " + json.dumps(results[k], separators=(",", ":"))
                for k in sorted(results)]
        f.write("{\n" + ",\n".join(rows) + "\n}\n")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4])
