#!/usr/bin/env python3
"""A name server for the lab domain that answers every name with one address, so that a
collector that insists on DNS can be pointed at a candidate that serves only the directory.

usage: python3 -I dns_stub.py ADDRESS PORT

It answers A queries for the domain controller with ADDRESS, SRV queries with the domain
controller and the usual port, and everything else with no data. For use inside the lab only.
"""
import socket
import sys

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

DOMAIN = "northwind-trading.example."
HOST = "nwt-dc01." + DOMAIN
PORTS = {"_ldap": 389, "_kerberos": 88, "_gc": 3268}


def main(address, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    while True:
        data, peer = sock.recvfrom(4096)
        try:
            query = dns.message.from_wire(data)
        except Exception:
            continue
        reply = dns.message.make_response(query)
        for q in query.question:
            name = q.name.to_text().lower()
            if q.rdtype == dns.rdatatype.A and name in (HOST, DOMAIN):
                reply.answer.append(dns.rrset.from_text(q.name, 60, "IN", "A", address))
            elif q.rdtype == dns.rdatatype.SRV and name.endswith(DOMAIN):
                service = PORTS.get(name.split(".")[0])
                if service:
                    value = f"0 100 {service} {HOST}"
                    reply.answer.append(
                        dns.rrset.from_text(q.name, 60, "IN", "SRV", value))
        sock.sendto(reply.to_wire(), peer)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], int(sys.argv[2]))
