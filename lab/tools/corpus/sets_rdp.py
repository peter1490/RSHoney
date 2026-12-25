"""The `rdp` probe set: X.224 negotiation, the MCS and domain sequence, the finalisation and
hostile input, with the nmap -sV probes.

`sets()` has the shape of the other sets_*.py modules, so lab/tools/gen-corpus.py can import it.
Run on its own to (re)write lab/corpus/rdp/ with the generator's own rendering:

    python3 -I lab/tools/corpus/sets_rdp.py           # write
    python3 -I lab/tools/corpus/sets_rdp.py --check   # fail if a file would change

The PDUs are built by the client codec of the lab reference
(lab/refs/xrdp-0.10.1/capture/rdp.py), so they are the ones the engine's captured persona was
compiled against. Nothing here needs the server's random: standard security is probed up to
where a client without keys can go. The nmap -sV probes need the pinned nmap image (Docker);
without it nmap.yaml is left alone.
"""

from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "refs", "xrdp-0.10.1", "capture"))

import rdp  # noqa: E402
from gen_lib import probe, recv, ri, send, send_hex, starttls  # noqa: E402

SHARE_ID = 0x000103EA
SSL, HYBRID, HYBRID_EX = 1, 3, 0x0B
IO = 1003


def wait(idle_ms=1500, timeout_ms=10000):
    return recv(ri(idle_ms, timeout_ms))


def cr(variable):
    return send_hex(rdp.connection_request(variable))


def pdu(data):
    return send_hex(data)


def client(**kw):
    return rdp.Client(**kw)


def tls(c=None):
    """Negotiate TLS and upgrade; the client's Connect Initial names TLS."""
    c = c or client()
    c.server_selected_protocol = SSL
    return c, [cr(rdp.neg_req(SSL)), wait(), starttls()]


def standard(c=None):
    c = c or client()
    c.server_selected_protocol = 0
    return c, [cr(rdp.neg_req(0)), wait()]


def connected(transport, c=None):
    c, steps = transport(c)
    return c, steps + [pdu(rdp.connect_initial(c)), wait()]


def user_of(c):
    """The user channel xrdp assigns: after the static channels."""
    return IO + 1 + len(c.channels)


def joined(transport, c=None):
    c, steps = connected(transport, c)
    user = user_of(c)
    steps += [pdu(rdp.erect_domain()), pdu(rdp.attach_user()), wait()]
    for channel in [user, IO] + [IO + 1 + n for n in range(len(c.channels))]:
        steps += [pdu(rdp.channel_join(user, channel)), wait(500)]
    return c, steps


def info(c, flags, **kw):
    """A Client Info PDU without INFO_AUTOLOGON, so no password reaches PAM."""
    body = struct.pack("<HH", flags, 0) + rdp.client_info(user="jsmith", **kw)
    return pdu(rdp.send_data_request(user_of(c), IO, body))


def share(c, data):
    return pdu(rdp.send_data_request(user_of(c), IO, data))


def demanded():
    c, steps = joined(tls)
    return c, steps + [info(c, 0x0040), wait()]


def finalised():
    c, steps = demanded()
    user = user_of(c)
    steps += [
        share(c, rdp.confirm_active(user, SHARE_ID, rdp.client_capabilities(c))), wait(500),
        share(c, rdp.synchronize(user, SHARE_ID)), wait(500),
        share(c, rdp.control(user, SHARE_ID, 4)), wait(500),
        share(c, rdp.control(user, SHARE_ID, 1)), wait(500),
        share(c, rdp.font_list(user, SHARE_ID, 3)), wait(),
    ]
    return c, steps


def baseline() -> list:
    negotiation = ["baseline", "class:negotiation"]
    probes = [
        probe("silent", "Connect and wait for the server to speak", ["baseline", "class:negotiation"],
              wait(3000, 8000)),
    ]
    variants = [
        ("cr-bare", "No negotiation request", b""),
        ("cr-rdp", "Standard RDP Security only", rdp.neg_req(0)),
        ("cr-ssl", "TLS", rdp.neg_req(SSL)),
        ("cr-hybrid", "TLS and CredSSP", rdp.neg_req(HYBRID)),
        ("cr-hybrid-ex", "CredSSP with Early User Authorization", rdp.neg_req(HYBRID_EX)),
        ("cr-rdstls", "RDSTLS only", rdp.neg_req(4)),
        ("cr-aad", "RDS-AAD only", rdp.neg_req(0x10)),
        ("cr-all", "Every protocol", rdp.neg_req(0x1F)),
        ("cr-cookie", "The mstshash cookie", b"Cookie: mstshash=jsmith\r\n" + rdp.neg_req(SSL)),
        ("cr-cookie-only", "A cookie and no negotiation request", b"Cookie: mstshash=jsmith\r\n"),
        ("cr-routing-token", "A load-balancing routing token",
         b"Cookie: msts=3640205228.15629.0000\r\n" + rdp.neg_req(SSL)),
        ("cr-correlation", "A correlation identifier",
         rdp.neg_req(SSL, flags=8) + b"\x06\x00\x24\x00" + bytes(range(1, 17)) + bytes(16)),
    ]
    probes += [probe(pid, desc, negotiation, cr(v), wait()) for pid, desc, v in variants]

    mcs = ["baseline", "class:mcs"]
    for pid, desc, transport in [("tls", "TLS", tls), ("std", "Standard security", standard)]:
        _, steps = connected(transport)
        probes.append(probe(f"{pid}-connect", f"{desc}: the MCS connect response", mcs, *steps))
        _, steps = joined(transport)
        probes.append(probe(f"{pid}-channel-join", f"{desc}: attach user and join every channel", mcs, *steps))
    c, steps = connected(tls, client(channels=None))
    probes.append(probe("tls-no-channels", "No client network data", mcs, *steps,
                        pdu(rdp.erect_domain()), pdu(rdp.attach_user()), wait()))

    logon = ["baseline", "class:logon"]
    c, steps = demanded()
    probes.append(probe("tls-demand-active", "Client Info without auto-logon: licence and capabilities",
                        logon, *steps))
    c, steps = joined(standard)
    probes.append(probe("std-info-without-exchange", "Client Info with no Security Exchange", logon,
                        *steps, info(c, 0x0040), wait()))

    session = ["baseline", "class:session"]
    c, steps = finalised()
    probes.append(probe("tls-finalisation", "Confirm Active to Font List", session, *steps))
    c, steps = demanded()
    probes.append(probe("tls-shutdown-request", "Shutdown Request before Confirm Active", session, *steps,
                        share(c, rdp.share_data(user_of(c), SHARE_ID, 36, b"")), wait()))
    c, steps = demanded()
    probes.append(probe("tls-client-disconnect", "Disconnect Provider Ultimatum from the client", session,
                        *steps, pdu(rdp.disconnect_provider_ultimatum()), wait()))
    return probes


def malformed() -> list:
    framing = ["malformed", "class:framing"]
    mcs = ["malformed", "class:mcs"]
    good = rdp.connection_request(rdp.neg_req(SSL))
    probes = [
        probe("tpkt-version-4", "TPKT version 4", framing, pdu(b"\x04" + good[1:]), wait()),
        probe("tpkt-length-3", "A TPKT length below the header", framing, send_hex(b"\x03\x00\x00\x03"), wait()),
        probe("tpkt-length-too-big", "A TPKT length above 32768", framing, send_hex(b"\x03\x00\x80\x01"), wait()),
        probe("tpkt-short-of-data", "Fewer bytes than the TPKT length", framing,
              send_hex(good[:2] + b"\x00\x40" + good[4:]), wait(3000, 8000)),
        probe("http-get", "An HTTP request", framing, send("GET / HTTP/1.1\r\nHost: {{target.host}}\r\n\r\n"), wait()),
        probe("crlf", "Two empty lines", framing, send("\r\n\r\n"), wait()),
        probe("tls-hello-first", "A TLS ClientHello with no Connection Request", framing,
              send_hex(b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03" + bytes(32) + b"\x00\x00\x02\x00\x2f\x01\x00"
                       + b"\x00\x00"), wait()),
        probe("x224-li-255", "Length indicator 255", framing, pdu(good[:4] + b"\xff" + good[5:]), wait()),
        probe("x224-data-first", "Data before the Connection Request", framing,
              send_hex(b"\x03\x00\x00\x07\x02\xf0\x80"), wait()),
        probe("neg-length-7", "A negotiation request of length 7", ["malformed", "class:negotiation"],
              cr(b"\x01\x00\x07\x00\x01\x00\x00\x00"), wait()),
        probe("neg-flags-unknown", "Unknown negotiation flags", ["malformed", "class:negotiation"],
              cr(rdp.neg_req(SSL, flags=0x10)), wait()),
        probe("neg-protocols-negative", "requestedProtocols with the top bit set", ["malformed", "class:negotiation"],
              cr(rdp.neg_req(0x80000001)), wait()),
        probe("cr-twice", "A second Connection Request where the Connect Initial belongs", mcs,
              cr(rdp.neg_req(0)), wait(), cr(rdp.neg_req(0)), wait()),
        probe("plaintext-after-ssl", "MCS in the clear after TLS was selected", mcs,
              cr(rdp.neg_req(SSL)), wait(), pdu(rdp.connect_initial(client())), wait()),
    ]
    c = client()
    ci = rdp.connect_initial(c)
    for pid, desc, data in [
        ("ci-bad-tag", "Not a Connect Initial", rdp.tpkt(rdp.data_tpdu(b"\x7f\x66\x03\x0a\x01\x00"))),
        ("ci-truncated", "A truncated Connect Initial", rdp.tpkt(ci[4:60])),
        ("ci-gcc-garbage", "Garbage for the GCC data", rdp.connect_initial(c, gcc=bytes(range(64)))),
        ("ci-gcc-short", "Twenty bytes of GCC data", rdp.connect_initial(c, gcc=bytes(range(20)))),
        ("ci-channels-32", "Thirty-two static channels",
         rdp.connect_initial(client(channels=[f"c{n}" for n in range(32)]))),
        ("domain-first", "Erect Domain where the Connect Initial belongs", rdp.erect_domain()),
    ]:
        _, steps = standard()
        probes.append(probe(pid, desc, mcs, *steps, pdu(data), wait()))
    for pid, desc, data in [
        ("attach-before-erect", "Attach User before Erect Domain", rdp.attach_user()),
        ("join-before-attach", "Channel Join before Attach User", rdp.erect_domain() + rdp.channel_join(1007, IO)),
        ("data-before-attach", "Send Data before Attach User",
         rdp.send_data_request(1007, IO, b"\x40\x00\x00\x00")),
        ("disconnect-first", "Disconnect Provider Ultimatum after the connect response",
         rdp.disconnect_provider_ultimatum()),
    ]:
        _, steps = connected(standard)
        probes.append(probe(pid, desc, mcs, *steps, pdu(data), wait()))
    logon = ["malformed", "class:logon"]
    for pid, desc, flags in [("info-without-flag", "Client Info without SEC_INFO_PKT", 0),
                             ("info-exchange-flag", "A Security Exchange flag under TLS", 0x0001)]:
        c, steps = joined(tls)
        probes.append(probe(pid, desc, logon, *steps, info(c, flags), wait()))
    return probes


def sets():
    defaults = {"transport": "tcp", "service": "rdp"}
    return {
        "rdp": {
            "baseline.yaml": ("Negotiation, the MCS connection sequence, the finalisation", defaults, baseline()),
            "malformed.yaml": ("Framing, negotiation and MCS errors", defaults, malformed()),
        }
    }


def main(argv: list) -> int:
    import importlib.util

    check = "--check" in argv
    tools = os.path.dirname(HERE)
    spec = importlib.util.spec_from_file_location("gen_corpus", os.path.join(tools, "gen-corpus.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.SET_DOC["rdp"] = ("RDP X.224 negotiation, TLS upgrade, MCS connect and domain sequence, licensing, "
                          "capability exchange and hostile input, with the nmap -sV probes.")
    files = sets()["rdp"]
    target = os.path.join(gen.CORPUS, "rdp")
    try:
        nmap_file = gen.ensure_nmap_file()
        rev = gen.nmap_revision(nmap_file)
        files["nmap.yaml"] = (
            f"nmap {gen.NMAP_IMAGE.split('@')[0]} service probes, rarity <= {gen.NMAP_MAX_RARITY} (TCP)",
            {"transport": "tcp", "service": "rdp"}, gen.nmap_set(nmap_file), rev)
    except (OSError, SystemExit, Exception) as err:  # no Docker: keep what is there
        print(f"nmap probes not generated: {err}", file=sys.stderr)
    want = {name: gen.render("rdp", name, spec) for name, spec in files.items()}
    if "nmap.yaml" in files or not os.path.exists(os.path.join(target, "README.md")):
        want["README.md"] = gen.readme("rdp", files) + "\n"
    ids = [p["id"] for spec in files.values() for p in spec[2]]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        print(f"duplicate probe ids {dup}", file=sys.stderr)
        return 2
    os.makedirs(target, exist_ok=True)
    changed = []
    for name, text in want.items():
        path = os.path.join(target, name)
        old = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                old = f.read()
        if old != text:
            changed.append(path)
            if not check:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
    print(f"rdp: {len(ids)} probes; {len(changed)} files " + ("would change" if check else "written"))
    return 1 if check and changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
