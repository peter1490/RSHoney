#!/usr/bin/env python3
"""What net-snmp sends as a notification originator, and which answers it accepts.

A receiver written here listens on the loopback of the client container; snmptrap and
snmpinform send to it. For informs, the receiver answers the way each case says, and the
exit status of snmpinform tells whether net-snmp took that answer as an acknowledgement.
"""

import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import snmp as s  # noqa: E402

ENGINE = b"\x80\x00\x1f\x88\x80rsh-sink"
USMSTATS = "1.3.6.1.6.3.15.1.1"


def report(req, user_name, counter, level, user=None):
    """A report about request `req` from this engine."""
    d = s.decode(req)
    scoped = d.get("scoped")
    rid = scoped["pdu"]["request_id"] if scoped else 0
    p = s.pdu(s.REPORT, rid, [s.seq(s.oid(f"{USMSTATS}.{counter}.0"), s.unsigned(s.COUNTER32, 1))])
    auth = None
    if level & 1:
        ak, _ = user.keys(ENGINE)
        auth = (user.auth, ak)
    return s.v3_message(d["msg_id"], level, ENGINE, 1, int(time.time()) % 100000, user_name, p, auth=auth)


def serve(sock, mode, log, stop):
    """Answers informs according to `mode` until `stop`."""
    sock.settimeout(0.2)
    while not stop.is_set():
        try:
            req, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        d = s.decode(req)
        user = s.USERS["shauser"]
        entry = {"received": req.hex()}
        reply = None
        if d["version"] != 3:
            p = d["pdu"]
            if p["type"] == "inform":
                vbs = [s.seq(s.oid(n), v) for n, _, v in p["varbinds"]]
                comm = b"different" if mode == "other_community" else d["community"]
                rid = p["request_id"] + (1 if mode == "other_request_id" else 0)
                es = 5 if mode == "error_status" else 0
                reply = s.community(d["version"], comm, s.pdu(s.RESPONSE, rid, vbs, es=es, ei=1 if es else 0))
        else:
            if d["engine_id"] != ENGINE:
                reply = report(req, b"", 4, 0)
            else:
                dec = s.decrypt_response(req, user)
                entry["decrypted_scoped"] = {
                    "context_engine_id": dec["scoped"]["context_engine_id"].hex(),
                    "context_name": dec["scoped"]["context_name"].hex(),
                    "pdu": dec["scoped"]["pdu"]["type"]}
                entry["verified"] = s.verify(req, user)
                p = dec["scoped"]["pdu"]
                if p["type"] == "inform":
                    vbs = [s.seq(s.oid(n), v) for n, _, v in p["varbinds"]]
                    rsp = s.pdu(s.RESPONSE, p["request_id"], vbs)
                    level = {"same_level": d["flags"] & 3, "noauth_response": 0,
                             "authnopriv_response": 1}.get(mode, d["flags"] & 3)
                    ak, pk = user.keys(ENGINE)
                    msg_id = d["msg_id"] + (1 if mode == "other_msg_id" else 0)
                    reply = s.v3_message(msg_id, level, ENGINE, 1, int(time.time()) % 100000, b"shauser", rsp,
                                         auth=("sha", ak), priv=("aes128", pk),
                                         context_engine_id=dec["scoped"]["context_engine_id"])
        if reply is not None:
            sock.sendto(reply, addr)
            entry["replied"] = reply.hex()
        log.append(entry)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/out")
    args = ap.parse_args()
    env = dict(os.environ, MIBS="", SNMP_PERSISTENT_DIR="/tmp/snmp-persist")
    v3 = ["-v3", "-u", "shauser", "-l", "authPriv", "-a", "SHA", "-A", "Northwind-auth-2026",
          "-x", "AES", "-X", "Northwind-priv-2026"]
    uptime = ""
    trap = "1.3.6.1.6.3.1.1.5.1"
    extra = ["1.3.6.1.2.1.1.5.0", "s", "nwt-mon01"]
    cases = {
        "v2c_trap": (["snmptrap", "-v2c", "-c", "public"], None),
        "v1_trap": (["snmptrap", "-v1", "-c", "public"], None),
        "v3_trap": (["snmptrap", *v3, "-e", "0x8000000001020304"], None),
        "v3_trap_default_engine": (["snmptrap", *v3], None),
        "v2c_inform": (["snmpinform", "-v2c", "-c", "public"], "same"),
        "v2c_inform_other_community": (["snmpinform", "-v2c", "-c", "public"], "other_community"),
        "v2c_inform_other_request_id": (["snmpinform", "-v2c", "-c", "public"], "other_request_id"),
        "v2c_inform_error_status": (["snmpinform", "-v2c", "-c", "public"], "error_status"),
        "v3_inform": (["snmpinform", *v3], "same_level"),
        "v3_inform_noauth_response": (["snmpinform", *v3], "noauth_response"),
        "v3_inform_authnopriv_response": (["snmpinform", *v3], "authnopriv_response"),
        "v3_inform_other_msg_id": (["snmpinform", *v3], "other_msg_id"),
    }
    results = {}
    for name, (argv, mode) in cases.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 16200))
        log, stop = [], threading.Event()
        th = threading.Thread(target=serve, args=(sock, mode or "same", log, stop), daemon=True)
        th.start()
        cmd = [argv[0], "-r", "0", "-t", "1", "-m", "", *argv[1:], "udp:127.0.0.1:16200"]
        if name == "v1_trap":
            cmd += ["1.3.6.1.4.1.8072.3.2.10", "127.0.0.1", "0", "0", uptime, *extra]
        else:
            cmd += [uptime, trap, *extra]
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
        time.sleep(0.3)
        stop.set()
        th.join()
        sock.close()
        results[name] = {"argv": argv, "status": p.returncode, "stderr": p.stderr, "messages": log}
        print(f"notify/{name}: exit {p.returncode} {p.stderr.strip()[:100]!r} messages={len(log)}")
    with open(os.path.join(args.out, "notifications.json"), "w") as f:
        json.dump(results, f, indent=1)


if __name__ == "__main__":
    main()
