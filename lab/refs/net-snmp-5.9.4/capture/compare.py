#!/usr/bin/env python3
"""Runs the same real clients against the reference and the decoy and compares what they print.

    compare.py --reference 10.231.23.10 --decoy 10.231.23.30 --out /out

Runs in the client image on the reference's lab network (capture/compare.sh). Each case is a
command line with `{t}` for the target; its output is normalised (the target's address,
times, uptimes) and must then be equal, except for walks, which are compared instance by
instance: the same identifiers and types, and values equal outside what changes from one
start of net-snmp to the next. Exit status 1 when a case differs.
"""

import argparse
import json
import os
import re
import subprocess
import sys

# Subtrees whose instances are the containers' own: connections, neighbours, sockets,
# processes. Only their presence differs; they are left out of the walk comparison.
EPHEMERAL = [
    "1.3.6.1.2.1.3.1", "1.3.6.1.2.1.4.20", "1.3.6.1.2.1.4.21", "1.3.6.1.2.1.4.22",
    "1.3.6.1.2.1.4.24", "1.3.6.1.2.1.4.32", "1.3.6.1.2.1.4.34", "1.3.6.1.2.1.4.35",
    "1.3.6.1.2.1.6.13", "1.3.6.1.2.1.6.19", "1.3.6.1.2.1.6.20", "1.3.6.1.2.1.7.5",
    "1.3.6.1.2.1.7.7", "1.3.6.1.2.1.55.1",
]
# Values that are the state of the machine at that moment, or drawn at random when net-snmp
# starts. They may differ between two starts of the reference itself; any other difference in
# a value the decoy's tree declares static fails the case.
HOST_STATE = {
    "1.3.6.1.2.1.1.1": "kernel release (replaced in the fixture)",
    "1.3.6.1.2.1.2.2.1.6": "MAC address of the container",
    "1.3.6.1.2.1.4.33": "ipAddressSpinLock, random at each start",
    "1.3.6.1.2.1.5": "ICMP counters of the container",
    "1.3.6.1.2.1.25.1.4": "kernel command line (replaced in the fixture)",
    "1.3.6.1.2.1.25.2.3.1": "memory and disk usage",
    "1.3.6.1.2.1.25.5.1.1": "process CPU and memory",
    "1.3.6.1.4.1.2021.4": "memory usage",
    "1.3.6.1.4.1.2021.10": "load averages and their alarms",
    "1.3.6.1.4.1.2021.13.15": "disk I/O",
    "1.3.6.1.6.3.1.1.6": "snmpSetSerialNo, random at each start",
}
# Appear only after the reference has sampled the CPU for a while.
LATE = ["1.3.6.1.2.1.25.3.3", "1.3.6.1.4.1.2021.11"]

NOAUTH = ["-v3", "-u", "noauthuser", "-l", "noAuthNoPriv"]
SHA = ["-v3", "-u", "shauser", "-l", "authPriv", "-a", "SHA", "-A", "Northwind-auth-2026",
       "-x", "AES", "-X", "Northwind-priv-2026"]
SHA_AUTH = ["-v3", "-u", "shauser", "-l", "authNoPriv", "-a", "SHA", "-A", "Northwind-auth-2026"]
SHA256 = ["-v3", "-u", "sha256user", "-l", "authPriv", "-a", "SHA-256", "-A", "Northwind-auth-256",
          "-x", "AES-256", "-X", "Northwind-priv-256"]
RW = ["-v3", "-u", "rwuser", "-l", "authPriv", "-a", "SHA", "-A", "Northwind-rw-auth",
      "-x", "AES", "-X", "Northwind-rw-priv"]
V1 = ["-v1", "-c", "monitor"]
V2 = ["-v2c", "-c", "monitor"]
BASE = ["-On", "-t", "2", "-r", "0"]

SYSDESCR, NAME, UPTIME = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.3.0"


def cases():
    out = []
    add = lambda name, argv: out.append((name, argv))
    for label, auth in (("v1", V1), ("v2c", V2), ("v3_noauth", NOAUTH), ("v3_sha_auth", SHA_AUTH),
                        ("v3_sha_aes", SHA), ("v3_sha256_aes256", SHA256)):
        add(f"snmpget_{label}", ["snmpget", *BASE, *auth, "{t}", SYSDESCR, NAME])
    add("snmpget_v2c_missing", ["snmpget", *BASE, *V2, "{t}", "1.3.6.1.2.1.1.1.1", "1.3.6.1.9.9.0"])
    add("snmpget_v1_missing", ["snmpget", *BASE, *V1, "{t}", "1.3.6.1.2.1.1.1.1"])
    add("snmpget_public_outside_view", ["snmpget", *BASE, "-v2c", "-c", "public", "{t}", "1.3.6.1.2.1.2.1.0"])
    add("snmpwalk_public", ["snmpwalk", *BASE, "-v2c", "-c", "public", "{t}", "1.3.6.1.2.1.1.9.1.3"])
    add("snmpgetnext_end", ["snmpgetnext", *BASE, *V2, "{t}", "1.3.6.1.6.3.16.1.5.2.1.6"
                            ".10.115.121.115.116.101.109.111.110.108.121.8.1.3.6.1.2.1.25.1"])
    add("snmpbulkget_edges", ["snmpbulkget", *BASE, *V2, "-Cn1", "-Cr3", "{t}", NAME, "1.3.6.1.2.1.1.9.1.2"])
    add("snmpget_wrong_community", ["snmpget", *BASE, "-v2c", "-c", "secret", "{t}", NAME])
    add("snmpget_v3_wrong_password", ["snmpget", *BASE, "-v3", "-u", "shauser", "-l", "authNoPriv",
                                      "-a", "SHA", "-A", "not-the-password", "{t}", NAME])
    add("snmpget_v3_wrong_privacy", ["snmpget", *BASE, "-v3", "-u", "shauser", "-l", "authPriv",
                                     "-a", "SHA", "-A", "Northwind-auth-2026", "-x", "AES",
                                     "-X", "not-the-password", "{t}", NAME])
    add("snmpget_v3_unknown_user", ["snmpget", *BASE, "-v3", "-u", "nobody", "-l", "noAuthNoPriv", "{t}", NAME])
    add("snmpget_v3_below_level", ["snmpget", *BASE, "-v3", "-u", "sha256user", "-l", "authNoPriv",
                                   "-a", "SHA-256", "-A", "Northwind-auth-256", "{t}", NAME])
    add("snmpget_v3_unsupported_level", ["snmpget", *BASE, "-v3", "-u", "noauthuser", "-l", "authNoPriv",
                                         "-a", "SHA", "-A", "Northwind-auth-2026", "{t}", NAME])
    add("snmpget_v3_unknown_context", ["snmpget", *BASE, *SHA, "-n", "vlan-1", "{t}", NAME])
    add("snmpset_readonly_community", ["snmpset", *BASE, *V2, "{t}", NAME, "s", "x"])
    add("snmpset_not_writable", ["snmpset", *BASE, "-v2c", "-c", "private", "{t}", SYSDESCR, "s", "x"])
    add("snmpset_wrong_type", ["snmpset", *BASE, "-v2c", "-c", "private", "{t}", NAME, "i", "5"])
    add("snmpset_v1_wrong_type", ["snmpset", *BASE, "-v1", "-c", "private", "{t}", NAME, "i", "5"])
    add("snmpset_sysname", ["snmpset", *BASE, *RW, "{t}", NAME, "s", "renamed-by-client"])
    add("snmpget_after_set", ["snmpget", *BASE, *V2, "{t}", NAME])
    add("snmpset_restore", ["snmpset", *BASE, *RW, "{t}", NAME, "s", "nwt-mon01"])
    row = "1.3.6.1.6.3.16.1.5.2.1.6.4.99.109.112.118.8.1.3.6.1.4.1.9999.1"
    add("snmpset_row_create", ["snmpset", *BASE, "-v2c", "-c", "private", "{t}", row, "i", "4"])
    add("snmpset_row_create_again", ["snmpset", *BASE, "-v2c", "-c", "private", "{t}", row, "i", "4"])
    add("snmpset_row_destroy", ["snmpset", *BASE, "-v2c", "-c", "private", "{t}", row, "i", "6"])
    add("snmpwalk_tcp_system_objects", ["snmpwalk", *BASE, *V2, "tcp:{t}:161", "1.3.6.1.2.1.1.9.1.3"])
    add("snmpget_tcp_v3", ["snmpget", *BASE, *SHA, "tcp:{t}:161", SYSDESCR])
    for script in ("snmp-info", "snmp-sysdescr", "snmp-interfaces", "snmp-processes", "snmp-netstat",
                   "snmp-win32-software"):
        add(f"nmap_{script}", ["nmap", "-n", "-Pn", "-sU", "-p", "161", "--script", script,
                               "--script-args", "creds.snmp=:monitor", "{t}"])
    add("nmap_snmp-brute", ["nmap", "-n", "-Pn", "-sU", "-p", "161", "--script", "snmp-brute",
                            "--script-args", "snmp-brute.communitiesdb=/out/communities.txt", "{t}"])
    add("onesixtyone", ["onesixtyone", "-c", "/out/communities.txt", "-w", "100", "{t}"])
    return out


WALKS = [
    ("walk_v2c", ["snmpwalk", *BASE, *V2, "{t}", ".1"]),
    ("bulkwalk_v2c", ["snmpbulkwalk", *BASE, *V2, "{t}", ".1"]),
    ("walk_v1", ["snmpwalk", *BASE, *V1, "{t}", ".1"]),
    ("bulkwalk_v3_sha_aes", ["snmpbulkwalk", *BASE, *SHA, "{t}", ".1"]),
    ("bulkwalk_v3_sha256_aes256", ["snmpbulkwalk", *BASE, *SHA256, "{t}", ".1"]),
]


def run(argv, target):
    argv = [a.replace("{t}", target) for a in argv]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=600, env=dict(os.environ, MIBS=""))
    except subprocess.TimeoutExpired:
        return None, "timeout"
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


def normalise(text, target, reference):
    # The client's own first-run message.
    text = re.sub(r"Created directory: [^\n]*\n", "", text)
    text = text.replace(target, "TARGET")
    # The decoy's tree holds the addresses the reference had.
    text = text.replace(reference, "TARGET")
    # Loopback sockets of the reference's own container (the healthcheck, Docker's DNS).
    text = re.sub(r"(127\.0\.0\.(?:1|11)):\d{2,}(?<!:161)\b", r"\1:P", text)
    # A net-snmp without a configured engine id makes a new one at each first start.
    text = re.sub(r"engineIDData: ([0-9a-f]+)", lambda m: f"engineIDData: {len(m.group(1))} hex digits", text)
    text = re.sub(r"Timeticks: \(\d+\) [^\n]*", "Timeticks: T", text)
    text = re.sub(r"Nmap done: .*", "Nmap done", text)
    text = re.sub(r"Starting Nmap .*", "Starting Nmap", text)
    text = re.sub(r"Host is up.*", "Host is up", text)
    text = re.sub(r"(snmpEngineTime|System uptime|Uptime): [^\n]*", r"\1: T", text)
    text = re.sub(r"(MAC address|MAC Address): [^\n]*", r"\1: M", text)
    text = re.sub(r"snmpEngineID data: [0-9a-f]+", "snmpEngineID data: E", text)
    text = re.sub(r"(Traffic stats|Status): [^\n]*(sent|received)[^\n]*", r"\1: N", text)
    text = re.sub(r"Linux nwt-mon01 \S+ ", "Linux nwt-mon01 K ", text)
    return text


def walk_lines(text):
    """OID -> (type, value) of -On output; continuation lines join their instance."""
    out, last = {}, None
    for line in text.splitlines():
        m = re.match(r"^\.?((?:\d+\.)+\d+) = (.*)$", line)
        if m:
            last = m.group(1)
            rest = m.group(2)
            kind, sep, value = rest.partition(": ")
            out[last] = (kind, value) if sep else ("STRING" if rest == '""' else "", rest)
        elif last is not None:
            out[last] = (out[last][0], out[last][1] + "\n" + line)
    return out


def without_engine_id(walk):
    """usmUserTable's identifiers carry the engine id of the agent: replace it."""
    value = walk.get("1.3.6.1.6.3.10.2.1.1.0", ("", ""))[1]
    octets = [str(int(x, 16)) for x in re.findall(r"[0-9A-Fa-f]{2}", value)]
    index = "." + ".".join([str(len(octets)), *octets]) + "."
    return {o.replace(index, ".ENGINE.") if octets else o: v for o, v in walk.items()}


def under(oid, prefixes):
    return any(oid == p or oid.startswith(p + ".") for p in prefixes)


def compare_walks(name, argv, reference, decoy, volatile):
    a_status, a = run(argv, reference)
    b_status, b = run(argv, decoy)
    A, B = without_engine_id(walk_lines(a)), without_engine_id(walk_lines(b))
    keep = lambda d: {o: v for o, v in d.items() if not under(o, EPHEMERAL + LATE)}
    A, B = keep(A), keep(B)
    engine_indexed = sum(".ENGINE." in o for o in A)
    only_ref = sorted(set(A) - set(B))
    only_decoy = sorted(set(B) - set(A))
    common = set(A) & set(B)
    types = sorted(o for o in common if A[o][0] != B[o][0])
    values = sorted(o for o in common if A[o] != B[o])
    static = sorted(o for o in values if o not in volatile)
    stable = [o for o in static if not under(o, HOST_STATE)]
    return {"case": name, "kind": "walk", "status": [a_status, b_status],
            "instances": [len(A), len(B)], "common": len(common),
            "only_reference": only_ref, "only_decoy": only_decoy, "type_differs": types,
            "value_differs": len(values), "value_differs_stable": stable,
            "engine_indexed": engine_indexed,
            "host_state": [o for o in static if under(o, HOST_STATE)],
            "differences": {o: [list(A[o]), list(B[o])] for o in static},
            "same": a_status == b_status and not only_ref and not only_decoy and not types
            and not stable}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--reference", required=True)
    p.add_argument("--decoy", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--tree", default="/tree.yaml")
    args = p.parse_args()
    with open(os.path.join(args.out, "communities.txt"), "w") as f:
        f.write("public\nprivate\nmonitor\nsecret\ncisco\nmanager\n")
    # Instances the decoy's tree declares dynamic.
    volatile = set()
    with open(args.tree) as f:
        for line in f:
            if line.startswith("  - {") and '"dynamic"' in line:
                volatile.add(json.loads(line[4:])["oid"])
    results = []
    for name, argv in cases():
        a_status, a = run(argv, args.reference)
        b_status, b = run(argv, args.decoy)
        a, b = normalise(a, args.reference, args.reference), normalise(b, args.decoy, args.reference)
        if name.startswith("onesixtyone"):
            a, b = "\n".join(sorted(a.splitlines())), "\n".join(sorted(b.splitlines()))
        results.append({"case": name, "kind": "output", "status": [a_status, b_status],
                        "same": a_status == b_status and a == b, "reference": a, "decoy": b})
    for name, argv in WALKS:
        results.append(compare_walks(name, argv, args.reference, args.decoy, volatile))
    with open(os.path.join(args.out, "compare.json"), "w") as f:
        json.dump(results, f, indent=1)
    failed = 0
    for r in results:
        if r["kind"] == "walk":
            print(f"{'same  ' if r['same'] else 'DIFFER'} {r['case']}: instances {r['instances']}, "
                  f"only reference {len(r['only_reference'])}, only decoy {len(r['only_decoy'])}, "
                  f"types {len(r['type_differs'])}, values {r['value_differs']} "
                  f"(static: {len(r['host_state'])} of the machine's state, "
                  f"{len(r['value_differs_stable'])} other)")
        else:
            print(f"{'same  ' if r['same'] else 'DIFFER'} {r['case']} (exit {r['status'][0]}/{r['status'][1]})")
        failed += not r["same"]
    for r in results:
        if not r["same"] and r["kind"] == "output":
            print(f"--- {r['case']} reference\n{r['reference'][:900]}\n--- {r['case']} decoy\n{r['decoy'][:900]}")
        elif not r["same"]:
            print(f"--- {r['case']}: only reference {r['only_reference'][:10]} only decoy "
                  f"{r['only_decoy'][:10]} types {r['type_differs'][:10]} values "
                  f"{r['value_differs_stable'][:10]}")
    print(f"{len(results) - failed} of {len(results)} cases the same")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
