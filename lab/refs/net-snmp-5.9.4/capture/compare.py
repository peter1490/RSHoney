#!/usr/bin/env python3
"""Runs the same real clients against the reference and the decoy and compares what they print.

    compare.py --reference 10.231.23.10 --decoy 10.231.23.30 --out /out

Runs in the client image on the reference's lab network (capture/compare.sh). Each case is a
command line with `{t}` for the target; its output is normalised (the target's address,
times, uptimes) and must then be equal, except for walks, which are compared instance by
instance: the same identifiers and types, values equal outside what changes from one
start of net-snmp to the next, and the numbers that do change of the same order of
magnitude. Last, the set survey (survey.py) runs against both, and its answers are compared
probe by probe. A case listed in KNOWN is expected to differ, for the reason given there.
Exit status 1 when a case differs that is not listed, or a listed one no longer does.
"""

import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import survey  # noqa: E402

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
    # 0 or 1 hundredth of a second, as the start of the reference went.
    "1.3.6.1.2.1.1.8": "sysORLastChange: when the modules registered",
    "1.3.6.1.2.1.1.9.1.4": "sysORUpTime: when each module registered",
    "1.3.6.1.2.1.2.2.1.6": "MAC address of the container",
    # The loopback interface counts what the health check and the container itself send.
    "1.3.6.1.2.1.2.2.1.10.1": "loopback octets in",
    "1.3.6.1.2.1.2.2.1.11.1": "loopback packets in",
    "1.3.6.1.2.1.2.2.1.16.1": "loopback octets out",
    "1.3.6.1.2.1.2.2.1.17.1": "loopback packets out",
    "1.3.6.1.2.1.31.1.1.1.6.1": "loopback octets in, 64-bit",
    "1.3.6.1.2.1.31.1.1.1.7.1": "loopback packets in, 64-bit",
    "1.3.6.1.2.1.31.1.1.1.10.1": "loopback octets out, 64-bit",
    "1.3.6.1.2.1.31.1.1.1.11.1": "loopback packets out, 64-bit",
    "1.3.6.1.2.1.4.33": "ipAddressSpinLock, random at each start",
    "1.3.6.1.2.1.5": "ICMP counters of the container",
    "1.3.6.1.2.1.25.1.4": "kernel command line (replaced in the fixture)",
    "1.3.6.1.2.1.25.2.3.1": "memory and disk usage",
    "1.3.6.1.2.1.25.5.1.1": "process CPU and memory",
    "1.3.6.1.4.1.2021.4": "memory usage",
    "1.3.6.1.4.1.2021.10": "load averages and their alarms",
    "1.3.6.1.4.1.2021.13.15": "disk I/O",
    # Seen as 5 on one start of the reference and 4 on another; the replay compares its type only.
    "1.3.6.1.4.1.8072.1.5.3.1.3": "nsCacheStatus: whether a table's cache is loaded at that moment",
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

# Cases that are expected to differ, with why.
KNOWN = {
    "snmpget_as_created_user": "a user made through usmUserTable cannot authenticate on the "
                               "decoy: the row is kept, no key is derived from it",
}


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
    # A user and a view access made and removed as an intruder would.
    usm = ["snmpusm", *BASE, *RW, "{t}"]
    vacm = ["snmpvacm", *BASE, "-v2c", "-c", "private", "{t}"]
    add("snmpusm_create", [*usm, "create", "backdoor", "shauser"])
    add("snmpget_as_created_user", ["snmpget", *BASE, "-v3", "-u", "backdoor", "-l", "authPriv",
                                    "-a", "SHA", "-A", "Northwind-auth-2026", "-x", "AES",
                                    "-X", "Northwind-priv-2026", "{t}", NAME])
    add("snmpusm_create_again", [*usm, "create", "backdoor", "shauser"])
    # The new user's keys changed, and the user taken out of service and put back.
    change = lambda option, old, new: ["snmpusm", *BASE, *RW, *option, "{t}", "passwd", old, new, "backdoor"]
    add("snmpusm_passwd_auth", change(["-Ca"], "Northwind-auth-2026", "Changed-auth-2026"))
    add("snmpusm_passwd_privacy", change(["-Cx"], "Northwind-priv-2026", "Changed-priv-2026"))
    add("snmpusm_passwd_both", change([], "Northwind-auth-2026", "Changed-both-2026"))
    add("snmpusm_passwd_missing_user", ["snmpusm", *BASE, *RW, "{t}", "passwd", "Northwind-auth-2026",
                                        "Changed-auth-2026", "nobody-here"])
    add("snmpusm_deactivate", [*usm, "deactivate", "backdoor"])
    add("snmpusm_activate", [*usm, "activate", "backdoor"])
    add("snmpusm_delete", [*usm, "delete", "backdoor"])
    add("snmpusm_delete_missing", [*usm, "delete", "backdoor"])
    add("snmpvacm_createSec2Group", [*vacm, "createSec2Group", "2", "intruder", "intruders"])
    add("snmpvacm_createSec2Group_again", [*vacm, "createSec2Group", "2", "intruder", "intruders"])
    add("snmpvacm_createView", [*vacm, "createView", "everything", ".1", "80"])
    add("snmpvacm_createAccess", [*vacm, "createAccess", "intruders", "2", "1", "1", "everything",
                                  "everything", "none"])
    add("snmpvacm_deleteAccess", [*vacm, "deleteAccess", "intruders", "2", "1"])
    add("snmpvacm_deleteView", [*vacm, "deleteView", "everything", ".1"])
    add("snmpvacm_deleteSec2Group", [*vacm, "deleteSec2Group", "2", "intruder"])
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
    # The health check's connection stays in TIME_WAIT for a minute after the reference starts,
    # so netstat lists it or not by the clock (the walks leave such tables out, EPHEMERAL).
    text = re.sub(r"\n\|   TCP  127\.0\.0\.1:P +127\.0\.0\.1:161(?=\n)", "", text)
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


# The decoy does not check the shape of a row index in these tables: for an index that cannot
# be, the reference answers inconsistentName or noCreation and the decoy wrongValue.
BAD_INDEX = {(oid + ".250", "own") for oid in (
    "1.3.6.1.6.3.15.1.2.2.1.13", "1.3.6.1.6.3.16.1.2.1.5",
    "1.3.6.1.6.3.16.1.4.1.9", "1.3.6.1.6.3.16.1.5.2.1.6")}


def far_apart(a, b):
    """Two readings of a changing number that are not of the same order of magnitude."""
    numbers = [re.fullmatch(r"(\d+)(?: \S+)?", v) for v in (a[1], b[1])]
    if a[0] not in ("Counter32", "Counter64", "Gauge32", "INTEGER") or not all(numbers):
        return False
    low, high = sorted(int(m.group(1)) for m in numbers)
    return high > 100 * low + 10_000_000


def set_answers(target, out):
    """The set survey of one target: (instance, probe) -> error-status."""
    os.makedirs(out, exist_ok=True)
    survey.set_survey(target, out)
    with open(os.path.join(out, "survey.json")) as f:
        data = json.load(f)
    survey.drop_repeats(data)
    answers = {}
    spins = set(data["spin"])
    for part in ("instances", "missing"):
        for oid, inst in data[part].items():
            obj = survey.object_of(oid)
            if oid in spins or any(oid.startswith(s.rsplit(".", 1)[0] + ".") for s in spins):
                continue
            for probe, status in inst["r"].items():
                status = status[0] if isinstance(status, list) else status
                # net-snmp's answers for these depend on the sets before (survey.STATEFUL).
                if not survey.settled(obj, probe, status):
                    continue
                answers[(oid, probe)] = status
    return answers, data["spin"]


def compare_surveys(reference, decoy, out):
    a, spin_a = set_answers(reference, os.path.join(out, "survey-reference"))
    b, spin_b = set_answers(decoy, os.path.join(out, "survey-decoy"))
    common = set(a) & set(b)
    differs = {(o, p) for o, p in common if a[o, p] != b[o, p]}
    differ = sorted(f"{o} {p}: reference {a[o, p]}, decoy {b[o, p]}" for o, p in differs - BAD_INDEX)
    spins = sorted(o for o in spin_a if spin_a[o] != spin_b.get(o))
    return {"case": "set_survey", "kind": "survey", "probes": [len(a), len(b)], "common": len(common),
            "only_reference": len(set(a) - set(b)), "only_decoy": len(set(b) - set(a)),
            "differ": differ, "spin_differs": spins,
            "bad_index": sorted(o for o, p in differs & BAD_INDEX),
            # The listed probes must still differ: a fixed one comes off the list.
            "same": not differ and not spins and BAD_INDEX <= differs
            and len(common) > 9 * len(a) // 10}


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
    apart = sorted(o for o in values if o in volatile and far_apart(A[o], B[o]))
    return {"case": name, "kind": "walk", "status": [a_status, b_status],
            "instances": [len(A), len(B)], "common": len(common),
            "only_reference": only_ref, "only_decoy": only_decoy, "type_differs": types,
            "value_differs": len(values), "value_differs_stable": stable,
            "far_apart": {o: [list(A[o]), list(B[o])] for o in apart},
            "engine_indexed": engine_indexed,
            "host_state": [o for o in static if under(o, HOST_STATE)],
            "differences": {o: [list(A[o]), list(B[o])] for o in static},
            "same": a_status == b_status and not only_ref and not only_decoy and not types
            and not stable and not apart}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--reference", required=True)
    p.add_argument("--decoy", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--tree", default="/tree.yaml")
    # The survey needs agents nothing has been set on: compare.sh runs it on fresh ones.
    p.add_argument("--phase", choices=("cases", "survey"), default="cases")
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
    for name, argv in cases() if args.phase == "cases" else []:
        a_status, a = run(argv, args.reference)
        b_status, b = run(argv, args.decoy)
        a, b = normalise(a, args.reference, args.reference), normalise(b, args.decoy, args.reference)
        if name.startswith("onesixtyone"):
            a, b = "\n".join(sorted(a.splitlines())), "\n".join(sorted(b.splitlines()))
        results.append({"case": name, "kind": "output", "status": [a_status, b_status],
                        "same": a_status == b_status and a == b, "reference": a, "decoy": b})
    for name, argv in WALKS if args.phase == "cases" else []:
        results.append(compare_walks(name, argv, args.reference, args.decoy, volatile))
    if args.phase == "survey":
        results.append(compare_surveys(args.reference, args.decoy, args.out))
    name = "compare.json" if args.phase == "cases" else "compare-survey.json"
    with open(os.path.join(args.out, name), "w") as f:
        json.dump(results, f, indent=1)
    failed = 0
    for r in results:
        if r["kind"] == "survey":
            print(f"{'same  ' if r['same'] else 'DIFFER'} {r['case']}: probes {r['probes']}, common "
                  f"{r['common']}, differ {len(r['differ'])}, spin locks differ "
                  f"{len(r['spin_differs'])}, expected (row index shape) {len(r['bad_index'])}")
        elif r["kind"] == "walk":
            print(f"{'same  ' if r['same'] else 'DIFFER'} {r['case']}: instances {r['instances']}, "
                  f"only reference {len(r['only_reference'])}, only decoy {len(r['only_decoy'])}, "
                  f"types {len(r['type_differs'])}, values {r['value_differs']} "
                  f"(static: {len(r['host_state'])} of the machine's state, "
                  f"{len(r['value_differs_stable'])} other; {len(r['far_apart'])} changing numbers "
                  f"far apart)")
        else:
            print(f"{'same  ' if r['same'] else 'DIFFER'} {r['case']} (exit {r['status'][0]}/{r['status'][1]})")
        if r["case"] in KNOWN:
            print(f"       expected to differ: {KNOWN[r['case']]}")
        failed += r["same"] == (r["case"] in KNOWN)
    for r in results:
        if r["kind"] == "survey":
            print("\n".join(r["differ"][:30] + r["spin_differs"]))
        elif not r["same"] and r["kind"] == "output":
            print(f"--- {r['case']} reference\n{r['reference'][:900]}\n--- {r['case']} decoy\n{r['decoy'][:900]}")
        elif not r["same"]:
            print(f"--- {r['case']}: only reference {r['only_reference'][:10]} only decoy "
                  f"{r['only_decoy'][:10]} types {r['type_differs'][:10]} values "
                  f"{r['value_differs_stable'][:10]} far apart {list(r['far_apart'].items())[:5]}")
    same = sum(r["same"] for r in results)
    print(f"{same} of {len(results)} cases the same; {failed} not as expected")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
