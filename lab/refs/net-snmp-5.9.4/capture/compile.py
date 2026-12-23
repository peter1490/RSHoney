#!/usr/bin/env python3
"""Turns a capture (capture/run.sh) into the replay fixtures of rsh-proto-snmp.

    compile.py CAPTURE_DIR FIXTURE_DIR

Writes persona.yaml, tree.yaml, exchanges.json and classify.json. Everything in them comes
from the capture or from the reference's configuration files in this directory's parent;
what the capture does not show is marked in the persona's comments and in PROVENANCE.md.

Two strings of the machine that ran the containers (kernel release, kernel command line)
are replaced, byte for byte at the same length, wherever they occur, inside encrypted
SNMPv3 messages too (which are then re-encrypted with the same salt and re-signed).
"""

import hmac
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import snmp as s  # noqa: E402

LAB_RELEASE = b"6.12.0-lab-amd64"
LAB_CMDLINE = (b"BOOT_IMAGE=/boot/vmlinuz-6.12.0-lab-amd64 root=UUID=5b0c1a2e-9d4f-4c7a-8e31-2f6a7b9c0d1e "
               b"ro quiet net.ifnames=0 console=tty0 audit=1 ")

# Groups replayed, in capture order (the set and row groups change state).
REPLAY_GROUPS = ["time_first", "walk", "basic", "missing", "end", "toobig", "community", "set",
                 "rows", "v3", "tools", "tcp", "malformed", "walk_public", "walk_v1_ifx"]

SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
HR_UPTIME = "1.3.6.1.2.1.25.1.1.0"
HR_DATE = "1.3.6.1.2.1.25.1.2.0"
CMDLINE_OID = "1.3.6.1.2.1.25.1.4.0"
VERSION_CDATE = "1.3.6.1.4.1.2021.100.4.0"
ENGINE = {"1.3.6.1.6.3.10.2.1.1.0": "engine_id", "1.3.6.1.6.3.10.2.1.2.0": "engine_boots",
          "1.3.6.1.6.3.10.2.1.3.0": "engine_time"}
STATS = {
    "1.3.6.1.2.1.11.1.0": "snmp_in_pkts", "1.3.6.1.2.1.11.2.0": "snmp_out_pkts",
    "1.3.6.1.2.1.11.3.0": "snmp_in_bad_versions",
    "1.3.6.1.2.1.11.4.0": "snmp_in_bad_community_names",
    "1.3.6.1.2.1.11.5.0": "snmp_in_bad_community_uses",
    "1.3.6.1.2.1.11.6.0": "snmp_in_asn_parse_errs",
    "1.3.6.1.2.1.11.13.0": "snmp_in_total_req_vars",
    "1.3.6.1.2.1.11.14.0": "snmp_in_total_set_vars",
    "1.3.6.1.2.1.11.15.0": "snmp_in_get_requests", "1.3.6.1.2.1.11.16.0": "snmp_in_get_nexts",
    "1.3.6.1.2.1.11.17.0": "snmp_in_set_requests",
    "1.3.6.1.2.1.11.18.0": "snmp_in_get_responses", "1.3.6.1.2.1.11.19.0": "snmp_in_traps",
    "1.3.6.1.2.1.11.20.0": "snmp_out_too_bigs",
    "1.3.6.1.2.1.11.21.0": "snmp_out_no_such_names",
    "1.3.6.1.2.1.11.22.0": "snmp_out_bad_values", "1.3.6.1.2.1.11.24.0": "snmp_out_gen_errs",
    "1.3.6.1.2.1.11.28.0": "snmp_out_get_responses", "1.3.6.1.2.1.11.29.0": "snmp_out_traps",
    "1.3.6.1.2.1.11.31.0": "snmp_silent_drops", "1.3.6.1.2.1.11.32.0": "snmp_proxy_drops",
    "1.3.6.1.6.3.11.2.1.1.0": "snmp_unknown_security_models",
    "1.3.6.1.6.3.11.2.1.2.0": "snmp_invalid_msgs",
    "1.3.6.1.6.3.11.2.1.3.0": "snmp_unknown_pdu_handlers",
    "1.3.6.1.6.3.12.1.4.0": "snmp_unavailable_contexts",
    "1.3.6.1.6.3.12.1.5.0": "snmp_unknown_contexts",
    "1.3.6.1.6.3.15.1.1.1.0": "usm_stats_unsupported_sec_levels",
    "1.3.6.1.6.3.15.1.1.2.0": "usm_stats_not_in_time_windows",
    "1.3.6.1.6.3.15.1.1.3.0": "usm_stats_unknown_user_names",
    "1.3.6.1.6.3.15.1.1.4.0": "usm_stats_unknown_engine_ids",
    "1.3.6.1.6.3.15.1.1.5.0": "usm_stats_wrong_digests",
    "1.3.6.1.6.3.15.1.1.6.0": "usm_stats_decryption_errors",
}
# Registration points that answer noSuchInstance themselves but not below (from the
# discovery probes: names answering noSuchInstance with noSuchObject names under them are
# computed, not listed here).
TYPES = {0x02: "integer", 0x04: "octet-string", 0x05: "null", 0x06: "oid", 0x40: "ip-address",
         0x41: "counter32", 0x42: "gauge32", 0x43: "timeticks", 0x44: "opaque",
         0x46: "counter64"}

HOST_STRINGS = []  # (captured, replacement), filled from the walk


def key(n):
    return tuple(int(x) for x in n.split("."))


def element(h):
    e = bytes.fromhex(h)
    tag, start, end = s.read(e, 0)
    return tag, e[start:end]


def host_strings(walk):
    """The machine's kernel release and command line, as the reference reported them."""
    values = dict(walk)
    descr = element(values["1.3.6.1.2.1.1.1.0"])[1].split()
    release = descr[2]
    if len(release) > len(LAB_RELEASE):
        raise SystemExit("kernel release longer than its replacement")
    HOST_STRINGS.append((release, LAB_RELEASE[:len(release)].ljust(len(release), b"0")))
    cmdline = element(values[CMDLINE_OID])[1]
    repl = (LAB_CMDLINE * 4)[:len(cmdline) - 1] + cmdline[-1:]
    HOST_STRINGS.append((cmdline, repl))
    # A truncated copy (a shorter column or a cut response) keeps the same prefix.
    HOST_STRINGS.append((cmdline[:48], repl[:48]))


def scrub_plain(b):
    for old, new in HOST_STRINGS:
        b = b.replace(old, new)
    return b


def user_of(name):
    return s.USERS.get(name.decode("latin-1"))


def scrub(message):
    """A datagram (or a stream segment) without the host's strings."""
    try:
        d = s.decode(message)
    except Exception:
        return scrub_plain(message)
    if d.get("version") != 3:
        return scrub_plain(message)
    user = user_of(d["user"])
    out = message
    changed = False
    if "encrypted" in d and user is not None and user.priv:
        _, pk = user.keys(d["engine_id"])
        try:
            plain = s.aes_cfb(pk, d["boots"], d["time"], d["priv"], d["encrypted"], False)
        except Exception:
            plain = b""
        new = scrub_plain(plain)
        if new != plain:
            cipher = s.aes_cfb(pk, d["boots"], d["time"], d["priv"], new, True)
            out = message.replace(d["encrypted"], cipher)
            changed = True
    else:
        out = scrub_plain(message)
        changed = out != message
    if changed and d["flags"] & 1 and user is not None and user.auth and d["auth"]:
        ak, _ = user.keys(d["engine_id"])
        start, end = d["auth_range"]
        zeroed = out[:start] + bytes(end - start) + out[end:]
        mac = hmac.new(ak, zeroed, s.HASH[user.auth]).digest()[:s.MAC_LEN[user.auth]]
        out = out[:start] + mac + out[end:]
    return out


def compact(b):
    """Hex, or for long messages [prefix, [varbind, count]..., suffix]."""
    if len(b) <= 2000:
        return b.hex()
    try:
        _, start, end = s.read(b, 0)
        parts = s.children(b, start, end)
        _, ps, pe, _ = parts[-1]
        vbl = s.children(b, ps, pe)[-1]
        vbs = s.children(b, vbl[1], vbl[2])
        first = vbs[0][3]
        segments = [b[:first].hex()]
        run, count, loose = None, 0, b""
        for _, _, e, off in vbs:
            item = b[off:e]
            if item == run:
                count += 1
                continue
            if run is not None:
                segments.append([run.hex(), count])
            run, count = item, 1
        segments.append([run.hex(), count])
        if b[vbs[-1][2]:]:
            segments.append(b[vbs[-1][2]:].hex())
    except Exception:
        return b.hex()
    # Neighbouring single items read better as one string.
    merged = []
    for seg in segments:
        if isinstance(seg, list) and seg[1] == 1:
            seg = seg[0]
        if isinstance(seg, str) and merged and isinstance(merged[-1], str):
            merged[-1] += seg
        else:
            merged.append(seg)
    return merged[0] if len(merged) == 1 else merged


def start_estimate(entries):
    """Unix time the agent started: every engine time it sent bounds it."""
    low, high = -1e18, 1e18
    for e in entries:
        if e.get("transport") != "udp" or not e.get("resp"):
            continue
        d = s.decode(bytes.fromhex(e["resp"][0]))
        if d.get("version") != 3:
            continue
        low = max(low, e["t"] - d["time"] - 1)
        high = min(high, e["t"] + e.get("rtt_us", 0) / 1e6 - d["time"])
    if not low < high:
        raise SystemExit("engine times are inconsistent")
    return round((low + high) / 2, 3)


def paired(entries):
    """The real tools' traffic is one entry per datagram (a relay logged it): pair each
    request with the answers that followed it."""
    out = []
    for e in entries:
        if "dir" not in e:
            out.append(e)
        elif e["dir"] == "c2s":
            out.append(dict(e, req=e["data"], resp=[]))
        else:
            for prev in reversed(out):
                if "dir" in prev and prev["name"] == e["name"]:
                    prev["resp"].append(e["data"])
                    break
    return out


def exchanges(entries, start):
    out = []
    entries = paired(entries)
    for group in REPLAY_GROUPS:
        for i, e in enumerate(entries):
            if e["group"] != group:
                continue
            x = {"order": i, "group": group, "name": e["name"], "t": round(e["t"] - start, 3)}
            if e["transport"] == "tcp":
                events = []
                for ev in e["events"]:
                    kind = [k for k in ev if k != "at"][0]
                    value = ev[kind]
                    if kind in ("send", "recv"):
                        value = compact(scrub(bytes.fromhex(value)))
                    events.append({kind: value})
                x["tcp"] = events
            else:
                x["req"] = compact(scrub(bytes.fromhex(e["req"])))
                x["resp"] = [compact(scrub(bytes.fromhex(r))) for r in e["resp"]]
            out.append(x)
    # The order of the file is the order of the capture.
    out.sort(key=lambda x: x.pop("order"))
    return out


def classification(entries):
    """name -> O (noSuchObject), I (noSuchInstance) or V (a value), from the discovery probes."""
    names = {}
    for e in entries:
        if e["group"] != "discover" or not e.get("resp"):
            continue
        d = s.decode(bytes.fromhex(e["resp"][0]))
        for name, tag, _ in d["pdu"]["varbinds"]:
            names[name] = {0x80: "O", 0x81: "I"}.get(tag, "V")
    return names


def pack_classification(names):
    by_parent = {}
    for name, code in names.items():
        parent, _, child = name.rpartition(".")
        by_parent.setdefault(parent, {})[int(child)] = code
    packed = {}
    for parent in sorted(by_parent, key=key):
        children = by_parent[parent]
        if max(children) < 64:
            packed[parent] = "".join(children.get(i, "-") for i in range(max(children) + 1))
        else:
            for child, code in sorted(children.items()):
                packed.setdefault("=" + code, []).append(f"{parent}.{child}")
    return packed


def registered(names, walked):
    """Registration points: the shortest prefixes under which no name is noSuchObject."""
    nso = set()
    for n, c in names.items():
        if c == "O":
            k = key(n)
            for i in range(1, len(k) + 1):
                nso.add(k[:i])
    objects, exact = set(), set()
    for n, c in names.items():
        if c != "I":
            continue
        k = key(n)
        for i in range(2, len(k) + 1):
            if k[:i] not in nso:
                objects.add(k[:i])
                break
        else:
            exact.add(k)
    for n in walked:
        k = key(n)
        for i in range(2, len(k) + 1):
            if k[:i] not in nso:
                objects.add(k[:i])
                break
    minimal = []
    for o in sorted(objects):
        if not (minimal and o[:len(minimal[-1])] == minimal[-1]):
            minimal.append(o)
    text = lambda arcs: ".".join(map(str, arcs))
    return [text(o) for o in minimal], [text(o) for o in sorted(exact)]


def walk_times(entries, group):
    """Time of the request that returned each name in a walk group."""
    times = {}
    for e in entries:
        if e["group"] != group or not e.get("resp"):
            continue
        d = s.decode(bytes.fromhex(e["resp"][0]))
        for name, _, _ in d["pdu"]["varbinds"]:
            times.setdefault(name, e["t"])
    return times


def tree(walks, entries, names, start):
    early = walks["monitor"]
    late = dict(walks["monitor_late"])
    t_early = walk_times(entries, "walk")
    t_late = walk_times(entries, "walk_late")
    series, instances = {}, []
    host_up = None
    for name, h in early:
        tag, content = element(h)
        inst = {"oid": name, "type": TYPES[tag]}
        rule = None
        if name == SYS_UPTIME:
            rule = {"rule": "uptime", "clock": "agent"}
        elif name == HR_UPTIME:
            rule = {"rule": "uptime", "clock": "host"}
            host_up = round(int.from_bytes(content, "big") / 100 - (t_early[name] - start))
        elif name == HR_DATE:
            rule = {"rule": "date_and_time", "utc_offset_minutes": 0, "with_zone": True}
        elif name == VERSION_CDATE:
            rule = {"rule": "ctime", "utc_offset_minutes": 0}
        elif name in ENGINE:
            rule = {"rule": ENGINE[name]}
        elif name in STATS:
            rule = {"rule": "stat", "counter": STATS[name]}
        elif tag in (0x41, 0x46) and name in late and late[name] != h:
            before = int.from_bytes(content, "big")
            after = int.from_bytes(element(late[name])[1], "big")
            wrap = 1 << (32 if tag == 0x41 else 64)
            dt = max(t_late.get(name, t_early[name]) - t_early[name], 1.0)
            sid = f"c{len(series) + 1}"
            series[sid] = {"initial": before, "rate_per_sec": round((after - before) % wrap / dt, 3)}
            rule = {"rule": "series", "series": sid}
        if rule:
            inst["dynamic"] = rule
        else:
            e = bytes.fromhex(h)
            inst["raw"] = scrub_plain(e).hex()
        instances.append(inst)
    objects, exact = registered(names, [n for n, _ in early])
    return instances, objects, exact, series, host_up


def flow(value):
    """A YAML flow value (JSON is one)."""
    return json.dumps(value, separators=(", ", ": "))


def persona(engine_id, series, host_up, delays):
    lines = []
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "persona.template.yaml")) as f:
        template = f.read()
    for sid, desc in series.items():
        lines.append(f"  {sid}: {{ initial: {desc['initial']}, clock: null, "
                     f"rate_per_sec: {float(desc['rate_per_sec'])}, jitter: 0.1 }}")
    return (template
            .replace("@ENGINE_ID@", engine_id)
            .replace("@HOST_UP@", str(host_up))
            .replace("@SERIES@", "\n".join(lines))
            .replace("@DELAYS@", ", ".join(map(str, delays))))


def main():
    capture_dir, out_dir = sys.argv[1], sys.argv[2]

    def load(name):
        with open(os.path.join(capture_dir, name)) as f:
            return json.load(f)

    a, b = load("transcripts_a.json"), load("transcripts_b.json")
    walks = load("walks_a.json")
    host_strings(walks["monitor"])
    start_a, start_b = start_estimate(a), start_estimate(b)
    names = classification(a)
    instances, objects, exact, series, host_up = tree(walks, a, names, start_a)

    engine_id = next(s.decode(bytes.fromhex(e["resp"][0]))["engine_id"].hex()
                     for e in a if e["group"] == "v3")
    # Response times of single gets, as measured from the client on the lab network.
    rtts = sorted(e["rtt_us"] for e in a if e["group"] in ("basic", "time_first") and e.get("rtt_us"))
    delays = [rtts[i * (len(rtts) - 1) // 10] for i in range(10)]

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "persona.yaml"), "w") as f:
        f.write(persona(engine_id, series, host_up, delays))
    with open(os.path.join(out_dir, "tree.yaml"), "w") as f:
        f.write("# Generated by lab/refs/net-snmp-5.9.4/capture/compile.py; see PROVENANCE.md.\n")
        f.write("format: rsh-snmp-tree/1\n")
        f.write('source: "captured from net-snmp snmpd 5.9.4+dfsg-2+deb13u1 (lab/refs/net-snmp-5.9.4)"\n')
        # usmUserTable is indexed by the engine id: the agent presents it under its own.
        f.write(f'engine_id: "{engine_id}"\n')
        f.write("objects:\n" + "".join(f"  - {o}\n" for o in objects))
        f.write("exact_objects:\n" + "".join(f"  - {o}\n" for o in exact))
        f.write("instances:\n" + "".join(f"  - {flow(i)}\n" for i in instances))
    replayed = exchanges(a, start_a)
    restarted = [x for x in exchanges(b, start_b) if x["group"] == "time_first" or x["group"] == "v3"]
    restarted += [{"group": "time_restarted", "name": e["name"], "t": round(e["t"] - start_b, 3),
                   "req": compact(scrub(bytes.fromhex(e["req"]))),
                   "resp": [compact(scrub(bytes.fromhex(r))) for r in e["resp"]]}
                  for e in b if e["group"] == "time_restarted"]
    restarted.sort(key=lambda x: x["t"])
    # The request that makes this snmpd loop for ever, and the one it no longer answered.
    hang = [{"group": "hang", "name": e["name"], "t": round(e["t"] - start_b, 3),
             "req": compact(scrub(bytes.fromhex(e["req"]))),
             "resp": [compact(scrub(bytes.fromhex(r))) for r in e["resp"]]}
            for e in b if e["group"] == "hang"]
    with open(os.path.join(out_dir, "exchanges.json"), "w") as f:
        f.write('{\n"start": %s,\n"restart": %s,\n"first": [\n' % (start_a, start_b))
        f.write(",\n".join(json.dumps(x, separators=(",", ":")) for x in replayed))
        f.write('\n],\n"restarted": [\n')
        f.write(",\n".join(json.dumps(x, separators=(",", ":")) for x in restarted))
        f.write('\n],\n"hang": [\n')
        f.write(",\n".join(json.dumps(x, separators=(",", ":")) for x in hang))
        f.write("\n]\n}\n")
    with open(os.path.join(out_dir, "classify.json"), "w") as f:
        json.dump(pack_classification(names), f, indent=0, separators=(",", ":"))
        f.write("\n")

    leaked = []
    for name in ("persona.yaml", "tree.yaml", "exchanges.json", "classify.json"):
        with open(os.path.join(out_dir, name), "rb") as f:
            text = f.read()
        for old, _ in HOST_STRINGS:
            if old in text or old.hex().encode() in text:
                leaked.append(name)
    if leaked:
        raise SystemExit(f"host strings left in {sorted(set(leaked))}")
    print(f"instances {len(instances)}, objects {len(objects)} + {len(exact)} exact, "
          f"series {len(series)}, probed names {len(names)}, exchanges {len(replayed)} "
          f"+ {len(restarted)} after restart, start {start_a}/{start_b}")


if __name__ == "__main__":
    main()
