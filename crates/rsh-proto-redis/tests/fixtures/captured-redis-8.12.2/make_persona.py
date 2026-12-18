#!/usr/bin/env python3
"""Builds persona.yaml, seed.yaml and responses.yaml of the Redis 8.12.2 reference from the raw
lab recordings (kept under lab/out/, not checked in). Run from the repository root:

    python3 crates/rsh-proto-redis/tests/fixtures/captured-redis-8.12.2/make_persona.py \
        lab/out/rsh-proto-redis

Inputs in that directory (see PROVENANCE.md for how each was produced):
  s1.json   session group of probes.yaml, reference session S1
  s2.json   mutating group, fresh session S2
  s3.json   CONFIG SET classification and extra error texts, fresh session S3
  s4.json   flag letters, key-size units, table growth, OOM and NOAUTH texts, fresh session S4
  s5.json   READONLY, REPLCONF, MEMORY USAGE, ACL LOG/DRYRUN, COMMAND GETKEYS, fresh session S5
  captures/<S1 corpus capture>   `rsh-lab capture` of lab/corpus/redis in session S1

Every value written here is read from those recordings; the few structural choices the
recordings cannot show (limits, timeouts, the reply to commands the engine does not
implement) are listed in PROVENANCE.md.
"""
import base64
import hashlib
import json
import os
import re
import statistics
import sys
import zlib

SRC = sys.argv[1] if len(sys.argv) > 1 else "lab/out/rsh-proto-redis"
OUT = os.path.dirname(os.path.abspath(__file__))
CORPUS = "redis-8.12.2-A-immediate-20261216T062341Z-ff20"
REFERENCE = "redis-8.12.2"


def load(name, required=True):
    p = os.path.join(SRC, name)
    if not os.path.exists(p):
        if required:
            sys.exit(f"missing {p}")
        return {}
    with open(p) as f:
        return json.load(f)


S1, S2, S3, S4 = load("s1.json"), load("s2.json"), load("s3.json"), load("s4.json", False)
S5 = load("s5.json", False)


def unesc(s):
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out += c.encode()
            i += 1
            continue
        n = s[i + 1]
        if n == "x":
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
            continue
        out += {"r": b"\r", "n": b"\n", "t": b"\t", "\\": b"\\"}[n]
        i += 2
    return bytes(out)


def esc(b):
    out = []
    for c in b:
        if c == 0x5C:
            out.append("\\\\")
        elif c == 13:
            out.append("\\r")
        elif c == 10:
            out.append("\\n")
        elif c == 9:
            out.append("\\t")
        elif 0x20 <= c <= 0x7E:
            out.append(chr(c))
        else:
            out.append("\\x%02x" % c)
    return "".join(out)


def step(rec, pid, i=0):
    return unesc(rec[pid]["steps"][i])


# ---- corpus capture (session S1) ------------------------------------------------------------

CAP = os.path.join(SRC, "captures", CORPUS)


def blob(h):
    for p in (f"{CAP}/blobs/{h[:2]}/{h}", f"{CAP}/blobs/{h}"):
        if os.path.exists(p):
            with open(p, "rb") as f:
                return f.read()
    return b""


def corpus_records(probe):
    """(run record, received bytes) of every repetition of a corpus probe."""
    out = []
    with open(f"{CAP}/runs.jsonl") as f:
        for line in f:
            r = json.loads(line)
            if r["probe"] == probe:
                out.append((r, blob(r["rx"]["sha256"])))
    return out


def cli_block(command):
    """Output lines of one command of the real-client transcript (clients/ref.txt)."""
    with open(os.path.join(SRC, "clients", "ref.txt"), encoding="utf-8") as f:
        lines = f.read().split("\n")
    i = lines.index(f"### {command}")
    out = []
    for ln in lines[i + 1:]:
        if ln.startswith("### "):
            break
        out.append(ln)
    return out


def corpus_runs(probe):
    out = []
    with open(f"{CAP}/runs.jsonl") as f:
        for line in f:
            r = json.loads(line)
            if r["probe"] == probe:
                out.append(blob(r["rx"]["sha256"]))
    return out


# ---- RESP -----------------------------------------------------------------------------------


def parse(b, i=0):
    t = b[i:i + 1]
    j = b.index(b"\r\n", i)
    line = b[i + 1:j]
    i = j + 2
    if t == b"+":
        return ("simple", line), i
    if t == b"-":
        return ("error", line), i
    if t == b":":
        return ("int", int(line)), i
    if t == b"$":
        n = int(line)
        if n < 0:
            return ("nil",), i
        return ("bulk", b[i:i + n]), i + n + 2
    if t == b"=":
        n = int(line)
        return ("verbatim", b[i + 4:i + n]), i + n + 2
    if t in (b"*", b"~"):
        n = int(line)
        if n < 0:
            return ("nil_array",), i
        items = []
        for _ in range(n):
            x, i = parse(b, i)
            items.append(x)
        return ("set" if t == b"~" else "array", items), i
    if t == b"%":
        kv = []
        for _ in range(int(line)):
            k, i = parse(b, i)
            v, i = parse(b, i)
            kv.append((k, v))
        return ("map", kv), i
    if t == b"_":
        return ("nil",), i
    raise ValueError(f"unexpected RESP type {t!r}")


def parse_all(b):
    out, i = [], 0
    while i < len(b):
        x, i = parse(b, i)
        out.append(x)
    return out


def text(bs):
    """Template text for raw bytes: braces escaped, bytes >= 0x80 as U+E080..U+E0FF."""
    out = []
    for c in bs:
        if c >= 0x80:
            out.append(chr(0xE000 + c))
        elif c == 0x7B:
            out.append("{{")
        elif c == 0x7D:
            out.append("}}")
        else:
            out.append(chr(c))
    return "".join(out)


def spec(node, subst=None):
    """ReplySpec (as JSON) for a parsed reply; `subst(node)` may return a replacement."""
    if subst:
        r = subst(node)
        if r is not None:
            return r
    k = node[0]
    if k in ("simple", "error", "bulk", "verbatim"):
        return {k: text(node[1])}
    if k == "int":
        return {"int": node[1]}
    if k in ("nil", "nil_array"):
        return k
    if k in ("array", "set"):
        return {k: [spec(x, subst) for x in node[1]]}
    if k == "map":
        return {"map": [[spec(a, subst), spec(b, subst)] for a, b in node[1]]}
    raise ValueError(k)


def reply_of(rec, pid, i=0):
    return spec(parse(step(rec, pid, i))[0])


def err_text(rec, pid, i=0):
    node = parse(step(rec, pid, i))[0]
    assert node[0] == "error", (pid, node)
    return node[1].decode()


# ---- YAML output (JSON flow values are valid YAML) --------------------------------------------


def j(v):
    return json.dumps(v, ensure_ascii=True)


class Y:
    def __init__(self, header):
        self.lines = list(header)

    def add(self, line=""):
        self.lines.append(line)

    def text(self):
        return "\n".join(self.lines) + "\n"


# ---- probes ---------------------------------------------------------------------------------


def probes():
    """(id, group, [cmd args]) from probes.yaml, read with a minimal parser of its flow lines."""
    out = {}
    cur = None
    with open(os.path.join(OUT, "probes.yaml")) as f:
        for line in f:
            m = re.match(r"\s*- \{ id: ([\w-]+), group: (\w+)", line) or re.match(
                r"\s*- id: ([\w-]+)", line)
            if m:
                cur = m.group(1)
                out[cur] = {"group": m.group(2) if m.lastindex > 1 else None, "cmds": []}
            gm = re.match(r"\s*group: (\w+)", line)
            if gm and cur and out[cur]["group"] is None:
                out[cur]["group"] = gm.group(1)
            for c in re.findall(r"cmd: \[([^\]]*)\]", line):
                if cur:
                    out[cur]["cmds"].append(c)
    return out


def flow_args(s):
    """Arguments of a `cmd: [...]` flow list (plain, single- or double-quoted items)."""
    args, i = [], 0
    while i < len(s):
        if s[i] in " ,":
            i += 1
            continue
        if s[i] == "'":
            j2 = i + 1
            buf = ""
            while True:
                if s[j2] == "'" and j2 + 1 < len(s) and s[j2 + 1] == "'":
                    buf += "'"
                    j2 += 2
                    continue
                if s[j2] == "'":
                    break
                buf += s[j2]
                j2 += 1
            args.append(buf)
            i = j2 + 1
        elif s[i] == '"':
            j2 = s.index('"', i + 1)
            args.append(json.loads(s[i:j2 + 1]))
            i = j2 + 1
        else:
            j2 = s.find(",", i)
            j2 = len(s) if j2 < 0 else j2
            args.append(s[i:j2].strip())
            i = j2
    return args


PROBES = probes()


def probe_args(pid, i=0):
    return flow_args(PROBES[pid]["cmds"][i])


# ---- command table --------------------------------------------------------------------------


def pack(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return base64.b64encode(c.compress(b) + c.flush()).decode()


command3 = step(S1, "src-command-3", 1)
docs3 = step(S1, "src-docs-3", 1)
table = parse(command3)[0][1]
list_order = []
for e in table:
    list_order.append(e[1][0][1].decode())
    for sub in e[1][9][1] if len(e[1]) > 9 else []:
        list_order.append(sub[1][0][1].decode())
assert parse(step(S1, "command-count"))[0] == ("int", len(table))

# ---- HELLO ----------------------------------------------------------------------------------

hello3 = parse(step(S1, "hello-3"))[0]
hello = []
for k, v in hello3[1]:
    key = k[1].decode()
    if key == "version":
        val = {"bulk": "{version}"}
    elif key == "proto":
        val = {"int": "{proto}"}
    elif key == "id":
        val = {"int": "{client_id}"}
    else:
        val = spec(v)
    hello.append([key, val])
server_version = dict((k[1].decode(), v) for k, v in hello3[1])["version"][1].decode()

# ---- INFO -----------------------------------------------------------------------------------


def info_sections(b):
    node = parse(b)[0]
    body = node[1].decode("latin-1")
    secs = []
    for part in body.split("\r\n\r\n"):
        lines = [x for x in part.split("\r\n") if x]
        if not lines:
            continue
        assert lines[0].startswith("# "), lines[0]
        secs.append((lines[0][2:], [tuple(x.split(":", 1)) for x in lines[1:]]))
    return secs


ref_runs = [info_sections(b) for b in corpus_runs("info-everything")]
assert len(ref_runs) == 5
rep0 = ref_runs[0]
s1_info = dict((n, dict(kv)) for n, kv in info_sections(step(S1, "src-info-everything")))
vals = {}
for run in ref_runs:
    for name, kv in run:
        occ = {}
        for k, v in kv:
            n = occ[k] = occ.get(k, -1) + 1
            vals.setdefault((name, k, n), []).append(v)

PLACEHOLDER = {
    "redis_version": "{version}",
    "run_id": "{run_id}",
    "tcp_port": "{port}",
    "server_time_usec": "{unix_time_us}",
    "uptime_in_seconds": "{uptime_in_seconds}",
    "uptime_in_days": "{uptime_in_days}",
    "lru_clock": "{lru_clock}",
    "connected_clients": "{connected_clients}",
    "total_connections_received": "{total_connections_received}",
    "total_commands_processed": "{total_commands_processed}",
    "keyspace_hits": "{keyspace_hits}",
    "keyspace_misses": "{keyspace_misses}",
    "total_error_replies": "{total_error_replies}",
    # Server-wide state the engine keeps (moved by SAVE, BGSAVE, BGREWRITEAOF, PSYNC and
    # writes; the corpus `psync` probe shows each of them move, see the replication section).
    "rdb_last_save_time": "{rdb_last_save_time}",
    "rdb_saves": "{rdb_saves}",
    "rdb_changes_since_last_save": "{rdb_changes_since_last_save}",
    "rdb_bgsave_in_progress": "{rdb_bgsave_in_progress}",
    "aof_rewrite_scheduled": "{aof_rewrite_scheduled}",
    "total_forks": "{total_forks}",
    "sync_full": "{sync_full}",
    "master_replid": "{master_replid}",
    "master_repl_offset": "{master_repl_offset}",
    # Equal to errorstat_WRONGPASS (checked below): baseline plus the decoy's own refusals.
    "acl_access_denied_auth": "{auth_failures}",
}
HISTORY = ("cmdstat_", "errorstat_", "latency_percentiles_usec_")
# Counters that moved between corpus repetitions only because the corpus `psync` probe made the
# reference fork, save and stream to a replica once per repetition (repetition 0 ran before the
# first PSYNC; its values equal those of the S1 recording, checked below). The engine performs
# none of that, so the repetition-0 value stands and does not move.
EVENT_DRIVEN = {"rdb_saves", "rdb_last_cow_size", "total_net_repl_output_bytes", "sync_full",
                "latest_fork_usec", "total_forks", "master_repl_offset", "repl_backlog_histlen",
                "repl_backlog_active", "rdb_changes_since_last_save", "rdb_last_bgsave_time_sec",
                "mem_replication_backlog", "master_replid", "rdb_last_save_time"}
# Rises with time at a fraction of a unit per second (8 to 23 ms over 770 s), which a dynamic
# value cannot express: kept at the repetition-0 value (a known gap).
SLOW_CLOCK = {"expire_cycle_cpu_milliseconds"}
# Rises with connections (one reply buffer shrinks per idle client), not commands.
PER_CONNECTION = {"reply_buffer_shrinks"}

server = dict(rep0[0][1])
start = int(server["server_time_usec"]) // 1_000_000 - int(server["uptime_in_seconds"])
assert str(start) == dict(rep0[3][1])["rdb_last_save_time"], "start time"
cmds = [int(v) for v in vals[("Stats", "total_commands_processed", 0)]]
conns = [int(v) for v in vals[("Stats", "total_connections_received", 0)]]
secs = [int(v) // 1_000_000 for v in vals[("Server", "server_time_usec", 0)]]
dynamic = []
dyn_names = {}


def number(v):
    m = re.fullmatch(r"(-?)(\d+)(?:\.(\d+))?", v)
    if not m:
        return None
    dec = m.group(3) or ""
    return int(m.group(1) + m.group(2) + dec), len(dec)


def human(v):
    return re.fullmatch(r"\d+(\.\d+)?[BKMGTP]", v) is not None


def model(key, values):
    """Dynamic value for a varying INFO number (or None)."""
    nums = [number(v) for v in values]
    if any(n is None for n in nums) or len({n[1] for n in nums}) != 1:
        return None
    scale = nums[0][1]
    xs = [n[0] for n in nums]
    d = {"name": key, "base": xs[0]}
    if scale:
        d["scale"] = scale
    rising = all(b >= a for a, b in zip(xs, xs[1:])) and xs[-1] > xs[0]
    if rising and key.startswith("used_cpu"):
        d["per_second"] = max(1, (xs[-1] - xs[0]) // max(1, secs[-1] - secs[0]))
    elif rising and key in PER_CONNECTION:
        d["per_connection"] = max(1, round((xs[-1] - xs[0]) / max(1, conns[-1] - conns[0])))
    elif rising:
        d["per_command"] = max(1, (xs[-1] - xs[0]) // max(1, cmds[-1] - cmds[0]))
    else:
        d["base"] = min(xs)
        d["jitter"] = max(xs) - min(xs)
    return d


def line_template(sec, key, v, n=0):
    if key in PLACEHOLDER:
        return f"{key}:{PLACEHOLDER[key]}"
    seen = vals.get((sec, key, n), [v])
    if key == "used_memory_peak_time":
        d = {"name": key, "base": int(v) - start, "from_start": True}
        dynamic.append(d)
        return f"{key}:{{dyn.{key}}}"
    if key in EVENT_DRIVEN or key in SLOW_CLOCK:
        if key in EVENT_DRIVEN and key in s1_info.get(sec, {}) and key != "rdb_last_save_time":
            assert s1_info[sec][key] == v, (key, s1_info[sec][key], v)
        if key in PLACEHOLDER:
            return f"{key}:{PLACEHOLDER[key]}"
        return f"{key}:{text(v.encode('latin-1'))}"
    if len(set(seen)) <= 2:
        return f"{key}:{text(v.encode('latin-1'))}"
    if key.endswith("_human") and all(human(x) for x in seen):
        raw = dyn_names.get(key[: -len("_human")])
        if raw is not None:
            d = dict(raw, name=key, human=True)
            dynamic.append(d)
            return f"{key}:{{dyn.{key}}}"
    if all(x.endswith("%") for x in seen):
        d = model(key, [x[:-1] for x in seen])
        if d:
            dynamic.append(d)
            return f"{key}:{{dyn.{key}}}%"
    if key == "io_thread_0":
        parts = [dict(x.split("=") for x in s.split(",")) for s in seen]
        out = []
        for f in parts[0]:
            fv = [p[f] for p in parts]
            if len(set(fv)) == 1:
                out.append(f"{f}={fv[0]}")
            else:
                d = model(f"io_thread_0_{f}", fv)
                dynamic.append(d)
                out.append(f"{f}={{dyn.io_thread_0_{f}}}")
        return f"{key}:" + ",".join(out)
    d = model(key, seen)
    if d is None:
        raise SystemExit(f"no model for INFO {sec}/{key}: {seen}")
    dynamic.append(d)
    dyn_names[key] = d
    return f"{key}:{{dyn.{key}}}"


modules = [m.split(",")[0].split("=")[1] for _, m in dict(rep0)["Modules"]]
default_sections = [n for n, _ in info_sections(step(S1, "info-default"))]
all_sections = [n for n, _ in info_sections(step(S1, "info-all"))]
keysizes_kinds = []
sections = []
for name, kv in rep0:
    sec = {"name": name}
    lines = []
    if name == "Keyspace":
        sec["keyspace"] = True
    elif name == "Keysizes":
        for k, _ in kv:
            label = k.split("_distrib_", 1)[1]
            kind = {"strings_sizes": "string", "lists_items": "list", "sets_items": "set",
                    "hashes_items": "hash"}[label]
            keysizes_kinds.append({"kind": kind, "label": label})
    elif name in ("Commandstats", "Errorstats", "Latencystats"):
        sec["stats"] = {"Commandstats": "commands", "Errorstats": "errors",
                        "Latencystats": "latency"}[name]
    else:
        occ = {}
        for k, v in kv:
            occ[k] = occ.get(k, -1) + 1
            lines.append(line_template(name, k, v, occ[k]))
    if lines:
        sec["lines"] = lines
    if name not in all_sections:
        owner = next((m for m in modules if name.startswith(m + "_")), None)
        assert owner, name
        sec["module"] = True
        sec["module_name"] = owner
    sections.append(sec)

S4RAW = S4.get("raw", {})


def s4_reply(name, i):
    return unesc(S4RAW[name][i]["reply"])


def s4_error(name, i):
    b = s4_reply(name, i)
    assert b.startswith(b"-") and b.endswith(b"\r\n"), (name, i, b)
    return b[1:-2].decode()


# Key-size units: S4 stores a 2 KiB and a 1 MiB string; their bins read "2<unit of 1024>" and
# "1<unit of 1024^2>" on the strings line.
keysizes_units = []
if "keysizes" in S4RAW:
    ks_line = next(l for l in s4_reply("keysizes", 2).decode().split("\r\n")
                   if l.startswith("db0_distrib_strings_sizes:"))
    k1 = re.search(r"[:,]2([A-Za-z]+)=", ks_line)
    k2 = re.search(r"[:,]1([A-Za-z]+)=", ks_line)
    assert k1 and k2, ks_line
    keysizes_units = [k1.group(1), k2.group(1)]
for sec in sections:
    if sec["name"] == "Keysizes":
        sec["keysizes"] = {"line": "db{db}_distrib_{arg}:{args}", "bin": "{arg}={keys}",
                           "separator": ",", "units": keysizes_units, "kinds": keysizes_kinds}

# Keys whose value moved between the S1 probe recording and the corpus capture (history):
# the regression probes must normalise them.
moved = sorted({k for (sec, k, _), v in vals.items()
                if not k.startswith(HISTORY) and s1_info.get(sec, {}).get(k) not in (None, v[0])})

# ---- statistics history (corpus rep 0) ------------------------------------------------------

hist = dict((n, kv) for n, kv in rep0)
lat = {}
for k, v in hist["Latencystats"]:
    m = re.fullmatch(r"p50=([\d.]+),p99=([\d.]+),p99\.9=([\d.]+)", v)
    lat[k[len("latency_percentiles_usec_"):]] = list(m.groups())
stat_cmds = []
order = []
for k, v in hist["Commandstats"]:
    name = k[len("cmdstat_"):]
    f = dict(x.split("=") for x in v.split(","))
    c = {"name": name, "calls": int(f["calls"]), "usec": int(f["usec"]),
         "rejected": int(f["rejected_calls"]), "failed": int(f["failed_calls"])}
    if name in lat:
        c["latency"] = lat[name]
    stat_cmds.append(c)
    order.append(list_order.index(name))
assert order == sorted(order), "commandstats follow the command-table order"
stat_errs = [[k[len("errorstat_"):], int(v.split("=")[1])] for k, v in hist["Errorstats"]]
assert dict(stat_errs).get("WRONGPASS", 0) == int(dict(rep0[5][1])["acl_access_denied_auth"])
per_call = [c["usec"] / c["calls"] for c in stat_cmds if c["calls"]]
default_usec = round(statistics.median(per_call))

# ---- client line ----------------------------------------------------------------------------

line = parse(step(S1, "client-info"))[0][1].decode()
CLIENT = {"id": "{client_id}", "addr": "{client_ip}:{client_port}",
          "laddr": "{local_ip}:{local_port}", "name": "{client_name}", "age": "{age}",
          "idle": "{idle}", "flags": "{client_flags}", "db": "{db}", "sub": "{sub}",
          "psub": "{psub}", "ssub": "{ssub}", "multi": "{multi}", "qbuf": "{qbuf}",
          "qbuf-free": "{qbuf_free}", "argv-mem": "{argv_mem}", "multi-mem": "{multi_mem}",
          "rbs": "{rbs}", "rbp": "{rbp}",
          "tot-mem": "{tot_mem}", "cmd": "{cmd}", "user": "{user}", "resp": "{proto}",
          "lib-name": "{lib_name}", "lib-ver": "{lib_ver}", "tot-net-in": "{tot_net_in}",
          "tot-net-out": "{tot_net_out}", "tot-cmds": "{tot_cmds}",
          "read-events": "{read_events}", "avg-pipeline-len-sum": "{pipeline_sum}",
          "avg-pipeline-len-cnt": "{pipeline_cnt}"}
fields = [f.split("=", 1) for f in line.rstrip("\n").split(" ")]
# The engine ends the line with "\n" itself.
client_info = " ".join(f"{k}={CLIENT.get(k, v)}" for k, v in fields)
cf = dict(fields)
qbuf, argv_mem = int(cf["qbuf"]), int(cf["argv-mem"])
rbs0 = int(cf["rbs"])
later = dict(f.split("=", 1) for f in
             parse(step(S1, "client-info-later", 4))[0][1].decode().rstrip("\n").split(" "))
rbs = int(later["rbs"])
# tot-mem = base + argv-mem + per-arg x argc + (rbs - steady rbs); CLIENT INFO has argc 2.
mem_base_plus = int(later["tot-mem"]) - argv_mem
assert int(cf["tot-mem"]) - int(later["tot-mem"]) == rbs0 - rbs
# S4 reads CLIENT INFO inside MULTI, while subscribed and after MONITOR (a monitor client cannot
# run CLIENT INFO: no letter is recorded for it).
flag_letters = [["normal", cf["flags"]]] + [[st, l] for st, l in S4.get("flag_letters", []) if l]
# Subscribed clients: S4's CLIENT INFO while subscribed to one channel, against the model of an
# unsubscribed client (base + argv-mem + 8 per argument + reply-buffer growth; argc 2).
mem_subscribed = 0
if "flags-pubsub" in S4RAW:
    sub_line = s4_reply("flags-pubsub", 2).decode("latin-1")
    sf = dict(f.split("=", 1) for f in sub_line[sub_line.index("id="):].rstrip("\r\n").split(" "))
    predicted = (mem_base_plus - 16) + int(sf["argv-mem"]) + 8 * 2 + (int(sf["rbs"]) - rbs)
    mem_subscribed = int(sf["tot-mem"]) - predicted
    assert mem_subscribed >= 0, mem_subscribed

# ---- CONFIG ---------------------------------------------------------------------------------

cfg = parse(step(S1, "src-config-all"))[0][1]
config = []
protected_t = "ERR CONFIG SET failed (possibly related to argument '{param}') - can't set protected config"
immutable_t = "ERR CONFIG SET failed (possibly related to argument '{param}') - can't set immutable config"
for i in range(0, len(cfg), 2):
    name, value = cfg[i][1].decode(), cfg[i + 1][1].decode("latin-1")
    res = unesc(S3["config_set"][name]["set"])
    entry = {"name": name, "value": value, "settable": True}
    if res == b"+OK\r\n":
        pass
    elif res.endswith(b"- can't set immutable config\r\n"):
        entry["settable"] = False
    elif res.endswith(b"- can't set protected config\r\n"):
        entry["set_error"] = {"error": protected_t}
    else:
        entry["set_error"] = spec(parse(res)[0])
    config.append(entry)
# S2 refused `CONFIG SET maxmemory abc` with the memory-value error; S4 accepted 1 and 0.
# Unit suffixes were not captured: the kind accepts digits only.
mem_err = err_text(S2, "m-config-set-memory")
assert probe_args("m-config-set-memory")[3] == "abc"
assert "'maxmemory'" in mem_err, mem_err
for c in config:
    if c["name"] == "maxmemory":
        c["kind"] = {"memory": {"error": {"error": mem_err.replace("'maxmemory'", "'{param}'")}}}
cfg_names = {c["name"] for c in config}
assert err_text(S1, "config-set-dir") == protected_t.replace("{param}", "dir")
assert err_text(S1, "config-set-immutable") == immutable_t.replace("{param}", "daemonize")

# ---- keyspace layout (SCAN walk, table of 8) --------------------------------------------------

walk = S1["src-scan-walk"]["steps"]
# SCAN <c> COUNT 1 visits buckets in reverse-binary cursor order from c and stops after the
# first non-empty one: the bucket it returned is the one before the returned cursor.
rev = [0, 4, 2, 6, 1, 5, 3, 7]
by_bucket = {}
for cur in range(8):
    node = parse(unesc(walk[cur]))[0]
    nxt = int(node[1][0][1])
    got = [x[1].decode() for x in node[1][1][1]]
    b = rev[(rev.index(nxt) - 1) % 8]
    assert by_bucket.get(b, got) == got
    by_bucket[b] = got
keys_order = [x[1].decode() for x in parse(unesc(walk[10]))[0][1]]  # KEYS *: bucket order
flat = [k for b in sorted(by_bucket) for k in by_bucket[b]]
assert flat == keys_order, (flat, keys_order)
table_size = 8
# Growth: not observed. S4 adds three keys to the six seeded ones; the SCAN cursor after the
# ninth key (4 from cursor 0) is what an 8-bucket table and one rehashing from 8 to 16 buckets
# both return, so the threshold is assumed (doubling past one key per bucket), see PROVENANCE.md.
max_load = 1
if "growth" in S4RAW:
    assert int(parse(s4_reply("growth", 3))[0][1][0][1]) == 4

# ---- seed -----------------------------------------------------------------------------------


def bulk_list(pid, i=0):
    return [x[1].decode() for x in parse(step(S1, pid, i))[0][1]]


# ---- errors ---------------------------------------------------------------------------------

unknown = err_text(S1, "unknown-command")
assert unknown == "ERR unknown command 'RSHLABCMD', with args beginning with: 'a' 'b' "
pubsub = err_text(S1, "subscribe-ping", 2)

errors = {
    "args_format": {"item": "'{arg}' ", "max_items": 128, "max_len": 128, "max_total": 128},
    "unknown_command": {"error": "ERR unknown command '{name:128}', with args beginning with: {args}"},
    "unknown_command_no_args": {"error": "ERR unknown command '{name:128}'"},
    "wrong_arity": {"error": "ERR wrong number of arguments for '{command}' command"},
    "unknown_subcommand": {"error": "ERR unknown subcommand '{subcommand:128}'. Try {name_upper} HELP."},
    "wrong_type": {"error": err_text(S1, "get-wrongtype")},
    "syntax": {"error": err_text(S1, "auth-three")},
    "not_integer": {"error": err_text(S1, "select-bad")},
    "db_out_of_range": {"error": err_text(S1, "select-range")},
    "pubsub_context": {"error": pubsub.replace("'get'", "'{command}'")},
    "nested_multi": {"error": err_text(S1, "multi-nested", 1)},
    "exec_without_multi": {"error": err_text(S1, "exec-alone")},
    "discard_without_multi": {"error": err_text(S1, "discard-alone")},
    "exec_abort": {"error": err_text(S1, "multi-abort", 2)},
    "noscript": {"error": err_text(S1, "evalsha-unknown")},
    "no_such_key": {"error": unesc(S3["extra"]["rename-missing"][0]["reply"]).decode()[1:-2]},
    "config_unknown": {"error": err_text(S1, "config-set-unknown").replace("'nope'", "'{param}'")},
    "config_immutable": {"error": immutable_t},
    "config_bad_dir": {"error": protected_t},
    "invalid_expire": {"error": unesc(S3["extra"]["set-ex-zero"][0]["reply"]).decode()[1:-2]
                       .replace("'set'", "'{command}'")},
    "invalid_cursor": {"error": err_text(S1, "scan-cursor-bad")},
    "numkeys_negative": {"error": err_text(S1, "eval-numkeys-negative")},
    "numkeys_too_large": {"error": err_text(S1, "eval-numkeys-large")},
    "client_name": {"error": err_text(S1, "client-setname-bad")},
    "unrecognized_option": {"error": err_text(S1, "client-setinfo-bad").replace("'FOO'", "'{arg}'")},
    "monitor_keyspace": {"error": err_text(S1, "monitor", 3)},
    "no_such_client": {"error": err_text(S1, "client-kill-addr")},
    "invalid_master_port": {"error": unesc(S2["m-replicaof-bad"]["steps"][0]).decode()[1:-2]},
    # S4 sets maxmemory 1 for one write. Without S4: the queue-full refusal text stands in.
    "oom": {"error": s4_error("oom", 1) if "oom" in S4RAW else err_text(S1, "multi-abort", 2)},
    "protocol": {
        "invalid_multibulk_length": {"error": err_text(S1, "multibulk-huge")},
        "invalid_bulk_length": {"error": err_text(S1, "bulk-length-huge")},
        "expected_dollar": {"error": err_text(S1, "missing-dollar").replace("'f'", "'{arg}'")},
        "unbalanced_quotes": {"error": err_text(S1, "unbalanced-quotes")},
        "inline_too_big": {"error": err_text(S1, "inline-too-big")},
        # Unused by the `redis` wire dialect (the server does not check terminators).
        "bad_terminator": {"error": err_text(S1, "bulk-length-huge")},
        "mbulk_count_too_big": {"error": err_text(S1, "mbulk-count-too-big")},
        "bulk_count_too_big": {"error": err_text(S1, "bulk-count-too-big")},
    },
}
assert errors["unknown_command_no_args"]["error"].replace("{name:128}", "HELPME") == err_text(S1, "unknown-noargs")
assert err_text(S1, "wrong-arity") == "ERR wrong number of arguments for 'get' command"
assert err_text(S1, "acl-unknown") == "ERR unknown subcommand 'NOPE'. Try ACL HELP."

# ---- recorded replies -----------------------------------------------------------------------

recorded = []


def rec(pid, i=0, rec_src=S1, reply=None):
    a = probe_args(pid, i)
    recorded.append({"command": a[0].upper(), "args": a[1:],
                     "reply": reply if reply is not None else reply_of(rec_src, pid, i)})


for pid in ["acl-cat", "acl-dryrun", "acl-getuser", "acl-getuser-unknown", "acl-help", "acl-list",
            "acl-load", "acl-save", "acl-users", "acl-whoami", "client-help", "client-no-evict",
            "client-no-touch", "client-reply-on", "client-trackinginfo", "client-getredir",
            "command-help", "command-getkeys", "command-getkeys-unknown", "config-help", "config-rewrite", "latency-doctor",
            "memory-doctor", "module-help", "slowlog-get", "slowlog-len", "function-list",
            "fcall-unknown", "lolwut"]:
    rec(pid)
rec("acl-genpass", reply={"bulk": "{rand_hex:64}"})
recorded.append({"command": "CLUSTER", "reply": reply_of(S1, "cluster-info")})
for k, cmds in [("object-encoding", None), ("shutdown-abort", None), ("failover", None),
                ("swapdb-bad", None)]:
    pass
EXTRA = {
    "object-encoding": [["OBJECT", "ENCODING", "user:1001"], ["OBJECT", "ENCODING", "queue:invoices"],
                        ["OBJECT", "ENCODING", "feature:flags"],
                        ["OBJECT", "ENCODING", "config:maintenance"],
                        ["OBJECT", "ENCODING", "session:3f9c2b1e7d4a"]],
    "shutdown-abort": [["SHUTDOWN", "ABORT"]],
    "failover": [["FAILOVER"]],
    "swapdb-bad": [["SWAPDB", "0", "99"]],
}
for k, cmds in EXTRA.items():
    for i, c in enumerate(cmds):
        node = parse(unesc(S3["extra"][k][i]["reply"]))[0]
        recorded.append({"command": c[0], "args": c[1:], "reply": spec(node)})
# S5: replies real clients send first (READONLY for --bigkeys, REPLCONF for --rdb, MEMORY USAGE
# of the seeded keys for --memkeys...), with the exact arguments surveyed.
sys.dont_write_bytecode = True
sys.path.insert(0, OUT)
from surveys import S5_COMMANDS  # noqa: E402
S5RAW = S5.get("raw", {})
for k, cmds in S5_COMMANDS.items():
    if k not in S5RAW:
        continue
    for i, c in enumerate(cmds):
        node = parse(unesc(S5RAW[k][i]["reply"]))[0]
        recorded.append({"command": c[0], "args": c[1:], "reply": spec(node)})
for pid in ["eval-return", "eval-ping", "eval-table", "eval-compile-error", "eval-os-execute"]:
    script = probe_args(pid)[1]
    recorded.append({"command": "EVAL", "script_sha": hashlib.sha1(script.encode()).hexdigest(),
                     "reply": reply_of(S1, pid)})

# ---- replies --------------------------------------------------------------------------------

mon = step(S1, "monitor", 1).split(b"\r\n")[1].decode()
m = re.fullmatch(r"\+(\d+\.\d{6}) \[0 10\.231\.12\.2:(\d+)\] \"PING\"", mon)
assert m, mon
replies = {
    "pong": reply_of(S1, "ping"),
    "pubsub_ping": {"array": [{"bulk": "pong"}, {"bulk": "{arg}"}]},
    "ok": reply_of(S1, "client-no-evict"),
    "queued": reply_of(S1, "multi-exec", 1),
    "reset": reply_of(S1, "reset", 1),
    "save": reply_of(S2, "m-save"),
    "bgsave": reply_of(S2, "m-bgsave"),
    "bgrewriteaof": reply_of(S2, "m-bgrewriteaof"),
    "replicaof": reply_of(S2, "m-replicaof"),
    "replicaof_no_one": reply_of(S2, "m-replicaof", 1),
    "module_load": reply_of(S1, "module-load"),
    "module_list": reply_of(S1, "module-list"),
    "debug": [],
    "debug_default": reply_of(S1, "debug-help"),
    "shutdown": None,
    "monitor": reply_of(S1, "monitor"),
    "role": spec(parse(step(S1, "role"))[0],
                 lambda n: {"int": "{master_repl_offset}"} if n == ("int", 0) else None),
    "client_info": client_info,
    "lastsave": "{start_time}",
    "monitor_feed": "{monitor_time} [{db} {client_ip}:{client_port}] {monitor_args}",
    "role_replica": spec(parse(step(S2, "m-slaveof", 1))[0], lambda n: (
        {"bulk": "{master_host}"} if n == ("bulk", probe_args("m-slaveof")[1].encode())
        else {"int": "{master_port}"} if n == ("int", int(probe_args("m-slaveof")[2])) else None)),
}
# BGREWRITEAOF while the BGSAVE just started still runs (clients/ref.txt: separate redis-cli
# processes, SAVE, BGSAVE, BGREWRITEAOF in a row).
assert cli_block("redis-cli BGSAVE") == ["Background saving started"]
replies["bgrewriteaof_scheduled"] = {"simple": cli_block("redis-cli BGREWRITEAOF")[0]}
assert replies["bgrewriteaof_scheduled"]["simple"].endswith(" scheduled")
assert parse(step(S1, "role"))[0][1][1] == ("int", 0)
assert step(S2, "m-shutdown") == b"" and S2["m-shutdown"]["closed"]
assert int(parse(step(S1, "lastsave"))[0][1]) == int(s1_info["Persistence"]["rdb_last_save_time"])

protected = [
    {"name": "debug", "reply": reply_of(S1, "debug-help")},
    {"name": "module|load", "reply": reply_of(S1, "module-load")},
    {"name": "module|loadex", "reply": reply_of(S1, "module-loadex")},
    {"name": "module|unload", "reply": reply_of(S1, "module-unload")},
]

# ---- replication (corpus probe `psync`: PSYNC ? -1, five repetitions) -------------------------

cfgv = {c["name"]: c["value"] for c in config}
psync = corpus_records("psync")
assert len(psync) == 5
fr_ms, pay_ms, ping_ms, ids = [], [], [], set()
for k, (r, rx) in enumerate(psync):
    tx_t = next(e["t_us"] for e in r["events"] if e["dir"] == "tx")
    rxe = [e for e in r["events"] if e["dir"] == "rx"]
    m = re.match(rb"\+FULLRESYNC ([0-9a-f]{40}) (\d+)\r\n", rx)
    assert m and rxe[0]["off"] == 0 and rxe[0]["len"] == m.end(), rx[:80]
    ids.add(m.group(1).decode())
    # Each repetition's single ping (14 bytes) moved the offset once.
    assert int(m.group(2)) == 14 * k, (k, m.group(2))
    m2 = re.match(rb"\$(\d+)\r\n", rx[m.end():])
    assert m2, rx[m.end():m.end() + 16]
    n = int(m2.group(1))
    body = m.end() + m2.end()
    rdb = rx[body:body + n]
    assert rx[body + n:] == b"*1\r\n$4\r\nping\r\n", rx[body + n:]
    pe = next(e for e in rxe if e["off"] == m.end())
    fr_ms.append((rxe[0]["t_us"] - tx_t) / 1000)
    pay_ms.append((pe["t_us"] - rxe[0]["t_us"]) / 1000)
    ge = next(e for e in rxe if e["off"] <= body + n < e["off"] + e["len"])
    ping_ms.append((ge["t_us"] - pe["t_us"]) / 1000)
    if k == 0:
        rdb0 = rdb
assert len(ids) == 1
new_id = ids.pop()
assert new_id != dict(rep0[6][1])["master_replid"], "a new replication ID with the backlog"


def rdb_string(b, i):
    t, low = b[i] >> 6, b[i] & 0x3F
    if t == 0:
        return b[i + 1:i + 1 + low], i + 1 + low
    if t == 1:
        n = (low << 8) | b[i + 1]
        return b[i + 2:i + 2 + n], i + 2 + n
    assert t == 3 and low in (0, 1, 2), (t, low)
    w = 1 << low
    return str(int.from_bytes(b[i + 1:i + 1 + w], "little", signed=True)).encode(), i + 1 + w


assert rdb0[:9] == b"REDIS0017"
i, rdb_aux = 9, []
while rdb0[i] == 0xFA:
    key, i = rdb_string(rdb0, i + 1)
    val, i = rdb_string(rdb0, i)
    rdb_aux.append((key.decode(), val.decode()))
assert any(d["name"] == "used_memory" for d in dynamic)
repl_aux = []
for key, val in rdb_aux:
    if key == "redis-ver":
        assert val == server_version
        t = "{version}"
    elif key == "ctime":
        t = "{unix_time}"
    elif key == "used-mem":
        t = "{dyn.used_memory}"
    elif key == "repl-id":
        assert val == new_id
        t = "{replid}"
    elif key == "repl-offset":
        assert val == "0"
        t = "{offset}"
    else:
        t = val
    repl_aux.append([key, t])
# Encodings of the seed keys in the payload: quicklist of listpacks, string, set listpack and
# hash listpack, the listpack of the list LZF-compressed (rdbcompression yes).
want = {"queue:invoices": 0x12, "config:maintenance": 0, "session:3f9c2b1e7d4a": 0,
        "feature:flags": 0x14, "user:1002": 0x10, "user:1001": 0x10}
for key, t in want.items():
    at = rdb0.index(bytes([len(key)]) + key.encode())
    assert rdb0[at - 1] == t, (key, rdb0[at - 1])
assert rdb0[rdb0.index(b"\x0equeue:invoices") + 17] == 0xC3, "LZF listpack"
assert cfgv["rdbcompression"] == "yes" and cfgv["repl-diskless-sync"] == "yes"
replconf = []
for opt, args in (("listening-port", ["listening-port", "6380"]), ("capa", ["capa", "eof"]),
                  ("rdb-only", ["rdb-only", "1"])):
    rec_r = next(r["reply"] for r in recorded if r["command"] == "REPLCONF" and r["args"] == args)
    replconf.append({"option": opt, "reply": rec_r})
rdb_cli = cli_block("rdb")
assert "sending REPLCONF capa eof" in rdb_cli and any("until EOF marker" in x for x in rdb_cli)
replication = {
    "replid": dict(rep0[6][1])["master_replid"],
    "new_replid": "{rand_hex:40}",
    "fullresync": {"simple": "FULLRESYNC {replid} {offset}"},
    "fullresync_delay": {"min_ms": int(min(fr_ms)), "max_ms": int(max(fr_ms)) + 1},
    "payload_delay": {"min_ms": int(min(pay_ms)), "max_ms": int(max(pay_ms)) + 1},
    "diskless": {"delay": {"min_ms": 1000 * int(cfgv["repl-diskless-sync-delay"]),
                           "max_ms": 1000 * int(cfgv["repl-diskless-sync-delay"])},
                 "mark": "{rand_hex:40}"},
    "aux": repl_aux,
    "ping": {"command": ["ping"], "first": {"min_ms": int(min(ping_ms)), "max_ms": int(max(ping_ms)) + 1},
             "period_ms": 1000 * int(cfgv["repl-ping-replica-period"])},
    "replconf": replconf,
}

# ---- ACL (S1/S5 recordings, S2 SETUSER/DELUSER, clients/ref.txt ACL LOG) ---------------------

acl_list = next(r["reply"] for r in recorded if r["command"] == "ACL" and r["args"] == ["LIST"])
line = acl_list["array"][0]["bulk"]
assert line.startswith("user default ")
getuser = next(r["reply"] for r in recorded if r["command"] == "ACL" and r["args"] == ["GETUSER", "default"])
fields = [x["bulk"] for x in getuser["array"][0::2]]
assert fields == ["flags", "passwords", "commands", "keys", "channels", "selectors"], fields
# S2: `ACL DELUSER ops` while logged in as ops answered :1 and the connection closed.
assert S2["m-auth-after-setuser"]["closed"], "deleting the logged-in user closes"
log_cli = cli_block("redis-cli ACL LOG")
log_keys = log_cli[0::2][:10]
assert log_keys == ["count", "reason", "context", "object", "username", "age-seconds",
                    "client-info", "entry-id", "timestamp-created", "timestamp-last-updated"], log_keys
log_vals = dict(zip(log_cli[0::2], log_cli[1::2]))
LOG_VAR = {"count": {"int": "{count}"}, "reason": {"bulk": "{reason}"},
           "context": {"bulk": "{context}"}, "object": {"bulk": "{object}"},
           "username": {"bulk": "{username}"}, "age-seconds": {"bulk": "{age_seconds}"},
           "client-info": {"bulk": "{client_info}"}, "entry-id": {"int": "{entry_id}"},
           "timestamp-created": {"int": "{created_ms}"},
           "timestamp-last-updated": {"int": "{updated_ms}"}}
acl = {
    "users": [{"name": "default", "rules": line[len("user default "):].split(" ")}],
    "list_line": "user {name} {acl_rules}",
    "getuser_fields": fields,
    "delete_closes": True,
    "log": {"fields": [[k, LOG_VAR[k]] for k in log_keys],
            "auth_reason": log_vals["reason"], "auth_context": log_vals["context"],
            "auth_object": log_vals["object"]},
    "max_log": int(cfgv["acllog-max-len"]),
}

# ---- persona --------------------------------------------------------------------------------

replid = dict(rep0[6][1])["master_replid"]
dbs = int(next(c["value"] for c in config if c["name"] == "databases"))
y = Y([
    f"# Redis {server_version} persona captured from the lab reference `{REFERENCE}` (image",
    "# redis:8.12.2-alpine, digest in PROVENANCE.md). Generated by make_persona.py from the",
    "# recordings listed in PROVENANCE.md; do not edit by hand.",
])
y.add("server:")
y.add(f"  version: {j(server_version)}")
y.add(f"  run_id: {j(server['run_id'])}")
y.add(f"  port: {int(server['tcp_port'])}")
y.add(f"  databases: {dbs}")
y.add("protocol:")
y.add("  max_proto: 3")
y.add("  hello:")
for k, v in hello:
    y.add(f"    - [{j(k)}, {j(v)}]")
y.add(f"  noproto: {j(reply_of(S1, 'hello-4'))}")
y.add("  inline: true")
y.add("  pubsub_allowed: [SUBSCRIBE, PSUBSCRIBE, SSUBSCRIBE, UNSUBSCRIBE, PUNSUBSCRIBE, SUNSUBSCRIBE, PING, QUIT, RESET]")
y.add('  close_commands: ["HOST:", "POST"]')
y.add("  close_commands_drop_replies: true")
y.add("  verbatim_resp3: true")
y.add("  wire: redis")
y.add(f"  version_not_integer: {j(reply_of(S1, 'hello-x'))}")
y.add(f"  hello_syntax: {j({'error': err_text(S1, 'hello-option').replace(chr(39) + 'FOO' + chr(39), chr(39) + '{arg}' + chr(39))})}")
y.add("auth:")
y.add("  required: false")
y.add("  users: true")
y.add("  default_user: default")
y.add("  nopass_users: [default]")
y.add("  allowed_unauthenticated: [AUTH, HELLO, QUIT, RESET]")
# NOAUTH texts: S4 sets requirepass on one connection and probes from another.
assert "noauth" in S4RAW, "s4.json is required for the NOAUTH texts"
assert s4_reply("noauth", 2) == unesc(S1["auth-unknown-user"]["steps"][0]), "WRONGPASS differs"
y.add(f"  noauth: {j({'error': s4_error('noauth', 0)})}")
y.add(f"  hello_noauth: {j({'error': s4_error('noauth', 1)})}")
y.add(f"  wrongpass: {j(reply_of(S1, 'auth-unknown-user'))}")
y.add(f"  not_configured: {j(reply_of(S1, 'auth-password'))}")
y.add(f"  ok: {j(reply_of(S1, 'auth-default'))}")
y.add("errors:")
for k, v in errors.items():
    if k == "protocol":
        y.add("  protocol:")
        for pk, pv in v.items():
            y.add(f"    {pk}: {j(pv)}")
    else:
        y.add(f"  {k}: {j(v)}")
y.add("command_info: { acl_categories: true, extended: true }")
y.add("command_table:")
y.add(f"  info: {j(pack(command3))}")
y.add(f"  docs: {j(pack(docs3))}")
y.add(f"  list: {j(pack(step(S1, 'command-list')))}")
y.add("protected:")
for p in protected:
    y.add(f"  - {j(p)}")
y.add("config_echo_exact_name: true")
y.add("config:")
for c in config:
    y.add(f"  - {j(c)}")
y.add("info:")
y.add('  header: "# {arg}"')
y.add(f"  default_sections: {j(default_sections)}")
y.add('  keyspace_line: "db{db}:keys={keys},expires={expires},avg_ttl=0,subexpiry=0"')
y.add("  sections:")
for sec in sections:
    y.add(f"    - name: {j(sec['name'])}")
    for k in ("keyspace", "module", "module_name", "stats", "keysizes"):
        if k in sec:
            y.add(f"      {k}: {j(sec[k])}")
    if sec.get("lines"):
        y.add("      lines:")
        for ln in sec["lines"]:
            y.add(f"        - {j(ln)}")
y.add("dynamics:")
y.add(f"  uptime_offset_secs: {int(server['uptime_in_seconds'])}")
y.add("  base_clients: 0")
y.add("  base_memory: 0")
y.add("  memory_per_key: 0")
y.add(f"  base_commands: {int(dict(rep0[5][1])['total_commands_processed'])}")
y.add(f"  base_connections: {int(dict(rep0[5][1])['total_connections_received'])}")
y.add(f"  base_keyspace_hits: {int(dict(rep0[5][1])['keyspace_hits'])}")
y.add(f"  base_keyspace_misses: {int(dict(rep0[5][1])['keyspace_misses'])}")
y.add(f"  base_changes_since_save: {int(dict(rep0[3][1])['rdb_changes_since_last_save'])}")
y.add("dynamic_values:")
for d in dynamic:
    y.add(f"  - {j(d)}")
y.add("stats:")
y.add('  command_line: "cmdstat_{name}:calls={calls},usec={usec},usec_per_call={usec_per_call},rejected_calls={rejected},failed_calls={failed}"')
y.add('  error_line: "errorstat_{name}:count={count}"')
y.add('  latency_line: "latency_percentiles_usec_{name}:p50={p50},p99={p99},p99.9={p999}"')
y.add(f"  default_usec: {default_usec}")
y.add("  max_error_codes: 128")
y.add("  latency_digits: 2")
y.add("  commands:")
for c in stat_cmds:
    y.add(f"    - {j(c)}")
y.add(f"  errors: {j(stat_errs)}")
y.add("client_model:")
y.add(f"  query_buffer: {qbuf + int(cf['qbuf-free'])}")
y.add(f"  mem_base: {mem_base_plus - 8 * 2}")
y.add("  mem_per_arg: 8")
y.add(f"  reply_buffer: {rbs}")
y.add(f"  reply_buffer_initial: {rbs0}")
y.add("  peak_reset_ms: 100")
y.add("  shrink_ms: 200")
y.add("  peak_period_ms: 5000")
y.add(f"  flag_letters: {j(flag_letters)}")
y.add(f"  mem_subscribed: {mem_subscribed}")
y.add("keyspace_layout:")
y.add(f"  table_size: {table_size}")
y.add(f"  max_load: {max_load}")
y.add("  buckets:")
for b in sorted(by_bucket):
    y.add(f"    - {{ bucket: {b}, keys: {j(by_bucket[b])} }}")
y.add("replies:")
for k, v in replies.items():
    y.add(f"  {k}: {j(v) if v is not None else '~'}")
y.add("recorded:")
for r in recorded:
    y.add(f"  - {j(r)}")
y.add(f"miss: {j({'error': err_text(S1, 'auth-three')})}")
y.add("persistence:")
y.add('  rdb_version: "0017"')
y.add("  aux:")
y.add('    - ["redis-ver", "{version}"]')
y.add('    - ["redis-bits", "64"]')
y.add('    - ["ctime", "{unix_time}"]')
y.add("  checksum: true")
y.add('  existing_dirs: ["/data"]')
y.add("  compact: { hash_max_entries: hash-max-listpack-entries, hash_max_value: hash-max-listpack-value, "
      "set_max_intset_entries: set-max-intset-entries, set_max_listpack_entries: set-max-listpack-entries, "
      "set_max_listpack_value: set-max-listpack-value, list_max_listpack_size: list-max-listpack-size }")
y.add("  compression: rdbcompression")
y.add(f"  bgsave: {j(replication['payload_delay'])}")
y.add("replication:")
for k, v in replication.items():
    y.add(f"  {k}: {j(v)}")
y.add("acl:")
for k, v in acl.items():
    y.add(f"  {k}: {j(v)}")
y.add('maxmemory: { used: "{dyn.used_memory}" }')
y.add("limits:")
y.add("  max_bulk_len: 536870912")
y.add("  max_multibulk_len: 2147483647")
y.add("  max_inline_len: 65536")
y.add("  max_query_buffer: 4194304")
y.add("  max_output_buffer: 8388608")
y.add("  max_input_bytes: 67108864")
y.add("  max_commands: 100000")
y.add("  max_recorded_arg: 256")
y.add("  max_recorded_args: 32")
y.add("  max_multi_queue: 1024")
y.add("  max_subscriptions: 256")
y.add("  max_persist_bytes: 1048576")
y.add("  max_scripts: 64")
y.add("  max_pipeline: 1024")
y.add("timeouts: { idle_secs: 600, session_secs: 3600, write_secs: 10 }")
with open(os.path.join(OUT, "persona.yaml"), "w") as f:
    f.write(y.text())

# ---- seed -----------------------------------------------------------------------------------

sd = Y([f"# Keyspace of the lab reference `{REFERENCE}` (lab/refs/{REFERENCE}), read back with",
        "# GET, HGETALL, LRANGE and SMEMBERS in session S1 (see PROVENANCE.md).",
        "note: \"Northwind Trading cache (fictional), captured from the redis-8.12.2 lab reference\"",
        "databases:", "  - db: 0", "    keys:"])


def pairs(pid):
    xs = bulk_list(pid)
    return [[xs[i], xs[i + 1]] for i in range(0, len(xs), 2)]


get_string = parse(step(S1, "get-string"))[0][1].decode()
mget = parse(step(S1, "mget"))[0][1]
# user:1001 is only read field by field in the probes; its fields and order are those of the
# reference's own dump (PSYNC in the corpus capture, listpack order name, email, dept).
rdb = next(b for b in corpus_runs("psync") if b)
user1001 = [["name", "John Smith"], ["email", parse(step(S1, "hget"))[0][1].decode()],
            ["dept", "purchasing"]]
for f, v in user1001:
    assert f.encode() in rdb and v.encode() in rdb, (f, v)
assert rdb.index(b"John Smith") < rdb.index(b"john.smith@") < rdb.index(b"purchasing")
seed = {
    "queue:invoices": f'list: {j(bulk_list("lrange"))}',
    "config:maintenance": f"string: {j(mget[0][1].decode())}",
    "session:3f9c2b1e7d4a": f"string: {j(get_string)}",
    "feature:flags": f'set: {j(bulk_list("smembers"))}',
    "user:1002": f"hash: {j(pairs('hgetall'))}",
    "user:1001": f"hash: {j(user1001)}",
}
for k in keys_order:
    sd.add(f"      - {{ key: {j(k)}, {seed[k]} }}")
with open(os.path.join(OUT, "seed.yaml"), "w") as f:
    f.write(sd.text())

# ---- responses ------------------------------------------------------------------------------

rs = Y([f"# Replies of the lab reference `{REFERENCE}` to probes.yaml (session group: S1,",
        "# mutating group: S2, survey group: S4 and S5). Steps are escaped bytes, or",
        "# sha256:<hex>:<len>",
        "# of replies over 32 KiB. Generated by make_persona.py.", f"reference: {j(REFERENCE)}",
        "probes:"])
# Survey probes: the S4 or S5 entry of the same commands (probe id `s4-<name>` / `s5-<name>`).
SURVEY_RAW = {"s4": S4RAW, "s5": S5RAW}
S4_PROBES = {pid: {"steps": [x["reply"] for x in SURVEY_RAW[pid[:2]][pid[3:]]],
                   "closed": any(x["closed"] for x in SURVEY_RAW[pid[:2]][pid[3:]])}
             for pid, p in PROBES.items() if p["group"] == "survey"}
for pid, p in PROBES.items():
    src = {"session": S1, "mutating": S2, "survey": S4_PROBES}[p["group"]]
    if pid not in src:
        continue
    steps = []
    for s in src[pid]["steps"]:
        b = unesc(s)
        steps.append(f"sha256:{hashlib.sha256(b).hexdigest()}:{len(b)}" if len(b) > 32 * 1024 else esc(b))
    rs.add(f"  {pid}:")
    rs.add(f"    closed: {'true' if src[pid]['closed'] else 'false'}")
    rs.add("    steps:")
    for s in steps:
        rs.add(f"      - {j(s)}")
with open(os.path.join(OUT, "responses.yaml"), "w") as f:
    f.write(rs.text())

print("keys moved between S1 probes and the corpus capture:", " ".join(moved))
print("dynamic values:", len(dynamic), "recorded:", len(recorded), "config:", len(config))
