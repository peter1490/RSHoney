#!/usr/bin/env python3
"""Updates responses.yaml for the persona of the image started without its modules (session
S14, on the lab network, recorded with the `record` test of tests/captured_reference.rs).

Two kinds of probe change, because S14 ran on another host (x86_64) than S1 (arm64), whose
host facts the persona keeps:

- `PROBE`: the reply S14 recorded replaces the S1 one (nothing in it depends on the host).
- `--info PROBE`: the S1 reply to INFO with what the modules add removed (the search
  sections; the Modules section as S14 answered INFO modules), and the command statistics in
  the order of S14's command table, which is the order the engine now lists them in. The
  field names of the result must be those of S14's reply (statistics lines apart, which
  depend on what a session ran), and S14's statistics must be in that command order.

Usage: apply_s14.py CAPTUREDIR RECORDING.json S1_RESPONSES.yaml PROBE... [--info PROBE...]
CAPTUREDIR is what surveys_s11.py wrote in the S14 session."""
import hashlib
import json
import os
import re
import sys
import zlib

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "make_persona.py")) as f:
    GENERATOR = f.read()
exec(GENERATOR[GENERATOR.index("def unesc(s):"):GENERATOR.index("def step(rec, pid, i=0):")])
exec(GENERATOR[GENERATOR.index("def parse(b, i=0):"):GENERATOR.index("def reply_of(")])

capture, recording, old, *names = sys.argv[1:]
split = names.index("--info") if "--info" in names else len(names)
plain, info = names[:split], names[split + 1:]
with open(recording) as f:
    recording = json.load(f)
with open(old) as f:
    OLD = yaml.safe_load(f)["probes"]
with open(os.path.join(capture, "identity.json")) as f:
    IDENTITY = {" ".join(k): unesc(v) for k, v in json.load(f)["identity"]}
with open(os.path.join(capture, "command_list.resp"), "rb") as f:
    ORDER = {e[1].decode(): i for i, e in enumerate(parse(f.read())[0][1])}
MODULES = parse(IDENTITY["INFO modules"])[0][1].rstrip(b"\r\n")
assert MODULES.startswith(b"# Modules\r\n")
STATS = re.compile(rb"^(cmdstat_|latency_percentiles_usec_)([^:]+):")


def body(reply):
    head, rest = reply.split(b"\r\n", 1)
    assert head[:1] in (b"$", b"=") and int(head[1:]) == len(rest) - 2, head
    return head[:1], rest[:-2]


def names_of(text):
    return [l.split(b":")[0] for l in text.split(b"\r\n")
            if l and not STATS.match(l) and not l.startswith(b"errorstat_")]


def ordered(lines):
    stats = [l for l in lines if STATS.match(l)]
    return [STATS.match(l).group(2).decode() for l in stats]


def derive(pid, reply):
    kind, text = body(reply)
    blocks = [b for b in text.rstrip(b"\r\n").split(b"\r\n\r\n") if not b.startswith(b"# search_")]
    out = []
    for block in blocks:
        if re.match(rb"(txt:)?# Modules\r\n", block):
            block = MODULES
        lines = block.split(b"\r\n")
        at = [i for i, l in enumerate(lines) if STATS.match(l)]
        if at:
            assert at == list(range(at[0], len(lines))), (pid, "statistics end their section")
            lines[at[0]:] = sorted(lines[at[0]:], key=lambda l: ORDER[STATS.match(l).group(2).decode()])
        out.append(b"\r\n".join(lines))
    text = b"\r\n\r\n".join(out) + b"\r\n"
    real = body(unesc(recording[pid]["steps"][-1]))[1]
    assert names_of(text) == names_of(real), (pid, [a for a in zip(names_of(text), names_of(real)) if a[0] != a[1]][:5])
    seen = ordered(real.split(b"\r\n"))
    for prefix in (seen[:len(seen)],):
        at = [ORDER[n] for n in prefix]
        down = sum(1 for a, b in zip(at, at[1:]) if b < a)
        assert down <= 1, (pid, "S14's statistics follow the command order", down)
    return kind + str(len(text)).encode() + b"\r\n" + text + b"\r\n"


with open(os.path.join(HERE, "responses.yaml")) as f:
    lines = f.read().split("\n")


def put(pid, steps, closed):
    start = lines.index(f"  {pid}:")
    end = start + 1
    while end < len(lines) and lines[end].startswith("    "):
        end += 1
    entry = [f"  {pid}:", f"    closed: {'true' if closed else 'false'}", "    steps:"]
    for b in steps:
        s = f"sha256:{hashlib.sha256(b).hexdigest()}:{len(b)}" if len(b) > 32 * 1024 else esc(b)
        entry.append(f"      - {json.dumps(s, ensure_ascii=True)}")
    lines[start:end] = entry


# The client line's descriptor number is the number of files the server holds open, which the
# modules add to: S14's CLIENT INFO says which it is without them.
if "client-info-3" in recording:
    fd = re.search(rb" fd=(\d+) ", unesc(recording["client-info-3"]["steps"][-1])).group(1).decode()
    persona = os.path.join(HERE, "persona.yaml")
    with open(persona) as f:
        text = f.read()
    assert len(re.findall(r" fd=\d+ ", text)) == 1
    with open(persona, "w") as f:
        f.write(re.sub(r" fd=\d+ ", f" fd={fd} ", text))
for pid in plain:
    put(pid, [unesc(s) for s in recording[pid]["steps"]], recording[pid]["closed"])
for pid in info:
    steps = [unesc(s) for s in OLD[pid]["steps"]]
    steps[-1] = derive(pid, steps[-1])
    put(pid, steps, OLD[pid]["closed"])
with open(os.path.join(HERE, "responses.yaml"), "w") as f:
    f.write("\n".join(lines))
print(len(plain), "probes replaced,", len(info), "derived")
