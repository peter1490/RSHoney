#!/usr/bin/env python3
"""Makes persona.yaml describe the image started without its modules (the S11 capture of
surveys_s11.py): only what the modules add is changed. The command table, the module list
of HELLO, MODULE LIST and INFO, the ACL categories and the module parameters of CONFIG are
replaced or removed; the rest (the reference's host facts among it) stays as S1 to S10 have
it.

Usage: apply_s11.py CAPTUREDIR, the directory surveys_s11.py wrote (identity.json and the
three *.resp files)."""
import base64
import json
import os
import re
import sys
import zlib

CAPTURE = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))

with open(os.path.join(HERE, "make_persona.py")) as f:
    GENERATOR = f.read()
# The generator's RESP parser and reply-spec writer.
exec(GENERATOR[GENERATOR.index("def parse(b, i=0):"):GENERATOR.index("def reply_of(")])


def unesc(s):
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] != "\\":
            out += s[i].encode()
            i += 1
        elif s[i + 1] == "x":
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
        else:
            out += {"r": b"\r", "n": b"\n", "t": b"\t", "\\": b"\\"}[s[i + 1]]
            i += 2
    return bytes(out)


def pack(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return base64.b64encode(c.compress(b) + c.flush()).decode()


def j(v):
    return json.dumps(v, ensure_ascii=True)


with open(os.path.join(CAPTURE, "identity.json")) as f:
    IDENTITY = {" ".join(k): unesc(v) for k, v in json.load(f)["identity"]}


def reply(command):
    return parse(IDENTITY[command])[0]


def blob(name):
    with open(os.path.join(CAPTURE, name + ".resp"), "rb") as f:
        return f.read()


with open(os.path.join(HERE, "persona.yaml")) as f:
    lines = f.read().split("\n")


def line_at(prefix, start=0):
    for i in range(start, len(lines)):
        if lines[i].startswith(prefix):
            return i
    sys.exit(f"no line starting {prefix!r}")


# HELLO's module list.
hello = dict((k[1].decode(), v) for k, v in reply("HELLO 3")[1])
lines[line_at('    - ["modules",')] = f'    - ["modules", {j(spec(hello["modules"]))}]'

# COMMAND, COMMAND DOCS, COMMAND LIST.
at = line_at("command_table:")
for offset, (key, name) in enumerate(
        [("info", "command"), ("docs", "command_docs"), ("list", "command_list")], 1):
    assert lines[at + offset].startswith(f"  {key}: ")
    lines[at + offset] = f"  {key}: {j(pack(blob(name)))}"

# CONFIG: the parameters the modules add.
cfg = reply("CONFIG GET *")[1]
# The order CONFIG GET * answers in is that of this session's hash seed, as is the command
# table's above.
order = {cfg[i][1].decode(): i for i in range(0, len(cfg), 2)}


def config_name(line):
    m = re.match(r'  - (\{"name": .*"value": .*\})$', line)
    return json.loads(m.group(1))["name"] if m else None


at = [i for i, l in enumerate(lines) if config_name(l) is not None]
assert at == list(range(at[0], at[0] + len(at))), "the config entries are one block"
block = sorted((l for l in lines[at[0]:at[-1] + 1] if config_name(l) in order),
               key=lambda l: order[config_name(l)])
assert len(block) == len(order), sorted(set(order) - {config_name(l) for l in block})
lines[at[0]:at[-1] + 1] = block

# MODULE LIST, the ACL categories.
lines[line_at("  module_list: ")] = f"  module_list: {j(spec(reply('MODULE LIST')))}"
cats = reply("ACL CAT")
at = line_at('  - {"command": "ACL", "args": ["CAT"],')
lines[at] = "  - " + j({"command": "ACL", "args": ["CAT"], "reply": spec(cats)})
at = line_at("  categories: ", line_at("acl:"))
lines[at] = f"  categories: {j([c[1].decode() for c in cats[1]])}"

# INFO: the Modules section, and the sections of the search module.
modules = reply("INFO modules")[1].decode().split("\r\n")
modules = [m for m in modules if m and not m.startswith("#")]
start = line_at('    - name: "Modules"')
end = line_at('    - name: ', start + 1)
lines[start:end] = ['    - name: "Modules"', "      lines:"] + [f"        - {j(m)}" for m in modules]
out = []
skipping = False
for i, l in enumerate(lines):
    if l.startswith("    - name: "):
        skipping = i + 1 < len(lines) and lines[i + 1] == "      module: true"
    elif skipping and not l.startswith("      "):
        skipping = False
    if not skipping:
        out.append(l)

with open(os.path.join(HERE, "persona.yaml"), "w") as f:
    f.write("\n".join(out))
