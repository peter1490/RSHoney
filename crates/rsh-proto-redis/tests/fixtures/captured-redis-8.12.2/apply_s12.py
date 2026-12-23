#!/usr/bin/env python3
"""Gives the CONFIG parameters of persona.yaml the checks the S12 capture shows: what each
refuses and with which words. Parameters that have a check already keep it.

Usage: apply_s12.py CAPTUREDIR (with config_refusals.json)."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(sys.argv[1], "config_refusals.json")) as f:
    REFUSALS = json.load(f)["config_refusals"]

PREFIX = "-ERR CONFIG SET failed (possibly related to argument '{}') - "


def reason(name, label):
    text = REFUSALS[name][label]
    if not text.endswith("\\r\\n"):
        return None
    text = text[:-4]
    prefix = PREFIX.format(name)
    return text[len(prefix):] if text.startswith(prefix) else None


def reply(why):
    why = why.replace("{", "{{").replace("}", "}}")
    return {"error": "ERR CONFIG SET failed (possibly related to argument '{param}') - " + why}


I64 = (1 << 63) - 1
UNITS = [["b", 1], ["k", 1000], ["kb", 1024], ["m", 1000000], ["mb", 1048576],
         ["g", 1000000000], ["gb", 1073741824]]


def check(name):
    """The `kind` of a parameter, `"immutable"`, or None for any text."""
    word, negative, large = (reason(name, x) for x in ("word", "negative", "large"))
    if word is None:
        return None
    if word == "can't set immutable config":
        return "immutable"
    if word == "argument must be 'yes' or 'no'":
        return {"choice": {"values": ["yes", "no"], "error": reply(word)}}
    one_of = "argument(s) must be one of the following: "
    if word.startswith(one_of):
        values = word[len(one_of):].split(", ")
        return {"choice": {"values": values, "error": reply(word)}}
    if word == "argument couldn't be parsed into an integer":
        for why in (negative, large):
            m = why and re.fullmatch(r"argument must be between (-?\d+) and (-?\d+) inclusive", why)
            if m:
                return {"integer": {"min": int(m.group(1)), "max": int(m.group(2)),
                                    "error": reply(word), "out_of_range": reply(why)}}
        return {"integer": {"min": -I64 - 1, "max": I64, "error": reply(word)}}
    if word == "argument must be a memory value":
        return {"memory": {"units": UNITS, "error": reply(word)}}
    if word == "argument must be a memory or percent value":
        return {"memory": {"units": UNITS + [["%", 1]], "error": reply(word)}}
    m = re.fullmatch(r"Invalid event class character\. Use '(.*)'\.", word)
    if m:
        return {"chars": {"allowed": m.group(1), "error": reply(word)}}
    if word == "Invalid save parameters":
        return {"integer_pairs": {"error": reply(word)}}
    return None


with open(os.path.join(HERE, "persona.yaml")) as f:
    lines = f.read().split("\n")
added = immutable = 0
for i, line in enumerate(lines):
    m = re.match(r'  - (\{"name": .*"value": .*\})$', line)
    if not m:
        continue
    entry = json.loads(m.group(1))
    name = entry["name"]
    if name not in REFUSALS or "set_error" in entry or "kind" in entry:
        continue
    kind = check(name)
    if kind == "immutable":
        if entry.get("settable", True):
            entry["settable"] = False
            immutable += 1
    elif kind is None or not entry.get("settable", True):
        continue
    else:
        entry["kind"] = kind
        added += 1
    lines[i] = "  - " + json.dumps(entry, ensure_ascii=True)
with open(os.path.join(HERE, "persona.yaml"), "w") as f:
    f.write("\n".join(lines))
print(f"{added} checks added, {immutable} made immutable")
