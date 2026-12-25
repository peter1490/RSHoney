"""Puts `lab_probe` captures into a views fixture, which `captured_openssh.rs` replays:
`probe-views.json`, or `gap-views.json` for scenarios that need a server set up for them
(`rsh-farm` replays the former against its own shell and files).

    cargo run --example lab_probe -- --target 127.0.0.1:18120 --out DIR --reps 10 \
        --scenario NAME ...
    python3 -I probe_views.py probe-views.json add DIR ...      # more repetitions
    python3 -I probe_views.py probe-views.json replace DIR ...  # the scenario changed

One view is what the server sent in one repetition; each scenario keeps its distinct views
with how often they were seen. Only what the server sent is written.
"""

import collections
import json
import os
import sys

# "<signature ecds": an ECDSA signature varies in length, and so does its packet's padding.
ECDSA = "3c7369676e61747572652065636473"


def comparable(entry):
    if entry["dir"] != "s":
        return None
    kind = entry["kind"]
    if kind == "line":
        return "line " + entry["hex"]
    if kind == "packet":
        pad = "*" if ECDSA in entry["payload"] else entry["pad"]
        return "packet %s pad=%s %s" % (entry["msg"], pad, entry["payload"])
    if kind in ("eof", "garbage"):
        return kind
    if kind in ("stalled", "check"):
        return "%s %s" % (kind, entry["detail"])
    raise SystemExit("unknown kind " + kind)


# The part of a socket path that is new in every run of these scenarios
# (`captured_openssh.rs` zeroes it too): `rsh-<stem>-` and 24 hex digits.
STEMS = ("own", "rel", "ref", "early", "gone", "half")


def key(view):
    """What makes two views one: all of it but the random part of socket paths."""
    out = []
    for entry in view:
        for stem in STEMS:
            marker = "rsh-%s-" % stem
            start = entry.find(marker.encode().hex())
            if start >= 0:
                start += 2 * len(marker)
                entry = entry[:start] + "30" * 12 + entry[start + 24:]
        out.append(entry)
    return json.dumps(out)


def merge(views):
    """`(count, view)` pairs, one for each distinct view, most frequent first."""
    counts, kept = collections.Counter(), {}
    for count, view in views:
        k = key(view)
        counts[k] += count
        kept.setdefault(k, view)
    return [{"count": c, "view": kept[k]} for k, c in sorted(counts.items(), key=lambda kv: -kv[1])]


def main(fixture, args):
    with open(fixture) as f:
        doc = json.load(f)
    mode = None
    replaced = set()
    for arg in args:
        if arg in ("add", "replace"):
            mode = arg
            continue
        if mode is None:
            raise SystemExit("say `add` or `replace` before the directories")
        for name in sorted(os.listdir(arg)):
            if not name.endswith(".json"):
                continue
            with open(os.path.join(arg, name)) as f:
                capture = json.load(f)
            if capture["params"] != doc["params"]:
                raise SystemExit(name + ": other parameters")
            scenario = capture["scenario"]
            views = []
            if mode == "add" or scenario in replaced:
                old = doc["scenarios"].get(scenario, {}).get("views", [])
                views = [(v["count"], v["view"]) for v in old]
            replaced.add(scenario)
            for run in capture["runs"]:
                views.append((1, [c for c in map(comparable, run["entries"]) if c is not None]))
            doc["scenarios"][scenario] = {
                "reps": sum(count for count, _ in views),
                "views": merge(views),
            }
    doc["scenarios"] = dict(sorted(doc["scenarios"].items()))
    with open(fixture, "w") as f:
        f.write(json.dumps(doc, indent=1) + "\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
