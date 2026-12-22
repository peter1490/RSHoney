#!/usr/bin/env python3
"""Build the checked-in replay fixture from a reference capture and its rsh-lab analysis.

    make-replay-fixture.py ANALYSIS.json CAPTURE_DIR OUT.json

ANALYSIS.json is the output of `rsh-lab analyze --out` over CAPTURE_DIR (a `rsh-lab capture`
directory: runs.jsonl and blobs/). For every probe of the capture, and every `recv` step of its
first repetition, OUT.json holds the reference's bytes as hexadecimal with every byte the
analysis classified as a field (a value the reference itself varies between repetitions:
times, ids, challenges, salts...) replaced by `..`. The request bytes are not copied: the test
reads them from the corpus files next to the fixture.

A 16-byte analysis window holding exactly one field gets that field's bytes masked; a window
with several fields, or a step whose repetitions differ in length, is masked whole (noted in
`masked_windows` / `variable_length`). Every repetition is checked against the pattern; a
mismatch aborts, so the fixture never encodes a value the reference did not repeat.

Nothing from the client side is kept: only what the server sent.
"""
import base64
import json
import os
import sys


def lit_bytes(lit):
    if isinstance(lit, dict):
        return base64.b64decode(lit["b64"])
    return lit.encode("latin-1")


def load_runs(cap):
    runs = {}
    with open(os.path.join(cap, "runs.jsonl")) as f:
        for line in f:
            r = json.loads(line)
            runs.setdefault(r["probe"], []).append(r)
    for v in runs.values():
        v.sort(key=lambda r: r["rep"])
    return runs


def blob(cap, sha):
    if not sha:
        return b""
    with open(os.path.join(cap, "blobs", sha[:2], sha), "rb") as f:
        return f.read()


def recv_chunks(cap, run):
    rx = blob(cap, run["rx"]["sha256"]) if run.get("rx") else b""
    out = []
    for s in run["steps"]:
        if s["kind"] == "recv":
            a, b = s.get("rx", [0, 0])
            out.append((s["index"], rx[a:b], s.get("end")))
    return out


def pattern_for(data, windows):
    """Mask of `data` (True = masked) from the analysis windows of one message."""
    mask = [False] * len(data)
    notes = 0
    for w in windows:
        try:
            idx = int(w["key"].split("/b")[1])
        except (IndexError, ValueError):
            continue
        start = idx * 16
        end = min(start + 16, len(data))
        if start >= len(data):
            continue
        tmpl = w["template"]
        fields = [t for t in tmpl if "field" in t]
        if not fields:
            continue
        lits = [lit_bytes(t["lit"]) for t in tmpl if "lit" in t]
        flen = (end - start) - sum(len(x) for x in lits)
        if len(fields) != 1 or flen < 0:
            for i in range(start, end):
                mask[i] = True
            notes += 1
            continue
        pos = start
        for t in tmpl:
            if "lit" in t:
                pos += len(lit_bytes(t["lit"]))
            else:
                for i in range(pos, min(pos + flen, len(data))):
                    mask[i] = True
                pos += flen
    return mask, notes


def render(data, mask):
    return "".join(".." if m else f"{b:02x}" for b, m in zip(data, mask))


def matches(pattern, data):
    if len(pattern) != 2 * len(data):
        return False
    return all(pattern[2 * i:2 * i + 2] in ("..", f"{b:02x}") for i, b in enumerate(data))


def main():
    analysis_path, cap, out_path = sys.argv[1:4]
    analysis = json.load(open(analysis_path))
    by_probe = {p["probe"]: p for p in analysis["probes"]}
    runs = load_runs(cap)
    probes = []
    for probe in sorted(runs):
        reps = runs[probe]
        first = recv_chunks(cap, reps[0])
        others = [recv_chunks(cap, r) for r in reps[1:]]
        resp = {r["step"]: r for r in by_probe.get(probe, {}).get("responses", [])}
        steps = []
        for k, (index, data, end) in enumerate(first):
            lengths = {len(data)} | {len(o[k][1]) for o in others if k < len(o)}
            windows = []
            r = resp.get(index)
            if r and r.get("messages"):
                windows = r["messages"][0].get("body", [])
            mask, notes = pattern_for(data, windows)
            variable = len(lengths) > 1
            if variable:
                mask = [True] * len(data)
            pat = render(data, mask)
            if not variable:
                for o in others:
                    if k < len(o) and not matches(pat, o[k][1]):
                        sys.exit(f"{probe} step {index}: repetition does not match the pattern")
            step = {"step": index, "expect": pat, "end": end}
            if notes:
                step["masked_windows"] = notes
            if variable:
                step["variable_length"] = sorted(lengths)
            steps.append(step)
        probes.append({
            "probe": probe,
            "service": reps[0]["target"]["service"],
            "outcome": reps[0]["outcome"]["kind"],
            # Wall-clock time of the first repetition: the replay runs the engine at this time,
            # so the high-order bytes of clock fields compare equal.
            "started_unix_ms": reps[0]["started_unix_ms"],
            "recv": steps,
        })
    doc = {
        "about": "Reference responses of the samba-4.22.11 lab reference to the smb probe set, "
                 "first repetition, bytes the reference varied masked as '..'. Generated by "
                 "scripts/make-replay-fixture.py; see PROVENANCE.md.",
        "capture": os.path.basename(os.path.normpath(cap)),
        "repetitions": len(next(iter(runs.values()))),
        "probes": probes,
    }
    with open(out_path, "w") as f:
        json.dump(doc, f, indent=0, separators=(",", ":"))
        f.write("\n")
    print(f"{len(probes)} probes, {sum(len(p['recv']) for p in probes)} recv steps -> {out_path}")


if __name__ == "__main__":
    main()
