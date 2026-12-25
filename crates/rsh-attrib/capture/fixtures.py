#!/usr/bin/env python3
"""Samples the records of extract.py into the fixtures of tests/fixtures/captured-tools.

Usage: python3 -I fixtures.py <all.jsonl> <out dir> <run>...

One file per run. Records are copied unchanged (fields the test does not read are left
out). Only requests for the rig's own paths are taken, so that no word list or payload
database of a tool is copied into the repository.
"""
import collections
import json
import os
import re
import sys

RIG_PATHS = re.compile(
    r"^(/|/robots\.txt|/favicon\.ico|/login|/admin|/private/|/item|/upload|/\.git/HEAD"
    r"|/nikto-test-[A-Za-z0-9]+\.html|/nmaplowercheck[0-9]+)(\?(id|url)=[0-9]+)?$"
)
MAX_HTTP = 6
MAX_OTHER = 4
MAX_BODY_HEX = 80


def head_parts(head):
    lines = re.split(r"\r?\n", head)
    request = lines[0].split(" ")
    headers = [l.partition(":")[::2] for l in lines[1:] if l]
    return request, [(n, v.strip()) for n, v in headers]


def http_sample(records, paths):
    """Distinct shapes first: method, header names and the values signatures read."""
    seen, out = set(), []
    for r in records:
        request, headers = head_parts(r["head"])
        if len(request) < 3 or len(r.get("body", "")) > MAX_BODY_HEX:
            continue
        if not paths.match(request[1]):
            continue
        shape = (
            request[0],
            tuple(n for n, _ in headers),
            tuple(v for n, v in headers
                  if n.lower() in ("user-agent", "accept-encoding", "connection", "origin")),
        )
        if shape not in seen:
            seen.add(shape)
            out.append(r)
    return out[:MAX_HTTP]


def distinct(records, key, limit):
    counts = collections.Counter(key(r) for r in records)
    first = {}
    for r in records:
        first.setdefault(key(r), r)
    return [first[k] for k, _ in counts.most_common(limit)]


def printable(lines):
    return all(all(32 <= ord(c) < 127 for c in line) for line in lines)


def main():
    source, out, runs = sys.argv[1], sys.argv[2], sys.argv[3:]
    by_run = collections.defaultdict(list)
    with open(source, encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            by_run[r["run"]].append(r)
    os.makedirs(out, exist_ok=True)
    for run in runs:
        records = by_run[run]
        of = lambda kind: [r for r in records if r["kind"] == kind]
        http = http_sample(of("http"), RIG_PATHS)
        if not http and run.startswith(("nuclei", "ffuf")):
            # nuclei's templates are MIT and ffuf's words are capture/paths.txt.
            http = http_sample(of("http"), re.compile("^/"))
        kept = list(http)
        kept += distinct(of("tls"), lambda r: r.get("ja4"), MAX_OTHER)
        kept += distinct(of("ssh"), lambda r: (r["ident"], r.get("hassh")), MAX_OTHER)
        kept += distinct([r for r in of("line") if printable(r["lines"])],
                         lambda r: tuple(r["lines"]), MAX_OTHER)
        kept.sort(key=lambda r: (r["t_ms"], r["stream"], r.get("n", 0)))
        keys = ("run", "kind", "t_ms", "head", "body", "ident", "hassh", "ja4", "lines")
        with open(os.path.join(out, run + ".jsonl"), "w", encoding="utf-8") as fh:
            for r in kept:
                fh.write(json.dumps({k: r[k] for k in keys if k in r}, sort_keys=True) + "\n")
        print(f"{run}: {len(kept)} of {len(records)} records", file=sys.stderr)


if __name__ == "__main__":
    main()
