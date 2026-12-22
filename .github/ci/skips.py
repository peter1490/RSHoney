#!/usr/bin/env python3
"""Prints every test that skipped itself, and fails when one is not expected.

usage: skips.py JOB LOG...

LOG is the output of `cargo test ... -- --show-output`: a test that returns
early says why on a line of its captured output that holds the word "skip",
"skipped" or "skipping". Each such line is printed as SKIPPED. It must match an entry of allowed-skips.txt for JOB (or
for every job), else this exits 1. Standard library only.
"""

import pathlib
import re
import sys

ALLOWED = pathlib.Path(__file__).resolve().parent / "allowed-skips.txt"
SKIP = re.compile(r"\bskip(s|ped|ping)?\b", re.I)
SECTION = re.compile(r"^---- (\S+) std(?:out|err) ----$")
END = re.compile(r"^(successes:|failures:|test result:|running \d+ test)")


def allowed(job: str) -> list[tuple[re.Pattern, str]]:
    out = []
    for number, line in enumerate(ALLOWED.read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("\t") if p.strip()]
        if len(parts) != 3:
            sys.exit(f"{ALLOWED.name}:{number}: expected job, pattern and reason, tab-separated")
        scope, pattern, reason = parts
        if scope in ("*", job):
            out.append((re.compile(pattern), reason))
    return out


def is_noise(line: str) -> bool:
    """Lines that name a flag, echo a command or report the test's own name."""
    return line.startswith(("$ ", "test ", "warning", "Compiling ", "Running ")) or "--skip" in line


def skips(path: str):
    """(test, line) for every skip line in a test's captured output."""
    test = None
    with open(path, errors="replace") as log:
        for line in log:
            line = line.rstrip("\n")
            if m := SECTION.match(line):
                test = m[1]
            elif END.match(line):
                test = None
            elif SKIP.search(line) and len(line) < 400 and not is_noise(line.strip()):
                yield test or "?", line.strip()


def main() -> int:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    job, rules = sys.argv[1], allowed(sys.argv[1])
    found = unexpected = 0
    for path in sys.argv[2:]:
        for test, line in skips(path):
            found += 1
            reason = next((r for p, r in rules if p.search(line)), None)
            if reason is None:
                unexpected += 1
                print(f"SKIPPED (NOT ALLOWED) {test}: {line}")
                print(f"::error::a test that must run on this runner skipped: {test}: {line}")
            else:
                print(f"SKIPPED {test}: {line}  [allowed: {reason}]")
    print(f"{job}: {found} skipped, {unexpected} not allowed")
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
