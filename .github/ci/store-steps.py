#!/usr/bin/env python3
"""Prints RSH_STORE_STEPS: every step of rsh-store's container tests but `load`.

usage: store-steps.py [CRATE_DIR]

clickhouse.rs, postgres.rs and s3.rs all run only the steps this variable names.
A list made from one of them switches the steps of the others off without a
word. Exits 1 when a file names no step. Standard library only.
"""

import pathlib
import re
import sys

FILES = ("clickhouse.rs", "postgres.rs", "s3.rs")
LEFT_OUT = {"load"}  # a performance test

crate = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "crates/rsh-store")
names: list[str] = []
for file in FILES:
    steps = re.findall(r'step!\(\s*"([^"]+)"', (crate / "tests" / file).read_text())
    if not steps:
        sys.exit(f"{file}: no step!(\"...\") found")
    names += [s for s in steps if s not in names and s not in LEFT_OUT]
print(",".join(names))
