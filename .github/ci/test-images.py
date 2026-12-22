#!/usr/bin/env python3
"""Prints the images the given test sources start, one per line.

usage: test-images.py FILE...

The store and API tests never pull: a job pulls what they name, so the list
cannot drift from the tests. Exits 1 when a file names none. Standard library
only.
"""

import pathlib
import re
import sys

images: list[str] = []
for file in sys.argv[1:]:
    found = re.findall(r'"([a-z0-9./_-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64})"', pathlib.Path(file).read_text())
    if not found:
        sys.exit(f"{file}: names no image by digest")
    images += [i for i in found if i not in images]
print("\n".join(images))
