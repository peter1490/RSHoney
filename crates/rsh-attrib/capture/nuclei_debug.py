#!/usr/bin/env python3
"""Turns the output of `nuclei -debug-req` into labelled HTTP requests (JSON lines).

Each line holds the template id that sent the request (the ground truth), the method, the
target, the headers in the order printed and the body (hex). The headers are those of Go's
request dump, not necessarily the byte order on the wire; template matching does not depend
on their order.

The engine writes the label and the request separately, so run it with one worker
(`-c 1 -bs 1 -pc 1`). A dump whose request line does not fit the URL of its label is dropped
and counted.

    python3 -I nuclei_debug.py <nuclei output> <out.jsonl>
"""

import json
import re
import sys
import urllib.parse

START = re.compile(rb"^\[INF\] \[([^\]]+)\] Dumped HTTP request for (.*?)\r?$")
# Any other line the engine writes itself ends a dump.
END = re.compile(rb"^\[(?:INF|WRN|ERR|DBG|FTL)\] |^\[[A-Za-z0-9_.:-]+\] \[[a-z]+\] ")
REQUEST = re.compile(rb"^([A-Za-z]+) (.*) HTTP/(\d\.\d)\r?$")
ANSI = re.compile(rb"\x1b\[[0-9;]*m")

MAX_DUMP = 1 << 20


def parse(block):
    while block and not block[0].strip():
        block = block[1:]
    if not block:
        return None
    m = REQUEST.match(block[0])
    if not m:
        return None
    headers = []
    i = 1
    while i < len(block):
        line = block[i].rstrip(b"\r")
        i += 1
        if not line:
            break
        name, sep, value = line.partition(b":")
        if sep:
            headers.append([name.decode("latin-1"), value.strip().decode("latin-1")])
    body = b"\n".join(block[i:])
    # The dump is followed by one blank line before the next log line.
    body = body.rstrip(b"\n")
    return {
        "method": m.group(1).decode("ascii"),
        "target": m.group(2).decode("latin-1"),
        "version": m.group(3).decode("ascii"),
        "headers": headers,
        "body": body[:MAX_DUMP].hex(),
    }


def decoded(part):
    """The path, percent-decoded as often as it was encoded (at most three times)."""
    part = part.split("?", 1)[0]
    for _ in range(3):
        part = urllib.parse.unquote(part)
    return part.rstrip("/")


def fits(url, target):
    """Whether the request target is that of the URL the engine named."""
    rest = url.split("://", 1)[-1]
    path = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    a = decoded(path)
    b = decoded(target)
    if "://" in b:
        b = "/" + b.split("://", 1)[1].split("/", 1)[1] if "/" in b.split("://", 1)[1] else ""
    # Unsafe raw requests are named by the base URL alone, or with the path repeated.
    return a == b or a == "" or (len(b) > 8 and b in a)


def main(src, dst):
    template = None
    url = ""
    block = []
    n = 0
    dropped = 0
    with open(src, "rb") as f, open(dst, "w", encoding="utf-8") as out:

        def flush():
            nonlocal n, dropped
            if template is None:
                return
            rec = parse(block)
            if not rec or not fits(url, rec["target"]):
                dropped += 1
            else:
                rec["template"] = template
                out.write(json.dumps(rec, sort_keys=True) + "\n")
                n += 1

        for raw in f:
            line = ANSI.sub(b"", raw.rstrip(b"\n"))
            m = START.match(line)
            if m:
                flush()
                template = m.group(1).decode("utf-8", "replace")
                url = m.group(2).decode("latin-1")
                block = []
            elif END.match(line):
                flush()
                template = None
                block = []
            elif template is not None and sum(map(len, block)) < MAX_DUMP:
                block.append(line)
        flush()
    print(f"{n} requests, {dropped} dumps dropped", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
