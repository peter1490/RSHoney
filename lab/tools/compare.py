#!/usr/bin/env python3
"""Compare what a tool reported for a reference and for a candidate.

    python3 -I lab/tools/compare.py <nmap|whatweb|nuclei|wpscan> <reference run dir> <candidate run dir>

A run directory is lab/out/tools/<tool>/<target>/<stamp>/. Only what a tool concluded is kept:
addresses, clocks, durations, counters and the requests it made are left out, and nothing else.
A certificate's dates belong to the installation that made it, so of them only the validity
period is compared, and a Date header a tool quotes is masked.
Exit 0: the same conclusions. Exit 3: they differ, and the differences are printed.
"""

import difflib
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

LAB_ADDRESS = re.compile(r"10\.231\.\d{1,3}\.\d{1,3}")
CERT_DATES = re.compile(
    r"Not valid before: (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\n"
    r"Not valid after:  (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)"
)
# Header lines as nmap quotes them in fingerprint-strings and as HTTP writes them.
# A line break may be quoted as the four characters \x0A, so that no word boundary precedes.
DATE_HEADER = re.compile(
    r"((?:(?<=\\x0A)|(?<![-\w]))[Dd]ate: )[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} [\d:]{8} GMT"
)


def validity(match):
    """The period a certificate is valid for, whenever it was issued."""
    try:
        begin, end = (datetime.fromisoformat(t) for t in match.groups())
    except ValueError:
        return match.group(0)
    return f"Validity: {(end - begin).total_seconds() / 86400:g} days"


def output(text):
    """A script's output without what belongs to the moment or the installation."""
    if text is None:
        return None
    return DATE_HEADER.sub(r"\1<date>", CERT_DATES.sub(validity, text))


def clean(value):
    """Lab addresses differ between a reference and a candidate by construction."""
    if isinstance(value, str):
        return LAB_ADDRESS.sub("<address>", value)
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    return value


def ordered(items):
    """A tool that runs requests concurrently reports them in any order."""
    return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))


def nmap(run):
    out = []
    for port in ET.parse(run / "nmap.xml").getroot().iter("port"):
        service = port.find("service")
        entry = {
            "port": port.get("portid"),
            "state": port.find("state").get("state"),
            "service": {} if service is None else {
                k: service.get(k)
                for k in ("name", "product", "version", "extrainfo", "tunnel", "method", "conf")
                if service.get(k)
            },
            "cpe": [] if service is None else [c.text for c in service.findall("cpe")],
            # ssl-date is the server's clock against the scanner's.
            "scripts": {
                s.get("id"): output(s.get("output"))
                for s in port.findall("script")
                if s.get("id") != "ssl-date"
            },
        }
        out.append(entry)
    return out


def whatweb(run):
    out = []
    for entry in json.loads((run / "whatweb.json").read_text()):
        plugins = {k: v for k, v in entry.get("plugins", {}).items() if k != "IP"}
        out.append(
            {"target": entry.get("target"), "status": entry.get("http_status"), "plugins": plugins}
        )
    return ordered(out)


def nuclei(run):
    path = run / "nuclei.jsonl"
    out = []
    for line in path.read_text().splitlines() if path.exists() else []:
        if not line.strip():
            continue
        e = json.loads(line)
        out.append(
            {
                k: e.get(k)
                for k in (
                    "template-id",
                    "matcher-name",
                    "extractor-name",
                    "type",
                    "matched-at",
                    "extracted-results",
                    "matcher-status",
                )
                if e.get(k) is not None
            }
        )
    for e in out:
        if "extracted-results" in e:
            e["extracted-results"] = sorted(e["extracted-results"])
    return ordered(out)


WPSCAN_DROPPED = {
    "banner",
    "start_time",
    "start_memory",
    "stop_time",
    "elapsed",
    "requests_done",
    "cached_requests",
    "data_sent",
    "data_sent_humanised",
    "data_received",
    "data_received_humanised",
    "used_memory",
    "used_memory_humanised",
    "target_ip",
    # The scanner's own host name, not the target's.
    "hostname",
}


def wpscan(run):
    doc = json.loads((run / "wpscan.json").read_text())
    return {k: v for k, v in doc.items() if k not in WPSCAN_DROPPED}


def main():
    readers = {"nmap": nmap, "whatweb": whatweb, "nuclei": nuclei, "wpscan": wpscan}
    if len(sys.argv) != 4 or sys.argv[1] not in readers:
        print(__doc__, file=sys.stderr)
        return 2
    read = readers[sys.argv[1]]
    docs = [
        json.dumps(clean(read(Path(d))), indent=1, sort_keys=True).splitlines() for d in sys.argv[2:]
    ]
    print(f"{sys.argv[1]}: reference {len(docs[0])} lines, candidate {len(docs[1])} lines", end=": ")
    if docs[0] == docs[1]:
        print("same")
        return 0
    print("different")
    for line in difflib.unified_diff(*docs, "reference", "candidate", lineterm="", n=2):
        print(line[:400])
    return 3


if __name__ == "__main__":
    sys.exit(main())
