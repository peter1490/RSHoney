"""Records what a newer nmap does against the reference, which the client image's own cannot
ask: nmap 7.95 as Debian ships it stops in its mssql library with a script error of its own
(mssql.lua), against this reference as against any other server, before it prints anything.

    python3 -B nmap_modern.py relay <host> <output file>   in the client image: a recording
                                                           relay on :1433, saved on SIGTERM

capture/run.sh runs nmap from an image of its own against the relay and puts what it printed
into the same file."""

import json
import os
import signal
import sys
import time

from relay import Relay


def main():
    host, path = sys.argv[2], sys.argv[3]
    relay = Relay(host, listen=("0.0.0.0", 1433))
    relay.label = "nmap798_scripts"

    def save(*_):
        relay.settle()
        meta = {
            "reference": os.environ.get("LAB_REFERENCE", "unknown"),
            "captured": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "client": "lab/refs/babelfish-5.4.0/capture/nmap_modern.py",
            "upstream": host,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"meta": meta, "conversations": relay.done}, f, indent=1)
            f.write("\n")
        sys.exit(0)

    signal.signal(signal.SIGTERM, save)
    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
