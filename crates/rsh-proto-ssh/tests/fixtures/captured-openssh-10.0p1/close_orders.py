#!/usr/bin/env python3
"""Tallies the order of the messages that end a session on the reference, and writes
close-orders.json.

    close_orders.py ORDERS_LOG PROBE_DIR > close-orders.json

ORDERS_LOG is what close_orders.sh printed. PROBE_DIR holds the `lab_probe` output of the
`exec` and `session-requests` scenarios against the same reference.

The persona needs one weight per first message: CHANNEL_EOF, or `exit-status`.
"""
import collections, datetime, json, re, sys

EOF_FIRST, EXIT_FIRST = "eof_first", "exit_status_first"


def client_runs(path):
    """Orders per run name, from the client's DEBUG3 output."""
    runs = collections.defaultdict(collections.Counter)
    name, seq, started = None, [], False
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("=== exit"):
            server = [s for s in seq if s != "c:eof"]
            if started and server:
                runs[name][" ".join(server)] += 1
        elif line.startswith("=== "):
            name, seq, started = line[4:], [], False
        elif "request accepted on channel" in line:
            started = True
        elif name and started:
            got = re.search(r"receive packet: type (9[6-8])", line)
            if got:
                seq.append({"96": "EOF", "97": "CLOSE", "98": "REQUEST"}[got.group(1)])
            elif "rtype exit-status" in line and seq:
                seq[-1] = "exit-status"
            elif "rtype eow@openssh.com" in line and seq:
                seq[-1] = "eow"
            elif "send eof" in line and "c:eof" not in seq:
                seq.append("c:eof")
    return runs


def probe_runs(path):
    """Orders of one `lab_probe` scenario file."""
    orders = collections.Counter()
    for run in json.load(open(path))["runs"]:
        seq = []
        for e in run["entries"]:
            if e["dir"] != "s" or e["kind"] != "packet":
                continue
            if e["msg"] in (96, 97):
                seq.append({96: "EOF", 97: "CLOSE"}[e["msg"]])
            elif e["msg"] == 98:
                payload = bytes.fromhex(e["payload"])
                for name in (b"exit-status", b"eow@openssh.com"):
                    if name in payload:
                        seq.append(name.decode())
        orders[" ".join(seq)] += 1
    return orders


def first(order):
    steps = order.split()
    return EOF_FIRST if steps.index("EOF") < steps.index("exit-status") else EXIT_FIRST


def main(log, probes):
    client = client_runs(log)
    runs = {
        "ssh client, exec, stdin /dev/null": client["exec"],
        "ssh client, pty, stdin /dev/null": client["pty"],
        "ssh client, exec, stdin closed after 1 s": client["late-exec"],
        "ssh client, pty, stdin closed after 1 s": client["late-pty"],
        "lab_probe exec (no client EOF)": probe_runs(probes + "/exec.json"),
        "lab_probe session-requests (pty)": probe_runs(probes + "/session-requests.json"),
    }
    weights = [
        ({"pty": False, "client_eof_within_ms": 100}, ["ssh client, exec, stdin /dev/null"]),
        ({"pty": False, "client_eof": False},
         ["ssh client, exec, stdin closed after 1 s", "lab_probe exec (no client EOF)"]),
        ({"pty": True},
         ["ssh client, pty, stdin /dev/null", "ssh client, pty, stdin closed after 1 s",
          "lab_probe session-requests (pty)"]),
    ]
    out = {
        "schema": "rsh-proto-ssh close orders 1",
        "captured": datetime.date.today().isoformat(),
        "runs": {k: dict(sorted(v.items())) for k, v in runs.items()},
        "weights": [],
    }
    for when, names in weights:
        count = {EOF_FIRST: 0, EXIT_FIRST: 0}
        for n in names:
            for order, times in runs[n].items():
                count[first(order)] += times
        out["weights"].append({"when": when, **count, "runs": names})
    json.dump(out, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
