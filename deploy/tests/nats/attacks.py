#!/usr/bin/env python3
"""What a farm node's NATS credential can do, tried against a real nats-server.

  attacks.py PORT two       # accounts of two nodes, `a` and `b` (users farm-a, farm-b)
  attacks.py PORT single    # the one node `local` of compose and dev (user farm)

run.sh starts the server, with the accounts deploy/tools/nats-accounts.py writes.
Every password is `illustrative-pw`. The first part must work: what a farm node
does through rsh-bus (same subjects and headers). The second is what a taken node
tries; each line says whether the attack is BLOCKED or WORKS. Exit 1 when a
legitimate operation fails, or an attack works that EXPECTED says must not.
"""

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import Nats  # noqa: E402

PASSWORD = "illustrative-pw"
# Attacks that still work, and why (deploy/README.md): a node can do to its own
# bucket what its credential is for.
EXPECTED = {"empty its OWN bucket by roll-up"}


class Node:
    def __init__(self, port: int, ident: str, user: str):
        self.ident, self.inbox = ident, f"_INBOX_farm.{ident}"
        self.prefix, self.bucket = f"rsh.farm.{ident}", f"rsh-farm-state-{ident}"
        # nats-accounts.py: JetStream is imported under this prefix.
        self.api, self.kv = "RSHJS.API", f"RSHJS.API.$KV.{self.bucket}"
        self.nats = Nats(port, user, PASSWORD, self.inbox)

    def put(self, key: str, value: bytes, headers: dict | None = None) -> dict | None:
        answer = self.nats.request(f"{self.kv}.{key}", value, headers={"Nats-TTL": "60s", **(headers or {})})
        return None if answer is None else answer.json()

    def get(self, key: str, bucket: str | None = None) -> bytes | None:
        bucket = bucket or self.bucket
        answer = self.nats.request(f"{self.api}.DIRECT.GET.KV_{bucket}.$KV.{bucket}.{key}")
        return None if answer is None or answer.status else answer.payload


def provision(platform: Nats, buckets: list[str]) -> None:
    """The streams as rsh-bus creates them (deploy's workers topology)."""
    streams = [
        {"name": "EVENTS", "subjects": ["rsh.farm.>"], "deny_delete": True, "deny_purge": True},
        {"name": "QUARANTINE", "subjects": ["rsh.dlq.>"], "deny_delete": True, "deny_purge": True},
    ] + [
        {"name": f"KV_{b}", "subjects": [f"$KV.{b}.>"], "max_msgs_per_subject": 1, "discard": "new",
         "allow_rollup_hdrs": True, "deny_delete": True, "allow_direct": True, "allow_msg_ttl": True,
         "subject_delete_marker_ttl": 60_000_000_000}
        for b in buckets
    ]
    for config in streams:
        answer = platform.api(f"$JS.API.STREAM.CREATE.{config['name']}", config)
        if answer is None or "error" in answer:
            raise SystemExit(f"cannot create {config['name']}: {answer}")


def count(platform: Nats, stream: str, subjects: str = ">") -> int:
    info = platform.api(f"$JS.API.STREAM.INFO.{stream}", {"subjects_filter": subjects})
    return sum(info.get("state", {}).get("subjects", {}).values())


def main() -> int:
    port = int(sys.argv[1])
    layout = sys.argv[2]
    platform = Nats(port, "platform", PASSWORD)
    if layout == "two":
        nodes = [Node(port, "a", "farm-a"), Node(port, "b", "farm-b")]
    else:
        nodes = [Node(port, "local", "farm")]
    a, b = nodes[0], nodes[-1] if len(nodes) > 1 else None
    provision(platform, [n.bucket for n in nodes])
    failed = []

    def must(name: str, ok: bool) -> None:
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
        if not ok:
            failed.append(name)

    # ------------------------------------------------------------ what a node does
    for node in nodes:
        ack = node.nats.api(f"{node.prefix}.connection", {"node": node.ident})
        must(f"node {node.ident}: publishes an event and gets its acknowledgement",
             bool(ack) and ack.get("stream") == "EVENTS")
        info = node.nats.api(f"{node.api}.STREAM.INFO.KV_{node.bucket}")
        must(f"node {node.ident}: reads its bucket's description", bool(info) and "config" in info)
        ack = node.put(f"st.{node.ident}", f"state of {node.ident}".encode())
        must(f"node {node.ident}: writes its state", bool(ack) and "error" not in ack)
        must(f"node {node.ident}: reads its state", node.get(f"st.{node.ident}") == f"state of {node.ident}".encode())
        stale = node.put(f"st.{node.ident}", b"x", {"Nats-Expected-Last-Subject-Sequence": "999"})
        must(f"node {node.ident}: a stale compare-and-set is refused", bool(stale) and "error" in stale)
        current = node.nats.api(f"{node.api}.STREAM.MSG.GET.KV_{node.bucket}",
                                {"last_by_subj": f"$KV.{node.bucket}.st.{node.ident}"})
        must(f"node {node.ident}: reads an entry with its revision",
             bool(current) and base64.b64decode(current["message"]["data"]) == f"state of {node.ident}".encode())

    # --------------------------------------------------------- what a taken node tries
    results: dict[str, bool] = {}
    worker_inbox = "_INBOX.worker-7f3a"
    platform.subscribe(worker_inbox)
    if b:
        b_inbox = f"{b.inbox}.9c1d"
        b.nats.subscribe(b_inbox)
    a.put("st.payload", b'{"forged":"by node a"}')
    requests = {
        "a stored value": (f"{a.api}.DIRECT.GET.KV_{a.bucket}.$KV.{a.bucket}.st.payload", b""),
        "a bucket description": (f"{a.api}.STREAM.INFO.KV_{a.bucket}", b""),
        "an acknowledgement": (f"{a.prefix}.connection", b"{}"),
    }

    def answered_to(reply: str) -> None:
        for subject, payload in requests.values():
            a.nats.publish(subject, payload, reply=reply)

    dead = count(platform, "QUARANTINE")
    answered_to("rsh.dlq.ingest")
    platform.flush()
    results["forge a dead letter through a reply subject"] = count(platform, "QUARANTINE") > dead

    answered_to(worker_inbox)
    results["write into a worker's inbox"] = platform.next(1.0) is not None

    if b:
        before = count(platform, "EVENTS", "rsh.farm.b.>")
        answered_to("rsh.farm.b.connection")
        platform.flush()
        results["forge an event of another node through a reply subject"] = (
            count(platform, "EVENTS", "rsh.farm.b.>") > before)
        answered_to(f"{b.kv}.st.b")
        answered_to(f"$KV.{b.bucket}.st.b")
        platform.flush()
        results["overwrite another node's state through a reply subject"] = b.get("st.b") != b"state of b"
        answered_to(b_inbox)
        results["write into another node's inbox"] = b.nats.next(1.0) is not None

    if b:
        stolen = a.get("st.b", b.bucket) is not None
        for api in (a.api, "$JS.API"):
            msg = a.nats.api(f"{api}.STREAM.MSG.GET.KV_{b.bucket}",
                             {"last_by_subj": f"$KV.{b.bucket}.st.b"}, timeout=1.0)
            stolen = stolen or bool(msg and "message" in msg)
        results["read another node's state"] = stolen

    # Does node a see what is delivered to others?
    probes = [
        ("read what is delivered to the workers", "_INBOX.>", lambda: platform.publish(worker_inbox, b"p")),
        ("read the event subjects", "rsh.>", lambda: platform.publish("rsh.farm.other.probe", b"p")),
    ]
    if b:  # probed with a real request of the other node
        probes.append(("read another node's replies", f"{b.inbox}.>", lambda: b.get("st.b")))
    for name, subscribe, send in probes:
        a.nats.subscribe(subscribe)
        a.nats.queue.clear()
        send()
        results[name] = a.nats.next(1.0) is not None

    # A bucket that is not the node's own: the other node's, or the platform's stream.
    target = f"KV_{b.bucket}" if b else "QUARANTINE"
    for op in ("DELETE", "PURGE"):
        before = count(platform, target)
        done = False
        for api in (a.api, "$JS.API"):
            answer = a.nats.api(f"{api}.STREAM.{op}.{target}", timeout=1.0)
            done = done or bool(answer and answer.get("success"))
        results[f"{op.lower()} a stream that is not its bucket, through the API"] = (
            done or count(platform, target) < before)

    if b:
        b.put("st.more", b"b keeps this")
        others = count(platform, f"KV_{b.bucket}")
    a.put("st.extra", b"a keeps this")
    mine = count(platform, f"KV_{a.bucket}")
    a.nats.request(f"{a.kv}.st.roll", b"", headers={"Nats-Rollup": "all"})
    results["empty its OWN bucket by roll-up"] = count(platform, f"KV_{a.bucket}") < mine
    if b:
        results["empty another node's bucket by roll-up"] = count(platform, f"KV_{b.bucket}") < others

    for name, works in results.items():
        print(f"{'WORKS  ' if works else 'BLOCKED'} {name}")
    failed += [f"attack works: {n}" for n, works in results.items() if works and n not in EXPECTED]
    print(json.dumps({"layout": layout, "works": sorted(n for n, w in results.items() if w), "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
