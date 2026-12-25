#!/usr/bin/env python3
"""Drives a TAXII 2.1 server with the OASIS taxii2-client library and prints what it observed.

`conformance.py run URL` talks to the server at URL. `conformance.py reference` starts the
OASIS reference server (medallion) on a loopback port of this container and talks to that.
Both print one JSON object, {operation: observation}, that holds nothing specific to one
server (no timestamps the server chose, no status or page identifiers), so that the two can
be compared operation by operation.
"""
import json
import subprocess
import sys
import tempfile
import time

import requests
from taxii2client.v21 import Server, as_pages

USER = "tester"
PASSWORD = "conformance-password"
AUTH = (USER, PASSWORD)
MEDIA = "application/taxii+json;version=2.1"
OPEN = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
READ_ONLY = "52892447-4d7e-4f70-b94d-d7f22742ff63"
WRITE_ONLY = "64993447-4d7e-4f70-b94d-d7f22742ee63"
NOTHING = "75994447-4d7e-4f70-b94d-d7f22742dd63"


def ident(n):
    return "indicator--%08d-0000-4000-8000-000000000000" % n


def indicator(n, modified):
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": ident(n),
        "created": "2026-01-01T00:00:00.000Z",
        "modified": modified,
        "pattern": "[ipv4-addr:value = '192.0.2.%d']" % n,
        "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00Z",
    }


V1 = "2026-01-01T00:00:00.000Z"
# Later than V3 as text, earlier in time.
V2 = "2026-02-01T00:00:00Z"
V3 = "2026-02-01T00:00:00.500Z"


def short(object_id, version=None):
    n = object_id.split("--")[1][:8].lstrip("0") or "0"
    return n if version is None else "%s@%s" % (n, version)


def objects(envelope):
    return [short(o["id"], o.get("modified")) for o in envelope.get("objects", [])]


def records(manifest):
    return [
        [short(o["id"], o.get("version")), o.get("media_type")]
        for o in manifest.get("objects", [])
    ]


def observe(out, name, call):
    try:
        out[name] = call()
    except requests.exceptions.HTTPError as e:
        out[name] = {"http": e.response.status_code}
    except Exception as e:  # a client that cannot read the answer is a finding
        out[name] = {"client": type(e).__name__}


def raw(method, url, accept=MEDIA, **kw):
    r = requests.request(method, url, auth=AUTH, headers={"Accept": accept}, timeout=30, **kw)
    return {"http": r.status_code}


def drive(base):
    out = {}
    server = Server(base.rstrip("/") + "/taxii2/", user=USER, password=PASSWORD)
    observe(out, "discovery", lambda: [server.title != "", len(server.api_roots)])
    root = server.api_roots[0]
    observe(out, "api_root", lambda: [root.versions, root.max_content_length > 0])
    by_id = {c.id: c for c in root.collections}
    observe(
        out,
        "collections",
        lambda: sorted([c.id, c.can_read, c.can_write] for c in root.collections),
    )
    coll = by_id[OPEN]

    def add(*items):
        status = coll.add_objects({"objects": list(items)})
        time.sleep(0.02)  # a later date_added for what comes next
        seen = root.get_status(status.id)
        return [
            seen.status,
            seen.total_count,
            seen.success_count,
            seen.failure_count,
            seen.pending_count,
        ]

    observe(out, "add 1", lambda: add(indicator(1, V1)))
    observe(out, "add 2", lambda: add(indicator(2, V1)))
    observe(out, "add 3", lambda: add(indicator(3, V1)))
    observe(out, "add 1 v2", lambda: add(indicator(1, V2)))
    observe(out, "add 1 v3", lambda: add(indicator(1, V3)))
    observe(out, "add 4", lambda: add(indicator(4, V1)))
    observe(out, "add 5", lambda: add(indicator(5, V1)))
    observe(out, "add duplicate", lambda: add(indicator(2, V1)))

    observe(out, "objects", lambda: objects(coll.get_objects()))
    observe(out, "objects all", lambda: objects(coll.get_objects(version="all")))
    observe(out, "objects first", lambda: objects(coll.get_objects(version="first")))
    observe(
        out,
        "objects first,last",
        lambda: sorted(objects(coll.get_objects(version=["first", "last"]))),
    )
    observe(out, "objects version=V2", lambda: objects(coll.get_objects(version=V2)))
    observe(
        out,
        "objects version=V1,V3",
        lambda: sorted(objects(coll.get_objects(version=[V1, V3]))),
    )
    observe(out, "objects by id", lambda: objects(coll.get_objects(id=[ident(2), ident(4)])))
    observe(out, "objects by type", lambda: len(objects(coll.get_objects(type=["indicator"]))))
    observe(out, "objects other type", lambda: objects(coll.get_objects(type=["malware"])))
    observe(out, "objects spec 2.0", lambda: objects(coll.get_objects(spec_version="2.0")))
    observe(out, "objects spec 2.1", lambda: len(objects(coll.get_objects(spec_version="2.1"))))

    def pages(**kw):
        return [[objects(p), bool(p.get("more"))] for p in as_pages(coll.get_objects, 2, **kw)]

    observe(out, "pages", pages)
    observe(out, "pages all", lambda: pages(version="all"))

    def manifest_pages():
        return [
            [records(p), bool(p.get("more"))] for p in as_pages(coll.get_manifest, 3)
        ]

    observe(out, "manifest", lambda: records(coll.get_manifest()))
    observe(out, "manifest all", lambda: records(coll.get_manifest(version="all")))
    observe(out, "manifest pages", manifest_pages)

    def after_second():
        stamp = coll.get_manifest(version="all")["objects"][1]["date_added"]
        return objects(coll.get_objects(added_after=stamp, version="all"))

    observe(out, "added_after", after_second)

    def timestamps():
        stamp = coll.get_manifest()["objects"][0]["date_added"]
        status = coll.add_objects({"objects": [indicator(2, V1)]})
        return [len(stamp), len(status.request_timestamp)]

    observe(out, "timestamp precision", timestamps)

    observe(out, "object", lambda: objects(coll.get_object(ident(1))))
    observe(out, "object all", lambda: objects(coll.get_object(ident(1), version="all")))
    observe(out, "object filtered out", lambda: objects(coll.get_object(ident(1), spec_version="2.0")))
    observe(out, "object missing", lambda: objects(coll.get_object(ident(99))))
    observe(
        out,
        "object version never had",
        lambda: objects(coll.get_object(ident(1), version="2030-01-01T00:00:00Z")),
    )
    observe(out, "versions", lambda: coll.object_versions(ident(1)).get("versions"))

    def versions_paged():
        first = coll.object_versions(ident(1), limit=2)
        rest = coll.object_versions(ident(1), limit=2, next=first["next"])
        return [first["versions"], first["more"], rest["versions"], bool(rest.get("more"))]

    observe(out, "versions paged", versions_paged)
    observe(out, "versions missing", lambda: coll.object_versions(ident(99)).get("versions"))

    url = coll.url + "objects/"
    observe(out, "limit=0", lambda: raw("GET", url, params={"limit": "0"}))
    observe(out, "limit=x", lambda: raw("GET", url, params={"limit": "x"}))
    observe(out, "bad accept", lambda: raw("GET", url, accept="text/html"))
    observe(
        out,
        "no credentials",
        lambda: {"http": requests.get(url, headers={"Accept": MEDIA}, timeout=30).status_code},
    )

    # Deletion.
    def delete(n, **kw):
        coll.delete_object(ident(n), **kw)
        return "deleted"

    observe(out, "delete 1 v2", lambda: delete(1, version=V2))
    observe(out, "after delete 1 v2", lambda: coll.object_versions(ident(1)).get("versions"))
    observe(out, "get deleted version", lambda: objects(coll.get_object(ident(1), version=V2)))
    observe(out, "delete 3", lambda: delete(3))
    observe(out, "get deleted object", lambda: objects(coll.get_object(ident(3))))
    observe(out, "manifest after delete", lambda: records(coll.get_manifest(version="all")))
    observe(out, "delete 3 again", lambda: delete(3))
    observe(out, "delete all versions of 1", lambda: delete(1))
    observe(out, "after delete of 1", lambda: coll.object_versions(ident(1)).get("versions"))
    observe(out, "objects after delete", lambda: objects(coll.get_objects(version="all")))
    observe(out, "add 3 again", lambda: add(indicator(3, V1)))
    observe(out, "get 3 again", lambda: objects(coll.get_object(ident(3))))

    prefix = root.url + "collections/"
    for name, cid in (("read-only", READ_ONLY), ("write-only", WRITE_ONLY), ("no access", NOTHING)):
        target = prefix + cid + "/objects/"
        observe(out, name + " get", lambda target=target: raw("GET", target))
        observe(
            out,
            name + " delete",
            lambda target=target: raw("DELETE", target + ident(1) + "/"),
        )
    return out


def reference():
    collection = lambda cid, read, write: {
        "id": cid,
        "title": cid[:8],
        "can_read": read,
        "can_write": write,
        "media_types": ["application/stix+json;version=2.1"],
        "objects": [],
        "manifest": [],
    }
    data = {
        "/discovery": {"title": "reference", "api_roots": ["http://127.0.0.1:5000/api/"]},
        "api": {
            "information": {"title": "api", "versions": [MEDIA], "max_content_length": 1048576},
            "status": [],
            "collections": [
                collection(OPEN, True, True),
                collection(READ_ONLY, True, False),
                collection(WRITE_ONLY, False, True),
                collection(NOTHING, False, False),
            ],
        },
    }
    with tempfile.TemporaryDirectory() as tmp:
        with open(tmp + "/data.json", "w") as f:
            json.dump(data, f)
        config = {
            "backend": {
                "module": "medallion.backends.memory_backend",
                "module_class": "MemoryBackend",
                "filename": tmp + "/data.json",
            },
            "users": {USER: PASSWORD},
            "taxii": {"max_page_size": 100},
        }
        with open(tmp + "/config.json", "w") as f:
            json.dump(config, f)
        server = subprocess.Popen(
            ["medallion", "--port", "5000", tmp + "/config.json"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(100):
                try:
                    requests.get("http://127.0.0.1:5000/taxii2/", timeout=1)
                    break
                except requests.exceptions.ConnectionError:
                    time.sleep(0.1)
            return drive("http://127.0.0.1:5000")
        finally:
            server.kill()
            server.wait()


if __name__ == "__main__":
    result = reference() if sys.argv[1] == "reference" else drive(sys.argv[2])
    json.dump(result, sys.stdout, indent=1, sort_keys=True)
    print()
