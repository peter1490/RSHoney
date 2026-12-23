"""End-to-end checks of the local demo (`demo.sh e2e`, after `demo.sh up`).

Runs the scripted attack while following the API's live session stream, then checks through
the API, with the dev API key, that the platform saw it all. One line per check:

    PASS  <name>  <detail>
    FAIL  <name>  <detail>
    GAP   <name>  <reason>      (a known gap of the platform: reported, not failed)

Exit status 1 when any check fails. Talks to 127.0.0.1 only.
"""

import base64
import datetime
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack  # noqa: E402
import demolib  # noqa: E402

RUN = demolib.run_dir()
E = os.environ
API = "http://" + E.get("DEMO_API_LISTEN", "127.0.0.1:8081")
FARM_DATA_WAIT = float(E.get("DEMO_E2E_WAIT_SECS", "120"))
WEB_DECOY = "dcy_01m9ytw77he23s75kdrpbnnnv8"
PROTOCOLS = ["http", "ssh", "ftp", "redis", "smtp", "postgresql", "mysql"]
# Known gaps: check name -> reason. A check listed here that fails is reported as GAP.
KNOWN_GAPS = {
    "credentials.one_record_per_attempt": (
        "rsh-proto-mysql records the response a client sends before an AuthSwitchRequest as an "
        "attempt of its own (session.rs, capture_initial), so one MySQL login that switches "
        "plugin counts twice. Both secrets are kept on purpose; only the count is doubled"
    ),
}

results = []


def report(status, name, detail):
    if status == "FAIL" and name in KNOWN_GAPS:
        status, detail = "GAP", f"{KNOWN_GAPS[name]} ({detail})"
    results.append((status, name, detail))
    print(f"{status:5} {name:34} {detail}", flush=True)


def check(name, fn):
    try:
        ok, detail = fn()
        report("PASS" if ok else "FAIL", name, detail)
        return ok
    except Exception as e:  # noqa: BLE001 - a broken check is a failed check, with its reason
        report("FAIL", name, f"{type(e).__name__}: {e}")
        return False


def iso(t):
    return t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_ts(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


# --- live stream ---------------------------------------------------------------------------------

class LiveFollower(threading.Thread):
    """Follows GET /api/v1/live/sessions (server-sent events) on a plain socket."""

    def __init__(self, token):
        super().__init__(daemon=True)
        self.token = token
        self.events = []  # (monotonic, event)
        self.stop = threading.Event()
        self.error = None
        self.connected = threading.Event()

    def run(self):
        host, port = E.get("DEMO_API_LISTEN", "127.0.0.1:8081").rsplit(":", 1)
        try:
            s = socket.create_connection((host, int(port)), timeout=10)
            s.sendall(
                (f"GET /api/v1/live/sessions HTTP/1.1\r\nHost: {host}:{port}\r\n"
                 f"Authorization: Bearer {self.token}\r\nAccept: text/event-stream\r\n\r\n").encode()
            )
            s.settimeout(1.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += s.recv(4096)
            head, _, rest = buf.partition(b"\r\n\r\n")
            status = head.split(b"\r\n", 1)[0]
            if b" 200 " not in status:
                self.error = status.decode("latin-1")
                return
            chunked = b"transfer-encoding: chunked" in head.lower()
            self.connected.set()
            raw, body = rest, b""
            while not self.stop.is_set():
                if chunked:
                    while True:
                        line_end = raw.find(b"\r\n")
                        if line_end < 0:
                            break
                        size = int(raw[:line_end].split(b";")[0] or b"0", 16)
                        if len(raw) < line_end + 2 + size + 2:
                            break
                        body += raw[line_end + 2: line_end + 2 + size]
                        raw = raw[line_end + 2 + size + 2:]
                else:
                    body, raw = body + raw, b""
                while b"\n\n" in body:
                    block, _, body = body.partition(b"\n\n")
                    data = b"\n".join(x[5:].lstrip() for x in block.split(b"\n") if x.startswith(b"data:"))
                    if data:
                        try:
                            self.events.append((time.monotonic(), json.loads(data)))
                        except ValueError:
                            pass
                try:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    raw += chunk
                except socket.timeout:
                    continue
            s.close()
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"


# --- recordings ----------------------------------------------------------------------------------

def pcap_client_streams(data):
    """Client-to-server payload of every TCP conversation in a pcapng file, in file order.
    The client is the side that sent the first SYN without ACK."""
    if len(data) < 12:
        raise ValueError("not a pcapng file")
    bo = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    links, convs, clients, i = [], {}, {}, 0
    while i + 12 <= len(data):
        btype, blen = struct.unpack_from(bo + "II", data, i)
        if blen < 12 or i + blen > len(data):
            break
        body = data[i + 8: i + blen - 4]
        if btype == 1:
            links.append(struct.unpack_from(bo + "H", body, 0)[0])
        elif btype == 6:
            iface, _, _, caplen, _ = struct.unpack_from(bo + "IIIII", body, 0)
            pkt = body[20: 20 + caplen]
            link = links[iface] if iface < len(links) else 101
            if link == 1:
                pkt = pkt[14:]
            elif link == 0:
                pkt = pkt[4:]
            seg = None
            if pkt and pkt[0] >> 4 == 4 and len(pkt) >= 20 and pkt[9] == 6:
                ihl = (pkt[0] & 15) * 4
                total = struct.unpack_from("!H", pkt, 2)[0]
                src, dst, seg = pkt[12:16], pkt[16:20], pkt[ihl:total]
            elif pkt and pkt[0] >> 4 == 6 and len(pkt) >= 40 and pkt[6] == 6:
                plen = struct.unpack_from("!H", pkt, 4)[0]
                src, dst, seg = pkt[8:24], pkt[24:40], pkt[40:40 + plen]
            if seg and len(seg) >= 20:
                sport, dport = struct.unpack_from("!HH", seg, 0)
                off = (seg[12] >> 4) * 4
                flags = seg[13]
                a, b = (src, sport), (dst, dport)
                key = tuple(sorted([a, b]))
                if flags & 0x02 and not flags & 0x10:
                    clients.setdefault(key, a)
                convs.setdefault(key, []).append((a, seg[off:]))
        i += blen
    out = []
    for key, pkts in convs.items():
        client = clients.get(key)
        if client is None:
            continue
        out.append(b"".join(p for side, p in pkts if side == client))
    return out


def download(api, sha):
    status, headers, body = api.request("GET", f"/api/v1/objects/{sha}", raw=True, headers={"Accept": "*/*"})
    if hashlib.sha256(body).hexdigest() != sha:
        raise ValueError(f"object {sha[:12]}: downloaded bytes do not hash to the requested digest")
    return body


def recording_streams(api, session, cache):
    sid = session["id"]
    if sid in cache:
        return cache[sid]
    manifest_bytes = download(api, session["capture_sha256"])
    manifest = json.loads(manifest_bytes)
    if manifest.get("session_id") not in (None, sid):
        raise ValueError(f"manifest names session {manifest.get('session_id')}, not {sid}")
    streams = []
    for art in manifest.get("artifacts", []):
        if str(art.get("name", "")).startswith("wire") and art.get("sha256"):
            streams.extend(pcap_client_streams(download(api, art["sha256"])))
    cache[sid] = (manifest, streams)
    return cache[sid]


# --- main ------------------------------------------------------------------------------------------

def main():
    key = demolib.read_secret(os.path.join(RUN, "api-key"))
    api = demolib.Api(API, key)
    print(f"demo e2e against {API} (dev API key {os.path.join(RUN, 'api-key')})")

    follower = LiveFollower(key)
    follower.start()
    follower.connected.wait(10)
    print("running the attack (deploy/dev/demo/attack) while following the live stream...")
    t0 = time.monotonic()
    manifest, path = attack.run()
    t1 = time.monotonic()
    started = parse_ts(manifest["started_at"]) - datetime.timedelta(seconds=2)
    window = iso(started)
    print(f"attack {manifest['run_id']} done in {t1 - t0:.1f} s; manifest {path}")

    ports = {p: attack.PORTS[p] for p in PROTOCOLS}

    def run_sessions():
        return api.list_all("/api/v1/sessions", **{"from": window})

    def complete():
        ss = run_sessions()
        by_port = {}
        for s in ss:
            by_port.setdefault(s.get("destination_port"), []).append(s)
        want = all(any(x.get("capture_sha256") for x in by_port.get(p, [])) for p in ports.values())
        trips = api.list_all("/api/v1/honeytokens/trips", **{"from": window}) if manifest.get("honeytoken") else [1]
        return ss if want and trips else None

    print(f"waiting for the pipeline (at most {FARM_DATA_WAIT:.0f} s)...")
    sessions = demolib.wait_for("sessions", complete, FARM_DATA_WAIT, 3) or run_sessions()
    # Sessions still open keep growing; one more pass after the inactivity window.
    time.sleep(3)
    sessions = run_sessions()
    follower.stop.set()

    # Live stream: a session of the demo decoys delivered while the attack ran.
    def live():
        if follower.error:
            return False, f"stream error: {follower.error}"
        during = [e for (t, e) in follower.events if t0 <= t <= t1 + 1 and (e.get("session") or {}).get("destination_port") in ports.values()]
        return bool(during), f"{len(during)} session events while the attack ran ({len(follower.events)} in all)"
    check("live.stream_during_attack", live)

    # A capture of a session with a credential holds the password as the attacker sent it: refused
    # to the development key, served to a person of the intel role (the grant adds no role)
    # while an administrator's grant lasts.
    recorded = [s for s in sessions if s.get("capture_sha256") and s.get("credential_count")]

    def withheld():
        if not recorded:
            return False, "no recorded session with a credential"
        try:
            recording_streams(api, recorded[0], {})
            return False, f"the capture of {recorded[0]['id']} was served without a grant"
        except demolib.ApiError as e:
            return e.status == 403 and e.code() == "grant_required", f"refused: HTTP {e.status} {e.code()} (session {recorded[0]['id']})"
    check("recording.withheld_without_grant", withheld)

    admin = demolib.Api(API, demolib.oidc_login(API, "admin@rsh-dev.test"))
    intel = demolib.Api(API, demolib.oidc_login(API, "intel@rsh-dev.test"))
    grant = admin.post("/api/v1/admin/grants", {
        "principal": intel.get("/api/v1/auth/whoami")["id"],
        "permission": "credentials.cleartext",
        "reason": "local demo: compare the recordings with what the attack sent",
        "expires_at": iso(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)),
    })

    cache = {}
    for proto in PROTOCOLS:
        port = ports[proto]
        mine = [s for s in sessions if s.get("destination_port") == port]

        def has_sessions(mine=mine, proto=proto):
            rec = [s for s in mine if s.get("capture_sha256")]
            return bool(mine), f"{len(mine)} session(s) on port {ports[proto]}, {len(rec)} with a recording"
        check(f"session.{proto}", has_sessions)

        sent = [c for c in manifest["connections"] if c["protocol"] == proto]

        def recording(mine=mine, sent=sent, proto=proto):
            rec = [s for s in mine if s.get("capture_sha256")]
            if not rec:
                return False, "no session with a recording"
            seen = []
            for s in rec:
                _, streams = recording_streams(intel, s, cache)
                seen.extend(streams)
            if proto == "ssh":
                hits = [x for x in seen if x.startswith(b"SSH-2.0-")]
                return bool(hits), f"{len(rec)} recordings downloaded; {len(hits)} client streams open with the client's SSH-2.0 identification (encrypted after it)"
            if not sent:
                return False, "the attack recorded no exact bytes for this protocol"
            matched = sum(1 for c in sent if base64.b64decode(c["sent_b64"]) in seen)
            return matched == len(sent), f"{len(rec)} recordings downloaded; {matched}/{len(sent)} connections' bytes found exactly as sent"
        check(f"recording.{proto}", recording)

    def grant_ends():
        admin.request("DELETE", f"/api/v1/admin/grants/{grant['id']}", headers={"If-Match": grant["etag"]})
        try:
            recording_streams(intel, recorded[0], {})
            return False, "the capture is still served after the grant was revoked"
        except demolib.ApiError as e:
            return e.status == 403, f"revoked, then refused: HTTP {e.status} {e.code()}"
    check("recording.withheld_after_grant", grant_ends)

    # Credentials: every attempt the attack made, captured with its outcome.
    attempts = api.list_all("/api/v1/credentials/attempts", **{"from": window})

    def credentials():
        pool = [a for a in attempts if a.get("secret_kind") != "none"]
        # Correct guesses must be captured as accepted, wrong ones as anything else. The scrubber
        # also redacts a user name equal to the password (ubuntu/ubuntu), so match exact user
        # names first and only then let a guess take a "[redacted]" record.
        wanted = sorted(manifest["credentials"], key=lambda c: not c["correct"])
        unmatched = []
        for names in (lambda c: (c["username"],), lambda c: ("[redacted]",)):
            unmatched = []
            for c in wanted:
                for a in pool:
                    if a["service"] == c["protocol"] and a["username"] in names(c) and (
                        (a["result"] == "accepted") == bool(c["correct"])
                    ):
                        pool.remove(a)
                        break
                else:
                    unmatched.append(c)
            wanted = unmatched
        missing = [f"{c['protocol']}:{c['username']}{'' if c['correct'] else ' (wrong)'}" for c in unmatched]
        return not missing, f"{len(manifest['credentials'])} attempts made, {len(attempts)} captured" + (f"; missing {missing}" if missing else "")
    check("credentials.captured", credentials)

    def one_record_per_attempt():
        # Per protocol, attempts that carry a secret: one record per attempt the attack made.
        # Secret-less records are protocol messages, not guesses (an SSH client's `none` probe).
        made, got, probes = {}, {}, {}
        for c in manifest["credentials"]:
            made[c["protocol"]] = made.get(c["protocol"], 0) + 1
        for a in attempts:
            bucket = probes if a.get("secret_kind") == "none" else got
            bucket[a["service"]] = bucket.get(a["service"], 0) + 1
        off = {p: (made.get(p, 0), got.get(p, 0)) for p in set(made) | set(got) if made.get(p, 0) != got.get(p, 0)}
        detail = ", ".join(f"{p} {got.get(p, 0)}/{n}" for p, n in sorted(made.items()))
        detail += "; secret-less probes " + (", ".join(f"{p}={n}" for p, n in sorted(probes.items())) or "none")
        if off:
            detail += "; differs: " + ", ".join(f"{p} made {m}, recorded {g}" for p, (m, g) in sorted(off.items()))
        return not off, detail
    check("credentials.one_record_per_attempt", one_record_per_attempt)

    # Credential intelligence: what the workers' credentials stage concluded, served by the API
    # on the store back end (illustrative directory, default list and planted credential).
    def patterns():
        items = api.list_all("/api/v1/credentials/patterns")
        kinds = sorted({p["kind"] for p in items})
        defaults = [p for p in items if p["kind"] == "default_credentials" and "admin" in p.get("usernames", [])]
        reuse = [p for p in items if p["kind"] == "credential_reuse"]
        return bool(defaults and reuse), f"{len(items)} pattern(s): {', '.join(kinds) or 'none'}; admin/admin default: {len(defaults)}, reuse: {len(reuse)}"
    check("credentials.patterns_served", patterns)

    def directory_matches():
        items = api.list_all("/api/v1/credentials/directory-matches")
        got = {m["username"]: m["class"] for m in items}
        want = {"admin": "real_privileged", "alice": "real_account", "operator": "real_account",
                "legacy": "disabled_or_former"}
        wrong = {u: got.get(u) for u, c in want.items() if got.get(u) != c}
        return not wrong, f"{len(items)} matched name(s): " + ", ".join(f"{u}={c}" for u, c in sorted(got.items())) + (f"; expected {wrong}" if wrong else "")
    check("credentials.directory_matches_served", directory_matches)

    def honey_credentials():
        planted = attack.planted_credential()
        if not planted or not manifest.get("honey_used"):
            return False, "the attack did not present the planted credential"
        items = api.list_all("/api/v1/credentials/honey")
        mine = [c for c in items if c["username"] == planted[0]]
        used = [c for c in mine if c.get("uses", 0) >= 1 and c.get("last_used_at") and parse_ts(c["last_used_at"]) >= started]
        return bool(used), f"{len(items)} honey credential(s); {planted[0]}: " + (
            f"{used[0]['uses']} use(s), last {used[0]['last_used_at']}, from {used[0].get('used_from')}" if used else f"no use in this run ({mine})")
    check("credentials.honey_credentials_served", honey_credentials)

    def reveal():
        if not attempts:
            return False, "no attempt to try"
        target = next((a for a in attempts if a.get("secret_kind") == "plaintext"), attempts[0])
        try:
            r = api.post(f"/api/v1/credentials/attempts/{target['id']}/reveal")
            return False, f"revealed without a grant: {str(r)[:60]}"
        except demolib.ApiError as e:
            return e.status == 403, f"refused: HTTP {e.status} {e.code()} (attempt {target['id']})"
    check("credentials.reveal_refused", reveal)

    # An alert deduplicates into an open one with the same rule and source, so an alert raised
    # by an earlier run keeps its first raised_at: count those whose sessions include this run's.
    run_ids = {s["id"] for s in sessions}
    alerts = [a for a in api.list_all("/api/v1/alerts")
              if (a.get("raised_at") and parse_ts(a["raised_at"]) >= started) or run_ids.intersection(a.get("sessions") or [])]

    def alerts_check():
        by_rule = {}
        for a in alerts:
            by_rule[a.get("rule") or "?"] = by_rule.get(a.get("rule") or "?", 0) + 1
        want = {"low.bruteforce", "low.credential-attempt", "med.file-dropped", "high.honeytoken-trip"}
        missing = want - set(by_rule)
        detail = ", ".join(f"{r}={n}" for r, n in sorted(by_rule.items()))
        return not missing and all(a.get("rule") for a in alerts), f"{len(alerts)} alerts: {detail}" + (f"; missing {sorted(missing)}" if missing else "")
    check("alerts.raised_by_rules", alerts_check)

    def actors():
        acts = api.list_all("/api/v1/actors")
        ours = [a for a in acts if "127.0.0.1" in a.get("addresses", [])]
        decoys = sorted({d for a in ours for d in a.get("decoys", [])})
        clustered = [a for a in ours if a.get("sessions", 0) >= 2]
        return bool(clustered), f"{len(ours)} actor(s) hold 127.0.0.1; largest has {max((a.get('sessions', 0) for a in ours), default=0)} sessions; {len(decoys)} decoys covered"
    check("actors.clustered", actors)

    def artifacts():
        if not manifest["uploads"]:
            return False, "the attack uploaded nothing"
        up = manifest["uploads"][0]

        def fetch():
            try:
                a = api.get(f"/api/v1/artifacts/{up['sha256']}")
            except demolib.ApiError as e:
                if e.status == 404:
                    return None
                raise
            return a if a.get("sample_held") else None
        # The malware stage reads the sample, which copies it into the artifacts bucket.
        art = demolib.wait_for("artifact held", fetch, 30, 2) or api.get(f"/api/v1/artifacts/{up['sha256']}")
        ok = art.get("sha256") == up["sha256"] and art.get("size") == up["size"] and art.get("sample_held") is True
        return ok, f"{up['name']}: artifact {art.get('sha256', '')[:16]}… size {art.get('size')} (sent {up['size']}), sample held {art.get('sample_held')}"
    check("artifacts.ftp_upload", artifacts)

    # Feeds: the indicators the pipeline published (its observed feed), served read-only.
    def pipeline_feed():
        feeds = [f for f in api.list_all("/api/v1/feeds") if f.get("origin") == "pipeline"]
        if not feeds:
            return False, "no pipeline feed listed"
        want = {f"file_hash:sha256:{u['sha256']}" for u in manifest["uploads"]}

        def entries():
            keys = set()
            for f in feeds:
                keys |= {e["key"] for e in api.list_all(f"/api/v1/feeds/{f['id']}/entries")}
            return keys if want <= keys else None
        keys = demolib.wait_for("feed entries", entries, 30, 2) or entries() or set()
        evil = sorted(k for k in keys if attack.EVIL in k)
        return want <= keys and bool(evil), (
            f"{len(feeds)} pipeline feed(s), {len(keys)} entries; uploaded sample published: {want <= keys}; "
            f"entries naming {attack.EVIL}: {evil[:3]}")
    check("feeds.pipeline_entries_served", pipeline_feed)

    def trips():
        ht = manifest.get("honeytoken")
        if not ht:
            return False, "the attack did not present the honeytoken"
        t = [x for x in api.list_all("/api/v1/honeytokens/trips", **{"from": window}) if x["token_id"] == ht["token_id"]]
        return bool(t), f"{len(t)} trip(s) of {ht['token_id']}" + (f" (field {t[0].get('field')}, method {t[0].get('method')}, decoy {t[0].get('decoy_id')})" if t else "")
    check("honeytoken.trip_recorded", trips)

    def token_place():
        # The trip names where the token was planted: its placement, which the token lists on web-01.
        ht = manifest.get("honeytoken")
        if not ht:
            return False, "the attack did not present the honeytoken"
        placed = {p["id"]: p for p in api.get(f"/api/v1/honeytokens/{ht['token_id']}")["placements"]}
        t = [x for x in api.list_all("/api/v1/honeytokens/trips", **{"from": window}) if x["token_id"] == ht["token_id"]]
        named = [placed.get(x.get("placement_id")) or {} for x in t]
        ok = bool(t) and all(p.get("decoy_id") == WEB_DECOY for p in named)
        return ok, (f"{len(t)} trip(s); placement of the first: "
                    f"{named[0].get('location') if named else None} on {named[0].get('decoy_id') if named else None}")
    check("honeytoken.trip_names_place", token_place)

    def cli():
        env = dict(E, RSH_API_URL=API, RSH_API_KEY_FILE=os.path.join(RUN, "api-key"))
        rsh = os.path.join(RUN, "bin", "rsh")
        s = subprocess.run([rsh, "-o", "json", "sessions", "search", "--from", window, "--limit", "50"],
                           env=env, capture_output=True, text=True, timeout=60)
        if s.returncode != 0:
            return False, f"rsh sessions search exited {s.returncode}: {s.stderr.strip()[:100]}"
        items = json.loads(s.stdout).get("items", [])
        if not items:
            return False, "rsh sessions search listed nothing"
        g = subprocess.run([rsh, "-o", "json", "sessions", "get", items[0]["id"]],
                           env=env, capture_output=True, text=True, timeout=60)
        if g.returncode != 0:
            return False, f"rsh sessions get exited {g.returncode}: {g.stderr.strip()[:100]}"
        got = json.loads(g.stdout)
        return got.get("id") == items[0]["id"], f"rsh sessions search: {len(items)} sessions; rsh sessions get {items[0]['id']}: {len(got.get('transactions', []))} transactions"
    check("cli.sessions_search_and_get", cli)

    # Kill switch: engaged through the API, the farm stops the decoy within seconds; released
    # by two people, the decoy serves again.
    farm_pid = open(os.path.join(RUN, "pids", "farm.pid")).read().strip()

    def listening(port):
        r = subprocess.run(["lsof", "-nP", "-a", "-p", farm_pid, f"-iTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True)
        return f"127.0.0.1:{port}" in r.stdout

    state = {}

    def engage():
        ks = api.post("/api/v1/kill-switches", {"scope": "decoy", "target": WEB_DECOY, "reason": "local demo e2e: kill switch drill"})
        state["ks"] = ks
        t = time.monotonic()
        gone = demolib.wait_for("decoy stop", lambda: not listening(ports["http"]), 15, 0.25)
        took = time.monotonic() - t
        refused = False
        if gone:
            try:
                socket.create_connection(("127.0.0.1", ports["http"]), timeout=2).close()
            except OSError:
                refused = True
        return bool(gone) and refused and ks.get("state") == "engaged", (
            f"kill switch {ks.get('id')} engaged ({ks.get('affected')}); http decoy stopped listening after {took:.1f} s"
            + (", new connections refused" if refused else ", still accepting"))
    engaged = check("killswitch.engage_stops_decoy", engage)

    def release():
        if not engaged or "ks" not in state:
            return False, "nothing engaged"
        done = demolib.release_kill_switch(API, state["ks"]["id"], "local demo e2e: drill over")
        dec = api.request("GET", f"/api/v1/decoys/{WEB_DECOY}", raw=True)
        _, headers, body = dec
        view = json.loads(body)
        if view["spec"]["lifecycle"] != "active":
            etag = headers.get("ETag") or headers.get("Etag") or view["meta"]["etag"]
            api.post(f"/api/v1/decoys/{WEB_DECOY}/lifecycle", {"state": "active"}, headers={"If-Match": etag})
            api.post("/api/v1/desired-state/publish")
        t = time.monotonic()
        back = demolib.wait_for("decoy back", lambda: listening(ports["http"]), 20, 0.25)
        return bool(back) and done.get("status") == "executed", (
            f"release approval {done.get('id')} {done.get('status')} (requested by admin, approved by admin2); "
            f"http decoy listening again after {time.monotonic() - t:.1f} s")
    check("killswitch.release_two_person", release)

    def audit():
        recs = api.list_all("/api/v1/admin/audit", **{"from": window})
        dl = [r for r in recs if r.get("permission") == "evidence.download" and r.get("outcome") == "success"]
        reveal_denied = [r for r in recs if r.get("permission") == "credentials.cleartext" and r.get("outcome") == "denied"]
        ks = [r for r in recs if r.get("permission") == "killswitch.trigger"]
        ok = bool(dl) and bool(reveal_denied)
        return ok, f"{len(recs)} records since the attack: {len(dl)} evidence downloads, {len(reveal_denied)} refused reveal(s), {len(ks)} kill-switch actions"
    check("audit.sensitive_reads", audit)

    # The console's own HTTP transport against this API: every list operation its modules use,
    # each answer validated against the contract (console/src/api/live.contract.test.ts).
    console_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(RUN))), "console")

    def console_lists():
        vitest = os.path.join(console_dir, "node_modules", ".bin", "vitest")
        if not os.path.exists(vitest):
            return None, "console dependencies not installed (just console-install)"
        env = dict(E, RSH_LIVE_API=API, RSH_LIVE_API_KEY_FILE=os.path.join(RUN, "api-key"))
        r = subprocess.run([vitest, "run", "--reporter=verbose", "src/api/live.contract.test.ts"], cwd=console_dir,
                           env=env, capture_output=True, text=True, timeout=300)
        out = r.stdout + r.stderr
        tests = next((ln.strip() for ln in out.splitlines() if ln.strip().startswith("Tests")), "no summary")
        unchecked = sum(1 for ln in out.splitlines() if "not checked" in ln)
        return r.returncode == 0, f"{tests}; {unchecked} page(s) not checked (see the test's warnings)"
    try:
        ok, detail = console_lists()
        report("SKIP" if ok is None else ("PASS" if ok else "FAIL"), "console.list_operations_contract", detail)
    except Exception as e:  # noqa: BLE001
        report("FAIL", "console.list_operations_contract", f"{type(e).__name__}: {e}")

    failed = [r for r in results if r[0] == "FAIL"]
    gaps = [r for r in results if r[0] == "GAP"]
    skipped = [r for r in results if r[0] == "SKIP"]
    passed = len(results) - len(failed) - len(gaps) - len(skipped)
    print(f"\n{passed} passed, {len(failed)} failed, {len(gaps)} known gap(s), {len(skipped)} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
