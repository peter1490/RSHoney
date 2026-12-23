#!/usr/bin/env python3
"""Checks a running deploy/compose stack from the host, through the API and Docker.

    deploy/compose/check.py                    # every step below, in this order
    deploy/compose/check.py health attack      # only these
    deploy/compose/check.py --list

health      every service up and healthy, every one-shot job exited 0
signin      console page, Dex, both accounts sign in (PKCE, as the console does)
personas    every decoy answers as the captured product it serves (Apache httpd over HTTP and HTTPS,
            OpenSSH, vsftpd, Postfix, Redis, PostgreSQL, MySQL)
attack      an SSH login and an HTTP request on two decoys, then read back through the API
killswitch  engage on the web decoy through the API, the farm acknowledges, the decoy stops;
            release by two people, the decoy answers again
bundle      the farm refuses an unsigned bundle and one signed by another key: that decoy
            is not served, the others are
egress      from the farm's network nothing outside it can be reached, and the guard counts it
failclosed  the farm does not start before the egress rule, after a "reboot" or with a guard
            that cannot install it (the farm is down for about a minute, then restored)

It disturbs the stack (kill switch, farm restart): run it before exposing decoys, not on a
honeypot that is collecting. The stack is the one `docker compose` names: set
COMPOSE_PROJECT_NAME for another project. Sign-in passwords are read from
RSH_CHECK_ADMIN_PASSWORD and RSH_CHECK_APPROVER_PASSWORD, or from initial-passwords.txt.

Needs python3, curl, ssh and docker on the host. Standard library only.
"""

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "dev", "demo", "lib"))
import demolib  # noqa: E402 - the demo's sign-in and API client

WEB_DECOY = "dcy_01m9ytw77he23s75kdrpbnnnv8"  # web-01 (config/fleet.yaml.tmpl)
# A compose file laid over compose.yaml: a guard without NET_ADMIN cannot install its rule.
BROKEN_GUARD = "services:\n  farm-guard:\n    cap_add: !reset []\n"


class Failed(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failed(message)


def say(line):
    print(f"    {line}", flush=True)


def read_env():
    env = {}
    with open(os.path.join(HERE, ".env"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k] = v.strip("'")
    # As compose does: a variable of the shell wins over the file. Otherwise a stack started with
    # another image tag or bridge would be checked with the wrong ones.
    env.update((k, v) for k, v in os.environ.items() if v and (k in env or k.startswith("RSH_")))
    return env


ENV = read_env()
UI = f"http://127.0.0.1:{ENV['RSH_UI_PORT']}"
HOST = ENV.get("RSH_DECOY_BIND", "127.0.0.1").replace("0.0.0.0", "127.0.0.1")
HTTP_PORT = int(ENV["RSH_DECOY_HTTP_PORT"])
SSH_PORT = int(ENV["RSH_DECOY_SSH_PORT"])
HTTPS_PORT = int(ENV.get("RSH_DECOY_HTTPS_PORT", "28443"))
FTP_PORT = int(ENV.get("RSH_DECOY_FTP_PORT", "22121"))
SMTP_PORT = int(ENV.get("RSH_DECOY_SMTP_PORT", "22525"))
REDIS_PORT = int(ENV.get("RSH_DECOY_REDIS_PORT", "26379"))
MYSQL_PORT = int(ENV.get("RSH_DECOY_MYSQL_PORT", "23306"))
TAG = ENV.get("RSH_IMAGE_TAG", "local")
BRIDGE = ENV.get("RSH_FARM_BRIDGE", "rsh-farm")
TABLE = "rshoney_guard_" + re.sub(r"[^A-Za-z0-9_]", "_", BRIDGE)


def run(cmd, timeout=180, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if check and r.returncode != 0:
        raise Failed(f"{' '.join(cmd[:6])}... exited {r.returncode}: {(r.stderr or r.stdout).strip()[-600:]}")
    return r


def compose(*args, files=(), **kw):
    cmd = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
    for f in files:
        cmd += ["-f", f]
    return run(cmd + list(args), **kw)


def services():
    out = compose("ps", "-a", "--format", "json").stdout.strip()
    rows = json.loads(out) if out.startswith("[") else [json.loads(x) for x in out.splitlines() if x]
    return {r["Service"]: r for r in rows}


def password(who):
    value = os.environ.get(f"RSH_CHECK_{who.upper()}_PASSWORD")
    if value:
        return value
    email = ENV[f"RSH_{who.upper()}_EMAIL"]
    path = os.path.join(HERE, "initial-passwords.txt")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and parts[0] == email:
                    return parts[1]
    raise Failed(f"no password for {email}: set RSH_CHECK_{who.upper()}_PASSWORD")


_tokens = {}


def person(who):
    """The API as one of the two administrators, signed in through Dex."""
    if who not in _tokens:
        _tokens[who] = demolib.oidc_login(UI, ENV[f"RSH_{who.upper()}_EMAIL"], password(who))
    return demolib.Api(UI, _tokens[who])


def http_probe(path="/", *extra):
    """The status the web decoy answers, or "000" when nothing answers."""
    r = run(
        ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "*", "--max-time", "5",
         *extra, f"http://{HOST}:{HTTP_PORT}{path}"],
        check=False,
    )
    return r.stdout.strip() or "000"


def ssh_banner():
    try:
        with socket.create_connection((HOST, SSH_PORT), timeout=5) as s:
            s.settimeout(5)
            return s.recv(64).decode("latin-1", "replace").strip()
    except OSError:
        return ""


def ssh_login(user, secret):
    with tempfile.TemporaryDirectory() as tmp:
        askpass = os.path.join(tmp, "askpass.sh")
        with open(askpass, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$CHECK_SSH_GUESS"\n')
        os.chmod(askpass, 0o700)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp, "DISPLAY": "check:0",
               "SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force", "CHECK_SSH_GUESS": secret}
        cmd = ["ssh", "-F", "/dev/null", "-p", str(SSH_PORT), "-o", "StrictHostKeyChecking=no",
               "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
               "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
               "-o", "NumberOfPasswordPrompts=1", "-o", "IdentityAgent=none", "-o", "ConnectTimeout=8",
               "-o", "LogLevel=ERROR", f"{user}@{HOST}", "id"]
        return run(cmd, env=env, stdin=subprocess.DEVNULL, check=False, timeout=40)


# --- steps ------------------------------------------------------------------------------------


def health():
    rows = services()
    jobs = ["init", "migrate", "storage", "seed"]
    up = ["nats", "clickhouse", "postgres", "s3", "oidc", "gateway", "node-gateway", "api",
          "console", "workers", "farm-guard", "farm"]
    for name in jobs:
        r = rows.get(name)
        require(r and r["State"] == "exited" and r["ExitCode"] == 0, f"{name}: {r and (r['State'], r['ExitCode'])}")
    for name in up:
        r = rows.get(name)
        require(r and r["State"] == "running" and r.get("Health") in ("", "healthy"),
                f"{name}: {r and (r['State'], r.get('Health'))}")
    say(f"jobs exited 0: {', '.join(jobs)}")
    say("running: " + ", ".join(f"{n}{' (healthy)' if rows[n].get('Health') else ''}" for n in up))


def signin():
    page = run(["curl", "-s", "--noproxy", "*", "--max-time", "10", "-w", "\n%{http_code}", UI + "/"]).stdout
    body, code = page.rsplit("\n", 1)
    require(code == "200" and "<title>" in body, f"console page answered {code}")
    title = body.split("<title>", 1)[1].split("</title>", 1)[0]
    say(f"{UI}/ answers 200, title {title!r}")
    anonymous = run(["curl", "-s", "-o", "/dev/null", "--noproxy", "*", "--max-time", "10", "-w", "%{http_code}",
                     UI + "/api/v1/alerts"]).stdout
    require(anonymous == "401", f"unauthenticated API call answered {anonymous}, not 401")
    for who in ("admin", "approver"):
        api = person(who)
        api.get("/api/v1/decoys", limit=1)
        say(f"{ENV[f'RSH_{who.upper()}_EMAIL']}: signed in through Dex, API answers; anonymous gets 401")


def converse(port, *sends):
    """What the decoy says first, then after each of `sends`; "" when it says nothing."""
    out = []
    try:
        with socket.create_connection((HOST, port), timeout=5) as s:
            s.settimeout(5)
            if not sends or sends[0] is None:
                out.append(s.recv(4096).decode("latin-1", "replace"))
            for data in sends:
                if data is not None:
                    s.sendall(data)
                    time.sleep(0.3)
                    out.append(s.recv(65536).decode("latin-1", "replace"))
    except OSError as e:
        out.append(f"<{type(e).__name__}>")
    return out


def personas():
    """Each answer below is the captured reference's, as its persona or bundle holds it."""
    for scheme, port in (("http", HTTP_PORT), ("https", HTTPS_PORT)):
        head = run(["curl", "-sk", "-D", "-", "-o", "/dev/null", "--noproxy", "*", "--max-time", "5",
                    f"{scheme}://{HOST}:{port}/"], check=False).stdout
        server = next((x.split(":", 1)[1].strip() for x in head.splitlines() if x.lower().startswith("server:")), "")
        require(server.startswith("Apache/2.4.72"), f"web-01 over {scheme}: Server {server!r}: {head[:200]!r}")
        say(f"web-01 {scheme}: {head.splitlines()[0]}, Server: {server}")
    banner = ssh_banner()
    require(banner == "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4", f"jump-01: {banner!r}")
    say(f"jump-01 ssh: {banner}")
    ftp = converse(FTP_PORT)[0].strip()
    require(ftp == "220 (vsFTPd 3.0.5)", f"files-01: {ftp!r}")
    say(f"files-01 ftp: {ftp}")
    smtp = converse(SMTP_PORT)[0].strip()
    require(smtp.startswith("220 ") and "ESMTP Postfix" in smtp, f"mail-01: {smtp!r}")
    say(f"mail-01 smtp: {smtp}")
    redis = converse(REDIS_PORT, b"PING\r\n", b"AUTH default Kv-Honey-2026\r\n", b"INFO server\r\n")
    version = next((x.strip() for x in redis[-1].splitlines() if x.startswith("redis_version:")), "")
    require(version == "redis_version:8.12.2", f"db-01 redis: {[r[:80] for r in redis]}")
    say(f"db-01 redis: {redis[0].strip()!r} before AUTH, then {version}")
    mysql = converse(MYSQL_PORT)[0]
    require("8.4.13" in mysql, f"db-01 mysql: {mysql[:80]!r}")
    say("db-01 mysql: the greeting names server version 8.4.13")
    # PostgreSQL names its version only after a SCRAM login: its own client, on the farm's network.
    farm = compose("ps", "-q", "farm").stdout.strip()
    store = compose("ps", "-q", "postgres").stdout.strip()
    image = run(["docker", "inspect", "--format", "{{.Config.Image}}", store]).stdout.strip()
    psql = run(["docker", "run", "--rm", "--network", f"container:{farm}", "--user", "65532:65532",
                "-e", "PGPASSWORD=Tr0ub4dor&3-db", "--entrypoint", "psql", image,
                "host=127.0.0.1 port=25432 user=dbadmin dbname=postgres sslmode=prefer connect_timeout=5",
                "-XAtc", "select version()"], check=False)
    require(psql.stdout.startswith("PostgreSQL 18.7"), f"db-01 postgresql: {(psql.stdout + psql.stderr)[:200]!r}")
    say(f"db-01 postgresql: {psql.stdout.strip()[:90]}")


def attack():
    api = person("admin")
    nonce = "chk" + secrets.token_hex(4)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))
    status = http_probe(f"/admin/?{nonce}", "-u", f"{nonce}:{secrets.token_hex(6)}")
    require(status != "000", "the web decoy did not answer")
    say(f"HTTP GET /admin/?{nonce} with Basic user {nonce}: {status}")
    login = ssh_login(nonce, secrets.token_hex(6))
    require(login.returncode == 255 and "denied" in login.stderr.lower(),
            f"ssh: exit {login.returncode}: {login.stderr.strip()[-200:]}")
    say(f"SSH password login as {nonce}: {login.stderr.strip().splitlines()[-1]}")

    def seen():
        attempts = [a for a in api.get("/api/v1/credentials/attempts", limit=200, **{"from": started})["items"]
                    if nonce in json.dumps(a)]
        sessions = {s["id"]: s for s in api.get("/api/v1/sessions", limit=200, **{"from": started})["items"]}
        found = {sessions[a["session_id"]]["protocol"]: sessions[a["session_id"]]
                 for a in attempts if a.get("session_id") in sessions}
        return (attempts, found) if {"http", "ssh"} <= set(found) else None

    got = demolib.wait_for("sessions in the API", seen, 90, 2)
    require(got, "the API does not show both sessions with their credential attempts")
    attempts, found = got
    for a in attempts:
        say(f"API credential attempt: user={a.get('username')} mechanism={a.get('mechanism')} result={a.get('result')}")
    for protocol, s in sorted(found.items()):
        say(f"API session {s['id']}: {protocol}, decoy {s.get('decoy_id')}, source {s.get('source_ip')}, "
            f"{s.get('credential_count')} credential attempt(s)")
    drill = {s["id"] for s in found.values()}

    def alerted():
        # By session, not by time: a repeated drill joins the alerts that are still open.
        hits = [a for a in api.get("/api/v1/alerts", limit=200)["items"] if drill & set(a.get("sessions") or [])]
        return hits if drill <= {s for a in hits for s in a["sessions"]} else None

    alerts = demolib.wait_for("alerts", alerted, 60, 2)
    require(alerts, "no alert names both sessions")
    say("API alerts: " + ", ".join(sorted({a.get("rule_id") or a.get("rule") or a.get("title", "?") for a in alerts})))


def killswitch():
    admin, approver = person("admin"), person("approver")
    before = http_probe()
    require(before != "000", "the web decoy does not answer before the drill")
    say(f"web-01 answers {before} before the drill")
    ks = admin.post("/api/v1/kill-switches",
                    {"scope": "decoy", "target": WEB_DECOY, "reason": "deploy/compose check: drill"})
    started = time.monotonic()
    say(f"kill switch {ks['id']} engaged through the API")
    released = False
    try:
        def acknowledged():
            nodes = admin.get(f"/api/v1/kill-switches/{ks['id']}")["nodes"]
            return [n for n in nodes if n["node"].startswith("farm_node:") and n["status"] == "applied"]

        ack = demolib.wait_for("farm acknowledgement", acknowledged, 60, 1)
        require(ack, f"no farm acknowledgement: {admin.get('/api/v1/kill-switches/' + ks['id'])['nodes']}")
        say(f"API: {ack[0]['node']} status={ack[0]['status']} list={ack[0].get('list_status')} "
            f"generation={ack[0].get('generation')} after {time.monotonic() - started:.1f} s")
        gone = demolib.wait_for("decoy stop", lambda: http_probe() == "000", 30, 1)
        require(gone, "the web decoy still answers")
        banner = ssh_banner()
        require(banner.startswith("SSH-"), "the SSH decoy, not covered by the switch, stopped too")
        say(f"web-01 no longer answers; jump-01 (not covered) still sends {banner!r}")

        approval = admin.post("/api/v1/approvals", {
            "kind": "killswitch.release", "object_id": ks["id"], "reason": "deploy/compose check: drill over"})
        try:
            admin.post(f"/api/v1/approvals/{approval['id']}/approve", {"comment": "own request"})
            raise Failed("the requester could approve their own release")
        except demolib.ApiError as e:
            require(e.status == 403, f"self-approval answered {e.status}")
        approver.post(f"/api/v1/approvals/{approval['id']}/approve", {"comment": "second person"})
        done = admin.post(f"/api/v1/approvals/{approval['id']}/execute")
        released = done.get("status") == "executed"
        require(released, f"release: {done.get('status')}")
        say(f"released: self-approval refused (403), approved by the second account, approval {done['status']}")
        t = time.monotonic()
        back = demolib.wait_for("decoy back", lambda: http_probe() != "000", 60, 1)
        require(back, "the web decoy does not answer after the release")
        say(f"web-01 answers {http_probe()} again after {time.monotonic() - t:.1f} s; "
            f"kill switch state={admin.get('/api/v1/kill-switches/' + ks['id'])['state']}")
    finally:
        if not released:
            say(f"kill switch {ks['id']} is still engaged: release it in the console")


def bundle():
    farm = compose("ps", "-q", "farm").stdout.strip()
    require(farm, "the farm is not running")
    script = r"""
set -u
cd /tmp
conf=/run/rsh/guard/farm.yaml
signed=/run/rsh/bundles/apache-httpd-2.4.72@2.4.72
report() {
  rsh-farm --config "$2" --check 2>/dev/null >out.json; code=$?
  printf '%s %s %s\n' "$1" "$code" \
    "$(jq -c '{ok, decoys: [.decoys[].status], why: ([.errors[], .decoys[].detail // empty] | unique)}' out.json)"
}
report signed $conf
cp -R $signed unsigned && rm unsigned/signature.yaml
sed "s#$signed#/tmp/unsigned#" $conf >unsigned.yaml
report unsigned unsigned.yaml
cp -R $signed other && openssl genpkey -algorithm ed25519 -out other.pem
/bin/sh /opt/rsh/bootstrap/sign-bundle.sh other.pem compose-bundles other/manifest.yaml >other/signature.yaml
sed "s#$signed#/tmp/other#" $conf >otherkey.yaml
report otherkey otherkey.yaml
"""
    # The farm's own mounts and network, in an image that has a shell.
    out = run(["docker", "run", "--rm", "--network", f"container:{farm}", "--volumes-from", farm,
               "-v", f"{HERE}/bootstrap:/opt/rsh/bootstrap:ro", "--user", "65532:65532",
               "--tmpfs", "/tmp:mode=1777", "--entrypoint", "bash", f"rshoney/rsh-tools:{TAG}", "-c", script]).stdout
    got = {parts[0]: parts[1:] for parts in (line.split(" ", 2) for line in out.splitlines()) if len(parts) == 3}
    require(set(got) == {"signed", "unsigned", "otherkey"}, f"unexpected output: {out[-800:]}")
    code, report = got["signed"]
    require(code == "0", f"the farm's own configuration fails --check: {report}")
    say(f"rsh-farm --check on the farm's configuration (signed bundle): exit 0, {report}")
    for case, label in (("unsigned", "the same bundle without its signature"), ("otherkey", "signed by another key")):
        code, report = got[case]
        require(code != "0" and "signature" in report, f"{label} was not refused: exit {code} {report}")
        why = json.loads(report)["why"]
        say(f"rsh-farm --check, {label}: exit {code}: {' '.join(why[0].split())[:220]}")

    # The running farm: take the signature away, restart it, put it back.
    mounts = json.loads(run(["docker", "inspect", "--format", "{{json .Mounts}}", farm]).stdout)
    volume = next(m["Name"] for m in mounts if m["Destination"] == "/run/rsh/bundles")
    signature = "/b/apache-httpd-2.4.72@2.4.72/signature.yaml"

    def in_volume(command, **kw):
        return run(["docker", "run", "--rm", "-i", "--network", "none", "--user", "65532:65532",
                    "-v", f"{volume}:/b", "--entrypoint", "sh", f"rshoney/rsh-tools:{TAG}", "-c", command], **kw)

    saved = in_volume(f"cat {signature}").stdout
    since = str(int(time.time()) - 1)
    try:
        in_volume(f"rm {signature}")
        run(["docker", "restart", farm])
        time.sleep(8)
        log = run(["docker", "logs", "--since", since, farm])
        refused = [x for x in (log.stdout + log.stderr).splitlines() if "a signature is required" in x]
        require(refused, "the restarted farm does not say it refused the unsigned bundle")
        require(http_probe() == "000", "web-01 serves the unsigned bundle")
        require(demolib.wait_for("the other decoys", ssh_banner, 30, 1), "jump-01 does not answer")
        say("running farm restarted on the unsigned bundle: it refuses it, web-01 does not answer, "
            "jump-01 (its bundle signed) does")
    finally:
        in_volume(f"cat >{signature}", input=saved)
        run(["docker", "restart", farm])
    require(demolib.wait_for("decoys back", lambda: http_probe() != "000" and ssh_banner(), 90, 1),
            "the farm did not come back after the signature was restored")
    say(f"signature restored, farm restarted: web-01 answers {http_probe()} again")


def nft_dropped():
    out = run(["docker", "run", "--rm", "--network", "host", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
               "--entrypoint", "nft", f"rshoney/rsh-guard:{TAG}", "list", "table", "inet", TABLE]).stdout
    counters = [int(n) for n in re.findall(r"counter packets (\d+)", out)]
    require(len(counters) == 2, f"table {TABLE} does not hold both rules:\n{out}")
    return counters


def egress():
    farm = compose("ps", "-q", "farm").stdout.strip()
    require(farm, "the farm is not running")
    network = json.loads(run(["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", farm]).stdout)
    gateway = next(iter(network.values()))["Gateway"]
    ui = json.loads(run(["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}",
                         compose("ps", "-q", "gateway").stdout.strip()]).stdout)
    other = next(v["IPAddress"] for k, v in ui.items() if k.endswith("_ui"))
    before = nft_dropped()
    probe = (
        'p() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; echo "$1:$2 $?"; }; '
        f"p nats 4222; p 1.1.1.1 443; p {gateway} 22; p {gateway} 2375; p {other} {ENV['RSH_UI_PORT']}; "
        "getent hosts nats >/dev/null; echo resolve-nats $?; getent hosts example.com >/dev/null; "
        "echo resolve-example.com $?"
    )
    # In the farm's own network namespace (its image has no shell).
    out = run(["docker", "run", "--rm", "--network", f"container:{farm}", "--user", "65532",
               "--entrypoint", "bash", f"rshoney/rsh-tools:{TAG}", "-c", probe]).stdout
    got = dict(line.rsplit(" ", 1) for line in out.splitlines())
    after = nft_dropped()
    require(got.get("nats:4222") == "0", f"the probe cannot even reach nats: {got}")
    say("in the farm's network namespace: nats:4222 connects")
    for target, label in (("1.1.1.1:443", "internet"), (f"{gateway}:22", "the host (bridge address)"),
                          (f"{gateway}:2375", "the host (bridge address)"),
                          (f"{other}:{ENV['RSH_UI_PORT']}", "the console's network")):
        require(got.get(target) not in (None, "0"), f"{target} ({label}) is reachable from the farm")
        say(f"{target} ({label}): {'timed out' if got[target] == '124' else 'refused to connect'}")
    require(got.get(f"{gateway}:22") == "124", "the host answered the farm (a dropped packet times out)")
    require(got.get("resolve-example.com") != "0", "the farm resolves outside names")
    require(got.get("resolve-nats") == "0", "the farm does not resolve nats")
    say("resolves nats, not example.com")
    require(sum(after) > sum(before), f"the guard counted no drop: {before} -> {after}")
    say(f"nft table {TABLE}: dropped packets forward/input {before[0]}/{before[1]} -> {after[0]}/{after[1]}")


def farm_state(farm):
    out = run(["docker", "inspect", "--format",
               "{{.State.Status}} {{.RestartCount}} {{.State.ExitCode}}", farm]).stdout.split()
    return out[0], int(out[1]), int(out[2])


def failclosed():
    farm = compose("ps", "-q", "farm").stdout.strip()
    require(farm, "the farm is not running")
    restored = False
    try:
        # A reboot: every container stopped, the in-memory volume gone, no nftables table; then
        # Docker starts the farm by itself, without compose's ordering.
        compose("stop", "farm", "farm-guard")
        run(["docker", "run", "--rm", "--network", "host", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
             "--entrypoint", "nft", f"rshoney/rsh-guard:{TAG}", "delete", "table", "inet", TABLE])
        say(f"farm and farm-guard stopped, table {TABLE} deleted")
        run(["docker", "start", farm])
        time.sleep(8)
        status, restarts, code = farm_state(farm)
        log = run(["docker", "logs", "--tail", "3", farm], check=False)
        last = (log.stdout + log.stderr).strip().splitlines()[-1]
        require(http_probe() == "000" and not ssh_banner(), "the farm serves without the egress rule")
        require(status != "running" or restarts > 0, f"farm is {status}")
        require("/run/rsh/guard/farm.yaml" in last, f"the farm failed for another reason: {last}")
        say(f"`docker start` of the farm alone: {status}, {restarts} restart(s), exit {code}; no decoy answers")
        say(f"farm log: {last[:200]}")
        compose("stop", "farm")
        # A host where the rule cannot be installed (no NET_ADMIN).
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write(BROKEN_GUARD)
        try:
            up = compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "60", "farm", files=[f.name],
                         check=False, timeout=240)
        finally:
            os.unlink(f.name)
        rows = services()
        require(up.returncode != 0, "`up` succeeded with a guard that cannot install its rule")
        require(rows["farm"]["State"] != "running", f"the farm runs: {rows['farm']['State']}")
        require(http_probe() == "000" and not ssh_banner(), "a decoy answers")
        say(f"`up farm` with a guard without NET_ADMIN: exit {up.returncode}; farm-guard "
            f"{rows['farm-guard']['State']}/{rows['farm-guard'].get('Health') or '-'}, farm {rows['farm']['State']}")
    finally:
        compose("up", "-d", "--no-build", "--wait", "farm-guard", "farm", timeout=300)
        restored = True
    require(restored and demolib.wait_for("decoys back", lambda: http_probe() != "000", 90, 1),
            "the farm did not come back")
    nft_dropped()
    say(f"restored: table {TABLE} there, farm running, web-01 answers {http_probe()}")


STEPS = [health, signin, personas, attack, killswitch, bundle, egress, failclosed]


def main(argv):
    names = [f.__name__ for f in STEPS]
    if "--list" in argv:
        print("\n".join(names))
        return 0
    unknown = [a for a in argv if a not in names]
    if unknown:
        print(f"unknown step(s) {unknown}; see --list", file=sys.stderr)
        return 2
    failed = 0
    for step in STEPS:
        if argv and step.__name__ not in argv:
            continue
        print(f"== {step.__name__}", flush=True)
        try:
            step()
            print(f"PASS {step.__name__}", flush=True)
        except Exception as e:  # noqa: BLE001 - one line per step, whatever went wrong
            failed += 1
            print(f"FAIL {step.__name__}: {type(e).__name__}: {e}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
