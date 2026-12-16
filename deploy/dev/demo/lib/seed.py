"""Seeds the demo fleet through the API (run by `demo.sh up` once the API answers).

1. registers the profile version the decoys bind (illustrative-gateway@4.2.1);
2. releases any kill switch a previous run left engaged (two people, signed in through Dex);
3. applies deploy/dev/.run/config/fleet.yaml with the `rsh` CLI (sensor, farm node,
   personas, decoys, lifecycle active);
4. publishes the desired state and issues the farm node's credential;
5. creates the honeytoken the attack later uses, minted by the API's keyring minter.

Everything goes to the loopback API with the dev API key, except the kill-switch release,
which the API reserves to people.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import demolib  # noqa: E402

RUN = os.environ["RUN"]
REPO = os.environ["REPO"]
API = "http://" + os.environ["DEMO_API_LISTEN"]
FARM_NODE = os.environ["DEMO_FARM_NODE"]
PROFILE = "illustrative-gateway@4.2.1"
BUNDLE = os.path.join(REPO, "crates/rsh-profile/tests/fixtures/illustrative-gateway")
WEB_DECOY = "dcy_01m9ytw77he23s75kdrpbnnnv8"
DEMO_DECOYS = {
    WEB_DECOY,
    "dcy_01m9ytw788expt7g9p249vvfjf",
    "dcy_01m9ytw78zenjbgsckjev70yfq",
    "dcy_01m9ytw79nehjtjt04s679ff3t",
    "dcy_01m9ytw7adefs9jmw8cdxqsss2",
}


def write_secret(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def register_profile(api):
    with open(os.path.join(BUNDLE, "manifest.yaml"), "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    try:
        api.post(
            "/api/v1/profile-versions",
            {
                "profile": PROFILE,
                "bundle_sha256": digest,
                "channel": "development",
                "notes": "local demo: illustrative bundle from crates/rsh-profile/tests/fixtures (UNVERIFIED)",
            },
        )
        print(f"  profile version {PROFILE} registered")
    except demolib.ApiError as e:
        if e.status != 409:
            raise
        print(f"  profile version {PROFILE} already registered")


def release_leftover_kill_switches(api):
    def covers_demo(k):
        # `affected` names what a switch stops as `<kind>:<id>` (decoy:dcy_…).
        names = {a.split(":", 1)[-1] for a in k.get("affected") or []} | {k.get("target")}
        return k.get("scope") == "global" or bool(names & (DEMO_DECOYS | {FARM_NODE}))

    engaged = [
        k for k in api.list_all("/api/v1/kill-switches") if k.get("state") == "engaged" and covers_demo(k)
    ]
    for k in engaged:
        print(f"  releasing kill switch {k['id']} left engaged by an earlier run")
        demolib.release_kill_switch(API, k["id"], "local demo: start from a clean fleet")


def apply_fleet():
    env = dict(os.environ)
    env["RSH_API_URL"] = API
    env["RSH_API_KEY_FILE"] = os.path.join(RUN, "api-key")
    cmd = [
        os.path.join(RUN, "bin/rsh"),
        "--yes",
        "fleet",
        "apply",
        "-f",
        os.path.join(RUN, "config/fleet.yaml"),
        "--reason",
        "local demo",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
    with open(os.path.join(RUN, "logs/fleet-apply.log"), "a", encoding="utf-8") as log:
        log.write(res.stdout + res.stderr)
    if res.returncode != 0:
        sys.stderr.write(res.stdout + res.stderr)
        raise SystemExit(f"rsh fleet apply exited {res.returncode}")
    print("  fleet applied (rsh fleet apply)")


def honeytoken(api):
    path = os.path.join(RUN, "honeytokens/demo-token.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            kept = json.load(f)
        ids = {t["id"] for t in api.list_all("/api/v1/honeytokens")}
        if kept.get("id") in ids:
            print(f"  honeytoken {kept['id']} kept")
            return
    created = api.post(
        "/api/v1/honeytokens",
        {
            "kind": "api_key",
            "name": "demo export API key",
            "descriptor": "illustrative-demo-api-key",
            "campaign": "local-demo",
            "description": "Planted on web-01 for the local demo; the attack script presents it.",
            "placements": [{"decoy_id": WEB_DECOY, "location": "web-01:/var/www/html/.env EXPORT_API_KEY"}],
            "tags": ["demo"],
        },
    )
    write_secret(path, json.dumps({"id": created["id"], "value": created["value"], "placement": created["minter_placement"]}))
    print(f"  honeytoken {created['id']} minted ({created['descriptor']}, placement {created['minter_placement']})")


def forget_newer_farm_state(published):
    """The farm refuses a desired state older than the one it last applied (anti-rollback). When
    the control plane was reset (demo.sh up --fresh, just dev-reset), its generations start again
    at 1: the farm's state under .run/farm/ belongs to the old control plane, so drop it."""
    state = os.path.join(RUN, "farm", "state")
    last = os.path.join(state, "desired-state.last-good.json")
    try:
        with open(last, encoding="utf-8") as f:
            applied = json.loads(json.load(f)["payload"]).get("generation", 0)
    except (OSError, ValueError, KeyError, TypeError):
        return
    if isinstance(applied, int) and applied > published:
        shutil.rmtree(state)
        shutil.rmtree(os.path.join(RUN, "farm", "kill"), ignore_errors=True)
        print(f"  farm state dropped: it had applied generation {applied}, newer than the reset control plane's {published}")


def main():
    api = demolib.Api(API, demolib.read_secret(os.path.join(RUN, "api-key")))
    register_profile(api)
    release_leftover_kill_switches(api)
    apply_fleet()
    pub = api.post("/api/v1/desired-state/publish")
    print(f"  desired state published (generation {pub['generation']}, key {pub['key_id']})")
    forget_newer_farm_state(pub["generation"])
    cred = api.post(f"/api/v1/farm-nodes/{FARM_NODE}/credentials", {"ttl_days": 1})
    write_secret(os.path.join(RUN, "farm/node-token"), cred["token"] + "\n")
    print(f"  node credential {cred['id']} issued to {FARM_NODE}")
    honeytoken(api)


if __name__ == "__main__":
    main()
