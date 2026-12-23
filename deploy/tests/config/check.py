#!/usr/bin/env python3
"""Renders every configuration deploy/ ships and has the real binary parse it.

Runs in the pinned Ansible tools image, with no network, as started by run.sh:
the repository is at /repo (read-only), the built binaries at /bin-rsh. The
container is thrown away, so roles and init jobs write to their real paths, with
their real owners and modes, and the binaries then read them as their own users.

Covered: the ansible roles farm and sensor (with the example inventory), the
compose deployment, the local demo, the Kubernetes ConfigMaps of rsh-api and
rsh-workers, and every command line, RSH_* variable and probe that compose,
Kubernetes, the systemd units and the Dockerfiles give those binaries.

Store and identity-provider probes fail without a network and are ignored;
everything else a binary says about its configuration is fatal.
"""

import base64
import importlib.util
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path("/repo")
DEPLOY = REPO / "deploy"
BIN = Path("/bin-rsh")
BINARIES = ("rsh-api", "rsh-edge", "rsh-farm", "rsh-workers")
LAST_GOOD = "desired-state.last-good.json"

FAILURES: list[str] = []


def report(name: str, problems: list[str]) -> None:
    if problems:
        FAILURES.append(name)
        print(f"FAIL {name}")
        for p in problems:
            print("     " + p.replace("\n", "\n     ")[:3000])
    else:
        print(f"PASS {name}")


def account(user) -> tuple[int, int]:
    """(uid, gid) of an account the roles created, or of a numeric uid (and gid,
    as compose and k8s run their containers)."""
    if isinstance(user, str):
        entry = pwd.getpwnam(user)
        return entry.pw_uid, entry.pw_gid
    return user, user


def run(argv, env=None, user=None, cwd="/tmp", timeout=120):
    """Returns (status, stdout, stderr); `user` is as for account()."""
    base = {"PATH": f"{BIN}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/tmp"}
    kwargs = {}
    if user is not None:
        uid, gid = account(user)
        kwargs = {"user": uid, "group": gid, "extra_groups": []}
    try:
        p = subprocess.run(
            [str(a) for a in argv],
            env={**base, **(env or {})},
            capture_output=True,
            text=True,
            cwd=cwd,
            timeout=timeout,
            check=False,
            **kwargs,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout} s"
    return p.returncode, p.stdout, p.stderr


def hex32() -> str:
    return os.urandom(32).hex()


def write(path: Path, content: str, mode=0o600, uid=0, gid=0) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    path.write_text(content)
    path.chmod(mode)
    os.chown(path, uid, gid)


def public_hex(seed_hex: str) -> str:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw.hex()


def signed_empty_state(seed_hex: str, key_id: str) -> str:
    """An empty desired state, signed as the control plane signs one (rsh-core)."""
    kind = "rshoney.desired-state.v1"
    payload = json.dumps({"generation": 1, "issued_at": "2026-01-01T00:00:00Z"})
    message = b"rshoney signed document\0" + kind.encode() + b"\0" + payload.encode()
    signature = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex)).sign(message).hex()
    return json.dumps({"kind": kind, "key_id": key_id, "payload": payload, "signature": signature})


def test_ca(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    ca = directory / "ca.pem"
    status, _, err = run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-keyout", directory / "ca.key", "-out", ca, "-days", "2", "-subj", "/CN=config check CA"]
    )
    if status != 0:
        raise SystemExit(f"openssl: {err}")
    ca.chmod(0o644)
    return ca


# --------------------------------------------------------------------- binaries' own checks


def farm_check(config: Path, env: dict, user: int) -> list[str]:
    status, out, err = run(["rsh-farm", "--config", config, "--check"], env=env, user=user)
    try:
        result = json.loads(out)
    except ValueError:
        return [f"rsh-farm --check: status {status}, no report", out[-1500:], err[-1500:]]
    if status == 0 and result.get("ok") is True and not result.get("errors"):
        return []
    return [f"rsh-farm --check: status {status}", *result.get("errors", []), *result.get("warnings", [])]


def api_check(config: Path, env: dict, user: int, production: bool) -> list[str]:
    status, out, err = run(["rsh-api", "--config", config, "--check"], env=env, user=user)
    if status == 2:
        return ["rsh-api --check refused the configuration", err[-1500:]]
    problems = []
    lines = out.splitlines()
    for line in lines:
        offline = re.match(r"FAIL (postgres|clickhouse|s3|objects?|identity provider keys)\b", line)
        if line.startswith("FAIL ") and not offline:
            problems.append(line)
    expected = ["ok   delivery"]
    if production:
        expected += ["ok   sealing key file", "ok   signing key file"]
    for want in expected:
        if not any(line == want or line.startswith(want + ": switched off") for line in lines):
            problems.append(f"missing line {want!r}")
    if status not in (0, 1) or (status == 1 and "not ready" not in err):
        problems.append(f"status {status}: {err[-800:]}")
    if problems:
        problems.append(out[-1500:])
    return problems


def workers_check(config: Path, env: dict, user: int) -> list[str]:
    status, out, err = run(["rsh-workers", "--config", config, "--check", "--offline"], env=env, user=user)
    if status == 0 and "configuration ok" in out and "note: " not in out:
        return []
    return [f"rsh-workers --check: status {status}", out[-1500:], err[-1500:]]


# --------------------------------------------------------------------------------- ansible


def ansible_render(role: str, host: str, variables: dict, secrets: Path, extra_inventory=None) -> list[str]:
    out = Path("/tmp/render") / host
    out.mkdir(parents=True, exist_ok=True)
    variables = {
        **variables,
        "rsh_host": host,
        "rsh_role": role,
        "rsh_render_dir": str(out),
        "ansible_connection": "local",
        "ansible_become": False,
        "ansible_python_interpreter": sys.executable,
    }
    argv = ["ansible-playbook", "-i", DEPLOY / "ansible/inventories/prod/hosts.yml"]
    if extra_inventory:
        argv += ["-i", extra_inventory]
    argv += [DEPLOY / "tests/config/render.yml", "-e", json.dumps(variables)]
    env = {
        "ANSIBLE_CONFIG": str(DEPLOY / "ansible/ansible.cfg"),
        "ANSIBLE_HOME": "/tmp/ansible",
        "ANSIBLE_LOCAL_TEMP": "/tmp/ansible/tmp",
        "ANSIBLE_LOG_PATH": "",
        "RSH_SECRET_BACKEND": "file",
        "RSH_SECRET_DIR": str(secrets),
    }
    status, stdout, stderr = run(argv, env=env, cwd=str(DEPLOY / "ansible"), timeout=300)
    if status != 0:
        return [f"ansible-playbook status {status}", stdout[-2000:], stderr[-1500:]]
    return []


def secret(directory: Path, ref: str, value: str) -> None:
    write(directory / ref, value)


def read_only_under(unit: str, paths: list[str]) -> list[str]:
    """The paths a service writes that its unit (ProtectSystem=strict) keeps
    read-only. The longest matching ReadWritePaths/ReadOnlyPaths entry wins."""
    rules = []
    for line in unit.splitlines():
        key, _, value = line.partition("=")
        if key in ("ReadWritePaths", "ReadOnlyPaths"):
            rules += [(Path(v.lstrip("-+")), key == "ReadWritePaths") for v in value.split()]
    problems = []
    for path in paths:
        matching = [(len(base.parts), ok) for base, ok in rules if Path(path).is_relative_to(base)]
        # Equal depth: ReadOnlyPaths is applied over ReadWritePaths.
        if not matching or not sorted(matching, key=lambda m: (m[0], not m[1]))[-1][1]:
            problems.append(f"the service writes {path}, which its unit keeps read-only")
    return problems


def farm_written_paths(config: dict) -> tuple[list[str], list[str]]:
    """(paths of farm.yaml that rsh-farm writes, keys that should name one and do not)."""

    def get(dotted):
        value = config
        for key in dotted.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        return value

    required = ("node.state_dir", "bus.spooling.spool.dir", "recorder.sink.spool.dir",
                "frontend.tunnel.hub.revocation_file")
    paths = [get(key) for key in required if get(key)]
    paths += [get(key) for key in ("twins.pool.state_file",) if get(key)]
    return paths, [key for key in required if not get(key)]


def exposed_secrets(values: list[str]) -> list[str]:
    """Files an Ansible role wrote that hold one of the test secrets and that
    every user of the node could read or write."""
    problems, holding = [], 0
    for root in ("/etc", "/var/lib", "/var/spool", "/opt", "/usr/local"):
        for path in Path(root).rglob("*"):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 1_000_000:
                continue
            content = path.read_bytes()
            if any(v.encode() in content for v in values):
                holding += 1
                mode = path.stat().st_mode & 0o777
                if mode & 0o026:
                    problems.append(f"{path}: holds a secret with mode {mode:04o}")
    if not holding:
        problems.append("no written file holds a test secret: the check lost sight of them")
    return problems


def quota_problems(farm: dict) -> list[str]:
    """The XFS quotas of the role are on the volume, and every spool rsh-farm
    writes is inside one of them."""
    defaults = yaml.safe_load((DEPLOY / "ansible/roles/farm/defaults/main.yml").read_text())

    def value(text: str) -> str:
        return re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: value(str(defaults[m[1]])), text)

    mount_point = value(defaults["farm_storage_mount"])
    quotas = [value(q["path"]) for q in defaults["farm_quotas"]]
    problems = [f"quota path {q} is not on the data volume {mount_point}"
                for q in quotas if not Path(q).is_relative_to(mount_point) or q == mount_point]
    for spool in (farm["bus"]["spooling"]["spool"]["dir"], farm["recorder"]["sink"]["spool"]["dir"]):
        if not any(Path(spool).is_relative_to(q) for q in quotas):
            problems.append(f"the spool {spool} is under no quota ({', '.join(quotas)})")
    return problems


def check_farm_refusals() -> None:
    """Settings the role must refuse, with a message that says why."""
    host = "farm-1.rsh.internal.example"
    for label, variables, secrets_of, message in (
        ("a fetch proxy without fakenet", {"farm_fetch_proxy": "10.66.1.30:3128"}, {},
         "farm_fetch_proxy is set but farm_fakenet is empty"),
        ("an empty recording seed", {}, {f"farm/{host}/recorder-key": ""},
         "no_log"),
    ):
        secrets = Path("/tmp/secrets") / f"refusal-{len(variables)}"
        for ref, content in {f"farm/{host}/recorder-key": hex32(), **secrets_of}.items():
            secret(secrets, ref, content)
        shutil.rmtree("/etc/rsh", ignore_errors=True)
        problems = ansible_render(
            "farm", host,
            {"farm_trusted_keys": {"config-check": public_hex(hex32())}, "farm_storage_device": "",
             "farm_install_binary": False, "farm_container_test": True,
             "farm_log_relay_enabled": False, **variables},
            secrets,
        )
        output = "\n".join(problems)
        if not problems:
            report(f"ansible farm refuses {label}", ["the role accepted it"])
        elif message == "no_log":
            refused = "Refuse a recording signing seed" in output
            report(f"ansible farm refuses {label}", [] if refused else [output[-1500:]])
        else:
            report(f"ansible farm refuses {label}", [] if message in output else [output[-1500:]])
        if Path("/etc/rsh").exists():
            report(f"ansible farm refuses {label} before touching the node", ["/etc/rsh was written"])


def check_upgrade_restarts_once() -> None:
    """farm-upgrade.yml starts the drained node itself and then waits for it: no
    handler may restart it afterwards, unchecked."""
    problems = []
    play = yaml.safe_load((DEPLOY / "ansible/playbooks/farm-upgrade.yml").read_text())[0]
    if play.get("vars", {}).get("farm_restart_on_change") is not False:
        problems.append("farm-upgrade.yml does not set farm_restart_on_change to false")
    names = [t.get("name") for t in play["tasks"]]
    flushed = [i for i, t in enumerate(play["tasks"]) if t.get("ansible.builtin.meta") == "flush_handlers"]
    if not flushed or flushed[0] > names.index("Reboot"):
        problems.append("farm-upgrade.yml does not run the handlers before the reboot")
    handlers = yaml.safe_load((DEPLOY / "ansible/roles/farm/handlers/main.yml").read_text())
    for handler in handlers:
        unit = (handler.get("ansible.builtin.systemd_service") or {})
        if unit.get("name") == "rsh-farm.service" and "farm_restart_on_change" not in str(handler.get("when")):
            problems.append(f"handler {handler['name']!r} ignores farm_restart_on_change")
    report("ansible: a rolling upgrade restarts a farm node once, then checks it", problems)


def check_ansible_farm(name: str, extra: dict) -> None:
    host = "farm-1.rsh.internal.example"
    secrets = Path("/tmp/secrets") / name
    seed = hex32()
    ca = test_ca(secrets / "work").read_text()
    status, _, err = run(["rsh-edge", "genkey", secrets / "work" / f"hub-{os.urandom(4).hex()}"])
    hub = next((secrets / "work").glob("hub-*")).read_text() if status == 0 else ""
    if not hub:
        report(name, [f"rsh-edge genkey: {err}"])
        return
    private = {
        f"farm/{host}/hub-key": hub.strip(),
        f"farm/{host}/nats-publish-creds": f"config-check-nats-{hex32()}",
        f"farm/{host}/node-token": f"rshn_config_check_{hex32()}",
        f"farm/{host}/s3-secret-access-key": hex32(),
        f"farm/{host}/recorder-key": hex32(),
    }
    for ref, value in {
        **private,
        f"farm/{host}/s3-access-key-id": "config-check",
        "pki/bus-ca-cert": ca,
        "pki/control-ca-cert": ca,
    }.items():
        secret(secrets, ref, value)
    variables = {
        "farm_trusted_keys": {"config-check": public_hex(seed)},
        "farm_storage_device": "",
        "farm_install_binary": False,
        "farm_container_test": True,
        "farm_log_relay_enabled": False,
        **extra,
    }
    shutil.rmtree("/etc/rsh", ignore_errors=True)
    shutil.rmtree("/var/lib/rsh-farm", ignore_errors=True)
    problems = ansible_render("farm", host, variables, secrets)
    if not problems:
        state = Path("/var/lib/rsh-farm/state")
        state.mkdir(parents=True, exist_ok=True)
        uid, gid = account("rsh-farm")
        os.chown(state, uid, gid)
        write(state / LAST_GOOD, signed_empty_state(seed, "config-check"), 0o600, uid, gid)
        config = Path("/etc/rsh/farm/farm.yaml")
        problems = farm_check(config, {}, "rsh-farm")
        rendered = yaml.safe_load(config.read_text())
        if not rendered["desired_state"]["url"].startswith("https://"):
            problems.append("desired_state.url is not https")
        for key in ("kill_file", "decoy_kill_dir"):
            if key not in rendered.get("safety", {}):
                problems.append(f"safety.{key} is not set (kill-switch.yml writes it)")
        unit = Path(f"/tmp/render/{host}/rsh-farm.service").read_text()
        problems += evidence_problems(rendered)
        # rsh-farm accepts both without a word.
        if "farm_state_bucket" not in extra and rendered.get("state", {}).get("kind") != "bus_kv":
            problems.append("state.kind is not bus_kv by default: attacker state is lost at every restart")
        if not rendered["ops"]["listen"].startswith("127.0.0.1:"):
            problems.append(f"ops.listen {rendered['ops']['listen']} is not on loopback: /metrics names the platform")
        written, absent = farm_written_paths(rendered)
        problems += [f"farm.yaml does not set {key} (or this check is out of date)" for key in absent]
        problems += read_only_under(unit, written)
        problems += exposed_secrets(list(private.values()))
        problems += quota_problems(rendered)
        if "farm_state_bucket" not in extra:
            problems += bus_problems(rendered, k8s_buckets(k8s_documents("prod")))
    report(name, problems)


def check_ansible_sensor(name: str, group: str, extra: dict) -> None:
    host = f"config-check-{group}"
    inventory = Path(f"/tmp/inventory-{group}.yml")
    inventory.write_text(yaml.safe_dump({"all": {"children": {group: {"hosts": {host: {}}}}}}))
    secrets = Path("/tmp/secrets") / name
    seed = hex32()
    keys = secrets / "work"
    keys.mkdir(parents=True, exist_ok=True)
    run(["rsh-edge", "genkey", keys / "node"])
    status, node_public, err = run(["rsh-edge", "pubkey", keys / "node"])
    if status != 0:
        report(name, [f"rsh-edge pubkey: {err}"])
        return
    node_token = f"rshn_config_check_{hex32()}"
    secret(secrets, f"sensors/{host}/node-token", node_token)
    secret(secrets, "pki/control-ca-cert", test_ca(secrets / "work").read_text())
    variables = {
        # The example inventory builds images (the configuration arrives by
        # cloud-init, checked in check_cloudinit); host mode renders the role's
        # own template with the group's other values.
        "sensor_mode": "host",
        "sensor_decoys": ["198.51.100.140/32"],
        "sensor_farm_nodes": [
            {"name": "farm-1", "public_key": node_public.strip(), "endpoint": "203.0.113.10:51820"}
        ],
        "sensor_install_binary": False,
        "base_ssh_enabled": False,
        **extra,
    }
    if extra.get("sensor_control_url"):
        variables["sensor_trusted_keys"] = {"config-check": public_hex(seed)}
    shutil.rmtree("/etc/rsh", ignore_errors=True)
    shutil.rmtree("/var/lib/rsh-edge", ignore_errors=True)
    problems = ansible_render("sensor", host, variables, secrets, extra_inventory=inventory)
    if not problems:
        config = Path("/etc/rsh/edge/sensor.yaml")
        status, out, err = run(["rsh-edge", "check-config", "--config", config], user="rsh-edge")
        if status != 0:
            problems = [f"rsh-edge check-config: status {status}", out[-1500:], err[-1500:]]
        rendered = yaml.safe_load(config.read_text())
        # The key is read by the sensor's own user, which refuses group access.
        key = Path(rendered["private_key_file"])
        if not key.exists():
            key.parent.mkdir(parents=True, exist_ok=True)
            if key.parent == Path("/var/lib/rsh-edge"):
                run(["rsh-edge", "genkey", key], user="rsh-edge")
            else:  # delivered by cloud-init: rsh-edge:rsh-edge 0600
                write(key, (keys / "node").read_text(), 0o600, *account("rsh-edge"))
        status, _, err = run(["rsh-edge", "pubkey", key], user="rsh-edge")
        if status != 0:
            problems.append(f"the sensor cannot use its key file {key}: {err[-500:]}")
        control = rendered.get("control")
        if bool(extra.get("sensor_control_url")) != bool(control):
            problems.append("control section does not follow sensor_control_url")
        unit = Path(f"/tmp/render/{host}/rsh-edge.service").read_text()
        if control:
            kill_state = control.get("kill_state_file") or control["state_file"] + ".kill-switches"
            problems += read_only_under(unit, [control["state_file"], kill_state])
        # rsh-edge reads /proc/net/route and ipv6_route to keep its gateways out
        # of the decoys; ProcSubset=pid hides both.
        if any(line.startswith("ProcSubset=") for line in unit.splitlines()):
            problems.append("the unit sets ProcSubset: the sensor cannot read its routing tables")
        if control:
            problems += exposed_secrets([node_token])
    report(name, problems)


# ------------------------------------------------------------------------------ cloud-init


# What a sensor's cloud-init may leave readable by every local user. Everything
# else it writes is configuration or a secret of rsh-edge or root.
PUBLIC_FILES = {
    "/etc/rsh/pki/log-ca.pem",
    "/etc/rsh/pki/log-client.pem",
    "/etc/systemd/network/10-rsh-sensor.network",
}


def file_mode_problems(files: dict) -> list[str]:
    problems = []
    for path, entry in sorted(files.items()):
        mode = int(entry.get("permissions", "0644"), 8)
        if mode & 0o022:
            problems.append(f"{path}: mode {mode:04o} lets others write it")
        if mode & 0o004 and path not in PUBLIC_FILES:
            problems.append(f"{path}: mode {mode:04o} lets every user read it")
        if mode & 0o004 and PRIVATE_KEY_BLOCK.search(entry.get("content", "")):
            problems.append(f"{path}: a private key that every user can read")
    return problems


def check_cloudinit() -> None:
    """The sensor configuration tofu/modules/sensor-cloudinit writes at first
    boot (cloudinit/main.tf, rendered by run.sh with OpenTofu)."""
    documents = json.loads(Path("/cloudinit.json").read_text())["documents"]["value"]
    for variant, user_data in sorted(documents.items()):
        name = f"tofu sensor-cloudinit: {variant}"
        keys = Path("/tmp/cloudinit") / variant
        keys.mkdir(parents=True, exist_ok=True)
        files = {f["path"]: f for f in yaml.safe_load(user_data.split("\n", 1)[1])["write_files"]}
        if "/etc/rsh/edge/sensor.yaml" not in files:
            report(name, [f"the document writes no sensor.yaml: {sorted(files)}"])
            continue
        report(f"{name}: file modes", file_mode_problems(files))
        shutil.rmtree("/etc/rsh", ignore_errors=True)
        for path, entry in files.items():
            if path.startswith("/etc/rsh/edge/"):
                owner = 65532 if entry["owner"].startswith("rsh-edge:") else 0
                write(Path(path), entry["content"], int(entry["permissions"], 8), owner, 65532)
        Path("/etc/rsh/edge").chmod(0o755)
        status, out, err = run(
            ["rsh-edge", "check-config", "--config", "/etc/rsh/edge/sensor.yaml"], user=65532
        )
        problems = [] if status == 0 else [f"rsh-edge check-config: status {status}", out[-1500:], err[-1500:]]
        report(name, problems)


# --------------------------------------------------------------------------------- compose


def check_container_limits() -> None:
    """Every container we start on a host of ours rotates its logs and leaves no
    core dump (`dockerd --validate` accepts a daemon.json without either)."""
    problems = []
    for name, service in compose()["services"].items():
        options = (service.get("logging") or {}).get("options") or {}
        if not (options.get("max-size") and options.get("max-file")):
            problems.append(f"compose {name}: logs are not limited")
        core = (service.get("ulimits") or {}).get("core")
        if core not in (1, {"soft": 1, "hard": 1}):
            problems.append(f"compose {name}: ulimits.core is {core}, not 1")
    daemon = json.loads((DEPLOY / "ansible/roles/twin_host/files/daemon.json").read_text())
    options = daemon.get("log-opts") or {}
    if not (options.get("max-size") and options.get("max-file")):
        problems.append("twin host daemon.json: logs are not limited")
    core = (daemon.get("default-ulimits") or {}).get("core") or {}
    if (core.get("Soft"), core.get("Hard")) != (1, 1):
        problems.append("twin host daemon.json: default-ulimits core is not 1")
    report("containers: logs rotated, no core dumps (compose, twin hosts)", problems)

COMPOSE_VALUES = {
    "RSH_OIDC_ISSUER": "http://127.0.0.1:8080/dex",
}


def interpolate(value: str, variables: dict) -> str:
    """Compose interpolation; a required variable gets a test value."""

    def one(m):
        if m.group(0) == "$$":
            return "$"
        name, op, rest = m.group(1) or m.group(4), m.group(2), m.group(3)
        if name in variables:
            return variables[name]
        if op == ":?":
            return "config-check-value"
        return rest or ""

    return re.sub(r"\$\$|\$\{([A-Za-z0-9_]+)(?:(:[-?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)", one, value)


def compose() -> dict:
    return yaml.safe_load((DEPLOY / "compose/compose.yaml").read_text())


def service_env(service: dict) -> dict:
    env = service.get("environment", {})
    if isinstance(env, list):
        env = dict(e.split("=", 1) for e in env)
    return {k: interpolate(str(v), COMPOSE_VALUES) for k, v in env.items()}


def mount(service: dict) -> None:
    """Puts a service's repository bind mounts and volume directories in place."""
    for entry in service.get("volumes", []):
        source, target = entry.split(":")[:2]
        target = Path(target)
        if source.startswith("."):
            source = (DEPLOY / "compose" / source).resolve()
            if not source.exists():
                raise SystemExit(f"compose.yaml mounts {source}, which does not exist")
            if source.is_dir():
                shutil.copytree(source, target, dirs_exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            for p in [target, *target.rglob("*")]:
                p.chmod(0o755 if p.is_dir() else 0o644)
        else:
            target.mkdir(parents=True, exist_ok=True)


def check_compose() -> None:
    services = compose()["services"]
    for name in ("init", "api", "workers", "farm"):
        mount(services[name])
    env = service_env(services["init"])
    status, out, err = run(["/bin/sh", "/opt/rsh/bootstrap/init.sh"], env=env)
    if status != 0:
        report("compose: init job", [out[-1500:], err[-1500:]])
        return
    report("compose: init job", [])

    report(
        "compose: rsh-api (config/api.toml, environment, init's keys)",
        api_check(Path("/etc/rsh/api.toml"), service_env(services["api"]), 65532, production=True),
    )
    report(
        "compose: rsh-workers (config/workers.yaml)",
        workers_check(Path("/etc/rsh/workers.yaml"), service_env(services["workers"]), 65532),
    )

    # The seed job writes the node token once the API has issued it.
    write(Path("/run/rsh/farm/node-token"), "rshn_config_check\n", 0o600, 65532, 65532)
    rendered = yaml.safe_load(Path("/run/rsh/conf/farm.yaml").read_text())
    seed = Path("/run/rsh/control/fleet-signing.key").read_text().strip()
    key_id = next(iter(rendered["desired_state"]["trusted_keys"]))
    write(Path("/var/lib/rsh-farm/state") / LAST_GOOD, signed_empty_state(seed, key_id), 0o600, 65532, 65532)
    problems = farm_check(Path("/run/rsh/conf/farm.yaml"), service_env(services["farm"]), 65532)
    buckets = [
        b["bucket"]
        for b in yaml.safe_load(Path("/etc/rsh/workers.yaml").read_text())["bus"]["topology"].get("kv_buckets", [])
    ]
    problems += bus_problems(rendered, buckets, DEPLOY / "compose/config")
    problems += evidence_problems(rendered)
    report("compose: rsh-farm (config/farm.yaml.tmpl)", problems)


def nats_accounts():
    """deploy/tools/nats-accounts.py, which defines a farm node's bus identity."""
    spec = importlib.util.spec_from_file_location("nats_accounts", DEPLOY / "tools/nats-accounts.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bus_problems(farm: dict, buckets: list, conf_dir: Path | None = None) -> list[str]:
    """The farm uses the identity of one NATS account, its state bucket is
    provisioned, and (compose, dev) the server's accounts are the generator's."""
    accounts = nats_accounts()
    state = farm.get("state", {})
    if state.get("kind") != "bus_kv":
        return ["state.kind is not bus_kv: attacker state is lost at every restart"]
    bus = farm["bus"]
    ident = bus.get("subject_prefix", "").removeprefix("rsh.farm.")
    if bus.get("subject_prefix") != f"rsh.farm.{ident}" or ident != accounts.node_id(ident):
        return [f"bus.subject_prefix is {bus.get('subject_prefix')}: not rsh.farm.<node id>"]
    problems = []
    wanted = {
        "state.bucket": (state.get("bucket"), f"rsh-farm-state-{ident}"),
        "bus.nats.inbox_prefix": (bus["nats"].get("inbox_prefix"), f"_INBOX_farm.{ident}"),
        "bus.nats.jetstream_api_prefix": (bus["nats"].get("jetstream_api_prefix"), accounts.API),
        "bus.spooling.producer_id": (bus.get("spooling", {}).get("producer_id", ident), ident),
    }
    problems += [f"{key} is {have}: the account of node {ident} needs {need}"
                 for key, (have, need) in wanted.items() if have != need]
    if state.get("bucket") not in buckets:
        problems.append(f"no workers topology provisions the bucket {state.get('bucket')}")
    if conf_dir:
        server = re.sub(r"^\s*#.*$", "", (conf_dir / "nats.conf").read_text(), flags=re.M)
        if not re.search(r"^include nats-accounts\.conf$", server, re.M):
            problems.append("nats.conf does not include nats-accounts.conf")
        # (The include line itself says "accounts": it is not one.)
        rest = re.sub(r"^include nats-accounts\.conf$", "", server, flags=re.M)
        if re.search(r"\b(accounts|users|authorization|no_auth_user)\b", rest):
            problems.append("nats.conf defines its own accounts or users: only the generated file may")
        if (conf_dir / "nats-accounts.conf").read_text() != accounts.render([ident], single=True):
            problems.append(f"nats-accounts.conf is not what `nats-accounts.py --single {ident}` writes")
    return problems


def evidence_problems(farm: dict) -> list[str]:
    """Settings rsh-farm does without, silently, at the price of the evidence."""
    recorder = farm.get("recorder", {})
    # Without a key file every restart signs recordings with a new key.
    return [f"recorder.{key} is not set: recordings stop verifying after a restart"
            for key in ("signing_key_file", "key_id") if not recorder.get(key)]


# ------------------------------------------------------------------------------------ demo


def check_demo() -> None:
    demo = DEPLOY / "dev/demo"
    run_dir = Path("/tmp/demo")
    script = (
        "set -euo pipefail; set -a; "
        f". {DEPLOY}/dev/.env.example; . {demo}/demo.env; set +a; env -0"
    )
    status, out, err = run(["bash", "-c", script])
    if status != 0:
        report("demo: environment", [err])
        return
    env = dict(e.split("=", 1) for e in out.split("\0") if "=" in e)
    env.update(RUN=str(run_dir), DEMO=str(demo), REPO=str(REPO), BIN=str(BIN))
    status, out, err = run(
        ["bash", "-c", f'set -euo pipefail; PY=(python3 -I); . "{demo}/lib/secrets.sh"; make_secrets'], env=env
    )
    if status != 0:
        report("demo: key generation (lib/secrets.sh)", [out, err])
        return
    seed = (run_dir / "api/fleet-signing.key").read_text().strip()
    status, out, err = run(["rsh-api", "--print-signing-key"], env={"RSH_API_SIGNING_KEY_FILE": str(run_dir / "api/fleet-signing.key")})
    info = json.loads(out)
    env.update(SIGNING_KEY_ID=info["key_id"], SIGNING_PUBLIC_KEY=info["public_key"])
    config = run_dir / "config"
    config.mkdir(parents=True, exist_ok=True)
    for name in ("api.toml", "workers.yaml", "farm.yaml", "fleet.yaml"):
        status, out, err = run(["python3", demo / "lib/render.py", demo / f"{name}.tmpl", config / name], env=env)
        if status != 0:
            report(f"demo: rendering {name}", [out, err])
            return
    report("demo: rsh-api (api.toml.tmpl)", api_check(config / "api.toml", env, 0, production=False))
    workers_env = {**env, "RSH_NATS_USER": env["NATS_PLATFORM_USER"], "RSH_NATS_PASSWORD": env["NATS_PLATFORM_PASSWORD"]}
    report("demo: rsh-workers (workers.yaml.tmpl)", workers_check(config / "workers.yaml", workers_env, 0))
    write(run_dir / "farm/node-token", "rshn_config_check\n")
    write(run_dir / "farm/state" / LAST_GOOD, signed_empty_state(seed, info["key_id"]))
    farm_env = {
        **env,
        "RSH_NATS_USER": env["NATS_FARM_USER"],
        "RSH_NATS_PASSWORD": env["NATS_FARM_PASSWORD"],
        "RSH_S3_ACCESS_KEY_ID": env["S3_ACCESS_KEY"],
        "RSH_S3_SECRET_ACCESS_KEY": env["S3_SECRET_KEY"],
    }
    problems = farm_check(config / "farm.yaml", farm_env, 0)
    buckets = [b["bucket"] for b in yaml.safe_load((config / "workers.yaml").read_text())["bus"]["topology"].get("kv_buckets", [])]
    problems += bus_problems(
        yaml.safe_load((config / "farm.yaml").read_text()), buckets, DEPLOY / "dev/nats"
    )
    report("demo: rsh-farm (farm.yaml.tmpl)", problems)


# ------------------------------------------------------------------------------ kubernetes


ENVIRONMENTS = ("dev", "prod")


def k8s_documents(env: str = "prod") -> list:
    """What the overlay deploys: run.sh builds it with the pinned kustomize."""
    return [d for d in yaml.safe_load_all(Path(f"/k8s-rendered/{env}.yaml").read_text()) if d]


def nodes_of(tree):
    """Every mapping, list and value of a parsed document."""
    yield tree
    if isinstance(tree, dict):
        for value in tree.values():
            yield from nodes_of(value)
    elif isinstance(tree, list):
        for value in tree:
            yield from nodes_of(value)


def check_secret_volume_modes() -> None:
    """A mounted Secret is for the pod's user and group, not for everyone in the
    container. Kubernetes' default is 0644."""
    problems, seen = [], 0
    for env in ENVIRONMENTS:
        for doc in k8s_documents(env):
            where = f"{env}: {doc['kind']} {doc['metadata']['name']}"
            for node in nodes_of(doc):
                if not (isinstance(node, dict) and isinstance(node.get("volumes"), list)):
                    continue
                for volume in node["volumes"]:
                    mounted = []
                    if "secret" in volume:
                        mounted.append((volume["secret"], volume["secret"].get("defaultMode", 0o644)))
                    projected = volume.get("projected") or {}
                    for source in projected.get("sources", []):
                        if "secret" in source:
                            mounted.append((source["secret"], projected.get("defaultMode", 0o644)))
                    for secret_source, default in mounted:
                        seen += 1
                        modes = [i.get("mode", default) for i in secret_source.get("items") or [{}]]
                        for mode in modes:
                            if mode & 0o027:
                                problems.append(
                                    f"{where}: secret volume {volume['name']} has mode {mode:04o}"
                                )
    if not seen:
        problems.append("no secret volume found: the check lost sight of them")
    report(f"k8s: secret volumes are not readable by others ({seen} of them)", problems)


SECRET_NAME = re.compile(
    r"(?i)(^|[_.-])(password|passwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key"
    r"|private[_-]?key|credential)s?$"
)
PRIVATE_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]*:[^/\s@'\"$]+@")
ASSIGNMENT = re.compile(r"""([\w.-]+)["']?\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;{}\[\]]+)""")
XML_ELEMENT = re.compile(r"<([\w.-]+)>([^<]*)</\1>")
# `${VAR:?message}` stops when VAR is unset: what follows the `?` is no value of it.
# (`${VAR:-default}` stays: a default is a value written here.)
REQUIRED_VARIABLE = re.compile(r"\$\{\w+:?\?[^}]*\}")


def is_literal(value) -> bool:
    """A value written here, not a reference to where it comes from."""
    if not isinstance(value, str):
        return False
    value = value.strip().strip("\"'")
    # `%s` is a printf placeholder, and `x$(command)` is generated when the script runs.
    if "$(" in value or value in ("null", "true", "false", "%s"):
        return False
    return bool(value) and value[0] not in "$/{<" and not value.isdigit()


def text_secrets(text: str) -> list[str]:
    """What looks like a secret written into a configuration text."""
    found = []
    if PRIVATE_KEY_BLOCK.search(text):
        found.append("a private key")
    for line in text.splitlines():
        if line.lstrip().startswith(("#", "//")):
            continue
        if URL_PASSWORD.search(line):
            found.append("a password inside a URL")
        line = REQUIRED_VARIABLE.sub("$REQUIRED", line)
        for name, value in [*ASSIGNMENT.findall(line), *XML_ELEMENT.findall(line)]:
            if SECRET_NAME.search(name) and is_literal(value):
                found.append(f"a literal {name}")
    return found


def check_no_written_secrets() -> None:
    """Manifests, ConfigMaps and the compose files are in the repository and
    readable by many: a secret belongs in the secret store."""
    problems, seen = [], 0
    for env in ENVIRONMENTS:
        for doc in k8s_documents(env):
            where = f"{env}: {doc['kind']} {doc['metadata']['name']}"
            if doc["kind"] == "ExternalSecret":  # names the secret store's keys
                continue
            if doc["kind"] == "Secret":
                problems.append(f"{where}: a Secret in the manifests (ExternalSecrets make them)")
                continue
            for node in nodes_of(doc):
                if isinstance(node, str):
                    seen += 1
                    problems += [f"{where}: {f}" for f in text_secrets(node)]
                elif isinstance(node, dict):
                    pairs = list(node.items())
                    if "name" in node and "value" in node:  # an environment variable
                        pairs.append((node["name"], node["value"]))
                    problems += [
                        f"{where}: a literal {k}"
                        for k, v in pairs
                        if SECRET_NAME.search(str(k)) and is_literal(v)
                    ]
    for name, service in compose()["services"].items():
        environment = service.get("environment", {})
        if isinstance(environment, list):
            environment = dict(e.split("=", 1) for e in environment)
        for key, value in environment.items():
            seen += 1
            if SECRET_NAME.search(key) and is_literal(value):
                problems.append(f"compose {name}: a literal {key}")
    for path in sorted((DEPLOY / "compose").rglob("*")):
        # .env is what setup.sh writes on an operator's machine, ignored by git. The accounts
        # of the decoys' personas are bait, public on purpose.
        bait = path.is_relative_to(DEPLOY / "compose/catalog/personas")
        if path.is_file() and path.suffix != ".md" and path.name != ".env" and not bait:
            seen += 1
            problems += [f"{path.relative_to(DEPLOY)}: {f}" for f in text_secrets(path.read_text(errors="replace"))]
    report("no secret is written into a manifest, ConfigMap or compose file", sorted(set(problems)))


def secret_value(key: str, ca: str) -> str:
    """A throw-away value for a key of an ExternalSecret."""
    if key == "fleet-signing.key":
        return hex32() + "\n"
    if key == "sealing.keys":
        return f"k1 {hex32()}\n"
    if key == "credential-keys.yaml":
        return (
            f'encryption:\n  - {{ id: enc-1, key_hex: "{hex32()}", current: true }}\n'
            f'peppers:\n  - {{ id: pep-1, key_hex: "{hex32()}", current: true }}\n'
        )
    if key == "uri":
        return "postgres://rsh:config-check@rsh-state-rw.rsh-data.svc:5432/rsh"
    if key == "ca.crt":
        return ca
    return "config-check-" + hex32()


def k8s_workload(docs: list, namespace: str, name: str):
    """Places the config and secret volumes of a Deployment; returns its container and env."""
    deployment = next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == name)
    pod = deployment["spec"]["template"]["spec"]
    container = next(c for c in pod["containers"] if c["name"] == name)
    group = pod["securityContext"]["fsGroup"]
    maps = {d["metadata"]["name"]: d for d in docs
            if d["kind"] == "ConfigMap" and d["metadata"]["namespace"] == namespace}
    externals = {d["spec"]["target"]["name"]: d for d in docs
                 if d["kind"] == "ExternalSecret" and d["metadata"]["namespace"] == namespace}
    volumes = {v["name"]: v for v in pod["volumes"]}
    ca = test_ca(Path(f"/tmp/k8s-ca/{name}")).read_text()
    problems, values = [], {}
    for secret_name, external in externals.items():
        values[secret_name] = {d["secretKey"]: secret_value(d["secretKey"], ca) for d in external["spec"]["data"]}
    for m in container.get("volumeMounts", []):
        volume, target = volumes[m["name"]], Path(m["mountPath"])
        if "configMap" in volume:
            data = maps.get(volume["configMap"]["name"], {}).get("data")
            if data is None:
                problems.append(f"volume {m['name']}: no ConfigMap {volume['configMap']['name']}")
                continue
            shutil.rmtree(target, ignore_errors=True)
            for key, content in data.items():
                write(target / key, content, 0o644)
        elif "secret" in volume:
            secret_name = volume["secret"]["secretName"]
            if secret_name not in values:
                problems.append(f"volume {m['name']}: no ExternalSecret makes {secret_name}")
                continue
            mode = volume["secret"].get("defaultMode", 0o644)
            items = volume["secret"].get("items") or [{"key": k, "path": k} for k in values[secret_name]]
            shutil.rmtree(target, ignore_errors=True)
            for item in items:
                if item["key"] not in values[secret_name]:
                    problems.append(f"{secret_name} has no key {item['key']}")
                    continue
                write(target / item["path"], values[secret_name][item["key"]], mode, 0, group)
            target.chmod(0o755)
    env = {}
    for e in container.get("env", []):
        if "value" in e:
            env[e["name"]] = e["value"]
        else:
            ref = e["valueFrom"]["secretKeyRef"]
            if ref["key"] not in values.get(ref["name"], {}):
                problems.append(f"env {e['name']}: no key {ref['key']} in {ref['name']}")
            env[e["name"]] = values.get(ref["name"], {}).get(ref["key"], "")
    # Every file a variable names must come from a mount.
    for key, value in env.items():
        if key.endswith("_FILE") and not Path(value).is_file():
            problems.append(f"{key}={value}: no volume provides that file")
    return container, env, problems, pod["securityContext"]["runAsUser"], group


def probe_problems(container: dict, listen_port: int) -> list[str]:
    ports = {p["name"]: p["containerPort"] for p in container.get("ports", [])}
    problems = []
    for kind in ("startupProbe", "livenessProbe", "readinessProbe"):
        probe = container.get(kind, {}).get("httpGet")
        if not probe:
            continue
        port = ports.get(probe["port"], probe["port"])
        if port != listen_port:
            problems.append(f"{kind} asks port {probe['port']} ({port}); the service listens on {listen_port}")
        if probe["path"] not in ("/healthz", "/readyz"):
            problems.append(f"{kind}: no such health route {probe['path']}")
    return problems


def farm_hosts() -> list[str]:
    inventory = yaml.safe_load((DEPLOY / "ansible/inventories/prod/hosts.yml").read_text())

    def find(node):
        if isinstance(node, dict):
            if "farm" in node and "hosts" in (node["farm"] or {}):
                return list(node["farm"]["hosts"])
            for value in node.values():
                if found := find(value):
                    return found
        return []

    return find(inventory)


def k8s_buckets(docs: list) -> list[str]:
    data = next(d["data"] for d in docs if d["kind"] == "ConfigMap" and "workers.yaml" in (d.get("data") or {}))
    return [b["bucket"] for b in yaml.safe_load(data["workers.yaml"])["bus"]["topology"].get("kv_buckets", [])]


def check_k8s() -> None:
    for env_name in ENVIRONMENTS:
        check_k8s_overlay(env_name)
    # Every production farm node has its own state bucket in the workers'
    # topology (deploy/k8s/base/data/nats.md).
    tool = nats_accounts()
    hosts = farm_hosts()
    buckets = k8s_buckets(k8s_documents("prod"))
    problems = [
        f"farm host {h}: no bucket rsh-farm-state-{tool.node_id(h)} in the workers' topology"
        for h in hosts
        if f"rsh-farm-state-{tool.node_id(h)}" not in buckets
    ]
    if not hosts:
        problems.append("no farm host in the production inventory")
    report(f"k8s: a state bucket per farm node ({len(hosts)} of them)", problems)


def check_k8s_overlay(env_name: str) -> None:
    docs = k8s_documents(env_name)
    shutil.rmtree("/etc/rsh", ignore_errors=True)
    container, env, problems, user, _ = k8s_workload(docs, "rsh-control", "rsh-api")
    config = Path("/etc/rsh/api/api.toml")
    if config.is_file():
        import tomllib

        listen = tomllib.loads(config.read_text())["api"]["listen"]
        problems += probe_problems(container, int(listen.rsplit(":", 1)[1]))
        problems += api_check(config, env, user, production=True)
    else:
        problems.append("no /etc/rsh/api/api.toml from a ConfigMap")
    report(f"k8s {env_name}: rsh-api (ConfigMap, env, secrets, probes)", problems)

    container, env, problems, user, _ = k8s_workload(docs, "rsh-workers", "rsh-workers")
    config = Path("/etc/rsh/workers/workers.yaml")
    if config.is_file():
        document = yaml.safe_load(config.read_text())
        problems += probe_problems(container, int(document["ops"]["listen"].rsplit(":", 1)[1]))
        problems += workers_check(config, env, user)
    else:
        problems.append("no /etc/rsh/workers/workers.yaml from a ConfigMap")
    report(f"k8s {env_name}: rsh-workers (ConfigMap, env, secrets, probes)", problems)


# ----------------------------------------------------------------------------- monitoring


def missing_target_problems(where: str, jobs: list[str], rules_text: str) -> list[str]:
    """Every scraped job has a rule for having no target at all, and no rule
    watches a job nobody scrapes (it would fire for ever)."""
    ruled = re.findall(r'absent\(up\{job="([^"]+)"\}\)', rules_text)
    return [f"{where}: no absent() rule for job {j}" for j in jobs if j not in ruled] + [
        f"{where}: a rule waits for job {j}, which is not scraped" for j in ruled if j not in jobs
    ]


def scrape_target_problems(docs: list, job: dict) -> list[str]:
    """A cluster scrape job reaches a pod of a zone the monitoring zone has a
    flow to, on that flow's port, and nobody else may reach that port."""
    name = job["job_name"]
    namespace = job["kubernetes_sd_configs"][0]["namespaces"]["names"][0]
    keep = next((r["regex"] for r in job.get("relabel_configs", []) if r.get("action") == "keep"), "")
    app, _, port_name = keep.partition(";")
    pods = [
        d["spec"]["template"]
        for d in docs
        if d["kind"] in ("Deployment", "StatefulSet") and d["metadata"]["namespace"] == namespace
        and d["spec"]["template"]["metadata"]["labels"].get("app.kubernetes.io/name") == app
    ]
    ports = [p["containerPort"] for t in pods for c in t["spec"]["containers"]
             for p in c.get("ports", []) if p.get("name") == port_name]
    if not ports:
        return [f"job {name}: no pod of {namespace}/{app} has a port named {port_name!r}"]
    port, labels = ports[0], pods[0]["metadata"]["labels"]

    model = yaml.safe_load((DEPLOY / "zones/zones.yaml").read_text())
    zones = [
        z for z, v in model["zones"].items()
        if v.get("kind") == "k8s" and v.get("namespace") == namespace
        and all(labels.get(k) == val for k, val in v.get("selector", {}).items())
    ]
    reached = [
        z for f in model["flows"] if f["from"] == "z3_monitoring"
        and port in model["services"][f["service"]]["ports"] for z in f["to"]
    ]
    problems = [] if zones and set(zones) <= set(reached) else [
        f"job {name}: no flow from z3_monitoring to {zones or namespace} on port {port}"
    ]

    allowed = []
    for d in docs:
        if d["kind"] != "NetworkPolicy" or d["metadata"]["namespace"] != namespace:
            continue
        selector = d["spec"].get("podSelector", {}).get("matchLabels", {})
        if not all(labels.get(k) == v for k, v in selector.items()):
            continue
        for rule in d["spec"].get("ingress", []):
            if "ports" in rule and port not in [p.get("port") for p in rule["ports"]]:
                continue
            for source in rule.get("from") or [{}]:
                allowed.append(
                    (source.get("namespaceSelector") or {}).get("matchLabels", {})
                    .get("kubernetes.io/metadata.name")
                )
    if allowed != ["monitoring"] * len(allowed) or not allowed:
        problems.append(f"job {name}: the NetworkPolicies let {allowed or 'nobody'} reach port {port}, not the monitoring namespace alone")
    return problems


def check_scraping() -> None:
    for env_name in ENVIRONMENTS:
        docs = k8s_documents(env_name)
        maps = {d["metadata"]["name"]: d["data"] for d in docs
                if d["kind"] == "ConfigMap" and d["metadata"].get("namespace") == "monitoring"}
        jobs = yaml.safe_load(maps["rsh-scrape-config"]["rsh-scrape.yaml"])["scrape_configs"]
        problems = missing_target_problems(
            env_name, [j["job_name"] for j in jobs], "\n".join(maps["rsh-alert-rules"].values())
        )
        for job in jobs:
            problems += scrape_target_problems(docs, job)
        report(f"k8s {env_name}: monitoring scrapes {len(jobs)} jobs, as the zone model allows", problems)

    config = DEPLOY / "compose/config"
    scrape = yaml.safe_load((config / "prometheus.yaml").read_text())
    problems = missing_target_problems(
        "compose", [j["job_name"] for j in scrape["scrape_configs"]], (config / "targets.rules.yaml").read_text()
    )
    if "/etc/prometheus/targets.rules.yaml" not in scrape["rule_files"]:
        problems.append("compose: prometheus.yaml does not load targets.rules.yaml")
    listens = {"farm": (config / "farm.yaml.tmpl").read_text(), "workers": (config / "workers.yaml").read_text()}
    services = compose()["services"]
    for job in scrape["scrape_configs"]:
        for target in job["static_configs"][0]["targets"]:
            host, port = target.rsplit(":", 1)
            if host not in services:
                problems.append(f"compose: {target} is no service")
            elif host in listens and not re.search(rf"^ops:\n(?:\s+#.*\n)*\s+listen: 0\.0\.0\.0:{port}$", listens[host], re.M):
                problems.append(f"compose: {host} does not serve its metrics on {target}")
    report("compose: the farm and the workers are scraped, and missed when gone", problems)


# ----------------------------------------------------- command lines and environment names


def help_of(binary: str, *sub: str) -> tuple[set, set, set]:
    """(flags, flags taking a value, subcommands) from the binary's own --help."""
    status, out, err = run([binary, *sub, "--help"])
    if status != 0:
        raise SystemExit(f"{binary} {' '.join(sub)} --help: {err}")
    flags, valued, commands, section = set(), set(), set(), ""
    for line in out.splitlines():
        if line.rstrip().endswith(":") and not line.startswith(" "):
            section = line.strip()
            continue
        if section == "Commands:":
            m = re.match(r"\s{2}([a-z][a-z0-9-]*)", line)
            if m:
                commands.add(m.group(1))
        m = re.match(r"\s+(?:(-\w), )?(--[a-z0-9-]+)( <)?", line)
        if m:
            for name in (m.group(1), m.group(2)):
                if name:
                    flags.add(name)
                    if m.group(3):
                        valued.add(name)
    return flags, valued, commands - {"help"}


def argv_problems(binary: str, argv: list[str]) -> list[str]:
    flags, valued, commands = help_of(binary)
    problems, sub, i = [], None, 0
    while i < len(argv):
        token = argv[i]
        if token.startswith("-"):
            name = token.split("=", 1)[0]
            if name not in flags:
                problems.append(f"{binary} has no option {name}")
            elif name in valued and "=" not in token:
                i += 1
        elif sub is None and token in commands:
            sub = token
            more, more_valued, _ = help_of(binary, sub)
            flags, valued = flags | more, valued | more_valued
        elif sub is not None and binary == "rsh-edge" and sub in ("genkey", "pubkey"):
            pass  # their path argument
        else:
            problems.append(f"{binary} has no subcommand or argument {token!r}")
        i += 1
    return problems


def env_problems(binary: str, names) -> list[str]:
    """Each RSH_* variable is one the binary's own crate (or a store library) reads."""
    crates = {binary, "rsh-store", "rsh-bus"}
    text = "".join(p.read_text(errors="replace") for c in crates for p in (REPO / "crates" / c / "src").rglob("*.rs"))
    return [
        f"{binary} reads no variable {n}"
        for n in sorted(names)
        if n.startswith("RSH_") and f'"{n}"' not in text
    ]


# Set on a service although its binary does not read it: compose recreates a
# container when its environment changes, and rsh-farm reads its configuration
# (rendered by init from this value) only at start.
UNREAD_BY_DESIGN = {("compose farm", "RSH_DECOY_ADDRESS")}


def command_lines() -> None:
    problems = []
    seen = 0

    def one(where: str, binary: str, argv: list, env_names=()):
        nonlocal seen
        seen += 1
        env_names = [n for n in env_names if (where, n) not in UNREAD_BY_DESIGN]
        for p in argv_problems(binary, argv) + env_problems(binary, env_names):
            problems.append(f"{where}: {p}")

    for name, service in compose()["services"].items():
        entry = service.get("entrypoint") or []
        if entry and Path(entry[0]).name in BINARIES:
            argv = [interpolate(a, COMPOSE_VALUES) for a in entry[1:] + (service.get("command") or [])]
            one(f"compose {name}", Path(entry[0]).name, argv, service_env(service))
    for env_name in ENVIRONMENTS:
        for doc in k8s_documents(env_name):
            if doc["kind"] != "Deployment":
                continue
            for c in doc["spec"]["template"]["spec"]["containers"] + doc["spec"]["template"]["spec"].get("initContainers", []):
                command = c.get("command") or []
                program = Path(command[0]).name if command else c["name"]
                if program in BINARIES:
                    one(f"k8s {env_name} {c['name']}", program, command[1:] + c.get("args", []),
                        [e["name"] for e in c.get("env", [])])
    units = list((DEPLOY / "ansible").rglob("*.service.j2")) + list(Path("/tmp/render").rglob("*.service"))
    for unit in units:
        text = unit.read_text()
        for line in text.splitlines():
            m = re.match(r"Exec(?:Start|StartPre|Stop|Reload)=[-@+!:]*(\S*/(rsh-[a-z]+))\s*(.*)", line)
            if not m or m.group(2) not in BINARIES:
                continue
            argv = shlex.split(re.sub(r"\{\{.*?\}\}", "PATH", m.group(3)))
            names = re.findall(r"^Environment=(RSH_[A-Z0-9_]+)=", text, re.M)
            one(f"unit {unit.name}", m.group(2), argv, names)
    dockerfiles = [p for p in DEPLOY.rglob("*Dockerfile")]
    for dockerfile in dockerfiles:
        for line in dockerfile.read_text().splitlines():
            m = re.match(r"(ENTRYPOINT|CMD)\s+(\[.*\])", line)
            if not m:
                continue
            argv = json.loads(m.group(2))
            if argv and Path(argv[0]).name in BINARIES:
                one(f"{dockerfile.name} {m.group(1)}", Path(argv[0]).name, argv[1:])
    if seen < 8:
        problems.append(f"only {seen} command lines found: the check lost sight of some")
    report(f"command lines and RSH_* variables ({seen} of them)", problems)


# Where run.sh wants the rendered units, for systemd-analyze (tests/units).
UNITS_OUT = Path("/units-out")


def collect_units() -> None:
    problems = ansible_render("twin_host", "twin-1.rsh.internal.example", {}, Path("/tmp/secrets/twin"))
    report("ansible twin_host: units render", problems)
    if not UNITS_OUT.is_dir():
        return
    for unit in sorted(Path("/tmp/render").glob("*/*")):
        if unit.suffix in (".service", ".socket", ".timer"):
            target = UNITS_OUT / unit.name
            target.write_text(unit.read_text())
            target.chmod(0o644)


def check_units() -> None:
    """Static properties of the units that no parser checks."""
    problems = []
    contain = (DEPLOY / "ansible/roles/twin_host/templates/rsh-twin-contain.service.j2").read_text()
    for line in contain.splitlines():
        # systemd stops at the first command that fails, unless it is marked "-":
        # a missing agent unit must not leave the twin bridges up.
        if re.match(r"ExecStart=(?!-)", line) and re.search(r"systemctl stop|ip link set", line):
            problems.append(f"rsh-twin-contain.service: a failure of this step skips the rest: {line}")
    report("containment unit: every step is tried", problems)

    problems = []
    for unit in ("rsh-farm.service", "rsh-edge.service", "rsh-edge-keygen.service", "rsh-node-relay.service"):
        found = list(Path("/tmp/render").glob(f"*/{unit}"))
        if not found:
            problems.append(f"{unit}: not rendered")
        for path in found:
            # 0 does not stop a core_pattern pipe handler; 1 does.
            if "LimitCORE=1" not in path.read_text().splitlines():
                problems.append(f"{path.parent.name}/{unit}: LimitCORE=1 is missing")
    report("units: no core dump reaches a crash handler", problems)

    # systemd-analyze scores a lost capability as an improvement; the service
    # then cannot do its work. One more is an exposure.
    problems = []
    for unit, needed in {
        "rsh-farm.service": {"CAP_NET_BIND_SERVICE"},
        "rsh-edge.service": {"CAP_NET_RAW", "CAP_NET_ADMIN"},
    }.items():
        for path in Path("/tmp/render").glob(f"*/{unit}"):
            for key in ("AmbientCapabilities", "CapabilityBoundingSet"):
                lines = re.findall(rf"^{key}=(.*)$", path.read_text(), re.M)
                if len(lines) != 1 or set(lines[0].split()) != needed:
                    problems.append(f"{path.parent.name}/{unit}: {key} is {lines}, not {sorted(needed)}")
    report("units: exactly the capabilities the programs use", problems)


def tasks_of(node) -> list:
    """Every task of a parsed task file or playbook, inside blocks and plays too."""
    found = []
    for item in node if isinstance(node, list) else []:
        if isinstance(item, dict):
            found.append(item)
            for key in ("block", "rescue", "always", "tasks", "pre_tasks", "post_tasks", "handlers"):
                found += tasks_of(item.get(key))
    return found


def check_secret_tasks() -> None:
    """A task that reads the secret store must not print what it read."""
    problems, seen = [], 0
    ansible = DEPLOY / "ansible"
    for path in sorted([*ansible.glob("roles/*/tasks/*.yml"), *ansible.glob("playbooks/*.yml")]):
        for task in tasks_of(yaml.safe_load(path.read_text())):
            own = {k: v for k, v in task.items() if k not in ("block", "rescue", "always", "tasks", "pre_tasks", "post_tasks", "handlers", "vars", "roles")}
            if "lookup('rsh_secret'" in json.dumps(own, default=str):
                seen += 1
                if task.get("no_log") is not True:
                    problems.append(f"{path.relative_to(ansible)}: {task.get('name')!r} reads a secret without no_log")
    if not seen:
        problems.append("no task reads the secret store: the check lost sight of them")
    report(f"ansible: tasks that read secrets do not log them ({seen} of them)", problems)


def main() -> int:
    missing = [b for b in BINARIES if not os.access(BIN / b, os.X_OK)]
    if missing:
        print(f"missing binaries in {BIN}: {', '.join(missing)}")
        return 2
    Path("/tmp/render").mkdir(exist_ok=True)

    check_ansible_farm("ansible farm: defaults and example inventory", {})
    check_ansible_farm(
        "ansible farm: twins, fake internet and fetch proxy set",
        {
            "farm_twins": {"driver": {"kind": "memory"}, "pool": {"kinds": [], "max_total_twins": 1,
                                                               "allow_without_probes": True}},
            "farm_fakenet": {"config": {}},
            "farm_fetch_proxy": "10.66.1.30:3128",
            "farm_state_bucket": "",
        },
    )
    check_farm_refusals()
    check_upgrade_restarts_once()
    check_ansible_sensor(
        "ansible sensor: external, with the control plane", "sensor_external",
        {"sensor_control_url": "https://nodes.rsh.example.net:8443/api/v1/nodes/desired-state"},
    )
    check_ansible_sensor("ansible sensor: internal, tunnel only", "sensor_internal", {})
    check_cloudinit()
    check_container_limits()
    check_compose()
    check_demo()
    check_k8s()
    check_scraping()
    check_secret_volume_modes()
    check_no_written_secrets()
    command_lines()
    collect_units()
    check_units()
    check_secret_tasks()

    print(f"{len(FAILURES)} failed")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
