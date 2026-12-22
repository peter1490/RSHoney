#!/usr/bin/env python3
"""Checks of the alert rules that promtool cannot make.

Every rsh_* metric in an expression must be exported by the crate its prefix
names; every alert must have a test that fires it (the target rules of each
deployment have their own test file); every runbook named in an annotation must
exist. Standard library only.
"""

import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
DEPLOY = HERE.parent.parent
CRATES = DEPLOY.parent / "crates"
MONITORING = DEPLOY / "k8s/base/monitoring"
# Each rule file with the test file that fires its alerts.
RULE_FILES = (
    (MONITORING / "rsh-alerts.rules.yaml", HERE / "rsh-alerts.test.yaml"),
    (MONITORING / "rsh-targets.rules.yaml", HERE / "rsh-targets.test.yaml"),
    (DEPLOY / "compose/config/targets.rules.yaml", HERE / "compose-targets.test.yaml"),
)

# Metrics of exporters that are not ours.
EXTERNAL = {
    "up",
    "node_filesystem_avail_bytes",
    "node_filesystem_size_bytes",
    "kubelet_volume_stats_available_bytes",
    "kubelet_volume_stats_capacity_bytes",
    "probe_ssl_earliest_cert_expiry",
}
EXTERNAL_PREFIXES = ("node_", "kubelet_", "probe_")
# rsh-farm metrics of the kill-switch change, used by rules that match nothing
# until a node exports them. Remove an entry once the crate has it (reported).
PENDING = {
    "rsh_farm_(rsh_farm_)?kill_list_age_seconds",
    "rsh_farm_(rsh_farm_)?kill_list_stops_everything",
    "rsh_farm_kill_list_unreachable",
    "rsh_farm_kill_list_refused",
}


def source(*parts: str) -> str:
    path = CRATES.joinpath(*parts)
    files = sorted(path.rglob("*.rs")) if path.is_dir() else [path]
    return "\n".join(f.read_text(errors="replace") for f in files)


def macro_names(text: str, macro: str) -> set[str]:
    """The identifiers listed in an invocation of `macro!{ name: "help", ... }`."""
    out: set[str] = set()
    for body in re.findall(rf"^{macro}! \{{\n(.*?)^\}}", text, re.M | re.S):
        out.update(re.findall(r"^\s*([a-z][a-z0-9_]*):\s*\"", body, re.M))
    return out


def exported() -> dict[str, set[str]]:
    farm_counters = macro_names(source("rsh-farm/src/metrics.rs"), "counters")
    tunnel = macro_names(source("rsh-farm/src/frontend/tunnel/events.rs"), "tunnel_counters")
    farm_gauges = set(re.findall(r'"rsh_farm_([a-z0-9_]+)"', source("rsh-farm/src/node.rs")))
    bus = set(re.findall(r'"([a-z0-9_]+)",', source("rsh-bus/src/telemetry.rs")))
    return {
        "farm_counter": farm_counters,
        "farm_tunnel": tunnel,
        "farm_gauge": farm_gauges,
        "bus": bus,
        "workers": set(re.findall(r"rsh_workers_[a-z0-9_]+", source("rsh-workers/src"))),
        "api": set(re.findall(r"rsh_api_[a-z0-9_]+", source("rsh-api/src"))),
    }


def check_metric(name: str, have: dict[str, set[str]]) -> str | None:
    """None when `name` exists, else why not. `name` may hold the optional double prefix."""
    gauge = re.fullmatch(r"rsh_farm_\(rsh_farm_\)\?([a-z0-9_]+)", name)
    if gauge:
        return None if gauge[1] in have["farm_gauge"] else f"rsh-farm has no gauge {gauge[1]}"
    bus = re.fullmatch(r"rsh_(?:\(workers\|api\)|workers|api)_bus_([a-z0-9_]+)", name)
    if bus:
        # Either rsh-bus's health metrics under the service's prefix, or a
        # metric of the service whose name happens to start with `bus_`.
        own = name in have["workers"] | have["api"]
        return None if own or bus[1] in have["bus"] else f"rsh-bus exports no {bus[1]}"
    if name.startswith("rsh_farm_tunnel_"):
        return None if name.removeprefix("rsh_farm_tunnel_") in have["farm_tunnel"] else "no such tunnel counter"
    if name.startswith("rsh_farm_"):
        rest = name.removeprefix("rsh_farm_")
        return None if rest in have["farm_counter"] else "no such farm counter (gauges are double-prefixed)"
    if name.startswith("rsh_workers_"):
        return None if name in have["workers"] else "not found in rsh-workers"
    if name.startswith("rsh_api_"):
        return None if name in have["api"] else "not found in rsh-api"
    return "unknown prefix"


def expressions(text: str) -> list[str]:
    """The `expr:` values, inline or folded (`>-`)."""
    out: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)expr:\s*(.*)$", lines[i])
        i += 1
        if not m:
            continue
        indent, value = len(m[1]), m[2]
        if value in (">-", ">", "|", "|-"):
            block = []
            while i < len(lines) and len(lines[i]) - len(lines[i].lstrip()) > indent:
                block.append(lines[i].strip())
                i += 1
            value = " ".join(block)
        out.append(value.strip("'"))
    return out


def check(rules: str, tests: str, have: dict[str, set[str]], names: set[str]) -> list[str]:
    bad: list[str] = []
    for expr in expressions(rules):
        # Label matchers and string literals hold no metric names, except the
        # __name__ matcher, which is taken first.
        found = re.findall(r'__name__=~"([^"]+)"', expr)
        rest = re.sub(r'\{[^{}]*\}|"[^"]*"|\[[^\]]*\]', " ", expr)
        found += re.findall(r"\b((?:rsh|node|kubelet|probe)_[a-z0-9_]+|up)\b", rest)
        if not found:
            bad.append(f"no metric found in expression: {expr}")
        names.update(found)
        for name in sorted(set(found) - EXTERNAL):
            why = check_metric(name, have)
            if name.startswith(EXTERNAL_PREFIXES):
                bad.append(f"metric {name}: add it to EXTERNAL")
            elif name in PENDING:
                if not why:
                    print(f"note: {name} is exported now; remove it from PENDING")
            elif why:
                bad.append(f"metric {name}: {why}")

    alerts = set(re.findall(r"^\s*- alert:\s*(\S+)", rules, re.M))
    fired = set(re.findall(r'alertname="([A-Za-z]+)"', tests))
    bad += [f"alert {a}: no test fires it" for a in sorted(alerts - fired)]
    bad += [f"test names an unknown alert {a}" for a in sorted(fired - alerts)]
    # A job of a target rule is named in the test that goes with it.
    for job in re.findall(r'absent\(up\{job="([^"]+)"\}\)', rules):
        if f'job="{job}"' not in tests:
            bad.append(f"no test case for the missing target {job}")

    for book in sorted(set(re.findall(r"runbook:\s*(\S+)", rules))):
        if not (DEPLOY.parent / book).is_file():
            bad.append(f"runbook {book} does not exist")
    return bad


def main() -> int:
    have = exported()
    names: set[str] = set()
    bad: list[str] = []
    total = 0
    for rules_file, tests_file in RULE_FILES:
        rules = rules_file.read_text()
        total += len(re.findall(r"^\s*- alert:", rules, re.M))
        bad += [f"{rules_file.name}: {b}" for b in check(rules, tests_file.read_text(), have, names)]
    for line in bad:
        print(f"FAIL {line}")
    print(f"{total} alerts, {len(names)} metric names, {len(bad)} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
