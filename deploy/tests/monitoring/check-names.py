#!/usr/bin/env python3
"""Checks of the alert rules and dashboards that promtool cannot make.

Every rsh_* metric in an expression must be a family the crates export, as
catalog.py reads them from their source; every alert must have a test that fires
it (the target rules of each deployment have their own test file) and a section
of the runbook its annotation names; the dashboards must be up to date and show
every exported family. Standard library only.
"""

import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import catalog  # noqa: E402 - next to this file

DEPLOY = HERE.parent.parent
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
def check_metric(name: str, have: set[str]) -> str | None:
    """None when `name` is exported, else why not. `name` may be a `__name__`
    selector (the optional double prefix, or two components) and may carry a
    histogram suffix."""
    selector = name.replace("(rsh_farm_)?", "")
    if "(" in selector:
        found = {n for n in have if re.fullmatch(re.sub(r"_(bucket|sum|count)$", "", selector), n)}
        return None if found else "no exported family matches"
    if selector in have or re.sub(r"_(bucket|sum|count)$", "", selector) in have:
        return None
    return "no crate exports it"


def families_of(name: str, have: set[str]) -> set[str]:
    """The exported families a name or selector stands for."""
    selector = re.sub(r"_(bucket|sum|count)$", "", name.replace("(rsh_farm_)?", ""))
    if "(" in selector:
        return {n for n in have if re.fullmatch(selector, n)}
    return {selector, name} & have


def names_in(expr: str) -> list[str]:
    """The metric names and `__name__` selectors of a PromQL expression."""
    found = re.findall(r'__name__=~"([^"]+)"', expr)
    # Label matchers and string literals hold no metric names.
    rest = re.sub(r'\{[^{}]*\}|"[^"]*"|\[[^\]]*\]', " ", expr)
    return found + re.findall(r"\b((?:rsh|node|kubelet|probe)_[a-z0-9_]+|up)\b", rest)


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


def check(rules: str, tests: str, have: set[str], names: set[str]) -> list[str]:
    bad: list[str] = []
    for expr in expressions(rules):
        found = names_in(expr)
        if not found:
            bad.append(f"no metric found in expression: {expr}")
        names.update(found)
        for name in sorted(set(found) - EXTERNAL):
            why = check_metric(name, have)
            if name.startswith(EXTERNAL_PREFIXES):
                bad.append(f"metric {name}: add it to EXTERNAL")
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

    for name, book in re.findall(r"- alert:\s*(\S+)(?:(?!- alert:).)*?runbook:\s*(\S+)", rules, re.S):
        path, _, anchor = book.partition("#")
        if not (DEPLOY.parent / path).is_file():
            bad.append(f"runbook {path} does not exist")
        elif anchor != name.lower():
            bad.append(f"alert {name}: its runbook annotation must point at #{name.lower()}")
        elif not re.search(rf"^## {name}$", (DEPLOY.parent / path).read_text(), re.M):
            bad.append(f"alert {name}: {path} has no section for it")
    if len(re.findall(r"runbook:", rules)) != len(re.findall(r"- alert:", rules)):
        bad.append("every alert needs exactly one runbook annotation")
    return bad


def check_dashboards(have: set[str], shown: set[str]) -> list[str]:
    """The dashboards are what deploy/tools/dashboards.py writes, query only
    exported families and, together, show every one of them."""
    bad: list[str] = []
    generator = DEPLOY / "tools/dashboards.py"
    r = subprocess.run([sys.executable, "-B", str(generator), "--check"], capture_output=True, text=True)
    bad += r.stdout.splitlines() if r.returncode else []
    files = sorted((MONITORING / "dashboards").glob("*.json"))
    if not files:
        bad.append("no dashboard")
    for f in files:
        for panel in json.loads(f.read_text())["panels"]:
            for target in panel["targets"]:
                for name in names_in(target["expr"]):
                    why = check_metric(name, have)
                    if why:
                        bad.append(f"{f.name}, panel {panel['title']!r}: metric {name}: {why}")
                    shown.update(families_of(name, have))
    bad += [f"no dashboard shows {n}" for n in sorted(have - shown)]
    return bad


def main() -> int:
    have = set().union(*catalog.families().values())
    names: set[str] = set()
    shown: set[str] = set()
    bad: list[str] = []
    total = 0
    for rules_file, tests_file in RULE_FILES:
        rules = rules_file.read_text()
        total += len(re.findall(r"^\s*- alert:", rules, re.M))
        bad += [f"{rules_file.name}: {b}" for b in check(rules, tests_file.read_text(), have, names)]
    bad += check_dashboards(have, shown)
    for line in bad:
        print(f"FAIL {line.removeprefix('FAIL ')}")
    print(f"{total} alerts, {len(names)} metric names in rules; {len(shown)} of {len(have)} exported "
          f"families on dashboards; {len(bad)} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
