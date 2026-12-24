#!/usr/bin/env python3
"""Every metric family the binaries export, read from their source code.

The families are what `/metrics` of rsh-farm, rsh-workers and rsh-api can write
(a histogram counts once, without `_bucket`, `_sum` and `_count`). Some appear
only with the matching configuration (twins, a kill list, the tunnel, a bus, the
store). Each family of names built at run time has its own rule below; a writer
that none of the rules knows is an error, so that a new one is not missed.

    catalog.py                      # print the families, one per line
    catalog.py --scrape FILE...     # compare with saved /metrics pages

Standard library only.
"""

import pathlib
import re
import sys

CRATES = pathlib.Path(__file__).resolve().parent.parent.parent.parent / "crates"


def source(*parts: str) -> str:
    return CRATES.joinpath(*parts).read_text(errors="replace")


def need(pattern: str, text: str, what: str, flags: int = re.M | re.S) -> str:
    m = re.search(pattern, text, flags)
    if not m:
        raise SystemExit(f"catalog.py: {what} not found: the source changed, update the rule")
    return m[1] if m.groups() else m[0]


def macro_names(text: str, macro: str) -> list[str]:
    """The identifiers listed in an invocation of `macro!{ name: "help", ... }`."""
    body = need(rf"^{macro}! \{{\n(.*?)^\}}", text, f"the {macro}! list")
    return re.findall(r"^\s*([a-z][a-z0-9_]*):\s*\"", body, re.M)


def tuple_names(text: str) -> list[str]:
    """The first string of every `("name", ...)` tuple."""
    return re.findall(r'\(\s*"([a-z][a-z0-9_]*)",', text)


def bus_families(prefix: str) -> list[str]:
    """`rsh_bus::prometheus_text` with a component's prefix."""
    body = need(r"^pub fn prometheus_text\(.*?^\}", source("rsh-bus/src/telemetry.rs"), "rsh-bus prometheus_text")
    names = tuple_names(body)
    names += re.findall(r'format!\("\{prefix\}_([a-z0-9_]+)"\)', body)
    if not names:
        raise SystemExit("catalog.py: rsh-bus exports no name")
    return [f"{prefix}_{n}" for n in names]


def farm() -> set[str]:
    metrics = source("rsh-farm/src/metrics.rs")
    out = [f"rsh_farm_{n}" for n in macro_names(metrics, "counters")]
    decoys = need(r"for \(metric, help\) in \[(.*?)\] \{", metrics, "the per-decoy families")
    out += [f"rsh_farm_{n}" for n in tuple_names(decoys)]
    gauges = need(r"^    fn gauges\(.*?^    \}", source("rsh-farm/src/node.rs"), "fn gauges")
    out += [f"rsh_farm_{n}" for n in re.findall(r'\(\s*"([a-z0-9_]+)",\s*"', gauges)]
    events = source("rsh-farm/src/frontend/tunnel/events.rs")
    out += [f"rsh_farm_tunnel_{n}" for n in macro_names(events, "tunnel_counters")]
    render = need(r"pub fn render_metrics\(.*?^    \}", source("rsh-farm/src/frontend/tunnel/mod.rs"), "tunnel render_metrics")
    sizes = need(r"(.*?)(?=if let Some\(\(c, inbound_dropped\)\))", render, "the hub block", re.S)
    hub = need(r"if let Some\(\(c, inbound_dropped\)\)(.*)", render, "the hub block", re.S)
    out += [f"rsh_farm_tunnel_{n}" for n in tuple_names(sizes)]
    out += [f"rsh_farm_tunnel_hub_{n}" for n in tuple_names(hub)]
    return set(out)


def workers() -> set[str]:
    # Literal names of the pipeline's own families.
    out = set(re.findall(r'"(rsh_workers_[a-z0-9_]*[a-z0-9])"', source("rsh-workers/src/metrics.rs")))
    out |= {"rsh_workers_ready"}
    app = source("rsh-workers/src/app.rs")
    store = need(r"pub fn render_store_metrics\(.*?^\}", app, "render_store_metrics")
    out |= {f"rsh_workers_store_{n}" for n in re.findall(r'\bc\(\s*"([a-z0-9_]+)",', store)}
    out |= set(re.findall(r"# TYPE (rsh_workers_store_[a-z_]+) ", store))
    for kind, fn in (("checkpoint_orphan", "render_sweep_metrics"), ("delivery_ledger", "render_ledger_metrics")):
        body = need(rf"fn {fn}\(.*?^\}}", app, fn)
        out |= {f"rsh_workers_{kind}_{n}" for n in tuple_names(body)}
    job = need(r"pub fn render_metrics\(&self\) -> String \{.*?^    \}", source("rsh-workers/src/stages/novelty/job.rs"),
               "the novelty baseline's render_metrics")
    out |= {f"rsh_workers_novelty_baseline_{n}" for n in tuple_names(job)}
    out |= set(bus_families("rsh_workers_bus"))
    return out


def api() -> set[str]:
    metrics = source("rsh-api/src/metrics.rs")
    out = set(re.findall(r'"(rsh_api_[a-z0-9_]*[a-z0-9])"', metrics))
    out |= set(re.findall(r"# TYPE (rsh_api_[a-z0-9_]+) ", metrics))
    out.discard("rsh_api_bus")
    return out | set(bus_families("rsh_api_bus"))


# Files that write the text format, and the rule above that reads each.
WRITERS = {
    "rsh-farm/src/metrics.rs",
    "rsh-farm/src/frontend/tunnel/events.rs",
    "rsh-farm/src/frontend/tunnel/mod.rs",
    "rsh-workers/src/metrics.rs",
    "rsh-workers/src/app.rs",
    "rsh-workers/src/ops.rs",
    "rsh-workers/src/stages/novelty/job.rs",
    "rsh-api/src/metrics.rs",
    "rsh-bus/src/telemetry.rs",
}


def unknown_writers() -> list[str]:
    found = []
    for crate in ("rsh-farm", "rsh-workers", "rsh-api", "rsh-bus"):
        for f in sorted((CRATES / crate / "src").rglob("*.rs")):
            name = str(f.relative_to(CRATES))
            text = f.read_text(errors="replace")
            # Test modules check the output; they do not write it.
            text = text.split("#[cfg(test)]")[0]
            if name not in WRITERS and "tests" not in f.parts and f.name != "tests.rs" and '"# TYPE ' in text:
                found.append(name)
    return found


def families() -> dict[str, set[str]]:
    bad = unknown_writers()
    if bad:
        raise SystemExit(f"catalog.py: metrics written by files no rule reads: {', '.join(bad)}")
    return {"rsh-farm": farm(), "rsh-workers": workers(), "rsh-api": api()}


def scraped(page: str) -> set[str]:
    """The families of one /metrics page, from its `# TYPE` lines and samples."""
    typed = set(re.findall(r"^# TYPE (rsh_[a-z0-9_]+) ", page, re.M))
    for name in re.findall(r"^(rsh_[a-z0-9_]+)[ {]", page, re.M):
        base = re.sub(r"_(bucket|sum|count)$", "", name)
        if name not in typed and base not in typed:
            typed.add(name)
    return typed


def main(argv: list[str]) -> int:
    have = families()
    every = set().union(*have.values())
    if argv[:1] != ["--scrape"]:
        print("\n".join(sorted(every)))
        return 0
    bad = 0
    for path in argv[1:]:
        names = scraped(pathlib.Path(path).read_text())
        prefixes = {n.split("_")[1] for n in names}
        for n in sorted(names - every):
            print(f"FAIL {path}: exports {n}, which the rules do not find in the source")
            bad += 1
        for component in sorted(have):
            if component.split("-")[1] in prefixes:
                missing = sorted(have[component] - names)
                print(f"{path}: {len(names)} families; in the source but not on this page: {' '.join(missing) or 'none'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
