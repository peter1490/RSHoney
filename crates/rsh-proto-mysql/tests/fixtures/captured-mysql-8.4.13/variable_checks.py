#!/usr/bin/env python3
"""Probes what `SET` takes for each variable of persona.yaml on the lab reference
mysql-8.4.13, and which variables have no GLOBAL value. Writes `check:` and `session_only:`
into the variable lines of the `# BEGIN derived` block (run it after `derive.py persona`), the
error texts into the `# BEGIN generated:variable-errors` block, and the names `SHOW GLOBAL
VARIABLES` lists into global-variable-names.txt. Standard library only.

    lab/up.sh mysql-8.4.13 --no-build            # a FRESH reference: variables are written
    (cd crates/rsh-proto-mysql && cargo build --example lab_scenarios)
    python3 variable_checks.py --scenarios-bin <path to lab_scenarios> \
        --target 127.0.0.1:18150 --scratch <empty directory>

Values that could make the server allocate a great deal are set for the session only (and
`max_connections`). Every variable is set back after its probes. The run stops when less than
8 GB of the disk are free: a probe once made the server rewrite its redo log until the disk
was full.
"""
import argparse
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_statements import ROOT, Reference, replace_block  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
HUGE = 18446744073709551615
# Probes that find the unit an integer is kept in.
BLOCK_PROBES = [2097151, 1048575, 100001, 1234567]
BLOCKS = [1048576, 65536, 16384, 8192, 4096, 1024, 1000, 512, 128, 100, 1]
ENGINE_ALIASES = ["heap", "innobase", "merge", "federated", "ndbcluster"]
LINE = re.compile(r"^    - \{ name: ([a-z0-9_]+), (.*) \}$")


def free_disk():
    if shutil.disk_usage("/").free < 8e9:
        raise SystemExit("less than 8 GB free: stopping")


def cells(a):
    return [[None if v is None else v.decode() for v in r] for r in a.get("rows", [])]


def code(a):
    return a["error"]["code"] if "error" in a else None


def one(a):
    rows = cells(a)
    return rows[0][0] if rows else None


def literal(v):
    if v is None:
        return "NULL"
    if re.fullmatch(r"-?\d+(\.\d+)?", v):
        return v
    return "'" + v.replace("\\", "\\\\").replace("'", "''") + "'"


def restore(scope, name, before):
    return f"set {scope} {name} = {literal(before)}"


class Probe:
    def __init__(self, ref):
        self.ref = ref
        self.messages = {}

    def run(self, statements):
        return self.ref.run(ROOT, None, statements)

    def keep(self, key, a, **subst):
        e = a["error"]
        text = e["message"].replace("{", "{{").replace("}", "}}")
        for value, name in subst.items():
            text = text.replace(name, "{" + value + "}")
        self.messages[key] = {"code": e["code"], "state": e["state"], "message": text}

    def values(self, scope, name, probes):
        """Sets each value in turn; returns (error code, value read, warnings) per probe."""
        read = f"select @@{scope}.{name}"
        before = one(self.run([read])[0])
        statements = []
        for written in probes:
            statements += [f"set {scope} {name} = {written}", "show warnings", read,
                           restore(scope, name, before)]
        answers = self.run(statements)
        out = []
        for k, written in enumerate(probes):
            ok, warnings, value = answers[4 * k], answers[4 * k + 1], answers[4 * k + 2]
            cut = [r for r in cells(warnings) if r[1] == "1292"]
            if cut and "truncated_value" not in self.messages:
                text = cut[0][2].replace(f" {name} ", " {name} ").replace(
                    f"'{written}'", "'{value}'")
                text = text.replace(name, "{name}")
                if "{value}" in text:
                    self.messages["truncated_value"] = {"code": 1292, "state": "HY000",
                                                        "message": text}
            out.append((code(ok), None if code(ok) else one(value), bool(cut)))
        return out

    def integer(self, scope, name, info):
        low, high = info
        probes = ["true", "-5"] + [str(v) for v in BLOCK_PROBES]
        if scope == "session" or name == "max_connections":
            probes.append(str(HUGE))
        got = dict(zip(probes, self.values(scope, name, probes)))
        outside = None
        errors = {c for c, _, _ in got.values() if c is not None}
        if errors & {1231, 1438}:
            outside = "wrong_value"
        elif errors:
            return None
        minimum = int(float(low)) if low not in (None, "") else 0
        maximum = int(float(high)) if high not in (None, "") else HUGE
        c, value, cut = got["-5"]
        if c is None and cut and value is not None:
            minimum = int(value)
        if str(HUGE) in got:
            c, value, cut = got[str(HUGE)]
            if c is None and cut and value is not None:
                maximum = max(int(value), minimum)
            elif c is None and value is not None:
                maximum = int(value)
        seen = [(int(p), int(v)) for p, (c, v, _) in got.items()
                if p != "true" and c is None and v is not None and int(p) >= 0]
        positive = [(v, cut) for p, (c, v, cut) in got.items()
                    if p != "true" and c is None and int(p) > 0]
        if positive and all(v == "0" and not cut for v, cut in positive):
            # Written but always read as 0 (the seeds of RAND).
            maximum, seen = HUGE, []
        results = {v for p, v in seen if p != HUGE}
        if len(results) == 1 and len(seen) > 2:
            only = results.pop()
            if all(p > only for p, _ in seen if p != HUGE):
                maximum = only
            elif all(p < only for p, _ in seen if p != HUGE):
                minimum = only

        def kept(value, block):
            value = min(max(value, minimum), maximum)
            if block > 1 and value > 0:
                value = max(value - value % block, minimum)
            return value

        if minimum > maximum:
            # A negative limit is reported as an unsigned 32-bit number.
            minimum -= 1 << 32

        def inside():
            return [(p, v) for p, v in seen if minimum < p < maximum and p != HUGE]

        # A unit shows only on a value inside the limits.
        if not inside() and 1 < maximum - minimum and maximum < BLOCK_PROBES[2]:
            extra = sorted({maximum - 1, (minimum + maximum) // 2 | 1, minimum + 1})
            read = self.values(scope, name, [str(x) for x in extra])
            seen += [(x, int(v)) for x, (c, v, _) in zip(extra, read)
                     if c is None and v is not None]
        units = BLOCKS if inside() else [1]
        block = next((b for b in units
                      if all(kept(p, b) == v for p, v in seen if p != HUGE)), None)
        if block is None:
            return None
        # The highest value itself can be a multiple the unit does not reach.
        if str(HUGE) in got and got[str(HUGE)][1] is not None:
            maximum = max(maximum, int(got[str(HUGE)][1]))
        refused = got["true"][0]
        if refused == 1438:
            # Too small a value would drop the key cache.
            self.keep("default_keycache", self.run([f"set {scope} {name} = 0"])[0])
            minimum, outside = block, "default_keycache"
        elif refused == 1231:
            # Only the value it has is taken.
            current = int(one(self.run([f"select @@{scope}.{name}"])[0]))
            minimum, maximum = current, current
        check = {"kind": "integer", "min": minimum, "max": min(maximum, HUGE)}
        if block > 1:
            check["block"] = block
        if outside:
            check["outside"] = outside
        return check

    def number(self, scope, name):
        probes = ["-5", "1234567", "1.5"]
        if scope == "session":
            probes.append(str(HUGE))
        got = dict(zip(probes, self.values(scope, name, probes)))
        frac = got["1.5"][1]
        if frac is None or "." not in frac:
            return None
        places = len(frac.split(".")[1])
        minimum = got["-5"][1] if got["-5"][2] and name != "timestamp" else "0"
        maximum = None
        for p in [str(HUGE), "1234567"]:
            if p in got and got[p][2] and got[p][1] is not None:
                maximum = got[p][1]
        if maximum is None:
            maximum = "1.7976931348623157e308" if name != "timestamp" else "2147483647"
        check = {"kind": "number", "min": minimum, "max": maximum, "places": places}
        if str(HUGE) in got and got[str(HUGE)][0] == 1231:
            check["above"] = "wrong_value"
        return check

    def warning(self, key, statement, **subst):
        """Keeps the text of the first warning a statement raises."""
        answers = self.run([statement, "show warnings"])
        _, number, message = cells(answers[1])[0]
        e = {"code": int(number), "state": "HY000", "message": message}
        self.keep(key, {"error": e}, **subst)

    def members(self, scope, name):
        """The members of a list variable by bit, read one bit at a time."""
        read = f"select @@{scope}.{name}"
        before = one(self.run([read])[0])
        members, combined = [], {}
        for bit in range(64):
            a = self.run([f"set {scope} {name} = {1 << bit}", read, restore(scope, name, before)])
            if code(a[0]) == 1231:
                break
            if code(a[0]) is not None:
                self.keep("unsupported_sql_mode", a[0], value=f"0x{1 << bit:08x}")
                members.append("")
                continue
            names = one(a[1]).split(",")
            if len(names) > 1:
                combined[bit] = names
            members.append(names[0] if len(names) == 1 else None)
        singles = {m for m in members if m}
        expands = {}
        for bit, names in combined.items():
            [own] = [n for n in names if n not in singles]
            members[bit] = own
            expands[own] = [n for n in names if n != own]
        empty = self.run([f"set {scope} {name} = ''", restore(scope, name, before)])[0]
        check = {"kind": "set", "members": members}
        if expands:
            check["expands"] = expands
        if code(empty) is None:
            check["empty"] = True
        if "" in members:
            check["unsupported"] = "unsupported_sql_mode"
        return check

    def enumeration(self, scope, name):
        read = f"select @@{scope}.{name}"
        before = one(self.run([read])[0])
        values = []
        for index in range(0, 64):
            a = self.run([f"set {scope} {name} = {index}", read, restore(scope, name, before)])
            if code(a[0]) is not None:
                if code(a[0]) != 1231:
                    return None
                break
            value = one(a[1])
            if value is None or "," in value or re.fullmatch(r"-?\d+(\.\d+)?", value or ""):
                return None
            values.append(value)
        return {"kind": "enumeration", "values": values} if values else None

    def engine(self, scope, name):
        engines = [r[0] for r in cells(self.run(["show engines"])[0])]
        read = f"select @@{scope}.{name}"
        before = one(self.run([read])[0])
        names = {}
        for engine in sorted({e.lower() for e in engines} | set(ENGINE_ALIASES)):
            a = self.run([f"set {scope} {name} = '{engine}'", read,
                          restore(scope, name, before)])
            if code(a[0]) is None:
                names[engine] = one(a[1])
            elif code(a[0]) == 1286:
                self.keep("unknown_engine", a[0], value=engine)
        return {"kind": "engine", "names": names}

    def time_zone(self):
        a = self.run(["set session time_zone = 'rsh/nowhere'"])[0]
        self.keep("unknown_time_zone", a, value="rsh/nowhere")
        zones = [r[0] for r in cells(self.run(
            ["select name from mysql.time_zone_name order by name"])[0])]
        return {"kind": "time_zone", "zones": zones}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scenarios-bin", required=True)
    p.add_argument("--target", default="127.0.0.1:18150")
    p.add_argument("--scratch", required=True)
    p.add_argument("--persona", default=os.path.join(HERE, "persona.yaml"))
    args = p.parse_args()
    os.makedirs(args.scratch, exist_ok=True)
    probe = Probe(Reference(args))

    session = {r[0] for r in cells(probe.run(["show variables"])[0])}
    global_ = {r[0] for r in cells(probe.run(["show global variables"])[0])}
    session_only = session - global_
    with open(os.path.join(os.path.dirname(os.path.abspath(args.persona)),
                           "global-variable-names.txt"), "w") as f:
        f.write("".join(n + "\n" for n in sorted(global_)))
    info = {r[0]: (r[1], r[2]) for r in cells(probe.run(
        ["select variable_name, min_value, max_value from performance_schema.variables_info"])[0])}
    if session_only:
        name = sorted(session_only)[-1]
        a = probe.run([f"select @@global.{name}"])[0]
        probe.keep("not_global_variable", a, name=name)

    text = open(args.persona).read()
    checks = {}
    lines = text.split("\n")
    inside = False
    for at, line in enumerate(lines):
        if line.startswith("  # BEGIN derived (derive.py persona)"):
            inside = True
        elif line == "  # END derived":
            inside = False
        m = LINE.match(line) if inside else None
        if not m:
            continue
        free_disk()
        name, rest = m.group(1), m.group(2)
        rest = re.sub(r", check: \{.*\}$", "", rest)
        rest = rest.replace(", session_only: true", "")
        check = None
        if name in ("sql_mode", "log_output"):
            check = probe.members("session" if name == "sql_mode" else "global", name)
        elif "read_only: true" not in rest and "directories:" not in rest:
            a = probe.run([f"set session {name} = 'zzz_invalid'",
                           f"set global {name} = 'zzz_invalid'"])
            first = code(a[0])
            scope = "session" if first not in (1229, None) else "global"
            refused = a[0] if scope == "session" else a[1]
            what = code(refused)
            if what == 1232:
                if probe.values(scope, name, ["1.5"])[0][0] is None:
                    check = probe.number(scope, name)
                else:
                    check = probe.integer(scope, name, info.get(name, (None, None)))
            elif what == 1231 and "values:" not in rest:
                check = probe.enumeration(scope, name)
            elif what == 1115:
                probe.keep("unknown_charset", refused, value="zzz_invalid")
                null = probe.values(scope, name, ["null"])[0][0] is None
                check = {"kind": "character_set", "null": null}
            elif what == 1273:
                probe.keep("unknown_collation", refused, value="zzz_invalid")
                check = {"kind": "collation"}
            elif what == 1286:
                check = probe.engine(scope, name)
            elif what == 1298:
                check = probe.time_zone()
        if name in session_only:
            rest += ", session_only: true"
            if "read_only: true" not in rest and "global_error:" not in rest:
                rest += ", global_error: session_variable"
        if check:
            if check["kind"] in ("character_set", "collation", "engine", "time_zone",
                                 "enumeration"):
                # These are judged by the check, not by a table of literals.
                rest = rest.replace(', values: { "null": "" }', "")
            rest += ", check: " + json.dumps(check, ensure_ascii=False)
            checks[name] = check["kind"]
        lines[at] = f"    - {{ name: {name}, {rest} }}"

    probe.warning("utf8_alias", "set session character_set_results = utf8")
    probe.warning("utf8mb3_deprecated", "set session character_set_results = utf8mb3")
    probe.warning("utf8mb3_collation", "set session collation_connection = utf8mb3_bin",
                  collation="utf8mb3_bin")
    mismatch = probe.run(["set names utf8mb4 collate latin1_bin"])[0]
    probe.keep("collation_mismatch", mismatch, collation="latin1_bin", charset="utf8mb4")

    text = "\n".join(lines)
    block = []
    for key in sorted(probe.messages):
        e = probe.messages[key]
        block += [f"  {key}:", f"    code: {e['code']}", f"    state: {json.dumps(e['state'])}",
                  f"    message: {json.dumps(e['message'], ensure_ascii=False)}"]
    text = replace_block(text, "variable-errors", block)
    open(args.persona, "w").write(text)
    kinds = {}
    for k in checks.values():
        kinds[k] = kinds.get(k, 0) + 1
    print(f"session only: {len(session_only)}; checks: {kinds}; errors: "
          f"{sorted(probe.messages)}", file=sys.stderr)


if __name__ == "__main__":
    main()
