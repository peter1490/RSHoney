"""Turns the set survey (survey.json) and the row table conversations (transcripts_r.json) into
the persona's `writes` rules. Used by compile.py.

A rule is what was observed; where an instance could not be swept (a row that grants the
survey its own access), it takes the value rule of a swept instance of the same object that
answered its three fixed probes the same way, and failing that only those three answers.
"""

import snmp as s
import survey

WRONG_TYPE, WRONG_LENGTH, WRONG_VALUE, INCONSISTENT, NOT_WRITABLE, NO_CREATION = 7, 8, 10, 12, 17, 11
GEN_ERR = 5

# RFC 3584 section 4.4: the SNMPv1 error-status an SNMPv2 one becomes. snmpd also answers
# noSuchName (2) in SNMPv2c itself for some columns of a missing row; it stays itself.
V1 = {0: 0, 1: 1, 2: 2, 5: 5, 6: 2, 7: 3, 8: 3, 9: 3, 10: 3, 11: 2, 12: 3, 13: 5, 14: 5, 15: 5, 16: 2,
      17: 2, 18: 2}


def err(v2):
    return {"v1": V1[v2], "v2": v2}


def status(result):
    """A recorded answer is the error-status; the survey keeps another index next to it."""
    if result is None or isinstance(result, list):
        raise SystemExit(f"survey: unexpected answer {result}")
    return result


def element(h):
    e = bytes.fromhex(h)
    tag, start, end = s.read(e, 0)
    return tag, e[start:end]


def ranges(points, chosen):
    """Inclusive ranges over the sampled `points` whose members are all in `chosen`."""
    out, run = [], None
    for p in sorted(points):
        if p in chosen:
            run = [p, p] if run is None else [run[0], p]
        elif run is not None:
            out.append(run)
            run = None
    if run is not None:
        out.append(run)
    return out


def split(points, wrong_length=True):
    """(accepted, error) for samples {value: status}: the statuses other than wrongValue (and
    wrongLength) are what an acceptable value gets."""
    refusals = (WRONG_VALUE, WRONG_LENGTH) if wrong_length else (WRONG_VALUE,)
    return {p: v for p, v in points.items() if v not in refusals}


def integer_rule(points):
    check, fails = {}, []
    accepted = split(points, wrong_length=False)
    if not accepted:
        fails.append({"error": err(WRONG_VALUE)})
        return check, fails
    if len(accepted) != len(points):
        check["values"] = ranges(points, set(accepted))
    errors = sorted({v for v in accepted.values() if v})
    for e in errors:
        hit = {p for p, v in accepted.items() if v == e}
        if hit == set(accepted):
            fails.append({"error": err(e)})
        else:
            fails.append({"error": err(e), "values": ranges(points, hit)})
    return check, fails


def octet_rule(r, own_length, own_status):
    """From samples of printable octets (s), binary octets (bin, raw3), number texts (n) and
    texts holding a possible tag separator (t)."""
    text = {int(k[1:]): status(v) for k, v in r.items() if k[:1] == "s" and k[1:].isdigit()}
    text.setdefault(own_length, own_status)
    if "wv" in r:
        text.setdefault(300, status(r["wv"]))
    binary = {int(k[3:]): status(v) for k, v in r.items() if k.startswith("bin")}
    numbers = {survey.NUMBERS[int(k[1:])]: status(v) for k, v in r.items()
               if k[:1] == "n" and k[1:].isdigit()}
    check, fails = {}, []
    tags = {survey.TAGS[int(k[1:])]: status(v) for k, v in r.items()
            if k[:1] == "t" and k[1:].isdigit()}
    if len(text) > 4 or binary or numbers:
        inside = [n for n, v in text.items() if v != WRONG_LENGTH]
        if not inside:
            return check, [{"error": err(WRONG_LENGTH)}]
        if len(inside) != len(text):
            low, high = min(inside), max(inside)
            if any(low < n < high and v == WRONG_LENGTH for n, v in text.items()):
                raise SystemExit(f"survey: lengths with holes {text}")
            check["length"] = [low, high if high < max(text) else 65535]
        plain = {text[n] for n in inside if n}
        dirty = {v for n, v in binary.items() if n in inside or "length" not in check}
        if WRONG_VALUE in dirty and WRONG_VALUE not in plain:
            # The binary samples hold a NUL: raw3 says whether that is all that is refused.
            raw = r.get("raw3")
            check["printable" if raw is not None and status(raw) == WRONG_VALUE else "no_nul"] = True
        elif WRONG_VALUE in plain and numbers and binary.get(1, 0) == 0:
            # Text is refused, a number is not (laConfig): the bounds of the number samples.
            if numbers.get("65536") != 0 or numbers.get("65537") != WRONG_VALUE:
                raise SystemExit(f"survey: unexplained number samples {numbers}")
            check["number"] = [0, 65536]
            plain = {0}
        if numbers.get(" 1") == WRONG_VALUE and numbers.get("1") == 0:
            # A tag or tag list: no leading blank.
            check["no_leading_space"] = True
        if tags and text.get(1) == 0:
            separators = [c for c in survey.SEPARATORS if tags.get(f"a{c}") == WRONG_VALUE]
            if separators:
                listed = tags.get(f"a{separators[0]}b") == 0
                expect = {f"a{c}b": 0 if listed else WRONG_VALUE for c in separators}
                expect.update({" a": WRONG_VALUE} if " " in separators else {})
                expect.update({"a  b": WRONG_VALUE} if " " in separators else {})
                if any(tags.get(k) != v for k, v in expect.items()):
                    raise SystemExit(f"survey: unexplained tag samples {tags}")
                check["tags"] = {"separators": [ord(c) for c in separators], "list": listed}
                check.pop("no_leading_space", None)
        if text.get(0) == WRONG_VALUE and 0 in plain:
            check["non_empty"] = True
        errors = sorted({v for v in plain if v not in (0, WRONG_VALUE)})
        if not errors and own_status not in (0, WRONG_VALUE, WRONG_LENGTH):
            errors = [own_status]
        if len(errors) > 1:
            raise SystemExit(f"survey: several errors for octets {text}")
        if plain == {WRONG_VALUE} and "number" not in check:
            errors = [WRONG_VALUE]
        fails = [{"error": err(e)} for e in errors]
    elif own_status:
        fails = [{"error": err(own_status)}]
    return check, fails


def other_rule(r, own_status, own=None):
    """Object identifiers (by arcs), addresses and unsigned integers: one answer for every
    plausible value."""
    check = {}
    long = {int(k[4:]): status(v) for k, v in r.items() if k.startswith("arcs")}
    if long and any(v == WRONG_LENGTH for v in long.values()) and own_status != WRONG_LENGTH:
        fits = [n for n, v in long.items() if v != WRONG_LENGTH]
        check["length"] = [0, max(fits) if fits else 63]
    values = {status(v) for k, v in r.items()
              if k[:1] in "ou" and k != "own" or k.startswith("ip") or k == "own"}
    values.discard(WRONG_LENGTH if check else None)
    others = values - {0}
    if own is not None and status(r["own"]) == 0 and 0 in values and len(others) == 1 \
            and all(status(v) != 0 for k, v in r.items() if k.startswith(("o0", "o1", "o2", "arcs"))):
        # Only the value the object has is accepted (usmUserAuthProtocol).
        e = others.pop()
        return dict(check, oids=[s.oid_text(own)], error=err(e)), []
    if len(values) > 1:
        raise SystemExit(f"survey: several answers {r}")
    e = values.pop() if values else own_status
    return check, ([{"error": err(e)}] if e else [])


def value_rule(tag, own, r):
    """The (check, fails) of one instance from its probes."""
    own_status = status(r["own"])
    if tag == s.INTEGER:
        points = {int(k[1:]): status(v) for k, v in r.items() if k[:1] == "i" and k[1:].lstrip("-").isdigit()}
        points[int.from_bytes(own, "big", signed=True)] = own_status
        if "wv" in r:
            points[2147483647] = status(r["wv"])
        if len(points) <= 2:
            # Not swept: only what the fixed probes showed.
            if own_status:
                return {}, [{"error": err(own_status)}]
            if status(r.get("wv", 0)) == WRONG_VALUE:
                return {"values": [[int.from_bytes(own, "big", signed=True)] * 2]}, []
            return {}, []
        return integer_rule(points)
    if tag == s.OCTETS:
        return octet_rule(r, len(own), own_status)
    return other_rule(r, own_status, own if tag == s.OID else None)


def swept(r):
    return any(k not in ("own", "wv", "wt_int", "wt_str") for k in r)


def signature(r):
    return tuple(r.get(k) for k in ("own", "wv", "wt_int", "wt_str"))


def instance_rules(data):
    """oid -> None (refused like any other), or (check, fails) for a writable instance."""
    spins = set(data["spin"])
    by_object = {}
    for oid, inst in data["instances"].items():
        if swept(inst["r"]):
            by_object.setdefault(survey.object_of(oid), []).append(oid)
    out = {}
    for oid, inst in data["instances"].items():
        r = inst["r"]
        own_tag, own = element(inst["own"])
        answers = [status(v) for v in r.values()]
        if all(v == NOT_WRITABLE for v in answers):
            out[oid] = None
            continue
        if oid in spins and lock_of(data["spin"][oid]):
            out[oid] = ({}, [])
            continue
        wrong_type = status(r["wt_str" if own_tag == s.INTEGER else "wt_int"])
        if wrong_type != WRONG_TYPE:
            if set(answers) != {wrong_type}:
                raise SystemExit(f"survey: {oid} wrong type {wrong_type} but {r}")
            out[oid] = ({}, [{"error": err(wrong_type), "any_type": True}])
            continue
        source = r
        if not swept(r):
            for other in by_object.get(survey.object_of(oid), []):
                o = data["instances"][other]["r"]
                if signature(o) == signature(r) and element(data["instances"][other]["own"])[0] == own_tag:
                    source = dict(o, own=r["own"])
                    break
        if all(v == NOT_WRITABLE for k, v in source.items() if k not in ("wt_int", "wt_str", "wv")) \
                and status(r["own"]) == NOT_WRITABLE:
            # Type and length are judged before the refusal (sysContact set in snmpd.conf).
            check, _ = value_rule(own_tag, own, dict(source, own=0, wv=status(r.get("wv", 0))))  \
                if own_tag == s.OCTETS else ({}, [])
            if own_tag == s.OCTETS and status(r.get("wv", 0)) == WRONG_LENGTH:
                check = {"length": [0, 255]}
                if status(r.get("raw3", 0)) == WRONG_VALUE:
                    check["printable"] = True
                elif any(status(v) == WRONG_VALUE for k, v in r.items() if k.startswith("bin")):
                    check["no_nul"] = True
            out[oid] = (check, [{"error": err(NOT_WRITABLE)}])
            continue
        out[oid] = value_rule(own_tag, own, source)
    return out


def lock_of(spin):
    steps = dict((label, v) for label, v in spin["steps"])
    return steps["current"] == 0 and steps["stale"] == INCONSISTENT and steps["advanced"] == 0


def prefix_of(a, b):
    return a == b or b.startswith(a + ".")


def writes(data, walked):
    """writable, constraints, fail and spin_locks for the instances of the tree."""
    rules = instance_rules(data)
    objects = {}
    for oid in walked:
        if oid in rules:
            objects.setdefault(survey.object_of(oid), []).append(oid)
    writable, constraints, fails = [], [], []
    for obj, oids in objects.items():
        kinds = [rules[o] for o in oids]
        if all(k is None for k in kinds):
            continue
        whole = all(k == kinds[0] for k in kinds)
        for name, rule in ([(obj, kinds[0])] if whole else list(zip(oids, kinds))):
            if rule is None:
                continue
            writable.append(name)
            check, failing = rule
            if check:
                constraints.append(dict(oid=name, **check))
            fails.extend(dict(oid=name, **f) for f in failing)
    # Rules of single instances must not be shadowed: names are matched by prefix, and no
    # instance name here is a prefix of another.
    spin_locks = []
    for oid, spin in data["spin"].items():
        if not lock_of(spin):
            continue
        steps = dict((label, v) for label, v in spin["steps"])
        lock = {"oid": oid, "wrong_value": err(steps["stale"]), "wrong_type": err(steps["str"])}
        probe = data["missing"].get(oid.rsplit(".", 1)[0] + ".250")
        if probe and status(probe["r"]["own"]) == INCONSISTENT:
            lock["any_instance"] = True
        spin_locks.append(lock)
    return writable, constraints, fails, spin_locks


def missing_objects(data, row_entries, absent):
    """The objects a missing instance of which answers noCreation rather than notWritable:
    those with a writable instance (the set survey) and the other table columns (`absent`,
    survey.absent_instances)."""
    out = []
    for column, got in sets(absent, "columns_missing").items():
        if column in (o.rsplit(".", 1)[0] for o in data["missing"]) \
                or any(column.startswith(e + ".") for e in row_entries):
            continue
        if got[0] == NO_CREATION:
            out.append(column)
        elif got[0] != NOT_WRITABLE:
            raise SystemExit(f"survey: missing instance of {column} answered {got[0]}")
    locks = [o.rsplit(".", 1)[0] + "." for o, spin in data["spin"].items() if lock_of(spin)]
    for oid, probe in data["missing"].items():
        if any(oid.startswith(e + ".") for e in row_entries) or oid.startswith(tuple(locks)) \
                and status(probe["r"]["own"]) == INCONSISTENT:
            continue
        r = probe["r"]
        if status(r["own"]) == NO_CREATION:
            out.append(oid.rsplit(".", 1)[0])
        elif status(r["own"]) != NOT_WRITABLE:
            raise SystemExit(f"survey: missing instance {oid} answered {r}")
    return out


def refusing_columns(entries, entry):
    """The columns of a table without rows that fail every set with genErr."""
    seen = {}
    for name, (status_, _) in sets(entries, "columns_nsextend").items():
        seen.setdefault(int(name.split("_")[0]), set()).add(status_)
    out = []
    for column, got in sorted(seen.items()):
        if len(got) != 1 or not got <= {GEN_ERR, NOT_WRITABLE}:
            raise SystemExit(f"survey: column {column} of {entry}: {got}")
        if got == {GEN_ERR}:
            out.append({"oid": f"{entry}.{column}", "error": {"v1": V1[GEN_ERR], "v2": GEN_ERR},
                        "missing": True})
    if not out:
        raise SystemExit(f"survey: no refusing column of {entry}")
    return out


# --- row tables -------------------------------------------------------------------------


def answers(entries, group):
    """name -> (error-status, varbinds) of one group of the row conversations."""
    out = {}
    for e in entries:
        if e["group"] != group or not e.get("resp"):
            continue
        p = s.decode(bytes.fromhex(e["resp"][0]))["pdu"]
        out[e["name"]] = (p["error_status"], {n: bytes(v) for n, _, v in p["varbinds"]})
    return out


def column_values(row, entry):
    """column -> value element of a `see` answer."""
    return {int(n[len(entry) + 1:].split(".")[0]): v for n, v in row.items()}


def column_rule(sweep, column, kind, default_element):
    """The check (or the one error) of a column of a new row, from its value sweep."""
    r = {name.split("_", 1)[1]: a[0] for name, a in sweep.items() if name.split("_", 1)[0] == str(column)}
    if not r:
        return [], None
    values = set(r.values())
    if len(values) == 1:
        v = values.pop()
        return [], (v or None)
    if kind in (s.INTEGER, GAUGE):
        points = {int(k[1:]): v for k, v in r.items() if k[:1] == ("i" if kind == s.INTEGER else "u")}
        check, fails = integer_rule(points)
        checks = [check] if check else []
        if len(fails) == 1 and "values" not in fails[0]:
            return checks, fails[0]["error"]["v2"]
        # An error of its own for some of the acceptable values (inconsistentValue for a
        # security model that is not there): a second check, after wrongValue.
        for fail in fails:
            bad = {p for p, v in points.items() if v == fail["error"]["v2"]}
            checks.append({"values": ranges(points, set(points) - bad), "error": fail["error"]})
        return checks, None
    if kind == s.OCTETS:
        first = next((v for k, v in sorted(r.items()) if k[:1] == "s" and v != WRONG_LENGTH), 0)
        check, fails = octet_rule(dict(r, own=first), 1, first)
        return ([check] if check else []), (fails[0]["error"]["v2"] if fails else None)
    check, fails = other_rule(dict(r, own=r.get("o0", r.get("ip0", 0))), r.get("o0", r.get("ip0", 0)))
    return ([check] if check else []), (fails[0]["error"]["v2"] if fails else None)


def split_checks(entries, table, sweep, column, kind, default, checks):
    """(checks, row_checks): those a value meets whether or not the row is there, and those
    only a row that is there meets, by what the refused values of the sweep are answered for a
    row that is not (survey: late_<table>)."""
    def errors(check):
        out = {check["error"]["v2"] if "error" in check else WRONG_VALUE}
        return out | {WRONG_LENGTH} if "length" in check else out

    # A value refused otherwise than by a check is for the column's cases.
    absent = {n: a[0] for n, a in answers(entries, f"late_{table}").items()
              if n.startswith(f"{column}_") and any(sweep[n][0] in errors(c) for c in checks)}
    late = {n for n, status_ in absent.items() if status_ != sweep[n][0]}
    if not late:
        return checks, []
    if len(late) == len(absent):
        return [], checks
    if kind in (s.INTEGER, GAUGE):
        # Some numbers are refused before the row is looked for and others after it.
        first = {n: ((0 if n in late else a[0]), a[1]) for n, a in sweep.items()}
        then = {n: ((0 if n in absent and n not in late else a[0]), a[1]) for n, a in sweep.items()}
        return (column_rule(first, column, kind, default)[0],
                column_rule(then, column, kind, default)[0])
    out = ([], [])
    for check in checks:
        mine = {n for n in absent if sweep[n][0] in errors(check)}
        if mine & late and not mine <= late:
            raise SystemExit(f"survey: {table}: column {column}: {mine & late} of {mine} come late")
        out[bool(mine & late)].append(check)
    return out


GAUGE = 0x42
TYPE_NAMES = {s.INTEGER: "integer", s.OCTETS: "octet-string", s.OID: "oid", GAUGE: "gauge32",
              0x41: "counter32", 0x43: "timeticks"}


def active_cases(a, sweep, entry, status_column, column):
    """What an active row answers otherwise than a row that is not yet active."""
    row = column_values(a.get("wait_active_row", (0, {}))[1], entry)
    name = f"active_cell_{column}"
    if row.get(status_column) != s.integer(1) or name not in a:
        return []
    active = a[name][0]
    if not active:
        return []
    if a.get("wait_activate_early", (1,))[0] == 0:
        # The row of the conversation was active from the start: a row that is not is the
        # one the value sweep set.
        taken = any(v[0] == 0 for k, v in sweep.items() if k.startswith(f"{column}_"))
        before = 0 if taken else active
    else:
        before = a[f"wait_cell_{column}"][0]
    if active == before:
        return []
    if before:
        raise SystemExit(f"survey: column {column} of {entry}: {before} before, {active} active")
    return [{"status": [1], "error": err(active)}]


def kept_cases(entries, table, entry, column, default):
    """Numbers that are accepted and not read back: accepted and forgotten."""
    back = answers(entries, f"readback_{table}")
    lost = []
    for n in survey.READBACK:
        if f"{column}_{n}_set" not in back or back[f"{column}_{n}_set"][0]:
            continue
        if back[f"{column}_{n}_new"][0]:
            raise SystemExit(f"survey: {table}: no row for the read back of column {column}")
        got = column_values(back[f"{column}_{n}_get"][1], entry).get(column)
        if got != s.integer(n):
            # Forgotten: the new row still holds what it was made with.
            if got != default:
                raise SystemExit(f"survey: {table}: column {column} set to {n} reads {got}")
            lost.append(n)
    return [{"values": ranges(survey.READBACK, set(lost))}] if lost else []


def ends_at_nul(entries, table, entry, column):
    """Whether a string column keeps what was sent only up to its first NUL."""
    back = answers(entries, f"readback_{table}")
    if f"{column}_nul_get" not in back:
        return False
    got = column_values(back[f"{column}_nul_get"][1], entry).get(column)
    if got == s.octets(survey.NUL_TEXT):
        return False
    if got != s.octets(survey.NUL_TEXT.split(b"\0")[0]):
        raise SystemExit(f"survey: {table}: column {column} set to a string with a NUL reads {got}")
    return True


def check_follows(entries, table, entry, column, of):
    """Every captured row holds in `column` what it holds in `of`, and both states were seen."""
    seen = set()
    for group in (f"rows_{table}", f"follows_{table}"):
        for _, row in answers(entries, group).values():
            values = column_values(row, entry)
            a, b = values.get(column), values.get(of)
            if a is None or b is None or a[0] != s.INTEGER or b[0] != s.INTEGER:
                continue
            if a != b:
                raise SystemExit(f"survey: {table}: column {column} is not column {of}: {a} {b}")
            seen.add(bytes(a))
    if seen != {s.integer(1), s.integer(2)}:
        raise SystemExit(f"survey: {table}: column {column} seen as {seen} only")


def sets(entries, group):
    """name -> (error-status, value element) of the single-varbind sets of a conversation."""
    out = {}
    for e in entries:
        if e["group"] != group or not e.get("resp"):
            continue
        request = s.decode(bytes.fromhex(e["req"]))["pdu"]
        if request["type"] != "set":
            continue
        answer = s.decode(bytes.fromhex(e["resp"][0]))["pdu"]["error_status"]
        out[e["name"]] = (answer, bytes(request["varbinds"][0][2]))
    return out


def key_cases(entries):
    """column -> the cases of the key and protocol columns of usmUserTable, from the rows
    cloned from a user of every protocol (survey.key_rows)."""
    entry = survey.USM
    keyed, protocols = {}, {5: {}, 8: {}}
    for number in range(len(survey.KEY_SOURCES)):
        a, done = answers(entries, f"keys_{number}"), sets(entries, f"keys_{number}")
        cloned = column_values(a["cloned_row"][1], entry)
        # The protocols the row holds, by column.
        held = {c: s.oid_text(element(cloned[c].hex())[1]) for c in (5, 8)}
        bare = column_values(a["bare_row"][1], entry)
        for column, by in ((6, 5), (7, 5), (9, 8), (10, 8)):
            prefix = f"cloned_{column}_"
            seen = {int(k[len(prefix):]): v[0] for k, v in done.items() if k.startswith(prefix)}
            if seen[0] != WRONG_LENGTH:
                raise SystemExit(f"survey: empty key change answered {seen[0]}")
            points = sorted(n for n in seen if n)
            refused = {seen[n] for n in points if seen[n]}
            if len(refused) > 1:
                raise SystemExit(f"survey: column {column}, {held[by]}: {seen}")
            accepted = {n for n in points if not seen[n]}
            base = {"cloned": True, "holds": [{"column": by, "oid": held[by]}]}
            if refused:
                cases = [dict(base, length=run) for run in ranges(points, accepted)]
                cases.append(dict(base, length=[1, 65535], error=err(refused.pop())))
            else:
                cases = [dict(base, length=[1, 65535])]
            if keyed.setdefault((column, held[by]), cases) != cases:
                raise SystemExit(f"survey: column {column}: two answers for {held[by]}")
        # Protocols: the value held, noProtocol, and every other one.
        for column, none in ((5, "1.3.6.1.6.3.10.1.1.1"), (8, "1.3.6.1.6.3.10.1.2.1")):
            for stage, row in (("cloned", cloned), ("nopriv", column_values(a["protocols_row"][1], entry)),
                               ("bare", bare)):
                current = None if column not in row or element(row[column].hex())[0] != s.OID \
                    else s.oid_text(element(row[column].hex())[1])
                prefix = f"{stage}_{column}_"
                for name, (status_, value) in done.items():
                    if not name.startswith(prefix):
                        continue
                    chosen = s.oid_text(element(value.hex())[1])
                    kind = "same" if chosen == current else "none" if chosen == none else "other"
                    if stage != "bare":
                        protocols[column].setdefault((stage, kind), set()).add(status_)
    out = {c: [] for c in (5, 6, 7, 8, 9, 10)}
    for (column, _), cases in sorted(keyed.items()):
        out[column] += cases
    # Once noPrivProtocol is set, noAuthProtocol is taken; the value held is a no-op; anything
    # else is one error.
    refused = set()
    for column in (5, 8):
        seen = protocols[column]
        for (stage, kind), answers_ in seen.items():
            if len(answers_) != 1:
                raise SystemExit(f"survey: column {column} {stage} {kind}: {answers_}")
        if seen[("cloned", "same")] != {0} or seen[("nopriv", "same")] != {0}:
            raise SystemExit(f"survey: column {column}: its own value refused")
        refused |= seen[("cloned", "other")] | seen[("nopriv", "other")]
    if len(refused) != 1:
        raise SystemExit(f"survey: protocols refused with {refused}")
    refusal = err(refused.pop())
    if protocols[8][("cloned", "none")] != {0} or protocols[5][("nopriv", "none")] != {0} \
            or protocols[5][("cloned", "none")] != {refusal["v2"]}:
        raise SystemExit(f"survey: noProtocol: {protocols}")
    out[5] = [{"same": True},
              {"holds": [{"column": 8, "oid": "1.3.6.1.6.3.10.1.2.1"}],
               "oids": ["1.3.6.1.6.3.10.1.1.1"], "store": True},
              {"error": refusal}] + out[5]
    out[8] = [{"same": True}, {"oids": ["1.3.6.1.6.3.10.1.2.1"], "store": True},
              {"error": refusal}] + out[8]
    return out


# Tables the reference takes rows in whose behaviour the persona cannot express; the decoy
# refuses rows there (PROVENANCE.md).
UNREPRODUCED = {"logging"}


def missing_key_changes(entries):
    """column -> (the answer to a key change for a row that is not there, the answer to an
    empty one) of usmUserTable."""
    seen = {}
    for number in range(len(survey.KEY_SOURCES)):
        for name, (status_, _) in sets(entries, f"keys_{number}").items():
            if name.startswith("missing_"):
                column, length = (int(x) for x in name.split("_")[1:])
                seen.setdefault((column, length > 0), set()).add(status_)
    out = {}
    for column in (6, 7, 9, 10):
        filled, empty = seen[column, True], seen[column, False]
        if len(filled) != 1 or len(empty) != 1:
            raise SystemExit(f"survey: column {column} of a missing row: {filled}, empty {empty}")
        out[column] = (filled.pop(), empty.pop())
    return out


def rows(entries, engine_id):
    """writes.rows from the row conversations."""
    out = []
    for table, (entry, status_column, columns, readonly, index) in survey.row_tables(engine_id).items():
        if table in UNREPRODUCED:
            continue
        a = answers(entries, f"rows_{table}")
        sweep = answers(entries, f"values_{table}")
        wait_row = column_values(a["wait_row"][1], entry)
        st = lambda name: a[name][0]
        accepted = [c for c in sorted(columns) if st(f"wait_cell_{c}") == 0]
        no_creation = 18
        spec = {
            "entry": entry,
            "status_column": status_column,
            "columns": [],
            "max_index_arcs": 128,
            "inconsistent_value": err(st("missing_active")),
            "wrong_value": err(st("missing_seven")),
            "no_creation": err(no_creation),
            "unknown_column": err(st("missing_unknown_column")),
            "incomplete_create_and_go": st("go_bare") == 0
            and column_values(a["go_bare_row"][1], entry)[status_column] == s.integer(3),
            "repeated_status": st("two_statuses") == 0,
        }
        status_of = lambda name: int.from_bytes(element(column_values(a[name][1], entry)
                                                        [status_column].hex())[1], "big")
        # createAndWait and destroy in one set: the row is there if the first one counted.
        kept = column_values(a.get("two_statuses_row", (0, {}))[1], entry).get(status_column)
        if spec["repeated_status"] and kept is not None and kept[0] == s.INTEGER:
            spec["first_status_counts"] = True
        waited = status_of("wait_row")
        if st("missing_destroy"):
            spec["destroy_missing"] = err(st("missing_destroy"))
        if st("go_bare") == 0 and status_of("go_bare_row") == 1:
            if st("not_in_service"):
                spec["active_not_in_service"] = err(st("not_in_service"))
            elif status_of("after_changes") == 1:
                spec["active_not_in_service"] = err(0)
        clone_row = None
        if "clone_go_row" in a and st("clone_go") == 0:
            clone_row = column_values(a["clone_go_row"][1], entry)
        for c in sorted(set(columns) | set(readonly)):
            default = wait_row.get(c)
            if default is not None and default[0] in (s.NOSUCHOBJECT, s.NOSUCHINSTANCE):
                default = None
            if c in readonly:
                if default is None:
                    continue
                col = {"column": c, "type": TYPE_NAMES[default[0]], "read_only": True}
                of = survey.FOLLOWS.get(table, {}).get(c)
                if of is not None:
                    check_follows(entries, table, entry, c, of)
                    spec["columns"].append(dict(col, copy_of=of))
                    continue
                # The one read-only column here is a name taken from the index.
                if element(default.hex())[1] == b"w":
                    col["from_index"] = 1
                else:
                    col["default"] = default.hex()
                spec["columns"].append(col)
                continue
            kind = columns[c][0]
            col = {"column": c, "type": TYPE_NAMES[kind]}
            if default is not None:
                col["default"] = default.hex()
            # A row that stays in createAndWait never activates, whatever it holds.
            if waited != 5 and c in accepted and st(f"need_{c}_wait") == 0 \
                    and st(f"need_{c}_activate") == INCONSISTENT:
                col["required"] = True
            checks, error = column_rule(sweep, c, kind, default)
            plausible = columns[c]
            if kind == s.OID and error and c != 4 and any(
                    st(name) == 0 for name in (f"cell_{c}", f"wait_cell_{c}")):
                # Only this value was ever accepted (usmNoAuthProtocol, usmNoPrivProtocol).
                checks = checks + [{"oids": [s.oid_text(element(plausible.hex())[1])], "error": err(error)}]
                error = None
            checks, row_checks = split_checks(entries, table, sweep, c, kind, default, checks)
            if checks:
                col["checks"] = checks
            if row_checks:
                col["row_checks"] = row_checks
            if error:
                col["error"] = err(error)
            missing = st(f"missing_cell_{c}")
            if missing != no_creation:
                col["missing_row"] = err(missing)
            # What the protocol columns of a user row take depends on what the row holds, not
            # on its status: key_cases says it.
            changes = [] if entry == survey.USM and c in (5, 8) \
                else active_cases(a, sweep, entry, status_column, c)
            cases = changes + kept_cases(entries, table, entry, c, default)
            if cases:
                col["cases"] = cases
            if kind == s.OCTETS and ends_at_nul(entries, table, entry, c):
                col["ends_at_nul"] = True
            spec["columns"].append(col)
        required = [c for c in spec["columns"] if c.get("required")]
        if waited != (3 if required else 2):
            spec["wait_status"] = waited
        after = [status_of(f"wait_after_{c}") for c in sorted(columns) if f"wait_after_{c}" in a]
        if required and waited == 3 and set(after) == {3} and st("wait_activate") == 0:
            spec["stays_not_ready"] = True
        if clone_row is not None:
            copied = [c for c in sorted(columns)
                      if c != 4 and clone_row.get(c) is not None and clone_row.get(c) != wait_row.get(c)]
            spec["clone"] = {"column": 4, "copy": copied, "no_source": err(st("clone_missing_source"))}
        out.append(spec)
    return out
