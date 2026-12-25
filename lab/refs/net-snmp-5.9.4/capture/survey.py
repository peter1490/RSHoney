"""What the reference does with a set of every instance it holds, and in the tables whose rows
a manager can create.

    capture.py --target 10.231.23.10 --out /out --phase s     the set survey (survey.json)
    capture.py --target 10.231.23.10 --out /out --phase r     row tables (transcripts_r.json)
    capture.py --target 10.231.23.11 --out /out --phase k     key changes on cloned users
                                                             (transcripts_k.json)

The set survey sends each instance of the tree its own value, a value of another type and an
implausible value, then sweeps the instances that did not simply refuse. skipped() and ours()
below name the sets that are not sent: the objects of LEFT_OUT get only a few plain values, and
the survey never changes its own access. run.sh restarts the reference before and after the
survey.
"""

import json
import os
import socket

import snmp as s

RW = "private"
RO = "monitor"

INTS = [-2147483648, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 17, 31, 32, 33, 63,
        64, 65, 127, 128, 129, 254, 255, 256, 1023, 1024, 1025, 2048, 65535, 65536, 2147483647]
UNSIGNED = [0, 1, 2, 3, 4, 5, 6, 7, 8, 64, 255, 256, 65535, 65536, 2147483647, 4294967295]
LENGTHS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 17, 20, 21, 31, 32, 33, 40, 41, 63,
           64, 65, 127, 128, 254, 255, 256, 300, 1024]
NUMBERS = ["1", "0.5", " 1", "65536", "65537", "-1", "1x"]
# Texts that hold the octets a tag or tag list may take for separators.
SEPARATORS = (" ", "\t", "\n", "\r", "\x0b")
TAGS = [f"a{c}b" for c in SEPARATORS] + [f"a{c}" for c in SEPARATORS] + ["a  b", " a"]
# The TestAndIncr objects of the MIBs the tree holds (and snmpSetSerialNo).
SPIN = ("1.3.6.1.2.1.4.33.0", "1.3.6.1.6.3.12.1.1.0", "1.3.6.1.6.3.15.1.2.1.0",
        "1.3.6.1.6.3.16.1.5.1.0", "1.3.6.1.6.3.1.1.6.1.0")
VACM = ("1.3.6.1.6.3.16.", "1.3.6.1.4.1.8072.1.9.")


def arcs(text):
    return ".".join(str(b) for b in text.encode())


# Objects of which only a few plain values are sent.
LEFT_OUT = ("1.3.6.1.2.1.4.24.7.1.17.", "1.3.6.1.2.1.4.34.1.10.", "1.3.6.1.4.1.2021.10.1.4.",
            "1.3.6.1.4.1.8072.1.5.3.1.3.")
PLAIN = ("own", "wt_int", "wt_str", "i0", "i1", "i2", "s0", "s1") + tuple(f"n{i}" for i in range(7))


def skipped(oid, name):
    """Probes the survey does not send."""
    if oid.startswith(LEFT_OUT):
        return name not in PLAIN
    # UCD versionClearCache ... versionSavePersistentData are actions: a value of 1 makes the
    # agent reload or restart. Own and implausible values are sent, the sweep is not.
    if oid.startswith(("1.3.6.1.4.1.2021.100.10.", "1.3.6.1.4.1.2021.100.11.",
                       "1.3.6.1.4.1.2021.100.12.", "1.3.6.1.4.1.2021.100.13.")):
        return name[:1] == "i"
    return False


def ours(oid):
    """VACM rows that grant this survey its access: changing one locks the survey out."""
    if not oid.startswith(VACM):
        return False
    return any(f".{arcs(n)}." in oid + "." for n in ("grpcomm4", "grpcomm5", "comm4", "comm5", "_all_"))


def probes_for(tag):
    """Named values swept over an instance of this type."""
    if tag == s.INTEGER:
        return [(f"i{v}", s.integer(v)) for v in INTS]
    if tag in (0x41, 0x42, 0x43, 0x46, 0x47):
        return [(f"u{v}", s.unsigned(tag, v)) for v in UNSIGNED]
    if tag == s.OCTETS:
        return ([(f"s{n}", s.octets("a" * n)) for n in LENGTHS]
                + [(f"bin{n}", s.octets(bytes([0, 255, 128, 10] * n)[:n])) for n in (1, 2, 8, 32)]
                + [(f"n{i}", s.octets(v)) for i, v in enumerate(NUMBERS)]
                # No NUL: tells a rule against NUL from one against whatever is not text.
                + [("raw3", s.octets(bytes([1, 200, 127])))]
                + [(f"t{i}", s.octets(v)) for i, v in enumerate(TAGS)])
    if tag == s.OID:
        return ([("o0", s.oid("0.0")), ("o1", s.oid("1.3")), ("o2", s.oid("1.3.6.1.4.1.99999")),
                 ("oe", s.tlv(s.OID, b""))]
                + [(f"arcs{n}", s.oid("1.3.6" + ".1" * (n - 3))) for n in (64, 127, 128)])
    if tag == 0x40:
        return [("ip0", s.tlv(0x40, bytes(4))), ("ip1", s.tlv(0x40, bytes([10, 0, 0, 1]))),
                ("ipf", s.tlv(0x40, bytes([255] * 4)))]
    return []


def implausible(tag, own):
    if tag == s.INTEGER:
        return s.integer(2147483647)
    if tag == s.OCTETS:
        return s.octets("a" * 300)
    if tag == s.OID:
        return s.tlv(s.OID, b"")
    return own


class Agent:
    def __init__(self, target):
        self.addr = (target, 161)
        self.rid = 700000

    def next(self):
        self.rid += 1
        return self.rid

    def ask(self, req, wait=2.0):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(wait)
        sock.sendto(req, self.addr)
        try:
            return sock.recv(65535)
        except socket.timeout:
            return None
        finally:
            sock.close()

    def set(self, oid, value, version=1, community=RW):
        """[error-status, error-index], or None for silence."""
        pdu = s.pdu(s.SET, self.next(), [s.varbind(oid, value)])
        got = self.ask(s.community(version, community, pdu))
        if got is None:
            return None
        p = s.decode(got)["pdu"]
        return [p["error_status"], p["error_index"]]

    def get(self, oid, community=RW):
        got = self.ask(s.get(1, community, self.next(), [oid]))
        if got is None:
            return None
        _, _, element = s.decode(got)["pdu"]["varbinds"][0]
        return bytes(element)

    def walk(self):
        out, cur = [], "1.3"
        while True:
            got = self.ask(s.bulk(RW, self.next(), [cur], 0, 40), 5)
            p = s.decode(got)["pdu"]
            if p["error_status"]:
                return out
            for name, tag, value in p["varbinds"]:
                if tag == s.ENDOFMIBVIEW:
                    return out
                out.append((name, tag, bytes(value)))
                cur = name
            if not p["varbinds"]:
                return out

    def check(self):
        """The survey still has both accesses; anything else would falsify what follows."""
        name = self.get("1.3.6.1.2.1.1.5.0")
        if name is None or self.get("1.3.6.1.2.1.1.5.0", RO) != name:
            raise SystemExit("survey: the reference no longer answers")
        if self.set("1.3.6.1.2.1.1.5.0", name) != [0, 0]:
            raise SystemExit("survey: the write access is gone")


def answer(result):
    """A recorded result: the error-status, with the index only when it is not the obvious one."""
    if result is None:
        return None
    status, index = result
    return status if index == (1 if status else 0) else [status, index]


# notInService and destroy, as RowStatus values.
ENDS_ROWS = ("i2", "i6")


def set_survey(target, out_dir):
    agent = Agent(target)
    values = {}
    instances = {}
    walk = agent.walk()

    # TestAndIncr objects first, while nothing has moved them.
    spin = {}
    for oid in SPIN:
        steps = []
        current = int.from_bytes(agent.get(oid)[2:], "big", signed=True)
        for label, value in (("str", s.octets("x")), ("next", s.integer(current + 1)),
                             ("current", s.integer(current)), ("stale", s.integer(current)),
                             ("advanced", s.integer(current + 1))):
            steps.append([label, answer(agent.set(oid, value))])
        after = int.from_bytes(agent.get(oid)[2:], "big", signed=True)
        spin[oid] = {"steps": steps, "advanced_by": after - current}
    agent.check()

    def probe(oid, record, name, value, restore):
        if skipped(oid, name):
            return
        result = agent.set(oid, value)
        if result is None and agent.get("1.3.6.1.2.1.1.5.0") is None:
            raise SystemExit(f"survey: the reference died at {oid} {name}")
        values.setdefault(name, value.hex())
        record[name] = answer(result)
        if result == [0, 0] and value != restore:
            agent.set(oid, restore)

    for oid, tag, own in walk:
        record = {}
        wrong_type = s.octets("x") if tag == s.INTEGER else s.integer(1)
        probe(oid, record, "own", own, own)
        wt = "wt_int" if tag != s.INTEGER else "wt_str"
        probe(oid, record, wt, wrong_type, own)
        if tag in (s.INTEGER, s.OCTETS, s.OID):
            probe(oid, record, "wv", implausible(tag, own), own)
        instances[oid] = {"own": own.hex(), "r": record}
    agent.check()
    print(f"survey: {len(instances)} instances")

    swept = []
    for oid, tag, own in walk:
        record = instances[oid]["r"]
        if (all(v == 17 for v in record.values()) or ours(oid) or oid in SPIN
                or oid.startswith("1.3.6.1.4.1.8072.1.2.1.")):
            continue
        for name, value in probes_for(tag):
            if name not in ENDS_ROWS:
                probe(oid, record, name, value, own)
        swept.append((oid, tag, own))
    agent.check()
    # The values that take a conceptual row out of service or destroy it go last: what is
    # asked of the other columns of that row afterwards would be asked of a different row.
    for wanted in ENDS_ROWS:
        for oid, tag, own in swept:
            for name, value in probes_for(tag):
                if name == wanted:
                    probe(oid, instances[oid]["r"], name, value, own)
    agent.check()
    print(f"survey: {len(swept)} instances swept")

    # A missing instance of every object that has a writable instance.
    missing = {}
    columns = {}
    for oid, tag, own in walk:
        if any(v != 17 for v in instances[oid]["r"].values()):
            columns.setdefault(object_of(oid), (tag, own))
    for column, (tag, own) in sorted(columns.items()):
        oid = column + ".250"
        wrong_type = s.octets("x") if tag == s.INTEGER else s.integer(1)
        wt = "wt_int" if tag != s.INTEGER else "wt_str"
        values.setdefault(wt, wrong_type.hex())
        missing[oid] = {"own": own.hex(), "r": {"own": answer(agent.set(oid, own)),
                                                  wt: answer(agent.set(oid, wrong_type))}}
    agent.check()
    print(f"survey: {len(missing)} missing instances")

    with open(os.path.join(out_dir, "survey.json"), "w") as f:
        json.dump({"values": values, "instances": instances, "missing": missing, "spin": spin},
                  f, separators=(",", ":"))


# Objects whose answer to a set depends on what was set before: a commit that fails leaves
# the row changed (ipAddressRowStatus), one set takes another row out (nsVacmAccessTable),
# a row answers differently after a refused set (nsLoggingTable), destroy of a configured
# vacmAccessTable row is refused until nsVacmStorageType was set. The survey's answers for
# them other than the refusals by type, length and value are not used; fresh_rows asks the
# reference again, on a freshly started agent. Not every row it asks about is untouched,
# though: the vacmAccessStatus sets can name the access entries that the
# nsVacmAccessStatus sets after them ask about, so those answers can depend on the earlier
# ones (not measured). Before the next capture, give the two tables different groups or a
# fresh agent each.
ADDRESS_STATUS = "1.3.6.1.2.1.4.34.1.10"
ACCESS_STATUS = "1.3.6.1.4.1.8072.1.9.1.1.5"
LOG_LEVEL = "1.3.6.1.4.1.8072.1.7.2.1.1.3"
VACM_ACCESS_STATUS = "1.3.6.1.6.3.16.1.4.1.9"
STATEFUL = (ADDRESS_STATUS, ACCESS_STATUS, LOG_LEVEL, VACM_ACCESS_STATUS)


def drop_repeats(data):
    """A sample equal to the instance's own value repeats the first question, asked before
    anything had changed: the first answer stands."""
    for inst in data["instances"].values():
        own = bytes.fromhex(inst["own"])
        for name, value in probes_for(own[0]):
            if value == own:
                inst["r"].pop(name, None)


def settled(obj, probe, status):
    """Whether an answer about this object says the same however often it was set before."""
    return (obj not in STATEFUL or probe == "own" or probe.startswith("wt_")
            or status in (7, 8, 10))


def fresh_rows(client, set_pdu, rid):
    """Sets of STATEFUL objects, each row touched once per table (nsLoggingTable has one row only,
    and refusals leave it as it was; see the note on STATEFUL about the two access tables). Run
    on a freshly started reference; recorded for replay."""
    def rows(column):
        out, cur = [], column
        while True:
            got = client.send("fresh_find", "next", s.bulk(RO, rid(), [cur], 0, 20), wait=2)
            names = [n for n, t, _ in s.decode(got)["pdu"]["varbinds"]]
            for name in names:
                if not name.startswith(column + "."):
                    return out
                out.append(name)
            cur = names[-1]

    def ask(oid, value):
        client.send("fresh_rows", f"{oid} {value}", s.community(1, RW, set_pdu([(oid, s.integer(value))])),
                    wait=2)

    for oid, value in zip(rows(ADDRESS_STATUS), (2, 4, 1)):
        ask(oid, value)
    # Our own access rows stay as they are.
    vacm = [o for o in rows(VACM_ACCESS_STATUS) if not ours(o)]
    for oid, value in zip(vacm, (1, 4, 5, 2, 6)):
        ask(oid, value)
    access = [o for o in rows(ACCESS_STATUS) if not ours(o)]
    for oid, value in zip(access, (1, 4, 5, 2, 6)):
        ask(oid, value)
    for oid in rows(LOG_LEVEL):
        for value in (-1, 0, 1, 2147483647):
            ask(oid, value)


# Conceptual rows of the tables the tree holds (MIB definitions), to tell a column from an
# index. A name under none of them that ends in .0 is a scalar.
ENTRIES = (
    "1.3.6.1.2.1.2.2.1", "1.3.6.1.2.1.4.24.4.1", "1.3.6.1.2.1.4.24.7.1", "1.3.6.1.2.1.4.34.1",
    "1.3.6.1.2.1.4.35.1", "1.3.6.1.2.1.6.19.1", "1.3.6.1.2.1.31.1.1.1", "1.3.6.1.2.1.88.1.3.1.1",
    "1.3.6.1.2.1.88.1.4.2.1", "1.3.6.1.2.1.88.1.4.3.1", "1.3.6.1.4.1.2021.10.1",
    "1.3.6.1.4.1.8072.1.2.1.1", "1.3.6.1.4.1.8072.1.5.3.1", "1.3.6.1.4.1.8072.1.7.2.1.1",
    "1.3.6.1.4.1.8072.1.9.1.1", "1.3.6.1.6.3.15.1.2.2.1", "1.3.6.1.6.3.16.1.2.1",
    "1.3.6.1.6.3.16.1.4.1", "1.3.6.1.6.3.16.1.5.2.1", "1.3.6.1.2.1.63.1.2.1",
    "1.3.6.1.2.1.88.1.2.2.1", "1.3.6.1.4.1.8072.1.7.1.4.1", "1.3.6.1.6.3.12.1.2.1",
    "1.3.6.1.6.3.12.1.3.1", "1.3.6.1.6.3.13.1.1.1", "1.3.6.1.6.3.13.1.2.1",
    "1.3.6.1.6.3.13.1.3.1",
)


def object_of(oid):
    """The object of an instance: a table's column, else the name without its last arc."""
    for entry in ENTRIES:
        if oid.startswith(entry + "."):
            return entry + "." + oid[len(entry) + 1:].split(".")[0]
    return oid.rsplit(".", 1)[0]


# --- row tables -------------------------------------------------------------------------

# The numbers each integer column of a new row is set to and then read back.
READBACK = (-2147483648, -1, 0, 1, 2, 3, 4, 5, 6, 99, 2147483647)
# And the string each string column is set to: what is kept may end at its NUL.
NUL_TEXT = b"ab\x00cd"

USM = "1.3.6.1.6.3.15.1.2.2.1"


def idx(label):
    return f"{len(label)}." + arcs(label)


# The shape of the index of the tables that refuse another one before they look at the value
# (the answers for the one-arc index of the survey's missing instances show which do).
INDEX_SHAPES = {"1.3.6.1.2.1.88.1.3.1.1": ["string", "string", "integer"],
                "1.3.6.1.2.1.88.1.4.2.1": ["string", "implied"]}


# Read-only columns that hold what another column of the row holds, {table: {column: of}}:
# where to look; derive.py requires the captured rows to show it.
FOLLOWS = {"sched": {15: 14}}


def row_tables(engine_id):
    """entry, status column, settable columns with a plausible value, index of a label."""
    eid = f"{len(engine_id)}." + ".".join(str(b) for b in engine_id)
    I, O, D = s.integer, s.octets, s.oid

    def U(v):
        return s.unsigned(0x42, v)
    return {
        "usm": (USM, 13, {4: D(f"{USM}.3.{eid}.{idx('shauser')}"), 5: D("1.3.6.1.6.3.10.1.1.1"),
                          6: O(""), 7: O(""), 8: D("1.3.6.1.6.3.10.1.2.1"), 9: O(""), 10: O(""),
                          11: O("pub"), 12: I(3)}, [3], lambda n: f"{eid}.{idx(n)}"),
        "s2g": ("1.3.6.1.6.3.16.1.2.1", 5, {3: O("grpX"), 4: I(3)}, [], lambda n: f"3.{idx(n)}"),
        "access": ("1.3.6.1.6.3.16.1.4.1", 9,
                   {4: I(1), 5: O("_all_"), 6: O("_all_"), 7: O("_all_"), 8: I(3)}, [],
                   lambda n: f"{idx(n)}.0.3.3"),
        # A view tree family is indexed by its view name and a subtree.
        "view": ("1.3.6.1.6.3.16.1.5.2.1", 6, {3: O(bytes([0xf0])), 4: I(2), 5: I(2)}, [],
                 lambda n: f"{idx(n)}.3.1.3.6"),
        "target_addr": ("1.3.6.1.6.3.12.1.2.1", 9,
                        {2: D("1.3.6.1.6.1.1"), 3: O(bytes([10, 231, 23, 99, 0, 162])), 4: I(1500),
                         5: I(3), 6: O("tag1"), 7: O("p1"), 8: I(3)}, [], arcs),
        "target_params": ("1.3.6.1.6.3.12.1.3.1", 7,
                          {2: I(1), 3: I(2), 4: O("monitor"), 5: I(1), 6: I(3)}, [], arcs),
        "notify": ("1.3.6.1.6.3.13.1.1.1", 5, {2: O("tag1"), 3: I(1), 4: I(3)}, [], arcs),
        "filter_profile": ("1.3.6.1.6.3.13.1.2.1", 3, {1: O("filter1"), 2: I(3)}, [], arcs),
        "filter": ("1.3.6.1.6.3.13.1.3.1", 5, {2: O(""), 3: I(1), 4: I(3)}, [],
                   lambda n: f"{idx(n)}.1.3.6"),
        # The index of a schedule and of an object list is an owner and a name, both with
        # their length.
        "sched": ("1.3.6.1.2.1.63.1.2.1", 20,
                  {3: O("job"), 4: U(60), 5: O(bytes(1)), 6: O(bytes(2)), 7: O(bytes(8)),
                   8: O(bytes(3)), 9: O(bytes(8)), 10: O(""), 11: D("1.3.6.1.2.1.1.7.0"),
                   12: I(0), 13: I(1), 14: I(2), 19: I(3)}, [15, 16, 17, 18, 21],
                  lambda n: f"{idx('o')}.{idx(n)}"),
        "trigger": ("1.3.6.1.2.1.88.1.2.2.1", 15,
                    {3: O("c"), 4: O(bytes([0x80])), 5: I(1), 6: D("1.3.6.1.2.1.1.3.0"), 7: I(2),
                     8: O(""), 9: O(""), 10: I(2), 11: U(600), 12: O(""), 13: O(""), 14: I(2)},
                    [], lambda n: f"{idx('o')}.{arcs(n)}"),
        "objects": ("1.3.6.1.2.1.88.1.3.1.1", 5, {3: D("1.3.6.1.2.1.1.3.0"), 4: I(2)}, [],
                    lambda n: f"{idx('o')}.{idx(n)}.1"),
        "event": ("1.3.6.1.2.1.88.1.4.2.1", 5, {2: O("c"), 3: O(bytes([0x80])), 4: I(2)}, [],
                  lambda n: f"{idx('o')}.{arcs(n)}"),
        # nsLoggingTable is indexed by a level and a token.
        "logging": ("1.3.6.1.4.1.8072.1.7.2.1.1", 5, {3: I(1), 4: I(0)}, [],
                    lambda n: f"7.{arcs(n)}"),
        "debug_token": ("1.3.6.1.4.1.8072.1.7.1.4.1", 4, {}, [], arcs),
    }


def row_admin(client, engine_id, set_pdu, rid):
    """RowStatus conversations with each creatable table, recorded for replay."""
    for table, (entry, status, columns, readonly, index) in row_tables(engine_id).items():
        group = f"rows_{table}"

        def col(c, label):
            return f"{entry}.{c}.{index(label)}"

        def q(name, pairs, community=RW, version=1):
            got = client.send(group, name, s.community(version, community, set_pdu(pairs)), wait=2, quiet=0.03)
            return None if got is None else s.decode(got)["pdu"]["error_status"]

        def see(name, label):
            oids = [col(c, label) for c in sorted(set(columns) | {status} | set(readonly))]
            client.send(group, name, s.get(1, RO, rid(), oids), wait=2, quiet=0.03)

        def st(v, label):
            return (col(status, label), s.integer(v))

        def values(label, without=()):
            return [(col(c, label), v) for c, v in sorted(columns.items())
                    if c not in without and c in accepted]

        # createAndGo with nothing but the status, and the state changes of what it made.
        q("go_bare", [st(4, "a")])
        see("go_bare_row", "a")
        q("go_again", [st(4, "a")])
        q("wait_on_existing", [st(5, "a")])
        q("activate", [st(1, "a")])
        q("not_in_service", [st(2, "a")])
        see("after_changes", "a")
        for v, name in ((3, "not_ready"), (7, "seven"), (0, "zero")):
            q(f"status_{name}", [st(v, "a")])
        for c, v in sorted(columns.items()):
            q(f"cell_{c}", [(col(c, "a"), v)])
        see("after_cells", "a")
        q("destroy", [st(6, "a")])
        see("destroyed", "a")
        q("destroy_again", [st(6, "a")])
        accepted = set()
        # createAndWait, then the columns one at a time.
        q("wait", [st(5, "w")])
        see("wait_row", "w")
        q("wait_activate_early", [st(1, "w")])
        q("wait_nis_early", [st(2, "w")])
        for c, v in sorted(columns.items()):
            if q(f"wait_cell_{c}", [(col(c, "w"), v)]) == 0:
                accepted.add(c)
            see(f"wait_after_{c}", "w")
        q("wait_activate", [st(1, "w")])
        see("wait_active_row", "w")
        # What an active row takes.
        for c, v in sorted(columns.items()):
            q(f"active_cell_{c}", [(col(c, "w"), v)])
        see("active_after_cells", "w")
        # createAndWait of a row that is certainly there (go_bare does not make one in every
        # table, so wait_on_existing does not say): inconsistentValue everywhere.
        q("wait_again", [st(5, "w")])
        see("wait_again_row", "w")
        q("wait_destroy", [st(6, "w")])
        # createAndGo with every column.
        q("go_full", values("b") + [st(4, "b")])
        see("go_full_row", "b")
        q("go_full_destroy", [st(6, "b")])
        # Which columns must be set before the row can be active.
        for c in sorted(columns):
            label = f"r{c}"
            q(f"need_{c}_wait", [st(5, label)])
            q(f"need_{c}_cells", values(label, without=(c,)) or [st(5, label)])
            q(f"need_{c}_activate", [st(1, label)])
            q(f"need_{c}_destroy", [st(6, label)])
        # A row that does not exist.
        for v, name in ((1, "active"), (2, "nis"), (3, "not_ready"), (7, "seven"), (0, "zero"),
                        (6, "destroy")):
            q(f"missing_{name}", [st(v, "m")])
        for c, v in sorted(columns.items()):
            q(f"missing_cell_{c}", [(col(c, "m"), v)])
        for c in readonly:
            q(f"readonly_cell_{c}", [(col(c, "m"), s.octets("x"))])
        q("missing_status_type", [(col(status, "m"), s.octets("x"))])
        q("missing_unknown_column", [(f"{entry}.99.{index('m')}", s.integer(1))])
        see("missing_row", "m")
        # Who may, and in which version.
        q("readonly_create", [st(4, "ro")], community=RO)
        q("v1_create", [st(4, "v1")], version=0)
        q("v1_create_again", [st(4, "v1")], version=0)
        q("v1_destroy", [st(6, "v1")], version=0)
        q("two_statuses", [st(5, "t"), st(6, "t")])
        see("two_statuses_row", "t")
        q("two_statuses_destroy", [st(6, "t")])
        if table == "usm":
            def clone(label, source):
                return (col(4, label), s.oid(f"{USM}.3.{index(source)}"))
            q("clone_go", [st(4, "c"), clone("c", "shauser")])
            see("clone_go_row", "c")
            q("clone_go_destroy", [st(6, "c")])
            q("clone_priv_wait", [st(5, "d"), clone("d", "sha256user")])
            see("clone_priv_row", "d")
            q("clone_again", [clone("d", "shauser")])
            see("clone_again_row", "d")
            q("clone_missing_source", [st(4, "e"), clone("e", "nobody")])
            # A second clone of a cloned row, from anything.
            q("clone_again_nobody", [clone("d", "nobody")])
            q("clone_again_zero", [(col(4, "d"), s.oid("0.0"))])
            see("clone_again_nobody_row", "d")
            # Created rows as sources: not active, never cloned, the row itself, then active.
            q("clone_from_waiting", [st(5, "f"), clone("f", "d")])
            q("clone_from_itself", [st(5, "g"), clone("g", "g")])
            q("clone_blank", [st(5, "h")])
            q("clone_from_blank", [st(5, "i"), clone("i", "h")])
            q("clone_source_activate", [st(1, "d")])
            q("clone_from_active", [st(5, "j"), clone("j", "d")])
            see("clone_from_active_row", "j")
            for label in ("j", "h"):
                q(f"clone_{label}_destroy", [st(6, label)])
            q("clone_priv_destroy", [st(6, "d")])

        # Every value of every column of a new row.
        label = "v"
        client.send(group, "values_wait", s.community(1, RW, set_pdu([st(5, label)])), wait=2, quiet=0.03)
        sweep, late = f"values_{table}", []
        for c, v in sorted(columns.items()):
            seen = set()
            for name, value in probes_for(v[0]):
                if not (c == 4 and table == "usm"):
                    got = client.send(sweep, f"{c}_{name}", s.community(1, RW, set_pdu([(col(c, label), value)])),
                                      wait=2, quiet=0.03)
                    error = 0 if got is None else s.decode(got)["pdu"]["error_status"]
                    # Every refused number, and of the other types the first of each error.
                    if error and (v[0] == s.INTEGER or error not in seen):
                        seen.add(error)
                        late.append((f"{c}_{name}", col(c, "x"), value))
        q("values_destroy", [st(6, label)])
        # The refused values again, for a row that is not there: which checks come first.
        for name, oid, value in late:
            client.send(f"late_{table}", name, s.community(1, RW, set_pdu([(oid, value)])), wait=2, quiet=0.03)

        # What is kept of an accepted value: it may be taken and another one read back.
        back = f"readback_{table}"
        for c, v in sorted(columns.items()):
            if v[0] != s.INTEGER:
                continue
            for n in READBACK:
                label = f"k{c}x{n}"
                for name, pairs in (("new", [st(5, label)]), ("set", [(col(c, label), s.integer(n))])):
                    client.send(back, f"{c}_{n}_{name}", s.community(1, RW, set_pdu(pairs)), wait=2, quiet=0.03)
                client.send(back, f"{c}_{n}_get", s.get(1, RO, rid(), [col(c, label)]), wait=2, quiet=0.03)
                client.send(back, f"{c}_{n}_end", s.community(1, RW, set_pdu([st(6, label)])), wait=2, quiet=0.03)
        for c, v in sorted(columns.items()):
            if v[0] != s.OCTETS:
                continue
            label = f"k{c}xnul"
            client.send(back, f"{c}_nul_new", s.community(1, RW, set_pdu([st(5, label)])), wait=2, quiet=0.03)
            got = client.send(back, f"{c}_nul_set",
                              s.community(1, RW, set_pdu([(col(c, label), s.octets(NUL_TEXT))])), wait=2, quiet=0.03)
            if got is not None and s.decode(got)["pdu"]["error_status"] == 0:
                client.send(back, f"{c}_nul_get", s.get(1, RO, rid(), [col(c, label)]), wait=2, quiet=0.03)
            client.send(back, f"{c}_nul_end", s.community(1, RW, set_pdu([st(6, label)])), wait=2, quiet=0.03)

        for column, of in FOLLOWS.get(table, {}).items():
            follow = f"follows_{table}"

            def step(name, pairs):
                client.send(follow, name, s.community(1, RW, set_pdu(pairs)), wait=2, quiet=0.03)
                client.send(follow, f"{name}_row",
                            s.get(1, RO, rid(), [col(of, "y"), col(column, "y"), col(status, "y")]),
                            wait=2, quiet=0.03)

            for name, pairs in (("wait", [st(5, "y")]), ("on", [(col(of, "y"), s.integer(1))]),
                                ("off", [(col(of, "y"), s.integer(2))]),
                                ("on_again", [(col(of, "y"), s.integer(1))]),
                                ("activate", [st(1, "y")]), ("off_active", [(col(of, "y"), s.integer(2))]),
                                ("on_active", [(col(of, "y"), s.integer(1))]), ("destroy", [st(6, "y")]),
                                ("go_on", [st(4, "y"), (col(of, "y"), s.integer(1))]),
                                ("go_destroy", [st(6, "y")])):
                step(name, pairs)

        # Which columns of a row that does not exist are objects (noSuchInstance).
        for c in range(26):
            client.send(f"classes_{table}", f"{c}",
                        s.get(1, RO, rid(), [f"{entry}.{c}.{index('m')}"]), wait=2, quiet=0.03)
    client.send("rows_end", "alive", s.get(1, RO, rid(), ["1.3.6.1.2.1.1.5.0"]), wait=3, quiet=0.03)


# --- instances that do not exist ----------------------------------------------------------

NSEXTEND = "1.3.6.1.4.1.8072.1.3.2.2.1"


def absent_instances(client, engine_id, set_pdu, rid):
    """A set of an instance that does not exist, of every column of the tables the tree holds
    that take no rows (the set survey asks only about those with a writable instance; row_admin
    asks about the tables that do) and of every column of nsExtendConfigTable, which is empty.
    Recorded for replay."""
    creatable = tuple(t[0] + "." for t in row_tables(engine_id).values())
    columns, cur = [], "1.3"
    while True:
        got = client.send("walk_find", "next", s.bulk(RO, rid(), [cur], 0, 40), wait=2, quiet=0.03,
                          record=False)
        vbs = s.decode(got)["pdu"]["varbinds"]
        for name, tag, _ in vbs:
            if tag == s.ENDOFMIBVIEW:
                break
            column = object_of(name)
            if any(column.startswith(e + ".") for e in ENTRIES) and column not in columns \
                    and not column.startswith(creatable):
                columns.append(column)
            cur = name
        if not vbs or vbs[-1][1] == s.ENDOFMIBVIEW:
            break
    # A column no table has, too: nothing may be said of a table as a whole.
    columns += [e + ".200" for e in ENTRIES if any(c.startswith(e + ".") for c in columns)]
    for column in columns:
        if not (column + ".").startswith(LEFT_OUT):
            client.send("columns_missing", column,
                        s.community(1, RW, set_pdu([(column + ".250", s.integer(1))])),
                        wait=2, quiet=0.03)
    for c in range(1, 23):
        for label, value in (("i", s.integer(1)), ("s", s.octets("x"))):
            client.send("columns_nsextend", f"{c}_{label}",
                        s.community(1, RW, set_pdu([(f"{NSEXTEND}.{c}.{idx('none')}", value)])),
                        wait=2, quiet=0.03)


# --- keys of cloned users ---------------------------------------------------------------

# One user of every protocol the reference has (the last four: variant-users.conf).
KEY_SOURCES = ("noauthuser", "shauser", "sha256user", "md5user", "sha224user", "sha384user",
               "sha512user")
AUTH = [f"1.3.6.1.6.3.10.1.1.{i}" for i in range(1, 8)]
PRIV = ["1.3.6.1.6.3.10.1.2.1", "1.3.6.1.6.3.10.1.2.2", "1.3.6.1.6.3.10.1.2.4",
        "1.3.6.1.4.1.14832.1.3", "1.3.6.1.4.1.14832.1.4"]
KEY_LENGTHS = [0, 1, 8, 16, 31, 32, 33, 39, 40, 41, 48, 55, 56, 57, 63, 64, 65, 95, 96, 97,
               127, 128, 129]


def key_rows(client, engine_id, set_pdu, rid):
    """What the columns of a user row created by a manager take, before and after it is cloned
    from a user of each protocol: the key changes and the protocols. Recorded for replay."""
    entry, status, _, _, index = row_tables(engine_id)["usm"]

    def col(c, label):
        return f"{entry}.{c}.{index(label)}"

    # The source rows, so that a replay can hold them.
    cur = entry
    while True:
        got = client.send("keys_walk", "next", s.bulk(RO, rid(), [cur], 0, 20), wait=2, quiet=0.03)
        names = [n for n, _, _ in s.decode(got)["pdu"]["varbinds"]]
        if not names or not names[-1].startswith(entry + "."):
            break
        cur = names[-1]

    for number, source in enumerate(KEY_SOURCES):
        label = f"k{number}"
        group = f"keys_{number}"

        def q(name, pairs):
            client.send(group, name, s.community(1, RW, set_pdu(pairs)), wait=2, quiet=0.03)

        def see(name):
            client.send(group, name, s.get(1, RO, rid(), [col(c, label) for c in range(3, 14)]), wait=2, quiet=0.03)

        def lengths(prefix, columns, sample):
            for c in columns:
                for n in sample:
                    q(f"{prefix}_{c}_{n}", [(col(c, label), s.octets(bytes((i * 7 + 3) % 256 for i in range(n))))])

        def protocols(prefix, column, values):
            for i, value in enumerate(values):
                q(f"{prefix}_{column}_{i}", [(col(column, label), s.oid(value))])

        q("new", [(col(status, label), s.integer(5))])
        see("new_row")
        # Before the row is cloned.
        lengths("bare", (6, 9), (1, 16, 32, 40, 64))
        protocols("bare", 5, AUTH[1:3] + AUTH[:1])
        protocols("bare", 8, PRIV[1:3] + PRIV[:1])
        see("bare_row")
        q("clone", [(col(4, label), s.oid(f"{USM}.3.{index(source)}"))])
        see("cloned_row")
        lengths("cloned", (6, 7), KEY_LENGTHS)
        lengths("cloned", (9, 10), KEY_LENGTHS)
        # Other protocols first (refused ones change nothing), noPrivProtocol last of all.
        protocols("cloned", 5, AUTH[1:] + ["0.0", "1.3.6.1.6.3.10.1.1.99"] + AUTH[:1])
        protocols("cloned", 8, PRIV[1:] + ["0.0", "1.3.6.1.6.3.10.1.2.99"] + PRIV[:1])
        see("protocols_row")
        protocols("nopriv", 5, AUTH[1:] + AUTH[:1])
        protocols("nopriv", 8, PRIV[1:] + PRIV[:1])
        see("noauth_row")
        lengths("noauth", (6, 9), (0, 1, 32, 40, 64, 128))
        for name, value in (("activate", 1), ("not_in_service", 2), ("activate_again", 1)):
            q(name, [(col(status, label), s.integer(value))])
        see("active_row")
        lengths("active", (6, 9), (1, 32, 40, 64))
        q("destroy", [(col(status, label), s.integer(6))])
        see("destroyed")
        # Key changes for a row that is not there.
        lengths("missing", (6, 7, 9, 10), (0, 1, 16, 32, 40, 64))
    client.send("keys_end", "alive", s.get(1, RO, rid(), ["1.3.6.1.2.1.1.5.0"]), wait=3, quiet=0.03)

