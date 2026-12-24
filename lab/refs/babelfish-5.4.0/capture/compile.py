"""Compiles the captures into the files the replay tests and a decoy load.

    python3 -B compile.py <fixture directory>

Reads `<dir>/captures/*.json` (written by run.sh) and `<dir>/persona.yaml` (written by hand
from the same captures), and writes `<dir>/exchanges.yaml`, `<dir>/persona-tls.yaml` and
`<dir>/persona-tls-required.yaml`. Standard library only.

An answer made of column metadata, rows and one DONE with the column types below becomes
typed tokens, so the engine frames it for the client's protocol version and puts this
session's values in; any other answer is replayed byte for byte, as framed for TDS 7.4."""

import json
import os
import re
import struct
import sys

# The captures the exchanges are taken from, in order: the first answer to a statement wins.
SOURCES = [
    "session", "rpc", "login", "attention", "long", "malformed", "stages", "recovery",
    "client_tsql", "client_sqlcmd", "client_sqlcmd_query", "client_impacket",
    "client_pytds", "client_pyodbc", "client_nmap_scripts", "client_nmap_version",
    "views", "procedures", "set_more", "protocol", "catalog_names", "words", "txn_errors",
    "rpc_catalog", "serverproperty", "client_catalog",
]
# conditions.json is not one of them: it says in which databases the answers of these hold.
# Answers of these captures that a generic rule gives anyway are not listed one by one.
COVERED_BY_RULES = {"words", "procedures", "txn_errors"}
# generic.json, rpc_statement.json, folding.json, tm.json, savepoints.json, corners.json,
# procedure_forms.json and procedure_held.json are not compiled: the replay tests hold the
# engine, the rules and the `procedures` block to them. The block itself is derived from
# procedure_forms.json and from the sweeps (sweep_names.json, sweep_words.json), which
# keep one line per answer instead of the bytes.
# Conversations that ask questions in a way only a test would.
SKIPPED_CONVERSATIONS = set()
V74 = 0x74000004
# TDS 7.2, from which row counts and user types are wider and large values are chunked.
FIRST_WIDE = 0x72090002


def messages(events):
    """Reassembles both directions into TDS messages, in the order they were seen. A message
    is of the type of its first packet, as the reference reads it."""
    buf = {"send": b"", "recv": b""}
    acc = {"send": b"", "recv": b""}
    first = {"send": None, "recv": None}
    for e in events:
        d = e["e"]
        if d not in buf:
            continue
        buf[d] += bytes.fromhex(e["hex"])
        while len(buf[d]) >= 8:
            kind, status, length = struct.unpack_from(">BBH", buf[d])
            if length < 8 or len(buf[d]) < length:
                break
            acc[d] += buf[d][8:length]
            buf[d] = buf[d][length:]
            if first[d] is None:
                first[d] = kind
            if status & 1:
                yield d, first[d], acc[d]
                acc[d] = b""
                first[d] = None


def u16(data, at):
    return struct.unpack_from("<H", data, at)[0]


def u32(data, at):
    return struct.unpack_from("<I", data, at)[0]


def ucs2(data):
    return data.decode("utf-16-le")


def login_version(payload):
    return u32(payload, 4)


def batch_text(payload):
    """The statement of a SQL batch of TDS 7.2 or later."""
    return ucs2(payload[u32(payload, 0):])


class NotTyped(Exception):
    pass


def parse_type(data, at):
    """(spec of the column type, new offset)"""
    kind = data[at]
    at += 1
    fixed = {0x32: "bit", 0x38: "int4", 0x34: "int2", 0x30: "int1", 0x7F: "int8", 0x3D: "datetime"}
    if kind in fixed:
        return fixed[kind], at
    if kind == 0x26:
        return {"intn": {"len": data[at]}}, at + 1
    if kind == 0x68:
        return "bitn", at + 1
    if kind == 0x6F:
        return {"datetimn": {"len": data[at]}}, at + 1
    if kind == 0x6D:
        return {"fltn": {"len": data[at]}}, at + 1
    if kind in (0xE7, 0xA7):
        length = u16(data, at)
        collation = data[at + 2:at + 7].hex()
        at += 7
        name = "nvarchar" if kind == 0xE7 else "varchar"
        if length == 0xFFFF:
            return {name + "_max": {"collation": collation}}, at
        return {name: {"len": length, "collation": collation}}, at
    if kind == 0xA5:
        return {"varbinary": {"len": u16(data, at)}}, at + 2
    if kind == 0x62:
        return {"variant": {"len": u32(data, at)}}, at + 4
    raise NotTyped(f"type {kind:#04x}")


FIXED_SIZES = {"bit": 1, "int1": 1, "int2": 2, "int4": 4, "int8": 8, "datetime": 8}


def parse_value(data, at, sql_type):
    """(value for the YAML row, new offset); None is NULL, {"hex": …} the encoded value."""
    if isinstance(sql_type, str) and sql_type in FIXED_SIZES:
        n = FIXED_SIZES[sql_type]
        if sql_type == "datetime":
            return {"hex": data[at:at + n].hex()}, at + n
        return int.from_bytes(data[at:at + n], "little", signed=n > 1), at + n
    if sql_type == "bitn" or "intn" in sql_type:
        n = data[at]
        at += 1
        if n == 0:
            return None, at
        return int.from_bytes(data[at:at + n], "little", signed=n != 1), at + n
    kind = next(iter(sql_type))
    if kind in ("datetimn", "fltn"):
        n = data[at]
        at += 1
        return ({"hex": data[at:at + n].hex()} if n else None), at + n
    if kind == "variant":
        n = u32(data, at)
        at += 4
        return ({"hex": data[at:at + n].hex()} if n else None), at + n
    if kind == "varbinary":
        n = u16(data, at)
        at += 2
        if n == 0xFFFF:
            return None, at
        return {"hex": data[at:at + n].hex()}, at + n
    wide = kind.startswith("n")
    if kind.endswith("_max"):
        total = struct.unpack_from("<Q", data, at)[0]
        at += 8
        if total == 0xFFFFFFFFFFFFFFFF:
            return None, at
        chunks = b""
        pieces = 0
        while True:
            n = u32(data, at)
            at += 4
            if n == 0:
                break
            chunks += data[at:at + n]
            at += n
            pieces += 1
        if pieces > 1 or total not in (0xFFFFFFFFFFFFFFFE, len(chunks)):
            raise NotTyped("chunked value")
        raw = chunks
    else:
        n = u16(data, at)
        at += 2
        if n == 0xFFFF:
            return None, at
        raw = data[at:at + n]
        at += n
    return (ucs2(raw) if wide else raw.decode("ascii")), at


def b_varchar(data, at, width=1):
    n = data[at] if width == 1 else u16(data, at)
    at += width
    return ucs2(data[at:at + 2 * n]), at + 2 * n


DONES = {0xFD: "done", 0xFE: "done_proc", 0xFF: "done_in_proc"}


def typed(payload, version, bitmaps=False):
    """The answer as a list of typed tokens, read with the framing of `version`. `bitmaps`:
    rows that name their NULL columns in a bitmap (`NBCROW`) are read too. That is for
    comparisons only: such an answer is replayed as bytes, and the engine turns the rows
    into plain ones for a client that does not know them."""
    old = version < 0x72090002
    tokens = []
    columns = []
    at = 0
    while at < len(payload):
        kind = payload[at]
        at += 1
        if kind == 0x81:
            count = u16(payload, at)
            at += 2
            columns = []
            for _ in range(count):
                user_type = u16(payload, at) if old else u32(payload, at)
                at += 2 if old else 4
                flags = u16(payload, at)
                sql_type, at = parse_type(payload, at + 2)
                name, at = b_varchar(payload, at)
                column = {"name": name, "flags": flags, "sql_type": sql_type}
                if user_type:
                    column["user_type"] = user_type
                columns.append(column)
            tokens.append(("col_metadata", columns))
        elif kind == 0xD1 or kind == 0xD2 and bitmaps:
            absent = 0
            if kind == 0xD2:
                size = (len(columns) + 7) // 8
                absent = int.from_bytes(payload[at:at + size], "little")
                at += size
            row = []
            for number, column in enumerate(columns):
                if absent >> number & 1:
                    row.append(None)
                    continue
                value, at = parse_value(payload, at, column["sql_type"])
                row.append(value)
            tokens.append(("row", row))
        elif kind in DONES:
            status, curcmd = struct.unpack_from("<HH", payload, at)
            at += 4
            width = 4 if old else 8
            rowcount = int.from_bytes(payload[at:at + width], "little")
            at += width
            tokens.append((DONES[kind], {"status": status, "curcmd": curcmd, "rowcount": rowcount}))
        elif kind in (0xAA, 0xAB):
            end = at + 2 + u16(payload, at)
            number = u32(payload, at + 2)
            state, severity = payload[at + 6], payload[at + 7]
            message, p = b_varchar(payload, at + 8, width=2)
            server, p = b_varchar(payload, p)
            procedure, p = b_varchar(payload, p)
            line = int.from_bytes(payload[p:end], "little")
            at = end
            tokens.append(("error" if kind == 0xAA else "info",
                           {"number": number, "state": state, "class": severity, "message": message,
                            "server": server, "procedure": procedure, "line": line}))
        elif kind == 0x79:
            tokens.append(("return_status", struct.unpack_from("<i", payload, at)[0]))
            at += 4
        else:
            raise NotTyped(f"token {kind:#04x}")
    return tokens


# Scalar questions whose answer depends on who asks: the columns take these values.
SESSION_VALUES = {
    "SELECT @@SPID": ["{spid}"],
    "SELECT @@TRANCOUNT": ["{trancount}"],
    "SELECT DB_NAME()": ["{database}"],
    "SELECT SUSER_NAME()": ["{user_lower}"],
    "SELECT SUSER_SNAME()": ["{user_lower}"],
    "SELECT SYSTEM_USER": ["{user_lower}"],
    "SELECT ORIGINAL_LOGIN()": ["{user_lower}"],
    "SELECT HOST_NAME(), APP_NAME()": ["{client_host}", "{app}"],
}


# Listings of the asking session itself: the columns that say who asks take these values.
SESSION_COLUMNS = {
    "SELECT * FROM SYS.DM_EXEC_SESSIONS WHERE SESSION_ID = @@SPID": {
        "session_id": "{spid}", "host_name": "{client_host}", "program_name": "{app}",
        "client_interface_name": "{client_library}", "login_name": "{user_lower}",
    },
}


def normalize(text):
    """Close enough to the engine's normalisation to tell statements apart."""
    text = re.sub(r"--[^\n]*", " ", text)
    parts = re.split(r"('(?:[^']|'')*')", text)
    parts = [p if p.startswith("'") else re.sub(r"\s+", " ", p.upper()) for p in parts]
    return "".join(parts).strip().rstrip("; ")


def handled_by_engine(normalized):
    """What the engine answers itself (sql/statements.rs and the persona's `set_options`)."""
    words = normalized.split(" ")
    tran = ("TRAN", "TRANSACTION")
    if words[0] == "USE":
        return len(words) == 2
    if words[0] in ("COMMIT", "ROLLBACK"):
        rest = words[1:]
        return (not rest or len(rest) == 1 and rest[0] in tran + ("WORK",)
                or len(rest) == 2 and rest[0] in tran)
    if words[0] == "BEGIN" and len(words) > 1 and words[1] in tran:
        return len(words) <= 3
    if words[0] == "SET":
        if "SELECT" in words or len(words) < 3:
            return False
        if words[1:4] == ["TRANSACTION", "ISOLATION", "LEVEL"]:
            return " ".join(words[4:]) in ("READ UNCOMMITTED", "READ COMMITTED", "SNAPSHOT")
        return True
    return False


def quote(value):
    return json.dumps(value, ensure_ascii=True)


def flow(value):
    """A YAML flow value (JSON is one)."""
    return json.dumps(value, ensure_ascii=True)


def load(directory, name):
    """A capture: in `captures/` of a fixture directory, or straight in the directory the
    capture scripts write."""
    path = os.path.join(directory, "captures", name + ".json")
    if not os.path.exists(path):
        path = os.path.join(directory, name + ".json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class Exchange:
    def __init__(self, procedure, statement, database, payload, source, version, params=None):
        # What asked for this answer: (message type, message, protocol version, database),
        # and the requests that had to go before it on the same connection.
        self.asked = None
        self.setup = []
        # The parameters of a call that only that call is answered for (None: any).
        self.params = params
        self.version = version
        self.procedure = procedure
        self.statement = statement
        self.database = database
        self.payload = payload
        self.source = source


def take(data, at, n):
    """`n` bytes at `at`, and the offset after them."""
    if at + n > len(data):
        raise NotTyped("request cut short")
    return data[at:at + n], at + n


def parameter(data, at):
    """(name, type code, declared length, value, new offset) of one parameter of an RPC
    request of TDS 7.2 or later. The value is rendered as the engine renders it: text as
    itself, integers in decimal, None for NULL; {"unreadable": …} for what is neither."""
    raw, at = take(data, at, 1)
    raw, at = take(data, at, 2 * raw[0])
    name = ucs2(raw)
    _status, at = take(data, at, 1)
    raw, at = take(data, at, 1)
    kind = raw[0]
    declared = None
    if kind in (0x1F, 0x30, 0x32, 0x34, 0x38, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x7A, 0x7F):
        sizes = {0x1F: 0, 0x30: 1, 0x32: 1, 0x34: 2, 0x38: 4, 0x3A: 4, 0x3B: 4, 0x3C: 8, 0x3D: 8,
                 0x3E: 8, 0x7A: 4, 0x7F: 8}
        raw, at = take(data, at, sizes[kind])
        return name, kind, declared, {"unreadable": raw.hex()}, at
    if kind in (0x24, 0x26, 0x68, 0x6D, 0x6E, 0x6F):
        raw, at = take(data, at, 1)
        declared = raw[0]
        raw, at = take(data, at, 1)
        raw, at = take(data, at, raw[0])
        value = None
        if raw and kind == 0x26:
            value = str(int.from_bytes(raw, "little", signed=len(raw) > 1))
        elif raw and kind == 0x68:
            value = str(raw[0])
        elif raw:
            value = {"unreadable": raw.hex()}
        return name, kind, declared, value, at
    if kind == 0x28:
        raw, at = take(data, at, 1)
        raw, at = take(data, at, raw[0])
        return name, kind, declared, {"unreadable": raw.hex()} if raw else None, at
    if kind in (0x29, 0x2A, 0x2B):
        _scale, at = take(data, at, 1)
        raw, at = take(data, at, 1)
        raw, at = take(data, at, raw[0])
        return name, kind, declared, {"unreadable": raw.hex()} if raw else None, at
    if kind in (0x6A, 0x6C):
        _info, at = take(data, at, 3)
        raw, at = take(data, at, 1)
        raw, at = take(data, at, raw[0])
        return name, kind, declared, {"unreadable": raw.hex()} if raw else None, at
    if kind in (0xA5, 0xAD, 0xE7, 0xA7, 0xEF, 0xAF):
        raw, at = take(data, at, 2)
        maximum = u16(raw, 0)
        if kind not in (0xA5, 0xAD):
            _collation, at = take(data, at, 5)
        if maximum == 0xFFFF:
            raw, at = take(data, at, 8)
            chunks = b""
            if raw != b"\xff" * 8:
                while True:
                    size, at = take(data, at, 4)
                    if u32(size, 0) == 0:
                        break
                    raw, at = take(data, at, u32(size, 0))
                    chunks += raw
            else:
                chunks = None
        else:
            raw, at = take(data, at, 2)
            size = u16(raw, 0)
            chunks = None
            if size != 0xFFFF:
                chunks, at = take(data, at, size)
        if chunks is None:
            value = None
        elif kind in (0xE7, 0xEF):
            value = ucs2(chunks)
        elif kind in (0xA7, 0xAF):
            value = chunks.decode("cp1252")
        else:
            value = {"unreadable": chunks.hex()}
        return name, kind, declared, value, at
    if kind in (0x23, 0x63):
        _info, at = take(data, at, 9)
        raw, at = take(data, at, 4)
        size = u32(raw, 0)
        if size == 0xFFFFFFFF:
            return name, kind, declared, None, at
        raw, at = take(data, at, size)
        return name, kind, declared, ucs2(raw) if kind == 0x63 else raw.decode("cp1252"), at
    raise NotTyped(f"parameter type {kind:#04x}")


PROCEDURE_IDS = {1: "sp_cursor", 2: "sp_cursoropen", 10: "sp_executesql", 11: "sp_prepare",
                 12: "sp_execute", 13: "sp_prepexec", 15: "sp_unprepare"}


def rpc_request(payload):
    """(procedure name, its identifier if called by one, parameters or None when one cannot
    be read) of the first call of an RPC request of TDS 7.2 or later."""
    at = u32(payload, 0)
    length = u16(payload, at)
    at += 2
    number = None
    if length == 0xFFFF:
        number = u16(payload, at)
        at += 2
        name = PROCEDURE_IDS.get(number)
    else:
        name = ucs2(payload[at:at + 2 * length]).lower()
        at += 2 * length
    at += 2  # option flags
    params = []
    while at < len(payload) and payload[at] not in (0x80, 0xFF):
        try:
            found = parameter(payload, at)
        except (NotTyped, IndexError, struct.error, UnicodeDecodeError):
            return name, number, None
        at = found[4]
        params.append(found[:4])
    return name, number, params


def rpc_call(payload):
    """(procedure name, statement or None, handle or None, parameters or None)."""
    name, _number, params = rpc_request(payload)
    values = [value for _, _, _, value in params or []]
    position = {"sp_executesql": 0, "sp_prepare": 2, "sp_prepexec": 2, "sp_cursoropen": 1}.get(name)
    statement = values[position] if position is not None and position < len(values) else None
    handle = None
    if name in ("sp_execute", "sp_unprepare") and values and isinstance(values[0], str):
        handle = int(values[0])
    return name, statement if isinstance(statement, str) else None, handle, params


# Procedures whose answer the engine takes from the statement they carry.
STATEMENT_PROCEDURES = ("sp_executesql", "sp_prepare", "sp_prepexec", "sp_execute",
                        "sp_unprepare", "sp_cursoropen")


def only_for(procedure, statement, params):
    """The parameters a recorded call is answered for: (name, value) pairs, None for any,
    False for a call that cannot be told from others and is not recorded."""
    if params is None:
        return False
    if params == []:
        return []
    if procedure in STATEMENT_PROCEDURES:
        # The statement tells the calls apart; `sp_unprepare` carries none.
        return None if statement is not None or procedure == "sp_unprepare" else False
    if any(isinstance(value, dict) for _, _, _, value in params):
        return False
    return [(name, value) for name, _, _, value in params]


def without_reset_acknowledgement(payload, old):
    """A reset connection is acknowledged by the engine: an answer is what follows."""
    done = 9 if old else 13
    if payload[:4] == b"\xfd\x01\x00\x02" and payload[done:done + 6] == b"\xe3\x03\x00\x12\x00\x00":
        return payload[done + 6:]
    return payload


def without_end_of_transaction(payload):
    """An error that ends a transaction says so first; the engine does that itself."""
    if payload[:6] == b"\xe3\x0b\x00\x0a\x00\x08":
        return payload[14:]
    return payload


def key_of(procedure, statement, params):
    """What tells one recorded request from another."""
    return (procedure, normalize(statement) if statement is not None else None,
            None if params is None else repr(params))


def gather(directory):
    """{key: the answers heard, at most one for each database and framing}."""
    seen = {}

    def add(procedure, statement, database, payload, source, version, params=None,
            asked=None, setup=()):
        key = key_of(procedure, statement, params)
        answers = seen.setdefault(key, [])
        new = Exchange(procedure, statement, database, payload, source, version, params)
        new.asked = asked
        new.setup = list(setup)
        for at, other in enumerate(answers):
            if other.database != database:
                continue
            # An answer heard only before TDS 7.2 gives way to one heard since, and stays
            # behind it for the older clients.
            if other.version < FIRST_WIDE <= version and not any(
                    a.database == database and a.version >= FIRST_WIDE for a in answers):
                answers.insert(at, new)
            return
        answers.append(new)

    for source in SOURCES:
        for conversation in load(directory, source)["conversations"]:
            name = conversation["name"].split("#")[0]
            if name in SKIPPED_CONVERSATIONS:
                continue
            version = V74
            database = None
            prepared = {}
            next_handle = 1
            request = None
            quiet = False
            for direction, kind, payload in messages(conversation["events"]):
                if direction == "recv":
                    payload = without_end_of_transaction(payload)
                if direction == "send":
                    if kind == 0x06 and request is not None:
                        continue
                    request = (kind, payload)
                    if kind == 0x10 and len(payload) >= 94:
                        version = login_version(payload)
                    continue
                if request is None:
                    continue
                kind, sent = request
                request = None
                if len(payload) == 13 and payload[:3] == b"\xfd\x20\x00":
                    # The statement was cancelled before it answered.
                    continue
                if payload[:1] == b"\xe3" and payload[3] == 1:
                    n = payload[4]
                    database = ucs2(payload[5:5 + 2 * n])
                elif payload[:1] == b"\xe3" and payload[3] == 4:
                    at = 3 + u16(payload, 1)
                    if payload[at:at + 1] == b"\xe3" and payload[at + 3] == 1:
                        n = payload[at + 4]
                        database = ucs2(payload[at + 5:at + 5 + 2 * n])
                payload = without_reset_acknowledgement(payload, version < 0x72090002)
                if payload is None:
                    continue
                label = f"{source}/{name}"
                if kind == 1:
                    try:
                        text = batch_text(sent) if version >= 0x72090002 else ucs2(sent)
                    except UnicodeDecodeError:
                        # A batch of a test that is not text at all.
                        continue
                    # Answers given under NOCOUNT lack their counts: the engine takes the
                    # counts out itself, so none of them is recorded.
                    switch = re.search(r"\bSET NOCOUNT (ON|OFF)\b", normalize(text))
                    if switch:
                        quiet = switch.group(1) == "ON"
                    if not handled_by_engine(normalize(text)) and (switch or not quiet):
                        add(None, text, database, payload, label, version,
                            asked=(kind, sent, version, database))
                elif kind == 3 and version >= 0x72090002 and not quiet:
                    try:
                        procedure, statement, handle, params = rpc_call(sent)
                    except (IndexError, struct.error, UnicodeDecodeError, ValueError, NotTyped):
                        # A call of a test that cannot be read.
                        continue
                    if procedure is None:
                        continue
                    setup = []
                    if procedure in ("sp_prepare", "sp_prepexec") and statement is not None:
                        prepared[next_handle] = (statement, sent)
                        next_handle += 1
                    if procedure == "sp_execute" and params != []:
                        statement, before = prepared.get(handle, (None, None))
                        if statement is None:
                            continue
                        setup = [before]
                    if procedure == "sp_unprepare":
                        statement = None
                    wanted = only_for(procedure, statement, params)
                    if wanted is False:
                        continue
                    add(procedure, statement, database, payload, label, version, wanted,
                        asked=(kind, sent, version, database), setup=setup)
    return seen


def without_headers(message, version):
    """A batch or RPC message of `version` without the headers TDS 7.2 put before it."""
    return message[u32(message, 0):] if version >= FIRST_WIDE else message


def request_of(answers):
    """The request behind the answers of one key, as the group `conditions` of probe.py asks
    it again: the statement of a batch, or the calls of an RPC, with the database it was
    asked in. None for a batch that is not text."""
    first = ([a for a in answers if a.version >= FIRST_WIDE] or answers)[0]
    kind, sent, version, database = first.asked
    request = {"label": first.source, "database": database or "master"}
    if kind == 1:
        try:
            request.update(kind="batch", text=ucs2(without_headers(sent, version)))
        except UnicodeDecodeError:
            return None
    else:
        request.update(kind="rpc", body=without_headers(sent, version).hex())
    if first.setup:
        request["setup"] = [without_headers(m, version).hex() for m in first.setup]
    return request


def requests(directory):
    """Every recorded request once."""
    return [r for r in map(request_of, gather(directory).values()) if r is not None]


def identity(request):
    return (request["kind"], request["database"], request.get("text"), request.get("body"),
            tuple(request.get("setup", ())))


def asked_again(directory):
    """{identity of a request: {database or TDS version: the reference's answer}} from the
    sweep of the group `conditions`; empty without one."""
    try:
        found = load(directory, "conditions")
    except FileNotFoundError:
        return {}
    payloads = [bytes.fromhex(p) for p in found["payloads"]]
    said = [payloads[n] for r in found["requests"] for n in r["answers"].values()]
    if sum(not p for p in said) * 20 > len(said):
        # As a sweep of a server that was not seeded answers.
        raise SystemExit("conditions.json: too many requests were not answered")
    return {identity(r): {where: payloads[n] for where, n in r["answers"].items()}
            for r in found["requests"]}


# The databases of the persona: an answer goes to every database only when the reference
# gave the same in each of these.
DATABASES = ("master", "northwind", "tempdb", "msdb")


def lasting(payload, statement):
    """What of an answer of TDS 7.4 does not depend on the moment it was given: all of it but
    dates, and the values of a session where the statement asks for those."""
    try:
        tokens = typed(payload, V74, bitmaps=True)
    except (NotTyped, IndexError, struct.error, UnicodeDecodeError):
        return payload
    columns, out = [], []
    for name, body in tokens:
        if name == "col_metadata":
            columns = body
        elif name == "row":
            said = SESSION_COLUMNS.get(statement, {})
            body = ["*" if statement in SESSION_VALUES or column["name"] in said
                    or value is not None and (column["sql_type"] == "datetime"
                                              or "datetimn" in column["sql_type"]) else value
                    for column, value in zip(columns, body)]
        out.append((name, body))
    return repr(out)


def elsewhere(answers, heard):
    """The answers of the databases in which a request was only asked by the sweep."""
    own = {(a.database or "").lower() for a in answers}
    newest = ([a for a in answers if a.version >= FIRST_WIDE] or answers)[0]
    # The sweep has to have heard the reference say what the capture heard where it did:
    # the same error, or the same first token.
    again = heard.get((newest.database or "").lower())
    if again is None or message_of(again) != message_of(newest.payload) \
            or again[:1] != newest.payload[:1]:
        return []
    out = []
    for database in DATABASES:
        if database in own:
            continue
        answer = Exchange(newest.procedure, newest.statement, database, heard[database],
                          "conditions/" + database, V74, newest.params)
        out.append(answer)
    return out


def collect(directory):
    """The recorded answers, each for every database only where the sweep shows that the
    database makes no difference, and otherwise for the databases it was heard in."""
    found = []
    seen = gather(directory)
    again = asked_again(directory)
    not_asked = 0
    for key, answers in seen.items():
        newer = [a for a in answers if a.version >= FIRST_WIDE] or answers
        older = [a for a in answers if a.version < FIRST_WIDE] if newer != answers else []
        first = newer[0]
        same = all(a.payload == first.payload for a in newer)
        statement = key[1] or ""
        request = request_of(answers)
        heard = again.get(identity(request)) if request is not None else None
        not_asked += heard is None
        independent = heard is not None and len(
            {lasting(heard[database], statement) for database in DATABASES}) == 1
        # The one value that depends on the database is filled in by the engine.
        if statement == "SELECT DB_NAME()" or same and independent:
            kept = [first] + older[:1]
            for answer in kept:
                answer.database = None
            found.extend(kept)
            continue
        found.extend(answers)
        if heard is not None:
            found.extend(elsewhere(answers, heard))
    if not_asked:
        print(f"{not_asked} recorded requests are not in conditions.json: their answers are "
              "given only in the database they were heard in")
    return found


def substitutions(exchange):
    """Values of this session inside a replayed answer: (offset, encoding, template)."""
    payload = exchange.payload
    out = []
    if exchange.procedure in ("sp_prepare", "sp_prepexec"):
        # RETURNVALUE of the handle: intn(4), after ordinal, empty name, status, user type
        # and flags.
        at = payload.find(b"\xac\x00\x00\x00\x01\x00\x00\x00\x00")
        if at >= 0 and payload[at + 11:at + 14] == b"\x26\x04\x04":
            out.append((at + 14, "u32_le", "{handle}"))
    return out


# A call of `host_name` answers with the caller's own host name in a RETURNVALUE, which is not
# typed here: written from its recorded bytes (`nvarchar(max)`, then DONEPROC).
HOST_NAME_CALL = [
    "      - return_value: { status: 2, flags: 9, sql_type: { nvarchar_max: "
    "{ collation: \"0904d00034\" } }, value: \"{client_host}\" }",
    "      - done_proc: { status: 0, curcmd: 224, rowcount: 0 }",
]


def literal(text):
    """Recorded text in a template: its braces are not variables."""
    return text.replace("{", "{{").replace("}", "}}")


def column_yaml(column):
    parts = [f"name: {quote(column['name'])}", f"flags: {column['flags']}"]
    if "user_type" in column:
        parts.append(f"user_type: {column['user_type']}")
    sql_type = column["sql_type"]
    if isinstance(sql_type, str):
        parts.append(f"sql_type: {sql_type}")
    else:
        (kind, inner), = sql_type.items()
        fields = ", ".join(f"{k}: {quote(v) if isinstance(v, str) else v}" for k, v in inner.items())
        parts.append(f"sql_type: {{ {kind}: {{ {fields} }} }}")
    return "{ " + ", ".join(parts) + " }"


def cell(value):
    if value is None:
        return "~"
    if isinstance(value, dict):
        return f"{{ hex: \"{value['hex']}\" }}"
    if isinstance(value, str):
        return quote(value)
    return str(value)


def yaml_typed(tokens, values, login_name, columns=None):
    """`values` replace every row (a scalar about the session); `columns` replaces the named
    columns of every row; `login_name` marks the login name wherever it is part of a value."""
    lines, names = [], []
    for name, body in tokens:
        if name == "col_metadata":
            names = [c["name"] for c in body]
            lines.append("      - col_metadata:")
            lines.append("          columns:")
            lines.extend("            - " + column_yaml(c) for c in body)
        elif name == "row":
            if values is not None:
                row = values
            else:
                row = []
                for column, value in zip(names, body):
                    if columns and column in columns:
                        value = columns[column]
                    elif isinstance(value, str):
                        value = literal(value)
                        if login_name:
                            value = value.replace(login_name, "{user_lower}")
                    row.append(value)
            lines.append("      - row: [ " + ", ".join(cell(v) for v in row) + " ]")
        elif name == "return_status":
            lines.append(f"      - return_status: {body}")
        elif name in ("error", "info"):
            fields = []
            for key, value in body.items():
                if isinstance(value, str):
                    value = quote("{server}" if key == "server" and value == "BABELFISH" else literal(value))
                fields.append(f"{key}: {value}")
            lines.append(f"      - {name}: {{ " + ", ".join(fields) + " }")
        else:
            fields = ", ".join(f"{k}: {v}" for k, v in body.items())
            lines.append(f"      - {name}: {{ {fields} }}")
    return lines


SERVERPROPERTY = re.compile(r"^SELECT SERVERPROPERTY ?\(N?'([A-Za-z]+)'\)$")


def matcher(exchange):
    if exchange.statement is None:
        procedure = exchange.procedure
        name = procedure if re.fullmatch(r"[a-z0-9_]+", procedure) else quote(procedure)
        if exchange.params is None:
            return f"{{ rpc: {{ procedure: {name} }} }}"
        listed = ", ".join(
            f"{{ name: {quote(n)}, value: {'~' if v is None else quote(v)} }}"
            for n, v in exchange.params)
        return f"{{ rpc: {{ procedure: {name}, params: [{listed}] }} }}"
    normalized = normalize(exchange.statement)
    named = SERVERPROPERTY.match(normalized)
    if exchange.statement.strip() == "" or normalized == "":
        text = "{ pattern: \"^$\" }"
    elif named and exchange.procedure is None:
        # Property names are not case sensitive.
        text = "{ pattern: " + quote(rf"^SELECT SERVERPROPERTY\(N?'(?i:{named.group(1)})'\)$") + " }"
    else:
        text = "{ normalized: " + quote(exchange.statement) + " }"
    if exchange.procedure is None:
        return f"{{ batch: {text} }}"
    return f"{{ rpc: {{ procedure: {exchange.procedure}, statement: {text} }} }}"


def error_token(message):
    return ("      - error: { number: 33557097, state: 1, class: 16, message: " + quote(message)
            + ", server: \"{server}\", procedure: \"\", line: 1 }")


# Answers for what was never captured: the reference names what it does not know, and reads
# words it reserves in ways of their own. `sweep_words.json` (every word of the lexer as a
# statement, with an argument and after SELECT and EXEC) says which word is read how;
# `catalog_names.json` which names the catalog holds; `generic.json` holds the rules to the
# reference. A rule that answers with the persona's miss claims nothing and only keeps the
# rules after it from claiming. Order matters: the first rule that matches answers; an
# exchange for the statement itself always goes before them, and the `procedures` block
# answers what no rule matches.
MISS = "syntax error near '<EOF>' at line 1 and character position 0"


def statements(directory, source):
    """(statement, answer) of every batch of a capture."""
    for conversation in load(directory, source)["conversations"]:
        request = None
        for direction, kind, payload in messages(conversation["events"]):
            if direction == "send":
                request = (kind, payload)
                continue
            if request is not None and request[0] == 1:
                try:
                    yield batch_text(request[1]), payload
                except UnicodeDecodeError:
                    pass
            request = None


def lone_error(payload):
    """(number, state, class, message) of an answer made of one ERROR and one DONE, else
    None."""
    if payload[:1] != b"\xaa":
        return None
    end = 3 + u16(payload, 1)
    if len(payload) != end + 13:
        return None
    return (u32(payload, 3), payload[7], payload[8], b_varchar(payload, 9, width=2)[0])


def message_of(payload):
    error = lone_error(payload)
    return error[3] if error else None


def sweep(directory, name):
    return load(directory, name)


def words_swept(directory):
    """(every word asked about, {statement: "number: message"}) of sweep_words.json, which
    keeps only the answers that are not those of an ordinary name."""
    found = sweep(directory, "sweep_words")
    return found["asked"].split(), found["answers"]


def word_classes(directory):
    """How the reference reads a batch that starts with each word of its lexer."""
    words, answers = words_swept(directory)
    # A word the sweep left out would be read as an ordinary name.
    left_out = {text for text, _ in statements(directory, "words")
                if " " not in text and text != "zzz_nothing" and text.lower() not in words}
    if left_out:
        raise SystemExit(f"sweep_words.json does not ask about {sorted(left_out)}")
    classes = {"at_start": [], "postgres": [], "after_select": [], "select_other": []}
    for word in words:
        alone, argument = answers.get(word), answers.get(f"{word} zzz")
        upper = word.upper()
        if alone == argument == f"33557097: syntax error near '{word}' at line 1 and character position 0":
            classes["at_start"].append(upper)
        elif alone == argument == f'33557097: syntax error at or near "{word}"':
            classes["postgres"].append(upper)
        if answers.get(f"SELECT {word}") == (
                f"33557097: syntax error near '{word}' at line 1 and character position 7"):
            classes["after_select"].append(upper)
        elif f"SELECT {word}" in answers:
            classes["select_other"].append(upper)
    return {name: sorted(found) for name, found in classes.items()}


def catalog_names(directory):
    """Relations of the catalog schemas: a name of one of them is never claimed unknown."""
    names = set()
    for text, payload in statements(directory, "catalog_names"):
        if "pg_proc" in text:
            continue
        for token, body in typed(payload, V74):
            if token == "row":
                names.add(body[-1].upper())
    return sorted(names)


def system_procedures(directory):
    """The `sp_` and `xp_` procedures the reference has: those of its catalog, and those of
    procedures.json about which it has something else to say than that they do not exist."""
    found = set()
    for text, payload in statements(directory, "catalog_names"):
        if "pg_proc" in text:
            found.update(body[-1].upper() for token, body in typed(payload, V74)
                         if token == "row")
    for text, payload in statements(directory, "procedures"):
        name = text.split()[1]
        message = message_of(payload) or ""
        if not re.match(rf"procedure (?:\w+\.)?{name}\((?:unknown)?\) does not exist$", message):
            found.add(name.upper())
    return sorted(found)


def exchanged(directory, name):
    """(conversation, label of the request, message type, request, answer) of a capture."""
    for conversation in sweep(directory, name)["conversations"]:
        labels = [e.get("label") for e in conversation["events"] if e["e"] == "send"]
        request = None
        sent_count = 0
        for direction, kind, payload in messages(conversation["events"]):
            if direction == "send":
                request = (kind, payload, labels[sent_count] if sent_count < len(labels) else None)
                sent_count += 1
                continue
            if request is None or request[0] in (0x10, 0x12):
                continue
            yield conversation["name"], request[2], request[0], request[1], payload
            request = None


class Forms:
    """The answers of procedure_forms.json by where and how they were asked."""

    def __init__(self, directory):
        self.batches = {}
        self.calls = {}
        self.types = []
        for conversation, label, kind, sent, payload in exchanged(directory, "procedure_forms"):
            group, database = conversation.split("#")[0].split("_", 1)
            if kind == 1:
                self.batches.setdefault((database, batch_text(sent)), payload)
            elif kind == 3:
                self.calls.setdefault(label, (sent, payload))
                if group == "types" and label.startswith("type "):
                    self.types.append((label, sent, payload))

    def message(self, database, statement):
        found = message_of(self.batches[(database, statement)])
        if found is None:
            raise SystemExit(f"{statement!r} in {database} was not answered with one error")
        return found

    def template(self, database, statement, old, new, payload=None):
        """The tokens of a lone-error answer, with `old` in its message turned into `new`."""
        payload = self.batches[(database, statement)] if payload is None else payload
        (name, error), (done, fields) = typed(payload, V74)
        if name != "error" or old not in error["message"]:
            raise SystemExit(f"{statement!r}: {old!r} is not in the captured error")
        before, after = error["message"].split(old, 1)
        message = literal(before) + new + literal(after)
        listed = [f"number: {error['number']}", f"state: {error['state']}",
                  f"class: {error['class']}", f"message: {quote(message)}",
                  "server: \"{server}\"", "procedure: \"\"", f"line: {error['line']}"]
        closing = ", ".join(f"{k}: {v}" for k, v in fields.items())
        return ["      - error: { " + ", ".join(listed) + " }",
                f"      - {done}: {{ {closing} }}"]


def database_prefixes(forms):
    prefixes = {}
    for database, asked_from in [("master", "northwind"), ("tempdb", "master"),
                                 ("msdb", "master"), ("northwind", "master")]:
        message = forms.message(asked_from, f"EXEC {database}..nope")
        found = re.fullmatch(r"procedure (\w*?)dbo\.nope\(\) does not exist", message)
        if not found:
            raise SystemExit(f"{database}..nope: unexpected message {message!r}")
        prefixes[database] = found.group(1)
    return prefixes


def schema_names(forms):
    names = {}
    for schema in ("sys", "information_schema", "information_schema_tsql", "pg_catalog"):
        message = forms.message("master", f"EXEC {schema}.nope")
        names[schema] = re.fullmatch(r"procedure (\w+)\.nope\(\) does not exist", message).group(1)
    return names


def literal_types(forms):
    found = {}
    for kind, statement in [("string", "EXEC nope 'a'"), ("national_string", "EXEC nope N'a'"),
                            ("integer", "EXEC nope 1"), ("bigint", "EXEC nope 2147483648"),
                            ("numeric", "EXEC nope 1.5"), ("binary", "EXEC nope 0x41"),
                            ("other", "EXEC nope NULL")]:
        message = forms.message("northwind", statement)
        found[kind] = re.fullmatch(r"procedure nope\((.*)\) does not exist", message).group(1)
    return found


# Types whose name depends on the declared length.
BY_LENGTH = (0x26, 0x6D, 0x6E, 0x6F)


def parameter_types(forms):
    """[(type codes, declared length or None, name)] from the calls with one parameter."""
    names = {}
    for label, sent, payload in forms.types:
        _name, _number, params = rpc_request(sent)
        if params is None or len(params) != 1:
            raise SystemExit(f"{label}: parameter not read")
        _param, kind, declared, _value = params[0]
        found = re.fullmatch(r"procedure nope\((.*)\) does not exist", message_of(payload) or "")
        if not found:
            # A refused type: the persona answers those before the procedure is looked at.
            continue
        key = (kind, declared if kind in BY_LENGTH else None)
        if names.setdefault(key, found.group(1)) != found.group(1):
            raise SystemExit(f"{label}: two names for one type")
    grouped = {}
    for (kind, length), name in names.items():
        grouped.setdefault((length, name), []).append(kind)
    return sorted((sorted(kinds), length, name) for (length, name), kinds in grouped.items())


def names_swept(directory):
    """(names the reference has, names it refuses, {schema of one database: names})."""
    found = sweep(directory, "sweep_names")
    refused, answered = set(), set()
    for database, answers in found["answers"].items():
        for statement, answer in answers.items():
            name = statement.split()[1]
            if answer == f"33557097: '{name}' is not currently supported in Babelfish":
                refused.add(name.lower())
            else:
                answered.add(name.lower())
    listed = {n.lower() for n in found["functions"].split() + found["types"].split()}
    known = (answered | listed | {n.lower() for n in system_procedures(directory)}) - refused
    owned = {}
    for schema, name in found["outside_server_schemas"]:
        if schema.endswith(("_dbo", "_guest")):
            names = owned.setdefault(schema, [])
            if name.lower() not in names:
                names.append(name.lower())
    return sorted(known), sorted(refused), owned


def folded(name, words):
    """A block scalar of words, wrapped."""
    lines = [f"  {name}: >-"]
    line = ""
    for word in words:
        if line and len(line) + len(word) > 96:
            lines.append("    " + line)
            line = ""
        line = f"{line} {word}" if line else word
    if line:
        lines.append("    " + line)
    return lines


def nested(lines):
    """Token lines of a response, indented for a member of the block."""
    return [line[2:] for line in lines]


def procedures_block(directory):
    forms = Forms(directory)
    words, answers = words_swept(directory)
    keywords = [w for w in words if w in answers or f"{w} zzz" in answers]
    exec_keywords = [w for w in words if f"EXEC {w}" in answers]
    known, refused, owned = names_swept(directory)
    schemas = schema_names(forms)
    # What the block says of the structure of names, checked against the captures.
    if "schema" in forms.message("master", "EXEC guest.nope"):
        raise SystemExit("guest is not a schema of every database")
    forms.message("master", "EXEC db_owner.nope")
    prefixes = ", ".join(f"{d}: {quote(p)}" for d, p in database_prefixes(forms).items())
    mapped = ", ".join(f"{k}: {v}" for k, v in schemas.items())
    lines = [
        "procedures:",
        f"  databases: {{ {prefixes} }}",
        "  database_schemas: [dbo, guest]",
        "  default_schema: dbo",
        f"  schemas: {{ {mapped} }}",
        "  system_prefix: sp_",
        "  system_schema: sys",
        "  max_name_length: 63",
    ]
    lines += folded("known", known)
    lines.append("  known_in:")
    lines += [f"    {schema}: [{', '.join(names)}]" for schema, names in sorted(owned.items())]
    lines += folded("keywords", keywords)
    lines += folded("exec_keywords", exec_keywords)
    # Words that a remote procedure call does not read as the name of a missing procedure.
    lines += folded("rpc_keywords", sorted(sweep(directory, "sweep_relations")["calls"]))
    # The reference refuses the access, not the name: nothing is claimed.
    lines.append("  unclaimed_schemas: [pg_toast]")
    lines += folded("refused", refused)
    for member, database, statement, old, new in [
            ("refused_response", "northwind", "sp_helprotect", "sp_helprotect", "{match1}"),
            ("missing", "northwind", "nope", "nope()", "{signature}"),
            ("unknown_schema", "master", "EXEC foo.nope", "foo", "{match1}"),
            ("unknown_database", "master", "EXEC nodb..nope", "nodb", "{match1}"),
            ("unknown_database_system", "master", "EXEC nodb..sp_foo", "nodb", "{match1}")]:
        lines.append(f"  {member}:")
        lines += nested(forms.template(database, statement, old, new))
    sent, payload = forms.calls["rpc "]
    lines.append("  empty_name:")
    lines += nested(forms.template("master", "rpc ", "syntax error at end of input",
                                   "syntax error at end of input", payload=payload))
    kinds = ", ".join(f"{k}: {quote(v)}" for k, v in literal_types(forms).items())
    lines.append(f"  literal_types: {{ {kinds} }}")
    lines.append("  parameter_types:")
    for codes, length, name in parameter_types(forms):
        declared = "" if length is None else f"len: {length}, "
        lines.append(f"    - {{ codes: {codes}, {declared}name: {quote(name)} }}")
    return lines, set(known), set(refused)


def shaped(directory, statement):
    """The typed answer of a captured statement, as lines, its one value left to the rule."""
    for text, payload in statements(directory, "generic"):
        if text == statement:
            return typed(payload, V74)
    raise SystemExit(f"generic.json holds no answer to {statement!r}")


def value_answer(directory, statement, value):
    tokens = [(name, [value] if name == "row" else body)
              for name, body in shaped(directory, statement)]
    lines = []
    for name, body in tokens:
        if name == "row":
            lines.append("      - row: [ " + quote(body[0]) + " ]")
        else:
            lines.extend(yaml_typed([(name, body)], None, None))
    return lines


def error_lines(message):
    return [
        "      - error: { number: 33557097, state: 1, class: 16, message: " + quote(message)
        + ", server: \"{server}\", procedure: \"\", line: 1 }",
        "      - done: { status: 2, curcmd: 2, rowcount: 0 }",
    ]


class Rule:
    def __init__(self, name, pattern, message=None, lines=None, database=None):
        self.name = name
        self.pattern = pattern
        self.message = MISS if message is None and lines is None else message
        self.lines = error_lines(self.message) if lines is None else lines
        self.database = database

    def says(self, normalized, text):
        """The error message this rule gives the statement; None when it does not match."""
        found = re.search(self.pattern, normalized)
        if not found or self.message is None:
            return None
        words = text.split()
        message = self.message.replace("{first_word}", words[0]).replace("{last_word}", words[-1])
        if found.groups():
            message = message.replace("{match1_lower}", found.group(1).lower())
        return message


def table_words(directory):
    """The words for which `SELECT * FROM word` does not say that there is no such relation."""
    words = sorted(sweep(directory, "sweep_relations")["answers"])
    if not all(re.fullmatch(r"[a-z0-9_]+", w) for w in words):
        raise SystemExit("sweep_relations.json: a word that is no word")
    return "|".join(w.upper() for w in words)


def rules(directory, unknown_property):
    words = word_classes(directory)
    catalog = "|".join(catalog_names(directory) + ["SHIPMENTS"])
    at_start = "|".join(words["at_start"])
    out = []
    if unknown_property is not None:
        tokens = typed(unknown_property.payload, unknown_property.version)
        out.append(Rule("unknown-property", r"^SELECT SERVERPROPERTY\(N?'[^']*'\)$",
                        lines=yaml_typed(tokens, None, None)))
    int32 = (r"(?:[0-9]{1,9}|1[0-9]{9}|20[0-9]{8}|21[0-3][0-9]{7}|214[0-6][0-9]{6}"
             r"|2147[0-3][0-9]{5}|21474[0-7][0-9]{4}|214748[0-2][0-9]{3}|2147483[0-5][0-9]{2}"
             r"|21474836[0-3][0-9]|214748364[0-7])")
    out += [
        Rule("select-integer", rf"^SELECT ({int32})$",
             lines=value_answer(directory, "SELECT 2", "{match1}")),
        Rule("select-negative-integer", rf"^SELECT - ({int32})$",
             lines=value_answer(directory, "SELECT -1", "-{match1}")),
        Rule("select-string", r"^SELECT '([^'\x00-\x1f\x7f]{0,128})'$",
             lines=value_answer(directory, "SELECT 'a'", "{match1}")),
        Rule("waitfor", r"^WAITFOR (?:DELAY|TIME) '",
             "'WAITFOR' is not currently supported in Babelfish"),
        Rule("reconfigure", r"^RECONFIGURE(?: WITH OVERRIDE)?$",
             "'RECONFIGURE' is not currently supported in Babelfish"),
        Rule("unknown-isolation-level", r"^SET TRANSACTION ISOLATION LEVEL [A-Z0-9_]+$",
             "syntax error near '{isolation_level}' at line 1 and character position 32"),
        Rule("postgres-word", rf"^(?:{'|'.join(words['postgres'])})\b",
             'syntax error at or near "{first_word}"'),
        Rule("reserved-word", rf"^(?:{at_start})\b",
             "syntax error near '{first_word}' at line 1 and character position 0"),
        Rule("select-reserved-word", rf"^SELECT (?:{'|'.join(words['after_select'])})$",
             "syntax error near '{last_word}' at line 1 and character position 7"),
        # A word the reference reads in a way of its own after SELECT.
        Rule("select-word", rf"^SELECT (?:{'|'.join(words['select_other'])})$"),
        # A longer name is shortened with a digest by the reference: nothing is claimed.
        Rule("unknown-column", r"^SELECT ([A-Z_][A-Z0-9_]{0,62})$",
             'column "{match1_lower}" does not exist'),
        # Catalog views, other databases' objects and tables the lab created.
        Rule("catalog-table",
             rf"^SELECT \* FROM (?:(?:SYS|INFORMATION_SCHEMA|MASTER|MSDB|TEMPDB)\..*|SYS[A-Z0-9_]*"
             rf"|PG_[A-Z0-9_]*|(?:DBO\.)?(?:{catalog}))$"),
        # Words the reference reads as something else than the name of a missing table.
        Rule("table-word", rf"^SELECT \* FROM (?:DBO\.)?(?:{table_words(directory)})$"),
        Rule("unknown-table",
             r"^SELECT \* FROM ((?:DBO\.)?[A-Z_][A-Z0-9_]{0,62}|#[A-Z0-9_]{1,62})$",
             'relation "{match1_lower}" does not exist'),
    ]
    return out


def said_by_block(exchange, known, refused):
    """Whether the `procedures` block gives this answer to this call of a bare name."""
    message = message_of(exchange.payload)
    if message is None:
        return False
    if exchange.statement is None:
        # A call by name without parameters.
        name = exchange.procedure if exchange.params == [] else None
    elif exchange.procedure is None:
        found = re.fullmatch(r"(?i:EXEC )?([A-Za-z_][A-Za-z0-9_]*)", exchange.statement)
        name = found.group(1) if found else None
    else:
        name = None
    if exchange.procedure is None and name is None:
        # A refused procedure is refused whatever it is given.
        found = re.fullmatch(r"(?i:EXEC )([A-Za-z_][A-Za-z0-9_]*)(?: ('[^']*'|[0-9]+)(?:, ?('[^']*'|[0-9]+))*)",
                             exchange.statement)
        if found and found.group(1).lower() in refused:
            return message == f"'{found.group(1)}' is not currently supported in Babelfish"
    if name is None:
        return False
    if name.lower() in refused:
        return message == f"'{name}' is not currently supported in Babelfish"
    return (name.lower() not in known and len(name) <= 63
            and message == f"procedure {name.lower()}() does not exist")


def write_exchanges(directory, exchanges):
    unknown_property = next(
        (e for e in exchanges if e.statement is not None
         and normalize(e.statement) == "SELECT SERVERPROPERTY('NoSuchProperty')"), None)
    generic = rules(directory, unknown_property)
    block, known, refused = procedures_block(directory)
    lines = [
        "# Babelfish for PostgreSQL 5.4.0: recorded answers. Written by",
        "# lab/refs/babelfish-5.4.0/capture/compile.py from captures/; do not edit.",
        "note: \"captured from Babelfish for PostgreSQL 5.4.0 (PostgreSQL 17.7); see PROVENANCE.md\"",
    ]
    lines += block
    lines.append("exchanges:")
    listed = 0
    for index, exchange in enumerate(exchanges):
        normalized = normalize(exchange.statement) if exchange.statement is not None else None
        if said_by_block(exchange, known, refused):
            continue
        if exchange.procedure is None and exchange.source.split("/")[0] in COVERED_BY_RULES:
            error = lone_error(exchange.payload)
            # The first rule that matches is the one that would answer.
            rule = next((r for r in generic
                         if r.database in (None, exchange.database)
                         and re.search(r.pattern, normalized)), None)
            if error is not None and rule is not None and (
                    error == (33557097, 1, 16, rule.says(normalized, exchange.statement))):
                continue
        listed += 1
        name = f"{index:03d}-{exchange.source.replace('/', '-')}"
        lines.append(f"  - name: {quote(name)}")
        lines.append(f"    match: {matcher(exchange)}")
        if exchange.database is not None:
            lines.append(f"    database: {exchange.database}")
        lines.append("    response:")
        values = SESSION_VALUES.get(normalized) if exchange.procedure is None else None
        login_name = None
        if normalized and re.search(r"SYSTEM_USER|SUSER_S?NAME ?\(\)|ORIGINAL_LOGIN", normalized):
            login_name = "babelfish_user"
        try:
            tokens = typed(exchange.payload, exchange.version)
            lines.extend(yaml_typed(tokens, values, login_name, SESSION_COLUMNS.get(normalized)))
        except (NotTyped, IndexError, struct.error, UnicodeDecodeError) as why:
            if exchange.version < 0x72000000:
                print(f"bytes of TDS 7.1 cannot be typed and are left out of replays: {exchange.source} "
                      f"{exchange.statement!r}: {why}")
            # Replayed bytes are framed for the version they were read at.
            lines.insert(len(lines) - 1, "    min_tds_version: 0x72000000")
            if exchange.procedure == "host_name":
                lines.extend(HOST_NAME_CALL)
                continue
            subs = substitutions(exchange)
            if subs:
                lines.append("      - raw:")
                lines.append(f"          hex: \"{exchange.payload.hex()}\"")
                lines.append("          substitutions:")
                for offset, encoding, value in subs:
                    lines.append(f"            - {{ offset: {offset}, encoding: {encoding}, value: \"{value}\" }}")
            else:
                lines.append(f"      - raw: {{ hex: \"{exchange.payload.hex()}\" }}")
    for rule in generic:
        lines.append(f"  - name: {rule.name}")
        lines.append(f"    match: {{ batch: {{ pattern: {quote(rule.pattern)} }} }}")
        if rule.database is not None:
            lines.append(f"    database: {rule.database}")
        lines.append("    response:")
        lines.extend(rule.lines)
        lines.append("    source: miss")
    with open(os.path.join(directory, "exchanges.yaml"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return listed, len(generic)


TLS = {
    "persona-tls.yaml": """encryption:
  # TLS offered: the client's wish decides; certificate bits and unknown values close the
  # connection without an answer.
  answers:
    - { client: 0, answer: 0, mode: login_only }
    - { client: 1, answer: 1, mode: full }
    - { client: 2, answer: 2, mode: none }
    - { client: 3, answer: 1, mode: full }
  otherwise: { answer: 0, mode: close, reply: false }
  missing: { answer: 0, mode: full }
  mask_client_cert_bit: false
""",
    "persona-tls-required.yaml": """encryption:
  # TLS forced: every session is encrypted whole.
  answers:
    - { client: 0, answer: 3, mode: full }
    - { client: 1, answer: 1, mode: full }
    - { client: 2, answer: 3, mode: full }
    - { client: 3, answer: 1, mode: full }
  otherwise: { answer: 0, mode: close, reply: false }
  missing: { answer: 3, mode: full }
  mask_client_cert_bit: false
""",
}


def write_variants(directory):
    with open(os.path.join(directory, "persona.yaml"), encoding="utf-8") as f:
        text = f.read()
    start = text.index("\nencryption:\n") + 1
    end = text.index("\ntls:\n") + 1
    for name, block in TLS.items():
        head = "# Written by compile.py from persona.yaml: only the encryption section differs.\n"
        with open(os.path.join(directory, name), "w", encoding="utf-8") as f:
            f.write(head + text[:start] + block + "\n" + text[end:])


def main():
    directory = sys.argv[1]
    exchanges = collect(directory)
    listed, generic = write_exchanges(directory, exchanges)
    write_variants(directory)
    print(f"{listed} exchanges, {generic} generic rules, {len(TLS)} persona variants")


if __name__ == "__main__":
    main()
