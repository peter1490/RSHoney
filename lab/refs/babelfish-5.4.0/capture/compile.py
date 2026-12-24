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
]
# Answers of these captures that a generic rule gives anyway are not listed one by one.
COVERED_BY_RULES = {"words", "procedures", "txn_errors"}
# generic.json, rpc_statement.json, folding.json and tm.json are not compiled:
# the replay tests hold the engine and the rules to them.
# Conversations that ask questions in a way only a test would.
SKIPPED_CONVERSATIONS = set()
V74 = 0x74000004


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


def typed(payload, version):
    """The answer as a list of typed tokens, read with the framing of `version`."""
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
        elif kind == 0xD1:
            row = []
            for column in columns:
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


class Exchange:
    def __init__(self, procedure, statement, database, payload, source, version):
        self.version = version
        self.procedure = procedure
        self.statement = statement
        self.database = database
        self.payload = payload
        self.source = source


def rpc_call(payload):
    """(procedure name, statement parameter or None, handle parameter or None) of the first
    call of an RPC request of TDS 7.2 or later."""
    at = u32(payload, 0)
    length = u16(payload, at)
    at += 2
    ids = {1: "sp_cursor", 2: "sp_cursoropen", 10: "sp_executesql", 11: "sp_prepare",
           12: "sp_execute", 13: "sp_prepexec", 15: "sp_unprepare"}
    if length == 0xFFFF:
        number = u16(payload, at)
        at += 2
        name = ids.get(number)
    else:
        name = ucs2(payload[at:at + 2 * length]).lower()
        at += 2 * length
    at += 2  # option flags
    params = []
    while at < len(payload) and len(params) < 4:
        n = payload[at]
        at += 2 + 2 * n  # name, status
        kind = payload[at]
        at += 1
        if kind == 0x26:
            at += 1
            size = payload[at]
            params.append(int.from_bytes(payload[at + 1:at + 1 + size], "little") if size else None)
            at += 1 + size
        elif kind == 0xE7:
            maximum = u16(payload, at)
            at += 7
            if maximum == 0xFFFF:
                value, at = parse_value(payload, at, {"nvarchar_max": {}})
            else:
                size = u16(payload, at)
                at += 2
                value = None if size == 0xFFFF else ucs2(payload[at:at + size])
                at += 0 if size == 0xFFFF else size
            params.append(value)
        elif kind == 0x63:
            at += 9
            size = u32(payload, at)
            at += 4
            params.append(ucs2(payload[at:at + size]))
            at += size
        else:
            break
    position = {"sp_executesql": 0, "sp_prepare": 2, "sp_prepexec": 2, "sp_cursoropen": 1}.get(name)
    statement = params[position] if position is not None and position < len(params) else None
    handle = params[0] if name in ("sp_execute", "sp_unprepare") and params else None
    return name, statement if isinstance(statement, str) else None, handle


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


def collect(directory):
    found = []
    seen = {}

    def add(procedure, statement, database, payload, source, version):
        key = (procedure, normalize(statement) if statement is not None else None)
        answers = seen.setdefault(key, [])
        for other in answers:
            if other.database == database:
                return
        answers.append(Exchange(procedure, statement, database, payload, source, version))

    for source in SOURCES:
        with open(os.path.join(directory, "captures", source + ".json"), encoding="utf-8") as f:
            capture = json.load(f)
        for conversation in capture["conversations"]:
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
                        add(None, text, database, payload, label, version)
                elif kind == 3 and version >= 0x72090002 and not quiet:
                    try:
                        procedure, statement, handle = rpc_call(sent)
                    except (IndexError, struct.error, UnicodeDecodeError, NotTyped):
                        # A call of a test that cannot be read.
                        continue
                    if procedure is None:
                        continue
                    if procedure in ("sp_prepare", "sp_prepexec") and statement is not None:
                        prepared[next_handle] = statement
                        next_handle += 1
                    if procedure == "sp_execute":
                        statement = prepared.get(handle)
                        if statement is None:
                            continue
                    if procedure == "sp_unprepare":
                        statement = None
                    add(procedure, statement, database, payload, label, version)
    for key, answers in seen.items():
        first = answers[0]
        same = all(a.payload == first.payload for a in answers)
        statement = key[1] or ""
        bound = "SHIPMENTS" in statement or "DB_NAME()" in statement and statement != "SELECT DB_NAME()"
        if statement == "SELECT DB_NAME()" or (same and not bound):
            first.database = None
            found.append(first)
        elif same:
            found.append(first)
        else:
            # What differs between databases is bound to its database.
            found.extend(answers)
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


def yaml_typed(tokens, values, login_name):
    """`values` replace every row (a scalar about the session); `login_name` marks the login
    name wherever it is part of a value."""
    lines = []
    for name, body in tokens:
        if name == "col_metadata":
            lines.append("      - col_metadata:")
            lines.append("          columns:")
            lines.extend("            - " + column_yaml(c) for c in body)
        elif name == "row":
            if values is not None:
                row = values
            else:
                row = []
                for value in body:
                    if isinstance(value, str):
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
        return f"{{ rpc: {{ procedure: {exchange.procedure} }} }}"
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
# words it reserves in ways of their own. `words.json` (every word as a statement, with an
# argument and after SELECT) says which word is read how; `procedures.json` which system
# procedures there are; `catalog_names.json` which names the catalog holds; `generic.json`
# holds the rules to the reference. A rule that answers with the persona's miss claims
# nothing and only keeps the rules after it from claiming. Order matters: the first rule
# that matches answers; an exchange for the statement itself always goes before them.
MISS = "syntax error near '<EOF>' at line 1 and character position 0"
NAME = r"[A-Z0-9_]+"
STRING = r"'(?:[^']|'')*'"


def statements(directory, source):
    """(statement, answer) of every batch of a capture."""
    with open(os.path.join(directory, "captures", source + ".json"), encoding="utf-8") as f:
        capture = json.load(f)
    for conversation in capture["conversations"]:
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


def word_classes(directory):
    """How the reference reads each word of words.json."""
    answers = {text: message_of(payload) for text, payload in statements(directory, "words")}
    words = [w for w in answers if " " not in w]
    classes = {"at_start": [], "postgres": [], "after_select": [], "other": []}
    for word in words:
        alone, argument = answers[word], answers.get(f"{word} zzz")
        upper = word.upper()
        if (alone == f"procedure {word}() does not exist"
                and argument == f"procedure {word}(unknown) does not exist"):
            pass  # an ordinary name
        elif alone == argument == f"syntax error near '{word}' at line 1 and character position 0":
            classes["at_start"].append(upper)
        elif alone == argument == f'syntax error at or near "{word}"':
            classes["postgres"].append(upper)
        else:
            classes["other"].append(upper)
        if answers.get(f"SELECT {word}") == (
                f"syntax error near '{word}' at line 1 and character position 7"):
            classes["after_select"].append(upper)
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


def rules(directory, unknown_property):
    words = word_classes(directory)
    catalog = "|".join(catalog_names(directory) + ["SHIPMENTS"])
    procedures = "|".join(system_procedures(directory))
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
        Rule("waitfor", r"^WAITFOR\b", "'WAITFOR' is not currently supported in Babelfish"),
        Rule("reconfigure", r"^RECONFIGURE\b",
             "'RECONFIGURE' is not currently supported in Babelfish"),
        Rule("unknown-isolation-level", r"^SET TRANSACTION ISOLATION LEVEL [A-Z0-9_]+$",
             "syntax error near '{isolation_level}' at line 1 and character position 32"),
        Rule("postgres-word", rf"^(?:{'|'.join(words['postgres'])})\b",
             'syntax error at or near "{first_word}"'),
        Rule("reserved-word", rf"^(?:{at_start})\b",
             "syntax error near '{first_word}' at line 1 and character position 0"),
        Rule("select-reserved-word", rf"^SELECT (?:{'|'.join(words['after_select'])})$",
             "syntax error near '{last_word}' at line 1 and character position 7"),
        Rule("unknown-column", r"^SELECT ([A-Z_][A-Z0-9_]*)$",
             'column "{match1_lower}" does not exist'),
        # Catalog views, other databases' objects and tables the lab created.
        Rule("catalog-table",
             rf"^SELECT \* FROM (?:(?:SYS|INFORMATION_SCHEMA|MASTER|MSDB|TEMPDB)\..*|SYS[A-Z0-9_]*"
             rf"|PG_[A-Z0-9_]*|(?:DBO\.)?(?:{catalog}))$"),
        Rule("unknown-table", r"^SELECT \* FROM ((?:DBO\.)?#?[A-Z0-9_]+)$",
             'relation "{match1_lower}" does not exist'),
        # A system procedure there is: what it answers to these arguments is not known.
        Rule("system-procedure",
             rf"^(?:EXEC(?:UTE)? )?(?:[A-Z0-9_]+\.(?:DBO)?\.|DBO\.|SYS\.)?(?:{procedures})\b"),
    ]
    arguments = [
        ("", "()"), (rf" {STRING}", "(unknown)"), (rf" N{STRING}", "(nvarchar)"),
        (r" [0-9]+", "(integer)"),
    ]
    kinds = ["bare", "text", "ntext", "number"]
    for kind, (argument, listed) in zip(kinds, arguments):
        master = rf"^EXEC(?:UTE)? MASTER\.(?:DBO)?\.({NAME}){argument}$"
        out.append(Rule(f"master-procedure-{kind}-there", master,
                        "procedure dbo.{match1_lower}" + listed + " does not exist",
                        database="master"))
        out.append(Rule(f"master-procedure-{kind}", master,
                        "procedure master_dbo.{match1_lower}" + listed + " does not exist"))
    for kind, (argument, listed) in zip(kinds, arguments):
        out.append(Rule(f"unknown-procedure-{kind}",
                        rf"^EXEC(?:UTE)? ((?:DBO\.|SYS\.)?{NAME}){argument}$",
                        "procedure {match1_lower}" + listed + " does not exist"))
    # The other words the reference reserves: what follows them decides.
    out.append(Rule("statement-word", rf"^(?:{'|'.join(words['other'])})\b"))
    statement = r"^([A-Z_][A-Z0-9_]*)"
    for kind, (argument, listed) in zip(kinds + ["word"], arguments + [(r" [A-Z_][A-Z0-9_]*", "(unknown)")]):
        out.append(Rule(f"unknown-statement-{kind}", statement + argument + "$",
                        "procedure {match1_lower}" + listed + " does not exist"))
    return out


def write_exchanges(directory, exchanges):
    unknown_property = next(
        (e for e in exchanges if e.statement is not None
         and normalize(e.statement) == "SELECT SERVERPROPERTY('NoSuchProperty')"), None)
    generic = rules(directory, unknown_property)
    lines = [
        "# Babelfish for PostgreSQL 5.4.0: recorded answers. Written by",
        "# lab/refs/babelfish-5.4.0/capture/compile.py from captures/; do not edit.",
        "note: \"captured from Babelfish for PostgreSQL 5.4.0 (PostgreSQL 17.7); see PROVENANCE.md\"",
        "exchanges:",
    ]
    listed = 0
    for index, exchange in enumerate(exchanges):
        normalized = normalize(exchange.statement) if exchange.statement is not None else None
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
            lines.extend(yaml_typed(tokens, values, login_name))
        except (NotTyped, IndexError, struct.error, UnicodeDecodeError) as why:
            if exchange.version < 0x72000000:
                print(f"bytes of TDS 7.1 cannot be typed and are left out of replays: {exchange.source} "
                      f"{exchange.statement!r}: {why}")
            # Replayed bytes are framed for the version they were read at.
            lines.insert(len(lines) - 1, "    min_tds_version: 0x72000000")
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
