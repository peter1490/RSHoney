#!/usr/bin/env python3
"""Captures the statement coverage of exchanges.yaml (tables, SHOW statements, select lists,
the answers to statements that change nothing the engine keeps, and the `catalog` section the
engine works writes out from) from the lab reference mysql-8.4.13 and writes it between the
`# BEGIN generated:<name>` / `# END generated:<name>` markers. No answer is written by hand:
every text, number and layout here is read from the reference. Standard library only.

    lab/up.sh mysql-8.4.13 --no-build            # a FRESH reference: writes change its state
    (cd crates/rsh-proto-mysql && cargo build --example lab_scenarios)
    python3 gen_statements.py --scenarios-bin <path to lab_scenarios> \
        --target 127.0.0.1:18150 --scratch <empty directory>

The lab accounts and data are fictional. What a server varies between runs (the connection
id, the client's port, the uptime) is replaced by a template; the list is `DYNAMIC` below.
"""
import argparse
import json
import os
import re
import subprocess
import sys

ROOT = ("root", "LabRoot-2026")
ERP = ("erp_app", "erp-app-2026")
TYPES = {0: "decimal", 1: "tiny", 2: "short", 3: "long", 4: "float", 5: "double", 6: "null",
         7: "timestamp", 8: "longlong", 9: "int24", 10: "date", 11: "time", 12: "datetime",
         13: "year", 15: "varchar", 16: "bit", 245: "json", 246: "newdecimal", 247: "enum",
         248: "set", 249: "tiny_blob", 250: "medium_blob", 251: "long_blob", 252: "blob",
         253: "var_string", 254: "string", 255: "geometry"}


# ---------------------------------------------------------------- packets --------------------

def unesc(s):
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] == "\\" and s[i + 1] == "x":
            out.append(int(s[i + 2:i + 4], 16))
            i += 4
        elif s[i] == "\\" and s[i + 1] == "\\":
            out.append(92)
            i += 2
        else:
            out += s[i].encode()
            i += 1
    return bytes(out)


def lenenc(b, i):
    f = b[i]
    if f < 251:
        return f, i + 1
    if f == 0xfb:
        return None, i + 1
    n = {0xfc: 2, 0xfd: 3, 0xfe: 8}[f]
    return int.from_bytes(b[i + 1:i + 1 + n], "little"), i + 1 + n


def lstr(b, i):
    n, i = lenenc(b, i)
    if n is None:
        return None, i
    return b[i:i + n], i + n


def column(b):
    i = 0
    f = []
    for _ in range(6):
        s, i = lstr(b, i)
        f.append(s.decode())
    i += 1
    return {"catalog": f[0], "schema": f[1], "table": f[2], "org_table": f[3], "name": f[4],
            "org_name": f[5], "charset": int.from_bytes(b[i:i + 2], "little"),
            "length": int.from_bytes(b[i + 2:i + 6], "little"), "type": TYPES[b[i + 6]],
            "flags": int.from_bytes(b[i + 7:i + 9], "little"), "decimals": b[i + 9]}


def answer(packets):
    """The first result of a command response."""
    pk = [unesc(p.split("|", 1)[1]) for p in packets]
    b = pk[0]
    if b[0] == 0xff:
        return {"error": {"code": int.from_bytes(b[1:3], "little"), "state": b[4:9].decode(),
                          "message": b[9:].decode()}}
    if b[0] == 0x00 and len(b) >= 7:
        affected, j = lenenc(b, 1)
        _last, j = lenenc(b, j)
        warnings = int.from_bytes(b[j + 2:j + 4], "little")
        info = b[j + 4:]
        if info:
            info = lstr(info, 0)[0] or b""
        status = int.from_bytes(b[j:j + 2], "little")
        return {"ok": {"affected_rows": affected, "info": info.decode()}, "warnings": warnings,
                "db_dropped": status & 0x100}
    n, _ = lenenc(b, 0)
    cols = [column(p) for p in pk[1:1 + n]]
    rows = []
    for r in pk[1 + n:]:
        if r[0] == 0xfe and len(r) >= 7 and len(r) < 0xffffff:
            _a, j = lenenc(r, 1)
            _l, j = lenenc(r, j)
            status = int.from_bytes(r[j:j + 2], "little")
            warnings = int.from_bytes(r[j + 2:j + 4], "little")
            return {"columns": cols, "rows": rows, "status_add": status & 32,
                    "warnings": warnings}
        row = []
        j = 0
        for _ in range(n):
            v, j = lstr(r, j)
            row.append(v)
        rows.append(row)
    raise ValueError("result set without an end")


class Reference:
    def __init__(self, args):
        self.args = args
        self.count = 0

    def run(self, account, db, statements, tls=False):
        """Runs the statements on one connection; returns one answer per statement."""
        self.count += 1
        user, password = account
        login = f'{{ user: {user}, password: "{password}"'
        login += f", db: {db} }}" if db else " }"
        lines = ["format: rsh-mysql-scenarios/1", "scenarios:", f"  - id: gen-{self.count}",
                 "    steps:", "      - greeting: {}"]
        lines += ["      - tls: {}"] if tls else []
        lines.append(f"      - login: {login}")
        first = 3 if tls else 2
        lines += [f"      - query: {json.dumps(s)}" for s in statements]
        lines.append('      - command: { hex: "01", read: close }')
        scen = os.path.join(self.args.scratch, f"gen-{self.count}.yaml")
        out = os.path.join(self.args.scratch, f"gen-{self.count}.json")
        with open(scen, "w") as f:
            f.write("\n".join(lines) + "\n")
        subprocess.run([self.args.scenarios_bin, "--target", self.args.target, "--scenarios",
                        scen, "--timeout-ms", "20000", "--out", out], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        steps = json.load(open(out))["reps"][0][0]["steps"]
        answers = []
        for k, s in enumerate(statements):
            step = steps[first + k]
            if step["end"] != "ok":
                raise SystemExit(f"{s!r}: the reference's answer ended {step['end']}")
            answers.append(answer(step["packets"]))
        return answers


# ---------------------------------------------------------------- YAML (JSON flow) ----------

def col_spec(c, name=None):
    out = {}
    for k in ("catalog", "schema", "table", "org_table", "name", "org_name"):
        v = c[k] if not (k == "name" and name is not None) else name
        if (k == "catalog" and v == "def") or (k != "catalog" and v == ""):
            continue
        out[k] = v.replace("{", "{{").replace("}", "}}") if k in ("schema", "name") else v
    out.update({"charset": c["charset"], "length": c["length"], "type": c["type"]})
    for k in ("flags", "decimals"):
        if c[k]:
            out[k] = c[k]
    return out


def cell(v):
    if v is None:
        return None
    try:
        return v.decode()
    except UnicodeDecodeError:
        return {"hex": v.hex()}


# Characters JSON leaves as they are and YAML does not accept.
UNPRINTABLE = re.compile("[\x7f-\x9f\u2028\u2029\ufeff\ufffe\uffff]")


def flow(x):
    text = json.dumps(x, ensure_ascii=False, separators=(", ", ": "))
    return UNPRINTABLE.sub(lambda m: "\\u%04x" % ord(m.group()), text)


def table_yaml(spec, a):
    lines = [f"  - id: {flow(spec['id'])}"]
    for k, v in spec.items():
        if k != "id":
            lines.append(f"    {k}: {flow(v)}")
    if indexed(spec, a["columns"]):
        lines.append(f"    indexed: {flow(indexed(spec, a['columns']))}")
        # A base table and the data dictionary's `tables` view answer a query of key columns
        # alone from the index (captured: status without `no_index_used`).
        if spec["id"].startswith(("mysql.", "erp.")) or spec["id"] in ("i_s.tables", "i_s.columns"):
            lines.append("    covering: true")
        if spec["id"] in INDEX_ORDER:
            lines.append(f"    index_order: {flow(INDEX_ORDER[spec['id']])}")
    lines.append("    columns:")
    lines += [f"      - {flow(col_spec(c))}" for c in a["columns"]]
    if a["status_add"]:
        lines.append(f"    status_add: {a['status_add']}")
    if a["warnings"]:
        lines.append(f"    warnings: {a['warnings']}")
    if spec.get("rows_from") not in ("session_variables", "global_variables"):
        if a["rows"]:
            lines.append("    rows:")
            lines += [f"      - {flow(r)}" for r in a["rows"]]
    return lines


# ---------------------------------------------------------------- the plan -------------------

NOW = "{now:[year]-[month]-[day] [hour]:[minute]:[second]}"
TIME = "{now:[hour]:[minute]:[second]}"
DATE = "{now:[year]-[month]-[day]}"

# Rows whose values a server varies: column = value selects the row, the rest are templates.
DYNAMIC = [
    # The client address of the capture (performance_schema accounts, hosts).
    ({"HOST": "10.231.10.2"}, {"HOST": "{conn.peer_ip}"}),
    ({"User": "event_scheduler"}, {"Time": "{uptime}"}),
    ({"USER": "event_scheduler"}, {"TIME": "{uptime}"}),
    ({"Command": "Query"}, {"Id": "{conn.id}", "User": "{session.user}",
                            "Host": "{conn.peer_ip}:{conn.peer_port}",
                            "db": "{session.database}", "Info": "{statement}"}),
    ({"COMMAND": "Query"}, {"ID": "{conn.id}", "USER": "{session.user}",
                            "HOST": "{conn.peer_ip}:{conn.peer_port}",
                            "DB": "{session.database}", "INFO": "{statement}"}),
    ({"Variable_name": "Uptime"}, {"Value": "{uptime}"}),
    ({"Variable_name": "Uptime_since_flush_status"}, {"Value": "{uptime}"}),
    ({"VARIABLE_NAME": "Uptime"}, {"VARIABLE_VALUE": "{uptime}"}),
    ({"VARIABLE_NAME": "Uptime_since_flush_status"}, {"VARIABLE_VALUE": "{uptime}"}),
]
# The public key of the authentication plugins is the persona's, not the reference's.
for _k in ("Caching_sha2_password_rsa_public_key", "Rsa_public_key"):
    DYNAMIC.append(({"Variable_name": _k}, {"Value": "{fact.auth_public_key}"}))
    DYNAMIC.append(({"VARIABLE_NAME": _k}, {"VARIABLE_VALUE": "{fact.auth_public_key}"}))


def capture_tls(ref):
    """Templates for the status values of a connection that differ once it is TLS."""
    q = "show session status like 'Ssl%'"
    plain = dict(rows_text(ref.run(ROOT, None, [q])[0]))
    secure = dict(rows_text(ref.run(ROOT, None, [q], tls=True)[0]))
    named = {"Ssl_cipher": "{conn.tls_cipher|}", "Ssl_version": "{conn.tls_version|}"}
    for name, value in secure.items():
        # The counters of accepted handshakes move with every connection.
        if name.endswith("accepts") or value == plain[name]:
            continue
        template = named.get(name, f"{{tls:{value}|{plain[name]}}}")
        DYNAMIC.append(({"Variable_name": name}, {"Value": template}))
        DYNAMIC.append(({"VARIABLE_NAME": name}, {"VARIABLE_VALUE": template}))


def rows_of(a, database=True):
    """Text rows with the dynamic values templated."""
    names = [c["name"] for c in a["columns"]]
    out = []
    for raw in a["rows"]:
        row = [cell(v) for v in raw]
        by = dict(zip(names, row))
        for where, set_ in DYNAMIC:
            if all(by.get(k) == v for k, v in where.items()):
                for k, v in set_.items():
                    if k in names:
                        if k in ("db", "DB") and not database:
                            row[names.index(k)] = None
                        else:
                            row[names.index(k)] = {"template": v}
        out.append(row)
    return out


USERS = {"root": ROOT, "erp_app": ERP}
# The tables of the system schema, in the order `SHOW TABLES FROM mysql` gives them.
MYSQL_TABLES = [
    "columns_priv", "component", "db", "default_roles", "engine_cost", "func", "general_log",
    "global_grants", "gtid_executed", "help_category", "help_keyword", "help_relation",
    "help_topic", "innodb_index_stats", "innodb_table_stats", "ndb_binlog_index",
    "password_history", "plugin", "procs_priv", "proxies_priv",
    "replication_asynchronous_connection_failover",
    "replication_asynchronous_connection_failover_managed",
    "replication_group_configuration_version", "replication_group_member_actions",
    "role_edges", "server_cost", "servers", "slave_master_info", "slave_relay_log_info",
    "slave_worker_info", "slow_log", "tables_priv", "time_zone", "time_zone_leap_second",
    "time_zone_name", "time_zone_transition", "time_zone_transition_type", "user",
]
# Megabytes of help texts and time-zone rules: not recorded.
LARGE = {"help_topic", "time_zone_transition", "time_zone_transition_type"}
EVERY = ["root", "erp_app"]


# Columns an index is on, where the column definitions do not say (information_schema views and
# performance_schema tables).
INDEXED = {
    "i_s.schemata": ["SCHEMA_NAME"], "i_s.tables": ["TABLE_SCHEMA", "TABLE_NAME"],
    "i_s.columns": ["TABLE_SCHEMA", "TABLE_NAME"], "i_s.routines": ["ROUTINE_SCHEMA"],
    "i_s.triggers": ["TRIGGER_SCHEMA"], "i_s.events": ["EVENT_SCHEMA"],
    "i_s.views": ["TABLE_SCHEMA"], "p_s.global_variables": ["VARIABLE_NAME"],
    "p_s.session_variables": ["VARIABLE_NAME"], "p_s.global_status": ["VARIABLE_NAME"],
    "p_s.session_status": ["VARIABLE_NAME"],
}
KEY_FLAGS = 2 | 4 | 8  # PRI_KEY, UNIQUE_KEY, MULTIPLE_KEY
# The order rows come in when the view is read through its index (captured: by name).
INDEX_ORDER = {
    "i_s.tables": ["TABLE_SCHEMA", "TABLE_NAME"], "i_s.columns": ["TABLE_SCHEMA", "TABLE_NAME"],
}


def indexed(spec, columns):
    if spec["id"] in INDEXED:
        return INDEXED[spec["id"]]
    if spec["id"].startswith(("mysql.", "erp.")):
        return [c["name"] for c in columns if c["flags"] & KEY_FLAGS]
    return []


# A statement with a pattern for each SHOW rule that takes one: its status may differ.
LIKE_PROBES = {
    "full-tables": "SHOW FULL TABLES FROM northwind_erp LIKE 'c%'",
    "tables": "SHOW TABLES FROM northwind_erp LIKE 'c%'",
    "columns": "SHOW COLUMNS FROM northwind_erp.customers LIKE 'e%'",
    "full-columns": "SHOW FULL COLUMNS FROM northwind_erp.customers LIKE 'e%'",
    "table-status": "SHOW TABLE STATUS FROM northwind_erp LIKE 'customers'",
    "status": "SHOW GLOBAL STATUS LIKE 'Uptime'",
    "session-status": "SHOW STATUS LIKE 'Uptime'",
    "charsets": "SHOW CHARACTER SET LIKE 'utf%'",
    "collations": "SHOW COLLATION LIKE 'utf8mb4_0900%'",
    "procedure-status": "SHOW PROCEDURE STATUS WHERE Db = 'sys'",
    "function-status": "SHOW FUNCTION STATUS WHERE Db = 'sys'",
    "procedure-status-like": "SHOW PROCEDURE STATUS LIKE 'ps%'",
    "function-status-like": "SHOW FUNCTION STATUS LIKE 'ps%'",
}


def tables_plan():
    """(spec, account, statement) for every recorded table."""
    plan = []

    def add(tid, stmt, users=EVERY, schema="", name="", names=None, shared=False, **extra):
        for u in (["root"] if shared else users):
            spec = {"id": tid}
            if schema:
                spec.update({"schema": schema, "name": name})
            if names:
                spec["names"] = names
            if not shared:
                spec["when"] = {"user": [u]}
            spec.update(extra)
            plan.append((spec, u, stmt if isinstance(stmt, str) else stmt[u]))

    I = "information_schema"
    add("opentables", "SHOW OPEN TABLES")
    add("showdatabases", "SHOW DATABASES")
    add("i_s.schemata", "SELECT * FROM information_schema.SCHEMATA", schema=I, name="SCHEMATA",
        names="defined")
    add("i_s.tables", "SELECT * FROM information_schema.TABLES", schema=I, name="TABLES",
        names="defined")
    add("i_s.columns", "SELECT * FROM information_schema.COLUMNS", schema=I, name="COLUMNS",
        names="defined")
    for tid, name in [("i_s.user_privileges", "USER_PRIVILEGES"),
                      ("i_s.schema_privileges", "SCHEMA_PRIVILEGES")]:
        add(tid, f"SELECT * FROM information_schema.{name}", schema=I, name=name)
    for tid, name in [("i_s.plugins", "PLUGINS"), ("i_s.engines", "ENGINES")]:
        add(tid, f"SELECT * FROM information_schema.{name}", schema=I, name=name, shared=True)
    add("i_s.processlist", "select * from information_schema.processlist", schema=I,
        name="PROCESSLIST")
    for name, key in [("ROUTINES", "ROUTINE_SCHEMA"), ("TRIGGERS", "TRIGGER_SCHEMA"),
                      ("EVENTS", "EVENT_SCHEMA"), ("VIEWS", "TABLE_SCHEMA")]:
        add(f"i_s.{name.lower()}",
            f"SELECT * FROM information_schema.{name} WHERE {key}='northwind_erp'", schema=I,
            name=name, names="defined", shared=True,
            partial={"column": key, "values": ["northwind_erp"]})

    for name in ["user", "db", "func", "plugin", "servers"]:
        add(f"mysql.{name}", f"SELECT * FROM mysql.{name}", users=["root"], schema="mysql",
            name=name)
    for name in ["customers", "orders"]:
        add(f"erp.{name}", f"SELECT * FROM {name}", schema="northwind_erp", name=name,
            shared=True, escalate=True)
    for name in ["global_variables", "session_variables"]:
        add(f"p_s.{name}", f"SELECT * FROM performance_schema.{name} LIMIT 1",
            schema="performance_schema", name=name, shared=True,
            rows_from=name)
    for name in ["global_status", "session_status"]:
        add(f"p_s.{name}", f"SELECT * FROM performance_schema.{name}",
            schema="performance_schema", name=name, shared=True)
    add("p_s.processlist", "SELECT * FROM performance_schema.processlist",
        schema="performance_schema", name="processlist")
    for name in ["accounts", "hosts", "users"]:
        add(f"p_s.{name}", f"SELECT * FROM performance_schema.{name}", users=["root"],
            schema="performance_schema", name=name)
    add("sys.version", "SELECT * FROM sys.version", users=["root"], schema="sys",
        name="version")

    # The views an intruder describes first.
    for name in ["schemata", "tables", "columns", "user_privileges", "processlist"]:
        add(f"columns.information_schema.{name}",
            f"SHOW COLUMNS FROM information_schema.{name.upper()}")
    for name in ["users", "global_variables", "processlist"]:
        add(f"columns.performance_schema.{name}",
            f"SHOW COLUMNS FROM performance_schema.{name}")
    add("columns.sys.version", "SHOW COLUMNS FROM sys.version", users=["root"])

    # Tables only SHOW statements read.
    for db in ["northwind_erp", "mysql", "information_schema", "performance_schema", "sys"]:
        who = EVERY if db in ("northwind_erp", "information_schema") else ["root"]
        add(f"tables.{db}", f"SHOW TABLES FROM {db}", users=who)
        add(f"fulltables.{db}", f"SHOW FULL TABLES FROM {db}", users=who)
    for db, t in [("northwind_erp", "customers"), ("northwind_erp", "orders")]:
        add(f"columns.{db}.{t}", f"SHOW COLUMNS FROM {db}.{t}")
        add(f"fullcolumns.{db}.{t}", f"SHOW FULL COLUMNS FROM {db}.{t}")
        add(f"createtable.{db}.{t}", f"SHOW CREATE TABLE {db}.{t}", shared=True)
        add(f"index.{db}.{t}", f"SHOW INDEX FROM {db}.{t}")
    for db, t in [("mysql", "user"), ("mysql", "func"), ("mysql", "plugin"), ("mysql", "db")]:
        add(f"columns.{db}.{t}", f"SHOW COLUMNS FROM {db}.{t}", users=["root"])
        add(f"createtable.{db}.{t}", f"SHOW CREATE TABLE {db}.{t}", users=["root"])
    add("tablestatus.northwind_erp", "SHOW TABLE STATUS FROM northwind_erp")
    add("tablestatus.mysql", "SHOW TABLE STATUS FROM mysql", users=["root"])
    for name in MYSQL_TABLES:
        if name not in ("user", "func", "plugin", "db"):
            add(f"columns.mysql.{name}", f"SHOW COLUMNS FROM mysql.{name}", users=["root"])
            add(f"createtable.mysql.{name}", f"SHOW CREATE TABLE mysql.{name}",
                users=["root"])
        if name in ("user", "func", "plugin", "db", "servers"):
            continue
        if name in LARGE:
            # Columns only: the rows are not recorded, and the actor moves to a twin.
            add(f"mysql.{name}", f"SELECT * FROM mysql.{name} LIMIT 0", users=["root"],
                schema="mysql", name=name, escalate=True)
        else:
            add(f"mysql.{name}", f"SELECT * FROM mysql.{name}", users=["root"],
                schema="mysql", name=name)
    for db in ["northwind_erp", "mysql"]:
        add(f"createdbine.{db}", f"SHOW CREATE DATABASE IF NOT EXISTS {db}",
            users=EVERY if db == "northwind_erp" else ["root"])
    for db in ["northwind_erp", "mysql", "information_schema", "performance_schema", "sys"]:
        add(f"createdb.{db}", f"SHOW CREATE DATABASE {db}",
            users=EVERY if db == "northwind_erp" else ["root"])
    add("status", "SHOW GLOBAL STATUS")
    add("sessionstatus", "SHOW SESSION STATUS")
    add("engines", "SHOW ENGINES", shared=True)
    add("plugins", "SHOW PLUGINS", shared=True)
    add("privileges", "SHOW PRIVILEGES", shared=True)
    add("charsets", "SHOW CHARACTER SET", shared=True)
    add("collations", "SHOW COLLATION", shared=True)
    for db in ["northwind_erp", "mysql", "information_schema", "performance_schema", "sys"]:
        who = EVERY if db in ("northwind_erp", "information_schema") else ["root"]
        add(f"triggers.{db}", f"SHOW TRIGGERS FROM {db}", users=who)
        add(f"events.{db}", f"SHOW EVENTS FROM {db}", users=who)
    add("procedures", "SHOW PROCEDURE STATUS", shared=True)
    add("functions", "SHOW FUNCTION STATUS", shared=True)
    add("replica", "SHOW REPLICA STATUS", users=["root"])
    add("binarylogs", "SHOW BINARY LOGS", users=["root"])
    add("replicas", "SHOW REPLICAS", users=["root"])
    add("profiles", "SHOW PROFILES", shared=True)
    add("profile", "SHOW PROFILE", shared=True)
    add("binlog", "SHOW BINARY LOG STATUS", users=["root"])
    add("processlist", "show processlist")
    add("fullprocesslist", "show full processlist")
    return plan


def shows_plan(like_status):
    db = r"(?:`?(?P<db>\w+)`?\s*\.\s*)?`?(?P<table>\w+)`?(?:\s+(?:from|in)\s+`?(?P<db2>\w+)`?)?"
    like = r"(?:\s+like\s+'(?P<like>(?:[^'\\]|\\.|'')*)')?"
    of_db = r"(?:\s+(?:from|in)\s+`?(?P<db>\w+)`?)?"
    out = []
    access = {"code": 1044, "state": "42000",
              "message": "Access denied for user 'erp_app'@'%' to database '{db}'"}
    unknown_db = {"code": 1049, "state": "42000", "message": "Unknown database '{db}'"}
    unknown_table = {"code": 1146, "state": "42S02",
                     "message": "Table '{db}.{table}' doesn't exist"}
    every = ["northwind_erp", "mysql", "information_schema", "performance_schema", "sys"]

    def add(sid, pattern, table, **extra):
        out.append(dict({"id": sid, "pattern": pattern, "table": table}, **extra))

    for sid, full, table in [("full-tables", r"full\s+", "fulltables.{db}"),
                             ("tables", "", "tables.{db}")]:
        add(sid, rf"show\s+{full}tables{of_db}{like}", table, like_suffix=True,
            like_column="Tables_in_{db}", databases=every,
            ignore_case_databases=["information_schema"],
            missing_database=unknown_db, missing_table=access)
    columns = r"(?:show\s+(?:columns|fields)\s+(?:from|in)|describe|desc|explain)\s+"
    denied = {"code": 1142, "state": "42000",
              "message": "SELECT command denied to user 'erp_app'@'{conn.peer_ip}' for table '{table}'"}
    listing = (r"(?:show\s+(?:full\s+)?(?:columns|fields)\s+(?:from|in)"
               r"|show\s+(?:index|indexes|keys)\s+(?:from|in)|describe|desc|explain)\s+")
    for sid, target in [("columns-denied", r"`?(?P<db>mysql|sys)`?\s*\.\s*`?(?P<table>\w+)`?"),
                        ("columns-denied-from",
                         r"`?(?P<table>\w+)`?\s+(?:from|in)\s+`?(?P<db>mysql|sys)`?")]:
        add(sid, listing + target + like, "denied.{table}", when={"user": ["erp_app"]},
            missing_table=denied)
    add("create-table-denied",
        r"show\s+create\s+table\s+`?(?P<db>mysql|sys)`?\s*\.\s*`?(?P<table>\w+)`?",
        "denied.{table}", when={"user": ["erp_app"]}, missing_table=dict(
            denied, message=denied["message"].replace("SELECT command", "SHOW command")))
    # `information_schema` words an unknown table its own way.
    add("columns-information-schema",
        columns + r"`?(?P<db>information_schema)`?\s*\.\s*`?(?P<table>\w+)`?" + like,
        "columns.{db}.{table}", like_column="Field", like_ignore_case=True,
        listed_in="tables.{db}", ignore_case_databases=["information_schema"],
        missing_table={"code": 1109, "state": "42S02",
                       "message": "Unknown table '{table}' in information_schema"})
    # A table that exists and whose view is not recorded is left unanswered.
    there = {"missing_table": unknown_table, "listed_in": "tables.{db}",
             "ignore_case_databases": ["information_schema"]}
    add("columns", columns + db + like, "columns.{db}.{table}", like_column="Field",
        like_ignore_case=True, **there)
    add("full-columns", r"show\s+full\s+(?:columns|fields)\s+(?:from|in)\s+" + db + like,
        "fullcolumns.{db}.{table}", like_column="Field", like_ignore_case=True, **there)
    add("create-table", r"show\s+create\s+table\s+" + db, "createtable.{db}.{table}", **there)
    add("index", r"show\s+(?:index|indexes|keys)\s+(?:from|in)\s+" + db,
        "index.{db}.{table}", **there)
    add("table-status", rf"show\s+table\s+status{of_db}{like}", "tablestatus.{db}",
        like_column="Name", databases=every, ignore_case_databases=["information_schema"],
        missing_database=unknown_db)
    # The host the server names here is the client's address, not the account's pattern.
    refused = dict(access, message=access["message"].replace("'%'", "'{conn.peer_ip}'"))
    create = r"show\s+create\s+(?:database|schema)\s+"
    # erp_app is refused a database it has no privilege on, whether it exists or not.
    for sid, lead, table in [("create-database-if-not-exists-denied", r"if\s+not\s+exists\s+",
                              "createdbine.{db}"),
                             ("create-database-denied", "", "createdb.{db}")]:
        add(sid, create + lead + r"`?(?P<db>\w+)`?", table, when={"user": ["erp_app"]},
            missing_table=refused)
    add("create-database-if-not-exists", create + r"if\s+not\s+exists\s+`?(?P<db>\w+)`?",
        "createdbine.{db}", databases=every, missing_database=unknown_db, missing_table=refused)
    add("create-database", create + r"`?(?P<db>\w+)`?",
        "createdb.{db}", databases=every, missing_database=unknown_db, missing_table=refused)
    add("status", rf"show\s+global\s+status{like}", "status",
        like_column="Variable_name", like_ignore_case=True)
    add("session-status", rf"show\s+(?:(?:session|local)\s+)?status{like}", "sessionstatus",
        like_column="Variable_name", like_ignore_case=True)
    add("engines", r"show\s+(?:storage\s+)?engines", "engines")
    add("plugins", r"show\s+plugins", "plugins")
    add("privileges", r"show\s+privileges", "privileges")
    add("charsets", rf"show\s+(?:character\s+set|charset){like}", "charsets",
        like_column="Charset", like_ignore_case=True)
    add("collations", rf"show\s+collation{like}", "collations", like_column="Collation",
        like_ignore_case=True)
    add("open-tables", r"show\s+open\s+tables", "opentables")
    add("open-tables-from", r"show\s+open\s+tables\s+(?:from|in)\s+`?(?P<like>\w+)`?",
        "opentables", like_column="Database")
    add("triggers", rf"show\s+(?:full\s+)?triggers{of_db}{like}", "triggers.{db}",
        like_column="Table", databases=every, ignore_case_databases=["information_schema"],
        missing_database=unknown_db, missing_table=access)
    # `SHOW EVENTS` does not check that the database exists: root is told it holds no event,
    # erp_app that it may not look.
    events = rf"show\s+events{of_db}{like}"
    add("events-denied", events, "events.{db}", when={"user": ["erp_app"]}, like_column="Name",
        ignore_case_databases=["information_schema"], missing_table=access)
    add("events", events, "events.{db}", like_column="Name",
        ignore_case_databases=["information_schema"])
    add("events-other", events, "events.northwind_erp", when={"user": ["root"]},
        like_column="Name")
    where = r"(?:\s+where\s+db\s*=\s*'(?P<like>\w+)')?"
    for routine, table in [("procedure", "procedures"), ("function", "functions")]:
        add(f"{routine}-status", rf"show\s+{routine}\s+status{where}", table, like_column="Db")
        add(f"{routine}-status-like", rf"show\s+{routine}\s+status{like}", table,
            like_column="Name")
    add("replica-status", r"show\s+replica\s+status", "replica")
    add("binary-logs", r"show\s+binary\s+logs", "binarylogs")
    add("replicas", r"show\s+replicas", "replicas")
    add("profiles", r"show\s+profiles", "profiles")
    add("profile", r"show\s+profile", "profile")
    add("binary-log-status", r"show\s+binary\s+log\s+status", "binlog")
    add("processlist", r"show\s+processlist", "processlist")
    add("full-processlist", r"show\s+full\s+processlist", "fullprocesslist")
    for spec in out:
        if spec["id"] in like_status:
            spec["like_status_add"] = like_status[spec["id"]]
    return out


FUNCTIONS = [
    "version()", "user()", "database()", "current_user()", "current_user", "connection_id()",
    "session_user()", "system_user()", "schema()", "now()", "current_timestamp()",
    "current_timestamp", "sysdate()", "curdate()", "current_date", "curtime()",
    "current_time", "utc_timestamp()", "utc_date()", "unix_timestamp()", "last_insert_id()",
    "row_count()", "found_rows()", "sleep(0)", "current_role()", "pi()",
]


def function_value(expr, value):
    templates = {
        "last_insert_id()": "{session.last_insert_id}",
        "row_count()": "{session.row_count}",
        "found_rows()": "{session.found_rows}",
        "version()": "{fact.version}",
        "database()": "{session.database}", "schema()": "{session.database}",
        "user()": "{session.user}@{conn.peer_ip}",
        "session_user()": "{session.user}@{conn.peer_ip}",
        "system_user()": "{session.user}@{conn.peer_ip}",
        "current_user()": "{session.user}@%", "current_user": "{session.user}@%",
        "connection_id()": "{conn.id}",
        "now()": NOW, "current_timestamp()": NOW, "current_timestamp": NOW, "sysdate()": NOW,
        "utc_timestamp()": NOW, "curdate()": DATE, "current_date": DATE, "utc_date()": DATE,
        "curtime()": TIME, "current_time": TIME, "unix_timestamp()": "{now_unix}",
    }
    if expr in templates:
        return {"template": templates[expr]}
    return cell(value)


def expressions_block(ref):
    literals = ["1", "1.5", "'abc'", "NULL", "TRUE", "0x4142"]
    a = ref.run(ROOT, "northwind_erp", [f"select {x}" for x in literals])
    keys = ["integer", "decimal", "string", "null", "boolean", "hex"]
    out = {k: col_spec(x["columns"][0], name="") for k, x in zip(keys, a)}
    agg = ref.run(ROOT, "northwind_erp", [
        "select count(*) from customers",
        "select group_concat(name) from customers",
        "select concat(name, email) from customers"])
    for k, x in zip(["count", "group_concat", "concat"], agg):
        out[k] = col_spec(x["columns"][0], name="")
        for drop in ("schema", "table", "org_table", "org_name"):
            out[k].pop(drop, None)
    binary = ref.run(ROOT, "northwind_erp", ["select group_concat(user) from mysql.user"])[0]
    out["group_concat_binary"] = col_spec(binary["columns"][0], name="")
    out["arithmetic"] = col_spec(
        ref.run(ROOT, "northwind_erp", ["select 1+1"])[0]["columns"][0], name="")
    functions = []
    # database() without a database is NULL.
    for db, exprs in [(None, ["database()", "schema()"]), ("northwind_erp", FUNCTIONS)]:
        got = ref.run(ROOT, db, [f"select {e}" for e in exprs])
        for e, x in zip(exprs, got):
            spec = {"expr": e.lower(), "column": col_spec(x["columns"][0], name="")}
            if db is None:
                spec["when"] = {"database": [""]}
            else:
                value = function_value(e, x["rows"][0][0])
                if value is not None:
                    spec["value"] = value
            if x["warnings"]:
                spec["warnings"] = x["warnings"]
            if e == "found_rows()":
                spec["note"] = "found_rows_deprecated"
            if e == "sleep(0)":
                spec.update({"expr": "sleep(?)", "delay": True, "value": "0"})
            functions.append(spec)
    lines = ["expressions:"]
    lines += [f"  {k}: {flow(v)}" for k, v in out.items()]
    # Not captured: the longest `SLEEP` a connection is held for. The reference sleeps as long
    # as asked.
    lines.append("  max_delay_ms: 30000")
    lines.append("  unknown_column: " + flow({
        "code": 1054, "state": "42S22",
        "message": "Unknown column '{column}' in '{clause}'"}))
    lines.append("  functions:")
    lines += [f"    - {flow(f)}" for f in functions]
    return lines


# Write and administration statements: (id, pattern, account, statement sent to the
# reference, {text in its answer: template}, extra exchange fields, effects).
def admin_plan():
    plan = []

    def add(xid, pattern, user, statement, subst=None, effects=None, escalate=False,
            db="northwind_erp", when=None, setup=None, ok=None, status_add=0):
        plan.append({"id": xid, "pattern": pattern, "user": user, "statement": statement,
                     "subst": subst or {}, "effects": effects or [], "escalate": escalate,
                     "db": db, "when": when, "setup": setup or [], "ok": ok or {},
                     "status_add": status_add})

    name = r"`?(\w+)`?"
    R, E = "root", "erp_app"
    # Statements 8.4 no longer has: the syntax error quotes from the second word on. First,
    # so that no broader pattern (`^flush …`) takes them.
    add("removed-statements",
        r"^(?:show (?:master status|master logs|slave hosts|slave status)$|flush hosts$"
        r"|reset master$|start slave$|stop slave$|change master |purge master logs )", R,
        "show master status",
        {"master status": "{tail.2}"}, when={})
    # Replication, binary logs and flushes of erp_app, and what root gets back.
    for xid, pattern, statement in [
            ("show-binary-logs-denied", r"^show binary logs$", "show binary logs"),
            ("show-replicas-denied", r"^show replicas$", "show replicas"),
            ("flush-logs-denied", r"^flush (?:binary )?logs$", "flush logs"),
            ("flush-tables-denied", r"^flush tables$", "flush tables"),
            ("flush-status-denied", r"^flush status$", "flush status"),
            ("reset-replica-denied", r"^reset replica(?: all)?$", "reset replica"),
            ("stop-replica-denied", r"^stop replica$", "stop replica"),
            ("start-replica-denied", r"^start replica$", "start replica"),
            ("purge-logs-denied", r"^purge binary logs ",
             "purge binary logs before now()"),
            ("innodb-status-denied", r"^show engine innodb (?:status|mutex)$",
             "show engine innodb status")]:
        add(xid, pattern, E, statement)
    add("reset-replica", r"^reset replica(?: all)?$", R, "reset replica", escalate=True)
    add("stop-replica", r"^stop replica$", R, "stop replica", escalate=True)
    add("start-replica", r"^start replica$", R, "start replica", escalate=True)
    add("reset-persist", r"^reset persist$", R, "reset persist", when={}, escalate=True)
    # Sent by the `mysql` client on connecting, to learn whether `$$` quotes a routine body.
    add("dollar-quote-probe", None, R, "select $$", when={})
    add("system-tables-refused",
        r"^select [^()]*? from `?(?:performance_schema|sys)`?\.`?"
        r"(threads|accounts|hosts|users|version)`?\b", E,
        "select * from performance_schema.threads limit 3", {"threads": "{match.1}"},
        when={"user": ["erp_app"]})
    # sqlmap's `--search -C` and the same look for password columns by hand.
    for user, suffix in [(R, ""), (E, "-erp")]:
        add("search-columns-password" + suffix,
            r"^select table_schema, ?table_name from information_schema\.columns "
            r"where column_name like '%password%'$", user,
            "SELECT table_schema,table_name FROM INFORMATION_SCHEMA.COLUMNS "
            "WHERE column_name LIKE '%password%'")
        add("search-columns-pass" + suffix,
            r"^select table_schema, ?table_name, ?column_name from information_schema\.columns "
            r"where column_name like '%pass%'$", user,
            "select table_schema,table_name,column_name from information_schema.columns "
            "where column_name like '%pass%'")
    # What `mariadb-dump` asks beyond `mysqldump`.
    for user, suffix in [(R, ""), (E, "-erp")]:
        add("triggers-of-table" + suffix,
            r"^select trigger_name from information_schema\.triggers where event_object_schema "
            r"= database\(\) and event_object_table = '(?:\w+)'$", user,
            "SELECT TRIGGER_NAME FROM INFORMATION_SCHEMA.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = "
            "DATABASE() AND EVENT_OBJECT_TABLE = 'customers'",
            when={"database": ["northwind_erp", "mysql"]})
    add("source-password-column",
        r"^select user_password from mysql\.slave_master_info order by user_password$", R,
        "SELECT User_password FROM mysql.slave_master_info ORDER BY User_password", when={})
    # What a JDBC tool asks to show the database: Connector/J's own statements.
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "connector-j-statements.sql")
    with open(path, encoding="utf-8") as f:
        tables, columns, keys, catalogs = [
            l for l in f.read().splitlines() if not l.startswith("--")]
    for user, suffix in [(R, ""), (E, "-erp")]:
        add("jdbc-tables" + suffix, None, user, tables)
        add("jdbc-catalogs" + suffix, None, user, catalogs)
        for table in ["customers", "orders"]:
            add(f"jdbc-columns-{table}{suffix}", None, user,
                columns.replace("'orders'", f"'{table}'"))
            add(f"jdbc-keys-{table}{suffix}", None, user, keys.replace("'orders'", f"'{table}'"))
    # sqlmap's `--file-read` asks the table it made and could not load: it is empty.
    add("select-created-sqlmapfile", r"^select length\(data\) from sqlmapfile(?:hex)?$", R,
        "SELECT LENGTH(data) FROM sqlmapfile", when={"table_created": True},
        setup=["drop table if exists sqlmapfile", "create table sqlmapfile(data longtext)"])
    add("show-create-trigger", r"^show create trigger ", R, "show create trigger nothing",
        when={})
    add("show-create-event", r"^show create event ", R, "show create event nothing",
        {"nothing": "{word.4}"}, when={})
    # `CHECKSUM TABLE`, as its own words name the two tables of the lab (the other table
    # maintenance is the `catalog` section's).
    for table in ["customers", "orders"]:
        for who in [R, E]:
            add(f"checksum-{table}-{who}", rf"^checksum table (?:northwind_erp\.)?{table}$",
                who, f"checksum table {table}", when={"database": ["northwind_erp"]})
    add("purge-logs", r"^purge binary logs (?:before |to 'binlog\.00000[12]'$)", R,
        "purge binary logs before now()")
    add("purge-logs-unknown", r"^purge binary logs to '", R, "purge binary logs to 'rsh-nosuch'")

    for user in [R, E]:
        add(f"lock-tables-{user}", r"^lock tables? ", user, "lock tables customers read")
        add(f"unlock-tables-{user}", r"^unlock tables?$", user, "unlock tables")
        add(f"savepoint-{user}", r"^savepoint \S+$", user, "savepoint sp")
    add("savepoint-end", r"^(?:rollback (?:work )?to (?:savepoint )?|release savepoint )\S+$",
        R, "release savepoint sp", when={"in_transaction": True},
        setup=["start transaction", "savepoint sp"])
    add("savepoint-none", r"^(?:rollback (?:work )?to (?:savepoint )?|release savepoint )`?(\S+?)`?$",
        R, "release savepoint sp", {"sp": "{match.1}"}, when={"in_transaction": False})

    add("flush-root", r"^flush (?:local |no_write_to_binlog )?(?:tables|logs|status|hosts|binary logs)",
        R, "flush tables with read lock", when={"user": [R]})
    add("flush-denied", r"^flush ", E, "flush privileges")
    add("kill", r"^kill (?:query |connection )?(\d+)$", R, "kill 999999",
        {"999999": "{match.1}"})
    add("kill-erp", r"^kill (?:query |connection )?(\d+)$", E, "kill 999999",
        {"999999": "{match.1}"})
    add("drop-routine-if-exists", r"^drop (?:function|procedure) if exists ", R,
        "drop function if exists sys_exec")
    add("drop-routine-if-exists-erp", r"^drop (?:function|procedure) if exists ", E,
        "drop function if exists sys_exec")
    add("call-unknown", r"^call (?:`?(\w+)`?\.)?`?(sys_\w+)`?", R, "call mysql.sys_exec('id')",
        {"mysql.sys_exec": "{match.1}.{match.2}"})
    add("call-denied", r"^call (?:`?(\w+)`?\.)?`?(sys_\w+)`?", E, "call mysql.sys_exec('id')",
        {"mysql.sys_exec": "{match.1}.{match.2}"})
    add("udf-call", r"^select (sys_exec|sys_eval|sys_get|sys_bineval)\(", R,
        "select sys_exec('id')",
        {"northwind_erp": "{session.database}", "sys_exec": "{match.1}"})
    add("udf-call-erp", r"^select (sys_exec|sys_eval|sys_get|sys_bineval)\(", E,
        "select sys_exec('id')",
        {"northwind_erp": "{session.database}", "sys_exec": "{match.1}"})
    add("binary-log-status-denied", r"^show binary log status$", E,
        "show binary log status")
    add("replica-status-denied", r"^show replica status$", E, "show replica status")
    add("create-function-soname-erp", r"^create (?:aggregate )?function .* soname ", E,
        "create function sys_exec returns integer soname 'lib_mysqludf_sys.so'")
    add("install-plugin-erp", r"^install plugin ", E, "install plugin sys_udf soname 'udf.so'")
    add("tables-denied", r"^show (?:full )?tables (?:from|in) `?(mysql|performance_schema|sys)`?",
        E, "show tables from mysql", {"mysql": "{match.1}"})
    add("load-file-wrapped", r"^select (?:hex|length)\(load_file\('(?:[^'\\]|\\.)*'\)\)$", R,
        None)
    add("histograms", r"^select column_name, json_extract\(histogram, ", R,
        "SELECT COLUMN_NAME, JSON_EXTRACT(HISTOGRAM, '$.\"number-of-buckets-specified\"') "
        "FROM information_schema.COLUMN_STATISTICS WHERE SCHEMA_NAME = 'northwind_erp' "
        "AND TABLE_NAME = 'customers'", when={})
    # mysqldump's tablespace queries: they need PROCESS, and the first is refused under
    # ONLY_FULL_GROUP_BY (mysqldump clears the mode before it asks).
    logfiles = r"^select logfile_group_name, file_name, total_extents, "
    logfiles_sql = (
        "SELECT LOGFILE_GROUP_NAME, FILE_NAME, TOTAL_EXTENTS, INITIAL_SIZE, ENGINE, EXTRA "
        "FROM INFORMATION_SCHEMA.FILES WHERE ENGINE = 'ndbcluster' AND FILE_TYPE = 'UNDO LOG' "
        "AND FILE_NAME IS NOT NULL AND LOGFILE_GROUP_NAME IS NOT NULL GROUP BY "
        "LOGFILE_GROUP_NAME, FILE_NAME, ENGINE, TOTAL_EXTENTS, INITIAL_SIZE ORDER BY "
        "LOGFILE_GROUP_NAME")
    add("undo-logfiles-erp", logfiles, E, logfiles_sql)
    add("tablespaces-erp", r"^select distinct tablespace_name, file_name, logfile_group_name, ",
        E, "SELECT DISTINCT TABLESPACE_NAME, FILE_NAME, LOGFILE_GROUP_NAME, EXTENT_SIZE, "
        "INITIAL_SIZE, ENGINE FROM INFORMATION_SCHEMA.FILES WHERE FILE_TYPE = 'DATAFILE' "
        "ORDER BY TABLESPACE_NAME, LOGFILE_GROUP_NAME")
    add("undo-logfiles-no-group-mode", logfiles, R, logfiles_sql,
        when={"variables": {"sql_mode": ""}}, setup=["set sql_mode=''"])
    add("undo-logfiles", r"^select logfile_group_name, file_name, total_extents, ", R,
        "SELECT LOGFILE_GROUP_NAME, FILE_NAME, TOTAL_EXTENTS, INITIAL_SIZE, ENGINE, EXTRA "
        "FROM INFORMATION_SCHEMA.FILES WHERE ENGINE = 'ndbcluster' AND FILE_TYPE = 'UNDO LOG' "
        "AND FILE_NAME IS NOT NULL AND LOGFILE_GROUP_NAME IS NOT NULL GROUP BY "
        "LOGFILE_GROUP_NAME, FILE_NAME, ENGINE, TOTAL_EXTENTS, INITIAL_SIZE ORDER BY "
        "LOGFILE_GROUP_NAME", when={})
    tablespaces = r"^select distinct tablespace_name, file_name, logfile_group_name, "
    tablespaces_sql = (
        "SELECT DISTINCT TABLESPACE_NAME, FILE_NAME, LOGFILE_GROUP_NAME, EXTENT_SIZE, "
        "INITIAL_SIZE, ENGINE FROM INFORMATION_SCHEMA.FILES WHERE FILE_TYPE = 'DATAFILE' "
        "ORDER BY TABLESPACE_NAME, LOGFILE_GROUP_NAME")
    # The server flags `no_index_used` (captured on every run but one; set here).
    add("tablespaces-no-group-mode", tablespaces, R, tablespaces_sql,
        when={"variables": {"sql_mode": ""}}, setup=["set sql_mode=''"], status_add=32)
    add("tablespaces", tablespaces, R, tablespaces_sql, when={}, status_add=32)

    # sqlmap's direct-connection probes, answered for the statement as sqlmap writes it.
    probes = [
        "SELECT (CASE WHEN (QUARTER(NULL XOR NULL) IS NULL) THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (SESSION_USER() LIKE USER()) THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (ISNULL(VECTOR_DIM(NULL))) THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (ISNULL(JSON_STORAGE_FREE(NULL))) THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (VERSION() LIKE '%MariaDB%') THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (VERSION() LIKE '%TiDB%') THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (@@VERSION_COMMENT LIKE '%drizzle%') THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (@@VERSION_COMMENT LIKE '%Percona%') THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN (AURORA_VERSION() LIKE '%') THEN 1 ELSE 0 END)",
        "SELECT (CASE WHEN ('W'=UPPER(MID(@@version_compile_os,1,1))) THEN 1 ELSE 0 END)",
    ]
    for i, p in enumerate(probes):
        for user in [R, E]:
            add(f"sqlmap-probe-{i}-{user}", None, user, p, when={"user": [user]})
    for i, p in enumerate([
            "SELECT (CASE WHEN ((SELECT super_priv FROM mysql.user WHERE user='root' LIMIT 0,1)='Y') THEN 1 ELSE 0 END)",
            "SELECT (CASE WHEN ((SELECT name FROM mysql.func WHERE name='sys_exec' LIMIT 0,1)='sys_exec') THEN 1 ELSE 0 END)",
            "SELECT (CASE WHEN ((SELECT name FROM mysql.func WHERE name='sys_eval' LIMIT 0,1)='sys_eval') THEN 1 ELSE 0 END)",
            "select * from information_schema.user_privileges where privilege_type='nothing-recorded'"]):
        add(f"sqlmap-mysql-probe-{i}", None, R, p)

    for i, who in enumerate(["current_user()", "'root'@'%'", "'erp_app'@'%'"]):
        add(f"show-create-user-{i}", None, R, f"show create user {who}")
    add("show-create-user-own-erp", None, E, "show create user current_user()")
    # A global value set by an account without the privilege, however the scope is written.
    add("set-global", r"^set (?:(?:global|persist|persist_only) |@@(?:global|persist|persist_only)\.)",
        E, "set global max_connections = 10")
    return plan


def admin_block(ref):
    plan = admin_plan()
    # One connection per database choice and user, in the plan's order.
    lines = []
    for x in plan:
        account = USERS[x["user"]]
        a = ref.run(account, x["db"], x["setup"] + [x["statement"]])[-1]
        if x["when"] is None:
            when = {"user": [x["user"]]}
        elif x["when"]:
            when = dict({"user": [x["user"]]}, **x["when"])
        else:
            when = {}
        match = {"pattern": x["pattern"]} if x["pattern"] else {"normalized": x["statement"]}
        result = {}
        if "error" in a:
            e = dict(a["error"])
            text = e["message"].replace("{", "{{").replace("}", "}}")
            text = re.sub(r"@'\d+\.\d+\.\d+\.\d+'", "@'{conn.peer_ip}'", text)
            for old, new in x["subst"].items():
                text = text.replace(old, new)
            e["message"] = text
            result["error"] = e
        elif "ok" in a:
            ok = {}
            if a["ok"]["affected_rows"]:
                ok["affected_rows"] = a["ok"]["affected_rows"]
            if a["ok"]["info"]:
                ok["info"] = a["ok"]["info"].replace("{", "{{").replace("}", "}}")
            ok.update(x["ok"])
            result["ok"] = ok
            if a["db_dropped"]:
                result["status_add"] = a["db_dropped"]
        else:
            result["columns"] = [col_spec(c) for c in a["columns"]]
            if a["rows"]:
                result["rows"] = [[cell(v) for v in r] for r in a["rows"]]
            if a["status_add"]:
                result["status_add"] = a["status_add"]
        if x["status_add"]:
            result["status_add"] = x["status_add"]
        if a.get("warnings"):
            result["warnings"] = a["warnings"]
        if x["effects"]:
            result["effects"] = x["effects"]
        entry = {"id": x["id"], "match": match}
        if when:
            entry["when"] = when
        entry["results"] = [result]
        if x["escalate"]:
            entry["escalate"] = True
        lines.append("  - " + flow(entry))
    return lines


def tables_block(ref):
    # Statistics as a server that has had its tables analysed reports them; not written to
    # the binary log, whose position the listings below report.
    ref.run(ROOT, "northwind_erp", ["analyze no_write_to_binlog table customers, orders"])
    plan = tables_plan()
    # One connection per user: the reference's answers for that user.
    answers = {}
    for user in ["root", "erp_app"]:
        stmts = [s for (_, u, s) in plan if u == user]
        got = ref.run(USERS[user], "northwind_erp", stmts)
        answers[user] = dict(zip(stmts, got))
    lines = ["tables:"]
    for spec, user, stmt in plan:
        a = answers[user][stmt]
        if "columns" not in a:
            raise SystemExit(f"{stmt!r} as {user}: {a}")
        if spec["id"] == "i_s.columns":
            # A server that has been up a while reads the columns of a table through the
            # index on their names, which ignores case; one just started gives them by
            # position. The persona has been up since `boot_unix`: by name.
            names = [c["name"] for c in a["columns"]]
            keys = [names.index(k) for k in ("TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME")]
            a = dict(a, rows=sorted(a["rows"], key=lambda r: (
                r[keys[0]], r[keys[1]], r[keys[2]].lower())))
        if spec.get("rows_from") in ("session_variables", "global_variables"):
            a = dict(a, rows=[])
        variants = [(spec, rows_of(a))]
        if spec["id"] in ("processlist", "fullprocesslist", "i_s.processlist", "p_s.processlist"):
            when = dict(spec.get("when", {}))
            variants = [
                (dict(spec, when=dict(when, database=[""])), rows_of(a, database=False)),
                (spec, rows_of(a)),
            ]
        for s, rows in variants:
            lines += table_yaml(s, dict(a, rows=rows))
    ids = list(LIKE_PROBES)
    got = ref.run(ROOT, "northwind_erp", [LIKE_PROBES[i] for i in ids])
    like_status = {i: a["status_add"] for i, a in zip(ids, got)}
    lines.append("shows:")
    lines += [f"  - {flow(s)}" for s in shows_plan(like_status)]
    return lines


# ---------------------------------------------------------------- the catalog section --------

SYSTEM_DATABASES = ["mysql", "information_schema", "performance_schema", "sys"]
# Declared types a session's `CREATE TABLE` may use: (key, definition).
COLUMN_TYPES = [
    ("tinyint", "tinyint"), ("tinyint unsigned", "tinyint unsigned"),
    ("tinyint(1)", "tinyint(1)"), ("smallint", "smallint"),
    ("smallint unsigned", "smallint unsigned"), ("mediumint", "mediumint"),
    ("mediumint unsigned", "mediumint unsigned"), ("int", "int"),
    ("int unsigned", "int unsigned"), ("bigint", "bigint"),
    ("bigint unsigned", "bigint unsigned"), ("varchar", "varchar(10)"), ("char", "char(10)"),
    ("binary", "binary(4)"), ("varbinary", "varbinary(16)"), ("tinytext", "tinytext"),
    ("text", "text"), ("mediumtext", "mediumtext"), ("longtext", "longtext"), ("blob", "blob"),
    ("mediumblob", "mediumblob"), ("longblob", "longblob"), ("datetime", "datetime"),
    ("timestamp", "timestamp"), ("date", "date"), ("time", "time"), ("year", "year"),
    ("decimal", "decimal(10,2)"), ("float", "float"), ("double", "double"), ("json", "json"),
    ("enum", "enum('a','b')"), ("bit", "bit(8)"),
]
# Columns of information_schema.TABLES that do not vary between tables a session creates.
KNOWN_TABLE_COLUMNS = ["TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "TABLE_TYPE", "ENGINE",
                       "VERSION", "ROW_FORMAT", "TABLE_COLLATION", "CREATE_OPTIONS",
                       "TABLE_COMMENT"]
TMP = "rsh_tmp_cap"


def braces(text):
    return text.replace("{", "{{").replace("}", "}}")


def template_of(message, substitutions):
    """The captured text with the statement's own values replaced by `{name}`; each value must
    be there."""
    text = braces(message)
    marks = []
    for i, (value, name) in enumerate(substitutions):
        value = braces(value)
        if value not in text:
            raise SystemExit(f"{value!r} is not in {message!r}")
        mark = f"\x00{i}\x00"
        text = text.replace(value, mark)
        marks.append((mark, name))
    for mark, name in marks:
        text = text.replace(mark, name)
    return text


def rows_text(a):
    return [[None if v is None else v.decode() for v in r] for r in a["rows"]]


def error_of(a, key, code, substitutions):
    e = a.get("error")
    if not e or e["code"] != code:
        raise SystemExit(f"{key}: expected error {code}, got {a}")
    return {"code": code, "state": e["state"],
            "message": template_of(e["message"], substitutions)}


def note_from(a, key, code, substitutions):
    """A note or warning of `SHOW WARNINGS`; its SQL state is never sent."""
    rows = [r for r in rows_text(a) if r[1] == str(code)]
    if not rows:
        raise SystemExit(f"{key}: no condition {code} in {rows_text(a)}")
    return {"code": code, "state": "HY000", "message": template_of(rows[0][2], substitutions)}


def capture_definition_errors(ref, e, n, root, warning):
    """What `CREATE` and `ALTER` refuse, and warn of."""
    def refused(key, code, statement, *subst):
        e(key, root(statement), code, *subst)

    refused("unknown_charset", 1115, "create table d01 (a int) charset=rshfoo",
            ("rshfoo", "{name}"))
    refused("unknown_collation", 1273, "create table d02 (a int) collate=rshfoo",
            ("rshfoo", "{name}"))
    refused("collation_mismatch", 1253,
            "create table d03 (a int) charset=latin1 collate=utf8mb4_bin",
            ("utf8mb4_bin", "{collation}"), ("'latin1'", "'{charset}'"))
    n("utf8_alias", warning("create table d04 (a int) charset=utf8"), 3719)
    n("utf8mb3_deprecated", warning("create table d05 (a int) charset=utf8mb3"), 1287)
    n("utf8mb3_collation", warning("create table d06 (a int) collate=utf8mb3_general_ci"), 3778,
      ("utf8mb3_general_ci", "{collation}"))
    refused("bad_database_name", 1102, "create database `rsh_d `", ("rsh_d ", "{name}"))
    refused("bad_table_name", 1103, "create table `d07 ` (a int)", ("d07 ", "{name}"))
    refused("bad_column_name", 1166, "create table d08 (`a ` int)", ("'a '", "'{name}'"))
    refused("name_too_long", 1059, f"create table {'x' * 65} (a int)", ("x" * 65, "{name}"))
    refused("column_specifier", 1063, "create table d09 (s varchar(10) auto_increment key)",
            ("'s'", "'{column}'"))
    refused("width_out_of_range", 1439, "create table d10 (a bit(65))", ("'a'", "'{column}'"),
            ("max = 64", "max = {max}"))
    refused("column_too_long", 1074, "create table d11 (a char(256))", ("'a'", "'{column}'"),
            ("max = 255", "max = {max}"))
    refused("precision_too_big", 1426, "create table d12 (a decimal(80,2))", ("80", "{value}"),
            ("'a'", "'{column}'"), ("65", "{max}"))
    refused("scale_too_big", 1425, "create table d13 (a decimal(40,31))", ("31", "{value}"),
            ("'a'", "'{column}'"), ("30", "{max}"))
    refused("scale_above_precision", 1427, "create table d14 (a decimal(2,3))",
            ("'a'", "'{column}'"))
    n("unsigned_deprecated", warning("create table d15 (a decimal(10,2) unsigned)"), 1681)
    refused("blob_default", 1101, "create table d16 (a text default 'x')",
            ("'a'", "'{column}'"))
    refused("invalid_default", 1067, "create table d17 (a int default 'x')",
            ("'a'", "'{column}'"))
    refused("duplicate_value", 1291, "create table d18 (a enum('x','x'))", ("'a'", "'{column}'"),
            ("'x'", "'{value}'"), ("ENUM", "{type}"))
    refused("multiple_primary", 1068,
            "create table d19 (a int primary key, b int primary key)")
    refused("duplicate_key_name", 1061,
            "create table d20 (a int, b int, unique key k (a), unique key k (b))",
            ("'k'", "'{name}'"))
    refused("key_column_missing", 1072, "create table d21 (a int, primary key (b))",
            ("'b'", "'{column}'"))
    refused("primary_null", 1171, "create table d22 (a int null primary key)")
    refused("key_too_long", 1071, "create table d23 (a varchar(1000) primary key)")
    refused("row_too_big", 1118, "create table d24 (a varchar(10000), b varchar(10000))")
    refused("blob_key", 1170, "create table d25 (a text primary key)", ("'a'", "'{column}'"))
    refused("json_key", 3152, "create table d26 (a json primary key)", ("'a'", "'{column}'"))
    refused("unknown_engine", 1286, "create table d27 (a int) engine=rshfoo",
            ("rshfoo", "{name}"))


def capture_errors(ref):
    out = {}
    db = TMP
    setup = [
        f"drop database if exists {db}", f"create database {db}", f"use {db}",
        "create table par_t (col_p int primary key, filler int)",
        "create table chi_t (id int primary key, col_c int, constraint fk_name_x "
        "foreign key (col_c) references par_t (col_p))",
        "insert into par_t values (1, 1)", "insert into chi_t values (1, 1)",
        "create table nul_t (a int not null, b int not null)",
        "create table str_t (s varchar(2), d datetime)",
    ]
    ref.run(ROOT, None, setup)

    def root(statement, db_=db):
        return ref.run(ROOT, db_, [statement])[0]

    def erp(statement, db_="northwind_erp"):
        return ref.run(ERP, db_, [statement])[0]

    def warning(statement, db_=db, account=ROOT, before=()):
        return ref.run(account, db_, list(before) + [statement, "show warnings"])[-1]

    def e(key, a, code, *subst):
        out[key] = error_of(a, key, code, list(subst))

    def n(key, a, code, *subst):
        out[key] = note_from(a, key, code, list(subst))

    ip_of = erp("select * from mysql.nosuch")["error"]["message"]
    ip = re.search(r"@'([0-9.]+)'", ip_of).group(1)

    e("unknown_database", root("show tables from nosuchdb"), 1049, ("nosuchdb", "{db}"))
    e("no_such_table", root("select * from nosuch_t"), 1146, ("nosuch_t", "{table}"),
      (db, "{db}"))
    e("unknown_table", root("drop table nosuch_t"), 1051, (f"{db}.nosuch_t", "{table}"))
    e("unknown_column", root("insert into par_t (nocol) values (1)"), 1054,
      ("nocol", "{column}"), ("field list", "{clause}"))
    e("column_count", root("insert into par_t values (7)"), 1136, ("row 1", "row {row}"))
    e("no_default", root("insert into nul_t (a) values (1)"), 1364, ("'b'", "'{column}'"))
    e("bad_null", root("insert into nul_t values (null, 1)"), 1048, ("'a'", "'{column}'"))
    e("duplicate_key", root("insert into par_t values (1, 2)"), 1062, ("'1'", "'{value}'"),
      ("par_t.PRIMARY", "{key}"))
    e("incorrect_value", root("insert into nul_t values ('x', 1)"), 1366,
      ("integer", "{type}"), ("'x'", "'{value}'"), ("'a'", "'{column}'"), ("row 1", "row {row}"))
    e("incorrect_datetime", root("insert into str_t (d) values ('notadate')"), 1292,
      ("datetime", "{type}"), ("'notadate'", "'{value}'"), ("'d'", "'{column}'"),
      ("row 1", "row {row}"))
    e("out_of_range", root("insert into nul_t values (99999999999, 1)"), 1264,
      ("'a'", "'{column}'"), ("row 1", "row {row}"))
    e("data_too_long", root("insert into str_t (s) values ('xyz')"), 1406,
      ("'s'", "'{column}'"), ("row 1", "row {row}"))
    n("truncated", warning("insert into str_t (s) values ('ab  ')"), 1265,
      ("'s'", "'{column}'"), ("row 1", "row {row}"))
    # From the error of a strict write: the same text as the warning of a read, with its state.
    e("truncated_double", root("update par_t set filler = 2 where col_p = '1x'"), 1292,
      ("'1x'", "'{value}'"))
    e("wrong_datetime", root("select * from str_t where d > 'zzz'"), 1525,
      ("'zzz'", "'{value}'"))
    fk = [(db, "{db}"), ("`chi_t`", "`{table}`"), ("fk_name_x", "{name}"),
          ("`col_c`", "`{column}`"), ("`par_t`", "`{referenced}`"),
          ("(`col_p`)", "(`{referenced_column}`)")]
    e("fk_child", root("insert into chi_t values (2, 999)"), 1452, *fk)
    e("fk_parent", root("delete from par_t"), 1451, *fk)
    e("fk_drop", root("drop table par_t"), 3730, ("'par_t'", "'{referenced}'"),
      ("fk_name_x", "{name}"), ("'chi_t'", "'{table}'"))
    e("fk_truncate", root("truncate table par_t"), 1701, (db, "{db}"), ("`chi_t`", "`{table}`"),
      ("fk_name_x", "{name}"))
    e("table_exists", root("create table par_t (a int)"), 1050, ("'par_t'", "'{table}'"))
    e("database_exists", root(f"create database {db}"), 1007, (f"'{db}'", "'{db}'"))
    e("database_missing", root("drop database nosuchdb"), 1008, ("nosuchdb", "{db}"))
    e("system_schema", root("drop database mysql"), 3552, ("'mysql'", "'{db}'"))
    e("database_denied", erp("create database nosuchdb"), 1044, ("erp_app", "{user}"),
      ("nosuchdb", "{db}"))
    e("table_denied", erp("select * from mysql.nosuch_t"), 1142, ("SELECT", "{command}"),
      ("erp_app", "{user}"), (ip, "{ip}"), ("nosuch_t", "{table}"))
    e("create_user_denied", erp("create user rsh_tmp_x@'%'"), 1227,
      ("CREATE USER", "{privilege}"))
    e("user_operation", root("drop user rsh_tmp_nouser"), 1396, ("DROP USER", "{operation}"),
      ("'rsh_tmp_nouser'@'%'", "{users}"))
    e("grant_creates_user", root("grant select on *.* to rsh_tmp_nouser"), 1410)
    e("password_no_user", root("set password for rsh_tmp_nouser = 'x'"), 1133)
    e("no_grant", root("show grants for rsh_tmp_nouser"), 1141, ("'rsh_tmp_nouser'", "'{user}'"),
      ("'%'", "'{host}'"))
    e("syntax", root("set password = password('x')"), 1064, ("password('x')", "{near}"),
      ("line 1", "line {line}"))
    e("proxy_denied", root("grant proxy on erp_app to root"), 1698, ("'root'", "'{user}'"),
      (ip, "{ip}"))
    e("plugin_not_loaded", root("create user rsh_tmp_p identified with mysql_native_password "
                                "by 'x-Tmp-9999'"), 1524, ("mysql_native_password", "{plugin}"))
    outfile = "/var/lib/mysql-files/rsh_tmp_cap_file"
    root(f"select 1 into outfile '{outfile}'")
    e("file_exists", root(f"select 1 into outfile '{outfile}'"), 1086, (outfile, "{path}"))
    e("secure_file_priv", root("select 1 into outfile '/tmp/rsh_tmp'"), 1290)
    e("file_denied", erp("select 1 into outfile '/tmp/rsh_tmp'"), 1227)
    e("too_many_rows", root("select schema_name into dumpfile "
                            "'/var/lib/mysql-files/rsh_tmp_cap_dump' "
                            "from information_schema.schemata"), 1172)
    n("user_missing_note", warning("drop user if exists rsh_tmp_nouser"), 3162,
      ("'rsh_tmp_nouser'@'%'", "{account}"))
    n("user_exists_note", warning("create user if not exists root identified by 'x-Tmp-9999'"),
      3163, ("'root'@'%'", "{account}"))
    n("values_deprecated", warning("insert into par_t values (1, 1) on duplicate key update "
                                   "filler = values(filler)"), 1287)
    missing = "/var/lib/mysql-files/rsh_tmp_nosuch"
    e("file_not_found", root(f"load data infile '{missing}' into table par_t"), 13,
      (missing, "{path}"))
    e("duplicate_column", root("alter table par_t add col_p int"), 1060, ("'col_p'", "'{column}'"))
    root("create table ft_t (f float)")
    e("data_truncated", root("insert into ft_t values ('x')"), 1265, ("'f'", "'{column}'"),
      ("row 1", "row {row}"))
    e("column_comment_too_long", root("create table cc_t (a int comment '%s')" % ("x" * 1025)), 1629,
      ("'a'", "'{column}'"), ("1024", "{max}"))
    e("table_comment_too_long", root("create table tc_t (a int) comment '%s'" % ("x" * 2049)), 1628,
      ("'tc_t'", "'{table}'"), ("2048", "{max}"))
    e("field_specified_twice", root("insert into par_t (col_p, col_p) values (1, 2)"), 1110,
      ("'col_p'", "'{column}'"))
    capture_definition_errors(ref, e, n, root, warning)
    e("savepoint_missing", root("rollback to savepoint rsh_nosp"), 1305, ("rsh_nosp", "{name}"))
    ref.run(ROOT, db, ["create user rsh_tmp_g identified by 'x-Tmp-9999'"])
    e("no_such_grant_table", root(f"revoke select on {db}.par_t from rsh_tmp_g"), 1147,
      ("'rsh_tmp_g'", "'{user}'"), ("'%'", "'{host}'"), ("'par_t'", "'{table}'"))
    e("revoke_no_user", root("revoke all privileges, grant option from rsh_tmp_nouser"), 1269)
    e("global_access_denied", erp("grant select on *.* to erp_app"), 1045, ("erp_app", "{user}"))
    n("calc_found_rows_deprecated", warning("select sql_calc_found_rows * from par_t"), 1287)
    n("found_rows_deprecated", warning("select found_rows()"), 1287)
    e("cant_drop", root("alter table par_t drop nocol"), 1091, ("'nocol'", "'{column}'"))
    n("display_width", warning("create table wid_t (a int(11))"), 1681)
    # A host that is a name, with `skip_name_resolve` on.
    ref.run(ROOT, db, ["create user 'rsh_tmp_h'@'rshtmphost' identified by 'x-Tmp-9999'"])
    n("host_unresolved", warning("grant usage on *.* to 'rsh_tmp_h'@'rshtmphost'"), 1285)
    e("auto_key", root("create table ak_t (a int auto_increment)"), 1075)

    long_name = "u" * 33
    e("account_name_too_long", root(f"drop user {long_name}"), 1470, (long_name, "{value}"),
      ("user name", "{kind}"), ("32", "{max}"))
    e("database_grant_global", root(f"grant file on {db}.* to rsh_tmp_g"), 1221)
    e("illegal_table_grant", root(f"grant file on {db}.par_t to rsh_tmp_g"), 1144)
    e("illegal_privilege_level", root(f"grant connection_admin on {db}.* to rsh_tmp_g"), 3619,
      ("CONNECTION_ADMIN", "{name}"))

    info_update = root("update par_t set filler = 5 where col_p = 1")["ok"]["info"]
    info_insert = root("insert into nul_t values (1, 1), (2, 2)")["ok"]["info"]
    info = {
        "records": re.sub(r"(Records: )\d+(\s+Duplicates: )\d+(\s+Warnings: )\d+",
                          r"\1{records}\2{duplicates}\3{warnings}", info_insert),
        "matched": re.sub(r"(Rows matched: )\d+(\s+Changed: )\d+(\s+Warnings: )\d+",
                          r"\1{matched}\2{changed}\3{warnings}", info_update),
    }
    if "{records}" not in info["records"] or "{matched}" not in info["matched"]:
        raise SystemExit(f"unexpected info strings {info}")
    return out, info


def capture_column_types(ref):
    cols = ", ".join(f"c{i} {d} null" for i, (_, d) in enumerate(COLUMN_TYPES))
    a = ref.run(ROOT, TMP, [f"create table types_t ({cols})", "select * from types_t"])[-1]
    out = {}
    for (key, definition), c in zip(COLUMN_TYPES, a["columns"]):
        length = c["length"]
        if key in ("varchar", "char", "binary", "varbinary"):
            declared = int(re.search(r"\((\d+)\)", definition).group(1))
            if length % declared:
                raise SystemExit(f"{definition}: length {length}")
            length //= declared
        elif key == "decimal":
            length -= 10 + 1
        spec = {"charset": c["charset"], "length": length, "type": c["type"]}
        flags = c["flags"] & ~32 if "unsigned" in definition else c["flags"]
        if flags:
            spec["flags"] = flags
        if c["decimals"] and key != "decimal":
            spec["decimals"] = c["decimals"]
        out[key] = spec
    return out


def capture_listings(ref):
    """Column layouts of the listings and the files functions, and maintenance rows."""
    show_databases = ref.run(ROOT, None, ["show databases"])[0]
    warnings = ref.run(ROOT, None, ["select * from nosuch_db.t", "show warnings",
                                    "show count(*) warnings", "show count(*) errors"])
    diagnostics = {
        "level": col_spec(warnings[1]["columns"][0]), "code": col_spec(warnings[1]["columns"][1]),
        "message": col_spec(warnings[1]["columns"][2]),
        "warning_count": col_spec(warnings[2]["columns"][0]),
        "error_count": col_spec(warnings[3]["columns"][0]),
    }
    load = ref.run(ROOT, None, ["select load_file('/etc/passwd')",
                                "select hex(load_file('/etc/passwd'))",
                                "select length(load_file('/etc/passwd'))"])
    files = {"directory_variable": "secure_file_priv"}
    for key, a in zip(["load_file", "hex", "length"], load):
        files[key] = col_spec(a["columns"][0], name="")

    ref.run(ROOT, TMP, ["create table sc_t (id int unsigned not null auto_increment primary "
                        "key, v text, n varchar(5) default 'x')",
                        "insert into sc_t (v) values ('a')"])
    a = ref.run(ROOT, TMP, ["show create table sc_t"])[0]
    options = rows_text(a)[0][1].rsplit("\n) ", 1)[1].replace(" AUTO_INCREMENT=2",
                                                             "{auto_increment}")
    if "{auto_increment}" not in options:
        raise SystemExit(f"unexpected table options {options}")
    show_create = {"table": col_spec(a["columns"][0]), "statement": col_spec(a["columns"][1]),
                   "options": options}

    ref.run(ROOT, TMP, ["create table mt_t (a int)"])
    tables = {}
    columns = None
    missing = None
    no_database = None
    for verb in ["optimize", "check", "analyze", "repair"]:
        a = ref.run(ROOT, TMP, [f"{verb} table mt_t"])[0]
        columns = columns or [col_spec(c) for c in a["columns"]]
        tables[verb] = [[r[2], template_of(r[3], [])] for r in rows_text(a)]
    a = ref.run(ROOT, TMP, ["analyze table nosuch_t"])[0]
    missing = [[r[2], template_of(r[3], [("nosuch_t", "{table}"), (TMP, "{db}")]
                                  if "nosuch_t" in r[3] else [])] for r in rows_text(a)]
    a = ref.run(ROOT, TMP, ["analyze table nosuchdb.t"])[0]
    no_database = [[r[2], template_of(r[3], [("nosuchdb", "{db}")] if "nosuchdb" in r[3] else [])]
                   for r in rows_text(a)]
    maintenance = {"columns": columns, "tables": tables, "missing": missing,
                   "no_database": no_database}
    return show_databases, diagnostics, files, maintenance, show_create


def capture_grants(ref):
    """Accounts, privileges and what each account may change."""
    users = rows_text(ref.run(ROOT, "mysql", ["select user, host from user"])[0])
    accounts = []
    access = {}
    privileges, dynamic = None, None
    column = None
    for user, host in users:
        a = ref.run(ROOT, None, [f"show grants for '{user}'@'{host}'"])[0]
        lines = [r[0] for r in rows_text(a)]
        accounts.append({"user": user, "host": host, "lines": lines})
        if user == "root" and host == "%":
            column = col_spec(a["columns"][0], name="Grants for {user}@{host}")
            column["name"] = "Grants for {user}@{host}"
            for line in lines:
                m = re.match(r"GRANT (.*?) ON \*\.\* TO ", line)
                if not m:
                    continue
                names = m.group(1)
                if names.startswith("SELECT, "):
                    privileges = names.split(", ")
                elif "," in names:
                    dynamic = names.split(",")
        if user in ("root", "erp_app") and host == "%":
            entry = {}
            databases = []
            for line in lines:
                if re.match(r"GRANT SELECT, INSERT, .* ON \*\.\* TO ", line):
                    entry["global"] = True
                m = re.match(r"GRANT ALL PRIVILEGES ON `((?:[^`]|``)*)`\.\* TO ", line)
                if m:
                    databases.append(m.group(1).replace("\\_", "_"))
            if databases:
                entry["databases"] = databases
            access[user] = entry
    plugins = [r[0] for r in rows_text(ref.run(ROOT, None, [
        "select plugin_name from information_schema.plugins "
        "where plugin_type = 'AUTHENTICATION' and plugin_status = 'ACTIVE'"])[0])]
    global_only, table_privileges = capture_levels(ref, privileges)
    grants = {"privileges": privileges, "dynamic": dynamic, "global_only": global_only,
              "table_privileges": table_privileges, "accounts": accounts,
              "column": column, "plugins": plugins, "users_table": "mysql.user",
              "row_template": "erp_app",
              "unknown_columns": ["authentication_string", "password_last_changed"]}
    return access, grants


def capture_levels(ref, privileges):
    """Privileges that only `*.*` takes, and those a single table takes."""
    who = "rsh_tmp_level"
    ref.run(ROOT, None, [f"drop user if exists {who}",
                         f"create user {who} identified by 'x-Tmp-9999'"])
    global_only, table = [], []
    for name in privileges:
        a = ref.run(ROOT, None, [f"grant {name.lower()} on northwind_erp.* to {who}",
                                 f"grant {name.lower()} on northwind_erp.customers to {who}"])
        codes = [x.get("error", {}).get("code") for x in a]
        if codes[0] == 1221:
            global_only.append(name)
        elif codes[0] is not None:
            raise SystemExit(f"grant {name} on a database: {a[0]}")
        if codes[1] is None:
            table.append(name)
        elif codes[1] not in (1144, 1221):
            raise SystemExit(f"grant {name} on a table: {a[1]}")
    ref.run(ROOT, None, [f"drop user {who}"])
    return global_only, table


def catalog_reads(ref):
    """What must be read before any statement writes."""
    databases = [r[0] for r in rows_text(ref.run(ROOT, None, ["show databases"])[0])]
    keys = rows_text(ref.run(ROOT, None, [
        "select constraint_name, table_schema, table_name, column_name, "
        "referenced_table_name, referenced_column_name from information_schema.key_column_usage "
        "where referenced_table_name is not null and table_schema = 'northwind_erp' "
        "order by constraint_name"])[0])
    fields = ["name", "database", "table", "column", "referenced_table", "referenced_column"]
    access, grants = capture_grants(ref)
    known = ref.run(ROOT, None, [
        f"drop database if exists {TMP}", f"create database {TMP}",
        f"create table {TMP}.known_t (a int)",
        f"select * from information_schema.tables where table_schema = '{TMP}'",
        f"drop database {TMP}"])[-2]
    names = [c["name"] for c in known["columns"]]
    row = rows_text(known)[0]
    values = {}
    for name in KNOWN_TABLE_COLUMNS:
        v = row[names.index(name)]
        v = "" if v is None else braces(v)
        values[name] = v.replace(TMP, "{db}").replace("known_t", "{table}")
    show_tables = {"names": "tables.northwind_erp", "full": "fulltables.northwind_erp",
                   "database": "northwind_erp", "table_type": "BASE TABLE",
                   "describe": "columns.northwind_erp.customers", "known_columns": values}
    return {"databases": databases, "access": access, "grants": grants,
            "foreign_keys": [dict(zip(fields, k)) for k in keys], "show_tables": show_tables}


def catalog_block(ref, reads):
    errors, info = capture_errors(ref)
    column_types = capture_column_types(ref)
    show_databases, diagnostics, files, maintenance, show_create = capture_listings(ref)
    ref.run(ROOT, None, [f"drop database if exists {TMP}",
                         "drop user if exists rsh_tmp_g, rsh_tmp_p, 'rsh_tmp_h'@'rshtmphost'"])
    lines = ["catalog:"]

    def put(key, value, indent=2):
        pad = " " * indent
        if isinstance(value, dict) and value:
            lines.append(f"{pad}{flow(key)}:")
            for k, v in value.items():
                put(k, v, indent + 2)
        elif isinstance(value, list) and value and isinstance(value[0], (dict, list)):
            lines.append(f"{pad}{flow(key)}:")
            lines.extend(f"{pad}  - {flow(v)}" for v in value)
        else:
            lines.append(f"{pad}{flow(key)}: {flow(value)}")

    reserved = rows_text(ref.run(ROOT, None, [
        "select lower(word) from information_schema.keywords where reserved = 1 "
        "order by word"])[0])
    put("reserved_words", [r[0] for r in reserved])
    put("writable_system_databases", ["mysql", "sys"])
    put("databases", reads["databases"])
    put("ignore_case_databases", ["information_schema"])
    put("system_databases", SYSTEM_DATABASES)
    put("accounts", reads["access"])
    put("foreign_keys", reads["foreign_keys"])
    put("foreign_key_variable", "foreign_key_checks")
    lines.append("  column_types:")
    lines.extend(f"    {flow(k)}: {flow(v)}" for k, v in column_types.items())
    # The limits the refusals above name, and the range a `TIMESTAMP` holds in UTC.
    put("limits", {"name_characters": 64, "key_bytes": 3072, "row_bytes": 65535,
                   "display_width": 255, "char_length": 255, "bit_width": 64,
                   "decimal_precision": 65, "decimal_scale": 30, "fraction_digits": 6,
                   "column_comment": 1024, "table_comment": 2048, "user_name": 32,
                   "host_name": 255, "timestamp_first": "1970-01-01 00:00:01",
                   "timestamp_last": "2038-01-19 03:14:07"})
    lines.append("  errors:")
    lines.extend(f"    {k}: {flow(v)}" for k, v in errors.items())
    put("info", info)
    column = col_spec(show_databases["columns"][0])
    unconverted = ref.run(ROOT, None, ["set character_set_results = null", "show databases"])[1]
    put("show_databases", {"column": column, "column_unconverted": col_spec(unconverted["columns"][0]),
                           "table": "showdatabases",
                           "name_column": "Database",
                           "status_add": show_databases["status_add"]})
    put("show_tables", reads["show_tables"])
    put("show_create_table", show_create)
    put("diagnostics", diagnostics)
    grants = reads["grants"]
    lines.append("  grants:")
    for k, v in grants.items():
        put(k, v, 4)
    put("files", files)
    put("maintenance", maintenance)
    return lines


def replace_block(text, name, lines):
    begin, end = f"# BEGIN generated:{name}", f"# END generated:{name}"
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return head + begin + "\n" + "\n".join(lines) + "\n" + end + tail


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scenarios-bin", required=True)
    p.add_argument("--target", default="127.0.0.1:18150")
    p.add_argument("--scratch", required=True)
    p.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                 "exchanges.yaml"))
    args = p.parse_args()
    os.makedirs(args.scratch, exist_ok=True)
    ref = Reference(args)
    capture_tls(ref)
    # Reads first: the write statements change the reference.
    tables = tables_block(ref)
    reads = catalog_reads(ref)
    blocks = {"tables": tables, "expressions": expressions_block(ref),
              "admin": admin_block(ref), "catalog": catalog_block(ref, reads)}
    text = open(args.out).read()
    for name, lines in blocks.items():
        text = replace_block(text, name, lines)
    open(args.out, "w").write(text)
    print(f"{args.out}: {len(text)} bytes", file=sys.stderr)


if __name__ == "__main__":
    main()
