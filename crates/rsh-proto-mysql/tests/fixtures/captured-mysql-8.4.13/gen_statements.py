#!/usr/bin/env python3
"""Captures the statement coverage of exchanges.yaml (tables, SHOW statements, select lists,
write and administration statements) from the lab reference mysql-8.4.13 and writes it between
the `# BEGIN generated:<name>` / `# END generated:<name>` markers. Standard library only.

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

    def run(self, account, db, statements):
        """Runs the statements on one connection; returns one answer per statement."""
        self.count += 1
        user, password = account
        login = f'{{ user: {user}, password: "{password}"'
        login += f", db: {db} }}" if db else " }"
        lines = ["format: rsh-mysql-scenarios/1", "scenarios:", f"  - id: gen-{self.count}",
                 "    steps:", "      - greeting: {}", f"      - login: {login}"]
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
            step = steps[2 + k]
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
    if spec.get("rows_from") != "session_variables":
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
    add("i_s.schemata", "SELECT * FROM information_schema.SCHEMATA", schema=I, name="SCHEMATA",
        names="defined")
    add("i_s.tables", "SELECT * FROM information_schema.TABLES", schema=I, name="TABLES",
        names="defined")
    add("i_s.columns", {
        "root": "SELECT * FROM information_schema.COLUMNS WHERE TABLE_SCHEMA IN ('northwind_erp','mysql')",
        "erp_app": "SELECT * FROM information_schema.COLUMNS WHERE TABLE_SCHEMA IN ('northwind_erp')"},
        users=["root"], schema=I, name="COLUMNS", names="defined",
        partial={"column": "TABLE_SCHEMA", "values": ["northwind_erp", "mysql"]})
    add("i_s.columns", {
        "erp_app": "SELECT * FROM information_schema.COLUMNS WHERE TABLE_SCHEMA IN ('northwind_erp')"},
        users=["erp_app"], schema=I, name="COLUMNS", names="defined",
        partial={"column": "TABLE_SCHEMA", "values": ["northwind_erp"]})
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
            rows_from="session_variables")
    add("p_s.global_status", "SELECT * FROM performance_schema.global_status",
        schema="performance_schema", name="global_status", shared=True)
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
    add("triggers", "SHOW TRIGGERS FROM northwind_erp", shared=True)
    add("events", "SHOW EVENTS FROM northwind_erp", shared=True)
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
            missing_database=unknown_db, missing_table=access)
    columns = r"(?:show\s+(?:columns|fields)\s+(?:from|in)|describe|desc|explain)\s+"
    denied = {"code": 1142, "state": "42000",
              "message": "SELECT command denied to user 'erp_app'@'{conn.peer_ip}' for table '{table}'"}
    listing = r"(?:show\s+(?:full\s+)?(?:columns|fields)\s+(?:from|in)|describe|desc|explain)\s+"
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
        like_column="Name")
    # The host the server names here is the client's address, not the account's pattern.
    refused = dict(access, message=access["message"].replace("'%'", "'{conn.peer_ip}'"))
    create = r"show\s+create\s+(?:database|schema)\s+"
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
    add("triggers", rf"show\s+(?:full\s+)?triggers{of_db}{like}", "triggers",
        like_column="Table")
    add("events", rf"show\s+events{of_db}{like}", "events", like_column="Name")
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
            if e == "sleep(0)":
                spec.update({"expr": "sleep(?)", "delay": True, "value": "0"})
            functions.append(spec)
    lines = ["expressions:"]
    lines += [f"  {k}: {flow(v)}" for k, v in out.items()]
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
    existing = r"`?(?:mysql|information_schema|performance_schema|sys|northwind_erp)`?"
    create_db = r"^create (?:database|schema) "
    drop_db = r"^drop (?:database|schema) "
    R, E = "root", "erp_app"
    # Statements 8.4 no longer has: the syntax error quotes from the second word on. First,
    # so that no broader pattern (`^flush …`) takes them.
    add("removed-statements",
        r"^(?:show (?:master status|master logs|slave hosts|slave status)$|flush hosts$"
        r"|reset master$|start slave$|stop slave$|change master )", R, "show master status",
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
            ("purge-logs-denied", r"^purge (?:binary|master) logs ",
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
    add("show-create-user-refused", r"^show create user '?root\b", E,
        "show create user 'root'@'%'")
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
    known_or_new = r"(?:`?northwind_erp`?\.)?`?(?:customers|orders)`?"
    add("rename-table-known", r"^rename table " + known_or_new + r" to ", R,
        "rename table rsh_tmp_t5 to rsh_tmp_t6", escalate=True, when={"database": ["northwind_erp"]},
        setup=["create table rsh_tmp_t5 (a int)"])
    for user, suffix in [(R, ""), (E, "-erp")]:
        add("rename-table-unknown" + suffix, r"^rename table `?(\w+)`? to `?\w+`?$", user,
            "rename table nothing to other",
            {"nothing": "{match.1}", "northwind_erp": "{session.database}"},
            when={"database": ["northwind_erp"]})
    # sqlmap's `--file-read` asks the table it made and could not load: it is empty.
    add("select-created-sqlmapfile", r"^select length\(data\) from sqlmapfile(?:hex)?$", R,
        "SELECT LENGTH(data) FROM sqlmapfile", when={"table_created": True},
        setup=["drop table if exists sqlmapfile", "create table sqlmapfile(data longtext)"])
    add("show-create-trigger", r"^show create trigger ", R, "show create trigger nothing",
        when={})
    add("show-create-event", r"^show create event ", R, "show create event nothing",
        {"nothing": "{word.4}"}, when={})
    # Table maintenance, as its own words name the two tables of the lab.
    for table in ["customers", "orders"]:
        for verb in ["analyze", "optimize", "check", "repair", "checksum"]:
            for who in [R, E]:
                add(f"{verb}-{table}-{who}", rf"^{verb} table (?:northwind_erp\.)?{table}$",
                    who, f"{verb} table {table}",
                    when={"database": ["northwind_erp"]}, escalate=verb != "checksum")
    add("create-database-exists", create_db + existing + r"(?: |$)", R,
        "create database mysql", {"mysql": "{word.3}"})
    add("create-database-if-not-exists", create_db + r"if not exists " + existing, R,
        "create database if not exists mysql")
    add("create-database-again", create_db + name + "$", R, "create database rsh_tmp_x",
        {"rsh_tmp_x": "{word.3}"}, when={"database_created": True},
        setup=["create database rsh_tmp_x"])
    add("create-database-again-if-not-exists", create_db + r"if not exists " + name, R,
        "create database if not exists rsh_tmp_x", when={"database_created": True},
        setup=[])
    add("create-database-if-new", create_db + r"if not exists " + name, R,
        "create database if not exists rsh_tmp_a", effects=["create_database"], escalate=True)
    add("create-database", create_db + name, R, "create database rsh_tmp_b",
        effects=["create_database"], escalate=True)
    add("create-database-denied", create_db + r"(?:if not exists )?" + name, E,
        "create database rsh_tmp_c", {"rsh_tmp_c": "{match.1}"})
    add("drop-database-erp", drop_db + r"(?:if exists )?`?northwind_erp`?$", R, None,
        effects=["drop_database"], escalate=True, ok={"affected_rows": 2}, status_add=256)
    add("drop-database-system",
        drop_db + r"(?:if exists )?`?(mysql|information_schema|performance_schema|sys)`?$", R,
        "drop database mysql", {"mysql": "{match.1}"})
    add("drop-database-created", drop_db + r"(?:if exists )?" + name + "$", R,
        "drop database rsh_tmp_y", effects=["drop_database"], escalate=True,
        when={"database_created": True}, setup=["create database rsh_tmp_y"])
    add("drop-database-if-exists-unknown", drop_db + r"if exists " + name + "$", R,
        "drop database if exists nosuchdb", when={"database_created": False})
    add("drop-database-unknown", drop_db + name + "$", R, "drop database nosuchdb",
        {"nosuchdb": "{word.3}"}, when={"database_created": False})
    add("drop-database-denied", drop_db + r"(?:if exists )?" + name, E,
        "drop database northwind_erp2", {"northwind_erp2": "{match.1}"})

    known = r"(?:`?northwind_erp`?\.)?`?(?:customers|orders)`?"
    add("create-table-exists", r"^create table " + known + r" ?\(", R,
        "create table customers (a int)", {"customers": "{word.3}"})
    add("create-table-again", r"^create (?:temporary )?table (?:if not exists )?" + name, R,
        "create table rsh_tmp_t2 (a int)", {"rsh_tmp_t2": "{word.3}"},
        when={"table_created": True}, setup=["create table rsh_tmp_t2 (a int)"])
    add("create-table-no-database", r"^create (?:temporary )?table ", R,
        "create table t_x (a int)", db=None, when={"database": [""]})
    own = {"user": ["erp_app"], "database": ["northwind_erp"]}
    for user, suffix, made in [(R, "", "rsh_tmp_t3"), (E, "-erp", "rsh_tmp_t4")]:
        add("drop-table-created" + suffix,
            r"^drop (?:temporary )?table (?:if exists )?`?(?:\w+`?\.`?)?(\w+)`?$", user,
            f"drop table {made}", effects=["drop_table"], escalate=True,
            when={"table_created": True}, setup=[f"create table {made} (a int)"])
    for user, suffix, when in [(R, "", None), (E, "-erp", own)]:
        add("create-table" + suffix, r"^create (?:temporary )?table (?:if not exists )?" + name,
            user, f"create table rsh_tmp_t{suffix.strip('-')} (a int)", effects=["create_table"], escalate=True,
            when=when)
        add("drop-table-if-exists" + suffix, r"^drop (?:temporary )?table if exists " + known,
            user, None, escalate=True, ok={"affected_rows": 0}, when=when)
        add("drop-table-known" + suffix, r"^drop table " + known + "$", user, None,
            escalate=True, ok={"affected_rows": 0}, when=when)
        add("drop-table-if-exists-unknown" + suffix,
            r"^drop (?:temporary )?table if exists ", user,
            "drop table if exists nosuchtable", when=when)
        add("drop-table-unknown" + suffix, r"^drop table " + name + "$", user,
            "drop table nosuchtable",
            {"northwind_erp": "{session.database}", "nosuchtable": "{word.3}"}, when=when)
        add("truncate-unknown" + suffix, r"^truncate (?:table )?`?nosuch\w*`?$", user,
            "truncate table nosuchtable",
            {"northwind_erp": "{session.database}", "nosuchtable": "{word.3}"}, when=when)
        add("truncate" + suffix, r"^truncate (?:table )?", user, None, escalate=True,
            ok={"affected_rows": 0}, when=when)
    for verb, statement in [("insert", "insert into mysql.user (host, user) values ('%', 'x')"),
                            ("update", "update mysql.user set host = '%' where user = 'x'"),
                            ("delete", "delete from mysql.user where user = 'x'")]:
        add(f"{verb}-mysql-denied",
            r"^(?:%s)\b[^(]*?`?mysql`?\.`?(\w+)`?" % (
                "insert|replace" if verb == "insert" else verb), E, statement,
            {"table 'user'": "table '{match.1}'"})
    for user, suffix, when in [(R, "", None), (E, "-erp", own)]:
        add("insert" + suffix,
            r"^(?:insert|replace) (?:(?:low_priority|delayed|high_priority|ignore) )*(?:into )?",
            user, "insert into customers select * from customers where 0", escalate=True,
            ok={"affected_rows": 1, "count_values": True, "info": "",
                "info_many": "Records: {rows}  Duplicates: 0  Warnings: 0"}, when=when)
        add("update" + suffix, r"^update ", user,
            "update customers set city = 'York' where id = 1", escalate=True, when=when)
        add("delete-all-customers" + suffix,
            r"^delete from (?:`?northwind_erp`?\.)?`?customers`?$", user, None, escalate=True,
            ok={"affected_rows": 3}, when=when)
        add("delete-all-orders" + suffix, r"^delete from (?:`?northwind_erp`?\.)?`?orders`?$",
            user, None, escalate=True, ok={"affected_rows": 4}, when=when)
        add("delete" + suffix, r"^delete from ", user, "delete from orders where id = 4",
            escalate=True, when=when)
        add("alter-table" + suffix, r"^alter table ", user,
            "alter table customers comment = 'x'", escalate=True,
            ok={"affected_rows": 0, "info": "Records: 0  Duplicates: 0  Warnings: 0"},
            when=when)
    add("purge-logs", r"^purge (?:binary|master) logs ", R, "purge binary logs before now()")

    for user in [R, E]:
        add(f"start-transaction-modifiers-{user}", r"^start transaction ", user,
            "start transaction with consistent snapshot", effects=["begin"])
        add(f"set-transaction-{user}", r"^set (?:session |local )?transaction ", user,
            "set session transaction isolation level repeatable read")
        add(f"lock-tables-{user}", r"^lock tables? ", user, "lock tables customers read")
        add(f"unlock-tables-{user}", r"^unlock tables?$", user, "unlock tables")
        add(f"savepoint-{user}", r"^savepoint \S+$", user, "savepoint sp")
    add("savepoint-end", r"^(?:rollback (?:work )?to (?:savepoint )?|release savepoint )\S+$",
        R, "release savepoint sp", when={"in_transaction": True},
        setup=["start transaction", "savepoint sp"])
    add("savepoint-none", r"^(?:rollback (?:work )?to (?:savepoint )?|release savepoint )`?(\S+?)`?$",
        R, "release savepoint sp", {"sp": "{match.1}"}, when={"in_transaction": False})

    # `'u'@'%'` is normalised as `'u' @%`.
    user_spec = r"'(?:[^']|'')*'(?: @\S+)?"
    add("create-user-exists", r"^create user '(root|erp_app)'(?: @%)? ", R,
        "create user 'root'@'%' identified by 'x'", {"root": "{match.1}"})
    add("create-user", r"^create user ", R,
        "create user 'rsh_tmp_u'@'%' identified by 'x-Tmp-9999'", escalate=True)
    add("create-user-denied", r"^create user ", E, "create user 'x'@'%' identified by 'y'")
    add("alter-user-root", r"^alter user ", R,
        "alter user 'rsh_tmp_u'@'%' identified by 'y-Tmp-9999'", escalate=True)
    add("set-password-root", r"^set password(?: for .*)? ?= ?", R,
        "set password for 'rsh_tmp_u'@'%' = 'z-Tmp-9999'", escalate=True)
    add("grant", r"^grant ", R, "grant select on northwind_erp.* to 'rsh_tmp_u'@'%'",
        escalate=True)
    add("grant-denied", r"^grant ", E, "grant all on *.* to 'erp_app'@'%'")
    add("revoke", r"^revoke ", R,
        "revoke all privileges, grant option from 'rsh_tmp_u'@'%'", escalate=True)
    add("drop-user-if-exists", r"^drop user if exists ", R,
        "drop user if exists 'rsh_tmp_nouser'@'%'")
    add("drop-user", r"^drop user " + user_spec, R, "drop user 'rsh_tmp_u'@'%'",
        escalate=True)
    add("drop-user-denied", r"^drop user ", E, "drop user 'root'@'%'")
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
    add("set-global-root", r"^set (?:global|persist|persist_only) (?:slow_query_log|local_infile|general_log_file|max_allowed_packet) ?= ?\d+$",
        R, "set global slow_query_log = 0")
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
        add(f"show-grants-for-{i}", None, R, f"show grants for {who}")
    add("show-grants-for-erp-own", None, E, "show grants for 'erp_app'@'%'")
    add("show-grants-for-erp-denied", r"^show grants for '[^']*'", E,
        "show grants for 'root'@'%'")
    add("show-create-user-own-erp", None, E, "show create user current_user()")
    add("show-grants-for-own-erp", None, E, "show grants for current_user()")
    add("show-grants-for-unknown", r"^show grants for '([^']*)' @(\S+)$", R,
        "show grants for 'nobody'@'%'", {"nobody": "{match.1}", "host '%'": "host '{match.2}'"})
    add("show-errors", None, R, "show errors", when={})
    return plan


def admin_block(ref):
    plan = admin_plan()
    # One connection per database choice and user, in the plan's order.
    lines = []
    for x in plan:
        account = USERS[x["user"]]
        if x["statement"] is None:
            a = None
        else:
            a = ref.run(account, x["db"], x["setup"] + [x["statement"]])[-1]
        if x["when"] is None:
            when = {"user": [x["user"]]}
        elif x["when"]:
            when = dict({"user": [x["user"]]}, **x["when"])
        else:
            when = {}
        match = {"pattern": x["pattern"]} if x["pattern"] else {"normalized": x["statement"]}
        result = {}
        if a is None:
            if x["id"] == "load-file-wrapped":
                lines.append(None)
                continue
            result["ok"] = dict(x["ok"])
        elif "error" in a:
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
        if a is not None and a.get("warnings"):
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
    # `SELECT HEX(LOAD_FILE(…))`: NULL, under the column the reference names.
    got = ref.run(ROOT, "northwind_erp", ["select hex(load_file('/etc/passwd'))",
                                          "select length(load_file('/etc/passwd'))"])
    wrapped = []
    for fn, a in zip(["hex", "length"], got):
        c = col_spec(a["columns"][0])
        c["name"] = "{match.1}"
        wrapped.append("  - " + flow({
            "id": f"load-file-{fn}",
            "match": {"pattern": rf"^select ({fn}\(load_file\('(?:[^'\\]|\\.)*'\)\))$"},
            "results": [{"columns": [c], "rows": [[cell(a["rows"][0][0])]]}]}))
    lines = [l for l in lines if l is not None] + wrapped
    return lines


def tables_block(ref):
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
        if spec.get("rows_from") == "session_variables":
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
    # Reads first: the write statements change the reference.
    blocks = {"tables": tables_block(ref), "expressions": expressions_block(ref),
              "admin": admin_block(ref)}
    text = open(args.out).read()
    for name, lines in blocks.items():
        text = replace_block(text, name, lines)
    open(args.out, "w").write(text)
    print(f"{args.out}: {len(text)} bytes", file=sys.stderr)


if __name__ == "__main__":
    main()
