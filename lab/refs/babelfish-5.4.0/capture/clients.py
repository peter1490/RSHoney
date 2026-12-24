"""Unmodified client programs against the reference, through the recording relay.

    python3 clients.py <output directory> <host> [scenario ...]

UPSTREAM_PORT (default 1433) is the port of the server at <host>. Writes one JSON file per scenario: the command, what it printed, its exit status, and every
byte of every connection it opened. Run inside the client image (client/Dockerfile)."""

import json
import os
import shutil
import subprocess
import sys
import time

from relay import Relay

USER, PASSWORD = "babelfish_user", "LabTds-2026"
IMPACKET = "/usr/share/doc/python3-impacket/examples/mssqlclient.py"

TSQL = ["tsql", "-H", "127.0.0.1", "-p", "1433", "-U", USER, "-P", PASSWORD]
TSQL_SESSION = """SELECT @@VERSION
go
SELECT name FROM sys.databases
go
SELECT * FROM nope
go
selec 1
go
use northwind
go
SELECT * FROM dbo.shipments
go
exec sp_databases
go
quit
"""

IMPACKET_SESSION = """enum_db
enum_logins
enum_links
enum_users
enum_impersonate
enum_owner
xp_cmdshell whoami
enable_xp_cmdshell
xp_dirtree \\\\192.0.2.10\\share
SELECT @@VERSION
SELECT * FROM nope
use northwind
exit
"""

PYTDS = r'''
import pytds
with pytds.connect(server="127.0.0.1", port=1433, user="babelfish_user", password="LabTds-2026",
                   database="northwind", autocommit=False) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT @@VERSION")
        print(cur.fetchall())
        cur.execute("SELECT * FROM dbo.shipments WHERE id = %s", (1,))
        print(cur.fetchall())
        cur.execute("SELECT name FROM sys.databases WHERE name = %s", ("master",))
        print(cur.fetchall())
        try:
            cur.execute("SELECT * FROM nope WHERE x = %s", (1,))
        except Exception as e:
            print(type(e).__name__, getattr(e, "number", None), e)
    conn.rollback()
    with conn.cursor() as cur:
        cur.execute("SELECT 1 AS n")
        print(cur.fetchall())
    conn.commit()
'''

PYODBC = r'''
import pyodbc
conn = pyodbc.connect("DRIVER={FreeTDS};SERVER=127.0.0.1;PORT=1433;UID=babelfish_user;"
                      "PWD=LabTds-2026;DATABASE=northwind;TDS_Version=7.4", autocommit=True)
cur = conn.cursor()
cur.execute("SELECT @@VERSION")
print(cur.fetchall())
for ident in (1, 2, 1):
    cur.execute("SELECT * FROM dbo.shipments WHERE id = ?", ident)
    print(cur.fetchall())
print([tuple(r) for r in cur.tables()][:3])
try:
    cur.execute("SELECT * FROM nope WHERE x = ?", 1)
except pyodbc.Error as e:
    print(e.args)
conn.close()
'''

# The catalog functions of ODBC and `callproc` of a DB-API driver, which call by name.
CATALOG = r'''
import pyodbc, pytds
conn = pyodbc.connect("DRIVER={FreeTDS};SERVER=127.0.0.1;PORT=1433;UID=babelfish_user;"
                      "PWD=LabTds-2026;DATABASE=northwind;TDS_Version=7.4", autocommit=True)
cur = conn.cursor()
def show(label, run):
    try:
        cur2 = run()
        print(label, [tuple(r) for r in cur2.fetchall()][:4])
        while cur2.nextset():
            pass
    except Exception as e:
        print(label, type(e).__name__, e.args)
show("tables", lambda: cur.tables())
show("tables shipments", lambda: cur.tables(table="shipments"))
show("columns", lambda: cur.columns(table="shipments"))
show("columns nope", lambda: cur.columns(table="nope"))
show("procedures", lambda: cur.procedures())
show("types", lambda: cur.getTypeInfo())
show("primary keys", lambda: cur.primaryKeys("shipments"))
show("foreign keys", lambda: cur.foreignKeys("shipments"))
show("statistics", lambda: cur.statistics("shipments"))
conn.close()
with pytds.connect(server="127.0.0.1", port=1433, user="babelfish_user", password="LabTds-2026",
                   database="northwind", autocommit=True) as conn:
    with conn.cursor() as cur:
        for name, args in [("sp_who", ()), ("sp_databases", ()), ("sp_nope", ()),
                           ("sp_help", ()), ("master..sp_who", ())]:
            try:
                cur.callproc(name, args)
                print(name, cur.fetchall()[:3])
            except Exception as e:
                print(name, type(e).__name__, getattr(e, "number", None), e)
'''

# go-sqlcmd (the MIT-licensed sqlcmd), built by run.sh and mounted here.
SQLCMD = [os.environ.get("SQLCMD", "/opt/sqlcmd/sqlcmd"), "-S", "127.0.0.1,1433", "-U", USER, "-P", PASSWORD, "-C"]
SQLCMD_SESSION = """SELECT @@VERSION
GO
SELECT name FROM sys.databases
GO
SELECT * FROM nope
GO
selec 1
GO
use northwind
GO
SELECT * FROM dbo.shipments
GO
exec sp_databases
GO
quit
"""

NMAP = ["nmap", "-Pn", "-n", "-sT", "-p", "1433", "127.0.0.1"]

SCENARIOS = {
    "tsql": (TSQL, TSQL_SESSION, {"TDSVER": "7.4"}),
    "tsql_bad_password": (TSQL[:-1] + ["wrong-Passw0rd"], "quit\n", {"TDSVER": "7.4"}),
    "tsql_71": (TSQL, "SELECT 1\ngo\nquit\n", {"TDSVER": "7.1"}),
    "tsql_bad_database": (TSQL + ["-D", "nosuchdb"], "quit\n", {"TDSVER": "7.4"}),
    "impacket": (["python3", IMPACKET, f"{USER}:{PASSWORD}@127.0.0.1"], IMPACKET_SESSION, {}),
    "impacket_bad_password": (["python3", IMPACKET, "sa:sa@127.0.0.1"], "exit\n", {}),
    "impacket_windows_auth": (["python3", IMPACKET, "-windows-auth", f"NWT/{USER}:{PASSWORD}@127.0.0.1"],
                              "exit\n", {}),
    "sqlcmd": (SQLCMD, SQLCMD_SESSION, {}),
    "sqlcmd_query": (SQLCMD + ["-d", "northwind", "-Q", "SET NOCOUNT ON; SELECT @@SERVERNAME, DB_NAME()"], "", {}),
    "sqlcmd_bad_password": (SQLCMD[:6] + ["wrong-Passw0rd", "-C", "-Q", "SELECT 1"], "", {}),
    "nmap_scripts": (NMAP + ["--script", "ms-sql-info,ms-sql-ntlm-info", "--script-args",
                             "mssql.instance-port=1433"], "", {}),
    "nmap_empty_password": (NMAP + ["--script", "ms-sql-empty-password", "--script-args",
                                    "mssql.instance-port=1433"], "", {}),
    "nmap_version": (NMAP + ["-sV"], "", {}),
    "pytds": (["python3", "-B", "-c", PYTDS], "", {}),
    "pyodbc": (["python3", "-B", "-c", PYODBC], "", {}),
    "catalog": (["python3", "-B", "-c", CATALOG], "", {}),
}


def run(out, host, names):
    os.makedirs(out, exist_ok=True)
    # The engine's replay test serves on a port of its own.
    relay = Relay(host, int(os.environ.get("UPSTREAM_PORT", "1433")))
    meta = {
        "reference": os.environ.get("LAB_REFERENCE", "unknown"),
        "captured": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "client": "lab/refs/babelfish-5.4.0/capture/clients.py",
        "upstream": host,
    }
    for name in names:
        command, stdin, extra = SCENARIOS[name]
        if shutil.which(command[0]) is None:
            print(f"{name}: SKIPPED, {command[0]} is not installed")
            continue
        relay.label = name
        first = len(relay.done)
        env = dict(os.environ, LANG="C.UTF-8", **extra)
        try:
            done = subprocess.run(command, input=stdin.encode(), capture_output=True, env=env, timeout=240)
            result = {"exit": done.returncode, "stdout": done.stdout.decode("utf-8", "replace"),
                      "stderr": done.stderr.decode("utf-8", "replace")}
        except subprocess.TimeoutExpired as err:
            result = {"exit": None, "timed_out": True,
                      "stdout": (err.stdout or b"").decode("utf-8", "replace"),
                      "stderr": (err.stderr or b"").decode("utf-8", "replace")}
        relay.settle()
        conversations = relay.done[first:]
        shown = [a if len(a) < 200 else "<script, see capture/clients.py>" for a in command]
        with open(os.path.join(out, f"client_{name}.json"), "w", encoding="utf-8") as f:
            json.dump({"meta": dict(meta, command=shown, stdin=stdin, env=extra), "result": result,
                       "conversations": conversations}, f, indent=1)
            f.write("\n")
        print(f"{name}: exit {result['exit']}, {len(conversations)} connections", flush=True)
    relay.stop()


if __name__ == "__main__":
    wanted = sys.argv[3:] or list(SCENARIOS)
    run(sys.argv[1], sys.argv[2], wanted)
