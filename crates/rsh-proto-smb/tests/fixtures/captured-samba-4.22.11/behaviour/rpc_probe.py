#!/usr/bin/env python3
"""Records lsarpc and samr calls against an SMB server, one stub and answer per step.

usage: rpc_probe.py HOST PORT OUT.json [case prefix...]

Every case opens its own SMB session (NTLMv2, the lab account jsmith unless the case says
otherwise), binds one pipe and calls it through impacket. A step holds the request stub
(`req`), where context handles sit in it (`subs`: offset and handle number), the answer stub
(`resp`) or the fault status (`fault`), and the number given to a handle the answer opened.
"""
import json
import sys
import time

from impacket.dcerpc.v5 import lsad, lsat, rprn, rrp, samr, srvs, transport, wkst
from impacket.dcerpc.v5.dtypes import NULL, RPC_SID
from impacket.dcerpc.v5.rpcrt import DCERPCException

HOST, PORT, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ONLY = sys.argv[4:]
CASES = []
MAX = 0x02000000
PIPES = {"lsarpc": lsad.MSRPC_UUID_LSAD, "samr": samr.MSRPC_UUID_SAMR,
         "srvsvc": srvs.MSRPC_UUID_SRVS, "spoolss": rprn.MSRPC_UUID_RPRN,
         "wkssvc": wkst.MSRPC_UUID_WKST, "winreg": rrp.MSRPC_UUID_RRP}
# Operations whose answer ends with a context handle and a status.
OPENS = {"lsarpc": {6, 17, 44}, "samr": {0, 7, 19, 27, 34, 57, 62, 64}, "srvsvc": set(),
         "spoolss": set(), "wkssvc": set(), "winreg": {2}}


def case(fn):
    CASES.append(fn)
    return fn


OPEN_PIPES = []


class Pipe:
    def __init__(self, out, name, pipe, user="jsmith", password="Northwind2026!"):
        self.pipe = pipe
        self.handles = []
        self.steps = []
        self.label = "bind"
        rpct = transport.DCERPCTransportFactory(r"ncacn_np:%s[\pipe\%s]" % (HOST, pipe))
        rpct.set_dport(PORT)
        rpct.set_credentials(user, password, "NORTHWIND" if user else "")
        self.dce = rpct.get_dce_rpc()
        self.dce.connect()
        self.dce.bind(PIPES[pipe])
        call, recv = self.dce.call, self.dce.recv
        # The last PDU read from the pipe: a fault carries its status at offset 24.
        inner, pdu = rpct.recv, bytearray()

        def keep(*args, **kwargs):
            data = inner(*args, **kwargs)
            if data[:2] == b"\x05\x00" and not kwargs.get("count"):
                pdu[:] = data
            elif len(pdu) < 28:
                pdu.extend(data)
            return data

        rpct.recv = keep

        def record_call(opnum, body, uuid=None):
            data = body.getData() if hasattr(body, "getData") else bytes(body)
            subs = []
            for n, handle in enumerate(self.handles):
                at = data.find(handle)
                while at >= 0:
                    subs.append([at, n])
                    at = data.find(handle, at + 20)
            self.steps.append({"label": self.label, "opnum": opnum, "req": data.hex(),
                               "subs": subs})
            return call(opnum, body, uuid)

        def record_recv():
            step = self.steps[-1]
            pdu.clear()
            try:
                data = recv()
            except DCERPCException:
                if len(pdu) >= 28 and pdu[2] == 3:
                    step["fault"] = int.from_bytes(pdu[24:28], "little")
                raise
            step["resp"] = data.hex()
            if step["opnum"] in OPENS[pipe] and data[-4:] == b"\x00" * 4:
                step["new"] = len(self.handles)
                self.handles.append(bytes(data[-24:-4]))
            return data

        self.dce.call, self.dce.recv = record_call, record_recv
        out.append({"case": name, "pipe": pipe, "user": user, "steps": self.steps})
        OPEN_PIPES.append(self)

    def do(self, label, fn, *args, **kwargs):
        self.label = label
        before = len(self.steps)
        try:
            return fn(self.dce, *args, **kwargs)
        except DCERPCException as e:
            # The packet of an answer that reports an error.
            return getattr(e, "packet", None)
        except Exception as e:  # an answer impacket cannot decode is still recorded
            print("  %s: %s" % (label, e), file=sys.stderr)
            return None
        finally:
            if len(self.steps) == before:
                print("  %s: nothing sent" % label, file=sys.stderr)

    def send(self, label, request):
        return self.do(label, lambda dce: dce.request(request))


def sid(text):
    s = RPC_SID()
    s.fromCanonical(text)
    return s


def policy(p, label="open_policy", access=MAX):
    r = p.do(label, lsad.hLsarOpenPolicy2, access)
    return r["PolicyHandle"] if r is not None else None


def sam(p):
    return p.do("connect5", samr.hSamrConnect5, desiredAccess=MAX)["ServerHandle"]


def account_sid(p, h):
    r = p.do("account_domain_info", lsad.hLsarQueryInformationPolicy, h,
             lsad.POLICY_INFORMATION_CLASS.PolicyAccountDomainInformation)
    return r["PolicyInformation"]["PolicyAccountDomainInfo"]["DomainSid"].formatCanonical()


NAMES = ["jsmith", "NWT-FS01\\mlopez", "administrator", "BUILTIN\\Administrators",
         "Everyone", "nosuchuser", "finance", "root", "NT AUTHORITY\\SYSTEM", "None",
         "NWT-FS01", "Unix User\\jsmith", "Unix Group\\finance", "guest", "nobody"]


def lookup_names(p, h, label, names, opnum=14):
    if opnum == 14:
        request = lsat.LsarLookupNames()
    elif opnum == 58:
        request = lsat.LsarLookupNames2()
    else:
        request = lsat.LsarLookupNames3()
    request["PolicyHandle"] = h
    request["Count"] = len(names)
    for name in names:
        entry = lsat.RPC_UNICODE_STRING()
        entry["Data"] = name
        request["Names"].append(entry)
    request["TranslatedSids"]["Sids"] = NULL
    request["LookupLevel"] = lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta
    if opnum != 14:
        request["ClientRevision"] = 2
    p.send(label, request)


def lookup_sids(p, h, label, sids, opnum=15):
    request = lsat.LsarLookupSids() if opnum == 15 else lsat.LsarLookupSids2()
    request["PolicyHandle"] = h
    request["SidEnumBuffer"]["Entries"] = len(sids)
    for text in sids:
        entry = lsat.LSAPR_SID_INFORMATION()
        entry["Sid"] = sid(text)
        request["SidEnumBuffer"]["SidInfo"].append(entry)
    request["TranslatedNames"]["Names"] = NULL
    request["LookupLevel"] = lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta
    if opnum != 15:
        request["ClientRevision"] = 2
    p.send(label, request)


@case
def lsa_policy(out):
    p = Pipe(out, "lsa_policy", "lsarpc")
    h = policy(p)
    for level in (1, 2, 3, 5, 6, 10, 12):
        p.do("query_policy_%d" % level, lsad.hLsarQueryInformationPolicy, h, level)
    p.do("query_policy2_5", lsad.hLsarQueryInformationPolicy2, h, 5)
    r = lsad.LsarEnumerateAccounts()
    r["PolicyHandle"], r["EnumerationContext"], r["PreferedMaximumLength"] = h, 0, 0xFFFF
    p.send("enumerate_accounts", r)
    r = lsad.LsarEnumerateTrustedDomains()
    r["PolicyHandle"], r["EnumerationContext"], r["PreferedMaximumLength"] = h, 0, 0xFFFF
    p.send("enumerate_trusted", r)
    r = lsad.LsarEnumerateTrustedDomainsEx()
    r["PolicyHandle"], r["EnumerationContext"], r["PreferedMaximumLength"] = h, 0, 0xFFFF
    p.send("enumerate_trusted_ex", r)
    r = lsat.LsarGetUserName()
    r["SystemName"], r["UserName"], r["DomainName"] = NULL, NULL, NULL
    p.send("get_user_name", r)
    p.do("close_policy", lsad.hLsarClose, h)
    p.do("query_closed", lsad.hLsarQueryInformationPolicy, h, 5)
    p.do("close_closed", lsad.hLsarClose, h)
    r = lsad.LsarOpenPolicy()
    r["SystemName"] = NULL
    r["ObjectAttributes"]["RootDirectory"] = NULL
    r["ObjectAttributes"]["ObjectName"] = NULL
    r["ObjectAttributes"]["SecurityDescriptor"] = NULL
    r["ObjectAttributes"]["SecurityQualityOfService"] = NULL
    r["DesiredAccess"] = MAX
    p.send("open_policy_old", r)


@case
def lsa_lookups(out):
    p = Pipe(out, "lsa_lookups", "lsarpc")
    h = policy(p)
    machine = account_sid(p, h)
    lookup_names(p, h, "names", NAMES)
    lookup_names(p, h, "names_one", ["jsmith"])
    lookup_names(p, h, "names_none", ["nosuchuser"])
    lookup_names(p, h, "names2", NAMES[:6], 58)
    lookup_names(p, h, "names3", NAMES[:6], 68)
    sids = [machine + "-1000", machine + "-1001", machine + "-500", machine + "-501",
            machine + "-513", machine + "-2000", machine, "S-1-5-32-544", "S-1-5-32-545",
            "S-1-5-32", "S-1-1-0", "S-1-5-11", "S-1-5-18", "S-1-5-7", "S-1-22-1-1000",
            "S-1-22-2-1000", "S-1-22-1-0", "S-1-5-21-1-2-3-4", "S-1-5-32-9999"]
    lookup_sids(p, h, "sids", sids)
    lookup_sids(p, h, "sids_one", [machine + "-1000"])
    lookup_sids(p, h, "sids_none", ["S-1-5-21-1-2-3-4"])
    lookup_sids(p, h, "sids2", sids[:6], 57)
    lookup_sids(p, h, "sids_rids", [machine + "-%d" % rid for rid in range(995, 1010)])


@case
def lsa_anonymous(out):
    p = Pipe(out, "lsa_anonymous", "lsarpc", user="", password="")
    h = policy(p)
    if h is not None:
        p.do("query_policy_5", lsad.hLsarQueryInformationPolicy, h, 5)
        lookup_names(p, h, "names_one", ["jsmith"])
        r = lsat.LsarGetUserName()
        r["SystemName"], r["UserName"], r["DomainName"] = NULL, NULL, NULL
        p.send("get_user_name", r)


@case
def samr_server(out):
    p = Pipe(out, "samr_server", "samr")
    s = sam(p)
    p.do("connect2", samr.hSamrConnect2, desiredAccess=MAX)
    p.do("connect1", samr.hSamrConnect, desiredAccess=MAX)
    p.do("enumerate_domains", samr.hSamrEnumerateDomainsInSamServer, s)
    for name in ("NWT-FS01", "Builtin", "NORTHWIND", "nosuch"):
        p.do("lookup_domain_" + name, samr.hSamrLookupDomainInSamServer, s, name)
    p.do("open_domain_bad", samr.hSamrOpenDomain, s, MAX, sid("S-1-5-21-1-2-3"))
    p.do("close_server", samr.hSamrCloseHandle, s)
    p.do("enumerate_closed", samr.hSamrEnumerateDomainsInSamServer, s)


def domain(p, s, name):
    r = p.do("lookup_domain_" + name, samr.hSamrLookupDomainInSamServer, s, name)
    d = r["DomainId"]
    return p.do("open_domain_" + name, samr.hSamrOpenDomain, s, MAX, d)["DomainHandle"], d


def domain_calls(p, d, sid_text):
    for level in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13):
        p.do("domain_info_%d" % level, samr.hSamrQueryInformationDomain, d, level)
    p.do("domain_info2_2", samr.hSamrQueryInformationDomain2, d, 2)
    p.do("users", samr.hSamrEnumerateUsersInDomain, d, userAccountControl=0)
    p.do("users_normal", samr.hSamrEnumerateUsersInDomain, d,
         userAccountControl=samr.USER_NORMAL_ACCOUNT)
    p.do("groups", samr.hSamrEnumerateGroupsInDomain, d)
    p.do("aliases", samr.hSamrEnumerateAliasesInDomain, d)
    for level in (1, 2, 3, 4, 5):
        p.do("display_%d" % level, samr.hSamrQueryDisplayInformation, d,
             displayInformationClass=level)
    p.do("display3_1", samr.hSamrQueryDisplayInformation3, d, displayInformationClass=1)
    p.do("lookup_names", samr.hSamrLookupNamesInDomain, d,
         ["jsmith", "mlopez", "None", "Administrators", "nosuch"])
    p.do("lookup_names_none", samr.hSamrLookupNamesInDomain, d, ["nosuch"])
    p.do("lookup_ids", samr.hSamrLookupIdsInDomain, d, [1000, 1001, 513, 544, 999])
    p.do("lookup_ids_none", samr.hSamrLookupIdsInDomain, d, [999])
    r = samr.SamrRidToSid()
    r["ObjectHandle"], r["Rid"] = d, 1000
    p.send("rid_to_sid", r)
    r = samr.SamrGetAliasMembership()
    r["DomainHandle"] = d
    r["SidArray"]["Count"] = 1
    entry = samr.SAMPR_SID_INFORMATION()
    entry["SidPointer"] = sid(sid_text)
    r["SidArray"]["Sids"].append(entry)
    p.send("alias_membership", r)


@case
def samr_domain(out):
    p = Pipe(out, "samr_domain", "samr")
    s = sam(p)
    d, sid_obj = domain(p, s, "NWT-FS01")
    machine = sid_obj.formatCanonical()
    domain_calls(p, d, machine + "-1000")
    p.do("password_info", samr.hSamrGetUserDomainPasswordInformation, d)
    r = samr.SamrGetDomainPasswordInformation()
    r["Unused"] = NULL
    p.send("domain_password_info", r)
    p.do("close_domain", samr.hSamrCloseHandle, d)


@case
def samr_builtin(out):
    p = Pipe(out, "samr_builtin", "samr")
    s = sam(p)
    b, _ = domain(p, s, "Builtin")
    domain_calls(p, b, "S-1-5-32-544")
    r = p.do("open_alias_544", samr.hSamrOpenAlias, b, MAX, 544)
    if r is not None and r["ErrorCode"] == 0:
        a = r["AliasHandle"]
        p.do("alias_members", samr.hSamrGetMembersInAlias, a)
        for level in (1, 2, 3):
            p.do("alias_info_%d" % level, samr.hSamrQueryInformationAlias, a, level)
    p.do("open_alias_999", samr.hSamrOpenAlias, b, MAX, 999)


@case
def samr_users(out):
    p = Pipe(out, "samr_users", "samr")
    s = sam(p)
    d, _ = domain(p, s, "NWT-FS01")
    for rid in (500, 501, 513, 9999):
        p.do("open_user_%d" % rid, samr.hSamrOpenUser, d, MAX, rid)
    for rid in (1000, 1001):
        r = p.do("open_user_%d" % rid, samr.hSamrOpenUser, d, MAX, rid)
        u = r["UserHandle"]
        for level in (1, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 20, 21):
            p.do("user_%d_info_%d" % (rid, level), samr.hSamrQueryInformationUser, u, level)
            if rid == 1001:
                break
        p.do("user_%d_info2_21" % rid, samr.hSamrQueryInformationUser2, u, 21)
        p.do("user_%d_groups" % rid, samr.hSamrGetGroupsForUser, u)
        p.do("user_%d_password_info" % rid, samr.hSamrGetUserDomainPasswordInformation, u)
    r = p.do("open_group_513", samr.hSamrOpenGroup, d, MAX, 513)
    if r is not None and r["ErrorCode"] == 0:
        g = r["GroupHandle"]
        p.do("group_members", samr.hSamrGetMembersInGroup, g)
        for level in (1, 2, 3, 4):
            p.do("group_info_%d" % level, samr.hSamrQueryInformationGroup, g, level)
    p.do("open_group_999", samr.hSamrOpenGroup, d, MAX, 999)


@case
def samr_anonymous(out):
    p = Pipe(out, "samr_anonymous", "samr", user="", password="")
    r = p.do("connect5", samr.hSamrConnect5, desiredAccess=MAX)
    if r is not None and r["ErrorCode"] == 0:
        s = r["ServerHandle"]
        p.do("enumerate_domains", samr.hSamrEnumerateDomainsInSamServer, s)
        d, _ = domain(p, s, "NWT-FS01")
        p.do("users", samr.hSamrEnumerateUsersInDomain, d, userAccountControl=0)
        p.do("display_1", samr.hSamrQueryDisplayInformation, d, displayInformationClass=1)
        p.do("domain_info_1", samr.hSamrQueryInformationDomain, d, 1)


def server_info(p, level):
    r = srvs.NetrServerGetInfo()
    r["ServerName"], r["Level"] = "\\\\%s\x00" % HOST, level
    p.send("server_info_%d" % level, r)


def session_enum(p, level):
    r = srvs.NetrSessionEnum()
    r["ServerName"], r["ClientName"], r["UserName"] = NULL, NULL, NULL
    r["InfoStruct"]["Level"] = level
    r["InfoStruct"]["SessionInfo"]["tag"] = level
    r["InfoStruct"]["SessionInfo"]["Level%d" % level]["Buffer"] = NULL
    r["PreferedMaximumLength"] = 0xFFFFFFFF
    p.send("session_enum_%d" % level, r)


def srvsvc_calls(p):
    for level in (100, 101, 102, 7):
        server_info(p, level)
    for level in (0, 1, 2, 10, 502):
        session_enum(p, level)


@case
def srvsvc_user(out):
    srvsvc_calls(Pipe(out, "srvsvc_user", "srvsvc"))


@case
def srvsvc_anonymous(out):
    srvsvc_calls(Pipe(out, "srvsvc_anonymous", "srvsvc", user="", password=""))


@case
def spoolss_user(out):
    p = Pipe(out, "spoolss_user", "spoolss")
    for level in (1, 2):
        r = rprn.RpcEnumPrinters()
        r["Flags"], r["Name"], r["Level"] = rprn.PRINTER_ENUM_LOCAL, NULL, level
        r["pPrinterEnum"], r["cbBuf"] = NULL, 0
        p.send("enum_printers_%d" % level, r)


def enumerations(p):
    for level in (0, 1):
        p.do("disk_enum_%d" % level, srvs.hNetrServerDiskEnum, level)
        p.do("connection_enum_%d" % level, srvs.hNetrConnectionEnum, "public\x00", level)
    for level in (2, 3):
        p.do("file_enum_%d" % level, srvs.hNetrFileEnum, NULL, NULL, level)
    p.do("remote_tod", srvs.hNetrRemoteTOD)


@case
def enumerations_user(out):
    enumerations(Pipe(out, "enumerations_user", "srvsvc"))


@case
def enumerations_anonymous(out):
    enumerations(Pipe(out, "enumerations_anonymous", "srvsvc", user="", password=""))


def workstation_users(p):
    for level in (0, 1):
        p.do("wksta_user_enum_%d" % level, wkst.hNetrWkstaUserEnum, level)


@case
def wksta_users_user(out):
    workstation_users(Pipe(out, "wksta_users_user", "wkssvc"))


@case
def wksta_users_anonymous(out):
    workstation_users(Pipe(out, "wksta_users_anonymous", "wkssvc", user="", password=""))


PRIVILEGE_NAMES = [
    "SeMachineAccountPrivilege", "SeTakeOwnershipPrivilege", "SeBackupPrivilege",
    "SeRestorePrivilege", "SeRemoteShutdownPrivilege", "SePrintOperatorPrivilege",
    "SeAddUsersPrivilege", "SeDiskOperatorPrivilege", "SeSecurityPrivilege",
    "SeSystemtimePrivilege", "SeShutdownPrivilege", "SeDebugPrivilege",
    "SeSystemEnvironmentPrivilege", "SeSystemProfilePrivilege",
    "SeProfileSingleProcessPrivilege", "SeIncreaseBasePriorityPrivilege",
    "SeLoadDriverPrivilege", "SeCreatePagefilePrivilege", "SeIncreaseQuotaPrivilege",
    "SeChangeNotifyPrivilege", "SeUndockPrivilege", "SeManageVolumePrivilege",
    "SeImpersonatePrivilege", "SeCreateGlobalPrivilege", "SeEnableDelegationPrivilege",
]


def privilege_value(p, h, name, label):
    r = lsad.LsarLookupPrivilegeValue()
    r["PolicyHandle"], r["Name"] = h, name
    p.send(label, r)


def display_name(p, h, name, label, language=0):
    r = lsad.LsarLookupPrivilegeDisplayName()
    r["PolicyHandle"], r["Name"] = h, name
    r["ClientLanguage"], r["ClientSystemDefaultLanguage"] = language, language
    p.send(label, r)


def account_rights(p, h, text, label):
    r = lsad.LsarEnumerateAccountRights()
    r["PolicyHandle"], r["AccountSid"] = h, sid(text)
    p.send(label, r)


def enum_privileges(p, h, context, length, label):
    r = lsad.LsarEnumeratePrivileges()
    r["PolicyHandle"], r["EnumerationContext"] = h, context
    r["PreferedMaximumLength"] = length
    p.send(label, r)


@case
def lsa_privileges(out):
    p = Pipe(out, "lsa_privileges", "lsarpc")
    h = policy(p)
    machine = account_sid(p, h)
    enum_privileges(p, h, 0, 0xFFFF, "enumerate")
    for context, length in ((0, 0), (0, 40), (3, 0x1000), (8, 0x1000), (9, 0x1000),
                            (100, 0x1000)):
        enum_privileges(p, h, context, length, "enumerate_%d_%d" % (context, length))
    for n, name in enumerate(PRIVILEGE_NAMES):
        privilege_value(p, h, name, "value_%d" % n)
        display_name(p, h, name, "display_%d" % n)
    privilege_value(p, h, "sebackupprivilege", "value_lower")
    privilege_value(p, h, "SeNoSuchPrivilege", "value_unknown")
    display_name(p, h, "SeNoSuchPrivilege", "display_unknown")
    display_name(p, h, "SeBackupPrivilege", "display_german", 0x407)
    for text in ("S-1-5-32-550", "S-1-5-32-548", "S-1-5-32-551", "S-1-5-32-549",
                 "S-1-5-32-544", "S-1-1-0", "S-1-5-32-545", "S-1-5-18", machine + "-1000",
                 "S-1-5-21-1-2-3-4"):
        account_rights(p, h, text, "rights_" + text.replace(machine, "machine"))
    for info in (1, 4, 7, 0, 8):
        r = lsad.LsarQuerySecurityObject()
        r["PolicyHandle"], r["SecurityInformation"] = h, info
        p.send("security_%d" % info, r)
    r = lsad.LsarOpenAccount()
    r["PolicyHandle"], r["AccountSid"], r["DesiredAccess"] = h, sid("S-1-5-32-544"), MAX
    p.send("open_account", r)
    p.do("close_policy", lsad.hLsarClose, h)
    enum_privileges(p, h, 0, 0xFFFF, "enumerate_closed")


@case
def lsa_privileges_anonymous(out):
    p = Pipe(out, "lsa_privileges_anonymous", "lsarpc", user="", password="")
    h = policy(p)
    if h is not None:
        enum_privileges(p, h, 0, 0xFFFF, "enumerate")
        privilege_value(p, h, "SeBackupPrivilege", "value")
        display_name(p, h, "SeBackupPrivilege", "display")
        account_rights(p, h, "S-1-5-32-544", "rights")
        r = lsad.LsarQuerySecurityObject()
        r["PolicyHandle"], r["SecurityInformation"] = h, 4
        p.send("security", r)
        r = lsad.LsarOpenAccount()
        r["PolicyHandle"], r["AccountSid"], r["DesiredAccess"] = h, sid("S-1-5-32-544"), MAX
        p.send("open_account", r)


def sticky(p, label, level, server=NULL, length=0xFFFFFFFF, resume=0):
    r = srvs.NetrShareEnumSticky()
    r["ServerName"] = server
    r["InfoStruct"]["Level"] = level
    r["InfoStruct"]["ShareInfo"]["tag"] = level
    r["InfoStruct"]["ShareInfo"]["Level%d" % level]["Buffer"] = NULL
    r["PreferedMaximumLength"] = length
    r["ResumeHandle"] = resume
    p.send(label, r)


def enum_all(p, label, level, resume=0, length=0xFFFFFFFF):
    r = srvs.NetrShareEnum()
    r["ServerName"] = NULL
    r["InfoStruct"]["Level"] = level
    r["InfoStruct"]["ShareInfo"]["tag"] = level
    r["InfoStruct"]["ShareInfo"]["Level%d" % level]["Buffer"] = NULL
    r["PreferedMaximumLength"] = length
    r["ResumeHandle"] = resume
    p.send(label, r)


def shares(p):
    for level in (0, 1, 2, 501, 502):
        enum_all(p, "all_%d" % level, level)
    for resume in (1, 3, 4, 9):
        enum_all(p, "all_1_resume_%d" % resume, 1, resume=resume)
    enum_all(p, "all_1_short", 1, length=1)
    for level in (0, 1, 2, 502):
        sticky(p, "sticky_%d" % level, level)
    sticky(p, "sticky_1_short", 1, length=1)
    sticky(p, "sticky_1_resume_9", 1, resume=9)
    sticky(p, "sticky_1_named", 1, server="FS01\x00")
    sticky(p, "sticky_1_resume", 1, resume=2)
    for level in (501, 1005):
        try:
            sticky(p, "sticky_%d" % level, level)
        except Exception as e:
            print("  sticky %d: %s" % (level, e), file=sys.stderr)


@case
def shares_sticky(out):
    shares(Pipe(out, "shares_sticky", "srvsvc"))


@case
def shares_sticky_anonymous(out):
    shares(Pipe(out, "shares_sticky_anonymous", "srvsvc", user="", password=""))


@case
def lsa_account_handles(out):
    p = Pipe(out, "lsa_account_handles", "lsarpc")
    h = policy(p)
    for label, text in (("open_admins", "S-1-5-32-544"), ("open_everyone", "S-1-1-0"),
                        ("open_users", "S-1-5-32-545")):
        r = lsad.LsarOpenAccount()
        r["PolicyHandle"], r["AccountSid"], r["DesiredAccess"] = h, sid(text), MAX
        answer = p.do(label, lambda dce, r=r: dce.request(r))
        if answer is None:
            continue
        account = answer["AccountHandle"]
        e = lsad.LsarEnumeratePrivilegesAccount()
        e["AccountHandle"] = account
        p.send(label + "_privileges", e)
        g = lsad.LsarGetSystemAccessAccount()
        g["AccountHandle"] = account
        p.send(label + "_system_access", g)
        p.do(label + "_close", lsad.hLsarClose, account)
    r = lsad.LsarOpenAccount()
    r["PolicyHandle"], r["AccountSid"], r["DesiredAccess"] = h, sid("S-1-5-32-544"), 1
    p.send("open_view_only", r)


UNIX_SIDS = ["S-1-5-18", "S-1-5-11", "S-1-3-0", "S-1-22-1-1000", "S-1-22-1-0",
             "S-1-22-2-0", "S-1-22-2-1000", "S-1-22-1-99999", "S-1-22-2-99999",
             "S-1-5-32-1", "S-1-5-80-0", "S-1-16-12288", "S-1-5-21-1-2-3-500", "S-1-3-1",
             "S-1-22-1-1001"]


@case
def lsa_unix_sids(out):
    p = Pipe(out, "lsa_unix_sids", "lsarpc")
    h = policy(p)
    for n in range(0, len(UNIX_SIDS), 4):
        lookup_sids(p, h, "sids_%d" % n, UNIX_SIDS[n:n + 4])
    lookup_sids(p, h, "sids_all", UNIX_SIDS)
    for name in ("Creator Owner", "Unix Group\\root", "Unix User\\99999", "root", "finance"):
        lookup_names(p, h, "name_" + name, [name])


@case
def samr_guest(out):
    p = Pipe(out, "samr_guest", "samr")
    s = sam(p)
    found = p.do("lookup_domain", samr.hSamrLookupDomainInSamServer, s, "NWT-FS01")
    d = p.do("open_domain", samr.hSamrOpenDomain, s, domainId=found["DomainId"])["DomainHandle"]
    p.do("lookup_names", samr.hSamrLookupNamesInDomain, d, ["nobody"])
    p.do("lookup_names_two", samr.hSamrLookupNamesInDomain, d, ["jsmith", "nobody"])
    p.do("lookup_names_none", samr.hSamrLookupNamesInDomain, d, ["none"])
    p.do("lookup_rids", samr.hSamrLookupIdsInDomain, d, [501, 513, 1000])
    u = p.do("open_guest", samr.hSamrOpenUser, d, samr.MAXIMUM_ALLOWED, 501)
    if u is None:
        return
    u = u["UserHandle"]
    for level in (21, 16, 3, 7, 5, 1, 8):
        p.do("query_guest_%d" % level, samr.hSamrQueryInformationUser2, u, level)
    p.do("groups_guest", samr.hSamrGetGroupsForUser, u)


@case
def samr_writes(out):
    p = Pipe(out, "samr_writes", "samr")
    s = sam(p)
    found = p.do("lookup_domain", samr.hSamrLookupDomainInSamServer, s, "NWT-FS01")
    d = p.do("open_domain", samr.hSamrOpenDomain, s, domainId=found["DomainId"])["DomainHandle"]
    for label, name, kind in (("create_user", "backup_adm", samr.USER_NORMAL_ACCOUNT),
                              ("create_machine", "WKS01$", samr.USER_WORKSTATION_TRUST_ACCOUNT)):
        r = samr.SamrCreateUser2InDomain()
        r["DomainHandle"], r["Name"], r["AccountType"] = d, name, kind
        r["DesiredAccess"] = samr.MAXIMUM_ALLOWED
        p.send(label, r)
    u = p.do("open_user", samr.hSamrOpenUser, d, samr.MAXIMUM_ALLOWED, 1000)["UserHandle"]
    r = samr.SamrSetInformationUser2()
    r["UserHandle"] = u
    r["UserInformationClass"] = samr.USER_INFORMATION_CLASS.UserControlInformation
    r["Buffer"]["tag"] = samr.USER_INFORMATION_CLASS.UserControlInformation
    r["Buffer"]["Control"]["UserAccountControl"] = samr.USER_NORMAL_ACCOUNT
    p.send("set_control", r)


@case
def share_info_501(out):
    p = Pipe(out, "share_info_501", "srvsvc")
    for name in ("public", "IPC$", "print$", "jsmith", "nosuch"):
        p.do("get_501_" + name, srvs.hNetrShareGetInfo, name + "\x00", 501)
    for level in (0, 1, 2, 502, 1005):
        p.do("get_%d_nosuch" % level, srvs.hNetrShareGetInfo, "nosuch\x00", level)


ACCESS_MASKS = [0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800,
                0x1000, 0x00010000, 0x00020000, 0x00040000, 0x00080000, 0x01000000,
                0x02000000, 0x02000001, 0x10000000, 0x20000000, 0x40000000, 0x80000000,
                0x000F000F, 0x00020801, 0x000F0FFF]


@case
def lsa_access(out):
    p = Pipe(out, "lsa_access", "lsarpc")
    h = policy(p)
    for mask in ACCESS_MASKS:
        r = lsad.LsarOpenAccount()
        r["PolicyHandle"], r["AccountSid"], r["DesiredAccess"] = h, sid("S-1-5-32-544"), mask
        answer = p.do("account_%08x" % mask, lambda dce, r=r: dce.request(r))
        if answer is not None:
            p.do("account_%08x_close" % mask, lsad.hLsarClose, answer["AccountHandle"])
    for mask in ACCESS_MASKS:
        h2 = p.do("policy_%08x" % mask, lsad.hLsarOpenPolicy2, mask)
        if h2 is not None:
            p.do("policy_%08x_close" % mask, lsad.hLsarClose, h2["PolicyHandle"])


@case
def winreg_enum_without_class(out):
    p = Pipe(out, "winreg_enum_without_class", "winreg")
    h = p.do("open_local_machine", rrp.hOpenLocalMachine)["phKey"]
    for label, name, index in (("enum_hklm", "HKLM\x00", 0), ("enum_empty", "", 0),
                               ("enum_far", "HKLM\x00", 40)):
        r = rrp.BaseRegEnumKey()
        r["hKey"], r["dwIndex"], r["lpNameIn"] = h, index, name
        r["lpClassIn"], r["lpftLastWriteTime"] = NULL, NULL
        p.send(label, r)


def main():
    out = []
    for fn in CASES:
        if ONLY and not any(fn.__name__.startswith(o) for o in ONLY):
            continue
        print(fn.__name__, file=sys.stderr)
        try:
            fn(out)
        except Exception as e:
            print("  case stopped: %r" % e, file=sys.stderr)
        # A case's connections are closed before the next, so the server counts only its own.
        while OPEN_PIPES:
            try:
                OPEN_PIPES.pop().dce.disconnect()
            except Exception as e:
                print("  disconnect: %r" % e, file=sys.stderr)
        time.sleep(1)
    with open(OUT, "w") as f:
        json.dump({"cases": out}, f, indent=1)
    print("%d cases, %d steps -> %s" % (len(out), sum(len(c["steps"]) for c in out), OUT))


main()
