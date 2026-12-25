#!/usr/bin/env python3
"""Records SMB1 conversations with the lab reference started with `server min protocol = NT1`.

    python3 smb1_probe.py HOST PORT OUT.json [case names]

Each case is one connection. A step is one request as sent (from the SMB header on) and the
responses that came back for it. `subs` lists the offsets of the request that held a FID or
search handle of an earlier response, `new` the offsets of a response that returned one.
The NTLM exchange is Impacket's; nothing else of it is used.
"""

import json
import socket
import struct
import sys

from impacket import ntlm
from impacket.spnego import SPNEGO_NegTokenInit, SPNEGO_NegTokenResp, TypesMech

HOST, PORT = "", 0
FLAGS2 = 0xC801  # unicode, NT status, extended security, long names
USERS = {"jsmith": "Northwind2026!", "mlopez": "Welcome123"}

NEGOTIATE, SESSION_SETUP, TREE_CONNECT, TREE_DISCONNECT, LOGOFF = 0x72, 0x73, 0x75, 0x71, 0x74
NT_CREATE, READ, WRITE, CLOSE, ECHO = 0xA2, 0x2E, 0x2F, 0x04, 0x2B
TRANS, TRANS2, FIND_CLOSE2, NT_TRANSACT, LOCKING = 0x25, 0x32, 0x34, 0xA0, 0x24
CREATE_DIRECTORY, DELETE_DIRECTORY, DELETE, RENAME, CHECK_DIRECTORY = 0x00, 0x01, 0x06, 0x07, 0x10

GENERIC_READ, GENERIC_WRITE, DELETE_ACCESS = 0x80000000, 0x40000000, 0x00010000
READ_CONTROL, READ_ATTR, RW = 0x00020000, 0x80, 0x0012019F
OPEN, CREATE_NEW, OVERWRITE_IF, OPEN_IF = 1, 2, 5, 3
DIR_FILE, NON_DIR_FILE, DELETE_ON_CLOSE = 0x1, 0x40, 0x1000


def u16(s):
    return s.encode("utf-16-le")


class Conn:
    def __init__(self):
        self.sock = socket.create_connection((HOST, PORT), 10)
        self.sock.settimeout(10)
        self.uid = 0
        self.tid = 0
        self.mid = 0

    def recv_exact(self, n):
        out = b""
        while len(out) < n:
            got = self.sock.recv(n - len(out))
            if not got:
                raise EOFError
            out += got
        return out

    def recv(self):
        while True:
            head = self.recv_exact(4)
            body = self.recv_exact(int.from_bytes(head[1:], "big"))
            if head[0] == 0:
                return body

    def send(self, msg):
        self.sock.sendall(len(msg).to_bytes(4, "big") + msg)


class Case:
    def __init__(self, name, out):
        self.name = name
        self.steps = []
        self.handles = {}
        self.counter = [0]
        self.index = 0
        out.append({"case": name, "steps": self.steps})
        self.c = Conn()

    def another(self, index=1):
        """A second connection of the same case: its steps carry `conn`."""
        o = Case.__new__(Case)
        o.name, o.steps, o.handles, o.counter = self.name, self.steps, self.handles, self.counter
        o.index = index
        o.c = Conn()
        return o

    def header(self, command, flags2=FLAGS2, tid=None, uid=None):
        self.c.mid += 1
        return struct.pack("<4sBIBHHQHHHHH", b"\xffSMB", command, 0, 0x18, flags2, 0, 0, 0,
                           self.c.tid if tid is None else tid, 0x1234,
                           self.c.uid if uid is None else uid, self.c.mid)

    def message(self, command, words=b"", data=b"", **kw):
        assert len(words) % 2 == 0
        return (self.header(command, **kw) + bytes([len(words) // 2]) + words
                + struct.pack("<H", len(data)) + data)

    def op(self, label, msg, subs=(), new=(), replies=1):
        """Sends `msg`; `subs` are (offset, handle) pairs, `new` are (offset, name) pairs of
        the response that give a handle a name."""
        # A request on a handle that an earlier step did not get is not sent.
        if any(name not in self.handles for _, name in subs):
            return None
        msg = bytearray(msg)
        used = []
        for at, name in subs:
            index, value = self.handles[name]
            msg[at:at + 2] = struct.pack("<H", value)
            used.append([at, index])
        self.c.send(bytes(msg))
        resp = []
        for _ in range(replies):
            try:
                resp.append(self.c.recv())
            except (EOFError, socket.timeout):
                break
        made = []
        if resp and struct.unpack_from("<I", resp[0], 5)[0] == 0:
            for at, name in new:
                value = struct.unpack_from("<H", resp[0], at)[0]
                self.handles[name] = (self.counter[0], value)
                made.append([at, self.counter[0]])
                self.counter[0] += 1
        step = {"label": label, "cmd": msg[4], "req": bytes(msg).hex(),
                "resp": [r.hex() for r in resp], "subs": used, "new": made}
        if self.index:
            step["conn"] = self.index
        self.steps.append(step)
        return resp[0] if resp else None

    # -- session -----------------------------------------------------------------------------
    def negotiate(self, dialects=("NT LM 0.12",), flags2=FLAGS2, label="negotiate"):
        data = b"".join(b"\x02" + d.encode() + b"\x00" for d in dialects)
        return self.op(label, self.message(NEGOTIATE, b"", data, flags2=flags2))

    def session_setup_message(self, token):
        words = struct.pack("<BBHHHHIHII", 0xFF, 0, 0, 16644, 50, 1, 0, len(token), 0, 0x800000D4)
        pos = 32 + 1 + len(words) + 2 + len(token)
        data = token + (b"\x00" if pos % 2 else b"") + u16("Unix\x00") + u16("Samba\x00")
        return self.message(SESSION_SETUP, words, data)

    def session_setup(self, user, password=None, label="session"):
        password = USERS.get(user, "") if password is None else password
        type1 = ntlm.getNTLMSSPType1("", "", signingRequired=False, use_ntlmv2=True)
        init = SPNEGO_NegTokenInit()
        init["MechTypes"] = [TypesMech["NTLMSSP - Microsoft NTLM Security Support Provider"]]
        init["MechToken"] = type1.getData()
        r = self.op(label + "_1", self.session_setup_message(init.getData()))
        if r is None or struct.unpack_from("<I", r, 5)[0] != 0xC0000016:
            return r
        self.c.uid = struct.unpack_from("<H", r, 28)[0]
        length = struct.unpack_from("<H", r, 32 + 1 + 6)[0]
        blob = r[32 + 1 + 8 + 2:][:length]
        type2 = SPNEGO_NegTokenResp(blob)["ResponseToken"]
        type3, _ = ntlm.getNTLMSSPType3(type1, type2, user, password, "NORTHWIND", "", "",
                                        use_ntlmv2=True)
        resp = SPNEGO_NegTokenResp()
        resp["ResponseToken"] = type3.getData()
        r = self.op(label + "_2", self.session_setup_message(resp.getData()))
        return r

    def tree(self, share, service="?????", label=None):
        words = struct.pack("<BBHHH", 0xFF, 0, 0, 0x0008, 1)
        pos = 32 + 1 + len(words) + 2 + 1
        data = b"\x00" + (b"\x00" if pos % 2 else b"")
        data += u16("\\\\%s\\%s\x00" % (HOST, share)) + service.encode() + b"\x00"
        r = self.op(label or "tree_" + share, self.message(TREE_CONNECT, words, data, tid=0))
        if r is not None and struct.unpack_from("<I", r, 5)[0] == 0:
            self.c.tid = struct.unpack_from("<H", r, 24)[0]
        return r

    def start(self, share="finance", user="jsmith"):
        self.negotiate()
        self.session_setup(user)
        self.tree(share)

    # -- files -------------------------------------------------------------------------------
    def create(self, name, label, access=RW, disposition=OPEN, options=NON_DIR_FILE,
               share=7, attributes=0, handle=None, flags=0, path_pad=True):
        raw = u16(name)
        words = struct.pack("<BBHBHIIIQIIIIIB", 0xFF, 0, 0, 0, len(raw), flags, 0, access, 0,
                            attributes, share, disposition, options, 2, 0)
        data = b"\x00" + raw + b"\x00\x00"
        r = self.op(label, self.message(NT_CREATE, words, data),
                    new=[(38, handle or label)])
        return r

    def read(self, handle, label, offset=0, count=1024, extra=()):
        words = struct.pack("<BBHHIHHIHI", 0xFF, 0, 0, 0, offset, count, count, 0, 0, 0)
        return self.op(label, self.message(READ, words), subs=[(37, handle)])

    def write(self, handle, label, data, offset=0, mode=0):
        words = struct.pack("<BBHHIIHHHHHI", 0xFF, 0, 0, 0, offset, 0, mode, 0, 0, len(data),
                            32 + 1 + 28 + 2 + 1, 0)
        return self.op(label, self.message(WRITE, words, b"\x00" + data), subs=[(37, handle)])

    def close(self, handle, label):
        words = struct.pack("<HI", 0, 0)
        return self.op(label, self.message(CLOSE, words), subs=[(33, handle)])

    def trans2(self, sub, params, data, label, subs=(), new=(), max_data=0xFFFF, max_param=16,
               name=b"\x00"):
        wc = 15
        head = 32 + 1 + 2 * wc + 2
        pad1 = (4 - (head + len(name)) % 4) % 4
        param_at = head + len(name) + pad1
        pad2 = (4 - (param_at + len(params)) % 4) % 4 if data else 0
        data_at = param_at + len(params) + pad2
        words = struct.pack("<HHHHBBHIHHHHHBBH", len(params), len(data), max_param, max_data, 0,
                            0, 0, 0, 0, len(params), param_at, len(data), data_at if data else 0,
                            1, 0, sub)
        body = name + b"\0" * pad1 + params + b"\0" * pad2 + data
        real_subs = [(param_at + off, h) for off, h in subs]
        return self.op(label, self.message(TRANS2, words, body), subs=real_subs, new=new)

    def find_first(self, pattern, level, label, count=512, flags=0x0006, attrs=0x0016,
                   handle=None, max_data=0xFFFF):
        params = struct.pack("<HHHHI", attrs, count, flags, level, 0) + u16(pattern + "\x00")
        # The SID is the first parameter of the response.
        r = self.trans2(1, params, b"", label, max_data=max_data, max_param=10)
        if r is not None and struct.unpack_from("<I", r, 5)[0] == 0 and r[32] >= 10:
            at = struct.unpack_from("<H", r, 32 + 1 + 8)[0]
            name = handle or label
            self.handles[name] = (self.counter[0], struct.unpack_from("<H", r, at)[0])
            self.steps[-1]["new"] = [[at, self.counter[0]]]
            self.counter[0] += 1
        return r

    def find_next(self, handle, level, label, count=512, flags=0x0006, name=""):
        params = struct.pack("<HHHIH", 0, count, level, 0, flags) + u16(name + "\x00")
        return self.trans2(2, params, b"", label, subs=[(0, handle)], max_param=8)

    def find_close(self, handle, label):
        return self.op(label, self.message(FIND_CLOSE2, struct.pack("<H", 0)), subs=[(33, handle)])

    def query_fs(self, level, label, max_data=4096):
        return self.trans2(3, struct.pack("<H", level), b"", label, max_data=max_data,
                           max_param=0)

    def query_path(self, name, level, label, max_data=4096):
        params = struct.pack("<HI", level, 0) + u16(name + "\x00")
        return self.trans2(5, params, b"", label, max_data=max_data, max_param=2)

    def query_file(self, handle, level, label, max_data=4096):
        params = struct.pack("<HH", 0, level)
        return self.trans2(7, params, b"", label, subs=[(0, handle)], max_data=max_data,
                           max_param=2)

    def set_path(self, name, level, data, label):
        params = struct.pack("<HI", level, 0) + u16(name + "\x00")
        return self.trans2(6, params, data, label, max_data=0, max_param=2)

    def set_file(self, handle, level, data, label):
        params = struct.pack("<HHH", 0, level, 0)
        return self.trans2(8, params, data, label, subs=[(0, handle)], max_data=0, max_param=2)

    def path_command(self, command, label, *names, attrs=0x0016, words=True):
        w = struct.pack("<H", attrs) if words else b""
        head = 32 + 1 + len(w) + 2
        data = b""
        for n in names:
            data += b"\x04"
            if (head + len(data)) % 2:
                data += b"\x00"
            data += u16(n + "\x00")
        return self.op(label, self.message(command, w, data))

    def echo(self, count, label):
        words = struct.pack("<H", count)
        return self.op(label, self.message(ECHO, words, b"ping", tid=0), replies=max(count, 1))

    def simple(self, command, label, words=b"", data=b"", subs=(), **kw):
        return self.op(label, self.message(command, words, data, **kw), subs=subs)


CASES = []


def case(f):
    CASES.append(f)
    return f


def clean(*names):
    """Removes leftovers on a connection of its own, unrecorded."""
    c = Case("clean", [])
    c.start()
    for n in names:
        directory = n.endswith("/")
        n = n.rstrip("/")
        if directory:
            c.path_command(DELETE_DIRECTORY, "x", n, words=False)
        else:
            c.path_command(DELETE, "x", n)
    c.c.sock.close()


@case
def session(out):
    c = Case("session", out)
    c.negotiate(("PC NETWORK PROGRAM 1.0", "LANMAN1.0", "NT LM 0.12"))
    c.session_setup("jsmith")
    c.tree("finance")
    c.tree("public", "A:", "tree_public_a")
    c.tree("IPC$", "IPC", "tree_ipc")
    c.tree("nosuch", label="tree_nosuch")
    c.tree("jsmith", label="tree_home")
    c.tree("mlopez", label="tree_other_home")
    c.tree("public", "IPC", "tree_wrong_service")
    c.echo(1, "echo_1")
    c.echo(3, "echo_3")
    c.echo(0, "echo_0")
    c.simple(TREE_DISCONNECT, "tree_disconnect", tid=c.c.tid)
    c.simple(TREE_DISCONNECT, "tree_disconnect_again", tid=c.c.tid)
    c.simple(LOGOFF, "logoff", struct.pack("<BBH", 0xFF, 0, 0))
    c.simple(TREE_CONNECT, "tree_after_logoff", struct.pack("<BBHHH", 0xFF, 0, 0, 0, 1),
             b"\x00" + u16("\\\\x\\public\x00") + b"?????\x00", tid=0)


@case
def session_denied(out):
    c = Case("session_denied", out)
    c.negotiate()
    c.session_setup("jsmith", "wrong")
    c.tree("finance")
    d = Case("session_guest", out)
    d.negotiate()
    d.session_setup("nobody-here", "x")
    d.tree("public")
    d.tree("finance")
    e = Case("session_mlopez", out)
    e.negotiate()
    e.session_setup("mlopez")
    e.tree("finance")
    e.tree("public")


@case
def files(out):
    clean("p1.txt", "p1r.txt", "pdir\\a.txt", "pdir/", "pdir2/")
    c = Case("files", out)
    c.start()
    c.create("2026\\revenue.csv", "open_revenue", access=GENERIC_READ, handle="r")
    c.read("r", "read_revenue")
    c.read("r", "read_past", offset=10000, count=10)
    c.read("r", "read_partial", offset=4, count=6)
    for level in (0x0101, 0x0102, 0x0103, 0x0104, 0x0107, 0x0109, 0x010B, 1004, 1005, 1006, 1008,
                  1018, 1022):
        c.query_file("r", level, "qfile_%04x" % level)
    c.query_path("\\2026\\revenue.csv", 0x0101, "qpath_basic")
    c.query_path("\\2026\\revenue.csv", 0x0107, "qpath_all")
    c.query_path("\\2026", 0x0102, "qpath_dir_standard")
    c.query_path("\\missing.txt", 0x0101, "qpath_missing")
    c.query_path("\\2026\\revenue.csv", 0x0999, "qpath_bad_level")
    c.close("r", "close_revenue")
    c.read("r", "read_closed")
    c.close("r", "close_closed")
    c.create("missing.txt", "open_missing")
    c.create("2026", "open_dir_as_file")
    c.create("2026\\revenue.csv", "create_existing", disposition=CREATE_NEW)
    c.create("nodir\\x.txt", "open_no_dir")
    c.create("a*b.txt", "open_wildcard", disposition=CREATE_NEW)
    c.create("p1.txt", "new_file", disposition=CREATE_NEW, handle="n")
    c.write("n", "write_hello", b"hello world")
    c.write("n", "write_at", b"SMB1", offset=6)
    c.read("n", "read_back")
    c.query_file("n", 0x0101, "new_basic")
    c.query_file("n", 0x0102, "new_standard")
    c.set_file("n", 0x0104, struct.pack("<Q", 5), "set_eof")
    c.query_file("n", 0x0102, "after_eof")
    c.set_file("n", 0x0103, struct.pack("<Q", 100), "set_allocation")
    c.set_file("n", 0x0101, struct.pack("<QQQQII", 0, 0, 130000000000000000, 0, 0x20, 0),
               "set_basic")
    c.query_file("n", 0x0101, "after_basic")
    c.set_file("n", 0x0999, b"\0" * 8, "set_bad_level")
    c.close("n", "close_new")
    c.path_command(RENAME, "rename", "p1.txt", "p1r.txt")
    c.path_command(RENAME, "rename_missing", "p1.txt", "p1x.txt")
    c.path_command(RENAME, "rename_exists", "p1r.txt", "2026\\revenue.csv")
    c.path_command(CREATE_DIRECTORY, "mkdir", "pdir", words=False)
    c.path_command(CREATE_DIRECTORY, "mkdir_again", "pdir", words=False)
    c.path_command(CHECK_DIRECTORY, "check_dir", "pdir", words=False)
    c.path_command(CHECK_DIRECTORY, "check_file", "p1r.txt", words=False)
    c.path_command(CHECK_DIRECTORY, "check_missing", "nodir", words=False)
    c.create("pdir\\a.txt", "new_in_dir", disposition=CREATE_NEW, handle="a")
    c.path_command(DELETE_DIRECTORY, "rmdir_full", "pdir", words=False)
    c.close("a", "close_a")
    c.path_command(DELETE, "delete_a", "pdir\\a.txt")
    c.path_command(DELETE, "delete_missing", "pdir\\a.txt")
    c.path_command(DELETE_DIRECTORY, "rmdir", "pdir", words=False)
    c.path_command(DELETE, "delete_renamed", "p1r.txt")
    c.create("p2.txt", "delete_on_close", disposition=CREATE_NEW, access=RW | DELETE_ACCESS,
             options=NON_DIR_FILE | DELETE_ON_CLOSE, handle="d")
    c.close("d", "close_delete_on_close")
    c.create("p2.txt", "gone")


@case
def find(out):
    clean()
    c = Case("find", out)
    c.start()
    c.find_first("\\2026\\*", 0x0104, "find_both", handle="s1")
    for level in (0x0101, 0x0102, 0x0103, 0x0105, 0x0106):
        c.find_first("\\2026\\*", level, "find_%04x" % level)
    c.find_first("\\2026\\*", 0x0001, "find_standard")
    c.find_first("\\2026\\*", 0x0002, "find_ea_size")
    c.find_first("\\2026\\*", 0x0999, "find_bad_level")
    c.find_first("\\nothing*", 0x0104, "find_nothing")
    c.find_first("\\nodir\\*", 0x0104, "find_nodir")
    c.find_first("\\2026\\revenue.csv", 0x0104, "find_one")
    c.find_first("\\*", 0x0104, "find_first_two", count=2, flags=0, handle="s2")
    c.find_next("s2", 0x0104, "find_next", count=2, flags=0)
    c.find_next("s2", 0x0104, "find_next_rest", count=10)
    c.find_next("s2", 0x0104, "find_next_done", count=10)
    c.find_close("s2", "find_close")
    c.find_close("s2", "find_close_again")


@case
def find_handles(out):
    """What an exhausted and an unknown search handle are answered."""
    c = Case("find_handles", out)
    c.start()
    c.handles["bad"] = (999, 0x1234)
    c.find_next("bad", 0x0104, "next_unknown", flags=0)
    c.find_close("bad", "close_unknown")
    c.find_first("\\*", 0x0104, "find_first", count=2, flags=0, handle="s")
    c.find_next("s", 0x0104, "next_1", count=10, flags=0)
    c.find_next("s", 0x0104, "next_2", count=10, flags=0)
    c.find_next("s", 0x0104, "next_3", count=10, flags=0)
    c.find_next("s", 0x0104, "next_4", count=10, flags=0)
    c.find_close("s", "close_open")
    c.find_close("s", "close_closed")
    c.find_next("s", 0x0104, "next_closed", flags=0)
    c.find_first("\\*", 0x0104, "find_first_b", count=2, flags=0, handle="t")
    c.find_first("\\*", 0x0104, "find_first_c", count=2, flags=0, handle="u")
    c.find_close("t", "close_t")
    c.find_close("u", "close_u")
    # One entry left: asked for two, for exactly one, and as many as were left at once.
    c.find_first("\\2026\\*", 0x0104, "first_two_of_three", count=2, flags=0, handle="v")
    c.find_next("v", 0x0104, "two_for_one", count=2, flags=0)
    c.find_next("v", 0x0104, "after_two_for_one", count=2, flags=0)
    c.find_close("v", "close_v")
    c.find_first("\\2026\\*", 0x0104, "first_two_again", count=2, flags=0, handle="w")
    c.find_next("w", 0x0104, "one_for_one", count=1, flags=0)
    c.find_next("w", 0x0104, "after_one_for_one", count=1, flags=0)
    c.find_close("w", "close_w")
    c.find_first("\\2026\\*", 0x0104, "first_three_of_three", count=3, flags=0, handle="y")
    c.find_next("y", 0x0104, "after_exact", count=3, flags=0)
    c.find_close("y", "close_y")
    c.find_first("\\2026\\*", 0x0104, "first_two_for_ten", count=2, flags=0, handle="z")
    c.find_next("z", 0x0104, "ten_for_one", count=10, flags=0)
    c.find_next("z", 0x0104, "after_ten_for_one", count=10, flags=0)
    c.find_close("z", "close_z")
    c.find_first("\\2026\\*", 0x0104, "first_one_of_three", count=1, flags=0, handle="q")
    c.find_next("q", 0x0104, "three_for_two", count=3, flags=0)
    c.find_close("q", "close_q")
    c.find_first("\\2026\\*", 0x0104, "first_two_resume", count=2, flags=0, handle="p")
    c.find_next("p", 0x0104, "from_last", count=10, flags=0x0008)
    c.find_close("p", "close_p")
    c.find_first("\\2026\\*", 0x0104, "first_named", count=2, flags=0, handle="n")
    c.find_next("n", 0x0104, "by_name", count=10, flags=0, name="..")
    c.find_close("n", "close_n")
    c.find_first("\\*", 0x0104, "root_one_of_three", count=1, flags=0, handle="r")
    c.find_next("r", 0x0104, "root_ten_for_two", count=10, flags=0)
    c.find_close("r", "close_r")
    c.find_first("\\2026\\*", 0x0104, "sub_one_of_three", count=1, flags=0, handle="m")
    c.find_next("m", 0x0104, "sub_ten_for_two", count=10, flags=0)
    c.find_close("m", "close_m")


@case
def fs(out):
    c = Case("fs", out)
    c.start()
    for level in (1, 2, 0x0102, 0x0103, 0x0104, 0x0105, 1001, 1003, 1004, 1005, 1007, 1008,
                  0x0200, 0x0999):
        c.query_fs(level, "fs_%04x" % level)
    c.query_fs(0x0105, "fs_small", max_data=4)


@case
def pipes(out):
    c = Case("pipes", out)
    c.start(share="IPC$")
    c.create("\\srvsvc", "open_srvsvc", access=RW, disposition=OPEN, options=0, handle="p")
    bind = bytes.fromhex(
        "05000b03100000004800000001000000b810b810000000000100000000000100"
        "c84f324b7016d30112785a47bf6ee18803000000045d888aeb1cc9119fe808002b10486002000000")
    words = struct.pack("<HHHHBBHIHHHHHBBHH", 0, len(bind), 0, 4280, 0, 0, 0, 0, 0, 0, 0, len(bind),
                        0, 2, 0, 0x0026, 0)
    name = u16("\\PIPE\\\x00")
    head = 32 + 1 + len(words) + 2
    pad0 = head % 2
    data_at = head + pad0 + len(name)
    pad1 = (4 - data_at % 4) % 4
    data_at += pad1
    words = struct.pack("<HHHHBBHIHHHHHBBHH", 0, len(bind), 0, 4280, 0, 0, 0, 0, 0, 0, data_at,
                        len(bind), data_at, 2, 0, 0x0026, 0)
    body = b"\0" * pad0 + name + b"\0" * pad1 + bind
    fid_at = 32 + 1 + 28 + 2
    c.op("transact_bind", c.message(TRANS, words, body), subs=[(fid_at, "p")])
    c.write("p", "write_bind_again", bind)
    c.read("p", "read_bind_ack", count=4280)
    c.query_file("p", 0x0102, "pipe_standard")
    c.close("p", "close_pipe")
    c.create("\\nosuchpipe", "open_nosuch", options=0)


@case
def errors(out):
    c = Case("errors", out)
    c.start()
    c.simple(0x08, "query_information", data=b"\x04" + u16("\\2026\x00"))
    c.simple(0x80, "query_disk")
    c.simple(0x05, "flush", struct.pack("<H", 0xFFFF))
    c.simple(0x11, "process_exit")
    c.simple(0x0A, "old_read", struct.pack("<HHIH", 1, 10, 0, 0))
    c.simple(0x2D, "open_andx", struct.pack("<BBHHHHHIHIII", 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
             b"\x00" + u16("\\2026\\revenue.csv\x00"))
    c.simple(0x81, "search", struct.pack("<HH", 10, 0), b"\x04" + u16("\\*\x00") + b"\x05\x00\x00")
    c.simple(0x99, "unknown_command")
    c.trans2(0x0011, b"", b"", "trans2_unknown")
    c.trans2(0x000D, struct.pack("<I", 0) + u16("x\x00"), b"", "trans2_mkdir")
    c.read("handle0", "read_bad_fid") if "handle0" in c.handles else None
    c.handles["bad"] = (999, 0xBEEF)
    c.read("bad", "read_bad_fid")
    c.close("bad", "close_bad_fid")
    c.query_file("bad", 0x0101, "qfile_bad_fid")
    c.simple(READ, "read_bad_tid",
             struct.pack("<BBHHIHHIHI", 0xFF, 0, 0, 0, 0, 16, 16, 0, 0, 0), tid=0x7777)
    c.simple(READ, "read_bad_uid",
             struct.pack("<BBHHIHHIHI", 0xFF, 0, 0, 0, 0, 16, 16, 0, 0, 0), uid=0x7777)
    c.simple(SESSION_SETUP, "session_short", b"", b"")


@case
def locks_and_security(out):
    clean("p3.txt")
    c = Case("locks_and_security", out)
    c.start()
    c.create("p3.txt", "new_file", disposition=CREATE_NEW, access=RW | DELETE_ACCESS, handle="n")
    c.write("n", "write", b"0123456789")
    words = struct.pack("<BBHHBBIHH", 0xFF, 0, 0, 0, 0, 0, 0, 0, 1)
    lock = struct.pack("<HII", 0x1234, 0, 4)
    c.op("lock", c.message(LOCKING, words, lock), subs=[(37, "n")])
    words = struct.pack("<BBHHBBIHH", 0xFF, 0, 0, 0, 0, 0, 0, 1, 0)
    c.op("unlock", c.message(LOCKING, words, lock), subs=[(37, "n")])
    params = struct.pack("<HHI", 0, 0, 0x0007)
    wc = 19
    head = 32 + 1 + 2 * wc + 2
    pad = (4 - head % 4) % 4
    words = struct.pack("<BHIIIIIIIIBH", 0, 0, len(params), 0, 4, 4096, len(params), head + pad,
                        0, 0, 0, 6)
    c.op("query_security", c.message(NT_TRANSACT, words, b"\0" * pad + params),
         subs=[(head + pad, "n")])
    c.set_file("n", 0x0102, b"\x01", "delete_pending")
    c.close("n", "close")
    c.create("p3.txt", "gone")


@case
def security_of_objects(out):
    """The descriptor NT_TRANSACT reads from the share root, a directory and a file."""
    clean("sec_new.txt", "sec_dir/")
    c = Case("security_of_objects", out)
    c.start()

    def query(handle):
        params = struct.pack("<HHI", 0, 0, 0x0007)
        head = 32 + 1 + 2 * 19 + 2
        pad = (4 - head % 4) % 4
        words = struct.pack("<BHIIIIIIIIBH", 0, 0, len(params), 0, 4, 4096, len(params),
                            head + pad, 0, 0, 0, 6)
        c.op("security_" + handle, c.message(NT_TRANSACT, words, b"\0" * pad + params),
             subs=[(head + pad, handle)])

    for handle, name, options, disposition in (
            ("root", "", DIR_FILE, OPEN), ("dir", "sec_dir", DIR_FILE, CREATE_NEW),
            ("file", "sec_new.txt", NON_DIR_FILE, CREATE_NEW)):
        c.create(name, "open_" + handle, access=0x00120089, options=options,
                 disposition=disposition, handle=handle)
        query(handle)
        c.close(handle, "close_" + handle)
    clean("sec_new.txt", "sec_dir/")


def block(words, data):
    return bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data


def with_andx(words, command, offset):
    """`words` of an AndX command that names the next one."""
    return struct.pack("<BBH", command, 0, offset) + words[4:]


def create_parts(name, at, access=RW, disposition=OPEN, options=NON_DIR_FILE, share=7):
    """Words and data of an NT_CREATE_ANDX whose block starts at `at` of the message."""
    raw = u16(name)
    words = struct.pack("<BBHBHIIIQIIIIIB", 0xFF, 0, 0, 0, len(raw), 0, 0, access, 0, 0, share,
                        disposition, options, 2, 0)
    pad = (at + 1 + len(words) + 2) % 2
    return words, b"\0" * pad + raw + b"\0\0"


def read_words(count=1024):
    return struct.pack("<BBHHIHHIHI", 0xFF, 0, 0, 0xFFFF, 0, count, count, 0, 0, 0)


@case
def chains(out):
    """Two commands in one message."""
    c = Case("chains", out)
    c.start()
    # NT_CREATE_ANDX, then READ_ANDX of what it opens.
    words, data = create_parts("2026\\revenue.csv", 32, access=GENERIC_READ)
    first = len(block(words, data))
    at = 32 + first + first % 2
    words = with_andx(words, READ, at)
    msg = c.header(NT_CREATE) + block(words, data) + b"\0" * (first % 2) + block(read_words(), b"")
    c.op("create_read", msg)
    # The same with a file that is not there: the chain ends at the first command.
    words, data = create_parts("2026\\none.csv", 32, access=GENERIC_READ)
    first = len(block(words, data))
    words = with_andx(words, READ, 32 + first + first % 2)
    msg = c.header(NT_CREATE) + block(words, data) + b"\0" * (first % 2) + block(read_words(), b"")
    c.op("create_missing_read", msg)
    # TREE_CONNECT_ANDX, then NT_CREATE_ANDX on the tree it makes.
    d = Case("chains_tree", out)
    d.negotiate()
    d.session_setup("jsmith")
    words = struct.pack("<BBHHH", 0xFF, 0, 0, 0x0008, 1)
    pos = 32 + 1 + len(words) + 2 + 1
    data = b"\x00" + (b"\x00" if pos % 2 else b"")
    data += u16("\\\\%s\\finance\x00" % HOST) + b"?????\x00"
    first = len(block(words, data))
    at = 32 + first + first % 2
    words = with_andx(words, NT_CREATE, at)
    cw, cd = create_parts("2026\\revenue.csv", at, access=GENERIC_READ)
    msg = d.header(TREE_CONNECT, tid=0) + block(words, data) + b"\0" * (first % 2) + block(cw, cd)
    d.op("tree_create", msg)
    # The same on IPC$, whose answer has no file system name.
    words = struct.pack("<BBHHH", 0xFF, 0, 0, 0x0008, 1)
    data = b"\x00" + (b"\x00" if pos % 2 else b"")
    data += u16("\\\\%s\\IPC$\x00" % HOST) + b"IPC\x00"
    first = len(block(words, data))
    at = 32 + first + first % 2
    words = with_andx(words, NT_CREATE, at)
    cw, cd = create_parts("\\srvsvc", at, access=RW, options=0)
    msg = d.header(TREE_CONNECT, tid=0) + block(words, data) + b"\0" * (first % 2) + block(cw, cd)
    d.op("tree_create_pipe", msg)


def set_attributes(c, handle, attributes, label):
    return c.set_file(handle, 0x0101, struct.pack("<QQQQII", 0, 0, 0, 0, attributes, 0), label)


def listing(c, label, attrs=0x0016, pattern="\\pdel\\*"):
    return c.find_first(pattern, 0x0104, label, attrs=attrs, flags=0x0005, handle="x")


def fill(c, *names):
    for n in names:
        c.create(n, "make " + n, disposition=OVERWRITE_IF, handle="f")
        c.close("f", "made " + n)


CLEAN = ["pdel\\%s" % n for n in (
    "a.tmp", "b.tmp", "c.keep", "h.tmp", "s.tmp", "r.tmp", "r.txt", "w1.txt", "w2.txt",
    "d.txt", "sub\\in.txt", "doc", "sys.tmp", "h.txt", "g.txt", "e.tmp")]


def wipe():
    """Makes the files of the deletion cases writable, then removes them."""
    c = Case("clean", [])
    c.start()
    for n in CLEAN:
        r = c.create(n, "w", access=0x0100 | DELETE_ACCESS, handle="w")
        if r is not None and struct.unpack_from("<I", r, 5)[0] == 0:
            set_attributes(c, "w", 0x80, "x")
            c.close("w", "x")
        c.path_command(DELETE, "x", n)
    for n in ("pdel\\sub", "pdel"):
        c.path_command(DELETE_DIRECTORY, "x", n, words=False)
    c.c.sock.close()


@case
def wildcard_delete(out):
    wipe()
    c = Case("wildcard_delete", out)
    c.start()
    c.path_command(CREATE_DIRECTORY, "mkdir", "pdel", words=False)
    fill(c, "pdel\\a.tmp", "pdel\\b.tmp", "pdel\\c.keep")
    listing(c, "three")
    c.path_command(DELETE, "none_match", "pdel\\*.none")
    c.path_command(DELETE, "question", "pdel\\?.zzz")
    c.path_command(DELETE, "tmp", "pdel\\*.tmp")
    listing(c, "after_tmp")
    c.path_command(DELETE, "tmp_again", "pdel\\*.tmp")
    fill(c, "pdel\\h.tmp", "pdel\\sys.tmp", "pdel\\e.tmp")
    c.create("pdel\\h.tmp", "hide", access=0x0100, handle="h")
    set_attributes(c, "h", 0x02, "hidden")
    c.close("h", "hidden_closed")
    c.create("pdel\\sys.tmp", "systemize", access=0x0100, handle="h")
    set_attributes(c, "h", 0x04, "system")
    c.close("h", "system_closed")
    for attrs in (0, 2, 4, 6, 0x10, 0x16):
        listing(c, "attrs_%02x" % attrs, attrs=attrs)
    c.path_command(DELETE, "tmp_plain", "pdel\\*.tmp", attrs=0)
    listing(c, "after_plain")
    c.path_command(DELETE, "hidden_exact_plain", "pdel\\h.tmp", attrs=0)
    c.path_command(DELETE, "tmp_hidden", "pdel\\*.tmp", attrs=0x0006)
    listing(c, "after_hidden")
    c.path_command(CREATE_DIRECTORY, "mksub", "pdel\\sub", words=False)
    fill(c, "pdel\\sub\\in.txt")
    c.path_command(DELETE, "delete_a_directory", "pdel\\sub")
    c.path_command(DELETE, "star", "pdel\\*")
    listing(c, "after_star")
    c.path_command(DELETE, "star_again", "pdel\\*")
    c.path_command(DELETE, "star_in_missing", "pdel\\nodir\\*")
    c.path_command(DELETE, "clean_in", "pdel\\sub\\in.txt")
    c.path_command(DELETE_DIRECTORY, "rmsub", "pdel\\sub", words=False)


@case
def find_attributes(out):
    wipe()
    c = Case("find_attributes", out)
    c.start()
    c.path_command(CREATE_DIRECTORY, "mkdir", "pdel", words=False)
    c.path_command(CREATE_DIRECTORY, "mksub", "pdel\\sub", words=False)
    fill(c, "pdel\\c.keep", "pdel\\h.txt")
    c.create("pdel\\h.txt", "hide", access=0x0100, handle="h")
    set_attributes(c, "h", 0x02, "hidden")
    c.close("h", "hidden_closed")
    for attrs in (0, 2, 0x10, 0x16):
        listing(c, "attrs_%02x" % attrs, attrs=attrs)
    listing(c, "one_dir_plain", attrs=0, pattern="\\pdel\\sub")
    listing(c, "one_hidden_plain", attrs=0, pattern="\\pdel\\h.txt")
    listing(c, "only_hidden_plain", attrs=0, pattern="\\pdel\\h*")


@case
def open_file_delete(out):
    wipe()
    c = Case("open_file_delete", out)
    c.start()
    c.path_command(CREATE_DIRECTORY, "mkdir", "pdel", words=False)
    fill(c, "pdel\\w1.txt", "pdel\\w2.txt")
    c.create("pdel\\w1.txt", "held", handle="a")
    c.path_command(DELETE, "delete_held", "pdel\\w1.txt")
    c.path_command(RENAME, "rename_held", "pdel\\w1.txt", "pdel\\g.txt")
    listing(c, "after_held")
    c.path_command(DELETE, "delete_star_held", "pdel\\*")
    listing(c, "after_star_held")
    c.close("a", "close_held")
    c.path_command(DELETE, "delete_closed", "pdel\\g.txt")
    c.path_command(DELETE, "delete_closed_w1", "pdel\\w1.txt")
    fill(c, "pdel\\w2.txt")
    c.create("pdel\\w2.txt", "held_alone", share=0, handle="b")
    c.path_command(DELETE, "delete_unshared", "pdel\\w2.txt")
    c.path_command(RENAME, "rename_unshared", "pdel\\w2.txt", "pdel\\g.txt")
    c.close("b", "close_unshared")
    c.create("pdel\\w2.txt", "read_attributes_only", access=READ_ATTR, handle="m")
    c.path_command(DELETE, "delete_attribute_open", "pdel\\w2.txt")
    c.close("m", "close_attribute_open")


@case
def read_only_delete(out):
    wipe()
    c = Case("read_only_delete", out)
    c.start()
    c.path_command(CREATE_DIRECTORY, "mkdir", "pdel", words=False)
    fill(c, "pdel\\r.txt")
    c.create("pdel\\r.txt", "open", access=0x0100 | DELETE_ACCESS, handle="r")
    set_attributes(c, "r", 0x01, "read_only")
    c.set_file("r", 0x0102, b"\x01", "disposition")
    c.set_file("r", 0x03F5, b"\x01", "disposition_passthrough")
    c.close("r", "close")
    c.path_command(DELETE, "delete", "pdel\\r.txt")
    c.create("pdel\\r.txt", "on_close", access=DELETE_ACCESS | 0x80,
             options=NON_DIR_FILE | DELETE_ON_CLOSE, handle="d")
    c.close("d", "close_on_close")
    listing(c, "still")
    c.create("pdel\\r.txt", "again", access=0x0100, handle="a")
    set_attributes(c, "a", 0x80, "writable")
    c.close("a", "close_again")
    c.path_command(DELETE, "delete_writable", "pdel\\r.txt")


@case
def delete_pending(out):
    wipe()
    c = Case("delete_pending", out)
    c.start()
    c.path_command(CREATE_DIRECTORY, "mkdir", "pdel", words=False)
    fill(c, "pdel\\d.txt")
    d = c.another()
    d.negotiate()
    d.session_setup("jsmith")
    d.tree("finance")
    c.create("pdel\\d.txt", "mark", access=RW | DELETE_ACCESS, handle="m")
    c.set_file("m", 0x0102, b"\x01", "pending")
    c.query_file("m", 0x0102, "own_standard")
    c.create("pdel\\d.txt", "same_connection", handle="s")
    d.create("pdel\\d.txt", "other_connection", handle="o")
    d.query_path("\\pdel\\d.txt", 0x0102, "other_query")
    d.path_command(DELETE, "other_delete", "pdel\\d.txt")
    d.path_command(RENAME, "other_rename", "pdel\\d.txt", "pdel\\g.txt")
    listing(d, "other_listing")
    c.set_file("m", 0x0102, b"\x00", "cleared")
    d.create("pdel\\d.txt", "other_after_clear", handle="o")
    d.close("o", "other_closed")
    c.set_file("m", 0x0102, b"\x01", "pending_again")
    c.close("m", "close_marker")
    d.create("pdel\\d.txt", "gone", handle="o")


@case
def rename_into_itself(out):
    wipe()
    c = Case("rename_into_itself", out)
    c.start()
    c.path_command(CREATE_DIRECTORY, "mkdir", "pdel", words=False)
    c.path_command(CREATE_DIRECTORY, "mksub", "pdel\\sub", words=False)
    fill(c, "pdel\\sub\\in.txt")
    c.path_command(RENAME, "child", "pdel\\sub", "pdel\\sub\\x")
    c.path_command(RENAME, "deeper", "pdel", "pdel\\sub\\x")
    c.path_command(RENAME, "onto_itself", "pdel\\sub", "pdel\\sub")
    listing(c, "still", pattern="\\pdel\\sub\\*")


@case
def logoff_unknown(out):
    c = Case("logoff_unknown", out)
    c.start()
    c.simple(LOGOFF, "logoff_unknown_uid", struct.pack("<BBH", 0xFF, 0, 0), uid=0x7777)
    c.create("2026\\revenue.csv", "still_there", access=GENERIC_READ, handle="r")
    c.close("r", "close")
    c.simple(LOGOFF, "logoff", struct.pack("<BBH", 0xFF, 0, 0))
    c.simple(LOGOFF, "logoff_again", struct.pack("<BBH", 0xFF, 0, 0))


def main():
    global HOST, PORT
    HOST, PORT, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    wanted = sys.argv[4:]
    out = []
    failed = 0
    for f in CASES:
        if wanted and f.__name__ not in wanted:
            continue
        try:
            f(out)
        except Exception as e:  # noqa: BLE001 - say which case and keep the others
            failed += 1
            print("case %s: %r" % (f.__name__, e), file=sys.stderr)
            raise
    with open(path, "w") as fh:
        fh.write('{"cases":[\n' + ",\n".join(json.dumps(c, separators=(",", ":")) for c in out
                                            if c["case"] != "clean") + "\n]}\n")
    print("%d cases, %d steps -> %s" % (len(out), sum(len(c["steps"]) for c in out), path))
    return failed


if __name__ == "__main__":
    sys.exit(main())
