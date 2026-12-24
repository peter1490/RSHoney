"""The second session of probe cases (see probe.py): what the first session left open. Run with
`PROBE_CASES=cases2 python3 probe.py HOST PORT OUT.json`.

Hard links, extended attributes and descriptors set by a client, share modes, oplocks, leases and
their breaks, MAXIMUM_ALLOWED, notification details, control codes by target, durable handles and
the NDR64 bind. Names start with the category, as in cases.py. Lab use only.
"""
import struct
import time

from cases import _named
from probe import *  # noqa: F401,F403

DIRF = DIR_FILE
OPLOCK_BREAK_CMD = 18
CLIENT_B = b"\x22" * 16
CLIENT_C = b"\x33" * 16
NEW_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302)
ALL_FIDS = b"\xff" * 16

# Access bits that probe.py does not name.
READ_EA_BIT, WRITE_EA_BIT = 0x8, 0x10
GENERIC_READ, GENERIC_WRITE, GENERIC_ALL = 0x80000000, 0x40000000, 0x10000000


def link_info(name, replace=0, root=0, length=None):
    n = u16(name)
    return struct.pack("<B7xQI", replace, root, len(n) if length is None else length) + n


def adopt(p, r):
    """Registers the FileId of a successful CREATE answered through send_async or final."""
    if isinstance(r, dict) and r["status"] == 0:
        h = len(p.handles)
        fid = r["body"][64:80]
        p.handles.append(fid)
        # The step that holds the response, which need not be the last one recorded.
        for step in reversed(p.steps):
            if bytes.fromhex(step.get("resp", ""))[64:80] == fid:
                step["new_handle"] = h
                break
        return h
    return None


def waits(t):
    """Whether a `send_async` ticket still has its final answer to come."""
    return t["pending"] or t["answer"] is None


def create_body(name, access=RW, share=ALL_SHARE, disp=OPEN_IF, options=NON_DIR_FILE,
                attrs=ATTR_NORMAL, imp=2, oplock=0, contexts=b""):
    n = u16(name)
    buf = n if n else b"\0"
    cco = ccl = 0
    if contexts:
        pad = (-(56 + len(buf))) % 8
        buf += b"\0" * pad
        cco = 64 + 56 + len(buf)
        ccl = len(contexts)
        buf += contexts
    return struct.pack("<HBBIQQIIIIIHHII", 57, 0, oplock, imp, 0, 0, access, attrs, share, disp,
                       options, 64 + 56, len(n), cco, ccl) + buf


def contexts(*items):
    """A chain of create contexts from (name, data) pairs."""
    out = b""
    for i, (name, data) in enumerate(items):
        do = 16 + ((len(name) + 7) & ~7)
        body = name + b"\0" * (do - 16 - len(name)) + data
        entry = struct.pack("<IHHHHI", 0, 16, len(name), 0, do, len(data)) + body
        if i < len(items) - 1:
            entry += b"\0" * ((-len(entry)) % 8)
            entry = struct.pack("<I", len(entry)) + entry[4:]
        out += entry
    return out


def lease_v1(key, state, flags=0):
    return (b"RqLs", key + struct.pack("<IIQ", state, flags, 0))


def lease_v2(key, state, flags=0, parent=b"\0" * 16, epoch=0):
    return (b"RqLs", key + struct.pack("<IIQ", state, flags, 0) + parent +
            struct.pack("<HH", epoch, 0))


# ------------------------------------------------------------------------------------------------
# Hard links
# ------------------------------------------------------------------------------------------------


def _two_names(p):
    c = p.conn()
    p.fresh(c, "p_ln_a.txt", "p_ln_b.txt", "p_ln_d/", "p_ln_d\\c.txt", "p_ln_e.txt")
    h = p.create(c, "p_ln_a.txt", disp=CREATE_NEW)
    p.write(c, h, 0, b"hello")
    return c, h


@case
def links_basic(p):
    c, h = _two_names(p)
    p.query_info(c, h, 1, 5, label="std_before")
    p.set_info(c, h, 1, 11, link_info("p_ln_b.txt"), label="link")
    p.query_info(c, h, 1, 5, label="std_after")
    p.query_info(c, h, 1, 6, label="id_a")
    b = p.create(c, "p_ln_b.txt", disp=OPEN, options=0, label="open_b")
    p.query_info(c, b, 1, 6, label="id_b")
    p.query_info(c, b, 1, 5, label="std_b")
    p.query_info(c, b, 1, 18, label="all_b")
    p.read(c, b, 0, 10, label="read_b")
    p.write(c, b, 0, b"HOWDY", label="write_b")
    p.read(c, h, 0, 10, label="read_a_after_write_b")
    p.set_info(c, h, 1, 20, struct.pack("<Q", 2), label="truncate_a")
    p.read(c, b, 0, 10, label="read_b_after_truncate_a")
    p.query_info(c, b, 1, 5, label="std_b_after_truncate")
    d = p.create(c, "", options=DIR_FILE, disp=OPEN, access=RO)
    p.query_dir(c, d, "p_ln_*", label="names")
    p.set_info(c, h, 1, 11, link_info("p_ln_b.txt"), label="link_exists")
    p.set_info(c, h, 1, 11, link_info("p_ln_b.txt", replace=1), label="link_exists_replace")
    p.query_info(c, h, 1, 5, label="std_after_replace")
    p.set_info(c, h, 1, 11, link_info("p_ln_a.txt"), label="link_self")
    p.set_info(c, h, 1, 11, link_info("p_ln_a.txt", replace=1), label="link_self_replace")
    p.set_info(c, h, 1, 11, link_info("P_LN_A.TXT"), label="link_self_case")
    p.set_info(c, h, 1, 11, link_info("p_ln_b.txt\\"), label="link_trailing")
    p.set_info(c, h, 1, 11, link_info("\\p_ln_e.txt"), label="link_rooted")
    x = p.create(c, "p_ln_d", disp=CREATE_NEW, options=DIR_FILE)
    p.close(c, x)
    p.set_info(c, h, 1, 11, link_info("p_ln_d\\c.txt"), label="link_into_dir")
    p.set_info(c, h, 1, 11, link_info("p_ln_d"), label="link_over_dir")
    p.set_info(c, h, 1, 11, link_info("p_ln_d", replace=1), label="link_over_dir_replace")
    p.set_info(c, h, 1, 11, link_info("nodir\\x.txt"), label="link_missing_dir")
    p.set_info(c, h, 1, 11, link_info(""), label="link_empty")
    p.set_info(c, h, 1, 11, link_info("a*b"), label="link_star")
    p.set_info(c, h, 1, 11, link_info(".."), label="link_dotdot")
    p.set_info(c, h, 1, 11, link_info("a:b"), label="link_colon")
    p.set_info(c, h, 1, 11, link_info("p_ln_e.txt")[:19], label="link_short")
    p.set_info(c, h, 1, 11, link_info("p_ln_e.txt", length=100), label="link_len_past")
    p.set_info(c, h, 1, 11, link_info("p_ln_e.txt", root=5), label="link_rootdir")
    p.close(c, b)
    p.close(c, d)
    p.close(c, h)


@case
def links_delete(p):
    c, h = _two_names(p)
    p.set_info(c, h, 1, 11, link_info("p_ln_b.txt"), label="link")
    p.close(c, h)
    a = p.create(c, "p_ln_a.txt", access=DELETE | READ_ATTR, disp=OPEN, options=0)
    p.set_info(c, a, 1, 13, b"\x01", label="delete_a_disposition")
    p.query_info(c, a, 1, 5, label="std_pending")
    p.set_info(c, a, 1, 13, b"\x00", label="undo")
    p.query_info(c, a, 1, 5, label="std_undone")
    p.set_info(c, a, 1, 13, b"\x01", label="delete_again")
    p.close(c, a)
    b = p.create(c, "p_ln_b.txt", disp=OPEN, options=0, label="open_b_after")
    p.query_info(c, b, 1, 5, label="std_b_left")
    p.read(c, b, 0, 10, label="read_b")
    p.create(c, "p_ln_a.txt", disp=OPEN, options=0, label="a_is_gone")
    p.close(c, b)


@case
def links_rename(p):
    c, h = _two_names(p)
    p.set_info(c, h, 1, 11, link_info("p_ln_b.txt"), label="link")
    p.set_info(c, h, 1, 10, link_info("p_ln_e.txt"), label="rename_a")
    b = p.create(c, "p_ln_b.txt", disp=OPEN, options=0, label="b_still")
    p.query_info(c, b, 1, 5, label="std_b")
    p.set_info(c, b, 1, 10, link_info("p_ln_e.txt"), label="rename_b_onto_other_link")
    p.set_info(c, b, 1, 10, link_info("p_ln_e.txt", replace=1), label="rename_b_replace_link")
    p.query_info(c, b, 1, 5, label="std_after_rename_replace")
    d = p.create(c, "", options=DIR_FILE, disp=OPEN, access=RO)
    p.query_dir(c, d, "p_ln_*", label="names_after")
    p.close(c, d)
    p.close(c, b)
    p.close(c, h)


@case
def links_access(p):
    c, h = _two_names(p)
    p.close(c, h)
    for label, access in (("read", READ_DATA), ("attr", READ_ATTR), ("write_attr", WRITE_ATTR),
                          ("write", WRITE_DATA), ("delete", DELETE), ("generic_read", GENERIC_READ)):
        x = p.create(c, "p_ln_a.txt", access=access, disp=OPEN, options=0, label="open_" + label)
        p.set_info(c, x, 1, 11, link_info("p_ln_b.txt"), label="link_with_" + label)
        p.close(c, x)
        g = p.create(c, "p_ln_b.txt", access=DELETE, disp=OPEN, options=0,
                     label="cleanup_open_" + label)
        if g is not None:
            p.set_info(c, g, 1, 13, b"\x01", label="cleanup_" + label)
            p.close(c, g)
    d = p.create(c, "p_ln_d", disp=CREATE_NEW, options=DIR_FILE)
    p.set_info(c, d, 1, 11, link_info("p_ln_e.txt"), label="link_a_directory")
    p.close(c, d)


@case
def links_pipe(p):
    c = p.conn(share="IPC$")
    h = p.create(c, "srvsvc", access=RW, disp=OPEN, options=0, attrs=0)
    p.set_info(c, h, 1, 11, link_info("x"), label="link_pipe")
    p.set_info(c, h, 1, 13, b"\x01", label="delete_pipe")
    p.set_info(c, h, 3, 0, b"\x01\0\0\x80" + b"\0" * 16, addl=4, label="sd_pipe")
    p.set_info(c, h, 1, 15, struct.pack("<IBBH", 0, 0, 1, 1) + b"a\0b", label="ea_pipe")
    p.query_info(c, h, 1, 15, label="query_ea_pipe")
    p.query_info(c, h, 1, 7, label="query_ea_size_pipe")


@case
def links_notify(p):
    c, a = _nt(p)
    d = p.create(c, "p_nt", options=DIR_FILE, disp=OPEN, access=RO)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="watch")
    h = p.create(a, "p_nt\\f.txt", disp=OPEN, options=0)
    p.set_info(a, h, 1, 11, link_info("p_nt\\g.txt"), label="link")
    time.sleep(0.7)
    p.cancel(t)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="again")
    if t["pending"]:
        p.cancel(t)
    p.close(a, h)
    p.close(c, d)


def _nt(p):
    c = p.conn()
    a = p.conn()
    p.fresh(a, "p_nt_out.txt", "p_nt/", "p_nt\\f.txt", "p_nt\\g.txt", "p_nt\\new.txt",
            "p_nt\\d/", "p_nt\\d\\i.txt", "p_nt\\sub/", "p_nt\\sub\\i.txt", "p_nt_x/",
            "p_nt_x\\d/", "p_nt_x\\d\\i.txt", "p_nt_x\\i.txt",
            "p_nt\\d\\new2.txt", "p_nt_x\\d\\new2.txt")
    for d in ("p_nt", "p_nt\\sub", "p_nt_x"):
        h = p.create(a, d, options=DIR_FILE, disp=OPEN_IF)
        p.close(a, h)
    for f in ("p_nt\\f.txt", "p_nt\\sub\\i.txt"):
        h = p.create(a, f)
        p.write(a, h, 0, b"data")
        p.close(a, h)
    return c, a


# ------------------------------------------------------------------------------------------------
# Extended attributes
# ------------------------------------------------------------------------------------------------


def ea_list(items):
    """A FILE_FULL_EA_INFORMATION list from (name bytes, value) pairs."""
    out = b""
    for i, (name, value) in enumerate(items):
        entry = struct.pack("<IBBH", 0, 0, len(name), len(value)) + name + b"\0" + value
        if i < len(items) - 1:
            entry += b"\0" * ((-len(entry)) % 4)
            entry = struct.pack("<I", len(entry)) + entry[4:]
        out += entry
    return out


def get_ea_list(names):
    out = b""
    for i, name in enumerate(names):
        entry = struct.pack("<IB", 0, len(name)) + name + b"\0"
        if i < len(names) - 1:
            entry += b"\0" * ((-len(entry)) % 4)
            entry = struct.pack("<I", len(entry)) + entry[4:]
        out += entry
    return out


def _ea_file(p, name="p_ea.txt", **kw):
    c = p.conn()
    p.fresh(c, name)
    h = p.create(c, name, disp=CREATE_NEW, **kw)
    return c, h


def _ea_state(p, c, h, tag):
    p.query_info(c, h, 1, 15, label=tag + "_full")
    p.query_info(c, h, 1, 7, label=tag + "_size")


@case
def ea_basic(p):
    c, h = _ea_file(p)
    _ea_state(p, c, h, "none")
    p.set_info(c, h, 1, 15, ea_list([(b"Alpha", b"1234")]), label="set_one")
    _ea_state(p, c, h, "one")
    p.set_info(c, h, 1, 15, ea_list([(b"Beta", b"xy"), (b"GAMMA", b"z" * 10)]), label="set_two")
    _ea_state(p, c, h, "three")
    p.query_info(c, h, 1, 18, label="all_with_ea")
    d = p.create(c, "", options=DIR_FILE, disp=OPEN, access=RO)
    p.query_dir(c, d, "p_ea*", klass=2, label="full_dir")
    p.close(c, d)
    p.set_info(c, h, 1, 15, ea_list([(b"alpha", b"new")]), label="set_other_case")
    _ea_state(p, c, h, "recased")
    p.set_info(c, h, 1, 15, ea_list([(b"ALPHA", b"")]), label="delete_alpha")
    _ea_state(p, c, h, "deleted")
    p.set_info(c, h, 1, 15, ea_list([(b"nothing", b"")]), label="delete_missing")
    _ea_state(p, c, h, "deleted_missing")
    p.set_info(c, h, 1, 15, ea_list([(b"Beta", b""), (b"gamma", b"")]), label="delete_rest")
    _ea_state(p, c, h, "empty")
    p.close(c, h)


@case
def ea_names(p):
    c, h = _ea_file(p)
    for i, name in enumerate((b"a*b", b"a?b", b"a\"b", b"a\\b", b"a/b", b"a:b", b"a|b", b"a<b",
                              b"a>b", b"a,b", b"a+b", b"a=b", b"a;b", b"a[b", b"a]b", b"a b",
                              b"a\x01b", b"a\x7fb", b"a\x80b", b"a.b", b"", b"X" * 254,
                              b"user.x", b"security.x", b"DOSATTRIB")):
        p.set_info(c, h, 1, 15, ea_list([(name, b"v")]), label="name_%d" % i)
    _ea_state(p, c, h, "after")
    p.close(c, h)


@case
def ea_bad_buffers(p):
    c, h = _ea_file(p)
    good = ea_list([(b"abc", b"xyz")])
    for label, buf in (("empty", b""), ("short_8", good[:8]), ("short_name", good[:10]),
                       ("short_value", good[:13]), ("no_nul", good[:11] + b"x" + good[12:]),
                       ("next_past", struct.pack("<I", 400) + good[4:]),
                       ("next_unaligned", struct.pack("<I", 13) + good[4:] + good[4:]),
                       ("next_small", struct.pack("<I", 4) + good[4:]),
                       ("name_len_long", good[:5] + b"\xff" + good[6:]),
                       ("value_len_long", good[:6] + b"\xff\xff" + good[8:]),
                       ("flags_set", good[:4] + b"\x80" + good[5:]),
                       ("flags_other", good[:4] + b"\x01" + good[5:]),
                       ("trailing", good + b"\0\0\0"),
                       ("second_bad", ea_list([(b"ok", b"1"), (b"a*", b"2")]))):
        p.set_info(c, h, 1, 15, buf, label=label)
    _ea_state(p, c, h, "after")
    p.close(c, h)


@case
def ea_sizes(p):
    c, h = _ea_file(p)
    for size in (100, 1000, 3000, 4000, 8000, 65000):
        p.set_info(c, h, 1, 15, ea_list([(b"big", b"v" * size)]), label="value_%d" % size)
    _ea_state(p, c, h, "after")
    p.close(c, h)


@case
def ea_query_buffers(p):
    c, h = _ea_file(p)
    p.set_info(c, h, 1, 15, ea_list([(b"one", b"11"), (b"two", b"2222"), (b"three", b"3")]),
               label="set")
    for out_len in (0, 1, 4, 7, 8, 12, 14, 16, 20, 30, 40, 50, 64, 100):
        p.query_info(c, h, 1, 15, out_len=out_len, label="len_%d" % out_len)
    for label, flags in (("restart", 1), ("single", 2), ("single_again", 2), ("single_3", 2),
                         ("single_4", 2), ("restart_single", 3), ("index", 4)):
        p.query_info(c, h, 1, 15, flags=flags, label="flags_" + label)
    for label, names in (("named", [b"two"]), ("two_named", [b"three", b"one"]),
                         ("missing", [b"nope"]), ("case", [b"TWO"]),
                         ("mixed", [b"one", b"nope"])):
        p.query_info(c, h, 1, 15, inbuf=get_ea_list(names), label="list_" + label)
    p.query_info(c, h, 1, 15, inbuf=b"\0" * 8, label="list_junk")
    p.close(c, h)


@case
def ea_access(p):
    c, h = _ea_file(p)
    p.set_info(c, h, 1, 15, ea_list([(b"one", b"1")]), label="set")
    p.close(c, h)
    for label, access in (("no_ea", READ_DATA | READ_ATTR), ("read_ea", READ_EA_BIT),
                          ("write_ea", WRITE_EA_BIT), ("attr", READ_ATTR),
                          ("write_data", WRITE_DATA)):
        x = p.create(c, "p_ea.txt", access=access, disp=OPEN, options=0, label="open_" + label)
        p.query_info(c, x, 1, 15, label="query_" + label)
        p.query_info(c, x, 1, 7, label="size_" + label)
        p.set_info(c, x, 1, 15, ea_list([(b"two", b"2")]), label="set_" + label)
        p.close(c, x)


@case
def ea_directory(p):
    c = p.conn()
    p.fresh(c, "p_ead/")
    d = p.create(c, "p_ead", disp=CREATE_NEW, options=DIR_FILE)
    _ea_state(p, c, d, "none")
    p.set_info(c, d, 1, 15, ea_list([(b"dirattr", b"here")]), label="set")
    _ea_state(p, c, d, "one")
    p.close(c, d)


@case
def ea_create(p):
    c = p.conn()
    p.fresh(c, "p_eac.txt", "p_eac2.txt", "p_eac3.txt", "p_eac4.txt", "p_eacd/")
    h = p.create(c, "p_eac.txt", disp=CREATE_NEW, label="create_with_ea",
                 contexts=contexts((b"ExtA", ea_list([(b"born", b"yes")]))))
    _ea_state(p, c, h, "created")
    p.close(c, h)
    h = p.create(c, "p_eac.txt", disp=OPEN, label="open_with_ea",
                 contexts=contexts((b"ExtA", ea_list([(b"later", b"no")]))))
    _ea_state(p, c, h, "opened")
    p.close(c, h)
    h = p.create(c, "p_eac.txt", disp=OVERWRITE_IF, label="overwrite")
    _ea_state(p, c, h, "overwritten")
    p.close(c, h)
    h = p.create(c, "p_eac2.txt", disp=CREATE_NEW, label="create_bad_name",
                 contexts=contexts((b"ExtA", ea_list([(b"a*", b"1")]))))
    p.close(c, h)
    h = p.create(c, "p_eac3.txt", disp=CREATE_NEW, label="create_empty_value",
                 contexts=contexts((b"ExtA", ea_list([(b"e", b"")]))))
    _ea_state(p, c, h, "empty_value")
    p.close(c, h)
    h = p.create(c, "p_eac4.txt", disp=CREATE_NEW, label="create_short",
                 contexts=contexts((b"ExtA", b"\0\0\0")))
    p.close(c, h)
    d = p.create(c, "p_eacd", disp=CREATE_NEW, options=DIR_FILE, label="create_dir_ea",
                 contexts=contexts((b"ExtA", ea_list([(b"d", b"1")]))))
    _ea_state(p, c, d, "dir")
    p.close(c, d)


@case
def ea_limits(p):
    """Where a value, and the list, stop fitting; which names are smbd's own."""
    for i, (name, size) in enumerate(((b"big", 4030), (b"big", 4040), (b"big", 4050),
                                      (b"big", 4060), (b"big", 4070), (b"big", 4080),
                                      (b"b" * 100, 3900), (b"b" * 100, 3950))):
        c, h = _ea_file(p, "p_eal%d.txt" % i)
        p.set_info(c, h, 1, 15, ea_list([(name, b"v" * size)]), label="v_%d_%d" % (len(name),
                                                                                  size))
        p.close(c, h)
    c, h = _ea_file(p)
    p.set_info(c, h, 1, 15, ea_list([(b"one", b"v" * 2000)]), label="first_2000")
    p.set_info(c, h, 1, 15, ea_list([(b"two", b"v" * 2000)]), label="second_2000")
    p.set_info(c, h, 1, 15, ea_list([(b"two", b"v" * 1900)]), label="second_1900")
    p.set_info(c, h, 1, 15, ea_list([(b"one", b"w")]), label="shrink_first")
    p.query_info(c, h, 1, 7, label="size")
    p.close(c, h)


@case
def ea_totals(p):
    """Whether the list as a whole has a limit, and where one value stops fitting."""
    c, h = _ea_file(p)
    for i in range(12):
        p.set_info(c, h, 1, 15, ea_list([(b"t%d" % i, b"v" * 3000)]), label="add_3000_%d" % i)
    p.query_info(c, h, 1, 7, label="size")
    p.query_info(c, h, 1, 15, out_len=65536, label="full")
    p.close(c, h)
    for i, size in enumerate((4040, 4041, 4042, 4043, 4044, 4045, 4046, 4047, 4048, 4049)):
        c, h = _ea_file(p, "p_eat%d.txt" % i)
        p.set_info(c, h, 1, 15, ea_list([(b"big", b"v" * size)]), label="v_%d" % size)
        p.close(c, h)


@case
def ea_reserved_names(p):
    c, h = _ea_file(p)
    for label, name in (("dosattrib_lower", b"dosattrib"), ("samba_pai", b"SAMBA_PAI"),
                        ("dosstream", b"DosStream.x"), ("dosstream_lower", b"dosstream.x"),
                        ("ntacl", b"security.NTACL"), ("user_dosattrib", b"user.DOSATTRIB"),
                        ("name_250", b"n" * 250), ("name_251", b"m" * 251),
                        ("name_255", b"k" * 255)):
        p.set_info(c, h, 1, 15, ea_list([(name, b"v")]), label=label)
    p.query_info(c, h, 1, 15, label="after_full")
    p.close(c, h)


@case
def ea_create_failures(p):
    c = p.conn()
    p.fresh(c, "p_eacf.txt", "p_eacg.txt")
    h = p.create(c, "p_eacf.txt", disp=CREATE_NEW, label="create_bad_name",
                 contexts=contexts((b"ExtA", ea_list([(b"a*", b"1")]))))
    p.close(c, h)
    h = p.create(c, "p_eacf.txt", disp=OPEN, label="open_after_bad")
    _ea_state(p, c, h, "bad")
    p.close(c, h)
    h = p.create(c, "p_eacg.txt", disp=CREATE_NEW, label="create_no_access",
                 access=READ_ATTR | DELETE,
                 contexts=contexts((b"ExtA", ea_list([(b"a", b"1")]))))
    _ea_state(p, c, h, "no_access")
    p.close(c, h)
    h = p.create(c, "p_eacg.txt", disp=OPEN, label="open_after_no_access")
    _ea_state(p, c, h, "after_no_access")
    p.close(c, h)


@case
def ea_links(p):
    c, h = _ea_file(p, "p_eal_a.txt")
    p.cleanup.append((c, "p_eal_b.txt"))
    p.set_info(c, h, 1, 15, ea_list([(b"shared", b"yes")]), label="set")
    p.set_info(c, h, 1, 11, link_info("p_eal_b.txt"), label="link")
    b = p.create(c, "p_eal_b.txt", disp=OPEN, options=0)
    _ea_state(p, c, b, "through_link")
    p.close(c, b)
    p.close(c, h)


@case
def links_replace(p):
    c, h = _two_names(p)
    other = p.create(c, "p_ln_e.txt", disp=CREATE_NEW)
    p.write(c, other, 0, b"other")
    p.set_info(c, h, 1, 11, link_info("p_ln_e.txt", replace=1), label="over_open_other")
    p.close(c, other)
    p.set_info(c, h, 1, 11, link_info("p_ln_e.txt", replace=1), label="over_closed_other")
    p.query_info(c, h, 1, 5, label="std")
    x = p.create(c, "p_ln_e.txt", disp=OPEN, options=0)
    p.read(c, x, 0, 10, label="read_replaced")
    p.close(c, x)
    p.set_info(c, h, 1, 11, link_info("p_ln_e.txt", replace=1), label="over_closed_link")
    ro = p.create(c, "p_ln_b.txt", disp=CREATE_NEW, attrs=1)
    p.close(c, ro)
    p.set_info(c, h, 1, 11, link_info("p_ln_b.txt", replace=1), label="over_readonly")
    p.close(c, h)


@case
def links_readonly(p):
    c = p.conn()
    p.fresh(c, "p_lnr.txt", "p_lnr2.txt")
    h = p.create(c, "p_lnr.txt", disp=CREATE_NEW, attrs=1)
    p.set_info(c, h, 1, 11, link_info("p_lnr2.txt"), label="link_readonly_file")
    p.close(c, h)


@case
def links_guest(p):
    c = p.conn(share="public")
    h = p.create(c, "opening-hours.txt", access=READ_DATA | READ_ATTR, disp=OPEN, options=0)
    p.set_info(c, h, 1, 11, link_info("p_ln_guest.txt"), label="link_on_read_only_share")
    p.set_info(c, h, 1, 15, ea_list([(b"a", b"1")]), label="ea_on_read_only_share")
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# Security descriptors
# ------------------------------------------------------------------------------------------------


def sid(text):
    parts = text.split("-")
    subs = [int(x) for x in parts[3:]]
    return struct.pack("<BB", int(parts[1]), len(subs)) + int(parts[2]).to_bytes(6, "big") + \
        b"".join(struct.pack("<I", s) for s in subs)


def ace(kind, mask, who, flags=0):
    body = struct.pack("<I", mask) + who
    return struct.pack("<BBH", kind, flags, 4 + len(body)) + body


def acl(aces, revision=2):
    body = b"".join(aces)
    return struct.pack("<BBHHH", revision, 0, 8 + len(body), len(aces), 0) + body


def sd(owner=None, group=None, dacl=None, control=0x8004, sacl=None):
    """A self-relative descriptor: header, then SACL, DACL, owner, group."""
    out = bytearray(20)
    out[0] = 1
    struct.pack_into("<H", out, 2, control)
    for offset_at, part in ((12, sacl), (16, dacl), (4, owner), (8, group)):
        if part is not None:
            struct.pack_into("<I", out, offset_at, len(out))
            out += part
    return bytes(out)


def _owner_of(body):
    """The owner SID bytes of a QUERY_INFO security answer."""
    off, _ln = struct.unpack_from("<HI", body, 2)
    data = body[off - 64:]
    at = struct.unpack_from("<I", data, 4)[0]
    n = data[at + 1]
    return data[at:at + 8 + 4 * n]


def _group_of(body):
    off, _ln = struct.unpack_from("<HI", body, 2)
    data = body[off - 64:]
    at = struct.unpack_from("<I", data, 8)[0]
    n = data[at + 1]
    return data[at:at + 8 + 4 * n]


def _sd_file(p, name="p_sd.txt", options=NON_DIR_FILE, access=RW | WRITE_DAC | WRITE_OWNER):
    c = p.conn()
    p.fresh(c, name + ("/" if options & DIR_FILE else ""))
    h = p.create(c, name, disp=CREATE_NEW, options=options, access=access)
    r = p.query_info(c, h, 3, 0, addl=7, label="before")
    owner = _owner_of(r["body"])
    group = _group_of(r["body"])
    other = owner[:-4] + struct.pack("<I", struct.unpack("<I", owner[-4:])[0] + 1)
    return c, h, owner, group, other


EVERYONE = sid("S-1-1-0")
FULL, READ_ONLY_MASK = 0x001F01FF, 0x00120089


def _sd_after(p, c, h, label):
    p.query_info(c, h, 3, 0, addl=7, label=label + "_after")


@case
def sd_dacls(p):
    c, h, owner, group, other = _sd_file(p)
    variants = (
        ("owner_full", sd(dacl=acl([ace(0, FULL, owner)]))),
        ("owner_read", sd(dacl=acl([ace(0, READ_ONLY_MASK, owner)]))),
        ("owner_write", sd(dacl=acl([ace(0, 0x00120116, owner)]))),
        ("owner_exec", sd(dacl=acl([ace(0, 0x001200A0, owner)]))),
        ("everyone_full", sd(dacl=acl([ace(0, FULL, EVERYONE)]))),
        ("everyone_read", sd(dacl=acl([ace(0, READ_ONLY_MASK, EVERYONE)]))),
        ("three", sd(dacl=acl([ace(0, FULL, owner), ace(0, READ_ONLY_MASK, group),
                               ace(0, READ_ONLY_MASK, EVERYONE)]))),
        ("three_exec", sd(dacl=acl([ace(0, 0x001200A9, owner), ace(0, 0x001200A9, group),
                                    ace(0, 0x001200A9, EVERYONE)]))),
        ("other_user", sd(dacl=acl([ace(0, FULL, owner), ace(0, FULL, other)]))),
        ("other_group", sd(dacl=acl([ace(0, FULL, owner),
                                     ace(0, READ_ONLY_MASK, sid("S-1-22-2-4242"))]))),
        ("deny_other", sd(dacl=acl([ace(1, FULL, other), ace(0, FULL, owner)]))),
        ("deny_everyone", sd(dacl=acl([ace(1, 0x00120116, EVERYONE), ace(0, FULL, owner)]))),
        ("empty_dacl", sd(dacl=acl([]))),
        ("null_dacl", sd(control=0x8004)),
        ("generic", sd(dacl=acl([ace(0, GENERIC_ALL, owner), ace(0, GENERIC_READ, EVERYONE)]))),
        ("specific_bits", sd(dacl=acl([ace(0, 0x00000001, owner)]))),
        ("protected", sd(dacl=acl([ace(0, FULL, owner)]), control=0x9004)),
        ("auto_inherited", sd(dacl=acl([ace(0, FULL, owner)]), control=0x8404)),
        ("unknown_sid", sd(dacl=acl([ace(0, FULL, sid("S-1-5-21-1-2-3-500"))]))),
        ("admins", sd(dacl=acl([ace(0, FULL, sid("S-1-5-32-544")), ace(0, FULL, owner)]))),
    )
    for label, buf in variants:
        p.set_info(c, h, 3, 0, buf, addl=4, label=label)
        _sd_after(p, c, h, label)
    p.close(c, h)


@case
def sd_owner(p):
    c, h, owner, group, other = _sd_file(p)
    for label, buf, addl in (("own_self", sd(owner=owner, control=0x8000), 1),
                             ("own_other", sd(owner=other, control=0x8000), 1),
                             ("own_admin", sd(owner=sid("S-1-5-32-544"), control=0x8000), 1),
                             ("own_unknown", sd(owner=sid("S-1-5-21-1-2-3-500"),
                                                control=0x8000), 1),
                             ("group_self", sd(group=group, control=0x8000), 2),
                             ("group_own", sd(group=owner, control=0x8000), 2),
                             ("group_other", sd(group=sid("S-1-22-2-4242"), control=0x8000), 2),
                             ("group_everyone", sd(group=EVERYONE, control=0x8000), 2),
                             ("owner_flag_no_owner", sd(control=0x8000), 1),
                             ("group_flag_no_group", sd(control=0x8000), 2),
                             ("owner_not_asked", sd(owner=other, control=0x8000), 4),
                             ("all", sd(owner=owner, group=group,
                                        dacl=acl([ace(0, FULL, owner)])), 7),
                             ("nothing", sd(dacl=acl([ace(0, FULL, owner)])), 0)):
        p.set_info(c, h, 3, 0, buf, addl=addl, label=label)
        _sd_after(p, c, h, label)
    p.close(c, h)


@case
def sd_sacl(p):
    c, h, owner, group, other = _sd_file(p)
    s = acl([ace(2, 0x1F01FF, EVERYONE, flags=0xC0)])
    p.set_info(c, h, 3, 0, sd(sacl=s, control=0x8010), addl=8, label="sacl")
    p.set_info(c, h, 3, 0, sd(dacl=acl([ace(0, FULL, owner)]), sacl=s, control=0x8014), addl=4,
               label="dacl_with_sacl")
    p.set_info(c, h, 3, 0, sd(control=0x8000), addl=0x10, label="label")
    p.query_info(c, h, 3, 0, addl=0x10, label="query_label")
    p.query_info(c, h, 3, 0, addl=8, label="query_sacl")
    p.close(c, h)


@case
def sd_access(p):
    c, h, owner, group, other = _sd_file(p)
    p.close(c, h)
    buf = sd(dacl=acl([ace(0, FULL, owner)]))
    ownbuf = sd(owner=owner, control=0x8000)
    for label, access in (("read_control", READ_CONTROL), ("write_dac", WRITE_DAC),
                          ("write_owner", WRITE_OWNER), ("read", RO), ("attr", WRITE_ATTR),
                          ("generic_write", GENERIC_WRITE), ("generic_all", GENERIC_ALL)):
        x = p.create(c, "p_sd.txt", access=access, disp=OPEN, options=0, label="open_" + label)
        p.set_info(c, x, 3, 0, buf, addl=4, label="dacl_" + label)
        p.set_info(c, x, 3, 0, ownbuf, addl=1, label="owner_" + label)
        p.query_info(c, x, 3, 0, addl=4, label="query_" + label)
        p.close(c, x)


@case
def sd_bad(p):
    c, h, owner, group, other = _sd_file(p)
    good = sd(dacl=acl([ace(0, FULL, owner)]))
    huge = sd(dacl=struct.pack("<BBHHH", 2, 0, 0xFFF0, 1, 0))
    many = sd(dacl=struct.pack("<BBHHH", 2, 0, 8, 100, 0))
    bad_ace = sd(dacl=acl([struct.pack("<BBHI", 0, 0, 100, FULL) + owner]))
    bad_sid = sd(dacl=acl([ace(0, FULL, b"\x01\x20\0\0\0\0\0\x05")]))
    for label, buf in (("empty", b""), ("four", good[:4]), ("nineteen", good[:19]),
                       ("twenty", good[:20]), ("cut_acl", good[:24]), ("cut_end", good[:-1]),
                       ("revision_2", b"\x02" + good[1:]),
                       ("absolute", good[:3] + b"\x00" + good[4:]),
                       ("offset_past", good[:16] + struct.pack("<I", 4000) + good[20:]),
                       ("offset_header", good[:16] + struct.pack("<I", 4) + good[20:]),
                       ("acl_size_huge", huge), ("acl_count_huge", many), ("ace_size", bad_ace),
                       ("sid_subauths", bad_sid), ("acl_revision_4", sd(dacl=acl(
                           [ace(0, FULL, owner)], revision=4))),
                       ("object_ace", sd(dacl=acl([ace(5, FULL, owner)], revision=4))),
                       ("ace_type_20", sd(dacl=acl([ace(20, FULL, owner)])))):
        p.set_info(c, h, 3, 0, buf, addl=4, label=label)
    _sd_after(p, c, h, "bad")
    p.close(c, h)


@case
def sd_directory(p):
    c, h, owner, group, other = _sd_file(p, name="p_sdd", options=DIR_FILE)
    for label, buf in (("owner_full", sd(dacl=acl([ace(0, FULL, owner)]))),
                       ("inherit", sd(dacl=acl([ace(0, FULL, owner, flags=3),
                                                ace(0, READ_ONLY_MASK, EVERYONE, flags=3)]))),
                       ("no_inherit", sd(dacl=acl([ace(0, FULL, owner),
                                                   ace(0, READ_ONLY_MASK, EVERYONE)]))),
                       ("inherit_only", sd(dacl=acl([ace(0, FULL, owner),
                                                     ace(0, FULL, EVERYONE, flags=0x0B)])))):
        p.set_info(c, h, 3, 0, buf, addl=4, label=label)
        _sd_after(p, c, h, label)
        f = p.create(c, "p_sdd\\" + label + ".txt", disp=CREATE_NEW)
        p.query_info(c, f, 3, 0, addl=7, label=label + "_child_file")
        p.close(c, f)
        g = p.create(c, "p_sdd\\" + label + "_d", disp=CREATE_NEW, options=DIR_FILE)
        p.query_info(c, g, 3, 0, addl=7, label=label + "_child_dir")
        p.close(c, g)
        p.remove(c, "p_sdd\\" + label + ".txt")
        p.remove(c, "p_sdd\\" + label + "_d", directory=True)
    p.close(c, h)


@case
def sd_enforced(p):
    c, h, owner, group, other = _sd_file(p)
    p.write(c, h, 0, b"secret")
    p.set_info(c, h, 3, 0, sd(dacl=acl([ace(0, READ_ONLY_MASK, owner)])), addl=4,
               label="read_only")
    p.close(c, h)
    for label, access in (("read", READ_DATA | SYNCHRONIZE), ("write", WRITE_DATA),
                          ("delete", DELETE), ("max", MAXIMUM), ("write_dac", WRITE_DAC),
                          ("write_owner", WRITE_OWNER), ("attr_write", WRITE_ATTR),
                          ("attr_read", READ_ATTR), ("read_control", READ_CONTROL)):
        x = p.create(c, "p_sd.txt", access=access, disp=OPEN, options=0, label="ro_" + label)
        if x is not None and label == "max":
            p.query_info(c, x, 1, 8, label="ro_max_access")
        p.close(c, x)
    x = p.create(c, "p_sd.txt", access=WRITE_DAC, disp=OPEN, options=0, label="for_restore")
    p.set_info(c, x, 3, 0, sd(dacl=acl([])), addl=4, label="deny_all")
    p.close(c, x)
    for label, access in (("read", READ_DATA), ("write_dac", WRITE_DAC), ("max", MAXIMUM),
                          ("delete", DELETE), ("attr_read", READ_ATTR)):
        x = p.create(c, "p_sd.txt", access=access, disp=OPEN, options=0, label="none_" + label)
        if x is not None and label == "max":
            p.query_info(c, x, 1, 8, label="none_max_access")
        p.close(c, x)
    x = p.create(c, "p_sd.txt", access=WRITE_DAC, disp=OPEN, options=0, label="restore_open")
    p.set_info(c, x, 3, 0, sd(dacl=acl([ace(0, FULL, owner)])), addl=4, label="restore")
    p.close(c, x)


# ------------------------------------------------------------------------------------------------
# Share modes
# ------------------------------------------------------------------------------------------------

SHARE_ACCESS = (
    ("r", READ_DATA), ("w", WRITE_DATA), ("a", APPEND), ("x", EXECUTE), ("d", DELETE),
    ("ra", READ_ATTR), ("wa", WRITE_ATTR), ("rc", READ_CONTROL), ("wd", WRITE_DAC),
    ("s", SYNCHRONIZE), ("re", READ_EA), ("we", WRITE_EA), ("rw", READ_DATA | WRITE_DATA),
)


def _share_file(p, name="p_sh.bin"):
    c = p.conn()
    p.fresh(c, name)
    h = p.create(c, name, disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    p.close(c, h)
    return c


@case
def share_access_bits(p):
    """Which access each share bit governs."""
    c = _share_file(p)
    for label, access in SHARE_ACCESS:
        a = p.create(c, "p_sh.bin", access=READ_DATA, share=0, disp=OPEN, options=0,
                     label="held_r_0_" + label)
        b = p.create(c, "p_sh.bin", access=access, share=7, disp=OPEN, options=0,
                     label="then_" + label)
        p.close(c, b)
        p.close(c, a)
        a = p.create(c, "p_sh.bin", access=access, share=0, disp=OPEN, options=0,
                     label="held_" + label + "_0")
        b = p.create(c, "p_sh.bin", access=READ_DATA, share=7, disp=OPEN, options=0,
                     label="then_r_after_" + label)
        p.close(c, b)
        p.close(c, a)


@case
def share_matrix(p):
    c = _share_file(p)
    access = {"r": READ_DATA, "w": WRITE_DATA, "d": DELETE, "rw": READ_DATA | WRITE_DATA}
    for first_access, first_share in (("r", 1), ("r", 2), ("r", 4), ("r", 3), ("w", 1),
                                      ("w", 2), ("w", 3), ("w", 7), ("d", 4), ("d", 7),
                                      ("rw", 3)):
        a = p.create(c, "p_sh.bin", access=access[first_access], share=first_share, disp=OPEN,
                     options=0, label="held_%s_%d" % (first_access, first_share))
        for second_access, second_share in (("r", 7), ("w", 7), ("d", 7), ("r", 0), ("r", 1),
                                            ("w", 3), ("d", 3), ("rw", 7), ("r", 4)):
            b = p.create(c, "p_sh.bin", access=access[second_access], share=second_share,
                         disp=OPEN, options=0,
                         label="%s_%d_then_%s_%d" % (first_access, first_share, second_access,
                                                     second_share))
            p.close(c, b)
        p.close(c, a)


@case
def share_two_connections(p):
    c = _share_file(p)
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_sh.bin", access=READ_DATA | WRITE_DATA, share=1, disp=OPEN, options=0,
                 label="c1_rw_share_read")
    b = p.create(o, "p_sh.bin", access=READ_DATA, share=1, disp=OPEN, options=0,
                 label="c2_r")
    p.create(o, "p_sh.bin", access=WRITE_DATA, share=7, disp=OPEN, options=0, label="c2_w")
    b2 = p.create(o, "p_sh.bin", access=READ_DATA, share=3, disp=OPEN, options=0,
                  label="c2_r_share_rw")
    p.close(c, a)
    b3 = p.create(o, "p_sh.bin", access=WRITE_DATA, share=7, disp=OPEN, options=0,
                  label="c2_w_after_close")
    p.close(o, b)
    p.close(o, b2)
    p.close(o, b3)


@case
def share_dispositions(p):
    c = _share_file(p)
    a = p.create(c, "p_sh.bin", access=READ_DATA, share=1, disp=OPEN, options=0)
    for label, disp in (("supersede", SUPERSEDE), ("open", OPEN), ("create", CREATE_NEW),
                        ("open_if", OPEN_IF), ("overwrite", OVERWRITE),
                        ("overwrite_if", OVERWRITE_IF)):
        x = p.create(c, "p_sh.bin", access=READ_DATA, share=7, disp=disp, options=0,
                     label="r_" + label)
        p.close(c, x)
        x = p.create(c, "p_sh.bin", access=READ_ATTR, share=7, disp=disp, options=0,
                     label="ra_" + label)
        p.close(c, x)
    p.read(c, a, 0, 20, label="content_kept")
    p.close(c, a)


@case
def share_delete(p):
    c = _share_file(p)
    a = p.create(c, "p_sh.bin", access=READ_DATA, share=3, disp=OPEN, options=0,
                 label="held_no_share_delete")
    b = p.create(c, "p_sh.bin", access=DELETE, share=7, disp=OPEN, options=0, label="want_delete")
    x = p.create(c, "p_sh.bin", access=DELETE, share=7, disp=OPEN, options=DELETE_ON_CLOSE,
                 label="delete_on_close")
    p.close(c, a)
    a = p.create(c, "p_sh.bin", access=READ_DATA, share=7, disp=OPEN, options=0,
                 label="held_share_delete")
    b = p.create(c, "p_sh.bin", access=DELETE, share=7, disp=OPEN, options=0, label="got_delete")
    p.set_info(c, b, 1, 13, b"\x01", label="set_delete")
    x = p.create(c, "p_sh.bin", access=READ_DATA, share=7, disp=OPEN, options=0,
                 label="open_pending")
    p.query_info(c, a, 1, 5, label="std_pending")
    p.close(c, b)
    x = p.create(c, "p_sh.bin", access=READ_DATA, share=7, disp=OPEN, options=0,
                 label="open_still_pending")
    p.close(c, x)
    p.close(c, a)
    x = p.create(c, "p_sh.bin", access=READ_DATA, share=7, disp=OPEN, options=0,
                 label="open_gone")
    p.close(c, x)


@case
def share_rename(p):
    c = _share_file(p)
    p.fresh(c, "p_sh2.bin", "p_shd/", "p_shd\\in.bin")
    a = p.create(c, "p_sh.bin", access=READ_DATA, share=7, disp=OPEN, options=0)
    b = p.create(c, "p_sh.bin", access=DELETE, share=7, disp=OPEN, options=0)
    p.set_info(c, b, 1, 10, link_info("p_sh2.bin"), label="rename_while_shared")
    p.set_info(c, b, 1, 10, link_info("p_sh.bin"), label="back")
    p.close(c, b)
    p.close(c, a)
    a = p.create(c, "p_sh.bin", access=READ_DATA, share=3, disp=OPEN, options=0,
                 label="no_share_delete")
    b = p.create(c, "p_sh.bin", access=DELETE, share=7, disp=OPEN, options=0, label="b_delete")
    p.close(c, b)
    p.close(c, a)
    d = p.create(c, "p_shd", disp=CREATE_NEW, options=DIR_FILE)
    p.close(c, d)
    inner = p.create(c, "p_shd\\in.bin", disp=CREATE_NEW)
    d = p.create(c, "p_shd", access=DELETE, share=7, disp=OPEN, options=DIR_FILE,
                 label="open_dir_delete")
    p.set_info(c, d, 1, 10, link_info("p_shd_new"), label="rename_dir_open_child")
    p.close(c, inner)
    p.set_info(c, d, 1, 10, link_info("p_shd_new"), label="rename_dir_no_child")
    p.set_info(c, d, 1, 10, link_info("p_shd"), label="rename_dir_back")
    p.close(c, d)
    # A rename onto a name another open holds.
    b = p.create(c, "p_sh2.bin", disp=OPEN_IF, share=7, label="target_open")
    a = p.create(c, "p_sh.bin", access=DELETE, share=7, disp=OPEN, options=0, label="source")
    p.set_info(c, a, 1, 10, link_info("p_sh2.bin", replace=1), label="rename_over_open")
    p.close(c, b)
    p.set_info(c, a, 1, 10, link_info("p_sh2.bin", replace=1), label="rename_over_closed")
    p.close(c, a)


@case
def share_directory(p):
    c = p.conn()
    p.fresh(c, "p_shdir/")
    a = p.create(c, "p_shdir", disp=CREATE_NEW, options=DIR_FILE, access=RO, share=0,
                 label="dir_held_0")
    b = p.create(c, "p_shdir", disp=OPEN, options=DIR_FILE, access=RO, share=7,
                 label="dir_again")
    x = p.create(c, "p_shdir\\x.txt", disp=CREATE_NEW, label="create_inside")
    p.close(c, x)
    p.remove(c, "p_shdir\\x.txt")
    p.close(c, b)
    b = p.create(c, "p_shdir", disp=OPEN, options=DIR_FILE, access=READ_ATTR, share=7,
                 label="dir_stat")
    p.close(c, b)
    p.close(c, a)
    a = p.create(c, "p_shdir", disp=OPEN, options=DIR_FILE, access=DELETE, share=7)
    b = p.create(c, "p_shdir", disp=OPEN, options=DIR_FILE, access=RO, share=3,
                 label="dir_no_share_delete")
    p.close(c, b)
    p.close(c, a)


@case
def share_root(p):
    c = p.conn()
    a = p.create(c, "", disp=OPEN, options=DIR_FILE, access=RO, share=0, label="root_0")
    b = p.create(c, "", disp=OPEN, options=DIR_FILE, access=RO, share=7, label="root_again")
    p.close(c, b)
    p.close(c, a)


# ------------------------------------------------------------------------------------------------
# Oplocks
# ------------------------------------------------------------------------------------------------


def _op_file(p, name="p_op.bin"):
    c = p.conn()
    p.fresh(c, name)
    h = p.create(c, name, disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    p.close(c, h)
    return c


def ack_oplock(p, c, h, level, label="ack"):
    return p.op(c, OPLOCK_BREAK_CMD, struct.pack("<HBBI16s", 24, level, 0, 0, p.fid(h)),
                label=label)


def ack_lease(p, c, key, state, label="ack"):
    return p.op(c, OPLOCK_BREAK_CMD, struct.pack("<HHI16sIQ", 36, 0, 0, key, state, 0),
                label=label)


@case
def oplock_grants(p):
    c = _op_file(p)
    for level in (0, 1, 8, 9, 2, 0xFF):
        x = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=level, label="alone_%d" % level)
        p.close(c, x)
    for level in (0, 1, 8, 9):
        x = p.create(c, "p_op.bin", access=READ_ATTR, disp=OPEN, options=0, oplock=level,
                     label="attr_alone_%d" % level)
        p.close(c, x)
    d = p.create(c, "", options=DIR_FILE, disp=OPEN, access=RO, oplock=9, label="directory")
    p.close(c, d)
    x = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9, contexts=contexts(
        lease_v1(b"L" * 16, 7)), label="batch_with_lease_context")
    p.close(c, x)
    x = p.create(c, "p_op.bin", disp=OVERWRITE_IF, options=0, oplock=9, label="overwrite_9")
    p.close(c, x)
    p.fresh(c, "p_opn.bin")
    x = p.create(c, "p_opn.bin", disp=CREATE_NEW, oplock=9, label="new_9")
    p.close(c, x)


@case
def oplock_two_opens(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    for first, second in ((1, 1), (1, 8), (1, 9), (8, 0), (9, 0)):
        a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=first, access=RO,
                     label="c1_%d" % first)
        t = p.send_async(o, CREATE, create_body("p_op.bin", access=RO, disp=OPEN, options=0,
                                                oplock=second), label="c2_%d_%d" % (first,
                                                                                   second),
                         wait=1.0)
        p.notification(c, wait=1.0, label="c1_break_%d_%d" % (first, second))
        if first >= 8:
            ack_oplock(p, c, a, 1, label="c1_ack_%d_%d" % (first, second))
        if t["pending"]:
            r = p.final(t, wait=2.0, label="c2_final_%d_%d" % (first, second))
        else:
            r = t["answer"]
        b = adopt(p, r)
        p.close(c, a)
        p.close(o, b)


@case
def oplock_same_connection(p):
    c = _op_file(p)
    a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9, label="first_9")
    t = p.send_async(c, CREATE, create_body("p_op.bin", access=RO, disp=OPEN, options=0,
                                            oplock=9), label="second_9")
    p.notification(c, wait=1.0, label="break")
    ack_oplock(p, c, a, 1)
    r = p.final(t, wait=2.0, label="second_final") if t["pending"] else t["answer"]
    b = adopt(p, r)
    p.close(c, a)
    p.close(c, b)


@case
def oplock_attribute_opens(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9)
    for label, access in (("ra", READ_ATTR), ("wa", WRITE_ATTR), ("sync", SYNCHRONIZE),
                          ("ra_wa", READ_ATTR | WRITE_ATTR | SYNCHRONIZE)):
        x = p.create(o, "p_op.bin", access=access, disp=OPEN, options=0, oplock=9,
                     label="c2_" + label)
        p.notification(c, wait=0.3, label="c1_note_" + label)
        p.close(o, x)
    for label, access in (("rc", READ_CONTROL), ("ea", READ_EA)):
        t = p.send_async(o, CREATE, create_body("p_op.bin", access=access, disp=OPEN, options=0),
                         label="c2_" + label, wait=1.0)
        r = p.notification(c, wait=1.0, label="c1_note_" + label)
        if isinstance(r, dict):
            ack_oplock(p, c, a, 1, label="ack_" + label)
        r = p.final(t, wait=2.0, label="final_" + label) if t["pending"] else t["answer"]
        p.close(o, adopt(p, r))
        p.close(c, a)
        a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9, label="again_" + label)
    p.close(c, a)


@case
def oplock_acks(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    for label, level in (("none", 0), ("excl", 8), ("batch", 9), ("bogus", 2)):
        a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9, label="c1_" + label)
        t = p.send_async(o, CREATE, create_body("p_op.bin", access=RO, disp=OPEN, options=0,
                                                oplock=9), label="c2_" + label)
        p.notification(c, wait=1.0, label="break_" + label)
        ack_oplock(p, c, a, level, label="ack_" + label)
        ack_oplock(p, c, a, 1, label="ack_twice_" + label)
        r = p.final(t, wait=2.0, label="final_" + label) if t["pending"] else t["answer"]
        b = adopt(p, r)
        p.close(c, a)
        p.close(o, b)
    a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=1, label="level2")
    ack_oplock(p, c, a, 0, label="ack_without_break")
    ack_oplock(p, c, None, 0, label="ack_bad_handle")
    p.op(c, OPLOCK_BREAK_CMD, struct.pack("<HBBI16s", 25, 0, 0, 0, p.fid(a)), label="bad_size")
    p.close(c, a)


@case
def oplock_close_instead(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9)
    t = p.send_async(o, CREATE, create_body("p_op.bin", access=RO, disp=OPEN, options=0,
                                            oplock=9), label="c2")
    p.notification(c, wait=1.0, label="break")
    p.close(c, a, label="close_instead")
    r = p.final(t, wait=2.0, label="c2_final") if t["pending"] else t["answer"]
    p.close(o, adopt(p, r))


@case
def oplock_writes(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_op.bin", access=RO, disp=OPEN, options=0, oplock=1)
    b = p.create(o, "p_op.bin", access=READ_DATA | WRITE_DATA | SYNCHRONIZE, disp=OPEN,
                 options=0, oplock=1, label="c2_level2")
    p.write(o, b, 0, b"zz", label="c2_write")
    p.notification(c, wait=1.0, label="c1_note")
    p.notification(o, wait=1.0, label="c2_note")
    p.write(o, b, 0, b"yy", label="c2_write_again")
    p.notification(c, wait=0.3, label="c1_note_again")
    p.close(c, a)
    p.close(o, b)


@case
def oplock_overwrite(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    for first in (1, 9):
        a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=first, access=RO,
                     label="c1_%d" % first)
        t = p.send_async(o, CREATE, create_body("p_op.bin", disp=OVERWRITE_IF, options=0,
                                                oplock=0), label="c2_overwrite_%d" % first)
        r = p.notification(c, wait=1.0, label="break_%d" % first)
        if first >= 8 and isinstance(r, dict):
            ack_oplock(p, c, a, 0, label="ack_%d" % first)
        r = p.final(t, wait=2.0, label="final_%d" % first) if t["pending"] else t["answer"]
        b = adopt(p, r)
        p.close(c, a)
        p.close(o, b)


@case
def oplock_rename_delete(p):
    c = _op_file(p)
    p.fresh(c, "p_op2.bin")
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9)
    t = p.send_async(o, CREATE, create_body("p_op.bin", access=DELETE | READ_ATTR, disp=OPEN,
                                            options=0), label="c2_delete_open")
    r = p.notification(c, wait=1.0, label="c1_break")
    if isinstance(r, dict):
        ack_oplock(p, c, a, 1, label="ack")
    r = p.final(t, wait=2.0, label="c2_final") if t["pending"] else t["answer"]
    b = adopt(p, r)
    p.set_info(o, b, 1, 10, link_info("p_op2.bin"), label="c2_rename")
    p.notification(c, wait=0.5, label="c1_after_rename")
    p.set_info(o, b, 1, 13, b"\x01", label="c2_delete")
    p.notification(c, wait=0.5, label="c1_after_delete")
    p.close(o, b)
    p.notification(c, wait=0.5, label="c1_after_close")
    p.close(c, a)


@case
def oplock_timeout(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9)
    t = p.send_async(o, CREATE, create_body("p_op.bin", access=RO, disp=OPEN, options=0),
                     label="c2", wait=1.0)
    p.notification(c, wait=1.0, label="break")
    r = p.final(t, wait=45.0, label="c2_after_timeout") if t["pending"] else t["answer"]
    p.close(o, adopt(p, r))
    ack_oplock(p, c, a, 1, label="late_ack")
    p.close(c, a)


@case
def oplock_cancel(p):
    c = _op_file(p)
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_op.bin", disp=OPEN, options=0, oplock=9)
    t = p.send_async(o, CREATE, create_body("p_op.bin", access=RO, disp=OPEN, options=0),
                     label="c2", wait=1.0)
    p.notification(c, wait=1.0, label="break")
    if t["pending"]:
        p.cancel(t)
    ack_oplock(p, c, a, 1)
    p.close(c, a)


# ------------------------------------------------------------------------------------------------
# Leases
# ------------------------------------------------------------------------------------------------


@case
def lease_grants(p):
    c = p.conn(dialects=NEW_DIALECTS[:2])
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    for i, state in enumerate((1, 2, 4, 3, 5, 6, 7, 0, 0x17, 0xFF)):
        x = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v1(bytes([0x40 + i]) * 16, state)),
                     label="v1_state_%x" % state)
        p.close(c, x)
    x = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=9,
                 contexts=contexts(lease_v1(b"M" * 16, 7)), label="level_not_lease")
    p.close(c, x)
    x = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 label="lease_without_context")
    p.close(c, x)
    x = p.create(c, "p_le.bin", access=READ_ATTR, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(b"N" * 16, 7)), label="attr_open")
    p.close(c, x)


@case
def lease_upgrades(p):
    c = p.conn()
    p.fresh(c, "p_le.bin", "p_le2.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    key = b"K" * 16
    a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 1)), label="r")
    b = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 7)), label="same_key_rwh")
    c2 = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                  contexts=contexts(lease_v1(key, 3)), label="same_key_rh")
    t = p.send_async(c, CREATE, create_body("p_le.bin", access=RO, disp=OPEN, options=0,
                                            oplock=0xFF,
                                            contexts=contexts(lease_v1(b"J" * 16, 7))),
                     label="other_key_rwh", wait=1.0)
    r = p.notification(c, wait=1.0, label="break_for_other_key")
    if isinstance(r, dict) and r["body"][4] & 1:
        ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0], label="ack_other_key")
    r = p.final(t, wait=2.0, label="other_key_final") if t["pending"] else t["answer"]
    d = adopt(p, r)
    x = p.create(c, "p_le2.bin", disp=CREATE_NEW, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 7)), label="key_on_other_file")
    p.close(c, x)
    p.close(c, a)
    p.close(c, b)
    p.close(c, c2)
    p.close(c, d)
    a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 3)), label="after_all_closed")
    p.close(c, a)


@case
def lease_v2_grants(p):
    c = p.conn(dialects=NEW_DIALECTS)
    p.fresh(c, "p_le.bin", "p_led/")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    for i, state in enumerate((1, 3, 5, 7)):
        x = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v2(bytes([0x50 + i]) * 16, state, epoch=10)),
                     label="v2_state_%x" % state)
        p.close(c, x)
    x = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v2(b"P" * 16, 7, flags=4, parent=b"Q" * 16, epoch=5)),
                 label="v2_parent")
    p.close(c, x)
    d = p.create(c, "p_led", disp=CREATE_NEW, options=DIR_FILE, access=RO, oplock=0xFF,
                 contexts=contexts(lease_v2(b"R" * 16, 7)), label="directory_v2")
    p.close(c, d)
    d = p.create(c, "p_led", disp=OPEN, options=DIR_FILE, access=RO, oplock=0xFF,
                 contexts=contexts(lease_v1(b"S" * 16, 3)), label="directory_v1")
    p.close(c, d)


@case
def lease_two_clients(p):
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    for first, second in ((7, 7), (7, 1), (3, 3), (3, 7), (1, 7), (5, 3)):
        key1, key2 = bytes([first]) * 16, bytes([0x80 | second, first]) * 8
        a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v1(key1, first)), label="c1_%x_%x" % (first, second))
        t = p.send_async(o, CREATE, create_body("p_le.bin", access=RO, disp=OPEN, options=0,
                                                oplock=0xFF, contexts=contexts(lease_v1(key2,
                                                                                        second))),
                         label="c2_%x_%x" % (first, second), wait=1.0)
        r = p.notification(c, wait=1.0, label="c1_break_%x_%x" % (first, second))
        if isinstance(r, dict) and r["body"][4] & 1:
            new_state = struct.unpack_from("<I", r["body"], 28)[0]
            ack_lease(p, c, key1, new_state, label="c1_ack_%x_%x" % (first, second))
        r = p.final(t, wait=2.0, label="c2_final_%x_%x" % (first, second)) if t["pending"] \
            else t["answer"]
        b = adopt(p, r)
        p.close(c, a)
        p.close(o, b)


@case
def lease_same_client(p):
    """Two connections with one ClientGuid are one client."""
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn()
    key = b"T" * 16
    a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 7)), label="c1_rwh")
    b = p.create(o, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 7)), label="c2_same_key")
    p.notification(c, wait=0.5, label="c1_note")
    p.close(c, a)
    p.close(o, b)


@case
def lease_acks(p):
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    for label, ack in (("more", 7), ("less", 0), ("write_only", 4), ("same", None)):
        key = label.encode().ljust(16, b"_")[:16]
        a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v1(key, 7)), label="c1_" + label)
        t = p.send_async(o, CREATE, create_body("p_le.bin", access=RO, disp=OPEN, options=0),
                         label="c2_" + label)
        r = p.notification(c, wait=1.0, label="break_" + label)
        state = struct.unpack_from("<I", r["body"], 28)[0] if isinstance(r, dict) else 0
        ack_lease(p, c, key, state if ack is None else ack, label="ack_" + label)
        ack_lease(p, c, key, state, label="ack_twice_" + label)
        r = p.final(t, wait=2.0, label="final_" + label) if t["pending"] else t["answer"]
        b = adopt(p, r)
        p.close(c, a)
        p.close(o, b)
    ack_lease(p, c, b"nobody" * 3 + b"xx", 1, label="ack_unknown_key")


@case
def lease_writes(p):
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    for first in (3, 1):
        key = bytes([0x60 + first]) * 16
        a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v1(key, first)), label="c1_%x" % first)
        b = p.create(o, "p_le.bin", disp=OPEN, options=0, label="c2_%x" % first)
        p.notification(c, wait=0.5, label="on_open_%x" % first)
        p.write(o, b, 0, b"abc", label="c2_write_%x" % first)
        r = p.notification(c, wait=1.0, label="on_write_%x" % first)
        if isinstance(r, dict) and r["body"][4] & 1:
            ack_lease(p, c, key, 0, label="ack_write_%x" % first)
        p.close(c, a)
        p.close(o, b)


@case
def lease_share_conflict(p):
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    for first, second_access, second_share in ((7, DELETE, 7), (7, READ_DATA, 0),
                                               (3, DELETE, 7), (3, READ_DATA, 0),
                                               (1, DELETE, 7)):
        key = bytes([0x70 + first + (second_access & 1)]) * 16
        a = p.create(c, "p_le.bin", access=RO, share=1, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v1(key, first)),
                     label="c1_%x_%x" % (first, second_access))
        t = p.send_async(o, CREATE, create_body("p_le.bin", access=second_access,
                                                share=second_share, disp=OPEN, options=0),
                         label="c2_%x_%x" % (first, second_access), wait=1.0)
        r = p.notification(c, wait=1.0, label="break_%x_%x" % (first, second_access))
        if isinstance(r, dict):
            new_state = struct.unpack_from("<I", r["body"], 28)[0]
            if r["body"][4] & 1:
                ack_lease(p, c, key, new_state, label="ack_%x_%x" % (first, second_access))
                r2 = p.notification(c, wait=0.5, label="second_break_%x_%x" % (first,
                                                                              second_access))
                if isinstance(r2, dict) and r2["body"][4] & 1:
                    ack_lease(p, c, key, struct.unpack_from("<I", r2["body"], 28)[0],
                              label="second_ack_%x_%x" % (first, second_access))
        r = p.final(t, wait=2.0, label="final_%x_%x" % (first, second_access)) if t["pending"] \
            else t["answer"]
        b = adopt(p, r)
        p.close(c, a)
        p.close(o, b)


@case
def lease_rename_delete(p):
    c = p.conn()
    p.fresh(c, "p_le.bin", "p_le2.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    key = b"U" * 16
    a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 3)), label="c1_rh")
    t = p.send_async(o, CREATE, create_body("p_le.bin", access=DELETE, disp=OPEN, options=0),
                     label="c2_open_delete")
    r = p.notification(c, wait=1.0, label="on_open")
    r = p.final(t, wait=2.0, label="c2_final") if t["pending"] else t["answer"]
    b = adopt(p, r)
    t = p.send_async(o, SET_INFO, struct.pack("<HBBIHHI16s", 33, 1, 10,
                                             len(link_info("p_le2.bin")), 96, 0, 0, p.fid(b)) +
                     link_info("p_le2.bin"), label="c2_rename", wait=1.0)
    r = p.notification(c, wait=1.0, label="on_rename")
    if isinstance(r, dict) and r["body"][4] & 1:
        ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0], label="ack_rename")
    if waits(t):
        p.final(t, wait=2.0, label="c2_rename_final")
    t = p.send_async(o, SET_INFO, struct.pack("<HBBIHHI16s", 33, 1, 13, 1, 96, 0, 0, p.fid(b)) +
                     b"\x01", label="c2_delete", wait=1.0)
    r = p.notification(c, wait=1.0, label="on_delete")
    if isinstance(r, dict) and r["body"][4] & 1:
        ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0], label="ack_delete")
    if waits(t):
        p.final(t, wait=2.0, label="c2_delete_final")
    p.close(o, b)
    p.notification(c, wait=0.5, label="on_close")
    p.close(c, a)


@case
def lease_overwrite(p):
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    for first in (7, 1):
        key = bytes([0x90 + first]) * 16
        a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v1(key, first)), label="c1_%x" % first)
        t = p.send_async(o, CREATE, create_body("p_le.bin", disp=OVERWRITE_IF, options=0),
                         label="c2_%x" % first, wait=1.0)
        r = p.notification(c, wait=1.0, label="break_%x" % first)
        if isinstance(r, dict) and r["body"][4] & 1:
            ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0],
                      label="ack_%x" % first)
        r = p.final(t, wait=2.0, label="final_%x" % first) if t["pending"] else t["answer"]
        b = adopt(p, r)
        p.close(c, a)
        p.close(o, b)


@case
def lease_timeout(p):
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    key = b"V" * 16
    a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(key, 7)), label="c1")
    t = p.send_async(o, CREATE, create_body("p_le.bin", access=RO, disp=OPEN, options=0),
                     label="c2", wait=1.0)
    p.notification(c, wait=1.0, label="break")
    r = p.final(t, wait=45.0, label="c2_after_timeout") if t["pending"] else t["answer"]
    p.close(o, adopt(p, r))
    ack_lease(p, c, key, 1, label="late_ack")
    p.close(c, a)


# ------------------------------------------------------------------------------------------------
# Durable handles
# ------------------------------------------------------------------------------------------------


def _durable_case(p, dialects, label, oplock, extra):
    c = p.conn(dialects=dialects)
    p.fresh(c, "p_du.bin")
    h = p.create(c, "p_du.bin", disp=CREATE_NEW)
    p.close(c, h)
    x = p.create(c, "p_du.bin", disp=OPEN, options=0, oplock=oplock,
                 contexts=contexts(*extra), label=label)
    p.close(c, x)
    return c


@case
def durable_v1(p):
    c = _durable_case(p, (0x0202, 0x0210), "batch_dhnq", 9, [(b"DHnQ", b"\0" * 16)])
    for label, oplock, extra in (
            ("excl_dhnq", 8, [(b"DHnQ", b"\0" * 16)]),
            ("level2_dhnq", 1, [(b"DHnQ", b"\0" * 16)]),
            ("lease_rh_dhnq", 0xFF, [lease_v1(b"d" * 16, 3), (b"DHnQ", b"\0" * 16)]),
            ("lease_r_dhnq", 0xFF, [lease_v1(b"e" * 16, 1), (b"DHnQ", b"\0" * 16)]),
            ("reconnect_dhnc", 9, [(b"DHnC", b"\x11" * 16)]),
            ("both", 9, [(b"DHnQ", b"\0" * 16), (b"DHnC", b"\x11" * 16)])):
        x = p.create(c, "p_du.bin", disp=OPEN, options=0, oplock=oplock,
                     contexts=contexts(*extra), label=label)
        p.close(c, x)


@case
def durable_v2(p):
    dh2q = struct.pack("<IIQ16s", 0, 0, 0, b"g" * 16)
    c = _durable_case(p, NEW_DIALECTS, "batch_dh2q", 9, [(b"DH2Q", dh2q)])
    for label, oplock, extra in (
            ("lease_rh_dh2q", 0xFF, [lease_v2(b"f" * 16, 3), (b"DH2Q", dh2q)]),
            ("persistent", 9, [(b"DH2Q", struct.pack("<IIQ16s", 0, 2, 0, b"h" * 16))]),
            ("timeout", 9, [(b"DH2Q", struct.pack("<IIQ16s", 1000, 0, 0, b"i" * 16))]),
            ("reconnect_dh2c", 9, [(b"DH2C", b"\x22" * 16 + b"g" * 16 + struct.pack("<I", 0))]),
            ("q_and_c", 9, [(b"DH2Q", dh2q),
                            (b"DH2C", b"\x22" * 16 + b"g" * 16 + struct.pack("<I", 0))]),
            ("v1_and_v2", 9, [(b"DHnQ", b"\0" * 16), (b"DH2Q", dh2q)]),
            ("short_dh2q", 9, [(b"DH2Q", b"\0" * 8)])):
        x = p.create(c, "p_du.bin", disp=OPEN, options=0, oplock=oplock,
                     contexts=contexts(*extra), label=label)
        p.close(c, x)


@case
def durable_reconnect(p):
    """A handle that was asked to be durable, then its connection drops."""
    c = p.conn()
    p.fresh(c, "p_du2.bin")
    o = p.conn()
    h = p.create(o, "p_du2.bin", oplock=9, contexts=contexts((b"DHnQ", b"\0" * 16)),
                 label="durable_open")
    fid = p.fid(h)
    p.drop(o)
    time.sleep(1.0)
    x = p.create(c, "p_du2.bin", disp=OPEN, options=0, oplock=9,
                 contexts=contexts((b"DHnC", fid)), label="reconnect")
    p.close(c, x)
    x = p.create(c, "p_du2.bin", disp=OPEN, options=0, label="open_after")
    p.close(c, x)


def _dir_holder(p):
    c = p.conn(dialects=NEW_DIALECTS)
    p.fresh(c, "p_dl/", "p_dl\\a.txt", "p_dl\\b.txt", "p_dl\\c.txt", "p_dl\\d/")
    d = p.create(c, "p_dl", disp=CREATE_NEW, options=DIR_FILE, access=RO)
    p.close(c, d)
    h = p.create(c, "p_dl\\a.txt", disp=CREATE_NEW)
    p.close(c, h)
    return c, p.conn(guid=CLIENT_B)


@case
def lease_directory_breaks(p):
    """What a directory lease is told of changes below it."""
    c, o = _dir_holder(p)
    for i, what in enumerate(("create", "write", "rename", "delete", "mkdir", "attributes",
                              "read")):
        key = bytes([0xA0 + i]) * 16
        p.remove(c, "p_dl\\c.txt")
        h = p.create(c, "p_dl\\a.txt", disp=OPEN_IF)
        p.close(c, h)
        d = p.create(c, "p_dl", disp=OPEN, options=DIR_FILE, access=RO, oplock=0xFF,
                     contexts=contexts(lease_v2(key, 3)), label="dir_" + what)
        if what == "create":
            h = p.create(o, "p_dl\\b.txt", disp=CREATE_NEW, label="do_create")
        elif what == "mkdir":
            h = p.create(o, "p_dl\\d", disp=CREATE_NEW, options=DIR_FILE, label="do_mkdir")
        else:
            h = p.create(o, "p_dl\\a.txt", disp=OPEN, options=0, label="do_open_" + what)
        r = p.notification(c, wait=0.7, label="on_open_" + what)
        if isinstance(r, dict) and r["body"][4] & 1:
            ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0],
                      label="ack_open_" + what)
        if what == "write":
            p.write(o, h, 0, b"zz", label="do_write")
        elif what == "rename":
            p.set_info(o, h, 1, 10, link_info("p_dl\\c.txt"), label="do_rename")
        elif what == "delete":
            p.set_info(o, h, 1, 13, b"\x01", label="do_delete")
        elif what == "attributes":
            p.set_info(o, h, 1, 4, _basic(attrs=0x2), label="do_attributes")
        elif what == "read":
            p.read(o, h, 0, 4, label="do_read")
        r = p.notification(c, wait=0.7, label="on_change_" + what)
        if isinstance(r, dict) and r["body"][4] & 1:
            ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0],
                      label="ack_change_" + what)
        p.close(o, h)
        r = p.notification(c, wait=0.7, label="on_close_" + what)
        if isinstance(r, dict) and r["body"][4] & 1:
            ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0],
                      label="ack_close_" + what)
        p.close(c, d)


def _basic(attrs=0, write_time=0):
    return struct.pack("<QQQQII", 0, 0, write_time, 0, attrs, 0)


@case
def lease_delete_direct(p):
    """A deletion and a truncation of a file another client caches."""
    c = p.conn()
    p.fresh(c, "p_le.bin")
    h = p.create(c, "p_le.bin", disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    for i, what in enumerate(("delete", "truncate", "allocate", "attributes", "lock")):
        key = bytes([0xB0 + i]) * 16
        a = p.create(c, "p_le.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                     contexts=contexts(lease_v1(key, 3)), label="c1_" + what)
        b = p.create(o, "p_le.bin", disp=OPEN, options=0, label="c2_" + what)
        p.notification(c, wait=0.5, label="on_open_" + what)
        if what == "delete":
            t = p.send_async(o, SET_INFO, struct.pack("<HBBIHHI16s", 33, 1, 13, 1, 96, 0, 0,
                                                      p.fid(b)) + b"\x01",
                             label="do_" + what, wait=1.0)
        elif what == "truncate":
            t = p.send_async(o, SET_INFO, struct.pack("<HBBIHHI16s", 33, 1, 20, 8, 96, 0, 0,
                                                      p.fid(b)) + struct.pack("<Q", 2),
                             label="do_" + what, wait=1.0)
        elif what == "allocate":
            t = p.send_async(o, SET_INFO, struct.pack("<HBBIHHI16s", 33, 1, 19, 8, 96, 0, 0,
                                                      p.fid(b)) + struct.pack("<Q", 8192),
                             label="do_" + what, wait=1.0)
        elif what == "attributes":
            t = p.send_async(o, SET_INFO, struct.pack("<HBBIHHI16s", 33, 1, 4, 40, 96, 0, 0,
                                                      p.fid(b)) + _basic(attrs=2),
                             label="do_" + what, wait=1.0)
        else:
            t = p.send_async(o, LOCK, p.lock_body(b, [(0, 4, SHARED | FAIL_NOW)]),
                             label="do_" + what, wait=1.0)
        r = p.notification(c, wait=0.7, label="on_" + what)
        if isinstance(r, dict) and r["body"][4] & 1:
            ack_lease(p, c, key, struct.unpack_from("<I", r["body"], 28)[0], label="ack_" + what)
        if waits(t):
            p.final(t, wait=2.0, label="final_" + what)
        if what == "delete":
            p.set_info(o, b, 1, 13, b"\x00", label="undo_delete")
        p.close(c, a)
        p.close(o, b)


@case
def lease_oplock_mix(p):
    """A lease and a batch oplock of two clients on one file."""
    c = p.conn()
    p.fresh(c, "p_mx.bin")
    h = p.create(c, "p_mx.bin", disp=CREATE_NEW)
    p.close(c, h)
    o = p.conn(guid=CLIENT_B)
    a = p.create(c, "p_mx.bin", access=RO, disp=OPEN, options=0, oplock=9, label="c1_batch")
    t = p.send_async(o, CREATE, create_body("p_mx.bin", access=RO, disp=OPEN, options=0,
                                            oplock=0xFF, contexts=contexts(
                                                lease_v1(b"W" * 16, 7))), label="c2_lease",
                     wait=1.0)
    r = p.notification(c, wait=1.0, label="c1_break")
    if isinstance(r, dict):
        ack_oplock(p, c, a, 1, label="ack")
    r = p.final(t, wait=2.0, label="c2_final") if t["pending"] else t["answer"]
    b = adopt(p, r)
    p.close(c, a)
    p.close(o, b)
    a = p.create(c, "p_mx.bin", access=RO, disp=OPEN, options=0, oplock=0xFF,
                 contexts=contexts(lease_v1(b"X" * 16, 7)), label="c1_lease")
    t = p.send_async(o, CREATE, create_body("p_mx.bin", access=RO, disp=OPEN, options=0,
                                            oplock=9), label="c2_batch", wait=1.0)
    r = p.notification(c, wait=1.0, label="c1_lease_break")
    if isinstance(r, dict) and r["body"][4] & 1:
        ack_lease(p, c, b"X" * 16, struct.unpack_from("<I", r["body"], 28)[0], label="ack_lease")
    r = p.final(t, wait=2.0, label="c2_batch_final") if t["pending"] else t["answer"]
    b = adopt(p, r)
    p.close(c, a)
    p.close(o, b)


def _dh2q(timeout=0, flags=0, guid=b"g" * 16):
    return (b"DH2Q", struct.pack("<IIQ16s", timeout, flags, 0, guid))


def _durable_open(p, name, o, oplock=9, extra=None, label="durable_open"):
    extra = extra or [(b"DHnQ", b"\0" * 16)]
    return p.create(o, name, oplock=oplock, contexts=contexts(*extra), label=label)


@case
def durable_timeouts(p):
    c = p.conn(dialects=NEW_DIALECTS)
    p.fresh(c, "p_dt.bin")
    for label, ms in (("t_0", 0), ("t_1", 1), ("t_300000", 300000), ("t_10000000", 10000000),
                      ("t_max", 0xFFFFFFFF)):
        h = p.create(c, "p_dt.bin", oplock=9, contexts=contexts(_dh2q(timeout=ms)), label=label)
        p.close(c, h)


@case
def durable_reconnect_v2(p):
    c = p.conn(dialects=NEW_DIALECTS)
    p.fresh(c, "p_du3.bin")
    o = p.conn(dialects=NEW_DIALECTS)
    h = _durable_open(p, "p_du3.bin", o, extra=[_dh2q(guid=b"v" * 16)])
    p.write(o, h, 0, b"kept", label="write_before")
    fid = p.fid(h)
    p.drop(o)
    time.sleep(1.0)
    dh2c = (b"DH2C", fid + b"v" * 16 + struct.pack("<I", 0))
    bad = (b"DH2C", fid + b"w" * 16 + struct.pack("<I", 0))
    p.create(c, "p_du3.bin", disp=OPEN, options=0, oplock=9, contexts=contexts(bad),
             label="wrong_create_guid")
    x = p.create(c, "p_du3.bin", disp=OPEN, options=0, oplock=9, contexts=contexts(dh2c),
                 label="reconnect")
    p.read(c, x, 0, 10, label="read_after")
    p.create(c, "p_du3.bin", disp=OPEN, options=0, oplock=9, contexts=contexts(dh2c),
             label="reconnect_twice")
    p.close(c, x)


@case
def durable_reconnect_refused(p):
    c = p.conn()
    p.fresh(c, "p_du4.bin", "p_du5.bin")
    o = p.conn()
    h = _durable_open(p, "p_du4.bin", o)
    fid = p.fid(h)
    p.drop(o)
    time.sleep(1.0)
    x = p.create(c, "p_du5.bin", disp=OPEN, options=0, contexts=contexts((b"DHnC", fid)),
                 label="other_name")
    p.query_info(c, x, 1, 18, label="all_of_reconnected")
    p.close(c, x)
    for label, guid, oplock in (("no_oplock_asked", CLIENT_B, 0), ("other_client", CLIENT_C, 9)):
        o = p.conn(guid=CLIENT_B)
        h = _durable_open(p, "p_du4.bin", o, label="durable_open_" + label)
        fid = p.fid(h)
        p.drop(o)
        time.sleep(1.0)
        w = p.conn(guid=guid)
        x = p.create(w, "p_du4.bin", disp=OPEN, options=0, oplock=oplock,
                     contexts=contexts((b"DHnC", fid)), label=label)
        p.close(w, x)


@case
def durable_purged_by_open(p):
    """Another client opens the file of a disconnected durable handle."""
    c = p.conn()
    p.fresh(c, "p_du6.bin")
    o = p.conn(guid=CLIENT_B)
    h = _durable_open(p, "p_du6.bin", o)
    fid = p.fid(h)
    p.drop(o)
    time.sleep(1.0)
    x = p.create(c, "p_du6.bin", disp=OPEN, options=0, oplock=9, label="other_open")
    p.close(c, x)
    p.create(c, "p_du6.bin", disp=OPEN, options=0, oplock=9, contexts=contexts((b"DHnC", fid)),
             label="reconnect_after")


@case
def durable_delete_on_close(p):
    c = p.conn()
    p.fresh(c, "p_du7.bin")
    o = p.conn()
    h = p.create(o, "p_du7.bin", oplock=9, options=DELETE_ON_CLOSE,
                 contexts=contexts((b"DHnQ", b"\0" * 16)), label="durable_doc")
    p.drop(o)
    time.sleep(1.0)
    x = p.create(c, "p_du7.bin", disp=OPEN, options=0, label="open_after_drop")
    p.close(c, x)


@case
def durable_directory(p):
    c = p.conn()
    p.fresh(c, "p_dud/")
    h = p.create(c, "p_dud", disp=CREATE_NEW, options=DIR_FILE, oplock=9,
                 contexts=contexts((b"DHnQ", b"\0" * 16)), label="directory")
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# MAXIMUM_ALLOWED
# ------------------------------------------------------------------------------------------------


def _max(p, c, name, label, options=0, extra=0, disp=OPEN):
    h = p.create(c, name, access=MAXIMUM | extra, disp=disp, options=options,
                 contexts=contexts((b"MxAc", b"")), label=label)
    if h is not None:
        p.query_info(c, h, 1, 8, label=label + "_access")
        p.close(c, h)


@case
def maxaccess_files(p):
    c = p.conn()
    p.fresh(c, "p_ma.txt", "p_ma_ro.txt", "p_ma_hid.txt", "p_mad/", "p_ma_new.txt")
    h = p.create(c, "p_ma.txt", disp=CREATE_NEW)
    p.close(c, h)
    h = p.create(c, "p_ma_ro.txt", disp=CREATE_NEW, attrs=1)
    p.close(c, h)
    h = p.create(c, "p_ma_hid.txt", disp=CREATE_NEW, attrs=6)
    p.close(c, h)
    d = p.create(c, "p_mad", disp=CREATE_NEW, options=DIR_FILE)
    p.close(c, d)
    _max(p, c, "p_ma.txt", "plain")
    _max(p, c, "p_ma_ro.txt", "readonly")
    _max(p, c, "p_ma_hid.txt", "hidden")
    _max(p, c, "p_mad", "directory", options=DIR_FILE)
    _max(p, c, "", "root", options=DIR_FILE)
    _max(p, c, "2026", "existing_dir", options=DIR_FILE)
    _max(p, c, "2026\\revenue.csv", "existing_file")
    _max(p, c, "p_ma.txt", "plain_plus_delete", extra=DELETE)
    _max(p, c, "p_ma_ro.txt", "readonly_plus_write", extra=WRITE_DATA)
    _max(p, c, "p_ma_ro.txt", "readonly_plus_delete", extra=DELETE)
    _max(p, c, "p_ma.txt", "plain_plus_sacl", extra=0x01000000)
    _max(p, c, "p_ma_new.txt", "created", disp=OPEN_IF)
    _max(p, c, "p_ma.txt", "overwrite", disp=OVERWRITE_IF)
    for label, access, options in (("mxac_readonly", RO, 0), ("mxac_write", RW, 0)):
        x = p.create(c, "p_ma_ro.txt" if "readonly" in label else "p_ma.txt", access=access,
                     disp=OPEN, options=options, contexts=contexts((b"MxAc", b"")), label=label)
        p.close(c, x)


@case
def maxaccess_shares(p):
    for share in ("public", "jsmith"):
        c = p.conn(share=share)
        _max(p, c, "", "%s_root" % share, options=DIR_FILE)
        if share == "public":
            _max(p, c, "opening-hours.txt", "public_file")
            _max(p, c, "brochures", "public_dir", options=DIR_FILE)
            _max(p, c, "opening-hours.txt", "public_file_plus_write", extra=WRITE_DATA)


@case
def maxaccess_pipe(p):
    c = p.conn(share="IPC$")
    h = p.create(c, "srvsvc", access=MAXIMUM, disp=OPEN, options=0, attrs=0,
                 contexts=contexts((b"MxAc", b"")), label="pipe")
    p.query_info(c, h, 1, 8, label="pipe_access")
    p.close(c, h)


@case
def maxaccess_explicit(p):
    """What may be asked for beside MAXIMUM_ALLOWED."""
    c = p.conn()
    p.fresh(c, "p_me.txt", "p_me_ro.txt", "p_med/", "p_me_rod/")
    h = p.create(c, "p_me.txt", disp=CREATE_NEW)
    p.close(c, h)
    h = p.create(c, "p_me_ro.txt", disp=CREATE_NEW, attrs=1)
    p.close(c, h)
    h = p.create(c, "p_med", disp=CREATE_NEW, options=DIR_FILE)
    p.close(c, h)
    h = p.create(c, "p_me_rod", disp=CREATE_NEW, options=DIR_FILE, attrs=0x11)
    p.close(c, h)
    for name, options in (("p_me.txt", 0), ("p_me_ro.txt", 0), ("p_med", DIR_FILE),
                          ("p_me_rod", DIR_FILE)):
        for label, access in (("max", MAXIMUM), ("delete", DELETE), ("max_delete",
                                                                   MAXIMUM | DELETE),
                              ("max_read", MAXIMUM | READ_DATA), ("max_write", MAXIMUM |
                                                                   WRITE_DATA),
                              ("max_wdac", MAXIMUM | WRITE_DAC), ("write", WRITE_DATA),
                              ("wattr", WRITE_ATTR), ("max_wattr", MAXIMUM | WRITE_ATTR),
                              ("delete_child", 0x40), ("write_owner", WRITE_OWNER)):
            x = p.create(c, name, access=access, disp=OPEN, options=options,
                         label="%s_%s" % (name, label))
            if x is not None:
                p.query_info(c, x, 1, 8, label="%s_%s_access" % (name, label))
                p.close(c, x)


# ------------------------------------------------------------------------------------------------
# Change notification details
# ------------------------------------------------------------------------------------------------


@case
def notify_write_time(p):
    c, a = _nt(p)
    d = p.create(c, "p_nt", options=DIR_FILE, disp=OPEN, access=RO)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 0), label="watch")
    h = p.create(a, "p_nt\\f.txt", disp=OPEN, options=0)
    p.write(a, h, 0, b"one")
    p.final(t, wait=0.5, label="on_write")
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 0), label="second", wait=0.2)
    p.final(t, wait=3.0, label="delayed")
    p.write(a, h, 0, b"two")
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 0), label="third", wait=0.5)
    p.final(t, wait=3.0, label="third_delayed")
    p.write(a, h, 0, b"three")
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 0), label="fourth", wait=0.5)
    p.close(a, h)
    p.final(t, wait=0.5, label="on_close")
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 0), label="after", wait=0.5)
    if t["pending"]:
        p.cancel(t)
    p.close(c, d)


@case
def notify_write_time_bits(p):
    """Which filter bits the delayed write time is told under."""
    c, a = _nt(p)
    watches = []
    for bit in range(12):
        d = p.create(c, "p_nt", options=DIR_FILE, disp=OPEN, access=RO)
        watches.append((bit, d, p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 1 << bit, 0),
                                             label="watch bit %d" % bit, wait=0.05)))
    h = p.create(a, "p_nt\\f.txt", disp=OPEN, options=0)
    p.write(a, h, 0, b"one")
    for bit, d, t in watches:
        p.final(t, wait=0.05, label="now bit %d" % bit)
    later = []
    for bit, d, t in watches:
        later.append((bit, d, p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 1 << bit, 0),
                                           label="later bit %d" % bit, wait=0.05)))
    time.sleep(2.5)
    for bit, d, t in later:
        p.final(t, wait=0.05, label="delayed bit %d" % bit)
    p.close(a, h)
    for bit, d, t in watches:
        p.close(c, d)


@case
def notify_below_after_rename(p):
    c, a = _nt(p)
    d = p.create(c, "p_nt", options=DIR_FILE, disp=OPEN, access=RO)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="watch")
    f = p.create(a, "p_nt\\sub\\i.txt", disp=OPEN, options=0)
    p.write(a, f, 0, b"x")
    p.close(a, f)
    time.sleep(0.5)
    p.final(t, wait=0.5, label="below_before")
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="drain", wait=0.5)
    if t["pending"]:
        p.cancel(t)
    h = p.create(a, "p_nt\\sub", options=DIR_FILE, access=DELETE, disp=OPEN)
    p.set_info(a, h, 1, 10, link_info("p_nt\\d"), label="rename")
    p.close(a, h)
    time.sleep(0.5)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="renamed", wait=0.5)
    f = p.create(a, "p_nt\\d\\i.txt", disp=OPEN, options=0)
    p.write(a, f, 0, b"y")
    p.close(a, f)
    time.sleep(0.5)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="below_after", wait=0.5)
    p.final(t, wait=2.5, label="below_after_later")
    if t["pending"]:
        p.cancel(t)
    f = p.create(a, "p_nt\\d\\new2.txt", disp=CREATE_NEW, options=0)
    p.close(a, f)
    time.sleep(0.5)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="create_below", wait=0.5)
    if t["pending"]:
        p.cancel(t)
    p.close(c, d)


@case
def notify_write_close_fast(p):
    """A write followed at once by the close."""
    c, a = _nt(p)
    d = p.create(c, "p_nt", options=DIR_FILE, disp=OPEN, access=RO)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 0), label="watch")
    h = p.create(a, "p_nt\\f.txt", disp=OPEN, options=0)
    p.write(a, h, 0, b"one")
    p.close(a, h)
    time.sleep(0.5)
    p.final(t, wait=0.5, label="first")
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 0), label="second", wait=0.5)
    p.final(t, wait=2.5, label="second_later")
    if t["pending"]:
        p.cancel(t)
    p.close(c, d)


@case
def notify_from_above(p):
    """A watch of the whole tree above a renamed and a moved directory."""
    c, a = _nt(p)
    d = p.create(c, "p_nt", options=DIR_FILE, disp=OPEN, access=RO)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="watch")
    h = p.create(a, "p_nt\\sub", options=DIR_FILE, access=DELETE, disp=OPEN)
    p.set_info(a, h, 1, 10, link_info("p_nt\\d"), label="rename")
    p.close(a, h)
    time.sleep(0.5)
    p.final(t, wait=0.5, label="first")
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="second", wait=0.5)
    if t["pending"]:
        p.cancel(t)
    f = p.create(a, "p_nt\\d\\i.txt", disp=OPEN, options=0)
    p.write(a, f, 0, b"x")
    p.close(a, f)
    time.sleep(0.5)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="third", wait=0.5)
    if t["pending"]:
        p.cancel(t)
    h = p.create(a, "p_nt\\d", options=DIR_FILE, access=DELETE, disp=OPEN)
    p.set_info(a, h, 1, 10, link_info("p_nt_x\\d"), label="move_out")
    p.close(a, h)
    time.sleep(0.5)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="fourth", wait=0.5)
    if t["pending"]:
        p.cancel(t)
    h = p.create(a, "p_nt_x\\d", options=DIR_FILE, access=DELETE, disp=OPEN)
    p.set_info(a, h, 1, 10, link_info("p_nt\\sub"), label="move_back")
    p.close(a, h)
    p.close(c, d)


@case
def notify_streams(p):
    c, a = _nt(p)
    d = p.create(c, "p_nt", options=DIR_FILE, disp=OPEN, access=RO)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 0xFFF, 1), label="watch")
    h = p.create(a, "p_nt\\f.txt:extra", label="create_stream")
    p.close(a, h)
    time.sleep(0.5)
    p.final(t, wait=0.5, label="first")
    h = p.create(a, "p_nt\\f.txt", disp=OPEN, options=0)
    p.query_info(a, h, 1, 22, label="stream_info")
    p.close(a, h)
    p.close(c, d)


@case
def ioctl_compression(p):
    """FSCTL_SET_COMPRESSION with input, and a zeroed range under another open's lock."""
    c = p.conn()
    p.fresh(c, "p_cz.bin")
    h = p.create(c, "p_cz.bin", disp=CREATE_NEW)
    p.write(c, h, 0, b"q" * 100)
    for label, data in (("none", struct.pack("<H", 0)), ("default", struct.pack("<H", 1)),
                        ("lznt1", struct.pack("<H", 2)), ("odd", struct.pack("<H", 7)),
                        ("short", b"\0"), ("long", struct.pack("<I", 1))):
        p.ioctl(c, h, 0x0009C040, data=data, label="compress_" + label)
    p.ioctl(c, h, 0x0009003C, label="compression_after")
    b = p.create(c, "p_cz.bin", disp=OPEN, options=0)
    p.lock(c, h, [(10, 10, EXCLUSIVE | FAIL_NOW)], label="lock")
    p.ioctl(c, b, 0x000980C8, data=struct.pack("<QQ", 0, 15), label="zero_over_lock")
    p.ioctl(c, b, 0x000980C8, data=struct.pack("<QQ", 30, 50), label="zero_beside_lock")
    p.ioctl(c, h, 0x000980C8, data=struct.pack("<QQ", 10, 20), label="zero_own_lock")
    p.read(c, h, 0, 30, label="content")
    p.close(c, b)
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# Control codes by target
# ------------------------------------------------------------------------------------------------

FSCTLS = (
    0x00000000, 0x00060194, 0x000601B0, 0x00090000, 0x00090004, 0x00090008, 0x0009000C,
    0x00090010, 0x00090014, 0x00090018, 0x0009001C, 0x00090020, 0x00090028, 0x0009002C,
    0x0009003C, 0x0009004B, 0x00090058, 0x0009005C, 0x00090060, 0x00090064, 0x00090068,
    0x0009006F, 0x00090073, 0x00090074, 0x00090078, 0x0009007B, 0x00090083, 0x0009008F,
    0x00090093, 0x0009009C, 0x000900A0, 0x000900A4, 0x000900A8, 0x000900AC, 0x000900B3,
    0x000900BB, 0x000900BC, 0x000900C0, 0x000900C4, 0x000900C8, 0x000900CF, 0x000900D7,
    0x000900DF, 0x000900E3, 0x000900E7, 0x000900EB, 0x000900EF, 0x000900F0, 0x000900F4,
    0x000900F8, 0x000900FF, 0x00090108, 0x0009010C, 0x00090110, 0x00090117, 0x00090120,
    0x0009013C, 0x00090140, 0x00090144, 0x00090148, 0x0009014C, 0x00090150, 0x0009016C,
    0x00090194, 0x000901B4, 0x000901BC, 0x000901F8, 0x00090224, 0x00090228, 0x00090238,
    0x0009023C, 0x00090240, 0x00090244, 0x00090277, 0x0009027C, 0x00090284, 0x000940B7,
    0x000940CF, 0x000941A0, 0x00094264, 0x000944E8, 0x00098031, 0x00098078, 0x00098098,
    0x000980C8, 0x000980D0, 0x000980E0, 0x000981F8, 0x00098208, 0x00098268, 0x00098344,
    0x000983E8, 0x0009C040, 0x0009C280, 0x00110018, 0x0011400C, 0x0011C017, 0x00140078,
    0x001401D4, 0x001401FC, 0x00140204, 0x001400FC, 0x00144064, 0x001440F2, 0x001441BB,
    0x001480F2,
)


def _sweep(p, c, h, fid=None, data=b"", label="", max_out=65536, codes=FSCTLS):
    for code in codes:
        if code == 0x00140204:
            continue
        p.ioctl(c, h, code, data=data, max_out=max_out, fid=fid, label="%s%08x" % (label, code))


@case
def ioctl_sweep_file(p):
    c = p.conn()
    p.fresh(c, "p_sw.bin")
    h = p.create(c, "p_sw.bin", disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    _sweep(p, c, h)


@case
def ioctl_sweep_dir(p):
    c = p.conn()
    p.fresh(c, "p_swd/")
    h = p.create(c, "p_swd", disp=CREATE_NEW, options=DIR_FILE)
    _sweep(p, c, h)


@case
def ioctl_sweep_pipe(p):
    c = p.conn(share="IPC$")
    h = p.create(c, "srvsvc", access=RW, disp=OPEN, options=0, attrs=0)
    _sweep(p, c, h, codes=[x for x in FSCTLS if x != 0x0011C017])


@case
def ioctl_sweep_nofile(p):
    c = p.conn()
    _sweep(p, c, None, fid=ALL_FIDS)


@case
def ioctl_sweep_zeros(p):
    c = p.conn()
    p.fresh(c, "p_sz.bin")
    h = p.create(c, "p_sz.bin", disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    _sweep(p, c, h, data=b"\0" * 64)


@case
def ioctl_sweep_small_out(p):
    c = p.conn()
    p.fresh(c, "p_so.bin")
    h = p.create(c, "p_so.bin", disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    _sweep(p, c, h, max_out=0, label="0_", codes=(0x0009003C, 0x000900A8, 0x000900C0,
                                                  0x000940CF, 0x00140078, 0x001401FC,
                                                  0x00144064, 0x001440F2, 0x000901B4))
    _sweep(p, c, h, max_out=12, label="12_", codes=(0x00144064, 0x001441BB, 0x0009003C))
    _sweep(p, c, h, max_out=16, label="16_", codes=(0x00144064,))


@case
def ioctl_reparse(p):
    c = p.conn()
    p.fresh(c, "p_rp2.bin", "p_rp2d/")
    h = p.create(c, "p_rp2.bin", disp=CREATE_NEW, label="file_open")
    d = p.create(c, "p_rp2d", disp=CREATE_NEW, options=DIR_FILE, label="dir_open")
    tag = struct.pack("<IHH", 0x80000017, 4, 0) + b"abcd"
    p.ioctl(c, h, 0x000900A8, label="get_before")
    p.ioctl(c, h, 0x000900AC, data=tag, label="delete_before")
    for label, data in (("empty", b""), ("short", tag[:7]),
                        ("symlink", struct.pack("<IHH", 0xA000000C, 12, 0) + b"\0" * 12),
                        ("tag", tag)):
        p.ioctl(c, h, 0x000900A4, data=data, label="file_" + label)
        p.ioctl(c, d, 0x000900A4, data=data, label="dir_" + label)
    p.ioctl(c, h, 0x000900A8, label="get_file")
    p.read(c, h, 0, 16, label="read_reparse")
    p.ioctl(c, h, 0x000900AC, data=struct.pack("<IHH", 0x80000018, 0, 0), label="delete_other_tag")
    p.ioctl(c, h, 0x000900AC, data=tag[:4] + struct.pack("<HH", 0, 0), label="delete_tag")
    p.ioctl(c, h, 0x000900A8, label="get_after_delete")
    p.close(c, h)
    p.close(c, d)


# ------------------------------------------------------------------------------------------------
# NDR64
# ------------------------------------------------------------------------------------------------

SRVSVC = bytes.fromhex("c84f324b7016d30112785a47bf6ee188")
WKSSVC = bytes.fromhex("98d0ff6b12a11036983346c3f87e345a")
NDR32 = bytes.fromhex("045d888aeb1cc9119fe808002b104860")
NDR64 = bytes.fromhex("33057171babe37498319b5dbef9ccc36")
BTFN = bytes.fromhex("2c1cb76c129840450300000000000000")


def bind(entries, call_id=1, ptype=11):
    ctx = b""
    for i, (abstract, transfers) in enumerate(entries):
        ctx += struct.pack("<HBB", i, len(transfers), 0) + abstract[0] + \
            struct.pack("<I", abstract[1])
        for syntax, version in transfers:
            ctx += syntax + struct.pack("<I", version)
    body = struct.pack("<HHIBBH", 4280, 4280, 0, len(entries), 0, 0) + ctx
    head = struct.pack("<BBBB4sHHI", 5, 0, ptype, 3, b"\x10\0\0\0", 16 + len(body), 0, call_id)
    return head + body


@case
def ndr_binds(p):
    c = p.conn(share="IPC$")
    iface = (SRVSVC, 3)
    for label, entries in (
            ("ndr64_only", [(iface, [(NDR64, 1)])]),
            ("ndr64_then_ndr32", [(iface, [(NDR64, 1), (NDR32, 2)])]),
            ("ndr32_then_ndr64", [(iface, [(NDR32, 2), (NDR64, 1)])]),
            ("windows", [(iface, [(NDR32, 2)]), (iface, [(NDR64, 1)]), (iface, [(BTFN, 1)])]),
            ("ndr64_and_btfn", [(iface, [(NDR64, 1)]), (iface, [(BTFN, 1)])])):
        h = p.create(c, "srvsvc", access=RW, disp=OPEN, options=0, attrs=0)
        data = bind(entries)
        p.ioctl(c, h, 0x0011C017, data=data, max_out=1024, label=label)
        p.close(c, h)
    h = p.create(c, "wkssvc", access=RW, disp=OPEN, options=0, attrs=0)
    p.ioctl(c, h, 0x0011C017, data=bind([((WKSSVC, 1), [(NDR64, 1)]),
                                         ((WKSSVC, 1), [(NDR32, 2)])]), max_out=1024,
            label="wkssvc_both")
    p.close(c, h)


@case
def query_name_lengths(p):
    """Where FileNameInformation starts to carry a name: at the name's length in bytes."""
    c = _named(p)
    names = ["q.txt", "abcdefghijklmnop.txt", "Quarterly report 2026.xlsx",
             "Annual summary of the finance department.docx"]
    for i, name in enumerate(names):
        if name not in ("q.txt", "Quarterly report 2026.xlsx"):  # `_named` made those
            p.fresh(c, name)
        f = p.create(c, name, label="open_%d" % i)
        for klass in (9, 21):
            for n in (0, 3, 4, 11, 12, 16, 41, 42, 45, 46, 53, 54, 57, 58, 91, 92, 95, 96):
                p.query_info(c, f, 1, klass, n, label="name%d_len_%d_%d" % (i, klass, n))
        p.close(c, f)
