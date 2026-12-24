"""The third session of probe cases (see probe.py): combinations the first two did not send.
Run with `PROBE_CASES=cases3 python3 probe.py HOST PORT OUT.json`.

Renaming a directory into itself, deletion pending across a rename, conflicts through a second
hard link, the order of CREATE contexts, directory leases and parent lease keys, notifications of
extended attributes and descriptors, the SET_INFO classes, deny entries, the security descriptor
context, small answer buffers, durable CreateGuids and locked ranges. Lab use only.
"""
import struct
import time

import probe
from cases2 import *  # noqa: F401,F403
from cases2 import _dh2q, _group_of, _owner_of
from probe import *  # noqa: F401,F403

# The earlier sessions have their own files: only the cases below run.
probe.CASES.clear()

DIRF = DIR_FILE
CLIENT_B = b"\x22" * 16
NEW_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302)
EVERYONE = sid("S-1-1-0")
FULL, READ_MASK, WRITE_MASK = 0x001F01FF, 0x00120089, 0x00120116
EA_SET = 15
RENAME, LINK, DISPOSITION, BASIC = 10, 11, 13, 4


def basic(attrs=0, written=0):
    return struct.pack("<QQQQII", 0, 0, written, 0, attrs, 0)


def mkdir(p, c, name):
    d = p.create(c, name, disp=CREATE_NEW, options=DIRF)
    p.close(c, d)


def touch(p, c, name, data=b""):
    f = p.create(c, name, disp=CREATE_NEW)
    if data:
        p.write(c, f, 0, data)
    p.close(c, f)


def listing(p, c, name, label):
    d = p.create(c, name, disp=OPEN, options=DIRF, access=RO)
    p.query_dir(c, d, "*", label=label)
    p.close(c, d)


# ------------------------------------------------------------------------------------------------
# Renames of a directory into itself
# ------------------------------------------------------------------------------------------------


@case
def rename_into_self(p):
    c = p.conn()
    p.fresh(c, "q_rs/", "q_rs\\s/", "q_rs\\a.txt", "q_rs\\s\\b.txt")
    mkdir(p, c, "q_rs")
    mkdir(p, c, "q_rs\\s")
    touch(p, c, "q_rs\\a.txt", b"one")
    touch(p, c, "q_rs\\s\\b.txt", b"two")
    d = p.create(c, "q_rs", disp=OPEN, options=DIRF)
    for label, to, replace in (("below", "q_rs\\x", 0), ("deeper", "q_rs\\s\\x", 0),
                               ("case", "Q_RS\\x", 0), ("onto_child", "q_rs\\s", 0),
                               ("onto_child_replace", "q_rs\\s", 1),
                               ("onto_file_below", "q_rs\\a.txt", 1),
                               ("itself", "q_rs", 0), ("itself_replace", "q_rs", 1)):
        p.set_info(c, d, 1, RENAME, link_info(to, replace=replace), label=label)
    p.close(c, d)
    listing(p, c, "q_rs", "left")
    listing(p, c, "q_rs\\s", "left_below")
    s = p.create(c, "q_rs\\s", disp=OPEN, options=DIRF)
    p.set_info(c, s, 1, RENAME, link_info("q_rs\\s\\y"), label="sub_into_itself")
    p.close(c, s)
    listing(p, c, "q_rs\\s", "sub_left")
    f = p.create(c, "q_rs\\a.txt", disp=OPEN)
    p.set_info(c, f, 1, RENAME, link_info("q_rs\\a.txt\\z"), label="file_below_itself")
    p.read(c, f, 0, 8, label="file_left")
    p.close(c, f)


# ------------------------------------------------------------------------------------------------
# A deletion pending on a name that is renamed
# ------------------------------------------------------------------------------------------------


@case
def pending_renamed(p):
    a = p.conn()
    b = p.conn(guid=CLIENT_B)
    p.fresh(a, "q_px.txt", "q_py.txt")
    h1 = p.create(a, "q_px.txt", disp=CREATE_NEW)
    h2 = p.create(b, "q_px.txt", disp=OPEN)
    p.set_info(a, h1, 1, DISPOSITION, b"\1", label="mark")
    p.close(a, h1, label="marker_closes")
    p.create(a, "q_px.txt", disp=OPEN, label="pending")
    p.set_info(b, h2, 1, RENAME, link_info("q_py.txt"), label="rename_pending")
    p.query_info(b, h2, 1, 5, label="std_renamed")
    n = p.create(a, "q_px.txt", disp=CREATE_NEW, label="new_at_old_name")
    if n is not None:
        p.write(a, n, 0, b"new")
    m = p.create(a, "q_px.txt", disp=OPEN, label="open_new_again")
    if m is not None:
        p.query_info(a, m, 1, 5, label="std_new")
        p.close(a, m)
    p.create(a, "q_py.txt", disp=OPEN, label="open_renamed")
    if n is not None:
        p.close(a, n)
    m = p.create(a, "q_px.txt", disp=OPEN, label="new_still_there")
    if m is not None:
        p.close(a, m)
    p.close(b, h2)
    m = p.create(a, "q_py.txt", disp=OPEN, label="renamed_after_close")
    if m is not None:
        p.close(a, m)
    m = p.create(a, "q_px.txt", disp=OPEN, label="new_after_close")
    if m is not None:
        p.close(a, m)


@case
def pending_on_close_renamed(p):
    a = p.conn()
    b = p.conn(guid=CLIENT_B)
    p.fresh(a, "q_cx.txt", "q_cy.txt")
    h1 = p.create(a, "q_cx.txt", disp=CREATE_NEW, options=NON_DIR_FILE | DELETE_ON_CLOSE)
    h2 = p.create(b, "q_cx.txt", disp=OPEN)
    p.set_info(b, h2, 1, RENAME, link_info("q_cy.txt"), label="rename_other")
    p.close(a, h1, label="opener_closes")
    p.create(a, "q_cy.txt", disp=OPEN, label="renamed_while_held")
    m = p.create(a, "q_cx.txt", disp=CREATE_NEW, label="new_at_old_name")
    if m is not None:
        p.close(a, m)
    p.close(b, h2)
    m = p.create(a, "q_cy.txt", disp=OPEN, label="renamed_after_close")
    if m is not None:
        p.close(a, m)


@case
def pending_two_names(p):
    c = p.conn()
    p.fresh(c, "q_tn_a.txt", "q_tn_b.txt", "q_tn_c.txt")
    h = p.create(c, "q_tn_a.txt", disp=CREATE_NEW)
    p.set_info(c, h, 1, LINK, link_info("q_tn_b.txt"), label="link")
    k = p.create(c, "q_tn_a.txt", disp=OPEN)
    p.set_info(c, h, 1, DISPOSITION, b"\1", label="mark_a")
    p.create(c, "q_tn_a.txt", disp=OPEN, label="a_pending")
    b = p.create(c, "q_tn_b.txt", disp=OPEN, label="b_open")
    if b is not None:
        p.query_info(c, b, 1, 5, label="std_b")
        p.set_info(c, b, 1, RENAME, link_info("q_tn_c.txt"), label="rename_b")
        p.create(c, "q_tn_a.txt", disp=OPEN, label="a_still_pending")
        p.close(c, b)
    p.close(c, h)
    p.close(c, k)
    p.create(c, "q_tn_a.txt", disp=OPEN, label="a_gone")
    m = p.create(c, "q_tn_c.txt", disp=OPEN, label="c_left")
    if m is not None:
        p.close(c, m)


# ------------------------------------------------------------------------------------------------
# The same file through a second name
# ------------------------------------------------------------------------------------------------


def _linked(p, c, a, b):
    p.fresh(c, a, b)
    h = p.create(c, a, disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    p.set_info(c, h, 1, LINK, link_info(b), label="link")
    p.close(c, h)


@case
def second_name_share(p):
    c = p.conn()
    d = p.conn(guid=CLIENT_B)
    _linked(p, c, "q_sa.txt", "q_sb.txt")
    for label, share, access, other in (("exclusive", 0, RW, READ_DATA),
                                        ("read_only", 1, RW, WRITE_DATA),
                                        ("no_delete", 3, RW, DELETE),
                                        ("reader", 7, READ_DATA, WRITE_DATA)):
        h = p.create(c, "q_sa.txt", disp=OPEN, share=share, access=access, label=label)
        g = p.create(d, "q_sb.txt", disp=OPEN, access=other, label=label + "_other_name")
        if g is not None:
            p.close(d, g)
        p.close(c, h)


@case
def second_name_lock(p):
    c = p.conn()
    d = p.conn(guid=CLIENT_B)
    _linked(p, c, "q_la.txt", "q_lb.txt")
    h = p.create(c, "q_la.txt", disp=OPEN)
    g = p.create(d, "q_lb.txt", disp=OPEN)
    p.lock(c, h, [(0, 4, EXCLUSIVE | FAIL_NOW)], label="lock_a")
    p.write(d, g, 0, b"zz", label="write_b")
    p.read(d, g, 0, 4, label="read_b")
    p.read(d, g, 4, 4, label="read_b_past")
    p.lock(d, g, [(2, 4, SHARED | FAIL_NOW)], label="lock_b")
    p.set_info(d, g, 1, 20, struct.pack("<Q", 2), label="truncate_b")
    p.close(c, h)
    p.lock(d, g, [(2, 4, SHARED | FAIL_NOW)], label="lock_b_after_close")
    p.close(d, g)


@case
def second_name_oplock(p):
    c = p.conn(dialects=NEW_DIALECTS)
    d = p.conn(dialects=NEW_DIALECTS, guid=CLIENT_B)
    _linked(p, c, "q_oa.txt", "q_ob.txt")
    h = p.create(c, "q_oa.txt", disp=OPEN, oplock=9, label="batch_a")
    t = p.send_async(d, CREATE, create_body("q_ob.txt", disp=OPEN), label="open_b")
    n = p.notification(c, wait=1.0, label="break_a")
    if isinstance(n, dict):
        ack_oplock_level = n["body"][2]
        p.op(c, OPLOCK_BREAK, struct.pack("<HBBI16s", 24, ack_oplock_level, 0, 0, p.fid(h)),
             label="ack")
    g = None
    if waits(t):
        g = adopt(p, p.final(t, wait=2.0, label="open_b_done"))
    else:
        g = adopt(p, t["answer"])
    if g is not None:
        p.close(d, g)
    p.close(c, h)
    h = p.create(c, "q_oa.txt", disp=OPEN, oplock=0xFF, contexts=contexts(lease_v2(b"k" * 16, 7)),
                 label="lease_a")
    t = p.send_async(d, CREATE, create_body("q_ob.txt", disp=OPEN), label="open_b_lease")
    n = p.notification(c, wait=1.0, label="lease_break")
    if isinstance(n, dict):
        state = struct.unpack_from("<I", n["body"], 28)[0]
        p.op(c, OPLOCK_BREAK, struct.pack("<HHI16sIQ", 36, 0, 0, b"k" * 16, state, 0),
             label="lease_ack")
    if waits(t):
        g = adopt(p, p.final(t, wait=2.0, label="open_b_lease_done"))
    else:
        g = adopt(p, t["answer"])
    if g is not None:
        p.close(d, g)
    p.close(c, h)


@case
def second_name_delete(p):
    c = p.conn()
    d = p.conn(guid=CLIENT_B)
    _linked(p, c, "q_da.txt", "q_db.txt")
    h = p.create(c, "q_da.txt", disp=OPEN, share=3)
    g = p.create(d, "q_db.txt", disp=OPEN, access=DELETE | READ_ATTR, options=0,
                 label="delete_other_name")
    if g is not None:
        p.set_info(d, g, 1, DISPOSITION, b"\1", label="mark_b")
        p.close(d, g)
    p.create(c, "q_db.txt", disp=OPEN, label="b_after")
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# CREATE contexts: which are answered, in what order
# ------------------------------------------------------------------------------------------------


@case
def ctx_orders(p):
    a = p.conn(dialects=NEW_DIALECTS)
    p.fresh(a, "q_ctx.txt")
    mx, qf = (b"MxAc", b""), (b"QFid", b"")
    dq = lambda g: _dh2q(0, 0, g * 16)
    dn = (b"DHnQ", b"\0" * 16)
    for label, items, oplock in (
            ("dh2_mx_qf_lease", [dq(b"A"), mx, qf, lease_v2(b"1" * 16, 7)], 0xFF),
            ("dh2_lease_qf", [dq(b"B"), lease_v2(b"2" * 16, 7), qf], 0xFF),
            ("mx_dh2_lease", [mx, dq(b"C"), lease_v2(b"3" * 16, 7)], 0xFF),
            ("lease_mx", [lease_v2(b"4" * 16, 7), mx], 0xFF),
            ("mx_lease", [mx, lease_v2(b"4" * 16, 7)], 0xFF),
            ("qf_mx", [qf, mx], 0), ("mx_qf", [mx, qf], 0),
            ("mx_twice", [mx, mx], 0), ("qf_twice", [qf, qf], 0),
            ("mx_qf_mx_qf", [mx, qf, mx, qf], 0),
            ("dhn_mx_qf_lease", [dn, mx, qf, lease_v1(b"5" * 16, 7)], 0xFF),
            ("qf_lease_mx_dhn", [qf, lease_v1(b"5" * 16, 7), mx, dn], 0xFF),
            ("batch_qf_dhn_mx", [qf, dn, mx], 9),
            ("lease_twice", [lease_v2(b"6" * 16, 7), lease_v2(b"7" * 16, 1)], 0xFF),
            ("dhn_twice_batch", [dn, dn], 9)):
        h = p.create(a, "q_ctx.txt", disp=OPEN_IF, oplock=oplock, contexts=contexts(*items),
                     label=label)
        if h is not None:
            p.close(a, h)


# ------------------------------------------------------------------------------------------------
# Directory leases and the parent key of a child's lease
# ------------------------------------------------------------------------------------------------


@case
def dir_lease_parent_key(p):
    a = p.conn(dialects=NEW_DIALECTS)
    b = p.conn(dialects=NEW_DIALECTS, guid=CLIENT_B)
    p.fresh(a, "q_pl/", "q_pl\\f.txt", "q_pl\\g.txt", "q_pl\\h.txt")
    mkdir(p, a, "q_pl")
    touch(p, a, "q_pl\\f.txt")
    d = p.create(a, "q_pl", disp=OPEN, options=DIRF, access=RO, oplock=0xFF,
                 contexts=contexts(lease_v2(b"D" * 16, 3)), label="dir_lease")
    f = p.create(a, "q_pl\\f.txt", disp=OPEN, oplock=0xFF,
                 contexts=contexts(lease_v2(b"F" * 16, 7, flags=4, parent=b"D" * 16)),
                 label="open_child")
    p.notification(a, wait=0.6, label="n_open")
    p.write(a, f, 0, b"data", label="write")
    p.notification(a, wait=0.6, label="n_write")
    p.set_info(a, f, 1, BASIC, basic(attrs=2), label="attr")
    p.notification(a, wait=0.6, label="n_attr")
    p.set_info(a, f, 1, RENAME, link_info("q_pl\\g.txt"), label="rename")
    p.notification(a, wait=0.6, label="n_rename")
    p.set_info(a, f, 1, DISPOSITION, b"\1", label="delete")
    p.close(a, f, label="close_child")
    p.notification(a, wait=0.6, label="n_delete")
    g = p.create(b, "q_pl\\h.txt", disp=OPEN_IF, options=NON_DIR_FILE | DELETE_ON_CLOSE,
                 label="other_client_creates")
    p.notification(a, wait=0.6, label="n_other")
    p.close(b, g)
    p.close(a, d)


@case
def dir_lease_other_parent(p):
    a = p.conn(dialects=NEW_DIALECTS)
    p.fresh(a, "q_pm/", "q_pm\\f.txt", "q_pm\\g.txt")
    mkdir(p, a, "q_pm")
    for label, child in (("no_parent", lease_v2(b"F" * 16, 7)),
                         ("other_parent", lease_v2(b"G" * 16, 7, flags=4, parent=b"Z" * 16)),
                         ("no_flag", lease_v2(b"H" * 16, 7, flags=0, parent=b"D" * 16)),
                         ("v1", lease_v1(b"I" * 16, 7)), ("no_lease", None)):
        d = p.create(a, "q_pm", disp=OPEN, options=DIRF, access=RO, oplock=0xFF,
                     contexts=contexts(lease_v2(b"D" * 16, 3)), label=label + "_dir")
        f = p.create(a, "q_pm\\f.txt", disp=OPEN_IF, oplock=0xFF if child else 0,
                     contexts=contexts(child) if child else b"", label=label)
        p.notification(a, wait=0.6, label=label + "_note")
        if f is not None:
            p.set_info(a, f, 1, DISPOSITION, b"\1", label=label + "_delete")
            p.close(a, f)
        p.notification(a, wait=0.6, label=label + "_closed")
        p.close(a, d)


@case
def dir_lease_parent_create(p):
    a = p.conn(dialects=NEW_DIALECTS)
    p.fresh(a, "q_pn/", "q_pn\\n.txt", "q_pn\\o.txt", "q_pn\\m.txt")
    mkdir(p, a, "q_pn")
    d = p.create(a, "q_pn", disp=OPEN, options=DIRF, access=RO, oplock=0xFF,
                 contexts=contexts(lease_v2(b"E" * 16, 3)), label="dir_lease")
    f = p.create(a, "q_pn\\n.txt", disp=CREATE, oplock=0xFF,
                 contexts=contexts(lease_v2(b"J" * 16, 7, flags=4, parent=b"E" * 16)),
                 label="create_with_parent")
    p.notification(a, wait=0.6, label="n_create_with_parent")
    p.write(a, f, 0, b"data", label="write")
    p.close(a, f, label="close_written")
    p.notification(a, wait=0.6, label="n_close_written")
    g = p.create(a, "q_pn\\o.txt", disp=CREATE, label="create_without_parent")
    p.notification(a, wait=0.6, label="n_create_without_parent")
    if g is not None:
        p.close(a, g)
    p.close(a, d)


# ------------------------------------------------------------------------------------------------
# Notifications of extended attributes and descriptors
# ------------------------------------------------------------------------------------------------

FILTERS = (0x001, 0x002, 0x004, 0x008, 0x010, 0x020, 0x040, 0x080, 0x100, 0x200, 0x400, 0x800)


def _watched(p, c, parent, filt, tag, change, tree=False):
    d = p.create(c, parent, disp=OPEN, options=DIRF, access=RO)
    t = p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, filt, flags=1 if tree else 0),
                     label=tag, wait=0.3)
    change()
    if waits(t):
        if p.final(t, wait=0.5, label=tag + "_final") is None:
            p.cancel(t)
    p.close(c, d)


@case
def notify_eas(p):
    c = p.conn()
    p.fresh(c, "q_ne/", "q_ne\\f.txt", "q_ne\\d/")
    mkdir(p, c, "q_ne")
    touch(p, c, "q_ne\\f.txt")
    mkdir(p, c, "q_ne\\d")
    f = p.create(c, "q_ne\\f.txt", disp=OPEN, access=RW | WRITE_DAC)
    for i, filt in enumerate(FILTERS):
        value = ea_list([(b"note", b"v%d" % i)])
        _watched(p, c, "q_ne", filt, "set_%03x" % filt,
                 lambda: p.set_info(c, f, 1, EA_SET, value, label="ea_%03x" % filt))
    _watched(p, c, "q_ne", 0x080, "same_value",
             lambda: p.set_info(c, f, 1, EA_SET, ea_list([(b"note", b"v11")]), label="same"))
    _watched(p, c, "q_ne", 0x080, "removed",
             lambda: p.set_info(c, f, 1, EA_SET, ea_list([(b"note", b"")]), label="remove"))
    _watched(p, c, "q_ne", 0x080, "removed_absent",
             lambda: p.set_info(c, f, 1, EA_SET, ea_list([(b"gone", b"")]), label="absent"))
    _watched(p, c, "", 0x17F, "from_above",
             lambda: p.set_info(c, f, 1, EA_SET, ea_list([(b"up", b"1")]), label="above"),
             tree=True)
    _watched(p, c, "q_ne", 0x17F, "all_bits",
             lambda: p.set_info(c, f, 1, EA_SET, ea_list([(b"all", b"1")]), label="all"))
    g = p.create(c, "q_ne\\d", disp=OPEN, options=DIRF, access=RW | WRITE_DAC)
    _watched(p, c, "q_ne", 0x17F, "directory",
             lambda: p.set_info(c, g, 1, EA_SET, ea_list([(b"d", b"1")]), label="dir_ea"))
    p.close(c, g)
    p.close(c, f)


@case
def notify_descriptors(p):
    c = p.conn()
    p.fresh(c, "q_ns/", "q_ns\\f.txt", "q_ns\\d/")
    mkdir(p, c, "q_ns")
    touch(p, c, "q_ns\\f.txt")
    mkdir(p, c, "q_ns\\d")
    f = p.create(c, "q_ns\\f.txt", disp=OPEN, access=RW | WRITE_DAC | WRITE_OWNER)
    owner = _owner_of(p.query_info(c, f, 3, 0, addl=3, label="owner")["body"])
    masks = (FULL, 0x001F019F)
    for i, filt in enumerate(FILTERS):
        value = sd(dacl=acl([ace(0, masks[i % 2], owner), ace(0, READ_MASK, EVERYONE)]))
        _watched(p, c, "q_ns", filt, "set_%03x" % filt,
                 lambda: p.set_info(c, f, 3, 0, value, addl=4, label="sd_%03x" % filt))
    same = sd(dacl=acl([ace(0, 0x001F019F, owner), ace(0, READ_MASK, EVERYONE)]))
    _watched(p, c, "q_ns", 0x100, "same",
             lambda: p.set_info(c, f, 3, 0, same, addl=4, label="same"))
    _watched(p, c, "q_ns", 0x17F, "owner_only",
             lambda: p.set_info(c, f, 3, 0, sd(owner=owner, control=0x8000), addl=1,
                                label="own"))
    _watched(p, c, "q_ns", 0x17F, "no_part",
             lambda: p.set_info(c, f, 3, 0, sd(control=0x8000), addl=0, label="nothing"))
    _watched(p, c, "q_ns", 0x17F, "all_bits",
             lambda: p.set_info(c, f, 3, 0, sd(dacl=acl([ace(0, FULL, owner)])), addl=4,
                                label="all"))
    g = p.create(c, "q_ns\\d", disp=OPEN, options=DIRF, access=RW | WRITE_DAC)
    _watched(p, c, "q_ns", 0x17F, "directory",
             lambda: p.set_info(c, g, 3, 0, sd(dacl=acl([ace(0, FULL, owner)])), addl=4,
                                label="dir_sd"))
    p.close(c, g)
    p.close(c, f)


# ------------------------------------------------------------------------------------------------
# SET_INFO classes
# ------------------------------------------------------------------------------------------------


def _class_sweep(p, c, h, tag, classes):
    for k in classes:
        p.set_info(c, h, 1, k, b"\0" * 64, label="%s_%d" % (tag, k))


@case
def setinfo_classes_file(p):
    c = p.conn(dialects=NEW_DIALECTS)
    p.fresh(c, "q_sc.txt")
    h = p.create(c, "q_sc.txt", disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
    _class_sweep(p, c, h, "file", range(1, 82))
    p.close(c, h)


@case
def setinfo_classes_dir(p):
    c = p.conn(dialects=NEW_DIALECTS)
    p.fresh(c, "q_sd/")
    h = p.create(c, "q_sd", disp=CREATE_NEW, options=DIRF, access=RW | WRITE_DAC | WRITE_OWNER)
    _class_sweep(p, c, h, "dir", (4, 10, 11, 13, 14, 16, 19, 20, 39, 64, 65, 72, 75))
    p.close(c, h)


@case
def setinfo_position_mode(p):
    c = p.conn()
    p.fresh(c, "q_pm.txt")
    h = p.create(c, "q_pm.txt", disp=CREATE_NEW)
    p.write(c, h, 0, b"0123456789")
    p.query_info(c, h, 1, 14, label="position_before")
    p.set_info(c, h, 1, 14, struct.pack("<Q", 77), label="set_position")
    p.query_info(c, h, 1, 14, label="position_after")
    p.query_info(c, h, 1, 18, label="all_after")
    p.read(c, h, 2, 3, label="read")
    p.query_info(c, h, 1, 14, label="position_after_read")
    p.write(c, h, 0, b"ab")
    p.query_info(c, h, 1, 14, label="position_after_write")
    g = p.create(c, "q_pm.txt", disp=OPEN)
    p.query_info(c, g, 1, 14, label="position_other_open")
    p.close(c, g)
    for value in (0x2, 0x4, 0x8, 0x10, 0x20, 0x30, 0x1000, 0x1010, 0x40, 0x800, 0xFFFFFFFF, 0):
        p.set_info(c, h, 1, 16, struct.pack("<I", value), label="set_mode_%x" % value)
        p.query_info(c, h, 1, 16, label="mode_%x" % value)
    p.close(c, h)
    for options in (NON_DIR_FILE | 0x2, NON_DIR_FILE | 0x4, NON_DIR_FILE | 0x8,
                    NON_DIR_FILE | 0x20):
        g = p.create(c, "q_pm.txt", disp=OPEN, options=options, label="open_%x" % options)
        if g is not None:
            p.query_info(c, g, 1, 16, label="mode_of_%x" % options)
            p.close(c, g)


@case
def setinfo_ex(p):
    c = p.conn(dialects=NEW_DIALECTS)
    p.fresh(c, "q_ex.txt", "q_ex2.txt", "q_ex3.txt")
    h = p.create(c, "q_ex.txt", disp=CREATE_NEW)
    for flags in (1, 0, 3, 7, 0x11):
        p.set_info(c, h, 1, 64, struct.pack("<I", flags), label="disposition_ex_%x" % flags)
        p.query_info(c, h, 1, 5, label="std_%x" % flags)
    n = u16("q_ex2.txt")
    p.set_info(c, h, 1, 65, struct.pack("<IIQI", 0, 0, 0, len(n)) + n, label="rename_ex")
    p.query_info(c, h, 1, 9, label="name_after")
    n = u16("q_ex3.txt")
    p.set_info(c, h, 1, 72, struct.pack("<IIQI", 0, 0, 0, len(n)) + n, label="link_ex")
    p.query_info(c, h, 1, 5, label="std_link")
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# Entries that deny
# ------------------------------------------------------------------------------------------------


def _aces_of(body):
    """The entries of the DACL of a QUERY_INFO security answer, as raw bytes."""
    off, _ln = struct.unpack_from("<HI", body, 2)
    data = body[off - 64:]
    at = struct.unpack_from("<I", data, 16)[0]
    if not at:
        return []
    count = struct.unpack_from("<H", data, at + 4)[0]
    at += 8
    out = []
    for _ in range(count):
        size = struct.unpack_from("<H", data, at + 2)[0]
        out.append(data[at:at + size])
        at += size
    return out


def _attempts(p, c, name, tag, options=NON_DIR_FILE):
    for label, access in (("read", READ_DATA), ("write", WRITE_DATA), ("delete", DELETE),
                          ("max", MAXIMUM)):
        x = p.create(c, name, access=access, disp=OPEN, options=options,
                     label="%s_%s" % (tag, label))
        if x is not None:
            p.query_info(c, x, 1, 8, label="%s_%s_access" % (tag, label))
            p.close(c, x)
    x = p.create(c, name, access=READ_ATTR, disp=OPEN, options=options,
                 contexts=contexts((b"MxAc", b"")), label=tag + "_mxac")
    if x is not None:
        p.close(c, x)


def _deny_case(p, name, variants, options=NON_DIR_FILE):
    # jsmith owns what it makes and is a member of the share's group; the other lab account
    # may not connect to the share.
    c = p.conn()
    directory = bool(options & DIRF)
    p.fresh(c, name + ("/" if directory else ""))
    h = p.create(c, name, disp=CREATE_NEW, options=options, access=RW | WRITE_DAC | WRITE_OWNER)
    before = p.query_info(c, h, 3, 0, addl=7, label="before")["body"]
    owner, group = _owner_of(before), _group_of(before)
    other_user = owner[:-4] + struct.pack("<I", struct.unpack("<I", owner[-4:])[0] + 1)
    default = _aces_of(before)
    p.close(c, h)
    for label, entries in variants(owner, group, other_user, default):
        h = p.create(c, name, disp=OPEN, options=options, access=WRITE_DAC | READ_CONTROL,
                     label=label + "_owner_open")
        p.set_info(c, h, 3, 0, sd(dacl=acl(entries)), addl=4, label=label)
        p.query_info(c, h, 3, 0, addl=4, label=label + "_listed")
        p.close(c, h)
        _attempts(p, c, name, label, options)
        h = p.create(c, name, disp=OPEN, options=options, access=WRITE_DAC,
                     label=label + "_restore_open")
        p.set_info(c, h, 3, 0, sd(dacl=acl(default)), addl=4, label=label + "_restore")
        p.close(c, h)


@case
def deny_everyone(p):
    def variants(owner, group, other, default):
        yield "everyone_w_mask0", [ace(1, 0, EVERYONE)] + default
        yield "everyone_w", [ace(1, WRITE_MASK, EVERYONE)] + default
        yield "everyone_write_data", [ace(1, WRITE_DATA, EVERYONE), ace(0, FULL, owner),
                                      ace(0, FULL, EVERYONE)]
        yield "everyone_read", [ace(1, READ_DATA, EVERYONE), ace(0, FULL, owner),
                                ace(0, READ_MASK, EVERYONE)]
        yield "everyone_all", [ace(1, FULL, EVERYONE), ace(0, FULL, owner)]
        yield "everyone_only", [ace(1, WRITE_MASK, EVERYONE)]
        yield "everyone_after", [ace(0, FULL, owner), ace(0, FULL, EVERYONE),
                                 ace(1, WRITE_MASK, EVERYONE)]

    _deny_case(p, "q_dne.txt", variants)


@case
def deny_owner(p):
    def variants(owner, group, other, default):
        yield "owner_w_everyone", [ace(1, WRITE_DATA | APPEND, owner), ace(0, FULL, EVERYONE)]
        yield "owner_w_owner", [ace(1, WRITE_MASK, owner), ace(0, FULL, owner)]
        yield "owner_r_owner", [ace(1, READ_DATA, owner), ace(0, FULL, owner)]
        yield "owner_del", [ace(1, DELETE, owner), ace(0, FULL, owner)]
        yield "owner_only", [ace(1, WRITE_MASK, owner)]
        yield "owner_all", [ace(1, FULL, owner)]
        yield "owner_all_everyone", [ace(1, FULL, owner), ace(0, FULL, EVERYONE)]
        yield "allow_then_deny", [ace(0, FULL, owner), ace(1, WRITE_MASK, owner),
                                  ace(0, FULL, EVERYONE)]

    _deny_case(p, "q_dno.txt", variants)


@case
def deny_groups(p):
    def variants(owner, group, other, default):
        yield "group_w", [ace(1, WRITE_MASK, group), ace(0, FULL, owner), ace(0, FULL, group),
                          ace(0, READ_MASK, EVERYONE)]
        yield "group_r", [ace(1, READ_DATA, group), ace(0, FULL, owner), ace(0, FULL, EVERYONE)]
        yield "group_only", [ace(1, WRITE_MASK, group)]
        yield "other_user", [ace(1, WRITE_MASK, other), ace(0, FULL, owner),
                             ace(0, FULL, EVERYONE)]
        yield "other_user_allowed", [ace(1, READ_DATA, other), ace(0, FULL, other),
                                     ace(0, FULL, owner)]
        yield "stranger", [ace(1, WRITE_MASK, sid("S-1-5-21-9-9-9-500")), ace(0, FULL, owner),
                           ace(0, FULL, EVERYONE)]

    _deny_case(p, "q_dng.txt", variants)


@case
def deny_directory(p):
    def variants(owner, group, other, default):
        yield "dir_everyone_w", [ace(1, WRITE_MASK, EVERYONE)] + default
        yield "dir_owner_w", [ace(1, WRITE_MASK, owner), ace(0, FULL, EVERYONE)]
        yield "dir_group_r", [ace(1, READ_DATA, group), ace(0, FULL, owner),
                              ace(0, FULL, EVERYONE)]

    _deny_case(p, "q_dnd", variants, options=DIRF)


@case
def deny_bits(p):
    """Which of read, write and execute a deny entry takes away, by the bits it names."""
    c = p.conn()
    p.fresh(c, "q_dmb.txt")
    h = p.create(c, "q_dmb.txt", disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
    before = p.query_info(c, h, 3, 0, addl=7, label="before")["body"]
    owner, group = _owner_of(before), _group_of(before)
    o, g, e = owner, group, EVERYONE
    a = lambda who, mask: ace(0, mask, who)
    d = lambda who, mask: ace(1, mask, who)
    base = [a(o, FULL), a(g, FULL), a(e, FULL)]
    masks = (("r_data", 0x1), ("rw_data", 0x3), ("rx_data", 0x21), ("rwx_data", 0x23),
             ("rw", R_ | W_), ("rx", R_ | X_), ("rwx", R_ | W_ | X_), ("full_no_x", 0x1F01DF),
             ("full_no_w", 0x1F00E9), ("full_no_delete_child", 0x1F01BF), ("file_no_std", 0x1FF),
             ("generic_read", 0x80000000), ("generic_rwx", 0xE0000000), ("delete", 0x10000),
             ("read_attributes", 0x80), ("write_attributes", 0x100), ("write_dac", 0x40000),
             ("execute_data", 0x20), ("append", 0x4), ("read_ea", 0x8),
             ("write_ea", 0x10), ("x_mask", X_), ("delete_child", 0x40), ("read_control", 0x20000))
    for name, mask in masks:
        for label, entries in (("e_" + name, [d(e, mask), a(o, FULL), a(g, FULL), a(e, FULL)]),
                               ("g_" + name, [d(g, mask), a(o, FULL), a(e, FULL)]),
                               ("a_" + name, [a(o, FULL), a(g, 0), a(e, mask)])):
            p.set_info(c, h, 3, 0, sd(dacl=acl(base)), addl=4, label=label + "_base")
            p.set_info(c, h, 3, 0, sd(dacl=acl(entries)), addl=4, label=label)
            p.query_info(c, h, 3, 0, addl=4, label=label + "_listed")
    p.set_info(c, h, 3, 0, sd(dacl=acl([a(o, FULL), a(e, R_)])), addl=4, label="restore")
    p.close(c, h)


@case
def access_system_security(p):
    c = p.conn()
    p.fresh(c, "q_as.txt")
    touch(p, c, "q_as.txt")
    for label, access, disp in (("sacl", 0x01000000, OPEN), ("sacl_read", 0x01000000 | READ_DATA, OPEN),
                                ("sacl_max", 0x01000000 | MAXIMUM, OPEN),
                                ("sacl_create", 0x01000000, CREATE_NEW)):
        h = p.create(c, "q_as.txt" if disp == OPEN else "q_as2.txt", disp=disp, access=access,
                     label=label)
        if h is not None:
            p.close(c, h)


@case
def named_order(p):
    """Where the entries of named users and groups are listed."""
    c = p.conn()
    p.fresh(c, "q_no.txt")
    h = p.create(c, "q_no.txt", disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
    before = p.query_info(c, h, 3, 0, addl=7, label="before")["body"]
    owner, group = _owner_of(before), _group_of(before)
    other = owner[:-4] + struct.pack("<I", struct.unpack("<I", owner[-4:])[0] + 1)
    o, g, e, t = owner, group, EVERYONE, other
    a = lambda who, mask: ace(0, mask, who)
    gg = lambda n: sid("S-1-22-2-%d" % n)
    uu = lambda n: sid("S-1-22-1-%d" % n)
    rx = R_ | X_
    rw = R_ | W_
    variants = (
        ("less", [a(o, FULL), a(g, FULL), a(gg(4242), R_), a(e, FULL)]),
        ("more", [a(o, FULL), a(g, R_), a(gg(4242), FULL), a(e, FULL)]),
        ("same", [a(o, FULL), a(g, R_), a(gg(4242), R_), a(e, FULL)]),
        ("low_gid", [a(o, FULL), a(g, FULL), a(gg(100), R_), a(e, 0)]),
        ("two", [a(o, FULL), a(g, 0), a(gg(100), FULL), a(gg(4242), R_), a(e, 0)]),
        ("three", [a(o, FULL), a(g, FULL), a(gg(100), R_), a(gg(4242), W_), a(gg(1001), X_),
                   a(e, 0)]),
        ("four", [a(o, FULL), a(g, rx), a(gg(100), rw), a(gg(4242), R_), a(gg(50), FULL),
                  a(e, FULL)]),
        ("four_reversed", [a(e, FULL), a(gg(50), FULL), a(gg(4242), R_), a(gg(100), rw),
                           a(g, rx), a(o, FULL)]),
        ("users", [a(o, FULL), a(g, FULL), a(uu(4242), 0), a(uu(100), R_), a(t, rx), a(e, FULL)]),
        ("users_none", [a(o, FULL), a(g, 0), a(t, 0), a(uu(100), 0), a(e, FULL)]),
        ("mixed", [a(o, FULL), a(g, rw), a(uu(100), R_), a(gg(100), W_), a(t, 0), a(e, rx)]),
    )
    for label, entries in variants:
        p.set_info(c, h, 3, 0, sd(dacl=acl([a(o, FULL), a(g, 0), a(e, 0)])), addl=4,
                   label=label + "_base")
        p.set_info(c, h, 3, 0, sd(dacl=acl(entries)), addl=4, label=label)
        p.query_info(c, h, 3, 0, addl=4, label=label + "_listed")
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# The security descriptor of a CREATE
# ------------------------------------------------------------------------------------------------


@case
def secd_create(p):
    c = p.conn()
    p.fresh(c, "q_sa.txt", "q_sb.txt", "q_sc.txt", "q_sd.txt", "q_se.txt", "q_sf.txt",
            "q_sg.txt", "q_sh/", "q_si.txt")
    h = p.create(c, "q_sa.txt", disp=CREATE_NEW)
    before = p.query_info(c, h, 3, 0, addl=7, label="default")["body"]
    owner, group = _owner_of(before), _group_of(before)
    d = sd(dacl=acl([ace(0, FULL, owner), ace(0, READ_MASK, EVERYONE)]))
    for label, name, options, disp, data in (
            ("file", "q_sb.txt", NON_DIR_FILE, CREATE_NEW, d),
            ("short", "q_sc.txt", NON_DIR_FILE, CREATE_NEW, b"\1\0\0"),
            ("empty", "q_sd.txt", NON_DIR_FILE, CREATE_NEW, b""),
            ("bad_revision", "q_se.txt", NON_DIR_FILE, CREATE_NEW, b"\2" + d[1:]),
            ("owner_self", "q_sf.txt", NON_DIR_FILE, CREATE_NEW,
             sd(owner=owner, group=group, dacl=acl([ace(0, FULL, owner)]))),
            ("deny", "q_sg.txt", NON_DIR_FILE, CREATE_NEW,
             sd(dacl=acl([ace(1, WRITE_MASK, owner), ace(0, FULL, EVERYONE)]))),
            ("directory", "q_sh", DIRF, CREATE_NEW, d),
            ("null_dacl", "q_si.txt", NON_DIR_FILE, CREATE_NEW, sd(control=0x8004)),
            ("existing", "q_sa.txt", NON_DIR_FILE, OPEN, sd(dacl=acl([ace(0, FULL, owner)]))),
            ("existing_bad", "q_sa.txt", NON_DIR_FILE, OPEN, b"\1\0\0")):
        x = p.create(c, name, disp=disp, options=options, contexts=contexts((b"SecD", data)),
                     label=label)
        if x is not None:
            p.query_info(c, x, 3, 0, addl=7, label=label + "_listed")
            p.close(c, x)
        x = p.create(c, name, disp=OPEN, options=0, access=READ_ATTR, label=label + "_exists")
        if x is not None:
            p.close(c, x)
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# Small answer buffers, odd attributes and names, durable CreateGuids, locked ranges
# ------------------------------------------------------------------------------------------------


@case
def qdir_lengths(p):
    c = p.conn()
    p.fresh(c, "q_ql/", "q_ql\\abcdefgh.txt")
    mkdir(p, c, "q_ql")
    touch(p, c, "q_ql\\abcdefgh.txt")
    for klass, size in ((1, 64), (2, 68), (3, 94), (12, 12), (37, 104), (38, 80)):
        for length in (0, 8, size - 1, size, size + 2, size + 12, size + 16, size + 24):
            d = p.create(c, "q_ql", disp=OPEN, options=DIRF, access=RO)
            p.query_dir(c, d, "abc*", klass=klass, out_len=length,
                        label="class%d_%d" % (klass, length))
            p.close(c, d)
    for klass in (4, 5, 50, 60, 78, 100):
        for length in (0, 8, 4096):
            d = p.create(c, "q_ql", disp=OPEN, options=DIRF, access=RO)
            p.query_dir(c, d, "abc*", klass=klass, out_len=length,
                        label="other%d_%d" % (klass, length))
            p.close(c, d)


@case
def durable_guid_first_plain(p):
    """A CreateGuid of an open that was not made durable."""
    a = p.conn(dialects=NEW_DIALECTS)
    p.fresh(a, "q_dp1.txt", "q_dp2.txt")
    guid = b"r" * 16
    h = p.create(a, "q_dp1.txt", disp=OPEN_IF, contexts=contexts(_dh2q(0, 0, guid)),
                 label="first_without_oplock")
    x = p.create(a, "q_dp2.txt", disp=OPEN_IF, oplock=9, contexts=contexts(_dh2q(0, 0, guid)),
                 label="second")
    if x is not None:
        p.close(a, x)
    p.close(a, h)


@case
def dir_attributes(p):
    c = p.conn()
    names = []
    for label, attrs in (("temporary", 0x100), ("offline", 0x1000), ("readonly", 0x1),
                         ("volume", 0x8), ("device", 0x40), ("directory", 0x10),
                         ("normal", 0x80), ("sparse", 0x200), ("reparse", 0x400),
                         ("compressed", 0x800), ("encrypted", 0x4000), ("bit15", 0x8000),
                         ("bit16", 0x10000), ("integrity", 0x8000), ("unpinned", 0x100000)):
        names.append((label, attrs, "q_da_" + label))
    p.fresh(c, *[n + "/" for _, _, n in names], "q_da_temporary_file", "q_da_offline_file",
            "q_da_unindexed_file", "q_da_sparse_file")
    for label, attrs, name in names:
        h = p.create(c, name, disp=CREATE_NEW, options=DIRF, attrs=attrs, label=label)
        if h is not None:
            p.close(c, h)
    for label, attrs in (("temporary_file", 0x100), ("offline_file", 0x1000),
                         ("unindexed_file", 0x2000), ("sparse_file", 0x200)):
        h = p.create(c, "q_da_" + label, disp=CREATE_NEW, attrs=attrs, label=label)
        if h is not None:
            p.query_info(c, h, 1, 4, label=label + "_basic")
            p.close(c, h)


@case
def qdir_thresholds(p):
    """The smallest output buffer each class takes, and what a name that does not fit is told."""
    c = p.conn()
    p.fresh(c, "q_qt/", "q_qt\\abcdefgh.txt")
    mkdir(p, c, "q_qt")
    touch(p, c, "q_qt\\abcdefgh.txt")

    def one(klass, length, pattern="abc*", label=None):
        d = p.create(c, "q_qt", disp=OPEN, options=DIRF, access=RO)
        p.query_dir(c, d, pattern, klass=klass, out_len=length,
                    label=label or "t%d_%d" % (klass, length))
        p.close(c, d)

    for length in (1, 9, 12, 16, 24, 32, 48):
        one(1, length)
        one(12, length)
    for klass, size in ((1, 64), (2, 68), (3, 94), (12, 12), (37, 104), (38, 80)):
        for extra in (25, 26, 28, 30, 32, 40):
            one(klass, size + extra)
    # The dot entries have one and two characters.
    for length in (64, 66, 68, 70, 72, 80, 96):
        one(1, length, "*", "star%d" % length)
    for length in (12, 14, 16, 18, 24, 32):
        one(12, length, "*", "star12_%d" % length)
    # ".", 66 bytes at 8-byte steps, then "..", 68 bytes.
    for length in (140, 144, 147, 148, 152):
        one(1, length, "*", "two%d" % length)


@case
def create_attributes(p):
    c = p.conn()
    p.fresh(c, "q_at1.txt", "q_at2.txt", "q_at3.txt", "q_at4.txt", "q_at5.txt", "q_at6/",
            "q_at7.txt")
    for label, name, attrs, options in (
            ("directory_bit", "q_at1.txt", 0x10, NON_DIR_FILE),
            ("all_bits", "q_at2.txt", 0x7FFF, NON_DIR_FILE),
            ("volume_bit", "q_at3.txt", 0x8, NON_DIR_FILE),
            ("device_bit", "q_at4.txt", 0x40, NON_DIR_FILE),
            ("high_bits", "q_at5.txt", 0xFFFF0000, NON_DIR_FILE),
            ("all_on_directory", "q_at6", 0x7FFF, DIRF),
            ("normal_and_hidden", "q_at7.txt", 0x82, NON_DIR_FILE)):
        x = p.create(c, name, disp=CREATE_NEW, attrs=attrs, options=options, label=label)
        if x is not None:
            p.query_info(c, x, 1, 4, label=label + "_basic")
            p.close(c, x)


@case
def create_trailing(p):
    c = p.conn()
    p.fresh(c, "q_tr/", "q_tr.txt")
    mkdir(p, c, "q_tr")
    touch(p, c, "q_tr.txt")
    for label, name, options, disp in (
            ("dir_nondir", "q_tr\\", NON_DIR_FILE, OPEN),
            ("dir_any", "q_tr\\", 0, OPEN),
            ("dir_dir", "q_tr\\", DIRF, OPEN),
            ("file_any", "q_tr.txt\\", 0, OPEN),
            ("file_dir", "q_tr.txt\\", DIRF, OPEN),
            ("file_nondir", "q_tr.txt\\", NON_DIR_FILE, OPEN),
            ("missing_nondir", "q_none\\", NON_DIR_FILE, OPEN),
            ("missing_create", "q_none\\", NON_DIR_FILE, CREATE_NEW),
            ("two_slashes", "q_tr\\\\", NON_DIR_FILE, OPEN)):
        x = p.create(c, name, disp=disp, options=options, label=label)
        if x is not None:
            p.close(c, x)


@case
def durable_same_guid(p):
    a = p.conn(dialects=NEW_DIALECTS)
    b = p.conn(dialects=NEW_DIALECTS, guid=CLIENT_B)
    p.fresh(a, "q_dg1.txt", "q_dg2.txt")
    guid = b"q" * 16
    h = p.create(a, "q_dg1.txt", disp=OPEN_IF, oplock=9, contexts=contexts(_dh2q(0, 0, guid)),
                 label="first")
    x = p.create(a, "q_dg1.txt", disp=OPEN_IF, oplock=9, contexts=contexts(_dh2q(0, 0, guid)),
                 label="same_file_again")
    if x is not None:
        p.close(a, x)
    x = p.create(a, "q_dg2.txt", disp=OPEN_IF, oplock=9, contexts=contexts(_dh2q(0, 0, guid)),
                 label="other_file")
    if x is not None:
        p.close(a, x)
    x = p.create(b, "q_dg2.txt", disp=OPEN_IF, oplock=9, contexts=contexts(_dh2q(0, 0, guid)),
                 label="other_client")
    if x is not None:
        p.close(b, x)
    a2 = p.conn(dialects=NEW_DIALECTS)
    x = p.create(a2, "q_dg2.txt", disp=OPEN_IF, oplock=9, contexts=contexts(_dh2q(0, 0, guid)),
                 label="same_client_second_connection")
    if x is not None:
        p.close(a2, x)
    x = p.create(a, "q_dg2.txt", disp=OPEN_IF, contexts=contexts(_dh2q(0, 0, guid)),
                 label="same_no_oplock")
    if x is not None:
        p.close(a, x)
    p.close(a, h)
    x = p.create(a, "q_dg2.txt", disp=OPEN_IF, oplock=9, contexts=contexts(_dh2q(0, 0, guid)),
                 label="after_close")
    if x is not None:
        p.close(a, x)


@case
def zero_locked(p):
    c = p.conn()
    p.fresh(c, "q_zl.bin")
    a = p.create(c, "q_zl.bin", disp=CREATE_NEW)
    b = p.create(c, "q_zl.bin", disp=OPEN)
    p.write(c, a, 0, b"x" * 48)
    p.lock(c, a, [(50, 10, EXCLUSIVE | FAIL_NOW)], label="lock_past_end")
    zero = lambda h, frm, to, label: p.ioctl(c, h, 0x000980C8, struct.pack("<QQ", frm, to),
                                             label=label)
    zero(b, 0, 60, "over_lock_past_end")
    zero(b, 0, 48, "before_lock")
    zero(b, 0, 50, "up_to_lock")
    zero(b, 0, 51, "into_lock")
    zero(b, 55, 58, "inside_lock")
    zero(a, 0, 60, "own_lock")
    p.lock(c, a, [(50, 10, UNLOCK)], label="unlock")
    zero(b, 0, 60, "after_unlock")
    p.query_info(c, b, 1, 5, label="std")
    p.lock(c, a, [(4, 4, SHARED | FAIL_NOW)], label="shared")
    zero(b, 0, 60, "over_shared")
    zero(a, 0, 60, "own_shared")
    p.close(c, b)
    p.close(c, a)


@case
def ea_order(p):
    c = p.conn()
    p.fresh(c, "q_eo.txt")
    h = p.create(c, "q_eo.txt", disp=CREATE_NEW)
    for label, items in (("first", [(b"zz", b"1"), (b"y", b"2")]),
                         ("more", [(b"bb", b"3"), (b"user.foo", b"4")]),
                         ("unicode", [("é".encode("latin-1"), b"5")]),
                         ("replace", [(b"zz", b"6")]),
                         ("case", [(b"Y", b"7")]),
                         ("remove", [(b"bb", b"")]),
                         ("back", [(b"bb", b"8")]),
                         ("many", [(b"aaaaaaaaaaaaaaaa", b"9"), (b"a", b""), (b"c", b"c")])):
        p.set_info(c, h, 1, EA_SET, ea_list(items), label=label)
        p.query_info(c, h, 1, 15, label=label + "_listed")
    p.close(c, h)


R_, W_, X_ = 0x00120089, 0x00120116, 0x001200A0


def _matrix(p, name, options):
    """Lists with deny entries, each applied over two states of the object, and what the server
    then holds."""
    c = p.conn()
    directory = bool(options & DIRF)
    p.fresh(c, name + ("/" if directory else ""))
    h = p.create(c, name, disp=CREATE_NEW, options=options, access=RW | WRITE_DAC | WRITE_OWNER)
    before = p.query_info(c, h, 3, 0, addl=7, label="before")["body"]
    owner, group = _owner_of(before), _group_of(before)
    other = owner[:-4] + struct.pack("<I", struct.unpack("<I", owner[-4:])[0] + 1)
    stranger = sid("S-1-5-21-9-9-9-500")
    o, g, e = owner, group, EVERYONE
    a = lambda who, mask: ace(0, mask, who)
    d = lambda who, mask: ace(1, mask, who)
    bases = (("none", [a(o, FULL), a(g, 0), a(e, 0)]),
             ("all", [a(o, FULL), a(g, FULL), a(e, FULL)]))
    variants = (
        ("deny_after_all", [a(o, FULL), a(e, FULL), d(e, W_)]),
        ("deny_between", [a(o, FULL), d(e, W_), a(e, FULL)]),
        ("deny_group_after", [d(e, W_), a(o, FULL), d(g, X_), a(g, FULL)]),
        ("deny_owner_after", [a(e, FULL), d(o, W_)]),
        ("stranger_deny", [d(stranger, W_), a(o, FULL), a(e, FULL)]),
        ("stranger_allow", [a(stranger, W_), a(o, FULL), a(e, FULL)]),
        ("o_x_g_rw_e_rx", [d(o, X_), a(g, R_ | W_), a(e, R_ | X_)]),
        ("o_w_e_r", [d(o, W_), a(e, R_)]),
        ("o_r_g_e", [d(o, R_), a(g, FULL), a(e, FULL)]),
        ("g_w_o_r_e", [d(g, W_), a(o, R_), a(e, FULL)]),
        ("g_x_e_rx_o", [d(g, X_), a(e, R_ | X_), a(o, FULL)]),
        ("g_w_e", [d(g, W_), a(e, FULL)]),
        ("e_w_g", [d(e, W_), a(g, FULL)]),
        ("e_x_all", [d(e, X_), a(o, FULL), a(g, FULL), a(e, FULL)]),
        ("e_r_e", [d(e, R_), a(e, FULL)]),
        ("o_w_g_x_e", [d(o, W_), d(g, X_), a(e, FULL)]),
        ("e_w_o_x", [d(e, W_), d(o, X_), a(o, FULL), a(e, FULL)]),
        ("oth_x_g_e_r", [d(other, X_), a(g, FULL), a(e, R_)]),
        ("o_none_e_r", [d(o, 0), a(e, R_)]),
        ("e_w_g_r", [d(e, W_), d(g, R_), a(e, FULL)]),
        ("o_generic_w", [d(o, 0x40000000), a(o, 0x10000000)]),
        ("e_generic_all", [d(e, 0x10000000), a(g, FULL)]),
    )
    for base_name, base in bases:
        for label, entries in variants:
            tag = "%s_%s" % (base_name, label)
            p.set_info(c, h, 3, 0, sd(dacl=acl(base)), addl=4, label=tag + "_base")
            p.set_info(c, h, 3, 0, sd(dacl=acl(entries)), addl=4, label=tag)
            p.query_info(c, h, 3, 0, addl=4, label=tag + "_listed")
    p.set_info(c, h, 3, 0, sd(dacl=acl([a(o, FULL), a(e, R_)])), addl=4, label="restore")
    p.close(c, h)


@case
def deny_matrix_file(p):
    _matrix(p, "q_dmf.txt", NON_DIR_FILE)


@case
def deny_matrix_dir(p):
    _matrix(p, "q_dmd", DIRF)


@case
def deny_matrix_identities(p):
    """Identities a list names that the server may not know, and whom a deny entry reaches."""
    c = p.conn()
    p.fresh(c, "q_dmi.txt")
    h = p.create(c, "q_dmi.txt", disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
    before = p.query_info(c, h, 3, 0, addl=7, label="before")["body"]
    owner, group = _owner_of(before), _group_of(before)
    domain = owner[:-4]
    other = domain + struct.pack("<I", struct.unpack("<I", owner[-4:])[0] + 1)
    nobody_here = domain + struct.pack("<I", 5000)
    stranger = sid("S-1-5-21-9-9-9-500")
    o, g, e = owner, group, EVERYONE
    a = lambda who, mask: ace(0, mask, who)
    d = lambda who, mask: ace(1, mask, who)
    base = [a(o, FULL), a(g, 0), a(e, 0)]
    variants = (
        ("stranger_last", [a(o, FULL), a(e, FULL), a(stranger, R_)]),
        ("stranger_only_after_owner", [a(o, R_), a(stranger, FULL)]),
        ("domain_rid_unused", [a(o, FULL), a(nobody_here, FULL), a(e, FULL)]),
        ("builtin_users", [a(o, FULL), a(sid("S-1-5-32-545"), R_), a(e, FULL)]),
        ("builtin_admins", [a(o, FULL), a(sid("S-1-5-32-544"), R_), a(e, FULL)]),
        ("unix_group_missing", [a(o, FULL), a(sid("S-1-22-2-4242"), R_), a(e, FULL)]),
        ("unix_user_missing", [a(o, FULL), a(sid("S-1-22-1-4242"), R_), a(e, FULL)]),
        ("system", [a(o, FULL), a(sid("S-1-5-18"), FULL), a(e, FULL)]),
        ("authenticated", [a(o, FULL), a(sid("S-1-5-11"), FULL), a(e, FULL)]),
        ("creator_owner", [a(o, FULL), a(sid("S-1-3-0"), FULL), a(e, FULL)]),
        ("e_w_other", [d(e, W_), a(other, FULL), a(o, FULL)]),
        ("g_w_other", [d(g, W_), a(other, FULL), a(o, FULL)]),
        ("oth_w_g", [d(other, W_), a(g, FULL)]),
        ("o_delete_only_e_r", [d(o, 0x00010000), a(e, R_)]),
        ("o_w_o_x_e", [d(o, W_), d(o, X_), a(e, FULL)]),
        ("e_delete_g", [d(e, 0x00010000), a(g, FULL)]),
        ("two_allow", [a(e, R_), a(e, X_), a(g, R_), a(g, W_)]),
        ("zero_allow_owner", [a(o, 0)]),
        ("e_w_only_owner_named", [d(e, W_), a(o, 0)]),
    )
    for label, entries in variants:
        p.set_info(c, h, 3, 0, sd(dacl=acl(base)), addl=4, label=label + "_base")
        p.set_info(c, h, 3, 0, sd(dacl=acl(entries)), addl=4, label=label)
        p.query_info(c, h, 3, 0, addl=4, label=label + "_listed")
    p.set_info(c, h, 3, 0, sd(dacl=acl([a(o, FULL), a(e, R_)])), addl=4, label="restore")
    p.close(c, h)


@case
def deny_matrix_everyone(p):
    """Which allow entries a deny of Everyone reaches."""
    c = p.conn()
    p.fresh(c, "q_dme.txt")
    h = p.create(c, "q_dme.txt", disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
    before = p.query_info(c, h, 3, 0, addl=7, label="before")["body"]
    owner, group = _owner_of(before), _group_of(before)
    other = owner[:-4] + struct.pack("<I", struct.unpack("<I", owner[-4:])[0] + 1)
    o, g, e, t = owner, group, EVERYONE, other
    a = lambda who, mask: ace(0, mask, who)
    d = lambda who, mask: ace(1, mask, who)
    base = [a(o, FULL), a(g, 0), a(e, 0)]
    variants = (
        ("w_o", [d(e, W_), a(o, FULL)]),
        ("w_o_t", [d(e, W_), a(o, FULL), a(t, FULL)]),
        ("w_t", [d(e, W_), a(t, FULL)]),
        ("w_t_o", [d(e, W_), a(t, FULL), a(o, FULL)]),
        ("w_o_g", [d(e, W_), a(o, FULL), a(g, FULL)]),
        ("w_g_o", [d(e, W_), a(g, FULL), a(o, FULL)]),
        ("all_o_g", [d(e, FULL), a(o, FULL), a(g, FULL)]),
        ("all_o", [d(e, FULL), a(o, FULL)]),
        ("w_o_e", [d(e, W_), a(o, FULL), a(e, FULL)]),
        ("x_o_r", [d(e, X_), a(o, R_)]),
        ("r_o_g", [d(e, R_), a(o, FULL), a(g, FULL)]),
        ("g_x_o_g", [d(g, X_), a(o, FULL), a(g, FULL)]),
        ("g_x_o", [d(g, X_), a(o, FULL)]),
        ("o_x_o_t", [d(o, X_), a(o, FULL), a(t, FULL)]),
        ("o_x_t_g", [d(o, X_), a(t, FULL), a(g, FULL)]),
        ("t_x_t_o", [d(t, X_), a(t, FULL), a(o, FULL)]),
        ("o_w_dup", [d(o, W_), d(o, W_), a(o, FULL), a(o, X_)]),
        ("e_w_e_x", [d(e, W_), d(e, X_), a(o, FULL), a(g, FULL)]),
    )
    for label, entries in variants:
        p.set_info(c, h, 3, 0, sd(dacl=acl(base)), addl=4, label=label + "_base")
        p.set_info(c, h, 3, 0, sd(dacl=acl(entries)), addl=4, label=label)
        p.query_info(c, h, 3, 0, addl=4, label=label + "_listed")
    p.set_info(c, h, 3, 0, sd(dacl=acl([a(o, FULL), a(e, R_)])), addl=4, label="restore")
    p.close(c, h)


@case
def deny_matrix_emptied(p):
    """Allow entries a deny leaves with nothing."""
    c = p.conn()
    p.fresh(c, "q_dmm.txt")
    h = p.create(c, "q_dmm.txt", disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
    before = p.query_info(c, h, 3, 0, addl=7, label="before")["body"]
    owner, group = _owner_of(before), _group_of(before)
    other = owner[:-4] + struct.pack("<I", struct.unpack("<I", owner[-4:])[0] + 1)
    o, g, e, t = owner, group, EVERYONE, other
    a = lambda who, mask: ace(0, mask, who)
    d = lambda who, mask: ace(1, mask, who)
    bases = (("full", [a(o, FULL), a(g, FULL), a(e, FULL)]), ("read", [a(o, R_), a(e, R_)]))
    variants = (
        ("all_or", [d(e, FULL), a(o, R_)]),
        ("r_or", [d(e, R_), a(o, R_)]),
        ("r_og", [d(e, R_), a(g, R_)]),
        ("w_ow", [d(e, W_), a(o, W_)]),
        ("w_gw", [d(e, W_), a(g, W_)]),
        ("w_tw", [d(e, W_), a(t, W_)]),
        ("w_gw_tw", [d(e, W_), a(g, W_), a(t, W_), a(o, W_)]),
        ("o_all_o_all", [d(o, FULL), a(o, FULL)]),
        ("t_all_t_all", [d(t, FULL), a(t, FULL), a(o, FULL)]),
        ("g_all_g_all", [d(g, FULL), a(g, FULL), a(o, FULL)]),
        ("e_all_e_all", [d(e, FULL), a(e, FULL), a(o, FULL)]),
        ("g_all_o", [d(g, FULL), a(o, FULL)]),
        ("g_all_o_e", [d(g, FULL), a(o, FULL), a(e, FULL)]),
        ("o_all_g_e", [d(o, FULL), a(g, FULL), a(e, FULL)]),
    )
    for base_name, base in bases:
        for label, entries in variants:
            tag = "%s_%s" % (base_name, label)
            p.set_info(c, h, 3, 0, sd(dacl=acl(base)), addl=4, label=tag + "_base")
            p.set_info(c, h, 3, 0, sd(dacl=acl(entries)), addl=4, label=tag)
            p.query_info(c, h, 3, 0, addl=4, label=tag + "_listed")
    p.set_info(c, h, 3, 0, sd(dacl=acl([a(o, FULL), a(e, R_)])), addl=4, label="restore")
    p.close(c, h)


@case
def pending_mark_renamed_by(p):
    """Whether a mark set through FileDispositionInformation follows a rename."""
    a = p.conn()
    b = p.conn(guid=CLIENT_B)
    p.fresh(a, "q_m1.txt", "q_m2.txt", "q_m3.txt", "q_m4.txt", "q_m5.txt", "q_m6.txt")
    # The marking open renames.
    h = p.create(a, "q_m1.txt", disp=CREATE_NEW)
    p.set_info(a, h, 1, DISPOSITION, b"\1", label="self_mark")
    p.set_info(a, h, 1, RENAME, link_info("q_m2.txt"), label="self_rename")
    p.query_info(a, h, 1, 5, label="self_std")
    p.create(b, "q_m2.txt", disp=OPEN, label="self_open_new_name")
    p.create(b, "q_m1.txt", disp=OPEN, label="self_open_old_name")
    p.close(a, h)
    p.create(a, "q_m2.txt", disp=OPEN, label="self_new_after")
    p.create(a, "q_m1.txt", disp=OPEN, label="self_old_after")
    # Another open renames while the marking one stays.
    h = p.create(a, "q_m3.txt", disp=CREATE_NEW)
    k = p.create(b, "q_m3.txt", disp=OPEN)
    p.set_info(a, h, 1, DISPOSITION, b"\1", label="other_mark")
    p.set_info(b, k, 1, RENAME, link_info("q_m4.txt"), label="other_rename")
    # The server process of the marking open hears of the rename by a message of its own.
    time.sleep(0.5)
    p.query_info(a, h, 1, 5, label="other_std_marker")
    p.query_info(b, k, 1, 5, label="other_std_renamer")
    p.create(b, "q_m4.txt", disp=OPEN, label="other_open_new_name")
    p.close(b, k)
    p.close(a, h, label="other_marker_closes")
    p.create(a, "q_m4.txt", disp=OPEN, label="other_new_after")
    # The mark is taken back after the rename.
    h = p.create(a, "q_m5.txt", disp=CREATE_NEW)
    p.set_info(a, h, 1, DISPOSITION, b"\1", label="undo_mark")
    p.set_info(a, h, 1, RENAME, link_info("q_m6.txt"), label="undo_rename")
    p.set_info(a, h, 1, DISPOSITION, b"\0", label="undo_unmark")
    p.query_info(a, h, 1, 5, label="undo_std")
    x = p.create(b, "q_m6.txt", disp=OPEN, label="undo_open")
    if x is not None:
        p.close(b, x)
    p.close(a, h)
    x = p.create(a, "q_m6.txt", disp=OPEN, label="undo_after")
    if x is not None:
        p.close(a, x)


@case
def pending_option_renamed(p):
    """The delete-on-close option of CREATE and a rename."""
    a = p.conn()
    b = p.conn(guid=CLIENT_B)
    p.fresh(a, "q_o1.txt", "q_o2.txt", "q_o3.txt", "q_o4.txt")
    h = p.create(a, "q_o1.txt", disp=CREATE_NEW, options=NON_DIR_FILE | DELETE_ON_CLOSE)
    p.set_info(a, h, 1, RENAME, link_info("q_o2.txt"), label="self_rename")
    p.query_info(a, h, 1, 5, label="self_std")
    x = p.create(b, "q_o2.txt", disp=OPEN, label="self_open")
    if x is not None:
        p.close(b, x)
    p.close(a, h)
    p.create(a, "q_o2.txt", disp=OPEN, label="self_after")
    h = p.create(a, "q_o3.txt", disp=CREATE_NEW, options=NON_DIR_FILE | DELETE_ON_CLOSE)
    k = p.create(b, "q_o3.txt", disp=OPEN)
    p.set_info(b, k, 1, RENAME, link_info("q_o4.txt"), label="other_rename")
    p.close(b, k)
    p.create(a, "q_o4.txt", disp=OPEN, label="other_open_while_held")
    p.close(a, h, label="other_opener_closes")
    x = p.create(a, "q_o4.txt", disp=OPEN, label="other_after")
    if x is not None:
        p.close(a, x)


@case
def pending_linked_name_held(p):
    """The marked name's opens close while the file stays open under its other name."""
    c = p.conn()
    d = p.conn(guid=CLIENT_B)
    p.fresh(c, "q_lh_a.txt", "q_lh_b.txt")
    h = p.create(c, "q_lh_a.txt", disp=CREATE_NEW)
    p.set_info(c, h, 1, LINK, link_info("q_lh_b.txt"), label="link")
    b = p.create(d, "q_lh_b.txt", disp=OPEN, label="hold_b")
    p.set_info(c, h, 1, DISPOSITION, b"\1", label="mark_a")
    p.close(c, h)
    x = p.create(c, "q_lh_a.txt", disp=OPEN, label="a_while_b_held")
    if x is not None:
        p.close(c, x)
    p.query_info(d, b, 1, 5, label="std_b")
    p.close(d, b)
    x = p.create(c, "q_lh_a.txt", disp=OPEN, label="a_after")
    if x is not None:
        p.close(c, x)
    x = p.create(c, "q_lh_b.txt", disp=OPEN, label="b_after")
    if x is not None:
        p.close(c, x)
