"""The fourth session of probe cases (see probe.py): what a review of the third found open.
Run with `PROBE_CASES=cases5 python3 probe.py HOST PORT OUT.json`, against a reference given the
persona's account domain SID (`net setlocalsid`), so that nothing is rewritten.

Durable reconnects, deletion marks seen through several opens, renames of directories with
something open below them, FSCTL_VALIDATE_NEGOTIATE_INFO and other control codes, what
CHANGE_NOTIFY is told, attributes, CREATE context lengths, FLUSH and directory handles, the
read-only share, lease keys and extended attributes, search patterns, compound replies, tree
paths, times and descriptors. Lab use only.
"""
import struct
import time

import probe
from cases2 import *  # noqa: F401,F403
from cases2 import _owner_of, _group_of
from probe import *  # noqa: F401,F403

probe.CASES.clear()

DIRF = DIR_FILE
B_GUID = b"\x22" * 16
C_GUID = b"\x33" * 16
NEW = (0x0202, 0x0210, 0x0300, 0x0302)
EVERYONE = sid("S-1-1-0")
FULL, READ_MASK = 0x001F01FF, 0x00120089
RENAME, LINK, DISPOSITION, BASIC, EOF, ALLOCATION, EA_SET, POSITION = 10, 11, 13, 4, 20, 19, 15, 14
FSCTL_VNI, FSCTL_RANGES, FSCTL_ZERO, FSCTL_SPARSE, FSCTL_DFS = 0x00140204, 0x000940CF, \
    0x000980C8, 0x000900C4, 0x00060194
ANY_FID = b"\xff" * 16
ECHO_BODY = struct.pack("<HH", 4, 0)


def basic(attrs=0, written=0, created=0, accessed=0, changed=0):
    return struct.pack("<QQQQII", created, accessed, written, changed, attrs, 0)


def mkdir(p, c, name):
    d = p.create(c, name, disp=CREATE_NEW, options=DIRF)
    p.close(c, d)


def touch(p, c, name, data=b"", attrs=ATTR_NORMAL):
    f = p.create(c, name, disp=CREATE_NEW, attrs=attrs)
    if data:
        p.write(c, f, 0, data)
    p.close(c, f)


def std(p, c, h, label):
    p.query_info(c, h, 1, 5, label=label)


def attr_of(p, c, h, label):
    p.query_info(c, h, 1, 4, label=label)


def listing(p, c, name, pattern, label, klass=12):
    d = p.create(c, name, disp=OPEN, options=DIRF, access=RO)
    p.query_dir(c, d, pattern, klass=klass, label=label)
    p.close(c, d)


def reopen(p, c, name, label, access=RO, options=NON_DIR_FILE):
    x = p.create(c, name, disp=OPEN, access=access, options=options, label=label)
    if x is not None:
        p.close(c, x)


def echo(p, c, label):
    p.op(c, ECHO, ECHO_BODY, label=label)


# ------------------------------------------------------------------------------------------------
# Durable reconnects
# ------------------------------------------------------------------------------------------------


def _key(name):
    return name.encode().ljust(16, b"L")[-16:]


def _dh2c(fid, guid):
    return (b"DH2C", fid + guid + struct.pack("<I", 0))


def _reconnect(label, v2=True, lease=True, again=None, guid2=B_GUID, name2=None, user2=USER,
               share="finance", share2=None, lock=None, owner=True):
    """A durable open (`v2`: DH2Q, else DHnQ; `lease`: under a lease, else a batch oplock) whose
    connection drops; then `again(fid, create_guid, key)` as the contexts of a reconnect, from
    another connection; then the owner's own reconnect, to see whether the open is still kept."""
    def run(p, label=label):
        name = "s_%s.bin" % label
        own = user2 != USER or share2 is not None
        a = p.conn(guid=B_GUID, dialects=NEW, share=share)
        if share == "finance":
            p.fresh(a, name)
            touch(p, a, name, b"0123456789")
        else:
            name = "opening-hours.txt"
        guid = label.encode().ljust(16, b"g")[:16]
        key = _key(label)
        ask = (b"DH2Q", struct.pack("<IIQ16s", 60000, 0, 0, guid)) if v2 else (b"DHnQ", b"\0" * 16)
        items = (ask, lease_v2(key, 7)) if lease else (ask,)
        access = RW if share == "finance" else RO
        h = p.create(a, name, disp=OPEN, access=access, options=0, oplock=0xFF if lease else 9,
                     contexts=contexts(*items), label="open")
        fid = p.fid(h)
        if lock:
            p.lock(a, h, [(0, 4, EXCLUSIVE | FAIL_NOW)], label="lock")
            if lock == "undone":
                p.lock(a, h, [(0, 4, UNLOCK)], label="unlock")
        p.drop(a)
        time.sleep(0.6)
        b = p.conn(guid=guid2, dialects=NEW, user=user2, share=share2 or share)
        if again is None:
            good = (_dh2c(fid, guid),) if v2 else ((b"DHnC", fid),)
            items = good + ((lease_v2(key, 7),) if lease else ())
        else:
            items = again(fid, guid, key)
        oplock = 0xFF if any(n == b"RqLs" for n, _ in items) else 9
        h2 = p.create(b, name2 or name, disp=OPEN, access=access, options=0, oplock=oplock,
                      contexts=contexts(*items), label="reconnect")
        if h2 is not None:
            p.read(b, h2, 0, 4, label="read")
            p.close(b, h2)
        if not owner or own:
            return
        o = p.conn(guid=B_GUID, dialects=NEW, share=share)
        good = (_dh2c(fid, guid),) if v2 else ((b"DHnC", fid),)
        items = good + ((lease_v2(key, 7),) if lease else ())
        h3 = p.create(o, name, disp=OPEN, access=access, options=0, oplock=0xFF if lease else 9,
                      contexts=contexts(*items), label="owner")
        if h3 is not None:
            p.close(o, h3)
    run.__name__ = "reconnect_" + label
    probe.CASES.append(run)


_reconnect("lease_ok")
_reconnect("lease_wrongkey", again=lambda f, g, k: (_dh2c(f, g), lease_v2(b"W" * 16, 7)))
_reconnect("lease_nocontext", again=lambda f, g, k: (_dh2c(f, g),))
_reconnect("lease_otherclient", guid2=C_GUID)
_reconnect("lease_wrongname", name2="else.bin")
_reconnect("lease_casename", name2="S_LEASE_CASENAME.BIN")
_reconnect("lease_v1ctx", again=lambda f, g, k: (_dh2c(f, g), lease_v1(k, 7)))
_reconnect("lease_asks_less", again=lambda f, g, k: (_dh2c(f, g), lease_v2(k, 1)))
_reconnect("lease_wrongkey_name", name2="else.bin",
           again=lambda f, g, k: (_dh2c(f, g), lease_v2(b"W" * 16, 7)))
_reconnect("lease_nocontext_name", name2="else.bin", again=lambda f, g, k: (_dh2c(f, g),))
_reconnect("lease_otherclient_name", guid2=C_GUID, name2="else.bin")
_reconnect("dhnc_of_dh2q_lease", again=lambda f, g, k: ((b"DHnC", f), lease_v2(k, 7)))
_reconnect("dhnc_of_dh2q_batch", lease=False, again=lambda f, g, k: ((b"DHnC", f),))
_reconnect("dh2c_of_dhnq_batch", v2=False, lease=False,
           again=lambda f, g, k: (_dh2c(f, b"\0" * 16),))
_reconnect("dh2c_of_dhnq_lease", v2=False,
           again=lambda f, g, k: (_dh2c(f, b"\0" * 16), lease_v2(k, 7)))
_reconnect("dh2c_of_dhnq_guid", v2=False, lease=False, again=lambda f, g, k: (_dh2c(f, g),))
_reconnect("dh2c_wrong_guid", lease=False, again=lambda f, g, k: (_dh2c(f, b"H" * 16),))
_reconnect("dh2c_zero_guid", lease=False, again=lambda f, g, k: (_dh2c(f, b"\0" * 16),))
_reconnect("v1_lease_ok", v2=False)
_reconnect("v1_lease_wrongkey", v2=False,
           again=lambda f, g, k: ((b"DHnC", f), lease_v2(b"W" * 16, 7)))
_reconnect("v1_lease_nocontext", v2=False, again=lambda f, g, k: ((b"DHnC", f),))
_reconnect("batch_ok", lease=False)
_reconnect("batch_with_lease", lease=False, again=lambda f, g, k: (_dh2c(f, g), lease_v2(k, 7)))
_reconnect("batch_otherclient", lease=False, guid2=C_GUID)
_reconnect("batch_wrongname", lease=False, name2="else.bin")
_reconnect("v1_batch_ok", v2=False, lease=False)
_reconnect("wrong_fid", lease=False,
           again=lambda f, g, k: (_dh2c(bytes(x ^ 1 for x in f), g),))
_reconnect("volatile_ignored", lease=False,
           again=lambda f, g, k: (_dh2c(f[:8] + b"\x07" * 8, g),))
_reconnect("other_user_batch", lease=False, share="public", user2="mlopez")
_reconnect("other_user_lease", share="public", user2="mlopez")
_reconnect("other_share", lease=False, share2="public")
_reconnect("locked_lease", lock=True)
_reconnect("locked_batch", lease=False, lock=True)
_reconnect("locked_v1_lease", v2=False, lock=True)
_reconnect("locked_v1_batch", v2=False, lease=False, lock=True)
_reconnect("unlocked_batch", lease=False, lock="undone")
_reconnect("unlocked_lease", lock="undone")


@case
def reconnect_locked_then_taken(p):
    """What becomes of the byte-range lock of an open that is not kept."""
    a = p.conn(guid=B_GUID, dialects=NEW)
    p.fresh(a, "s_lk.bin")
    touch(p, a, "s_lk.bin", b"0123456789")
    h = p.create(a, "s_lk.bin", disp=OPEN, oplock=9, contexts=contexts((b"DHnQ", b"\0" * 16)),
                 label="open")
    p.lock(a, h, [(0, 4, EXCLUSIVE | FAIL_NOW)], label="lock")
    p.drop(a)
    time.sleep(0.6)
    b = p.conn(guid=C_GUID, dialects=NEW)
    x = p.create(b, "s_lk.bin", disp=OPEN, label="other_opens")
    p.lock(b, x, [(0, 4, EXCLUSIVE | FAIL_NOW)], label="other_locks")
    p.close(b, x)


# ------------------------------------------------------------------------------------------------
# Deletion marks seen through several opens
# ------------------------------------------------------------------------------------------------


def _two(p, name, data=b"1", other=True):
    a = p.conn()
    b = p.conn(guid=B_GUID) if other else a
    p.fresh(a, name)
    touch(p, a, name, data)
    return a, b


@case
def pending_unmark_other(p):
    a, b = _two(p, "r_u1.txt")
    h1 = p.create(a, "r_u1.txt", disp=OPEN)
    h2 = p.create(b, "r_u1.txt", disp=OPEN)
    p.set_info(b, h2, 1, DISPOSITION, b"\1", label="b_marks")
    std(p, a, h1, "a_marked")
    reopen(p, a, "r_u1.txt", "open_marked")
    p.set_info(a, h1, 1, DISPOSITION, b"\0", label="a_unmarks")
    std(p, a, h1, "a_std")
    std(p, b, h2, "b_std")
    reopen(p, a, "r_u1.txt", "open_now")
    p.close(b, h2)
    p.close(a, h1)
    reopen(p, a, "r_u1.txt", "left")


@case
def pending_unmark_same(p):
    a, b = _two(p, "r_u2.txt", other=False)
    h1 = p.create(a, "r_u2.txt", disp=OPEN)
    h2 = p.create(a, "r_u2.txt", disp=OPEN)
    p.set_info(a, h2, 1, DISPOSITION, b"\1", label="marks")
    p.set_info(a, h1, 1, DISPOSITION, b"\0", label="unmarks")
    std(p, a, h1, "std")
    p.close(a, h2)
    p.close(a, h1)
    reopen(p, a, "r_u2.txt", "left")


@case
def pending_unmark_after_close(p):
    a, b = _two(p, "r_u3.txt")
    h1 = p.create(a, "r_u3.txt", disp=OPEN)
    h2 = p.create(b, "r_u3.txt", disp=OPEN)
    p.set_info(b, h2, 1, DISPOSITION, b"\1", label="marks")
    p.close(b, h2)
    std(p, a, h1, "std1")
    p.set_info(a, h1, 1, DISPOSITION, b"\0", label="unmarks")
    std(p, a, h1, "std")
    p.close(a, h1)
    reopen(p, a, "r_u3.txt", "left")


@case
def pending_doc_other_unmarks(p):
    a, b = _two(p, "r_u4.txt")
    h1 = p.create(a, "r_u4.txt", disp=OPEN, options=NON_DIR_FILE | DELETE_ON_CLOSE)
    h2 = p.create(b, "r_u4.txt", disp=OPEN)
    std(p, b, h2, "before")
    p.set_info(b, h2, 1, DISPOSITION, b"\0", label="b_unmarks")
    std(p, b, h2, "after")
    std(p, a, h1, "a_std")
    p.close(a, h1)
    std(p, b, h2, "a_closed")
    reopen(p, b, "r_u4.txt", "open_now")
    p.close(b, h2)
    reopen(p, b, "r_u4.txt", "left")


@case
def pending_doc_own_unmarks(p):
    a, b = _two(p, "r_u5.txt", other=False)
    h = p.create(a, "r_u5.txt", disp=OPEN, options=NON_DIR_FILE | DELETE_ON_CLOSE)
    std(p, a, h, "before")
    p.set_info(a, h, 1, DISPOSITION, b"\0", label="unmarks")
    std(p, a, h, "after")
    p.close(a, h)
    reopen(p, a, "r_u5.txt", "left")


@case
def pending_doc_closed_then_unmarked(p):
    a, b = _two(p, "r_u6.txt")
    h1 = p.create(a, "r_u6.txt", disp=OPEN, options=NON_DIR_FILE | DELETE_ON_CLOSE)
    h2 = p.create(b, "r_u6.txt", disp=OPEN)
    p.close(a, h1)
    std(p, b, h2, "marked")
    reopen(p, a, "r_u6.txt", "open_marked")
    p.set_info(b, h2, 1, DISPOSITION, b"\0", label="unmarks")
    std(p, b, h2, "after")
    reopen(p, a, "r_u6.txt", "open_now")
    p.close(b, h2)
    reopen(p, a, "r_u6.txt", "left")


@case
def pending_link(p):
    a, b = _two(p, "r_u7.txt")
    p.fresh(a, "r_u7l.txt")
    h = p.create(a, "r_u7.txt", disp=OPEN)
    p.set_info(a, h, 1, LINK, link_info("r_u7l.txt"), label="link")
    h2 = p.create(b, "r_u7l.txt", disp=OPEN)
    p.set_info(a, h, 1, DISPOSITION, b"\1", label="mark_first")
    std(p, b, h2, "second_std")
    reopen(p, a, "r_u7l.txt", "open_second")
    reopen(p, a, "r_u7.txt", "open_first")
    p.set_info(b, h2, 1, DISPOSITION, b"\0", label="unmark_second")
    std(p, a, h, "first_std")
    reopen(p, a, "r_u7.txt", "open_first_again")
    p.close(b, h2)
    p.close(a, h)
    reopen(p, a, "r_u7.txt", "left_first")
    reopen(p, a, "r_u7l.txt", "left_second")


@case
def pending_directory(p):
    a = p.conn()
    b = p.conn(guid=B_GUID)
    p.fresh(a, "r_ud/")
    mkdir(p, a, "r_ud")
    h1 = p.create(a, "r_ud", disp=OPEN, options=DIRF)
    h2 = p.create(b, "r_ud", disp=OPEN, options=DIRF)
    p.set_info(b, h2, 1, DISPOSITION, b"\1", label="marks")
    std(p, a, h1, "marked")
    p.create(a, "r_ud\\in.txt", disp=CREATE_NEW, label="create_in")
    p.set_info(a, h1, 1, DISPOSITION, b"\0", label="unmarks")
    std(p, b, h2, "after")
    p.close(b, h2)
    p.close(a, h1)
    reopen(p, a, "r_ud", "left", options=DIRF)


@case
def pending_unmark_no_access(p):
    a, b = _two(p, "r_u8.txt")
    h1 = p.create(a, "r_u8.txt", disp=OPEN)
    h2 = p.create(b, "r_u8.txt", disp=OPEN, access=RO)
    p.set_info(a, h1, 1, DISPOSITION, b"\1", label="marks")
    p.set_info(b, h2, 1, DISPOSITION, b"\0", label="unmark_denied")
    std(p, b, h2, "std")
    p.close(b, h2)
    p.close(a, h1)
    reopen(p, a, "r_u8.txt", "left")


@case
def pending_mark_twice(p):
    a, b = _two(p, "r_u9.txt")
    h1 = p.create(a, "r_u9.txt", disp=OPEN)
    h2 = p.create(b, "r_u9.txt", disp=OPEN)
    p.set_info(a, h1, 1, DISPOSITION, b"\1", label="a_marks")
    p.set_info(b, h2, 1, DISPOSITION, b"\1", label="b_marks")
    p.set_info(a, h1, 1, DISPOSITION, b"\0", label="a_unmarks")
    std(p, b, h2, "b_std")
    p.close(a, h1)
    p.close(b, h2)
    reopen(p, a, "r_u9.txt", "left")


@case
def pending_marker_closes_first(p):
    a, b = _two(p, "r_ua.txt")
    h1 = p.create(a, "r_ua.txt", disp=OPEN)
    h2 = p.create(b, "r_ua.txt", disp=OPEN)
    p.set_info(a, h1, 1, DISPOSITION, b"\1", label="marks")
    p.close(a, h1)
    std(p, b, h2, "after_close")
    p.close(b, h2)
    reopen(p, a, "r_ua.txt", "left")


# ------------------------------------------------------------------------------------------------
# Renames of directories with something open below them
# ------------------------------------------------------------------------------------------------


def _dirren(label, same=False, deep=False, access=RW, kind="file"):
    def run(p, label=label):
        r = "w_%s" % label
        c = p.conn()
        b = c if same else p.conn(guid=B_GUID)
        inner = r + ("\\d\\" if deep else "\\")
        new = r + "n\\" + ("d\\" if deep else "")
        p.fresh(c, r + "/", r + "\\d/", inner + "f.txt", r + "n/", r + "n\\d/", new + "f.txt")
        mkdir(p, c, r)
        if deep:
            mkdir(p, c, r + "\\d")
        touch(p, c, inner + "f.txt", b"old")
        if kind == "file":
            h = p.create(b, inner + "f.txt", disp=OPEN, access=access)
        else:
            mkdir(p, c, r + "\\d") if not deep else None
            h = p.create(b, r + "\\d", disp=OPEN, options=DIRF, access=RO)
        d = p.create(c, r, disp=OPEN, options=DIRF)
        p.set_info(c, d, 1, RENAME, link_info(r + "n"), label="rename")
        p.query_info(b, h, 1, 9, label="name")
        if kind == "file" and access == RW:
            p.write(b, h, 0, b"zz", label="write")
            p.read(b, h, 0, 3, label="read")
        p.close(b, h)
        p.set_info(c, d, 1, RENAME, link_info(r + "n"), label="rename_closed")
        p.close(c, d)
    run.__name__ = "dirren_" + label
    probe.CASES.append(run)


_dirren("other")
_dirren("same", same=True)
_dirren("deep", deep=True)
_dirren("attr_only", access=READ_ATTR)
_dirren("read_only", access=RO)
_dirren("open_dir", kind="dir")


@case
def dirren_durable_dropped(p):
    """A durable open whose connection has gone, below the directory."""
    a = p.conn(guid=C_GUID, dialects=NEW)
    c = p.conn()
    p.fresh(c, "w_du/", "w_du\\f.bin", "w_dun/", "w_dun\\f.bin")
    mkdir(p, c, "w_du")
    touch(p, c, "w_du\\f.bin", b"1")
    h = p.create(a, "w_du\\f.bin", disp=OPEN, oplock=9, contexts=contexts((b"DHnQ", b"\0" * 16)),
                 label="open")
    fid = p.fid(h)
    d = p.create(c, "w_du", disp=OPEN, options=DIRF)
    p.drop(a)
    time.sleep(0.6)
    p.set_info(c, d, 1, RENAME, link_info("w_dun"), label="rename")
    p.close(c, d)
    b = p.conn(guid=C_GUID, dialects=NEW)
    h2 = p.create(b, "w_du\\f.bin", disp=OPEN, oplock=9, contexts=contexts((b"DHnC", fid)),
                  label="reconnect")
    if h2 is not None:
        p.close(b, h2)


@case
def dirren_replace_open(p):
    """Onto an existing directory, or over a file, with opens at the target."""
    c = p.conn()
    p.fresh(c, "w_ta/", "w_tb/", "w_tb\\g.txt", "w_tc.txt")
    mkdir(p, c, "w_ta")
    mkdir(p, c, "w_tb")
    touch(p, c, "w_tc.txt", b"1")
    d = p.create(c, "w_ta", disp=OPEN, options=DIRF)
    p.set_info(c, d, 1, RENAME, link_info("w_tb"), label="onto_dir")
    p.set_info(c, d, 1, RENAME, link_info("w_tb", replace=1), label="onto_empty_dir")
    p.set_info(c, d, 1, RENAME, link_info("w_tc.txt", replace=1), label="onto_file")
    p.close(c, d)


# ------------------------------------------------------------------------------------------------
# FSCTL_VALIDATE_NEGOTIATE_INFO and other control codes
# ------------------------------------------------------------------------------------------------


def _vni(c, caps=0x7F, guid=None, mode=1, dialects=NEW, count=None):
    body = struct.pack("<I16sHH", caps, guid or c.guid, mode, len(dialects) if count is None
                       else count)
    return body + b"".join(struct.pack("<H", d) for d in dialects)


def _vni_case(label, data=None, max_out=24, on_file=False, flags=1, after=True):
    def run(p, label=label):
        c = p.conn(dialects=NEW)
        h = p.create(c, "2026\\revenue.csv", disp=OPEN, access=RO) if on_file else None
        fid = p.fid(h) if on_file else ANY_FID
        buf = _vni(c) if data is None else data(c)
        p.ioctl(c, None, FSCTL_VNI, buf, max_out=max_out, fid=fid, flags=flags, label="vni")
        if after:
            echo(p, c, "alive")
    run.__name__ = "vni_" + label
    probe.CASES.append(run)


_vni_case("good")
_vni_case("large_output", max_out=65536)
_vni_case("output_23", max_out=23)
_vni_case("output_8", max_out=8)
_vni_case("output_0", max_out=0)
_vni_case("on_file", on_file=True)
_vni_case("short_10", data=lambda c: b"\0" * 10)
_vni_case("empty", data=lambda c: b"")
_vni_case("count_past_end", data=lambda c: _vni(c, dialects=(0x0302,), count=4))
_vni_case("count_0", data=lambda c: _vni(c, dialects=(), count=0))
_vni_case("bytes_past_count", data=lambda c: _vni(c) + b"\0" * 8)
_vni_case("zero_on_file", data=lambda c: b"\0" * 24, on_file=True)
_vni_case("short_on_file", data=lambda c: b"\0" * 10, on_file=True)
_vni_case("output_8_wrong", data=lambda c: _vni(c, caps=0x7E), max_out=8)
_vni_case("flags_0", flags=0)
_vni_case("wrong_caps", data=lambda c: _vni(c, caps=0x7E))
_vni_case("wrong_guid", data=lambda c: _vni(c, guid=b"\x99" * 16))
_vni_case("wrong_mode", data=lambda c: _vni(c, mode=2))
_vni_case("wrong_dialects", data=lambda c: _vni(c, dialects=(0x0202, 0x0210)))


@case
def vni_old_dialect(p):
    c = p.conn()
    p.ioctl(c, None, FSCTL_VNI, _vni(c, dialects=(0x0202, 0x0210)), max_out=24, fid=ANY_FID,
            label="vni")
    echo(p, c, "alive")


@case
def vni_no_such_file(p):
    c = p.conn(dialects=NEW)
    p.ioctl(c, None, FSCTL_VNI, _vni(c), max_out=24, fid=b"\x07" * 16, label="vni")
    echo(p, c, "alive")


@case
def ioctl5_ranges(p):
    c = p.conn()
    p.fresh(c, "v_rg.bin", "v_rg_d/", "v_rg_e.bin")
    touch(p, c, "v_rg.bin", b"z" * 10000)
    touch(p, c, "v_rg_e.bin")
    mkdir(p, c, "v_rg_d")
    h = p.create(c, "v_rg.bin", disp=OPEN)
    e = p.create(c, "v_rg_e.bin", disp=OPEN)
    d = p.create(c, "v_rg_d", disp=OPEN, options=DIRF, access=RO)
    queries = (("all", struct.pack("<QQ", 0, 1 << 40)), ("part", struct.pack("<QQ", 5, 100)),
               ("past", struct.pack("<QQ", 20000, 100)), ("nothing", struct.pack("<QQ", 0, 0)),
               ("neg_offset", struct.pack("<qq", -1, 5)), ("neg_length", struct.pack("<qq", 0, -1)),
               ("wraps", struct.pack("<qq", (1 << 63) - 1, 5)), ("none", b""),
               ("short", b"\0" * 8))
    for label, data in queries:
        for name, x in (("file", h), ("empty", e), ("dir", d)):
            p.ioctl(c, x, FSCTL_RANGES, data, label="%s_%s" % (label, name))
    for mo in (0, 8, 15, 16):
        p.ioctl(c, h, FSCTL_RANGES, queries[0][1], max_out=mo, label="all_out_%d" % mo)
    p.close(c, h)
    p.close(c, e)
    p.close(c, d)


@case
def ioctl5_dfs(p):
    c = p.conn()
    path = "\\fs01\\finance".encode("utf-16-le") + b"\0\0"
    for label, data in (("zeros", b"\0" * 8), ("two", b"\0\0"), ("empty", b""),
                        ("path", struct.pack("<H", 3) + path), ("no_nul", struct.pack("<H", 4) +
                        "\\fs01".encode("utf-16-le")), ("level_only", struct.pack("<H", 4)),
                        ("root", struct.pack("<H", 4) + b"\0\0")):
        p.ioctl(c, None, FSCTL_DFS, data, fid=ANY_FID, max_out=4096, label=label)
    p.ioctl(c, None, FSCTL_DFS, struct.pack("<H", 4) + path, fid=ANY_FID, max_out=0,
            label="no_room")


@case
def ioctl5_reparse(p):
    c = p.conn()
    p.fresh(c, "v_rp.bin", "v_rp_d/")
    touch(p, c, "v_rp.bin", b"1")
    mkdir(p, c, "v_rp_d")
    for name, options in (("file", NON_DIR_FILE), ("dir", DIRF)):
        target = "v_rp.bin" if name == "file" else "v_rp_d"
        for acc, label in ((RO, "ro"), (RW, "rw"), (READ_ATTR, "attr")):
            h = p.create(c, target, disp=OPEN, access=acc, options=options)
            for code, what in ((0x000900A8, "get"), (0x000900AC, "delete"), (0x000900A4, "set")):
                p.ioctl(c, h, code, b"", label="%s_%s_%s" % (what, name, label))
            p.close(c, h)


@case
def ioctl5_compression(p):
    c = p.conn()
    p.fresh(c, "v_cp.bin")
    touch(p, c, "v_cp.bin", b"1")
    for acc, label in ((RO, "ro"), (RW, "rw"), (WRITE_DATA, "wd")):
        h = p.create(c, "v_cp.bin", disp=OPEN, access=acc)
        p.ioctl(c, h, 0x0009C040, struct.pack("<H", 1), label="set_" + label)
        p.ioctl(c, h, 0x0009C040, b"", label="set_none_" + label)
        p.close(c, h)


# ------------------------------------------------------------------------------------------------
# What CHANGE_NOTIFY is told
# ------------------------------------------------------------------------------------------------


def _watch(p, c, d, label, filt=0xFFF, wait=1.0):
    return p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, filt, 0), label=label, wait=0.1)


def _notify_round(p, c, a, folder, name, action, label, filt=0xFFF, second=True):
    """A fresh watch of `folder`, `action(handle)` on an open of `name`, what the watch is told,
    and what a second watch is told after that."""
    g = p.create(a, name, disp=OPEN)
    d = p.create(c, folder, disp=OPEN, options=DIRF, access=RO)
    t = _watch(p, c, d, "w_" + label, filt)
    action(g)
    if waits(t):
        p.final(t, wait=1.0, label="n_" + label)
    if second:
        t = _watch(p, c, d, "w2_" + label, filt)
        if waits(t):
            p.final(t, wait=0.7, label="n2_" + label)
    p.close(a, g)
    p.close(c, d)


def _actions(p, a):
    return (
        ("sparse", lambda g: p.ioctl(a, g, FSCTL_SPARSE, b"\1", label="do")),
        ("sparse_again", lambda g: (p.ioctl(a, g, FSCTL_SPARSE, b"\1", label="do0"),
                                    p.ioctl(a, g, FSCTL_SPARSE, b"\1", label="do"))),
        ("unsparse", lambda g: p.ioctl(a, g, FSCTL_SPARSE, b"\0", label="do")),
        ("alloc0", lambda g: p.set_info(a, g, 1, ALLOCATION, struct.pack("<Q", 0), label="do")),
        ("alloc10", lambda g: p.set_info(a, g, 1, ALLOCATION, struct.pack("<Q", 10), label="do")),
        ("alloc4096", lambda g: p.set_info(a, g, 1, ALLOCATION, struct.pack("<Q", 4096),
                                           label="do")),
        ("alloc100000", lambda g: p.set_info(a, g, 1, ALLOCATION, struct.pack("<Q", 100000),
                                             label="do")),
        ("alloc50", lambda g: p.set_info(a, g, 1, ALLOCATION, struct.pack("<Q", 50),
                                         label="do")),
        ("eof_same", lambda g: p.set_info(a, g, 1, EOF, struct.pack("<Q", 50), label="do")),
        ("eof_grow", lambda g: p.set_info(a, g, 1, EOF, struct.pack("<Q", 500), label="do")),
        ("eof_shrink", lambda g: p.set_info(a, g, 1, EOF, struct.pack("<Q", 5), label="do")),
        ("basic_zero", lambda g: p.set_info(a, g, 1, BASIC, basic(), label="do")),
        ("basic_same", lambda g: p.set_info(a, g, 1, BASIC, basic(attrs=0x20), label="do")),
        ("basic_new", lambda g: p.set_info(a, g, 1, BASIC, basic(attrs=0x22), label="do")),
        ("basic_time", lambda g: p.set_info(a, g, 1, BASIC, basic(written=132000000000000000),
                                            label="do")),
        ("basic_created", lambda g: p.set_info(a, g, 1, BASIC, basic(created=132000000000000000),
                                               label="do")),
        ("basic_accessed", lambda g: p.set_info(a, g, 1, BASIC,
                                                basic(accessed=132000000000000000), label="do")),
        ("basic_changed", lambda g: p.set_info(a, g, 1, BASIC, basic(changed=132000000000000000),
                                               label="do")),
        ("position", lambda g: p.set_info(a, g, 1, POSITION, struct.pack("<Q", 5), label="do")),
        ("zero_data", lambda g: p.ioctl(a, g, FSCTL_ZERO, struct.pack("<QQ", 0, 5), label="do")),
        ("write", lambda g: p.write(a, g, 0, b"q", label="do")),
        ("write_grow", lambda g: p.write(a, g, 60, b"q", label="do")),
    )


def _notify_case(name, first, last):
    def run(p, name=name):
        c = p.conn()
        a = p.conn(guid=B_GUID)
        folder = "x_%s" % name
        labels = [label for label, _ in _actions(p, a)][first:last]
        files = ["%s\\%s.txt" % (folder, label) for label in labels]
        p.fresh(a, folder + "/", *files)
        mkdir(p, a, folder)
        for f in files:
            touch(p, a, f, b"q" * 50)
        time.sleep(2.5)
        for (label, action), f in zip(_actions(p, a)[first:last], files):
            _notify_round(p, c, a, folder, f, action, label)
            time.sleep(0.2)
    run.__name__ = "notify_" + name
    probe.CASES.append(run)


_notify_case("sizes", 0, 5)
_notify_case("alloc", 5, 11)
_notify_case("basic", 11, 16)
_notify_case("rest", 16, 22)


@case
def notify_filters(p):
    """Which filter bits see an allocation and a sparse change."""
    c = p.conn()
    a = p.conn(guid=B_GUID)
    bits = (0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x100)
    files = ["x_fl\\s%x.txt" % b for b in bits] + ["x_fl\\a%x.txt" % b for b in bits]
    p.fresh(a, "x_fl/", *files)
    mkdir(p, a, "x_fl")
    for f in files:
        touch(p, a, f, b"q" * 50)
    time.sleep(2.5)
    for b in bits:
        _notify_round(p, c, a, "x_fl", "x_fl\\s%x.txt" % b,
                      lambda g: p.ioctl(a, g, FSCTL_SPARSE, b"\1", label="do"), "sparse_%x" % b, b,
                      second=False)
        _notify_round(p, c, a, "x_fl", "x_fl\\a%x.txt" % b,
                      lambda g: p.set_info(a, g, 1, ALLOCATION, struct.pack("<Q", 100000),
                                           label="do"), "alloc_%x" % b, b, second=False)
        time.sleep(0.2)


# ------------------------------------------------------------------------------------------------
# Attributes
# ------------------------------------------------------------------------------------------------


@case
def attr_dot_names(p):
    c = p.conn()
    p.fresh(c, "y_dot/", "y_dot\\.a", "y_dot\\.b/", "y_dot\\n.txt", "y_dot\\.n", "y_dot\\m.txt")
    mkdir(p, c, "y_dot")
    h = p.create(c, "y_dot\\.a", disp=CREATE_NEW, label="create_file")
    attr_of(p, c, h, "file")
    p.close(c, h)
    d = p.create(c, "y_dot\\.b", disp=CREATE_NEW, options=DIRF, label="create_dir")
    attr_of(p, c, d, "dir")
    p.close(c, d)
    touch(p, c, "y_dot\\n.txt", b"1")
    for name in (".a", ".b", "n.txt"):
        listing(p, c, "y_dot", name, "ls_" + name, klass=1)
    h = p.create(c, "y_dot\\n.txt", disp=OPEN)
    p.set_info(c, h, 1, RENAME, link_info("y_dot\\.n"), label="rename_to_dot")
    attr_of(p, c, h, "after_dot")
    p.set_info(c, h, 1, RENAME, link_info("y_dot\\m.txt"), label="rename_back")
    attr_of(p, c, h, "after_back")
    p.close(c, h)
    h = p.create(c, "y_dot\\.a", disp=OPEN, access=RW, label="reopen_dot")
    p.set_info(c, h, 1, BASIC, basic(attrs=0x80), label="set_normal")
    attr_of(p, c, h, "normal")
    p.set_info(c, h, 1, BASIC, basic(attrs=0x20), label="set_archive")
    attr_of(p, c, h, "archive")
    p.close(c, h)
    for disp, label in ((OVERWRITE, "ow"), (OVERWRITE_IF, "owif"), (SUPERSEDE, "sup")):
        x = p.create(c, "y_dot\\.a", disp=disp, attrs=0x20, label="replace_" + label)
        if x is not None:
            attr_of(p, c, x, "replaced_" + label)
            p.close(c, x)


@case
def attr_archive(p):
    c = p.conn()
    p.fresh(c, "y_ar.txt")
    touch(p, c, "y_ar.txt", b"0123456789")
    h = p.create(c, "y_ar.txt", disp=OPEN)
    for i, attrs in enumerate((0x80, 0x02, 0x04, 0x20, 0x26)):
        p.set_info(c, h, 1, BASIC, basic(attrs=attrs), label="set_%x" % attrs)
        attr_of(p, c, h, "q_%x" % attrs)
        p.write(c, h, 0, b"22", label="write_%x" % attrs)
        attr_of(p, c, h, "written_%x" % attrs)
        p.set_info(c, h, 1, BASIC, basic(attrs=attrs), label="set_b_%x" % attrs)
        p.set_info(c, h, 1, EOF, struct.pack("<Q", 5 + i), label="eof_%x" % attrs)
        attr_of(p, c, h, "after_eof_%x" % attrs)
        p.set_info(c, h, 1, BASIC, basic(attrs=attrs), label="set_c_%x" % attrs)
        p.set_info(c, h, 1, ALLOCATION, struct.pack("<Q", 3), label="alloc_%x" % attrs)
        attr_of(p, c, h, "after_alloc_%x" % attrs)
        p.set_info(c, h, 1, BASIC, basic(attrs=attrs), label="set_d_%x" % attrs)
        p.ioctl(c, h, FSCTL_ZERO, struct.pack("<QQ", 0, 2), label="zero_%x" % attrs)
        attr_of(p, c, h, "after_zero_%x" % attrs)
        p.set_info(c, h, 1, BASIC, basic(attrs=attrs), label="set_e_%x" % attrs)
        p.set_info(c, h, 1, BASIC, basic(written=132000000000000000), label="time_%x" % attrs)
        attr_of(p, c, h, "after_time_%x" % attrs)
    p.close(c, h)


def _replaced(label, first, asked):
    def run(p, label=label):
        c = p.conn()
        name = "y_%s.txt" % label
        p.fresh(c, name)
        touch(p, c, name, b"1", attrs=first)
        for disp, tag in ((OVERWRITE, "ow"), (OVERWRITE_IF, "owif"), (SUPERSEDE, "sup")):
            for a in asked:
                h = p.create(c, name, disp=disp, attrs=a, label="%s_%x" % (tag, a))
                if h is not None:
                    attr_of(p, c, h, "%s_%x_attr" % (tag, a))
                    p.set_info(c, h, 1, BASIC, basic(attrs=first), label="restore")
                    p.close(c, h)
    run.__name__ = "attr_replace_" + label
    probe.CASES.append(run)


_replaced("hidden", 0x22, (0x80, 0x22, 0x20, 0x24, 0x02))
_replaced("system", 0x24, (0x80, 0x24, 0x22, 0x26))


@case
def attr_directory_bit(p):
    c = p.conn()
    p.fresh(c, "y_db.txt", "y_db2.txt", "y_db3/", "y_db4/")
    for name, attrs in (("y_db.txt", 0x10), ("y_db2.txt", 0x90)):
        h = p.create(c, name, disp=CREATE_NEW, attrs=attrs, label="create_%x" % attrs)
        if h is not None:
            attr_of(p, c, h, "attr_%x" % attrs)
            p.close(c, h)
    h = p.create(c, "y_db.txt", disp=OPEN_IF)
    p.set_info(c, h, 1, BASIC, basic(attrs=0x10), label="set_dir_on_file")
    attr_of(p, c, h, "after_file")
    p.set_info(c, h, 1, BASIC, basic(attrs=0x30), label="set_dir_archive_on_file")
    attr_of(p, c, h, "after_file2")
    p.close(c, h)
    d = p.create(c, "y_db3", disp=CREATE_NEW, options=DIRF, attrs=0x20, label="mkdir_archive")
    attr_of(p, c, d, "dir_archive")
    p.set_info(c, d, 1, BASIC, basic(attrs=0x90), label="set_dir_normal")
    attr_of(p, c, d, "after_dir")
    p.set_info(c, d, 1, BASIC, basic(attrs=0x80), label="set_normal_on_dir")
    attr_of(p, c, d, "after_dir2")
    p.close(c, d)
    d = p.create(c, "y_db4", disp=CREATE_NEW, options=DIRF, attrs=0x80, label="mkdir_normal")
    attr_of(p, c, d, "dir_normal")
    p.close(c, d)


# ------------------------------------------------------------------------------------------------
# CREATE contexts
# ------------------------------------------------------------------------------------------------


@case
def ctx5_lengths(p):
    c = p.conn(dialects=NEW)
    p.fresh(c, "z_cb.txt")
    touch(p, c, "z_cb.txt", b"1")
    for i, (name, data) in enumerate((
            (b"MxAc", b""), (b"MxAc", b"\0" * 3), (b"MxAc", b"\0" * 4), (b"MxAc", b"\0" * 8),
            (b"MxAc", b"\0" * 9), (b"QFid", b""), (b"QFid", b"1"), (b"TWrp", b""),
            (b"TWrp", b"\0" * 7), (b"TWrp", b"\0" * 8), (b"TWrp", b"\0" * 9), (b"ExtA", b""),
            (b"ExtA", b"\1"), (b"ExtA", b"\0" * 8), (b"AlSi", b""), (b"AlSi", b"\0" * 7),
            (b"SecD", b"")) ):
        h = p.create(c, "z_cb.txt", disp=OPEN, options=0, contexts=contexts((name, data)),
                     label="open_%s_%d" % (name.decode(), len(data)))
        p.close(c, h) if h is not None else None
    for name, data in ((b"MxAc", b"\1\2\3"), (b"QFid", b"1"), (b"TWrp", b""), (b"ExtA", b"\1")):
        h = p.create(c, "z_cb.txt", disp=OVERWRITE, options=0, contexts=contexts((name, data)),
                     label="overwrite_%s" % name.decode())
        p.close(c, h) if h is not None else None


@case
def ctx5_allocation(p):
    c = p.conn(dialects=NEW)
    p.fresh(c, "z_al.txt", "z_al2.txt")
    for name, disp, size in (("z_al.txt", CREATE_NEW, 100000), ("z_al.txt", OVERWRITE, 100000),
                             ("z_al.txt", OVERWRITE_IF, 5), ("z_al.txt", SUPERSEDE, 4096),
                             ("z_al.txt", OPEN, 200000), ("z_al2.txt", OVERWRITE_IF, 70000),
                             ("z_al2.txt", OPEN_IF, 0)):
        h = p.create(c, name, disp=disp, contexts=contexts((b"AlSi", struct.pack("<Q", size))),
                     label="%s_%d_%d" % (name, disp, size))
        if h is not None:
            std(p, c, h, "std_%s_%d_%d" % (name, disp, size))
            p.close(c, h)


# ------------------------------------------------------------------------------------------------
# FLUSH and what a handle on a directory is asked
# ------------------------------------------------------------------------------------------------


@case
def flush_access(p):
    c = p.conn()
    p.fresh(c, "z_fl.txt", "z_fd/")
    touch(p, c, "z_fl.txt", b"1")
    mkdir(p, c, "z_fd")
    flush = lambda h: struct.pack("<HHI16s", 24, 0, 0, p.fid(h))
    for label, name, access, options in (
            ("ro", "z_fl.txt", RO, 0x40), ("rd", "z_fl.txt", READ_DATA, 0x40),
            ("wr", "z_fl.txt", WRITE_DATA, 0x40), ("ap", "z_fl.txt", APPEND, 0x40),
            ("at", "z_fl.txt", READ_ATTR, 0x40), ("rw", "z_fl.txt", RW, 0x40),
            ("ex", "z_fl.txt", EXECUTE, 0x40), ("dro", "z_fd", RO, 1), ("drw", "z_fd", RW, 1),
            ("dap", "z_fd", APPEND, 1), ("dwr", "z_fd", WRITE_DATA, 1),
            ("dat", "z_fd", READ_ATTR, 1)):
        h = p.create(c, name, disp=OPEN, access=access, options=options)
        p.op(c, FLUSH, flush(h), label="flush_" + label)
        p.write(c, h, 0, b"5", label="write_" + label)
        p.read(c, h, 0, 1, label="read_" + label)
        p.close(c, h)


@case
def flush_directory_write(p):
    """What a flush and a refused write leave on a directory."""
    c = p.conn()
    p.fresh(c, "z_dw_a/", "z_dw_b/")
    for name, what in (("z_dw_a", "flush"), ("z_dw_b", "write")):
        d = p.create(c, name, disp=CREATE_NEW, options=DIRF)
        p.query_info(c, d, 1, 4, label=what + "_before")
        p.close(c, d)
        d = p.create(c, name, disp=OPEN, options=DIRF)
        if what == "flush":
            p.op(c, FLUSH, struct.pack("<HHI16s", 24, 0, 0, p.fid(d)), label="flush")
        else:
            p.write(c, d, 0, b"5", label="write")
        p.query_info(c, d, 1, 4, label=what + "_after")
        p.close(c, d)


@case
def flush_pipe(p):
    c = p.conn(share="IPC$")
    h = p.create(c, "srvsvc", disp=OPEN, options=0, access=0x12019F)
    p.op(c, FLUSH, struct.pack("<HHI16s", 24, 0, 0, p.fid(h)), label="flush_pipe")
    p.close(c, h)


# ------------------------------------------------------------------------------------------------
# The read-only share
# ------------------------------------------------------------------------------------------------


def _public(label, names):
    def run(p, label=label):
        c = p.conn(share="public")
        for name in names:
            tag = name.replace("\\", "/")
            for disp in (OPEN, CREATE_NEW, OPEN_IF, OVERWRITE, OVERWRITE_IF, SUPERSEDE):
                for options, kind in ((NON_DIR_FILE, "f"), (DIRF, "d")):
                    for access, how in ((RO, "ro"), (RW, "rw")):
                        h = p.create(c, name, disp=disp, options=options, access=access,
                                     label="%s_%d_%s_%s" % (tag, disp, kind, how))
                        p.close(c, h) if h is not None else None
    run.__name__ = "public_" + label
    probe.CASES.append(run)


_public("present", ("opening-hours.txt", "brochures"))
_public("missing", ("z_new.txt", "brochures\\z_new.txt"))
_public("bad_path", ("z_nodir\\new.txt", "opening-hours.txt\\x"))


@case
def public_set_info(p):
    c = p.conn(share="public")
    h = p.create(c, "opening-hours.txt", disp=OPEN, access=RO)
    for i, name in enumerate(("z_q.txt", "brochures\\z_q.txt", "z_nodir\\q.txt",
                              "opening-hours.txt", "brochures")):
        p.set_info(c, h, 1, RENAME, link_info(name), label="rename_%d" % i)
        p.set_info(c, h, 1, LINK, link_info(name), label="link_%d" % i)
    p.set_info(c, h, 1, DISPOSITION, b"\1", label="mark")
    p.set_info(c, h, 1, BASIC, basic(attrs=2), label="basic")
    p.set_info(c, h, 1, EOF, struct.pack("<Q", 0), label="eof")
    p.set_info(c, h, 1, ALLOCATION, struct.pack("<Q", 0), label="alloc")
    p.set_info(c, h, 1, EA_SET, ea_list([(b"a", b"1")]), label="ea")
    p.ioctl(c, h, FSCTL_SPARSE, b"\1", label="sparse")
    p.ioctl(c, h, FSCTL_ZERO, struct.pack("<QQ", 0, 5), label="zero")
    p.ioctl(c, h, 0x0009C040, struct.pack("<H", 1), label="compression")
    p.close(c, h)
    d = p.create(c, "brochures", disp=OPEN, options=DIRF, access=RO)
    p.set_info(c, d, 1, RENAME, link_info("z_brochures"), label="rename_dir")
    p.close(c, d)


@case
def writable_missing(p):
    """Directory creation dispositions on the writable share."""
    c = p.conn()
    p.fresh(c, "z_wd/")
    for disp in (OVERWRITE, OVERWRITE_IF, SUPERSEDE):
        h = p.create(c, "z_wd", disp=disp, options=DIRF, label="mkdir_%d" % disp)
        p.close(c, h) if h is not None else None
    mkdir(p, c, "z_wd")
    for disp in (OVERWRITE, OVERWRITE_IF, SUPERSEDE):
        h = p.create(c, "z_wd", disp=disp, options=DIRF, label="again_%d" % disp)
        p.close(c, h) if h is not None else None


# ------------------------------------------------------------------------------------------------
# Lease keys and extended attributes
# ------------------------------------------------------------------------------------------------


def _link_two(p, c):
    p.fresh(c, "l_h1.bin", "l_h2.bin")
    touch(p, c, "l_h1.bin", b"1")
    h = p.create(c, "l_h1.bin", disp=OPEN)
    p.set_info(c, h, 1, LINK, link_info("l_h2.bin"), label="link")
    p.close(c, h)


@case
def lease5_hard_link(p):
    a = p.conn(guid=B_GUID, dialects=NEW)
    _link_two(p, a)
    h = p.create(a, "l_h1.bin", disp=OPEN, oplock=0xFF, contexts=contexts(lease_v2(b"H" * 16, 7)),
                 label="first")
    x = p.create(a, "l_h2.bin", disp=OPEN, oplock=0xFF, contexts=contexts(lease_v2(b"H" * 16, 7)),
                 label="second_name_same_key")
    p.close(a, x) if x is not None else None
    p.close(a, h)
    x = p.create(a, "l_h2.bin", disp=OPEN, oplock=0xFF, contexts=contexts(lease_v2(b"H" * 16, 7)),
                 label="second_name_after_close")
    p.close(a, x) if x is not None else None


@case
def lease5_hard_link_other_key(p):
    a = p.conn(guid=B_GUID, dialects=NEW)
    _link_two(p, a)
    h = p.create(a, "l_h1.bin", disp=OPEN, oplock=0xFF, contexts=contexts(lease_v2(b"H" * 16, 7)),
                 label="first")
    t = p.send_async(a, CREATE, create_body("l_h2.bin", disp=OPEN, oplock=0xFF,
                                            contexts=contexts(lease_v2(b"G" * 16, 7))),
                     label="second_name_other_key")
    r = p.notification(a, label="break")
    if r is not None and r != "closed":
        p.op(a, OPLOCK_BREAK, struct.pack("<HHI16sIQ", 36, 0, 0, b"H" * 16, 3, 0), label="ack")
    if waits(t):
        p.final(t, label="second_done")
    p.close(a, h)


@case
def lease5_rename_key(p):
    """The key of a lease on a file that is renamed."""
    a = p.conn(guid=B_GUID, dialects=NEW)
    p.fresh(a, "l_r1.bin", "l_r2.bin")
    touch(p, a, "l_r1.bin", b"1")
    h = p.create(a, "l_r1.bin", disp=OPEN, oplock=0xFF, contexts=contexts(lease_v2(b"R" * 16, 7)),
                 label="first")
    p.set_info(a, h, 1, RENAME, link_info("l_r2.bin"), label="rename")
    x = p.create(a, "l_r2.bin", disp=OPEN, oplock=0xFF, contexts=contexts(lease_v2(b"R" * 16, 7)),
                 label="new_name")
    p.close(a, x) if x is not None else None
    x = p.create(a, "l_r1.bin", disp=OPEN_IF, oplock=0xFF,
                 contexts=contexts(lease_v2(b"R" * 16, 7)), label="old_name")
    p.close(a, x) if x is not None else None
    p.close(a, h)


@case
def ea5_overwrite(p):
    c = p.conn()
    p.fresh(c, "z_se.bin")
    h = p.create(c, "z_se.bin", disp=CREATE_NEW)
    p.set_info(c, h, 1, EA_SET, ea_list([(b"a", b"1")]), label="set_a")
    p.close(c, h)
    for disp, label, extra in ((SUPERSEDE, "sup", None), (OVERWRITE, "ow_b", [(b"b", b"2")]),
                               (OVERWRITE_IF, "owif_c", [(b"c", b"3")]),
                               (SUPERSEDE, "sup_d", [(b"d", b"4")]),
                               (OVERWRITE, "ow_drop_a", [(b"a", b"")]),
                               (OPEN, "open_e", [(b"e", b"5")])):
        ctx = contexts((b"ExtA", ea_list(extra))) if extra else b""
        h = p.create(c, "z_se.bin", disp=disp, contexts=ctx, label=label)
        if h is not None:
            p.query_info(c, h, 1, 15, label=label + "_eas")
            p.close(c, h)


# ------------------------------------------------------------------------------------------------
# Search patterns
# ------------------------------------------------------------------------------------------------


def _folder(p, c, folder):
    """A private directory of one file, so that a listing does not depend on other cases."""
    p.fresh(c, folder + "/", folder + "\\2026")
    mkdir(p, c, folder)
    touch(p, c, folder + "\\2026", b"1")
    return lambda: p.create(c, folder, disp=OPEN, options=DIRF, access=RO)


@case
def search5_states(p):
    c = p.conn()
    folder = _folder(p, c, "q_st")
    d = folder()
    for label, pattern, flags in (("first_missing", "nosuch", 0), ("again", "nosuch", 0),
                                  ("after_all", "*", 1)):
        p.query_dir(c, d, pattern, klass=12, flags=flags, label=label)
    p.query_dir(c, d, "*", klass=12, flags=1, label="all")
    p.query_dir(c, d, "nosuch", klass=12, flags=0, label="searched_missing")
    p.query_dir(c, d, "nosuch", klass=12, flags=1, label="restart_missing")
    p.query_dir(c, d, "nosuch", klass=12, flags=3, label="restart_single_missing")
    p.close(c, d)
    for i, pattern in enumerate(("nosuch*", "no?uch", "2026", "nosuch.txt", "*.zzz")):
        d = folder()
        p.query_dir(c, d, "*", klass=12, label="list_%d" % i)
        p.query_dir(c, d, pattern, klass=12, flags=0x10, label="reopen_%d" % i)
        p.query_dir(c, d, pattern, klass=12, label="more_%d" % i)
        p.close(c, d)


@case
def search5_nul(p):
    c = p.conn()
    folder = _folder(p, c, "q_sn")
    for i, pattern in enumerate(("2026\0", "\0", "20\0*", "*\0")):
        d = folder()
        p.query_dir(c, d, pattern, klass=12, label="fresh_%d" % i)
        p.query_dir(c, d, "*", klass=12, flags=1, label="list_%d" % i)
        p.query_dir(c, d, pattern, klass=12, label="searched_%d" % i)
        p.close(c, d)


# ------------------------------------------------------------------------------------------------
# Compound replies
# ------------------------------------------------------------------------------------------------


def _qi(klass, info_type=1, fid=ANY_FID, out=4096):
    return struct.pack("<HBBIHHIII16s", 41, info_type, klass, out, 0, 0, 0, 0, 0, fid) + b"\0"


def _seti(klass, data, fid=ANY_FID):
    return struct.pack("<HBBIHHI16s", 33, 1, klass, len(data), 96, 0, 0, fid) + data


def _close(fid=ANY_FID, flags=0):
    return struct.pack("<HHI16s", 24, flags, 0, fid)


def _write(data, fid=ANY_FID):
    return struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), 0, fid, 0, 0, 0, 0, 0) + data


def _read(length, offset=0, fid=ANY_FID):
    return struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, length, offset, fid, 0, 0, 0, 0, 0) + b"\0"


@case
def compound_replies(p):
    c = p.conn()
    p.fresh(c, "c_1.txt")
    p.compound(c, [(CREATE, create_body("c_1.txt", disp=CREATE_NEW), False),
                   (WRITE, _write(b"hello world"), True), (QUERY_INFO, _qi(5), True),
                   (CLOSE, _close(flags=1), True)], "cwqc")
    p.compound(c, [(CREATE, create_body("c_1.txt", disp=OPEN), False), (READ, _read(100), True),
                   (READ, _read(100, 50), True), (CLOSE, _close(), True)], "crrc")
    p.compound(c, [(CREATE, create_body("c_none.txt", disp=OPEN), False),
                   (QUERY_INFO, _qi(5), True), (CLOSE, _close(), True)], "failed_first")
    p.compound(c, [(CREATE, create_body("c_1.txt", disp=OPEN), False), (CLOSE, _close(), True)],
               "create_close")
    p.compound(c, [(ECHO, ECHO_BODY, False), (ECHO, ECHO_BODY, False)], "echo_pair")
    p.compound(c, [(ECHO, ECHO_BODY, False), (ECHO, ECHO_BODY, True), (CLOSE, _close(), True)],
               "echo_then_close")
    p.compound(c, [(CLOSE, _close(), True), (ECHO, ECHO_BODY, False)], "related_first")
    p.compound(c, [(CREATE, create_body("", disp=OPEN, options=DIRF, access=RO), False),
                   (QUERY_INFO, _qi(5), True), (CLOSE, _close(), True)], "root")


# ------------------------------------------------------------------------------------------------
# Tree paths, times and descriptors
# ------------------------------------------------------------------------------------------------


@case
def trees5_paths(p):
    c = p.conn()
    for path in ("\\\\fs01\\homes", "\\\\fs01\\HOMES", "", "\\", "\\\\", "\\\\fs01",
                 "\\\\fs01\\", "fs01\\finance", "\\\\fs01\\finance\\", "\\\\fs01\\finance\\2026",
                 "\\\\\\finance", "\\\\fs01\\\\finance", "\\\\fs01\\print$", "\\\\fs01\\global",
                 "\\\\fs01\\printers"):
        n = u16(path)
        p.op(c, TREE_CONNECT, struct.pack("<HHHH", 9, 0, 72, len(n)) + (n if n else b"\0"), tid=0,
             label="tc_" + path)


@case
def times5_values(p):
    c = p.conn()
    p.fresh(c, "z_bt.txt")
    touch(p, c, "z_bt.txt", b"1")
    T = 132000000000000000
    M = 0xFFFFFFFFFFFFFFFF
    for label, value in (("plain", T), ("minus_1", M), ("minus_2", M - 1), ("top_bit", 1 << 63),
                         ("one", 1), ("just_above", (1 << 63) + 5), ("zero", 0),
                         ("big", (1 << 62) + 7)):
        h = p.create(c, "z_bt.txt", disp=OPEN)
        p.set_info(c, h, 1, BASIC, basic(written=value), label="written_" + label)
        p.set_info(c, h, 1, BASIC, basic(created=value), label="created_" + label)
        p.set_info(c, h, 1, BASIC, basic(accessed=value), label="accessed_" + label)
        p.set_info(c, h, 1, BASIC, basic(changed=value), label="changed_" + label)
        p.close(c, h)


@case
def sd5_empty(p):
    c = p.conn()
    p.fresh(c, "z_sd.txt", "z_sdd/")
    for name, options, tag in (("z_sd.txt", NON_DIR_FILE, "f"), ("z_sdd", DIRF, "d")):
        h = p.create(c, name, disp=CREATE_NEW, options=options, access=RW | WRITE_DAC | WRITE_OWNER)
        r = p.query_info(c, h, 3, 0, addl=7, label=tag + "_fresh")
        owner, group = _owner_of(r["body"]), _group_of(r["body"])
        for label, buf in (("empty", sd(dacl=acl([]))),
                           ("everyone_full", sd(dacl=acl([ace(0, FULL, EVERYONE)]))),
                           ("empty_again", sd(dacl=acl([]))),
                           ("owner_only", sd(dacl=acl([ace(0, FULL, owner)]))),
                           ("empty_after_owner", sd(dacl=acl([]))),
                           ("null", sd(control=0x8004)), ("empty_after_null", sd(dacl=acl([]))),
                           ("group_only", sd(dacl=acl([ace(0, READ_MASK, group)]))),
                           ("empty_after_group", sd(dacl=acl([]))),
                           ("deny_only", sd(dacl=acl([ace(1, FULL, EVERYONE)]))),
                           ("empty_after_deny", sd(dacl=acl([])))):
            p.set_info(c, h, 3, 0, buf, addl=4, label="%s_%s" % (tag, label))
            p.query_info(c, h, 3, 0, addl=7, label="%s_%s_after" % (tag, label))
        p.close(c, h)


@case
def sd5_unix_sids(p):
    c = p.conn()
    p.fresh(c, "z_un.txt")
    h = p.create(c, "z_un.txt", disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
    r = p.query_info(c, h, 3, 0, addl=7, label="fresh")
    owner = _owner_of(r["body"])
    for label, aces in (
            ("unix_user_other", [ace(0, FULL, owner), ace(0, 0x1200A9, sid("S-1-22-1-1001"))]),
            ("unix_user_own", [ace(0, FULL, sid("S-1-22-1-1000")),
                               ace(0, 0x1200A9, sid("S-1-22-1-1001"))]),
            ("unix_user_unknown", [ace(0, FULL, owner), ace(0, 0x1200A9, sid("S-1-22-1-4242"))]),
            ("unix_group_root", [ace(0, FULL, owner), ace(0, 0x1200A9, sid("S-1-22-2-0"))]),
            ("unix_user_root", [ace(0, FULL, owner), ace(0, 0x1200A9, sid("S-1-22-1-0"))]),
            ("unix_group_own", [ace(0, FULL, owner), ace(0, 0x1200A9, sid("S-1-22-2-1000"))])):
        p.set_info(c, h, 3, 0, sd(dacl=acl(aces)), addl=4, label=label)
        p.query_info(c, h, 3, 0, addl=7, label=label + "_after")
    p.close(c, h)


@case
def sd5_replaced(p):
    """What overwriting a file does to a list that names more than owner, group and others."""
    c = p.conn()
    for disp, tag in ((OVERWRITE, "ow"), (OVERWRITE_IF, "owif"), (SUPERSEDE, "sup"),
                      (OPEN, "open")):
        name = "z_rp_%s.txt" % tag
        p.fresh(c, name)
        h = p.create(c, name, disp=CREATE_NEW, access=RW | WRITE_DAC | WRITE_OWNER)
        r = p.query_info(c, h, 3, 0, addl=7, label=tag + "_fresh")
        owner = _owner_of(r["body"])
        aces = [ace(0, FULL, owner), ace(0, FULL, sid("S-1-22-1-1001")),
                ace(0, FULL, sid("S-1-22-2-1001")), ace(0, FULL, EVERYONE)]
        p.set_info(c, h, 3, 0, sd(dacl=acl(aces)), addl=4, label=tag + "_set")
        p.query_info(c, h, 3, 0, addl=7, label=tag + "_before")
        p.close(c, h)
        h = p.create(c, name, disp=disp, access=RW, label=tag + "_replace")
        p.query_info(c, h, 3, 0, addl=7, label=tag + "_after")
        p.close(c, h)
        h = p.create(c, name, disp=OPEN, access=RW, label=tag + "_reopen")
        p.set_info(c, h, 1, BASIC, basic(attrs=0x22), label=tag + "_attrs")
        p.query_info(c, h, 3, 0, addl=7, label=tag + "_after_attrs")
        p.write(c, h, 0, b"x", label=tag + "_write")
        p.set_info(c, h, 1, EOF, struct.pack("<Q", 0), label=tag + "_eof")
        p.query_info(c, h, 3, 0, addl=7, label=tag + "_after_write")
        p.close(c, h)


# ------------------------------------------------------------------------------------------------
# Which completion filters see a change
# ------------------------------------------------------------------------------------------------

T0 = 132000000000000000


def _bits(name, action, prepare=None, tree=False):
    """Twelve watches, one filter bit each, of the folder of a file (`tree`: of the root, with
    everything below it), then the change, then a second request on each."""
    def run(p, name=name):
        c = p.conn()
        a = p.conn(guid=B_GUID)
        folder = "y_%s" % name
        p.fresh(a, folder + "/", folder + "\\f.txt")
        mkdir(p, a, folder)
        touch(p, a, folder + "\\f.txt", b"q" * 50)
        g = p.create(a, folder + "\\f.txt", disp=OPEN)
        if prepare is not None:
            prepare(p, a, g)
        time.sleep(2.5)
        watched = "" if tree else folder
        dirs = [p.create(c, watched, disp=OPEN, options=DIRF, access=RO) for _ in range(12)]

        def watch(d, i, label):
            return p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, 1 << i, 1 if tree else 0),
                                label=label, wait=0.1)

        tickets = [watch(d, i, "w%d" % i) for i, d in enumerate(dirs)]
        action(p, a, g)
        time.sleep(0.3)
        for i, t in enumerate(tickets):
            if waits(t):
                p.final(t, wait=0.15, label="n%d" % i)
        again = [watch(d, i, "v%d" % i) for i, d in enumerate(dirs)]
        for i, t in enumerate(again):
            if waits(t):
                p.final(t, wait=0.15, label="m%d" % i)
        p.close(a, g)
        for d in dirs:
            p.close(c, d)
    run.__name__ = "bits_" + name + ("_tree" if tree else "")
    probe.CASES.append(run)


def _si(klass, data):
    return lambda p, a, g: p.set_info(a, g, 1, klass, data, label="do")


def _ioc(code, data):
    return lambda p, a, g: p.ioctl(a, g, code, data, label="do")


_bits("sparse_set", _ioc(FSCTL_SPARSE, b"\1"))
_bits("sparse_clear", _ioc(FSCTL_SPARSE, b"\0"), _ioc(FSCTL_SPARSE, b"\1"))
_bits("alloc_zero", _si(ALLOCATION, struct.pack("<Q", 0)))
_bits("alloc_below", _si(ALLOCATION, struct.pack("<Q", 10)))
_bits("alloc_equal", _si(ALLOCATION, struct.pack("<Q", 50)))
_bits("alloc_above", _si(ALLOCATION, struct.pack("<Q", 4096)))
_bits("alloc_big", _si(ALLOCATION, struct.pack("<Q", 100000)))
_bits("eof_grow", _si(EOF, struct.pack("<Q", 500)))
_bits("eof_shrink", _si(EOF, struct.pack("<Q", 5)))
_bits("write", lambda p, a, g: p.write(a, g, 0, b"q", label="do"))
_bits("zero_data", _ioc(FSCTL_ZERO, struct.pack("<QQ", 0, 5)))
_bits("attrs", _si(BASIC, basic(attrs=0x22)))
_bits("written", _si(BASIC, basic(written=T0)))
_bits("written_same", _si(BASIC, basic(written=T0)), _si(BASIC, basic(written=T0)))
_bits("accessed", _si(BASIC, basic(accessed=T0)))
_bits("created", _si(BASIC, basic(created=T0)))
_bits("changed", _si(BASIC, basic(changed=T0)))
_bits("alloc_below", _si(ALLOCATION, struct.pack("<Q", 10)), tree=True)
_bits("alloc_above", _si(ALLOCATION, struct.pack("<Q", 4096)), tree=True)
_bits("sparse_set", _ioc(FSCTL_SPARSE, b"\1"), tree=True)
_bits("created", _si(BASIC, basic(created=T0)), tree=True)
_bits("write", lambda p, a, g: p.write(a, g, 0, b"q", label="do"), tree=True)
_bits("attrs", _si(BASIC, basic(attrs=0x22)), tree=True)
_bits("written", _si(BASIC, basic(written=T0)), tree=True)
_bits("accessed", _si(BASIC, basic(accessed=T0)), tree=True)
_bits("eof_grow", _si(EOF, struct.pack("<Q", 500)), tree=True)
_bits("eof_shrink", _si(EOF, struct.pack("<Q", 5)), tree=True)
_bits("zero_data", _ioc(FSCTL_ZERO, struct.pack("<QQ", 0, 5)), tree=True)
_bits("sparse_clear", _ioc(FSCTL_SPARSE, b"\0"), _ioc(FSCTL_SPARSE, b"\1"), tree=True)


def _overwrite(p, a, g):
    h = p.create(a, _overwrite.name, disp=OVERWRITE, label="do")
    p.close(a, h) if h is not None else None


for _tree in (False, True):
    def _ow(p, a, g, _tree=_tree):
        _overwrite.name = "y_overwrite%s\\f.txt" % ("_t" if _tree else "")
        _overwrite(p, a, g)
    _bits("overwrite_t" if _tree else "overwrite", _ow, tree=_tree)


# ------------------------------------------------------------------------------------------------
# What a modification does to the attributes
# ------------------------------------------------------------------------------------------------


def _modify(name, action, access=RW, ntfsdir=False):
    def run(p, name=name):
        c = p.conn()
        files = ["m_%s_%x.bin" % (name, at) for at in (0x80, 0x02)]
        p.fresh(c, *files)
        for at, f in zip((0x80, 0x02), files):
            touch(p, c, f, b"q" * 10)
            h = p.create(c, f, disp=OPEN)
            p.set_info(c, h, 1, BASIC, basic(attrs=at), label="set_%x" % at)
            p.close(c, h)
            h = p.create(c, f, disp=OPEN, access=access)
            action(p, c, h, f)
            attr_of(p, c, h, "after_%x" % at)
            p.close(c, h)
    run.__name__ = "modify_" + name
    probe.CASES.append(run)


def _set(klass, data):
    return lambda p, c, h, f: p.set_info(c, h, 1, klass, data, label="do")


_modify("write", lambda p, c, h, f: p.write(c, h, 0, b"z", label="do"))
_modify("write_none", lambda p, c, h, f: p.write(c, h, 0, b"", label="do"))
_modify("eof_grow", _set(EOF, struct.pack("<Q", 500)))
_modify("eof_shrink", _set(EOF, struct.pack("<Q", 5)))
_modify("eof_same", _set(EOF, struct.pack("<Q", 10)))
_modify("alloc_above", _set(ALLOCATION, struct.pack("<Q", 8192)))
_modify("alloc_below", _set(ALLOCATION, struct.pack("<Q", 5)))
_modify("zero_data", lambda p, c, h, f: p.ioctl(c, h, FSCTL_ZERO, struct.pack("<QQ", 0, 5),
                                                label="do"))
_modify("sparse", lambda p, c, h, f: p.ioctl(c, h, FSCTL_SPARSE, b"\1", label="do"))
_modify("time", _set(BASIC, basic(written=T0)))
_modify("ea", _set(EA_SET, ea_list([(b"a", b"1")])))


@case
def modify_once_per_handle(p):
    c = p.conn()
    p.fresh(c, "m_once.bin")
    touch(p, c, "m_once.bin", b"q" * 10)
    h = p.create(c, "m_once.bin", disp=OPEN)
    p.write(c, h, 0, b"z", label="w1")
    p.set_info(c, h, 1, BASIC, basic(attrs=0x80), label="reset")
    p.write(c, h, 0, b"z", label="w2")
    attr_of(p, c, h, "after_w2")
    p.close(c, h)


@case
def modify_rename(p):
    c = p.conn()
    p.fresh(c, "m_rn.bin", "m_rn2.bin", ".m_rn.bin", "m_rnd/", "m_rnd2/", ".m_rnd/")
    touch(p, c, "m_rn.bin", b"1")
    mkdir(p, c, "m_rnd")
    for name, other, options in (("m_rn.bin", "m_rn2.bin", NON_DIR_FILE), ("m_rnd", "m_rnd2", DIRF)):
        h = p.create(c, name, disp=OPEN, options=options)
        if options == NON_DIR_FILE:
            p.set_info(c, h, 1, BASIC, basic(attrs=0x80), label="set")
        attr_of(p, c, h, "before")
        p.set_info(c, h, 1, RENAME, link_info(other), label="rename")
        attr_of(p, c, h, "renamed")
        p.set_info(c, h, 1, RENAME, link_info("." + name), label="dot")
        attr_of(p, c, h, "dotted")
        p.set_info(c, h, 1, RENAME, link_info(name), label="back")
        attr_of(p, c, h, "back_attrs")
        p.close(c, h)


@case
def modify_link(p):
    c = p.conn()
    p.fresh(c, "m_lk.bin", ".m_lk.bin")
    touch(p, c, "m_lk.bin", b"1")
    h = p.create(c, "m_lk.bin", disp=OPEN)
    p.set_info(c, h, 1, BASIC, basic(attrs=0x80), label="set")
    p.set_info(c, h, 1, LINK, link_info(".m_lk.bin"), label="link")
    attr_of(p, c, h, "linked")
    p.close(c, h)
    x = p.create(c, ".m_lk.bin", disp=OPEN, access=RO, label="other")
    attr_of(p, c, x, "other_attrs")
    p.close(c, x)
    x = p.create(c, "m_lk.bin", disp=OPEN, access=RO)
    attr_of(p, c, x, "first_attrs")
    p.close(c, x)


# ------------------------------------------------------------------------------------------------
# Renames without the right, directories onto names, types of targets
# ------------------------------------------------------------------------------------------------


@case
def rename_no_delete(p):
    c = p.conn()
    p.fresh(c, "w_nd.txt", "w_ndx.txt", "w_nd2.txt")
    touch(p, c, "w_nd.txt", b"1")
    touch(p, c, "w_ndx.txt", b"2")
    for access, how in ((RO, "ro"), (RW & ~DELETE, "nodel")):
        h = p.create(c, "w_nd.txt", disp=OPEN, access=access)
        for i, name in enumerate(("w_nd2.txt", "w_nd.txt", "w_ndx.txt", "w_nodir\\q.txt")):
            p.set_info(c, h, 1, RENAME, link_info(name), label="rename_%s_%d" % (how, i))
            p.set_info(c, h, 1, LINK, link_info(name), label="link_%s_%d" % (how, i))
        p.close(c, h)


@case
def rename_onto(p):
    c = p.conn()
    p.fresh(c, "w_o1/", "w_o2/", "w_o2\\g.txt", "w_of.txt", "w_og.txt")
    mkdir(p, c, "w_o1")
    mkdir(p, c, "w_o2")
    touch(p, c, "w_o2\\g.txt", b"g")
    touch(p, c, "w_of.txt", b"f")
    d = p.create(c, "w_o1", disp=OPEN, options=DIRF)
    p.set_info(c, d, 1, RENAME, link_info("w_o2", replace=1), label="dir_onto_full_dir")
    p.set_info(c, d, 1, RENAME, link_info("w_of.txt"), label="dir_onto_file_keep")
    p.close(c, d)
    f = p.create(c, "w_of.txt", disp=OPEN)
    p.set_info(c, f, 1, RENAME, link_info("w_o1"), label="file_onto_dir_keep")
    p.set_info(c, f, 1, RENAME, link_info("w_o1", replace=1), label="file_onto_dir")
    p.set_info(c, f, 1, RENAME, link_info("w_o2", replace=1), label="file_onto_full_dir")
    p.close(c, f)


@case
def targets_writable(p):
    c = p.conn()
    p.fresh(c, "t_w/", "t_w.txt", "t_wn.txt")
    mkdir(p, c, "t_w")
    touch(p, c, "t_w.txt", b"1")
    for name in ("t_w", "t_w.txt"):
        for disp in (OPEN, CREATE_NEW, OPEN_IF, OVERWRITE, OVERWRITE_IF, SUPERSEDE):
            for options, kind in ((NON_DIR_FILE, "f"), (0, "n")):
                for access, how in ((RO, "ro"), (RW, "rw")):
                    h = p.create(c, name, disp=disp, options=options, access=access,
                                 label="%s_%d_%s_%s" % (name, disp, kind, how))
                    p.close(c, h) if h is not None else None


@case
def targets_public(p):
    c = p.conn(share="public")
    for name in ("brochures", "opening-hours.txt", "z_new.txt"):
        for disp in (OPEN, CREATE_NEW, OPEN_IF, OVERWRITE, OVERWRITE_IF, SUPERSEDE):
            for access, how in ((RO, "ro"), (RW, "rw")):
                h = p.create(c, name, disp=disp, options=0, access=access,
                             label="%s_%d_n_%s" % (name, disp, how))
                p.close(c, h) if h is not None else None


# ------------------------------------------------------------------------------------------------
# Allocation asked for at CREATE, times beyond the sign bit, search patterns, homes
# ------------------------------------------------------------------------------------------------


@case
def alloc5_kept(p):
    c = p.conn()
    p.fresh(c, "z_as.bin", "z_as2.bin")
    h = p.create(c, "z_as.bin", disp=CREATE_NEW, contexts=contexts((b"AlSi", struct.pack("<Q", 100000))),
                 label="create")
    std(p, c, h, "made")
    p.write(c, h, 0, b"0123456789")
    std(p, c, h, "written")
    p.close(c, h)
    h = p.create(c, "z_as.bin", disp=OPEN, label="again")
    std(p, c, h, "reopened")
    p.close(c, h)
    touch(p, c, "z_as2.bin", b"x" * 100)
    h = p.create(c, "z_as2.bin", disp=OVERWRITE,
                 contexts=contexts((b"AlSi", struct.pack("<Q", 100000))), label="overwrite")
    std(p, c, h, "over")
    p.close(c, h)
    h = p.create(c, "z_as2.bin", disp=OPEN, label="again2")
    std(p, c, h, "over_reopened")
    p.close(c, h)


@case
def times5_after(p):
    c = p.conn()
    p.fresh(c, "z_bt2.txt")
    touch(p, c, "z_bt2.txt", b"1")
    for label, value in (("top", 1 << 63), ("above", (1 << 63) + 5), ("minus3", 0xFFFFFFFFFFFFFFFD),
                         ("max", 0x7FFFFFFFFFFFFFFF)):
        h = p.create(c, "z_bt2.txt", disp=OPEN)
        p.set_info(c, h, 1, BASIC, basic(written=132000000000000000, created=132000000000000000,
                                         accessed=132000000000000000), label="base_" + label)
        p.set_info(c, h, 1, BASIC, basic(written=value), label="w_" + label)
        attr_of(p, c, h, "after_w_" + label)
        p.set_info(c, h, 1, BASIC, basic(created=value), label="c_" + label)
        attr_of(p, c, h, "after_c_" + label)
        p.close(c, h)


@case
def search5_patterns(p):
    c = p.conn()
    p.fresh(c, "q_s/", "q_s\\a.txt", "q_s\\b.txt", "q_s\\c.doc")
    mkdir(p, c, "q_s")
    for n in ("a.txt", "b.txt", "c.doc"):
        touch(p, c, "q_s\\" + n, b"1")
    d = p.create(c, "q_s", disp=OPEN, options=DIRF, access=RO)
    p.query_dir(c, d, "*", klass=12, flags=2, label="one")
    p.query_dir(c, d, "b*", klass=12, flags=2, label="continue_other")
    p.query_dir(c, d, "b*", klass=12, flags=1, label="restart_other")
    p.query_dir(c, d, "b*", klass=12, flags=0x10, label="reopen_other")
    p.query_dir(c, d, "a*", klass=12, flags=1, label="restart_after_reopen")
    p.query_dir(c, d, "a*", klass=12, flags=0, label="more_after")
    p.query_dir(c, d, "nosuch", klass=12, flags=0x10, label="reopen_missing")
    p.query_dir(c, d, "*", klass=12, flags=1, label="restart_from_missing")
    p.close(c, d)


@case
def homes5_section(p):
    for share in ("homes", "jsmith"):
        c = p.conn(share=share)
        d = p.create(c, "", disp=OPEN, options=DIRF, access=RO, label="root_" + share)
        if d is None:
            continue
        p.query_dir(c, d, "*", klass=12, label="list_" + share)
        for klass in (1, 3, 5, 7):
            p.query_info(c, d, 2, klass, label="fs%d_%s" % (klass, share))
        p.query_info(c, d, 1, 18, label="all_" + share)
        p.query_info(c, d, 3, 0, addl=7, label="sd_" + share)
        p.close(c, d)


@case
def dfs5_three(p):
    c = p.conn()
    for label, data in (("one", b"\4"), ("three", b"\4\0\0"), ("four_name", b"\4\0a\0")):
        p.ioctl(c, None, FSCTL_DFS, data, fid=ANY_FID, max_out=4096, label=label)
