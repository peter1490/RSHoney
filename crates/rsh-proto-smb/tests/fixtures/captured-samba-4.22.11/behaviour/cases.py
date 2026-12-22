"""The probe cases (see probe.py). Names start with the category."""
import struct
import time

from probe import *  # noqa: F401,F403

# ------------------------------------------------------------------------------------------------
# Byte-range locks
# ------------------------------------------------------------------------------------------------


def _two(p, name="p_lock.bin", data=b"0123456789abcdefghij"):
    """One connection, two opens of the same file."""
    c = p.conn()
    p.fresh(c, name)
    a = p.create(c, name, label="open_a")
    p.write(c, a, 0, data)
    b = p.create(c, name, label="open_b")
    return c, a, b


@case
def lock_exclusive(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    S = SHARED | FAIL_NOW
    p.lock(c, a, [(0, 10, X)], label="a_x_0_10")
    p.lock(c, a, [(0, 10, X)], label="a_x_again")
    p.lock(c, a, [(0, 10, S)], label="a_s_over_own_x")
    p.lock(c, b, [(5, 10, X)], label="b_x_overlap")
    p.lock(c, b, [(5, 10, X)], label="b_x_overlap_again")
    p.lock(c, b, [(5, 10, X)], label="b_x_overlap_third")
    p.lock(c, b, [(5, 10, S)], label="b_s_overlap")
    p.lock(c, b, [(20, 5, X)], label="b_x_disjoint")
    p.lock(c, b, [(10, 5, X)], label="b_x_adjacent")
    p.read(c, b, 0, 4, label="b_reads_locked")
    p.write(c, b, 0, b"zz", label="b_writes_locked")
    p.read(c, a, 0, 4, label="a_reads_own")
    p.write(c, a, 0, b"yy", label="a_writes_own")
    p.read(c, b, 8, 4, label="b_reads_partly_locked")
    p.read(c, b, 4, 0, label="b_reads_zero_in_range")
    p.write(c, b, 4, b"", label="b_writes_zero_in_range")
    p.read(c, b, 30, 4, label="b_reads_past_end")


@case
def lock_shared(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    S = SHARED | FAIL_NOW
    p.lock(c, a, [(0, 10, S)], label="a_s")
    p.lock(c, b, [(0, 10, S)], label="b_s")
    p.lock(c, a, [(0, 10, S)], label="a_s_again")
    p.lock(c, b, [(0, 10, X)], label="b_x_over_shared")
    p.read(c, a, 0, 4, label="a_reads_shared")
    p.read(c, b, 0, 4, label="b_reads_shared")
    p.write(c, a, 0, b"zz", label="a_writes_shared")
    p.write(c, b, 0, b"zz", label="b_writes_shared")
    p.write(c, b, 15, b"zz", label="b_writes_free")


@case
def lock_unlock(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(0, 10, UNLOCK)], label="unlock_nothing")
    p.lock(c, a, [(0, 10, X)], label="a_x")
    p.lock(c, b, [(0, 10, UNLOCK)], label="b_unlocks_a")
    p.lock(c, a, [(0, 5, UNLOCK)], label="a_unlocks_part")
    p.lock(c, a, [(2, 4, UNLOCK)], label="a_unlocks_inner")
    p.lock(c, a, [(0, 10, UNLOCK)], label="a_unlocks")
    p.lock(c, a, [(0, 10, UNLOCK)], label="a_unlocks_again")
    p.lock(c, b, [(0, 10, X)], label="b_x_after_unlock")
    p.lock(c, b, [(0, 10, UNLOCK)], label="b_unlocks")
    # Shared stacked twice, unlocked twice.
    p.lock(c, a, [(0, 4, SHARED | FAIL_NOW)], label="a_s1")
    p.lock(c, a, [(0, 4, SHARED | FAIL_NOW)], label="a_s2")
    p.lock(c, a, [(0, 4, UNLOCK)], label="a_u1")
    p.lock(c, b, [(0, 4, X)], label="b_x_one_left")
    p.lock(c, a, [(0, 4, UNLOCK)], label="a_u2")
    p.lock(c, b, [(0, 4, X)], label="b_x_free")
    p.lock(c, a, [(0, 4, UNLOCK)], label="a_u3")


@case
def lock_elements(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(20, 10, X)], label="a_holds_20_30")
    p.lock(c, b, [(0, 5, X), (25, 2, X)], label="b_two_second_conflicts")
    p.lock(c, a, [(0, 5, X)], label="a_takes_first_after_rollback")
    p.lock(c, a, [(0, 5, UNLOCK)], label="a_releases")
    p.lock(c, a, [(40, 2, X), (50, 2, X), (60, 2, X)], label="a_three")
    p.lock(c, a, [(40, 2, UNLOCK), (55, 2, UNLOCK), (60, 2, UNLOCK)], label="unlock_middle_missing")
    p.lock(c, b, [(40, 2, X)], label="b_40_after_partial_unlock")
    p.lock(c, b, [(60, 2, X)], label="b_60_after_partial_unlock")


@case
def lock_flags(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(0, 1, 0)], label="flags_zero")
    p.lock(c, a, [(0, 1, SHARED | EXCLUSIVE)], label="flags_both")
    p.lock(c, a, [(0, 1, SHARED | EXCLUSIVE | FAIL_NOW)], label="flags_both_now")
    p.lock(c, a, [(0, 1, UNLOCK | FAIL_NOW)], label="flags_unlock_now")
    p.lock(c, a, [(0, 1, UNLOCK | SHARED)], label="flags_unlock_shared")
    p.lock(c, a, [(0, 1, 0x20)], label="flags_unknown")
    p.lock(c, a, [(0, 1, FAIL_NOW)], label="flags_fail_now_only")
    p.lock(c, a, [(0, 1, X), (5, 1, UNLOCK)], label="mixed_lock_unlock")
    p.lock(c, b, [(0, 1, X)], label="mixed_left_no_lock")
    p.lock(c, b, [(0, 1, UNLOCK)], label="b_release")
    p.lock(c, a, [(0, 1, UNLOCK), (0, 1, X)], label="mixed_unlock_lock")
    p.lock(c, a, [], label="no_elements", count=0)
    p.lock(c, a, [(0, 1, X)], label="count_more_than_sent", count=9)
    p.lock(c, a, [(0xFFFFFFFFFFFFFFFF, 2, X)], label="range_overflows")
    p.lock(c, a, [(0xFFFFFFFFFFFFFFFF, 1, X)], label="range_at_top")
    p.lock(c, b, [(0xFFFFFFFFFFFFFFFF, 1, X)], label="b_at_top")
    p.lock(c, a, [(0xFFFFFFFFFFFFFFFF, 0, X)], label="zero_at_top")
    p.lock(c, a, [(0xFFFFFFFFFFFFFF00, 0x100, X)], label="ends_exactly_past")
    p.lock(c, a, [(1000, 1, UNLOCK), (0xFFFFFFFFFFFFFFFF, 2, UNLOCK)], label="unlock_overflow")


@case
def lock_many_elements(p):
    """One request with more ranges than a client usually sends: whether all are taken."""
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    for count in (64, 65, 200):
        p.lock(c, a, [(i * 2, 1, X) for i in range(count)], label="take_%d" % count)
        for i in (0, 63, count - 1):
            p.lock(c, b, [(i * 2, 1, X)], label="probe_%d_at_%d" % (count, i))
        p.lock(c, a, [(i * 2, 1, UNLOCK) for i in range(count)], label="drop_%d" % count)
    # One that cannot be taken, past the 64th: none of the request is left.
    p.lock(c, b, [(140, 1, X)], label="b_holds_140")
    p.lock(c, a, [(i * 2, 1, X) for i in range(80)], label="take_80_blocked")
    p.lock(c, b, [(0, 1, X)], label="probe_after_blocked")
    p.lock(c, b, [(0, 1, UNLOCK)], label="b_drop_0")
    p.lock(c, b, [(140, 1, UNLOCK)], label="b_drop_140")


@case
def lock_zero_length(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(5, 0, X)], label="a_zero_at_5")
    p.lock(c, b, [(0, 10, X)], label="b_over_zero")
    p.lock(c, b, [(0, 10, UNLOCK)], label="b_u")
    p.lock(c, b, [(5, 0, X)], label="b_zero_same")
    p.lock(c, b, [(5, 1, X)], label="b_one_at_5")
    p.lock(c, b, [(5, 1, UNLOCK)], label="b_u1")
    p.lock(c, a, [(0, 10, X)], label="a_wide_over_zero")
    p.lock(c, b, [(3, 0, X)], label="b_zero_inside_a")
    p.lock(c, b, [(0, 0, X)], label="b_zero_at_start_of_a")
    p.lock(c, b, [(10, 0, X)], label="b_zero_at_end_of_a")
    p.lock(c, a, [(5, 0, UNLOCK)], label="a_unlock_zero")
    p.read(c, b, 5, 2, label="b_read")


@case
def lock_access(p):
    c = p.conn()
    p.fresh(c, "p_lock2.bin")
    a = p.create(c, "p_lock2.bin")
    p.write(c, a, 0, b"0123456789")
    r = p.create(c, "p_lock2.bin", access=READ_DATA | SYNCHRONIZE, label="read_only")
    w = p.create(c, "p_lock2.bin", access=WRITE_DATA | SYNCHRONIZE, label="write_only")
    m = p.create(c, "p_lock2.bin", access=READ_ATTR | SYNCHRONIZE, label="attr_only")
    X = EXCLUSIVE | FAIL_NOW
    S = SHARED | FAIL_NOW
    p.lock(c, r, [(0, 1, X)], label="read_only_x")
    p.lock(c, r, [(2, 1, S)], label="read_only_s")
    p.lock(c, w, [(4, 1, X)], label="write_only_x")
    p.lock(c, w, [(6, 1, S)], label="write_only_s")
    p.lock(c, m, [(8, 1, S)], label="attr_only_s")
    p.lock(c, m, [(9, 1, X)], label="attr_only_x")


@case
def lock_objects(p):
    c = p.conn()
    p.fresh(c, "p_lockdir/", "p_lock3.bin")
    d = p.create(c, "p_lockdir", options=DIR_FILE, access=RW, disp=OPEN_IF)
    p.lock(c, d, [(0, 1, EXCLUSIVE | FAIL_NOW)], label="directory")
    p.lock(c, d, [(0, 1, UNLOCK)], label="directory_unlock")
    p.lock(c, None, [(0, 1, EXCLUSIVE | FAIL_NOW)], label="bad_file_id")
    f = p.create(c, "p_lock3.bin")
    p.lock(c, f, [(1000, 1, EXCLUSIVE | FAIL_NOW)], label="beyond_eof")
    p.close(c, f)
    p.lock(c, f, [(0, 1, EXCLUSIVE | FAIL_NOW)], label="closed_handle")


@case
def lock_close_releases(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(0, 10, X)])
    p.lock(c, b, [(0, 10, X)], label="held")
    p.close(c, a)
    p.lock(c, b, [(0, 10, X)], label="after_close")


@case
def lock_blocking(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(0, 10, X)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="b_waits")
    p.final(t, wait=0.7, label="still_waiting")
    p.lock(c, a, [(0, 10, UNLOCK)], label="a_unlocks")
    p.final(t, wait=2.0, label="b_granted")
    p.lock(c, b, [(0, 10, UNLOCK)], label="b_unlocks")
    # Cancel.
    p.lock(c, a, [(0, 10, X)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="b_waits_2")
    p.cancel(t)
    # Release by closing the holder.
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, SHARED)]), label="b_waits_3")
    p.close(c, a, label="a_closes")
    p.final(t, wait=2.0, label="b_granted_by_close")
    p.lock(c, b, [(0, 10, UNLOCK)], label="b_u")


@case
def lock_blocking_waiter_closed(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="b_waits")
    p.close(c, b, label="b_closes")
    p.final(t, wait=2.0, label="b_outcome")


@case
def lock_blocking_multi(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    p.lock(c, b, [(20, 1, EXCLUSIVE), (0, 10, EXCLUSIVE)], label="blocking_two_conflict")
    p.lock(c, b, [(20, 1, EXCLUSIVE), (30, 1, EXCLUSIVE)], label="blocking_two_free")
    p.lock(c, b, [(40, 1, EXCLUSIVE | FAIL_NOW), (50, 1, EXCLUSIVE)], label="mixed_fail_now")
    p.lock(c, a, [(60, 1, EXCLUSIVE)], label="blocking_free")


@case
def lock_setinfo(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    p.set_info(c, b, 1, 20, struct.pack("<Q", 4), label="b_truncates_locked")
    p.set_info(c, b, 1, 20, struct.pack("<Q", 100), label="b_extends")
    p.set_info(c, b, 1, 19, struct.pack("<Q", 0), label="b_allocation_0")
    p.set_info(c, b, 1, 4, struct.pack("<QQQQII", 0, 0, 0, 0, 0x80, 0), label="b_basic")
    p.close(c, b, label="b_close")
    d = p.create(c, "p_lock.bin", access=RW, disp=OVERWRITE_IF, label="overwrite_locked")
    p.close(c, d)


@case
def lock_two_connections(p):
    c1 = p.conn()
    c2 = p.conn()
    p.fresh(c1, "p_lock4.bin")
    a = p.create(c1, "p_lock4.bin")
    p.write(c1, a, 0, b"0123456789")
    b = p.create(c2, "p_lock4.bin")
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c1, a, [(0, 5, X)], label="c1_x")
    p.lock(c2, b, [(0, 5, X)], label="c2_x")
    p.read(c2, b, 0, 2, label="c2_read")
    t = p.send_async(c2, LOCK, p.lock_body(b, [(0, 5, EXCLUSIVE)]), label="c2_waits")
    p.lock(c1, a, [(0, 5, UNLOCK)], label="c1_unlocks")
    p.final(t, wait=2.0, label="c2_granted")
    p.lock(c2, b, [(0, 5, UNLOCK)])


@case
def lock_same_open_reads(p):
    # Two locks of one handle, a second handle of the same session on the same connection.
    c, a, b = _two(p)
    p.lock(c, a, [(0, 4, EXCLUSIVE | FAIL_NOW)])
    p.lock(c, a, [(2, 4, EXCLUSIVE | FAIL_NOW)], label="a_overlaps_itself")
    p.lock(c, b, [(4, 1, SHARED | FAIL_NOW)], label="b_s_on_a_second")
    p.read(c, b, 0, 1, label="b_read_locked")
    p.lock(c, a, [(0, 4, UNLOCK)])
    p.read(c, b, 0, 1, label="b_read_after_unlock")


@case
def lock_blocking_close(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, SHARED)]), label="b_waits")
    p.close(c, a, label="a_closes")
    p.final(t, wait=8.0, label="b_after_close")
    p.lock(c, b, [(0, 10, UNLOCK)], label="b_u")


@case
def lock_blocking_close_other_connection(p):
    c1 = p.conn()
    c2 = p.conn()
    p.fresh(c1, "p_lock5.bin")
    a = p.create(c1, "p_lock5.bin")
    b = p.create(c2, "p_lock5.bin")
    p.lock(c1, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    t = p.send_async(c2, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="c2_waits")
    p.close(c1, a, label="c1_closes")
    p.final(t, wait=8.0, label="c2_after_close")


@case
def lock_blocking_waiter_closed2(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="b_waits")
    p.close(c, b, label="b_closes")
    p.final(t, wait=2.0, label="b_outcome")


@case
def lock_blocking_tree_gone(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="b_waits")
    p.op(c, TREE_DISCONNECT, struct.pack("<HH", 4, 0), label="tree_disconnect")
    p.final(t, wait=2.0, label="b_outcome")


@case
def lock_blocking_logoff(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="b_waits")
    p.op(c, LOGOFF, struct.pack("<HH", 4, 0), label="logoff")
    p.final(t, wait=2.0, label="b_outcome")


@case
def lock_mixed_order(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(0, 2, X)])
    p.lock(c, a, [(0, 2, UNLOCK), (10, 2, X)], label="unlock_held_then_lock")
    p.lock(c, b, [(0, 2, X)], label="was_it_unlocked")
    p.lock(c, b, [(10, 2, X)], label="was_it_locked")
    p.lock(c, a, [(20, 2, EXCLUSIVE), (30, 2, X)], label="blocking_first_then_now")
    p.lock(c, b, [(20, 2, X)], label="b_20_after")
    p.lock(c, b, [(30, 2, X)], label="b_30_after")
    p.lock(c, a, [(40, 2, EXCLUSIVE), (50, 2, UNLOCK)], label="blocking_then_unlock")
    p.lock(c, a, [(0xFFFFFFFFFFFFFFFF, 2, X), (60, 2, X)], label="overflow_first")
    p.lock(c, a, [(70, 2, X), (0xFFFFFFFFFFFFFFFF, 2, X)], label="overflow_second")
    p.lock(c, b, [(70, 2, X)], label="b_70_after_overflow")


@case
def lock_access_more(p):
    c = p.conn()
    p.fresh(c, "p_lock6.bin")
    a = p.create(c, "p_lock6.bin")
    p.write(c, a, 0, b"0123456789")
    X = EXCLUSIVE | FAIL_NOW
    S = SHARED | FAIL_NOW
    for i, (name, access) in enumerate([("exec", EXECUTE), ("append", APPEND),
                                        ("delete", DELETE), ("write_ea", WRITE_EA),
                                        ("read_ea", READ_EA)]):
        h = p.create(c, "p_lock6.bin", access=access | SYNCHRONIZE, label="open_" + name)
        p.lock(c, h, [(i * 4, 1, S)], label=name + "_s")
        p.lock(c, h, [(i * 4 + 1, 1, X)], label=name + "_x")
        p.lock(c, h, [(i * 4, 1, UNLOCK)], label=name + "_u")
    p.read(c, a, 0, 4, label="a_read_past_all")


@case
def lock_pipe(p):
    c = p.conn(share="IPC$")
    h = p.create(c, "srvsvc", access=RW, disp=OPEN, options=0, attrs=0, label="open_pipe")
    p.lock(c, h, [(0, 1, EXCLUSIVE | FAIL_NOW)], label="pipe_lock")


def _lease(key, state):
    ctx = key + struct.pack("<IIQ", state, 0, 0)
    return struct.pack("<IHHHHI4s4x", 0, 16, 4, 0, 24, len(ctx), b"RqLs") + ctx


@case
def lock_breaks_caching(p):
    c1 = p.conn()
    c2 = p.conn()
    p.fresh(c1, "p_lock7.bin")
    a = p.create(c1, "p_lock7.bin")
    p.write(c1, a, 0, b"0123456789")
    p.close(c1, a)
    # c1 holds a read lease; c2 opens without asking for one, then locks.
    h1 = p.create(c1, "p_lock7.bin", access=RO, oplock=0xFF, contexts=_lease(b"A" * 16, 1),
                  disp=OPEN, label="c1_read_lease")
    h2 = p.create(c2, "p_lock7.bin", access=RO, disp=OPEN, label="c2_open")
    p.notification(c1, wait=0.7, label="on_open")
    p.lock(c2, h2, [(0, 1, SHARED | FAIL_NOW)], label="c2_lock")
    p.notification(c1, wait=2.0, label="on_lock")
    p.close(c2, h2)
    p.close(c1, h1)
    # Level II oplock.
    h1 = p.create(c1, "p_lock7.bin", access=RO, oplock=0x01, disp=OPEN, label="c1_level2")
    h2 = p.create(c2, "p_lock7.bin", access=RO, disp=OPEN, label="c2_open2")
    p.notification(c1, wait=0.7, label="on_open2")
    p.lock(c2, h2, [(0, 1, SHARED | FAIL_NOW)], label="c2_lock2")
    p.notification(c1, wait=2.0, label="on_lock2")
    p.close(c2, h2)
    p.close(c1, h1)
    # The holder's own lock.
    h1 = p.create(c1, "p_lock7.bin", access=RO, oplock=0xFF, contexts=_lease(b"B" * 16, 1),
                  disp=OPEN, label="c1_read_lease3")
    p.lock(c1, h1, [(0, 1, SHARED | FAIL_NOW)], label="c1_own_lock")
    p.notification(c1, wait=1.0, label="on_own_lock")


@case
def lock_close_wake(p):
    c, a, b = _two(p)
    X = EXCLUSIVE | FAIL_NOW
    p.lock(c, a, [(0, 10, X)])
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, EXCLUSIVE)]), label="b_waits")
    p.close(c, a, label="a_closes")
    p.final(t, wait=25.0, label="b_after_25s")
    h = p.create(c, "p_lock.bin", label="open_third")
    p.lock(c, h, [(50, 1, X)], label="third_locks_elsewhere")
    p.final(t, wait=0.7, label="after_other_lock")
    p.lock(c, h, [(50, 1, UNLOCK)], label="third_unlocks_elsewhere")
    p.final(t, wait=0.7, label="after_other_unlock")
    p.lock(c, h, [(0, 1, X)], label="third_takes_range")
    p.cancel(t)


@case
def lock_own_writes(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 10, EXCLUSIVE | FAIL_NOW)])
    p.write(c, a, 0, b"yy", label="a_writes_own_x")
    p.read(c, a, 0, 2, label="a_reads_own_x")
    p.write(c, a, 8, b"yyyy", label="a_writes_across_own_x")
    t = p.send_async(c, LOCK, p.lock_body(b, [(0, 10, SHARED)]), label="b_waits")
    p.lock(c, a, [(0, 10, SHARED | FAIL_NOW)], label="a_adds_shared")
    p.final(t, wait=0.7, label="b_still")
    p.lock(c, a, [(0, 10, UNLOCK)], label="a_unlock_first")
    p.final(t, wait=2.0, label="b_after_first_unlock")
    p.write(c, a, 0, b"zz", label="a_writes_after_unlock")


@case
def lock_level2_own(p):
    c1 = p.conn()
    c2 = p.conn()
    p.fresh(c1, "p_lock8.bin")
    a = p.create(c1, "p_lock8.bin")
    p.write(c1, a, 0, b"0123456789")
    p.close(c1, a)
    h1 = p.create(c1, "p_lock8.bin", access=RO, oplock=0x01, disp=OPEN, label="c1_level2")
    p.lock(c1, h1, [(0, 1, SHARED | FAIL_NOW)], label="c1_own_lock")
    p.notification(c1, wait=1.0, label="on_own_lock")
    h2 = p.create(c2, "p_lock8.bin", access=RO, oplock=0x01, disp=OPEN, label="c2_level2")
    p.lock(c2, h2, [(1, 1, SHARED | FAIL_NOW)], label="c2_lock")
    p.notification(c1, wait=1.0, label="c1_on_lock")
    p.notification(c2, wait=1.0, label="c2_on_lock")


@case
def lock_caching_grants(p):
    c1 = p.conn()
    c2 = p.conn()
    p.fresh(c1, "p_lock9.bin")
    a = p.create(c1, "p_lock9.bin")
    p.write(c1, a, 0, b"0123456789")
    p.close(c1, a)
    # A lock is already held when a lease or an oplock is asked for.
    h1 = p.create(c1, "p_lock9.bin", access=RO, disp=OPEN, label="c1_open")
    p.lock(c1, h1, [(0, 1, SHARED | FAIL_NOW)], label="c1_lock")
    h2 = p.create(c2, "p_lock9.bin", access=RO, disp=OPEN, oplock=0xFF,
                  contexts=_lease(b"C" * 16, 3), label="c2_lease_rh_over_lock")
    p.notification(c2, wait=0.5, label="c2_note")
    p.close(c2, h2)
    h2 = p.create(c2, "p_lock9.bin", access=RO, disp=OPEN, oplock=0x01, label="c2_level2_over_lock")
    p.close(c2, h2)
    p.close(c1, h1)
    # An RH lease of another connection when a lock is taken.
    h1 = p.create(c1, "p_lock9.bin", access=RO, disp=OPEN, oplock=0xFF,
                  contexts=_lease(b"D" * 16, 3), label="c1_lease_rh")
    h2 = p.create(c2, "p_lock9.bin", access=RO, disp=OPEN, label="c2_open")
    p.lock(c2, h2, [(1, 1, SHARED | FAIL_NOW)], label="c2_lock")
    p.notification(c1, wait=1.5, label="c1_on_lock")
    p.lock(c2, h2, [(1, 1, UNLOCK)], label="c2_unlock")
    p.notification(c1, wait=0.5, label="c1_on_unlock")
    # A failed lock request breaks nothing.
    h3 = p.create(c1, "p_lock9.bin", access=RO, disp=OPEN, label="c1_open3")
    p.lock(c1, h3, [(5, 1, EXCLUSIVE | FAIL_NOW)], label="c1_x")
    p.notification(c1, wait=0.5, label="c1_after_own_x")


@case
def lock_own_upgrade(p):
    c, a, b = _two(p)
    p.lock(c, a, [(0, 4, SHARED | FAIL_NOW)])
    p.lock(c, a, [(0, 4, EXCLUSIVE | FAIL_NOW)], label="x_over_own_s")
    p.lock(c, a, [(10, 4, EXCLUSIVE | FAIL_NOW)])
    t = p.send_async(c, LOCK, p.lock_body(a, [(10, 4, EXCLUSIVE)]), label="waits_on_itself")
    p.cancel(t)


# ------------------------------------------------------------------------------------------------
# CREATE validation
# ------------------------------------------------------------------------------------------------


def _scratch(p):
    """A connection with a file `p_c.bin` and a directory `p_cdir` holding one file."""
    c = p.conn()
    p.fresh(c, "p_cdir/", "p_cdir\\inner.txt", "p_c.bin", "p_new.bin", "p_newdir/")
    f = p.create(c, "p_c.bin")
    p.write(c, f, 0, b"data")
    p.close(c, f)
    d = p.create(c, "p_cdir", options=DIR_FILE, disp=CREATE_NEW)
    p.close(c, d)
    f = p.create(c, "p_cdir\\inner.txt")
    p.close(c, f)
    return c


def _open(p, c, label, name="p_c.bin", **kw):
    kw.setdefault("disp", OPEN)
    kw.setdefault("options", 0)
    h = p.create(c, name, label=label, **kw)
    if h is not None:
        p.close(c, h)


@case
def create_impersonation(p):
    c = _scratch(p)
    for imp in (0, 1, 2, 3, 4, 5, 100, 0xFFFFFFFF):
        _open(p, c, "imp_%x" % imp, imp=imp)


@case
def create_options_bits(p):
    c = _scratch(p)
    for bit in range(32):
        opt = 1 << bit
        if opt == 0x1000:  # delete on close: separate
            continue
        _open(p, c, "opt_%08x" % opt, options=opt)
        _open(p, c, "dir_opt_%08x" % opt, name="p_cdir", options=opt)


@case
def create_option_combinations(p):
    c = _scratch(p)
    _open(p, c, "dir_and_nondir", options=DIR_FILE | NON_DIR_FILE)
    _open(p, c, "dir_and_nondir_on_dir", name="p_cdir", options=DIR_FILE | NON_DIR_FILE)
    _open(p, c, "dir_and_nondir_new", name="p_new.bin", options=DIR_FILE | NON_DIR_FILE,
          disp=CREATE_NEW)
    _open(p, c, "dir_on_file", options=DIR_FILE)
    _open(p, c, "nondir_on_dir", name="p_cdir", options=NON_DIR_FILE)
    for disp, name in [(SUPERSEDE, "supersede"), (OVERWRITE, "overwrite"),
                       (OVERWRITE_IF, "overwrite_if")]:
        _open(p, c, "dir_%s_dir" % name, name="p_cdir", options=DIR_FILE, disp=disp)
        _open(p, c, "dir_%s_file" % name, options=DIR_FILE, disp=disp)
        _open(p, c, "dir_%s_new" % name, name="p_newdir", options=DIR_FILE, disp=disp)
        _open(p, c, "any_%s_dir" % name, name="p_cdir", options=0, disp=disp)
        _open(p, c, "nondir_%s_dir" % name, name="p_cdir", options=NON_DIR_FILE, disp=disp)
    _open(p, c, "create_existing_dir", name="p_cdir", options=DIR_FILE, disp=CREATE_NEW)
    _open(p, c, "create_existing_file", disp=CREATE_NEW)
    _open(p, c, "create_dir_over_file", options=DIR_FILE, disp=CREATE_NEW)
    _open(p, c, "openif_dir_on_file", options=DIR_FILE, disp=OPEN_IF)
    _open(p, c, "openif_nondir_on_dir", name="p_cdir", options=NON_DIR_FILE, disp=OPEN_IF)
    _open(p, c, "open_missing_dir", name="p_nothing", options=DIR_FILE)
    _open(p, c, "overwrite_missing", name="p_nothing", disp=OVERWRITE)


@case
def create_disposition(p):
    c = _scratch(p)
    for d in (6, 7, 100, 0xFFFFFFFF):
        _open(p, c, "disp_%x" % d, disp=d)
        _open(p, c, "disp_%x_new" % d, name="p_new.bin", disp=d)


@case
def create_delete_on_close(p):
    c = _scratch(p)
    _open(p, c, "doc_without_delete", access=READ_DATA | SYNCHRONIZE,
          options=DELETE_ON_CLOSE)
    _open(p, c, "doc_read_only_access", access=GENERIC_READ, options=DELETE_ON_CLOSE)
    _open(p, c, "doc_new_without_delete", name="p_new.bin", disp=CREATE_NEW,
          access=READ_DATA, options=DELETE_ON_CLOSE)
    _open(p, c, "doc_nonempty_dir", name="p_cdir", options=DIR_FILE | DELETE_ON_CLOSE,
          access=DELETE)
    _open(p, c, "after", name="p_cdir\\inner.txt")
    h = p.create(c, "p_new.bin", disp=OPEN_IF, access=DELETE, options=DELETE_ON_CLOSE,
                 label="doc_new")
    p.close(c, h)
    _open(p, c, "doc_new_gone", name="p_new.bin")
    _open(p, c, "doc_root", name="", options=DIR_FILE | DELETE_ON_CLOSE, access=DELETE)


GENERIC_READ, GENERIC_WRITE, GENERIC_ALL = 0x80000000, 0x40000000, 0x10000000


@case
def create_access(p):
    c = _scratch(p)
    _open(p, c, "access_0", access=0)
    _open(p, c, "access_synchronize", access=SYNCHRONIZE)
    for bit in (0x200, 0x400, 0x800, 0x1000, 0x8000, 0x200000, 0x400000, 0x800000, 0x1000000,
                0x4000000, 0x8000000):
        _open(p, c, "access_%x" % bit, access=READ_ATTR | bit)
        _open(p, c, "access_only_%x" % bit, access=bit)
    _open(p, c, "generic_read", access=GENERIC_READ)
    _open(p, c, "maximum", access=MAXIMUM)


@case
def create_share_access(p):
    c = _scratch(p)
    for s in (8, 0xF, 0x10, 0x100, 0xFFFFFFFF):
        _open(p, c, "share_%x" % s, share=s)


@case
def create_attributes(p):
    c = _scratch(p)
    for a in (0, 0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000,
              0x2000, 0x4000, 0x8000, 0x10000, 0x40000, 0x7FB7, 0xFFFFFFFF):
        name = "p_new.bin"
        h = p.create(c, name, disp=CREATE_NEW, attrs=a, access=RW, label="attr_%x" % a)
        if h is not None:
            p.close(c, h, flags=1, label="close_%x" % a)
        p.remove(c, name)
    for a in (0x10, 0x40, 0xFFFFFFFF, 0x8000):
        _open(p, c, "existing_attr_%x" % a, attrs=a)
    d = p.create(c, "p_newdir", disp=CREATE_NEW, options=DIR_FILE, attrs=0x2, label="hidden_dir")
    p.close(c, d, flags=1, label="hidden_dir_close")
    # Overwrite takes the new attributes.
    h = p.create(c, "p_c.bin", disp=OVERWRITE_IF, attrs=0x2, label="overwrite_hidden")
    p.close(c, h, flags=1, label="overwrite_hidden_close")
    h = p.create(c, "p_c.bin", disp=OVERWRITE_IF, attrs=0x80, label="overwrite_hidden_without")
    p.close(c, h, flags=1, label="overwrite_hidden_without_close")


@case
def create_readonly(p):
    c = _scratch(p)
    f = p.create(c, "p_new.bin", disp=CREATE_NEW, attrs=0x1, access=RW, label="make_ro")
    p.write(c, f, 0, b"data", label="write_on_creator")
    p.close(c, f, flags=1, label="make_ro_close")
    for label, acc in [("ro_rw", RW), ("ro_write_data", WRITE_DATA), ("ro_append", APPEND),
                       ("ro_write_attr", WRITE_ATTR), ("ro_write_ea", WRITE_EA),
                       ("ro_delete", DELETE), ("ro_write_dac", WRITE_DAC), ("ro_read", RO),
                       ("ro_generic_write", 0x40000000), ("ro_generic_all", 0x10000000),
                       ("ro_maximum", MAXIMUM)]:
        h = p.create(c, "p_new.bin", disp=OPEN, access=acc, label=label)
        if h is not None:
            p.query_info(c, h, 1, 8, 4, label=label + "_access")
            p.close(c, h)
    _open(p, c, "ro_delete_on_close", "p_new.bin", access=DELETE, options=DELETE_ON_CLOSE)
    h = p.create(c, "p_new.bin", access=DELETE, disp=OPEN, label="ro_open_delete")
    if h is not None:
        p.set_info(c, h, 1, 13, b"\x01", label="ro_set_disposition")
        p.close(c, h)
    h = p.create(c, "p_new.bin", access=DELETE, disp=OPEN, label="ro_open_rename")
    if h is not None:
        n = u16("p_new.bin")
        p.set_info(c, h, 1, 10, struct.pack("<B7xQI", 0, 0, len(n)) + n, label="ro_rename_self")
        p.close(c, h)
    for label, disp in [("ro_overwrite", OVERWRITE_IF), ("ro_supersede", SUPERSEDE),
                        ("ro_overwrite_rw", OVERWRITE_IF)]:
        p.remove(c, "p_new.bin")
        f = p.create(c, "p_new.bin", disp=CREATE_NEW, attrs=0x1, access=RW)
        p.close(c, f)
        h = p.create(c, "p_new.bin", disp=disp, access=RW if label == "ro_overwrite_rw" else RO,
                     attrs=0x80, label=label)
        if h is not None:
            p.close(c, h, flags=1, label=label + "_close")
    d = p.create(c, "p_newdir", disp=CREATE_NEW, options=DIR_FILE, attrs=0x1, label="ro_dir")
    p.close(c, d, flags=1, label="ro_dir_close")
    h = p.create(c, "p_newdir\\in.txt", label="ro_dir_child")
    if h is not None:
        p.close(c, h)
        p.remove(c, "p_newdir\\in.txt")
    _open(p, c, "ro_dir_delete", "p_newdir", access=DELETE, options=DIR_FILE | DELETE_ON_CLOSE)


@case
def create_hidden_system(p):
    c = _scratch(p)
    for have in (0x2, 0x4, 0x6):
        for want in (0x0, 0x2, 0x4, 0x6, 0x20, 0x80):
            f = p.create(c, "p_new.bin", disp=CREATE_NEW, attrs=have, label="have_%x_%x" % (have, want))
            p.close(c, f)
            h = p.create(c, "p_new.bin", disp=OVERWRITE_IF, attrs=want, label="over_%x_%x" % (have, want))
            if h is not None:
                p.close(c, h, flags=1, label="over_close_%x_%x" % (have, want))
            p.remove(c, "p_new.bin")
    for a in (0x1, 0x20, 0x80, 0x4):
        d = p.create(c, "p_newdir", disp=CREATE_NEW, options=DIR_FILE, attrs=a, label="dir_%x" % a)
        p.close(c, d, flags=1, label="dir_close_%x" % a)
        p.remove(c, "p_newdir", directory=True)


@case
def create_oplock_level(p):
    c = _scratch(p)
    for level in (2, 3, 0x10, 0xFE):
        _open(p, c, "oplock_%x" % level, oplock=level)


def _ctx(name, data, nxt=0, name_off=16, data_off=None, data_len=None):
    do = 16 + len(name) + 4 if data_off is None else data_off
    pad = (-(len(name))) % 8
    body = name + b"\0" * pad + data
    return struct.pack("<IHHHHI", nxt, name_off, len(name), 0, do,
                       len(data) if data_len is None else data_len) + body


@case
def create_contexts(p):
    c = _scratch(p)
    good_lease = _ctx(b"RqLs", b"K" * 16 + struct.pack("<IIQ", 1, 0, 0), data_off=24)
    _open(p, c, "lease_ok", oplock=0xFF, contexts=good_lease)
    for label, data in [("lease_len_0", b""), ("lease_len_8", b"K" * 8),
                        ("lease_len_31", b"K" * 31), ("lease_len_33", b"K" * 33),
                        ("lease_len_52", b"K" * 16 + struct.pack("<II", 1, 0) + b"\0" * 28)]:
        _open(p, c, label, oplock=0xFF, contexts=_ctx(b"RqLs", data, data_off=24))
        _open(p, c, label + "_noplock", oplock=0, contexts=_ctx(b"RqLs", data, data_off=24))
    _open(p, c, "unknown_context", contexts=_ctx(b"zzzz", b"abcd", data_off=24))
    _open(p, c, "durable_bad", oplock=9, contexts=_ctx(b"DHnQ", b"abcd", data_off=24))
    _open(p, c, "alloc_bad", contexts=_ctx(b"AlSi", b"abcd", data_off=24))
    _open(p, c, "alloc_ok", contexts=_ctx(b"AlSi", struct.pack("<Q", 4096), data_off=24))
    _open(p, c, "next_past_end", contexts=_ctx(b"zzzz", b"abcd", nxt=4096, data_off=24))
    _open(p, c, "next_unaligned", contexts=_ctx(b"zzzz", b"abcd", nxt=12, data_off=24))
    _open(p, c, "name_off_bad", contexts=_ctx(b"zzzz", b"abcd", name_off=200, data_off=24))
    _open(p, c, "data_past_end", contexts=_ctx(b"zzzz", b"abcd", data_off=24, data_len=400))
    _open(p, c, "short_context", contexts=b"\0" * 8)
    _open(p, c, "name_len_3", contexts=_ctx(b"abc", b"abcd", data_off=24))
    _open(p, c, "name_len_0", contexts=_ctx(b"", b"abcd", data_off=16))


@case
def create_names(p):
    c = _scratch(p)
    names = [
        "", "\\", "\\p_c.bin", "\\\\p_c.bin", "p_c.bin\\", "p_cdir\\", "p_cdir\\\\inner.txt",
        "p_cdir\\\\", ".", "..", "p_cdir\\.", "p_cdir\\..", ".\\p_c.bin", "..\\p_c.bin",
        "p_cdir\\..\\p_c.bin", "p_cdir\\.\\inner.txt", "\\.", "\\..", "p_c.bin\\x",
        "p_missing\\x", "p_c.bin\\x\\y", "a<b", "a>b", 'a"b', "a|b", "a*b", "a?b", "a/b",
        "p_cdir/inner.txt", "a\x01b", "a\x1fb", "a:", "p_c.bin:", "p_c.bin:s", "p_c.bin:s:$DATA",
        "p_c.bin::$DATA", "p_c.bin::$FOO", "p_c.bin:s:$FOO", "p_c.bin:a:b:c", ":s",
        "p_cdir:s", "p_cdir::$DATA", "p_cdir::$INDEX_ALLOCATION", "p_c.bin::$INDEX_ALLOCATION",
        "p_c.bin ", "p_c.bin.", "p_c.bin...", "p_cdir.\\inner.txt", "a" * 255, "a" * 256,
        "a" * 1000, "NUL", "CON", "p_c.bin\u00e9", "\ud800", "a\x00b",
    ]
    for n in names:
        h = p.create(c, n, disp=OPEN, options=0, label=repr(n)[:40], access=READ_ATTR)
        if h is not None:
            p.close(c, h)
    for n in ["p_cdir\\x*", "p_cdir\\x?", 'p_cdir\\x"', "p_cdir\\x<", "p_cdir\\x>", "p_new:s",
              "p_cdir\\x|"]:
        h = p.create(c, n, disp=CREATE_NEW, options=0, label="new " + repr(n)[:40], access=RW)
        if h is not None:
            p.close(c, h)
            p.remove(c, n)
    # Odd name length and name offset.
    _open(p, c, "odd_name_length", raw_name=b"p\0_\0c")
    _open(p, c, "name_offset_zero", name_offset=0)
    _open(p, c, "name_offset_past", name_offset=4000)


@case
def path_limits(p):
    """Where a long name stops. Names are measured in bytes of UTF-8, not in characters: the
    levels below are 72 characters and 216 bytes each."""
    c = _scratch(p)
    part = "\u6f22" * 72
    levels = []
    for k in range(1, 22):
        path = "\\".join([part] * k)
        h = p.create(c, path, disp=CREATE_NEW, options=DIR_FILE, label="level %d" % k)
        if h is None:
            break
        p.close(c, h)
        levels.append(path)
        p.cleanup.append((c, path + "/"))
    # A parent of 4095 bytes takes a name; one of 4096 does not. 18 levels are 3905 bytes.
    for n in (189, 190):
        if len(levels) < 18:
            break
        path = levels[17] + "\\" + "g" * n
        size = len(path.encode())
        h = p.create(c, path, disp=CREATE_NEW, options=DIR_FILE, label="dir of %d" % size)
        if h is None:
            continue
        p.close(c, h)
        p.cleanup.append((c, path + "/"))
        for leaf in ("x", "f" * 255):
            label = "%d in dir of %d" % (len(leaf), size)
            f = p.create(c, path + "\\" + leaf, disp=CREATE_NEW, label=label)
            if f is not None:
                p.close(c, f)
                p.remove(c, path + "\\" + leaf)
    # A new directory has less room than a file: smbd makes it under a longer, temporary name
    # first, whose length varies with the process.
    h = p.create(c, "h" * 255, disp=CREATE_NEW, options=DIR_FILE, label="directory name 255")
    if h is not None:
        p.close(c, h)
        p.remove(c, "h" * 255, True)
    f = p.create(c, "p_new.bin", access=DELETE | READ_ATTR, disp=CREATE_NEW)
    for label, target in (("256 bytes", "r" * 256), ("128 x e9", "\u00e9" * 128),
                          ("under a long parent", (levels or ["p_missing"])[-1] + "\\m")):
        p.set_info(c, f, 1, 10, _rename(target), label="rename to " + label)
    p.close(c, f)
    p.remove(c, "p_new.bin")
    for n, ch in ((127, "\u00e9"), (128, "\u00e9"), (85, "\u6f22"), (86, "\u6f22")):
        label = "%d x %04x" % (n, ord(ch))
        h = p.create(c, ch * n, disp=CREATE_NEW, label=label)
        if h is not None:
            p.close(c, h)
            p.remove(c, ch * n)
    long = "\\".join(["\u6f22" * 85] * 20)
    _open(p, c, "long missing", name="p_missing\\" + long)
    _open(p, c, "long missing leaf", name=long)


def _named(p):
    """A connection with a file whose name is not an 8.3 name, a short one and a directory."""
    c = _scratch(p)
    p.fresh(c, "Quarterly report 2026.xlsx", "q.txt")
    for n in ("Quarterly report 2026.xlsx", "q.txt"):
        f = p.create(c, n)
        p.write(c, f, 0, b"0123456789")
        p.close(c, f)
    return c


@case
def query_file_classes(p):
    c = _named(p)
    f = p.create(c, "Quarterly report 2026.xlsx", label="open_file")
    d = p.create(c, "p_cdir", options=DIR_FILE, disp=OPEN, label="open_dir")
    for klass in list(range(0, 82)) + [100, 255]:
        p.query_info(c, f, 1, klass, 4096, label="file_%d" % klass)
        p.query_info(c, d, 1, klass, 4096, label="dir_%d" % klass)


@case
def query_file_names(p):
    c = _named(p)
    for n in ("Quarterly report 2026.xlsx", "q.txt", "p_cdir\\inner.txt", "p_cdir", ""):
        h = p.create(c, n, disp=OPEN, options=0, label="open " + n)
        for klass in (9, 18, 21, 48):
            p.query_info(c, h, 1, klass, 4096, label="%d %s" % (klass, n))
        p.close(c, h)


@case
def query_file_lengths(p):
    c = _named(p)
    f = p.create(c, "Quarterly report 2026.xlsx", label="open_file")
    for klass in (4, 5, 6, 7, 8, 9, 14, 15, 16, 17, 18, 21, 22, 28, 34, 35, 48):
        for n in (0, 1, 3, 4, 7, 8, 15, 16, 23, 24, 31, 32, 39, 40, 55, 56, 99, 100, 104):
            p.query_info(c, f, 1, klass, n, label="len_%d_%d" % (klass, n))


@case
def query_file_access(p):
    c = _named(p)
    for label, acc in [("sync", SYNCHRONIZE), ("wdata", WRITE_DATA), ("rattr", READ_ATTR),
                       ("rea", READ_EA), ("rctl", READ_CONTROL), ("delete", DELETE)]:
        h = p.create(c, "q.txt", disp=OPEN, access=acc, label="open_" + label)
        for klass in (4, 5, 6, 7, 8, 14, 15, 16, 17, 18, 21, 22, 28, 34, 35):
            p.query_info(c, h, 1, klass, 4096, label="%s_%d" % (label, klass))
        for klass in (1, 3, 5, 7):
            p.query_info(c, h, 2, klass, 4096, label="%s_fs_%d" % (label, klass))
        p.query_info(c, h, 3, 0, 4096, addl=4, label=label + "_sd")
        p.close(c, h)


@case
def query_fs_classes(p):
    c = _named(p)
    f = p.create(c, "q.txt", disp=OPEN, label="open_file")
    d = p.create(c, "", options=DIR_FILE, disp=OPEN, access=RO, label="open_root")
    for klass in list(range(0, 16)) + [100, 255]:
        p.query_info(c, f, 2, klass, 4096, label="fs_%d" % klass)
        p.query_info(c, d, 2, klass, 4096, label="fsroot_%d" % klass)
    for klass in (1, 2, 3, 4, 5, 6, 7, 8, 11):
        for n in (0, 4, 8, 11, 12, 15, 16, 19, 20, 23, 24, 27, 28, 31, 32, 47, 48, 63, 64):
            p.query_info(c, f, 2, klass, n, label="fslen_%d_%d" % (klass, n))


@case
def query_other(p):
    c = _named(p)
    f = p.create(c, "q.txt", disp=OPEN, label="open_file")
    for t in (0, 4, 5, 0xFF):
        for klass in (0, 1, 4):
            p.query_info(c, f, t, klass, 4096, label="type_%d_%d" % (t, klass))
    for addl in (0, 1, 2, 4, 7, 8, 0x10, 0x20, 0x80000004):
        p.query_info(c, f, 3, 0, 4096, addl=addl, label="sd_%x" % addl)
    for n in (0, 1, 8):
        p.query_info(c, f, 3, 0, n, addl=4, label="sd_len_%d" % n)
    p.query_dir(c, f, "*", label="qdir_on_file")


@case
def query_volumes(p):
    for share in ("public", "finance", "jsmith", "print$"):
        c = p.conn(share)
        d = p.create(c, "", options=DIR_FILE, disp=OPEN, access=RO, label="open " + share)
        for klass in (1, 2, 3, 4, 5, 7, 8, 11):
            p.query_info(c, d, 2, klass, 4096, label="%d %s" % (klass, share))


# Names whose 8.3 form `FileAlternateNameInformation` gives.
SHORT_NAMES = (
    "opening-hours.txt", "brochures", "catalogue-2026.txt", "2026", "revenue.csv",
    "Budget 2026.xlsx", "lower.txt", "MixedCase.Txt", "abcdefghi.txt", "a.txtx", "a.b.c.txt",
    ".hidden", "x y.txt", "noext", "ab+cd.txt", "dir.name.longer", "UPPER.TXT", "ab~1.txt", "a.t",
    "12345678.123", "123456789", "Zeta.tar.gz", "e.x_y", "Long Directory", ".abc", "x.TxT",
    "\u00e9t\u00e9.txt", "stra\u00dfe.txt", "a b", "\u00e9.t", "ab.c d", "A.B", "~.~", "-$.txt",
    "abcdefgh.ijk", "abcdefgh", "verylongname.tx", "a" * 66 + ".txt",
)


@case
def query_short_names(p):
    c = p.conn()
    for i, name in enumerate(SHORT_NAMES):
        full = "p_short\\" + name
        if i == 0:
            p.fresh(c, "p_short/")
            d = p.create(c, "p_short", options=DIR_FILE, disp=OPEN_IF)
            p.close(c, d)
        p.fresh(c, full)
        h = p.create(c, full, label="create " + name)
        if h is not None:
            p.query_info(c, h, 1, 21, 4096, label="21 " + name)
            p.close(c, h)


@case
def query_security(p):
    """The descriptors of the root and of a new file of each share."""
    for share in ("finance", "public", "jsmith", "print$"):
        c = p.conn(share)
        d = p.create(c, "", options=DIR_FILE, disp=OPEN, access=RO, label="open root " + share)
        p.query_info(c, d, 3, 0, 4096, addl=7, label="sd root " + share)
    c = p.conn()
    p.fresh(c, "p_sd.txt", "p_sddir/")
    f = p.create(c, "p_sd.txt", label="create file")
    p.query_info(c, f, 3, 0, 4096, addl=7, label="sd file finance")
    d = p.create(c, "p_sddir", options=DIR_FILE, disp=CREATE_NEW, label="create dir")
    p.query_info(c, d, 3, 0, 4096, addl=7, label="sd dir finance")
    c = p.conn("public")
    for name, options in (("opening-hours.txt", 0), ("brochures", DIR_FILE),
                          ("brochures\\catalogue-2026.txt", 0)):
        h = p.create(c, name, options=options, disp=OPEN, access=RO, label="open " + name)
        p.query_info(c, h, 3, 0, 4096, addl=7, label="sd " + name)


# CHANGE_NOTIFY. A watcher connection and an actor connection; `p_nt` is the watched directory.
def _nt(p):
    c = p.conn()
    a = p.conn()
    p.fresh(a, "p_nt_out.txt", "p_nt/", "p_nt\\f.txt", "p_nt\\g.txt", "p_nt\\new.txt", "p_nt\\d/", "p_nt\\d\\i.txt",
            "p_nt\\d2/", "p_nt\\sub/", "p_nt\\sub\\i.txt", "p_nt\\sub\\x.txt", "p_nt\\sub\\y/",
            "p_nt\\sub\\x.txt/", "p_nt_x/", "p_nt_moved/", "p_nt_moved\\i.txt")
    for d in ("p_nt", "p_nt\\sub", "p_nt_x"):
        h = p.create(a, d, options=DIR_FILE, disp=OPEN_IF)
        p.close(a, h)
    for f in ("p_nt\\f.txt", "p_nt\\sub\\i.txt"):
        h = p.create(a, f)
        p.write(a, h, 0, b"data")
        p.close(a, h)
    return c, a


def _watched(p, c, label=None, name="p_nt", access=RO):
    return p.create(c, name, options=DIR_FILE, disp=OPEN, access=access, label=label)


def _watch(p, c, d, filt=0xFFF, flags=0, out_len=65536, label=None):
    return p.send_async(c, CHANGE_NOTIFY, p.notify_body(d, filt, flags, out_len), label=label)


def _basic(attrs=0, write_time=0):
    return struct.pack("<QQQQII", 0, 0, write_time, 0, attrs, 0)


def _rename(name, replace=0):
    n = u16(name)
    return struct.pack("<B7xQI", replace, 0, len(n)) + n


def _op(p, a, what):
    """One change below `p_nt`, made by the actor."""
    def opened(name, **kw):
        kw.setdefault("disp", OPEN)
        kw.setdefault("options", 0)
        return p.create(a, name, **kw)

    if what == "create":
        p.close(a, opened("p_nt\\new.txt", disp=CREATE_NEW))
    elif what == "mkdir":
        p.close(a, opened("p_nt\\d", disp=CREATE_NEW, options=DIR_FILE))
    elif what == "write":
        h = opened("p_nt\\f.txt")
        p.write(a, h, 0, b"more data")
        p.close(a, h)
    elif what == "overwrite":
        p.close(a, opened("p_nt\\f.txt", disp=OVERWRITE_IF))
    elif what == "truncate":
        h = opened("p_nt\\f.txt")
        p.set_info(a, h, 1, 20, struct.pack("<Q", 2))
        p.close(a, h)
    elif what == "attributes":
        h = opened("p_nt\\f.txt")
        p.set_info(a, h, 1, 4, _basic(attrs=0x2))
        p.close(a, h)
    elif what == "times":
        h = opened("p_nt\\f.txt")
        p.set_info(a, h, 1, 4, _basic(write_time=132000000000000000))
        p.close(a, h)
    elif what == "rename":
        h = opened("p_nt\\f.txt")
        p.set_info(a, h, 1, 10, _rename("p_nt\\g.txt"))
        p.close(a, h)
    elif what == "move_out":
        h = opened("p_nt\\f.txt")
        p.set_info(a, h, 1, 10, _rename("p_nt_out.txt"))
        p.close(a, h)
    elif what == "move_down":
        h = opened("p_nt\\f.txt")
        p.set_info(a, h, 1, 10, _rename("p_nt\\sub\\x.txt"))
        p.close(a, h)
    elif what == "delete":
        h = opened("p_nt\\f.txt", access=DELETE)
        p.set_info(a, h, 1, 13, b"\x01")
        p.close(a, h)
    elif what == "rmdir":
        h = opened("p_nt\\sub\\i.txt", access=DELETE, options=DELETE_ON_CLOSE)
        p.close(a, h)
        h = opened("p_nt\\sub", access=DELETE, options=DIR_FILE | DELETE_ON_CLOSE)
        p.close(a, h)
    elif what == "below":
        h = opened("p_nt\\sub\\i.txt")
        p.write(a, h, 0, b"more data")
        p.close(a, h)
    elif what == "rename_dir":
        h = opened("p_nt\\sub", options=DIR_FILE, access=DELETE)
        p.set_info(a, h, 1, 10, _rename("p_nt\\d"))
        p.close(a, h)
    elif what == "dir_move_out":
        h = opened("p_nt\\sub", options=DIR_FILE, access=DELETE)
        p.set_info(a, h, 1, 10, _rename("p_nt_moved"))
        p.close(a, h)
    elif what == "dir_move_in":
        h = opened("p_nt_x", options=DIR_FILE, access=DELETE)
        p.set_info(a, h, 1, 10, _rename("p_nt\\d"))
        p.close(a, h)
    elif what == "dir_attributes":
        h = opened("p_nt\\sub", options=DIR_FILE)
        p.set_info(a, h, 1, 4, _basic(attrs=0x12))
        p.close(a, h)
    elif what == "open_only":
        h = opened("p_nt\\f.txt")
        p.read(a, h, 0, 4)
        p.close(a, h)


OPS = ("create", "mkdir", "write", "overwrite", "truncate", "attributes", "times", "rename",
       "move_out", "move_down", "delete", "rmdir", "below", "open_only", "rename_dir",
       "dir_attributes", "dir_move_out", "dir_move_in")


def _bits(p, what, tree):
    """Which filter bit alone reports what: one handle for each, asked until it has no more."""
    c, a = _nt(p)
    watches = []
    for bit in range(12):
        d = _watched(p, c)
        watches.append((bit, d, _watch(p, c, d, 1 << bit, tree, label="%s bit %d" % (what, bit))))
    _op(p, a, what)
    time.sleep(0.7)
    for bit, d, t in watches:
        r = p.cancel(t)
        n = 0
        while isinstance(r, dict) and r["status"] == 0 and n < 4:
            n += 1
            t = _watch(p, c, d, 1 << bit, tree, label="%s bit %d #%d" % (what, bit, n))
            r = p.cancel(t) if t["pending"] else t["answer"]
        p.close(c, d)


def _records(p, what, tree):
    """Everything one watch with every bit is told."""
    c, a = _nt(p)
    d = _watched(p, c)
    t = _watch(p, c, d, 0xFFF, tree, label=what)
    _op(p, a, what)
    time.sleep(0.7)
    p.cancel(t)
    # What is still queued answers the next request at once.
    t = _watch(p, c, d, 0xFFF, tree, label=what + " again")
    if t["pending"]:
        p.cancel(t)
    p.close(c, d)


def _each(fn):
    for what in OPS:
        def one(p, what=what):
            fn(p, what, 1)
        one.__name__ = "notify%s_%s" % (fn.__name__, what)
        case(one)


_each(_bits)
_each(_records)
for _what in ("create", "below", "move_down"):
    def _flat(p, what=_what):
        _records(p, what, 0)
    _flat.__name__ = "notify_flat_%s" % _what
    case(_flat)


@case
def notify_buffer(p):
    c, a = _nt(p)
    for label, out_len in (("zero", 0), ("small", 16), ("exact", 26), ("short", 25)):
        d = _watched(p, c, label="open " + label)
        t = _watch(p, c, d, 0x1, 0, out_len, label=label)
        h = p.create(a, "p_nt\\new.txt", disp=CREATE_NEW)
        p.close(a, h)
        time.sleep(0.5)
        p.final(t, label=label + " final")
        h = p.create(a, "p_nt\\new.txt", access=DELETE, disp=OPEN, options=DELETE_ON_CLOSE)
        p.close(a, h)
        time.sleep(0.5)
        t = _watch(p, c, d, 0x1, 0, 65536, label=label + " next")
        if t["pending"]:
            p.cancel(t)
        p.close(c, d)


@case
def notify_queue(p):
    """Changes between two requests."""
    c, a = _nt(p)
    d = _watched(p, c, label="open")
    t = _watch(p, c, d, 0x1, label="first")
    p.cancel(t)
    for i in range(3):
        h = p.create(a, "p_nt\\new.txt", disp=CREATE_NEW)
        p.close(a, h)
        h = p.create(a, "p_nt\\new.txt", access=DELETE, disp=OPEN, options=DELETE_ON_CLOSE)
        p.close(a, h)
    time.sleep(0.7)
    t = _watch(p, c, d, 0x1, label="queued")
    # The filter of the first request stays.
    t = _watch(p, c, d, 0x8, label="other_filter")
    h = p.create(a, "p_nt\\new.txt", disp=CREATE_NEW)
    p.close(a, h)
    time.sleep(0.7)
    p.final(t, label="other_filter final")
    t = _watch(p, c, d, 0x1, label="two_a")
    u = _watch(p, c, d, 0x1, label="two_b")
    p.remove(a, "p_nt\\new.txt")
    time.sleep(0.7)
    p.final(t, label="two_a final")
    p.final(u, label="two_b final", wait=1.0)
    p.cancel(u)


@case
def notify_errors(p):
    c, a = _nt(p)
    f = p.create(c, "p_nt\\f.txt", disp=OPEN, label="open_file")
    _watch(p, c, f, label="on_file")
    d = _watched(p, c, label="open_attr_only", access=READ_ATTR)
    t = _watch(p, c, d, label="no_list_access")
    if t["pending"]:
        p.cancel(t)
    for label, filt, flags, out_len in (("filter_zero", 0, 0, 4096), ("filter_high", 0xFFFFF000, 0, 4096),
                                        ("flags_2", 0xFFF, 2, 4096),
                                        ("out_max", 0xFFF, 0, 0x800000),
                                        ("out_over", 0xFFF, 0, 0x800001),
                                        ("out_huge", 0xFFF, 0, 0xFFFFFFFF)):
        d = _watched(p, c, label="open " + label)
        t = _watch(p, c, d, filt, flags, out_len, label=label)
        if t["pending"]:
            p.cancel(t)
        p.close(c, d)
    _watch(p, c, None, label="bad_id")


@case
def notify_end(p):
    c, a = _nt(p)
    d = _watched(p, c)
    t = _watch(p, c, d, label="close")
    p.close(c, d, label="close_pending")
    p.final(t, label="close final")
    d = _watched(p, c, name="p_nt\\sub", access=RO)
    t = _watch(p, c, d, label="deleted")
    _op(p, a, "rmdir")
    time.sleep(0.7)
    p.final(t, label="deleted final")
    p.close(c, d)
    d = _watched(p, c)
    t = _watch(p, c, d, label="cancel")
    p.cancel(t)
    t = _watch(p, c, d, label="tree")
    p.op(c, TREE_DISCONNECT, struct.pack("<HH", 4, 0), label="tree_disconnect")
    p.final(t, label="tree final")
    e = p.conn()
    d = _watched(p, e)
    t = _watch(p, e, d, label="logoff")
    p.op(e, LOGOFF, struct.pack("<HH", 4, 0), label="logoff_request")
    p.final(t, label="logoff final")


def _below(p, what):
    """A change in `sub`, seen by a watch of the tree."""
    c, a = _nt(p)
    d = _watched(p, c)
    t = _watch(p, c, d, 0xFFF, 1, label=what)
    if what == "create":
        h = p.create(a, "p_nt\\sub\\x.txt", disp=CREATE_NEW)
        p.close(a, h)
    elif what == "mkdir":
        h = p.create(a, "p_nt\\sub\\y", disp=CREATE_NEW, options=DIR_FILE)
        p.close(a, h)
    elif what == "rmdir":
        h = p.create(a, "p_nt\\sub\\y", disp=CREATE_NEW, options=DIR_FILE)
        p.close(a, h)
        time.sleep(0.5)
        p.cancel(t)
        h = p.create(a, "p_nt\\sub\\y", access=DELETE, disp=OPEN, options=DIR_FILE | DELETE_ON_CLOSE)
        p.close(a, h)
        time.sleep(0.5)
        t = _watch(p, c, d, 0xFFF, 1, label=what + " removal")
    elif what in ("overwrite", "attributes", "delete", "rename", "truncate", "times", "write"):
        h = p.create(a, "p_nt\\sub\\i.txt", options=0,
                     disp=OVERWRITE_IF if what == "overwrite" else OPEN)
        if what == "truncate":
            p.set_info(a, h, 1, 20, struct.pack("<Q", 2))
        elif what == "times":
            p.set_info(a, h, 1, 4, _basic(write_time=132000000000000000))
        elif what == "write":
            p.write(a, h, 0, b"more data")
        elif what == "attributes":
            p.set_info(a, h, 1, 4, _basic(attrs=0x2))
        elif what == "delete":
            p.set_info(a, h, 1, 13, b"\x01")
        elif what == "rename":
            p.set_info(a, h, 1, 10, _rename("p_nt\\sub\\x.txt"))
        p.close(a, h)
    time.sleep(0.7)
    p.cancel(t)
    t = _watch(p, c, d, 0xFFF, 1, label=what + " again")
    if t["pending"]:
        p.cancel(t)


for _what in ("create", "mkdir", "overwrite", "attributes", "delete", "rename", "truncate", "times",
              "write", "rmdir"):
    def _sub(p, what=_what):
        _below(p, what)
    _sub.__name__ = "notify_below_%s" % _what
    case(_sub)


@case
def notify_gone(p):
    """The watched directory itself is deleted."""
    c, a = _nt(p)
    h = p.create(a, "p_nt\\d", disp=CREATE_NEW, options=DIR_FILE)
    p.close(a, h)
    d = _watched(p, c, name="p_nt\\d")
    t = _watch(p, c, d, label="gone")
    h = p.create(a, "p_nt\\d", access=DELETE, disp=OPEN, options=DIR_FILE | DELETE_ON_CLOSE)
    p.close(a, h)
    time.sleep(0.7)
    p.final(t, label="gone final")
    p.cancel(t)
    _watch(p, c, d, label="after_delete")
    # The watcher marks its own directory for deletion.
    h = p.create(a, "p_nt\\d2", disp=CREATE_NEW, options=DIR_FILE)
    p.close(a, h)
    d = _watched(p, c, name="p_nt\\d2", access=RO | DELETE)
    t = _watch(p, c, d, label="own")
    p.set_info(c, d, 1, 13, b"\x01", label="own_disposition")
    time.sleep(0.5)
    p.final(t, label="own final")
    p.cancel(t)


def _drain(p, c, d, label):
    time.sleep(0.7)
    t = _watch(p, c, d, 0xFFF, 0, label=label)
    if t["pending"]:
        p.cancel(t)


@case
def notify_write_steps(p):
    """When each record of a write comes: at the write or at the close."""
    c, a = _nt(p)
    d = _watched(p, c)
    _drain(p, c, d, "start")
    h = p.create(a, "p_nt\\f.txt", disp=OPEN, options=0)
    _drain(p, c, d, "opened")
    p.write(a, h, 0, b"one")
    _drain(p, c, d, "write_1")
    p.write(a, h, 0, b"two")
    p.write(a, h, 3, b"three")
    _drain(p, c, d, "write_2_3")
    p.write(a, h, 0, b"")
    _drain(p, c, d, "write_empty")
    p.close(a, h)
    _drain(p, c, d, "closed")
    h = p.create(a, "p_nt\\f.txt", disp=OVERWRITE_IF, options=0)
    _drain(p, c, d, "overwritten")
    p.close(a, h)
    _drain(p, c, d, "overwritten_closed")
    h = p.create(a, "p_nt\\new.txt", disp=CREATE_NEW, options=0)
    _drain(p, c, d, "created")
    p.write(a, h, 0, b"abc")
    _drain(p, c, d, "created_written")
    p.close(a, h)
    _drain(p, c, d, "created_closed")
    h = p.create(a, "p_nt\\f.txt", disp=OPEN, options=0, access=DELETE)
    p.set_info(a, h, 1, 13, b"\x01")
    _drain(p, c, d, "delete_pending")
    p.close(a, h)
    _drain(p, c, d, "deleted")
    h = p.create(a, "p_nt\\new.txt", disp=OPEN, options=DELETE_ON_CLOSE, access=DELETE)
    _drain(p, c, d, "doc_open")
    p.close(a, h)
    _drain(p, c, d, "doc_closed")


SEARCH_NAMES = ("a", "ab", "a.b", "a.b.c", "abc.txt", ".hidden", "x y.doc", "FILE.TXT", "noext",
                "d.", "e..f")


def _searched(p, c, patterns):
    """A handle for each pattern on one directory of known names, listed until it has no more."""
    top = "p_sp"
    p.fresh(c, "p_sp/", *["p_sp\\" + n for n in SEARCH_NAMES if not n.endswith(".")], "p_sp\\sub/")
    d = p.create(c, top, access=RW, disp=CREATE_NEW, options=DIR_FILE)
    p.close(c, d)
    d = p.create(c, "p_sp\\sub", access=RW, disp=CREATE_NEW, options=DIR_FILE)
    p.close(c, d)
    for n in SEARCH_NAMES:
        if not n.endswith("."):
            h = p.create(c, "p_sp\\" + n, disp=CREATE_NEW)
            p.close(c, h)
    for i, pat in enumerate(patterns):
        d = p.create(c, top, access=RW, disp=OPEN, options=DIR_FILE)
        r = p.query_dir(c, d, pat, label="p%d" % i)
        if isinstance(r, dict) and r["status"] == 0:
            p.query_dir(c, d, pat, label="p%d_more" % i)
        p.close(c, d)


@case
def search_wildcards(p):
    c = p.conn()
    _searched(p, c, ["*", "*.*", "*.", "a*", "a?", "?", "??", "a.*", "*.b", "*.txt", "*.TXT",
                     "a*.c", "<", "<.txt", "<\"*", "a\"", "a\"b", ">", ">>>>>>>", "a>>>.txt",
                     "*<", "<.<", "*\"", "abc.txt", "ABC.TXT", "nomatch", "*.nomatch", ".*",
                     "*h*", "x y.doc", "x?y*", "d", "d.", "e.*", "**", "*?*"])


@case
def search_bad_patterns(p):
    c = p.conn()
    _searched(p, c, ["\\*", "a\\*", "p_sp\\*", "*\\", "\\", "/", "a/b", "..\\*", ".\\*", "..",
                     ".", "*:*", "a:b", "a|b", "a\x01", "a\x1f*", "a*b:", " ", "  ", "a ",
                     "*.txt ", "*. ", "|", "\"", "<>\"", "a\\\\b", "*" * 100, "?" * 300,
                     "a" * 260, "*\\*.*"])


@case
def search_again(p):
    """The same handle asked with another pattern, with and without a restart."""
    c = p.conn()
    top = "p_sa"
    p.fresh(c, "p_sa/", "p_sa\\a.txt", "p_sa\\b.log")
    d = p.create(c, top, access=RW, disp=CREATE_NEW, options=DIR_FILE)
    p.close(c, d)
    for n in ("a.txt", "b.log"):
        h = p.create(c, "p_sa\\" + n, disp=CREATE_NEW)
        p.close(c, h)
    d = p.create(c, top, access=RW, disp=OPEN, options=DIR_FILE)
    p.query_dir(c, d, "*.txt", label="txt")
    p.query_dir(c, d, "*.log", label="log_without_restart")
    p.query_dir(c, d, "*.log", flags=1, label="log_restart")
    p.query_dir(c, d, "*.txt", label="txt_after_restart")
    p.query_dir(c, d, "*", flags=0x10, label="all_reopen")
    p.query_dir(c, d, "", flags=1, label="empty_restart")
    p.query_dir(c, d, "a\\b", flags=1, label="bad_restart")
    p.query_dir(c, d, "a*", label="after_bad")
    p.close(c, d)
    d = p.create(c, top, access=RW, disp=OPEN, options=DIR_FILE)
    p.query_dir(c, d, "a\\b", label="bad_first")
    p.query_dir(c, d, "*", label="all_after_bad_first")
    p.close(c, d)
    d = p.create(c, top, access=RW, disp=OPEN, options=DIR_FILE)
    p.query_dir(c, d, "", label="empty_first")
    p.query_dir(c, d, "zz", flags=1, label="no_match_restart")
    p.query_dir(c, d, "zz", label="no_match_again")
    p.query_dir(c, d, "*", label="all_after_no_match")
    p.close(c, d)


ALL_FIDS = b"\xff" * 16
CTL = {
    "get_object_id": 0x000900C0, "set_sparse": 0x000900C4, "query_allocated": 0x000940CF,
    "set_zero": 0x000980C8, "get_compression": 0x0009003C, "set_compression": 0x0009C040,
    "snapshots": 0x00144064, "resume_key": 0x00140078, "read_hash": 0x001441BB,
    "resiliency": 0x001401D4, "reparse_get": 0x000900A8, "reparse_set": 0x000900A4,
    "dedup_extents": 0x00098344, "integrity": 0x0009027C, "trim": 0x00098208,
    "offload_read": 0x00094264, "shadow_copy": 0x00144064, "pipe_peek": 0x0011400C,
    "is_volume_mounted": 0x00090028, "lock_volume": 0x00090018, "get_ntfs_volume_data": 0x00090064,
    "get_retrieval_pointers": 0x00090073, "filesystem_get_statistics": 0x00090060,
    "unknown": 0x00098000,
}


def _ioctl_file(p, c, name, directory=False, data=b"hello world"):
    p.fresh(c, name + ("/" if directory else ""))
    h = p.create(c, name, disp=CREATE_NEW, options=DIR_FILE if directory else 0)
    if not directory:
        p.write(c, h, 0, data)
    return h


@case
def ioctl_file_codes(p):
    """Every code once on a file, with no input."""
    c = p.conn()
    h = _ioctl_file(p, c, "p_io.bin")
    for label, code in CTL.items():
        p.ioctl(c, h, code, label=label)
    p.close(c, h)


@case
def ioctl_directory_codes(p):
    c = p.conn()
    h = _ioctl_file(p, c, "p_iod", directory=True)
    for label, code in CTL.items():
        p.ioctl(c, h, code, label=label)
    p.close(c, h)


@case
def ioctl_object_id(p):
    c = p.conn()
    h = _ioctl_file(p, c, "p_oid.txt")
    p.ioctl(c, h, CTL["get_object_id"], label="get")
    p.ioctl(c, h, CTL["get_object_id"], max_out=63, label="get_63")
    p.ioctl(c, h, CTL["get_object_id"], max_out=64, label="get_64")
    p.ioctl(c, h, CTL["get_object_id"], max_out=0, label="get_0")
    p.close(c, h)


@case
def ioctl_sparse(p):
    c = p.conn()
    h = _ioctl_file(p, c, "p_sparse.bin")
    p.query_info(c, h, 1, 4, label="basic_before")
    p.ioctl(c, h, CTL["set_sparse"], label="set_no_input")
    p.query_info(c, h, 1, 4, label="basic_after_set")
    p.ioctl(c, h, CTL["set_sparse"], data=b"\x00", label="unset")
    p.query_info(c, h, 1, 4, label="basic_after_unset")
    p.ioctl(c, h, CTL["set_sparse"], data=b"\x01", label="set_1")
    p.ioctl(c, h, CTL["set_sparse"], data=b"\x01\x00\x00\x00", label="set_4")
    p.close(c, h)
    h = p.create(c, "p_sparse.bin", access=READ_ATTR, disp=OPEN, options=0)
    p.ioctl(c, h, CTL["set_sparse"], data=b"\x01", label="set_no_access")
    p.close(c, h)


@case
def ioctl_ranges(p):
    c = p.conn()
    h = _ioctl_file(p, c, "p_rng.bin", data=b"x" * 100)
    for label, off, length in (("whole", 0, 1 << 20), ("part", 10, 20), ("past", 200, 10),
                               ("empty", 0, 0)):
        p.ioctl(c, h, CTL["query_allocated"], data=struct.pack("<QQ", off, length), label=label)
    p.ioctl(c, h, CTL["query_allocated"], data=struct.pack("<QQ", 0, 1000), max_out=8,
            label="small_out")
    p.ioctl(c, h, CTL["query_allocated"], data=b"\x00" * 15, label="short_in")
    p.ioctl(c, h, CTL["set_zero"], data=struct.pack("<QQ", 10, 20), label="zero_10_20")
    p.read(c, h, 0, 40, label="read_after_zero")
    p.ioctl(c, h, CTL["set_zero"], data=struct.pack("<QQ", 90, 200), label="zero_past_end")
    p.query_info(c, h, 1, 5, label="standard_after")
    p.ioctl(c, h, CTL["set_zero"], data=struct.pack("<QQ", 30, 10), label="zero_backwards")
    p.ioctl(c, h, CTL["set_zero"], data=b"\x00" * 15, label="zero_short")
    p.close(c, h)
    h = p.create(c, "p_rng.bin", access=READ, disp=OPEN, options=0)
    p.ioctl(c, h, CTL["set_zero"], data=struct.pack("<QQ", 0, 1), label="zero_read_only")
    p.close(c, h)
    h = p.create(c, "p_rng.bin", access=WRITE_DATA, disp=OPEN, options=0)
    p.ioctl(c, h, CTL["query_allocated"], data=struct.pack("<QQ", 0, 10), label="query_write_only")
    p.close(c, h)


@case
def ioctl_copychunk(p):
    c = p.conn()
    src = _ioctl_file(p, c, "p_cc_src.bin", data=bytes(range(256)) * 40)
    dst = _ioctl_file(p, c, "p_cc_dst.bin", data=b"")
    r = p.ioctl(c, src, CTL["resume_key"], label="key")
    key = r["body"][48:72] if isinstance(r, dict) and r["status"] == 0 else b"\0" * 24
    p.ioctl(c, src, CTL["resume_key"], max_out=32, label="key_32")
    p.ioctl(c, src, CTL["resume_key"], max_out=31, label="key_31")

    def chunks(key, *parts):
        body = key + struct.pack("<II", len(parts), 0)
        for so, to, ln in parts:
            body += struct.pack("<QQII", so, to, ln, 0)
        return body

    p.ioctl(c, dst, 0x001440F2, data=chunks(key, (0, 0, 100), (100, 100, 200)), label="copy")
    p.read(c, dst, 0, 320, label="read_copy")
    p.ioctl(c, dst, 0x001480F2, data=chunks(key, (0, 400, 50)), label="copy_write")
    p.ioctl(c, dst, 0x001440F2, data=chunks(b"\0" * 24, (0, 0, 10)), label="bad_key")
    p.ioctl(c, dst, 0x001440F2, data=chunks(key, (0, 0, 2 << 20)), label="chunk_too_big")
    p.ioctl(c, dst, 0x001440F2, data=chunks(key, *[(0, 0, 1)] * 257), label="too_many")
    p.ioctl(c, dst, 0x001440F2, data=chunks(key), label="no_chunk")
    p.ioctl(c, dst, 0x001440F2, data=chunks(key, (20000, 0, 10)), label="source_past_end")
    p.ioctl(c, dst, 0x001440F2, data=chunks(key, (0, 0, 0)), label="zero_length")
    p.ioctl(c, dst, 0x001440F2, data=key, label="short")
    p.ioctl(c, dst, 0x001440F2, data=chunks(key, (0, 0, 10)), max_out=11, label="small_out")
    p.close(c, src)
    p.ioctl(c, dst, 0x001440F2, data=chunks(key, (0, 0, 10)), label="source_closed")
    p.close(c, dst)


@case
def ioctl_other(p):
    """Codes that name no file, and the flags."""
    c = p.conn()
    p.ioctl(c, None, 0x001401FC, fid=ALL_FIDS, label="interfaces")
    p.ioctl(c, None, 0x00060194, data=b"\x04\x00" + "\\x\\public\0".encode("utf-16le"),
            fid=ALL_FIDS, label="dfs")
    p.ioctl(c, None, 0x00110018, data=struct.pack("<QIBB", 0, 12, 0, 0) + u16("srvsvc"),
            fid=ALL_FIDS, label="pipe_wait")
    p.ioctl(c, None, 0x000900C0, fid=ALL_FIDS, label="object_id_no_file")
    h = _ioctl_file(p, c, "p_flags.txt")
    p.ioctl(c, h, CTL["get_object_id"], flags=0, label="not_fsctl")
    p.ioctl(c, h, CTL["get_object_id"], flags=2, label="flags_2")
    p.ioctl(c, h, CTL["snapshots"], label="snapshots")
    p.ioctl(c, h, CTL["snapshots"], max_out=16, label="snapshots_16")
    p.ioctl(c, h, CTL["snapshots"], max_out=12, label="snapshots_12")
    p.close(c, h)


@case
def ioctl_copy_access(p):
    """What the two handles of a copy need, and a few other refusals."""
    c = p.conn()
    src = _ioctl_file(p, c, "p_ca_src.bin", data=b"z" * 4096)
    dst = _ioctl_file(p, c, "p_ca_dst.bin", data=b"")
    p.close(c, src)
    p.close(c, dst)

    def chunks(key, *parts):
        body = key + struct.pack("<II", len(parts), 0)
        for so, to, ln in parts:
            body += struct.pack("<QQII", so, to, ln, 0)
        return body

    def key_of(access):
        h = p.create(c, "p_ca_src.bin", access=access, disp=OPEN, options=0)
        r = p.ioctl(c, h, CTL["resume_key"], label="key_%x" % access)
        key = r["body"][48:72] if isinstance(r, dict) and r["status"] == 0 else b"\0" * 24
        return h, key

    for name, sa, da in (("rw_rw", RW, RW), ("read_write_only", READ_DATA, WRITE_DATA),
                         ("write_only_src", WRITE_DATA, RW), ("attr_src", READ_ATTR, RW),
                         ("read_dst", READ_DATA, READ_DATA), ("append_dst", READ_DATA, APPEND)):
        s, key = key_of(sa)
        d = p.create(c, "p_ca_dst.bin", access=da, disp=OPEN, options=0)
        p.ioctl(c, d, 0x001440F2, data=chunks(key, (0, 0, 10)), label=name + "_copy")
        p.ioctl(c, d, 0x001480F2, data=chunks(key, (0, 0, 10)), label=name + "_copy_write")
        p.close(c, d)
        p.close(c, s)
    s, key = key_of(RW)
    d = p.create(c, "p_ca_dst.bin", disp=OPEN, options=0)
    p.ioctl(c, d, 0x001440F2, data=chunks(key, (0, 0, 10), (4090, 10, 10)), label="second_past")
    p.query_info(c, d, 1, 5, label="size_after_second_past")
    p.ioctl(c, d, 0x001440F2, data=chunks(key, (0, 100000, 10)), label="far_target")
    p.query_info(c, d, 1, 5, label="size_after_far")
    p.close(c, d)
    p.close(c, s)


def _copy_chunks(key, *parts):
    body = key + struct.pack("<II", len(parts), 0)
    for so, to, ln in parts:
        body += struct.pack("<QQII", so, to, ln, 0)
    return body


def _copy_pair(p, c, src, dst, size):
    """A source of `size` zero bytes, an empty target, and the source's resume key."""
    s = _ioctl_file(p, c, src, data=b"")
    p.set_info(c, s, 1, 20, struct.pack("<Q", size), label="source_size")
    d = _ioctl_file(p, c, dst, data=b"")
    r = p.ioctl(c, s, CTL["resume_key"], label="key")
    key = r["body"][48:72] if isinstance(r, dict) and r["status"] == 0 else b"\0" * 24
    return s, d, key


@case
def ioctl_copy_total(p):
    """The most one request copies, all chunks together."""
    c = p.conn()
    mb = 1 << 20
    src, dst, key = _copy_pair(p, c, "p_ct_src.bin", "p_ct_dst.bin", mb)
    for n in (16, 17):
        p.ioctl(c, dst, 0x001440F2, data=_copy_chunks(key, *[(0, 0, mb)] * n), label="mb_%d" % n)
    p.ioctl(c, dst, 0x001440F2, data=_copy_chunks(key, *([(0, 0, mb)] * 16 + [(0, 0, 1)])),
            label="one_over")
    p.query_info(c, dst, 1, 5, label="size")
    p.close(c, src)
    p.close(c, dst)


@case
def ioctl_copy_locked(p):
    """A copy whose source or target range another handle has locked."""
    c = p.conn()
    src, dst, key = _copy_pair(p, c, "p_cl_src.bin", "p_cl_dst.bin", 100)
    other_src = p.create(c, "p_cl_src.bin", disp=OPEN, options=0)
    other_dst = p.create(c, "p_cl_dst.bin", disp=OPEN, options=0)
    for label, h, flags in (("source_exclusive", other_src, 0x12), ("source_shared", other_src, 0x11),
                            ("target_exclusive", other_dst, 0x12), ("target_shared", other_dst, 0x11),
                            ("own_source", src, 0x12), ("own_target", dst, 0x12)):
        p.lock(c, h, [(0, 10, flags)], label=label + " lock")
        p.ioctl(c, dst, 0x001440F2, data=_copy_chunks(key, (0, 0, 20)), label=label)
        p.ioctl(c, dst, 0x001440F2, data=_copy_chunks(key, (50, 50, 5)), label=label + " beside")
        p.ioctl(c, dst, 0x001440F2, data=_copy_chunks(key, (50, 40, 5), (0, 0, 5)),
                label=label + " second")
        p.lock(c, h, [(0, 10, 0x04)], label=label + " unlock")
    p.query_info(c, dst, 1, 5, label="size")
    for h in (other_src, other_dst, src, dst):
        p.close(c, h)


@case
def ioctl_zero_large(p):
    """Zeroing more than a copy may take, inside and past the end of a file."""
    c = p.conn()
    mb = 1 << 20
    h = _ioctl_file(p, c, "p_zl.bin", data=b"y" * 100)
    p.ioctl(c, h, CTL["set_zero"], data=struct.pack("<QQ", 0, 17 * mb), label="past_end")
    p.query_info(c, h, 1, 5, label="size_after_past_end")
    p.read(c, h, 0, 8, label="read_after_past_end")
    p.set_info(c, h, 1, 20, struct.pack("<Q", 40 * mb), label="grow")
    p.write(c, h, 30 * mb, b"tail")
    p.ioctl(c, h, CTL["set_zero"], data=struct.pack("<QQ", 0, 32 * mb), label="inside")
    p.read(c, h, 30 * mb, 4, label="read_after_inside")
    p.query_info(c, h, 1, 5, label="size_after_inside")
    p.ioctl(c, h, CTL["set_zero"], data=struct.pack("<QQ", 0, 1 << 40), label="far_past_end")
    p.query_info(c, h, 1, 5, label="size_after_far")
    p.close(c, h)


def _rename_info(name, replace=0, root=0, length=None):
    n = u16(name)
    return struct.pack("<B7xQI", replace, root, len(n) if length is None else length) + n


@case
def setinfo_rename(p):
    c = p.conn()
    p.fresh(c, "p_si_a.txt", "p_si_b.txt", "p_si_d/", "p_si_d\\x.txt", "p_si_moved.txt",
            "p_si_link.txt")
    h = p.create(c, "p_si_a.txt", disp=CREATE_NEW)
    for label, buf in (("empty", _rename_info("")), ("rooted", _rename_info("\\p_si_b.txt")),
                       ("dot", _rename_info(".")), ("dotdot", _rename_info("..")),
                       ("slash", _rename_info("a/b")), ("colon", _rename_info("a:b")),
                       ("star", _rename_info("a*b")), ("trailing", _rename_info("p_si_c\\")),
                       ("missing_dir", _rename_info("nodir\\x.txt")),
                       ("short", _rename_info("p_si_b.txt")[:19]),
                       ("short_len", _rename_info("p_si_b.txt", length=100)),
                       ("zero_len", _rename_info("p_si_b.txt", length=0)),
                       ("odd_len", _rename_info("p_si_b.txt", length=3)),
                       ("rootdir", _rename_info("p_si_b.txt", root=5)),
                       ("same", _rename_info("p_si_a.txt"))):
        p.set_info(c, h, 1, 10, buf, label=label)
    p.close(c, h)
    h = p.create(c, "p_si_a.txt", access=READ, disp=OPEN, options=0)
    p.set_info(c, h, 1, 10, _rename_info("p_si_b.txt"), label="no_delete_access")
    p.close(c, h)
    b = p.create(c, "p_si_b.txt", disp=CREATE_NEW)
    p.close(c, b)
    h = p.create(c, "p_si_a.txt", disp=OPEN, options=0)
    p.set_info(c, h, 1, 10, _rename_info("p_si_b.txt"), label="exists")
    p.set_info(c, h, 1, 10, _rename_info("p_si_b.txt", replace=1), label="replace")
    p.set_info(c, h, 1, 10, _rename_info("p_si_a.txt"), label="back")
    p.close(c, h)


@case
def setinfo_classes(p):
    c = p.conn()
    p.fresh(c, "p_sc.txt", "p_sc_link.txt", "p_sc_d/")
    h = p.create(c, "p_sc.txt", disp=CREATE_NEW)
    d = p.create(c, "p_sc_d", disp=CREATE_NEW, options=DIR_FILE)
    basic = struct.pack("<QQQQII", 0, 0, 0, 0, 0, 0)
    for label, klass, buf in (("basic_short", 4, basic[:35]), ("basic_long", 4, basic + b"\0" * 8),
                              ("basic_empty", 4, b""),
                              ("eof_short", 20, b"\0" * 7), ("eof_empty", 20, b""),
                              ("alloc_short", 19, b"\0" * 7),
                              ("disp_empty", 13, b""), ("disp_two", 13, b"\0\0"),
                              ("position", 14, b"\0" * 8), ("position_short", 14, b"\0" * 7),
                              ("mode", 16, b"\0" * 4), ("mode_short", 16, b"\0" * 3),
                              ("mode_bad", 16, b"\xff\xff\xff\xff"),
                              ("link", 11, _rename_info("p_sc_link.txt")),
                              ("link_again", 11, _rename_info("p_sc_link.txt")),
                              ("ea", 15, struct.pack("<IBBH", 0, 0, 1, 1) + b"a\0b"),
                              ("short_name", 40, struct.pack("<I", 2) + u16("A")),
                              ("valid_length", 39, struct.pack("<Q", 0)),
                              ("all", 18, b"\0" * 100), ("standard", 5, b"\0" * 24),
                              ("unknown", 200, b"\0" * 8)):
        p.set_info(c, h, 1, klass, buf, label=label)
    p.set_info(c, d, 1, 20, struct.pack("<Q", 0), label="eof_on_directory")
    p.set_info(c, d, 1, 19, struct.pack("<Q", 0), label="alloc_on_directory")
    p.set_info(c, h, 2, 1, b"\0" * 8, label="fs_volume")
    p.set_info(c, h, 2, 8, b"\0" * 64, label="fs_objectid")
    p.set_info(c, h, 4, 0, b"\0" * 8, label="quota")
    p.set_info(c, h, 9, 0, b"\0" * 8, label="unknown_type")
    p.close(c, h)
    p.close(c, d)


@case
def setinfo_security(p):
    c = p.conn()
    p.fresh(c, "p_ss.txt")
    h = p.create(c, "p_ss.txt", access=RW | 0x40000 | 0x80000, disp=CREATE_NEW)
    r = p.query_info(c, h, 3, 0, out_len=4096, addl=7, label="before")
    sd = b""
    if isinstance(r, dict) and r["status"] == 0:
        off, ln = struct.unpack_from("<HI", r["body"], 2)
        sd = r["body"][off - 64:off - 64 + ln]
    p.set_info(c, h, 3, 0, sd, addl=4, label="same_dacl")
    p.set_info(c, h, 3, 0, sd, addl=7, label="same_all")
    p.set_info(c, h, 3, 0, b"", addl=4, label="empty")
    p.set_info(c, h, 3, 0, b"\x01\0\0\x80" + b"\0" * 16, addl=4, label="bare")
    p.set_info(c, h, 3, 0, sd[:10], addl=4, label="truncated")
    p.query_info(c, h, 3, 0, out_len=4096, addl=7, label="after")
    p.close(c, h)
    h = p.create(c, "p_ss.txt", access=READ, disp=OPEN, options=0)
    p.set_info(c, h, 3, 0, sd, addl=4, label="no_write_dac")
    p.close(c, h)


def _tree_body(path, length=None, structure=9):
    n = u16(path)
    return struct.pack("<HHHH", structure, 0, 64 + 8, len(n) if length is None else length) + \
        (n or b"\0")


@case
def misc_tree_paths(p):
    c = p.conn()
    for label, path in (("plain", "public"), ("one_slash", "\\public"), ("two_only", "\\\\"),
                        ("server_only", "\\\\fs01"), ("server_slash", "\\\\fs01\\"),
                        ("no_share", "\\\\fs01\\nosuch"), ("sub", "\\\\fs01\\public\\sub"),
                        ("upper", "\\\\FS01\\PUBLIC"), ("ip", "\\\\10.0.0.1\\public"),
                        ("forward", "//fs01/public"), ("empty", ""),
                        ("long", "\\\\fs01\\" + "a" * 300), ("dollar", "\\\\fs01\\nosuch$")):
        p.op(c, TREE_CONNECT, _tree_body(path), label=label, tid=0)


@case
def misc_bad_requests(p):
    """An unknown tree and command, and StructureSize values that are off."""
    c = p.conn()
    p.fresh(c, "p_misc.txt")
    h = p.create(c, "p_misc.txt", disp=CREATE_NEW)
    p.write(c, h, 0, b"abc")
    body = struct.pack("<HHI16s", 24, 0, 0, p.fid(h))
    p.op(c, CLOSE, body, label="unknown_tree", tid=0x1234)
    p.op(c, TREE_DISCONNECT, struct.pack("<HH", 4, 0), label="unknown_tree_disconnect",
         tid=0x1234)
    p.op(c, 0x13, struct.pack("<HH", 4, 0), label="unknown_command")
    p.op(c, 0x40, struct.pack("<HH", 4, 0), label="far_command")
    p.op(c, ECHO, struct.pack("<HH", 5, 0), label="echo_size")
    p.op(c, FLUSH, struct.pack("<HHI16s", 25, 0, 0, p.fid(h)), label="flush_size")
    p.op(c, CLOSE, struct.pack("<HHI16s", 25, 0, 0, p.fid(h)), label="close_size")
    p.op(c, READ, struct.pack("<HBBIQ16sIIIHH", 48, 0, 0, 10, 0, p.fid(h), 0, 0, 0, 0, 0) +
         b"\0", label="read_size")
    p.op(c, QUERY_INFO, struct.pack("<HBBIHHIII16s", 40, 1, 4, 4096, 0, 0, 0, 0, 0, p.fid(h)) +
         b"\0", label="query_size")
    p.op(c, SET_INFO, struct.pack("<HBBIHHI16s", 32, 1, 14, 8, 64 + 32, 0, 0, p.fid(h)) +
         b"\0" * 8, label="set_size")
    p.op(c, TREE_CONNECT, _tree_body("\\\\fs01\\public", structure=8), label="tree_size",
         tid=0)
    p.op(c, LOCK, struct.pack("<HHI16sQQII", 47, 1, 0, p.fid(h), 0, 1, 0x12, 0), label="lock_size")
    p.op(c, ECHO, struct.pack("<HH", 4, 0), label="echo_after")
    p.close(c, h)
