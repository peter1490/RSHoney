#!/usr/bin/env python3
"""Behaviour probes of an SMB2 server, recorded so that they can be replayed.

    [PROBE_CASES=cases2] probe.py HOST PORT OUT.json [CASE_PREFIX ...]

Every case opens its own connection(s) (dialect 2.1 unless the case says otherwise), logs on as
the lab account `jsmith` with raw NTLMSSP, connects a tree and sends hand-built requests. For
each request the file records the command, the request body (with the FileIds of earlier CREATE
responses marked by offset), the NT status and the response body. `tests/captured_behaviour.rs`
replays the same bytes against the engine configured with the captured persona and compares the
answers; `../PROVENANCE.md` says how the files were produced.

Runs in the image `rsh-proto-smb-tools:1` (Python 3 and impacket, for NTLM only). Lab use only:
the credentials are the lab reference's published ones.
"""
import json
import os
import socket
import struct
import sys

from impacket import ntlm

USER, PASSWORD = "jsmith", "Northwind2026!"
PASSWORDS = {USER: PASSWORD, "mlopez": "Welcome123"}

NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, FLUSH, READ, \
    WRITE, LOCK, IOCTL, CANCEL, ECHO, QUERY_DIRECTORY, CHANGE_NOTIFY, QUERY_INFO, SET_INFO, \
    OPLOCK_BREAK = range(19)

ASYNC_FLAG = 0x2
STATUS_PENDING = 0x103
STATUS_MORE_PROCESSING = 0xC0000016

# Access, share, disposition and option values (MS-SMB2 2.2.13).
READ_DATA, WRITE_DATA, APPEND, READ_EA, WRITE_EA, EXECUTE = 1, 2, 4, 8, 0x10, 0x20
READ_ATTR, WRITE_ATTR, DELETE, READ_CONTROL = 0x80, 0x100, 0x10000, 0x20000
WRITE_DAC, WRITE_OWNER, SYNCHRONIZE, MAXIMUM = 0x40000, 0x80000, 0x100000, 0x02000000
RW = READ_DATA | WRITE_DATA | APPEND | READ_EA | WRITE_EA | READ_ATTR | WRITE_ATTR | DELETE | \
    READ_CONTROL | SYNCHRONIZE
RO = READ_DATA | READ_EA | READ_ATTR | READ_CONTROL | SYNCHRONIZE
ALL_SHARE = 7
SUPERSEDE, OPEN, CREATE_NEW, OPEN_IF, OVERWRITE, OVERWRITE_IF = range(6)
DIR_FILE, NON_DIR_FILE, DELETE_ON_CLOSE = 0x1, 0x40, 0x1000
ATTR_NORMAL, ATTR_DIR = 0x80, 0x10

SHARED, EXCLUSIVE, UNLOCK, FAIL_NOW = 1, 2, 4, 0x10


def u16(s):
    return s.encode("utf-16-le", "surrogatepass")


class Conn:
    def __init__(self, probe, index, share, dialects, user, guid=None):
        self.probe, self.index = probe, index
        self.guid = guid or b"\x11" * 16
        self.sock = socket.create_connection((probe.host, probe.port), timeout=5)
        self.mid = 0
        self.sid = 0
        self.tid = 0
        self.buf = b""
        self.queue = []  # messages read while waiting for another MessageId
        self._negotiate(dialects)
        self._login(user)
        if share:
            self.tid = self.tree(share)

    # -- transport -----------------------------------------------------------------------------
    def send(self, cmd, body, flags=0, mid=None, async_id=None, credits=31, tid=None, sid=None):
        if mid is None:
            mid = self.mid
            self.mid += 1
        hdr = struct.pack("<4sHHIHHIIQ", b"\xfeSMB", 64, 1, 0, cmd, credits, flags, 0, mid)
        if async_id is None:
            hdr += struct.pack("<II", 0xFEFF, self.tid if tid is None else tid)
        else:
            hdr += struct.pack("<Q", async_id)
        hdr += struct.pack("<Q16s", self.sid if sid is None else sid, b"\0" * 16)
        msg = hdr + body
        self.sock.sendall(struct.pack(">I", len(msg)) + msg)
        return mid

    def _read(self, n, timeout):
        self.sock.settimeout(timeout)
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_for(self, mid, timeout=5.0):
        """The next response to MessageId `mid`; others (and notifications) are kept."""
        for i, r in enumerate(self.queue):
            if r["mid"] == mid:
                return self.queue.pop(i)
        while True:
            r = self.recv(timeout)
            if r is None or r == "closed" or r["mid"] == mid:
                return r
            self.queue.append(r)

    def recv(self, timeout=5.0):
        """One response message as a dict, or None when the server closed or stayed silent."""
        try:
            head = self._read(4, timeout)
            msg = self._read(int.from_bytes(head[1:4], "big"), 5.0)
        except (socket.timeout, TimeoutError):
            return None
        except (ConnectionError, OSError):
            return "closed"
        status, cmd = struct.unpack_from("<IH", msg, 8)
        flags, _next, mid = struct.unpack_from("<IIQ", msg, 16)
        aid = struct.unpack_from("<Q", msg, 32)[0] if flags & ASYNC_FLAG else None
        tid = struct.unpack_from("<I", msg, 36)[0]
        sid = struct.unpack_from("<Q", msg, 40)[0]
        return {"status": status, "cmd": cmd, "flags": flags, "mid": mid, "aid": aid,
                "tid": tid, "sid": sid, "body": msg[64:]}

    def call(self, cmd, body, **kw):
        mid = self.send(cmd, body, **kw)
        r = self.recv_for(mid)
        while isinstance(r, dict) and r["status"] == STATUS_PENDING:
            r = self.recv_for(mid)
        return r

    # -- connection set up ----------------------------------------------------------------------
    def _negotiate(self, dialects):
        body = struct.pack("<HHHHI16sQ", 36, len(dialects), 1, 0, 0x7F, self.guid, 0)
        body += b"".join(struct.pack("<H", d) for d in dialects)
        r = self.call(NEGOTIATE, body)
        assert r["status"] == 0, r

    def _login(self, user):
        t1 = ntlm.getNTLMSSPType1("", "")
        r = self.call(SESSION_SETUP, self._setup_body(t1.getData()))
        assert r["status"] == STATUS_MORE_PROCESSING, hex(r["status"])
        self.sid = r["sid"]
        off, ln = struct.unpack_from("<HH", r["body"], 4)
        t2 = r["body"][off - 64:off - 64 + ln]
        password = PASSWORDS.get(user, "")
        t3, _ = ntlm.getNTLMSSPType3(t1, t2, user, password, "")
        r = self.call(SESSION_SETUP, self._setup_body(t3.getData()))
        assert r["status"] == 0, hex(r["status"])

    @staticmethod
    def _setup_body(token):
        return struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token

    def tree(self, share):
        path = u16("\\\\fs01\\" + share)
        r = self.call(TREE_CONNECT, struct.pack("<HHHH", 9, 0, 64 + 8, len(path)) + path, tid=0)
        assert r["status"] == 0, hex(r["status"])
        return r["tid"]

    def close_socket(self):
        try:
            self.sock.close()
        except OSError:
            pass


class Probe:
    """One case: its connections, open handles and the recorded steps."""

    def __init__(self, host, port, name):
        self.host, self.port, self.name = host, port, name
        self.conns = []
        self.handles = []  # FileId bytes by handle number
        self.steps = []
        self.cleanup = []

    def conn(self, share="finance", dialects=(0x0202, 0x0210), user=USER, guid=None):
        c = Conn(self, len(self.conns), share, dialects, user, guid)
        meta = {"share": share, "dialects": list(dialects), "user": user}
        if guid:
            meta["guid"] = guid.hex()
        self.conns.append((c, meta))
        return c

    # -- recording -------------------------------------------------------------------------------
    def _patches(self, body):
        """Where the body names an open: `[offset, handle]`, or `[offset, handle, 8]` where it
        names only the persistent half of the identifier."""
        out = []
        for h, fid in enumerate(self.handles):
            if not fid or fid == b"\xff" * 16:
                continue
            at = body.find(fid)
            while at >= 0:
                out.append([at, h])
                at = body.find(fid, at + 16)
        taken = [(at, at + 16) for at, _ in out]
        for h, fid in enumerate(self.handles):
            if not fid or fid == b"\xff" * 16:
                continue
            at = body.find(fid[:8])
            while at >= 0:
                if not any(a <= at < b for a, b in taken):
                    out.append([at, h, 8])
                    taken.append((at, at + 8))
                at = body.find(fid[:8], at + 8)
        return out

    def _record(self, c, cmd, body, extra):
        step = {"conn": c.index, "cmd": cmd, "body": body.hex(), "fids": self._patches(body)}
        step.update(extra)
        self.steps.append(step)
        return step

    @staticmethod
    def _answer(step, r):
        if r is None:
            step["status"] = "silent"
        elif r == "closed":
            step["status"] = "closed"
        else:
            step["status"] = "0x%08x" % r["status"]
            step["resp"] = r["body"].hex()

    def op(self, c, cmd, body, label=None, record=True, **kw):
        """A request and its final response."""
        r = c.call(cmd, body, **kw)
        if record:
            step = self._record(c, cmd, body, {"op": "call"})
            if label:
                step["label"] = label
            if "tid" in kw:
                step["tid"] = kw["tid"]
            self._answer(step, r)
        return r

    def send_async(self, c, cmd, body, label=None, wait=1.0):
        """A request that may answer later: records the first thing that comes back."""
        mid = c.send(cmd, body)
        r = c.recv_for(mid, wait)
        step = self._record(c, cmd, body, {"op": "send", "mid_slot": len(self.steps)})
        if label:
            step["label"] = label
        self._answer(step, r)
        aid = r["aid"] if isinstance(r, dict) else None
        return {"mid": mid, "aid": aid, "step": step["mid_slot"], "conn": c, "answer": r,
                "pending": isinstance(r, dict) and r["status"] == STATUS_PENDING}

    def final(self, ticket, wait=1.0, label=None):
        """The (next) message of an earlier `send_async`, or silence."""
        c = ticket["conn"]
        r = c.recv_for(ticket["mid"], wait)
        step = {"conn": c.index, "op": "final", "of": ticket["step"]}
        if label:
            step["label"] = label
        self._answer(step, r)
        self.steps.append(step)
        return r

    def notification(self, c, wait=1.0, label=None):
        """The next unsolicited message (an oplock or lease break), or silence."""
        r = c.recv_for(0xFFFFFFFFFFFFFFFF, wait)
        step = {"conn": c.index, "op": "notification"}
        if label:
            step["label"] = label
        self._answer(step, r)
        self.steps.append(step)
        return r

    def cancel(self, ticket, wait=1.0):
        c = ticket["conn"]
        body = struct.pack("<HH", 4, 0)
        if ticket["aid"] is not None:
            c.send(CANCEL, body, flags=ASYNC_FLAG, mid=ticket["mid"], async_id=ticket["aid"],
                   credits=0)
        else:
            c.send(CANCEL, body, mid=ticket["mid"], credits=0)
        self.steps.append({"conn": c.index, "op": "cancel", "of": ticket["step"]})
        return self.final(ticket, wait)

    def drop(self, c):
        """The client goes away: its socket is closed with no LOGOFF."""
        c.close_socket()
        self.steps.append({"conn": c.index, "op": "drop"})

    def compound(self, c, parts, label=None):
        """Several requests in one message: `parts` is (command, body, related). Records every
        response, by the transport frame it came in."""
        chain, mids, sent = b"", [], []
        for i, (cmd, body, related) in enumerate(parts):
            mid = c.mid
            c.mid += 1
            mids.append(mid)
            size = 64 + len(body)
            padded = (size + 7) & ~7 if i < len(parts) - 1 else size
            flags = 0x4 if related else 0
            hdr = struct.pack("<4sHHIHHIIQII", b"\xfeSMB", 64, 1, 0, cmd, 31, flags,
                              padded if i < len(parts) - 1 else 0, mid, 0xFEFF, c.tid)
            hdr += struct.pack("<Q16s", c.sid, b"\0" * 16)
            chain += hdr + body + b"\0" * (padded - size)
            sent.append({"cmd": cmd, "body": body.hex(), "related": related,
                         "fids": self._patches(body)})
        c.sock.sendall(struct.pack(">I", len(chain)) + chain)
        frames, open_mids = [], set(mids)
        while open_mids:
            try:
                head = c._read(4, 5.0)
                msg = c._read(int.from_bytes(head[1:4], "big"), 5.0)
            except (socket.timeout, TimeoutError, ConnectionError, OSError):
                break
            frames.append(msg.hex())
            at = 0
            while True:
                status = struct.unpack_from("<I", msg, at + 8)[0]
                next_at, mid = struct.unpack_from("<IQ", msg, at + 20)
                if status != STATUS_PENDING:
                    open_mids.discard(mid)
                if not next_at:
                    break
                at += next_at
        step = {"conn": c.index, "op": "compound", "parts": sent, "frames": frames}
        if label:
            step["label"] = label
        self.steps.append(step)
        return frames

    # -- commands ----------------------------------------------------------------------------------
    def create(self, c, name, access=RW, share=ALL_SHARE, disp=OPEN_IF, options=NON_DIR_FILE,
               attrs=ATTR_NORMAL, imp=2, oplock=0, contexts=b"", label=None, record=True,
               raw_name=None, name_offset=None):
        n = u16(name) if raw_name is None else raw_name
        no = 64 + 56 if name_offset is None else name_offset
        buf = n if n else b"\0"
        cco = ccl = 0
        if contexts:
            pad = (-(56 + len(buf))) % 8
            buf += b"\0" * pad
            cco = 64 + 56 + len(buf)
            ccl = len(contexts)
            buf += contexts
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, oplock, imp, 0, 0, access, attrs, share,
                           disp, options, no, len(n), cco, ccl) + buf
        r = self.op(c, CREATE, body, label=label, record=record)
        h = None
        if isinstance(r, dict) and r["status"] == 0:
            fid = r["body"][64:80]
            h = len(self.handles)
            self.handles.append(fid)
            if record:
                self.steps[-1]["new_handle"] = h
        return h

    def fid(self, h):
        return self.handles[h] if h is not None else b"\x55" * 16

    def close(self, c, h, label=None, record=True, flags=0):
        body = struct.pack("<HHI16s", 24, flags, 0, self.fid(h))
        return self.op(c, CLOSE, body, label=label, record=record)

    def write(self, c, h, offset, data, label=None, record=True):
        body = struct.pack("<HHIQ16sIIHHI", 49, 64 + 48, len(data), offset, self.fid(h), 0, 0,
                           0, 0, 0) + data
        return self.op(c, WRITE, body, label=label, record=record)

    def read(self, c, h, offset, length, label=None, record=True):
        body = struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, length, offset, self.fid(h), 0, 0, 0,
                           0, 0) + b"\0"
        return self.op(c, READ, body, label=label, record=record)

    def lock_body(self, h, locks, count=None):
        body = struct.pack("<HHI16s", 48, len(locks) if count is None else count, 0, self.fid(h))
        for off, ln, fl in locks:
            body += struct.pack("<QQII", off, ln, fl, 0)
        if not locks:
            body += b"\0" * 24
        return body

    def lock(self, c, h, locks, label=None, record=True, count=None):
        return self.op(c, LOCK, self.lock_body(h, locks, count), label=label, record=record)

    def query_info(self, c, h, info_type, klass, out_len=4096, addl=0, flags=0, label=None,
                   inbuf=b""):
        body = struct.pack("<HBBIHHIII16s", 41, info_type, klass, out_len,
                           64 + 40 if inbuf else 0, 0, len(inbuf), addl, flags, self.fid(h))
        body += inbuf if inbuf else b"\0"
        return self.op(c, QUERY_INFO, body, label=label)

    def set_info(self, c, h, info_type, klass, buf, addl=0, label=None, record=True,
                 length=None):
        body = struct.pack("<HBBIHHI16s", 33, info_type, klass,
                           len(buf) if length is None else length, 64 + 32, 0, addl,
                           self.fid(h)) + buf
        return self.op(c, SET_INFO, body, label=label, record=record)

    def query_dir(self, c, h, pattern, klass=12, flags=0, out_len=65536, label=None,
                  raw=None, record=True):
        n = u16(pattern) if raw is None else raw
        body = struct.pack("<HBBI16sHHI", 33, klass, flags, 0, self.fid(h), 64 + 32, len(n),
                           out_len) + (n if n else b"\0")
        return self.op(c, QUERY_DIRECTORY, body, label=label, record=record)

    def notify_body(self, h, filt=0x17F, flags=0, out_len=65536):
        return struct.pack("<HHI16sII", 32, flags, out_len, self.fid(h), filt, 0)

    def ioctl(self, c, h, code, data=b"", max_out=65536, flags=1, label=None, fid=None):
        fid = self.fid(h) if fid is None else fid
        body = struct.pack("<HHI16sIIIIIIII", 57, 0, code, fid, 64 + 56 if data else 0,
                           len(data), 0, 0, 0, max_out, flags, 0) + (data if data else b"\0")
        return self.op(c, IOCTL, body, label=label)

    # -- cleanup -----------------------------------------------------------------------------------
    def remove(self, c, name, directory=False, record=True):
        """Deletes what a case made. Recorded in the middle of a case, so that the replay does
        it too; not recorded for leftovers before and after."""
        h = self.create(c, name, access=WRITE_ATTR, disp=OPEN, options=0, record=record)
        if h is not None:
            # A read-only file cannot be deleted: back to a plain attribute first.
            basic = struct.pack("<QQQQII", 0, 0, 0, 0, ATTR_DIR if directory else ATTR_NORMAL, 0)
            self.set_info(c, h, 1, 4, basic, record=record)
            self.close(c, h, record=record)
        h = self.create(c, name, access=DELETE | READ_ATTR, disp=OPEN,
                        options=(DIR_FILE if directory else NON_DIR_FILE) | DELETE_ON_CLOSE,
                        record=record)
        if h is not None:
            self.close(c, h, record=record)

    def fresh(self, c, *names):
        """Removes leftovers now and after the case. A name ending in `/` is a directory, and
        is named before what it holds."""
        for n in reversed(names):
            self.remove(c, n.rstrip("/"), n.endswith("/"), record=False)
        self.cleanup.extend((c, n) for n in names)

    def finish(self):
        for c, _meta in self.conns:
            pass
        if self.conns:
            tidy = self.conn()
            for _c, n in reversed(self.cleanup):
                self.remove(tidy, n.rstrip("/"), n.endswith("/"), record=False)
            tidy.close_socket()
            self.conns.pop()
        for c, _meta in self.conns:
            c.close_socket()


CASES = []


def case(fn):
    CASES.append(fn)
    return fn


def run(host, port, out, prefixes):
    # PROBE_CASES names the module of cases: "cases" (the first session) or "cases2".
    cases = __import__(os.environ.get("PROBE_CASES", "cases"))
    result = []
    for fn in cases.CASES:
        name = fn.__name__
        if prefixes and not any(name.startswith(p) for p in prefixes):
            continue
        p = Probe(host, int(port), name)
        try:
            fn(p)
            error = None
        except Exception as e:  # recorded, so that a broken case is visible
            error = "%s: %s" % (type(e).__name__, e)
        p.finish()
        entry = {"case": name, "conns": [m for _c, m in p.conns], "steps": p.steps}
        if error:
            entry["error"] = error
            print("ERROR", name, error, file=sys.stderr)
        result.append(entry)
    with open(out, "w") as f:
        f.write('{"cases":[\n')
        f.write(",\n".join(json.dumps(e, separators=(",", ":")) for e in result))
        f.write("\n]}\n")
    print(len(result), "cases,", sum(len(e["steps"]) for e in result), "steps ->", out,
          file=sys.stderr)


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    run(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:])
