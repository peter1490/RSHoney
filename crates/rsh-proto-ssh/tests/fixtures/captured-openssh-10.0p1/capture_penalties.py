"""Measures OpenSSH's PerSourcePenalties and MaxStartups from many source addresses, into the
lines of `penalty-captures.jsonl`, which `tests/captured_admission.rs` replays.

The reference is the lab's `openssh-10.0p1` image started with `RSHLAB_PENALTY_EXEMPT` empty on a
network of its own; this runs in a second container of that network which has python3 with
paramiko 5.1.0, the addresses `PREFIX100` to `PREFIX250` added to its interface, and an Ed25519
key the server does not know in `/tmp/unknown_key` (or where `RSH_UNKNOWN_KEY` says):

    capture_penalties.py SERVER PREFIX EXPERIMENT...

`PREFIX` is the network's address up to the host number. Restart the server first, so that no
penalty is left over; the captured file holds `authfail noauth none-only publickey banner-only
success grace-parallel maxstartups authed-frees`, in this order, and then `grace` from a second
run against a server started again, and then `publickey-nouser`, `password-nouser` and
`password-change`, each against a server started again. With `-` for `PREFIX` the connections
come from this host's one address, which is all that one experiment needs.
"""
import json, os, socket, sys, threading, time
import paramiko

KEY = os.environ.get("RSH_UNKNOWN_KEY", "/tmp/unknown_key")
SERVER = sys.argv[1]
NET = sys.argv[2]
T0 = time.monotonic()
LOG = []

def note(**kw):
    kw["t"] = round(time.monotonic() - T0, 3)
    LOG.append(kw)
    print(json.dumps(kw), flush=True)

def sock(src, timeout=10):
    s = socket.socket()
    s.settimeout(timeout)
    if NET != "-":
        s.bind((NET + str(src), 0))
    s.connect((SERVER, 22))
    return s

def first_bytes(s, wait=10):
    """The first line, then whether the server closed at once."""
    s.settimeout(wait)
    data = b""
    try:
        while b"\n" not in data:
            got = s.recv(256)
            if not got:
                return data, True
            data += got
        s.settimeout(0.3)
        try:
            more = s.recv(256)
            return data + more, more == b""
        except socket.timeout:
            return data, False
    except (socket.timeout, ConnectionError) as e:
        return data, isinstance(e, ConnectionError)

def probe(src):
    """Connects and leaves: 'admitted', 'refused' (with the bytes) or 'closed'."""
    s = sock(src)
    data, closed = first_bytes(s)
    s.close()
    if data.startswith(b"SSH-"):
        return "admitted", data
    return ("refused" if data else "closed"), data

def admitted(src):
    s = sock(src)
    data, closed = first_bytes(s)
    if data.startswith(b"SSH-"):
        return s, "admitted", data
    s.close()
    return None, "refused", data

def auth(src, kind):
    """One connection doing one kind of thing; returns how it went."""
    s = sock(src)
    head = s.recv(64, socket.MSG_PEEK)
    if not head.startswith(b"SSH-"):
        data, closed = first_bytes(s)
        s.close()
        return "refused", data.decode("latin1"), closed
    t = paramiko.Transport(s)
    try:
        t.start_client(timeout=20)
        if kind == "password-wrong":
            try:
                t.auth_password("jsmith", "wrong-Pass-1")
            except paramiko.AuthenticationException:
                pass
        elif kind == "password-right":
            t.auth_password("jsmith", "Northwind2026!")
        elif kind == "none":
            try:
                t.auth_none("jsmith")
            except paramiko.BadAuthenticationType:
                pass
        elif kind == "publickey-unknown":
            try:
                t.auth_publickey("jsmith", paramiko.Ed25519Key.from_private_key_file(KEY))
            except paramiko.AuthenticationException:
                pass
        elif kind == "publickey-nouser":
            try:
                t.auth_publickey("rsh-nobody", paramiko.Ed25519Key.from_private_key_file(KEY))
            except paramiko.AuthenticationException:
                pass
        elif kind == "password-nouser":
            try:
                t.auth_password("rsh-nobody", "wrong-Pass-1")
            except paramiko.AuthenticationException:
                pass
        elif kind == "password-change":
            # A `password` request with the change flag, which the server does not support.
            try:
                t.auth_none("jsmith")
            except paramiko.BadAuthenticationType:
                pass
            m = paramiko.Message()
            m.add_byte(paramiko.common.cMSG_USERAUTH_REQUEST)
            for field in ("jsmith", "ssh-connection", "password"):
                m.add_string(field)
            m.add_boolean(True)
            m.add_string("Northwind2026!")
            m.add_string("New-Pass-2")
            t._send_user_message(m)
            # Long enough for the server to read it, not for the source's penalty to drain.
            time.sleep(0.3)
        elif kind == "kex-only":
            pass
    finally:
        t.close()
    return "admitted", "", False

def series(src, kind, count, pause):
    for i in range(1, count + 1):
        out = auth(src, kind)
        note(src=src, kind=kind, n=i, result=out[0], data=out[1])
        if out[0] == "refused":
            return i
        time.sleep(pause)
    return None

def expiry(src, step=1.0, limit=200):
    start = time.monotonic()
    while time.monotonic() - start < limit:
        kind, data = probe(src)
        if kind == "admitted":
            note(src=src, expired_after=round(time.monotonic() - start, 2))
            return
        time.sleep(step)
    note(src=src, expired_after=None)

def experiment(WHAT):
    global T0
    T0 = time.monotonic()
    print(json.dumps({"experiment": WHAT}), flush=True)
    if WHAT == "authfail":
        series(101, "password-wrong", 10, 0.2)
        note(src=101, other_address=probe(102)[0])
        expiry(101, 0.5)
        # A second round after expiry: does the penalty start over?
        series(101, "password-wrong", 10, 0.2)
    elif WHAT == "noauth":
        series(103, "kex-only", 30, 0.05)
        expiry(103, 0.5)
    elif WHAT == "none-only":
        series(104, "none", 30, 0.05)
    elif WHAT == "publickey":
        series(105, "publickey-unknown", 10, 0.2)
        expiry(105, 0.5)
    elif WHAT == "banner-only":
        # Connect, read the banner, hang up: what a scanner does.
        for i in range(1, 30):
            kind, data = probe(106)
            note(src=106, n=i, result=kind, data=data.decode("latin1"))
            if kind != "admitted":
                break
            time.sleep(0.05)
        expiry(106, 0.5)
    elif WHAT == "success":
        # Failures, then a success on the same connection count for nothing; on another
        # connection the earlier penalties stay.
        series(107, "password-wrong", 3, 0.2)
        note(src=107, success=auth(107, "password-right")[0])
        series(107, "password-wrong", 5, 0.2)
    elif WHAT == "grace":
        for i in (1, 2, 3):
            s, how, data = admitted(108)
            note(src=108, n=i, result=how, data=data.decode("latin1"))
            if s is None:
                break
            s.settimeout(200)
            started = time.monotonic()
            rest = b""
            while True:
                got = s.recv(4096)
                if not got:
                    break
                rest += got
            note(src=108, n=i, closed_after=round(time.monotonic() - started, 1), sent=rest.hex()[:200])
            s.close()
        kind, data = probe(108)
        note(src=108, after=kind, data=data.decode("latin1"))
        expiry(108, 1.0)
    elif WHAT == "grace-parallel":
        # Two connections from one address left open until the server drops both.
        held = []
        for i in (1, 2):
            s, how, data = admitted(109)
            note(src=109, n=i, result=how)
            held.append(s)
        for i, s in enumerate(held, 1):
            s.settimeout(200)
            started = time.monotonic()
            while s.recv(4096):
                pass
            note(src=109, n=i, closed_after=round(time.monotonic() - started, 1))
            s.close()
        time.sleep(0.5)
        kind, data = probe(109)
        note(src=109, after=kind, data=data.decode("latin1"))
        note(src=110, other=probe(110)[0])
        expiry(109, 0.5)
    elif WHAT in ("publickey-nouser", "password-nouser", "password-change"):
        src = {"publickey-nouser": 111, "password-nouser": 112, "password-change": 113}[WHAT]
        series(src, WHAT, 40, 0.05)
        expiry(src, 0.5)
    elif WHAT == "maxstartups":
        import random
        for trial in range(8):
            held = []
            outcomes = []
            for i in range(110):
                src = 120 + i
                s, how, data = admitted(src)
                outcomes.append(1 if s else 0)
                if s:
                    held.append(s)
                elif data != b"Not allowed at this time\r\n":
                    note(unexpected=data.hex())
            note(trial=trial, held=len(held), outcomes="".join(map(str, outcomes)))
            for s in held:
                s.close()
            # No penalty must build up on a source for what was held: one per address a trial.
            time.sleep(2.0)
    elif WHAT == "authed-frees":
        conns = []
        for i in range(12):
            t = paramiko.Transport(sock(140 + i))
            t.start_client(timeout=20)
            t.auth_password("jsmith", "Northwind2026!")
            conns.append(t)
        note(authenticated=len(conns))
        held, out = [], []
        for i in range(10):
            s, how, data = admitted(160 + i)
            out.append(1 if s else 0)
            if s: held.append(s)
        note(pending_after_authenticated="".join(map(str, out)))
        for t in conns: t.close()
        for s in held: s.close()


for name in sys.argv[3:]:
    experiment(name)
    time.sleep(1.0)
