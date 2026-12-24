"""The homes (see probe.py): what the root of each account's own home says of itself.
Run with `PROBE_CASES=cases4 python3 probe.py HOST PORT OUT.json`, against a reference given the
persona's account domain SID (`net setlocalsid`). Lab use only.
"""
import probe
from probe import *  # noqa: F401,F403

probe.CASES.clear()


@probe.case
def home_descriptors(p):
    for user in ("jsmith", "mlopez"):
        c = p.conn(share=user, user=user)
        for label, access in (("list", 0x00100081), ("read", 0x00120089)):
            h = p.create(c, "", access=access, disp=OPEN, options=DIR_FILE,
                         label="%s_%s" % (user, label))
            if h is not None:
                p.query_info(c, h, 3, 0, addl=7, label="%s_%s_security" % (user, label))
                p.close(c, h)
