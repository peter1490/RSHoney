"""Runs an impacket example script against a KDC port other than 88: the port is the default
argument of impacket.krb5.kerberosv5.sendReceive, set here from KDC_PORT."""
import os
import runpy
import shutil
import sys

from impacket.krb5 import kerberosv5

kerberosv5.sendReceive.__defaults__ = (int(os.environ.get("KDC_PORT", "88")),)
script = shutil.which(sys.argv[1]) or os.path.join(os.path.dirname(sys.executable), sys.argv[1])
sys.argv = [script, *sys.argv[2:]]
runpy.run_path(script, run_name="__main__")
