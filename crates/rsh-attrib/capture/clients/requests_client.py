"""A plain python-requests client run.

Usage: requests_client.py <host> <mode: a|b|spoof|h> [TLS host]
"""
import sys

import requests
import urllib3

urllib3.disable_warnings()
host, mode = sys.argv[1], sys.argv[2]
tls_host = sys.argv[3] if len(sys.argv) > 3 else host
s = requests.Session()
extra = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"} if mode == "spoof" else {}
s.headers.update(extra)
if mode == "h":
    s.put(f"http://{host}/upload", data=b"x", auth=("admin", "x"), timeout=5)
    s.options(f"http://{host}/", cookies={"sid": "1"}, timeout=5)
    s.get(f"http://{host}/item", params={"q": "a b"}, headers={"Accept": "application/json"}, timeout=5)
    requests.delete(f"https://{tls_host}/item?id=2", verify=False, timeout=5)
elif mode == "b":
    s.get(f"http://{host}/private/", timeout=5)
    s.post(f"http://{host}/login", json={"user": "root", "pass": "x"}, timeout=5)
    s.head(f"http://{host}/", timeout=5)
    requests.get(f"https://{tls_host}/robots.txt", verify=False, timeout=5)
    requests.get(f"http://{host}/item", params={"id": "7"}, headers={"X-Api-Key": "abc"}, timeout=5)
else:
    s.get(f"http://{host}/", timeout=5)
    s.get(f"http://{host}/robots.txt", timeout=5)
    s.post(f"http://{host}/login", data={"user": "admin", "pass": "admin"}, timeout=5)
    s.get(f"https://{host}/", verify=False, timeout=5)
    s.get(f"http://{host}/item?id=1", timeout=5)
