#!/usr/bin/env python3
"""Runs further corpus lines (tests/corpus-extra/*.yaml) in the reference images and writes
what they answered to tests/fixtures/captured-*/extra-<shell>.json.

    docker build -t rsh-clishell-reference:trixie tests/reference/debian
    docker pull busybox:1.37.0
    python3 tests/reference/probe.py            # both references
    python3 tests/reference/probe.py busybox    # one of them

Unlike capture.py, this needs no privileged container: one container per shell, without
network, runs the lines one after another, as root, after setup.sh. Between two lines only
/tmp is emptied and the jobs left over are killed, so a line may write under /tmp alone, and
must be harmless in a container of that kind (nothing that mounts, raises addresses or
reaches the network). Needs Docker and PyYAML; writes nothing outside the fixtures.
"""

import argparse
import base64
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml

import capture

HERE = os.path.dirname(os.path.abspath(__file__))
EXTRA = os.path.join(HERE, "..", "corpus-extra")
CONTAINER = "rsh-clishell-probe"

# The loop inside the container: the environment of an OpenSSH `exec` request, as
# sandbox.sh gives it, a fresh /tmp for each line.
LOOP = r"""
sh /capture/setup.sh >/dev/null 2>&1
echo web01 >/etc/hostname
printf '127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nff02::1\tip6-allnodes\nff02::2\tip6-allrouters\n10.66.0.2\tweb01\n' >/etc/hosts
for shell in "$@"; do
    mkdir -p "/out/$shell"
    if [ "$shell" = bash ]; then login=/bin/bash; name=bash; else login=/bin/sh; name=sh; fi
    for f in /cases/????; do
        id=${f##*/}
        cd /root || exit 1
        date +%s >"/out/$shell/$id.t"
        st=0
        timeout -s KILL 20 env -i SHELL="$login" PWD=/root LOGNAME=root MOTD_SHOWN=pam \
            HOME=/root SSH_CONNECTION="10.66.0.1 51000 10.66.0.2 22" USER=root \
            SSH_CLIENT="10.66.0.1 51000 22" \
            PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
            "$name" -c "$(cat "$f")" </dev/null >"/out/$shell/$id.out" \
            2>"/out/$shell/$id.err" || st=$?
        echo "$st" >"/out/$shell/$id.st"
        kill -9 $(cd /proc && for p in [0-9]*; do [ "$p" != $$ ] && [ "$p" != 1 ] && echo "$p"; done) 2>/dev/null
        rm -rf /tmp/* /tmp/.[!.]* 2>/dev/null
    done
done
echo done
"""


def cases():
    seen = {}
    for path in sorted(glob.glob(os.path.join(EXTRA, "*.yaml"))):
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        for cmd in doc["cases"]:
            seen.setdefault(cmd, doc["group"])
    return list(seen.items())


def run_target(name, target):
    listed = cases()
    host_release = capture.docker("run", "--rm", "--network", "none", target["image"],
                                  "uname", "-r").decode().strip()
    host_version = capture.docker("run", "--rm", "--network", "none", target["image"],
                                  "uname", "-v").decode().strip()
    work = tempfile.mkdtemp(prefix="rsh-clishell-probe-")
    try:
        case_dir = os.path.join(work, "cases")
        out_dir = os.path.join(work, "out")
        os.makedirs(case_dir)
        os.makedirs(out_dir)
        ids = []
        for i, (cmd, _) in enumerate(listed):
            cid = f"{i:04d}"
            ids.append(cid)
            with open(os.path.join(case_dir, cid), "w", encoding="utf-8") as f:
                f.write(cmd)
        print(f"{name}: {len(listed)} lines, shells {target['shells']}", flush=True)
        log = subprocess.run(
            ["docker", "run", "--rm", "--name", CONTAINER, "--network", "none",
             "--hostname", "web01", "--memory", "512m", "--pids-limit", "300",
             "-v", f"{HERE}:/capture:ro", "-v", f"{case_dir}:/cases:ro",
             "-v", f"{out_dir}:/out", target["image"], "sh", "-c", LOOP, "probe",
             *target["shells"]],
            capture_output=True,
        )
        if log.returncode != 0 or not log.stdout.rstrip().endswith(b"done"):
            sys.stderr.write(log.stderr.decode(errors="replace")[-2000:])
            raise SystemExit(f"{name}: the probe container failed ({log.returncode})")
        dest = os.path.join(capture.FIXTURES, target["out"])
        for shell in target["shells"]:
            rows = []
            for cid, (cmd, group) in zip(ids, listed):
                base = os.path.join(out_dir, shell, cid)
                row = {"group": group, "cmd": cmd}
                with open(base + ".t", encoding="ascii") as f:
                    row["at"] = int(f.read().strip())
                with open(base + ".st", encoding="ascii") as f:
                    row["status"] = int(f.read().strip())
                for key, ext in (("stdout", ".out"), ("stderr", ".err")):
                    with open(base + ext, "rb") as f:
                        data = capture.substitute(f.read(1 << 16), host_release, host_version)
                    if data:
                        row[key] = capture.text(data)
                rows.append(row)
            with open(os.path.join(dest, f"extra-{shell}.json"), "w", encoding="utf-8") as f:
                f.write("[\n")
                f.write(",\n".join(json.dumps(r, sort_keys=True) for r in rows))
                f.write("\n]\n")
            print(f"{name}: wrote {shell}", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="debian, busybox (default: both)")
    args = ap.parse_args()
    args.targets = args.targets or list(capture.TARGETS)
    if unknown := [t for t in args.targets if t not in capture.TARGETS]:
        ap.error(f"unknown target {unknown}")
    try:
        for name in args.targets:
            run_target(name, capture.TARGETS[name])
    finally:
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)


if __name__ == "__main__":
    main()
