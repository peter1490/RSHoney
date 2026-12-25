"""Records hard links under fs.protected_hardlinks over SFTP, and `scp -f` with bracket
expressions, on the reference.

    lab/up.sh openssh-10.0p1
    docker exec rshlab-openssh-10-0p1-ssh-1 sh -c \
        'printf x > /srv/rsh-shared && chmod 666 /srv/rsh-shared'
    python3 -I capture_more.py <this directory>

The file under /srv is root's and writable by anyone: the one kind of another's file the kernel
lets a user link. Writes `sftp-links.json` and `scp-classes.json`; `captured_files.rs` replays
both. Takes the options of capture_files.py (`--port`, `--prepared`).
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from capture_files import (  # noqa: E402
    EXTENDED,
    LSTAT,
    OUT,
    R,
    Session,
    remote,
    s,
    scp,
)

LINK_SETUP = r"""
set -e
umask 022
rm -rf links
mkdir -p links/dir
printf own > links/own
ln -s own links/to-own
ln -s /etc/passwd links/to-passwd
cat /proc/sys/fs/protected_hardlinks
date +%s
"""

CLASS_NAMES = ["a", "b", "Z", "1", "2", "_x", "a-b", "[", "]", "{", "-", ".h", "x y"]

CLASS_SETUP = (
    "set -e\numask 022\nrm -rf cls\nmkdir cls\ncd cls\n"
    + "".join("printf %%s n > ./'%s'\n" % n for n in CLASS_NAMES)
    + "date +%s\n"
)

PATTERNS = [
    "[[:alpha:]]",
    "[[:digit:]]",
    "[![:alpha:]]",
    "[^[:alpha:]]",
    "[[:upper:]]",
    "[[:lower:]]",
    "[[:alnum:]]",
    "[[:punct:]]",
    "[[:space:]]",
    "?[[:space:]]?",
    "[[:xdigit:]]",
    "[[:word:]]",
    "[[:graph:]]",
    "[[:print:]]",
    "[[:blank:]]",
    "[[:cntrl:]]",
    "[[:alpha:][:digit:]]",
    "[1[:upper:]]",
    "[[=a=]]",
    "[[.a.]]",
    "[[.-.]]",
    "[[.hyphen.]]",
    "[[.space.]]",
    "[[.a.]-b]",
    "[a-[.b.]]",
    "[[:bogus:]]",
    "[[:alpha]",
    "[[:alpha:]",
    "[[]",
    "[]]",
    "[!]]",
    "[a-[:digit:]]",
    "[[:digit:]-z]",
    "[-a]",
    "[a-]",
    "[z-a]",
    "[[=ab=]]",
    "[[.ab.]]",
    "[\\]]",
]


def links_session():
    x = Session()
    q = x.request
    x.raw("init", 1, b"\x00\x00\x00\x03")

    def link(label, target, name):
        q(label, EXTENDED, s("hardlink@openssh.com"), s(target), s(name))
        q("lstat after " + label, LSTAT, s(name))

    link("own file", "links/own", "links/l1")
    link("own link to own", "links/to-own", "links/l2")
    link("own link to another's", "links/to-passwd", "links/l3")
    link("another's file", "/etc/passwd", "links/l4")
    link("another's unreadable file", "/etc/shadow", "links/l5")
    link("another's setuid file", "/usr/bin/passwd", "links/l6")
    link("another's writable file", "/srv/rsh-shared", "links/l7")
    link("another's symbolic link", "/bin", "links/l8")
    link("another's directory", "/etc", "links/l9")
    link("own directory", "links/dir", "links/l10")
    link("another's file onto an existing name", "/etc/passwd", "links/own")
    link("another's file into a directory not to be written", "/etc/passwd", "/etc/rsh-link")
    link("own file into a directory not to be written", "links/own", "/etc/rsh-link")
    link("another's file into a missing directory", "/etc/passwd", "nope/l11")
    link("missing target", "links/nope", "links/l12")
    link("target through a file", "links/own/x", "links/l13")
    link("device on another file system", "/dev/null", "links/l14")
    link("file on another file system", "/proc/version", "links/l15")
    link("own file onto itself", "links/own", "links/own")
    return x.end()


def class_cases():
    cases = []
    for pattern in PATTERNS:
        case = scp(
            "class " + pattern,
            "scp -f cls/" + pattern,
            [b"\0", R] * (2 * len(CLASS_NAMES) + 1),
        )
        cases.append(case)
        print(pattern, case["exit"])
    return cases


def main():
    state = remote(LINK_SETUP).split()
    protected, now = state[-2:] if len(state) > 1 else ("1", state[-1])
    links = {
        "captured_at": int(now),
        "protected_hardlinks": int(protected),
        "session": links_session(),
    }
    (OUT / "sftp-links.json").write_text(json.dumps(links, indent=1) + "\n")
    class_now = int(remote(CLASS_SETUP).split()[-1])
    classes = {"captured_at": class_now, "names": CLASS_NAMES, "cases": class_cases()}
    (OUT / "scp-classes.json").write_text(json.dumps(classes, indent=1) + "\n")
    remote("rm -rf links cls")


if __name__ == "__main__":
    main()
