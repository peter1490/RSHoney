#!/usr/bin/env python3
"""Strict loader of a Debian twin persona (twins/debian/personas/*.yaml).

    persona.py <persona.yaml> <out.json> [--slot-range 10.99.0.0/16] [--snapshot 20261220T000000Z]

Writes the validated persona, with everything the build needs resolved (the SSH banner read
from the engine persona, the packages sorted), as JSON. An unknown key, a repeated key, a bad
path or a bad name stops it. Needs PyYAML only.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import posixpath
import re
import sys

import yaml

SCHEMA = "rsh-twin-persona/1"
# The twin host's own range (deploy/twinhost, RANGE): a guest address inside it would collide.
DEFAULT_SLOT_RANGE = "10.99.0.0/16"
MAX_FILE_BYTES = 1 << 20

HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
KIND = re.compile(r"[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{1,127}")
PATH_PART = re.compile(r"[A-Za-z0-9._+@-]+")
TIMEZONE = re.compile(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*")
LOCALE = re.compile(r"[a-z]{2,3}_[A-Z]{2}\.UTF-8")
MODE = re.compile(r"0[0-7]{3}|[0-7]{4}")
SNAPSHOT = re.compile(r"[0-9]{8}T[0-9]{6}Z")
# What lib/customize.py writes, links or removes, and what the tools it runs make: a file of
# the persona there would be lost without a word, or would undo the build.
BUILD_FILES = frozenset(
    """/etc/hostname /etc/hosts /etc/localtime /etc/locale.gen /etc/locale.conf /etc/default/locale
    /etc/resolv.conf /etc/fstab /etc/machine-id /etc/systemd/network/10-cloud.network
    /etc/ssh/sshd_config.d/10-access.conf /etc/apt/sources.list /etc/apt/apt.conf.d/99mmdebstrap
    /etc/dpkg/dpkg.cfg.d/99mmdebstrap /etc/initramfs-tools/conf.d/resume /etc/initramfs-tools/conf.d/fstype
    /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/passwd- /etc/shadow- /etc/group- /etc/gshadow-
    /etc/subuid /etc/subgid /etc/subuid- /etc/subgid- /usr/sbin/policy-rc.d /root/.bash_history
    /var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/faillog /var/log/dpkg.log
    /var/log/alternatives.log /var/log/bootstrap.log /var/log/fontconfig.log /root/.cache""".split()
)
BUILD_TREES = (
    "/etc/ssh/ssh_host_", "/etc/apt/sources.list.d/", "/etc/network/", "/var/lib/apt/", "/var/cache/apt/",
    "/var/log/apt/", "/var/log/journal/", "/var/cache/debconf/", "/var/lib/dpkg/", "/var/cache/ldconfig/",
    "/var/lib/dbus/", "/var/lib/systemd/", "/var/lib/initramfs-tools/", "/root/.cache/", "/var/tmp/",
)
# Second names of places checked above (Debian's links into /usr and /run): no file through them.
ALIASES = ("/bin/", "/sbin/", "/lib/", "/lib64/", "/var/run/", "/var/lock/")
# Accounts and groups Debian's base-passwd and the packages create: a persona account must not
# take one of these names.
SYSTEM_NAMES = frozenset(
    "root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc _apt nobody "
    "nogroup sshd messagebus systemd-network systemd-timesync systemd-journal tty disk kmem dialout "
    "fax voice cdrom floppy tape sudo audio dip operator src shadow utmp video sasl plugdev staff "
    "users adm crontab".split()
)


class Invalid(Exception):
    pass


class _UniqueLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise Invalid(f"repeated key {key!r} (line {key_node.start_mark.line + 1})")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.load(fh, Loader=_UniqueLoader)


def fields(value, where, required, optional=()):
    if not isinstance(value, dict):
        raise Invalid(f"{where}: expected a mapping")
    unknown = sorted(str(k) for k in value if k not in required and k not in optional)
    if unknown:
        raise Invalid(f"{where}: unknown key(s) {', '.join(unknown)}")
    missing = sorted(k for k in required if k not in value)
    if missing:
        raise Invalid(f"{where}: missing key(s) {', '.join(missing)}")
    return value


def text(value, where, pattern=None, max_len=255, printable=True):
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise Invalid(f"{where}: expected 1..{max_len} characters of text")
    if printable and not value.isprintable():
        raise Invalid(f"{where}: control characters are not allowed")
    if pattern is not None and not pattern.fullmatch(value):
        raise Invalid(f"{where}: {value!r} is not allowed")
    return value


def number(value, where, low, high):
    if type(value) is not int or not low <= value <= high:
        raise Invalid(f"{where}: expected a whole number from {low} to {high}")
    return value


def password(value, where):
    # chpasswd reads "name:password" lines.
    return text(value, where, max_len=256)


def install_date(value, snapshot=None):
    if isinstance(value, datetime.datetime):
        stamp = value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)
    else:
        raw = text(value, "install_date")
        try:
            stamp = datetime.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        except ValueError as err:
            raise Invalid("install_date: expected 2025-11-02T10:00:00Z") from err
    now = datetime.datetime.now(datetime.timezone.utc)
    if not datetime.datetime(2023, 1, 1, tzinfo=datetime.timezone.utc) <= stamp < now:
        raise Invalid("install_date: must be in the past, 2023 or later")
    if snapshot is not None:
        # A package is dated no later than the snapshot it comes from, and no machine was
        # installed before what is installed on it was made.
        newest = datetime.datetime.strptime(text(snapshot, "snapshot", SNAPSHOT), "%Y%m%dT%H%M%SZ")
        if stamp < newest.replace(tzinfo=datetime.timezone.utc):
            raise Invalid(f"install_date: earlier than the packages, which are of the snapshot {snapshot}")
    return stamp.astimezone(datetime.timezone.utc)


def address(value, where):
    raw = text(value, where)
    try:
        ip = ipaddress.IPv4Address(raw)
    except ValueError as err:
        raise Invalid(f"{where}: {raw!r} is not an IPv4 address") from err
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
        raise Invalid(f"{where}: {raw} cannot be used here")
    return ip


def network(value, slot_range):
    fields(value, "network", ("address", "prefix", "gateway", "resolvers"))
    addr = address(value["address"], "network.address")
    prefix = number(value["prefix"], "network.prefix", 8, 30)
    gateway = address(value["gateway"], "network.gateway")
    subnet = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    if gateway not in subnet:
        raise Invalid("network.gateway: not in the subnet of network.address")
    for name, ip in (("address", addr), ("gateway", gateway)):
        if ip in (subnet.network_address, subnet.broadcast_address):
            raise Invalid(f"network.{name}: not a host address")
    if addr == gateway:
        raise Invalid("network.address: equals the gateway")
    resolvers = value["resolvers"]
    if not isinstance(resolvers, list) or not 1 <= len(resolvers) <= 3:
        raise Invalid("network.resolvers: one to three addresses")
    resolvers = [address(r, f"network.resolvers[{i}]") for i, r in enumerate(resolvers)]
    if addr in resolvers:
        raise Invalid("network.resolvers: the machine's own address")
    slots = ipaddress.ip_network(slot_range)
    for ip in (addr, gateway, *resolvers):
        if ip in slots:
            raise Invalid(f"network: {ip} is inside the twin host's slot range {slots}")
    return {
        "address": str(addr),
        "prefix": prefix,
        "gateway": str(gateway),
        "subnet": str(subnet),
        "resolvers": [str(r) for r in resolvers],
    }


def file_path(value, where):
    path = text(value, where, max_len=1024)
    if not path.startswith("/") or posixpath.normpath(path) != path or path == "/":
        raise Invalid(f"{where}: {path!r} is not a normalised absolute path")
    parts = path[1:].split("/")
    if any(p in (".", "..") or not PATH_PART.fullmatch(p) for p in parts):
        raise Invalid(f"{where}: {path!r} has a component that is not allowed")
    if parts[0] in ("proc", "sys", "dev", "run", "tmp", "boot"):
        raise Invalid(f"{where}: {path!r} is not kept, or is the build's own")
    return path


def accounts(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 32:
        raise Invalid("accounts: one to 32 accounts")
    out, names, uids = [], set(), set()
    for i, item in enumerate(value):
        where = f"accounts[{i}]"
        fields(item, where, ("name", "uid", "gecos", "shell", "groups", "password", "sudo"), ("primary_group",))
        name = text(item["name"], f"{where}.name", USER, 32)
        primary = item.get("primary_group")
        if primary is not None:
            primary = text(primary, f"{where}.primary_group", USER, 32)
        if name in SYSTEM_NAMES - {"operator"} or name in names:
            raise Invalid(f"{where}.name: {name!r} is taken")
        if name in SYSTEM_NAMES and primary is None:
            raise Invalid(f"{where}.name: {name!r} is a Debian group, give primary_group")
        uid = number(item["uid"], f"{where}.uid", 1000, 59999)
        if uid in uids:
            raise Invalid(f"{where}.uid: {uid} is taken")
        gecos = item["gecos"]
        if gecos != "":
            gecos = text(gecos, f"{where}.gecos", max_len=128)
            if ":" in gecos:
                raise Invalid(f"{where}.gecos: ':' is not allowed")
        shell = file_path(item["shell"], f"{where}.shell")
        groups = item["groups"]
        if not isinstance(groups, list):
            raise Invalid(f"{where}.groups: expected a list")
        groups = [text(g, f"{where}.groups", USER, 32) for g in groups]
        if "sudo" in groups:
            raise Invalid(f"{where}.groups: use `sudo: true`, not the group")
        if type(item["sudo"]) is not bool:
            raise Invalid(f"{where}.sudo: true or false")
        names.add(name)
        uids.add(uid)
        out.append(
            {
                "name": name,
                "uid": uid,
                "gecos": gecos,
                "shell": shell,
                "primary_group": primary,
                "groups": groups,
                "password": password(item["password"], f"{where}.password"),
                "sudo": item["sudo"],
            }
        )
    return out


def extra_files(value, account_list):
    if not isinstance(value, list) or len(value) > 256:
        raise Invalid("files: a list of at most 256 files")
    owners = {a["name"] for a in account_list} | SYSTEM_NAMES
    out, seen = [], set()
    for i, item in enumerate(value):
        where = f"files[{i}]"
        fields(item, where, ("path", "owner", "mode", "content"))
        path = file_path(item["path"], f"{where}.path")
        if path.startswith(ALIASES):
            raise Invalid(f"{where}.path: {path} goes through a link: give the path it leads to")
        if path == "/etc/motd":
            raise Invalid(f"{where}.path: {path} is made by the build: use `motd`")
        if path in BUILD_FILES or path.startswith(BUILD_TREES) or (".wants/systemd-networkd" in path):
            raise Invalid(f"{where}.path: {path} is made by the build")
        if path in seen:
            raise Invalid(f"{where}.path: {path} is given twice")
        seen.add(path)
        owner = text(item["owner"], f"{where}.owner", max_len=65)
        user, sep, group = owner.partition(":")
        group = group if sep else user
        if user not in owners or group not in owners | {a["primary_group"] for a in account_list if a["primary_group"]}:
            raise Invalid(f"{where}.owner: {owner!r} is not an account or group of this persona")
        mode = text(item["mode"], f"{where}.mode", MODE, 4)
        content = item["content"]
        if not isinstance(content, str) or len(content.encode()) > MAX_FILE_BYTES:
            raise Invalid(f"{where}.content: text of at most {MAX_FILE_BYTES} bytes")
        out.append({"path": path, "owner": f"{user}:{group}", "mode": mode, "content": content})
    for path in seen:
        if any(other != path and other.startswith(path + "/") for other in seen):
            raise Invalid(f"files: {path} is both a file and a directory")
    return out


def engine_banner(value, persona_path):
    fields(value, "ssh", ("engine_persona",), ("permit_root_login",))
    relative = text(value["engine_persona"], "ssh.engine_persona", max_len=512)
    engine = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(persona_path)), relative))
    try:
        document = load_yaml(engine)
        banner = document["identification"]["version"]
    except (OSError, yaml.YAMLError, KeyError, TypeError) as err:
        raise Invalid(f"ssh.engine_persona: cannot read the banner from {engine}: {err}") from err
    banner = text(banner, "ssh.engine_persona identification.version")
    if not banner.startswith("SSH-2.0-OpenSSH_"):
        raise Invalid(f"ssh.engine_persona: {banner!r} is not an OpenSSH banner")
    root_login = value.get("permit_root_login", "prohibit-password")
    if root_login not in ("prohibit-password", "yes", "no"):
        raise Invalid("ssh.permit_root_login: prohibit-password, yes or no")
    return banner, root_login


def resolve(path, slot_range=DEFAULT_SLOT_RANGE, snapshot=None):
    doc = load_yaml(path)
    fields(
        doc,
        "persona",
        ("schema", "kind", "host", "install_date", "network", "machine", "ssh", "accounts", "root_password", "packages"),
        ("motd", "files"),
    )
    if doc["schema"] != SCHEMA:
        raise Invalid(f"schema: expected {SCHEMA}")
    host = fields(doc["host"], "host", ("hostname", "fqdn", "timezone", "locale"))
    hostname = text(host["hostname"], "host.hostname", HOSTNAME, 63)
    fqdn = text(host["fqdn"], "host.fqdn", max_len=253)
    labels = fqdn.split(".")
    if len(labels) < 2 or labels[0] != hostname or not all(HOSTNAME.fullmatch(label) for label in labels):
        raise Invalid("host.fqdn: expected <hostname>.<domain>")
    machine = fields(doc["machine"], "machine", ("vcpus", "memory_mib", "disk_gib"), ("bandwidth_kbit",))
    account_list = accounts(doc["accounts"])
    packages = doc["packages"]
    if not isinstance(packages, list) or not packages or len(packages) > 512:
        raise Invalid("packages: a list of 1 to 512 names")
    packages = sorted({text(p, "packages", PACKAGE, 128) for p in packages})
    if "openssh-server" not in packages:
        raise Invalid("packages: openssh-server is needed, the farm logs into the VM with it")
    if any(p.startswith("linux-image") for p in packages):
        raise Invalid("packages: the build picks the kernel itself (Debian's cloud kernel)")
    motd = doc.get("motd")
    if motd is not None and (not isinstance(motd, str) or len(motd.encode()) > MAX_FILE_BYTES):
        raise Invalid("motd: text")
    banner, root_login = engine_banner(doc["ssh"], path)
    return {
        "schema": SCHEMA,
        "kind": text(doc["kind"], "kind", KIND, 32),
        "host": {
            "hostname": hostname,
            "fqdn": fqdn,
            "domain": ".".join(labels[1:]),
            "timezone": text(host["timezone"], "host.timezone", TIMEZONE, 64),
            "locale": text(host["locale"], "host.locale", LOCALE, 32),
        },
        "install_date": int(install_date(doc["install_date"], snapshot).timestamp()),
        "network": network(doc["network"], slot_range),
        "machine": {
            "vcpus": number(machine["vcpus"], "machine.vcpus", 1, 32),
            "memory_mib": number(machine["memory_mib"], "machine.memory_mib", 256, 65536),
            "disk_gib": number(machine["disk_gib"], "machine.disk_gib", 2, 512),
            "bandwidth_kbit": number(machine.get("bandwidth_kbit", 20000), "machine.bandwidth_kbit", 64, 10_000_000),
        },
        "ssh": {"banner": banner, "permit_root_login": root_login},
        "accounts": account_list,
        "root_password": password(doc["root_password"], "root_password"),
        "motd": motd,
        "files": extra_files(doc.get("files", []), account_list),
        "packages": packages,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("persona")
    parser.add_argument("out")
    parser.add_argument("--slot-range", default=DEFAULT_SLOT_RANGE)
    parser.add_argument("--snapshot", help="the packages' date: install_date may not be earlier")
    args = parser.parse_args(argv)
    try:
        resolved = resolve(args.persona, args.slot_range, args.snapshot)
    except (Invalid, OSError, yaml.YAMLError, ValueError) as err:
        print(f"persona: {err}", file=sys.stderr)
        return 1
    # Honey passwords and host data: the owner only.
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(resolved, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
