#!/usr/bin/env python3
"""Every command, script, route, file and alert named in deploy/runbooks must exist.

usage: check.py --bin-dir DIR [RUNBOOK_DIR]

DIR holds the built binaries (rsh, rsh-farm, rsh-edge, rsh-api, rsh-workers);
their own --help says which commands and flags exist. Routes come from
schemas/openapi.json; playbooks, units, scripts (with their subcommands),
compose services and paths from deploy/. Links between runbooks, their anchors
included, must resolve, and so must the paths of the repository named in the
prose. Commands are read from the code spans and code blocks only. Standard
library only.
"""

import argparse
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
DEPLOY = HERE.parent.parent
ROOT = DEPLOY.parent
ANSIBLE = DEPLOY / "ansible"

BINARIES = ("rsh", "rsh-farm", "rsh-edge", "rsh-api", "rsh-workers")
# Command names that are not ours. A command head that is in neither list and
# is followed by arguments is reported, so that a mistyped one does not slip by.
EXTERNAL = {
    "ansible", "ansible-playbook", "cargo", "curl", "docker", "grep", "install", "ip",
    "journalctl", "kubectl", "kustomize", "nats", "nc", "nft", "openssl", "python3",
    "cat", "rm", "sh", "ss", "systemctl", "tar", "tofu", "touch", "wg",
    # The operator's own machine and a cloud's (runbooks/gcp.md).
    "apt-get", "cd", "echo", "export", "for", "gcloud", "ls", "mkdir", "mv", "sha256sum", "ssh", "ssh-keygen",
    "ssh-keyscan",
}
# Guides that stand a deployment up, and the roles that deployment runs: each
# secret a role's defaults name must be named in the guide.
GUIDE_ROLES = {"gcp.md": ("base", "farm", "bastion", "twin_slots")}
# Ignored by git: what a runbook has its reader put there.
UNTRACKED = ("deploy/ansible/artifacts/",)
# What a program's name looks like: not a setting (`serial: 1`), a status or a
# piece of a document.
PROGRAM = re.compile(r"[a-z][a-z0-9_./-]*")
# Options of `docker compose exec|run|logs|up|…` that take a value.
COMPOSE_VALUE_FLAGS = {
    "--entrypoint", "-u", "--user", "-e", "--env", "-w", "--workdir", "-v", "--volume", "--name",
    "--index", "-p", "--publish", "-l", "--label", "--since", "--until", "--tail", "-n", "--timeout",
    "-t", "--wait-timeout", "--scale", "-s", "--signal",
}
# The compose file a `docker compose` without -f means here.
DEFAULT_COMPOSE = "deploy/compose/compose.yaml"
# Units that come with a package or are templated per host, not files of ours.
UNIT_PACKAGES = {"tinyproxy", "nftables", "chrony", "docker", "haproxy"}
VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE")
# Programs that take the script they run as their first argument.
INTERPRETERS = {"bash", "sh", "python3"}
# `docker compose` subcommands whose first argument names a service.
SERVICE_COMMANDS = {"exec", "logs", "run", "stop", "start", "restart", "up", "ps", "kill"}
SHELL_OPERATORS = {"|", "||", ";", ">", ">>", "<", "2>&1", "&"}


def snippets(text: str):
    """Code blocks (one command per line) and inline code spans."""
    for language, block in re.findall(r"^```([a-z]*)\n(.*?)^```", text, re.M | re.S):
        # Not commands: a diagram, or the content of a file.
        if language in ("hcl", "text"):
            continue
        joined = re.sub(r"\\\n\s*", " ", block)
        # An inline script (`-c '` alone on its line, to a line that starts with
        # the closing quote) is an argument of that command, not commands.
        joined = re.sub(r"-c '\n(?:(?!').*\n)*'", lambda m: " ".join(m[0].split("\n")), joined)
        for line in joined.splitlines():
            line = line.split(" #")[0].strip()
            if line and not line.startswith("#"):
                yield line
    prose = re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)
    for span in re.findall(r"`([^`]+)`", prose):
        yield " ".join(span.split())


def corpus(*roots: pathlib.Path) -> str:
    out = []
    for root in roots:
        for f in sorted(root.rglob("*")):
            if f.is_file() and "__pycache__" not in f.parts:
                out.append(f"{f.relative_to(DEPLOY)}\n" + f.read_text(errors="replace"))
    return "\n".join(out)


class Checker:
    def __init__(self, bin_dir: pathlib.Path, books: pathlib.Path):
        self.bin_dir = bin_dir
        self.books = books
        api = json.loads((ROOT / "schemas/openapi.json").read_text())
        self.routes = [
            (re.sub(r"\{[^}]*\}", "{}", path), {m.upper() for m in ops})
            for path, ops in api["paths"].items()
        ]
        self.operations = {op["operationId"] for ops in api["paths"].values() for op in ops.values()}
        self.roles = corpus(ANSIBLE / "roles", ANSIBLE / "playbooks")
        self.k8s = corpus(DEPLOY / "k8s/base")
        self.sources = "\n".join(f.read_text(errors="replace") for f in (ROOT / "crates").glob("*/src/**/*.rs"))
        # The variables the scripts of deploy/ read count as well.
        self.sources += "\n".join(f.read_text(errors="replace") for f in DEPLOY.rglob("*.sh") if f.is_file())
        self.alerts = set(re.findall(r"alert:\s*(\S+)", self.k8s))
        self.checks = set(
            subprocess.run([str(DEPLOY / "validate.sh"), "--list"], capture_output=True, text=True, check=True)
            .stdout.split()
        )
        self.help_cache: dict[tuple[str, ...], str | None] = {}
        self.bad: list[str] = []
        self.seen = 0

    def fail(self, book: str, snippet: str, why: str) -> None:
        self.bad.append(f"{book}: `{snippet}`: {why}")

    def help(self, argv: tuple[str, ...]) -> str | None:
        if argv not in self.help_cache:
            exe = self.bin_dir / argv[0]
            r = subprocess.run([str(exe), *argv[1:], "--help"], capture_output=True, text=True, timeout=60)
            self.help_cache[argv] = r.stdout + r.stderr if r.returncode == 0 else None
        return self.help_cache[argv]

    def binary(self, book: str, snippet: str, words: list[str]) -> None:
        """Subcommands, flags and arguments, as the binary's own --help lists them."""
        chain, i = (words[0],), 1
        top = self.help(chain)
        if top is None:
            return self.fail(book, snippet, f"{words[0]} --help failed")
        while i < len(words) and words[i] not in SHELL_OPERATORS:
            word, text = words[i], self.help(chain) or ""
            known = text + top
            i += 1
            if word.startswith("-") and len(word) > 1:
                flag = word.split("=")[0]
                if not re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", known):
                    self.fail(book, snippet, f"{' '.join(chain)} has no flag {flag}")
                elif "=" not in word and re.search(rf"(?<![\w-]){re.escape(flag)}(, --[a-z0-9-]+)? <", known):
                    self.value(book, snippet, flag, words[i] if i < len(words) else "", text)
                    i += 1  # the flag's value
                continue
            listed = re.search(r"^Commands:\n((?:  .*\n|\s*\n)+)", text, re.M)
            names = set(re.findall(r"^  ([a-z][a-z0-9-]*)", listed[1], re.M)) if listed else set()
            if word in names:
                chain = (*chain, word)
                continue
            # Arguments, per the usage line, besides options and subcommands.
            usage = re.search(r"^Usage: (.*)$", text, re.M)
            arguments = re.sub(r"\[OPTIONS\]|\[COMMAND\]|<COMMAND>", "", usage[1]) if usage else ""
            if not re.search(r"[<\[][A-Z]", arguments):
                what = "subcommand" if names else "subcommand or argument"
                return self.fail(book, snippet, f"{' '.join(chain)} has no {what} {word}")

    def value(self, book: str, snippet: str, flag: str, value: str, text: str) -> None:
        """A value of a flag whose help is nothing but the list of its values."""
        described = re.search(rf"^\s+(?:-\w, )?{re.escape(flag)} <\w+>\s+(\S.*)$", text, re.M)
        listed = re.fullmatch(r"((?:[a-z_.]+, )+[a-z_.]+) or ([a-z_.]+)", described[1].strip()) if described else None
        if listed and not value.startswith("<") and value not in {*listed[1].split(", "), listed[2]}:
            self.fail(book, snippet, f"{flag} has no value {value or '(none)'}")

    def route(self, book: str, snippet: str, verb: str | None, path: str) -> None:
        wanted = re.sub(r"\{[^}]*\}|<[^>]*>", "{}", path.split("?")[0].rstrip(".,"))
        found = [verbs for p, verbs in self.routes if p == wanted]
        if not found:
            self.fail(book, snippet, f"no route {wanted}")
        elif verb and verb not in found[0]:
            self.fail(book, snippet, f"{wanted} has no {verb}")

    def playbook(self, book: str, snippet: str, words: list[str]) -> None:
        inventories = [words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-i", "--inventory")]
        for inventory in inventories:
            if not inventory.startswith("<") and not (ANSIBLE / inventory).exists():
                self.fail(book, snippet, f"{inventory} does not exist")
        files = [w for i, w in enumerate(words)
                 if w.endswith(".yml") and (i == 0 or words[i - 1] not in ("-i", "--inventory"))]
        if not files:
            return self.fail(book, snippet, "no playbook named")
        path = ANSIBLE / files[0]
        if not path.is_file():
            return self.fail(book, snippet, f"{files[0]} does not exist")
        text = path.read_text()
        for i, word in enumerate(words):
            if word != "-e" or i + 1 >= len(words):
                continue
            value = words[i + 1]
            if value.startswith("{"):
                pairs = re.findall(r'"([a-z_]+)"\s*:\s*("[^"]*")?', value)
                pairs = [(k, v.strip('"')) for k, v in pairs]
            else:
                pairs = [tuple(value.split("=", 1))] if "=" in value else []
            for key, val in pairs:
                if not re.search(rf"\b{key}\b", text):
                    self.fail(book, snippet, f"{files[0]} reads no variable {key}")
                elif key.endswith("_scope") and re.fullmatch(r"[a-z]+", val) and f"'{val}'" not in text:
                    self.fail(book, snippet, f"{key} has no value {val}")

    def unit(self, book: str, snippet: str, unit: str) -> None:
        stem = unit.removesuffix(".service").removesuffix(".timer").removesuffix(".socket")
        if stem in UNIT_PACKAGES:
            return
        if not re.search(rf"(?<![\w-]){re.escape(stem)}(\.service|\.timer|\.socket)", self.roles):
            self.fail(book, snippet, f"no role installs a unit {stem}")

    def path(self, book: str, snippet: str, path: str) -> None:
        if path.startswith(("/api/",)):
            return self.route(book, snippet, None, path)
        if re.match(r"/(etc|var|usr|opt|run|srv)/", path):
            # A path on a host: some role, template or default must name it or
            # the directory it is in.
            probe = pathlib.PurePosixPath(path.split("<")[0].rstrip("/"))
            names = [str(probe)] + [str(p) for p in probe.parents if len(p.parts) > 3]
            installed = any(n in self.roles for n in names)
            if not installed and probe.name not in self.roles:
                self.fail(book, snippet, f"no role knows {path}")

    def script(self, book: str, snippet: str, script: str, rest: list[str]) -> None:
        """A script run by its path: it exists, is executable and knows the
        subcommand given."""
        file = ROOT / script
        if not file.is_file():
            return self.fail(book, snippet, f"{script} does not exist")
        if not os.access(file, os.X_OK):
            return self.fail(book, snippet, f"{script} is not executable")
        text = file.read_text(errors="replace")
        # `case "$ACTION" in a | b) ...`: the first arm lists the subcommands.
        arms = set()
        if m := re.search(r'^case "\$(?:1|ACTION|CMD|cmd|command)" in ([a-z0-9| -]+)\)', text, re.M):
            arms = {a.strip() for a in m[1].split("|")}
        for block in re.findall(r'^case "?\$\{?(?:1|ACTION|CMD|cmd|command)\}?"? in\n(.*?)^esac', text, re.M | re.S):
            for arm in re.findall(r"^  ([a-z][a-z0-9| -]*)\)", block, re.M):
                arms.update(a.strip() for a in arm.split("|"))
        if arms and rest and not rest[0].startswith(("-", "<")) and rest[0] not in arms:
            self.fail(book, snippet, f"{script} has no command {rest[0]}")

    def compose(self, book: str, snippet: str, words: list[str]) -> None:
        """`docker compose -f FILE ... COMMAND SERVICE`: the file, the profile
        and the service exist."""
        files, profiles, i = [], [], 0
        while i < len(words) and words[i].startswith("-"):
            if words[i] in ("-f", "--file") and i + 1 < len(words):
                files.append(words[i + 1])
            elif words[i] == "--profile" and i + 1 < len(words):
                profiles.append(words[i + 1])
            i += 2 if words[i] in ("-f", "--file", "--profile", "-p", "--project-name", "--env-file") else 1
        if not files:
            files = [DEFAULT_COMPOSE]
        text = ""
        for name in files:
            if name.startswith("<"):
                return
            if not (ROOT / name).is_file():
                return self.fail(book, snippet, f"{name} does not exist")
            text += (ROOT / name).read_text()
        services = set()
        block = re.search(r"^services:\n((?:[ #].*\n|\n)+)", text, re.M)
        if block:
            services = set(re.findall(r"^  ([a-z0-9][a-z0-9_.-]*):", block[1], re.M))
        declared = set()
        for listed in re.findall(r"profiles: \[([^\]]*)\]", text):
            declared.update(p.strip() for p in listed.split(","))
        for profile in profiles:
            if profile not in declared:
                self.fail(book, snippet, f"no compose profile {profile}")
        rest = words[i:]
        if not rest or rest[0] not in SERVICE_COMMANDS:
            return
        command, args, j = rest[0], rest[1:], 0
        while j < len(args) and args[j] not in SHELL_OPERATORS:
            word = args[j]
            j += 1
            if word.startswith("-"):
                j += word in COMPOSE_VALUE_FLAGS and not (command == "logs" and word == "-t")
                continue
            if word.startswith(("<", "$")):
                return
            if word not in services:
                return self.fail(book, snippet, f"no compose service {word}")
            if command in ("exec", "run"):
                # What follows is the command inside the service.
                if command == "exec" and j < len(args) and word in self.distroless(text):
                    self.inside(book, snippet, word, args[j])
                return

    def distroless(self, compose: str) -> set[str]:
        """The services that run RSHoney's own image: it has no shell and no tools."""
        blocks = re.split(r"^  (?=[a-z0-9][a-z0-9_.-]*:$)", compose, flags=re.M)
        return {b.split(":", 1)[0] for b in blocks if "\n    <<: *rsh\n" in b}

    def inside(self, book: str, snippet: str, where: str, program: str) -> None:
        if not program.startswith("-") and program.rsplit("/", 1)[-1] not in BINARIES:
            self.fail(book, snippet, f"the image of {where} has RSHoney's binaries only, no {program}")

    def anchors(self, book: pathlib.Path) -> set[str]:
        """The heading anchors of a runbook, as GitHub writes them."""
        text = re.sub(r"^```.*?^```", "", book.read_text(), flags=re.M | re.S)
        out = set()
        for heading in re.findall(r"^#{1,6} (.+?)\s*$", text, re.M):
            slug = re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
            out.add(slug)
        return out

    def command(self, book: str, snippet: str) -> None:
        for part in re.split(r"\s+&&\s+", snippet):
            self.one(book, snippet, part)

    def one(self, book: str, snippet: str, part: str) -> None:
        m = re.match(rf"^({'|'.join(VERBS)})\s+(/api/\S+)", part)
        if m:
            self.seen += 1
            return self.route(book, snippet, m[1], m[2])
        if part.startswith("/"):
            self.seen += 1
            head = part.split()[0]
            self.path(book, snippet, head)
            return
        if re.fullmatch(r"Rsh[A-Z][A-Za-z]+", part):
            self.seen += 1
            if part not in self.alerts:
                self.fail(book, snippet, "no such alert rule")
            return
        try:
            words = shlex.split(part.replace("…", "x"), posix=True)
        except ValueError:
            return
        # `NAME=value command ...`: the variable must be one the code reads.
        while len(words) > 1 and (m := re.match(r"(RSH_[A-Z0-9_]+)=", words[0])):
            if m[1] not in self.sources:
                self.fail(book, snippet, f"no crate reads {m[1]}")
            words = words[1:]
        if words[:1] == ["sudo"]:
            words = words[1:]
        if not words:
            return
        head, rest = words[0], words[1:]
        # A file of the repository named anywhere in a command must exist.
        # `deploy/rsh-…` after kubectl names a Deployment, and the .env files are
        # made at set-up.
        for word in words if head != "kubectl" else []:
            if (re.fullmatch(r"(deploy|crates|schemas)/[\w./-]+", word) and not word.endswith("/.env")
                    and not word.startswith(UNTRACKED) and not (ROOT / word).exists()):
                self.fail(book, snippet, f"{word} does not exist")
        if head in INTERPRETERS and rest and rest[0].endswith((".py", ".sh")):
            # `python3 deploy/zones/zonectl.py check`: the script must exist;
            # its own arguments are checked as if it were called directly.
            script = rest[0]
            if script.startswith("deploy/") and not (ROOT / script).is_file():
                return self.fail(book, snippet, f"{script} does not exist")
            head, rest = script, rest[1:]
            if head.endswith("zonectl.py"):
                head = "zonectl.py"
        elif head.startswith(("deploy/", "./deploy/")) and head.endswith((".sh", ".py")):
            self.seen += 1
            self.script(book, snippet, head.removeprefix("./"), rest)
            if not head.endswith("validate.sh"):
                return
        if head.endswith((".yml", ".yaml")) and "/" not in head and rest:
            self.seen += 1
            if not (ANSIBLE / "playbooks" / head).is_file():
                self.fail(book, snippet, f"no playbook {head}")
            return
        if head == "docker" and rest[:1] == ["compose"]:
            self.seen += 1
            return self.compose(book, snippet, rest[1:])
        if head == "rsh" and rest[:1] == ["api"] and len(rest) > 1 and not rest[1].startswith(("-", "<")):
            if rest[1] not in self.operations:
                self.fail(book, snippet, f"the contract has no operation {rest[1]}")
        if head in BINARIES and rest:
            self.seen += 1
            self.binary(book, snippet, words)
        elif head == "ansible-playbook":
            self.seen += 1
            self.playbook(book, snippet, rest)
        elif head in ("systemctl", "journalctl"):
            self.seen += 1
            units = []
            if head == "systemctl":
                # `systemctl [options] VERB unit…`; the word after -s or -n is its value.
                words_left = [w for i, w in enumerate(rest)
                              if not w.startswith("-") and (i == 0 or rest[i - 1] not in ("-s", "--signal", "-n"))]
                units = words_left[1:]
            units += [rest[i + 1] for i, w in enumerate(rest[:-1]) if w == "-u"]
            for unit in units:
                self.unit(book, snippet, unit)
        elif head.endswith("validate.sh"):
            self.seen += 1
            for name in rest:
                if not name.startswith("-") and name not in self.checks:
                    self.fail(book, snippet, f"validate.sh has no check {name}")
        elif head == "zonectl.py":
            self.seen += 1
            tool = (DEPLOY / "zones/zonectl.py").read_text()
            if rest and f'"{rest[0]}"' not in tool:
                self.fail(book, snippet, f"zonectl.py has no command {rest[0]}")
        elif head == "kubectl":
            for word in rest:
                m = re.match(r"(?:deploy|sts|svc)/(\S+)", word)
                if m and f"name: {m[1]}" not in self.k8s:
                    self.fail(book, snippet, f"no object {m[1]} in k8s/base")
            if "exec" in rest and "--" in rest[:-1] and any("rsh-" in w for w in rest[: rest.index("--")]):
                self.inside(book, snippet, "an rsh pod", rest[rest.index("--") + 1])
        elif re.match(r"(rsh|rsh-[a-z-]+)$", head) and rest and head not in BINARIES:
            if not re.search(rf"(?<![\w-]){re.escape(head)}(?![\w-])", self.roles):
                self.fail(book, snippet, f"unknown command {head}")
        elif (rest and PROGRAM.fullmatch(head) and head not in EXTERNAL
                and not head.startswith("deploy/") and not head.endswith((".py", ".sh"))):
            self.fail(book, snippet, f"unknown command {head}")

    def secrets(self, book: str, text: str, roles: tuple[str, ...]) -> None:
        refs = []
        for role in roles:
            defaults = ANSIBLE / "roles" / role / "defaults/main.yml"
            refs += re.findall(r'^\w+_ref:\s*"([^"]+)"', defaults.read_text(), re.M)
        if not refs:
            self.fail(book, "*_ref", "no role default names a secret: this check lost sight of them")
        for ref in refs:
            path = ref.replace("{{ inventory_hostname }}", "<host>")
            self.seen += 1
            if f"`{path}`" not in text:
                self.fail(book, path, "a role of this deployment reads this secret and the guide does not name it")

    def gcloud_login(self, book: str, text: str) -> None:
        """A guide logs gcloud in before its first other gcloud command."""
        blocks = "\n".join(re.findall(r"^```sh\n(.*?)^```", text, re.M | re.S))
        used = re.search(r"^gcloud (?!auth )", blocks, re.M)
        login = re.search(r"^gcloud auth login\b", blocks, re.M)
        self.seen += 1
        if used and not (login and login.start() < used.start()):
            self.fail(book, "gcloud auth login", "gcloud commands come before gcloud is logged in")

    def run(self) -> int:
        books = sorted(self.books.glob("*.md"))
        for book in books:
            text = book.read_text()
            for link, anchor in re.findall(r"\]\(([^)#\s]*\.md)?(?:#([^)\s]*))?\)", text):
                if not link and not anchor:
                    continue
                target = book.parent / link if link else book
                if not target.is_file():
                    self.fail(book.name, link, "link to a runbook that does not exist")
                elif anchor and anchor not in self.anchors(target):
                    self.fail(book.name, f"{link}#{anchor}", "no such heading")
            for snippet in snippets(text):
                self.command(book.name, snippet)
            if book.name in GUIDE_ROLES:
                self.secrets(book.name, text, GUIDE_ROLES[book.name])
                self.gcloud_login(book.name, text)
            prose = re.sub(r"^```.*?^```|`[^`]*`|\]\([^)]*\)", " ", text, flags=re.M | re.S)
            for path in re.findall(r"(?<![\w/.-])(?:deploy|crates|schemas)/[\w./-]*[\w/]", prose):
                self.seen += 1
                if not path.endswith("/.env") and not (ROOT / path).exists():
                    self.fail(book.name, path, "no such file or directory")
        self.bad = list(dict.fromkeys(self.bad))
        for line in self.bad:
            print(f"FAIL {line}")
        print(f"{len(books)} runbooks, {self.seen} commands, routes and alerts checked, {len(self.bad)} problems")
        return 1 if self.bad else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", required=True, type=pathlib.Path)
    ap.add_argument("books", nargs="?", type=pathlib.Path, default=DEPLOY / "runbooks")
    args = ap.parse_args()
    missing = [b for b in BINARIES if not (args.bin_dir / b).is_file()]
    if missing:
        print(f"binaries missing in {args.bin_dir}: {', '.join(missing)}")
        return 77
    return Checker(args.bin_dir, args.books).run()


if __name__ == "__main__":
    sys.exit(main())
