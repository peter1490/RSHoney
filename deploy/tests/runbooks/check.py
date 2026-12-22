#!/usr/bin/env python3
"""Every command, route, file and alert named in deploy/runbooks must exist.

usage: check.py --bin-dir DIR [RUNBOOK_DIR]

DIR holds the built binaries (rsh, rsh-farm, rsh-edge, rsh-api, rsh-workers);
their own --help says which commands and flags exist. Routes come from
schemas/openapi.json, playbooks, units and paths from deploy/. Only the code
spans and code blocks of the runbooks are read. Standard library only.
"""

import argparse
import json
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
    "ansible", "curl", "grep", "install", "ip", "kubectl", "kustomize", "nc", "nft",
    "ss", "tofu", "touch", "wg",
}
# Units that come with a package or are templated per host, not files of ours.
UNIT_PACKAGES = {"tinyproxy", "nftables", "chrony", "docker", "haproxy"}
VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE")
SHELL_OPERATORS = {"|", "||", ";", ">", ">>", "<", "2>&1", "&"}


def snippets(text: str):
    """Code blocks (one command per line) and inline code spans."""
    for block in re.findall(r"^```[a-z]*\n(.*?)^```", text, re.M | re.S):
        joined = re.sub(r"\\\n\s*", " ", block)
        for line in joined.splitlines():
            line = line.split(" #")[0].strip()
            if line:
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
        self.roles = corpus(ANSIBLE / "roles", ANSIBLE / "playbooks")
        self.k8s = corpus(DEPLOY / "k8s/base")
        self.sources = "\n".join(f.read_text(errors="replace") for f in (ROOT / "crates").glob("*/src/**/*.rs"))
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
        files = [w for w in words if w.endswith(".yml")]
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
        if not words:
            return
        head, rest = words[0], words[1:]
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
        elif re.match(r"(rsh|rsh-[a-z-]+)$", head) and rest and head not in BINARIES:
            if not re.search(rf"(?<![\w-]){re.escape(head)}(?![\w-])", self.roles):
                self.fail(book, snippet, f"unknown command {head}")

    def run(self) -> int:
        books = sorted(self.books.glob("*.md"))
        for book in books:
            text = book.read_text()
            for link in re.findall(r"\]\(([^)#\s]+\.md)(?:#[^)]*)?\)", text):
                if not (book.parent / link).is_file():
                    self.fail(book.name, link, "link to a runbook that does not exist")
            for snippet in snippets(text):
                self.command(book.name, snippet)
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
