"""miniyaml — the YAML subset RSHoney's deployment tooling reads and writes.

zonectl.py prefers PyYAML when it is installed. Without it (a bare Python 3
on an operator laptop or in CI), this module reads the subset of YAML used by
deploy/zones/*.yaml, the generated manifests and `kustomize build` output, and
writes the generated manifests deterministically (the same bytes whether or
not PyYAML is present).

Supported: block mappings and sequences (sequences may sit at their parent
key's indentation), flow mappings and sequences, plain / single-quoted /
double-quoted scalars (also folded over several lines), literal and folded
block scalars with chomping indicators, comments, multi-document streams.
Not supported, refused with an error: anchors, aliases, tags, complex keys,
tabs for indentation.
"""

from __future__ import annotations

import json
import re

__all__ = ["YAMLError", "safe_load", "safe_load_all", "dump", "dump_all"]


class YAMLError(ValueError):
    """Input outside the supported subset, or malformed."""


_INT = re.compile(r"^[-+]?(0|[1-9][0-9_]*)$")
_HEX = re.compile(r"^0x[0-9a-fA-F]+$")
_OCT = re.compile(r"^0o[0-7]+$")
_FLOAT = re.compile(r"^[-+]?(\.[0-9]+|[0-9][0-9_]*(\.[0-9_]*)?)([eE][-+]?[0-9]+)?$")


def _resolve_plain(s: str):
    if s in ("", "~", "null", "Null", "NULL"):
        return None
    # YAML 1.1 booleans, as PyYAML's safe_load resolves them, so that both
    # readers give the same data.
    if s in ("true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON"):
        return True
    if s in ("false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"):
        return False
    if _INT.match(s):
        return int(s.replace("_", ""))
    if _HEX.match(s):
        return int(s, 16)
    if _OCT.match(s):
        return int(s[2:], 8)
    if _FLOAT.match(s) and any(c.isdigit() for c in s):
        return float(s.replace("_", ""))
    if s.lower() in (".inf", "+.inf"):
        return float("inf")
    if s.lower() == "-.inf":
        return float("-inf")
    if s[:1] in ("&", "*", "!", "|", ">", "%", "@", "`"):
        raise YAMLError(f"unsupported YAML construct: {s!r}")
    return s


def _strip_comment(text: str) -> str:
    """Removes a trailing comment, respecting quotes."""
    q = None
    i = 0
    while i < len(text):
        c = text[i]
        if q:
            if q == '"' and c == "\\":
                i += 2
                continue
            if c == q:
                if q == "'" and i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                q = None
        else:
            if c in ("'", '"') and (i == 0 or text[i - 1] in " \t[{,:"):
                q = c
            elif c == "#" and (i == 0 or text[i - 1] in " \t"):
                return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _unquote_double(s: str) -> str:
    try:
        return json.loads('"' + s.replace("\t", "\\t") + '"')
    except json.JSONDecodeError:
        # YAML escapes outside JSON's set.
        out = s.replace("\\/", "/").replace("\\ ", " ").replace("\\0", "\0").replace("\\e", "\x1b")
        try:
            return json.loads('"' + out + '"')
        except json.JSONDecodeError as e:
            raise YAMLError(f"bad double-quoted scalar: {s!r}") from e


def _find_close_quote(text: str, start: int) -> int:
    q = text[start]
    i = start + 1
    while i < len(text):
        c = text[i]
        if q == '"' and c == "\\":
            i += 2
            continue
        if c == q:
            if q == "'" and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            return i
        i += 1
    return -1


def _scalar_from_quoted(text: str):
    if text[0] == '"':
        return _unquote_double(text[1:-1])
    return text[1:-1].replace("''", "'")


# ----------------------------------------------------------------- flow parsing


class _Flow:
    def __init__(self, text: str):
        self.t = text
        self.i = 0

    def ws(self):
        while self.i < len(self.t) and self.t[self.i] in " \t\n":
            self.i += 1

    def parse(self):
        self.ws()
        v = self.value()
        self.ws()
        if self.i != len(self.t):
            raise YAMLError(f"trailing characters in flow value: {self.t[self.i:]!r}")
        return v

    def value(self):
        self.ws()
        if self.i >= len(self.t):
            return None
        c = self.t[self.i]
        if c == "{":
            return self.mapping()
        if c == "[":
            return self.sequence()
        if c in ("'", '"'):
            end = _find_close_quote(self.t, self.i)
            if end < 0:
                raise YAMLError(f"unterminated quote in {self.t!r}")
            v = _scalar_from_quoted(self.t[self.i:end + 1])
            self.i = end + 1
            return v
        start = self.i
        while self.i < len(self.t):
            c = self.t[self.i]
            if c in ",]}":
                break
            if c == ":" and (self.i + 1 >= len(self.t) or self.t[self.i + 1] in " ,]}"):
                break
            self.i += 1
        return _resolve_plain(self.t[start:self.i].strip())

    def mapping(self):
        self.i += 1
        out = {}
        while True:
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == "}":
                self.i += 1
                return out
            key = self.value()
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == ":":
                self.i += 1
                val = self.value()
            else:
                val = None
            if not isinstance(key, (str, int, bool)) and key is not None:
                raise YAMLError("complex keys are not supported")
            out[key] = val
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == ",":
                self.i += 1
                continue
            if self.i < len(self.t) and self.t[self.i] == "}":
                self.i += 1
                return out
            raise YAMLError(f"expected , or }} in {self.t!r}")

    def sequence(self):
        self.i += 1
        out = []
        while True:
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == "]":
                self.i += 1
                return out
            out.append(self.value())
            self.ws()
            if self.i < len(self.t) and self.t[self.i] == ",":
                self.i += 1
                continue
            if self.i < len(self.t) and self.t[self.i] == "]":
                self.i += 1
                return out
            raise YAMLError(f"expected , or ] in {self.t!r}")


def _balanced(text: str) -> bool:
    depth = 0
    i = 0
    while i < len(text):
        c = text[i]
        # A quote opens a quoted scalar only where a scalar starts; inside a
        # plain scalar ("agent's") it is an ordinary character.
        if c in ("'", '"') and text[:i].rstrip()[-1:] in ("", "[", "{", ",", ":"):
            end = _find_close_quote(text, i)
            if end < 0:
                return False
            i = end + 1
            continue
        if c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        i += 1
    return depth <= 0


# ----------------------------------------------------------------- block parsing


class _Parser:
    def __init__(self, lines: list[str]):
        for n, ln in enumerate(lines, 1):
            body = ln.lstrip(" ")
            if body.startswith("\t"):
                raise YAMLError(f"line {n}: tab indentation")
        self.lines = lines
        self.i = 0

    # helpers
    def _skip(self):
        while self.i < len(self.lines):
            s = self.lines[self.i].strip()
            if s and not s.startswith("#"):
                return
            self.i += 1

    def _indent(self, idx: int) -> int:
        ln = self.lines[idx]
        return len(ln) - len(ln.lstrip(" "))

    def _text(self, idx: int) -> str:
        return _strip_comment(self.lines[idx].strip())

    @staticmethod
    def _is_seq(text: str) -> bool:
        return text == "-" or text.startswith("- ")

    @staticmethod
    def _key_split(text: str):
        """Returns (key, rest) if `text` is a mapping entry, else None."""
        if not text or text[0] in "[{":
            return None
        if text[0] in ("'", '"'):
            end = _find_close_quote(text, 0)
            if end < 0:
                return None
            after = text[end + 1:]
            if after.startswith(":") and (len(after) == 1 or after[1] == " "):
                return _scalar_from_quoted(text[:end + 1]), after[1:].strip()
            return None
        if text.startswith("? "):
            raise YAMLError("complex keys are not supported")
        m = re.match(r"^([^#'\"][^#]*?):(?: |$)", text)
        if not m:
            return None
        key = m.group(1).rstrip()
        if any(c in key for c in "{}[]"):
            return None
        return _resolve_plain(key) if key not in ("",) else None, text[m.end():].strip()

    def parse_document(self):
        self._skip()
        if self.i >= len(self.lines):
            return None
        v = self.node(self._indent(self.i))
        self._skip()
        if self.i < len(self.lines):
            raise YAMLError(f"line {self.i + 1}: unexpected content {self.lines[self.i].strip()!r}")
        return v

    def node(self, indent: int):
        self._skip()
        if self.i >= len(self.lines):
            return None
        text = self._text(self.i)
        if self._is_seq(text):
            return self.seq(self._indent(self.i))
        if self._key_split(text) is not None:
            return self.mapping(self._indent(self.i))
        return self.inline(self._text(self.i), self._indent(self.i), first_consumed=False)

    def inline(self, rest: str, parent_indent: int, first_consumed: bool = True):
        """Value written after `key:` or `- ` (or alone on a line)."""
        if not first_consumed:
            self.i += 1
        if rest.startswith(("|", ">")):
            return self.block_scalar(rest, parent_indent)
        if rest.startswith(("&", "*", "!")):
            raise YAMLError(f"line {self.i}: anchors, aliases and tags are not supported")
        if rest.startswith(("[", "{")):
            buf = rest
            while not _balanced(buf):
                if self.i >= len(self.lines):
                    raise YAMLError("unterminated flow collection")
                buf += " " + self._text(self.i)
                self.i += 1
            return _Flow(buf).parse()
        if rest.startswith(("'", '"')):
            buf = rest
            while _find_close_quote(buf, 0) < 0:
                if self.i >= len(self.lines):
                    raise YAMLError("unterminated quoted scalar")
                nxt = self.lines[self.i].strip()
                buf = buf + ("\n" if not nxt else " ") + nxt
                self.i += 1
            end = _find_close_quote(buf, 0)
            tail = _strip_comment(buf[end + 1:]).strip()
            if tail:
                raise YAMLError(f"unexpected text after quoted scalar: {tail!r}")
            raw = buf[:end + 1]
            if raw[0] == '"':
                raw = re.sub(r" *\n *", "\n", raw)
                raw = re.sub(r"(?<!\n)\n(?!\n)", " ", raw).replace("\n\n", "\n")
            return _scalar_from_quoted(raw)
        # Plain scalar, possibly continued on more-indented lines.
        parts = [rest]
        while self.i < len(self.lines):
            s = self.lines[self.i].strip()
            if not s or s.startswith("#"):
                break
            if self._indent(self.i) <= parent_indent:
                break
            t = self._text(self.i)
            if self._is_seq(t) or self._key_split(t) is not None:
                break
            parts.append(t)
            self.i += 1
        return _resolve_plain(" ".join(parts))

    def block_scalar(self, header: str, parent_indent: int) -> str:
        m = re.fullmatch(r"([|>])([-+]?)([1-9]?)([-+]?)", header.split(" #")[0].strip())
        if not m:
            raise YAMLError(f"bad block scalar header {header!r}")
        style = m.group(1)
        chomp = m.group(2) or m.group(4)
        explicit = int(m.group(3)) if m.group(3) else None
        raw: list[str] = []
        content_indent = parent_indent + explicit if explicit else None
        while self.i < len(self.lines):
            ln = self.lines[self.i]
            if ln.strip() == "":
                raw.append("")
                self.i += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if content_indent is None:
                if ind <= parent_indent:
                    break
                content_indent = ind
            if ind < content_indent:
                break
            raw.append(ln[content_indent:])
            self.i += 1
        # Trailing blank lines belong to chomping.
        trailing = 0
        while raw and raw[-1] == "":
            raw.pop()
            trailing += 1
        if style == "|":
            body = "\n".join(raw)
        else:
            out = []
            prev_more = False
            for idx, ln in enumerate(raw):
                more = ln.startswith(" ")
                if idx == 0:
                    out.append(ln)
                elif ln == "":
                    out.append("\n")
                elif more or prev_more:
                    out.append("\n" + ln)
                elif out and out[-1].endswith("\n"):
                    out.append(ln)
                else:
                    out.append(" " + ln)
                prev_more = more
            body = "".join(out)
        if not raw:
            return ""
        if chomp == "-":
            return body
        if chomp == "+":
            return body + "\n" * (1 + trailing)
        return body + "\n"

    def mapping(self, indent: int) -> dict:
        out: dict = {}
        while True:
            self._skip()
            if self.i >= len(self.lines) or self._indent(self.i) != indent:
                break
            text = self._text(self.i)
            if self._is_seq(text):
                break
            kv = self._key_split(text)
            if kv is None:
                raise YAMLError(f"line {self.i + 1}: expected 'key: value', got {text!r}")
            key, rest = kv
            if key in out:
                raise YAMLError(f"line {self.i + 1}: duplicate key {key!r}")
            self.i += 1
            if rest == "":
                self._skip()
                if self.i < len(self.lines):
                    nind = self._indent(self.i)
                    ntext = self._text(self.i)
                    if nind > indent:
                        out[key] = self.node(nind)
                        continue
                    if nind == indent and self._is_seq(ntext):
                        out[key] = self.seq(indent)
                        continue
                out[key] = None
            else:
                out[key] = self.inline(rest, indent)
        return out

    def seq(self, indent: int) -> list:
        out: list = []
        while True:
            self._skip()
            if self.i >= len(self.lines) or self._indent(self.i) != indent:
                break
            line = self.lines[self.i]
            text = self._text(self.i)
            if not self._is_seq(text):
                break
            rest = text[1:].lstrip(" ")
            offset = indent + (len(text) - len(rest))
            if rest == "":
                self.i += 1
                self._skip()
                if self.i < len(self.lines) and self._indent(self.i) > indent:
                    out.append(self.node(self._indent(self.i)))
                else:
                    out.append(None)
                continue
            if self._is_seq(rest) or self._key_split(rest) is not None:
                # Re-read the item as a block starting at its own column.
                self.lines[self.i] = " " * offset + line.lstrip(" ")[len(text) - len(rest):]
                out.append(self.node(offset))
                continue
            out.append(self.inline(rest, indent, first_consumed=False))
        return out


def _documents(text: str) -> list[list[str]]:
    docs: list[list[str]] = []
    cur: list[str] = []
    started = False
    for ln in text.splitlines():
        stripped = _strip_comment(ln)
        if stripped == "---" or stripped.startswith("--- "):
            if stripped.startswith("--- ") and stripped[4:].strip():
                raise YAMLError("content on a document marker line is not supported")
            if started or any(x.strip() and not x.strip().startswith("#") for x in cur):
                docs.append(cur)
            cur = []
            started = True
            continue
        if stripped == "...":
            continue
        if ln.startswith("%"):
            raise YAMLError("directives are not supported")
        cur.append(ln.rstrip("\r"))
    docs.append(cur)
    return docs


def safe_load_all(text: str):
    for lines in _documents(text):
        yield _Parser(lines).parse_document()


def safe_load(text: str):
    docs = list(safe_load_all(text))
    non_empty = [d for d in docs if d is not None]
    if len(non_empty) > 1:
        raise YAMLError("expected a single document")
    return non_empty[0] if non_empty else None


# ----------------------------------------------------------------- writing

_PLAIN_OK = re.compile(r"^[A-Za-z0-9_./=+-][A-Za-z0-9_./=+ -]*$")
_RESERVED = {"y", "n", "yes", "no", "on", "off", "true", "false", "null", "~", ""}


def _scalar(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v)
    s = str(v)
    if (_PLAIN_OK.match(s) and s.lower() not in _RESERVED and s == s.strip()
            and not s.startswith(("-", "+", ".")) and _resolve_plain(s) == s):
        return s
    return json.dumps(s, ensure_ascii=False)


def _emit(v, indent: int, out: list[str]) -> None:
    pad = " " * indent
    if isinstance(v, dict):
        for k, val in v.items():
            key = _scalar(k)
            if isinstance(val, dict) and val:
                out.append(f"{pad}{key}:")
                _emit(val, indent + 2, out)
            elif isinstance(val, list) and val:
                out.append(f"{pad}{key}:")
                _emit(val, indent, out)
            else:
                out.append(f"{pad}{key}: {_inline(val)}")
    elif isinstance(v, list):
        for item in v:
            if isinstance(item, dict) and item:
                sub: list[str] = []
                _emit(item, indent + 2, sub)
                first = sub[0]
                out.append(f"{pad}- {first[indent + 2:]}")
                out.extend(sub[1:])
            elif isinstance(item, list) and item:
                sub = []
                _emit(item, indent + 2, sub)
                out.append(f"{pad}- {sub[0][indent + 2:]}")
                out.extend(sub[1:])
            else:
                out.append(f"{pad}- {_inline(item)}")
    else:
        out.append(f"{pad}{_inline(v)}")


def _inline(v) -> str:
    if isinstance(v, dict):
        return "{}" if not v else "{" + ", ".join(f"{_scalar(k)}: {_inline(x)}" for k, x in v.items()) + "}"
    if isinstance(v, list):
        return "[]" if not v else "[" + ", ".join(_inline(x) for x in v) + "]"
    return _scalar(v)


def dump(v) -> str:
    """Block-style YAML; sequences sit at their key's indentation (Kubernetes style)."""
    out: list[str] = []
    _emit(v, 0, out)
    return "\n".join(out) + "\n"


def dump_all(docs) -> str:
    return "".join("---\n" + dump(d) for d in docs)
