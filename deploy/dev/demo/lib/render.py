"""Render a demo template: replace ${VAR} from the environment and inline `@include FILE` lines.

Usage: python3 -I render.py TEMPLATE OUTPUT

- `${NAME}` is replaced by the environment variable NAME; a missing one is an error (the
  demo never runs with a half-filled configuration). Comment lines are copied as they are.
- A line holding only `@include PATH` (after indentation, PATH itself may use ${VAR}) is
  replaced by the lines of PATH, re-indented to the directive's indentation, without that
  file's comment lines. Used to put the persona documents the farm reads into the fleet
  definition, so the API and the farm see the same text.
- The output is written with mode 0600 through a temporary file and a rename.
"""

import os
import re
import sys

VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
INCLUDE = re.compile(r"^(\s*)@include\s+(\S+)\s*$")


def substitute(text, where):
    def repl(m):
        name = m.group(1)
        if name not in os.environ:
            raise SystemExit(f"render: {where}: ${{{name}}} is not set")
        return os.environ[name]

    return VAR.sub(repl, text)


def render(path):
    out = []
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            out.append(line)  # comments are kept as written (they may mention ${NAME})
            continue
        m = INCLUDE.match(line)
        if not m:
            out.append(substitute(line, f"{path}:{n}"))
            continue
        indent, target = m.group(1), substitute(m.group(2), f"{path}:{n}")
        with open(target, encoding="utf-8") as inc:
            for inc_line in inc.read().splitlines():
                if inc_line.lstrip().startswith("#") or not inc_line.strip():
                    continue
                out.append(indent + inc_line)
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: render.py TEMPLATE OUTPUT")
    src, dst = sys.argv[1], sys.argv[2]
    text = render(src)
    tmp = dst + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, dst)


if __name__ == "__main__":
    main()
