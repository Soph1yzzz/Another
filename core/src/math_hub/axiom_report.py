"""Parse the independent Lean checker's #print axioms output, never candidate stdout."""
from __future__ import annotations

import re

_HEADER = re.compile(r"'([A-Za-z_][A-Za-z0-9_.']*)'")
_NAME = r"[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*"
_LIST = re.compile(rf"\[[ \t\r\n]*{_NAME}(?:[ \t\r\n]*,[ \t\r\n]*{_NAME})*[ \t\r\n]*\]")
_DEPENDS = "depends on axioms:"


def parse_print_axioms(output: str, target: str | None = None) -> list[str] | None:
    """Require one complete report for the exact declaration, even when Lean wraps it."""
    found = None
    quoted = f"'{target}'" if target is not None else None
    lines = iter(output.splitlines())
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        name, message = parts
        if quoted is not None:
            if name != quoted:
                continue
        elif not _HEADER.fullmatch(name):
            continue
        if found is not None:
            return None
        message = message.rstrip(" \t")
        if message == "does not depend on any axioms":
            found = []
            continue
        if not message.startswith(_DEPENDS):
            return None

        # Join only the list, up to its first closing line. Keep line breaks
        # as whitespace so split tokens, other reports and junk cannot merge.
        body = message[len(_DEPENDS):]
        if "]" not in body:
            chunks = [body]
            for continuation in lines:
                chunks.append(continuation)
                if "]" in continuation:
                    break
            else:
                return None
            body = "\n".join(chunks)
        body = body.strip(" \t\r\n")
        if not _LIST.fullmatch(body):
            return None
        names = [item.strip(" \t\r\n") for item in body[1:-1].split(",")]
        if len(set(names)) != len(names):
            return None
        found = sorted(names)
    return found
