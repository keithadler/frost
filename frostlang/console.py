"""What frost says, and how: errors, JSON, SARIF, and colour on a terminal."""
# SPDX-License-Identifier: MIT

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING, Any, TextIO

from . import __version__

if TYPE_CHECKING:
    from .diagnostics import Diagnostic


def emit_json(payload: dict[str, Any]) -> None:
    import json
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    sys.stdout.flush()


def emit_sarif(script: str, findings: list[Diagnostic]) -> None:
    from . import sarif
    sys.stdout.write(sarif.dump(script, findings, __version__))


def unusable(msg: str, hint: str | None = None) -> int:
    """Exit status 2: frost could not set up what it was asked for."""
    sys.stderr.write(f"frost: {msg}\n")
    if hint:
        sys.stderr.write(f"  hint: {hint}\n")
    return 2


def report(kind: str, msg: str, line: int | None, hint: str | None,
           source_lines: list[str], path: str) -> None:
    out = sys.stderr
    where = f"{path}:{line}" if line else path
    out.write(f"\n{kind} at {where}\n")
    if line and 0 < line <= len(source_lines):
        out.write(f"  {line:>4} | {source_lines[line - 1].rstrip()}\n")
    out.write(f"       {msg}\n")
    if hint:
        out.write(f"       hint: {hint}\n")
    out.write("\n")


# Colour, on a terminal only.
#
# A manifest is read by somebody under time pressure, and a danger that looks
# like a note gets skimmed. Everything here is off unless standard output is a
# terminal, so SARIF, JSON, pipes and CI logs are byte for byte what they were.
# NO_COLOR is honoured because people who set it mean it.
COLOURS = {
    "danger": "\033[31m",      # red
    "caution": "\033[33m",     # yellow
    "note": "\033[2m",         # dim
    "clean": "\033[32m",       # green
    "path": "\033[36m",        # cyan
}
RESET = "\033[0m"


def colour_wanted(stream: TextIO | None = None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def paint(text: str, kind: str, stream: TextIO | None = None) -> str:
    """`text` in the colour for `kind`, or unchanged when nobody is watching."""
    if kind not in COLOURS or not colour_wanted(stream):
        return text
    return f"{COLOURS[kind]}{text}{RESET}"


def paint_verdict(seen: str) -> str:
    return paint(seen, {"dangerous": "danger",
                        "caution": "caution"}.get(seen, "clean"))
