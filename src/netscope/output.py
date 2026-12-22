"""Rendering helpers: aligned plain-text tables and JSON."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from collections.abc import Sequence
from typing import Any, TextIO

_COLORS = {"green": "32", "red": "31", "yellow": "33", "cyan": "36", "bold": "1", "dim": "2"}


def use_color(stream: TextIO = sys.stdout) -> bool:
    """Colour output only on a real terminal, and never when ``NO_COLOR`` is set."""
    return stream.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, color: str, enabled: bool) -> str:
    """Wrap ``text`` in an ANSI colour code when ``enabled``."""
    if not enabled or color not in _COLORS:
        return text
    return f"\033[{_COLORS[color]}m{text}\033[0m"


def _visible_len(text: str) -> int:
    """Length of ``text`` ignoring ANSI escape sequences."""
    length, in_escape = 0, False
    for ch in text:
        if ch == "\033":
            in_escape = True
        elif in_escape:
            if ch == "m":
                in_escape = False
        else:
            length += 1
    return length


def render_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    """Return ``rows`` as a left-aligned table with a header rule.

    ``None`` cells render as ``-``. ANSI colours inside cells are allowed and
    do not break the alignment.
    """
    cells = [["-" if c is None else str(c) for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in cells:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], _visible_len(cell))

    def fmt(row: Sequence[str]) -> str:
        parts = [cell + " " * (widths[i] - _visible_len(cell)) for i, cell in enumerate(row)]
        return "  ".join(parts).rstrip()

    lines = [fmt(list(headers)), "  ".join("-" * w for w in widths)]
    lines.extend(fmt(row) for row in cells)
    return "\n".join(lines)


def to_jsonable(obj: Any) -> Any:
    """Convert dataclasses (recursively) into plain JSON-ready structures."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: to_jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    return obj


def to_json(obj: Any) -> str:
    """Serialise ``obj`` (dataclasses included) as indented JSON."""
    return json.dumps(to_jsonable(obj), indent=2, sort_keys=False)
