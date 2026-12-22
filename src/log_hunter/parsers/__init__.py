"""Log parsers. Each one turns a file into a stream of normalised :class:`Event` objects."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

from ..models import Event
from . import auth, web, winjson
from .base import MAX_LINE_LENGTH, ParseOptions, ParseStats, open_text

ParserFn = Callable[[Path, ParseStats, ParseOptions], Iterator[Event]]

PARSERS: dict[str, ParserFn] = {
    "auth": auth.parse_file,
    "web": web.parse_file,
    "winjson": winjson.parse_file,
}
LOG_TYPES = tuple(PARSERS)

__all__ = ["LOG_TYPES", "PARSERS", "ParseOptions", "ParseStats", "detect_type", "iter_input_files"]


def detect_type(path: Path, sample_lines: int = 20) -> str | None:
    """Guess the log type from the first non-empty lines; None if nothing matches."""
    with open_text(path) as handle:
        lines: list[str] = []
        for _ in range(sample_lines * 5):
            line = handle.readline(MAX_LINE_LENGTH)
            if not line:
                break
            if line.strip():
                lines.append(line.rstrip("\r\n"))
            if len(lines) >= sample_lines:
                break
    if not lines:
        return None
    if lines[0].lstrip().startswith(("[", "{")):
        return "winjson"
    votes = {"web": 0, "auth": 0}
    for line in lines:
        if web.COMBINED_RE.match(line):
            votes["web"] += 1
        elif auth.SYSLOG_RE.match(line) or auth.ISO_RE.match(line):
            votes["auth"] += 1
    best = max(votes, key=lambda k: votes[k])
    return best if votes[best] else None


def iter_input_files(target: Path) -> list[Path]:
    """A single file, or every non-hidden regular file below a directory (sorted)."""
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and not any(part.startswith(".") for part in p.relative_to(target).parts)
        )
    raise FileNotFoundError(f"input not found: {target}")
