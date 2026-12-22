"""Shared helpers for parsers: safe line reading, statistics, time zones."""

from __future__ import annotations

import gzip
import io
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
from enum import Enum
from pathlib import Path
from typing import IO
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# Lines longer than this are skipped (and counted) instead of being processed.
# It bounds memory per line and the work any regex can do on attacker-controlled input.
MAX_LINE_LENGTH = 8192


class Skip(Enum):
    """Why a line did not produce an event."""

    MALFORMED = "malformed"  # does not look like this log format at all
    IGNORED = "ignored"  # valid line, but nothing security relevant in it


@dataclass
class ParseStats:
    """Per-file counters, shown in reports so nothing is silently dropped."""

    file: str
    log_type: str
    lines: int = 0
    events: int = 0
    ignored: int = 0
    malformed: int = 0
    too_long: int = 0
    malformed_examples: list[int] = field(default_factory=list)  # first few line numbers

    @property
    def skipped(self) -> int:
        return self.malformed + self.too_long

    def record(self, line_no: int, outcome: object) -> None:
        if outcome is Skip.MALFORMED:
            self.malformed += 1
            if len(self.malformed_examples) < 5:
                self.malformed_examples.append(line_no)
        elif outcome is Skip.IGNORED:
            self.ignored += 1
        else:
            self.events += 1

    def to_dict(self) -> dict[str, object]:
        return {
            "file": self.file,
            "type": self.log_type,
            "lines": self.lines,
            "events": self.events,
            "ignored": self.ignored,
            "malformed": self.malformed,
            "too_long": self.too_long,
            "malformed_example_lines": self.malformed_examples,
        }


@dataclass
class ParseOptions:
    """Settings that parsers need for timestamps without a year or zone."""

    year: int | None = None  # auth.log has no year; None = guess (see auth.py)
    tz: tzinfo = timezone.utc  # zone for timestamps that carry no offset
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


_OFFSET_RE = re.compile(r"^(?:UTC)?([+-])(\d{1,2}):?(\d{2})?$")


def parse_tz(name: str) -> tzinfo:
    """Turn ``UTC``, ``+03:00`` or an IANA name like ``Europe/Istanbul`` into a tzinfo."""
    name = name.strip()
    if name.upper() in {"UTC", "Z", "GMT"}:
        return timezone.utc
    m = _OFFSET_RE.match(name)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0))
        return timezone(sign * delta)
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"unknown time zone {name!r}") from None


def open_text(path: Path) -> IO[str]:
    """Open a log file as text; ``.gz`` files (logrotate output) are decompressed on the fly."""
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def iter_lines(handle: IO[str], stats: ParseStats) -> Iterator[tuple[int, str]]:
    """Yield ``(line_no, line)`` without ever holding more than MAX_LINE_LENGTH chars.

    ``readline(limit)`` returns at most `limit` characters, so a 2 GB line with no
    newline cannot exhaust memory: we read it in chunks, discard it and count it.
    """
    line_no = 0
    while True:
        chunk = handle.readline(MAX_LINE_LENGTH + 1)
        if not chunk:
            return
        line_no += 1
        stats.lines += 1
        if len(chunk) > MAX_LINE_LENGTH and not chunk.endswith("\n"):
            # Oversized line: drain the rest of it.
            while chunk and not chunk.endswith("\n"):
                chunk = handle.readline(MAX_LINE_LENGTH + 1)
            stats.too_long += 1
            continue
        line = chunk.rstrip("\r\n")
        if not line.strip():
            stats.ignored += 1
            continue
        yield line_no, line
