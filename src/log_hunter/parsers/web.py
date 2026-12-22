from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from ..models import EVIDENCE_MAX_CHARS, Event
from .auth import MONTHS
from .base import ParseOptions, ParseStats, Skip, iter_lines, open_text

_QUOTED_FIELD = r'"(?P<{name}>(?:[^"\\]|\\.)*)"'
COMBINED_RE = re.compile(
    r"^(?P<ip>\S+) \S+ (?P<authuser>\S+) \[(?P<time>[^\]]{1,40})\] "
    + _QUOTED_FIELD.format(name="request")
    + r" (?P<status>\d{3}) (?P<size>\d+|-)"
    + r"(?: "
    + _QUOTED_FIELD.format(name="referer")
    + " "
    + _QUOTED_FIELD.format(name="ua")
    + r")?"
)
TIME_RE = re.compile(
    r"^(?P<d>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<y>\d{4}):(?P<H>\d{2}):(?P<M>\d{2}):(?P<S>\d{2}) "
    r"(?P<sign>[+-])(?P<oh>\d{2})(?P<om>\d{2})$"
)
MAX_DECODED = 4096


def parse_time(value: str) -> datetime | None:
    m = TIME_RE.match(value)
    if not m or m["mon"] not in MONTHS:
        return None
    offset = timedelta(hours=int(m["oh"]), minutes=int(m["om"]))
    tz = timezone(offset if m["sign"] == "+" else -offset)
    try:
        return datetime(
            int(m["y"]), MONTHS[m["mon"]], int(m["d"]), int(m["H"]), int(m["M"]), int(m["S"]), tzinfo=tz
        )
    except ValueError:
        return None


def decode_path(path: str) -> str:
    decoded = unquote_plus(unquote_plus(path[:MAX_DECODED]))
    return decoded[:MAX_DECODED]


def parse_line(line: str, line_no: int, file: str) -> Event | Skip:
    m = COMBINED_RE.match(line)
    if not m:
        return Skip.MALFORMED
    ts = parse_time(m["time"])
    if ts is None:
        return Skip.MALFORMED

    request = m["request"]
    parts = request.split(" ")
    if len(parts) == 3:
        method, path, protocol = parts
    else:
        method, path, protocol = "", request, ""

    fields: dict[str, object] = {
        "src_ip": m["ip"],
        "user": m["authuser"],
        "method": method,
        "path": path,
        "path_decoded": decode_path(path),
        "protocol": protocol,
        "status": int(m["status"]),
        "size": 0 if m["size"] == "-" else int(m["size"]),
        "referer": m["referer"] or "",
        "user_agent": m["ua"] or "",
    }
    return Event(ts, "web", "http_request", fields, line[:EVIDENCE_MAX_CHARS], file, line_no)


def parse_file(path: Path, stats: ParseStats, opts: ParseOptions) -> Iterator[Event]:
    del opts
    with open_text(path) as handle:
        for line_no, line in iter_lines(handle, stats):
            outcome = parse_line(line, line_no, str(path))
            stats.record(line_no, outcome)
            if isinstance(outcome, Event):
                yield outcome
