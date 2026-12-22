"""Parser for nginx / Apache access logs in the "combined" (or "common") format.

Example::

    203.0.113.7 - - [22/Dec/2026:10:15:01 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "curl/8.5"

The timestamp carries its own UTC offset, so no time-zone guessing is needed.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from ..models import EVIDENCE_MAX_CHARS, Event
from .auth import MONTHS
from .base import ParseOptions, ParseStats, Skip, iter_lines, open_text

# A quoted field: any char except quote/backslash, or a backslash escape (Apache writes \").
# The two alternatives can never match the same character, so there is no backtracking blow-up.
_Q = r'"(?P<{name}>(?:[^"\\]|\\.)*)"'
COMBINED_RE = re.compile(
    r"^(?P<ip>\S+) \S+ (?P<authuser>\S+) \[(?P<time>[^\]]{1,40})\] "
    + _Q.format(name="request")
    + r" (?P<status>\d{3}) (?P<size>\d+|-)"
    + r"(?: "
    + _Q.format(name="referer")
    + " "
    + _Q.format(name="ua")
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
    """URL-decode twice (catches double encoding like ``%252e%252e%252f``) and cap length."""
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
    else:  # garbage such as a TLS handshake sent to port 80; keep it, it is suspicious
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
    del opts  # access logs carry their own offset
    with open_text(path) as handle:
        for line_no, line in iter_lines(handle, stats):
            outcome = parse_line(line, line_no, str(path))
            stats.record(line_no, outcome)
            if isinstance(outcome, Event):
                yield outcome
