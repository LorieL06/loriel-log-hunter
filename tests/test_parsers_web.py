from __future__ import annotations

from datetime import timedelta

import pytest

from log_hunter.models import Event
from log_hunter.parsers import web
from log_hunter.parsers.base import ParseOptions, ParseStats, Skip

LINE = (
    '203.0.113.7 - bob [22/Dec/2026:10:15:01 +0300] "GET /a?id=1%27%20OR%201=1 HTTP/1.1" 404 512 '
    '"https://ref.example/" "curl/8.5"'
)


def test_combined_line() -> None:
    ev = web.parse_line(LINE, 3, "access.log")
    assert isinstance(ev, Event)
    assert ev.event_type == "http_request" and ev.source == "web"
    f = ev.fields
    assert f["src_ip"] == "203.0.113.7" and f["user"] == "bob"
    assert f["method"] == "GET" and f["protocol"] == "HTTP/1.1"
    assert f["path"] == "/a?id=1%27%20OR%201=1"
    assert f["path_decoded"] == "/a?id=1' OR 1=1"
    assert f["status"] == 404 and f["size"] == 512
    assert f["referer"] == "https://ref.example/" and f["user_agent"] == "curl/8.5"
    assert ev.timestamp.utcoffset() == timedelta(hours=3)
    assert ev.line_no == 3


def test_common_format_without_referer_and_dash_size() -> None:
    ev = web.parse_line('192.0.2.1 - - [01/Jan/2026:00:00:00 -0500] "HEAD / HTTP/1.0" 304 -', 1, "a")
    assert ev.fields["size"] == 0 and ev.fields["user_agent"] == ""
    assert ev.timestamp.utcoffset() == timedelta(hours=-5)


def test_escaped_quotes_in_user_agent() -> None:
    line = '192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "evil \\"agent\\" x"'
    ev = web.parse_line(line, 1, "a")
    assert ev.fields["user_agent"] == 'evil \\"agent\\" x'


def test_non_http_request_is_kept() -> None:
    line = '192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"'
    ev = web.parse_line(line, 1, "a")
    assert ev.fields["method"] == "" and ev.fields["path"] == "\\x16\\x03\\x01"


def test_double_encoding_is_decoded() -> None:
    assert web.decode_path("/f?x=%252e%252e%252fetc%252fpasswd") == "/f?x=../etc/passwd"
    assert len(web.decode_path("a" * 10000)) == web.MAX_DECODED


@pytest.mark.parametrize(
    "line",
    [
        "nonsense",
        '192.0.2.1 - - [99/Foo/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1',
        '192.0.2.1 - - [31/Feb/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1',
        '192.0.2.1 - - [01/Jan/2026:00:00:00] "GET / HTTP/1.1" 200 1',
        '192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" abc 1',
    ],
)
def test_malformed(line: str) -> None:
    assert web.parse_line(line, 1, "a") is Skip.MALFORMED


def test_parse_file(tmp_path) -> None:
    p = tmp_path / "access.log"
    p.write_text(LINE + "\nbroken\n" + LINE + "\n")
    stats = ParseStats(str(p), "web")
    events = list(web.parse_file(p, stats, ParseOptions()))
    assert len(events) == 2 and stats.malformed == 1 and stats.lines == 3


def test_pathological_input_is_fast() -> None:
    # Many quotes and backslashes must not cause regex backtracking blow-ups.
    import time

    line = '192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "' + '\\"' * 3000 + "x" * 2000
    start = time.perf_counter()
    assert web.parse_line(line, 1, "a") is Skip.MALFORMED
    assert time.perf_counter() - start < 0.5
