from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from log_hunter.models import Event
from log_hunter.parsers.base import ParseOptions

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
T0 = datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)


def make_event(
    seconds: float = 0,
    event_type: str = "ssh_failed",
    source: str = "auth",
    count: int = 1,
    line_no: int = 1,
    **fields: object,
) -> Event:
    return Event(
        T0 + timedelta(seconds=seconds),
        source,
        event_type,
        dict(fields),
        f"raw line {line_no}",
        "test.log",
        line_no,
        count,
    )


@pytest.fixture
def opts() -> ParseOptions:
    return ParseOptions(year=2026)


@pytest.fixture
def samples() -> Path:
    return SAMPLES
