"""Core data types shared by parsers, the rule engine and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any

# Raw lines kept as evidence are shortened to this many characters.
EVIDENCE_MAX_CHARS = 500


class Severity(IntEnum):
    """Alert severity. IntEnum so severities can be compared with < and >=."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except (KeyError, AttributeError):
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from None

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(slots=True)
class Event:
    """One normalised log record.

    Every parser turns its own format into this shape, so the rule engine never
    needs to know whether a record came from auth.log, nginx or Windows.
    """

    timestamp: datetime  # always timezone-aware
    source: str  # "auth", "web" or "winjson"
    event_type: str  # e.g. "ssh_failed", "http_request", "win_4625"
    fields: dict[str, Any]
    raw: str  # original line (shortened), used as evidence
    file: str
    line_no: int
    count: int = 1  # >1 for syslog "message repeated N times" lines

    def get(self, name: str) -> Any:
        """Look up a field; `event_type` and `source` are available as fields too."""
        if name == "event_type":
            return self.event_type
        if name == "source":
            return self.source
        return self.fields.get(name)


@dataclass(slots=True)
class Evidence:
    file: str
    line_no: int
    timestamp: datetime
    raw: str


@dataclass(slots=True)
class Alert:
    """A rule hit, possibly aggregating many events (e.g. 40 failed logins)."""

    rule_id: str
    title: str
    severity: Severity
    technique: str
    technique_name: str
    tactic: str
    description: str
    recommendation: str
    group_by: str | None
    group_value: str | None
    first_seen: datetime
    last_seen: datetime
    count: int = 0
    evidence: list[Evidence] = field(default_factory=list)

    @property
    def entity(self) -> str:
        """Human readable "who" of the alert, e.g. ``src_ip=203.0.113.50``."""
        if self.group_by:
            return f"{self.group_by}={self.group_value}"
        return "-"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": str(self.severity),
            "mitre": {
                "technique": self.technique,
                "name": self.technique_name,
                "tactic": self.tactic,
            },
            "description": self.description,
            "recommendation": self.recommendation,
            "group_by": self.group_by,
            "group_value": self.group_value,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "evidence": [
                {
                    "file": e.file,
                    "line": e.line_no,
                    "timestamp": e.timestamp.isoformat(),
                    "raw": e.raw,
                }
                for e in self.evidence
            ],
        }
