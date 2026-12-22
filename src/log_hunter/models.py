from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any

EVIDENCE_MAX_CHARS = 500


class Severity(IntEnum):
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
    timestamp: datetime
    source: str
    event_type: str
    fields: dict[str, Any]
    raw: str
    file: str
    line_no: int
    count: int = 1

    def get(self, name: str) -> Any:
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
