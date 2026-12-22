"""Detection rules: YAML loading, validation and per-event matching.

A rule file contains ``rules:`` followed by a list of rules (see README "Writing a rule").
Files are loaded with ``yaml.safe_load`` only, which never builds arbitrary Python objects.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .models import Event, Severity

# MITRE ATT&CK Enterprise tactic short names (as used by the ATT&CK Navigator).
TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}
TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
OPERATORS = {"equals", "in", "not_in", "contains", "contains_any", "regex", "gte", "lte", "exists"}

MAX_REGEX_LENGTH = 1000
MAX_MATCH_INPUT = 4096  # field values are cut to this length before regex matching
# Rough guard against catastrophic backtracking: a quantified group that itself ends in a
# quantifier, e.g. "(a+)+" or "(\w*)*". Not a full proof, but it rejects the classic mistakes.
NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*}]\)[+*{]")


class RuleError(ValueError):
    """Raised for an invalid rule file; the message names the file and rule."""


def parse_duration(value: Any) -> int:
    """``30`` / ``"30s"`` / ``"10m"`` / ``"2h"`` -> seconds."""
    if isinstance(value, bool):
        raise ValueError(f"invalid duration {value!r}")
    if isinstance(value, int):
        seconds = value
    else:
        m = re.fullmatch(r"\s*(\d{1,7})\s*([smhd]?)\s*", str(value))
        if not m:
            raise ValueError(f"invalid duration {value!r} (use e.g. 60s, 10m, 1h)")
        seconds = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if seconds <= 0:
        raise ValueError(f"duration must be positive, got {value!r}")
    return seconds


def compile_safe_regex(pattern: str) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("regex must be a non-empty string")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise ValueError(f"regex longer than {MAX_REGEX_LENGTH} characters")
    if NESTED_QUANTIFIER_RE.search(pattern):
        raise ValueError(f"regex {pattern!r} has nested quantifiers (catastrophic backtracking risk)")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex {pattern!r}: {exc}") from None


@dataclass(slots=True)
class Condition:
    """One ``field: test`` pair from a rule's ``match`` block."""

    field: str
    op: str
    value: Any
    regex: re.Pattern[str] | None = None

    @classmethod
    def build(cls, name: str, spec: Any) -> Condition:
        if isinstance(spec, list):  # shorthand: field: [a, b]  ==  field: {in: [a, b]}
            return cls(name, "in", [str(v) for v in spec])
        if not isinstance(spec, dict):  # shorthand: field: value  ==  field: {equals: value}
            return cls(name, "equals", str(spec))
        if len(spec) != 1:
            raise ValueError(f"field {name!r}: use exactly one operator, got {sorted(spec)}")
        op, value = next(iter(spec.items()))
        if op not in OPERATORS:
            raise ValueError(f"field {name!r}: unknown operator {op!r}")
        if op == "regex":
            return cls(name, op, value, compile_safe_regex(value))
        if op in {"in", "not_in", "contains_any"}:
            if not isinstance(value, list) or not value:
                raise ValueError(f"field {name!r}: {op} needs a non-empty list")
            if op == "contains_any":
                return cls(name, op, [str(v).lower() for v in value])
            return cls(name, op, [str(v) for v in value])
        if op in {"gte", "lte"}:
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"field {name!r}: {op} needs a number")
            return cls(name, op, value)
        if op == "exists":
            return cls(name, op, bool(value))
        if op == "contains":
            return cls(name, op, str(value).lower())
        return cls(name, op, str(value))

    def test(self, event: Event) -> bool:
        actual = event.get(self.field)
        if self.op == "exists":
            present = actual not in (None, "", "-")
            return present is self.value
        if actual is None:
            return self.op == "not_in"
        if self.op in {"gte", "lte"}:
            try:
                number = float(actual)
            except (TypeError, ValueError):
                return False
            return number >= self.value if self.op == "gte" else number <= self.value
        text = str(actual)
        if self.op == "equals":
            return text == self.value
        if self.op == "in":
            return text in self.value
        if self.op == "not_in":
            return text not in self.value
        if self.op == "contains":
            return self.value in text.lower()
        if self.op == "contains_any":
            lowered = text.lower()
            return any(v in lowered for v in self.value)
        assert self.regex is not None  # op == "regex"
        return self.regex.search(text[:MAX_MATCH_INPUT]) is not None


def build_conditions(spec: Any, where: str) -> list[Condition]:
    if not isinstance(spec, dict) or not spec:
        raise ValueError(f"{where} must be a non-empty mapping of field: condition")
    return [Condition.build(str(name), value) for name, value in spec.items()]


def matches(conditions: Iterable[Condition], event: Event) -> bool:
    """All conditions must hold (logical AND)."""
    return all(c.test(event) for c in conditions)


@dataclass(slots=True)
class SequenceStep:
    conditions: list[Condition]
    min_count: int = 1


@dataclass(slots=True)
class Rule:
    id: str
    title: str
    severity: Severity
    technique: str
    tactic: str
    technique_name: str = ""
    description: str = ""
    recommendation: str = ""
    sources: tuple[str, ...] = ()  # empty = any log type
    conditions: list[Condition] = field(default_factory=list)
    # correlation: None (every match alerts), "threshold" or "sequence"
    correlation: str | None = None
    group_by: str | None = None
    window: int = 0  # seconds
    threshold: int = 1
    steps: list[SequenceStep] = field(default_factory=list)
    origin: str = ""

    def applies_to(self, event: Event) -> bool:
        return not self.sources or event.source in self.sources

    def candidate(self, event: Event) -> bool:
        """Cheap first-stage test: could this event take part in an alert?"""
        if not self.applies_to(event):
            return False
        if self.correlation == "sequence":
            return any(matches(s.conditions, event) for s in self.steps)
        return matches(self.conditions, event)


def _require(raw: dict[str, Any], key: str, kind: type) -> Any:
    if key not in raw:
        raise ValueError(f"missing required key {key!r}")
    value = raw[key]
    if not isinstance(value, kind) or (isinstance(value, str) and not value.strip()):
        raise ValueError(f"key {key!r} must be a non-empty {kind.__name__}")
    return value


def parse_rule(raw: Any, origin: str = "") -> Rule:
    if not isinstance(raw, dict):
        raise ValueError("each rule must be a mapping")
    rule_id = _require(raw, "id", str)
    if not RULE_ID_RE.match(rule_id):
        raise ValueError(f"invalid rule id {rule_id!r}")
    mitre = _require(raw, "mitre", dict)
    technique = str(mitre.get("technique", ""))
    if not TECHNIQUE_RE.match(technique):
        raise ValueError(f"mitre.technique {technique!r} is not like T1110 or T1110.001")
    tactic = str(mitre.get("tactic", ""))
    if tactic not in TACTICS:
        raise ValueError(f"mitre.tactic {tactic!r} is not an ATT&CK tactic short name")

    source = raw.get("source", [])
    sources = tuple([source] if isinstance(source, str) else source)

    rule = Rule(
        id=rule_id,
        title=_require(raw, "title", str),
        severity=Severity.parse(_require(raw, "severity", str)),
        technique=technique,
        tactic=tactic,
        technique_name=str(mitre.get("name", "")),
        description=str(raw.get("description", "")).strip(),
        recommendation=str(raw.get("recommendation", "")).strip(),
        sources=sources,
        origin=origin,
    )

    corr = raw.get("correlation")
    if corr is None:
        rule.conditions = build_conditions(raw.get("match"), "match")
        # Optional field that names "who" in the report for single-event rules (e.g. user).
        rule.group_by = str(raw["entity"]) if raw.get("entity") else None
        return rule
    if not isinstance(corr, dict):
        raise ValueError("correlation must be a mapping")
    rule.correlation = corr.get("type")
    rule.group_by = str(corr["group_by"]) if corr.get("group_by") else None
    rule.window = parse_duration(corr.get("window", "5m"))
    if rule.correlation == "threshold":
        rule.conditions = build_conditions(raw.get("match"), "match")
        count = corr.get("count", 1)
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError("correlation.count must be a positive integer")
        rule.threshold = count
    elif rule.correlation == "sequence":
        steps = corr.get("steps")
        if not isinstance(steps, list) or len(steps) < 2:
            raise ValueError("a sequence needs at least two steps")
        for i, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                raise ValueError(f"sequence step {i} must be a mapping")
            min_count = step.get("min_count", 1)
            if isinstance(min_count, bool) or not isinstance(min_count, int) or min_count < 1:
                raise ValueError(f"sequence step {i}: min_count must be a positive integer")
            rule.steps.append(SequenceStep(build_conditions(step.get("match"), f"step {i} match"), min_count))
    else:
        raise ValueError(f"unknown correlation type {rule.correlation!r} (threshold|sequence)")
    return rule


def load_rule_file(path: Path) -> list[Rule]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleError(f"{path}: cannot read ({exc.strerror})") from None
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"{path}: invalid YAML: {exc}") from None
    if doc is None:
        return []
    items = doc.get("rules") if isinstance(doc, dict) else doc
    if not isinstance(items, list):
        raise RuleError(f"{path}: expected a top-level 'rules:' list")
    rules = []
    for i, raw in enumerate(items, 1):
        label = raw.get("id", f"#{i}") if isinstance(raw, dict) else f"#{i}"
        try:
            rules.append(parse_rule(raw, origin=str(path)))
        except ValueError as exc:
            raise RuleError(f"{path}: rule {label}: {exc}") from None
    return rules


def default_rules_dir() -> Path:
    """Rules bundled with the package (``log_hunter/rules``)."""
    return Path(str(resources.files("log_hunter") / "rules"))


def load_rules(location: Path | None = None) -> list[Rule]:
    """Load every ``*.yml``/``*.yaml`` file in a directory (or one file)."""
    location = location or default_rules_dir()
    if location.is_dir():
        files = sorted(p for p in location.iterdir() if p.suffix in {".yml", ".yaml"})
    elif location.is_file():
        files = [location]
    else:
        raise RuleError(f"rules location not found: {location}")
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path in files:
        for rule in load_rule_file(path):
            if rule.id in seen:
                raise RuleError(f"duplicate rule id {rule.id!r} in {path} and {seen[rule.id]}")
            seen[rule.id] = str(path)
            rules.append(rule)
    if not rules:
        raise RuleError(f"no rules found in {location}")
    return rules
