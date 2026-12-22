from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from .models import Alert, Event, Evidence, Severity
from .parsers import PARSERS, ParseOptions, ParseStats, detect_type, iter_input_files
from .rules import Rule, matches

MAX_EVIDENCE = 10


def _group_key(rule: Rule, event: Event) -> str:
    if not rule.group_by:
        return "*"
    value = event.get(rule.group_by)
    return "-" if value in (None, "") else str(value)


def _new_alert(rule: Rule, event: Event, key: str) -> Alert:
    return Alert(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        technique=rule.technique,
        technique_name=rule.technique_name,
        tactic=rule.tactic,
        description=rule.description,
        recommendation=rule.recommendation,
        group_by=rule.group_by,
        group_value=key if rule.group_by else None,
        first_seen=event.timestamp,
        last_seen=event.timestamp,
    )


def _add(alert: Alert, event: Event) -> None:
    alert.count += event.count
    alert.last_seen = max(alert.last_seen, event.timestamp)
    alert.first_seen = min(alert.first_seen, event.timestamp)
    ev = Evidence(event.file, event.line_no, event.timestamp, event.raw)
    if len(alert.evidence) < MAX_EVIDENCE:
        alert.evidence.append(ev)
    else:
        alert.evidence[-1] = ev


def evaluate_simple(rule: Rule, events: list[Event]) -> list[Alert]:
    alerts = []
    for event in events:
        alert = _new_alert(rule, event, _group_key(rule, event))
        _add(alert, event)
        alerts.append(alert)
    return alerts


def evaluate_threshold(rule: Rule, events: list[Event]) -> list[Alert]:
    window = timedelta(seconds=rule.window)
    alerts: list[Alert] = []
    pending: dict[str, deque[Event]] = defaultdict(deque)
    weight: dict[str, int] = defaultdict(int)
    open_alert: dict[str, Alert] = {}

    for event in events:
        key = _group_key(rule, event)
        current = open_alert.get(key)
        if current is not None:
            if event.timestamp - current.last_seen <= window:
                _add(current, event)
                continue
            del open_alert[key]

        queue = pending[key]
        queue.append(event)
        weight[key] += event.count
        while event.timestamp - queue[0].timestamp > window:
            weight[key] -= queue.popleft().count

        if weight[key] >= rule.threshold:
            alert = _new_alert(rule, queue[0], key)
            for item in queue:
                _add(alert, item)
            alerts.append(alert)
            open_alert[key] = alert
            queue.clear()
            weight[key] = 0
    return alerts


def evaluate_sequence(rule: Rule, events: list[Event]) -> list[Alert]:
    window = timedelta(seconds=rule.window)
    last = len(rule.steps) - 1
    alerts: list[Alert] = []
    state: dict[str, list[deque[Event]]] = defaultdict(lambda: [deque() for _ in rule.steps])

    for event in events:
        key = _group_key(rule, event)
        queues = state[key]
        for q in queues:
            while q and event.timestamp - q[0].timestamp > window:
                q.popleft()
        hit = [i for i, step in enumerate(rule.steps) if matches(step.conditions, event)]
        for i in hit:
            queues[i].append(event)
        if last not in hit:
            continue

        boundary = event.timestamp
        used: list[Event] = []
        for i in range(last, -1, -1):
            candidates = [e for e in queues[i] if e.timestamp <= boundary]
            if i != last:
                used_ids = {id(e) for e in used}
                candidates = [e for e in candidates if id(e) not in used_ids]
            if sum(e.count for e in candidates) < rule.steps[i].min_count:
                break
            needed, total, start = rule.steps[i].min_count, 0, len(candidates)
            while total < needed:
                start -= 1
                total += candidates[start].count
            boundary = candidates[start].timestamp
            if i == last:
                candidates = candidates[start:]
            used = candidates + used
        else:
            alert = _new_alert(rule, used[0], key)
            for e in sorted(used, key=lambda x: (x.timestamp, x.line_no)):
                _add(alert, e)
            alerts.append(alert)
            state[key] = [deque() for _ in rule.steps]
    return alerts


def evaluate(rule: Rule, events: list[Event]) -> list[Alert]:
    events = sorted(events, key=lambda e: (e.timestamp, e.file, e.line_no))
    if rule.correlation == "threshold":
        return evaluate_threshold(rule, events)
    if rule.correlation == "sequence":
        return evaluate_sequence(rule, events)
    return evaluate_simple(rule, events)


class Engine:
    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = list(rules)
        self.candidates: dict[str, list[Event]] = {r.id: [] for r in self.rules}
        self.events_seen = 0

    def feed(self, event: Event) -> None:
        self.events_seen += 1
        for rule in self.rules:
            if rule.candidate(event):
                self.candidates[rule.id].append(event)

    def finish(self) -> list[Alert]:
        alerts: list[Alert] = []
        for rule in self.rules:
            alerts.extend(evaluate(rule, self.candidates[rule.id]))
        alerts.sort(key=lambda a: (a.first_seen, -a.severity, a.rule_id))
        return alerts


@dataclass
class ScanResult:
    alerts: list[Alert]
    stats: list[ParseStats]
    rules: list[Rule]
    events: int
    undetected: list[str] = field(default_factory=list)

    def count_at_least(self, severity: Severity) -> int:
        return sum(1 for a in self.alerts if a.severity >= severity)


def scan(
    target: Path, rules: list[Rule], log_type: str = "auto", opts: ParseOptions | None = None
) -> ScanResult:
    opts = opts or ParseOptions()
    engine = Engine(rules)
    stats: list[ParseStats] = []
    undetected: list[str] = []
    for path in iter_input_files(target):
        kind = detect_type(path) if log_type == "auto" else log_type
        if kind is None:
            undetected.append(str(path))
            continue
        file_stats = ParseStats(file=str(path), log_type=kind)
        stats.append(file_stats)
        for event in PARSERS[kind](path, file_stats, opts):
            engine.feed(event)
    return ScanResult(engine.finish(), stats, rules, engine.events_seen, undetected)
