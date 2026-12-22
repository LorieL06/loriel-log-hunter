from __future__ import annotations

import pytest

from log_hunter.engine import MAX_EVIDENCE, Engine, evaluate, scan
from log_hunter.models import Severity
from log_hunter.parsers.base import ParseOptions
from log_hunter.rules import load_rules, parse_rule

from .conftest import make_event

MITRE = {"technique": "T1110.001", "tactic": "credential-access"}


def threshold_rule(count: int = 5, window: str = "60s", group_by: str | None = "src_ip"):
    corr = {"type": "threshold", "count": count, "window": window}
    if group_by:
        corr["group_by"] = group_by
    return parse_rule(
        {
            "id": "BF",
            "title": "bf",
            "severity": "high",
            "mitre": MITRE,
            "match": {"event_type": "ssh_failed"},
            "correlation": corr,
        }
    )


def sequence_rule(min_fail: int = 3, window: str = "10m"):
    return parse_rule(
        {
            "id": "SEQ",
            "title": "seq",
            "severity": "critical",
            "mitre": MITRE,
            "correlation": {
                "type": "sequence",
                "group_by": "src_ip",
                "window": window,
                "steps": [
                    {"match": {"event_type": "ssh_failed"}, "min_count": min_fail},
                    {"match": {"event_type": "ssh_accepted"}},
                ],
            },
        }
    )


def fails(times, ip="192.0.2.1", start_line=1):
    return [make_event(t, src_ip=ip, line_no=start_line + i) for i, t in enumerate(times)]


def test_threshold_fires_at_exact_count() -> None:
    rule = threshold_rule(count=5)
    assert evaluate(rule, fails([0, 10, 20, 30])) == []
    [alert] = evaluate(rule, fails([0, 10, 20, 30, 40]))
    assert alert.count == 5 and alert.group_value == "192.0.2.1"
    assert alert.entity == "src_ip=192.0.2.1"
    assert (alert.last_seen - alert.first_seen).total_seconds() == 40


def test_threshold_window_boundary_is_inclusive() -> None:
    rule = threshold_rule(count=2, window="60s")
    assert len(evaluate(rule, fails([0, 60]))) == 1
    assert evaluate(rule, fails([0, 61])) == []


def test_threshold_slides_window() -> None:
    rule = threshold_rule(count=3, window="60s")
    # 0 and 50 fall out of the window by the time 115 and 120 arrive -> alert from 100,115,120
    [alert] = evaluate(rule, fails([0, 50, 100, 115, 120]))
    assert alert.count == 3 and alert.first_seen.second == 40  # T0+100s = 10:01:40


def test_threshold_groups_are_independent() -> None:
    rule = threshold_rule(count=3)
    events = fails([0, 1], ip="192.0.2.1") + fails([2, 3], ip="192.0.2.2") + fails([4], ip="192.0.2.1")
    [alert] = evaluate(rule, events)
    assert alert.group_value == "192.0.2.1"


def test_threshold_extends_ongoing_alert_then_restarts() -> None:
    rule = threshold_rule(count=3, window="60s")
    times = [0, 1, 2, 30, 80, 130, 500, 501, 502]
    alerts = evaluate(rule, fails(times))
    assert [a.count for a in alerts] == [6, 3]


def test_threshold_uses_repeat_counts_and_missing_group() -> None:
    rule = threshold_rule(count=4)
    [alert] = evaluate(rule, [make_event(0, count=4)])  # no src_ip field
    assert alert.count == 4 and alert.group_value == "-"


def test_threshold_without_group_by() -> None:
    rule = threshold_rule(count=2, group_by=None)
    [alert] = evaluate(rule, fails([0], ip="a") + fails([1], ip="b"))
    assert alert.group_by is None and alert.entity == "-"


def test_events_are_sorted_before_correlation() -> None:
    rule = threshold_rule(count=3, window="10s")
    assert len(evaluate(rule, fails([9, 0, 5]))) == 1


def test_evidence_is_capped_but_keeps_latest() -> None:
    rule = threshold_rule(count=1, window="1h")
    [alert] = evaluate(rule, fails(range(30)))
    assert alert.count == 30 and len(alert.evidence) == MAX_EVIDENCE
    assert alert.evidence[-1].line_no == 30 and alert.evidence[0].line_no == 1


def test_simple_rule_alerts_per_event() -> None:
    rule = parse_rule(
        {
            "id": "S",
            "title": "s",
            "severity": "low",
            "mitre": MITRE,
            "entity": "user",
            "match": {"event_type": "user_created"},
        }
    )
    alerts = evaluate(
        rule, [make_event(0, "user_created", user="a"), make_event(1, "user_created", user="b")]
    )
    assert [a.entity for a in alerts] == ["user=a", "user=b"]


def seq_events(fail_times, success_time, ip="192.0.2.1"):
    events = fails(fail_times, ip=ip)
    events.append(make_event(success_time, "ssh_accepted", src_ip=ip, line_no=99))
    return events


def test_sequence_fires() -> None:
    [alert] = evaluate(sequence_rule(3), seq_events([0, 5, 10], 15))
    assert alert.count == 4 and alert.severity is Severity.CRITICAL
    assert alert.evidence[-1].line_no == 99


def test_sequence_needs_enough_failures() -> None:
    assert evaluate(sequence_rule(3), seq_events([0, 5], 15)) == []


def test_sequence_respects_window() -> None:
    assert evaluate(sequence_rule(3, window="60s"), seq_events([0, 5, 10], 61)) == []
    assert len(evaluate(sequence_rule(3, window="60s"), seq_events([1, 5, 10], 61))) == 1


def test_sequence_requires_order() -> None:
    events = [make_event(0, "ssh_accepted", src_ip="ip"), *fails([5, 6, 7], ip="ip")]
    assert evaluate(sequence_rule(3), events) == []


def test_sequence_old_success_does_not_hide_new_one() -> None:
    events = [make_event(0, "ssh_accepted", src_ip="ip", line_no=1)]
    events += fails([10, 11, 12], ip="ip", start_line=2)
    events.append(make_event(13, "ssh_accepted", src_ip="ip", line_no=9))
    [alert] = evaluate(sequence_rule(3), events)
    assert alert.count == 4


def test_sequence_resets_after_alert_and_is_per_group() -> None:
    events = [*seq_events([0, 1, 2], 3, ip="a"), make_event(4, "ssh_accepted", src_ip="a")]
    events += seq_events([0, 1], 3, ip="b")
    alerts = evaluate(sequence_rule(3), events)
    assert len(alerts) == 1 and alerts[0].group_value == "a"


def test_sequence_event_matching_two_steps_is_not_double_counted() -> None:
    rule = parse_rule(
        {
            "id": "X",
            "title": "x",
            "severity": "low",
            "mitre": MITRE,
            "correlation": {
                "type": "sequence",
                "group_by": "src_ip",
                "window": "1m",
                "steps": [
                    {"match": {"event_type": "ssh_failed"}, "min_count": 2},
                    {"match": {"event_type": "ssh_failed"}},
                ],
            },
        }
    )
    assert evaluate(rule, fails([0, 1])) == []
    assert len(evaluate(rule, fails([0, 1, 2]))) == 1


def test_engine_filters_and_orders() -> None:
    engine = Engine([threshold_rule(count=2), sequence_rule(2)])
    for ev in [*seq_events([0, 1], 2), make_event(3, "sudo_command")]:
        engine.feed(ev)
    assert engine.events_seen == 4
    assert len(engine.candidates["BF"]) == 2 and len(engine.candidates["SEQ"]) == 3
    alerts = engine.finish()
    assert [a.rule_id for a in alerts] == ["SEQ", "BF"]  # same first_seen: higher severity first


def test_scan_samples_triggers_every_bundled_rule(samples) -> None:
    rules = load_rules()
    result = scan(samples, rules, opts=ParseOptions(year=2026))
    fired = {a.rule_id for a in result.alerts}
    assert fired == {r.id for r in rules}
    assert result.undetected == []
    assert {s.log_type for s in result.stats} == {"auth", "web", "winjson"}
    assert sum(s.skipped for s in result.stats) == 4
    assert result.count_at_least(Severity.CRITICAL) == 3
    # benign noise must stay quiet
    entities = {a.entity for a in result.alerts}
    assert not any("198.51.100." in e for e in entities)
    assert "user=CN=Carol,OU=Staff,DC=corp,DC=example" not in entities


def test_scan_forced_type_and_undetected(tmp_path) -> None:
    (tmp_path / "notes.txt").write_text("hello world\n")
    (tmp_path / "empty.log").write_text("")
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "x.log").write_text("Dec 22 10:00:00 h sshd[1]: x\n")
    result = scan(tmp_path, load_rules())
    assert sorted(result.undetected) == sorted([str(tmp_path / "empty.log"), str(tmp_path / "notes.txt")])
    forced = scan(tmp_path / "notes.txt", load_rules(), log_type="auth")
    assert forced.stats[0].malformed == 1


def test_scan_missing_input(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        scan(tmp_path / "nope", load_rules())
