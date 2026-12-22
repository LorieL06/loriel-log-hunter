from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from log_hunter.models import Severity
from log_hunter.rules import (
    Condition,
    RuleError,
    compile_safe_regex,
    default_rules_dir,
    load_rule_file,
    load_rules,
    parse_duration,
    parse_rule,
)

from .conftest import make_event

BASE = {
    "id": "T-1",
    "title": "Test rule",
    "severity": "high",
    "mitre": {"technique": "T1110.001", "tactic": "credential-access"},
    "match": {"event_type": "ssh_failed"},
}


def rule_with(**overrides: object) -> dict:
    data = dict(BASE)
    data.update(overrides)
    return data


def test_bundled_rules_load_and_cover_required_techniques() -> None:
    rules = load_rules()
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids)) == 17
    techniques = {r.technique for r in rules}
    assert {
        "T1110.001",
        "T1078",
        "T1548.003",
        "T1136.001",
        "T1190",
        "T1595.002",
        "T1110",
        "T1098",
        "T1070.001",
    } <= techniques
    assert all(r.description and r.recommendation for r in rules)
    assert default_rules_dir().is_dir()


def test_parse_minimal_rule() -> None:
    rule = parse_rule(BASE)
    assert rule.severity is Severity.HIGH and rule.correlation is None
    assert rule.sources == () and rule.group_by is None


def test_entity_and_source() -> None:
    rule = parse_rule(rule_with(entity="user", source="auth"))
    assert rule.group_by == "user" and rule.sources == ("auth",)
    assert not rule.applies_to(make_event(source="web"))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ("not a dict", "mapping"),
        (rule_with(id=""), "non-empty"),
        (rule_with(id="bad id!"), "invalid rule id"),
        ({k: v for k, v in BASE.items() if k != "title"}, "missing required key 'title'"),
        (rule_with(severity="urgent"), "unknown severity"),
        (rule_with(mitre={"technique": "1110", "tactic": "credential-access"}), "mitre.technique"),
        (rule_with(mitre={"technique": "T1110", "tactic": "hacking"}), "mitre.tactic"),
        (rule_with(match={}), "non-empty mapping"),
        (rule_with(match={"x": {"like": "y"}}), "unknown operator"),
        (rule_with(match={"x": {"in": "y"}}), "non-empty list"),
        (rule_with(match={"x": {"gte": "5"}}), "needs a number"),
        (rule_with(match={"x": {"gte": True}}), "needs a number"),
        (rule_with(match={"x": {"in": [1], "equals": 1}}), "exactly one operator"),
        (rule_with(match={"x": {"regex": "(a+)+$"}}), "nested quantifiers"),
        (rule_with(match={"x": {"regex": "("}}), "invalid regex"),
        (rule_with(correlation="yes"), "correlation must be a mapping"),
        (rule_with(correlation={"type": "magic"}), "unknown correlation type"),
        (rule_with(correlation={"type": "threshold", "count": 0}), "positive integer"),
        (rule_with(correlation={"type": "threshold", "count": True}), "positive integer"),
        (rule_with(correlation={"type": "threshold", "window": "soon"}), "invalid duration"),
        (rule_with(correlation={"type": "sequence", "steps": [{"match": {"a": 1}}]}), "two steps"),
        (rule_with(correlation={"type": "sequence", "steps": ["x", "y"]}), "must be a mapping"),
        (
            rule_with(
                correlation={
                    "type": "sequence",
                    "steps": [{"match": {"a": 1}, "min_count": 0}, {"match": {"a": 2}}],
                }
            ),
            "min_count",
        ),
    ],
)
def test_invalid_rules(data: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_rule(data)


@pytest.mark.parametrize(
    ("value", "seconds"), [(30, 30), ("30", 30), ("45s", 45), ("10m", 600), ("2h", 7200), ("1d", 86400)]
)
def test_parse_duration(value: object, seconds: int) -> None:
    assert parse_duration(value) == seconds


@pytest.mark.parametrize("value", [0, -5, "0s", True, "5 minutes", None])
def test_parse_duration_rejects(value: object) -> None:
    with pytest.raises(ValueError):
        parse_duration(value)


def test_regex_guards() -> None:
    assert compile_safe_regex(r"(?:\.\./){2,}").search("../../")
    for bad in ["", "a" * 2000, r"(\w*)*", r"(x+){2,}"]:
        with pytest.raises(ValueError):
            compile_safe_regex(bad)


@pytest.mark.parametrize(
    ("spec", "fields", "expected"),
    [
        ("ssh_failed", {}, True),  # shorthand equals on event_type (see field below)
        ({"equals": 404}, {"status": 404}, True),
        ([404, 500], {"status": 500}, True),
        ({"in": ["a", "b"]}, {"status": "c"}, False),
        ({"not_in": ["a"]}, {"status": "b"}, True),
        ({"not_in": ["a"]}, {}, True),
        ({"contains": "SQLMap"}, {"status": "xx sqlmap/1.0"}, True),
        ({"contains_any": ["Nikto", "nmap"]}, {"status": "Mozilla NMAP scripting"}, True),
        ({"contains_any": ["nikto"]}, {"status": "Mozilla"}, False),
        ({"regex": "^4\\d\\d$"}, {"status": 403}, True),
        ({"gte": 400}, {"status": 404}, True),
        ({"lte": 400}, {"status": 404}, False),
        ({"gte": 1}, {"status": "n/a"}, False),
        ({"exists": True}, {"status": "x"}, True),
        ({"exists": True}, {"status": "-"}, False),
        ({"exists": False}, {}, True),
        ({"equals": "x"}, {}, False),
    ],
)
def test_condition_operators(spec: object, fields: dict, expected: bool) -> None:
    name = "event_type" if spec == "ssh_failed" else "status"
    cond = Condition.build(name, spec)
    assert cond.test(make_event(**fields)) is expected


def test_regex_input_is_capped() -> None:
    cond = Condition.build("path", {"regex": "END$"})
    assert not cond.test(make_event(path="a" * 10000 + "END"))


def test_sequence_rule_candidates() -> None:
    rule = parse_rule(
        rule_with(
            correlation={
                "type": "sequence",
                "group_by": "src_ip",
                "window": "10m",
                "steps": [
                    {"match": {"event_type": "ssh_failed"}, "min_count": 3},
                    {"match": {"event_type": "ssh_accepted"}},
                ],
            }
        )
    )
    assert rule.window == 600 and [s.min_count for s in rule.steps] == [3, 1]
    assert rule.candidate(make_event(event_type="ssh_accepted"))
    assert not rule.candidate(make_event(event_type="sudo_command"))


def write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(textwrap.dedent(text))
    return p


def test_load_rule_file_variants(tmp_path: Path) -> None:
    rule_yaml = """
        - id: A
          title: a
          severity: low
          mitre: {technique: T1190, tactic: initial-access}
          match: {status: 500}
    """
    assert [r.id for r in load_rule_file(write(tmp_path, "list.yml", rule_yaml))] == ["A"]
    assert load_rule_file(write(tmp_path, "empty.yml", "")) == []
    with pytest.raises(RuleError, match="top-level 'rules:'"):
        load_rule_file(write(tmp_path, "bad.yml", "rules: 5"))
    with pytest.raises(RuleError, match="invalid YAML"):
        load_rule_file(write(tmp_path, "broken.yml", "rules: [\n"))
    with pytest.raises(RuleError, match="rule B: missing required key"):
        load_rule_file(write(tmp_path, "r.yml", "rules:\n  - id: B\n"))
    with pytest.raises(RuleError, match="rule #1"):
        load_rule_file(write(tmp_path, "r2.yml", "rules:\n  - 5\n"))
    with pytest.raises(RuleError, match="cannot read"):
        load_rule_file(tmp_path / "missing.yml")


def test_yaml_is_loaded_safely(tmp_path: Path) -> None:
    # A python object tag must be rejected, never executed.
    p = write(tmp_path, "evil.yml", "rules: !!python/object/apply:os.system ['echo pwned']\n")
    with pytest.raises(RuleError, match="invalid YAML"):
        load_rule_file(p)


def test_load_rules_directory_rules(tmp_path: Path) -> None:
    one = """
        rules:
          - id: DUP
            title: a
            severity: low
            mitre: {technique: T1190, tactic: initial-access}
            match: {status: 500}
    """
    write(tmp_path, "a.yml", one)
    write(tmp_path, "notes.txt", "ignored")
    assert [r.id for r in load_rules(tmp_path)] == ["DUP"]
    assert [r.id for r in load_rules(tmp_path / "a.yml")] == ["DUP"]
    write(tmp_path, "b.yaml", one)
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules(tmp_path)
    with pytest.raises(RuleError, match="not found"):
        load_rules(tmp_path / "nope")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(RuleError, match="no rules found"):
        load_rules(empty)
