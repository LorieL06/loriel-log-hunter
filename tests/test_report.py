from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from log_hunter.engine import ScanResult, scan
from log_hunter.models import Alert, Evidence, Severity
from log_hunter.parsers.base import ParseOptions, ParseStats
from log_hunter.report import (
    attack_url,
    fmt_time,
    navigator_layer,
    render_json,
    render_markdown,
    render_table,
    summary,
)
from log_hunter.rules import load_rules

from .conftest import T0


@pytest.fixture(scope="module")
def result() -> ScanResult:
    from .conftest import SAMPLES

    return scan(SAMPLES, load_rules(), opts=ParseOptions(year=2026))


def evil_alert() -> Alert:
    return Alert(
        "X-1",
        "Title | pipe",
        Severity.LOW,
        "T1190",
        "Exploit",
        "initial-access",
        "desc",
        "",
        "user",
        "a|b`c",
        T0,
        T0,
        1,
        [Evidence("f.log", 1, T0, "payload ``` with `backticks`")],
    )


def test_helpers() -> None:
    assert attack_url("T1110.001") == "https://attack.mitre.org/techniques/T1110/001/"
    assert attack_url("T1078") == "https://attack.mitre.org/techniques/T1078/"
    ts = datetime(2026, 1, 1, 3, 0, tzinfo=UTC).astimezone()
    assert fmt_time(ts) == "2026-01-01 03:00:00Z"


def test_summary(result: ScanResult) -> None:
    s = summary(result, result.alerts)
    assert s["files"] == 3 and s["rules"] == 17 and s["alerts"] == 19
    assert s["by_severity"] == {"critical": 3, "high": 8, "medium": 8, "low": 0, "info": 0}
    assert "T1070.001" in s["techniques"]


def test_table(result: ScanResult) -> None:
    out = render_table(result, result.alerts)
    assert out.splitlines()[0].startswith("SEVERITY")
    assert "LH-AUTH-002" in out and "src_ip=203.0.113.50" in out
    assert "19 alert(s) [critical=3, high=8, medium=8]" in out
    assert "4 malformed/oversized line(s) skipped" in out


def test_table_empty_and_undetected() -> None:
    empty = ScanResult([], [], [], 0, undetected=["mystery.bin"])
    out = render_table(empty, [])
    assert "(no alerts)" in out and "0 alert(s) [none]" in out
    assert "could not detect log type of mystery.bin" in out


def test_table_truncates_long_titles() -> None:
    alert = evil_alert()
    alert.title = "T" * 100
    out = render_table(ScanResult([alert], [], [], 1), [alert])
    assert "T" * 47 + "…" in out


def test_json(result: ScanResult) -> None:
    doc = json.loads(render_json(result, result.alerts))
    assert doc["tool"] == "loriel-log-hunter"
    assert len(doc["alerts"]) == 19
    first = doc["alerts"][0]
    assert set(first) >= {"rule_id", "severity", "mitre", "evidence", "first_seen", "count"}
    assert first["mitre"]["technique"].startswith("T")
    assert {i["type"] for i in doc["inputs"]} == {"auth", "web", "winjson"}


def test_markdown(result: ScanResult) -> None:
    md = render_markdown(result, result.alerts, generated=T0)
    for heading in [
        "# Incident Report",
        "## 1. Summary",
        "## 2. Timeline",
        "## 3. Alerts",
        "## 4. Recommended actions",
        "## 5. Inputs",
    ]:
        assert heading in md
    assert "highest severity **CRITICAL**" in md
    assert "[T1110.001](https://attack.mitre.org/techniques/T1110/001/)" in md
    assert "Evidence (first 9 and most recent of 14)" in md
    assert "fail2ban" in md
    # critical alerts come first in the detail section
    assert md.index("### 3.1 [CRITICAL]") < md.index("[HIGH]", md.index("## 3. Alerts"))


def test_markdown_escapes_attacker_content() -> None:
    alert = evil_alert()
    md = render_markdown(ScanResult([alert], [ParseStats("a|b.log", "web")], [], 1), [alert], generated=T0)
    assert "a\\|b" in md and "Title \\| pipe" in md
    block = md.split("```text\n", 1)[1].split("\n```", 1)[0]
    assert "`" not in block
    assert md.count("```") == 2


def test_markdown_no_alerts() -> None:
    md = render_markdown(ScanResult([], [], [], 0, undetected=["x.bin"]), [])
    assert "No alerts were raised." in md and "_Nothing to show._" in md
    assert "No action required" in md and "unknown (skipped)" in md


def test_navigator_layer(result: ScanResult) -> None:
    layer = navigator_layer(result.alerts)
    assert layer["domain"] == "enterprise-attack"
    ids = {(t["techniqueID"], t["tactic"]) for t in layer["techniques"]}
    assert ("T1110.001", "credential-access") in ids and ("T1595.002", "reconnaissance") in ids
    scan_entry = next(t for t in layer["techniques"] if t["techniqueID"] == "T1190")
    assert scan_entry["score"] == 3 and "LH-WEB-001" in scan_entry["comment"]
    crit = next(t for t in layer["techniques"] if t["techniqueID"] == "T1070.001")
    assert crit["color"] == "#d62828"
    assert layer["gradient"]["maxValue"] == 3
    json.dumps(layer)  # serialisable


def test_navigator_empty() -> None:
    layer = navigator_layer([])
    assert layer["techniques"] == [] and layer["gradient"]["maxValue"] == 1
