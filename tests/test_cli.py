from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from log_hunter.cli import EXIT_ALERTS, EXIT_ERROR, EXIT_OK, main

from .conftest import SAMPLES

ARGS = ["scan", "--input", str(SAMPLES), "--year", "2026"]


def test_table_default_exits_1_on_high(capsys) -> None:
    assert main(ARGS) == EXIT_ALERTS
    out = capsys.readouterr().out
    assert "LH-AUTH-001" in out and "19 alert(s)" in out


def test_fail_on_levels(capsys) -> None:
    assert main([*ARGS, "--fail-on", "never"]) == EXIT_OK
    assert main([*ARGS, "--fail-on", "critical"]) == EXIT_ALERTS
    web_only = ["scan", "-i", str(SAMPLES / "access.log"), "--fail-on", "critical"]
    assert main(web_only) == EXIT_OK  # web sample has no critical alerts


def test_min_severity_filter(capsys) -> None:
    main([*ARGS, "--format", "json", "--min-severity", "critical"])
    doc = json.loads(capsys.readouterr().out)
    assert len(doc["alerts"]) == 3
    assert {a["severity"] for a in doc["alerts"]} == {"critical"}


def test_markdown_out_and_navigator(tmp_path: Path, capsys) -> None:
    report, layer = tmp_path / "report.md", tmp_path / "layer.json"
    code = main([*ARGS, "-f", "md", "-o", str(report), "--navigator", str(layer)])
    assert code == EXIT_ALERTS
    err = capsys.readouterr().err
    assert "report written" in err and "Navigator layer written" in err
    assert report.read_text().startswith("# Incident Report")
    assert json.loads(layer.read_text())["techniques"]


def test_forced_type_and_timezone(capsys) -> None:
    code = main(
        [
            "scan",
            "-i",
            str(SAMPLES / "auth.log"),
            "-t",
            "auth",
            "--year",
            "2026",
            "--tz",
            "+03:00",
            "-f",
            "json",
            "--fail-on",
            "never",
        ]
    )
    assert code == EXIT_OK
    doc = json.loads(capsys.readouterr().out)
    brute = next(a for a in doc["alerts"] if a["rule_id"] == "LH-AUTH-001")
    assert brute["first_seen"].endswith("+03:00")


def test_named_timezone(capsys) -> None:
    pytest.importorskip("zoneinfo")
    try:
        from zoneinfo import ZoneInfo

        ZoneInfo("Europe/Istanbul")
    except Exception:
        pytest.skip("tz database not available")
    assert main([*ARGS, "--tz", "Europe/Istanbul", "--fail-on", "never"]) == EXIT_OK


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["scan", "-i", "/nonexistent/path"], "input not found"),
        ([*ARGS, "--tz", "Mars/Olympus"], "unknown time zone"),
        ([*ARGS, "--year", "12"], "--year"),
        ([*ARGS, "--rules", "/nonexistent/rules"], "rules location not found"),
    ],
)
def test_errors_exit_2(argv: list[str], message: str, capsys) -> None:
    assert main(argv) == EXIT_ERROR
    assert message in capsys.readouterr().err


def test_bad_severity_is_usage_error(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main([*ARGS, "--min-severity", "extreme"])
    assert exc.value.code == 2
    assert "unknown severity" in capsys.readouterr().err


def test_custom_rules_dir(tmp_path: Path, capsys) -> None:
    (tmp_path / "mine.yml").write_text(
        "rules:\n"
        "  - id: MY-1\n    title: Any 404\n    severity: low\n"
        "    mitre: {technique: T1595.002, tactic: reconnaissance}\n"
        "    match: {status: 404}\n"
    )
    code = main(["scan", "-i", str(SAMPLES / "access.log"), "-r", str(tmp_path), "-f", "json"])
    assert code == EXIT_OK  # only low alerts, default --fail-on is high
    doc = json.loads(capsys.readouterr().out)
    assert {a["rule_id"] for a in doc["alerts"]} == {"MY-1"}


def test_rules_command(capsys) -> None:
    assert main(["rules"]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.count("\n") == 17 and "LH-WIN-005" in out and "sequence" in out


def test_version(capsys) -> None:
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "log-hunter" in capsys.readouterr().out


def test_module_entry_point() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "log_hunter", "rules"], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0 and "LH-AUTH-001" in proc.stdout
