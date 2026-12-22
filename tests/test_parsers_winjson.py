from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest

from log_hunter.models import Event
from log_hunter.parsers import winjson
from log_hunter.parsers.base import MAX_LINE_LENGTH, ParseOptions, ParseStats, Skip

OPTS = ParseOptions()


def norm(rec: object) -> Event | Skip:
    return winjson.normalise(rec, 1, "sec.json", OPTS)


def test_eventdata_shape() -> None:
    ev = norm(
        {
            "Id": 4625,
            "TimeCreated": "2026-12-22T10:00:00.1234567+03:00",
            "MachineName": "DC01",
            "EventData": {
                "TargetUserName": "administrator",
                "IpAddress": "203.0.113.9",
                "SubjectUserName": "-",
                "LogonType": "10",
            },
        }
    )
    assert ev.event_type == "win_4625" and ev.source == "winjson"
    assert ev.fields["event_id"] == 4625
    assert ev.fields["user"] == "administrator" and ev.fields["src_ip"] == "203.0.113.9"
    assert ev.fields["logon_type"] == "10" and ev.fields["computer"] == "DC01"
    assert ev.timestamp.utcoffset() == timedelta(hours=3)
    assert json.loads(ev.raw)["Id"] == 4625


def test_eventid_key_and_dotnet_date() -> None:
    ev = norm(
        {"EventID": "1102", "TimeCreated": "/Date(1766397600000)/", "EventData": {"SubjectUserName": "admin"}}
    )
    assert ev.event_type == "win_1102"
    assert ev.timestamp == datetime(2025, 12, 22, 10, 0, tzinfo=UTC)
    assert ev.fields["subject_user"] == "admin" and ev.fields["src_ip"] == "-"


def test_time_as_object_and_naive_iso() -> None:
    ev = norm({"Id": 4720, "TimeCreated": {"value": "/Date(0)/", "DateTime": "x"}, "EventData": {}})
    assert ev.timestamp.year == 1970
    ist = timezone(timedelta(hours=3))
    ev = winjson.normalise({"Id": 4720, "TimeCreated": "2026-12-22T10:00:00"}, 1, "f", ParseOptions(tz=ist))
    assert ev.timestamp.tzinfo is ist


def test_properties_shape_for_4625() -> None:
    props = [{"Value": f"v{i}"} for i in range(21)]
    props[5] = {"Value": "bob"}
    props[19] = {"Value": "198.51.100.4"}
    ev = norm({"Id": 4625, "TimeCreated": "2026-12-22T10:00:00Z", "Properties": props})
    assert ev.fields["user"] == "bob" and ev.fields["src_ip"] == "198.51.100.4"


def test_properties_short_list_and_plain_values() -> None:
    ev = norm({"Id": 4720, "TimeCreated": "2026-12-22T10:00:00Z", "Properties": ["newuser"]})
    assert ev.fields["user"] == "newuser" and ev.fields["subject_user"] == ""


def test_group_event_from_message() -> None:
    msg = (
        "Subject:\r\n\tSecurity ID:\tS-1-5-21-1\r\n\tAccount Name:\tadmin\r\n"
        "Member:\r\n\tSecurity ID:\tS-1-5-21-1-1107\r\n\tAccount Name:\t-\r\n"
        "Group:\r\n\tSecurity ID:\tS-1-5-32-544\r\n\tGroup Name:\tAdministrators\r\n"
    )
    ev = norm({"Id": 4732, "TimeCreated": "2026-12-22T10:00:00Z", "Message": msg})
    assert ev.fields["group"] == "Administrators"
    assert ev.fields["user"] == "S-1-5-21-1-1107"
    assert ev.fields["subject_user"] == "admin"


def test_group_event_member_name_preferred() -> None:
    ev = norm(
        {
            "Id": 4728,
            "TimeCreated": "2026-12-22T10:00:00Z",
            "EventData": {"MemberName": "CN=Eve", "TargetUserName": "Domain Admins"},
        }
    )
    assert ev.fields["user"] == "CN=Eve" and ev.fields["group"] == "Domain Admins"


def test_logon_message_fallback() -> None:
    msg = (
        "Subject:\n Account Name: -\nAccount For Which Logon Failed:\n Account Name: alice\n"
        "Network Information:\n Source Network Address: 192.0.2.44\n"
    )
    ev = norm({"Id": 4625, "TimeCreated": "2026-12-22T10:00:00Z", "Message": msg})
    assert ev.fields["user"] == "alice" and ev.fields["src_ip"] == "192.0.2.44"


def test_record_without_details() -> None:
    ev = norm({"Id": 4634, "TimeCreated": "2026-12-22T10:00:00Z"})
    assert ev.event_type == "win_4634" and ev.fields["user"] == ""


@pytest.mark.parametrize(
    "rec",
    [
        "not an object",
        {"TimeCreated": "2026-12-22T10:00:00Z"},
        {"Id": "abc", "TimeCreated": "2026-12-22T10:00:00Z"},
        {"Id": 4625},
        {"Id": 4625, "TimeCreated": "yesterday"},
        {"Id": 4625, "TimeCreated": 12345},
    ],
)
def test_malformed_records(rec: object) -> None:
    assert norm(rec) is Skip.MALFORMED


def _parse(path) -> tuple[list[Event], ParseStats]:
    stats = ParseStats(str(path), "winjson")
    return list(winjson.parse_file(path, stats, OPTS)), stats


REC = {"Id": 4625, "TimeCreated": "2026-12-22T10:00:00Z", "EventData": {"IpAddress": "192.0.2.1"}}


def test_json_array(tmp_path) -> None:
    p = tmp_path / "a.json"
    p.write_text(json.dumps([REC, {"bad": 1}, REC], indent=2))
    events, stats = _parse(p)
    assert len(events) == 2 and stats.malformed == 1 and stats.lines == 3
    assert [e.line_no for e in events] == [1, 3]


def test_single_pretty_object(tmp_path) -> None:
    p = tmp_path / "one.json"
    p.write_text(json.dumps(REC, indent=2))
    events, _ = _parse(p)
    assert len(events) == 1


def test_json_lines_streaming(tmp_path) -> None:
    p = tmp_path / "x.jsonl"
    p.write_text(
        "\n".join([json.dumps(REC), "", "{broken", json.dumps(REC), "{" + " " * (MAX_LINE_LENGTH + 5) + "}"])
        + "\n"
    )
    events, stats = _parse(p)
    assert len(events) == 2
    assert stats.malformed == 1 and stats.ignored == 1 and stats.too_long == 1


def test_empty_and_invalid_files(tmp_path) -> None:
    empty = tmp_path / "e.json"
    empty.write_text("   \n")
    assert _parse(empty)[0] == []
    bad = tmp_path / "b.json"
    bad.write_text("[{]")
    with pytest.raises(ValueError, match="invalid JSON"):
        _parse(bad)


def test_document_size_cap(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(winjson, "MAX_JSON_DOCUMENT_BYTES", 50)
    p = tmp_path / "big.json"
    p.write_text(json.dumps([REC] * 5))
    with pytest.raises(ValueError, match="too large"):
        _parse(p)
