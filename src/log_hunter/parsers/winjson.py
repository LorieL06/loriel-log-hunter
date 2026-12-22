"""Parser for Windows Security events exported to JSON.

Supported input (documented shape)
----------------------------------
The file is either a JSON **array** of event objects, a single object, or **JSON Lines**
(one object per line, which is streamed and recommended for big exports). Produce it with::

    Get-WinEvent -FilterHashtable @{LogName='Security'} -MaxEvents 5000 |
        Select-Object Id, TimeCreated, MachineName, Message, Properties |
        ConvertTo-Json -Depth 4 | Out-File security.json -Encoding utf8

Each object may use these keys (the first one found wins):

* event id:   ``Id`` | ``EventID`` | ``EventId``
* time:       ``TimeCreated`` | ``TimeGenerated`` - ISO 8601 string, ``/Date(ms)/``
  (Windows PowerShell 5.1) or an object with a ``value`` key holding either
* computer:   ``MachineName`` | ``Computer``
* details:    ``EventData`` (dict of named fields, e.g. ``TargetUserName``, ``IpAddress``) -
  the most reliable form; else ``Properties`` (list of ``{"Value": ...}``, mapped by
  position for the event ids we use); else the text of ``Message``.

Times without an offset are interpreted in ``--tz`` (default UTC).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..models import EVIDENCE_MAX_CHARS, Event
from .base import MAX_LINE_LENGTH, ParseOptions, ParseStats, Skip, open_text

# Whole-file JSON (arrays) must be loaded at once; refuse anything absurdly large.
MAX_JSON_DOCUMENT_BYTES = 256 * 1024 * 1024

# Positional layout of `Properties` for the event ids the shipped rules use
# (from the Windows event schemas). Only the fields we need are listed.
PROPERTY_MAP: dict[int, dict[str, int]] = {
    4624: {"SubjectUserName": 1, "TargetUserName": 5, "LogonType": 8, "IpAddress": 18},
    4625: {"SubjectUserName": 1, "TargetUserName": 5, "LogonType": 10, "IpAddress": 19},
    4720: {"TargetUserName": 0, "SubjectUserName": 4},
    4728: {"MemberName": 0, "MemberSid": 1, "TargetUserName": 2, "SubjectUserName": 6},
    4732: {"MemberName": 0, "MemberSid": 1, "TargetUserName": 2, "SubjectUserName": 6},
    4756: {"MemberName": 0, "MemberSid": 1, "TargetUserName": 2, "SubjectUserName": 6},
    1102: {"SubjectUserName": 1},
}
GROUP_EVENTS = {4728, 4732, 4756}

DOTNET_DATE_RE = re.compile(r"^/Date\((?P<ms>-?\d{1,15})(?:[+-]\d{4})?\)/$")
ACCOUNT_NAME_RE = re.compile(r"Account Name:[ \t]*([^\r\n]*)")
SOURCE_ADDR_RE = re.compile(r"Source Network Address:[ \t]*([^\r\n]*)")
GROUP_NAME_RE = re.compile(r"Group Name:[ \t]*([^\r\n]*)")
SECURITY_ID_RE = re.compile(r"Security ID:[ \t]*([^\r\n]*)")


def _first(rec: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in rec and rec[key] is not None:
            return rec[key]
    return None


def parse_time(value: Any, opts: ParseOptions) -> datetime | None:
    if isinstance(value, dict):
        value = _first(value, "value", "DateTime")
    if not isinstance(value, str):
        return None
    m = DOTNET_DATE_RE.match(value.strip())
    if m:
        return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(m["ms"]))
    try:
        ts = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=opts.tz)


def _clean(value: Any) -> str:
    text = "" if value is None else str(value).strip()
    return text[:256]


def extract_data(rec: dict[str, Any], event_id: int) -> dict[str, str]:
    """Return named event fields from EventData, Properties or Message (in that order)."""
    data = rec.get("EventData")
    if isinstance(data, dict):
        return {str(k): _clean(v) for k, v in data.items()}

    props = rec.get("Properties")
    layout = PROPERTY_MAP.get(event_id)
    if isinstance(props, list) and layout:
        out: dict[str, str] = {}
        for name, idx in layout.items():
            if idx < len(props):
                item = props[idx]
                out[name] = _clean(item.get("Value") if isinstance(item, dict) else item)
        return out

    message = rec.get("Message")
    if isinstance(message, str):
        msg = message[: MAX_LINE_LENGTH * 4]
        out = {}
        names = [n.strip() for n in ACCOUNT_NAME_RE.findall(msg)]
        if names:
            out["SubjectUserName"] = names[0]
            # The last real "Account Name" is the target (new logon / failed account / new user).
            real = [n for n in names[1:] if n and n != "-"]
            out["TargetUserName"] = real[-1] if real else "-"
            if event_id in GROUP_EVENTS:
                out["MemberName"] = names[1] if len(names) > 1 else ""
                sids = [s.strip() for s in SECURITY_ID_RE.findall(msg)]
                out["MemberSid"] = sids[1] if len(sids) > 1 else ""
        addr = SOURCE_ADDR_RE.search(msg)
        if addr:
            out["IpAddress"] = addr.group(1).strip()
        group = GROUP_NAME_RE.search(msg)
        if group:
            out["TargetUserName"] = group.group(1).strip()
        return out
    return {}


def normalise(rec: Any, idx: int, file: str, opts: ParseOptions) -> Event | Skip:
    if not isinstance(rec, dict):
        return Skip.MALFORMED
    raw_id = _first(rec, "Id", "EventID", "EventId")
    try:
        event_id = int(raw_id)
    except (TypeError, ValueError):
        return Skip.MALFORMED
    ts = parse_time(_first(rec, "TimeCreated", "TimeGenerated"), opts)
    if ts is None:
        return Skip.MALFORMED

    data = extract_data(rec, event_id)
    fields: dict[str, object] = {
        "event_id": event_id,
        "computer": _clean(_first(rec, "MachineName", "Computer")),
        "subject_user": data.get("SubjectUserName", ""),
        "src_ip": data.get("IpAddress", "") or "-",
    }
    if event_id in GROUP_EVENTS:
        # For group-membership events TargetUserName is the *group*.
        member = data.get("MemberName", "")
        fields["group"] = data.get("TargetUserName", "")
        fields["user"] = member if member not in {"", "-"} else data.get("MemberSid", "")
    else:
        fields["user"] = data.get("TargetUserName", "")
    if "LogonType" in data:
        fields["logon_type"] = data["LogonType"]

    raw = json.dumps(
        {"Id": event_id, "TimeCreated": ts.isoformat(), **{k: v for k, v in fields.items() if v}},
        ensure_ascii=False,
    )
    return Event(ts, "winjson", f"win_{event_id}", fields, raw[:EVIDENCE_MAX_CHARS], file, idx)


def _records(path: Path, stats: ParseStats) -> Iterator[tuple[int, Any]]:
    """Yield ``(record_no, object)``; streams JSON Lines, loads arrays whole (size-capped)."""
    with open_text(path) as handle:
        head = handle.read(1)
        while head and head.isspace():
            head = handle.read(1)
        if not head:
            return
        if head == "{":
            first_line = "{" + handle.readline(MAX_LINE_LENGTH)
            try:
                first_obj = json.loads(first_line)
            except json.JSONDecodeError:
                first_obj = None
            if first_obj is not None:  # JSON Lines: stream it
                stats.lines += 1
                yield 1, first_obj
                no = 1
                for line in iter(lambda: handle.readline(MAX_LINE_LENGTH + 1), ""):
                    no += 1
                    stats.lines += 1
                    if len(line) > MAX_LINE_LENGTH and not line.endswith("\n"):
                        while line and not line.endswith("\n"):
                            line = handle.readline(MAX_LINE_LENGTH + 1)
                        stats.too_long += 1
                        continue
                    if not line.strip():
                        stats.ignored += 1
                        continue
                    try:
                        yield no, json.loads(line)
                    except json.JSONDecodeError:
                        stats.record(no, Skip.MALFORMED)
                return
            text = first_line
        else:
            text = head
        rest = handle.read(MAX_JSON_DOCUMENT_BYTES + 1 - len(text))
    text += rest
    if len(text) > MAX_JSON_DOCUMENT_BYTES:
        raise ValueError(f"{path}: JSON document too large; export as JSON Lines instead")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON ({exc.msg} at line {exc.lineno})") from None
    items = doc if isinstance(doc, list) else [doc]
    for no, item in enumerate(items, 1):
        stats.lines += 1
        yield no, item


def parse_file(path: Path, stats: ParseStats, opts: ParseOptions) -> Iterator[Event]:
    for no, rec in _records(path, stats):
        outcome = normalise(rec, no, str(path), opts)
        stats.record(no, outcome)
        if isinstance(outcome, Event):
            yield outcome
