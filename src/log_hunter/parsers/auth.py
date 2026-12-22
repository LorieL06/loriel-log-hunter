"""Parser for Linux ``/var/log/auth.log`` (Debian/Ubuntu) and ``/var/log/secure`` (RHEL).

Two timestamp styles are supported:

* classic syslog ``Dec 22 10:15:01 host sshd[123]: ...`` (no year, no zone)
* RFC 3339 ``2026-12-22T10:15:01.123456+03:00 host sshd[123]: ...``

**Year assumption:** classic lines carry no year. If ``--year`` is given it is used.
Otherwise the current year is assumed, and a date that would land more than one day
in the future is moved to the previous year (a December log read in January).
Inside one file, a jump from December back to January bumps the year by one.
Classic timestamps are interpreted in ``--tz`` (default UTC).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

from ..models import EVIDENCE_MAX_CHARS, Event
from .base import ParseOptions, ParseStats, Skip, iter_lines, open_text

MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
    )
}

# All patterns below are anchored and use only simple, non-nested quantifiers,
# so matching time is linear in the (already length-capped) line.
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<proc>[\w./-]{1,64})(?:\[(?P<pid>\d{1,10})\])?: (?P<msg>.*)$"
)
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) (?P<proc>[\w./-]{1,64})(?:\[(?P<pid>\d{1,10})\])?: (?P<msg>.*)$"
)
REPEATED_RE = re.compile(r"^message repeated (?P<n>\d{1,6}) times: \[ ?(?P<msg>.*?) ?\]$")

IP = r"(?P<ip>[0-9A-Fa-f:.]{2,45})"
SSH_AUTH_RE = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>[\w/-]{1,40}) for "
    r"(?P<invalid>invalid user )?(?P<user>\S*) from " + IP + r" port (?P<port>\d{1,5})"
)
SSH_INVALID_RE = re.compile(r"^Invalid user (?P<user>\S*) from " + IP)
SUDO_CMD_RE = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<problem>[^;]*?) ; )?TTY=(?P<tty>[^;]*) ; PWD=(?P<pwd>[^;]*) ; "
    r"USER=(?P<target>[^;]*) ; (?:[A-Z]+=[^;]* ; )*COMMAND=(?P<cmd>.*)$"
)
SUDO_PAM_FAIL_RE = re.compile(r"^pam_unix\(sudo:auth\): authentication failure;.*?\buser=(?P<user>\S+)")
USERADD_RE = re.compile(r"^new user: name=(?P<user>[^,\s]+),")
# usermod logs every change twice ("group" and "shadow group"); only the first is used.
USERMOD_GROUP_RE = re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
GPASSWD_RE = re.compile(r"^user (?P<user>\S+) added by (?P<actor>\S+) to group (?P<group>\S+)")


def _resolve_year(month: int, day: int, clock: str, opts: ParseOptions, state: dict[str, int]) -> datetime:
    """Build an aware datetime for a classic syslog timestamp (see module docstring)."""
    hh, mm, ss = (int(x) for x in clock.split(":"))
    year = state.get("year")
    if year is None:
        if opts.year is not None:
            year = opts.year
        else:
            now_local = opts.now.astimezone(opts.tz)
            year = now_local.year
            candidate = datetime(year, month, day, hh, mm, ss, tzinfo=opts.tz)
            if candidate > opts.now + timedelta(days=1):
                year -= 1
    elif state.get("month", month) == 12 and month == 1:
        year += 1  # new year inside the same file
    state["year"], state["month"] = year, month
    return datetime(year, month, day, hh, mm, ss, tzinfo=opts.tz)


def classify(proc: str, msg: str) -> tuple[str, dict[str, object]] | None:
    """Map one syslog message to ``(event_type, fields)``; None if not interesting."""
    if proc.startswith("sshd"):  # also matches OpenSSH 9.8+ "sshd-session"
        m = SSH_AUTH_RE.match(msg)
        if m:
            kind = "ssh_failed" if m["result"] == "Failed" else "ssh_accepted"
            return kind, {
                "user": m["user"],
                "src_ip": m["ip"],
                "port": int(m["port"]),
                "method": m["method"],
                "invalid_user": bool(m["invalid"]),
            }
        m = SSH_INVALID_RE.match(msg)
        if m:
            # Usually followed by a "Failed password for invalid user" line; kept as a
            # separate type so brute-force counting does not count one attempt twice.
            return "ssh_invalid_user", {"user": m["user"], "src_ip": m["ip"]}
        return None
    if proc == "sudo":
        m = SUDO_CMD_RE.match(msg)
        if m:
            fields: dict[str, object] = {
                "user": m["user"],
                "target_user": m["target"].strip(),
                "command": m["cmd"].strip(),
                "tty": m["tty"].strip(),
            }
            problem = (m["problem"] or "").strip()
            if problem:
                fields["reason"] = problem
                return "sudo_failure", fields
            return "sudo_command", fields
        m = SUDO_PAM_FAIL_RE.match(msg)
        if m:
            return "sudo_failure", {"user": m["user"], "reason": "authentication failure"}
        return None
    if proc == "useradd":
        m = USERADD_RE.match(msg)
        return ("user_created", {"user": m["user"]}) if m else None
    if proc in {"usermod", "gpasswd"}:
        m = USERMOD_GROUP_RE.match(msg) or GPASSWD_RE.match(msg)
        return ("group_member_added", {"user": m["user"], "group": m["group"]}) if m else None
    return None


def parse_line(line: str, line_no: int, file: str, opts: ParseOptions, state: dict[str, int]) -> Event | Skip:
    m = SYSLOG_RE.match(line)
    if m:
        month = MONTHS.get(m["mon"])
        if month is None:
            return Skip.MALFORMED
        try:
            ts = _resolve_year(month, int(m["day"]), m["time"], opts, state)
        except ValueError:  # e.g. "Feb 30" or "25:00:00"
            return Skip.MALFORMED
    else:
        m = ISO_RE.match(line)
        if not m:
            return Skip.MALFORMED
        try:
            ts = datetime.fromisoformat(m["ts"])
        except ValueError:
            return Skip.MALFORMED
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=opts.tz)

    msg, count = m["msg"], 1
    rep = REPEATED_RE.match(msg)
    if rep:
        msg, count = rep["msg"], int(rep["n"])

    result = classify(m["proc"], msg)
    if result is None:
        return Skip.IGNORED
    event_type, fields = result
    fields["host"] = m["host"]
    fields["process"] = m["proc"]
    return Event(ts, "auth", event_type, fields, line[:EVIDENCE_MAX_CHARS], file, line_no, count)


def parse_file(path: Path, stats: ParseStats, opts: ParseOptions) -> Iterator[Event]:
    state: dict[str, int] = {}
    with open_text(path) as handle:
        for line_no, line in iter_lines(handle, stats):
            outcome = parse_line(line, line_no, str(path), opts, state)
            stats.record(line_no, outcome)
            if isinstance(outcome, Event):
                yield outcome
