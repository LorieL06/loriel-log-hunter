from __future__ import annotations

import gzip
from datetime import UTC, datetime, timedelta, timezone

import pytest

from log_hunter.models import Event
from log_hunter.parsers import auth
from log_hunter.parsers.base import MAX_LINE_LENGTH, ParseOptions, ParseStats, Skip


def parse(line: str, opts: ParseOptions | None = None, state: dict | None = None):
    return auth.parse_line(
        line, 1, "auth.log", opts or ParseOptions(year=2026), {} if state is None else state
    )


def test_failed_password() -> None:
    ev = parse("Dec 22 10:15:01 web01 sshd[123]: Failed password for root from 203.0.113.5 port 4242 ssh2")
    assert isinstance(ev, Event)
    assert ev.event_type == "ssh_failed"
    assert ev.fields["user"] == "root"
    assert ev.fields["src_ip"] == "203.0.113.5"
    assert ev.fields["port"] == 4242
    assert ev.fields["host"] == "web01"
    assert ev.timestamp == datetime(2026, 12, 22, 10, 15, 1, tzinfo=UTC)


def test_failed_invalid_user_and_accepted() -> None:
    ev = parse(
        "Dec 22 10:15:01 h sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 1 ssh2"
    )
    assert (
        ev.event_type == "ssh_failed" and ev.fields["invalid_user"] is True and ev.fields["user"] == "admin"
    )
    ev = parse(
        "Dec 22 10:15:01 h sshd-session[1]: Accepted publickey for alice from 2001:db8::1 port 22 ssh2: RSA x"
    )
    assert ev.event_type == "ssh_accepted"
    assert ev.fields["src_ip"] == "2001:db8::1"
    assert ev.fields["method"] == "publickey"


def test_invalid_user_line_is_separate_type() -> None:
    ev = parse("Dec 22 10:15:01 h sshd[1]: Invalid user oracle from 192.0.2.9 port 5555")
    assert ev.event_type == "ssh_invalid_user"
    assert ev.fields == {"user": "oracle", "src_ip": "192.0.2.9", "host": "h", "process": "sshd"}


def test_message_repeated_sets_count() -> None:
    ev = parse(
        "Dec 22 10:15:01 h sshd[1]: message repeated 4 times: [ Failed password for root "
        "from 203.0.113.5 port 1 ssh2]"
    )
    assert ev.event_type == "ssh_failed"
    assert ev.count == 4


def test_single_digit_day_padding() -> None:
    ev = parse("Jan  5 01:02:03 h sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2")
    assert ev.timestamp.month == 1 and ev.timestamp.day == 5


@pytest.mark.parametrize(
    ("msg", "etype", "extra"),
    [
        (
            "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
            "sudo_command",
            {"user": "alice", "target_user": "root", "command": "/bin/bash"},
        ),
        (
            "alice : TTY=pts/0 ; PWD=/x ; USER=root ; ENV=A=1 ; COMMAND=/usr/bin/id -u",
            "sudo_command",
            {"command": "/usr/bin/id -u"},
        ),
        (
            "bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/su",
            "sudo_failure",
            {"user": "bob", "reason": "3 incorrect password attempts"},
        ),
        (
            "eve : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/eve ; USER=root ; COMMAND=/bin/sh",
            "sudo_failure",
            {"reason": "user NOT in sudoers"},
        ),
        (
            "pam_unix(sudo:auth): authentication failure; logname=bob uid=1 euid=0 tty=/dev/pts/1 "
            "ruser=bob rhost=  user=bob",
            "sudo_failure",
            {"user": "bob"},
        ),
    ],
)
def test_sudo(msg: str, etype: str, extra: dict) -> None:
    ev = parse(f"Dec 22 10:15:01 h sudo: {msg}")
    assert ev.event_type == etype
    for key, value in extra.items():
        assert ev.fields[key] == value


def test_account_events() -> None:
    ev = parse("Dec 22 10:15:01 h useradd[9]: new user: name=evil, UID=1001, GID=1001, home=/home/evil")
    assert ev.event_type == "user_created" and ev.fields["user"] == "evil"
    ev = parse("Dec 22 10:15:01 h usermod[9]: add 'evil' to group 'sudo'")
    assert ev.event_type == "group_member_added" and ev.fields["group"] == "sudo"
    assert parse("Dec 22 10:15:01 h usermod[9]: add 'evil' to shadow group 'sudo'") is Skip.IGNORED
    ev = parse("Dec 22 10:15:01 h gpasswd[9]: user evil added by root to group wheel")
    assert ev.fields == {"user": "evil", "group": "wheel", "host": "h", "process": "gpasswd"}


@pytest.mark.parametrize(
    "line",
    [
        "Dec 22 10:15:01 h CRON[1]: pam_unix(cron:session): session opened for user root",
        "Dec 22 10:15:01 h sshd[1]: Connection closed by 203.0.113.5 port 22 [preauth]",
        "Dec 22 10:15:01 h sudo: something unexpected",
        "Dec 22 10:15:01 h useradd[1]: new group: name=x, GID=5",
        "Dec 22 10:15:01 h usermod[1]: change user 'x' shell",
    ],
)
def test_ignored_lines(line: str) -> None:
    assert parse(line) is Skip.IGNORED


@pytest.mark.parametrize(
    "line",
    [
        "garbage",
        "Dec 22 10:4",
        "Foo 22 10:15:01 h sshd[1]: x",
        "Feb 30 10:15:01 h sshd[1]: x",
        "Dec 22 25:15:01 h sshd[1]: x",
        "2026-13-45T10:00:00Z h sshd[1]: x",
    ],
)
def test_malformed_lines(line: str) -> None:
    assert parse(line) is Skip.MALFORMED


def test_iso_timestamps_keep_offset_and_naive_uses_tz() -> None:
    ev = parse("2026-12-22T13:15:01.123456+03:00 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2")
    assert ev.timestamp.utcoffset() == timedelta(hours=3)
    ist = timezone(timedelta(hours=3))
    ev = parse(
        "2026-12-22T13:15:01 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2",
        ParseOptions(tz=ist),
    )
    assert ev.timestamp.tzinfo is ist


def test_classic_timestamp_uses_tz_option() -> None:
    ist = timezone(timedelta(hours=3))
    ev = parse(
        "Dec 22 13:00:00 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2",
        ParseOptions(year=2026, tz=ist),
    )
    assert ev.timestamp.astimezone(UTC).hour == 10


def test_year_guess_moves_future_dates_to_last_year() -> None:
    now = datetime(2027, 1, 3, tzinfo=UTC)
    ev = parse(
        "Dec 31 23:00:00 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2", ParseOptions(now=now)
    )
    assert ev.timestamp.year == 2026
    ev = parse(
        "Jan  2 23:00:00 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2", ParseOptions(now=now)
    )
    assert ev.timestamp.year == 2027


def test_year_rollover_inside_file() -> None:
    state: dict = {}
    o = ParseOptions(year=2026)
    a = parse("Dec 31 23:59:59 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2", o, state)
    b = parse("Jan  1 00:00:01 h sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2", o, state)
    assert a.timestamp.year == 2026 and b.timestamp.year == 2027


def test_parse_file_counts_everything(tmp_path) -> None:
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 22 10:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n"
        "\n"
        "not a log line\n"
        "Dec 22 10:00:01 h CRON[2]: session opened\n" + "x" * (MAX_LINE_LENGTH * 3) + "\n"
        "Dec 22 10:00:02 h sshd[1]: Accepted password for root from 192.0.2.1 port 1 ssh2\n"
    )
    stats = ParseStats(str(log), "auth")
    events = list(auth.parse_file(log, stats, ParseOptions(year=2026)))
    assert [e.event_type for e in events] == ["ssh_failed", "ssh_accepted"]
    assert [e.line_no for e in events] == [1, 6]
    assert stats.lines == 6
    assert stats.events == 2 and stats.malformed == 1 and stats.too_long == 1 and stats.ignored == 2
    assert stats.skipped == 2
    assert stats.malformed_examples == [3]


def test_oversized_last_line_without_newline(tmp_path) -> None:
    log = tmp_path / "auth.log"
    log.write_text("y" * (MAX_LINE_LENGTH + 10))
    stats = ParseStats(str(log), "auth")
    assert list(auth.parse_file(log, stats, ParseOptions(year=2026))) == []
    assert stats.too_long == 1


def test_gzip_input(tmp_path) -> None:
    log = tmp_path / "auth.log.1.gz"
    with gzip.open(log, "wt") as fh:
        fh.write("Dec 22 10:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n")
    stats = ParseStats(str(log), "auth")
    assert len(list(auth.parse_file(log, stats, ParseOptions(year=2026)))) == 1


def test_evidence_is_truncated() -> None:
    long_user = "a" * 1000
    ev = parse(f"Dec 22 10:15:01 h sshd[1]: Failed password for {long_user} from 192.0.2.1 port 1 ssh2")
    assert len(ev.raw) == 500
