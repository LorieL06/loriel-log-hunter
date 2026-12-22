"""Generate the synthetic sample logs in ``samples/``.

Everything here is fake: IP addresses come only from the documentation ranges
192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737), host names use
example.com/.example. The output is deterministic so the samples can be regenerated.

    python scripts/make_samples.py
"""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
rng = random.Random(1881)  # fixed seed -> identical files every run
BASE = datetime(2026, 12, 22, 9, 0, 0, tzinfo=UTC)


def syslog_ts(t: datetime) -> str:
    return t.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if t.day < 10 else t.strftime("%b %d %H:%M:%S")


def auth_log() -> list[str]:
    host = "srv-web01"
    lines: list[tuple[datetime, str]] = []

    def add(t: datetime, proc: str, msg: str) -> None:
        pid = rng.randint(1000, 65000)
        lines.append((t, f"{syslog_ts(t)} {host} {proc}[{pid}]: {msg}"))

    # --- benign noise across the morning
    for i in range(0, 180, 15):
        t = BASE + timedelta(minutes=i)
        add(t, "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
        add(t + timedelta(seconds=1), "CRON", "pam_unix(cron:session): session closed for user root")
    add(
        BASE + timedelta(minutes=3),
        "sshd",
        "Accepted publickey for alice from 198.51.100.10 port 50122 ssh2: ED25519 SHA256:fakefingerprint",
    )
    add(BASE + timedelta(minutes=3, seconds=1), "systemd-logind", "New session 41 of user alice.")
    lines.append(
        (
            BASE + timedelta(minutes=5),
            f"{syslog_ts(BASE + timedelta(minutes=5))} {host} sudo:    alice : TTY=pts/0 ; "
            "PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update",
        )
    )
    add(
        BASE + timedelta(minutes=20), "sshd", "Failed password for alice from 198.51.100.10 port 50201 ssh2"
    )  # one typo: no alert
    add(
        BASE + timedelta(minutes=20, seconds=6),
        "sshd",
        "Accepted password for alice from 198.51.100.10 port 50202 ssh2",
    )

    # --- attack 1: SSH brute force from 203.0.113.50 that finally succeeds
    t = BASE + timedelta(minutes=42)
    for _ in range(12):
        t += timedelta(seconds=rng.randint(2, 4))
        add(t, "sshd", f"Failed password for root from 203.0.113.50 port {rng.randint(40000, 60000)} ssh2")
    t += timedelta(seconds=2)
    add(t, "sshd", "Invalid user admin from 203.0.113.50 port 41022")
    add(
        t + timedelta(seconds=1),
        "sshd",
        "Failed password for invalid user admin from 203.0.113.50 port 41022 ssh2",
    )
    t += timedelta(seconds=5)
    add(t, "sshd", "Accepted password for deploy from 203.0.113.50 port 41100 ssh2")
    add(t + timedelta(seconds=1), "systemd-logind", "New session 42 of user deploy.")

    # --- attacker escalates and persists
    t += timedelta(minutes=2)
    lines.append(
        (
            t,
            f"{syslog_ts(t)} {host} sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; "
            "USER=root ; COMMAND=/bin/bash",
        )
    )
    t += timedelta(minutes=1)
    add(t, "useradd", "new group: name=backdoor, GID=1002")
    add(
        t + timedelta(seconds=1),
        "useradd",
        "new user: name=backdoor, UID=1002, GID=1002, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/1",
    )
    add(t + timedelta(seconds=20), "usermod", "add 'backdoor' to group 'sudo'")
    add(t + timedelta(seconds=20), "usermod", "add 'backdoor' to shadow group 'sudo'")

    # --- second, slower brute force using syslog's "message repeated" compression
    t = BASE + timedelta(minutes=70)
    add(t, "sshd", "Failed password for root from 203.0.113.51 port 33001 ssh2")
    add(
        t + timedelta(seconds=10),
        "sshd",
        "message repeated 3 times: [ Failed password for root from 203.0.113.51 port 33001 ssh2]",
    )
    add(t + timedelta(seconds=30), "sshd", "Failed password for root from 203.0.113.51 port 33002 ssh2")

    # --- sudo password guessing by "intern", and a sudo attempt by a non-sudoer
    t = BASE + timedelta(minutes=95)
    for i in range(2):
        add(
            t + timedelta(seconds=10 * i),
            "sudo",
            "pam_unix(sudo:auth): authentication failure; logname=intern uid=1003 euid=0 "
            "tty=/dev/pts/2 ruser=intern rhost=  user=intern",
        )
    t2 = t + timedelta(seconds=30)
    lines.append(
        (
            t2,
            f"{syslog_ts(t2)} {host} sudo:   intern : 3 incorrect password attempts ; "
            "TTY=pts/2 ; PWD=/home/intern ; USER=root ; COMMAND=/usr/bin/su -",
        )
    )
    t3 = t + timedelta(minutes=10)
    lines.append(
        (
            t3,
            f"{syslog_ts(t3)} {host} sudo:    guest : user NOT in sudoers ; TTY=pts/3 ; "
            "PWD=/home/guest ; USER=root ; COMMAND=/bin/cat /etc/shadow",
        )
    )

    lines.sort(key=lambda x: x[0])
    out = [line for _, line in lines]
    # --- a few corrupted lines (they must be counted as skipped, not crash the tool)
    out.insert(10, "%%% corrupted line written during a disk-full event %%%")
    out.insert(25, "Dec 22 10:4")
    return out


def access_log() -> list[str]:
    browsers = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    ]
    pages = [
        "/",
        "/about",
        "/products",
        "/products?id=3",
        "/contact",
        "/css/site.css",
        "/js/app.js",
        "/img/logo.png",
        "/api/products?page=2&sort=price",
    ]
    rows: list[tuple[datetime, str]] = []

    def add(t: datetime, ip: str, req: str, status: int, size: int, ua: str, ref: str = "-") -> None:
        stamp = t.strftime("%d/%b/%Y:%H:%M:%S +0000")
        rows.append((t, f'{ip} - - [{stamp}] "{req}" {status} {size} "{ref}" "{ua}"'))

    # benign browsing
    for i in range(120):
        t = BASE + timedelta(seconds=i * 75 + rng.randint(0, 30))
        ip = f"198.51.100.{rng.randint(20, 60)}"
        page = rng.choice(pages)
        status = rng.choice([200, 200, 200, 200, 304])
        add(
            t,
            ip,
            f"GET {page} HTTP/1.1",
            status,
            rng.randint(300, 9000) if status == 200 else 0,
            rng.choice(browsers),
            "https://www.example.com/",
        )
    add(BASE + timedelta(minutes=11), "198.51.100.21", "GET /favicon.ico HTTP/1.1", 404, 153, browsers[0])
    add(BASE + timedelta(minutes=12), "198.51.100.22", "POST /contact HTTP/1.1", 200, 512, browsers[1])

    # SQL injection with sqlmap
    t = BASE + timedelta(minutes=30)
    for payload in [
        "/products.php?id=1%27%20AND%20%271%27%3D%271",
        "/products.php?id=1%20UNION%20ALL%20SELECT%20NULL,username,password%20FROM%20users--",
        "/products.php?id=1%27%20AND%20SLEEP(5)--%20-",
        "/products.php?id=1%20AND%201=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables",
    ]:
        t += timedelta(seconds=3)
        add(t, "192.0.2.66", f"GET {payload} HTTP/1.1", 500, 0, "sqlmap/1.8.11#stable (https://sqlmap.org)")

    # reflected XSS probes from a normal-looking browser
    t = BASE + timedelta(minutes=48)
    add(
        t,
        "192.0.2.77",
        "GET /search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E HTTP/1.1",
        200,
        2311,
        browsers[1],
    )
    add(
        t + timedelta(seconds=9),
        "192.0.2.77",
        "GET /search?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1",
        200,
        2290,
        browsers[1],
    )

    # path traversal, including double URL encoding
    t = BASE + timedelta(minutes=61)
    add(t, "192.0.2.88", "GET /download?file=../../../../etc/passwd HTTP/1.1", 400, 0, "curl/8.5.0")
    add(
        t + timedelta(seconds=4),
        "192.0.2.88",
        "GET /download?file=%252e%252e%252f%252e%252e%252fwindows%252fwin.ini HTTP/1.1",
        400,
        0,
        "curl/8.5.0",
    )

    # gobuster directory brute force: burst of 404s
    t = BASE + timedelta(minutes=80)
    words = [
        "admin",
        "backup",
        "backup.zip",
        "old",
        "test",
        ".git/config",
        ".env",
        "config.php.bak",
        "wp-admin",
        "phpmyadmin",
        "server-status",
        "db.sql",
        "uploads",
        "private",
        "dev",
        "api/v1/debug",
        "console",
        "manager/html",
        "cgi-bin/",
        "install.php",
        "setup",
        "temp",
        "logs",
        "dump.sql",
        "site.tar.gz",
        "secret",
        "staging",
        "portal",
    ]
    for w in words:
        t += timedelta(milliseconds=rng.randint(200, 700))
        status = 200 if w == "uploads" else 404
        add(t, "203.0.113.99", f"GET /{w} HTTP/1.1", status, 0 if status == 404 else 1024, "gobuster/3.6")

    rows.sort(key=lambda r: r[0])
    out = [r for _, r in rows]
    out.insert(40, "this is not an access log line")
    return out


def dotnet_date(t: datetime) -> str:
    """Windows PowerShell 5.1 serialises DateTime like this."""
    return f"/Date({int(t.timestamp() * 1000)})/"


def windows_events() -> list[dict[str, object]]:
    dc = "DC01.corp.example"
    events: list[dict[str, object]] = []

    def ev(event_id: int, t: datetime, data: dict[str, str], iso: bool = True) -> None:
        events.append(
            {
                "Id": event_id,
                "TimeCreated": t.isoformat() if iso else dotnet_date(t),
                "MachineName": dc,
                "EventData": data,
            }
        )

    # benign logons / logoffs
    for i in range(10):
        t = BASE + timedelta(minutes=7 * i)
        ev(
            4624,
            t,
            {
                "SubjectUserName": "-",
                "TargetUserName": "alice",
                "LogonType": "3",
                "IpAddress": "198.51.100.30",
            },
            iso=i % 2 == 0,
        )
        ev(4634, t + timedelta(minutes=2), {"TargetUserName": "alice"})
    ev(
        4625,
        BASE + timedelta(minutes=15),
        {"SubjectUserName": "-", "TargetUserName": "bob", "LogonType": "3", "IpAddress": "198.51.100.31"},
    )

    # RDP password spraying from 203.0.113.200, then success
    t = BASE + timedelta(minutes=50)
    for user in [
        "administrator",
        "admin",
        "administrator",
        "backup",
        "administrator",
        "sqlsvc",
        "administrator",
        "test",
    ]:
        t += timedelta(seconds=rng.randint(3, 8))
        ev(
            4625,
            t,
            {"SubjectUserName": "-", "TargetUserName": user, "LogonType": "10", "IpAddress": "203.0.113.200"},
        )
    t += timedelta(seconds=6)
    # this record uses the positional "Properties" shape of Get-WinEvent
    props = [
        {"Value": v}
        for v in [
            "S-1-5-18",
            "DC01$",
            "CORP",
            "0x3e7",
            "S-1-5-21-1-500",
            "administrator",
            "CORP",
            "0x5a1b2",
            "10",
            "User32",
            "Negotiate",
            "DC01",
            "{00000000-0000-0000-0000-000000000000}",
            "-",
            "-",
            "0",
            "0x1a4",
            "C:\\Windows\\System32\\svchost.exe",
            "203.0.113.200",
            "51234",
        ]
    ]
    events.append({"Id": 4624, "TimeCreated": t.isoformat(), "MachineName": dc, "Properties": props})

    # persistence: create account and add it to Administrators
    t += timedelta(minutes=3)
    ev(4720, t, {"TargetUserName": "svc-backup", "SubjectUserName": "administrator"})
    t += timedelta(seconds=40)
    # this record has only the rendered Message text
    events.append(
        {
            "Id": 4732,
            "TimeCreated": t.isoformat(),
            "MachineName": dc,
            "Message": (
                "A member was added to a security-enabled local group.\r\n\r\nSubject:\r\n"
                "\tSecurity ID:\t\tS-1-5-21-1-500\r\n\tAccount Name:\t\tadministrator\r\n"
                "\tAccount Domain:\t\tCORP\r\n\tLogon ID:\t\t0x5A1B2\r\n\r\nMember:\r\n"
                "\tSecurity ID:\t\tS-1-5-21-1-1107\r\n\tAccount Name:\t\t-\r\n\r\nGroup:\r\n"
                "\tSecurity ID:\t\tS-1-5-32-544\r\n\tGroup Name:\t\tAdministrators\r\n"
                "\tGroup Domain:\t\tBuiltin\r\n"
            ),
        }
    )
    # benign group change (not a privileged group) - must NOT alert
    ev(
        4728,
        t + timedelta(minutes=5),
        {
            "MemberName": "CN=Carol,OU=Staff,DC=corp,DC=example",
            "TargetUserName": "Domain Users",
            "SubjectUserName": "itadmin",
        },
    )
    # anti-forensics: audit log cleared
    t += timedelta(minutes=9)
    ev(1102, t, {"SubjectUserName": "administrator"}, iso=False)
    # a broken record (no event id)
    events.append({"TimeCreated": t.isoformat(), "MachineName": dc, "Message": "truncated export"})

    def when(rec: dict[str, object]) -> datetime:
        value = str(rec["TimeCreated"])
        if value.startswith("/Date("):
            return datetime.fromtimestamp(int(value[6:-2]) / 1000, tz=UTC)
        return datetime.fromisoformat(value)

    events.sort(key=when)
    return events


def main() -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "auth.log").write_text("\n".join(auth_log()) + "\n", encoding="utf-8")
    (OUT / "access.log").write_text("\n".join(access_log()) + "\n", encoding="utf-8")
    (OUT / "windows-security.json").write_text(
        json.dumps(windows_events(), indent=2) + "\n", encoding="utf-8"
    )
    print(f"samples written to {OUT}")


if __name__ == "__main__":
    main()
