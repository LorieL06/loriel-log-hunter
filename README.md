<div align="center">
  <h1> 𝓖𝓪𝔃𝓲 𝓜. 𝓚𝓮𝓶𝓪𝓵 </h1>
</div>

# loriel-log-hunter

[![CI](https://github.com/LorieL06/loriel-log-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/LorieL06/loriel-log-hunter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](pyproject.toml)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red.svg)](https://attack.mitre.org/)

A small, dependency-light **threat hunting CLI** for blue teams and SOC analysts. It reads
Linux `auth.log`, nginx/Apache access logs and Windows Security events, runs SIEM-style
detection rules written in YAML, and maps **every alert to a MITRE ATT&CK technique**.

## What it does

- **Parses** three common log sources into one normalised event format:
  Linux `auth.log` / `secure` (sshd, sudo, useradd, usermod, gpasswd), nginx/Apache
  *combined* access logs, and Windows Security events exported to JSON.
- **Detects** attacker behaviour with 17 YAML rules: SSH brute force, login after brute
  force, sudo abuse, new local accounts, SQLi / XSS / path traversal, scanners, 404 bursts,
  Windows 4625 bursts, 4720, privileged group changes and audit log clearing.
- **Correlates** events like a SIEM: *threshold* rules ("5 failures from one IP within 60 s")
  and *sequence* rules ("5+ failures, then a success from the same IP within 10 min").
- **Reports** as a terminal table, JSON (for a SIEM or script), or a Markdown
  **incident report** with summary, timeline, evidence lines and recommended actions.
- **Exports** an [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer
  of every technique that was hit.
- **Fits into CI**: the exit code is `1` when an alert at or above `--fail-on` exists.

## Sample output

Real output of `log-hunter scan --input samples --year 2026` on the synthetic logs in
[`samples/`](samples) (all IPs are from documentation ranges):

```text
SEVERITY  FIRST SEEN (UTC)      RULE         ATT&CK     ENTITY                      COUNT  TITLE
--------  --------------------  -----------  ---------  --------------------------  -----  ------------------------------------------------
HIGH      2026-12-22 09:30:03Z  LH-WEB-001   T1190      src_ip=192.0.2.66           4      SQL injection attempt
MEDIUM    2026-12-22 09:30:03Z  LH-WEB-004   T1595.002  src_ip=192.0.2.66           4      Vulnerability scanner user-agent
CRITICAL  2026-12-22 09:42:02Z  LH-AUTH-002  T1078      src_ip=203.0.113.50         14     Successful SSH login after repeated failures
HIGH      2026-12-22 09:42:02Z  LH-AUTH-001  T1110.001  src_ip=203.0.113.50         13     SSH brute force
MEDIUM    2026-12-22 09:44:41Z  LH-AUTH-003  T1548.003  user=deploy                 1      Root shell opened via sudo
MEDIUM    2026-12-22 09:45:42Z  LH-AUTH-006  T1136.001  user=backdoor               1      Local account created
HIGH      2026-12-22 09:46:01Z  LH-AUTH-007  T1098      user=backdoor               1      User added to a privileged group
MEDIUM    2026-12-22 09:48:00Z  LH-WEB-002   T1190      src_ip=192.0.2.77           2      Cross-site scripting (XSS) attempt
CRITICAL  2026-12-22 09:50:08Z  LH-WIN-002   T1078      src_ip=203.0.113.200        9      Windows logon success after failures (4625 -> 4…
HIGH      2026-12-22 09:50:08Z  LH-WIN-001   T1110      src_ip=203.0.113.200        8      Windows logon failure burst (4625)
MEDIUM    2026-12-22 09:53:50Z  LH-WIN-003   T1136.001  user=svc-backup             1      Windows user account created (4720)
HIGH      2026-12-22 09:54:30Z  LH-WIN-004   T1098      user=S-1-5-21-1-1107        1      Member added to a privileged group (4728/4732/4…
HIGH      2026-12-22 10:01:00Z  LH-WEB-003   T1190      src_ip=192.0.2.88           2      Path traversal / local file inclusion attempt
CRITICAL  2026-12-22 10:03:30Z  LH-WIN-005   T1070.001  subject_user=administrator  1      Security audit log cleared (1102)
HIGH      2026-12-22 10:10:00Z  LH-AUTH-001  T1110.001  src_ip=203.0.113.51         5      SSH brute force
MEDIUM    2026-12-22 10:20:00Z  LH-WEB-004   T1595.002  src_ip=203.0.113.99         28     Vulnerability scanner user-agent
MEDIUM    2026-12-22 10:20:00Z  LH-WEB-005   T1595.002  src_ip=203.0.113.99         27     Burst of 404 responses (content discovery)
MEDIUM    2026-12-22 10:35:00Z  LH-AUTH-004  T1548.003  user=intern                 3      Repeated sudo authentication failures
HIGH      2026-12-22 10:45:00Z  LH-AUTH-005  T1548.003  user=guest                  1      User not in sudoers tried to use sudo

19 alert(s) [critical=3, high=8, medium=8] from 221 events in 3 file(s); 17 rules; 4 malformed/oversized line(s) skipped
```

The same scan as an incident report: [`docs/example-report.md`](docs/example-report.md),
and as a Navigator layer: [`docs/example-navigator-layer.json`](docs/example-navigator-layer.json)
(open it in the ATT&CK Navigator with *Open Existing Layer -> Upload from local*).

## Detection rules

| Rule | Detects | Log | Correlation | Severity | ATT&CK technique | Tactic |
|---|---|---|---|---|---|---|
| LH-AUTH-001 | SSH brute force (5 failures / 60 s per IP) | auth | threshold | high | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Credential Access |
| LH-AUTH-002 | Successful SSH login after 5+ failures (10 min) | auth | sequence | critical | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | Initial Access |
| LH-AUTH-003 | Root shell opened via sudo (bash, sh, su) | auth | single | medium | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching | Privilege Escalation |
| LH-AUTH-004 | Repeated sudo password failures (3 / 10 min per user) | auth | threshold | medium | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching | Privilege Escalation |
| LH-AUTH-005 | User not in sudoers tried sudo | auth | single | high | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching | Privilege Escalation |
| LH-AUTH-006 | Local account created (useradd) | auth | single | medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | Persistence |
| LH-AUTH-007 | User added to sudo/wheel/adm/docker... | auth | single | high | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | Persistence |
| LH-WEB-001 | SQL injection attempt | web | threshold (1 per IP, grouped) | high | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | Initial Access |
| LH-WEB-002 | XSS attempt | web | threshold (grouped) | medium | [T1190](https://attack.mitre.org/techniques/T1190/) | Initial Access |
| LH-WEB-003 | Path traversal / LFI (incl. double URL encoding) | web | threshold (grouped) | high | [T1190](https://attack.mitre.org/techniques/T1190/) | Initial Access |
| LH-WEB-004 | Scanner user-agent (sqlmap, nikto, gobuster, nuclei...) | web | threshold (grouped) | medium | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Vulnerability Scanning | Reconnaissance |
| LH-WEB-005 | Burst of 404s (20 / 60 s per IP) | web | threshold | medium | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Vulnerability Scanning | Reconnaissance |
| LH-WIN-001 | 4625 logon failure burst (5 / 2 min per IP) | winjson | threshold | high | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | Credential Access |
| LH-WIN-002 | 4625 x5 then 4624 from the same IP | winjson | sequence | critical | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | Initial Access |
| LH-WIN-003 | 4720 user account created | winjson | single | medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | Persistence |
| LH-WIN-004 | 4728 / 4732 / 4756 member added to an admin group | winjson | single | high | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | Persistence |
| LH-WIN-005 | 1102 Security audit log cleared | winjson | single | critical | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Clear Windows Event Logs | Defense Evasion |

The rules live in [`src/log_hunter/rules/`](src/log_hunter/rules). List them with `log-hunter rules`.

## Quick start

```bash
git clone https://github.com/LorieL06/loriel-log-hunter.git
cd loriel-log-hunter
python -m venv .venv && source .venv/bin/activate
pip install .            # or: pip install -e ".[dev]" to run the tests

log-hunter scan --input samples --year 2026                     # table
log-hunter scan --input /var/log/auth.log --format json          # JSON for a SIEM
log-hunter scan --input samples --year 2026 --format md --out report.md \
    --navigator layer.json                                       # incident report + ATT&CK layer
log-hunter scan --input logs/ --min-severity high --fail-on critical
```

| Option | Meaning |
|---|---|
| `--input`, `-i` | a log file or a directory (scanned recursively; `.gz` files are fine) |
| `--type`, `-t` | `auto` (default, detected per file), `auth`, `web` or `winjson` |
| `--rules`, `-r` | your own rule file or directory (default: bundled rules) |
| `--format`, `-f` | `table` (default), `json` or `md` |
| `--out`, `-o` | write the report to a file |
| `--navigator` | also write an ATT&CK Navigator layer JSON |
| `--min-severity` | only report alerts at or above `info`/`low`/`medium`/`high`/`critical` |
| `--fail-on` | exit `1` if any alert is at or above this level (default `high`; `never` disables) |
| `--year` | year for `auth.log` lines (they have none) |
| `--tz` | zone for timestamps without an offset: `UTC` (default), `+03:00`, `Europe/Istanbul` |

Exit codes: `0` = no alert at/above `--fail-on`, `1` = alerts found, `2` = usage or input error.

### Windows events: supported JSON shape

Export on the Windows host (JSON array) or produce JSON Lines (one object per line, streamed):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4728,4732,4756,1102} -MaxEvents 5000 |
  Select-Object Id, TimeCreated, MachineName, Message, Properties |
  ConvertTo-Json -Depth 4 | Out-File security.json -Encoding utf8
```

Each object needs an event id (`Id`, `EventID` or `EventId`) and a time (`TimeCreated` or
`TimeGenerated`: ISO 8601, `/Date(ms)/`, or an object with a `value`). Details are read from,
in order of preference: an `EventData` object with named fields (`TargetUserName`,
`IpAddress`, `SubjectUserName`, `MemberName`...), the positional `Properties` list (mapped
for 4624, 4625, 4720, 4728, 4732, 4756, 1102), or the rendered `Message` text.
See [`samples/windows-security.json`](samples/windows-security.json) for all three forms.

## Docker

```bash
docker build -t loriel-log-hunter .
docker run --rm -v "$PWD/samples:/logs:ro" loriel-log-hunter scan -i /logs --year 2026
docker run --rm -v "$PWD/samples:/logs:ro" -v "$PWD/out:/out" loriel-log-hunter \
    scan -i /logs --year 2026 -f md -o /out/report.md --navigator /out/layer.json
```

The image is based on `python:3.12-slim` and runs as an unprivileged user (`hunter`, uid 10001).
Mount logs read-only; give the output folder write permission for uid 10001.

## Writing a rule

Rules are plain YAML, one list per file. Drop a file in a folder and pass `--rules folder/`.

```yaml
rules:
  - id: MY-001                       # unique id
    title: Many 401s from one client
    severity: medium                 # info | low | medium | high | critical
    source: web                      # optional: auth | web | winjson
    mitre:
      technique: T1110               # validated format: T1234 or T1234.001
      name: Brute Force
      tactic: credential-access      # ATT&CK tactic short name (validated)
    description: Why this matters.
    recommendation: What the analyst should do.
    match:                           # every condition must be true (AND)
      status: 401                    # equals
      method: [GET, POST]            # in list
      user_agent: {contains_any: [curl, python-requests]}
    correlation:                     # optional
      type: threshold                # alert when `count` events share `group_by` within `window`
      group_by: src_ip
      count: 10
      window: 2m                     # 30s, 10m, 1h, 1d
```

Operators: `equals`, `in`, `not_in`, `contains`, `contains_any` (both case-insensitive),
`regex`, `gte`, `lte`, `exists`. A `sequence` correlation uses ordered `steps`, each with its own
`match` and optional `min_count` (see `LH-AUTH-002`). Single-event rules can set `entity: user`
to name who the alert is about.

Event fields: **auth** `event_type` (`ssh_failed`, `ssh_accepted`, `ssh_invalid_user`,
`sudo_command`, `sudo_failure`, `user_created`, `group_member_added`), `user`, `src_ip`, `port`,
`target_user`, `command`, `reason`, `group`, `host` - **web** `src_ip`, `method`, `path`,
`path_decoded`, `status`, `size`, `referer`, `user_agent` - **winjson** `event_id`, `user`,
`subject_user`, `src_ip`, `group`, `computer`, `logon_type`.

Rules are loaded **only** with `yaml.safe_load` and validated before use; a broken rule stops
the scan with a clear message (`file: rule ID: problem`) instead of being skipped silently.

## Architecture

```mermaid
flowchart LR
    A[log files / folders<br/>.log .gz .json] --> B{detect type}
    B -->|auth| P1[auth.log parser]
    B -->|web| P2[access log parser]
    B -->|winjson| P3[Windows JSON parser]
    P1 & P2 & P3 --> E[normalised Event<br/>time, type, fields, raw line]
    R[(YAML rules<br/>safe_load + validation)] --> F
    E --> F[stage 1: match filter<br/>keep only candidate events]
    F --> C[stage 2: correlation<br/>single / threshold / sequence]
    C --> AL[Alerts + ATT&CK mapping]
    AL --> O1[table]
    AL --> O2[JSON]
    AL --> O3[Markdown incident report]
    AL --> O4[ATT&CK Navigator layer]
    AL --> X[exit code for CI]
```

```
src/log_hunter/
  parsers/   base.py (safe line reader, stats, time zones), auth.py, web.py, winjson.py
  rules.py   YAML loading, validation, match operators
  engine.py  candidate filter + threshold / sequence correlation
  report.py  table, JSON, Markdown report, Navigator layer
  cli.py     argparse entry point (log-hunter)
  rules/     bundled detection rules (*.yml)
```

## How it works

1. **Normalise first.** Every log format is different, so each parser turns its lines into the
   same `Event` object: a timezone-aware time, an `event_type` (e.g. `ssh_failed`), a dictionary
   of fields (e.g. `src_ip`, `user`) and the original line kept as evidence. After this step the
   detection logic does not care where an event came from.
2. **Rules are data, not code.** A rule says *which events* matter (`match`) and *how many / in
   what order* (`correlation`). Analysts can add detections without touching Python, the same way
   Sigma or SIEM correlation rules work.
3. **Two-stage engine.** While the files are streamed line by line, each event is checked against
   every rule's conditions; non-matching events are thrown away immediately. Only the small set of
   candidate events is kept, sorted by time and correlated:
   - *threshold*: a sliding time window per `group_by` value (for example per source IP). When
     the window holds `count` events, an alert opens; more events that keep coming within the
     window are added to the **same** alert, so a 10 000-attempt brute force is one alert with a
     count, not 2 000 alerts.
   - *sequence*: per group, it remembers recent events for each step; when the last step happens
     (a successful login) it walks backwards and checks that the earlier steps (enough failures)
     happened before it, inside the window.
4. **ATT&CK everywhere.** Each rule carries a technique and tactic, so every alert can be counted
   per technique, linked to attack.mitre.org in the report and coloured in a Navigator layer.
5. **Built for hostile input.** Logs are written by attackers too: lines over 8 KB are skipped and
   counted (the reader never loads more than that per line), regexes are anchored with bounded
   repetition and rule regexes with nested quantifiers like `(a+)+` are rejected (ReDoS),
   field values are cut to 4 KB before regex matching, nothing is ever `eval`'d, YAML is
   `safe_load`ed, and malformed lines are counted and reported instead of crashing the scan.
   Backticks in evidence are neutralised so a log line cannot inject Markdown into the report.
6. **Time handling.** All times are timezone-aware and reports are in UTC. `auth.log` has no year
   (`Dec 22 10:15:01`): `--year` sets it; otherwise the current year is assumed and a date more
   than one day in the future is moved to the previous year; a December-to-January jump inside
   one file increases the year. Times without an offset use `--tz`.

## Limitations

- Detection is signature/threshold based: an attacker who stays below thresholds, rotates IPs
  or uses a normal user-agent will not trigger the related rules. Thresholds are starting points
  and should be tuned per environment.
- Web rules look at the request line only (URL and query string), not POST bodies or headers
  other than the user-agent, and a request that was *attempted* is not proof of a successful
  exploit - check the status code and response size.
- Correlation runs after all files are read, so this is a batch tool, not a real-time stream
  processor. Candidate events are held in memory (benign events are not).
- JSON arrays are loaded whole (up to 256 MB); export huge Windows logs as JSON Lines.
- Only the Windows `Security` events used by the rules are mapped from positional `Properties`;
  other ids still parse, with fewer fields.
- Named time zones (`Europe/Istanbul`) need the system tz database; `UTC` and `+03:00` always work.
- Sample logs are synthetic and tests prove the logic, not detection quality on real traffic.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest                     # 170 tests, coverage report included
python scripts/make_samples.py   # regenerate samples/ (deterministic)
```

## TR

**loriel-log-hunter**, SOC / mavi takım işleri için yazdığım bir log analizi ve tehdit avı
aracıdır. Linux `auth.log`, nginx/Apache erişim logları ve JSON'a aktarılmış Windows Security
olaylarını okur, YAML ile yazılmış SIEM tarzı kurallarla saldırgan davranışını tespit eder ve
her alarmı bir **MITRE ATT&CK** tekniğine eşler.

- **Ne tespit eder:** SSH brute force, brute force sonrası başarılı giriş, sudo kötüye kullanımı,
  yeni yerel hesap ve yetkili gruba ekleme, SQLi / XSS / dizin geçişi denemeleri, tarayıcı
  araçları ve 404 patlamaları, Windows 4625 patlaması, 4720, 4728/4732 ve 1102 (log silme).
- **Korelasyon:** eşik kuralları (ör. aynı IP'den 60 sn içinde 5 başarısız giriş) ve sıralı
  kurallar (ör. 5+ başarısız denemeden sonra aynı IP'den başarılı giriş).
- **Çıktılar:** terminal tablosu, JSON, olay özeti / zaman çizelgesi / kanıt satırları ve önerilen
  aksiyonları içeren Markdown **olay raporu**, ATT&CK Navigator katmanı. Belirlenen önem
  seviyesinde alarm varsa sıfırdan farklı çıkış kodu döner (CI için).
- **Güvenlik:** satır uzunluğu sınırı, ReDoS'a karşı regex kontrolü, `eval` yok,
  `yaml.safe_load`, bozuk satırlar sayılıp raporlanır, büyük dosyalar akış halinde okunur,
  zaman damgaları saat dilimi bilgisiyle tutulur.
- **Kalite:** 170 pytest testi (~%99 kapsama), ruff, Python 3.11-3.13 üzerinde GitHub Actions,
  root olmayan kullanıcıyla çalışan Docker imajı.

Hızlı deneme: `pip install . && log-hunter scan --input samples --year 2026`

## License

[MIT](LICENSE) - Copyright (c) 2026 Bora Doğan
