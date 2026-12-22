# Incident Report - loriel-log-hunter

_Generated 2026-12-22 16:22:16Z by loriel-log-hunter 0.1.0. All times UTC._

## 1. Summary

**19 alert(s)**, highest severity **CRITICAL**, activity window 2026-12-22 09:30:03Z -> 2026-12-22 10:45:00Z.

| Metric | Value |
|---|---|
| Files analysed | 3 |
| Events parsed | 221 |
| Rules evaluated | 17 |
| Malformed / oversized lines skipped | 4 |
| Alerts: critical | 3 |
| Alerts: high | 8 |
| Alerts: medium | 8 |

### MITRE ATT&CK techniques observed

| Technique | Name | Tactic | Alerts |
|---|---|---|---|
| [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Indicator Removal: Clear Windows Event Logs | defense-evasion | 1 |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | initial-access | 2 |
| [T1098](https://attack.mitre.org/techniques/T1098/) | Account Manipulation | persistence | 2 |
| [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | credential-access | 1 |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | credential-access | 2 |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | persistence | 2 |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | initial-access | 3 |
| [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | privilege-escalation | 3 |
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning | reconnaissance | 3 |

## 2. Timeline

| First seen | Last seen | Severity | Rule | Entity | Events |
|---|---|---|---|---|---|
| 2026-12-22 09:30:03Z | 2026-12-22 09:30:12Z | HIGH | LH-WEB-001 SQL injection attempt | `src_ip=192.0.2.66` | 4 |
| 2026-12-22 09:30:03Z | 2026-12-22 09:30:12Z | MEDIUM | LH-WEB-004 Vulnerability scanner user-agent | `src_ip=192.0.2.66` | 4 |
| 2026-12-22 09:42:02Z | 2026-12-22 09:42:41Z | CRITICAL | LH-AUTH-002 Successful SSH login after repeated failures | `src_ip=203.0.113.50` | 14 |
| 2026-12-22 09:42:02Z | 2026-12-22 09:42:37Z | HIGH | LH-AUTH-001 SSH brute force | `src_ip=203.0.113.50` | 13 |
| 2026-12-22 09:44:41Z | 2026-12-22 09:44:41Z | MEDIUM | LH-AUTH-003 Root shell opened via sudo | `user=deploy` | 1 |
| 2026-12-22 09:45:42Z | 2026-12-22 09:45:42Z | MEDIUM | LH-AUTH-006 Local account created | `user=backdoor` | 1 |
| 2026-12-22 09:46:01Z | 2026-12-22 09:46:01Z | HIGH | LH-AUTH-007 User added to a privileged group | `user=backdoor` | 1 |
| 2026-12-22 09:48:00Z | 2026-12-22 09:48:09Z | MEDIUM | LH-WEB-002 Cross-site scripting (XSS) attempt | `src_ip=192.0.2.77` | 2 |
| 2026-12-22 09:50:08Z | 2026-12-22 09:50:50Z | CRITICAL | LH-WIN-002 Windows logon success after failures (4625 -> 4624) | `src_ip=203.0.113.200` | 9 |
| 2026-12-22 09:50:08Z | 2026-12-22 09:50:44Z | HIGH | LH-WIN-001 Windows logon failure burst (4625) | `src_ip=203.0.113.200` | 8 |
| 2026-12-22 09:53:50Z | 2026-12-22 09:53:50Z | MEDIUM | LH-WIN-003 Windows user account created (4720) | `user=svc-backup` | 1 |
| 2026-12-22 09:54:30Z | 2026-12-22 09:54:30Z | HIGH | LH-WIN-004 Member added to a privileged group (4728/4732/4756) | `user=S-1-5-21-1-1107` | 1 |
| 2026-12-22 10:01:00Z | 2026-12-22 10:01:04Z | HIGH | LH-WEB-003 Path traversal / local file inclusion attempt | `src_ip=192.0.2.88` | 2 |
| 2026-12-22 10:03:30Z | 2026-12-22 10:03:30Z | CRITICAL | LH-WIN-005 Security audit log cleared (1102) | `subject_user=administrator` | 1 |
| 2026-12-22 10:10:00Z | 2026-12-22 10:10:30Z | HIGH | LH-AUTH-001 SSH brute force | `src_ip=203.0.113.51` | 5 |
| 2026-12-22 10:20:00Z | 2026-12-22 10:20:12Z | MEDIUM | LH-WEB-004 Vulnerability scanner user-agent | `src_ip=203.0.113.99` | 28 |
| 2026-12-22 10:20:00Z | 2026-12-22 10:20:12Z | MEDIUM | LH-WEB-005 Burst of 404 responses (content discovery) | `src_ip=203.0.113.99` | 27 |
| 2026-12-22 10:35:00Z | 2026-12-22 10:35:30Z | MEDIUM | LH-AUTH-004 Repeated sudo authentication failures | `user=intern` | 3 |
| 2026-12-22 10:45:00Z | 2026-12-22 10:45:00Z | HIGH | LH-AUTH-005 User not in sudoers tried to use sudo | `user=guest` | 1 |

## 3. Alerts

### 3.1 [CRITICAL] Successful SSH login after repeated failures

- **Rule:** `LH-AUTH-002`
- **ATT&CK:** [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (tactic: initial-access)
- **Entity:** `src_ip=203.0.113.50`
- **Window:** 2026-12-22 09:42:02Z -> 2026-12-22 09:42:41Z (14 event(s))
- **Why it matters:** A source that just failed many logins then logged in successfully - the guessed password probably worked.

Evidence (first 9 and most recent of 14):

```text
samples/auth.log:13: Dec 22 09:42:02 srv-web01 sshd[50855]: Failed password for root from 203.0.113.50 port 48528 ssh2
samples/auth.log:14: Dec 22 09:42:05 srv-web01 sshd[64609]: Failed password for root from 203.0.113.50 port 51292 ssh2
samples/auth.log:15: Dec 22 09:42:07 srv-web01 sshd[14555]: Failed password for root from 203.0.113.50 port 48594 ssh2
samples/auth.log:16: Dec 22 09:42:11 srv-web01 sshd[34936]: Failed password for root from 203.0.113.50 port 56322 ssh2
samples/auth.log:17: Dec 22 09:42:13 srv-web01 sshd[54748]: Failed password for root from 203.0.113.50 port 59752 ssh2
samples/auth.log:18: Dec 22 09:42:17 srv-web01 sshd[38800]: Failed password for root from 203.0.113.50 port 56902 ssh2
samples/auth.log:19: Dec 22 09:42:19 srv-web01 sshd[7854]: Failed password for root from 203.0.113.50 port 42152 ssh2
samples/auth.log:20: Dec 22 09:42:21 srv-web01 sshd[29630]: Failed password for root from 203.0.113.50 port 55302 ssh2
samples/auth.log:21: Dec 22 09:42:25 srv-web01 sshd[38843]: Failed password for root from 203.0.113.50 port 45296 ssh2
samples/auth.log:28: Dec 22 09:42:41 srv-web01 sshd[20326]: Accepted password for deploy from 203.0.113.50 port 41100 ssh2
```

### 3.2 [CRITICAL] Windows logon success after failures (4625 -> 4624)

- **Rule:** `LH-WIN-002`
- **ATT&CK:** [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts (tactic: initial-access)
- **Entity:** `src_ip=203.0.113.200`
- **Window:** 2026-12-22 09:50:08Z -> 2026-12-22 09:50:50Z (9 event(s))
- **Why it matters:** A source with many failed logons then logged on successfully.

Evidence:

```text
samples/windows-security.json:17: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:08+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:18: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:15+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "admin", "logon_type": "10"}
samples/windows-security.json:19: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:22+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:20: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:25+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "backup", "logon_type": "10"}
samples/windows-security.json:21: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:30+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:22: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:33+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "sqlsvc", "logon_type": "10"}
samples/windows-security.json:23: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:38+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:24: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:44+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "test", "logon_type": "10"}
samples/windows-security.json:25: {"Id": 4624, "TimeCreated": "2026-12-22T09:50:50+00:00", "event_id": 4624, "computer": "DC01.corp.example", "subject_user": "DC01$", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
```

### 3.3 [CRITICAL] Security audit log cleared (1102)

- **Rule:** `LH-WIN-005`
- **ATT&CK:** [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Indicator Removal: Clear Windows Event Logs (tactic: defense-evasion)
- **Entity:** `subject_user=administrator`
- **Window:** 2026-12-22 10:03:30Z -> 2026-12-22 10:03:30Z (1 event(s))
- **Why it matters:** The Security event log was cleared - attackers do this to hide their tracks.

Evidence:

```text
samples/windows-security.json:33: {"Id": 1102, "TimeCreated": "2026-12-22T10:03:30+00:00", "event_id": 1102, "computer": "DC01.corp.example", "subject_user": "administrator", "src_ip": "-"}
```

### 3.4 [HIGH] SQL injection attempt

- **Rule:** `LH-WEB-001`
- **ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application (tactic: initial-access)
- **Entity:** `src_ip=192.0.2.66`
- **Window:** 2026-12-22 09:30:03Z -> 2026-12-22 09:30:12Z (4 event(s))
- **Why it matters:** Request contains SQL injection patterns (UNION SELECT, tautologies, time-based payloads).

Evidence:

```text
samples/access.log:27: 192.0.2.66 - - [22/Dec/2026:09:30:03 +0000] "GET /products.php?id=1%27%20AND%20%271%27%3D%271 HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
samples/access.log:28: 192.0.2.66 - - [22/Dec/2026:09:30:06 +0000] "GET /products.php?id=1%20UNION%20ALL%20SELECT%20NULL,username,password%20FROM%20users-- HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
samples/access.log:29: 192.0.2.66 - - [22/Dec/2026:09:30:09 +0000] "GET /products.php?id=1%27%20AND%20SLEEP(5)--%20- HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
samples/access.log:30: 192.0.2.66 - - [22/Dec/2026:09:30:12 +0000] "GET /products.php?id=1%20AND%201=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
```

### 3.5 [HIGH] SSH brute force

- **Rule:** `LH-AUTH-001`
- **ATT&CK:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing (tactic: credential-access)
- **Entity:** `src_ip=203.0.113.50`
- **Window:** 2026-12-22 09:42:02Z -> 2026-12-22 09:42:37Z (13 event(s))
- **Why it matters:** Many failed SSH logins from one source in a short time - a password guessing attack.

Evidence (first 9 and most recent of 13):

```text
samples/auth.log:13: Dec 22 09:42:02 srv-web01 sshd[50855]: Failed password for root from 203.0.113.50 port 48528 ssh2
samples/auth.log:14: Dec 22 09:42:05 srv-web01 sshd[64609]: Failed password for root from 203.0.113.50 port 51292 ssh2
samples/auth.log:15: Dec 22 09:42:07 srv-web01 sshd[14555]: Failed password for root from 203.0.113.50 port 48594 ssh2
samples/auth.log:16: Dec 22 09:42:11 srv-web01 sshd[34936]: Failed password for root from 203.0.113.50 port 56322 ssh2
samples/auth.log:17: Dec 22 09:42:13 srv-web01 sshd[54748]: Failed password for root from 203.0.113.50 port 59752 ssh2
samples/auth.log:18: Dec 22 09:42:17 srv-web01 sshd[38800]: Failed password for root from 203.0.113.50 port 56902 ssh2
samples/auth.log:19: Dec 22 09:42:19 srv-web01 sshd[7854]: Failed password for root from 203.0.113.50 port 42152 ssh2
samples/auth.log:20: Dec 22 09:42:21 srv-web01 sshd[29630]: Failed password for root from 203.0.113.50 port 55302 ssh2
samples/auth.log:21: Dec 22 09:42:25 srv-web01 sshd[38843]: Failed password for root from 203.0.113.50 port 45296 ssh2
samples/auth.log:27: Dec 22 09:42:37 srv-web01 sshd[30000]: Failed password for invalid user admin from 203.0.113.50 port 41022 ssh2
```

### 3.6 [HIGH] User added to a privileged group

- **Rule:** `LH-AUTH-007`
- **ATT&CK:** [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation (tactic: persistence)
- **Entity:** `user=backdoor`
- **Window:** 2026-12-22 09:46:01Z -> 2026-12-22 09:46:01Z (1 event(s))
- **Why it matters:** An account was added to an admin group (sudo, wheel, adm, root, docker) and so gained elevated rights.

Evidence:

```text
samples/auth.log:35: Dec 22 09:46:01 srv-web01 usermod[54472]: add 'backdoor' to group 'sudo'
```

### 3.7 [HIGH] Windows logon failure burst (4625)

- **Rule:** `LH-WIN-001`
- **ATT&CK:** [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force (tactic: credential-access)
- **Entity:** `src_ip=203.0.113.200`
- **Window:** 2026-12-22 09:50:08Z -> 2026-12-22 09:50:44Z (8 event(s))
- **Why it matters:** Many failed logons (event 4625) from one source address in a short time.

Evidence:

```text
samples/windows-security.json:17: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:08+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:18: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:15+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "admin", "logon_type": "10"}
samples/windows-security.json:19: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:22+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:20: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:25+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "backup", "logon_type": "10"}
samples/windows-security.json:21: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:30+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:22: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:33+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "sqlsvc", "logon_type": "10"}
samples/windows-security.json:23: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:38+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "administrator", "logon_type": "10"}
samples/windows-security.json:24: {"Id": 4625, "TimeCreated": "2026-12-22T09:50:44+00:00", "event_id": 4625, "computer": "DC01.corp.example", "subject_user": "-", "src_ip": "203.0.113.200", "user": "test", "logon_type": "10"}
```

### 3.8 [HIGH] Member added to a privileged group (4728/4732/4756)

- **Rule:** `LH-WIN-004`
- **ATT&CK:** [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation (tactic: persistence)
- **Entity:** `user=S-1-5-21-1-1107`
- **Window:** 2026-12-22 09:54:30Z -> 2026-12-22 09:54:30Z (1 event(s))
- **Why it matters:** An account was added to an administrative security group.

Evidence:

```text
samples/windows-security.json:28: {"Id": 4732, "TimeCreated": "2026-12-22T09:54:30+00:00", "event_id": 4732, "computer": "DC01.corp.example", "subject_user": "administrator", "src_ip": "-", "group": "Administrators", "user": "S-1-5-21-1-1107"}
```

### 3.9 [HIGH] Path traversal / local file inclusion attempt

- **Rule:** `LH-WEB-003`
- **ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application (tactic: initial-access)
- **Entity:** `src_ip=192.0.2.88`
- **Window:** 2026-12-22 10:01:00Z -> 2026-12-22 10:01:04Z (2 event(s))
- **Why it matters:** Request tries to escape the web root (../) or read sensitive system files.

Evidence:

```text
samples/access.log:59: 192.0.2.88 - - [22/Dec/2026:10:01:00 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 400 0 "-" "curl/8.5.0"
samples/access.log:60: 192.0.2.88 - - [22/Dec/2026:10:01:04 +0000] "GET /download?file=%252e%252e%252f%252e%252e%252fwindows%252fwin.ini HTTP/1.1" 400 0 "-" "curl/8.5.0"
```

### 3.10 [HIGH] SSH brute force

- **Rule:** `LH-AUTH-001`
- **ATT&CK:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing (tactic: credential-access)
- **Entity:** `src_ip=203.0.113.51`
- **Window:** 2026-12-22 10:10:00Z -> 2026-12-22 10:10:30Z (5 event(s))
- **Why it matters:** Many failed SSH logins from one source in a short time - a password guessing attack.

Evidence (first 2 and most recent of 5):

```text
samples/auth.log:39: Dec 22 10:10:00 srv-web01 sshd[13059]: Failed password for root from 203.0.113.51 port 33001 ssh2
samples/auth.log:40: Dec 22 10:10:10 srv-web01 sshd[9888]: message repeated 3 times: [ Failed password for root from 203.0.113.51 port 33001 ssh2]
samples/auth.log:41: Dec 22 10:10:30 srv-web01 sshd[9173]: Failed password for root from 203.0.113.51 port 33002 ssh2
```

### 3.11 [HIGH] User not in sudoers tried to use sudo

- **Rule:** `LH-AUTH-005`
- **ATT&CK:** [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Abuse Elevation Control Mechanism: Sudo and Sudo Caching (tactic: privilege-escalation)
- **Entity:** `user=guest`
- **Window:** 2026-12-22 10:45:00Z -> 2026-12-22 10:45:00Z (1 event(s))
- **Why it matters:** An account without sudo rights attempted privilege escalation - typical right after an attacker lands on a low-privileged account.

Evidence:

```text
samples/auth.log:50: Dec 22 10:45:00 srv-web01 sudo:    guest : user NOT in sudoers ; TTY=pts/3 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/cat /etc/shadow
```

### 3.12 [MEDIUM] Vulnerability scanner user-agent

- **Rule:** `LH-WEB-004`
- **ATT&CK:** [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning (tactic: reconnaissance)
- **Entity:** `src_ip=192.0.2.66`
- **Window:** 2026-12-22 09:30:03Z -> 2026-12-22 09:30:12Z (4 event(s))
- **Why it matters:** The client identifies itself as a known scanning tool.

Evidence:

```text
samples/access.log:27: 192.0.2.66 - - [22/Dec/2026:09:30:03 +0000] "GET /products.php?id=1%27%20AND%20%271%27%3D%271 HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
samples/access.log:28: 192.0.2.66 - - [22/Dec/2026:09:30:06 +0000] "GET /products.php?id=1%20UNION%20ALL%20SELECT%20NULL,username,password%20FROM%20users-- HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
samples/access.log:29: 192.0.2.66 - - [22/Dec/2026:09:30:09 +0000] "GET /products.php?id=1%27%20AND%20SLEEP(5)--%20- HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
samples/access.log:30: 192.0.2.66 - - [22/Dec/2026:09:30:12 +0000] "GET /products.php?id=1%20AND%201=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables HTTP/1.1" 500 0 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
```

### 3.13 [MEDIUM] Root shell opened via sudo

- **Rule:** `LH-AUTH-003`
- **ATT&CK:** [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Abuse Elevation Control Mechanism: Sudo and Sudo Caching (tactic: privilege-escalation)
- **Entity:** `user=deploy`
- **Window:** 2026-12-22 09:44:41Z -> 2026-12-22 09:44:41Z (1 event(s))
- **Why it matters:** A user started an interactive root shell (bash, sh, su -) through sudo instead of running a single command.

Evidence:

```text
samples/auth.log:30: Dec 22 09:44:41 srv-web01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
```

### 3.14 [MEDIUM] Local account created

- **Rule:** `LH-AUTH-006`
- **ATT&CK:** [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account (tactic: persistence)
- **Entity:** `user=backdoor`
- **Window:** 2026-12-22 09:45:42Z -> 2026-12-22 09:45:42Z (1 event(s))
- **Why it matters:** A new local user account was created - attackers add accounts to keep access.

Evidence:

```text
samples/auth.log:34: Dec 22 09:45:42 srv-web01 useradd[23981]: new user: name=backdoor, UID=1002, GID=1002, home=/home/backdoor, shell=/bin/bash, from=/dev/pts/1
```

### 3.15 [MEDIUM] Cross-site scripting (XSS) attempt

- **Rule:** `LH-WEB-002`
- **ATT&CK:** [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application (tactic: initial-access)
- **Entity:** `src_ip=192.0.2.77`
- **Window:** 2026-12-22 09:48:00Z -> 2026-12-22 09:48:09Z (2 event(s))
- **Why it matters:** Request contains script tags, javascript URLs or HTML event handlers.

Evidence:

```text
samples/access.log:47: 192.0.2.77 - - [22/Dec/2026:09:48:00 +0000] "GET /search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E HTTP/1.1" 200 2311 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
samples/access.log:48: 192.0.2.77 - - [22/Dec/2026:09:48:09 +0000] "GET /search?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1" 200 2290 "-" "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
```

### 3.16 [MEDIUM] Windows user account created (4720)

- **Rule:** `LH-WIN-003`
- **ATT&CK:** [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Account: Local Account (tactic: persistence)
- **Entity:** `user=svc-backup`
- **Window:** 2026-12-22 09:53:50Z -> 2026-12-22 09:53:50Z (1 event(s))
- **Why it matters:** A user account was created.

Evidence:

```text
samples/windows-security.json:27: {"Id": 4720, "TimeCreated": "2026-12-22T09:53:50+00:00", "event_id": 4720, "computer": "DC01.corp.example", "subject_user": "administrator", "src_ip": "-", "user": "svc-backup"}
```

### 3.17 [MEDIUM] Vulnerability scanner user-agent

- **Rule:** `LH-WEB-004`
- **ATT&CK:** [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning (tactic: reconnaissance)
- **Entity:** `src_ip=203.0.113.99`
- **Window:** 2026-12-22 10:20:00Z -> 2026-12-22 10:20:12Z (28 event(s))
- **Why it matters:** The client identifies itself as a known scanning tool.

Evidence (first 9 and most recent of 28):

```text
samples/access.log:76: 203.0.113.99 - - [22/Dec/2026:10:20:00 +0000] "GET /admin HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:77: 203.0.113.99 - - [22/Dec/2026:10:20:00 +0000] "GET /backup HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:78: 203.0.113.99 - - [22/Dec/2026:10:20:00 +0000] "GET /backup.zip HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:79: 203.0.113.99 - - [22/Dec/2026:10:20:01 +0000] "GET /old HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:80: 203.0.113.99 - - [22/Dec/2026:10:20:01 +0000] "GET /test HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:81: 203.0.113.99 - - [22/Dec/2026:10:20:02 +0000] "GET /.git/config HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:82: 203.0.113.99 - - [22/Dec/2026:10:20:02 +0000] "GET /.env HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:83: 203.0.113.99 - - [22/Dec/2026:10:20:03 +0000] "GET /config.php.bak HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:84: 203.0.113.99 - - [22/Dec/2026:10:20:03 +0000] "GET /wp-admin HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:103: 203.0.113.99 - - [22/Dec/2026:10:20:12 +0000] "GET /portal HTTP/1.1" 404 0 "-" "gobuster/3.6"
```

### 3.18 [MEDIUM] Burst of 404 responses (content discovery)

- **Rule:** `LH-WEB-005`
- **ATT&CK:** [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning (tactic: reconnaissance)
- **Entity:** `src_ip=203.0.113.99`
- **Window:** 2026-12-22 10:20:00Z -> 2026-12-22 10:20:12Z (27 event(s))
- **Why it matters:** One client requested many non-existent paths quickly - directory brute forcing or a scanner.

Evidence (first 9 and most recent of 27):

```text
samples/access.log:76: 203.0.113.99 - - [22/Dec/2026:10:20:00 +0000] "GET /admin HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:77: 203.0.113.99 - - [22/Dec/2026:10:20:00 +0000] "GET /backup HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:78: 203.0.113.99 - - [22/Dec/2026:10:20:00 +0000] "GET /backup.zip HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:79: 203.0.113.99 - - [22/Dec/2026:10:20:01 +0000] "GET /old HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:80: 203.0.113.99 - - [22/Dec/2026:10:20:01 +0000] "GET /test HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:81: 203.0.113.99 - - [22/Dec/2026:10:20:02 +0000] "GET /.git/config HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:82: 203.0.113.99 - - [22/Dec/2026:10:20:02 +0000] "GET /.env HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:83: 203.0.113.99 - - [22/Dec/2026:10:20:03 +0000] "GET /config.php.bak HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:84: 203.0.113.99 - - [22/Dec/2026:10:20:03 +0000] "GET /wp-admin HTTP/1.1" 404 0 "-" "gobuster/3.6"
samples/access.log:103: 203.0.113.99 - - [22/Dec/2026:10:20:12 +0000] "GET /portal HTTP/1.1" 404 0 "-" "gobuster/3.6"
```

### 3.19 [MEDIUM] Repeated sudo authentication failures

- **Rule:** `LH-AUTH-004`
- **ATT&CK:** [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Abuse Elevation Control Mechanism: Sudo and Sudo Caching (tactic: privilege-escalation)
- **Entity:** `user=intern`
- **Window:** 2026-12-22 10:35:00Z -> 2026-12-22 10:35:30Z (3 event(s))
- **Why it matters:** Several failed sudo password attempts by one user - someone may be guessing the password of a logged-in account.

Evidence:

```text
samples/auth.log:46: Dec 22 10:35:00 srv-web01 sudo[27831]: pam_unix(sudo:auth): authentication failure; logname=intern uid=1003 euid=0 tty=/dev/pts/2 ruser=intern rhost=  user=intern
samples/auth.log:47: Dec 22 10:35:10 srv-web01 sudo[40712]: pam_unix(sudo:auth): authentication failure; logname=intern uid=1003 euid=0 tty=/dev/pts/2 ruser=intern rhost=  user=intern
samples/auth.log:48: Dec 22 10:35:30 srv-web01 sudo:   intern : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/intern ; USER=root ; COMMAND=/usr/bin/su -
```

## 4. Recommended actions

- **Successful SSH login after repeated failures** (LH-AUTH-002): Treat the account as compromised - lock it, rotate its credentials, review its session (commands, new keys in authorized_keys, cron jobs) and isolate the host if needed.
- **Windows logon success after failures (4625 -> 4624)** (LH-WIN-002): Treat the account as compromised - disable it, reset the password, and review what the session did.
- **Security audit log cleared (1102)** (LH-WIN-005): Investigate immediately; recover logs from your SIEM/forwarder, and find who cleared it (subject_user) and from which session.
- **SQL injection attempt** (LH-WEB-001): Check whether any of these requests got a 200 with an unusual response size; make sure the app uses parameterised queries; add WAF rules and block the source.
- **SSH brute force** (LH-AUTH-001): Block the source IP at the firewall, use fail2ban, disable password login (keys only) and root login over SSH.
- **User added to a privileged group** (LH-AUTH-007): Confirm the change was approved; remove the membership and audit the account if not.
- **Windows logon failure burst (4625)** (LH-WIN-001): Block the source, check account lockout policy, and look for a 4624 success from the same address.
- **Member added to a privileged group (4728/4732/4756)** (LH-WIN-004): Confirm the change was approved; remove the member and review the actions of subject_user if not.
- **Path traversal / local file inclusion attempt** (LH-WEB-003): Look for 200 responses to these requests; validate file paths against an allow-list and run the web server with least privilege.
- **User not in sudoers tried to use sudo** (LH-AUTH-005): Review recent activity of this account and how it logged in; reset its password if the attempt was not expected.
- **Vulnerability scanner user-agent** (LH-WEB-004): Block or rate-limit the source; check whether later requests from it hit real endpoints. Remember the user-agent is trivial to fake.
- **Root shell opened via sudo** (LH-AUTH-003): Confirm the activity with the user; restrict sudoers to the specific commands each role needs and log full sessions (sudo log_output).
- **Local account created** (LH-AUTH-006): Verify the account against a change ticket; if unknown, disable it and find which session ran useradd.
- **Cross-site scripting (XSS) attempt** (LH-WEB-002): Make sure output is encoded and a Content-Security-Policy is set; block the source if it keeps probing.
- **Windows user account created (4720)** (LH-WIN-003): Check the account against change records; disable it and investigate the creating account (subject_user) if unknown.
- **Burst of 404 responses (content discovery)** (LH-WEB-005): Rate-limit or block the source; review which paths returned 200 in the same period.
- **Repeated sudo authentication failures** (LH-AUTH-004): Check who owns the session (TTY, source of the login) and whether the user really typed the wrong password; lock the account if not.
- Preserve the original log files (hash them) before any cleanup, for later forensics.

## 5. Inputs

| File | Type | Lines | Events | Ignored | Malformed | Too long |
|---|---|---|---|---|---|---|
| `samples/access.log` | web | 159 | 158 | 0 | 1 | 0 |
| `samples/auth.log` | auth | 59 | 29 | 28 | 2 | 0 |
| `samples/windows-security.json` | winjson | 35 | 34 | 0 | 1 | 0 |
