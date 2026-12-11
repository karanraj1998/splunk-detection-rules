# DET-AUTH-001: Password Spraying from One IP

## 1. Rule metadata

| Field | Value |
|---|---|
| Detection ID | DET-AUTH-001 |
| Name | Password Spraying from One IP |
| Version | 2.0 |
| Author | karan |
| Status | Draft (update to "Lab validated" after testing) |
| Platform | Splunk |
| Rule type | Scheduled search, threshold based |
| Severity | Medium (High if a successful login follows) |
| Confidence | Medium |
| Data source | Authentication logs (failed logins) |
| MITRE ATT&CK | T1110.003 Brute Force: Password Spraying |
| Schedule | Every 15 minutes, searching the last 15 minutes |

## 2. Description

This rule detects one source IP address that fails to log in as more
than 5 different users within a 15 minute window.

## 3. Threat context

In password spraying, an attacker tries one or two common passwords
on many different accounts. This avoids account lockout, because each
account sees only one or two failures. A normal brute force rule that
counts failures per user will miss it. So this rule counts the
**different users** for each source IP.

## 4. Data requirements

| Requirement | Detail |
|---|---|
| Index and sourcetype | `security`, `auth` (example names) |
| Required fields | `src_ip`, `user`, `action` |
| Failed login value | `action=failure` |
| Lookup | `approved_scanner_ips` (sample file in `lookups/`) |

Field names depend on your log source. Map them to your own fields.

## 5. Detection logic

```spl
index=security sourcetype=auth action=failure
  NOT [ | inputlookup approved_scanner_ips.csv
        | fields src
        | rename src as src_ip ]
| bin _time span=15m AS time_window
| stats count as failed_attempts,
        dc(user) as distinct_users,
        values(user) as users,
        earliest(_time) as first_seen,
        latest(_time) as last_seen
        by time_window, src_ip
| where distinct_users > 5
| eval time_window=strftime(time_window,"%Y-%m-%d %H:%M:%S"),
       first_seen=strftime(first_seen,"%Y-%m-%d %H:%M:%S"),
       last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
```

## 6. Logic explanation

| Step | Purpose |
|---|---|
| `action=failure` | Takes only failed logins |
| `NOT [ subsearch ]` | Excludes approved IPs from the lookup file |
| `bin _time span=15m AS time_window` | Puts each event in a 15 minute window and keeps the real `_time` for first and last seen |
| `stats ... by time_window, src_ip` | One row per source IP in each window |
| `dc(user)` | Counts the different users tried |
| `where distinct_users > 5` | Alert threshold |
| `strftime` | Makes time easy to read |

## 7. Detection parameters (tuning knobs)

| Parameter | Default | Notes |
|---|---|---|
| Time window | 15 minutes | Slow sprays need a longer window or a second rule |
| Threshold | `distinct_users > 5` | Tune from 30 days of baseline data |
| Approved sources | See lookup | Add only after owner approval |

## 8. Alert output

| Field | Meaning |
|---|---|
| `src_ip` | Source of the failed logins |
| `time_window` | Start of the 15 minute window |
| `distinct_users` | Number of different users tried |
| `failed_attempts` | Total failed logins |
| `users` | List of user names tried |
| `first_seen`, `last_seen` | First and last attempt in the window |

**Sample output (made-up data)**

| src_ip | time_window | distinct_users | failed_attempts | users | first_seen | last_seen |
|---|---|---|---|---|---|---|
| 203.0.113.9 | 2026-11-30 02:00:00 | 14 | 14 | admin, user01, user02 | 2026-11-30 02:10:05 | 2026-11-30 02:14:51 |

## 9. False positives and tuning

| Cause | Tuning action |
|---|---|
| Shared office or NAT IP (many users behind one address) | Add the IP to the approved list after the owner confirms |
| Vulnerability scanner testing logins | Match against the scan schedule, add to the approved list |
| Misconfigured application or service retrying with old accounts | Fix the application, exclude only if confirmed |
| Single sign-on retry storm after an outage | Check for an outage, raise the threshold temporarily |

Always confirm ownership before excluding an IP. An attacker can hide
behind an IP that was excluded by mistake.

## 10. Known limitations

| Limitation | Mitigation |
|---|---|
| Slow spray (one attempt per user every few hours) stays under the threshold | Add a second rule with a 24 hour window |
| Attacker rotates many source IPs | Add a rule that groups by target user or by user agent |
| Fixed threshold | Baseline 30 days, use a percentile, tune per application |
| Only failed logins are checked | Add a correlation rule: failed logins followed by a success |
| Field names differ between log sources | Use a normalized datamodel such as the Authentication datamodel |

## 11. Test plan

Run tests only in your own lab, with test accounts.

| Test | Action | Expected result | Actual result |
|---|---|---|---|
| T1 | 8 failed logins for 8 different test users from one lab machine within 10 minutes | Alert fires, `distinct_users` is 8 | |
| T2 | 20 failed logins for one test user from one machine | No alert (one user only) | |
| T3 | 4 failed logins for 4 different users | No alert (below threshold) | |
| T4 | 8 failed logins for 8 users from an IP in the approved list | No alert (excluded) | |
| T5 | 8 failed logins for 8 users spread over 2 hours | No alert (outside the 15 minute window) | |

Fill in "Actual result" after testing, and change the status in
section 1 to "Lab validated".

## 12. Analyst response guide

**Step 1: Triage**
1. Is the source IP known? Check the approved list and asset inventory.
2. Is it internal or external? Is it a shared office or VPN address?
3. Read `users`. Do they look like a list of real accounts, or common names such as admin and test?
4. Check the timeline: many attempts in a few minutes points to automation.

**Step 2: Check for a successful login**

This is the most important step. Spraying is dangerous only if one
attempt worked.

```spl
index=security sourcetype=auth action=success src_ip="<src_ip>"
```

Check if any user from the alert logged in successfully from this IP,
before or after the failures.

**Step 3: Decision**

| Finding | Decision |
|---|---|
| Known approved IP or scan | Close as benign, record remarks |
| External IP, all attempts failed | Low risk, consider blocking the IP |
| Any successful login from this IP | Escalate as a possible account compromise |
| Internal unknown source | Investigate the host |

**Step 4: Response**
- Benign: record owner confirmation, update the approved list, close the ticket.
- Failed only: block the IP at the firewall or WAF, watch the targeted users for a few days.
- Successful login: reset the password, end active sessions, check what the account did after login, escalate to the incident team.

**Escalate when:** a successful login followed the failures, privileged
accounts (like admin) were targeted, or the same IP targeted many
applications.

**Closing note template**
```
Alert: DET-AUTH-001 Password Spraying from One IP
Source: <src_ip>   Users tried: <distinct_users>
Finding: <benign / true positive>
Evidence: <success check result, timeline, owner confirmation>
Action taken: <closed / blocked / password reset / escalated>
```

## 13. References

- MITRE ATT&CK T1110.003: https://attack.mitre.org/techniques/T1110/003/
- Splunk documentation: `bin`, `stats`, and the Authentication datamodel

## 14. Change log

| Version | Date | Change |
|---|---|---|
| 1.0 | 4th Dec 2026 | First version |
| 2.0 | 11th Dec 2026 | Added 15 minute window, approved IP lookup, test plan, response guide |
