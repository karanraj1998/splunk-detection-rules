# Password Spraying from One IP

## Rule Card

| Part | Details |
|---|---|
| **Name** | Password Spraying from One IP |
| **Tool** | Splunk (SPL) |
| **What it finds** | One source IP trying to log in as many different users |
| **Data source** | Authentication logs (failed logins) |
| **Threshold** | More than 5 different users from one IP |
| **MITRE ATT&CK** | T1110.003 (Brute Force: Password Spraying) |
| **Severity** | Medium (High if a successful login follows) |
| **False positives** | Shared office IP, vulnerability scanner |
| **Tuning** | Exclude known safe IPs with `NOT (... OR ...)` |

## Why this rule matters

In password spraying, an attacker tries one or two common passwords on many different users. This avoids account lockout. So we count the **different users** for each IP instead of counting all failed logins.

## SPL Query

```spl
index=security sourcetype=auth action=failure
NOT (src_ip="192.168.1.20" OR src_ip="10.0.0.5" OR src_ip="172.16.0.9")
| stats dc(user) as distinct_users,
        values(user) as users,
        earliest(_time) as first_seen,
        latest(_time) as last_seen
        by src_ip
| where distinct_users > 5
| eval first_seen=strftime(first_seen,"%Y-%m-%d %H:%M:%S"),
       last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
```

## How the query works

| Line | What it does |
|---|---|
| `index=... action=failure` | Takes only failed logins |
| `NOT (... OR ...)` | Skips known safe IPs |
| `stats dc(user)` | Counts different users for each IP |
| `values(user)` | Shows the list of user names |
| `earliest` / `latest` | Finds the first and last attempt time |
| `where distinct_users > 5` | Keeps only IPs above the threshold |
| `strftime` | Makes the time easy to read |

## Sample output (fake data)

| src_ip | distinct_users | users | first_seen | last_seen |
|---|---|---|---|---|
| 203.0.113.9 | 14 | admin, rahul, amit | 2026-11-30 02:10:05 | 2026-11-30 02:14:51 |

## Analyst next steps

1. Check if the IP is known and safe.
2. Check if any of these users had a **successful** login after the failures.
3. If yes, reset the password and isolate the account.
4. Block the IP if it is malicious.

## Note

All data, IPs and user names in this repository are **sample data** for learning.
