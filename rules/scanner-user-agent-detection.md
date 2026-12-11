# DET-WEB-001: Scanner User Agent Against Web Endpoints

## 1. Rule metadata

| Field | Value |
|---|---|
| Detection ID | DET-WEB-001 |
| Name | Scanner User Agent Against Web Endpoints |
| Version | 1.0 |
| Author | karan |
| Status | Draft (update to "Lab validated" after testing) |
| Platform | Splunk |
| Rule type | Scheduled search, threshold based |
| Severity | Medium |
| Confidence | Medium |
| Data source | Web server logs mapped to the Web datamodel |
| MITRE ATT&CK | T1595.002 Active Scanning: Vulnerability Scanning |
| Related | T1190 Exploit Public-Facing Application |
| Schedule | Every 10 minutes, searching the last 10 minutes |

## 2. Description

This rule detects web requests that carry the user agent of a known
security scanning tool, such as sqlmap or Nikto, when one source sends
more than 15 such requests to the same destination within 10 minutes.

## 3. Threat context

Attackers and testers use automated tools to find weaknesses in web
applications. These tools usually identify themselves in the
`User-Agent` HTTP header. Scanning is often an early step before
exploitation, so catching it gives the SOC time to investigate,
block the source, or confirm an approved test.

## 4. Data requirements

| Requirement | Detail |
|---|---|
| Datamodel | Web (accelerated) |
| Required fields | `src`, `dest`, `uri_path`, `status`, `http_user_agent` |
| Index | `web_*` (example name) |
| Lookups | `suspicious_user_agents` (definition, wildcard match), `approved_scanner_ips` |
| Acceleration | Must be enabled and healthy |

## 5. Detection logic

```spl
| tstats summariesonly=true count,
    dc(Web.uri_path) as unique_paths,
    values(Web.uri_path) as uri_path,
    values(Web.status) as status,
    earliest(_time) as event_earliest_time,
    latest(_time) as event_latest_time
  FROM datamodel=Web.Web
  WHERE index="web_*"
    NOT Web.uri_path IN ("/", "*/health*", "*/status*")
    NOT [ | inputlookup approved_scanner_ips.csv
          | fields src
          | rename src as Web.src ]
    [ | inputlookup suspicious_user_agents.csv
      | fields user_agent
      | rename user_agent as Web.http_user_agent
      | format ]
  BY _time span=10min, Web.src, Web.dest, Web.http_user_agent
| rename Web.* as *
| where count > 15
| lookup suspicious_user_agents user_agent as http_user_agent
    OUTPUT tool_name, category
| convert ctime(*time)
```

## 6. Logic explanation

| Step | Purpose |
|---|---|
| `tstats summariesonly=true` | Fast search on accelerated datamodel summaries |
| `NOT Web.uri_path IN (...)` | Removes harmless paths such as health checks |
| `NOT` subsearch on approved IPs | Excludes approved scanner IP addresses |
| Subsearch on user agents with `format` | Keeps only requests with a known scanner user agent |
| `BY _time span=10min, src, dest, user agent` | One row per source, destination and user agent in each 10 minute window |
| `where count > 15` | Alert threshold |
| `lookup ... OUTPUT` | Adds tool name and category for the analyst |
| `convert ctime` | Converts time fields to readable text |

**Design choice:** the user agent is part of the `BY` clause, so each
result row holds a single user agent. This keeps the lookup match
accurate.

## 7. Detection parameters (tuning knobs)

| Parameter | Default | Notes |
|---|---|---|
| Time window | 10 minutes | Longer window catches slower scans but delays alerts |
| Threshold | `count > 15` | Tune from 30 days of baseline data |
| Excluded paths | `/`, health, status | Add paths that create noise |
| User agent list | See lookup | Review and update regularly |
| Approved sources | See lookup | Add only after owner approval |

## 8. Lookup files

**suspicious_user_agents** (wildcard match on `user_agent`)

| Column | Meaning |
|---|---|
| `user_agent` | Pattern, wildcards allowed (for example `sqlmap*`) |
| `tool_name` | Name of the tool |
| `category` | Type of tool |

**approved_scanner_ips**

| Column | Meaning |
|---|---|
| `src` | Approved source IP address |
| `owner` | Team that owns the scanner |
| `notes` | Reason or scan schedule |

Sample files are in the `lookups/` folder.

## 9. Alert output

| Field | Meaning |
|---|---|
| `src` | Source of the requests |
| `dest` | Target web server |
| `http_user_agent` | User agent that was sent |
| `tool_name`, `category` | Tool identified from the lookup |
| `count` | Number of requests in the window |
| `unique_paths` | Number of different paths requested |
| `uri_path` | Paths requested |
| `status` | Response codes returned |
| `event_earliest_time`, `event_latest_time` | First and last event in the window |

## 10. False positives and tuning

| Cause | Tuning action |
|---|---|
| Approved vulnerability scanner not in the list | Confirm the owner, then add to `approved_scanner_ips` |
| Penetration test or red team activity | Match against the test schedule, add a temporary exclusion |
| Developers using security tools on their own systems | Confirm with the owner, exclude only if approved |
| Monitoring tool with an unusual user agent | Remove the pattern from the user agent list |

Always confirm ownership before excluding a source. An attacker can
hide behind a source that was excluded by mistake.

## 11. Known limitations

| Limitation | Mitigation |
|---|---|
| Attacker changes the user agent | Add a behavior based rule (many 404 responses, many unique paths from one source) |
| Slow scanning stays under the threshold | Add a second rule with a 24 hour window |
| Attacker rotates many source IPs | Group by destination and user agent as well |
| Fixed threshold | Baseline 30 days of traffic, use a percentile, tune per destination |
| Datamodel summary delay can hide new events | Monitor acceleration health |
| User agent list becomes old | Update from public threat intelligence |

## 12. Test plan

Run tests only against your own lab web server.

**Test traffic (positive test):**
```bash
for i in $(seq 1 20); do
  curl -s -A "sqlmap/1.7" http://<lab-server>/api/items/$i > /dev/null
done
```

| Test | Action | Expected result | Actual result |
|---|---|---|---|
| T1 | 20 requests with user agent `sqlmap/1.7` | Alert fires, `count` is 20 | |
| T2 | 10 requests with user agent `sqlmap/1.7` | No alert (below threshold) | |
| T3 | 20 requests with a normal browser user agent | No alert | |
| T4 | 20 requests with `sqlmap/1.7` from an approved IP | No alert (excluded) | |
| T5 | 20 requests with `sqlmap/1.7` to `/health` | No alert (path excluded) | |

Fill in the "Actual result" column after you run the tests, and
change the status in section 1 to "Lab validated".

## 13. Analyst response guide

**Step 1: Triage**
1. Is the source approved? Check the approved list, asset inventory and scan schedule.
2. Is the source internal or external? Is it a known server?
3. Which tool was used? Read `tool_name` and `category`.
4. Which paths were requested? Login, admin and token paths are higher risk.
5. What did the server return?
   - Mostly 403 or 404: scanning, nothing found.
   - Some 200: the scanner found real pages.
   - 500: the scanner may have caused errors.

**Step 2: Decision**

| Finding | Decision |
|---|---|
| Approved scanner with a ticket | Close as benign, record remarks |
| Approved owner but no ticket | Confirm with the owner, then close or escalate |
| Unknown internal source | Investigate the host |
| External source, mostly 404 | Low risk, consider blocking the source |
| External source, 200 on sensitive paths | Escalate as a possible incident |

**Step 3: Investigation**
1. Search all activity from the same source in the last 24 hours.
2. Check whether it touched other destinations.
3. Review the raw logs for the exact requests.
4. For an internal source, check the host: logged in user, process that ran the tool, unusual outbound traffic.

**Step 4: Response**
- Benign: record the owner confirmation, update the approved list (with approval), close the ticket.
- True positive, internal: isolate the host, inform the host owner and the incident team, preserve logs.
- True positive, external: block the source at the firewall or WAF, check for successful responses, escalate if data was exposed.

**Escalate when:** a sensitive path returned 200 to a scanner, the same
source targeted many servers, or an unapproved internal host is the source.

**Closing note template**
```
Alert: DET-WEB-001 Scanner User Agent Against Web Endpoints
Source: <src>   Destination: <dest>   Tool: <tool_name>
Finding: <benign / true positive>
Evidence: <paths, status codes, owner confirmation, ticket>
Action taken: <closed / blocked / isolated / escalated>
```

## 14. References

- MITRE ATT&CK T1595.002: https://attack.mitre.org/techniques/T1595/002/
- MITRE ATT&CK T1190: https://attack.mitre.org/techniques/T1190/
- Splunk documentation: Web datamodel and `tstats`

## 15. Change log

| Version | Date | Change |
|---|---|---|
| 1.0 | 11th Dec 2026 | First version |
