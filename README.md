# Splunk Detection Rules

Splunk detection rules built and documented in a lab.
Each rule has a rule card, SPL query, explanation, sample output
and analyst next steps. All data is made up.

## Detections

| Detection | MITRE ATT&CK | Severity |
|---|---|---|
| [Password Spraying from One IP](rules/password-spraying.md) | T1110.003 | Medium |
| [Scanner User Agent Against Web Endpoints](rules/scanner-user-agent-detection.md) | T1595.002 | Medium |

## Repository layout

- `rules/` one file per detection
- `lookups/` sample lookup files used by the detections

## Disclaimer

All names, IP addresses and data in this repository are made-up
examples. This repository contains no data from any employer or client.
