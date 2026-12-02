# Mini SOC Detection Engine

![tests](https://github.com/Subiii-007/mini-soc-detection-engine/actions/workflows/tests.yml/badge.svg)

A small, dependency-free Python tool that reads log files, applies detection rules mapped to MITRE ATT&CK, correlates alerts by source, and generates a Markdown incident report. Built to practice detection engineering and alert triage without needing a full SIEM.

## What it does

- Parses SSH authentication logs and Windows-style event logs
- Applies JSON-defined detection rules
- Assigns severity and a MITRE ATT&CK technique to each alert
- Correlates multiple alerts from the same host or IP into one incident narrative
- Generates `reports/incident-report.md` automatically
- Runs unit tests in CI with GitHub Actions

## Demo

![Detector output](screenshots/detector-output.png)

## Demo

![Detector output](screenshots/detector-output.png)

## Detections

| Rule | Behavior | MITRE ATT&CK | Severity |
|---|---|---|---|
| SSH-001 | 5+ failed SSH logins from one IP (higher severity if followed by a success) | T1110 Brute Force | HIGH / MEDIUM |
| WIN-001 | User added to Administrators group | T1136.001 Create Account | HIGH |
| WIN-002 | Encoded PowerShell command | T1059.001 PowerShell | HIGH |
| WIN-003 | Windows audit log cleared | T1070.001 Clear Windows Event Logs | CRITICAL |

## Usage

```bash
python3 detector.py                              # print alerts
python3 report.py                                # generate the incident report
python3 -m unittest discover -s tests -v         # run tests
```

No packages to install; Python 3.9+ only.

## Project structure

## Sample finding

On host WS-03, encoded PowerShell was executed and, about 80 minutes later, the audit log was cleared. The report correlates these into a single "execute, then cover tracks" chain. See [reports/incident-report.md](reports/incident-report.md).

## Lessons learned

- Thresholds matter: a single failed login is normal, so rules need a count to avoid false positives.
- Context raises severity: brute force followed by a successful login is far more serious than failures alone.
- Correlation tells the story: individual alerts look minor, but together they show an attacker's sequence.
- Tests protect against both missed attacks and noisy rules.

## Next steps

- Add more rules (impossible travel, new scheduled tasks, port scans)
- Read logs from real sources (syslog, exported EVTX)
- Add time-window logic to the correlation step
- Export alerts as JSON for SIEM ingestion

All data in this repository is synthetic. IPs use reserved documentation ranges.
