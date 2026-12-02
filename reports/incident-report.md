# Incident Report - 2026-12-03

## Summary

- Total alerts: **5**
- CRITICAL: 1
- HIGH: 3
- MEDIUM: 1

## Alerts

| Severity | Rule | MITRE ATT&CK | Source | Time | Details |
|---|---|---|---|---|---|
| CRITICAL | WIN-003 | T1070.001 - Clear Windows Event Logs | WS-03 | 2026-12-03T15:20:41 | Windows audit log cleared (user: bob) - The audit log was cleared |
| HIGH | SSH-001 | T1110 - Brute Force | 203.0.113.50 | Dec  3 10:30:15 | 6 failed logins then SUCCESS for user 'root' |
| HIGH | WIN-001 | T1136.001 - Create Account: Local Account | WS-02 | 2026-12-03T13:13:02 | User added to Administrators group (user: helpdesk) - Member added to group Administrators: svc_backup |
| HIGH | WIN-002 | T1059.001 - PowerShell | WS-03 | 2026-12-03T14:01:19 | Encoded PowerShell command (user: bob) - Process created: powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA |
| MEDIUM | SSH-001 | T1110 - Brute Force | 192.0.2.99 | - | 6 failed logins, no successful login |

## Correlated activity (multiple alerts, same source)

### WS-03

- `2026-12-03T14:01:19` WIN-002 - Encoded PowerShell command (user: bob) - Process created: powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA
- `2026-12-03T15:20:41` WIN-003 - Windows audit log cleared (user: bob) - The audit log was cleared

**Analyst note:** Several suspicious actions on one source in a short window suggest a single intrusion chain rather than unrelated events. Recommended: isolate the host, collect volatile data, review the account used, and reset its credentials.

## Recommended next steps

1. Block or investigate source IPs involved in brute force.
2. Disable and review any newly created privileged accounts.
3. Hunt for the encoded PowerShell payload on affected hosts.
4. Treat the audit log clearing as an attempt to hide activity.
