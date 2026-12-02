from collections import defaultdict
from datetime import date

from detector import collect_alerts

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def correlate(alerts):
    """Group alerts by source (host or IP) and flag hosts with 2+ alerts."""
    by_source = defaultdict(list)
    for a in alerts:
        by_source[a["ip"]].append(a)
    return {src: items for src, items in by_source.items() if len(items) >= 2}


def build_report(alerts):
    alerts = sorted(alerts, key=lambda a: SEVERITY_ORDER[a["severity"]])
    correlated = correlate(alerts)

    out = []
    out.append("# Incident Report - %s\n" % date.today().isoformat())
    out.append("## Summary\n")
    out.append("- Total alerts: **%d**" % len(alerts))
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = sum(1 for a in alerts if a["severity"] == sev)
        if n:
            out.append("- %s: %d" % (sev, n))
    out.append("")

    out.append("## Alerts\n")
    out.append("| Severity | Rule | MITRE ATT&CK | Source | Time | Details |")
    out.append("|---|---|---|---|---|---|")
    for a in alerts:
        out.append("| %s | %s | %s | %s | %s | %s |" % (
            a["severity"], a["rule"], a["mitre"], a["ip"], a["time"],
            a["message"].replace("|", "/")))
    out.append("")

    out.append("## Correlated activity (multiple alerts, same source)\n")
    if not correlated:
        out.append("None.\n")
    for src, items in correlated.items():
        items = sorted(items, key=lambda a: a["time"])
        out.append("### %s\n" % src)
        for a in items:
            out.append("- `%s` %s - %s" % (a["time"], a["rule"], a["message"]))
        out.append("")
        out.append("**Analyst note:** Several suspicious actions on one source "
                   "in a short window suggest a single intrusion chain rather "
                   "than unrelated events. Recommended: isolate the host, "
                   "collect volatile data, review the account used, and reset "
                   "its credentials.\n")

    out.append("## Recommended next steps\n")
    out.append("1. Block or investigate source IPs involved in brute force.")
    out.append("2. Disable and review any newly created privileged accounts.")
    out.append("3. Hunt for the encoded PowerShell payload on affected hosts.")
    out.append("4. Treat the audit log clearing as an attempt to hide activity.")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    report = build_report(collect_alerts())
    with open("reports/incident-report.md", "w") as f:
        f.write(report)
    print(report)
    print("Saved to reports/incident-report.md")
