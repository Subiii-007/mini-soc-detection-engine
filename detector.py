import json
import re
import sys
from collections import defaultdict

FAILED = re.compile(
    r"^(?P<time>\w+\s+\d+\s[\d:]+)\s\S+\ssshd\[\d+\]: "
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port"
)
ACCEPTED = re.compile(
    r"^(?P<time>\w+\s+\d+\s[\d:]+)\s\S+\ssshd\[\d+\]: "
    r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port"
)


def load_rule(path):
    with open(path) as f:
        return json.load(f)


def detect_ssh_bruteforce(lines, rule):
    failures = defaultdict(int)
    alerted = set()
    alerts = []

    for line in lines:
        fail = FAILED.match(line)
        ok = ACCEPTED.match(line)
        if fail:
            failures[fail["ip"]] += 1
        elif ok and failures[ok["ip"]] >= rule["threshold"]:
            alerts.append({
                "rule": rule["id"],
                "severity": rule["severity_if_success"],
                "mitre": rule["mitre"],
                "ip": ok["ip"],
                "time": ok["time"],
                "message": "%d failed logins then SUCCESS for user '%s'"
                           % (failures[ok["ip"]], ok["user"]),
            })
            alerted.add(ok["ip"])

    for ip, count in failures.items():
        if count >= rule["threshold"] and ip not in alerted:
            alerts.append({
                "rule": rule["id"],
                "severity": rule["severity_if_no_success"],
                "mitre": rule["mitre"],
                "ip": ip,
                "time": "-",
                "message": "%d failed logins, no successful login" % count,
            })
    return alerts


def detect_windows(lines, rules):
    alerts = []
    for line in lines:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 5:
            continue
        time, host, event_id, user, details = parts[:5]
        for rule in rules:
            if event_id == rule["event_id"] and rule["contains"].lower() in details.lower():
                alerts.append({
                    "rule": rule["id"],
                    "severity": rule["severity"],
                    "mitre": rule["mitre"],
                    "ip": host,
                    "time": time,
                    "message": "%s (user: %s) - %s" % (rule["name"], user, details),
                })
    return alerts


def print_alerts(title, alerts):
    print("== %s: %d alert(s) ==\n" % (title, len(alerts)))
    for a in alerts:
        print("[%s] %s | %s" % (a["severity"], a["rule"], a["mitre"]))
        print("  Source: %s  Time: %s" % (a["ip"], a["time"]))
        print("  %s\n" % a["message"])


def main():
    with open("sample_logs/auth.log") as f:
        auth_lines = f.read().splitlines()
    with open("sample_logs/windows_events.log") as f:
        win_lines = f.read().splitlines()

    ssh_rule = load_rule("rules/ssh_bruteforce.json")
    win_rules = load_rule("rules/windows_rules.json")

    print_alerts("SSH (auth.log)", detect_ssh_bruteforce(auth_lines, ssh_rule))
    print_alerts("Windows (windows_events.log)", detect_windows(win_lines, win_rules))


def collect_alerts():
    with open("sample_logs/auth.log") as f:
        auth_lines = f.read().splitlines()
    with open("sample_logs/windows_events.log") as f:
        win_lines = f.read().splitlines()
    ssh_rule = load_rule("rules/ssh_bruteforce.json")
    win_rules = load_rule("rules/windows_rules.json")
    return (detect_ssh_bruteforce(auth_lines, ssh_rule)
            + detect_windows(win_lines, win_rules))


if __name__ == "__main__":
    main()
