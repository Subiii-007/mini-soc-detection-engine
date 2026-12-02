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


def main():
    log_path = sys.argv[1] if len(sys.argv) > 1 else "sample_logs/auth.log"
    rule = load_rule("rules/ssh_bruteforce.json")
    with open(log_path) as f:
        lines = f.read().splitlines()

    alerts = detect_ssh_bruteforce(lines, rule)
    print("Scanned %d log lines, %d alert(s)\n" % (len(lines), len(alerts)))
    for a in alerts:
        print("[%s] %s | %s" % (a["severity"], a["rule"], a["mitre"]))
        print("  IP: %s  Time: %s" % (a["ip"], a["time"]))
        print("  %s\n" % a["message"])


if __name__ == "__main__":
    main()
