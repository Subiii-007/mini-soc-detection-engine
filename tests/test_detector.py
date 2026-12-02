import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from detector import detect_ssh_bruteforce, detect_windows, load_rule

SSH_RULE = {
    "id": "SSH-001",
    "mitre": "T1110 - Brute Force",
    "threshold": 5,
    "severity_if_success": "HIGH",
    "severity_if_no_success": "MEDIUM",
}

WIN_RULES = [
    {"id": "WIN-002", "name": "Encoded PowerShell", "mitre": "T1059.001",
     "severity": "HIGH", "event_id": "4688", "contains": "-enc"},
]


def failed(ip, n):
    return ["Dec  3 10:00:00 s sshd[1]: Failed password for root from %s port 1 ssh2" % ip
            for _ in range(n)]


def accepted(ip):
    return ["Dec  3 10:01:00 s sshd[1]: Accepted password for root from %s port 1 ssh2" % ip]


class SSHTests(unittest.TestCase):
    def test_brute_force_then_success_is_high(self):
        alerts = detect_ssh_bruteforce(failed("1.1.1.1", 6) + accepted("1.1.1.1"), SSH_RULE)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_brute_force_without_success_is_medium(self):
        alerts = detect_ssh_bruteforce(failed("2.2.2.2", 6), SSH_RULE)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_single_typo_does_not_alert(self):
        alerts = detect_ssh_bruteforce(failed("3.3.3.3", 1) + accepted("3.3.3.3"), SSH_RULE)
        self.assertEqual(alerts, [])


class WindowsTests(unittest.TestCase):
    def test_encoded_powershell_alerts(self):
        line = "2026-12-03T14:00:00 | WS-03 | 4688 | bob | powershell.exe -enc AAAA"
        self.assertEqual(len(detect_windows([line], WIN_RULES)), 1)

    def test_plain_powershell_does_not_alert(self):
        line = "2026-12-03T14:00:00 | WS-01 | 4688 | alice | powershell.exe Get-Date"
        self.assertEqual(detect_windows([line], WIN_RULES), [])

    def test_malformed_line_is_ignored(self):
        self.assertEqual(detect_windows(["garbage"], WIN_RULES), [])


class RuleFileTests(unittest.TestCase):
    def test_rule_files_load(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        self.assertIn("threshold", load_rule(os.path.join(root, "rules", "ssh_bruteforce.json")))
        self.assertTrue(load_rule(os.path.join(root, "rules", "windows_rules.json")))


if __name__ == "__main__":
    unittest.main()
