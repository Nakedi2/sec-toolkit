import unittest

from sec_toolkit.diffing import diff_reports


class TestDiffing(unittest.TestCase):
    def test_web_header_change(self) -> None:
        old = {"status_code": 200, "headers": {"Content-Security-Policy": None}, "tls": {"protocol": "TLSv1.3", "days_remaining": 60}}
        new = {"status_code": 200, "headers": {"Content-Security-Policy": "default-src 'self'"}, "tls": {"protocol": "TLSv1.3", "days_remaining": 59}}
        result = diff_reports(old, new)
        self.assertEqual(result["kind"], "web")
        self.assertEqual(result["header_presence_changes"]["Content-Security-Policy"], {"before": False, "after": True})

    def test_dns_record_change(self) -> None:
        old = {"records": {"A": ["1.1.1.1"]}, "email_security": {"spf": False}}
        new = {"records": {"A": ["1.1.1.1", "1.0.0.1"]}, "email_security": {"spf": True}}
        result = diff_reports(old, new)
        self.assertEqual(result["kind"], "dns")
        self.assertEqual(result["record_changes"]["A"]["added"], ["1.0.0.1"])


if __name__ == "__main__":
    unittest.main()
