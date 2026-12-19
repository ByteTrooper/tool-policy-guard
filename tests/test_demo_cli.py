import contextlib
import io
import json
import unittest

from tool_policy_guard.cli import main
from tool_policy_guard.demo import demo_calls, demo_policy, run_demo


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class DemoPolicyTests(unittest.TestCase):
    def test_policy_tools(self):
        self.assertEqual(
            demo_policy().tools(), ["issue_refund", "read_file", "send_email"]
        )

    def test_demo_calls_shape(self):
        calls = demo_calls()
        self.assertTrue(all("tool" in call and "args" in call for call in calls))


class RunDemoTests(unittest.TestCase):
    def test_default_rate_limit_shows_both_layers(self):
        report = run_demo()  # 2 calls per window
        results = report["calls"]
        self.assertEqual(len(results), 7)
        allowed = [r["tool"] for r in results if r["allowed"]]
        self.assertEqual(allowed, ["send_email", "read_file"])
        reasons = [r["reason"] for r in results if not r["allowed"]]
        self.assertTrue(any("exceeded" in reason for reason in reasons))
        self.assertTrue(any("argument 'to'" in reason for reason in reasons))
        self.assertTrue(any("argument 'path'" in reason for reason in reasons))
        self.assertTrue(any("argument 'amount'" in reason for reason in reasons))
        self.assertTrue(any("not allowed" in reason for reason in reasons))

    def test_generous_rate_limit_allows_three(self):
        report = run_demo(rate_limit_calls=10)
        allowed = [r["tool"] for r in report["calls"] if r["allowed"]]
        self.assertEqual(allowed, ["send_email", "read_file", "issue_refund"])
        self.assertEqual(report["summary"]["denied"], 4)

    def test_invalid_rate_limit(self):
        with self.assertRaises(ValueError):
            run_demo(rate_limit_calls=0)


class CliTests(unittest.TestCase):
    def test_text_output(self):
        code, out, _ = run_cli(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("ALLOW send_email", out)
        self.assertIn("DENY  read_file", out)
        self.assertIn("checked: 7", out)

    def test_json_output(self):
        code, out, _ = run_cli(["demo", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(len(report["calls"]), 7)
        self.assertIn("summary", report)

    def test_bad_rate_limit_flag(self):
        code, _, err = run_cli(["demo", "--rate-limit-calls", "0"])
        self.assertEqual(code, 2)
        self.assertTrue(err)


if __name__ == "__main__":
    unittest.main()



class AuditOutputTests(unittest.TestCase):
    def test_json_report_carries_the_audit_trail(self):
        code, out, _ = run_cli(["demo", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(len(report["audit"]), 7)
        self.assertEqual(report["audit"][0]["tool"], "send_email")
        self.assertTrue(report["audit"][0]["allowed"])
        denied = [record for record in report["audit"] if not record["allowed"]]
        self.assertTrue(denied)
        self.assertTrue(all(record["reason"] for record in denied))

    def test_text_output_mentions_audit_records(self):
        code, out, _ = run_cli(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("audit records: 7", out)
