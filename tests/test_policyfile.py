import json
import unittest
from pathlib import Path

from tool_policy_guard.policy import Policy, PolicyDenied, between, matches, non_empty
from tool_policy_guard.policyfile import guard_from_dict, load_guard, rate_limit_from

ROOT = Path(__file__).parent.parent
EXAMPLE = ROOT / "policy.example.json"


class RoundTripTests(unittest.TestCase):
    def test_to_dict_then_from_dict_is_stable(self):
        policy = Policy()
        policy.allow("send_email", arguments={"to": matches(r"a@b\.co")}, optional={"body": non_empty})
        policy.allow("refund", arguments={"amount": between(0, 10)})
        first = policy.to_dict()
        second = Policy.from_dict(first).to_dict()
        self.assertEqual(first, second)

    def test_example_file_round_trips(self):
        policy = Policy.load(EXAMPLE)
        self.assertEqual(Policy.from_dict(policy.to_dict()).to_dict(), policy.to_dict())

    def test_custom_validator_cannot_be_loaded_back(self):
        policy = Policy()
        policy.allow("t", arguments={"x": lambda value: None})
        dumped = policy.to_dict()
        self.assertEqual(dumped["tools"]["t"]["required"]["x"]["type"], "custom")
        with self.assertRaises(ValueError) as ctx:
            Policy.from_dict(dumped)
        self.assertIn("custom validators cannot be loaded", str(ctx.exception))


class LoadErrorTests(unittest.TestCase):
    def test_unknown_validator_type_names_the_path(self):
        data = {"tools": {"t": {"required": {"x": {"type": "regex", "pattern": "a"}}}}}
        with self.assertRaises(ValueError) as ctx:
            Policy.from_dict(data)
        self.assertIn("tools.t.required.x", str(ctx.exception))
        self.assertIn("unknown validator type 'regex'", str(ctx.exception))

    def test_missing_validator_field_is_named(self):
        data = {"tools": {"t": {"required": {"x": {"type": "one_of"}}}}}
        with self.assertRaises(ValueError) as ctx:
            Policy.from_dict(data)
        self.assertIn("one_of needs 'values'", str(ctx.exception))

    def test_unknown_top_level_key(self):
        with self.assertRaises(ValueError) as ctx:
            Policy.from_dict({"tools": {}, "rules": {}})
        self.assertIn("unknown top-level key", str(ctx.exception))

    def test_unknown_tool_key(self):
        data = {"tools": {"t": {"required": {}, "deny": True}}}
        with self.assertRaises(ValueError) as ctx:
            Policy.from_dict(data)
        self.assertIn("tools.t: unknown key", str(ctx.exception))

    def test_missing_tools(self):
        with self.assertRaises(ValueError) as ctx:
            Policy.from_dict({"version": 1})
        self.assertIn("needs a 'tools' object", str(ctx.exception))

    def test_missing_file(self):
        with self.assertRaises(ValueError) as ctx:
            Policy.load("/nonexistent/policy.json")
        self.assertIn("could not read", str(ctx.exception))


class RateLimitTests(unittest.TestCase):
    def test_absent_rate_limit(self):
        self.assertIsNone(rate_limit_from({"tools": {}}))

    def test_parsed(self):
        limit = rate_limit_from({"rate_limit": {"max_calls": 5, "window_s": 30}})
        self.assertEqual((limit.max_calls, limit.window_s), (5, 30.0))

    def test_missing_field(self):
        with self.assertRaises(ValueError) as ctx:
            rate_limit_from({"rate_limit": {"max_calls": 5}})
        self.assertIn("window_s", str(ctx.exception))

    def test_unknown_field(self):
        with self.assertRaises(ValueError):
            rate_limit_from({"rate_limit": {"max_calls": 5, "window_s": 30, "burst": 2}})


class GuardFromFileTests(unittest.TestCase):
    def test_example_guard_allows_and_denies(self):
        guard = load_guard(EXAMPLE)
        guard.check("read_file", {"path": "notes/today.md"}, session="s")
        with self.assertRaises(PolicyDenied):
            guard.check("read_file", {"path": "../secrets.txt"}, session="s")
        self.assertEqual(guard.summary()["checked"], 2)

    def test_rate_limit_from_file_is_applied(self):
        data = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        data["rate_limit"] = {"max_calls": 1, "window_s": 60}
        guard = guard_from_dict(data, clock=lambda: 0.0)
        guard.check("read_file", {"path": "notes/a.md"}, session="s")
        with self.assertRaises(PolicyDenied) as ctx:
            guard.check("read_file", {"path": "notes/b.md"}, session="s")
        self.assertIn("exceeded", ctx.exception.reason)

    def test_unknown_tool_is_denied(self):
        guard = load_guard(EXAMPLE)
        with self.assertRaises(PolicyDenied):
            guard.check("delete_database", {}, session="s")


class CliCheckTests(unittest.TestCase):
    def run_cli(self, argv):
        import contextlib
        import io

        from tool_policy_guard.cli import main

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_allow_prints_verdict_and_audit(self):
        code, out, _ = self.run_cli([
            "check", "--policy", str(EXAMPLE), "--tool", "read_file",
            "--args", '{"path": "notes/today.md"}',
        ])
        self.assertEqual(code, 0)
        self.assertIn("ALLOW read_file", out)
        self.assertIn('"allowed": true', out)

    def test_deny_exits_one_and_shows_reason(self):
        code, out, _ = self.run_cli([
            "check", "--policy", str(EXAMPLE), "--tool", "read_file",
            "--args", '{"path": "../../etc/passwd"}',
        ])
        self.assertEqual(code, 1)
        self.assertIn("DENY  read_file", out)
        self.assertIn("must not contain '..'", out)
        self.assertIn('"allowed": false', out)

    def test_json_output(self):
        code, out, _ = self.run_cli([
            "check", "--policy", str(EXAMPLE), "--tool", "issue_refund",
            "--args", '{"amount": 900, "currency": "INR"}', "--json",
        ])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], "allow")
        self.assertEqual(payload["audit"]["tool"], "issue_refund")

    def test_bad_args_json(self):
        code, _, err = self.run_cli([
            "check", "--policy", str(EXAMPLE), "--tool", "read_file", "--args", "not json",
        ])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)

    def test_bad_policy_file(self):
        code, _, err = self.run_cli([
            "check", "--policy", "/nonexistent/p.json", "--tool", "read_file",
        ])
        self.assertEqual(code, 2)
        self.assertTrue(err)


if __name__ == "__main__":
    unittest.main()
