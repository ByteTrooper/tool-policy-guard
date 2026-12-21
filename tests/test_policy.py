import unittest

from tool_policy_guard.policy import (
    Policy,
    PolicyDenied,
    between,
    matches,
    max_len,
    non_empty,
    one_of,
    path_under,
)


class ValidatorTests(unittest.TestCase):
    def test_one_of(self):
        check = one_of(["INR", "USD"])
        check("INR")
        with self.assertRaises(ValueError):
            check("EUR")

    def test_between(self):
        check = between(0, 10)
        check(0)
        check(10)
        with self.assertRaises(ValueError):
            check(11)
        with self.assertRaises(ValueError):
            check(-1)
        with self.assertRaises(ValueError):
            check("5")
        with self.assertRaises(ValueError):
            check(True)  # bools are not amounts

    def test_matches(self):
        check = matches(r"[^@\s]+@[^@\s]+\.[^@\s]+")
        check("ops@example.com")
        with self.assertRaises(ValueError):
            check("not-an-address")
        with self.assertRaises(ValueError):
            check("ops@example.com extra")
        with self.assertRaises(ValueError):
            check(42)

    def test_max_len(self):
        check = max_len(3)
        check("abc")
        with self.assertRaises(ValueError):
            check("abcd")
        with self.assertRaises(ValueError):
            check(None)

    def test_non_empty(self):
        non_empty("x")
        with self.assertRaises(ValueError):
            non_empty("   ")
        with self.assertRaises(ValueError):
            non_empty(1)

    def test_path_under(self):
        check = path_under("notes")
        check("notes/today.md")
        check("notes")
        with self.assertRaises(ValueError):
            check("notes/../../etc/passwd")
        with self.assertRaises(ValueError):
            check("/etc/passwd")
        with self.assertRaises(ValueError):
            check("notesX/a.md")
        with self.assertRaises(ValueError):
            check("other/a.md")
        with self.assertRaises(ValueError):
            check("")


class PolicyTests(unittest.TestCase):
    def make_policy(self):
        policy = Policy()
        policy.allow(
            "send_email",
            arguments={"to": matches(r"[^@\s]+@[^@\s]+\.[^@\s]+")},
            optional={"body": max_len(20)},
        )
        return policy

    def test_unknown_tool_denied(self):
        policy = self.make_policy()
        with self.assertRaises(PolicyDenied) as ctx:
            policy.validate("delete_database", {})
        self.assertIn("not allowed", ctx.exception.reason)
        self.assertEqual(ctx.exception.tool, "delete_database")

    def test_valid_call(self):
        self.make_policy().validate("send_email", {"to": "a@b.co"})

    def test_missing_required(self):
        with self.assertRaises(PolicyDenied) as ctx:
            self.make_policy().validate("send_email", {})
        self.assertIn("missing required argument", ctx.exception.reason)
        self.assertIn("to", ctx.exception.reason)

    def test_optional_argument_validated_when_present(self):
        policy = self.make_policy()
        policy.validate("send_email", {"to": "a@b.co", "body": "short"})
        with self.assertRaises(PolicyDenied) as ctx:
            policy.validate("send_email", {"to": "a@b.co", "body": "x" * 50})
        self.assertIn("body", ctx.exception.reason)

    def test_unexpected_argument_denied(self):
        with self.assertRaises(PolicyDenied) as ctx:
            self.make_policy().validate("send_email", {"to": "a@b.co", "cc": "x@y.co"})
        self.assertIn("unexpected argument", ctx.exception.reason)

    def test_extra_arguments_allowed_when_opted_in(self):
        policy = Policy()
        policy.allow("t", allow_extra_arguments=True)
        policy.validate("t", {"anything": 1})

    def test_invalid_argument_reason_has_no_value(self):
        with self.assertRaises(PolicyDenied) as ctx:
            self.make_policy().validate("send_email", {"to": "secret-value"})
        self.assertNotIn("secret-value", ctx.exception.reason)

    def test_empty_tool_name_rejected(self):
        with self.assertRaises(ValueError):
            Policy().allow("")

    def test_deny_removes_tool(self):
        policy = self.make_policy()
        policy.deny("send_email")
        self.assertEqual(policy.tools(), [])
        with self.assertRaises(PolicyDenied):
            policy.validate("send_email", {"to": "a@b.co"})

    def test_tools_and_to_dict(self):
        policy = Policy()
        policy.allow("b", arguments={"x": non_empty})
        policy.allow("a", optional={"y": non_empty})
        self.assertEqual(policy.tools(), ["a", "b"])
        data = policy.to_dict()
        self.assertEqual(data["tools"]["b"]["required"], {"x": {"type": "non_empty"}})
        self.assertEqual(data["tools"]["a"]["optional"], {"y": {"type": "non_empty"}})
        self.assertFalse(data["tools"]["a"]["allow_extra_arguments"])


if __name__ == "__main__":
    unittest.main()



class ValidatorFailureTests(unittest.TestCase):
    def make_policy(self):
        def length_under_three(value):
            if len(value) > 3:      # TypeError when the value has no len()
                raise ValueError("too long")

        policy = Policy()
        policy.allow("t", arguments={"n": length_under_three})
        return policy

    def test_validator_raising_another_error_denies(self):
        with self.assertRaises(PolicyDenied) as ctx:
            self.make_policy().validate("t", {"n": 5})
        self.assertIn("'n'", ctx.exception.reason)
        self.assertIn("validator raised TypeError", ctx.exception.reason)

    def test_guard_audits_a_validator_crash(self):
        from tool_policy_guard.guard import Guard

        guard = Guard(self.make_policy())
        with self.assertRaises(PolicyDenied):
            guard.check("t", {"n": 5}, session="s")
        [record] = guard.audit()
        self.assertFalse(record.allowed)
        self.assertIn("validator raised", record.reason)

    def test_validator_raising_policy_denied_keeps_its_reason(self):
        def denies(value):
            raise PolicyDenied("inner", "custom rule")

        policy = Policy()
        policy.allow("t", arguments={"n": denies})
        with self.assertRaises(PolicyDenied) as ctx:
            policy.validate("t", {"n": 1})
        self.assertEqual(ctx.exception.reason, "custom rule")

    def test_validator_error_reason_does_not_echo_the_value(self):
        with self.assertRaises(PolicyDenied) as ctx:
            self.make_policy().validate("t", {"n": 987654321})
        self.assertNotIn("987654321", ctx.exception.reason)



class DefinitionTimeTests(unittest.TestCase):
    def test_argument_declared_required_and_optional_is_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            Policy().allow("t", arguments={"a": non_empty}, optional={"a": non_empty})
        self.assertIn("both required and optional", str(ctx.exception))

    def test_non_callable_validator_is_rejected(self):
        with self.assertRaises(TypeError) as ctx:
            Policy().allow("t", arguments={"a": "not-a-function"})
        self.assertIn("not callable", str(ctx.exception))

    def test_non_callable_optional_validator_is_rejected(self):
        with self.assertRaises(TypeError):
            Policy().allow("t", optional={"b": 5})

    def test_valid_policy_still_builds(self):
        policy = Policy()
        policy.allow("t", arguments={"a": non_empty}, optional={"b": max_len(3)})
        self.assertEqual(policy.tools(), ["t"])
        policy.validate("t", {"a": "x", "b": "ok"})
