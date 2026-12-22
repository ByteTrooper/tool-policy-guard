import unittest

from tool_policy_guard.guard import Guard, RateLimit
from tool_policy_guard.policy import Policy, PolicyDenied, max_len


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_guard(rate_limit=None, audit_limit=1000):
    policy = Policy()
    policy.allow("send_email", arguments={"subject": max_len(10)})
    policy.allow("read_file")
    clock = FakeClock()
    guard = Guard(policy, rate_limit=rate_limit, clock=clock, audit_limit=audit_limit)
    return guard, clock


class CheckTests(unittest.TestCase):
    def test_allowed_call_records_audit(self):
        guard, _ = make_guard()
        record = guard.check("send_email", {"subject": "hi"}, session="c1")
        self.assertTrue(record.allowed)
        self.assertEqual(record.reason, "allowed")
        self.assertEqual(record.session, "c1")
        self.assertEqual(len(guard.audit()), 1)

    def test_denied_call_records_and_raises(self):
        guard, _ = make_guard()
        with self.assertRaises(PolicyDenied):
            guard.check("send_email", {"subject": "far too long"}, session="c1")
        [record] = guard.audit()
        self.assertFalse(record.allowed)
        self.assertIn("subject", record.reason)
        self.assertEqual(len(guard.denials()), 1)

    def test_unknown_tool_denied(self):
        guard, _ = make_guard()
        with self.assertRaises(PolicyDenied):
            guard.check("rm_rf", {})
        self.assertEqual(guard.summary()["denied"], 1)

    def test_audit_filtered_by_session(self):
        guard, _ = make_guard()
        guard.check("read_file", {}, session="a")
        guard.check("read_file", {}, session="b")
        self.assertEqual(len(guard.audit("a")), 1)
        self.assertEqual(len(guard.audit("b")), 1)
        self.assertEqual(len(guard.audit()), 2)

    def test_summary(self):
        guard, _ = make_guard()
        guard.check("read_file", {}, session="a")
        with self.assertRaises(PolicyDenied):
            guard.check("nope", {}, session="b")
        summary = guard.summary()
        self.assertEqual(summary["checked"], 2)
        self.assertEqual(summary["allowed"], 1)
        self.assertEqual(summary["denied"], 1)
        self.assertEqual(summary["sessions"], 2)

    def test_audit_limit_trims_oldest(self):
        guard, _ = make_guard(audit_limit=3)
        for _ in range(5):
            guard.check("read_file", {})
        self.assertEqual(len(guard.audit()), 3)


class RateLimitTests(unittest.TestCase):
    def test_limit_then_reset_after_window(self):
        guard, clock = make_guard(rate_limit=RateLimit(max_calls=2, window_s=10))
        guard.check("read_file", {}, session="s")
        guard.check("read_file", {}, session="s")
        with self.assertRaises(PolicyDenied) as ctx:
            guard.check("read_file", {}, session="s")
        self.assertIn("exceeded", ctx.exception.reason)

        clock.advance(10.5)
        guard.check("read_file", {}, session="s")  # window moved on

    def test_limits_are_per_session(self):
        guard, _ = make_guard(rate_limit=RateLimit(max_calls=1, window_s=60))
        guard.check("read_file", {}, session="a")
        guard.check("read_file", {}, session="b")  # separate budget
        with self.assertRaises(PolicyDenied):
            guard.check("read_file", {}, session="a")

    def test_policy_denials_do_not_consume_budget(self):
        guard, _ = make_guard(rate_limit=RateLimit(max_calls=1, window_s=60))
        with self.assertRaises(PolicyDenied):
            guard.check("send_email", {"subject": "way too long here"})
        guard.check("read_file", {}, session="default")  # budget still available

    def test_validation_happens_before_rate_limit(self):
        guard, _ = make_guard(rate_limit=RateLimit(max_calls=1, window_s=60))
        guard.check("read_file", {})
        with self.assertRaises(PolicyDenied) as ctx:
            guard.check("send_email", {"subject": "too long for the limit"})
        self.assertIn("subject", ctx.exception.reason)  # argument error, not rate

    def test_reset_session(self):
        guard, _ = make_guard(rate_limit=RateLimit(max_calls=1, window_s=60))
        guard.check("read_file", {}, session="s")
        with self.assertRaises(PolicyDenied):
            guard.check("read_file", {}, session="s")
        guard.reset_session("s")
        guard.check("read_file", {}, session="s")

    def test_invalid_rate_limit(self):
        with self.assertRaises(ValueError):
            RateLimit(max_calls=0, window_s=10)
        with self.assertRaises(ValueError):
            RateLimit(max_calls=1, window_s=0)

    def test_invalid_audit_limit(self):
        with self.assertRaises(ValueError):
            Guard(Policy(), audit_limit=0)


if __name__ == "__main__":
    unittest.main()



class AuditTimestampTests(unittest.TestCase):
    def test_audit_record_uses_wall_clock(self):
        policy = Policy()
        policy.allow("t")
        guard = Guard(policy, clock=FakeClock(), wall_clock=lambda: 1_700_000_000.0)
        record = guard.check("t", {})
        self.assertEqual(record.at, 1_700_000_000.0)

    def test_rate_limit_still_uses_the_monotonic_clock(self):
        policy = Policy()
        policy.allow("t")
        clock = FakeClock()
        guard = Guard(
            policy,
            rate_limit=RateLimit(max_calls=1, window_s=10),
            clock=clock,
            wall_clock=lambda: 5.0,
        )
        guard.check("t", {}, session="s")
        with self.assertRaises(PolicyDenied):
            guard.check("t", {}, session="s")
        clock.advance(11)
        guard.check("t", {}, session="s")
