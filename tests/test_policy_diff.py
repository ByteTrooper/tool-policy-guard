import unittest

from tool_policy_guard import Policy, between, diff_policies, max_len, non_empty, one_of


def doc(tools, rate_limit=None):
    data = {"version": 1, "tools": tools}
    if rate_limit is not None:
        data["rate_limit"] = rate_limit
    return data


REFUND = {
    "issue_refund": {
        "required": {
            "amount": {"type": "between", "low": 0, "high": 5000},
            "currency": {"type": "one_of", "values": ["INR", "USD"]},
        }
    }
}


class UnchangedTests(unittest.TestCase):
    def test_same_document_has_no_changes(self):
        self.assertEqual(diff_policies(doc(REFUND), doc(REFUND)), [])

    def test_key_order_does_not_matter(self):
        reordered = {
            "issue_refund": {
                "required": {
                    "currency": {"type": "one_of", "values": ["INR", "USD"]},
                    "amount": {"type": "between", "low": 0, "high": 5000},
                }
            }
        }
        self.assertEqual(diff_policies(doc(REFUND), doc(reordered)), [])

    def test_same_policy_objects_have_no_changes(self):
        policy = Policy()
        policy.allow("read_file", arguments={"path": non_empty})
        self.assertEqual(diff_policies(policy, policy), [])


class ToolSetTests(unittest.TestCase):
    def test_added_tool_says_what_it_accepts(self):
        after = doc(
            {
                **REFUND,
                "read_file": {
                    "required": {"path": {"type": "path_under", "prefix": "notes"}},
                    "optional": {"encoding": {"type": "non_empty"}},
                },
            }
        )
        self.assertEqual(
            diff_policies(doc(REFUND), after),
            [
                "added tool 'read_file': required: path (a path under notes); "
                "optional: encoding (non-empty text)"
            ],
        )

    def test_removed_tool(self):
        before = doc({**REFUND, "read_file": {"required": {"path": {"type": "non_empty"}}}})
        self.assertEqual(
            diff_policies(before, doc(REFUND)),
            ["removed tool 'read_file'"],
        )


class ArgumentTests(unittest.TestCase):
    def test_new_required_argument(self):
        after = doc(
            {
                "issue_refund": {
                    "required": {
                        "amount": {"type": "between", "low": 0, "high": 5000},
                        "currency": {"type": "one_of", "values": ["INR", "USD"]},
                        "reason": {"type": "max_len", "limit": 200},
                    }
                }
            }
        )
        self.assertEqual(
            diff_policies(doc(REFUND), after),
            ["tool 'issue_refund': new required argument 'reason' (at most 200 characters)"],
        )

    def test_required_argument_removed(self):
        after = doc(
            {
                "issue_refund": {
                    "required": {"amount": {"type": "between", "low": 0, "high": 5000}}
                }
            }
        )
        self.assertEqual(
            diff_policies(doc(REFUND), after),
            ["tool 'issue_refund': required argument 'currency' removed"],
        )

    def test_required_becomes_optional(self):
        after = doc(
            {
                "issue_refund": {
                    "required": {"amount": {"type": "between", "low": 0, "high": 5000}},
                    "optional": {"currency": {"type": "one_of", "values": ["INR", "USD"]}},
                }
            }
        )
        self.assertEqual(
            diff_policies(doc(REFUND), after),
            [
                "tool 'issue_refund': argument 'currency' is now optional "
                "(was required; rule unchanged, one of INR, USD)"
            ],
        )

    def test_optional_becomes_required(self):
        before = doc(
            {
                "issue_refund": {
                    "required": {"amount": {"type": "between", "low": 0, "high": 5000}},
                    "optional": {"currency": {"type": "one_of", "values": ["INR", "USD"]}},
                }
            }
        )
        self.assertEqual(
            diff_policies(before, doc(REFUND)),
            [
                "tool 'issue_refund': argument 'currency' is now required "
                "(was optional; rule unchanged, one of INR, USD)"
            ],
        )


    def test_moved_argument_that_also_changed_rule_reports_both_rules(self):
        # A reviewer who saw only the new rule would think the old limit was
        # already the new one, and miss that the bound tightened 50x.
        before = doc(
            {
                "issue_refund": {
                    "required": {"amount": {"type": "between", "low": 0, "high": 5000}}
                }
            }
        )
        after = doc(
            {
                "issue_refund": {
                    "optional": {"amount": {"type": "between", "low": 0, "high": 100}}
                }
            }
        )
        self.assertEqual(
            diff_policies(before, after),
            [
                "tool 'issue_refund': argument 'amount' is now optional "
                "(was required; rule changed from between 0 and 5000 to between 0 and 100)"
            ],
        )

    def test_new_optional_argument(self):
        after = doc(
            {
                "issue_refund": {
                    "required": {
                        "amount": {"type": "between", "low": 0, "high": 5000},
                        "currency": {"type": "one_of", "values": ["INR", "USD"]},
                    },
                    "optional": {"note": {"type": "non_empty"}},
                }
            }
        )
        self.assertEqual(
            diff_policies(doc(REFUND), after),
            ["tool 'issue_refund': new optional argument 'note' (non-empty text)"],
        )

    def test_optional_argument_removed(self):
        before = doc(
            {
                "issue_refund": {
                    "required": {
                        "amount": {"type": "between", "low": 0, "high": 5000},
                        "currency": {"type": "one_of", "values": ["INR", "USD"]},
                    },
                    "optional": {"note": {"type": "non_empty"}},
                }
            }
        )
        self.assertEqual(
            diff_policies(before, doc(REFUND)),
            ["tool 'issue_refund': optional argument 'note' removed"],
        )


class RuleChangeTests(unittest.TestCase):
    def test_rule_tightened(self):
        after = doc(
            {
                "issue_refund": {
                    "required": {
                        "amount": {"type": "between", "low": 0, "high": 1000},
                        "currency": {"type": "one_of", "values": ["INR", "USD"]},
                    }
                }
            }
        )
        self.assertEqual(
            diff_policies(doc(REFUND), after),
            [
                "tool 'issue_refund': required argument 'amount' changed "
                "from between 0 and 5000 to between 0 and 1000"
            ],
        )

    def test_rule_changed_kind(self):
        before = doc({"lookup": {"required": {"order_id": {"type": "non_empty"}}}})
        after = doc(
            {"lookup": {"required": {"order_id": {"type": "matches", "pattern": "ord_[0-9]{6}"}}}}
        )
        self.assertEqual(
            diff_policies(before, after),
            [
                "tool 'lookup': required argument 'order_id' changed "
                "from non-empty text to matching /ord_[0-9]{6}/"
            ],
        )

    def test_extra_arguments_switched_on_and_off(self):
        before = doc({"lookup": {"required": {"order_id": {"type": "non_empty"}}}})
        after = doc(
            {
                "lookup": {
                    "required": {"order_id": {"type": "non_empty"}},
                    "allow_extra_arguments": True,
                }
            }
        )
        self.assertEqual(
            diff_policies(before, after),
            ["tool 'lookup': now allows arguments the policy does not name"],
        )
        self.assertEqual(
            diff_policies(after, before),
            ["tool 'lookup': no longer allows arguments the policy does not name"],
        )


class RateLimitTests(unittest.TestCase):
    def test_rate_limit_added(self):
        self.assertEqual(
            diff_policies(doc(REFUND), doc(REFUND, {"max_calls": 20, "window_s": 60})),
            ["rate limit added: 20 calls per 60s"],
        )

    def test_rate_limit_removed(self):
        self.assertEqual(
            diff_policies(doc(REFUND, {"max_calls": 20, "window_s": 60}), doc(REFUND)),
            ["rate limit removed (was 20 calls per 60s)"],
        )

    def test_rate_limit_changed(self):
        self.assertEqual(
            diff_policies(
                doc(REFUND, {"max_calls": 20, "window_s": 60}),
                doc(REFUND, {"max_calls": 10, "window_s": 30}),
            ),
            ["rate limit changed from 20 calls per 60s to 10 calls per 30s"],
        )


class InputTests(unittest.TestCase):
    def test_policy_object_and_document_can_be_compared(self):
        policy = Policy()
        policy.allow(
            "issue_refund",
            arguments={"amount": between(0, 5000), "currency": one_of(["INR", "USD"])},
        )
        policy.allow("read_file", arguments={"path": non_empty})
        self.assertEqual(
            diff_policies(doc(REFUND), policy),
            ["added tool 'read_file': required: path (non-empty text)"],
        )

    def test_a_policy_object_does_not_invent_a_rate_limit_change(self):
        policy = Policy()
        policy.allow("issue_refund", arguments={"amount": between(0, 5000)})
        same_refund = doc(
            {"issue_refund": {"required": {"amount": {"type": "between", "low": 0, "high": 5000}}}}
        )
        self.assertEqual(diff_policies(policy, same_refund), [])

    def test_rejects_anything_that_is_not_a_policy(self):
        with self.assertRaises(TypeError):
            diff_policies("policy.json", doc(REFUND))

    def test_a_broken_document_says_so(self):
        with self.assertRaises(ValueError):
            diff_policies(doc({"t": {"required": {"a": {"type": "nope"}}}}), doc(REFUND))


class RealisticChangeTests(unittest.TestCase):
    def test_one_edit_reports_every_line_in_order(self):
        before = doc(
            {
                "send_email": {"required": {"to": {"type": "max_len", "limit": 100}}},
                "read_file": {"required": {"path": {"type": "path_under", "prefix": "notes"}}},
                "delete_record": {"required": {"id": {"type": "non_empty"}}},
            }
        )
        after = doc(
            {
                "send_email": {
                    "required": {
                        "to": {"type": "max_len", "limit": 100},
                        "subject": {"type": "max_len", "limit": 120},
                    }
                },
                "read_file": {
                    "required": {"path": {"type": "path_under", "prefix": "notes"}}
                },
                "issue_refund": {
                    "required": {"amount": {"type": "between", "low": 0, "high": 500}}
                },
            },
            {"max_calls": 5, "window_s": 60},
        )
        self.assertEqual(
            diff_policies(before, after),
            [
                "added tool 'issue_refund': required: amount (between 0 and 500)",
                "removed tool 'delete_record'",
                "tool 'send_email': new required argument 'subject' (at most 120 characters)",
                "rate limit added: 5 calls per 60s",
            ],
        )


if __name__ == "__main__":
    unittest.main()
