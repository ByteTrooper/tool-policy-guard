"""A small demo policy and the calls it allows and refuses."""

from __future__ import annotations

from typing import Dict, List

from .guard import Guard, RateLimit
from .policy import Policy, PolicyDenied, between, matches, max_len, one_of, path_under

DEMO_SESSION = "conv-42"


def demo_policy() -> Policy:
    """A plausible assistant: email, file reads in one folder, a refund tool."""
    policy = Policy()
    policy.allow(
        "send_email",
        arguments={"to": matches(r"[^@\s]+@[^@\s]+\.[^@\s]+"), "subject": max_len(120)},
        optional={"body": max_len(2000)},
    )
    policy.allow("read_file", arguments={"path": path_under("notes")})
    policy.allow(
        "issue_refund",
        arguments={"amount": between(0, 5000), "currency": one_of(["INR", "USD"])},
    )
    return policy


def demo_calls() -> List[Dict[str, object]]:
    return [
        {"tool": "send_email", "args": {"to": "ops@example.com", "subject": "Daily summary"}},
        {"tool": "send_email", "args": {"to": "not-an-address", "subject": "Hi"}},
        {"tool": "read_file", "args": {"path": "notes/today.md"}},
        {"tool": "read_file", "args": {"path": "../../etc/passwd"}},
        {"tool": "issue_refund", "args": {"amount": 900, "currency": "INR"}},
        {"tool": "issue_refund", "args": {"amount": 90000, "currency": "INR"}},
        {"tool": "delete_database", "args": {}},
    ]


def run_demo(rate_limit_calls: int = 2, window_s: float = 60.0) -> Dict[str, object]:
    """Check every demo call and report what the guard decided."""
    if rate_limit_calls < 1:
        raise ValueError("rate_limit_calls must be >= 1")

    guard = Guard(
        demo_policy(),
        rate_limit=RateLimit(max_calls=rate_limit_calls, window_s=window_s),
    )
    results = []
    for call in demo_calls():
        tool = str(call["tool"])
        args = call["args"]
        try:
            guard.check(tool, args, session=DEMO_SESSION)  # type: ignore[arg-type]
        except PolicyDenied as exc:
            results.append({"tool": tool, "allowed": False, "reason": exc.reason})
        else:
            results.append({"tool": tool, "allowed": True, "reason": "allowed"})
    return {
        "calls": results,
        "summary": guard.summary(),
        "rate_limit": {"max_calls": rate_limit_calls, "window_s": window_s},
        "audit": [record.to_dict() for record in guard.audit()],
    }
