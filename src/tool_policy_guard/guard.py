"""Enforce a policy at call time, with per-session rate limits and an audit log."""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional

from .policy import Policy, PolicyDenied


@dataclass
class RateLimit:
    """At most `max_calls` per `window_s`, per session."""

    max_calls: int
    window_s: float

    def __post_init__(self) -> None:
        if self.max_calls < 1:
            raise ValueError("max_calls must be >= 1")
        if self.window_s <= 0:
            raise ValueError("window_s must be positive")


@dataclass
class AuditRecord:
    """One checked call, allowed or denied."""

    session: str
    tool: str
    allowed: bool
    reason: str
    at: float  # wall-clock seconds, so the record reads like a log line

    def to_dict(self) -> dict:
        return {
            "session": self.session,
            "tool": self.tool,
            "allowed": self.allowed,
            "reason": self.reason,
            "at": self.at,
        }


class Guard:
    """Checks calls against a policy before the agent executes them.

    Usage:
        guard = Guard(policy, rate_limit=RateLimit(20, 60))
        guard.check("send_email", {"to": "...", "subject": "..."}, session="conv-7")
        # then run the tool
    """

    def __init__(
        self,
        policy: Policy,
        rate_limit: Optional[RateLimit] = None,
        clock=time.monotonic,
        wall_clock=time.time,
        audit_limit: int = 1000,
    ) -> None:
        if audit_limit < 1:
            raise ValueError("audit_limit must be >= 1")
        self.policy = policy
        self.rate_limit = rate_limit
        self._clock = clock
        self._wall_clock = wall_clock
        self._audit_limit = audit_limit
        self._hits: Dict[str, Deque[float]] = {}
        self._audit: List[AuditRecord] = []

    def check(
        self,
        tool: str,
        args: Optional[Dict[str, Any]] = None,
        session: str = "default",
    ) -> AuditRecord:
        """Return the audit record if allowed; raise PolicyDenied if not."""
        args = dict(args or {})
        now = self._clock()
        try:
            self.policy.validate(tool, args)
            self._check_rate(session, now)
        except PolicyDenied as exc:
            self._record(session, tool, False, exc.reason)
            raise
        return self._record(session, tool, True, "allowed")

    def _check_rate(self, session: str, now: float) -> None:
        if self.rate_limit is None:
            return
        hits = self._hits.setdefault(session, deque())
        cutoff = now - self.rate_limit.window_s
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= self.rate_limit.max_calls:
            raise PolicyDenied(
                "<rate-limit>",
                f"session {session!r} exceeded {self.rate_limit.max_calls} calls "
                f"in {self.rate_limit.window_s:.0f}s",
            )
        hits.append(now)

    def _record(
        self, session: str, tool: str, allowed: bool, reason: str
    ) -> AuditRecord:
        record = AuditRecord(
            session=session,
            tool=tool,
            allowed=allowed,
            reason=reason,
            at=self._wall_clock(),
        )
        self._audit.append(record)
        if len(self._audit) > self._audit_limit:
            del self._audit[0 : len(self._audit) - self._audit_limit]
        return record

    def audit(self, session: Optional[str] = None) -> List[AuditRecord]:
        if session is None:
            return list(self._audit)
        return [record for record in self._audit if record.session == session]

    def denials(self) -> List[AuditRecord]:
        return [record for record in self._audit if not record.allowed]

    def reset_session(self, session: str) -> None:
        """Clear the rate-limit window for one session (for example after a human ack)."""
        self._hits.pop(session, None)

    def summary(self) -> dict:
        return {
            "checked": len(self._audit),
            "allowed": sum(1 for record in self._audit if record.allowed),
            "denied": sum(1 for record in self._audit if not record.allowed),
            "sessions": len({record.session for record in self._audit}),
        }
