"""Declarative allow/deny policy for agent tool calls."""

from .guard import AuditRecord, Guard, RateLimit
from .policy_diff import diff_policies
from .policyfile import guard_from_dict, load_guard, rate_limit_from
from .policy import (
    Policy,
    PolicyDenied,
    ToolPolicy,
    between,
    matches,
    max_len,
    non_empty,
    one_of,
    path_under,
)

__version__ = "0.1.0"

__all__ = [
    "AuditRecord",
    "Guard",
    "Policy",
    "PolicyDenied",
    "RateLimit",
    "ToolPolicy",
    "between",
    "diff_policies",
    "guard_from_dict",
    "load_guard",
    "matches",
    "max_len",
    "non_empty",
    "one_of",
    "path_under",
    "rate_limit_from",
    "__version__",
]
