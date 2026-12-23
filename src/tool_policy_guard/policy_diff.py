"""Compare two policies and say what changed, in plain terms.

The output is written for a person reviewing a policy change: one line per
change, saying which tool or which argument moved, and from what to what. It
is what belongs in the pull request description when a policy file is edited,
so a reviewer does not have to hold two JSON documents side by side.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, Union

from .guard import RateLimit
from .policy import Policy, ToolPolicy, _spec_of
from .policyfile import rate_limit_from

PolicySource = Union[Policy, Dict[str, Any]]


def diff_policies(old: PolicySource, new: PolicySource) -> List[str]:
    """Return one plain-language line per change from `old` to `new`.

    Both sides may be a `Policy` or the JSON document a policy file holds.
    An empty list means the two allow exactly the same calls.

    The rate limit is compared only when both sides are JSON documents,
    because a `Policy` object does not carry one.
    """
    old_policy, old_rate, old_is_doc = _as_policy(old, "old")
    new_policy, new_rate, new_is_doc = _as_policy(new, "new")

    changes: List[str] = []
    old_tools = set(old_policy.tools())
    new_tools = set(new_policy.tools())

    for name in sorted(new_tools - old_tools):
        changes.append(f"added tool {name!r}: {_describe_tool(new_policy.get(name))}")
    for name in sorted(old_tools - new_tools):
        changes.append(f"removed tool {name!r}")
    for name in sorted(old_tools & new_tools):
        changes.extend(
            _tool_changes(name, old_policy.get(name), new_policy.get(name))
        )

    if old_is_doc and new_is_doc:
        changes.extend(_rate_limit_changes(old_rate, new_rate))
    return changes


# ------------------------------------------------------------------ helpers


def _as_policy(source: Any, label: str) -> Tuple[Policy, Optional[RateLimit], bool]:
    if isinstance(source, Policy):
        return source, None, False
    if isinstance(source, dict):
        return Policy.from_dict(source), rate_limit_from(source), True
    raise TypeError(
        f"{label} must be a Policy or a policy document (dict), got {type(source).__name__}"
    )


def _num(value: Any) -> str:
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _describe_validator(validator: Any) -> str:
    spec = _spec_of(validator)
    kind = spec.get("type")
    if kind == "one_of":
        return "one of " + ", ".join(str(value) for value in spec["values"])
    if kind == "between":
        return f"between {_num(spec['low'])} and {_num(spec['high'])}"
    if kind == "matches":
        return f"matching /{spec['pattern']}/"
    if kind == "max_len":
        return f"at most {spec['limit']} characters"
    if kind == "path_under":
        return f"a path under {spec['prefix']}"
    if kind == "non_empty":
        return "non-empty text"
    return f"custom validator {spec.get('name', 'anonymous')}"


def _describe_arguments(rules: Dict[str, Any]) -> str:
    return ", ".join(
        f"{name} ({_describe_validator(validator)})" for name, validator in sorted(rules.items())
    )


def _describe_tool(tool: ToolPolicy) -> str:
    parts = []
    if tool.arguments:
        parts.append("required: " + _describe_arguments(tool.arguments))
    if tool.optional:
        parts.append("optional: " + _describe_arguments(tool.optional))
    if tool.allow_extra_arguments:
        parts.append("extra arguments allowed")
    return "; ".join(parts) if parts else "no arguments"


def _describe_move(
    name: str, arg: str, was: str, now: str, old_rule: str, new_rule: str
) -> str:
    """Say that an argument moved between required and optional.

    When the rule moved with it, say both rules: a reviewer reading only the
    new one would think the old limit was already the new one.
    """
    if old_rule == new_rule:
        return (
            f"tool {name!r}: argument {arg!r} is now {now} "
            f"(was {was}; rule unchanged, {new_rule})"
        )
    return (
        f"tool {name!r}: argument {arg!r} is now {now} "
        f"(was {was}; rule changed from {old_rule} to {new_rule})"
    )


def _tool_changes(name: str, old: ToolPolicy, new: ToolPolicy) -> List[str]:
    changes: List[str] = []
    old_required, new_required = set(old.arguments), set(new.arguments)
    old_optional, new_optional = set(old.optional), set(new.optional)

    for arg in sorted(new_required - old_required):
        rule = _describe_validator(new.arguments[arg])
        if arg in old_optional:
            changes.append(
                _describe_move(
                    name,
                    arg,
                    "optional",
                    "required",
                    _describe_validator(old.optional[arg]),
                    rule,
                )
            )
        else:
            changes.append(f"tool {name!r}: new required argument {arg!r} ({rule})")

    for arg in sorted(old_required - new_required):
        if arg in new_optional:
            changes.append(
                _describe_move(
                    name,
                    arg,
                    "required",
                    "optional",
                    _describe_validator(old.arguments[arg]),
                    _describe_validator(new.optional[arg]),
                )
            )
        else:
            changes.append(f"tool {name!r}: required argument {arg!r} removed")

    for arg in sorted(new_optional - old_optional - old_required):
        rule = _describe_validator(new.optional[arg])
        changes.append(f"tool {name!r}: new optional argument {arg!r} ({rule})")

    for arg in sorted(old_optional - new_optional - new_required):
        changes.append(f"tool {name!r}: optional argument {arg!r} removed")

    for label, old_rules, new_rules in (
        ("required", old.arguments, new.arguments),
        ("optional", old.optional, new.optional),
    ):
        for arg in sorted(set(old_rules) & set(new_rules)):
            before = _describe_validator(old_rules[arg])
            after = _describe_validator(new_rules[arg])
            if before != after:
                changes.append(
                    f"tool {name!r}: {label} argument {arg!r} changed from {before} to {after}"
                )

    if old.allow_extra_arguments != new.allow_extra_arguments:
        state = "now allows" if new.allow_extra_arguments else "no longer allows"
        changes.append(f"tool {name!r}: {state} arguments the policy does not name")

    return changes


def _describe_rate_limit(rate: RateLimit) -> str:
    return f"{rate.max_calls} calls per {_num(rate.window_s)}s"


def _rate_limit_changes(old: Optional[RateLimit], new: Optional[RateLimit]) -> List[str]:
    if old is None and new is None:
        return []
    if old is None:
        return [f"rate limit added: {_describe_rate_limit(new)}"]
    if new is None:
        return [f"rate limit removed (was {_describe_rate_limit(old)})"]
    if old.max_calls == new.max_calls and old.window_s == new.window_s:
        return []
    return [
        f"rate limit changed from {_describe_rate_limit(old)} to {_describe_rate_limit(new)}"
    ]
